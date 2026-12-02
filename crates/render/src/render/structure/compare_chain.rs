use velk_ir::ir::visit::expr_width;
use velk_ir::ir::{BinOp, Expr, FunctionIr, Stmt};

/// An inclusive interval of case values.
type Range = (i64, i64);

/// A compare tree over one value, rebuilt as a switch.
///
/// Small switches are often compiled to compare trees instead of a jump
/// table; structuring the tree directly leaves a `goto` per case.
pub struct ChainSwitch {
    pub block_start: u64,
    pub index: Expr,
    pub cases: Vec<(i64, u64)>,
    pub default: Option<u64>,
    pub blocks: Vec<u64>,
}

/// A register's low 32 bits as the 32-bit read they are, so `w0` and
/// `(x0 & 0xffffffff)` compare equal, while the whole register stays apart:
/// a test of the low half says nothing of the upper one.
fn normalized(expr: &Expr) -> Expr {
    if let Expr::Bin {
        op: BinOp::And,
        lhs,
        rhs,
    } = expr
    {
        match rhs.as_ref() {
            Expr::Const(u64::MAX) => return normalized(lhs),
            Expr::Const(0xffff_ffff) => {
                if let Expr::Reg {
                    index,
                    width: 32 | 64,
                } = normalized(lhs)
                {
                    return Expr::reg(index, 32);
                }
            }
            _ => {}
        }
    }
    expr.clone()
}

fn same_value(left: &Expr, right: &Expr) -> bool {
    normalized(left) == normalized(right)
}

pub(crate) fn successors(ir: &FunctionIr, index: usize) -> Vec<usize> {
    velk_ir::ir::cfg::block_successors(&ir.blocks, index)
}

fn incoming_comparison(
    ir: &FunctionIr,
    destination: usize,
    destination_start: u64,
    value: &Expr,
) -> Option<(velk_ir::ir::Cond, i64, bool)> {
    let mut incoming = Vec::new();
    for (source, block) in ir.blocks.iter().enumerate() {
        let Some(last) = block.stmts.last() else {
            continue;
        };
        match last {
            Stmt::Brif {
                cond,
                lhs,
                rhs: Expr::Const(k),
                target,
                ..
            } if (*target == destination_start || source + 1 == destination)
                && same_value(lhs, value) =>
            {
                incoming.push((source, *cond, *k as i64, *target == destination_start));
            }
            _ => {}
        }
    }
    if incoming.len() != 1 {
        return None;
    }
    let (_, cond, k, taken_edge) = incoming[0];
    Some((cond, k, taken_edge))
}

/// The interval of the value guaranteed on entry by the block's sole incoming
/// conditional edge, e.g. `x > 4` guarding a subtree that tests 5..9.
fn incoming_interval(
    ir: &FunctionIr,
    predecessors: &std::collections::HashMap<u64, usize>,
    destination: usize,
    value: &Expr,
    lo: i64,
    hi: i64,
) -> Option<(i64, i64)> {
    let destination_start = (match ir.blocks.get(destination) {
        Some(value) => value,
        None => return None,
    })
    .start;
    if predecessors.get(&destination_start).copied().unwrap_or(0) != 1 {
        return None;
    }
    let Some((cond, k, taken_edge)) =
        incoming_comparison(ir, destination, destination_start, value)
    else {
        return None;
    };
    let (taken, rest): (Vec<Range>, Vec<Range>) = match cond {
        velk_ir::ir::Cond::Eq => (
            if (lo..=hi).contains(&k) {
                vec![(k, k)]
            } else {
                Vec::new()
            },
            vec![
                (lo, hi.min(k.saturating_sub(1))),
                (lo.max(k.saturating_add(1)), hi),
            ],
        ),
        velk_ir::ir::Cond::Ne => (
            vec![
                (lo, hi.min(k.saturating_sub(1))),
                (lo.max(k.saturating_add(1)), hi),
            ],
            if (lo..=hi).contains(&k) {
                vec![(k, k)]
            } else {
                Vec::new()
            },
        ),
        velk_ir::ir::Cond::Lt => (
            vec![(lo, hi.min(k.saturating_sub(1)))],
            vec![(lo.max(k), hi)],
        ),
        velk_ir::ir::Cond::Cc if lo >= 0 && k >= 0 => (
            vec![(lo, hi.min(k.saturating_sub(1)))],
            vec![(lo.max(k), hi)],
        ),
        velk_ir::ir::Cond::Le => (
            vec![(lo, hi.min(k))],
            vec![(lo.max(k.saturating_add(1)), hi)],
        ),
        velk_ir::ir::Cond::Ls if lo >= 0 && k >= 0 => (
            vec![(lo, hi.min(k))],
            vec![(lo.max(k.saturating_add(1)), hi)],
        ),
        velk_ir::ir::Cond::Gt => (
            vec![(lo.max(k.saturating_add(1)), hi)],
            vec![(lo, hi.min(k))],
        ),
        velk_ir::ir::Cond::Hi if lo >= 0 && k >= 0 => (
            vec![(lo.max(k.saturating_add(1)), hi)],
            vec![(lo, hi.min(k))],
        ),
        velk_ir::ir::Cond::Ge => (
            vec![(lo.max(k), hi)],
            vec![(lo, hi.min(k.saturating_sub(1)))],
        ),
        velk_ir::ir::Cond::Cs if lo >= 0 && k >= 0 => (
            vec![(lo.max(k), hi)],
            vec![(lo, hi.min(k.saturating_sub(1)))],
        ),
        _ => return None,
    };
    let intervals = if taken_edge { taken } else { rest };
    let intervals: Vec<_> = intervals
        .into_iter()
        .filter(|(start, end)| start <= end)
        .collect();
    match intervals.as_slice() {
        [(start, end)] => Some((*start, *end)),
        _ => None,
    }
}

struct ChainWalk<'a> {
    ir: &'a FunctionIr,
    position: &'a std::collections::HashMap<u64, usize>,
    value: Expr,
    cases: std::collections::BTreeMap<i64, u64>,
    default: Option<u64>,
    blocks: Vec<u64>,
    failed: bool,
}

impl ChainWalk<'_> {
    fn compare_bounds(&self, head: u64) -> Option<(i64, i64, bool)> {
        // The constants of every compare in the tree, along both edges.
        let mut lo = i64::MAX;
        let mut hi = i64::MIN;
        let mut range_compare = false;
        let mut pending = vec![head];
        let mut visited = std::collections::HashSet::new();
        while let Some(at) = pending.pop() {
            if !visited.insert(at) {
                continue;
            }
            let Some((cond, k, target)) = self.compare_at(at) else {
                continue;
            };
            if !matches!(cond, velk_ir::ir::Cond::Eq | velk_ir::ir::Cond::Ne) {
                range_compare = true;
            }
            lo = lo.min(k);
            hi = hi.max(k);
            pending.push(target);
            pending.extend(self.next_start(at));
        }
        if lo == i64::MAX || hi == i64::MIN {
            return None;
        }
        Some((lo, hi, range_compare))
    }

    fn next_start(&self, at: u64) -> Option<u64> {
        let Some(value) = self.position.get(&at) else {
            return None;
        };
        let index = *value;
        self.ir.blocks.get(index + 1).map(|block| block.start)
    }

    fn compare_at(&self, at: u64) -> Option<(velk_ir::ir::Cond, i64, u64)> {
        let Some(position) = self.position.get(&at) else {
            return None;
        };
        let index = *position;
        let Some(last_statement) = self.ir.blocks[index].stmts.last() else {
            return None;
        };
        let Stmt::Brif {
            cond,
            lhs,
            rhs,
            target,
            ..
        } = last_statement
        else {
            return None;
        };
        let Expr::Const(k) = rhs else {
            return None;
        };
        if !same_value(lhs, &self.value) {
            return None;
        }
        Some((*cond, *k as i64, *target))
    }

    /// The width of the value a chain block compares.
    fn width(&self, at: u64) -> Option<u32> {
        let Some(position) = self.position.get(&at) else {
            return None;
        };
        let index = *position;
        let Some(last_statement) = self.ir.blocks[index].stmts.last() else {
            return None;
        };
        match last_statement {
            Stmt::Brif { lhs, .. } => Some(expr_width(lhs).map_or(64, u32::from)),
            _ => None,
        }
    }

    /// Where the chain's compares send `value`.
    fn route(&self, head: u64, value: i64, bits: u32) -> Option<u64> {
        let mut at = head;
        for _ in 0..=self.blocks.len() {
            if !self.blocks.contains(&at) {
                return Some(at);
            }
            let Some((cond, k, target)) = self.compare_at(at) else {
                return None;
            };
            at = if match holds(cond, value, k, bits) {
                Some(value) => value,
                None => return None,
            } {
                target
            } else {
                match self.next_start(at) {
                    Some(value) => value,
                    None => return None,
                }
            };
        }
        None
    }

    /// The switch's default when it sends every value where the chain does:
    /// each value in `lo..=hi` to its case or the default, and the values
    /// outside the range, whose compares all agree with one representative
    /// on each side or at the extremes, to the default. Without a default from
    /// the walk, it is where the values outside the range go.
    fn verified_default(&self, head: u64, lo: i64, hi: i64) -> Option<u64> {
        let Some(bits) = self.width(head) else {
            return None;
        };
        if self.blocks.iter().any(|at| self.width(*at) != Some(bits)) {
            return None;
        }
        let (min, max) = if bits >= 64 {
            (i64::MIN, i64::MAX)
        } else {
            (-(1i64 << (bits - 1)), (1i64 << (bits - 1)) - 1)
        };
        let outside: Vec<i64> = [
            lo.checked_sub(1),
            hi.checked_add(1),
            Some(min),
            Some(max),
            Some(-1),
        ]
        .into_iter()
        .flatten()
        .filter(|value| !(lo..=hi).contains(value))
        .collect();
        let default = match self.default {
            Some(default) => default,
            None => {
                let Some(value) = outside.first() else {
                    return None;
                };
                let Some(default) = self.route(head, *value, bits) else {
                    return None;
                };
                default
            }
        };
        let in_range = (lo..=hi).all(|value| {
            self.route(head, value, bits)
                == Some(self.cases.get(&value).copied().unwrap_or(default))
        });
        let beyond = outside
            .iter()
            .all(|value| self.route(head, *value, bits) == Some(default));
        (in_range && beyond).then_some(default)
    }

    fn assign(&mut self, at: u64, lo: i64, hi: i64) {
        if hi < lo {
            return;
        }
        if hi - lo > 256 {
            self.failed = true;
            return;
        }
        for value in lo..=hi {
            match self.cases.get(&value) {
                Some(existing) if *existing != at => {
                    self.failed = true;
                    return;
                }
                Some(_) => {}
                None => {
                    self.cases.insert(value, at);
                }
            }
        }
    }

    fn walk(&mut self, at: u64, lo: i64, hi: i64) {
        if self.failed || hi < lo {
            return;
        }
        if self.blocks.contains(&at) {
            self.failed = true;
            return;
        }
        let Some((cond, k, target)) = self.compare_at(at) else {
            self.assign(at, lo, hi);
            return;
        };
        self.blocks.push(at);
        let (taken, rest): (Vec<Range>, Vec<Range>) = match cond {
            velk_ir::ir::Cond::Eq => (
                if k >= lo && k <= hi {
                    vec![(k, k)]
                } else {
                    Vec::new()
                },
                vec![(lo, hi.min(k - 1)), (lo.max(k + 1), hi)],
            ),
            velk_ir::ir::Cond::Ne => (
                vec![(lo, hi.min(k - 1)), (lo.max(k + 1), hi)],
                if k >= lo && k <= hi {
                    vec![(k, k)]
                } else {
                    Vec::new()
                },
            ),
            velk_ir::ir::Cond::Lt | velk_ir::ir::Cond::Cc => {
                (vec![(lo, hi.min(k - 1))], vec![(lo.max(k), hi)])
            }
            velk_ir::ir::Cond::Le | velk_ir::ir::Cond::Ls => {
                (vec![(lo, hi.min(k))], vec![(lo.max(k + 1), hi)])
            }
            velk_ir::ir::Cond::Gt | velk_ir::ir::Cond::Hi => {
                (vec![(lo.max(k + 1), hi)], vec![(lo, hi.min(k))])
            }
            velk_ir::ir::Cond::Ge | velk_ir::ir::Cond::Cs => {
                (vec![(lo.max(k), hi)], vec![(lo, hi.min(k - 1))])
            }
            _ => {
                self.failed = true;
                return;
            }
        };
        let taken: Vec<(i64, i64)> = taken
            .into_iter()
            .filter(|(low, high)| high >= low)
            .collect();
        let rest: Vec<(i64, i64)> = rest.into_iter().filter(|(low, high)| high >= low).collect();
        if taken.is_empty() && rest.len() == 1 && rest[0] == (lo, hi) {
            // No in-range value takes the branch: its target is the default.
            if self.default.is_none() {
                self.default = Some(target);
            }
        } else if let [(low, high)] = taken.as_slice() {
            if low == high {
                self.assign(target, *low, *high);
            } else {
                self.walk(target, *low, *high);
            }
        } else if taken.len() > 1 {
            self.failed = true;
            return;
        }
        for (low, high) in rest {
            let (low, high) = (low.max(lo), high.min(hi));
            if high < low {
                continue;
            }
            match self.next_start(at) {
                Some(next) => self.walk(next, low, high),
                None => self.failed = true,
            }
        }
    }
}

/// Whether `cond` holds between `value` and `k`, both taken at `bits` bits.
fn holds(cond: velk_ir::ir::Cond, value: i64, k: i64, bits: u32) -> Option<bool> {
    use velk_ir::ir::Cond;
    let shift = 64 - bits;
    let (a, b) = (
        (value as u64) << shift >> shift,
        (k as u64) << shift >> shift,
    );
    let (sa, sb) = (
        ((a << shift) as i64) >> shift,
        ((b << shift) as i64) >> shift,
    );
    Some(match cond {
        Cond::Eq => a == b,
        Cond::Ne => a != b,
        Cond::Lt => sa < sb,
        Cond::Ge => sa >= sb,
        Cond::Gt => sa > sb,
        Cond::Le => sa <= sb,
        Cond::Cc => a < b,
        Cond::Cs => a >= b,
        Cond::Hi => a > b,
        Cond::Ls => a <= b,
        Cond::Mi | Cond::Pl | Cond::Vs | Cond::Vc => return None,
    })
}

/// A chain of `==`/`!=` tests of one value against constants, as a switch.
fn equality_chain(
    ir: &FunctionIr,
    head: usize,
    positions: &std::collections::HashMap<u64, usize>,
    predecessors: &std::collections::HashMap<u64, usize>,
) -> Option<ChainSwitch> {
    let Some(Stmt::Brif { lhs, .. }) = ir.blocks[head].stmts.last() else {
        return None;
    };
    let value = normalized(lhs);
    let Expr::Reg { width: 32 | 64, .. } = value else {
        return None;
    };
    let Some(bits) = expr_width(&value) else {
        return None;
    };
    let mut at = head;
    let mut blocks = Vec::new();
    let mut cases = std::collections::BTreeMap::new();
    let default = loop {
        let block = &ir.blocks[at];
        if blocks.contains(&block.start) {
            return None;
        }
        let Some(Stmt::Brif {
            cond,
            lhs,
            rhs: Expr::Const(k),
            target,
            ..
        }) = block.stmts.last()
        else {
            break block.start;
        };
        if !matches!(cond, velk_ir::ir::Cond::Eq | velk_ir::ir::Cond::Ne)
            || normalized(lhs) != value
        {
            break block.start;
        }
        if blocks.len() == 256
            || (at != head
                && (at == 0
                    || block.stmts.len() != 1
                    || predecessors.get(&block.start) != Some(&1)))
            || (bits == 32 && *k > i32::MAX as u64)
        {
            return None;
        }
        let fallthrough = (match ir.blocks.get(at + 1) {
            Some(value) => value,
            None => return None,
        })
        .start;
        let (case, next) = if *cond == velk_ir::ir::Cond::Eq {
            (*target, fallthrough)
        } else {
            (fallthrough, *target)
        };
        let Some(_) = positions.get(&case) else {
            return None;
        };
        if cases.insert(*k as i64, case).is_some() {
            return None;
        }
        blocks.push(block.start);
        at = *(match positions.get(&next) {
            Some(value) => value,
            None => return None,
        });
    };
    if cases.len() < 2
        || cases.values().any(|target| blocks.contains(target))
        || cases
            .values()
            .filter(|target| **target != default)
            .collect::<std::collections::HashSet<_>>()
            .len()
            < 2
    {
        return None;
    }
    Some(ChainSwitch {
        block_start: ir.blocks[head].start,
        index: value,
        cases: cases.into_iter().collect(),
        default: Some(default),
        blocks,
    })
}

fn chain_is_available(blocks: &[u64], head: u64, entry: u64, accepted: &[ChainSwitch]) -> bool {
    blocks.iter().all(|start| {
        // The implicit function entry is absent from CFG predecessor counts.
        (*start != entry || *start == head)
            && !accepted.iter().any(|chain| chain.blocks.contains(start))
    })
}

/// Rebuilds every compare tree that is a complete switch over one value.
///
/// # Panics
///
/// Panics if an accepted switch has no cases despite requiring at least two.
#[must_use]
pub fn recover_chains(ir: &FunctionIr) -> Vec<ChainSwitch> {
    let position: std::collections::HashMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(index, block)| (block.start, index))
        .collect();
    let predecessor_counts = velk_ir::ir::cfg::predecessor_counts(ir);
    let mut out: Vec<ChainSwitch> = Vec::new();
    for (block_index, block) in ir.blocks.iter().enumerate() {
        let Some(Stmt::Brif { lhs, rhs, .. }) = block.stmts.last() else {
            continue;
        };
        if !matches!(rhs, Expr::Const(_)) {
            continue;
        }
        if out.iter().any(|chain| chain.blocks.contains(&block.start)) {
            continue;
        }
        if let Some(chain) = equality_chain(ir, block_index, &position, &predecessor_counts) {
            if chain_is_available(&chain.blocks, chain.block_start, ir.blocks[0].start, &out) {
                out.push(chain);
            }
            continue;
        }
        let mut walk = ChainWalk {
            ir,
            position: &position,
            value: lhs.clone(),
            cases: std::collections::BTreeMap::new(),
            default: None,
            blocks: Vec::new(),
            failed: false,
        };
        let Some((mut lo, mut hi, range_compare)) = walk.compare_bounds(block.start) else {
            continue;
        };
        if range_compare {
            let full_lo = lo.min(0);
            if let Some((entry_lo, entry_hi)) =
                incoming_interval(ir, &predecessor_counts, block_index, lhs, full_lo, hi)
            {
                lo = full_lo.max(entry_lo);
                hi = hi.min(entry_hi);
            } else {
                lo = full_lo;
            }
        }
        if hi < lo || hi.saturating_sub(lo) > 256 {
            continue;
        }
        walk.walk(block.start, lo, hi);
        // Two cases are enough: `structure_best` keeps the switch only when
        // it removes labels.
        if walk.failed || walk.cases.len() < 2 || walk.cases.len() > 256 {
            continue;
        }
        // A range check sends every case one way: it stays an `if`.
        let targets: std::collections::HashSet<u64> = walk.cases.values().copied().collect();
        if targets.len() < 2 {
            continue;
        }
        let case_lo = *walk
            .cases
            .keys()
            .next()
            .expect("at least two switch cases were required above");
        let case_hi = *walk
            .cases
            .keys()
            .next_back()
            .expect("at least two switch cases were required above");
        if case_hi - case_lo + 1 != walk.cases.len() as i64 {
            continue;
        }
        // Case bodies must lie outside the chain, and every chain block but
        // the head must hold only its compare and have a single predecessor,
        // so dropping them cannot lose an effect or strand another path.
        if walk
            .cases
            .values()
            .any(|target| walk.blocks.contains(target))
        {
            continue;
        }
        if walk.blocks.iter().skip(1).any(|start| {
            predecessor_counts.get(start).copied().unwrap_or(0) != 1
                || ir.blocks[position[start]].stmts.len() != 1
        }) {
            continue;
        }
        let Some(default) = walk.verified_default(block.start, lo, hi) else {
            continue;
        };
        // One case beside the default is a plain test.
        if walk
            .cases
            .values()
            .filter(|target| **target != default)
            .collect::<std::collections::HashSet<_>>()
            .len()
            < 2
        {
            continue;
        }
        if !chain_is_available(&walk.blocks, block.start, ir.blocks[0].start, &out) {
            continue;
        }
        out.push(ChainSwitch {
            block_start: block.start,
            index: normalized(lhs),
            cases: walk.cases.iter().map(|(k, v)| (*k, *v)).collect(),
            default: Some(default),
            blocks: walk.blocks,
        });
    }
    out
}

/// Replaces each recovered chain's head with the dispatch and drops the rest
/// of the chain.
pub fn apply_chains(ir: &mut FunctionIr, chains: &[ChainSwitch]) {
    for chain in chains {
        let Some(index) = ir
            .blocks
            .iter()
            .position(|block| block.start == chain.block_start)
        else {
            continue;
        };
        ir.blocks[index].stmts.pop();
        ir.blocks[index].stmts.push(Stmt::Switch {
            index: chain.index.clone(),
            cases: chain.cases.clone(),
            default: chain.default,
            at: None,
        });
        ir.blocks.retain(|block| {
            block.start == chain.block_start || !chain.blocks.contains(&block.start)
        });
    }
}

#[cfg(test)]
mod tests;
