use velk_ir::ir::semantics::mask;
use velk_ir::ir::{BinOp, Block, Expr, Stmt};
use velk_loader::loader::Image;
use velk_program::program::Program;

#[derive(Debug, Clone)]
pub struct Recovered {
    pub block_start: u64,
    pub index: Expr,
    pub cases: Vec<(i64, u64)>,
    pub default: Option<u64>,
    /// The table location and size, used to remove decoded table data.
    pub table: (u64, u64),
}

impl Recovered {
    pub fn targets(&self) -> Vec<u64> {
        let mut targets: Vec<u64> = self.cases.iter().map(|(_, target)| *target).collect();
        targets.extend(self.default);
        targets
    }
}

/// The jump tables of the blocks. A table with no bounds check, as a
/// dispatch on an enum whose range the compiler knows, has its entries read
/// while they point into `extent` and before any address the code computes,
/// where the next table would begin. A table's address held in a register
/// since an earlier block counts, as found through the tables already read.
pub fn recover(
    blocks: &[Block],
    program: &Program,
    extent: std::ops::Range<u64>,
) -> Vec<Recovered> {
    if !blocks
        .iter()
        .any(|block| matches!(block.stmts.last(), Some(Stmt::BrIndirect { .. })))
    {
        return Vec::new();
    }
    let mut recovered = recover_once(blocks, program, &extent, &[]);
    for _ in 0..4 {
        let again = recover_once(blocks, program, &extent, &recovered);
        if again.len() <= recovered.len() {
            break;
        }
        recovered = again;
    }
    recovered
}

fn recover_once(
    blocks: &[Block],
    program: &Program,
    extent: &std::ops::Range<u64>,
    known: &[Recovered],
) -> Vec<Recovered> {
    let image = &program.image;
    let starts = program
        .addressed
        .get_or_init(|| referenced_addresses(image));
    // On MIPS a table's address plus the index may be set some blocks
    // before the jump through it.
    let read_only = |address: u64| {
        image
            .section_at(address)
            .is_some_and(|section| section.read_only && !section.executable)
    };
    let held = held_constants(
        blocks,
        known,
        (image.isa == velk_base::target::Isa::Mips32).then_some(&read_only),
    );
    let mut recovered = Vec::new();
    for (index, block) in blocks.iter().enumerate() {
        let Some(Stmt::BrIndirect { target, .. }) = block.stmts.last() else {
            continue;
        };
        let checked = index
            .checked_sub(1)
            .and_then(|previous| blocks.get(previous));
        let bound = checked.and_then(bound);
        let limits = Limits {
            extent: extent.clone(),
            tables: starts,
            held: &held[index],
        };
        if let Some(mut entry) = recognize(block, target, image, bound, checked, &limits) {
            entry.block_start = block.start;
            recovered.push(entry);
        }
    }
    recovered
}

pub(crate) fn bound(block: &Block) -> Option<Bound> {
    let Some(last) = block.stmts.last() else {
        return None;
    };
    let Stmt::Brif {
        cond,
        lhs,
        rhs,
        target,
        ..
    } = last
    else {
        return Option::None;
    };
    let environment = environment_from(block, std::collections::HashMap::new());
    // The limit is a constant, or a register the block loaded one into;
    // `limit < x` and `limit <= x` are the same checks written from the
    // other side.
    let limit_of = |expr: &Expr| match expr {
        Expr::Const(limit) => Some(*limit),
        Expr::Reg { .. } => match resolve(expr, &environment) {
            Expr::Const(limit) => Some(limit),
            _ => None,
        },
        _ => None,
    };
    // A machine without flags sets a register to whether the value is
    // below the limit and branches away when it is zero: `x < limit ? 1 :
    // 0`, compared with zero, is the check `x >= limit`.
    let flagless = match (cond, limit_of(rhs)) {
        (velk_ir::ir::Cond::Eq, Some(0)) => match strip_constant_masks(&resolve(lhs, &environment))
        {
            Expr::Select {
                cond: velk_ir::ir::Cond::Cc,
                lhs: value,
                rhs: limit,
                then,
                els,
            } if constant(then) == Some(1) && constant(els) == Some(0) => {
                constant(limit).map(|limit| ((**value).clone(), limit))
            }
            _ => None,
        },
        _ => None,
    };
    let (cond, resolved, limit) = match flagless {
        Some((value, limit)) => (velk_ir::ir::Cond::Cs, value, limit),
        None => {
            let (cond, lhs, limit) = match (cond, limit_of(rhs), limit_of(lhs)) {
                (velk_ir::ir::Cond::Hi | velk_ir::ir::Cond::Cs, Some(limit), _) => {
                    (*cond, lhs, limit)
                }
                (velk_ir::ir::Cond::Cc, None, Some(limit)) => (velk_ir::ir::Cond::Hi, rhs, limit),
                (velk_ir::ir::Cond::Ls, None, Some(limit)) => (velk_ir::ir::Cond::Cs, rhs, limit),
                _ => return Option::None,
            };
            (cond, resolve(lhs, &environment), limit)
        }
    };
    let limit = &limit;
    let cond = &cond;
    // The bounds check may test `x - k`; folding `k` into the case values
    // lets the switch read `x` with the source's own case values.
    let resolved = cancel(resolved);
    let checked = unwrap_mask(&resolved);
    let bits = match velk_ir::ir::semantics::width(&resolved) {
        0 => 64,
        bits => bits.min(64),
    };
    let (minimum, switch_base) = match checked {
        Expr::Bin {
            op: BinOp::Sub,
            lhs: value,
            rhs: offset,
        } => match constant(offset) {
            Some(offset) => (lowest_case(Adjustment::Sub(offset)), (**value).clone()),
            None => (0, checked.clone()),
        },
        Expr::Bin {
            op: BinOp::Add,
            lhs: value,
            rhs: offset,
        } => match constant(offset) {
            Some(offset) => (lowest_case(Adjustment::Add(offset)), (**value).clone()),
            None => (0, checked.clone()),
        },
        _ => (0, checked.clone()),
    };
    // A count that does not fit stays a recognized check with no cases, so
    // the table is rejected rather than sized by scanning.
    let inclusive = *cond == velk_ir::ir::Cond::Hi;
    let count = case_count(inclusive, *limit & mask(bits)).unwrap_or(0);
    Option::Some(Bound {
        count,
        default: Option::Some(*target),
        minimum,
        switch_base,
    })
}

/// What a bounds check before a table jump tells: how many cases pass it,
/// where the others go, the switch value of case 0 and the expression it is
/// read from.
pub(crate) struct Bound {
    count: i64,
    default: Option<u64>,
    minimum: i64,
    switch_base: Expr,
}

/// The constant a bounds check takes off or adds to the switch value
/// before comparing it with the case count.
#[derive(Clone, Copy)]
enum Adjustment {
    Sub(u64),
    Add(u64),
}

/// The switch value of case 0. Cases name values of the 64-bit expressions
/// the switch reads, so they wrap at 64 bits like the IR's arithmetic; a
/// check at a narrower width names them modulo its width.
fn lowest_case(adjustment: Adjustment) -> i64 {
    match adjustment {
        Adjustment::Sub(offset) => offset as i64,
        Adjustment::Add(offset) => (offset as i64).wrapping_neg(),
    }
}

/// The number of values an unsigned check lets through to the table, when
/// it fits the signed count the cases use: `value > limit` (inclusive)
/// passes `0..=limit`, `value >= limit` passes `0..limit`.
fn case_count(inclusive: bool, limit: u64) -> Option<i64> {
    let Ok(limit) = i64::try_from(limit) else {
        return None;
    };
    if inclusive {
        limit.checked_add(1)
    } else {
        Some(limit)
    }
}

/// The switch value of the case at `position`.
fn case_value(minimum: i64, position: i64) -> i64 {
    minimum.wrapping_add(position)
}

/// The address of entry `position` in a table of `entry_bytes`-byte entries,
/// unless it passes the end of the address space.
fn entry_address(table: u64, position: u64, entry_bytes: u64) -> Option<u64> {
    let Some(distance) = position.checked_mul(entry_bytes) else {
        return None;
    };
    table.checked_add(distance)
}

/// The address of entry `position` in a table of 4-byte addresses in a
/// 32-bit address space, unless the entry would pass the end of that space.
fn entry_address32(table: u64, position: u64) -> Option<u64> {
    let Some(at) = entry_address(table, position, 4) else {
        return None;
    };
    (at <= u64::from(u32::MAX) - 3).then_some(at)
}

/// A byte entry shifted into its offset from the base, unless the shift
/// amount is outside a 64-bit value.
fn byte_offset(byte: u8, scale: i64) -> Option<i64> {
    let Ok(scale) = u32::try_from(scale) else {
        return None;
    };
    i64::from(byte).checked_shl(scale)
}

pub fn apply(blocks: &mut [Block], recovered: &[Recovered]) {
    for entry in recovered {
        let Some(block) = blocks
            .iter_mut()
            .find(|block| block.start == entry.block_start)
        else {
            continue;
        };
        if !matches!(block.stmts.last(), Some(Stmt::BrIndirect { .. })) {
            continue;
        }
        let at = block.stmts.pop().and_then(|stmt| stmt.origin());
        // A register the block leaves holding the index names it best.
        if let Some(register) = register_holding_index(block, &entry.index) {
            block.stmts.push(Stmt::Switch {
                index: Expr::reg(register, 64),
                cases: entry.cases.clone(),
                default: entry.default,
                at,
            });
            continue;
        }
        // The index reads the registers as the block receives them; one the
        // block writes first is read into a register of its own up front.
        let mut read = std::collections::HashSet::new();
        velk_ir::ir::visit::collect_reads(&entry.index, &mut read);
        let overwritten = block.stmts.iter().any(|stmt| {
            velk_ir::ir::visit::statement_registers(stmt)
                .0
                .iter()
                .any(|written| read.contains(written))
        });
        let index = if overwritten {
            block.stmts.insert(
                0,
                Stmt::Assign {
                    dest: velk_ir::ir::RegRef {
                        index: velk_ir::ir::SWITCH_INDEX,
                        width: 64,
                    },
                    value: entry.index.clone(),
                    at: None,
                },
            );
            Expr::reg(velk_ir::ir::SWITCH_INDEX, 64)
        } else {
            entry.index.clone()
        };
        block.stmts.push(Stmt::Switch {
            index,
            cases: entry.cases.clone(),
            default: entry.default,
            at,
        });
    }
}

/// Removes table bytes decoded as instructions when no control-flow path
/// reaches them. An unresolved jump may still enter them, so keeps them.
pub(super) fn drop_data(
    blocks: &mut Vec<Block>,
    recovered: &[Recovered],
    landing_pads: &[(u64, Vec<(u64, u64)>)],
) {
    if recovered.is_empty() {
        return;
    }
    let mut seen = vec![false; blocks.len()];
    let mut pending = vec![0];
    while let Some(index) = pending.pop() {
        if index >= blocks.len() || std::mem::replace(&mut seen[index], true) {
            continue;
        }
        let edges = velk_ir::ir::cfg::block_successors_with_exceptions(blocks, index, landing_pads);
        if edges.unknown_normal || edges.unknown_exceptional {
            return;
        }
        pending.extend(edges.normal);
        pending.extend(edges.exceptional);
    }
    let mut index = 0;
    blocks.retain(|block| {
        let reached = seen[index];
        index += 1;
        reached
            || !recovered.iter().any(|entry| {
                let (start, size) = entry.table;
                block.start >= start && block.start - start < size
            })
    });
}

/// A 64-bit register the block's statements leave holding `index`.
fn register_holding_index(block: &Block, index: &Expr) -> Option<u16> {
    let mut environment = std::collections::HashMap::new();
    let mut found = None;
    for stmt in &block.stmts {
        let Stmt::Assign { dest, value, .. } = stmt else {
            if !velk_ir::ir::visit::statement_registers(stmt).0.is_empty() {
                found = None;
            }
            continue;
        };
        let resolved = resolve(value, &environment);
        if found == Some(dest.index) {
            found = None;
        }
        if dest.width == 64 && resolved == *index && found.is_none() {
            found = Some(dest.index);
        }
        environment.insert(dest.index, resolved);
    }
    found
}

/// The largest value the index may take, from how it is computed. A
/// register's width alone bounds nothing: the check may lie elsewhere.
fn largest(index: &Expr) -> u64 {
    crate::ssa::ranges::expression(index, &|_, _| Some(crate::ssa::ranges::Fact::TOP))
        .map_or(u64::MAX, |fact| fact.hi)
}

/// Where an unchecked table's entries may lead and where other tables begin.
struct Limits<'a> {
    extent: std::ops::Range<u64>,
    tables: &'a std::collections::HashSet<u64>,
    /// The registers holding a constant as the block starts.
    held: &'a std::collections::HashMap<u16, Expr>,
}

/// The registers holding one constant whenever each block starts, as a
/// table's address loaded before a loop that dispatches through it.
fn held_constants(
    blocks: &[Block],
    known: &[Recovered],
    table: Option<&dyn Fn(u64) -> bool>,
) -> Vec<std::collections::HashMap<u16, Expr>> {
    type Held = std::collections::HashMap<u16, Expr>;
    // Whether `expr` reads `register`.
    fn reads(expr: &Expr, register: u16) -> bool {
        let mut read = std::collections::HashSet::new();
        velk_ir::ir::visit::collect_reads(expr, &mut read);
        read.contains(&register)
    }
    // A value computed from registers and a table's address alone, as the
    // address plus an index: it holds while none of the registers is
    // written. Whether it is small enough to keep, and names a table.
    fn computed(
        expr: &Expr,
        table: &dyn Fn(u64) -> bool,
        budget: &mut u32,
        named: &mut bool,
    ) -> bool {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        match expr {
            Expr::Load { .. } => false,
            Expr::Const(value) => {
                *named |= table(*value);
                true
            }
            other => velk_ir::ir::visit::children(other)
                .into_iter()
                .all(|child| computed(child, table, budget, named)),
        }
    }
    // A write of `register` ends what was computed from it.
    fn written(held: &mut Held, register: u16) {
        held.remove(&register);
        held.retain(|_, value| !reads(value, register));
    }
    let index: std::collections::HashMap<u64, usize> = blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    let mut entry: Vec<Option<Held>> = vec![None; blocks.len()];
    if blocks.is_empty() {
        return Vec::new();
    }
    let direct = |at: usize| -> Vec<usize> {
        let falls = at + 1 < blocks.len();
        match blocks[at].stmts.last() {
            Some(Stmt::Br { target, .. }) => target
                .and_then(|target| index.get(&target).copied())
                .into_iter()
                .collect(),
            Some(Stmt::Brif { target, .. } | Stmt::BrifFlags { target, .. }) => index
                .get(target)
                .copied()
                .into_iter()
                .chain(falls.then_some(at + 1))
                .collect(),
            Some(Stmt::Ret { .. } | Stmt::Trap { .. } | Stmt::BrIndirect { .. }) => Vec::new(),
            _ => falls.then_some(at + 1).into_iter().collect(),
        }
    };
    let tables: std::collections::HashMap<u64, Vec<usize>> = known
        .iter()
        .map(|table| {
            let targets = table
                .targets()
                .iter()
                .filter_map(|target| index.get(target).copied())
                .collect();
            (table.block_start, targets)
        })
        .collect();
    entry[0] = Some(Held::new());
    let mut pending = vec![0];
    while let Some(at) = pending.pop() {
        let Some(mut held) = entry[at].clone() else {
            continue;
        };
        // What the block itself computed from registers alone, as an
        // index scaled before it is added to a table's address: when such
        // a register is written again, what was computed from it is
        // written out in what the register was computed from.
        let mut local = Held::new();
        let rewrite = |held: &mut Held, local: &Held, register: u16| {
            let Some(was) = local.get(&register) else {
                return;
            };
            let one = Held::from([(register, was.clone())]);
            for (other, value) in held.iter_mut() {
                if *other != register && reads(value, register) {
                    *value = resolve(value, &one);
                }
            }
        };
        for stmt in &blocks[at].stmts {
            match stmt {
                Stmt::Assign { dest, value, .. } => {
                    let resolved = resolve(value, &held);
                    if table.is_some() {
                        rewrite(&mut held, &local, dest.index);
                        let kept = dest.width == 64
                            && !reads(value, dest.index)
                            && computed(value, &|_| false, &mut 16, &mut false);
                        written(&mut local, dest.index);
                        if kept {
                            local.insert(dest.index, value.clone());
                        }
                    }
                    match constant(&resolved) {
                        Some(value) if dest.width == 64 => {
                            written(&mut held, dest.index);
                            held.insert(dest.index, Expr::Const(value));
                        }
                        // The sum of a table's address and an index, set
                        // some blocks before the jump through it.
                        None if dest.width == 64
                            && !reads(&resolved, dest.index)
                            && table.is_some_and(|table| {
                                let mut named = false;
                                computed(&resolved, table, &mut 16, &mut named) && named
                            }) =>
                        {
                            written(&mut held, dest.index);
                            held.insert(dest.index, resolved);
                        }
                        _ => written(&mut held, dest.index),
                    }
                }
                other => {
                    for register in velk_ir::ir::visit::statement_registers(other).0 {
                        if table.is_some() {
                            rewrite(&mut held, &local, register);
                        }
                        written(&mut held, register);
                        written(&mut local, register);
                    }
                }
            }
        }
        let next = match blocks[at].stmts.last() {
            Some(Stmt::BrIndirect { .. }) => {
                tables.get(&blocks[at].start).cloned().unwrap_or_default()
            }
            _ => direct(at),
        };
        for successor in next {
            let merged = match &entry[successor] {
                None => held.clone(),
                Some(existing) => existing
                    .iter()
                    .filter(|(register, value)| held.get(register) == Some(value))
                    .map(|(register, value)| (*register, value.clone()))
                    .collect(),
            };
            if entry[successor].as_ref() != Some(&merged) {
                entry[successor] = Some(merged);
                pending.push(successor);
            }
        }
    }
    entry.into_iter().map(Option::unwrap_or_default).collect()
}

/// The addresses `lea r, [rip + d]`, or `adrp` and the `add` right after it,
/// compute anywhere in the code.
pub(crate) fn referenced_addresses(image: &Image) -> std::collections::HashSet<u64> {
    let mut out = std::collections::HashSet::new();
    for section in image.sections.iter().filter(|section| section.executable) {
        let Some(bytes) = image.read_vaddr(section.vaddr, section.size) else {
            continue;
        };
        match image.isa {
            velk_base::target::Isa::X86_64 => {
                for (at, window) in bytes.windows(7).enumerate() {
                    if let Some(address) =
                        rip_relative_lea(window, section.vaddr.wrapping_add(at as u64))
                    {
                        out.insert(address);
                    }
                }
            }
            velk_base::target::Isa::AArch64 => {
                let words = bytes.as_chunks::<4>().0;
                for (index, pair) in words.windows(2).enumerate() {
                    let (adrp, add) = (u32::from_le_bytes(pair[0]), u32::from_le_bytes(pair[1]));
                    let site = section.vaddr.wrapping_add(index as u64 * 4);
                    if let Some(address) = adrp_add(adrp, add, site) {
                        out.insert(address);
                    }
                }
            }
            velk_base::target::Isa::Arm32
            | velk_base::target::Isa::I386
            | velk_base::target::Isa::RiscV64
            | velk_base::target::Isa::Mips32
            | velk_base::target::Isa::Unsupported => {}
        }
    }
    out
}

/// The address `lea r64, [rip + d]` at `site` computes.
fn rip_relative_lea(bytes: &[u8], site: u64) -> Option<u64> {
    if bytes[0] & 0xf8 != 0x48 || bytes[1] != 0x8d || bytes[2] & 0xc7 != 0x05 {
        return None;
    }
    let displacement = i32::from_le_bytes([bytes[3], bytes[4], bytes[5], bytes[6]]);
    Some(
        site.wrapping_add(7)
            .wrapping_add(displacement as i64 as u64),
    )
}

/// The address `adrp xd, page` at `site` followed by `add xd', xd, #imm12`
/// (no shift) computes. An ADRP into the zero register pairs with no ADD,
/// whose register 31 is the stack pointer.
fn adrp_add(adrp: u32, add: u32, site: u64) -> Option<u64> {
    if adrp & 0x9f00_0000 != 0x9000_0000
        || adrp & 0x1f == 31
        || add & 0xffc0_0000 != 0x9100_0000
        || (add >> 5) & 0x1f != adrp & 0x1f
    {
        return None;
    }
    let page = (((adrp >> 29) & 3) | (((adrp >> 5) & 0x7ffff) << 2)) as u64;
    let page = ((page << 43) as i64 >> 31) as u64;
    Some(
        (site & !0xfff)
            .wrapping_add(page)
            .wrapping_add(u64::from((add >> 10) & 0xfff)),
    )
}

/// The registers the block's assignments leave, as expressions of the
/// registers it receives, given those known to hold `environment`.
fn environment_from(
    block: &Block,
    mut environment: std::collections::HashMap<u16, Expr>,
) -> std::collections::HashMap<u16, Expr> {
    for stmt in &block.stmts {
        if let Stmt::Assign { dest, value, .. } = stmt {
            let resolved = resolve(value, &environment);
            environment.insert(dest.index, resolved);
        }
    }
    environment
}

fn recognize(
    block: &Block,
    target: &Expr,
    image: &Image,
    bound: Option<Bound>,
    checked_block: Option<&Block>,
    limits: &Limits,
) -> Option<Recovered> {
    let resolved = flatten(fixed_entries(
        flatten(resolve(
            target,
            &environment_from(block, limits.held.clone()),
        )),
        image,
    ));
    let pattern = table_pattern(&resolved).or_else(|| scaled_before(&resolved, checked_block));
    let Some((base, table, index, scale, entry)) = pattern else {
        return None;
    };
    // A table the program may write holds no cases known here.
    if !image
        .section_at(table)
        .is_some_and(|section| section.read_only || section.executable)
    {
        return None;
    }
    let entry_bytes = match entry {
        Entry::Absolute => 8,
        Entry::Absolute32 => 4,
        Entry::Offset32 | Entry::Wrapped32 => 4,
        Entry::Byte => 1,
    };
    let read_case = |position: u64| -> Option<u64> {
        let offset = match entry {
            Entry::Absolute => {
                let Some(at) = entry_address(table, position, 8) else {
                    return None;
                };
                let Some(vaddr) = image.read_vaddr(at, 8) else {
                    return None;
                };
                image.value(vaddr) as i64
            }
            Entry::Absolute32 => {
                let Some(at) = entry_address32(table, position) else {
                    return None;
                };
                let Some(bytes) = image.read_vaddr(at, 4) else {
                    return None;
                };
                image.value(bytes) as i64
            }
            Entry::Offset32 | Entry::Wrapped32 => {
                let Some(at) = entry_address(table, position, 4) else {
                    return None;
                };
                let Some(bytes) = image.read_vaddr(at, 4) else {
                    return None;
                };
                i64::from(image.value(bytes) as u32 as i32)
            }
            Entry::Byte => {
                let Some(at) = entry_address(table, position, 1) else {
                    return None;
                };
                let Some(entry_bytes) = image.read_vaddr(at, 1) else {
                    return None;
                };
                let Some(offset) = byte_offset(entry_bytes[0], scale) else {
                    return None;
                };
                offset
            }
        };
        let case = base.wrapping_add(offset as u64);
        let case = if matches!(entry, Entry::Wrapped32) {
            case & 0xffff_ffff
        } else {
            case
        };
        image
            .section_at(case)
            .is_some_and(|section| section.executable)
            .then_some(case)
    };
    // A known index leaves one way to go.
    if let Some(value) = constant(&index)
        && value < 4096
    {
        let Some(case) = read_case(value) else {
            return None;
        };
        let Some(at) = entry_address(table, value, entry_bytes) else {
            return None;
        };
        return Some(Recovered {
            block_start: block.start,
            index: Expr::Const(value),
            cases: vec![(value as i64, case)],
            default: None,
            table: (at, entry_bytes),
        });
    }
    let (count, default, minimum, switch_base) = match bound {
        Some(bound) => (bound.count, bound.default, bound.minimum, bound.switch_base),
        // An index masked to its low bits, or otherwise bounded, takes
        // every value up to its largest.
        None if let largest = largest(&index)
            && largest < 4096 =>
        {
            (largest as i64 + 1, None, 0, index.clone())
        }
        None => {
            // A table ends before the first case it jumps to: what lies
            // there is that case's code.
            let mut first_case = u64::MAX;
            let count = (0..4096u64)
                .take_while(|position| {
                    let Some(at) = entry_address(table, *position, entry_bytes) else {
                        return false;
                    };
                    if at >= first_case || (*position != 0 && limits.tables.contains(&at)) {
                        return false;
                    }
                    let Some(case) = read_case(*position) else {
                        return false;
                    };
                    // Nor does a case lie in the entries themselves.
                    if !limits.extent.contains(&case) || (table..=at).contains(&case) {
                        return false;
                    }
                    if case > table {
                        first_case = first_case.min(case);
                    }
                    true
                })
                .count();
            if count < 2 {
                return None;
            }
            (count as i64, None, 0, index.clone())
        }
    };
    if count <= 0 || count > 4096 {
        return None;
    }
    let mut read = std::collections::HashSet::new();
    velk_ir::ir::visit::collect_reads(&switch_base, &mut read);
    let base_still_held = !checked_block
        .into_iter()
        .chain(std::iter::once(block))
        .flat_map(|block| &block.stmts)
        .any(|stmt| {
            velk_ir::ir::visit::statement_registers(stmt)
                .0
                .iter()
                .any(|written| read.contains(written))
        });

    let mut cases = Vec::new();
    for position in 0..count {
        let Some(case) = read_case(position as u64) else {
            return None;
        };
        cases.push((case_value(minimum, position), case));
    }

    // The value the bounds check tested before taking the cases' lowest
    // off, while the registers it reads still hold it; otherwise the
    // table's index as the switch block receives it, moved back to the
    // values the cases name.
    let index = if minimum == 0 {
        index
    } else if base_still_held {
        switch_base
    } else {
        Expr::bin(BinOp::Add, index, Expr::Const(minimum as u64))
    };
    Some(Recovered {
        block_start: block.start,
        index,
        cases,
        default,
        table: (table, count as u64 * entry_bytes),
    })
}

/// How a table entry gives its case's address.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Entry {
    /// A byte, shifted and added to a base.
    Byte,
    /// A signed 32-bit offset from a base.
    Offset32,
    /// A 4-byte offset added to the base in 32 bits.
    Wrapped32,
    /// The address itself.
    Absolute,
    /// An unsigned 32-bit address.
    Absolute32,
}

/// Reads of table entries the image fixes before it runs, as the
/// addresses they hold.
fn fixed_entries(expr: Expr, image: &Image) -> Expr {
    match expr {
        Expr::Load {
            addr,
            width,
            signed,
        } => {
            let addr = fixed_entries(*addr, image);
            let address = match &addr {
                Expr::Const(address) => Some(*address),
                Expr::Bin {
                    op: BinOp::And,
                    lhs,
                    rhs,
                } => match (lhs.as_ref(), rhs.as_ref()) {
                    (Expr::Const(address), Expr::Const(mask)) => Some(address & mask),
                    _ => None,
                },
                _ => None,
            };
            if width == 4
                && let Some(value) = address.and_then(|address| image.fixed_table_entry(address))
            {
                return Expr::Const(value);
            }
            Expr::Load {
                addr: Box::new(addr),
                width,
                signed,
            }
        }
        Expr::Bin { op, lhs, rhs } => Expr::Bin {
            op,
            lhs: Box::new(fixed_entries(*lhs, image)),
            rhs: Box::new(fixed_entries(*rhs, image)),
        },
        other => other,
    }
}

/// A sum taken in 32 bits whose parts are themselves sums taken in 32
/// bits, as code that adds a table's address in several instructions
/// leaves it: one sum of the parts, its constants joined, taken in 32 bits
/// once. Loads inside are treated the same way.
fn flatten(expr: Expr) -> Expr {
    fn terms(expr: Expr, parts: &mut Vec<Expr>, constant: &mut u64) {
        match expr {
            Expr::Bin {
                op: BinOp::Add,
                lhs,
                rhs,
            } => {
                terms(*lhs, parts, constant);
                terms(*rhs, parts, constant);
            }
            Expr::Bin {
                op: BinOp::And,
                lhs,
                rhs,
            } if matches!(rhs.as_ref(), Expr::Const(0xffff_ffff))
                && matches!(
                    lhs.as_ref(),
                    Expr::Bin {
                        op: BinOp::Add | BinOp::Shl,
                        ..
                    }
                ) =>
            {
                terms(*lhs, parts, constant);
            }
            Expr::Const(value) => *constant = constant.wrapping_add(value),
            Expr::Bin {
                op: BinOp::And,
                lhs,
                rhs,
            } if matches!(
                (lhs.as_ref(), rhs.as_ref()),
                (Expr::Const(_), Expr::Const(0xffff_ffff))
            ) =>
            {
                if let Expr::Const(value) = *lhs {
                    *constant = constant.wrapping_add(value & 0xffff_ffff);
                }
            }
            other => parts.push(flatten(other)),
        }
    }
    match expr {
        Expr::Bin {
            op: BinOp::And,
            lhs,
            rhs,
        } if matches!(rhs.as_ref(), Expr::Const(0xffff_ffff))
            && matches!(lhs.as_ref(), Expr::Bin { op: BinOp::Add, .. }) =>
        {
            let (mut parts, mut constant) = (Vec::new(), 0u64);
            terms(*lhs, &mut parts, &mut constant);
            let constant = constant & 0xffff_ffff;
            let Some(sum) = parts.into_iter().reduce(|sum, part| Expr::Bin {
                op: BinOp::Add,
                lhs: Box::new(sum),
                rhs: Box::new(part),
            }) else {
                return Expr::Const(constant);
            };
            let sum = if constant == 0 {
                sum
            } else {
                Expr::Bin {
                    op: BinOp::Add,
                    lhs: Box::new(sum),
                    rhs: Box::new(Expr::Const(constant)),
                }
            };
            Expr::Bin {
                op: BinOp::And,
                lhs: Box::new(sum),
                rhs,
            }
        }
        Expr::Bin { op, lhs, rhs } => Expr::Bin {
            op,
            lhs: Box::new(flatten(*lhs)),
            rhs: Box::new(flatten(*rhs)),
        },
        Expr::Load {
            addr,
            width,
            signed,
        } => Expr::Load {
            addr: Box::new(flatten(*addr)),
            width,
            signed,
        },
        other => other,
    }
}

/// `(x - k) + k` and `(x + k) - k` are `x`.
fn cancel(expr: Expr) -> Expr {
    if let Expr::Bin { op, lhs, rhs } = &expr
        && let Expr::Bin {
            op: inner_op,
            lhs: value,
            rhs: inner_rhs,
        } = lhs.as_ref()
        && inner_rhs == rhs
        && matches!(
            (op, inner_op),
            (BinOp::Add, BinOp::Sub) | (BinOp::Sub, BinOp::Add)
        )
    {
        return value.as_ref().clone();
    }
    expr
}

pub(crate) fn resolve(expr: &Expr, environment: &std::collections::HashMap<u16, Expr>) -> Expr {
    match expr {
        Expr::Reg { index, .. } => match environment.get(index) {
            Some(value) => value.clone(),
            None => expr.clone(),
        },
        Expr::Bin { op, lhs, rhs } => {
            Expr::bin(*op, resolve(lhs, environment), resolve(rhs, environment))
        }
        Expr::Load {
            addr,
            width,
            signed,
        } => Expr::Load {
            addr: Box::new(resolve(addr, environment)),
            width: *width,
            signed: *signed,
        },
        Expr::SignExtend { value, width } => Expr::SignExtend {
            value: Box::new(resolve(value, environment)),
            width: *width,
        },
        Expr::Select {
            cond,
            lhs,
            rhs,
            then,
            els,
        } => Expr::Select {
            cond: *cond,
            lhs: Box::new(resolve(lhs, environment)),
            rhs: Box::new(resolve(rhs, environment)),
            then: Box::new(resolve(then, environment)),
            els: Box::new(resolve(els, environment)),
        },
        Expr::Apply { op, args } => Expr::Apply {
            op: *op,
            args: args.iter().map(|arg| resolve(arg, environment)).collect(),
        },
        Expr::Const(_) => expr.clone(),
    }
}

fn strip_constant_masks(expr: &Expr) -> &Expr {
    match expr {
        Expr::Bin {
            op: BinOp::And,
            lhs,
            rhs,
        } if matches!(rhs.as_ref(), Expr::Const(_)) => strip_constant_masks(lhs),
        _ => expr,
    }
}

pub(crate) fn constant(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::Const(value) => Some(*value),
        _ => None,
    }
}

/// Strips `& 0xffffffff` and `& u64::MAX` masks around the index.
fn unwrap_mask(expr: &Expr) -> &Expr {
    if let Expr::Bin {
        op: BinOp::And,
        lhs,
        rhs,
    } = expr
        && matches!(
            rhs.as_ref(),
            Expr::Const(0xffff_ffff) | Expr::Const(u64::MAX)
        )
    {
        return unwrap_mask(lhs);
    }
    expr
}

/// Matches `base + (table[index] << scale)` with a byte table,
/// `base + sext(table[index])` with a 32-bit signed offset table, or
/// `table[index]` with a table of 8-byte addresses or of 4-byte addresses,
/// whose address may be masked to 32 bits.
/// A table of 32-bit addresses read at a register the block before, which
/// checks the bound, left the index in times four: the index is that
/// register over four.
fn scaled_before(
    expr: &Expr,
    checked_block: Option<&Block>,
) -> Option<(u64, u64, Expr, i64, Entry)> {
    let Expr::Load {
        addr,
        width: 4,
        signed: false,
    } = strip_constant_masks(expr)
    else {
        return None;
    };
    let Expr::Bin {
        op: BinOp::Add,
        lhs,
        rhs,
    } = unwrap_mask(addr)
    else {
        return None;
    };
    let (table, register) = match (lhs.as_ref(), rhs.as_ref()) {
        (Expr::Const(table), Expr::Reg { index, .. })
        | (Expr::Reg { index, .. }, Expr::Const(table)) => (*table, *index),
        _ => return None,
    };
    let scaled = checked_block?
        .stmts
        .iter()
        .rev()
        .find_map(|stmt| match stmt {
            Stmt::Assign { dest, value, .. } if dest.index == register => Some(matches!(
                unwrap_mask(value),
                Expr::Bin { op: BinOp::Shl, rhs, .. } if constant(rhs) == Some(2)
            )),
            _ => None,
        });
    if scaled != Some(true) {
        return None;
    }
    let index = Expr::bin(BinOp::Shr, Expr::reg(register, 32), Expr::Const(2));
    Some((0, table & 0xffff_ffff, index, 0, Entry::Absolute32))
}

fn table_pattern(expr: &Expr) -> Option<(u64, u64, Expr, i64, Entry)> {
    // A 32-bit entry read without a sign is the same under a mask of 32
    // bits.
    let expr = match expr {
        Expr::Bin {
            op: BinOp::And,
            lhs,
            rhs,
        } if constant(rhs) == Some(0xffff_ffff)
            && matches!(
                lhs.as_ref(),
                Expr::Load {
                    width: 4,
                    signed: false,
                    ..
                }
            ) =>
        {
            lhs.as_ref()
        }
        expr => expr,
    };
    if let Expr::Load {
        addr,
        width,
        signed,
    } = expr
        && (*width == 8 || (*width == 4 && !signed))
    {
        let address = match addr.as_ref() {
            Expr::Bin {
                op: BinOp::And,
                lhs,
                rhs,
            } if *width == 4 && constant(rhs) == Some(0xffff_ffff) => lhs.as_ref(),
            _ => addr,
        };
        let (Some(table), Some(index)) = (table_address(address), index_expression(address)) else {
            return None;
        };
        if *width == 4 && !absolute32_address(address) {
            return None;
        }
        let entry = if *width == 4 {
            Entry::Absolute32
        } else {
            Entry::Absolute
        };
        let table = if *width == 4 && address != addr.as_ref() {
            table & 0xffff_ffff
        } else {
            table
        };
        return Some((0, table, index, 0, entry));
    }
    // (base + load4(table + (index << 2))) & 0xffffffff: an unsigned offset
    // added in 32 bits, where it wraps as a signed one does.
    if let Expr::Bin {
        op: BinOp::And,
        lhs: sum,
        rhs: mask,
    } = expr
        && constant(mask) == Some(0xffff_ffff)
        && let Expr::Bin {
            op: BinOp::Add,
            lhs,
            rhs,
        } = sum.as_ref()
        && let Some((base, value)) = match (constant(lhs), constant(rhs)) {
            (Some(base), None) => Some((base, rhs.as_ref())),
            (None, Some(base)) => Some((base, lhs.as_ref())),
            _ => None,
        }
        && let Expr::Load {
            addr,
            width: 4,
            signed: false,
        } = strip_constant_masks(value)
        && let addr = unwrap_mask(addr)
        && let (Some(table), Some(index)) = (table_address(addr), index_expression(addr))
    {
        return Some((base, table, index, 0, Entry::Wrapped32));
    }
    // A sum masked to 32 bits names the same address while it stays below
    // that; a case beyond it is no code and is refused when it is read.
    let Expr::Bin {
        op: BinOp::Add,
        lhs,
        rhs,
    } = unwrap_mask(expr)
    else {
        return Option::None;
    };

    // Variant A: base + (load1(table + index) << scale)
    let (base, value) = match (constant(lhs), constant(rhs)) {
        (Some(base), None) => (base, rhs.as_ref()),
        (None, Some(base)) => (base, lhs.as_ref()),
        _ => return Option::None,
    };
    if let Expr::Bin {
        op: BinOp::Shl,
        lhs,
        rhs,
    } = value
    {
        let peeled = strip_constant_masks(lhs);
        if let (
            Expr::Load {
                addr,
                width,
                signed,
            },
            Some(scale),
        ) = (peeled, constant(rhs))
            && *width == 1
            && !*signed
            && let addr = unwrap_mask(addr)
            && let (Some(table), Some(index)) = (table_address(addr), index_expression(addr))
        {
            return Some((base, table, index, scale as i64, Entry::Byte));
        }
    }

    // Variant B: base + sext(load4(table + (index << 2))), the sign extension
    // either in the load or around it.
    let entry = match strip_constant_masks(value) {
        Expr::SignExtend { value, width: 4 } => strip_constant_masks(value),
        other => other,
    };
    let signed = matches!(
        strip_constant_masks(value),
        Expr::SignExtend { width: 4, .. }
    ) || matches!(entry, Expr::Load { signed: true, .. });
    if let Expr::Load { addr, width: 4, .. } = entry
        && signed
        && let (Some(table), Some(index)) = (table_address(addr), index_expression(addr))
    {
        return Some((base, table, index, 0, Entry::Offset32));
    }

    Option::None
}

/// Whether a 4-byte table load reads `table + index * 4` or a constant
/// address, the forms a table of 4-byte addresses takes.
fn absolute32_address(address: &Expr) -> bool {
    let scaled = match address {
        Expr::Const(_) => return true,
        Expr::Bin {
            op: BinOp::Add,
            lhs,
            rhs,
        } if constant(lhs).is_some() => rhs,
        Expr::Bin {
            op: BinOp::Add,
            lhs,
            rhs,
        } if constant(rhs).is_some() => lhs,
        _ => return false,
    };
    matches!(scaled.as_ref(), Expr::Bin { op: BinOp::Mul, rhs, .. } if constant(rhs) == Some(4))
        || matches!(scaled.as_ref(), Expr::Bin { op: BinOp::Shl, rhs, .. } if constant(rhs) == Some(2))
}

fn table_address(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::Bin {
            op: BinOp::Add,
            lhs,
            rhs,
        } => constant(lhs).or_else(|| constant(rhs)),
        Expr::Const(value) => Some(*value),
        _ => None,
    }
}

fn index_expression(expr: &Expr) -> Option<Expr> {
    match expr {
        Expr::Bin {
            op: BinOp::Add,
            lhs,
            rhs,
        } => {
            if constant(lhs).is_some() {
                Some(unscale((**rhs).clone()))
            } else if constant(rhs).is_some() {
                Some(unscale((**lhs).clone()))
            } else {
                None
            }
        }
        // The index folded into the table's address.
        Expr::Const(_) => Some(Expr::Const(0)),
        _ => None,
    }
}

fn unscale(expr: Expr) -> Expr {
    // A 32-bit index zero-extended and scaled in one step: shifted up to
    // the top of the register and back down short of where it started.
    if let Expr::Bin {
        op: BinOp::Shr,
        lhs,
        rhs,
    } = &expr
        && let Expr::Bin {
            op: BinOp::Shl,
            lhs: index,
            rhs: up,
        } = lhs.as_ref()
        && let (Some(up), Some(down)) = (constant(up), constant(rhs))
        && up < 64
        && (1..=3).contains(&up.wrapping_sub(down))
    {
        return Expr::bin(BinOp::And, (**index).clone(), Expr::Const(u64::MAX >> up));
    }
    match expr {
        Expr::Bin {
            op: BinOp::Mul,
            lhs,
            rhs,
        } if matches!(rhs.as_ref(), Expr::Const(4 | 8)) => *lhs,
        Expr::Bin {
            op: BinOp::Shl,
            lhs,
            rhs,
        } => match rhs.as_ref() {
            Expr::Const(scale) if *scale > 0 => *lhs,
            _ => Expr::Bin {
                op: BinOp::Shl,
                lhs,
                rhs,
            },
        },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flagless_check_bounds_the_table() {
        // v0 = idx < 24 ? 1 : 0; if (v0 == 0) goto default
        let check = |limit: Expr, then: u64| Block {
            start: 0x1000,
            stmts: vec![
                Stmt::Assign {
                    dest: velk_ir::ir::RegRef {
                        index: 0,
                        width: 64,
                    },
                    value: Expr::bin(
                        BinOp::And,
                        Expr::Select {
                            cond: velk_ir::ir::Cond::Cc,
                            lhs: Box::new(Expr::reg(3, 32)),
                            rhs: Box::new(limit),
                            then: Box::new(Expr::Const(then)),
                            els: Box::new(Expr::Const(0)),
                        },
                        Expr::Const(0xffff_ffff),
                    ),
                    at: None,
                },
                Stmt::Brif {
                    cond: velk_ir::ir::Cond::Eq,
                    lhs: Expr::reg(0, 32),
                    rhs: Expr::Const(0),
                    target: 0x2000,
                    at: None,
                },
            ],
        };
        let found = bound(&check(Expr::Const(24), 1)).expect("a bound");
        assert_eq!(
            (found.count, found.default, found.minimum),
            (24, Some(0x2000), 0)
        );
        assert_eq!(found.switch_base, Expr::reg(3, 32));
        // A limit that is no constant, or a value that is not one for
        // "below", bounds nothing.
        assert!(bound(&check(Expr::reg(5, 32), 1)).is_none());
        assert!(bound(&check(Expr::Const(24), 2)).is_none());
    }

    #[test]
    fn a_table_address_plus_an_index_is_held_until_a_register_of_it_is_written() {
        const WORD: u64 = 0xffff_ffff;
        let assign = |register: u16, value: Expr| Stmt::Assign {
            dest: velk_ir::ir::RegRef {
                index: register,
                width: 64,
            },
            value,
            at: None,
        };
        // s5 = table; v0 = s6 << 2; s5 = s5 + v0; v0 = 7; then `after`,
        // and a second block that the first falls into.
        let held = |after: Vec<Stmt>, table: Option<&dyn Fn(u64) -> bool>| {
            let mut stmts = vec![
                assign(21, Expr::Const(0x2000)),
                assign(
                    0,
                    Expr::bin(
                        BinOp::And,
                        Expr::bin(BinOp::Shl, Expr::reg(22, 32), Expr::Const(2)),
                        Expr::Const(WORD),
                    ),
                ),
                assign(
                    21,
                    Expr::bin(
                        BinOp::And,
                        Expr::bin(BinOp::Add, Expr::reg(21, 32), Expr::reg(0, 32)),
                        Expr::Const(WORD),
                    ),
                ),
                assign(0, Expr::Const(7)),
            ];
            stmts.extend(after);
            let blocks = [
                Block {
                    start: 0x1000,
                    stmts,
                },
                Block {
                    start: 0x1010,
                    stmts: vec![Stmt::Ret {
                        value: Expr::reg(0, 32),
                        at: None,
                    }],
                },
            ];
            held_constants(&blocks, &[], table).remove(1)
        };
        let table = |address: u64| address == 0x2000;
        // The sum is held in what v0 was computed from, which v0 no
        // longer is.
        let kept = held(Vec::new(), Some(&table));
        let sum = kept.get(&21).expect("the sum");
        let mut read = std::collections::HashSet::new();
        velk_ir::ir::visit::collect_reads(sum, &mut read);
        assert_eq!(read, std::collections::HashSet::from([22]));
        // A write of the index ends it.
        assert!(!held(vec![assign(22, Expr::Const(1))], Some(&table)).contains_key(&21));
        // An address that is no table's is not held, nor is any sum
        // where sums are not looked for.
        assert!(!held(Vec::new(), Some(&|_| false)).contains_key(&21));
        assert!(!held(Vec::new(), None).contains_key(&21));
    }

    #[test]
    fn absolute32_entries_are_unsigned_and_checked() {
        let start = 0x8000_0000u64;
        let mut bytes = vec![0; 40];
        bytes[16..20].copy_from_slice(&((start + 32) as u32).to_le_bytes());
        let program = velk_program::program::Program::new(Image::from_code(
            velk_base::target::Isa::I386,
            start,
            bytes,
        ));
        let block = |table| Block {
            start,
            stmts: vec![Stmt::BrIndirect {
                target: Expr::Load {
                    addr: Box::new(Expr::Const(table)),
                    width: 4,
                    signed: false,
                },
                at: None,
            }],
        };
        let recovered = recover(&[block(start + 16)], &program, start..start + 40);
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].cases, [(0, start + 32)]);
        assert_eq!(recovered[0].table, (start + 16, 4));
        for table in [start + 20, start + 38, u64::MAX - 1] {
            assert!(recover(&[block(table)], &program, start..start + 40).is_empty());
        }
        assert_eq!(entry_address(u64::MAX - 3, 1, 4), None);
        for stride in [1, 2, 4, 8] {
            let target = Expr::Load {
                addr: Box::new(Expr::bin(
                    BinOp::And,
                    Expr::bin(
                        BinOp::Add,
                        Expr::bin(BinOp::Mul, Expr::reg(0, 32), Expr::Const(stride)),
                        Expr::Const(0xffff_ffff_8000_0010),
                    ),
                    Expr::Const(0xffff_ffff),
                )),
                width: 4,
                signed: false,
            };
            let pattern = table_pattern(&target);
            if stride == 4 {
                let (_, table, index, _, entry) = pattern.unwrap();
                assert_eq!(table, start + 16);
                assert_eq!(index, Expr::reg(0, 32));
                assert!(entry == Entry::Absolute32);
            } else {
                assert!(pattern.is_none());
            }
        }
    }

    #[test]
    fn offsets_added_in_32_bits_reach_cases_on_either_side_of_the_table() {
        // Three 4-byte offsets at start + 8, then the code they reach.
        let start = 0x2_0000u64;
        let table = start + 8;
        let mut bytes = vec![0; 64];
        for (position, case) in [start + 32, start + 40, start].into_iter().enumerate() {
            let offset = (case as u32).wrapping_sub(table as u32);
            bytes[8 + position * 4..12 + position * 4].copy_from_slice(&offset.to_le_bytes());
        }
        // What follows the table reads as an offset far outside the code.
        bytes[20..24].copy_from_slice(&0xe59f_0430u32.to_le_bytes());
        let program = velk_program::program::Program::new(Image::from_code(
            velk_base::target::Isa::Arm32,
            start,
            bytes,
        ));
        let low = |value| Expr::bin(BinOp::And, value, Expr::Const(0xffff_ffff));
        let entry = Expr::Load {
            addr: Box::new(low(Expr::bin(
                BinOp::Add,
                Expr::Const(table),
                Expr::bin(BinOp::Shl, Expr::reg(0, 32), Expr::Const(2)),
            ))),
            width: 4,
            signed: false,
        };
        let block = Block {
            start,
            stmts: vec![Stmt::BrIndirect {
                target: low(Expr::bin(BinOp::Add, Expr::Const(table), low(entry))),
                at: None,
            }],
        };
        let recovered = recover(&[block], &program, start..start + 64);
        assert_eq!(recovered.len(), 1);
        assert_eq!(
            recovered[0].cases,
            [(0, start + 32), (1, start + 40), (2, start)]
        );
    }

    #[test]
    fn an_index_scaled_by_a_shift_up_and_a_shorter_shift_down_counts_entries() {
        // Four 4-byte offsets at start + 64, each to its own case; the
        // index is `(x << 32) >> 30`, four times the low half of x.
        let start = 0x2_0000u64;
        let table = start + 64;
        let cases = [start + 8, start + 16, start + 24, start + 32];
        let mut bytes = vec![0; 96];
        for (position, case) in cases.into_iter().enumerate() {
            let offset = (case as u32).wrapping_sub(table as u32);
            bytes[64 + position * 4..68 + position * 4].copy_from_slice(&offset.to_le_bytes());
        }
        let mut program = velk_program::program::Program::new(Image::from_code(
            velk_base::target::Isa::RiscV64,
            start,
            bytes,
        ));
        program.image.sections[0].read_only = true;
        let scaled = Expr::Bin {
            op: BinOp::Shr,
            lhs: Box::new(Expr::Bin {
                op: BinOp::Shl,
                lhs: Box::new(Expr::reg(0, 64)),
                rhs: Box::new(Expr::Const(32)),
            }),
            rhs: Box::new(Expr::Const(30)),
        };
        let entry = Expr::Load {
            addr: Box::new(Expr::bin(BinOp::Add, scaled, Expr::Const(table))),
            width: 4,
            signed: true,
        };
        let check = Block {
            start,
            stmts: vec![Stmt::Brif {
                cond: velk_ir::ir::Cond::Cc,
                lhs: Expr::Const(3),
                rhs: Expr::reg(0, 64),
                target: start + 40,
                at: None,
            }],
        };
        let dispatch = Block {
            start: start + 4,
            stmts: vec![Stmt::BrIndirect {
                target: Expr::bin(BinOp::Add, entry, Expr::Const(table)),
                at: None,
            }],
        };
        let recovered = recover(&[check, dispatch], &program, start..start + 64);
        assert_eq!(recovered.len(), 1);
        assert_eq!(
            recovered[0].cases,
            [
                (0, start + 8),
                (1, start + 16),
                (2, start + 24),
                (3, start + 32)
            ]
        );
    }

    #[test]
    fn a_byte_table_ends_at_its_first_case_and_at_a_case_inside_itself() {
        let start = 0x2_0000u64;
        let table = start + 4;
        let byte_table = |entries: &[u8]| {
            let mut bytes = vec![0xff; 64];
            bytes[4..4 + entries.len()].copy_from_slice(entries);
            let program = velk_program::program::Program::new(Image::from_code(
                velk_base::target::Isa::Arm32,
                start,
                bytes,
            ));
            let low = |value| Expr::bin(BinOp::And, value, Expr::Const(0xffff_ffff));
            let entry = Expr::Load {
                addr: Box::new(low(Expr::bin(
                    BinOp::Add,
                    Expr::Const(table),
                    low(Expr::reg(0, 32)),
                ))),
                width: 1,
                signed: false,
            };
            let block = Block {
                start,
                stmts: vec![Stmt::BrIndirect {
                    target: low(Expr::bin(
                        BinOp::Add,
                        Expr::Const(table),
                        Expr::bin(BinOp::Shl, entry, Expr::Const(1)),
                    )),
                    at: None,
                }],
            };
            recover(&[block], &program, start..start + 64)
                .into_iter()
                .map(|table| table.cases)
                .collect::<Vec<_>>()
        };
        // Four entries; the first case begins right after them, so the byte
        // there, which would read as a fifth entry, is code.
        assert_eq!(
            byte_table(&[2, 5, 9, 12, 6]),
            [vec![
                (0, table + 4),
                (1, table + 10),
                (2, table + 18),
                (3, table + 24)
            ]]
        );
        // Three entries and a padding byte, whose case would be the table.
        assert_eq!(
            byte_table(&[4, 6, 8, 0, 7]),
            [vec![(0, table + 8), (1, table + 12), (2, table + 16)]]
        );
    }

    #[test]
    fn bounds_checks_with_extreme_constants_do_not_overflow() {
        let check_at = |cond, bits, op, offset: u64, limit: u64| Block {
            start: 0,
            stmts: vec![Stmt::Brif {
                cond,
                lhs: Expr::bin(op, Expr::reg(0, bits), Expr::Const(offset)),
                rhs: Expr::Const(limit),
                target: 8,
                at: None,
            }],
        };
        let check = |op, offset, limit| check_at(velk_ir::ir::Cond::Hi, 64, op, offset, limit);
        let counted = |block| {
            let bound = bound(&block).unwrap();
            (bound.count, bound.minimum)
        };
        assert_eq!(counted(check(BinOp::Add, 1 << 63, 3)), (4, i64::MIN));
        assert_eq!(counted(check(BinOp::Sub, 5, i64::MAX as u64)), (0, 5));
        assert_eq!(counted(check(BinOp::Sub, 5, u64::MAX)).0, 0);
        assert_eq!(case_value(i64::MAX, 2), i64::MIN + 1);
        // `x >= 6` takes the default, so six cases pass; `x > 6` passes seven.
        assert_eq!(
            counted(check_at(velk_ir::ir::Cond::Cs, 64, BinOp::Sub, 5, 6)),
            (6, 5)
        );
        assert_eq!(
            counted(check_at(velk_ir::ir::Cond::Hi, 64, BinOp::Sub, 5, 6)),
            (7, 5)
        );
        // A 32-bit check counts at its own width.
        assert_eq!(
            counted(check_at(
                velk_ir::ir::Cond::Hi,
                32,
                BinOp::Sub,
                5,
                0x1_0000_0003
            ))
            .0,
            4
        );
        assert_eq!(byte_offset(1, 64), None);
        assert_eq!(byte_offset(1, -1), None);
        assert_eq!(byte_offset(3, 2), Some(12));
        assert_eq!(entry_address(u64::MAX - 7, 1, 8), None);
    }

    #[test]
    fn direct_control_flow_does_not_scan_table_addresses() {
        for isa in [
            velk_base::target::Isa::X86_64,
            velk_base::target::Isa::AArch64,
            velk_base::target::Isa::I386,
            velk_base::target::Isa::Arm32,
        ] {
            let program = velk_program::program::Program::new(Image::from_code(isa, 0, Vec::new()));
            let blocks = vec![
                Block {
                    start: 0,
                    stmts: vec![Stmt::Brif {
                        cond: velk_ir::ir::Cond::Eq,
                        lhs: Expr::reg(0, 32),
                        rhs: Expr::Const(0),
                        target: 8,
                        at: None,
                    }],
                },
                Block {
                    start: 4,
                    stmts: vec![Stmt::Ret {
                        value: Expr::Const(1),
                        at: None,
                    }],
                },
                Block {
                    start: 8,
                    stmts: vec![Stmt::Ret {
                        value: Expr::Const(2),
                        at: None,
                    }],
                },
            ];
            assert!(recover(&blocks, &program, 0..12).is_empty());
            assert!(program.addressed.get().is_none());
        }
    }

    #[test]
    fn table_data_keeps_normal_exceptional_and_unknown_entries() {
        let table = Recovered {
            block_start: 0,
            index: Expr::Const(0),
            cases: vec![(0, 20)],
            default: None,
            table: (10, 4),
        };
        let ret = || Stmt::Ret {
            value: Expr::Const(0),
            at: None,
        };
        let blocks = |entry| {
            vec![
                Block {
                    start: 0,
                    stmts: vec![entry],
                },
                Block {
                    start: 10,
                    stmts: vec![ret()],
                },
                Block {
                    start: 20,
                    stmts: vec![ret()],
                },
            ]
        };
        let mut dead = blocks(Stmt::Br {
            target: Some(20),
            at: None,
        });
        drop_data(&mut dead, std::slice::from_ref(&table), &[]);
        assert_eq!(
            dead.iter().map(|block| block.start).collect::<Vec<_>>(),
            [0, 20]
        );
        for entry in [
            Stmt::Br {
                target: Some(10),
                at: None,
            },
            Stmt::BrIndirect {
                target: Expr::reg(0, 64),
                at: None,
            },
        ] {
            let mut live = blocks(entry);
            drop_data(&mut live, std::slice::from_ref(&table), &[]);
            assert_eq!(live.len(), 3);
        }
        let mut exceptional = blocks(ret());
        exceptional[0].stmts.insert(
            0,
            Stmt::Unsupported {
                at: None,
                text: "unknown call".into(),
                writes: Some(Vec::new()),
            },
        );
        drop_data(&mut exceptional, &[table], &[(10, vec![(0, 1)])]);
        assert_eq!(exceptional.len(), 3);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// `lea` and `adrp`/`add` give the address the instruction definitions
    /// name, written here from the bit fields, at every site address.
    #[kani::proof]
    fn referenced_addresses_follow_the_encodings() {
        let bytes: [u8; 7] = kani::any();
        let site: u64 = kani::any();
        let lea =
            bytes[0] & 0xf8 == 0x48 && bytes[1] == 0x8d && bytes[2] >> 6 == 0 && bytes[2] & 7 == 5;
        let displacement = i128::from(i32::from_le_bytes([bytes[3], bytes[4], bytes[5], bytes[6]]));
        let expected = (i128::from(site) + 7 + displacement).rem_euclid(1 << 64) as u64;
        assert_eq!(rip_relative_lea(&bytes, site), lea.then_some(expected));

        let adrp: u32 = kani::any();
        let add: u32 = kani::any();
        // ADRP: op=1 and bits 28..24 = 10000. ADD (immediate): sf=1, op=0, S=0,
        // bits 28..23 = 100010, sh=0, Rn the ADRP's Rd.
        let pair = adrp >> 31 == 1
            && (adrp >> 24) & 0x1f == 0x10
            && add >> 22 == 0x244
            && adrp & 0x1f != 31
            && (add >> 5) & 0x1f == adrp & 0x1f;
        let immediate = ((adrp >> 29) & 0x3) | ((adrp >> 3) & 0x1f_fffc);
        let pages = if immediate & (1 << 20) != 0 {
            i128::from(immediate) - (1 << 21)
        } else {
            i128::from(immediate)
        };
        let target = i128::from(site & !0xfff) + pages * 4096 + i128::from((add >> 10) & 0xfff);
        let target = target.rem_euclid(1 << 64) as u64;
        assert_eq!(adrp_add(adrp, add, site), pair.then_some(target));
        kani::cover!(pair && pages < 0, "a page below the site");
    }

    /// At every width, for every constant a check may add or take off and
    /// both unsigned checks, the values that pass are exactly the case
    /// positions `0..count`, and each gets back its own switch value modulo
    /// the check's width (exactly, at 64 bits).
    #[kani::proof]
    fn case_values_name_the_checked_value() {
        let bits: u32 = kani::any();
        kani::assume((1..=64).contains(&bits));
        let limit: u64 = kani::any();
        let offset: u64 = kani::any();
        let value: u64 = kani::any();
        kani::assume(value & mask(bits) == value);
        let subtract: bool = kani::any();
        let inclusive: bool = kani::any();
        let cond = if inclusive {
            velk_ir::ir::Cond::Hi
        } else {
            velk_ir::ir::Cond::Cs
        };
        let (adjustment, checked) = if subtract {
            (Adjustment::Sub(offset), value.wrapping_sub(offset))
        } else {
            (Adjustment::Add(offset), value.wrapping_add(offset))
        };
        let checked = checked & mask(bits);
        let minimum = lowest_case(adjustment);
        let Some(count) = case_count(inclusive, limit & mask(bits)) else {
            assert!(
                limit & mask(bits) > i64::MAX as u64
                    || (inclusive && limit & mask(bits) == i64::MAX as u64)
            );
            return;
        };
        let passes = !velk_ir::ir::semantics::holds(cond, checked, limit, bits);
        assert_eq!(passes, (checked as i64) < count && checked < 1 << 63);
        if passes {
            let case = case_value(minimum, checked as i64) as u64;
            assert_eq!(case & mask(bits), value);
            if bits == 64 {
                assert_eq!(case, value);
            }
            kani::cover!(
                bits == 32 && offset > 0xffff_0000,
                "a 32-bit negative constant"
            );
            kani::cover!(!inclusive && count > 0, "an exclusive check");
        }
        let position: u64 = kani::any();
        if (position as i64) < count && position < 1 << 63 {
            assert!(!velk_ir::ir::semantics::holds(cond, position, limit, bits));
        }
    }

    /// A table of 4-byte addresses read through a 32-bit address `(c + 4p)
    /// mod 2^32`: the entry is read exactly where that address puts it when
    /// all four bytes fit below 2^32, and not read otherwise.
    #[kani::proof]
    fn absolute32_entries_follow_32_bit_addresses() {
        let constant: u64 = kani::any();
        let position: u64 = kani::any();
        kani::assume(position < 4096);
        let address = (u128::from(constant & 0xffff_ffff) + u128::from(position) * 4) as u64;
        let wrapped = constant.wrapping_add(position * 4) & 0xffff_ffff;
        match entry_address32(constant & 0xffff_ffff, position) {
            Some(at) => {
                assert_eq!(at, wrapped);
                assert!(at + 3 <= u64::from(u32::MAX));
            }
            None => assert!(address + 3 > u64::from(u32::MAX)),
        }
        kani::cover!(
            constant > u64::from(u32::MAX)
                && entry_address32(constant & 0xffff_ffff, position).is_some(),
            "a sign-extended table address"
        );
    }

    #[kani::proof]
    fn table_entries_stay_in_the_address_space() {
        let table: u64 = kani::any();
        let position: u64 = kani::any();
        let entry_bytes: u64 = kani::any();
        let exact = u128::from(table) + u128::from(position) * u128::from(entry_bytes);
        match entry_address(table, position, entry_bytes) {
            Some(at) => assert_eq!(u128::from(at), exact),
            None => {
                assert!(exact > u128::from(u64::MAX));
            }
        }
        let byte: u8 = kani::any();
        let scale: i64 = kani::any();
        match byte_offset(byte, scale) {
            Some(offset) => {
                assert!((0..64).contains(&scale));
                assert_eq!(offset as u64, (u64::from(byte)).wrapping_shl(scale as u32));
                kani::cover!(scale > 56 && byte > 1, "high bits leave the value");
            }
            None => {
                assert!(!(0..64).contains(&scale));
            }
        }
    }
}
