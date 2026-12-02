use velk_ir::ir::visit::statement_registers;
use velk_ir::ir::{Expr, FunctionIr, Stmt};

fn same_assignment(left: &Stmt, right: &Stmt) -> bool {
    match (left, right) {
        (
            Stmt::Assign {
                dest: a, value: x, ..
            },
            Stmt::Assign {
                dest: b, value: y, ..
            },
        ) => a == b && x == y,
        _ => false,
    }
}

// Keep memory reads and potentially trapping operations in place.
fn safe_to_move_expression(expr: &Expr) -> bool {
    match expr {
        Expr::Const(_) | Expr::Reg { .. } => true,
        Expr::SignExtend { value, .. } => safe_to_move_expression(value),
        Expr::Bin {
            op:
                velk_ir::ir::BinOp::Add
                | velk_ir::ir::BinOp::Sub
                | velk_ir::ir::BinOp::And
                | velk_ir::ir::BinOp::Or
                | velk_ir::ir::BinOp::Xor,
            lhs,
            rhs,
        } => safe_to_move_expression(lhs) && safe_to_move_expression(rhs),
        _ => false,
    }
}

fn movable(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Assign { value, .. } => safe_to_move_expression(value),
        _ => false,
    }
}

fn independent(left: &Stmt, right: &Stmt) -> bool {
    if !matches!(right, Stmt::Assign { value, .. } if safe_to_move_expression(value)) {
        return false;
    }
    let (left_writes, left_reads) = statement_registers(left);
    let (right_writes, right_reads) = statement_registers(right);
    left_writes.is_disjoint(&right_writes)
        && left_writes.is_disjoint(&right_reads)
        && right_writes.is_disjoint(&left_reads)
}

fn body_end(stmts: &[Stmt]) -> usize {
    if matches!(
        stmts.last(),
        Some(Stmt::Br {
            target: Some(_),
            ..
        })
    ) {
        stmts.len() - 1
    } else {
        stmts.len()
    }
}

/// Move identical setup to joins, and identical branch prefixes before the test.
/// Only independent register assignments may be crossed; memory order is unchanged.
pub(super) fn share_assignments(ir: &FunctionIr) -> Option<FunctionIr> {
    if !ir.landing_pads.is_empty()
        || ir.blocks.iter().flat_map(|block| &block.stmts).any(|stmt| {
            matches!(
                stmt,
                Stmt::BrIndirect { .. } | Stmt::Br { target: None, .. }
            )
        })
    {
        return None;
    }
    let mut out = ir.clone();
    let mut changed = false;
    let edges: Vec<Vec<usize>> = (0..ir.blocks.len())
        .map(|index| {
            let mut edges = velk_ir::ir::cfg::successors(ir, index);
            edges.sort_unstable();
            edges.dedup();
            edges
        })
        .collect();
    let mut incoming = vec![Vec::new(); ir.blocks.len()];
    for (from, successors) in edges.iter().enumerate() {
        for to in successors {
            incoming[*to].push(from);
        }
    }
    let later_incoming = incoming.iter().enumerate().skip(1);
    for (join, predecessors) in later_incoming {
        if predecessors.len() < 2
            || predecessors.contains(&join)
            || !predecessors.iter().all(|from| edges[*from] == [join])
        {
            continue;
        }
        let mut moved = Vec::new();
        loop {
            let first = &out.blocks[predecessors[0]].stmts;
            let end = body_end(first);
            let candidate = (0..end).rev().find_map(|at| {
                let stmt = &first[at];
                if !movable(stmt)
                    || !first[at + 1..end]
                        .iter()
                        .all(|other| independent(stmt, other))
                {
                    return None;
                }
                let mut positions = vec![at];
                for from in &predecessors[1..] {
                    let body = &out.blocks[*from].stmts;
                    let end = body_end(body);
                    let Some(position) = (0..end).rev().find(|position| {
                        same_assignment(&body[*position], stmt)
                            && body[*position + 1..end]
                                .iter()
                                .all(|other| independent(stmt, other))
                    }) else {
                        return None;
                    };
                    positions.push(position);
                }
                Some((stmt.clone(), positions))
            });
            let Some((mut stmt, positions)) = candidate else {
                break;
            };
            for (from, position) in predecessors.iter().zip(positions) {
                let other = out.blocks[*from].stmts.remove(position);
                if stmt.origin() != other.origin() {
                    stmt.set_origin(None);
                }
            }
            moved.push(stmt);
            changed = true;
        }
        moved.reverse();
        out.blocks[join].stmts.splice(0..0, moved);
    }
    for (from, successors) in edges.iter().enumerate() {
        if successors.len() < 2
            || successors.contains(&from)
            || !successors
                .iter()
                .all(|to| *to != 0 && incoming[*to] == [from])
        {
            continue;
        }
        while let Some(mut stmt) = out.blocks[successors[0]].stmts.first().cloned() {
            if !movable(&stmt)
                || !successors.iter().all(|to| {
                    out.blocks[*to]
                        .stmts
                        .first()
                        .is_some_and(|other| same_assignment(other, &stmt))
                })
            {
                break;
            }
            let Some(test) = out.blocks[from].stmts.last() else {
                break;
            };
            let resolved = |target: &u64| ir.blocks.iter().any(|block| block.start == *target);
            let complete = match test {
                Stmt::Brif {
                    target, lhs, rhs, ..
                } => {
                    resolved(target)
                        && from + 1 < ir.blocks.len()
                        && safe_to_move_expression(lhs)
                        && safe_to_move_expression(rhs)
                }
                Stmt::Switch {
                    index,
                    cases,
                    default: Some(default),
                    ..
                } => {
                    safe_to_move_expression(index)
                        && resolved(default)
                        && cases.iter().all(|(_, target)| resolved(target))
                }
                _ => false,
            };
            if !complete {
                break;
            }
            let (writes, _) = statement_registers(&stmt);
            let (_, reads) = statement_registers(test);
            if !writes.is_disjoint(&reads) {
                break;
            }
            for to in successors {
                let other = out.blocks[*to].stmts.remove(0);
                if stmt.origin() != other.origin() {
                    stmt.set_origin(None);
                }
            }
            let end = out.blocks[from].stmts.len() - 1;
            out.blocks[from].stmts.insert(end, stmt);
            changed = true;
        }
    }
    changed.then_some(out)
}

#[cfg(test)]
mod tests;
