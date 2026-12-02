//! Constants in registers, followed over the statements of a block and
//! across the blocks of a function.

use std::collections::{HashMap, HashSet};

use velk_ir::ir::{Block, Expr, Stmt};

/// The value each register is known to hold.
pub(super) type Known = HashMap<u16, u64>;

/// The constant `expr` computes, where its registers are known.
pub(super) fn value(known: &Known, expr: &Expr) -> Option<u64> {
    match expr {
        Expr::Const(value) => Some(*value),
        Expr::Reg { index, width } => known.get(index).map(|value| {
            if *width < 64 {
                value & velk_ir::ir::semantics::mask(u32::from(*width))
            } else {
                *value
            }
        }),
        Expr::Bin { op, lhs, rhs } => match (value(known, lhs), value(known, rhs)) {
            (Some(lhs), Some(rhs)) => velk_ir::ir::semantics::scalar(*op, lhs, rhs, 64),
            _ => None,
        },
        _ => None,
    }
}

/// Follows `stmt`: an assignment of a constant makes its register known,
/// any other write makes it unknown, and a call leaves nothing known.
pub(super) fn apply(known: &mut Known, stmt: &Stmt) {
    match stmt {
        Stmt::Assign {
            dest,
            value: assigned,
            ..
        } => {
            match value(known, assigned).filter(|_| dest.width == 64) {
                Some(value) => known.insert(dest.index, value),
                None => known.remove(&dest.index),
            };
        }
        Stmt::Call { .. } => known.clear(),
        stmt => {
            for register in velk_ir::ir::visit::statement_registers(stmt).0 {
                known.remove(&register);
            }
        }
    }
}

/// What is known where each block begins: what every block before it
/// leaves known alike. A block that code reaches in ways the branches do
/// not show, as a jump table's case, begins with nothing known. Blocks
/// that begin with nothing known are left out.
pub(super) fn entries(blocks: &[Block], extra_targets: &HashSet<u64>) -> HashMap<u64, Known> {
    let predecessors = super::flag_predecessors(blocks);
    // None until a way into the block has been followed.
    let mut begins: Vec<Option<Known>> = vec![None; blocks.len()];
    let mut ends: Vec<Option<Known>> = vec![None; blocks.len()];
    let mut changed = true;
    while changed {
        changed = false;
        for (index, block) in blocks.iter().enumerate() {
            let begin = if index == 0 || extra_targets.contains(&block.start) {
                Some(Known::new())
            } else {
                let mut reached = predecessors[index]
                    .iter()
                    .filter_map(|before| ends[*before].as_ref());
                reached.next().map(|first| {
                    let mut common = first.clone();
                    for other in reached {
                        common.retain(|register, value| other.get(register) == Some(value));
                    }
                    common
                })
            };
            let Some(begin) = begin else {
                continue;
            };
            if begins[index].as_ref() == Some(&begin) {
                continue;
            }
            let mut end = begin.clone();
            for stmt in &block.stmts {
                apply(&mut end, stmt);
            }
            begins[index] = Some(begin);
            ends[index] = Some(end);
            changed = true;
        }
    }
    blocks
        .iter()
        .zip(begins)
        .filter_map(|(block, begin)| {
            begin
                .filter(|known| !known.is_empty())
                .map(|known| (block.start, known))
        })
        .collect()
}
