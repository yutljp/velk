//! Constants in registers, followed over the statements of a block and
//! across the blocks of a function.

use std::collections::{HashMap, HashSet};

use velk_ir::ir::{Block, Expr, Stmt};
use velk_loader::loader::Image;

/// The value each register is known to hold.
pub(super) type Known = HashMap<u16, u64>;

/// How constants are followed for an instruction set.
#[derive(Clone, Default)]
pub(super) struct Rules {
    /// What the registers hold where the function begins.
    pub at_entry: Known,
    /// Registers that hold one value through a function once its entry code
    /// has set it: a read of one is written as the value, and its reload
    /// from the frame is left out.
    pub fixed: &'static [u16],
    /// The registers that address the frame.
    pub frame: &'static [u16],
    /// Registers a function saves in its frame and reads back: one read
    /// back from the frame is taken to hold what it held before, as a
    /// `fixed` one is.
    pub saved: &'static [u16],
    /// Whether what is known is written into the statements: a known value
    /// assigned as the constant, a load of a word the image fixes as the
    /// word.
    pub folds: bool,
    /// Whether the convention makes its calls through a register, so that
    /// one resolved to its function is no more notable than a direct call.
    pub calls_through_registers: bool,
}

/// `expr` without the mask that keeps a 32-bit register's value to its
/// width.
pub(super) fn word(expr: &Expr) -> &Expr {
    match expr {
        Expr::Bin {
            op: velk_ir::ir::BinOp::And,
            lhs,
            rhs,
        } if matches!(rhs.as_ref(), Expr::Const(0xffff_ffff)) => lhs,
        expr => expr,
    }
}

/// Whether `expr` reads the frame: a load through one of `frame`, or
/// through one of them and an offset.
pub(super) fn frame_load(frame: &[u16], expr: &Expr) -> bool {
    let expr = word(expr);
    let based = |expr: &Expr| matches!(expr, Expr::Reg { index, .. } if frame.contains(index));
    matches!(expr, Expr::Load { addr, .. }
        if based(addr) || matches!(addr.as_ref(), Expr::Bin { lhs, .. } if based(lhs)))
}

/// The constant `expr` computes, where its registers are known. Under
/// rules that fold, a word the image fixes is known too.
pub(super) fn value(known: &Known, expr: &Expr, image: &Image, rules: &Rules) -> Option<u64> {
    match expr {
        Expr::Const(value) => Some(*value),
        Expr::Reg { index, width } => known.get(index).map(|value| {
            if *width < 64 {
                value & velk_ir::ir::semantics::mask(u32::from(*width))
            } else {
                *value
            }
        }),
        Expr::Bin { op, lhs, rhs } => match (
            value(known, lhs, image, rules),
            value(known, rhs, image, rules),
        ) {
            (Some(lhs), Some(rhs)) => velk_ir::ir::semantics::scalar(*op, lhs, rhs, 64),
            _ => None,
        },
        Expr::Load { addr, width: 4, .. } if rules.folds => {
            value(known, addr, image, rules).and_then(|address| image.fixed_table_entry(address))
        }
        _ => None,
    }
}

/// Follows `stmt`: an assignment of a constant makes its register known,
/// any other write makes it unknown, and a call leaves known what its
/// convention, or its callee's summary, says it does not change.
pub(super) fn apply(known: &mut Known, stmt: &Stmt, image: &Image, rules: &Rules) {
    match stmt {
        Stmt::Assign { dest, value, .. }
            if (rules.saved.contains(&dest.index) || rules.fixed.contains(&dest.index))
                && frame_load(rules.frame, value) => {}
        Stmt::Assign {
            dest,
            value: assigned,
            ..
        } => {
            match value(known, assigned, image, rules).filter(|_| dest.width == 64) {
                Some(value) => known.insert(dest.index, value),
                None => known.remove(&dest.index),
            };
        }
        Stmt::Call {
            convention,
            clobbers,
            outputs,
            ..
        } => {
            for register in convention.clobbered_by(*clobbers) {
                if !rules.fixed.contains(&register) {
                    known.remove(&register);
                }
            }
            for output in outputs {
                known.remove(&output.dest.index);
            }
        }
        stmt => {
            for register in velk_ir::ir::visit::statement_registers(stmt).0 {
                known.remove(&register);
            }
        }
    }
}

/// What is known where each block begins and ends, with `kept` in every
/// block that lacks it. None for a block no branch was followed into.
type Reached = Vec<Option<Known>>;

fn solve(
    image: &Image,
    blocks: &[Block],
    extra_targets: &HashSet<u64>,
    rules: &Rules,
    kept: &Known,
) -> (Reached, Reached) {
    let predecessors = super::flag_predecessors(blocks);
    let mut begins: Reached = vec![None; blocks.len()];
    let mut ends: Reached = vec![None; blocks.len()];
    let mut changed = true;
    while changed {
        changed = false;
        for (index, block) in blocks.iter().enumerate() {
            let begin = if index == 0 {
                Some(rules.at_entry.clone())
            } else if extra_targets.contains(&block.start) {
                Some(kept.clone())
            } else {
                let mut reached = predecessors[index]
                    .iter()
                    .filter_map(|before| ends[*before].as_ref());
                reached.next().map(|first| {
                    let mut common = first.clone();
                    for other in reached {
                        common.retain(|register, value| other.get(register) == Some(value));
                    }
                    for (register, value) in kept {
                        common.entry(*register).or_insert(*value);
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
                apply(&mut end, stmt, image, rules);
            }
            begins[index] = Some(begin);
            ends[index] = Some(end);
            changed = true;
        }
    }
    (begins, ends)
}

/// What is known where each block begins: what every block before it
/// leaves known alike. A register that keeps one value through the
/// function, where the blocks that set it agree on the value, has it in
/// every block, however the block is reached: also in a jump table's case
/// and in a block no branch leads to. Blocks that begin with nothing known
/// are left out.
pub(super) fn entries(
    image: &Image,
    blocks: &[Block],
    extra_targets: &HashSet<u64>,
    rules: &Rules,
) -> HashMap<u64, Known> {
    let (begins, ends) = solve(image, blocks, extra_targets, rules, &Known::new());
    let mut kept = Known::new();
    for register in rules.fixed {
        let mut values = ends
            .iter()
            .flatten()
            .filter_map(|known| known.get(register));
        if let Some(first) = values.next()
            && values.all(|value| value == first)
        {
            kept.insert(*register, *first);
        }
    }
    let begins = if kept.is_empty() {
        begins
    } else {
        solve(image, blocks, extra_targets, rules, &kept).0
    };
    blocks
        .iter()
        .zip(begins)
        .filter_map(|(block, begin)| {
            Some(begin.unwrap_or_else(|| kept.clone()))
                .filter(|known| !known.is_empty())
                .map(|known| (block.start, known))
        })
        .collect()
}
