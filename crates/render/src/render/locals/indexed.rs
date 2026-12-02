use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use super::FrameAccess;
use velk_analysis::passes::frame_slots::frame_slot;
use velk_ir::ir::{BinOp, Expr, FunctionIr, Stmt};

/// An offset from an escaped frame pointer can cross any inferred slot boundary.
pub(super) fn offsets_frame_pointer(ir: &FunctionIr, sp: u16, frames: &[Option<i64>]) -> bool {
    fn based(expr: &Expr, pointers: &HashSet<u16>) -> bool {
        match expr {
            Expr::Reg { index, .. } => pointers.contains(index),
            Expr::Bin {
                op: BinOp::Add | BinOp::Sub,
                lhs,
                rhs,
            } => based(lhs, pointers) || based(rhs, pointers),
            Expr::Bin {
                op: BinOp::And,
                lhs,
                rhs,
            } if matches!(rhs.as_ref(), Expr::Const(0xffff_ffff)) => based(lhs, pointers),
            _ => false,
        }
    }
    if ir.blocks.is_empty() {
        return false;
    }
    let mut entries = vec![None; ir.blocks.len()];
    entries[0] = Some(HashSet::new());
    let mut pending_blocks = VecDeque::from([0]);
    while let Some(position) = pending_blocks.pop_front() {
        let Some(mut pointers) = entries[position].clone() else {
            continue;
        };
        let mut exceptional = pointers.clone();
        let mut frame = frames.get(position).copied().flatten();
        for stmt in &ir.blocks[position].stmts {
            let mut pending = stmt.operands();
            while let Some(value) = pending.pop() {
                if matches!(
                    value,
                    Expr::Bin {
                        op: BinOp::Add | BinOp::Sub,
                        ..
                    }
                ) && based(value, &pointers)
                {
                    return true;
                }
                pending.extend(velk_ir::ir::visit::children(value));
            }
            let assigned = match stmt {
                Stmt::Assign { dest, value, .. } if dest.index != sp => {
                    based(value, &pointers)
                        || frame.is_some_and(|frame| {
                            frame_slot(value, frame, sp).is_some_and(|at| at < 0)
                        })
                }
                _ => false,
            };
            if matches!(stmt, Stmt::Call { .. } | Stmt::Unsupported { .. }) {
                exceptional.extend(&pointers);
            }
            for register in velk_ir::ir::visit::statement_registers(stmt).0 {
                pointers.remove(&register);
            }
            if assigned && let Stmt::Assign { dest, .. } = stmt {
                pointers.insert(dest.index);
            }
            frame = super::frame_after(stmt, frame, sp);
        }
        let edges = velk_ir::ir::cfg::block_successors_with_exceptions(
            &ir.blocks,
            position,
            &ir.landing_pads,
        );
        if (edges.unknown_normal && !pointers.is_empty())
            || (edges.unknown_exceptional && !exceptional.is_empty())
        {
            return true;
        }
        for (successors, state) in [(edges.normal, &pointers), (edges.exceptional, &exceptional)] {
            for next in successors {
                let changed = match &mut entries[next] {
                    None => {
                        entries[next] = Some(state.clone());
                        true
                    }
                    Some(entry) => {
                        let before = entry.len();
                        entry.extend(state);
                        entry.len() != before
                    }
                };
                if changed && !pending_blocks.contains(&next) {
                    pending_blocks.push_back(next);
                }
            }
        }
    }
    false
}

/// A pointer advanced in a loop can also address slots below its initial
/// value. Those slots must share its C object even at different access widths.
pub(super) fn extend(
    ir: &FunctionIr,
    sp: u16,
    frames: &[Option<i64>],
    accesses: &mut Vec<FrameAccess>,
) {
    let mut starts = BTreeMap::new();
    let mut advanced = HashSet::new();
    let mut invalid = HashSet::new();
    for (block, frame) in ir.blocks.iter().zip(frames) {
        let mut frame = *frame;
        for stmt in &block.stmts {
            let before = frame;
            frame = super::frame_after(stmt, frame, sp);
            let Stmt::Assign { dest, value, .. } = stmt else {
                invalid.extend(velk_ir::ir::visit::statement_registers(stmt).0);
                continue;
            };
            if dest.width != 64 || dest.index == sp {
                invalid.insert(dest.index);
                continue;
            }
            if let Some(slot) = before.and_then(|frame| frame_slot(value, frame, sp))
                && slot < 0
            {
                if starts
                    .insert(dest.index, slot)
                    .is_some_and(|old| old != slot)
                {
                    invalid.insert(dest.index);
                }
            } else if let Expr::Bin {
                op: BinOp::Add,
                lhs,
                rhs,
            } = value
                && matches!(lhs.as_ref(), Expr::Reg { index, width: 64 } if *index == dest.index)
                && matches!(rhs.as_ref(), Expr::Const(_))
            {
                advanced.insert(dest.index);
            } else {
                invalid.insert(dest.index);
            }
        }
    }
    starts.retain(|index, _| advanced.contains(index) && !invalid.contains(index));
    for (index, start) in starts {
        let mut lowest = start;
        let mut inspect = |addr: &Expr| {
            if let Some(delta) = frame_slot(addr, 0, index)
                && let Some(slot) = start.checked_add(delta)
            {
                lowest = lowest.min(slot);
            }
        };
        for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
            if let Stmt::Store { addr, .. } = stmt {
                inspect(addr);
            }
            for operand in stmt.operands() {
                let mut pending = vec![operand];
                while let Some(expr) = pending.pop() {
                    if let Expr::Load { addr, .. } = expr {
                        inspect(addr);
                    }
                    pending.extend(velk_ir::ir::visit::children(expr));
                }
            }
        }
        if lowest < start {
            for slot in [lowest, start] {
                accesses.push((
                    Some(slot),
                    Expr::bin(BinOp::Add, Expr::reg(sp, 64), Expr::Const(slot as u64)),
                    0,
                    Some(false),
                ));
            }
        }
    }
}

pub(super) fn extents(ir: &FunctionIr, sp: u16) -> HashMap<i64, i64> {
    let mut extents = HashMap::new();
    let mut indexed = false;
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        if let Stmt::Store { addr, .. } = stmt {
            indexed |= super::offset_local(addr, sp).is_some();
        }
        let mut pending = stmt.operands();
        while let Some(value) = pending.pop() {
            if let Expr::Load { addr, .. } = value {
                indexed |= super::offset_local(addr, sp).is_some();
            }
            pending.extend(velk_ir::ir::visit::children(value));
        }
    }
    if !indexed
        || ir.blocks.iter().flat_map(|block| &block.stmts).any(|stmt| {
            velk_ir::ir::visit::statement_registers(stmt)
                .0
                .contains(&sp)
        })
    {
        return extents;
    }
    let Some(ssa) = velk_analysis::ssa::build(ir) else {
        return extents;
    };
    let Some(&renamed_sp) = ssa.entry.get(&sp) else {
        return extents;
    };
    let Some(ranges) = velk_analysis::ssa::ranges::Ranges::solve(&ssa) else {
        return extents;
    };
    let frames = velk_analysis::passes::frame_slots::block_entry_frame_offsets(ir, sp);
    let block_pairs = ir.blocks.iter().zip(&ssa.ir.blocks).enumerate();
    for (index, (block, renamed)) in block_pairs {
        let Some(mut frame) = frames[index] else {
            continue;
        };
        for (stmt, renamed) in block.stmts.iter().zip(&renamed.stmts) {
            let inspect =
                |addr: &Expr, renamed: &Expr, width: u8, extents: &mut HashMap<i64, i64>| {
                    let Some((base, _)) = super::offset_local(addr, sp) else {
                        return;
                    };
                    let Some(slot) = frame_slot(&base, frame, sp).filter(|slot| *slot < 0) else {
                        return;
                    };
                    let Some((_, terms)) = super::offset_local(renamed, renamed_sp) else {
                        return;
                    };
                    let mut high = 0u64;
                    for term in terms {
                        let Some(fact) = ranges.eval(&term, index, 32) else {
                            return;
                        };
                        let Some(sum) = high.checked_add(fact.hi) else {
                            return;
                        };
                        high = sum;
                    }
                    let Some(end) = i64::try_from(high)
                        .ok()
                        .and_then(|high| slot.checked_add(high))
                        .and_then(|end| end.checked_add(i64::from(width)))
                    else {
                        return;
                    };
                    if end <= 0 && end > slot {
                        extents
                            .entry(slot)
                            .and_modify(|known| *known = (*known).max(end))
                            .or_insert(end);
                    }
                };
            if let (Stmt::Store { addr, width, .. }, Stmt::Store { addr: renamed, .. }) =
                (stmt, renamed)
            {
                inspect(addr, renamed, *width, &mut extents);
            }
            let mut pending: Vec<_> = stmt
                .operands()
                .into_iter()
                .zip(renamed.operands())
                .collect();
            while let Some((value, renamed)) = pending.pop() {
                if let (Expr::Load { addr, width, .. }, Expr::Load { addr: renamed, .. }) =
                    (value, renamed)
                {
                    inspect(addr, renamed, *width, &mut extents);
                }
                pending.extend(
                    velk_ir::ir::visit::children(value)
                        .into_iter()
                        .zip(velk_ir::ir::visit::children(renamed)),
                );
            }
            frame = match super::frame_after(stmt, Some(frame), sp) {
                Some(frame) => frame,
                None => break,
            };
        }
    }
    extents
}
