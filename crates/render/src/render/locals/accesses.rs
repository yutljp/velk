//! The frame accesses the body of a function makes.

use super::{
    BUFFER_REACH, BinOp, Expr, FunctionIr, HashMap, Local, Stack, Step, Stmt, frame_slot, indexed,
    region_field, stack_offset,
};

pub(super) fn frame_after(stmt: &Stmt, frame: Option<i64>, sp: u16) -> Option<i64> {
    if let Stmt::Assign { dest, value, .. } = stmt
        && dest.index == sp
    {
        frame
            .filter(|_| dest.width == 64)
            .and_then(|frame| stack_offset(value, frame, sp))
    } else if velk_ir::ir::visit::statement_registers(stmt)
        .0
        .contains(&sp)
    {
        None
    } else {
        frame
    }
}

/// All memory accesses retain unknown frame origins as evidence against a global name.
pub(super) fn stack_arguments(
    ir: &FunctionIr,
    sp: u16,
    frames: &[Option<i64>],
) -> Vec<(Expr, Option<i64>, u8)> {
    fn visit(expr: &Expr, frame: Option<i64>, sp: u16, out: &mut Vec<(Expr, Option<i64>, u8)>) {
        if matches!(expr, Expr::Bin { .. })
            || matches!(expr, Expr::Reg { index, .. } if *index == sp)
        {
            out.push((
                expr.clone(),
                frame.and_then(|frame| stack_offset(expr, frame, sp)),
                0,
            ));
        }
        if let Some((Expr::Bin { lhs, rhs, .. }, _)) = offset_local(expr, sp)
            && let Expr::Const(offset) = rhs.as_ref()
        {
            for below in 0..BUFFER_REACH as u64 {
                let base = Expr::bin(
                    BinOp::Add,
                    lhs.as_ref().clone(),
                    Expr::Const(offset.wrapping_sub(below)),
                );
                let slot = frame.and_then(|frame| stack_offset(&base, frame, sp));
                out.push((base, slot, 0));
            }
        }
        if let Expr::Load { addr, width, .. } = expr {
            out.push((
                addr.as_ref().clone(),
                frame.and_then(|frame| stack_offset(addr, frame, sp)),
                *width,
            ));
        }
        for child in velk_ir::ir::visit::children(expr) {
            visit(child, frame, sp, out);
        }
    }
    let invariant = frames.len() == ir.blocks.len()
        && frames.first() == Some(&Some(0))
        && frames
            .iter()
            .all(|frame| frame.is_none() || *frame == Some(0))
        && ir.blocks.iter().all(|block| {
            let mut frame = Some(0);
            block.stmts.iter().all(|stmt| {
                frame = frame_after(stmt, frame, sp);
                !matches!(stmt, Stmt::Unsupported { .. }) && frame == Some(0)
            })
        });
    let frame_at = |index: usize| {
        if invariant {
            Some(0)
        } else {
            frames.get(index).copied().flatten()
        }
    };
    let mut out = Vec::new();
    let mut consistent = frames.first() == Some(&Some(0));
    for (position, block) in ir.blocks.iter().enumerate() {
        let mut frame = frame_at(position);
        let edges = velk_ir::ir::cfg::block_successors_with_exceptions(
            &ir.blocks,
            position,
            &ir.landing_pads,
        );
        consistent &= invariant || (!edges.unknown_normal && !edges.unknown_exceptional);
        for stmt in &block.stmts {
            if let Stmt::Store { addr, width, .. } = stmt {
                out.push((
                    addr.clone(),
                    frame.and_then(|frame| stack_offset(addr, frame, sp)),
                    *width,
                ));
            }
            for value in stmt.operands() {
                visit(value, frame, sp, &mut out);
            }
            frame = frame_after(stmt, frame, sp);
            if matches!(stmt, Stmt::Call { .. }) {
                consistent &= edges
                    .exceptional
                    .iter()
                    .all(|next| frame_at(*next) == frame);
            } else if matches!(stmt, Stmt::Unsupported { .. }) && !edges.exceptional.is_empty() {
                consistent = false;
            }
        }
        consistent &= edges.normal.iter().all(|next| frame_at(*next) == frame);
    }
    if !consistent {
        for (_, slot, _) in &mut out {
            *slot = None;
        }
    }
    out
}

/// Every local slot a value reads. Only negative slots are locals; a
/// non-negative one is a stack argument and keeps its address.
pub(super) fn frame_loads(expr: &Expr, frame: i64, sp: u16, out: &mut Vec<(Expr, i64, u8, bool)>) {
    match expr {
        Expr::Load {
            addr,
            width,
            signed,
        } => match frame_slot(addr, frame, sp) {
            Some(slot) if slot < 0 => out.push((addr.as_ref().clone(), slot, *width, *signed)),
            Some(_) => {}
            None => frame_loads(addr, frame, sp, out),
        },
        Expr::Bin { lhs, rhs, .. } => {
            frame_loads(lhs, frame, sp, out);
            frame_loads(rhs, frame, sp, out);
        }
        Expr::SignExtend { value, .. } => frame_loads(value, frame, sp, out),
        Expr::Select {
            lhs,
            rhs,
            then,
            els,
            ..
        } => {
            frame_loads(lhs, frame, sp, out);
            frame_loads(rhs, frame, sp, out);
            frame_loads(then, frame, sp, out);
            frame_loads(els, frame, sp, out);
        }
        Expr::Apply { args, .. } => {
            for arg in args {
                frame_loads(arg, frame, sp, out);
            }
        }
        _ => {}
    }
}

pub(super) fn build_regions(
    slot_names: &mut HashMap<i64, Local>,
    within: &HashMap<i64, i64>,
    accesses: &[FrameAccess],
) {
    // The fields of each region. An access no other overlaps is a field of
    // its own. Accesses that overlap one another become the members of one
    // union when they fill an aligned cell of two, four or eight bytes, each
    // a whole number of its widths into it, or else of a union of their
    // layers. A region read at an index has fields too: the index counts
    // from the region's first byte, so what it reaches is the same storage.
    let regions: Vec<(i64, i64)> = slot_names
        .values()
        .filter(|local| local.size > 0 && !within.contains_key(&local.slot))
        .map(|local| (local.slot, local.size))
        .collect();
    for (outer, size) in regions {
        let Some(end) = outer.checked_add(size) else {
            continue;
        };
        let inside = |slot: &Option<i64>| slot.is_some_and(|slot| slot >= outer && slot < end);
        // Fields cost each indexed access a cast to bytes and save one for
        // each fixed access: a region read more at an index stays bytes.
        let count = |indexed: bool| {
            accesses
                .iter()
                .filter(|(slot, _, width, signed)| {
                    inside(slot)
                        && if indexed {
                            *width == 0 && *signed == Some(false)
                        } else {
                            *width > 0
                        }
                })
                .count()
        };
        let indexed_accesses = count(true);
        if indexed_accesses > 0 && count(false) <= indexed_accesses {
            continue;
        }
        let mut placed: Vec<(i64, u8)> = accesses
            .iter()
            .filter(|(slot, _, width, _)| *width > 0 && inside(slot))
            .filter_map(|(slot, _, width, _)| slot.map(|slot| (slot, *width)))
            .collect();
        placed.sort_unstable();
        placed.dedup();
        let mut fields = Vec::new();
        let mut first = 0;
        while first < placed.len() {
            let (start, width) = placed[first];
            let mut stop = start.saturating_add(i64::from(width));
            let mut next = first + 1;
            while let Some((slot, width)) = placed.get(next).copied()
                && slot < stop
            {
                stop = stop.max(slot.saturating_add(i64::from(width)));
                next += 1;
            }
            if stop <= end
                && let Some(field) = region_field(outer, &placed[first..next], slot_names, accesses)
            {
                fields.push(field);
            }
            first = next;
        }
        if let Some(local) = slot_names.get_mut(&outer) {
            local.fields = fields;
        }
    }
}

/// A frame access: its slot, when known, the address as written, its width,
/// and for a load whether it extends the value with its sign.
pub(super) type FrameAccess = (Option<i64>, Expr, u8, Option<bool>);

/// Every frame-relative store and load, with its slot (when known), the
/// address expression as written, its width, and for a load whether it
/// extends the value with its sign; a buffer whose address is taken counts
/// as a load of no width extended with zeros. Also the width of the
/// elements read or written at an index from each indexed buffer, when all
/// such accesses agree on one.
pub(super) fn frame_accesses(
    ir: &FunctionIr,
    sp: u16,
    frames: &[Option<i64>],
) -> (Vec<FrameAccess>, HashMap<i64, Option<u8>>) {
    let mut accesses = Vec::new();
    let mut elements: HashMap<i64, Option<u8>> = HashMap::new();
    // The bytes above the return address the callee may use as its own.
    let home = match ir.convention {
        velk_types::types::Convention::Win64 | velk_types::types::Convention::O32 => {
            velk_analysis::passes::memory::spill_range(ir)
        }
        _ => None,
    };
    for (position, block) in ir.blocks.iter().enumerate() {
        let Some(frame) = frames[position] else {
            continue;
        };
        let mut frame = frame;
        for stmt in &block.stmts {
            if let Stmt::Assign { dest, value, .. } = stmt
                && dest.index == sp
            {
                match Stack::at(ir, sp).step(frame, value) {
                    Step::Moves(next) => frame = next,
                    Step::Unknown => break,
                    Step::Other => {}
                }
                continue;
            }
            if let Stmt::Store { addr, width, .. } = stmt {
                accesses.push((frame_slot(addr, frame, sp), addr.clone(), *width, None));
            }
            if let Stmt::Assign {
                value:
                    Expr::Load {
                        addr,
                        width,
                        signed,
                    },
                ..
            } = stmt
                && frame_slot(addr, frame, sp).is_some_and(|slot| slot >= 0)
            {
                accesses.push((
                    frame_slot(addr, frame, sp),
                    addr.as_ref().clone(),
                    *width,
                    Some(*signed),
                ));
            }
            // Loads anywhere in the statement, and the addresses of locals
            // it takes as values.
            let mut found = Vec::new();
            let mut taken = Vec::new();
            for value in stmt.operands() {
                let (value, access) = match stmt {
                    Stmt::Store { addr, width, .. } if std::ptr::eq(value, addr) => {
                        // The address a store writes is its access already;
                        // only what it is computed from counts here.
                        if frame_slot(addr, frame, sp).is_some() {
                            continue;
                        }
                        (value, Some(*width))
                    }
                    _ => (value, None),
                };
                frame_loads(value, frame, sp, &mut found);
                if matches!(stmt, Stmt::Brif { .. }) {
                    comparison_addresses(value, frame, sp, home, &mut taken);
                } else {
                    frame_addresses(value, frame, sp, access, home, &mut taken);
                }
            }
            for (addr, slot, width, signed) in found {
                accesses.push((Some(slot), addr, width, Some(signed)));
            }
            for (addr, slot, buffer, element) in taken {
                if buffer {
                    elements
                        .entry(slot)
                        .and_modify(|seen| {
                            if *seen != element {
                                *seen = None;
                            }
                        })
                        .or_insert(element);
                }
                accesses.push((Some(slot), addr, 0, buffer.then_some(false)));
            }
        }
    }
    indexed::extend(ir, sp, frames, &mut accesses);
    (accesses, elements)
}

/// A sum of the stack pointer, constants and other terms, split into the
/// stack pointer plus the constants and the other terms.
pub(crate) fn offset_local(expr: &Expr, sp: u16) -> Option<(Expr, Vec<Expr>)> {
    fn terms(expr: &Expr, subtract: bool, out: &mut Vec<Expr>) {
        match expr {
            Expr::Bin {
                op: BinOp::Add,
                lhs,
                rhs,
            } => {
                terms(lhs, subtract, out);
                terms(rhs, subtract, out);
            }
            Expr::Bin {
                op: BinOp::Sub,
                lhs,
                rhs,
            } => {
                terms(lhs, subtract, out);
                terms(rhs, !subtract, out);
            }
            Expr::Const(value) if subtract => out.push(Expr::Const(value.wrapping_neg())),
            other if subtract => out.push(Expr::bin(BinOp::Sub, Expr::Const(0), other.clone())),
            other => out.push(other.clone()),
        }
    }
    if !matches!(
        expr,
        Expr::Bin {
            op: BinOp::Add | BinOp::Sub,
            ..
        }
    ) {
        return None;
    }
    let mut parts = Vec::new();
    terms(expr, false, &mut parts);
    let mut base = None;
    let mut offset = 0u64;
    let mut rest = Vec::new();
    for part in parts {
        match part {
            Expr::Reg { index, width: 64 } if index == sp && base.is_none() => base = Some(part),
            Expr::Const(value) => offset = offset.wrapping_add(value),
            other => rest.push(other),
        }
    }
    if rest.is_empty() {
        return None;
    }
    Some((
        Expr::bin(
            BinOp::Add,
            match base {
                Some(value) => value,
                None => return None,
            },
            Expr::Const(offset),
        ),
        rest,
    ))
}

/// The local slots an expression takes the address of as a value, not to
/// load through, whether each is indexed as a buffer, and the width of the
/// access made at an indexed address when the expression is that address.
pub(super) fn frame_addresses(
    expr: &Expr,
    frame: i64,
    sp: u16,
    access: Option<u8>,
    home: Option<(i64, i64)>,
    out: &mut Vec<(Expr, i64, bool, Option<u8>)>,
) {
    if let Some(slot) = frame_slot(expr, frame, sp) {
        if slot < 0 || home.is_some_and(|(start, end)| (start..end).contains(&slot)) {
            out.push((expr.clone(), slot, false, None));
        }
        return;
    }
    // A local with an offset added, as an index into a buffer: the local
    // starts where the stack pointer and the constants put it.
    if let Some((base, rest)) = offset_local(expr, sp) {
        let slot = frame_slot(&base, frame, sp).unwrap_or(0);
        if slot < 0 {
            out.push((base, slot, true, access));
        }
        for term in rest {
            frame_addresses(&term, frame, sp, None, home, out);
        }
        return;
    }
    match expr {
        Expr::Select {
            lhs,
            rhs,
            then,
            els,
            ..
        } => {
            comparison_addresses(lhs, frame, sp, home, out);
            comparison_addresses(rhs, frame, sp, home, out);
            frame_addresses(then, frame, sp, None, home, out);
            frame_addresses(els, frame, sp, None, home, out);
        }
        Expr::Load { addr, .. } if frame_slot(addr, frame, sp).is_some() => {}
        Expr::Load { addr, width, .. } => frame_addresses(addr, frame, sp, Some(*width), home, out),
        other => {
            for child in velk_ir::ir::visit::children(other) {
                frame_addresses(child, frame, sp, None, home, out);
            }
        }
    }
}

// Comparing an address does not establish storage there; loads still do.
pub(super) fn comparison_addresses(
    expr: &Expr,
    frame: i64,
    sp: u16,
    home: Option<(i64, i64)>,
    out: &mut Vec<(Expr, i64, bool, Option<u8>)>,
) {
    if matches!(expr, Expr::Load { .. }) {
        frame_addresses(expr, frame, sp, None, home, out);
        return;
    }
    for child in velk_ir::ir::visit::children(expr) {
        comparison_addresses(child, frame, sp, home, out);
    }
}
