//! The extents of stack buffers that the body indexes.

use super::{Expr, FrameAccess, FunctionIr, HashMap, Stmt, frame_after};

/// Where the reach of an index below the buffer at `slot` starts, when it
/// starts lower: slots below are its own elements as `indexed_end` takes
/// those above, down to the end of a saved register, of a slot that is no
/// element, or the bottom of the frame. Another buffer below reaches up to
/// this one already, unless it is in `crossed`.
pub(super) fn indexed_start(
    slot: i64,
    element: Option<u8>,
    accesses: &[FrameAccess],
    buffers: &std::collections::HashSet<i64>,
    crossed: &std::collections::HashSet<i64>,
    saved: &[i64],
    bottom: i64,
) -> Option<i64> {
    let mut below: Vec<i64> = accesses
        .iter()
        .filter_map(|(other, ..)| *other)
        .chain(saved.iter().copied())
        .filter(|other| *other < slot && *other >= bottom)
        .collect();
    below.sort_unstable_by(|a, b| b.cmp(a));
    below.dedup();
    let mut start = bottom;
    for other in below {
        let end = accesses
            .iter()
            .filter(|(at, ..)| *at == Some(other))
            .map(|(_, _, width, _)| other.saturating_add(i64::from(*width).max(1)))
            .max()
            .unwrap_or_else(|| other.saturating_add(8))
            .min(slot);
        if saved.contains(&other) {
            start = end;
            break;
        }
        if buffers.contains(&other) && !crossed.contains(&other) {
            return None;
        }
        let Some(element) = element.filter(|element| *element > 0) else {
            continue;
        };
        let element = i64::from(element);
        let foreign = (slot - other) % element != 0
            || accesses.iter().any(|(at, _, width, _)| {
                *at == Some(other)
                    && *width != 0
                    && i64::from(*width) > element
                    && !(matches!(width, 4 | 8 | 16) && i64::from(*width) % element == 0)
            });
        if foreign {
            start = end;
            break;
        }
    }
    (start < slot).then_some(start)
}

/// The lowest the stack pointer goes in the function: below it nothing is
/// the frame's.
pub(super) fn lowest_frame(ir: &FunctionIr, frames: &[Option<i64>], sp: u16) -> i64 {
    let mut bottom = 0;
    for (position, block) in ir.blocks.iter().enumerate() {
        let mut frame = frames.get(position).copied().flatten();
        for stmt in &block.stmts {
            if let Some(frame) = frame {
                bottom = frame.min(bottom);
            }
            frame = frame_after(stmt, frame, sp);
        }
        if let Some(frame) = frame {
            bottom = frame.min(bottom);
        }
    }
    bottom
}

/// Where the reach of an index into the buffer at `slot` ends. Slots read
/// at fixed offsets above it may be its own elements: one a whole number
/// of elements away and accessed only at the element width, or four, eight
/// or sixteen bytes at a time as an initializer is copied, is taken as one.
/// The first other slot, another buffer or the top of the frame ends it;
/// with no known element width, only another buffer or the top of the frame.
/// A buffer in `crossed` does not end it: the index may reach into it.
/// A slot in `saved` holds a register the function saves, which ends it.
pub(super) fn indexed_end(
    slot: i64,
    element: Option<u8>,
    accesses: &[FrameAccess],
    buffers: &std::collections::HashSet<i64>,
    crossed: &std::collections::HashSet<i64>,
    saved: &[i64],
) -> i64 {
    let mut above: Vec<i64> = accesses
        .iter()
        .filter_map(|(other, ..)| *other)
        .chain(saved.iter().copied())
        .filter(|other| *other > slot && *other < 0)
        .collect();
    above.sort_unstable();
    above.dedup();
    for other in above {
        if saved.contains(&other) {
            return other;
        }
        if buffers.contains(&other) && !crossed.contains(&other) {
            return other;
        }
        let Some(element) = element.filter(|element| *element > 0) else {
            continue;
        };
        let element = i64::from(element);
        let foreign = (other - slot) % element != 0
            || accesses.iter().any(|(at, _, width, _)| {
                *at == Some(other)
                    && *width != 0
                    && i64::from(*width) > element
                    && !(matches!(width, 4 | 8 | 16) && i64::from(*width) % element == 0)
            });
        if foreign {
            return other;
        }
    }
    0
}

pub(super) fn buffer_extents(
    ir: &FunctionIr,
    sp: u16,
    symbols: &super::super::Symbols,
    accesses: &[FrameAccess],
) -> HashMap<i64, i64> {
    use super::super::stack_bytes::{origin, origins, transfer};
    let mut extents = HashMap::new();
    if ir.blocks.is_empty() {
        return extents;
    }
    let Some(entries) = origins(ir, &std::collections::BTreeMap::from([(sp, Some(0))])) else {
        return extents;
    };
    for (position, block) in ir.blocks.iter().enumerate() {
        let Some(mut state) = entries.get(position).cloned().flatten() else {
            continue;
        };
        for stmt in &block.stmts {
            if let Stmt::Call {
                target,
                through,
                args: Some(args),
                ..
            } = stmt
            {
                let name = match through {
                    Some(Expr::Load { addr, width: 8, .. })
                        if let Expr::Const(slot) = addr.as_ref() =>
                    {
                        symbols.import_name(slot)
                    }
                    None => {
                        target.and_then(|target| symbols.original_or_printed_function_name(target))
                    }
                    _ => None,
                };
                let name = name.map(|name| name.trim_start_matches('_'));
                let buffer = name
                    .and_then(velk_prototypes::prototypes::effects::lookup)
                    .and_then(|effects| effects.buffer.as_ref());
                let size = buffer.and_then(|buffer| match args.get(buffer.size_argument) {
                    Some(Expr::Const(size)) => i64::try_from(*size).ok(),
                    _ => None,
                });
                for (index, arg) in args.iter().enumerate() {
                    let Some(Some(slot)) = origin(arg, &state) else {
                        continue;
                    };
                    if slot >= 0 {
                        continue;
                    }
                    let end = match size {
                        Some(size)
                            if buffer.is_some_and(|buffer| buffer.arguments.contains(&index)) =>
                        {
                            slot.checked_add(size).filter(|end| *end <= 0)
                        }
                        _ => {
                            let boundary = accesses
                                .iter()
                                .filter_map(|(offset, _, width, _)| {
                                    let Some(offset) = offset else { return None };
                                    (*offset > slot && *width == 0).then_some(*offset)
                                })
                                .chain(ir.saved_slots.iter().copied().filter(|saved| *saved > slot))
                                .min();
                            boundary.or(Some(0))
                        }
                    };
                    if let Some(end) = end {
                        extents
                            .entry(slot)
                            .and_modify(|old: &mut i64| *old = (*old).max(end))
                            .or_insert(end);
                    }
                }
            }
            transfer(stmt, &mut state);
        }
    }
    extents
}
