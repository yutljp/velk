//! A rewrite that only removes stores to the function's own frame and
//! assignments of whole registers, checked without the solver: the
//! rewritten function is the original less those statements, no path reads
//! a removed store's bytes before it writes them again or returns, and no
//! path reads a register a removed assignment gave its value before it is
//! written again or the function returns. The second is what dropping the
//! save and the restore of a register the caller keeps comes to: the
//! register then leaves the function changed, which the function's own
//! behaviour, as it is compared here, does not show.
//!
//! The frame is addressed from the stack pointer and from one other
//! register the code sets from it, a frame pointer. Both are followed by
//! their distance from the stack pointer's value on entry; the check gives
//! up where that distance is not a constant or an address in the frame is
//! used as a value in any other way.

use std::collections::{BTreeMap, BTreeSet};

use velk_ir::ir::{BinOp, Block, Expr, Stmt};

use super::Application;

/// `register` or `register + c`: the register and the constant.
fn based(expr: &Expr) -> Option<(u16, i64)> {
    match expr {
        Expr::Reg { index, width: 64 } => Some((*index, 0)),
        Expr::Bin {
            op: BinOp::Add,
            lhs,
            rhs,
        } => match (lhs.as_ref(), rhs.as_ref()) {
            (Expr::Reg { index, width: 64 }, Expr::Const(offset)) => Some((*index, *offset as i64)),
            _ => None,
        },
        Expr::Bin {
            op: BinOp::Sub,
            lhs,
            rhs,
        } => match (lhs.as_ref(), rhs.as_ref()) {
            (Expr::Reg { index, width: 64 }, Expr::Const(offset)) => {
                Some((*index, (*offset as i64).wrapping_neg()))
            }
            _ => None,
        },
        _ => None,
    }
}

/// What the frame pointer holds before a statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// No frame address: what it held on entry, or a value given since.
    Other,
    /// The frame address this far from the stack pointer on entry.
    At(i64),
    /// A frame address on some way here, and which is not known.
    Unknown,
}

impl Held {
    fn plus(self, offset: i64) -> Self {
        match self {
            Self::At(frame) => Self::At(frame + offset),
            _ => Self::Unknown,
        }
    }
}

/// How far the stack pointer is from its value on entry, and what the
/// frame pointer holds, before a statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Place {
    stack: i64,
    frame: Held,
}

/// The registers that address the frame, and where each statement finds
/// them.
struct Frame {
    sp: u16,
    fp: Option<u16>,
    places: Vec<Vec<Option<Place>>>,
}

impl Frame {
    /// The frame of `blocks`, or why it is not followed.
    fn of(blocks: &[Block], sp: u16) -> Result<Self, &'static str> {
        // The one register the code sets from the stack pointer.
        let set: BTreeSet<u16> = blocks
            .iter()
            .flat_map(|block| &block.stmts)
            .filter_map(|stmt| match stmt {
                Stmt::Assign { dest, value, .. } if dest.index != sp && dest.width == 64 => {
                    based(value)
                        .filter(|(base, _)| *base == sp)
                        .map(|_| dest.index)
                }
                _ => None,
            })
            .collect();
        let fp = match set.len() {
            0 => None,
            1 => set.first().copied(),
            _ => return Err("a store was removed from a frame several registers address"),
        };
        let index: BTreeMap<u64, usize> = blocks
            .iter()
            .enumerate()
            .map(|(position, block)| (block.start, position))
            .collect();
        let mut entries: Vec<Option<Place>> = vec![None; blocks.len()];
        let mut places: Vec<Vec<Option<Place>>> = blocks
            .iter()
            .map(|block| vec![None; block.stmts.len()])
            .collect();
        let mut pending = Vec::new();
        if !blocks.is_empty() {
            entries[0] = Some(Place {
                stack: 0,
                frame: Held::Other,
            });
            pending.push(0);
        }
        let moved = "a store was removed where the stack pointer is not followed";
        while let Some(position) = pending.pop() {
            let Some(mut place) = entries[position] else {
                continue;
            };
            let mut targets = Vec::new();
            let mut ended = false;
            for (number, stmt) in blocks[position].stmts.iter().enumerate() {
                places[position][number] = Some(place);
                let written = velk_ir::ir::visit::statement_registers(stmt).0;
                match stmt {
                    Stmt::Assign { dest, value, .. } if dest.index == sp => {
                        let from = match based(value) {
                            Some((base, offset)) if base == sp => Some(place.stack + offset),
                            Some((base, offset)) if Some(base) == fp => match place.frame {
                                Held::At(frame) => Some(frame + offset),
                                _ => None,
                            },
                            _ => None,
                        };
                        let (Some(stack), 64) = (from, dest.width) else {
                            return Err(moved);
                        };
                        place.stack = stack;
                    }
                    Stmt::Assign { dest, value, .. } if Some(dest.index) == fp => {
                        place.frame = match based(value) {
                            Some((base, offset)) if base == sp && dest.width == 64 => {
                                Held::At(place.stack + offset)
                            }
                            Some((base, offset)) if Some(base) == fp && dest.width == 64 => {
                                match place.frame {
                                    Held::Other => Held::Other,
                                    held => held.plus(offset),
                                }
                            }
                            // A value that reads either register is a frame
                            // address this does not follow.
                            other
                                if other.is_some()
                                    || velk_ir::ir::visit::statement_registers(stmt)
                                        .1
                                        .iter()
                                        .any(|read| *read == sp || Some(*read) == fp) =>
                            {
                                Held::Unknown
                            }
                            _ => Held::Other,
                        };
                    }
                    _ if written.contains(&sp) => return Err(moved),
                    _ if fp.is_some_and(|fp| written.contains(&fp)) => place.frame = Held::Other,
                    Stmt::Brif { target, .. } => targets.push(*target),
                    Stmt::Br { target, .. } => {
                        targets.extend(*target);
                        ended = true;
                    }
                    Stmt::Switch { cases, default, .. } => {
                        targets.extend(cases.iter().map(|(_, target)| *target));
                        targets.extend(*default);
                        ended = true;
                    }
                    Stmt::Ret { .. } | Stmt::Trap { .. } | Stmt::BrIndirect { .. } => ended = true,
                    _ => {}
                }
                if ended {
                    break;
                }
            }
            let mut next: Vec<usize> = targets
                .into_iter()
                .filter_map(|target| index.get(&target).copied())
                .collect();
            if !ended && position + 1 < blocks.len() {
                next.push(position + 1);
            }
            for target in next {
                match entries[target] {
                    Some(known) if known.stack != place.stack => return Err(moved),
                    // Two ways in that disagree on the frame pointer leave
                    // it holding a frame address that is not known.
                    Some(known) if known.frame != place.frame && known.frame != Held::Unknown => {
                        entries[target] = Some(Place {
                            frame: Held::Unknown,
                            ..known
                        });
                        pending.push(target);
                    }
                    Some(_) => {}
                    None => {
                        entries[target] = Some(place);
                        pending.push(target);
                    }
                }
            }
        }
        Ok(Self { sp, fp, places })
    }

    /// The distance from the stack pointer on entry of the byte an address
    /// names at a statement, when the address is in the frame.
    fn slot(&self, addr: &Expr, at: (usize, usize)) -> Option<i64> {
        let (base, offset) = based(addr)?;
        let place = self.places[at.0][at.1]?;
        if base == self.sp {
            Some(place.stack + offset)
        } else if Some(base) == self.fp {
            match place.frame {
                Held::At(frame) => Some(frame + offset),
                _ => None,
            }
        } else {
            None
        }
    }

    /// Whether a register holds, or may hold, a frame address at a
    /// statement.
    fn holds(&self, register: u16, at: (usize, usize)) -> bool {
        register == self.sp
            || (Some(register) == self.fp
                && self.places[at.0][at.1].is_none_or(|place| place.frame != Held::Other))
    }
}

/// What a statement does with the frame: the bytes it loads, each as its
/// distance from the stack pointer on entry and its width, and whether it
/// uses a frame address as a value, which lets it go where this check does
/// not follow it.
#[derive(Default)]
struct Reads {
    loads: Vec<(i64, u8)>,
    other: bool,
}

impl Reads {
    fn of(&mut self, expr: &Expr, frame: &Frame, at: (usize, usize)) {
        match expr {
            Expr::Load { addr, width, .. } => match frame.slot(addr, at) {
                Some(offset) => self.loads.push((offset, *width)),
                None => self.of(addr, frame, at),
            },
            Expr::Reg { index, .. } if frame.holds(*index, at) => self.other = true,
            other => {
                for child in velk_ir::ir::visit::children(other) {
                    self.of(child, frame, at);
                }
            }
        }
    }

    /// What a statement reads, a store's own address apart.
    fn of_statement(stmt: &Stmt, frame: &Frame, at: (usize, usize)) -> Self {
        let mut reads = Self::default();
        match stmt {
            // The stack pointer or the frame pointer set from one of the
            // two, which the places follow.
            Stmt::Assign { dest, value, .. }
                if (dest.index == frame.sp || Some(dest.index) == frame.fp)
                    && based(value).is_some_and(|(base, _)| frame.holds(base, at)) => {}
            Stmt::Store { addr, value, .. } => {
                if frame.slot(addr, at).is_none() {
                    reads.of(addr, frame, at);
                }
                reads.of(value, frame, at);
            }
            // A callee also reads the registers its convention or its
            // declaration names besides the arguments, and a declared one
            // passing something through memory reads the stack.
            Stmt::Call { through, args, .. } => {
                for expr in through.iter().chain(args.iter().flatten()) {
                    reads.of(expr, frame, at);
                }
                reads.other |= stmt.has_deferred_call_memory()
                    || stmt
                        .unnamed_call_reads()
                        .into_iter()
                        .chain(stmt.declared_call_reads().iter().copied())
                        .any(|register| frame.holds(register, at));
            }
            other => {
                for expr in other.operands() {
                    reads.of(expr, frame, at);
                }
            }
        }
        reads
    }
}

/// The register an assignment writes, when it is not the stack pointer:
/// a reload from the frame, or the return address set before a call. An
/// assignment of any width leaves the register holding nothing but what
/// it wrote.
fn reload(stmt: &Stmt, sp: u16) -> Option<u16> {
    match stmt {
        Stmt::Assign { dest, .. } if dest.index != sp => Some(dest.index),
        _ => None,
    }
}

/// The stores and the assignments that the rewritten blocks lack, by block and position, when the rewritten blocks
/// are otherwise the original ones statement for statement; none when they
/// differ in any other way or in nothing.
fn removed(before: &[Block], after: &[Block]) -> Option<Vec<(usize, usize)>> {
    if before.len() != after.len() {
        return None;
    }
    let mut removed = Vec::new();
    for (index, (old, new)) in before.iter().zip(after).enumerate() {
        if old.start != new.start {
            return None;
        }
        let mut kept = new.stmts.iter().peekable();
        for (position, stmt) in old.stmts.iter().enumerate() {
            if kept.peek() == Some(&stmt) {
                kept.next();
            } else if matches!(stmt, Stmt::Store { .. } | Stmt::Assign { .. }) {
                removed.push((index, position));
            } else {
                return None;
            }
        }
        if kept.next().is_some() {
            return None;
        }
    }
    (!removed.is_empty()).then_some(removed)
}

/// Whether `[start, start + width)` and `[other, other + other_width)`
/// share a byte.
fn overlap(start: i64, width: u8, other: i64, other_width: u8) -> bool {
    start < other + i64::from(other_width) && other < start + i64::from(width)
}

/// The register a function of the convention returns through, where
/// that is a register.
fn link_register(convention: velk_types::types::Convention) -> Option<u16> {
    use velk_types::types::Convention;
    match convention {
        Convention::Aapcs32 => Some(14),
        Convention::Aapcs64 | Convention::GoArm64 | Convention::GoAbi0Arm64 => {
            Some(velk_arch::arch::aarch64::LR)
        }
        Convention::Lp64 => Some(velk_arch::arch::riscv64::RA),
        Convention::O32 => Some(velk_arch::arch::mips32::RA),
        _ => None,
    }
}

/// Checks an application that only removes stores and assignments. `None`
/// when it is not one, or removes assignments alone; else whether every
/// removed statement is dead in the original, or why that was not
/// established.
pub(super) fn check(application: &Application) -> Option<Result<(), &'static str>> {
    let sp = application.stack_entries.0;
    let removed = removed(&application.before, &application.after)?;
    // Removed assignments alone are for the solver: an assignment is not
    // something the two functions are compared at.
    if !removed.iter().any(|(block, position)| {
        matches!(
            application.before[*block].stmts[*position],
            Stmt::Store { .. }
        )
    }) {
        return None;
    }
    Some(dead(application, sp, &removed))
}

/// The places to go on from after the statement at `number` of block
/// `current`: the blocks it may branch to, and whether the block ends
/// with it. An error for a statement the walk does not follow.
fn follow(
    stmt: &Stmt,
    index: &BTreeMap<u64, usize>,
    pending: &mut Vec<(usize, usize)>,
) -> Result<bool, &'static str> {
    let out = "a removed statement is followed out of the blocks";
    match stmt {
        Stmt::Ret { .. } | Stmt::Trap { .. } => Ok(true),
        Stmt::Br { target, .. } => {
            let Some(next) = target.and_then(|target| index.get(&target)) else {
                return Err(out);
            };
            pending.push((*next, 0));
            Ok(true)
        }
        Stmt::Brif { target, .. } => {
            let Some(next) = index.get(target) else {
                return Err(out);
            };
            pending.push((*next, 0));
            Ok(false)
        }
        Stmt::Switch { cases, default, .. } => {
            for target in cases.iter().map(|(_, target)| target).chain(default) {
                let Some(next) = index.get(target) else {
                    return Err(out);
                };
                pending.push((*next, 0));
            }
            Ok(true)
        }
        Stmt::BrifFlags { .. }
        | Stmt::BrIndirect { .. }
        | Stmt::Machine { .. }
        | Stmt::Unsupported { .. } => {
            Err("a removed statement is followed by one that may read anything")
        }
        Stmt::Assign { .. } | Stmt::Store { .. } | Stmt::Call { .. } => Ok(false),
    }
}

fn dead(
    application: &Application,
    sp: u16,
    removed: &[(usize, usize)],
) -> Result<(), &'static str> {
    if application.landing_pads {
        return Err("a store was removed from a function with landing pads");
    }
    let blocks = &application.before;
    let frame = match Frame::of(blocks, sp) {
        Ok(frame) => frame,
        Err(reason) => return Err(reason),
    };
    let reads: Vec<Vec<Reads>> = blocks
        .iter()
        .enumerate()
        .map(|(block, contents)| {
            contents
                .stmts
                .iter()
                .enumerate()
                .map(|(number, stmt)| Reads::of_statement(stmt, &frame, (block, number)))
                .collect()
        })
        .collect();
    if reads.iter().flatten().any(|reads| reads.other) {
        return Err("a store was removed from a frame whose address is used as a value");
    }
    let index: BTreeMap<u64, usize> = blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    let absent: BTreeSet<(usize, usize)> = removed.iter().copied().collect();
    let moves = |stmt: &Stmt| matches!(stmt, Stmt::Assign { dest, .. } if dest.index == sp);
    if removed
        .iter()
        .any(|(block, position)| moves(&blocks[*block].stmts[*position]))
        && let Err(reason) = unframed(blocks, &frame, &reads, &absent)
    {
        return Err(reason);
    }
    for &(block, position) in removed {
        // The stack pointer's moves were dealt with together.
        if moves(&blocks[block].stmts[position]) {
            continue;
        }
        if let Some(register) = reload(&blocks[block].stmts[position], sp) {
            // Only a register the convention has the function keep for its
            // caller, or the one it returns through, may leave it changed
            // without the comparison showing. The frame pointer is such a
            // register, and no frame address once its reload is gone.
            if application.convention.clobbered().contains(&register)
                && link_register(application.convention) != Some(register)
            {
                return Err("a reload was removed of a register the caller does not keep");
            }
            if let Err(reason) = unread(blocks, &index, &absent, (block, position), register) {
                return Err(reason);
            }
            continue;
        }
        let Stmt::Store { addr, width, .. } = &blocks[block].stmts[position] else {
            unreachable!("a removed statement is a store or an assignment")
        };
        let Some(start) = frame.slot(addr, (block, position)) else {
            return Err("a store was removed that is not to the frame");
        };
        // Bytes at or past where the stack pointer was on entry are the
        // caller's, which a pointer the function was given may reach.
        if start + i64::from(*width) > 0 {
            return Err("a removed store is to the caller's frame");
        }
        // The places still to follow: a block and the statement to go on from.
        let mut pending = vec![(block, position + 1)];
        let mut entered = vec![false; blocks.len()];
        while let Some((current, from)) = pending.pop() {
            // A block entered again from its start was followed already.
            if from == 0 && std::mem::replace(&mut entered[current], true) {
                continue;
            }
            let mut ended = false;
            for (number, stmt) in blocks[current].stmts.iter().enumerate().skip(from) {
                if absent.contains(&(current, number)) {
                    continue;
                }
                if frame.places[current][number].is_none() {
                    return Err("a removed store is followed where the stack pointer is not known");
                }
                if reads[current][number]
                    .loads
                    .iter()
                    .any(|(read, read_width)| overlap(start, *width, *read, *read_width))
                {
                    return Err("a removed store is read");
                }
                match stmt {
                    Stmt::Store {
                        addr,
                        width: written,
                        ..
                    } => {
                        if let Some(other) = frame.slot(addr, (current, number))
                            && other <= start
                            && start + i64::from(*width) <= other + i64::from(*written)
                        {
                            ended = true;
                        }
                    }
                    // A callee reads what its arguments name; one whose
                    // arguments are not known may read anything passed on
                    // the stack.
                    Stmt::Call { args: None, .. } => {
                        return Err("a removed store is followed by a call of unknown arguments");
                    }
                    other => match follow(other, &index, &mut pending) {
                        Ok(over) => ended = over,
                        Err(reason) => return Err(reason),
                    },
                }
                if ended {
                    break;
                }
            }
            if !ended {
                if current + 1 >= blocks.len() {
                    return Err("a removed store is followed off the end of the blocks");
                }
                pending.push((current + 1, 0));
            }
        }
    }
    Ok(())
}

/// Checks that no path from after `from` reads `register` before it is
/// written again or the function returns, the statements in `absent`
/// left out.
fn unread(
    blocks: &[Block],
    index: &BTreeMap<u64, usize>,
    absent: &BTreeSet<(usize, usize)>,
    from: (usize, usize),
    register: u16,
) -> Result<(), &'static str> {
    let mut pending = vec![(from.0, from.1 + 1)];
    let mut entered = vec![false; blocks.len()];
    while let Some((current, from)) = pending.pop() {
        if from == 0 && std::mem::replace(&mut entered[current], true) {
            continue;
        }
        let mut ended = false;
        for (number, stmt) in blocks[current].stmts.iter().enumerate().skip(from) {
            if absent.contains(&(current, number)) {
                continue;
            }
            if velk_ir::ir::visit::statement_registers(stmt)
                .1
                .contains(&register)
            {
                return Err("a register whose reload was removed is read");
            }
            ended = match stmt {
                Stmt::Assign { dest, .. } if dest.index == register => true,
                other => match follow(other, index, &mut pending) {
                    Ok(over) => over,
                    Err(reason) => return Err(reason),
                },
            };
            if ended {
                break;
            }
        }
        if !ended {
            if current + 1 >= blocks.len() {
                return Err("a removed reload is followed off the end of the blocks");
            }
            pending.push((current + 1, 0));
        }
    }
    Ok(())
}

/// Checks a function whose moves of the stack pointer were removed: every
/// move is gone, the moves bring the stack pointer back to where it was
/// wherever the function returns, and nothing that is kept uses the stack
/// pointer or the frame, so that nothing can tell where the stack pointer
/// stands in between.
fn unframed(
    blocks: &[Block],
    frame: &Frame,
    reads: &[Vec<Reads>],
    absent: &BTreeSet<(usize, usize)>,
) -> Result<(), &'static str> {
    for (block, contents) in blocks.iter().enumerate() {
        for (number, stmt) in contents.stmts.iter().enumerate() {
            let at = (block, number);
            if matches!(stmt, Stmt::Ret { .. })
                && frame.places[block][number].is_some_and(|place| place.stack != 0)
            {
                return Err("the stack pointer's moves were removed and do not cancel");
            }
            if absent.contains(&at) {
                continue;
            }
            let (written, read) = velk_ir::ir::visit::statement_registers(stmt);
            let uses = written.contains(&frame.sp)
                || read.contains(&frame.sp)
                || !reads[block][number].loads.is_empty()
                || matches!(stmt, Stmt::Store { addr, .. } if frame.slot(addr, at).is_some());
            if uses {
                return Err(
                    "the stack pointer's moves were removed from a function that uses its frame",
                );
            }
            // A callee whose arguments are not known may take some from
            // the stack, which it finds from the stack pointer.
            if matches!(stmt, Stmt::Call { args: None, .. }) {
                return Err(
                    "the stack pointer's moves were removed before a call of unknown arguments",
                );
            }
        }
    }
    Ok(())
}
