//! A rewrite that only removes stores to the function's own frame and
//! assignments of whole registers, checked without the solver: the
//! rewritten function is the original less those statements, no path reads
//! a removed store's bytes before it writes them again or returns, and no
//! path reads a register a removed assignment gave its value before it is
//! written again or the function returns. The second is what dropping the save and the
//! restore of a register the caller keeps comes to: the register then
//! leaves the function changed, which the function's own behaviour, as it
//! is compared here, does not show.

use std::collections::BTreeMap;

use velk_ir::ir::{Block, Expr, Stmt};

use super::Application;

/// The offset from the stack pointer an address names: `sp` or `sp + c`.
fn frame_address(addr: &Expr, sp: u16) -> Option<i64> {
    match addr {
        Expr::Reg { index, width: 64 } if *index == sp => Some(0),
        Expr::Bin {
            op: velk_ir::ir::BinOp::Add,
            lhs,
            rhs,
        } => match (lhs.as_ref(), rhs.as_ref()) {
            (Expr::Reg { index, width: 64 }, Expr::Const(offset)) if *index == sp => {
                Some(*offset as i64)
            }
            _ => None,
        },
        _ => None,
    }
}

/// What an expression does with the frame: the loads at `sp` or `sp + c`,
/// each with its width, and whether the stack pointer is read in any other
/// way, which lets a frame address go where this check does not follow it.
#[derive(Default)]
struct Reads {
    loads: Vec<(i64, u8)>,
    other: bool,
}

impl Reads {
    fn of(&mut self, expr: &Expr, sp: u16) {
        match expr {
            Expr::Load { addr, width, .. } => match frame_address(addr, sp) {
                Some(offset) => self.loads.push((offset, *width)),
                None => self.of(addr, sp),
            },
            Expr::Reg { index, .. } if *index == sp => self.other = true,
            other => {
                for child in velk_ir::ir::visit::children(other) {
                    self.of(child, sp);
                }
            }
        }
    }

    /// What a statement reads, a store's own address apart.
    fn of_statement(stmt: &Stmt, sp: u16) -> Self {
        let mut reads = Self::default();
        match stmt {
            // The stack pointer moved by a constant, which the offsets follow.
            Stmt::Assign { dest, .. } if dest.index == sp => {}
            Stmt::Store { addr, value, .. } => {
                if frame_address(addr, sp).is_none() {
                    reads.of(addr, sp);
                }
                reads.of(value, sp);
            }
            Stmt::Call { through, args, .. } => {
                for expr in through.iter().chain(args.iter().flatten()) {
                    reads.of(expr, sp);
                }
            }
            other => {
                for expr in other.operands() {
                    reads.of(expr, sp);
                }
            }
        }
        reads
    }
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

/// The register an assignment writes, when it is not the stack pointer:
/// a reload from the frame, or the return address set before a call. An
/// assignment of any width leaves the register holding nothing but what
/// it wrote.
fn reload(stmt: &Stmt, sp: Option<u16>) -> Option<u16> {
    match stmt {
        Stmt::Assign { dest, .. } if Some(dest.index) != sp => Some(dest.index),
        _ => None,
    }
}

/// The stores and the assignments of a whole register that the
/// rewritten blocks lack, by block and position, when the rewritten blocks
/// are otherwise the original ones statement for statement; none when they
/// differ in any other way or in nothing.
fn removed(before: &[Block], after: &[Block], sp: Option<u16>) -> Option<Vec<(usize, usize)>> {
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
            } else if matches!(stmt, Stmt::Store { .. }) || reload(stmt, sp).is_some() {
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

/// Checks an application that only removes stores. `None` when it is not
/// one; else whether every removed store is dead in the original, or why
/// that was not established.
pub(super) fn check(application: &Application) -> Option<Result<(), &'static str>> {
    let removed = removed(
        &application.before,
        &application.after,
        application.private_frame,
    )?;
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
    Some(dead(application, &removed))
}

fn dead(application: &Application, removed: &[(usize, usize)]) -> Result<(), &'static str> {
    let Some(sp) = application.private_frame else {
        return Err("a store was removed from a frame whose address the code hands out");
    };
    // How far each statement finds the stack pointer from its value on
    // entry: followed here for any width of address, since nothing of it
    // goes to the solver.
    let Some(offsets) = super::stack_offsets(&application.before, sp) else {
        return Err("a store was removed where the stack pointer is not followed");
    };
    if application.landing_pads {
        return Err("a store was removed from a function with landing pads");
    }
    let blocks = &application.before;
    let reads: Vec<Vec<Reads>> = blocks
        .iter()
        .map(|block| {
            block
                .stmts
                .iter()
                .map(|stmt| Reads::of_statement(stmt, sp))
                .collect()
        })
        .collect();
    if reads.iter().flatten().any(|reads| reads.other) {
        return Err("a store was removed from a frame addressed other than from the stack pointer");
    }
    let index: BTreeMap<u64, usize> = blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    let absent: std::collections::BTreeSet<(usize, usize)> = removed.iter().copied().collect();
    for &(block, position) in removed {
        if let Some(register) = reload(&blocks[block].stmts[position], Some(sp)) {
            // Only a register the convention has the function keep for its
            // caller, or the one it returns through, may leave it changed
            // without the comparison showing.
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
            unreachable!("a removed statement is a store or a load")
        };
        let (Some(offset), Some(at)) = (frame_address(addr, sp), offsets[block][position]) else {
            return Err("a store was removed that is not to the frame");
        };
        let start = at.wrapping_add(offset);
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
                let Some(here) = offsets[current][number] else {
                    return Err("a removed store is followed where the stack pointer is not known");
                };
                if reads[current][number]
                    .loads
                    .iter()
                    .any(|(read, read_width)| overlap(start, *width, here + read, *read_width))
                {
                    return Err("a removed store is read");
                }
                match stmt {
                    Stmt::Store {
                        addr,
                        width: written,
                        ..
                    } => {
                        if let Some(offset) = frame_address(addr, sp)
                            && here + offset <= start
                            && start + i64::from(*width) <= here + offset + i64::from(*written)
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
                    Stmt::Ret { .. } | Stmt::Trap { .. } => ended = true,
                    Stmt::Br { target, .. } => {
                        let Some(next) = target.and_then(|target| index.get(&target)) else {
                            return Err("a removed store is followed out of the blocks");
                        };
                        pending.push((*next, 0));
                        ended = true;
                    }
                    Stmt::Brif { target, .. } => {
                        let Some(next) = index.get(target) else {
                            return Err("a removed store is followed out of the blocks");
                        };
                        pending.push((*next, 0));
                    }
                    Stmt::Switch { cases, default, .. } => {
                        for target in cases.iter().map(|(_, target)| target).chain(default) {
                            let Some(next) = index.get(target) else {
                                return Err("a removed store is followed out of the blocks");
                            };
                            pending.push((*next, 0));
                        }
                        ended = true;
                    }
                    Stmt::BrifFlags { .. }
                    | Stmt::BrIndirect { .. }
                    | Stmt::Machine { .. }
                    | Stmt::Unsupported { .. } => {
                        return Err("a removed store is followed by a statement that may read it");
                    }
                    Stmt::Assign { .. } | Stmt::Call { .. } => {}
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
/// written whole again or the function returns, the statements in `absent`
/// left out.
fn unread(
    blocks: &[Block],
    index: &BTreeMap<u64, usize>,
    absent: &std::collections::BTreeSet<(usize, usize)>,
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
            match stmt {
                Stmt::Assign { dest, .. } if dest.index == register => {
                    ended = true;
                }
                Stmt::Ret { .. } | Stmt::Trap { .. } => ended = true,
                Stmt::Br { target, .. } => {
                    let Some(next) = target.and_then(|target| index.get(&target)) else {
                        return Err("a removed reload is followed out of the blocks");
                    };
                    pending.push((*next, 0));
                    ended = true;
                }
                Stmt::Brif { target, .. } => {
                    let Some(next) = index.get(target) else {
                        return Err("a removed reload is followed out of the blocks");
                    };
                    pending.push((*next, 0));
                }
                Stmt::Switch { cases, default, .. } => {
                    for target in cases.iter().map(|(_, target)| target).chain(default) {
                        let Some(next) = index.get(target) else {
                            return Err("a removed reload is followed out of the blocks");
                        };
                        pending.push((*next, 0));
                    }
                    ended = true;
                }
                Stmt::BrifFlags { .. }
                | Stmt::BrIndirect { .. }
                | Stmt::Machine { .. }
                | Stmt::Unsupported { .. } => {
                    return Err("a removed reload is followed by a statement that may read it");
                }
                Stmt::Assign { .. } | Stmt::Store { .. } | Stmt::Call { .. } => {}
            }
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
