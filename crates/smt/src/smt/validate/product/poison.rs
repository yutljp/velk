//! Which bits of the original side's registers come from undefined values.
//!
//! An undefined value is one no code may rely on, and so is a value computed
//! from one: every bit of an operation's result is undefined when an operand
//! has an undefined bit, except where a constant mask or shift fixes the bit.
//! Each register the original may give such bits carries a mask of them, a
//! register of its own that both sides read as one symbol, as it describes
//! the original only. Where the function hands a value on, to its caller or a
//! callee, the rewritten value may differ in the bits the original's mask
//! has; a branch, an address and a stored value are still compared whole,
//! and a value loaded from memory is taken as defined.

use std::collections::BTreeSet;

use super::Candidate;
use super::side::Side;
use crate::smt::validate::{BITS, Script};
use crate::smt::{constant, low};
use velk_ir::ir::{BinOp, Block, Expr, Operation, Stmt};

/// Where the masks' registers start: the mask of register `r` is `r` past it.
const BASE: u16 = 0x8000;

pub(super) fn of(register: u16) -> u16 {
    BASE + register
}

pub(super) fn is(register: u16) -> bool {
    register >= BASE
}

/// The registers whose masks are among `registers`.
pub(super) fn masked(registers: &[u16]) -> BTreeSet<u16> {
    registers
        .iter()
        .filter(|&&register| is(register))
        .map(|register| register - BASE)
        .collect()
}

/// The registers the original side may give undefined bits: those assigned
/// an undefined value or a value read from one of them. None when a register
/// of the function is past [`BASE`] already.
pub(super) fn registers(blocks: &[Block]) -> Option<BTreeSet<u16>> {
    let mut read = BTreeSet::new();
    for block in blocks {
        for stmt in &block.stmts {
            for expr in crate::smt::validate::expressions(stmt) {
                crate::smt::validate::registers_read(expr, &mut read);
            }
        }
    }
    if read.last().is_some_and(|&register| is(register)) {
        return None;
    }
    let mut found = BTreeSet::new();
    loop {
        let before = found.len();
        for stmt in blocks.iter().flat_map(|block| &block.stmts) {
            if let Stmt::Assign { dest, value, .. } = stmt
                && reads_undefined(value, &found)
            {
                found.insert(dest.index);
            }
        }
        if found.len() == before {
            return Some(found);
        }
    }
}

fn reads_undefined(expr: &Expr, found: &BTreeSet<u16>) -> bool {
    match expr {
        Expr::Apply {
            op: Operation::Undefined,
            ..
        } => true,
        Expr::Reg { index, .. } => found.contains(index),
        _ => velk_ir::ir::visit::children(expr)
            .into_iter()
            .any(|child| reads_undefined(child, found)),
    }
}

pub(super) fn reads_mask(expr: &Expr) -> bool {
    let mut read = BTreeSet::new();
    crate::smt::validate::registers_read(expr, &mut read);
    read.into_iter().any(is)
}

/// That the two sides agree on register `register` outside its mask.
pub(super) fn candidate(register: u16) -> Candidate {
    let kept = Expr::Bin {
        op: BinOp::And,
        lhs: Box::new(Expr::Reg {
            index: register,
            width: 64,
        }),
        rhs: Box::new(Expr::Bin {
            op: BinOp::Xor,
            lhs: Box::new(Expr::Reg {
                index: of(register),
                width: 64,
            }),
            rhs: Box::new(Expr::Const(u64::MAX)),
        }),
    };
    (kept.clone(), kept)
}

/// The mask of `expr` on the original side, `side`, given the registers that
/// carry one; none when no bit of it is undefined.
pub(super) fn mask(
    script: &mut Script,
    side: &mut Side,
    expr: &Expr,
    masked: &BTreeSet<u16>,
) -> Option<String> {
    let term = match expr {
        Expr::Const(_) | Expr::Load { .. } => return None,
        Expr::Reg { index, width } => {
            if !masked.contains(index) {
                return None;
            }
            low(&side.term(script, of(*index)), u32::from(*width))
        }
        Expr::Apply {
            op: Operation::Undefined,
            ..
        } => constant(u64::MAX),
        Expr::Bin { op, lhs, rhs } => match (op, lhs.as_ref(), rhs.as_ref()) {
            (BinOp::And | BinOp::Or, other, Expr::Const(value))
            | (BinOp::And | BinOp::Or, Expr::Const(value), other) => {
                let inner = mask(script, side, other, masked)?;
                let kept = if *op == BinOp::And { *value } else { !*value };
                format!("(bvand {inner} {})", constant(kept))
            }
            (BinOp::Shl | BinOp::Shr | BinOp::Sar, value, Expr::Const(count @ 0..64)) => {
                let inner = mask(script, side, value, masked)?;
                let shift = match op {
                    BinOp::Shl => "bvshl",
                    BinOp::Shr => "bvlshr",
                    _ => "bvashr",
                };
                format!("({shift} {inner} {})", constant(*count))
            }
            _ => spread(script, side, expr, masked)?,
        },
        _ => spread(script, side, expr, masked)?,
    };
    Some(script.define(BITS, term))
}

/// Every bit, when an operand has an undefined bit.
fn spread(
    script: &mut Script,
    side: &mut Side,
    expr: &Expr,
    masked: &BTreeSet<u16>,
) -> Option<String> {
    let inner: Vec<String> = velk_ir::ir::visit::children(expr)
        .into_iter()
        .filter_map(|child| mask(script, side, child, masked))
        .collect();
    let any = match &inner[..] {
        [] => return None,
        [one] => one.clone(),
        _ => format!("(bvor {})", inner.join(" ")),
    };
    let none = constant(0);
    Some(format!(
        "(ite (= {any} {none}) {none} {})",
        constant(u64::MAX)
    ))
}

/// Gives register `register` the mask `term` on both sides.
pub(super) fn set(before: &mut Side, after: &mut Side, register: u16, term: &str) {
    for side in [before, after] {
        side.registers.insert(of(register), term.to_owned());
    }
}
