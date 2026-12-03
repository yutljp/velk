//! What statements and addresses say about memory without analysis: shared
//! by the passes and the validator, which checks them.

use super::{BinOp, Expr, MachineInstruction, Stmt};

/// True for the machine statements no memory access may move across.
pub fn memory_ordering_barrier(stmt: &Stmt) -> bool {
    matches!(
        stmt,
        Stmt::Machine {
            instruction: MachineInstruction::Atomic { .. }
                | MachineInstruction::ArmSystem { .. }
                | MachineInstruction::RiscvCsr { .. }
                | MachineInstruction::MipsFloatControl { .. }
                | MachineInstruction::RiscvRounded { .. }
                | MachineInstruction::ArmBarrier { .. }
                | MachineInstruction::ArmLoadAcquire { .. }
                | MachineInstruction::ArmExclusive { .. }
                | MachineInstruction::ArmCacheZero,
            ..
        }
    )
}

/// True when the two accesses provably touch different bytes: the same base
/// at constant offsets whose ranges do not meet.
pub fn disjoint(a: &Expr, a_width: u8, b: &Expr, b_width: u8) -> bool {
    let (a_base, a_offset) = split_offset(a);
    let (b_base, b_offset) = split_offset(b);
    if a_base != b_base {
        return false;
    }
    let (Some(a_end), Some(b_end)) = (
        a_offset.checked_add(i64::from(a_width)),
        b_offset.checked_add(i64::from(b_width)),
    ) else {
        return false;
    };
    a_end <= b_offset || b_end <= a_offset
}

/// True when every load in the value provably reads other bytes than the
/// `width` bytes at `addr`.
pub fn loads_avoid(value: &Expr, addr: &Expr, width: u8) -> bool {
    match value {
        Expr::Load {
            addr: read,
            width: read_width,
            ..
        } => disjoint(read, *read_width, addr, width) && loads_avoid(read, addr, width),
        _ => super::visit::children(value)
            .into_iter()
            .all(|child| loads_avoid(child, addr, width)),
    }
}

/// An address as a base and a constant byte offset.
pub fn split_offset(addr: &Expr) -> (&Expr, i64) {
    match addr {
        Expr::Bin {
            op: BinOp::Add,
            lhs,
            rhs,
        } => match rhs.as_ref() {
            Expr::Const(offset) => (lhs, *offset as i64),
            _ => (addr, 0),
        },
        _ => (addr, 0),
    }
}
