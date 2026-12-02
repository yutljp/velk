//! Completes the calls a lifter leaves bare, as the blocks are built: the
//! convention, arguments and results of each come from its target, and a
//! call through a register that holds a known address is a call to it.

use std::collections::HashMap;

use velk_ir::ir::{BinOp, Expr, Stmt, Table, Via};
use velk_loader::loader::Image;
use velk_types::types::{CallKind, Convention};

use super::Summaries;

/// A call to `target`, or to an unresolved function when there is none,
/// for `Calls::settle` to complete.
pub(super) fn bare(kind: CallKind, image: &Image, target: Option<u64>) -> Stmt {
    Stmt::Call {
        kind,
        target,
        through: None,
        convention: Convention::of(image.isa, image.format, image.go),
        args: None,
        floats_named: false,
        abi: None,
        clobbers: None,
        outputs: Vec::new(),
        via: None,
        at: None,
    }
}

/// The stack pointer's move past the arguments that the callee at `target`
/// removes itself.
fn cleanup(image: &Image, target: u64) -> Option<Stmt> {
    let Some(bytes) = crate::lift::callee_cleanup(image, target).filter(|bytes| *bytes != 0) else {
        return None;
    };
    let sp = velk_arch::arch::stack_pointer(image.isa);
    let moved = Expr::bin(
        BinOp::Add,
        Expr::reg(sp, 64),
        Expr::constant(u64::from(bytes)),
    );
    let value = if velk_arch::arch::pointer_bytes(image.isa) == 4 {
        Expr::bin(BinOp::And, moved, Expr::constant(0xffff_ffff))
    } else {
        moved
    };
    Some(Stmt::Assign {
        dest: velk_ir::ir::RegRef {
            index: sp,
            width: 64,
        },
        value,
        at: None,
    })
}

/// The addresses the registers hold, where the statements of the block so
/// far give them.
#[derive(Default)]
pub(super) struct Calls {
    known: HashMap<u16, u64>,
}

impl Calls {
    /// Forgets the registers: another block begins.
    pub(super) fn clear(&mut self) {
        self.known.clear();
    }

    fn value(&self, expr: &Expr) -> Option<u64> {
        match expr {
            Expr::Const(value) => Some(*value),
            Expr::Reg { index, width: 64 } => self.known.get(index).copied(),
            Expr::Bin {
                op: BinOp::Add,
                lhs,
                rhs,
            } => match rhs.as_ref() {
                Expr::Const(offset) => self.value(lhs).map(|base| base.wrapping_add(*offset)),
                _ => None,
            },
            _ => None,
        }
    }

    /// Completes the calls among `stmts[from..]`, the statements of the
    /// instruction at `pc`. Returns whether one of them ends the block: a
    /// call to a function that does not return.
    pub(super) fn settle(
        &mut self,
        image: &Image,
        summaries: Summaries<'_>,
        stmts: &mut Vec<Stmt>,
        from: usize,
        pc: u64,
    ) -> bool {
        let mut index = from;
        while index < stmts.len() {
            match &stmts[index] {
                Stmt::Assign { dest, value, .. } => {
                    match self.value(value).filter(|_| dest.width == 64) {
                        Some(value) => self.known.insert(dest.index, value),
                        None => self.known.remove(&dest.index),
                    };
                }
                Stmt::Call {
                    kind,
                    target,
                    through,
                    ..
                } if *kind != CallKind::Syscall => {
                    let through_known = target.is_none();
                    let target =
                        target.or_else(|| through.as_ref().and_then(|expr| self.value(expr)));
                    self.known.clear();
                    if target.is_none() && through.is_some() {
                        index += 1;
                        continue;
                    }
                    let mut call = super::call(*kind, image, summaries, target);
                    // The call the machine code makes is through a register.
                    if let (true, Some(_), Stmt::Call { via, .. }) =
                        (through_known, target, &mut call)
                    {
                        *via = Some(Box::new(Via {
                            table: Table::Register,
                            slot: 0,
                            candidates: Vec::new(),
                        }));
                    }
                    let mut made = vec![call];
                    let ends = *kind == CallKind::Invoke
                        && target.is_some_and(|target| summaries(target).noreturn);
                    let tail_ends = *kind == CallKind::Tail
                        && target.is_some_and(|target| summaries(target).noreturn);
                    if ends {
                        made.push(Stmt::Trap { at: None });
                    } else if let (CallKind::Invoke, Some(target)) = (*kind, target) {
                        made.extend(cleanup(image, target));
                        made.extend(super::stack_results(image, summaries, target));
                    }
                    for stmt in &mut made {
                        if !matches!(stmt, Stmt::Assign { dest, .. } if velk_ir::ir::is_temp(dest.index))
                        {
                            stmt.set_origin(Some(pc));
                        }
                    }
                    let count = made.len();
                    stmts.splice(index..=index, made);
                    if ends {
                        // Nothing of the instruction runs after the call.
                        stmts.truncate(index + count);
                        return true;
                    }
                    // A jump to a function that does not return ends in
                    // it, not in a return to the caller.
                    if tail_ends
                        && let Some(after @ Stmt::Ret { .. }) = stmts.get_mut(index + count)
                    {
                        let at = after.origin();
                        *after = Stmt::Trap { at };
                    }
                    index += count;
                    continue;
                }
                Stmt::Call { .. } => self.known.clear(),
                stmt => {
                    for register in velk_ir::ir::visit::statement_registers(stmt).0 {
                        self.known.remove(&register);
                    }
                }
            }
            index += 1;
        }
        false
    }
}
