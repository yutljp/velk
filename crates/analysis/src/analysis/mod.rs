pub(crate) mod abi;
pub mod calls;
mod clobbers;
mod com;
mod constant_spills;
pub mod declarations;
pub mod go_types;
mod indirect;
pub(crate) use indirect::constant_branch_targets;
mod jump_table;
pub mod layouts;
pub mod navigation;
mod optimization;
mod pairs32;
pub mod refs;
pub mod results;
pub mod scales;
#[cfg(test)]
mod semantics_tests;
pub mod shared_structures;
pub(crate) mod signature;
mod structures;
pub mod summary;
pub mod typing;
pub mod value_width;
pub mod variables;
pub mod variadic;
pub mod widths;

use std::collections::HashSet;
use std::time::Instant;
use velk_program::program::Program;
use velk_prototypes::prototypes;

use crate::lift;
use optimization::optimize;
use refs::Reference;
pub use summary::summary;
use velk_base::deadline::passed;
use velk_base::error::{Error, LiftError};
use velk_ir::ir::{FunctionIr, Stmt};
use velk_loader::loader::{Function, Image};
use velk_types::types::CType;

/// Bytes lifted for a function whose extent neither symbols nor scanning give.
pub const UNKNOWN_SIZE: u64 = 256;

#[derive(Debug, Clone)]
pub struct Analysis {
    /// Value-preserving parameter types recovered for direct calls to imports.
    pub import_parameters: std::collections::BTreeMap<u64, Vec<CType>>,
    /// Parameters unused by a callee's body, merged from its direct callers.
    pub unused_parameters: std::collections::BTreeMap<u64, prototypes::Prototype>,
    /// Recovered callee parameters that require a prototype under default promotions.
    pub callee_parameters: std::collections::BTreeMap<u64, Vec<CType>>,
    /// For a callee whose arguments a call passes in another order than it
    /// declares its parameters: the argument each parameter takes, in the
    /// order of the parameters.
    pub callee_orders: std::collections::BTreeMap<u64, Vec<usize>>,
    /// Predicate and dispatcher removals proved during analysis.
    pub simplification: crate::passes::deobfuscation::Simplification,
    pub ir: FunctionIr,
    pub references: Vec<Reference>,
}

impl Analysis {
    #[must_use]
    pub fn strings(&self) -> Vec<String> {
        self.references
            .iter()
            .filter_map(|r| r.text.clone())
            .collect()
    }
}

pub fn analyze(
    program: &Program,
    function: &Function,
    deadline: Option<Instant>,
) -> Result<Analysis, Error> {
    passed(deadline)?;
    let lifted = lift_function(program, function);
    passed(deadline)?;
    let lifted = match lifted {
        Ok(lifted) => lifted,
        Err(source) => {
            return Err(Error::Lift {
                addr: function.addr,
                source,
            });
        }
    };
    optimize(program, lifted, deadline)
}

fn float_return_slot(isa: velk_base::target::Isa) -> Option<u16> {
    match isa {
        velk_base::target::Isa::X86_64 => Some(velk_arch::arch::x86::XMM0),
        velk_base::target::Isa::AArch64 => Some(velk_arch::arch::aarch64::V0),
        velk_base::target::Isa::RiscV64 => Some(velk_arch::arch::riscv64::FA0),
        velk_base::target::Isa::Mips32 => Some(velk_arch::arch::mips32::F0),
        velk_base::target::Isa::Arm32
        | velk_base::target::Isa::I386
        | velk_base::target::Isa::Unsupported => None,
    }
}

/// Whether, without debug info, the function returns a float, and which:
/// every path to a return writes the float return register, and either
/// some path leaves the integer one as it came in, or every path writes it
/// before the float one. On x86-64 an untouched integer register means
/// nothing, and on `AArch64` it is the first argument, which a function
/// returning a float does not return. A float is a single when the last
/// write on every path that says computes or loads one.
#[cfg(test)]
pub(super) fn float_result(
    blocks: &[velk_ir::ir::Block],
    image: &Image,
    callee_float: &dyn Fn(u64) -> u8,
) -> Option<velk_types::types::Precision> {
    float_result_read(blocks, image, callee_float, false)
}

/// As `float_result`, for the function at `addr`. On MIPS the integer
/// return register is also the first a compiler takes for a value it needs
/// for a moment, so a function may write it after its float result is
/// set. There, a function is taken to return a float when a caller reads
/// the float return register after a call to it, before writing it: what
/// the caller reads is what the function left, as long as the function
/// writes that register or calls something, and so does not just keep
/// the caller's own value in it.
pub(super) fn float_result_of(
    blocks: &[velk_ir::ir::Block],
    program: &Program,
    addr: u64,
    callee_float: &dyn Fn(u64) -> u8,
) -> Option<velk_types::types::Precision> {
    let image = &program.image;
    let read = image.isa == velk_base::target::Isa::Mips32
        && program
            .float_readers
            .get_or_init(|| float_readers(program))
            .contains(&addr);
    float_result_read(blocks, image, callee_float, read)
}

/// The functions some caller reads the float return register after,
/// before the caller writes it or calls again, and the functions those
/// end by jumping to, which return for them.
fn float_readers(program: &Program) -> HashSet<u64> {
    let image = &program.image;
    use velk_ir::ir::Stmt;
    let Some(slot) = float_return_slot(image.isa) else {
        return HashSet::new();
    };
    let mut readers = HashSet::new();
    let mut forwards: Vec<(u64, u64)> = Vec::new();
    for function in image.functions.values() {
        let Some(size) = function.size.filter(|size| *size > 0 && *size <= 0x20000) else {
            continue;
        };
        let Ok(blocks) = lift::lift_with(program, function.addr, size, &HashSet::new(), &|_| {
            velk_loader::loader::Summary::default()
        }) else {
            continue;
        };
        for block in &blocks {
            let mut called = None;
            for stmt in &block.stmts {
                if let Stmt::Call {
                    kind,
                    target,
                    through: None,
                    ..
                } = stmt
                {
                    match (kind, target) {
                        (velk_types::types::CallKind::Invoke, Some(target)) => {
                            called = Some(*target)
                        }
                        (velk_types::types::CallKind::Tail, Some(target)) => {
                            forwards.push((function.addr, *target));
                            called = None;
                        }
                        _ => called = None,
                    }
                    continue;
                }
                let Some(target) = called else {
                    continue;
                };
                // A write of one half of the register keeps the other and
                // so reads it: that is no use of what the call left.
                if velk_ir::ir::visit::statement_registers(stmt)
                    .0
                    .contains(&slot)
                {
                    called = None;
                    continue;
                }
                let mut read = HashSet::new();
                for operand in stmt.operands() {
                    velk_ir::ir::visit::collect_reads(operand, &mut read);
                }
                if read.contains(&slot) {
                    readers.insert(target);
                }
            }
        }
    }
    loop {
        let before = readers.len();
        for (from, to) in &forwards {
            if readers.contains(from) {
                readers.insert(*to);
            }
        }
        if readers.len() == before {
            return readers;
        }
    }
}

fn float_result_read(
    blocks: &[velk_ir::ir::Block],
    image: &Image,
    callee_float: &dyn Fn(u64) -> u8,
    read_by_callers: bool,
) -> Option<velk_types::types::Precision> {
    use velk_ir::ir::{Expr, Stmt};
    use velk_types::types::Precision;
    let Some(slot) = float_return_slot(image.isa) else {
        return None;
    };
    if blocks.is_empty() {
        return None;
    }
    // Per block on entry: whether every path wrote the float register and
    // the integer one (a call writes both), whether every path wrote the
    // float one last, and the precision the last write to the float
    // register shows, when the paths agree.
    #[derive(Clone, Copy, PartialEq)]
    struct State {
        float: bool,
        int: bool,
        float_last: bool,
        precision: Option<Precision>,
    }
    let mut entry: Vec<Option<State>> = vec![None; blocks.len()];
    entry[0] = Some(State {
        float: false,
        int: false,
        float_last: false,
        precision: None,
    });
    // A push of the integer return register on entry, which only aligns
    // the stack: the pop that undoes it gives the register what it had.
    let sp = velk_arch::arch::stack_pointer(image.isa);
    let at_stack = |addr: &Expr| matches!(addr, Expr::Reg { index, .. } if *index == sp);
    let pushed = blocks[0]
        .stmts
        .iter()
        .take_while(|stmt| !matches!(stmt, Stmt::Call { .. }))
        .any(|stmt| {
            matches!(stmt, Stmt::Store { addr, value: Expr::Reg { index, .. }, width: 8, .. }
                if *index == velk_arch::arch::RETURN && at_stack(addr))
        });
    let mut work = vec![0];
    let mut returns = Vec::new();
    while let Some(index) = work.pop() {
        let mut state = entry[index].expect("visited");
        for stmt in &blocks[index].stmts {
            match stmt {
                Stmt::Assign {
                    dest,
                    value: Expr::Load { addr, width: 8, .. },
                    ..
                } if pushed && dest.index == velk_arch::arch::RETURN && at_stack(addr) => {}
                Stmt::Assign { dest, .. } if dest.index == velk_arch::arch::RETURN => {
                    state.int = true;
                    state.float_last = false;
                }
                Stmt::Assign { dest, value, .. } if dest.index == slot => {
                    state.float = true;
                    state.float_last = true;
                    state.precision = written_precision(value, slot);
                }
                Stmt::Call { .. } => {
                    let written = velk_ir::ir::visit::statement_registers(stmt).0;
                    if written.contains(&slot) {
                        state.float = false;
                        state.float_last = false;
                        state.precision = None;
                    }
                    if written.contains(&velk_arch::arch::RETURN) {
                        state.int = true;
                        state.float_last = false;
                    }
                    // A callee known to return a float gives this one.
                    let returned = match prototypes::called(image, stmt) {
                        Some(prototype) => prototype.ret.precision(),
                        None => match stmt {
                            Stmt::Call {
                                target: Some(target),
                                through: None,
                                ..
                            } => match callee_float(*target) {
                                4 => Some(Precision::Single),
                                8 => Some(Precision::Double),
                                _ => None,
                            },
                            _ => None,
                        },
                    };
                    if written.contains(&slot)
                        && let Some(precision) = returned
                    {
                        state.float = true;
                        state.float_last = true;
                        state.precision = Some(precision);
                    }
                }
                Stmt::Ret { .. } => returns.push(state),
                _ => {}
            }
        }
        for next in velk_ir::ir::cfg::block_successors(blocks, index) {
            let merged = match entry[next] {
                Some(old) => State {
                    float: old.float && state.float,
                    int: old.int && state.int,
                    float_last: old.float_last && state.float_last,
                    precision: if old.precision == state.precision {
                        old.precision
                    } else {
                        None
                    },
                },
                None => state,
            };
            if entry[next] != Some(merged) {
                entry[next] = Some(merged);
                work.push(next);
            }
        }
    }
    let floats = !returns.is_empty() && returns.iter().all(|state| state.float);
    let integer_unwritten_or_float_last =
        returns.iter().all(|state| !state.int || state.float_last);
    let single = returns
        .iter()
        .any(|state| state.precision == Some(Precision::Single))
        && returns
            .iter()
            .all(|state| state.precision != Some(Precision::Double));
    // What a caller reads is the function's own when it writes the
    // register or calls something that may.
    let left_by_function = read_by_callers
        && !returns.is_empty()
        && blocks.iter().flat_map(|block| &block.stmts).any(|stmt| {
            matches!(stmt, Stmt::Call { .. })
                || matches!(stmt, Stmt::Assign { dest, .. } if dest.index == slot)
        });
    ((floats && integer_unwritten_or_float_last) || left_by_function).then_some(if single {
        Precision::Single
    } else {
        Precision::Double
    })
}

/// The precision of the float a write to the vector register `slot` puts
/// in its low half: what an operation computes or a load reads. x86 merges
/// a single into the register's other bits, and `AArch64` clears them.
fn written_precision(value: &velk_ir::ir::Expr, slot: u16) -> Option<velk_types::types::Precision> {
    use velk_ir::ir::{BinOp, Expr};
    use velk_types::types::Precision;
    match value {
        Expr::Apply { op, .. } => op.result_precision(),
        Expr::Load { width: 4, .. } => Some(Precision::Single),
        Expr::Load { width: 8, .. } => Some(Precision::Double),
        Expr::Bin {
            op: BinOp::And | BinOp::Or,
            lhs,
            rhs,
        } => {
            let kept = |side: &Expr| match side {
                Expr::Const(_) => true,
                Expr::Bin { lhs, rhs, .. } => {
                    matches!(lhs.as_ref(), Expr::Reg { index, .. } if *index == slot)
                        && matches!(rhs.as_ref(), Expr::Const(_))
                }
                _ => false,
            };
            match (kept(lhs), kept(rhs)) {
                (true, false) => written_precision(rhs, slot),
                (false, true) => written_precision(lhs, slot),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Takes a jump through a pointer read from memory, or through a register
/// the block never sets, as a call that ends the function: a tail call, as
/// through a table of functions. A jump to an address the block computes
/// otherwise, as an unrecovered jump table's, stays a jump, as does one
/// made with the stack away from its height on entry.
fn tail_calls_through_pointers(
    blocks: &mut [velk_ir::ir::Block],
    switched: &HashSet<u64>,
    image: &Image,
) {
    use velk_ir::ir::Expr;
    let heights = crate::lift::stack_heights(blocks, image.isa);
    for (block, height) in blocks.iter_mut().zip(heights) {
        if switched.contains(&block.start) || height.is_some_and(|height| height != 0) {
            continue;
        }
        let Some(Stmt::BrIndirect { target, .. }) = block.stmts.last() else {
            continue;
        };
        // A copy of such a register is one too, as an argument moved aside
        // for the arguments the callee takes.
        let mut pointer = matches!(target, Expr::Load { .. });
        let mut copied = target;
        let mut earlier = block.stmts.iter().rev().skip(1);
        loop {
            if image.isa == velk_base::target::Isa::Arm32
                && let Expr::Bin {
                    op: velk_ir::ir::BinOp::And,
                    lhs,
                    rhs,
                } = copied
                && matches!(rhs.as_ref(), Expr::Const(0xffff_ffff | 0xffff_fffe))
            {
                copied = lhs;
                continue;
            }
            let Expr::Reg { index, .. } = copied else {
                break;
            };
            match earlier.find_map(|stmt| match stmt {
                Stmt::Assign { dest, value, .. } if dest.index == *index => Some(value),
                _ => None,
            }) {
                None | Some(Expr::Load { .. }) => {
                    pointer = true;
                    break;
                }
                Some(value) => copied = value,
            }
        }
        if !pointer {
            continue;
        }
        let through = target.clone();
        let at = block.stmts.pop().and_then(|stmt| stmt.origin());
        block.stmts.push(Stmt::Call {
            kind: velk_types::types::CallKind::Tail,
            target: None,
            through: Some(through),
            convention: velk_types::types::Convention::of(image.isa, image.format, image.go),
            args: None,
            floats_named: false,
            abi: None,
            clobbers: None,
            outputs: velk_ir::ir::fallback_call_outputs(
                velk_types::types::Convention::of(image.isa, image.format, image.go),
                None,
            ),
            via: None,
            at,
        });
        block.stmts.push(Stmt::Ret {
            value: Expr::reg(velk_arch::arch::RETURN, 64),
            at: None,
        });
    }
}

/// A landing pad receives the exception in the return register and the
/// handler selector in the next: its reads of them before writing them read
/// those.
fn receive_exceptions(
    blocks: &mut [velk_ir::ir::Block],
    pads: &HashSet<u64>,
    isa: velk_base::target::Isa,
) {
    let (exception, selector) = match isa {
        velk_base::target::Isa::I386 | velk_base::target::Isa::X86_64 => (0, 2),
        velk_base::target::Isa::AArch64 | velk_base::target::Isa::RiscV64 => (0, 1),
        velk_base::target::Isa::Mips32 => (2, 3),
        velk_base::target::Isa::Arm32 | velk_base::target::Isa::Unsupported => return,
    };
    for block in blocks
        .iter_mut()
        .filter(|block| pads.contains(&block.start))
    {
        let mut received = vec![
            (
                exception,
                velk_ir::ir::Expr::reg(velk_ir::ir::EXCEPTION, 64),
            ),
            (selector, velk_ir::ir::Expr::reg(velk_ir::ir::SELECTOR, 64)),
        ];
        for stmt in &mut block.stmts {
            velk_ir::ir::visit::replace_reads(stmt, &received);
            let written = velk_ir::ir::visit::statement_registers(stmt).0;
            received.retain(|(register, _)| !written.contains(register));
            if received.is_empty() {
                break;
            }
        }
    }
}

/// Drops the blocks no path from the entry reaches, unless an indirect jump
/// may reach any of them.
fn drop_unreached(blocks: &mut Vec<velk_ir::ir::Block>) {
    use velk_ir::ir::Stmt;
    if blocks.iter().any(|block| {
        matches!(
            block.stmts.last(),
            Some(Stmt::BrIndirect { .. } | Stmt::Br { target: None, .. })
        )
    }) {
        return;
    }
    let index: std::collections::HashMap<u64, usize> = blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    let mut seen = vec![false; blocks.len()];
    let mut pending = vec![0];
    while let Some(at) = pending.pop() {
        if at >= blocks.len() || std::mem::replace(&mut seen[at], true) {
            continue;
        }
        pending.extend(velk_ir::ir::cfg::normal_successors(
            blocks[at].stmts.last(),
            (at + 1 < blocks.len()).then_some(at + 1),
            |address| index.get(&address).copied(),
            velk_ir::ir::cfg::UnknownBranch::Fallthrough,
        ));
    }
    let mut position = 0;
    blocks.retain(|_| {
        position += 1;
        seen[position - 1]
    });
}

/// Drops the blocks of `reached`, those a path reached before optimizing,
/// that none does now: a branch folded to one way leaves the other dead.
/// Code no path reached to begin with, as a landing pad's the unwind
/// tables do not lead to, stays.
fn drop_folded_away(ir: &mut FunctionIr, reached: &HashSet<u64>) {
    if ir
        .blocks
        .iter()
        .any(|block| matches!(block.stmts.last(), Some(Stmt::BrIndirect { .. })))
    {
        return;
    }
    let now = velk_ir::ir::cfg::reached(ir);
    ir.blocks
        .retain(|block| now.contains(&block.start) || !reached.contains(&block.start));
}

/// Go code on x86-64 keeps xmm15 zero: it holds zero as a function starts
/// and after every call. It keeps the goroutine in r14 too, and reloading it
/// from thread-local storage after a call changes nothing.
fn initialize_go_registers(blocks: &mut [velk_ir::ir::Block], isa: velk_base::target::Isa) {
    if isa != velk_base::target::Isa::X86_64 {
        return;
    }
    for block in blocks.iter_mut() {
        block.stmts.retain(|stmt| {
            !matches!(stmt, velk_ir::ir::Stmt::Assign {
                dest: velk_ir::ir::RegRef { index: 14, width: 64 },
                value: velk_ir::ir::Expr::Load { addr, width: 8, .. },
                ..
            } if matches!(addr.as_ref(), velk_ir::ir::Expr::Bin {
                    op: velk_ir::ir::BinOp::Add,
                    lhs,
                    rhs,
                } if matches!(lhs.as_ref(), velk_ir::ir::Expr::Reg { index: velk_arch::arch::x86::FS_BASE, .. })
                    && matches!(rhs.as_ref(), velk_ir::ir::Expr::Const(0xffff_ffff_ffff_fff8))))
        });
    }
    let Some(first) = blocks.first_mut() else {
        return;
    };
    for half in [
        velk_arch::arch::x86::XMM0 + 30,
        velk_arch::arch::x86::XMM0 + 31,
    ] {
        first.stmts.insert(
            0,
            velk_ir::ir::Stmt::Assign {
                dest: velk_ir::ir::RegRef {
                    index: half,
                    width: 64,
                },
                value: velk_ir::ir::Expr::constant(0),
                at: None,
            },
        );
    }
}

/// Drops the check a Go function starts with, which compares the stack
/// pointer with the goroutine's stack limit and, when it runs low, calls the
/// runtime to grow the stack and starts the function again. It is no part
/// of what the function does. The blocks that grow the stack and restart
/// go too.
fn drop_stack_growth_check(blocks: &mut Vec<velk_ir::ir::Block>, image: &Image) {
    let grows = |target: u64| {
        image
            .functions
            .get(&target)
            .and_then(|function| function.name.as_deref())
            .is_some_and(|name| name.starts_with("runtime.morestack"))
    };
    let Some(entry) = blocks.first().map(|block| block.start) else {
        return;
    };
    let mut dropped = HashSet::new();
    for index in 0..blocks.len() {
        let Some(Stmt::Brif { target, .. }) = blocks[index].stmts.last() else {
            continue;
        };
        let target = *target;
        let Some(growth) = blocks.iter().position(|block| block.start == target) else {
            continue;
        };
        let calls_growth = blocks[growth]
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, Stmt::Call { target: Some(callee), .. } if grows(*callee)));
        let Some(next) = blocks.get(index + 1).map(|block| block.start) else {
            continue;
        };
        if !calls_growth {
            continue;
        }
        // What the check compares is read for it alone: the stack limit,
        // which AArch64 loads into a scratch register first, and for a
        // large frame the stack pointer less the frame.
        let Some(Stmt::Brif { lhs, rhs, .. }) = blocks[index].stmts.last() else {
            continue;
        };
        let sp = velk_arch::arch::stack_pointer(image.isa);
        let mut compared = std::collections::HashSet::new();
        velk_ir::ir::visit::collect_reads(lhs, &mut compared);
        velk_ir::ir::visit::collect_reads(rhs, &mut compared);
        compared.remove(&sp);
        let stmts = &mut blocks[index].stmts;
        let mut kept = stmts.len() - 1;
        while kept > 0
            && let Stmt::Assign { dest, value, .. } = &stmts[kept - 1]
            && compared.contains(&dest.index)
        {
            velk_ir::ir::visit::collect_reads(value, &mut compared);
            compared.remove(&sp);
            kept -= 1;
        }
        stmts.drain(kept..stmts.len() - 1);
        // The check falls through into the body.
        *blocks[index].stmts.last_mut().expect("a branch") = Stmt::Br {
            target: Some(next),
            at: None,
        };
        dropped.insert(growth);
        // The restart: arguments reloaded, then back to the entry.
        if let Some(next) = blocks.get(growth + 1)
            && matches!(next.stmts.last(), Some(Stmt::Br { target: Some(start), .. }) if *start == entry)
        {
            dropped.insert(growth + 1);
        }
    }
    let mut index = 0;
    blocks.retain(|_| {
        index += 1;
        !dropped.contains(&(index - 1))
    });
}

/// A function that only ever returns what the functions it calls return
/// returns as wide a value as they do, or nothing when they return nothing;
/// a library function's result, or one a constant moves, is of the type
/// its prototype gives it.
fn apply_call_return(ir: &mut FunctionIr, program: &Program) {
    let image = &program.image;
    use velk_ir::ir::{BinOp, Expr};
    use velk_types::types::CType;
    if ir.ret_type == CType::Void || velk_ir::ir::cfg::own_return(&ir.blocks).is_some() {
        return;
    }
    let mut width = None;
    for block in &ir.blocks {
        let [
            ..,
            call @ Stmt::Call { target, .. },
            Stmt::Ret { value, .. },
        ] = block.stmts.as_slice()
        else {
            if matches!(block.stmts.last(), Some(Stmt::Ret { .. })) {
                return;
            }
            continue;
        };
        let prototype = prototypes::called(image, call);
        let returned = match value {
            Expr::Reg { index, .. } => *index,
            Expr::Bin {
                op: BinOp::Add | BinOp::Sub,
                lhs,
                rhs,
            } if matches!(rhs.as_ref(), Expr::Const(_))
                && prototype.is_some_and(|prototype| prototype.ret.integer().is_some()) =>
            {
                match lhs.as_ref() {
                    Expr::Reg { index, .. } => *index,
                    _ => return,
                }
            }
            _ => return,
        };
        let returned_type = match (prototype, target) {
            (Some(prototype), _) => prototype.ret.clone(),
            (None, Some(target)) => match returned_type(program, *target) {
                Some(returned_type) => returned_type,
                None => return,
            },
            (None, None) => return,
        };
        let output = if returned_type == CType::Void {
            call.primary_call_output()
        } else {
            prototypes::scalar_call_output(call, &returned_type)
        };
        let Some(carried) = output.map(|output| output.dest.index) else {
            return;
        };
        if returned != carried || width.as_ref().is_some_and(|width| *width != returned_type) {
            return;
        }
        width = Some(returned_type);
    }
    match (width, &ir.ret_type) {
        // The calls' results go nowhere.
        (Some(CType::Void), _) => {
            ir.ret_type = CType::Void;
            for block in &mut ir.blocks {
                if let [.., Stmt::Call { .. }, Stmt::Ret { value, .. }] = block.stmts.as_mut_slice()
                {
                    *value = Expr::constant(0);
                }
            }
        }
        (Some(CType::Int { bytes, .. }), CType::Int { signed, .. }) => {
            ir.ret_type = CType::int(bytes, *signed);
        }
        (Some(CType::Int { .. }) | None, _) => {}
        (Some(given), _) => ir.ret_type = given,
    }
}

/// What the function at `addr` returns, as its own analysis decides: an
/// integer, or nothing; `None` for anything else, or for a function already
/// being analysed further up, as mutual tail calls are.
fn returned_type(program: &Program, addr: u64) -> Option<velk_types::types::CType> {
    let image = &program.image;
    thread_local! {
        static UNDER_WAY: std::cell::RefCell<HashSet<u64>> = Default::default();
        /// How many times a function already under way was asked for.
        static CUT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }
    let function = image.functions.get(&addr)?;
    if let Some(known) = program
        .returned_types
        .lock()
        .expect("returned types lock")
        .get(&addr)
    {
        return known.clone();
    }
    if !UNDER_WAY.with(|under_way| under_way.borrow_mut().insert(addr)) {
        CUT.set(CUT.get() + 1);
        return None;
    }
    let cut = CUT.get();
    let analysis = analyze(program, function, None);
    UNDER_WAY.with(|under_way| under_way.borrow_mut().remove(&addr));
    let returned = match analysis.map(|analysis| analysis.ir.ret_type) {
        Ok(velk_types::types::CType::Int { bytes, .. }) => {
            Some(velk_types::types::CType::int(bytes, false))
        }
        Ok(velk_types::types::CType::Void) => Some(velk_types::types::CType::Void),
        _ => None,
    };
    // An answer made while a function under way was left out holds only
    // below that function, so it is not kept.
    if CUT.get() == cut {
        program
            .returned_types
            .lock()
            .expect("returned types lock")
            .insert(addr, returned.clone());
    }
    returned
}

/// Gives a call whose callee's arguments are unknown, such as one through a
/// pointer, the argument registers the code sets up for it: up to the last
/// one written since the block's previous call and not used again before
/// the call, as a register holding scratch is. Loading through a register,
/// as a virtual call loads its table through the object, is no such use.
/// The argument registers a system call reads, when its number is known:
/// the number is the constant `number` gives for the convention's first
/// register, and the call is one whose argument count is known. The
/// registers pass no more arguments than there are of them.
/// The argument registers the system call `number` reads. `operation` is
/// what the block set its second argument to, when that is a constant:
/// some calls take fewer arguments for some operations.
pub(crate) fn system_call_arguments(
    convention: velk_types::types::Convention,
    number: u64,
    operation: Option<u64>,
) -> Option<&'static [u16]> {
    let registers = convention.arguments();
    let name = velk_prototypes::prototypes::syscalls::name(convention, number);
    let arity = match name.and_then(velk_prototypes::prototypes::syscalls::arity) {
        // futex(address, operation, value): waking takes no more, and
        // waiting takes a timeout. The operation's low bits say which.
        Some(_) if name == Some("futex") && operation.map(|op| op & 0x7f) == Some(1) => 3,
        Some(_) if name == Some("futex") && operation.map(|op| op & 0x7f) == Some(0) => 4,
        // The MIPS kernel takes no address for pipe: it returns the two
        // descriptors in v0 and v1.
        _ if convention == velk_types::types::Convention::SyscallMips && name == Some("pipe") => 0,
        Some(arity) => arity,
        // A MIPS system call takes four arguments in registers at most:
        // one whose count is not known is given them all, so that a
        // function that only makes the call keeps its parameters.
        None if convention == velk_types::types::Convention::SyscallMips => registers.len() - 1,
        None => return None,
    };
    registers.get(1..(arity + 1).min(registers.len()))
}

fn set_up_arguments(
    ir: &mut FunctionIr,
    types: Option<&velk_loader::loader::dwarf::FunctionTypes>,
) {
    // The registers an expression reads other than as the base of a load.
    fn used(expr: &velk_ir::ir::Expr, out: &mut HashSet<u16>) {
        use velk_ir::ir::{BinOp, Expr};
        match expr {
            Expr::Load { addr, .. } => match addr.as_ref() {
                Expr::Reg { .. } => {}
                Expr::Bin {
                    op: BinOp::Add,
                    lhs,
                    rhs,
                } if matches!(lhs.as_ref(), Expr::Reg { .. })
                    && matches!(rhs.as_ref(), Expr::Const(_)) => {}
                other => used(other, out),
            },
            Expr::Reg { index, .. } => {
                out.insert(*index);
            }
            other => {
                for child in velk_ir::ir::visit::children(other) {
                    used(child, out);
                }
            }
        }
    }
    let mut incoming: HashSet<u16> = ir.params.iter().map(|param| param.index).collect();
    if ir.convention == velk_types::types::Convention::Win64
        && let Some(types) = types.filter(|types| !abi::has_aggregate(types))
    {
        for (register, layout) in ir.convention.arguments().iter().zip(&types.param_layouts) {
            if layout.as_ref().is_ok_and(|layout| {
                matches!(layout.size, 1 | 2 | 4 | 8)
                    && matches!(
                        layout.kind,
                        velk_types::types::abi::LayoutKind::Integer
                            | velk_types::types::abi::LayoutKind::Boolean
                            | velk_types::types::abi::LayoutKind::Pointer
                    )
            }) {
                incoming.insert(*register);
            }
        }
    }
    // The constants each block leaves in registers after its last call,
    // and the registers it writes at all: a block that does not write a
    // register begins with what every block before it leaves alike. Only
    // the operation of a system call is looked up this way.
    type Constants = std::collections::HashMap<u16, u64>;
    let left: Vec<(Constants, HashSet<u16>)> = ir
        .blocks
        .iter()
        .map(|block| {
            let mut constants = Constants::new();
            let mut touched = HashSet::new();
            for stmt in &block.stmts {
                let writes = velk_ir::ir::visit::statement_registers(stmt).0;
                for register in &writes {
                    constants.remove(register);
                }
                touched.extend(writes);
                if let Stmt::Assign {
                    dest,
                    value: velk_ir::ir::Expr::Const(value),
                    ..
                } = stmt
                {
                    constants.insert(dest.index, *value);
                }
            }
            (constants, touched)
        })
        .collect();
    let mut entering: Vec<Vec<usize>> = vec![Vec::new(); ir.blocks.len()];
    for index in 0..ir.blocks.len() {
        for next in velk_ir::ir::cfg::block_successors(&ir.blocks, index) {
            entering[next].push(index);
        }
    }
    let carried = |block: usize, register: u16| -> Option<u64> {
        let Some((first, rest)) = entering[block].split_first() else {
            return None;
        };
        if block == 0 {
            return None;
        }
        let Some(value) = left[*first].0.get(&register).copied() else {
            return None;
        };
        rest.iter()
            .all(|other| left[*other].0.get(&register) == Some(&value))
            .then_some(value)
    };
    for (position, block) in ir.blocks.iter_mut().enumerate() {
        let mut written = if position == 0 && ir.convention == velk_types::types::Convention::Win64
        {
            incoming.clone()
        } else {
            HashSet::new()
        };
        // The registers the block has set to constants.
        let mut constants: std::collections::HashMap<u16, u64> = std::collections::HashMap::new();
        // Those it has written at all.
        let mut touched: HashSet<u16> = HashSet::new();
        for stmt in &mut block.stmts {
            touched.extend(velk_ir::ir::visit::statement_registers(stmt).0);
            let assigned = match stmt {
                Stmt::Assign {
                    dest,
                    value: velk_ir::ir::Expr::Const(value),
                    ..
                } => Some((dest.index, *value)),
                _ => None,
            };
            if !matches!(stmt, Stmt::Call { .. }) {
                for register in velk_ir::ir::visit::statement_registers(stmt).0 {
                    constants.remove(&register);
                }
                constants.extend(assigned);
            }
            // A declared call names what it reads; it keeps no argument
            // guessed from the writes before it.
            if stmt.has_declared_call() {
                written.clear();
                continue;
            }
            let Stmt::Call {
                kind,
                convention,
                args,
                through,
                ..
            } = stmt
            else {
                let mut reads = HashSet::new();
                for operand in stmt.operands() {
                    used(operand, &mut reads);
                }
                for read in reads {
                    written.remove(&read);
                }
                written.extend(velk_ir::ir::visit::statement_registers(stmt).0);
                continue;
            };
            // The register holding the callee's address is no argument.
            if let Some(through) = through {
                let mut read = HashSet::new();
                velk_ir::ir::visit::collect_reads(through, &mut read);
                written.retain(|register| !read.contains(register));
            }
            let registers = convention.arguments();
            let width = if matches!(
                convention,
                velk_types::types::Convention::Aapcs32
                    | velk_types::types::Convention::O32
                    | velk_types::types::Convention::SyscallMips
            ) {
                32
            } else {
                64
            };
            // A system call of a known number reads the arguments it
            // takes, whether or not the block set them.
            if *kind == velk_types::types::CallKind::Syscall
                && args.is_none()
                && let Some(number) = registers.first().and_then(|first| constants.get(first))
                && let Some(read) = system_call_arguments(
                    *convention,
                    *number,
                    registers.get(2).and_then(|second| {
                        constants.get(second).copied().or_else(|| {
                            (!touched.contains(second))
                                .then(|| carried(position, *second))
                                .flatten()
                        })
                    }),
                )
            {
                *args = Some(
                    registers[..1]
                        .iter()
                        .chain(read)
                        .map(|register| velk_ir::ir::Expr::reg(*register, width))
                        .collect(),
                );
            }
            constants.clear();
            if args.is_none()
                && let Some(last) = registers
                    .iter()
                    .rposition(|register| written.contains(register))
            {
                *args = Some(
                    registers[..=last]
                        .iter()
                        .map(|register| {
                            velk_ir::ir::Expr::reg(
                                *register,
                                if matches!(
                                    convention,
                                    velk_types::types::Convention::Aapcs32
                                        | velk_types::types::Convention::O32
                                ) {
                                    32
                                } else {
                                    64
                                },
                            )
                        })
                        .collect(),
                );
            }
            written.clear();
        }
    }
}

/// Drops the stack protector: the guard value copied into the frame on
/// entry, and the test before each return that calls the runtime to abort
/// when the copy no longer matches. Neither is part of what the function
/// does. The blocks only that test reached go too.
fn drop_stack_protector(ir: &mut FunctionIr, image: &Image) {
    use velk_ir::ir::Expr;
    let fails = |block: &velk_ir::ir::Block| {
        block.stmts.iter().any(|stmt| {
            matches!(stmt, Stmt::Call { target: Some(target), .. }
                if image.functions.get(target).and_then(|function| function.name.as_deref())
                    .is_some_and(|name| name.trim_start_matches('_') == "stack_chk_fail"))
        })
    };
    let failing: HashSet<u64> = ir
        .blocks
        .iter()
        .filter(|block| fails(block))
        .map(|block| block.start)
        .collect();
    if failing.is_empty() {
        return;
    }
    let sp = velk_arch::arch::stack_pointer(ir.isa);
    let in_frame = |expr: &Expr| match expr {
        Expr::Load { addr, .. } => {
            let mut read = HashSet::new();
            velk_ir::ir::visit::collect_reads(addr, &mut read);
            read.contains(&sp)
        }
        _ => false,
    };
    // The frame copy and the guard each test compares it with.
    let mut guarded: Vec<(Expr, Expr)> = Vec::new();
    for index in 0..ir.blocks.len() {
        let next = ir.blocks.get(index + 1).map(|block| block.start);
        let Some(Stmt::Brif {
            cond,
            lhs,
            rhs,
            target,
            ..
        }) = ir.blocks[index].stmts.last()
        else {
            continue;
        };
        let (copy, guard) = match (in_frame(lhs), in_frame(rhs)) {
            (true, false) => (lhs.clone(), rhs.clone()),
            (false, true) => (rhs.clone(), lhs.clone()),
            _ => continue,
        };
        let continues = match cond {
            velk_ir::ir::Cond::Ne if failing.contains(target) => next,
            velk_ir::ir::Cond::Eq if next.is_some_and(|next| failing.contains(&next)) => {
                Some(*target)
            }
            _ => continue,
        };
        let Some(continues) = continues else {
            continue;
        };
        *ir.blocks[index].stmts.last_mut().expect("a branch") = Stmt::Br {
            target: Some(continues),
            at: None,
        };
        guarded.push((copy, guard));
    }
    if guarded.is_empty() {
        return;
    }
    for block in &mut ir.blocks {
        block.stmts.retain(|stmt| {
            !matches!(stmt, Stmt::Store { addr, value, .. }
            if guarded.iter().any(|(copy, guard)| {
                matches!(copy, Expr::Load { addr: slot, .. } if slot.as_ref() == addr)
                    && guard == value
            }))
        });
    }
    // The failing blocks nothing reaches any more.
    loop {
        let reached: HashSet<usize> = (0..ir.blocks.len())
            .flat_map(|from| velk_ir::ir::cfg::block_successors(&ir.blocks, from))
            .collect();
        let before = ir.blocks.len();
        let mut position = 0;
        ir.blocks.retain(|block| {
            position += 1;
            position == 1 || reached.contains(&(position - 1)) || !failing.contains(&block.start)
        });
        if ir.blocks.len() == before {
            break;
        }
    }
}

/// Drops a value nothing reads that loads only from memory the program
/// cannot change, such as the jump table entry a switch no longer needs:
/// code, or constant data, at addresses that may take an index read from
/// the function's own frame. Other loads may touch a device and stay.
fn drop_dead_constant_reads(ir: &mut FunctionIr, image: &Image) {
    use velk_ir::ir::Expr;
    let constant = |address: u64| {
        image.section_at(address).is_some_and(|section| {
            section.executable
                || section.read_only
                || section.name.contains("rodata")
                || section.name.contains("rel.ro")
                || section.name.contains("__const")
        })
    };
    // Every load reads at a constant base inside such memory, plus offsets,
    // or in the function's own frame, as an index spilled there.
    let sp = velk_arch::arch::stack_pointer(ir.isa);
    fn constant_loads(expr: &Expr, constant: &dyn Fn(u64) -> bool, sp: u16) -> bool {
        match expr {
            Expr::Load { addr, .. } => {
                let mut base = None;
                let mut frame = false;
                let mut indexed = false;
                let mut terms = vec![addr.as_ref()];
                while let Some(term) = terms.pop() {
                    match term {
                        Expr::Bin {
                            op: velk_ir::ir::BinOp::Add,
                            lhs,
                            rhs,
                        } => terms.extend([lhs.as_ref(), rhs.as_ref()]),
                        Expr::Const(value) => base = Some(*value),
                        Expr::Reg { index, .. } if *index == sp => frame = true,
                        other if !constant_loads(other, constant, sp) => return false,
                        _ => indexed = true,
                    }
                }
                match (frame, base) {
                    (true, offset) => {
                        !indexed && offset.is_none_or(|offset| (offset as i64).abs() < 0x1_0000)
                    }
                    (false, base) => base.is_some_and(constant),
                }
            }
            other => velk_ir::ir::visit::children(other)
                .into_iter()
                .all(|child| constant_loads(child, constant, sp)),
        }
    }
    let live_in = velk_ir::ir::cfg::live_in(ir);
    for index in 0..ir.blocks.len() {
        let mut live = velk_ir::ir::cfg::live_out(ir, &live_in, index);
        let mut keep = vec![true; ir.blocks[index].stmts.len()];
        for (position, stmt) in ir.blocks[index].stmts.iter().enumerate().rev() {
            let (writes, reads) = velk_ir::ir::visit::statement_registers(stmt);
            if let Stmt::Assign { dest, value, .. } = stmt
                && !live.contains(&dest.index)
                && constant_loads(value, &constant, sp)
            {
                keep[position] = false;
                continue;
            }
            for written in &writes {
                live.remove(written);
            }
            live.extend(reads);
        }
        let mut position = 0;
        ir.blocks[index].stmts.retain(|_| {
            position += 1;
            keep[position - 1]
        });
    }
}

/// A function returning a structure too large for registers writes it
/// through a pointer its caller passes first and returns that pointer: the
/// first parameter is the result, no parameter of the source.
fn name_indirect_result(ir: &mut FunctionIr) {
    use velk_ir::ir::Expr;
    use velk_types::types::Convention;
    if ir.declared_signature.is_some() {
        return;
    }
    if !matches!(ir.convention, Convention::SysV | Convention::Win64) {
        return;
    }
    let first = ir.convention.arguments()[0];
    let Some(param) = ir.params.iter().position(|param| param.index == first) else {
        return;
    };
    let based = |addr: &Expr| match addr {
        Expr::Reg { index, .. } => *index == first,
        Expr::Bin { lhs, rhs, .. } => {
            matches!(lhs.as_ref(), Expr::Reg { index, .. } if *index == first)
                && matches!(rhs.as_ref(), Expr::Const(_))
        }
        _ => false,
    };
    let stmts = || ir.blocks.iter().flat_map(|block| &block.stmts);
    let returns_it = stmts()
        .filter_map(|stmt| match stmt {
            Stmt::Ret { value, .. } => Some(value),
            _ => None,
        })
        .all(|value| matches!(value, Expr::Reg { index, width: 64 } if *index == first));
    let writes_through =
        stmts().any(|stmt| matches!(stmt, Stmt::Store { addr, .. } if based(addr)));
    let returns = stmts().any(|stmt| matches!(stmt, Stmt::Ret { .. }));
    if returns && returns_it && writes_through {
        ir.params[param].name = "result".to_owned();
    }
}

/// Drops each value `AArch64` code leaves in x8, its indirect result
/// register, that no path reads before the register changes: a call reads
/// it unnamed only when its callee may return through memory, so a
/// compiler's scratch there, as a jump table's computed target, is dead
/// before calls of callees known to take no result address.
fn drop_unread_indirect_result(ir: &mut FunctionIr, program: &Program) {
    const INDIRECT: u16 = 8;
    if ir.isa != velk_base::target::Isa::AArch64 {
        return;
    }
    let reads = |expr: &velk_ir::ir::Expr| {
        let mut read = HashSet::new();
        velk_ir::ir::visit::collect_reads(expr, &mut read);
        read.contains(&INDIRECT)
    };
    // Whether x8's value is needed before the statement, given whether it
    // is after it. A call whose callee's summary takes no result address
    // reads it only where its expressions name it.
    let before = |stmt: &Stmt, after: bool| match stmt {
        _ if stmt.operands().into_iter().any(reads) => true,
        // A declared call reads x8 only for the result its declaration
        // returns through memory.
        Stmt::Call { abi: Some(_), .. } if !stmt.declared_call_reads().contains(&INDIRECT) => {
            after && !stmt.call_clobbers().contains(&INDIRECT)
        }
        Stmt::Call {
            target: Some(target),
            args: Some(_),
            abi: None,
            ..
        } if !summary::summary(program, *target).indirect_result => {
            after && !stmt.call_clobbers().contains(&INDIRECT)
        }
        _ => {
            let (writes, read) = velk_ir::ir::visit::statement_registers(stmt);
            read.contains(&INDIRECT) || (after && !writes.contains(&INDIRECT))
        }
    };
    let count = ir.blocks.len();
    let successors: Vec<Vec<usize>> = (0..count)
        .map(|index| velk_ir::ir::cfg::successors(ir, index))
        .collect();
    let out = |live: &[bool], index: usize| {
        velk_ir::ir::cfg::opaque(&ir.blocks[index])
            || successors[index].iter().any(|next| live[*next])
    };
    let mut live = vec![false; count];
    loop {
        let mut changed = false;
        for index in (0..count).rev() {
            let entry = ir.blocks[index]
                .stmts
                .iter()
                .rev()
                .fold(out(&live, index), |after, stmt| before(stmt, after));
            if entry && !live[index] {
                live[index] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let outs: Vec<bool> = (0..count).map(|index| out(&live, index)).collect();
    for (block, mut after) in ir.blocks.iter_mut().zip(outs) {
        let mut dead = Vec::new();
        for (position, stmt) in block.stmts.iter().enumerate().rev() {
            if matches!(stmt, Stmt::Assign { dest, .. } if dest.index == INDIRECT) && !after {
                dead.push(position);
            }
            after = before(stmt, after);
        }
        for position in dead {
            block.stmts.remove(position);
        }
    }
}

/// The function's IR before any optimization pass, with its recovered signature.
struct Lifted {
    ir: FunctionIr,
    has_jump_tables: bool,
    types: Option<velk_loader::loader::dwarf::FunctionTypes>,
}

/// Folds the cases of jump tables back into their functions where the
/// prologue scan took a case, which follows a return like a new function
/// would, for a function start. Each pass widens the functions it merges,
/// which may expose further tables.
pub fn absorb_jump_table_cases(program: &mut Program) {
    for _ in 0..4 {
        let functions: Vec<_> = program
            .image
            .functions
            .values()
            .filter(|function| {
                function
                    .sources
                    .contains(&velk_loader::loader::NameSource::Prologue)
            })
            .collect();
        let found = velk_base::parallel::map(&functions, |function| {
            let mut cases = HashSet::new();
            let size = function.size.unwrap_or(UNKNOWN_SIZE);
            // Function extents are still settling, so no callee is summarized yet.
            let Ok(blocks) =
                lift::lift_with(program, function.addr, size, &HashSet::new(), &|_| {
                    velk_loader::loader::Summary::default()
                })
            else {
                return cases;
            };
            let reach = function.addr..function.addr.saturating_add(0x1_0000);
            for table in jump_table::recover(&blocks, program, reach) {
                cases.extend(
                    table
                        .targets()
                        .into_iter()
                        .filter(|target| *target != function.addr),
                );
            }
            cases
        });
        let mut cases = HashSet::new();
        for found in found {
            cases.extend(found);
        }
        if !program
            .image
            .drop_scanned_starts(&cases, crate::lift::scan(program.image.isa))
        {
            return;
        }
    }
}

/// The results the function at `addr` returns past its stack arguments,
/// under Go's assembly ABI, as it finds them when it returns.
fn stack_results(program: &Program, addr: u64) -> Vec<velk_ir::ir::Expr> {
    let image = &program.image;
    let convention = crate::lift::convention_of(image, addr);
    let Some(start) = convention.stack_arguments() else {
        return Vec::new();
    };
    let sp = velk_arch::arch::stack_pointer(image.isa);
    summary::summary(program, addr)
        .stack_results
        .iter()
        .take_while(|(_, width)| *width != 0)
        .map(|(offset, width)| velk_ir::ir::Expr::Load {
            addr: Box::new(velk_ir::ir::Expr::bin(
                velk_ir::ir::BinOp::Add,
                velk_ir::ir::Expr::reg(sp, 64),
                velk_ir::ir::Expr::Const(start as u64 + u64::from(*offset)),
            )),
            width: *width,
            signed: false,
        })
        .collect()
}

fn landing_pads(image: &Image, extent: std::ops::Range<u64>) -> Vec<(u64, Vec<(u64, u64)>)> {
    image.landing_pads_of(extent)
}

fn exception_starts(
    landing_pads: &[(u64, Vec<(u64, u64)>)],
    extent: std::ops::Range<u64>,
) -> HashSet<u64> {
    landing_pads
        .iter()
        .flat_map(|(_, sites)| sites.iter().map(|(_, end)| *end))
        .chain(landing_pads.iter().map(|(pad, _)| *pad))
        .filter(|address| extent.contains(address))
        .collect()
}

/// Takes a call to leave alone the argument and temporary registers the
/// code reads after it before writing them.
///
/// The convention lets a callee change those registers, and none of them
/// returns a value. Compiled code reads one after a call only where the
/// compiler knows the callee and that it leaves the register as it was,
/// which it does for the functions of its own module. Here the callee of
/// a call through a pointer is not known, and the summary of a known one
/// may say more than the compiler found, as when it calls through a
/// pointer itself; the read says what the compiler knew.
fn keep_registers_read_after_calls(blocks: &mut [velk_ir::ir::Block]) {
    use velk_ir::ir::Stmt;
    use velk_types::types::{CallKind, Convention, Registers};
    // a0 to a3, t0 to t9 and at.
    let candidates: Registers = (2..=15).chain([24]).collect();
    let unknown = |stmt: &Stmt| {
        matches!(
            stmt,
            Stmt::Call {
                kind: CallKind::Invoke,
                convention: Convention::O32,
                ..
            }
        ) && !stmt.has_declared_call()
    };
    if !blocks.iter().flat_map(|block| &block.stmts).any(unknown) {
        return;
    }
    // The candidates a statement reads, other than as what a call or a
    // return passes on, and those it writes.
    let reads = |stmt: &Stmt| -> Registers {
        if matches!(stmt, Stmt::Call { .. } | Stmt::Ret { .. }) {
            return Registers::default();
        }
        let mut read = HashSet::new();
        for operand in stmt.operands() {
            velk_ir::ir::visit::collect_reads(operand, &mut read);
        }
        read.into_iter()
            .filter(|register| candidates.contains(*register))
            .collect()
    };
    let writes = |stmt: &Stmt| -> Registers {
        velk_ir::ir::visit::statement_registers(stmt)
            .0
            .into_iter()
            .filter(|register| candidates.contains(*register))
            .collect()
    };
    // The registers read before they are written from `position` on in
    // a block, given those read after it.
    let live_from = |block: &velk_ir::ir::Block, position: usize, after: Registers| {
        let mut live = after;
        for stmt in block.stmts[position..].iter().rev() {
            live = Registers(live.0 & !writes(stmt).0 | reads(stmt).0);
        }
        live
    };
    let successors: Vec<Vec<usize>> = (0..blocks.len())
        .map(|index| velk_ir::ir::cfg::block_successors(blocks, index))
        .collect();
    // A call that keeps a register lets a read after it reach the calls
    // before it: once more for each call found to keep one.
    while {
        let mut entering = vec![Registers::default(); blocks.len()];
        loop {
            let mut changed = false;
            for index in (0..blocks.len()).rev() {
                let after = successors[index]
                    .iter()
                    .fold(Registers::default(), |all, next| {
                        Registers(all.0 | entering[*next].0)
                    });
                let live = live_from(&blocks[index], 0, after);
                if live != entering[index] {
                    entering[index] = live;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let mut found = false;
        for index in 0..blocks.len() {
            let after = successors[index]
                .iter()
                .fold(Registers::default(), |all, next| {
                    Registers(all.0 | entering[*next].0)
                });
            for position in 0..blocks[index].stmts.len() {
                if !unknown(&blocks[index].stmts[position]) {
                    continue;
                }
                let kept = live_from(&blocks[index], position + 1, after);
                if kept.0 == 0 {
                    continue;
                }
                if let Stmt::Call {
                    convention,
                    clobbers,
                    ..
                } = &mut blocks[index].stmts[position]
                {
                    let changed: Registers =
                        convention.clobbered_by(*clobbers).into_iter().collect();
                    if changed.0 & kept.0 != 0 {
                        *clobbers = Some(Registers(changed.0 & !kept.0));
                        found = true;
                    }
                }
            }
        }
        found
    } {}
}

/// The jump tables of `blocks`. On MIPS a table's address may be kept in a
/// frame slot, which is read as the address once the tables found so far
/// say where the other jumps through a register go: then the tables are
/// looked for again.
fn recover_tables(
    program: &Program,
    blocks: &mut [velk_ir::ir::Block],
    extent: std::ops::Range<u64>,
) -> Vec<jump_table::Recovered> {
    let image = &program.image;
    let mut tables = jump_table::recover(blocks, program, extent.clone());
    if image.isa == velk_base::target::Isa::Mips32 {
        for _ in 0..4 {
            let known: Vec<(u64, Vec<u64>)> = tables
                .iter()
                .map(|table| (table.block_start, table.targets()))
                .collect();
            if !lift::mips32::fold_table_slots(image, blocks, &HashSet::new(), &known) {
                break;
            }
            tables = jump_table::recover(blocks, program, extent.clone());
        }
    }
    tables
}

fn lift_function(program: &Program, function: &Function) -> Result<Lifted, LiftError> {
    let image = &program.image;
    let size = function.size.unwrap_or(UNKNOWN_SIZE);
    let extent = function.addr..function.addr.saturating_add(size);
    let landing_pads = landing_pads(image, extent.clone());
    let pads: HashSet<u64> = landing_pads.iter().map(|(pad, _)| *pad).collect();
    let starts = exception_starts(&landing_pads, extent.clone());
    let mut blocks = match lift::lift(program, function.addr, size, &starts) {
        Ok(blocks) => blocks,
        Err(error) => return Err(error),
    };
    let recover =
        |blocks: &mut Vec<velk_ir::ir::Block>| recover_tables(program, blocks, extent.clone());
    let mut tables = recover(&mut blocks);
    // Cases start blocks of their own, which may hold further tables.
    let mut targets: HashSet<u64> = starts;
    for _ in 0..4 {
        let found: HashSet<u64> = tables
            .iter()
            .flat_map(jump_table::Recovered::targets)
            .collect();
        if found.is_subset(&targets) {
            break;
        }
        targets.extend(found);
        blocks = match lift::lift(program, function.addr, size, &targets) {
            Ok(blocks) => blocks,
            Err(error) => return Err(error),
        };
        tables = recover(&mut blocks);
    }
    if image.go {
        drop_stack_growth_check(&mut blocks, image);
        initialize_go_registers(&mut blocks, image.isa);
    }
    receive_exceptions(&mut blocks, &pads, image.isa);
    let switched: HashSet<u64> = tables.iter().map(|table| table.block_start).collect();
    tail_calls_through_pointers(&mut blocks, &switched, image);
    indirect::resolve(&mut blocks, &landing_pads, program);
    if image.isa == velk_base::target::Isa::Mips32 {
        keep_registers_read_after_calls(&mut blocks);
    }
    let types = velk_loader::loader::dwarf::function_types(image, function.addr);
    let declared_signature = types.as_ref().and_then(abi::declaration);
    // A function returning a float returns it in xmm0 or v0.
    let inferred = if types.is_none() {
        crate::lift::pairs32::definition_types(program, function.addr)
    } else {
        None
    };
    let runtime = go_types::runtime(image, function.addr);
    let declared = types
        .as_ref()
        .and_then(|types| types.ret.as_ref())
        .or_else(|| inferred.as_ref().map(|(_, ret)| ret))
        .or_else(|| runtime.map(|prototype| &prototype.ret));
    if matches!(
        image.isa,
        velk_base::target::Isa::I386
            | velk_base::target::Isa::Arm32
            | velk_base::target::Isa::Mips32
    ) && declared.is_some_and(crate::lift::pairs32::wide)
    {
        let (low, high) = match (image.isa, crate::lift::pairs32::high_first(image)) {
            (velk_base::target::Isa::I386, _) => (0, 2),
            (_, true) => (1, 0),
            (_, false) => (0, 1),
        };
        for stmt in blocks.iter_mut().flat_map(|block| &mut block.stmts) {
            if let Stmt::Ret { value, .. } = stmt {
                *value = crate::lift::pairs32::join(
                    velk_ir::ir::Expr::reg(low, 32),
                    velk_ir::ir::Expr::reg(high, 32),
                );
            }
        }
    }
    // A function of Go's assembly ABI returns what it writes past its
    // arguments.
    let stack_results = stack_results(program, function.addr);
    let float_return = match declared {
        Some(ret) => ret.precision(),
        None if !stack_results.is_empty() => None,
        None => float_result_of(&blocks, program, function.addr, &|target| {
            summary::summary(program, target).float_return
        }),
    };
    // Without debug info, a function whose callers all ignore what is left
    // in the return register returns nothing either. A linkage stub returns
    // what the library function does, whatever these callers make of it.
    // So does one that returns on some path with the register unset.
    // A Go function returns as many values as its callers read.
    let further =
        if (image.go || declared.is_none()) && float_return.is_none() && stack_results.is_empty() {
            results::further_results(program, function.addr)
        } else {
            0
        };
    // A Go method returns what the method table of its type says.
    let listed = if float_return.is_none() && stack_results.is_empty() {
        results::method_results(image, function.addr)
    } else {
        None
    };
    let ignored = declared.is_none()
        && float_return.is_none()
        && stack_results.is_empty()
        && further == 0
        && !function
            .sources
            .contains(&velk_loader::loader::NameSource::Plt)
        && match listed {
            Some(results) => results == 0,
            None => {
                results::ignored_by_callers(program, function.addr)
                    || results::returns_unset(
                        &blocks,
                        crate::lift::convention_of(image, function.addr),
                    )
            }
        };
    // A function the debug info says returns nothing returns no register.
    if declared == Some(&velk_types::types::CType::Void) || ignored {
        for stmt in blocks.iter_mut().flat_map(|block| &mut block.stmts) {
            if let velk_ir::ir::Stmt::Ret { value, .. } = stmt {
                *value = velk_ir::ir::Expr::constant(0);
            }
        }
    }
    if let (Some(precision), Some(slot)) = (float_return, float_return_slot(image.isa)) {
        for stmt in blocks.iter_mut().flat_map(|block| &mut block.stmts) {
            if let velk_ir::ir::Stmt::Ret { value, .. } = stmt {
                *value = velk_ir::ir::Expr::reg(slot, precision.bits());
            }
        }
    }
    if further > 0 {
        let convention = velk_types::types::Convention::of(image.isa, image.format, image.go);
        let returned: Vec<velk_ir::ir::Expr> = convention.results()[..=further]
            .iter()
            .map(|register| velk_ir::ir::Expr::reg(*register, 64))
            .collect();
        for stmt in blocks.iter_mut().flat_map(|block| &mut block.stmts) {
            if let velk_ir::ir::Stmt::Ret { value, .. } = stmt
                && matches!(value, velk_ir::ir::Expr::Reg { .. })
            {
                *value = velk_ir::ir::Expr::Apply {
                    op: velk_ir::ir::Operation::Results,
                    args: returned.clone(),
                };
            }
        }
    }
    if let Some(Ok(binding)) = declared_signature.as_ref().map(|signature| &signature.abi) {
        let returned = match binding.result.as_ref().map(|value| &value.passing) {
            Some(velk_types::types::Passing::Direct(pieces)) => {
                let values: Option<Vec<_>> = pieces
                    .iter()
                    .map(|piece| match piece.location {
                        velk_types::types::AbiLocation::Register(register) => {
                            Some(velk_ir::ir::Expr::reg(register, 64))
                        }
                        velk_types::types::AbiLocation::Stack(_) => None,
                    })
                    .collect();
                values.map(|args| velk_ir::ir::Expr::Apply {
                    op: velk_ir::ir::Operation::Results,
                    args,
                })
            }
            Some(velk_types::types::Passing::Indirect {
                returned_pointer, ..
            }) => Some(returned_pointer.map_or_else(
                || velk_ir::ir::Expr::constant(0),
                |register| velk_ir::ir::Expr::reg(register, 64),
            )),
            None => Some(velk_ir::ir::Expr::constant(0)),
        };
        if let Some(returned) = returned {
            for stmt in blocks.iter_mut().flat_map(|block| &mut block.stmts) {
                if let velk_ir::ir::Stmt::Ret { value, .. } = stmt {
                    *value = returned.clone();
                }
            }
        }
    }
    // The signature reads the returns as they now are, and the cases
    // through the switches.
    jump_table::apply(&mut blocks, &tables);
    jump_table::drop_data(&mut blocks, &tables, &landing_pads);
    // Without landing pads, code no path reaches is dead; so is a linkage
    // stub's code for binding its import on first use.
    if image.go
        || (landing_pads.is_empty() && image.exception_handlers.is_empty())
        || function
            .sources
            .contains(&velk_loader::loader::NameSource::Plt)
    {
        drop_unreached(&mut blocks);
    }
    let mut signature = signature::recover_with(
        &blocks,
        &landing_pads,
        image.isa,
        crate::lift::convention_of(image, function.addr),
        image.go,
        &|stmt| prototypes::called(image, stmt),
    );
    if function
        .sources
        .contains(&velk_loader::loader::NameSource::Call)
        || (image.isa == velk_base::target::Isa::I386
            && signature.params.is_empty()
            && signature.stack.is_empty())
    {
        signature::add_register_parameters(
            &mut signature,
            &blocks,
            &landing_pads,
            image.isa,
            crate::lift::convention_of(image, function.addr),
        );
    }
    // Go lists the registers that pass a function's arguments: one read
    // past them, as one handed on to a callee is, is no parameter.
    if let Some(listed) = velk_loader::loader::go::argument_registers(image, function.addr) {
        let arguments = crate::lift::convention_of(image, function.addr).arguments();
        signature.params.retain(|param| {
            param.name == "closure"
                || arguments
                    .iter()
                    .position(|register| *register == param.index)
                    .is_none_or(|position| position < listed)
        });
    }
    // Read only now, the results are no arguments to the signature.
    if let Some(first) = stack_results.first() {
        let returned = match stack_results.as_slice() {
            [only] => only.clone(),
            all => velk_ir::ir::Expr::Apply {
                op: velk_ir::ir::Operation::Results,
                args: all.to_vec(),
            },
        };
        for stmt in blocks.iter_mut().flat_map(|block| &mut block.stmts) {
            if let velk_ir::ir::Stmt::Ret { value, .. } = stmt {
                *value = returned.clone();
            }
        }
        // Go's wider results are mostly `int` and `int32`, a byte one a `bool`.
        if let velk_ir::ir::Expr::Load { width, .. } = first {
            signature.ret = velk_types::types::CType::int(*width, *width > 1);
        }
    }
    // The arguments past the registers follow the register ones; with
    // registers left free, they are one structure.
    let mut structures = Vec::new();
    let stack_params = match (signature.aggregate, signature.stack.first()) {
        (true, Some(first)) => {
            let position = signature.params.len();
            let name = format!(
                "{}_a{position}",
                velk_types::types::structure_prefix(function.name.as_deref(), function.addr)
            );
            structures.push(velk_types::types::Structure {
                name: name.clone(),
                fields: signature
                    .stack
                    .iter()
                    .map(|offset| ((offset - first) as u64, velk_types::types::CType::I64))
                    .collect(),
                size: None,
                elements: Vec::new(),
            });
            vec![velk_types::types::StackParam {
                offset: *first,
                size: 8 * signature.stack.len() as u64,
                name: format!("a{position}"),
                ty: velk_types::types::CType::Named(format!("struct {name}")),
                position,
            }]
        }
        _ => signature
            .stack
            .iter()
            .enumerate()
            .map(|(slot, offset)| {
                let position = signature.params.len() + slot;
                // Only the low bytes of a packed argument are read, as they are.
                let ty = match signature.stack_widths.get(slot) {
                    Some(width) if *width < 8 => velk_types::types::CType::int(*width, false),
                    _ => velk_types::types::CType::I64,
                };
                velk_types::types::StackParam {
                    offset: *offset,
                    size: u64::from(velk_arch::arch::pointer_bytes(image.isa)),
                    name: format!("a{position}"),
                    ty,
                    position,
                }
            })
            .collect(),
    };
    let mut ir = FunctionIr {
        isa: image.isa,
        convention: crate::lift::convention_of(image, function.addr),
        params: signature.params,
        declared_signature,
        stack_params,
        stack_spills: velk_loader::loader::go::stack_spills(image, function.addr),
        debug_globals: types
            .as_ref()
            .map(|types| types.globals.clone())
            .unwrap_or_default(),
        debug_registers: types
            .as_ref()
            .map(|types| types.registers.clone())
            .unwrap_or_default(),
        debug_locals: types
            .as_ref()
            .map(|types| types.locals.clone())
            .unwrap_or_default(),
        variadic: false,
        ret_type: match float_return {
            _ if ignored => velk_types::types::CType::Void,
            Some(precision) => velk_types::types::CType::Named(
                match precision {
                    velk_types::types::Precision::Single => "float",
                    velk_types::types::Precision::Double => "double",
                }
                .to_owned(),
            ),
            None => inferred.map_or(signature.ret, |(_, ret)| ret),
        },
        accesses: signature.accesses,
        members: Vec::new(),
        definitions: Vec::new(),
        structures,
        signed_params: signature.signed.into_iter().collect(),
        landing_pads,
        pointer_values: Vec::new(),
        saved_slots: Vec::new(),
        frame_bottom: 0,
        entry_alignment: entry_alignment(image, function.addr),
        callee_signatures: Default::default(),
        big_endian: image.byte_order() == Some(object::Endianness::Big),
        callee_results: Default::default(),
        callee_float_returns: Default::default(),
        listed_callees: Default::default(),
        callee_floats: Default::default(),
        value_types: std::collections::BTreeMap::new(),
        variable_registers: std::collections::BTreeMap::new(),
        addr: function.addr,
        name: function.name.clone(),
        size,
        blocks,
    };
    if let Some(Ok(binding)) = ir
        .declared_signature
        .as_ref()
        .map(|signature| &signature.abi)
        && let Some(velk_types::types::ValueAbi {
            passing:
                velk_types::types::Passing::Indirect {
                    pointer: velk_types::types::AbiLocation::Register(register),
                    returned_pointer,
                },
            ..
        }) = &binding.result
    {
        if !ir.params.iter().any(|param| param.index == *register) {
            let mut position = ir.params.len();
            while ir
                .params
                .iter()
                .any(|param| param.name == format!("a{position}"))
            {
                position += 1;
            }
            ir.params.push(velk_types::types::Param {
                index: *register,
                name: format!("a{position}"),
                ty: velk_types::types::CType::U64,
            });
        }
        if returned_pointer.is_none() {
            ir.ret_type = velk_types::types::CType::Void;
        }
    }
    go_types::apply_runtime_signature(&mut ir, image);
    Ok(Lifted {
        ir,
        has_jump_tables: !tables.is_empty(),
        types,
    })
}

/// The stack pointer's alignment on entry to the function at `addr`. The
/// kernel enters an ELF executable at its entry point with the stack pointer
/// at the argument count, which the x86-64 ABI aligns to 16 bytes; a raw
/// image's entry point is entered however its loader chose. Every other
/// function is called as its convention says.
fn entry_alignment(
    image: &velk_loader::loader::Image,
    addr: u64,
) -> Option<velk_types::types::EntryAlignment> {
    use velk_base::target::{Format, Isa};
    if image.entry == Some(addr) {
        match image.format {
            Format::Raw => return None,
            Format::Elf if image.isa == Isa::X86_64 => {
                return Some(velk_types::types::EntryAlignment {
                    residue: 0,
                    modulus: 16,
                });
            }
            _ => {}
        }
    }
    crate::lift::convention_of(image, addr).entry_alignment()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use velk_base::target::Isa;
    use velk_ir::ir::Stmt;
    use velk_loader::loader::Image;

    #[test]
    fn explicit_scalar_return_types_take_precedence_over_pointer_producer_inference() {
        use velk_ir::ir::{CallOutput, Expr, FunctionIr, RegRef, VARIABLE_BASE};
        use velk_types::types::{AbiProfile, CType, Convention, Param};
        for ret in [Some(CType::U64), None] {
            let mut program =
                velk_program::program::Program::new(Image::from_code(Isa::AArch64, 0, Vec::new()));
            program.image.imports.insert(0x1000, "memcpy".to_owned());
            let mut ir = FunctionIr::single_block(
                Isa::AArch64,
                vec![
                    Stmt::Call {
                        kind: velk_types::types::CallKind::Invoke,
                        target: None,
                        through: Some(Expr::Load {
                            addr: Box::new(Expr::Const(0x1000)),
                            width: 8,
                            signed: false,
                        }),
                        convention: Convention::Aapcs64,
                        args: Some(vec![Expr::reg(0, 64), Expr::reg(1, 64), Expr::reg(2, 64)]),
                        floats_named: true,
                        abi: None,
                        outputs: vec![CallOutput {
                            register: 0,
                            dest: RegRef {
                                index: VARIABLE_BASE,
                                width: 64,
                            },
                        }],
                        clobbers: Some([0].into_iter().collect()),
                        via: None,
                        at: None,
                    },
                    Stmt::Store {
                        addr: Expr::reg(3, 64),
                        value: Expr::reg(2, 64),
                        width: 8,
                        at: None,
                    },
                    Stmt::Ret {
                        value: Expr::reg(VARIABLE_BASE, 64),
                        at: None,
                    },
                ],
            );
            ir.name = Some("copy_and_note".to_owned());
            ir.ret_type = CType::I64;
            ir.params = vec![
                Param {
                    index: 0,
                    name: "dst".to_owned(),
                    ty: CType::pointer_to(CType::Void),
                },
                Param {
                    index: 1,
                    name: "src".to_owned(),
                    ty: CType::pointer_to(CType::Void),
                },
                Param {
                    index: 2,
                    name: "n".to_owned(),
                    ty: CType::U64,
                },
                Param {
                    index: 3,
                    name: "count".to_owned(),
                    ty: CType::pointer_to(CType::U64),
                },
            ];
            let types = velk_loader::loader::dwarf::FunctionTypes {
                globals: Vec::new(),
                params: Vec::new(),
                ret: ret.clone(),
                ret_aggregate_size: None,
                param_aggregate_sizes: Vec::new(),
                variadic: false,
                members: Vec::new(),
                definitions: Vec::new(),
                locals: Vec::new(),
                registers: Vec::new(),
                param_layouts: Vec::new(),
                ret_layout: Ok(None),
                abi_profile: Ok(AbiProfile::Aapcs64),
                source: velk_types::types::calls::FunctionSource {
                    function: velk_types::types::calls::TypeSource { unit: 0, die: 0 },
                    parameters: Vec::new(),
                    result: None,
                },
            };
            assert!(super::abi::declaration(&types).is_none());
            let analyzed = super::optimize(
                &program,
                super::Lifted {
                    ir,
                    has_jump_tables: false,
                    types: Some(types),
                },
                None,
            )
            .unwrap();
            let expected = ret.unwrap_or_else(|| CType::pointer_to(CType::Void));
            assert_eq!(analyzed.ir.ret_type, expected);
        }
    }

    #[test]
    fn a_register_read_after_a_call_is_one_the_call_keeps() {
        use velk_ir::ir::{BinOp, Block, Expr, RegRef};
        use velk_types::types::{CallKind, Convention};
        let call = |args: Option<Vec<Expr>>| Stmt::Call {
            kind: CallKind::Invoke,
            target: None,
            through: Some(Expr::reg(16, 32)),
            convention: Convention::O32,
            args,
            floats_named: false,
            abi: None,
            outputs: velk_ir::ir::fallback_call_outputs(Convention::O32, None),
            clobbers: None,
            via: None,
            at: None,
        };
        let assign = |register: u16, value: Expr| Stmt::Assign {
            dest: RegRef {
                index: register,
                width: 64,
            },
            value,
            at: None,
        };
        let ret = Stmt::Ret {
            value: Expr::reg(0, 32),
            at: None,
        };
        // The registers the first call of `after` a call is taken to
        // change, among a1 and a2.
        let changed = |after: Vec<Stmt>| {
            let mut stmts = vec![call(Some(Vec::new()))];
            stmts.extend(after);
            let mut blocks = vec![Block {
                start: 0x1000,
                stmts,
            }];
            super::keep_registers_read_after_calls(&mut blocks);
            let Stmt::Call { clobbers, .. } = &blocks[0].stmts[0] else {
                panic!("a call");
            };
            let set = Convention::O32.clobbered_by(*clobbers);
            (set.contains(&3), set.contains(&4))
        };
        // call; s1 = a1 + 1: the code counts on a1, not on a2.
        let read = assign(17, Expr::bin(BinOp::Add, Expr::reg(3, 32), Expr::Const(1)));
        assert_eq!(changed(vec![read.clone(), ret.clone()]), (false, true));
        // Written first, it is the new value that is read.
        assert_eq!(
            changed(vec![assign(3, Expr::Const(5)), read, ret.clone()]),
            (true, true)
        );
        // What a later call passes on is no read: its arguments may be
        // more than the code set.
        assert_eq!(
            changed(vec![call(Some(vec![Expr::reg(3, 32)])), ret.clone()]),
            (true, true)
        );
        // A second call in between keeps it too, and so the first does.
        assert_eq!(
            changed(vec![
                call(Some(Vec::new())),
                assign(17, Expr::bin(BinOp::Add, Expr::reg(3, 32), Expr::Const(1)),),
                ret.clone(),
            ]),
            (false, true)
        );
        // v0 returns a value: reading it says nothing of the kind.
        let mut blocks = vec![Block {
            start: 0x1000,
            stmts: vec![call(Some(Vec::new())), assign(17, Expr::reg(0, 32)), ret],
        }];
        super::keep_registers_read_after_calls(&mut blocks);
        assert!(matches!(
            &blocks[0].stmts[0],
            Stmt::Call { clobbers: None, .. }
        ));
    }

    #[test]
    fn a_system_call_takes_its_operation_from_the_blocks_before() {
        use velk_ir::ir::{Block, Cond, Expr, FunctionIr, RegRef};
        use velk_types::types::{CallKind, Convention};
        let assign = |register: u16, value: u64| Stmt::Assign {
            dest: RegRef {
                index: register,
                width: 64,
            },
            value: Expr::Const(value),
            at: None,
        };
        // a1 = 129; if (a2 == 0) goto third; second: a1 = `other`;
        // third: v0 = futex; a2 = 1; syscall
        let arguments = |other: u64| {
            let mut ir = FunctionIr::single_block(Isa::Mips32, Vec::new());
            ir.blocks = vec![
                Block {
                    start: 0x1000,
                    stmts: vec![
                        assign(3, 129),
                        Stmt::Brif {
                            cond: Cond::Eq,
                            lhs: Expr::reg(4, 32),
                            rhs: Expr::Const(0),
                            target: 0x1020,
                            at: None,
                        },
                    ],
                },
                Block {
                    start: 0x1010,
                    stmts: vec![assign(3, other)],
                },
                Block {
                    start: 0x1020,
                    stmts: vec![
                        assign(0, 4238),
                        assign(4, 1),
                        Stmt::Call {
                            kind: CallKind::Syscall,
                            target: None,
                            through: None,
                            convention: Convention::SyscallMips,
                            args: None,
                            floats_named: true,
                            abi: None,
                            clobbers: None,
                            outputs: velk_ir::ir::fallback_call_outputs(
                                Convention::SyscallMips,
                                None,
                            ),
                            via: None,
                            at: None,
                        },
                        Stmt::Ret {
                            value: Expr::reg(0, 32),
                            at: None,
                        },
                    ],
                },
            ];
            super::set_up_arguments(&mut ir, None);
            let Stmt::Call {
                args: Some(args), ..
            } = &ir.blocks[2].stmts[2]
            else {
                panic!("arguments");
            };
            args.len()
        };
        // Both ways in wake: the number, the address, the operation and
        // the count.
        assert_eq!(arguments(129), 4);
        // One way in sets another operation: all four argument registers.
        assert_eq!(arguments(7), 5);
    }

    #[test]
    fn mips_system_calls_take_the_registers_their_number_asks_for() {
        use velk_types::types::Convention;
        let registers = |number: u64| {
            super::system_call_arguments(Convention::SyscallMips, number, None).map(<[u16]>::to_vec)
        };
        let arguments = Convention::SyscallMips.arguments();
        // stat64(path, buffer), by its number under O32.
        assert_eq!(
            velk_prototypes::prototypes::syscalls::name(Convention::SyscallMips, 4213),
            Some("stat64")
        );
        assert_eq!(registers(4213), Some(arguments[1..3].to_vec()));
        // getpid takes none, and mmap no more than the four registers.
        assert_eq!(registers(4020), Some(Vec::new()));
        assert_eq!(registers(4090), Some(arguments[1..5].to_vec()));
        // The kernel returns the two ends of a pipe in registers.
        assert_eq!(registers(4042), Some(Vec::new()));
        // A number without a name is given every register, so that a
        // function that only makes the call keeps its parameters.
        assert_eq!(
            velk_prototypes::prototypes::syscalls::name(Convention::SyscallMips, 4999),
            None
        );
        assert_eq!(registers(4999), Some(arguments[1..5].to_vec()));
        // Elsewhere a number without a name still asks for nothing.
        assert_eq!(
            super::system_call_arguments(Convention::SyscallX86, 9999, None),
            None
        );
        // Waking through a futex takes three arguments, waiting four, and
        // an operation not known all there are in registers.
        let futex = |operation| {
            super::system_call_arguments(Convention::SyscallMips, 4238, operation).map(<[u16]>::len)
        };
        assert_eq!(futex(Some(129)), Some(3));
        assert_eq!(futex(Some(128)), Some(4));
        assert_eq!(futex(None), Some(4));
        assert_eq!(
            super::system_call_arguments(Convention::SyscallX86, 202, Some(1)).map(<[u16]>::len),
            Some(3)
        );
    }

    #[test]
    fn a_mips_function_whose_float_register_a_caller_reads_returns_a_float() {
        // caller: jal callee; nop; mov.d $f2, $f0; jr $ra; nop; nop; nop; nop
        // callee: mtc1 $zero, $f0; mtc1 $zero, $f1; addiu $v0, $zero, 1;
        //         jr $ra; nop
        let image = |read: u32| {
            let words: [u32; 13] = [
                0x0c00_0408,
                0,
                read,
                0x03e0_0008,
                0,
                0,
                0,
                0,
                0x4480_0000,
                0x4480_0800,
                0x2402_0001,
                0x03e0_0008,
                0,
            ];
            let code = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            let mut image = Image::from_code(Isa::Mips32, 0x1000, code);
            for (addr, size) in [(0x1000, 0x20), (0x1020, 0x14)] {
                image.functions.insert(
                    addr,
                    velk_loader::loader::Function {
                        addr,
                        size: Some(size),
                        size_estimated: false,
                        name: None,
                        aliases: Vec::new(),
                        library: None,
                        sources: Vec::new(),
                    },
                );
            }
            image
        };
        // The callee writes v0 after f0, which alone reads as an integer
        // result. The caller's mov.d of f0 says otherwise.
        assert_eq!(
            super::summary(
                &velk_program::program::Program::new(image(0x4620_0086)),
                0x1020
            )
            .float_return,
            8
        );
        // A caller that reads v0 instead leaves it an integer:
        // move $v1, $v0
        assert_eq!(
            super::summary(
                &velk_program::program::Program::new(image(0x0040_1825)),
                0x1020
            )
            .float_return,
            0
        );
    }

    fn ends_through_pointer(code: Vec<u8>) -> Option<Stmt> {
        let size = code.len() as u64;
        let program = velk_program::program::Program::new(Image::from_code(Isa::X86_64, 0, code));
        let mut blocks = crate::lift::lift(&program, 0, size, &HashSet::new()).expect("lifts");
        super::tail_calls_through_pointers(&mut blocks, &HashSet::new(), &program.image);
        blocks[0].stmts.iter().rev().nth(1).cloned()
    }

    #[test]
    fn a_jump_through_a_register_is_a_tail_call_only_with_the_stack_as_on_entry() {
        // jmp rax
        assert!(matches!(
            ends_through_pointer(vec![0xff, 0xe0]),
            Some(Stmt::Call { .. })
        ));
        // mov rax, rdi; jmp rax
        assert!(matches!(
            ends_through_pointer(vec![0x48, 0x89, 0xf8, 0xff, 0xe0]),
            Some(Stmt::Call { .. })
        ));
        // lea rax, [rdi + 8]; jmp rax
        assert!(!matches!(
            ends_through_pointer(vec![0x48, 0x8d, 0x47, 0x08, 0xff, 0xe0]),
            Some(Stmt::Call { .. })
        ));
        // push rbx; jmp rax
        assert!(!matches!(
            ends_through_pointer(vec![0x53, 0xff, 0xe0]),
            Some(Stmt::Call { .. })
        ));
    }

    #[test]
    fn scalar_void_return_preserves_output_register_definitions() {
        use velk_ir::ir::{Expr, FunctionIr};
        use velk_types::types::{CType, Convention};
        let mut program =
            velk_program::program::Program::new(Image::from_code(Isa::X86_64, 0, Vec::new()));
        program.image.imports.insert(0x1000, "free".to_owned());
        let mut outputs = velk_ir::ir::fallback_call_outputs(Convention::SysV, None);
        outputs.swap(0, 1);
        let expected = outputs.clone();
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                Stmt::Call {
                    kind: velk_types::types::CallKind::Invoke,
                    target: None,
                    through: Some(Expr::Load {
                        addr: Box::new(Expr::Const(0x1000)),
                        width: 8,
                        signed: false,
                    }),
                    convention: Convention::SysV,
                    args: Some(Vec::new()),
                    floats_named: true,
                    abi: None,
                    outputs,
                    clobbers: None,
                    via: None,
                    at: None,
                },
                Stmt::Ret {
                    value: Expr::reg(0, 64),
                    at: None,
                },
            ],
        );
        ir.ret_type = CType::U64;
        super::apply_call_return(&mut ir, &program);
        assert_eq!(ir.ret_type, CType::Void);
        assert_eq!(ir.blocks[0].stmts[0].call_outputs(), expected.as_slice());
        assert!(matches!(
            ir.blocks[0].stmts[1],
            Stmt::Ret {
                value: Expr::Const(0),
                ..
            }
        ));
    }

    #[test]
    fn floating_return_evidence_survives_only_preserving_calls() {
        use velk_ir::ir::{Expr, RegRef};
        use velk_types::types::{Convention, Precision};
        for (isa, convention, slot) in [
            (Isa::X86_64, Convention::SysV, velk_arch::arch::x86::XMM0),
            (
                Isa::AArch64,
                Convention::Aapcs64,
                velk_arch::arch::aarch64::V0,
            ),
        ] {
            for changed in [false, true] {
                let clobbers = Some(if changed {
                    [slot].into_iter().collect()
                } else {
                    Default::default()
                });
                let blocks = [velk_ir::ir::Block {
                    start: 0,
                    stmts: vec![
                        Stmt::Assign {
                            dest: RegRef {
                                index: slot,
                                width: 64,
                            },
                            value: Expr::Load {
                                addr: Box::new(Expr::Const(0x1000)),
                                width: 4,
                                signed: false,
                            },
                            at: None,
                        },
                        Stmt::Call {
                            kind: velk_types::types::CallKind::Invoke,
                            target: Some(0x2000),
                            through: None,
                            convention,
                            args: Some(Vec::new()),
                            floats_named: true,
                            abi: None,
                            outputs: velk_ir::ir::fallback_call_outputs(convention, clobbers),
                            clobbers,
                            via: None,
                            at: None,
                        },
                        Stmt::Ret {
                            value: Expr::reg(slot, 32),
                            at: None,
                        },
                    ],
                }];
                assert_eq!(
                    super::float_result(&blocks, &Image::from_code(isa, 0, Vec::new()), &|_| 0),
                    (!changed).then_some(Precision::Single)
                );
                // A callee known to return a double gives that, whatever
                // the call changes.
                assert_eq!(
                    super::float_result(&blocks, &Image::from_code(isa, 0, Vec::new()), &|_| 8),
                    Some(if changed {
                        Precision::Double
                    } else {
                        Precision::Single
                    })
                );
            }
        }
    }

    #[test]
    fn a_pop_that_undoes_an_aligning_push_is_no_integer_result() {
        use velk_ir::ir::{BinOp, Expr, RegRef};
        use velk_types::types::Precision;
        let slot = velk_arch::arch::x86::XMM0;
        let sp = velk_arch::arch::stack_pointer(Isa::X86_64);
        let assign = |index, value| Stmt::Assign {
            dest: RegRef { index, width: 64 },
            value,
            at: None,
        };
        let moved = |by: u64| {
            assign(
                sp,
                Expr::bin(BinOp::Add, Expr::reg(sp, 64), Expr::Const(by)),
            )
        };
        let reload = Expr::Load {
            addr: Box::new(Expr::reg(sp, 64)),
            width: 8,
            signed: false,
        };
        // push rax; xmm0 = load; pop rax; ret
        let body = |pushed: bool| {
            let mut stmts = vec![moved((-8i64) as u64)];
            if pushed {
                stmts.push(Stmt::Store {
                    addr: Expr::reg(sp, 64),
                    value: Expr::reg(0, 64),
                    width: 8,
                    at: None,
                });
            }
            stmts.extend([
                assign(
                    slot,
                    Expr::Load {
                        addr: Box::new(Expr::Const(0x1000)),
                        width: 8,
                        signed: false,
                    },
                ),
                assign(0, reload.clone()),
                moved(8),
                Stmt::Ret {
                    value: Expr::reg(0, 64),
                    at: None,
                },
            ]);
            [velk_ir::ir::Block { start: 0, stmts }]
        };
        let image = Image::from_code(Isa::X86_64, 0, Vec::new());
        assert_eq!(
            super::float_result(&body(true), &image, &|_| 0),
            Some(Precision::Double)
        );
        // Without the push the load is a value of the function's own.
        assert_eq!(super::float_result(&body(false), &image, &|_| 0), None);
    }

    #[test]
    fn known_float_forwarding_requires_the_fp_output_register() {
        use velk_ir::ir::{Expr, FunctionIr, VARIABLE_BASE};
        use velk_types::types::{CType, Convention};
        for present in [false, true] {
            let mut program =
                velk_program::program::Program::new(Image::from_code(Isa::X86_64, 0, Vec::new()));
            program.image.imports.insert(0x1000, "strtod".to_owned());
            let mut outputs = velk_ir::ir::fallback_call_outputs(Convention::SysV, None);
            outputs.retain(|output| present || output.register != velk_arch::arch::x86::XMM0);
            outputs.reverse();
            for output in &mut outputs {
                output.dest.index = VARIABLE_BASE + output.register;
            }
            let returned = VARIABLE_BASE
                + if present {
                    velk_arch::arch::x86::XMM0
                } else {
                    0
                };
            let mut ir = FunctionIr::single_block(
                Isa::X86_64,
                vec![
                    Stmt::Call {
                        kind: velk_types::types::CallKind::Invoke,
                        target: None,
                        through: Some(Expr::Load {
                            addr: Box::new(Expr::Const(0x1000)),
                            width: 8,
                            signed: false,
                        }),
                        convention: Convention::SysV,
                        args: Some(Vec::new()),
                        floats_named: true,
                        abi: None,
                        outputs,
                        clobbers: None,
                        via: None,
                        at: None,
                    },
                    Stmt::Ret {
                        value: Expr::reg(returned, 64),
                        at: None,
                    },
                ],
            );
            ir.ret_type = CType::U64;
            super::apply_call_return(&mut ir, &program);
            assert_eq!(
                ir.ret_type,
                if present {
                    CType::Named("double".to_owned())
                } else {
                    CType::U64
                }
            );
        }
    }
}
