use std::collections::HashSet;

use velk_ir::ir::cfg::{live_in, live_outs, opaque, successors};

use crate::passes::copies::{
    comparison_preserved, left_by_call, substitute_register_in_expression, truncated,
};
use velk_ir::ir::visit::{
    children, children_mut, collect_reads, count_register, expr_width, faults, reads_memory,
    statement_registers,
};
use velk_ir::ir::{
    BinOp, Cond, Expr, FunctionIr, Operation, RegRef, Stmt, TEMP_BASE, VALUE_BASE, VARIABLE_BASE,
};
use velk_types::types::CType;

/// The most expression nodes a value may have to move into its reader.
const VALUE_NODES: usize = 10;
/// The most nodes an operand of the reader may have once the value is in it.
const OPERAND_NODES: usize = 16;
/// The most nodes both sides of a branch's comparison may have together.
const CONDITION_NODES: usize = 10;
/// The most nodes a call's arguments may have together.
const ARGUMENT_NODES: usize = 28;
/// The deepest an operand of the reader may nest.
const OPERAND_DEPTH: usize = 5;

/// Writes a value a variable holds for one read straight into the
/// statement that reads it, later in the same block or in the blocks that
/// only it leads into: `v5 = *(p + 8); f(v5);` reads `f(*(p + 8))`. The
/// value moves only where it computes the same: nothing between writes a
/// register it reads, and a value that reads memory, or may fault, moves
/// past no other memory access, call or unmodeled instruction. Values too
/// large for their reader stay, as do floats and structure pointers whose
/// values read memory or may fault.
pub fn fold_values_read_once(ir: &mut FunctionIr) {
    crate::passes::checked(
        "passes::read_once::fold_values_read_once",
        ir,
        fold_values_read_once_unchecked,
    )
}

fn fold_values_read_once_unchecked(ir: &mut FunctionIr) {
    fold(ir, FrameLoads::Ordered);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FrameLoads {
    Ordered,
    Disjoint,
}

fn allocated_frame_load(value: &Expr, ir: &FunctionIr, sp: u16) -> bool {
    matches!(value, Expr::Load { addr, width, .. }
        if ir.debug_locals.is_empty()
            && matches!(width, 1 | 2 | 4 | 8)
            && super::memory::private_address(addr, *width, sp)
            && crate::passes::frame_slots::frame_slot(addr, 0, sp)
                .is_some_and(|offset| ir.frame_bottom < 0 && offset >= ir.frame_bottom))
}

/// Move single-use frame loads past independent memory accesses for the renderer
/// to compare with its existing block transfers and aggregate assignments.
pub fn frame_load_candidate(ir: &FunctionIr) -> Option<FunctionIr> {
    let sp = velk_arch::arch::stack_pointer(ir.isa);
    if !ir.blocks.iter().flat_map(|block| &block.stmts).any(
        |stmt| matches!(stmt, Stmt::Assign { value, .. } if allocated_frame_load(value, ir, sp)),
    ) {
        return None;
    }
    let statements: usize = ir.blocks.iter().map(|block| block.stmts.len()).sum();
    let mut candidate = ir.clone();
    fold(&mut candidate, FrameLoads::Disjoint);
    let remaining: usize = candidate.blocks.iter().map(|block| block.stmts.len()).sum();
    (remaining < statements).then_some(candidate)
}

fn fold(ir: &mut FunctionIr, frame_loads: FrameLoads) {
    let types = crate::analysis::variables::types(ir);
    let sp = velk_arch::arch::stack_pointer(ir.isa);
    let live_in = live_in(ir);
    let live_out = live_outs(ir, &live_in);
    let chained = chained(ir);
    let predecessors = velk_ir::ir::cfg::predecessor_counts(ir);
    let mut uses = std::collections::HashMap::<u16, usize>::new();
    let mut definitions = std::collections::HashMap::<u16, usize>::new();
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        let (writes, reads) = statement_registers(stmt);
        for register in writes {
            let count = definitions.entry(register).or_default();
            *count = count.saturating_add(1);
        }
        for register in reads {
            let count = uses.entry(register).or_default();
            *count = count.saturating_add(count_operands(stmt, register).max(1));
        }
    }
    let split = ir.landing_pads.is_empty() && !ir.blocks.iter().any(opaque);
    let kept = |index: u16, value: &Expr, ir: &FunctionIr| {
        !(VARIABLE_BASE..VALUE_BASE).contains(&index)
            || types.get(&index).is_none_or(|ty| match ty {
                CType::Int { .. } => false,
                CType::Named(name)
                    if unsigned_integer(ty)
                        && integer_value(value, ir, &types, ty)
                        && !faults(value)
                        && !name
                            .split_whitespace()
                            .any(|word| matches!(word, "bool" | "_Bool" | "char" | "volatile")) =>
                {
                    false
                }
                CType::Pointer(_) => {
                    ty.pointee_struct().is_some() && (reads_memory(value) || faults(value))
                }
                _ => true,
            })
    };
    for block in 0..ir.blocks.len() {
        if opaque(&ir.blocks[block]) {
            continue;
        }
        let mut index = ir.blocks[block].stmts.len();
        while index > 0 {
            index -= 1;
            let Stmt::Assign { dest, value, .. } = &ir.blocks[block].stmts[index] else {
                continue;
            };
            if kept(dest.index, value, ir) {
                continue;
            }
            let (dest, value) = (*dest, truncated(value, dest.width));
            let mut path = None;
            if split
                && chained[block].is_none()
                && block.saturating_add(1) < ir.blocks.len()
                && matches!(ir.blocks[block].stmts.last(), Some(Stmt::Brif { target, .. })
                    if ir.blocks.iter().any(|block| block.start == *target))
                && uses.get(&dest.index) == Some(&1)
                && types
                    .get(&dest.index)
                    .is_some_and(|ty| unsigned_integer(ty) && integer_value(&value, ir, &types, ty))
                && !faults(&value)
            {
                let mut sources = HashSet::new();
                collect_reads(&value, &mut sources);
                // Moving a local's read would also change its live range.
                if sources.iter().all(|source| {
                    *source < TEMP_BASE && ir.params.iter().any(|param| param.index == *source)
                }) {
                    let targets: Vec<_> = successors(ir, block)
                        .into_iter()
                        .filter(|next| {
                            *next != 0
                                && *next != block
                                && predecessors.get(&ir.blocks[*next].start) == Some(&1)
                                && live_in[*next].contains(&dest.index)
                        })
                        .collect();
                    if let [next] = targets.as_slice() {
                        let mut extended = chained.clone();
                        extended[block] = Some(*next);
                        path = Some(extended);
                    }
                }
            }
            let Some((at, reader)) = reader(
                ir,
                path.as_deref().unwrap_or(&chained),
                (block, index),
                dest.index,
                &value,
                &live_out,
                frame_loads,
            ) else {
                continue;
            };
            let mut folded = ir.blocks[at].stmts[reader].clone();
            if !substitute(&mut folded, dest, &value) {
                if definitions.get(&dest.index) != Some(&1)
                    || !matches!(value, Expr::Load { .. } | Expr::Select { .. })
                    || expr_width(&value) == Some(32)
                    || crate::ssa::ranges::of(&value).hi
                        > velk_ir::ir::semantics::mask(u32::from(dest.width.min(32)))
                {
                    continue;
                }
                folded = ir.blocks[at].stmts[reader].clone();
                let extended = Expr::bin(BinOp::And, value.clone(), Expr::Const(0xffff_ffff));
                if !substitute(&mut folded, dest, &extended) {
                    continue;
                }
            }
            if !readable(&folded, sp) {
                continue;
            }
            ir.blocks[at].stmts[reader] = folded;
            ir.blocks[block].stmts.remove(index);
        }
    }
}

fn unsigned_integer(ty: &CType) -> bool {
    ty.integer()
        .is_some_and(|(bits, signed)| matches!(bits, 32 | 64) && !signed)
        && match ty {
            CType::Int { .. } => true,
            CType::Named(name) => name.split_whitespace().all(|word| {
                matches!(
                    word,
                    "const" | "unsigned" | "int" | "long" | "uint32_t" | "uint64_t"
                )
            }),
            _ => false,
        }
}

fn integer_value(
    expr: &Expr,
    ir: &FunctionIr,
    types: &std::collections::BTreeMap<u16, CType>,
    expected: &CType,
) -> bool {
    match expr {
        Expr::Reg { index, .. } => ir
            .params
            .iter()
            .find(|param| param.index == *index)
            .map(|param| &param.ty)
            .or_else(|| types.get(index))
            .is_some_and(|ty| {
                unsigned_integer(ty)
                    && ty.integer() == expected.integer()
                    && !matches!(ty, CType::Named(name)
                        if name.split_whitespace().any(|word| matches!(word, "char" | "volatile")))
            }),
        Expr::Load { .. } => false,
        _ => children(expr)
            .into_iter()
            .all(|child| integer_value(child, ir, types, expected)),
    }
}

/// For each block, the block control always goes on to when that block is
/// the only way into it.
fn chained(ir: &FunctionIr) -> Vec<Option<usize>> {
    let successors: Vec<Vec<usize>> = (0..ir.blocks.len())
        .map(|index| successors(ir, index))
        .collect();
    let mut entries = vec![0usize; ir.blocks.len()];
    for next in successors.iter().flatten() {
        entries[*next] += 1;
    }
    successors
        .iter()
        .enumerate()
        .map(|(index, next)| match next.as_slice() {
            [next] if *next != index && *next != 0 && entries[*next] == 1 => {
                (!opaque(&ir.blocks[*next])).then_some(*next)
            }
            _ => None,
        })
        .collect()
}

/// Where the one read of `dest`, which the statement at `def` assigns
/// `value`, is, when the value can move there unchanged and nothing else
/// reads it: no later statement before `dest` is assigned again, nor a
/// later block when the last block searched leaves it as it is.
fn reader(
    ir: &FunctionIr,
    chained: &[Option<usize>],
    def: (usize, usize),
    dest: u16,
    value: &Expr,
    live_out: &[HashSet<u16>],
    frame_loads: FrameLoads,
) -> Option<(usize, usize)> {
    let sp = velk_arch::arch::stack_pointer(ir.isa);
    if size(value, sp) > VALUE_NODES || floats(value) {
        return None;
    }
    let (mut block, index) = def;
    let mut sources = HashSet::new();
    collect_reads(value, &mut sources);
    if expr_width(value).is_none()
        && !(matches!(value, Expr::Select { then, els, .. }
            if matches!(then.as_ref(), Expr::Const(0 | 1))
                && matches!(els.as_ref(), Expr::Const(0 | 1)))
            && sources.iter().all(|source| {
                *source < TEMP_BASE && ir.params.iter().any(|param| param.index == *source)
            }))
    {
        return None;
    }
    // A register a call before left a further result in reads better as
    // the variable it was copied to.
    if sources.contains(&dest)
        || sources.iter().any(|source| {
            *source < TEMP_BASE && left_by_call(&ir.blocks[block].stmts[..index], *source)
        })
    {
        return None;
    }
    let ordered = reads_memory(value) || faults(value);
    let frame_load = frame_loads == FrameLoads::Disjoint && allocated_frame_load(value, ir, sp);
    let mut found = None;
    let mut start = index + 1;
    loop {
        let later_statements = ir.blocks[block].stmts.iter().enumerate().skip(start);
        for (position, stmt) in later_statements {
            let (writes, read) = statement_registers(stmt);
            if read.contains(&dest) {
                if found.is_some() || count_operands(stmt, dest) != 1 {
                    return None;
                }
                found = Some((block, position));
            }
            if writes.contains(&dest) {
                return found;
            }
            if found.is_some() {
                continue;
            }
            if writes.iter().any(|written| sources.contains(written)) {
                return None;
            }
            let quiet = match stmt {
                Stmt::Assign { value, .. } => !reads_memory(value) || frame_load,
                Stmt::Store { addr, width, .. } if frame_load => {
                    super::memory::loads_avoid(value, addr, *width)
                }
                Stmt::Br { .. } => true,
                _ => false,
            };
            if ordered && !quiet {
                return None;
            }
        }
        match chained[block] {
            Some(next) if next != def.0 => {
                block = next;
                start = 0;
            }
            _ => break,
        }
    }
    found.filter(|_| !live_out[block].contains(&dest))
}

/// How many times the expressions of `stmt` that a value may move into read
/// `dest`: not the address an indirect call goes through.
fn count_operands(stmt: &Stmt, dest: u16) -> usize {
    if stmt.declared_call_reads().contains(&dest)
        || stmt
            .preserved_output_sources()
            .iter()
            .any(|(_, source)| *source == dest)
    {
        return 0;
    }
    match stmt {
        Stmt::Call {
            args: Some(args),
            through,
            ..
        } => {
            let through = through
                .as_ref()
                .map_or(0, |through| count_register(through, dest));
            if through > 0 {
                return 0;
            }
            args.iter().map(|arg| count_register(arg, dest)).sum()
        }
        // What else a function returns reads as a note after the return.
        Stmt::Call { .. }
        | Stmt::Ret {
            value:
                Expr::Apply {
                    op: Operation::Results,
                    ..
                },
            ..
        } => 0,
        _ => stmt
            .operands()
            .into_iter()
            .map(|operand| count_register(operand, dest))
            .sum(),
    }
}

/// Replaces the read of `dest` in the statement with the value; false when
/// the read's width does not fit the value's.
pub fn substitute(stmt: &mut Stmt, dest: RegRef, value: &Expr) -> bool {
    if stmt.declared_call_reads().contains(&dest.index)
        || stmt
            .preserved_output_sources()
            .iter()
            .any(|(_, source)| *source == dest.index)
    {
        return false;
    }
    let original_width = match stmt {
        Stmt::Brif { lhs, rhs, .. } => Some(velk_ir::ir::semantics::operand_width(lhs, rhs)),
        _ => None,
    };
    let width = expr_width(value).unwrap_or(64);
    if let Stmt::Brif {
        cond: Cond::Eq | Cond::Ne,
        lhs,
        rhs,
        ..
    } = stmt
    {
        substitute_tested(lhs, rhs, dest, value);
        substitute_tested(rhs, lhs, dest, value);
    }
    if let Stmt::Ret {
        value: Expr::Bin {
            op: BinOp::And,
            lhs,
            rhs,
        },
        ..
    } = stmt
        && matches!(value, Expr::Load { .. })
        && let (Expr::Reg { index, width: read }, Expr::Const(mask)) = (lhs.as_ref(), rhs.as_ref())
        && *index == dest.index
        && *mask <= velk_ir::ir::semantics::mask(u32::from((*read).min(dest.width).min(width)))
    {
        **lhs = value.clone();
    }
    let mut ok = true;
    for operand in stmt.operands_mut() {
        substitute_masked(operand, dest, value);
        substitute_register_in_expression(operand, dest.index, width, value, &mut ok);
    }
    ok && match (&*stmt, original_width) {
        (Stmt::Brif { cond, lhs, rhs, .. }, Some(width)) => {
            comparison_preserved(*cond, width, lhs, rhs)
        }
        _ => true,
    }
}

/// Replaces `dest & mask` compared for equality with a constant, when the
/// mask and the constant both fit the value, whatever the widths of the
/// read and the value: `(v7 & 0x4) != 0x0`.
fn substitute_tested(tested: &mut Expr, other: &Expr, dest: RegRef, value: &Expr) {
    let bits = velk_ir::ir::semantics::width(value).min(u32::from(dest.width));
    let fits = |constant: u64| bits >= 64 || constant >> bits == 0;
    if let Expr::Bin {
        op: BinOp::And,
        lhs,
        rhs,
    } = tested
        && let (Expr::Reg { index, width }, Expr::Const(mask)) = (lhs.as_ref(), rhs.as_ref())
        && *index == dest.index
        && fits(*mask)
        && (u32::from(*width) >= 64 || mask >> width == 0)
        && matches!(other, Expr::Const(constant) if fits(*constant))
    {
        **lhs = value.clone();
    }
}

/// Replaces a read of `dest` cut to its low 8, 16 or 32 bits, which the
/// value has too, whatever the widths of the read and the value.
fn substitute_masked(expr: &mut Expr, dest: RegRef, value: &Expr) {
    if let Expr::Bin {
        op: BinOp::And,
        lhs,
        rhs,
    } = expr
        && let (Expr::Reg { index, width }, Expr::Const(mask @ (0xff | 0xffff | 0xffff_ffff))) =
            (lhs.as_ref(), rhs.as_ref())
        && *index == dest.index
        && mask.count_ones() <= u32::from((*width).min(dest.width))
    {
        **lhs = value.clone();
        return;
    }
    for child in children_mut(expr) {
        substitute_masked(child, dest, value);
    }
}

/// Whether the statement still reads at a glance.
fn readable(stmt: &Stmt, sp: u16) -> bool {
    let operands = stmt.operands();
    let fits = operands
        .iter()
        .all(|operand| size(operand, sp) <= OPERAND_NODES && depth(operand, sp) <= OPERAND_DEPTH);
    let total: usize = operands.iter().map(|operand| size(operand, sp)).sum();
    fits && match stmt {
        Stmt::Brif { .. } => total <= CONDITION_NODES,
        Stmt::Call { .. } => total <= ARGUMENT_NODES,
        _ => true,
    }
}

/// The nodes of an expression as the output spells it: a stack slot reads
/// as one name.
fn size(expr: &Expr, sp: u16) -> usize {
    if slot(expr, sp) {
        return 1;
    }
    1 + children(expr)
        .into_iter()
        .map(|child| size(child, sp))
        .sum::<usize>()
}

fn depth(expr: &Expr, sp: u16) -> usize {
    match expr {
        Expr::Reg { .. } | Expr::Const(_) => 0,
        _ if slot(expr, sp) => 0,
        _ => {
            1 + children(expr)
                .into_iter()
                .map(|child| depth(child, sp))
                .max()
                .unwrap_or(0)
        }
    }
}

/// Whether the value computes or reads a float.
pub(crate) fn floats(expr: &Expr) -> bool {
    matches!(expr, Expr::Apply { op, .. } if op.result_precision().is_some() || op.argument_precision().is_some())
        || children(expr).into_iter().any(floats)
}

/// Whether the expression loads a stack slot at a fixed place in the frame.
fn slot(expr: &Expr, sp: u16) -> bool {
    let Expr::Load { addr, .. } = expr else {
        return false;
    };
    match addr.as_ref() {
        Expr::Reg { index, .. } => *index == sp,
        Expr::Bin {
            op: BinOp::Add,
            lhs,
            rhs,
        } => {
            matches!(lhs.as_ref(), Expr::Reg { index, .. } if *index == sp)
                && matches!(rhs.as_ref(), Expr::Const(_))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests;
