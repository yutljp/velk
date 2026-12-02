use crate::passes::frame::reads_outside_frame;
use velk_ir::ir::cfg::{live_in, live_outs, opaque};
use velk_ir::ir::visit::assignment;
use velk_ir::ir::visit::children;
use velk_ir::ir::visit::count_register;
use velk_ir::ir::visit::expr_reads;
use velk_ir::ir::visit::expr_width;
use velk_ir::ir::visit::reads_memory;
use velk_ir::ir::visit::statement_reads;
use velk_ir::ir::visit::statement_registers;
use velk_ir::ir::{Cond, Expr, FunctionIr, Stmt, VARIABLE_BASE};

mod debug;
pub use debug::fold_stack_locals;
mod available;
pub use available::redundant_copy_renames;

/// Folds a definition read exactly once before its register is written again
/// into that reader, so `x8 = w8; if (x8 & 0x80000000) ...` keeps no temporary.
/// A definition a later block, or the next pass of a loop, may read stays.
pub fn inline_local_copies(ir: &mut FunctionIr) {
    crate::passes::checked(
        "passes::copies::inline_local_copies",
        ir,
        inline_local_copies_unchecked,
    )
}

fn inline_local_copies_unchecked(ir: &mut FunctionIr) {
    let live_in = live_in(ir);
    let live_out = live_outs(ir, &live_in);
    let params = parameter_registers(ir);
    let sp = velk_arch::arch::stack_pointer(ir.isa);
    let private_frame = super::memory::fixed_private_frame(ir, sp);
    for (position, block) in ir.blocks.iter_mut().enumerate() {
        let mut index = 0;
        while index < block.stmts.len() {
            let Some((dest, value)) = (match &block.stmts[index] {
                Stmt::Assign { dest, value, .. } => {
                    Some((dest.index, truncated(value, dest.width)))
                }
                _ => None,
            }) else {
                index += 1;
                continue;
            };
            // The value's width must be known to check it against the read.
            if expr_width(&value).is_none() {
                index += 1;
                continue;
            }
            // The registers the value reads must not change before the use,
            // nor the memory it loads.
            let mut sources = std::collections::HashSet::new();
            velk_ir::ir::visit::collect_reads(&value, &mut sources);
            let loads = reads_memory(&value);
            let mut reads = 0usize;
            let mut use_at = None;
            let mut clobbered = false;
            let mut redefined = false;
            for position in index + 1..block.stmts.len() {
                let stmt = &block.stmts[position];
                if use_at.is_none()
                    && super::memory::memory_ordering_barrier(stmt)
                    && !super::memory::crosses_atomic(&value, sp, private_frame)
                {
                    clobbered = true;
                    break;
                }
                if use_at.is_none()
                    && loads
                    && matches!(
                        stmt,
                        Stmt::Store { .. }
                            | Stmt::Call { .. }
                            | Stmt::Unsupported { .. }
                            | Stmt::Machine { .. }
                    )
                    && !super::memory::memory_ordering_barrier(stmt)
                    && !statement_reads(stmt).contains(&dest)
                {
                    clobbered = true;
                    break;
                }
                let used = statement_reads(stmt);
                if used.contains(&dest) {
                    // Folding into two reads would duplicate the value.
                    reads += count_register_reads(stmt, dest);
                    use_at = Some(position);
                }
                let written = statement_registers(stmt).0;
                if written.contains(&dest) {
                    redefined = true;
                    break;
                }
                if written.iter().any(|register| sources.contains(register)) {
                    clobbered = true;
                    break;
                }
            }
            // A later block may read the definition this block leaves behind.
            if !redefined && live_out[position].contains(&dest) {
                index += 1;
                continue;
            }
            let Some(use_at) = use_at else {
                index += 1;
                continue;
            };
            if reads != 1
                || clobbered
                || !further_result_moves(&block.stmts, index, use_at, &params)
            {
                index += 1;
                continue;
            }
            // Skip a reader that overwrites a register the value reads.
            if let Stmt::Assign { dest: reader, .. } = &block.stmts[use_at]
                && sources.contains(&reader.index)
            {
                index += 1;
                continue;
            }
            let mut substitution_valid = true;
            let mut folded = block.stmts[use_at].clone();
            substitute_in_statement(&mut folded, dest, &value, &mut substitution_valid);
            if !substitution_valid {
                index += 1;
                continue;
            }
            block.stmts[use_at] = folded;
            block.stmts.remove(index);
        }
    }
}

/// The value a register of `width` bits holds once it is assigned `value`:
/// a narrow destination drops the high bits a sum or product may carry.
pub(crate) fn truncated(value: &Expr, width: u8) -> Expr {
    let mask = velk_ir::ir::semantics::mask(u32::from(width));
    if width >= 64 || crate::ssa::ranges::of(value).hi <= mask {
        return value.clone();
    }
    Expr::bin(velk_ir::ir::BinOp::And, value.clone(), Expr::Const(mask))
}

pub(crate) fn comparison_preserved(cond: Cond, before: u32, lhs: &Expr, rhs: &Expr) -> bool {
    let after = velk_ir::ir::semantics::operand_width(lhs, rhs);
    let mask = velk_ir::ir::semantics::mask(before.min(after));
    before == after
        || (matches!(cond, Cond::Eq | Cond::Ne)
            && crate::ssa::ranges::of(lhs).hi <= mask
            && crate::ssa::ranges::of(rhs).hi <= mask)
}

/// Replaces every read of `dest` in one statement with the value; clears `ok`
/// when a read's width does not fit the value's.
fn substitute_in_statement(stmt: &mut Stmt, dest: u16, value: &Expr, ok: &mut bool) {
    if stmt.declared_call_reads().contains(&dest)
        || stmt
            .preserved_output_sources()
            .iter()
            .any(|(_, source)| *source == dest)
    {
        *ok = false;
        return;
    }
    let width = expr_width(value).unwrap_or(64);
    if let Stmt::Switch { index, .. } = stmt {
        substitute_register_in_expression(index, dest, width, value, ok);
    } else {
        substitute_ordinary(stmt, dest, width, value, ok);
    }
}

fn substitute_ordinary(stmt: &mut Stmt, dest: u16, width: u8, value: &Expr, ok: &mut bool) {
    match stmt {
        Stmt::Machine { inputs, .. } => {
            for input in inputs {
                substitute_register_in_expression(input, dest, width, value, ok);
            }
        }
        Stmt::Assign { value: target, .. } => {
            substitute_register_in_expression(target, dest, width, value, ok)
        }
        Stmt::Store {
            addr,
            value: stored,
            ..
        } => {
            substitute_register_in_expression(addr, dest, width, value, ok);
            substitute_register_in_expression(stored, dest, width, value, ok);
        }
        Stmt::Brif { cond, lhs, rhs, .. } => {
            let comparison = velk_ir::ir::semantics::operand_width(lhs, rhs);
            substitute_register_in_expression(lhs, dest, width, value, ok);
            substitute_register_in_expression(rhs, dest, width, value, ok);
            *ok &= comparison_preserved(*cond, comparison, lhs, rhs);
        }
        Stmt::Ret {
            value: returned, ..
        } => substitute_register_in_expression(returned, dest, width, value, ok),
        Stmt::BrIndirect { target, .. } => {
            substitute_register_in_expression(target, dest, width, value, ok)
        }
        _ => *ok = false,
    }
}

/// Copy propagation: folds a single-use assignment (a register copy, a sign
/// extension or a small expression) into its only consumer when the widths
/// match, so no value is extended or truncated by accident.
pub fn copy_propagate(ir: &mut FunctionIr) {
    crate::passes::checked(
        "passes::copies::copy_propagate",
        ir,
        copy_propagate_unchecked,
    )
}

fn copy_propagate_unchecked(ir: &mut FunctionIr) {
    copy_propagate_with(ir, Duplication::Permit, &|_, _| true);
}

/// Copy propagation for use after CSE: does not duplicate a compound value
/// into several reads of one consumer.
pub fn copy_propagate_guarded(ir: &mut FunctionIr) {
    crate::passes::checked(
        "passes::copies::copy_propagate_guarded",
        ir,
        copy_propagate_guarded_unchecked,
    )
}

fn copy_propagate_guarded_unchecked(ir: &mut FunctionIr) {
    copy_propagate_with(ir, Duplication::Avoid, &|_, _| true);
}

/// Folds computed integer temporaries without removing pointer or register bindings.
pub fn integer_expression_candidate(ir: &FunctionIr) -> Option<FunctionIr> {
    let types = crate::analysis::variables::types(ir);
    if types
        .values()
        .chain(ir.value_types.values())
        .chain(ir.params.iter().map(|param| &param.ty))
        .chain(ir.debug_locals.iter().map(|local| &local.ty))
        .chain(ir.members.iter().map(|member| &member.ty))
        .chain(std::iter::once(&ir.ret_type))
        .any(|ty| {
            ty.is_sse_float()
                || matches!(ty, velk_types::types::CType::Named(name) if name.split_whitespace().any(|word| word == "volatile"))
        })
    {
        return None;
    }
    // Physical vector registers can hold floating values as raw integer bits.
    for block in &ir.blocks {
        for stmt in &block.stmts {
            if stmt.operands().into_iter().any(super::read_once::floats) {
                return None;
            }
            let (writes, reads) = statement_registers(stmt);
            if writes
                .into_iter()
                .chain(reads)
                .any(|index| velk_arch::arch::vector_half(ir.isa, index).is_some())
            {
                return None;
            }
        }
    }
    let mut narrow_parameters = Vec::new();
    for param in &ir.params {
        if let Some((bits, _)) = param.ty.integer()
            && bits < 64
        {
            narrow_parameters.push((param.index, bits));
        }
    }
    if !narrow_parameters.is_empty() {
        let Some(reads) = crate::ssa::entry_demands(ir, &[]) else {
            return None;
        };
        if narrow_parameters.iter().any(|(index, bits)| {
            reads.get(index).copied().unwrap_or(0) & !velk_ir::ir::semantics::mask(*bits) != 0
        }) {
            return None;
        }
    }
    let statements: usize = ir.blocks.iter().map(|block| block.stmts.len()).sum();
    let mut folded = ir.clone();
    if folded.debug_locals.is_empty() && fold_stack_locals(&mut folded) {
        super::read_once::fold_values_read_once(&mut folded);
    }
    let sp = velk_arch::arch::stack_pointer(ir.isa);
    copy_propagate_with(&mut folded, Duplication::Avoid, &|index, value| {
        index >= VARIABLE_BASE
            && matches!(
                types.get(&index),
                Some(velk_types::types::CType::Int { .. })
            )
            && matches!(value, Expr::Bin { .. } | Expr::SignExtend { .. })
            && !reads_outside_frame(value, sp)
            && !velk_ir::ir::visit::faults(value)
    });
    let remaining: usize = folded.blocks.iter().map(|block| block.stmts.len()).sum();
    (remaining < statements).then_some(folded)
}

/// The registers each block reads.
fn block_reads(ir: &FunctionIr) -> Vec<std::collections::HashSet<u16>> {
    ir.blocks
        .iter()
        .map(|block| {
            block
                .stmts
                .iter()
                .flat_map(|stmt| statement_registers(stmt).1)
                .collect()
        })
        .collect()
}

/// The registers some block other than `index` reads.
fn reads_elsewhere(
    reads: &[std::collections::HashSet<u16>],
    index: usize,
) -> std::collections::HashSet<u16> {
    reads
        .iter()
        .enumerate()
        .filter(|(other, _)| *other != index)
        .flat_map(|(_, set)| set.iter().copied())
        .collect()
}

fn copy_propagate_with(
    ir: &mut FunctionIr,
    duplication: Duplication,
    eligible: &impl Fn(u16, &Expr) -> bool,
) {
    let reads = block_reads(ir);
    // A register live on leaving the block, such as one a tail call through
    // an indirect jump reads or the block itself reads again on the next
    // pass of a loop, is kept too.
    let live_in = live_in(ir);
    let live_out = live_outs(ir, &live_in);
    let params = parameter_registers(ir);
    let sp = velk_arch::arch::stack_pointer(ir.isa);
    let private_frame = super::memory::fixed_private_frame(ir, sp);
    for (index, block) in ir.blocks.iter_mut().enumerate() {
        if opaque(block) {
            continue;
        }
        let mut outer = reads_elsewhere(&reads, index);
        outer.extend(live_out[index].iter().copied());
        copy_propagate_block(
            block,
            &outer,
            &params,
            duplication,
            sp,
            private_frame,
            eligible,
        );
    }
}

/// Whether the last of `stmts` to write `register` is a call.
pub fn left_by_call(stmts: &[Stmt], register: u16) -> bool {
    stmts
        .iter()
        .rev()
        .find(|stmt| statement_registers(stmt).0.contains(&register))
        .is_some_and(|stmt| matches!(stmt, Stmt::Call { .. }))
}

/// Whether the copy at `index` may fold into `consumer`. One into a variable
/// of what a call before it left in a parameter's register, such as a
/// further result, only moves on into another variable: elsewhere the
/// register would read as the parameter it is named for.
fn further_result_moves(
    stmts: &[Stmt],
    index: usize,
    consumer: usize,
    params: &std::collections::HashSet<u16>,
) -> bool {
    let Stmt::Assign {
        dest,
        value: Expr::Reg { index: src, .. },
        ..
    } = &stmts[index]
    else {
        return true;
    };
    let further =
        dest.index >= VARIABLE_BASE && params.contains(src) && left_by_call(&stmts[..index], *src);
    !further
        || matches!(
            &stmts[consumer],
            Stmt::Assign {
                dest: next,
                value: Expr::Reg { index: read, width: 64 },
                ..
            } if next.index >= VARIABLE_BASE && next.width == 64 && *read == dest.index
        )
}

fn parameter_registers(ir: &FunctionIr) -> std::collections::HashSet<u16> {
    ir.params.iter().map(|param| param.index).collect()
}

#[derive(Clone, Copy)]
enum Duplication {
    Avoid,
    Permit,
}

fn copy_propagate_block(
    block: &mut velk_ir::ir::Block,
    outer_reads: &std::collections::HashSet<u16>,
    params: &std::collections::HashSet<u16>,
    duplication: Duplication,
    sp: u16,
    private_frame: bool,
    eligible: &impl Fn(u16, &Expr) -> bool,
) {
    let duplication = matches!(duplication, Duplication::Avoid);
    let mut index = 0;
    while index < block.stmts.len() {
        let copy = match &block.stmts[index] {
            Stmt::Assign { dest, value, .. } if eligible(dest.index, value) => {
                // A value of unknown width, such as a sign extension, takes
                // the destination's width.
                let fold_width = expr_width(value).unwrap_or(dest.width);
                let foldable = match value {
                    Expr::Reg { index: src, .. } => *src != dest.index,
                    Expr::SignExtend { .. } => true,
                    // A read outside the frame may be volatile, and a large
                    // expression hurts readability once inlined.
                    _ => !reads_outside_frame(value, sp) && expr_size(value) <= 8,
                };
                foldable.then(|| (dest.index, fold_width, truncated(value, dest.width)))
            }
            _ => None,
        };
        let Some((dest, width, template)) = copy else {
            index += 1;
            continue;
        };
        // A read in another block keeps the temporary alive, unless this block
        // redefines it later so other blocks see that value instead.
        let redefined = block
            .stmts
            .iter()
            .skip(index + 1)
            .any(|stmt| statement_registers(stmt).0.contains(&dest));
        if outer_reads.contains(&dest) && !redefined {
            index += 1;
            continue;
        }
        // A value that reads its own destination cannot move.
        let mut sources: std::collections::HashSet<u16> = std::collections::HashSet::new();
        expr_reads(&template, &mut sources);
        if sources.contains(&dest) {
            index += 1;
            continue;
        }
        // Exactly one consumer, and no redefinition of the sources before it.
        let mut consumer = None;
        let mut foldable = true;
        let loads = reads_memory(&template);
        for later in index + 1..block.stmts.len() {
            if super::memory::memory_ordering_barrier(&block.stmts[later])
                && !super::memory::crosses_atomic(&template, sp, private_frame)
            {
                foldable = false;
                break;
            }
            let (writes, reads) = statement_registers(&block.stmts[later]);
            let reads_dest = reads.contains(&dest);
            if consumer.is_none()
                && loads
                && !reads_dest
                && match &block.stmts[later] {
                    Stmt::Store { addr, width, .. } => {
                        !super::memory::loads_avoid(&template, addr, *width)
                    }
                    Stmt::Call { .. } | Stmt::Unsupported { .. } | Stmt::Machine { .. } => true,
                    _ => false,
                }
                && !super::memory::memory_ordering_barrier(&block.stmts[later])
            {
                foldable = false;
                break;
            }
            // The consumer may rewrite a source: it reads before it writes.
            if writes.iter().any(|written| sources.contains(written)) && !reads_dest {
                foldable = false;
                break;
            }
            if reads_dest {
                if consumer.is_some() {
                    foldable = false;
                    break;
                }
                consumer = Some(later);
            }
            if writes.contains(&dest) {
                break;
            }
        }
        let Some(consumer) = consumer else {
            index += 1;
            continue;
        };
        if !foldable || !further_result_moves(&block.stmts, index, consumer, params) {
            index += 1;
            continue;
        }
        // Removing the copy is safe when the consumer redefines the register
        // or nothing else reads it before its next definition.
        let rewrites_dest = match assignment(&block.stmts[consumer]) {
            Some((dest_ref, _)) => dest_ref.index == dest,
            None => false,
        };
        let mut other_reads = block.stmts.iter().enumerate().any(|(position, stmt)| {
            position != consumer && position != index && statement_registers(stmt).1.contains(&dest)
        });
        if other_reads && !rewrites_dest {
            let mut escapes = false;
            for later in consumer + 1..block.stmts.len() {
                let (writes, reads) = statement_registers(&block.stmts[later]);
                if writes.contains(&dest) {
                    break;
                }
                if reads.contains(&dest) {
                    escapes = true;
                    break;
                }
            }
            other_reads = escapes;
        }
        if !rewrites_dest && other_reads {
            index += 1;
            continue;
        }
        // Inlining a compound value into two reads would undo CSE, and a
        // choice repeated reads as two.
        let reads_in_consumer = count_register_reads(&block.stmts[consumer], dest);
        if reads_in_consumer > 1
            && ((duplication && expr_size(&template) > 1) || contains_select(&template))
        {
            index += 1;
            continue;
        }
        if !substitute_statement(&mut block.stmts[consumer], dest, width, &template) {
            index += 1;
            continue;
        }
        block.stmts.remove(index);
        // `index` now names the statement after the removed copy.
    }
}

fn contains_select(expr: &Expr) -> bool {
    matches!(expr, Expr::Select { .. })
        || velk_ir::ir::visit::children(expr)
            .into_iter()
            .any(contains_select)
}

/// How many times a statement reads one register.
fn count_register_reads(stmt: &Stmt, reg: u16) -> usize {
    let mut total = stmt
        .preserved_output_sources()
        .iter()
        .filter(|(_, source)| *source == reg)
        .count();
    total += usize::from(stmt.declared_call_reads().contains(&reg));
    match stmt {
        Stmt::Machine { inputs, .. } => {
            total += inputs
                .iter()
                .map(|input| count_register(input, reg))
                .sum::<usize>()
        }
        Stmt::Assign { value, .. } => total += count_register(value, reg),
        Stmt::Store { addr, value, .. } => {
            total += count_register(addr, reg) + count_register(value, reg);
        }
        Stmt::Brif { lhs, rhs, .. } => total += count_register(lhs, reg) + count_register(rhs, reg),
        Stmt::Ret { value, .. } => total += count_register(value, reg),
        Stmt::BrIndirect { target, .. } => total += count_register(target, reg),
        Stmt::Call {
            convention,
            through,
            args,
            floats_named,
            ..
        } => {
            total += through
                .iter()
                .map(|expr| count_register(expr, reg))
                .sum::<usize>();
            total += match args {
                Some(args) => args
                    .iter()
                    .map(|arg| count_register(arg, reg))
                    .sum::<usize>(),
                None => {
                    let mut addressing = rustc_hash::FxHashSet::default();
                    if let Some(through) = through {
                        velk_ir::ir::visit::collect_reads(through, &mut addressing);
                    }
                    usize::from(
                        convention
                            .call_reads_through(&addressing, *floats_named)
                            .contains(&reg),
                    )
                }
            };
        }
        _ => {}
    }
    total
}

/// Number of expression nodes, used to keep inlining from exploding.
pub fn expr_size(expr: &Expr) -> usize {
    1 + children(expr).into_iter().map(expr_size).sum::<usize>()
}

fn substitute_statement(stmt: &mut Stmt, dest: u16, width: u8, template: &Expr) -> bool {
    if stmt.declared_call_reads().contains(&dest)
        || stmt
            .preserved_output_sources()
            .iter()
            .any(|(_, source)| *source == dest)
    {
        return false;
    }
    let mut folded = stmt.clone();
    let mut ok = true;
    match &mut folded {
        // A call naming its arguments reads nothing else of them.
        Stmt::Call {
            through,
            args: Some(args),
            convention,
            floats_named,
            ..
        } if !convention.unnamed_reads(*floats_named).contains(&dest) => {
            for expr in through.iter_mut().chain(args.iter_mut()) {
                substitute_register_in_expression(expr, dest, width, template, &mut ok);
            }
        }
        _ => substitute_ordinary(&mut folded, dest, width, template, &mut ok),
    }
    if ok {
        *stmt = folded;
    }
    ok
}

pub(crate) fn substitute_register_in_expression(
    expr: &mut Expr,
    dest: u16,
    width: u8,
    template: &Expr,
    ok: &mut bool,
) {
    if !*ok {
        return;
    }
    if let Expr::Reg { index, width: read } = expr {
        if *index == dest {
            let narrow_expression = matches!(expr_width(template), Some(32));
            if *read != width && !(narrow_expression && *read > 32 && width <= 32) {
                *ok = false;
                return;
            }
            *expr = truncated(template, *read);
        }
        return;
    }
    // A low-bit mask permits different expression widths, but the register
    // read still truncates before that mask.
    if let Expr::Bin {
        op: velk_ir::ir::BinOp::And,
        lhs,
        rhs,
    } = expr
    {
        let mask = match rhs.as_ref() {
            Expr::Const(mask) => Some(*mask),
            _ => None,
        };
        if let Some(mask) = mask
            && mask <= 0xffff_ffff
            && let Expr::Reg { index, width: read } = lhs.as_ref()
            && *index == dest
            && matches!(expr_width(template), Some(32))
        {
            let kept_mask = mask;
            *expr = Expr::bin(
                velk_ir::ir::BinOp::And,
                truncated(template, *read),
                Expr::constant(kept_mask),
            );
            return;
        }
    }
    match expr {
        Expr::Bin { op, lhs, rhs } => {
            // The operands' width decides the sign of these operations.
            let sensitive = matches!(
                op,
                velk_ir::ir::BinOp::Sar | velk_ir::ir::BinOp::DivS | velk_ir::ir::BinOp::ModS
            );
            let before = velk_ir::ir::semantics::operand_width(lhs, rhs);
            substitute_register_in_expression(lhs, dest, width, template, ok);
            substitute_register_in_expression(rhs, dest, width, template, ok);
            if sensitive && before != velk_ir::ir::semantics::operand_width(lhs, rhs) {
                *ok = false;
            }
        }
        Expr::Select {
            cond,
            lhs,
            rhs,
            then,
            els,
        } => {
            let comparison = velk_ir::ir::semantics::operand_width(lhs, rhs);
            substitute_register_in_expression(lhs, dest, width, template, ok);
            substitute_register_in_expression(rhs, dest, width, template, ok);
            substitute_register_in_expression(then, dest, width, template, ok);
            substitute_register_in_expression(els, dest, width, template, ok);
            *ok &= comparison_preserved(*cond, comparison, lhs, rhs);
        }
        Expr::Load { addr, .. } => {
            substitute_register_in_expression(addr, dest, width, template, ok)
        }
        Expr::SignExtend { value, .. } => {
            substitute_register_in_expression(value, dest, width, template, ok)
        }
        Expr::Apply { args, .. } => {
            for arg in args {
                substitute_register_in_expression(arg, dest, width, template, ok);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::{copy_propagate, copy_propagate_guarded, inline_local_copies, truncated};
    use velk_base::target::Isa;
    use velk_eval::eval::{self, Outcome};
    use velk_ir::ir::{
        BinOp, Block, Cond, Expr, FunctionIr, Operation, RegRef, Stmt, VARIABLE_BASE,
    };
    use velk_types::types::{CType, Convention, Param, Precision};

    fn run(ir: &FunctionIr, address: u64, word: u64) -> Outcome {
        let registers = [(7, 0x3000_0000_2000)];
        let memory = [(address, word)];
        let outcome = eval::run(
            ir,
            &eval::Setup {
                seed: 0,
                convention: eval::Convention {
                    arguments: &[7],
                    clobbered: &[],
                },
                registers: &registers,
                memory: &memory,
                step_limit: 100,
            },
        );
        assert!(matches!(&outcome, Outcome::Return { .. }), "{outcome:?}");
        outcome
    }

    fn copy_passes() -> [fn(&mut FunctionIr); 3] {
        [inline_local_copies, copy_propagate, copy_propagate_guarded]
    }

    fn stack_load(bytes: u8, signed: bool) -> Expr {
        Expr::Load {
            addr: Box::new(Expr::bin(BinOp::Add, Expr::reg(4, 64), Expr::Const(8))),
            width: bytes,
            signed,
        }
    }

    fn with_copy(value: Expr, width: u8, consumer: Stmt) -> FunctionIr {
        FunctionIr::single_block(
            Isa::X86_64,
            vec![
                Stmt::Assign {
                    dest: RegRef {
                        index: VARIABLE_BASE,
                        width,
                    },
                    value,
                    at: None,
                },
                consumer,
            ],
        )
    }

    #[test]
    fn folded_reads_keep_their_own_truncation() {
        let cases = [
            (
                stack_load(4, true),
                Expr::reg(VARIABLE_BASE, 32),
                0x8000_0080,
            ),
            (
                Expr::bin(BinOp::Add, stack_load(4, false), Expr::Const(1)),
                Expr::reg(VARIABLE_BASE, 32),
                0xffff_ffff,
            ),
            (
                stack_load(4, true),
                Expr::bin(BinOp::And, Expr::reg(VARIABLE_BASE, 8), Expr::Const(0xffff)),
                0x8000_1280,
            ),
        ];
        for (value, returned, word) in cases {
            let before = with_copy(
                value,
                64,
                Stmt::Ret {
                    value: returned,
                    at: None,
                },
            );
            let expected = run(&before, eval::STACK_TOP + 8, word);
            for pass in copy_passes() {
                let mut after = before.clone();
                pass(&mut after);
                assert!(
                    matches!(after.blocks[0].stmts.as_slice(), [Stmt::Ret { .. }]),
                    "{}",
                    after.render()
                );
                assert_eq!(
                    run(&after, eval::STACK_TOP + 8, word),
                    expected,
                    "{}",
                    after.render()
                );
            }
        }
    }

    #[test]
    fn copy_folding_preserves_signed_operation_and_comparison_widths() {
        let check = |before: &FunctionIr| {
            let expected = run(before, eval::STACK_TOP + 8, 0x80);
            for pass in copy_passes() {
                let mut after = before.clone();
                pass(&mut after);
                assert_eq!(
                    run(&after, eval::STACK_TOP + 8, 0x80),
                    expected,
                    "{}",
                    after.render()
                );
            }
        };
        for op in [BinOp::Sar, BinOp::DivS, BinOp::ModS] {
            for rhs in [
                Expr::Const(3),
                Expr::bin(BinOp::Add, Expr::reg(7, 8), Expr::Const(3)),
            ] {
                let before = with_copy(
                    stack_load(1, true),
                    32,
                    Stmt::Ret {
                        value: Expr::bin(op, Expr::reg(VARIABLE_BASE, 64), rhs),
                        at: None,
                    },
                );
                check(&before);
            }
        }
        for (cond, rhs) in [
            (Cond::Lt, Expr::Const(0)),
            (Cond::Eq, Expr::Const(0x1_ffff_ff80)),
        ] {
            let before = with_copy(
                stack_load(1, true),
                32,
                Stmt::Ret {
                    value: Expr::Select {
                        cond,
                        lhs: Box::new(Expr::reg(VARIABLE_BASE, 64)),
                        rhs: Box::new(rhs.clone()),
                        then: Box::new(Expr::Const(1)),
                        els: Box::new(Expr::Const(2)),
                    },
                    at: None,
                },
            );
            check(&before);
            let mut branch = with_copy(
                stack_load(1, true),
                32,
                Stmt::Brif {
                    cond,
                    lhs: Expr::reg(VARIABLE_BASE, 64),
                    rhs,
                    target: 0x20,
                    at: None,
                },
            );
            branch.blocks.extend([
                Block {
                    start: 0x10,
                    stmts: vec![Stmt::Ret {
                        value: Expr::Const(2),
                        at: None,
                    }],
                },
                Block {
                    start: 0x20,
                    stmts: vec![Stmt::Ret {
                        value: Expr::Const(1),
                        at: None,
                    }],
                },
            ]);
            check(&branch);
        }
    }

    #[test]
    fn equality_folds_when_both_values_fit_the_smaller_comparison_width() {
        for cond in [Cond::Eq, Cond::Ne] {
            let before = with_copy(
                stack_load(1, true),
                32,
                Stmt::Ret {
                    value: Expr::Select {
                        cond,
                        lhs: Box::new(Expr::bin(
                            BinOp::And,
                            Expr::reg(VARIABLE_BASE, 64),
                            Expr::Const(4),
                        )),
                        rhs: Box::new(Expr::Const(0)),
                        then: Box::new(Expr::Const(1)),
                        els: Box::new(Expr::Const(2)),
                    },
                    at: None,
                },
            );
            for word in [0x80, 0x84] {
                let expected = run(&before, eval::STACK_TOP + 8, word);
                for pass in copy_passes() {
                    let mut after = before.clone();
                    pass(&mut after);
                    assert!(
                        matches!(after.blocks[0].stmts.as_slice(), [Stmt::Ret { .. }]),
                        "{}",
                        after.render()
                    );
                    assert_eq!(
                        run(&after, eval::STACK_TOP + 8, word),
                        expected,
                        "{}",
                        after.render()
                    );
                }
            }
        }
    }

    #[test]
    fn a_rejected_substitution_leaves_the_consumer_unchanged() {
        let before = with_copy(
            Expr::reg(7, 32),
            32,
            Stmt::Ret {
                value: Expr::bin(
                    BinOp::Add,
                    Expr::reg(VARIABLE_BASE, 64),
                    Expr::reg(VARIABLE_BASE, 16),
                ),
                at: None,
            },
        );
        for pass in copy_passes() {
            let mut after = before.clone();
            pass(&mut after);
            assert_eq!(after.render(), before.render());
            assert_eq!(
                run(&after, eval::STACK_TOP + 8, 0),
                run(&before, eval::STACK_TOP + 8, 0)
            );
        }
    }

    #[test]
    fn folded_signed_loads_keep_assignment_truncation() {
        let passes = [
            (
                "local copies",
                inline_local_copies as fn(&mut FunctionIr),
                false,
            ),
            ("copy propagation", copy_propagate, true),
            ("guarded copies", copy_propagate_guarded, true),
        ];
        for (name, pass, stack) in passes {
            let (address, location) = if stack {
                (
                    Expr::bin(BinOp::Add, Expr::reg(4, 64), Expr::Const(8)),
                    eval::STACK_TOP + 8,
                )
            } else {
                (Expr::reg(7, 64), 0x3000_0000_2000)
            };
            for bytes in [1u8, 2, 4] {
                let sign = 1u64 << (bytes * 8 - 1);
                let source_mask = (1u64 << (bytes * 8)) - 1;
                for word in [5, sign | 5, source_mask] {
                    let mut ir = FunctionIr::single_block(
                        Isa::X86_64,
                        vec![
                            Stmt::Assign {
                                dest: RegRef {
                                    index: VARIABLE_BASE,
                                    width: 32,
                                },
                                value: Expr::Load {
                                    addr: Box::new(address.clone()),
                                    width: bytes,
                                    signed: true,
                                },
                                at: None,
                            },
                            Stmt::Ret {
                                value: Expr::reg(VARIABLE_BASE, 64),
                                at: None,
                            },
                        ],
                    );
                    if !stack {
                        ir.params = vec![Param {
                            index: 7,
                            name: "p".to_owned(),
                            ty: CType::pointer_to(CType::int(bytes, false)),
                        }];
                    }
                    let before = run(&ir, location, word);
                    let expected = if word & sign != 0 {
                        (word | !source_mask) & 0xffff_ffff
                    } else {
                        word
                    };
                    assert!(matches!(&before, Outcome::Return { value, .. } if *value == expected));
                    pass(&mut ir);
                    assert!(
                        matches!(ir.blocks[0].stmts.as_slice(), [Stmt::Ret { .. }]),
                        "{name}: {}",
                        ir.render()
                    );
                    assert_eq!(
                        run(&ir, location, word),
                        before,
                        "{name}: signed {bytes}-byte load of {word:x}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_single_precision_result_needs_no_integer_mask() {
        for bits in [
            0,
            0x8000_0000,
            0x3f80_0000,
            0xbf80_0000,
            0x7f80_0000,
            0x7fc0_0080,
        ] {
            let value = Expr::apply(
                Operation::FloatAdd(Precision::Single),
                vec![Expr::Const(bits), Expr::Const(0x3f00_0000)],
            );
            assert_eq!(truncated(&value, 32), value);
            let mut before = with_copy(
                value.clone(),
                32,
                Stmt::Ret {
                    value: Expr::reg(VARIABLE_BASE, 32),
                    at: None,
                },
            );
            before.ret_type = CType::Named("float".to_owned());
            let expected = run(&before, eval::STACK_TOP + 8, 0);
            for pass in copy_passes() {
                let mut after = before.clone();
                pass(&mut after);
                assert!(
                    matches!(after.blocks[0].stmts.as_slice(), [Stmt::Ret { value: returned, .. }] if *returned == value),
                    "{}",
                    after.render()
                );
                assert_eq!(run(&after, eval::STACK_TOP + 8, 0), expected);
            }
        }
    }

    #[test]
    fn load_truncation_retains_bits_without_changing_full_width_values() {
        let address = 0x3000_0000_2000;
        for bytes in [1u8, 2, 4, 8] {
            let source_bits = u32::from(bytes) * 8;
            let source_mask = u64::MAX >> (64 - source_bits);
            let sign = 1u64 << (source_bits - 1);
            for signed in [false, true] {
                let value = Expr::Load {
                    addr: Box::new(Expr::Const(address)),
                    width: bytes,
                    signed,
                };
                for width in [8u8, 16, 32, 64] {
                    let retained = truncated(&value, width);
                    if width == 64 || (!signed && source_bits <= u32::from(width)) {
                        assert_eq!(retained, value);
                    } else {
                        assert_ne!(retained, value);
                    }
                    for word in [5, sign | 5, source_mask] {
                        let before = FunctionIr::single_block(
                            Isa::X86_64,
                            vec![
                                Stmt::Assign {
                                    dest: RegRef {
                                        index: VARIABLE_BASE,
                                        width,
                                    },
                                    value: value.clone(),
                                    at: None,
                                },
                                Stmt::Ret {
                                    value: Expr::reg(VARIABLE_BASE, 64),
                                    at: None,
                                },
                            ],
                        );
                        let after = FunctionIr::single_block(
                            Isa::X86_64,
                            vec![Stmt::Ret {
                                value: retained.clone(),
                                at: None,
                            }],
                        );
                        assert_eq!(run(&before, address, word), run(&after, address, word));
                    }
                }
            }
        }
    }

    #[test]
    fn shifted_signed_loads_still_need_the_assignment_mask() {
        let address = 0x3000_0000_2000;
        for bytes in [1u8, 2, 4] {
            for count in [0, 1, 63, 64, 65] {
                let value = Expr::bin(
                    BinOp::Shr,
                    Expr::Load {
                        addr: Box::new(Expr::Const(address)),
                        width: bytes,
                        signed: true,
                    },
                    Expr::Const(count),
                );
                let before = FunctionIr::single_block(
                    Isa::X86_64,
                    vec![
                        Stmt::Assign {
                            dest: RegRef {
                                index: VARIABLE_BASE,
                                width: 32,
                            },
                            value: value.clone(),
                            at: None,
                        },
                        Stmt::Ret {
                            value: Expr::reg(VARIABLE_BASE, 64),
                            at: None,
                        },
                    ],
                );
                let after = FunctionIr::single_block(
                    Isa::X86_64,
                    vec![Stmt::Ret {
                        value: truncated(&value, 32),
                        at: None,
                    }],
                );
                let word = 1u64 << (bytes * 8 - 1);
                assert_eq!(run(&before, address, word), run(&after, address, word));
            }
        }
    }

    #[test]
    fn a_folded_narrow_sum_keeps_its_truncation() {
        // eax = ecx + edx; return eax;
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                Stmt::Assign {
                    dest: RegRef {
                        index: 0,
                        width: 32,
                    },
                    value: Expr::bin(BinOp::Add, Expr::reg(1, 32), Expr::reg(2, 32)),
                    at: None,
                },
                Stmt::Ret {
                    value: Expr::reg(0, 32),
                    at: None,
                },
            ],
        );

        copy_propagate(&mut ir);

        let sum = Expr::bin(BinOp::Add, Expr::reg(1, 32), Expr::reg(2, 32));
        let truncated = Expr::bin(BinOp::And, sum, Expr::Const(0xffff_ffff));
        assert!(
            matches!(ir.blocks[0].stmts.as_slice(), [Stmt::Ret { value, .. }] if *value == truncated),
            "{}",
            ir.render()
        );
    }

    #[test]
    fn a_further_result_in_a_parameter_register_stays_in_its_variable() {
        // v1 = f(rbx); v2 = rbx; return v2; with rbx the parameter.
        let (first, second) = (VARIABLE_BASE, VARIABLE_BASE + 1);
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                Stmt::Call {
                    kind: velk_types::types::CallKind::Invoke,
                    target: Some(0x1000),
                    through: None,
                    convention: Convention::GoAmd64,
                    args: Some(vec![Expr::reg(3, 64)]),
                    floats_named: false,
                    abi: None,
                    clobbers: None,
                    outputs: velk_ir::ir::fallback_call_outputs(Convention::GoAmd64, None),
                    via: None,
                    at: None,
                },
                Stmt::Assign {
                    dest: RegRef {
                        index: first,
                        width: 64,
                    },
                    value: Expr::reg(0, 64),
                    at: None,
                },
                Stmt::Assign {
                    dest: RegRef {
                        index: second,
                        width: 64,
                    },
                    value: Expr::reg(3, 64),
                    at: None,
                },
                Stmt::Ret {
                    value: Expr::reg(second, 64),
                    at: None,
                },
            ],
        );
        ir.params = vec![Param {
            index: 3,
            name: "a0".to_owned(),
            ty: CType::I64,
        }];

        copy_propagate(&mut ir);

        assert!(
            matches!(ir.blocks[0].stmts.as_slice(), [Stmt::Call { .. }, Stmt::Assign { dest, value: copied, .. }, Stmt::Assign { .. }, Stmt::Ret { value, .. }] if dest.index == first && *copied == Expr::reg(0, 64) && *value == Expr::reg(second, 64)),
            "{}",
            ir.render()
        );
    }

    #[test]
    fn a_load_does_not_move_past_a_store() {
        let load = |index| Expr::Load {
            addr: Box::new(Expr::reg(index, 64)),
            width: 4,
            signed: false,
        };
        let assign = |index, value| Stmt::Assign {
            dest: RegRef { index, width: 64 },
            value,
            at: None,
        };
        let store = |value, addr| Stmt::Store {
            addr: Expr::reg(addr, 64),
            value: Expr::reg(value, 64),
            width: 4,
            at: None,
        };
        // t = *a; *a = *b; *b = t;
        let mut ir = FunctionIr::single_block(
            Isa::AArch64,
            vec![
                assign(8, load(1)),
                assign(9, load(0)),
                store(8, 0),
                store(9, 1),
                Stmt::Ret {
                    value: Expr::Const(0),
                    at: None,
                },
            ],
        );

        inline_local_copies(&mut ir);

        let stmts = &ir.blocks[0].stmts;
        let saved = stmts
            .iter()
            .position(|stmt| matches!(stmt, Stmt::Assign { dest, .. } if dest.index == 9));
        let overwritten = stmts
            .iter()
            .position(|stmt| matches!(stmt, Stmt::Store { addr, .. } if *addr == Expr::reg(0, 64)));
        assert!(
            saved.is_some_and(|saved| Some(saved) < overwritten),
            "the load of *a stays before the store to *a:\n{}",
            ir.render()
        );
    }

    #[test]
    fn keeps_a_definition_a_later_block_reads() {
        let load = Expr::Load {
            addr: Box::new(Expr::reg(1, 64)),
            width: 8,
            signed: false,
        };
        let mut ir = FunctionIr::single_block(
            Isa::AArch64,
            vec![
                Stmt::Assign {
                    dest: RegRef {
                        index: 8,
                        width: 64,
                    },
                    value: load,
                    at: None,
                },
                Stmt::Brif {
                    cond: Cond::Eq,
                    lhs: Expr::reg(8, 64),
                    rhs: Expr::Const(0),
                    target: 0x10,
                    at: None,
                },
            ],
        );
        ir.blocks.push(Block {
            start: 0x8,
            stmts: vec![Stmt::Ret {
                value: Expr::reg(8, 64),
                at: None,
            }],
        });
        ir.blocks.push(Block {
            start: 0x10,
            stmts: vec![Stmt::Ret {
                value: Expr::Const(0),
                at: None,
            }],
        });

        inline_local_copies(&mut ir);

        assert!(
            matches!(ir.blocks[0].stmts[0], Stmt::Assign { dest, .. } if dest.index == 8),
            "{}",
            ir.render()
        );
    }

    #[test]
    fn inlines_a_masked_temporary() {
        let masked = |index| Expr::bin(BinOp::And, Expr::reg(index, 64), Expr::Const(0xffff_ffff));
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                Stmt::Assign {
                    dest: RegRef {
                        index: 0,
                        width: 64,
                    },
                    value: masked(1),
                    at: None,
                },
                Stmt::Assign {
                    dest: RegRef {
                        index: 2,
                        width: 64,
                    },
                    value: Expr::bin(BinOp::ModS, masked(0), masked(2)),
                    at: None,
                },
                Stmt::Ret {
                    value: masked(2),
                    at: None,
                },
            ],
        );

        copy_propagate(&mut ir);

        assert!(
            !matches!(ir.blocks[0].stmts.first(), Some(Stmt::Assign { dest, .. }) if dest.index == 0),
            "the masked copy should inline: {:?}",
            ir.blocks[0].stmts
        );
    }
    #[test]
    fn copies_keep_a_precise_calls_preserved_output_source() {
        let mut ir = FunctionIr::single_block(
            Isa::AArch64,
            vec![
                Stmt::Assign {
                    dest: RegRef {
                        index: 1,
                        width: 64,
                    },
                    value: Expr::Const(17),
                    at: None,
                },
                Stmt::Call {
                    kind: velk_types::types::CallKind::Invoke,
                    target: Some(0x1000),
                    through: None,
                    convention: Convention::Aapcs64,
                    args: Some(Vec::new()),
                    floats_named: true,
                    abi: None,
                    clobbers: Some(Default::default()),
                    outputs: vec![velk_ir::ir::CallOutput {
                        register: 1,
                        dest: RegRef {
                            index: VARIABLE_BASE,
                            width: 64,
                        },
                    }],
                    via: None,
                    at: None,
                },
                Stmt::Ret {
                    value: Expr::reg(VARIABLE_BASE, 64),
                    at: None,
                },
            ],
        );
        let before = ir.clone();
        for pass in [copy_propagate, inline_local_copies] {
            ir = before.clone();
            pass(&mut ir);
            assert!(
                matches!(ir.blocks[0].stmts.first(), Some(Stmt::Assign { dest, value: Expr::Const(17), .. }) if dest.index == 1),
                "{}",
                ir.render()
            );
            let setup = eval::Setup {
                seed: 5,
                convention: eval::Convention {
                    arguments: &[],
                    clobbered: &[],
                },
                registers: &[],
                memory: &[],
                step_limit: 32,
            };
            let expected = eval::run(&before, &setup);
            assert!(matches!(&expected, Outcome::Return { value: 17, .. }));
            assert_eq!(eval::run(&ir, &setup), expected);
        }
    }
    #[test]
    fn declared_inputs_keep_their_load_producer_and_fallback_arguments() {
        for arguments in [Vec::new(), vec![Expr::reg(7, 64)]] {
            let call = Stmt::Call {
                kind: velk_types::types::CallKind::Invoke,
                target: Some(0x1000),
                through: None,
                convention: Convention::SysV,
                args: Some(arguments),
                floats_named: true,
                clobbers: Some(Default::default()),
                outputs: Vec::new(),
                abi: Some(crate::passes::test_call_abi(vec![7], false)),
                via: None,
                at: None,
            };
            let load = Expr::Load {
                addr: Box::new(Expr::reg(2, 64)),
                width: 8,
                signed: false,
            };
            let producer = Stmt::Assign {
                dest: RegRef {
                    index: 7,
                    width: 64,
                },
                value: load.clone(),
                at: None,
            };
            let before = FunctionIr::single_block(
                Isa::X86_64,
                vec![
                    producer.clone(),
                    call.clone(),
                    Stmt::Ret {
                        value: Expr::Const(0),
                        at: None,
                    },
                ],
            );
            for pass in copy_passes() {
                let mut ir = before.clone();
                pass(&mut ir);
                assert!(
                    matches!(&ir.blocks[0].stmts[0], Stmt::Assign { dest, value, .. }
                    if dest.index == 7 && *value == load)
                );
                assert_eq!(format!("{:?}", ir.blocks[0].stmts[1]), format!("{call:?}"));
            }
        }
    }

    #[test]
    fn declared_reads_refuse_substitution_but_unattached_calls_allow_it() {
        let mut call = Stmt::Call {
            kind: velk_types::types::CallKind::Invoke,
            target: Some(0x1000),
            through: None,
            convention: Convention::SysV,
            args: Some(vec![Expr::reg(7, 64)]),
            floats_named: true,
            clobbers: Some(Default::default()),
            outputs: Vec::new(),
            abi: Some(crate::passes::test_call_abi(vec![7], false)),
            via: None,
            at: None,
        };
        assert_eq!(super::count_register_reads(&call, 7), 2);
        let original = call.clone();
        assert!(!super::substitute_statement(
            &mut call,
            7,
            64,
            &Expr::Const(9)
        ));
        assert_eq!(format!("{call:?}"), format!("{original:?}"));
        if let Stmt::Call { abi, .. } = &mut call {
            *abi = None;
        }
        assert_eq!(super::count_register_reads(&call, 7), 1);
        if let Stmt::Call { through, .. } = &mut call {
            *through = Some(Expr::bin(BinOp::Add, Expr::reg(7, 64), Expr::reg(7, 64)));
        }
        assert_eq!(super::count_register_reads(&call, 7), 3);
        if let Stmt::Call { through, .. } = &mut call {
            *through = None;
        }
        assert!(super::substitute_statement(
            &mut call,
            7,
            64,
            &Expr::Const(9)
        ));
        assert!(matches!(call, Stmt::Call { args: Some(args), .. } if args == [Expr::Const(9)]));
    }
}
