//! Call arguments, output tracking, rendering, and result fusion.

use std::collections::{HashMap, HashSet};

use crate::ir::{BinOp, CallOutput, Cond, Expr, FunctionIr, Stmt, VARIABLE_BASE};
use crate::passes::copies::reads_memory;
use crate::render::expr::Ctx;
use crate::render::structure::Node;

/// The longest statement, without its indentation, a call may be written
/// into.
const LINE: usize = 100;
/// The longest call a condition may take in.
const CONDITION_CALL: usize = 60;

mod mips_syscalls;
mod outputs;

use outputs::precision;
pub(super) use outputs::{captured, render, returned};

type Bindings = Vec<(u16, u16, u8)>;

#[derive(PartialEq, Eq, Hash)]
struct CallKey {
    target: Option<u64>,
    through: Option<Expr>,
    convention: std::mem::Discriminant<crate::ir::Convention>,
    args: Option<Vec<Expr>>,
    floats_named: bool,
    clobbers: Option<crate::ir::Registers>,
    outputs: Bindings,
}

#[derive(Default)]
pub(super) struct Outputs {
    live: HashMap<CallKey, HashSet<u16>>,
    selector_slots: HashMap<u16, u64>,
    pub(super) sources: HashMap<u16, String>,
    pub(super) declarations: Vec<String>,
    pub(super) temporary: String,
    /// The variable that holds what a call returns in a structure of each
    /// number of values.
    pub(super) results: std::collections::BTreeMap<usize, String>,
    /// How many values each call through a pointer returns, where what
    /// follows it uses more than one.
    sites: HashMap<CallKey, usize>,
    pub(super) dynamic_target: String,
    snapshot_sizes: std::cell::RefCell<HashSet<usize>>,
}

fn key(stmt: &Stmt) -> CallKey {
    let Stmt::Call {
        target,
        through,
        convention,
        args,
        floats_named,
        clobbers,
        ..
    } = stmt
    else {
        unreachable!("a call key requires a call");
    };
    let outputs = stmt
        .call_outputs()
        .iter()
        .map(|output| (output.register, output.dest.index, output.dest.width))
        .collect();
    CallKey {
        target: *target,
        through: through.clone(),
        convention: std::mem::discriminant(convention),
        args: args.clone(),
        floats_named: *floats_named,
        clobbers: *clobbers,
        outputs,
    }
}

impl Outputs {
    pub(super) fn shared_declaration(&self, body: &mut String) -> Option<String> {
        // Rendering may try alternatives; only declarations in the final body count.
        let declarations: Vec<_> = self
            .snapshot_sizes
            .borrow()
            .iter()
            .map(|size| (*size, format!("uint64_t {}[{size}];\n", self.temporary)))
            .filter(|(_, declaration)| body.lines().any(|line| line.trim() == declaration.trim()))
            .collect();
        let count: usize = declarations
            .iter()
            .map(|(_, declaration)| {
                body.lines()
                    .filter(|line| line.trim() == declaration.trim())
                    .count()
            })
            .sum();
        if count <= 1 {
            return None;
        }
        let size = declarations
            .iter()
            .map(|(size, _)| *size)
            .max()
            .unwrap_or(0);
        *body = body
            .lines()
            .filter(|line| {
                !declarations
                    .iter()
                    .any(|(_, declaration)| line.trim() == declaration.trim())
            })
            .map(|line| format!("{line}\n"))
            .collect();
        Some(format!("uint64_t {}[{size}];\n", self.temporary))
    }

    pub(super) fn new(
        ir: &FunctionIr,
        machine: &[(u16, String)],
        reserved: &mut super::names::Names<'_>,
    ) -> Self {
        let mut outputs = Self::default();
        if !ir
            .blocks
            .iter()
            .flat_map(|block| &block.stmts)
            .any(|stmt| matches!(stmt, Stmt::Call { .. }))
        {
            return outputs;
        }
        outputs.temporary = super::vacant_name("call_values", reserved);
        for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
            if let Stmt::Call {
                target: Some(target),
                through: None,
                ..
            } = stmt
                && let Some(count) = ir.callee_results.get(target)
                && !outputs.results.contains_key(count)
            {
                let name = super::vacant_name("results", reserved);
                outputs.results.insert(*count, name);
            }
        }
        if ir.blocks.iter().flat_map(|block| &block.stmts).any(|stmt| {
            matches!(
                stmt,
                Stmt::Call {
                    target: None,
                    through: None,
                    ..
                }
            )
        }) {
            outputs.dynamic_target = super::vacant_name("velk_dynamic_call_target", reserved);
        }
        let incoming = crate::ir::cfg::live_in(ir);
        let live_outs = crate::ir::cfg::live_outs(ir, &incoming);
        for (block, mut live) in ir.blocks.iter().zip(live_outs) {
            for stmt in block.stmts.iter().rev() {
                if matches!(stmt, Stmt::Call { .. }) {
                    let used = outputs.live.entry(key(stmt)).or_default();
                    used.extend(
                        stmt.call_outputs()
                            .iter()
                            .filter(|output| live.contains(&output.dest.index))
                            .map(|output| output.dest.index),
                    );
                }
                let (writes, reads) = crate::ir::visit::statement_registers(stmt);
                live.retain(|register| !writes.contains(register));
                live.extend(reads);
            }
        }
        // Go keeps no value in a register over a call, so the furthest
        // result register used after a call through a pointer tells how
        // many values its callee returns.
        for (stmt, read) in read_after_pointer_calls(ir) {
            // The values past the first are taken together: one read
            // past a value nothing reads is no result.
            let positions: HashSet<usize> = stmt
                .call_outputs()
                .iter()
                .filter(|output| read.contains(&output.dest.index))
                .filter_map(|output| result_position(stmt, output))
                .collect();
            let count = (1..)
                .find(|position| !positions.contains(position))
                .unwrap_or(1);
            if count < 2 {
                continue;
            }
            let known = outputs.sites.entry(key(stmt)).or_default();
            *known = (*known).max(count);
        }
        for count in outputs.sites.values() {
            if !outputs.results.contains_key(count) {
                let name = super::vacant_name("results", reserved);
                outputs.results.insert(*count, name);
            }
        }
        for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
            for output in stmt.call_outputs() {
                if !outputs.used(stmt, output) || outputs.sources.contains_key(&output.register) {
                    continue;
                }
                let name = match machine
                    .iter()
                    .find(|(register, _)| *register == output.register)
                {
                    Some((_, name)) => name.clone(),
                    None => {
                        let name = super::variable_name(reserved);
                        outputs.declarations.push(name.clone());
                        name
                    }
                };
                outputs.sources.insert(output.register, name);
            }
        }
        outputs
    }

    pub(super) fn find_selector_slots(&mut self, ir: &FunctionIr) {
        let mut writes = HashMap::<u16, usize>::new();
        for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
            for register in crate::ir::visit::statement_registers(stmt).0 {
                *writes.entry(register).or_default() += 1;
            }
            if let Stmt::Assign {
                dest,
                value: Expr::Load { addr, width: 8, .. },
                ..
            } = stmt
                && dest.width == 64
                && let Expr::Const(slot) = addr.as_ref()
            {
                self.selector_slots.insert(dest.index, *slot);
            }
        }
        self.selector_slots
            .retain(|register, _| writes.get(register) == Some(&1));
    }

    /// The numbers of values the calls through pointers return.
    pub(super) fn site_results(&self) -> impl Iterator<Item = usize> + '_ {
        self.sites.values().copied()
    }

    pub(super) fn used(&self, stmt: &Stmt, output: &CallOutput) -> bool {
        self.live
            .get(&key(stmt))
            .is_none_or(|live| live.contains(&output.dest.index))
    }
}

/// Each call of Go's register convention through a pointer, with the
/// registers some path reads after it before writing them. What a later
/// call takes as arguments is counted as read only where Go lists the
/// arguments of the callee: elsewhere the number is itself an estimate.
fn read_after_pointer_calls(ir: &FunctionIr) -> Vec<(&Stmt, HashSet<u16>)> {
    let through_pointer = |stmt: &Stmt| {
        matches!(stmt, Stmt::Call { target, through, convention, .. }
            if convention.go_registers() && (through.is_some() || target.is_none()))
    };
    let mut found = Vec::new();
    if !ir
        .blocks
        .iter()
        .flat_map(|block| &block.stmts)
        .any(through_pointer)
    {
        return found;
    }
    let step = |stmt: &Stmt, live: &mut HashSet<u16>| {
        let (writes, mut reads) = crate::ir::visit::statement_registers(stmt);
        if let Stmt::Call {
            target,
            through,
            args,
            ..
        } = stmt
        {
            reads.clear();
            if let Some(through) = through {
                crate::ir::visit::collect_reads(through, &mut reads);
            }
            if through.is_none() && target.is_some_and(|target| ir.listed_callees.contains(&target))
            {
                for value in args.iter().flatten() {
                    crate::ir::visit::collect_reads(value, &mut reads);
                }
            }
        }
        live.retain(|register| !writes.contains(register));
        live.extend(reads);
    };
    let edges = crate::ir::cfg::all_edges(&ir.blocks, &ir.landing_pads);
    let mut entering = vec![HashSet::new(); ir.blocks.len()];
    let leaving = |entering: &[HashSet<u16>], index: usize| {
        let mut live = HashSet::new();
        for next in edges[index].normal.iter().chain(&edges[index].exceptional) {
            live.extend(entering[*next].iter().copied());
        }
        live
    };
    let mut changed = true;
    while changed {
        changed = false;
        for index in (0..ir.blocks.len()).rev() {
            let mut live = leaving(&entering, index);
            for stmt in ir.blocks[index].stmts.iter().rev() {
                step(stmt, &mut live);
            }
            if live != entering[index] {
                entering[index] = live;
                changed = true;
            }
        }
    }
    for (index, block) in ir.blocks.iter().enumerate() {
        let mut live = leaving(&entering, index);
        for stmt in block.stmts.iter().rev() {
            if through_pointer(stmt) {
                found.push((stmt, live.clone()));
            }
            step(stmt, &mut live);
        }
    }
    found
}

pub(super) fn scalar_output<'a>(call: &'a Stmt, ctx: &Ctx<'_>) -> Option<&'a CallOutput> {
    match return_type(call, ctx) {
        Some(ty) => crate::analysis::prototypes::scalar_call_output(call, ty),
        None => call.primary_call_output(),
    }
}

fn return_type<'a>(call: &Stmt, ctx: &'a Ctx<'_>) -> Option<&'a crate::ir::CType> {
    let Stmt::Call {
        target, through, ..
    } = call
    else {
        return None;
    };
    if let Some(signature) = ctx.virtual_tables.signature(call, ctx) {
        return Some(&signature.ret);
    }
    match through {
        Some(Expr::Load { addr, width, .. })
            if *width == crate::arch::pointer_bytes(ctx.isa)
                && let Expr::Const(slot) = addr.as_ref() =>
        {
            ctx.symbols.import_returns.get(slot)
        }
        Some(_) => None,
        None => {
            let Some(target) = target else {
                return None;
            };
            match ctx.callee_signatures.get(target) {
                _ if *target == ctx.ir.addr => Some(&ctx.ir.ret_type),
                Some(signature) => Some(&signature.ret),
                None => ctx
                    .symbols
                    .function_returns
                    .get(target)
                    .or_else(|| ctx.ir.callee_float_returns.get(target))
                    .or_else(|| {
                        let Some(prototype) = ctx.symbols.unused_parameters.get(target) else {
                            return None;
                        };
                        if !prototype.params.is_empty()
                            || (prototype.ret == crate::ir::CType::Void
                                && call
                                    .call_outputs()
                                    .iter()
                                    .any(|output| ctx.call_outputs.used(call, output)))
                        {
                            return None;
                        }
                        Some(&prototype.ret)
                    }),
            }
        }
    }
}

/// How many values the callee returns in one structure, when it does.
pub(super) fn results(call: &Stmt, ctx: &Ctx<'_>) -> Option<usize> {
    let target = match call {
        Stmt::Call {
            target: Some(target),
            through: None,
            ..
        } => target,
        Stmt::Call { .. } if !ctx.call_outputs.sites.is_empty() => {
            return ctx.call_outputs.sites.get(&key(call)).copied();
        }
        _ => return None,
    };
    if *target == ctx.ir.addr {
        return (ctx.results > 0).then_some(ctx.results);
    }
    ctx.ir.callee_results.get(target).copied()
}

/// Which of the integer values a callee returns `output` is.
fn result_position(call: &Stmt, output: &CallOutput) -> Option<usize> {
    let Stmt::Call { convention, .. } = call else {
        return None;
    };
    convention
        .results()
        .iter()
        .take_while(|register| !convention.float_arguments().contains(register))
        .position(|register| *register == output.register)
}

pub(super) fn scalar_fusion(call: &Stmt, ctx: &Ctx<'_>) -> Option<crate::ir::RegRef> {
    let Some(output) = scalar_output(call, ctx) else {
        return None;
    };
    if !matches!(output.dest.width, 32 | 64)
        || ctx
            .declared
            .get(&output.dest.index)
            .is_some_and(|declared| declared.integer && !matches!(declared.bits, 32 | 64))
        || precision(return_type(call, ctx)).is_some()
        || call
            .preserved_output_sources()
            .iter()
            .any(|(index, _)| call.call_outputs()[*index] == *output)
        || call.call_outputs().iter().any(|other| {
            other != output
                && ctx.call_outputs.used(call, other)
                && !identity_output(call, other, ctx)
        })
    {
        return None;
    }
    Some(output.dest)
}

fn identity_output(call: &Stmt, output: &CallOutput, ctx: &Ctx<'_>) -> bool {
    if output.dest.width != 64 {
        return false;
    }
    let preserved = call.preserved_output_sources();
    let void_clobber = return_type(call, ctx) == Some(&crate::ir::CType::Void)
        && !preserved
            .iter()
            .any(|(index, _)| call.call_outputs()[*index] == *output);
    if void_clobber
        && ctx
            .declared
            .get(&output.dest.index)
            .is_some_and(|ty| ty.param)
    {
        return true;
    }
    let source = preserved
        .iter()
        .find(|(index, _)| call.call_outputs()[*index] == *output)
        .map(|(_, register)| ctx.register(*register, 64));
    if source.is_none() && scalar_output(call, ctx) == Some(output) {
        return false;
    }
    let source = source
        .as_ref()
        .or_else(|| ctx.call_outputs.sources.get(&output.register));
    let target = ctx.register(output.dest.index, 64);
    source == Some(&target)
        && !call.call_outputs().iter().any(|other| {
            other != output && ctx.register(other.dest.index, other.dest.width) == target
        })
}

pub(super) fn expression(call: &Stmt, ctx: &Ctx<'_>) -> String {
    if let Some(expression) = super::com_calls::expression(call, ctx) {
        return expression;
    }
    let Stmt::Call {
        target,
        through,
        args,
        convention,
        ..
    } = call
    else {
        unreachable!("a call expression requires a call");
    };
    let unknown_arguments = args.is_none() && ctx.isa == crate::loader::Isa::I386;
    let number = match args.as_ref().and_then(|values| values.first()) {
        Some(Expr::Const(number)) => super::system_call_name(*convention, *number),
        _ => None,
    };
    let values = args;
    let mut args: Vec<String> = args
        .iter()
        .flatten()
        .map(|arg| super::argument(arg, ctx))
        .collect();
    // The last arguments of a Go function that takes some in
    // floating-point registers are numbers, not their bits.
    if through.is_none()
        && let Some(floats) = target.and_then(|target| ctx.ir.callee_floats.get(&target))
        && let Some(values) = values
        && let Some(first) = values.len().checked_sub(*floats)
    {
        for (text, value) in args.iter_mut().zip(values).skip(first) {
            if let Some(precision) = super::stmt::value_precision(value, ctx) {
                *text = super::expr::float_operand(value, precision, ctx, 0, false);
            }
        }
    }
    let named_syscall = number.and_then(|name| match name {
        "read" | "write" => Some((name, 3)),
        "exit" | "exit_group" => Some((name, 1)),
        _ => None,
    });
    if let Some((_, count)) = named_syscall {
        args.remove(0);
        args.truncate(count);
    } else if let (Some(name), Some(first)) = (number, args.first_mut()) {
        *first = format!("{first} /* SYS_{name} */");
    }
    let word_type = if crate::arch::pointer_bytes(ctx.isa) == 4 {
        "uint32_t"
    } else {
        "uint64_t"
    };
    let callee = if let Some(callee) = ctx.virtual_tables.callee(call, ctx) {
        callee
    } else {
        match (through, target) {
            _ if matches!(
                convention,
                crate::ir::Convention::SyscallI386
                    | crate::ir::Convention::SyscallX86
                    | crate::ir::Convention::SyscallArm
                    | crate::ir::Convention::SyscallRiscv
                    | crate::ir::Convention::SyscallMips
            ) =>
            {
                named_syscall
                    .map_or_else(|| "syscall".to_owned(), |(name, _)| format!("linux_{name}"))
            }
            (Some(Expr::Load { addr, width, .. }), _)
                if *width == crate::arch::pointer_bytes(ctx.isa)
                    && let Expr::Const(slot) = addr.as_ref()
                    && let Some(name) = ctx.symbols.import_name(slot) =>
            {
                super::sanitize(name)
            }
            (Some(through), _) => {
                let text = super::render_value(through, ctx);
                let returned = results(call, ctx)
                    .map_or_else(|| word_type.to_owned(), super::results::type_name);
                if text.contains(char::is_whitespace) {
                    format!("(({returned} (*)())({text}))")
                } else {
                    format!("(({returned} (*)()){text})")
                }
            }
            (None, Some(target)) => ctx
                .symbols
                .functions
                .get(target)
                .map_or_else(|| format!("sub_{target:x}"), |name| super::sanitize(name)),
            (None, None) => format!(
                "(({} (*)())(uintptr_t){}())",
                results(call, ctx).map_or_else(|| word_type.to_owned(), super::results::type_name),
                ctx.call_outputs.dynamic_target
            ),
        }
    };
    let returns_used = call
        .call_outputs()
        .iter()
        .any(|output| ctx.call_outputs.used(call, output) && !identity_output(call, output, ctx));
    if !callee.contains(['(', ')', ' ', '*']) && !callee.starts_with("__builtin_") {
        ctx.taken.borrow_mut().insert(callee.clone());
        ctx.call_returns_used
            .borrow_mut()
            .entry(callee.clone())
            .and_modify(|seen| *seen |= returns_used)
            .or_insert(returns_used);
    }
    let semantic_name = if through.is_none() {
        target
            .and_then(|target| ctx.symbols.original_functions.get(&target))
            .map(|name| super::sanitize(name))
    } else {
        None
    };
    let own = through.is_none() && *target == Some(ctx.ir.addr);
    if !unknown_arguments
        && through.is_none()
        && !target.is_some_and(|address| ctx.callee_signatures.contains_key(&address))
        && let Some(types) = target.and_then(|address| ctx.symbols.unused_parameters.get(&address))
    {
        while args.len() < types.params.len() {
            args.push("0".into());
        }
        if !types.params.iter().any(super::prelude::promoted_parameter) {
            return format!("{callee}({})", args.join(", "));
        }
    }
    let recovered_parameters = target
        .and_then(|address| ctx.symbols.unused_parameters.get(&address))
        .filter(|types| types.params.iter().any(super::prelude::promoted_parameter));
    let promoted_parameters =
        target.and_then(|address| ctx.symbols.function_parameters.get(&address));
    let virtual_signature = ctx.virtual_tables.signature(call, ctx);
    let parameters: Option<Vec<&crate::ir::CType>> = if let Some(signature) = virtual_signature {
        Some(signature.params.iter().map(|(_, ty)| ty).collect())
    } else if own {
        if let Some(plan) = ctx.abi {
            Some(plan.params.iter().map(|(_, ty)| ty).collect())
        } else {
            let mut parameters = Vec::new();
            let mut registers = ctx.ir.params.iter();
            for position in 0..ctx
                .ir
                .params
                .len()
                .saturating_add(ctx.ir.stack_params.len())
            {
                if let Some(param) = ctx
                    .ir
                    .stack_params
                    .iter()
                    .find(|param| param.position == position)
                {
                    parameters.push(&param.ty);
                } else if let Some(param) = registers.next() {
                    parameters.push(&param.ty);
                }
            }
            Some(parameters)
        }
    } else {
        target
            .and_then(|target| ctx.callee_signatures.get(&target))
            .map(|signature| signature.params.iter().map(|(_, ty)| ty).collect())
            .or_else(|| recovered_parameters.map(|types| types.params.iter().collect()))
            .or_else(|| promoted_parameters.map(|types| types.iter().collect()))
    };
    let recovered = virtual_signature.is_none()
        && !own
        && !target.is_some_and(|address| ctx.callee_signatures.contains_key(&address))
        && (recovered_parameters.is_some() || promoted_parameters.is_some());
    // A callee whose declaration is known takes each argument as the type
    // it declares: an integer converts to its parameter's width as C
    // converts it, and a pointer is passed as one.
    if (through.is_none() || virtual_signature.is_some())
        && let Some(parameters) = &parameters
        && parameters.len() == args.len()
    {
        let arguments = args.iter_mut().zip(values.iter().flatten()).zip(parameters);
        for (position, ((text, value), ty)) in arguments.enumerate() {
            if recovered && let Some(precision) = precision(Some(ty)) {
                *text = super::expr::float_operand(value, precision, ctx, 0, false);
                continue;
            }
            if recovered
                && ty.integer().is_some()
                && !matches!(value, Expr::Reg { index, .. } if ctx.go_word_types.contains_key(index))
                && (matches!(ty, crate::ir::CType::Named(name) if matches!(name.as_str(), "_Bool" | "bool"))
                    || !super::expr::print_value_at(value, ctx, 64, false).is_pointer())
            {
                continue;
            }
            *text = match ty.integer() {
                Some((bits, signed)) if !ty.is_pointer() => {
                    super::expr::print_declared_value(
                        value,
                        ctx,
                        Some(super::expr::Declared {
                            bits,
                            signed,
                            param: false,
                            integer: true,
                        }),
                    )
                    .text
                }
                _ => {
                    let recovered_structure = ty.pointee_struct().is_some_and(|name| {
                        ctx.ir
                            .structures
                            .iter()
                            .any(|structure| structure.name == name)
                    });
                    let printed = super::expr::print_value_at(value, ctx, 64, false);
                    // These buffers carry a separate byte count.
                    if ty.to_string() == "const void *"
                        && printed.is_pointer()
                        && printed.text.starts_with('"')
                        && matches!(
                            (semantic_name.as_deref().unwrap_or(&callee), position),
                            (
                                "runtime_printstring" | "runtime_throw" | "runtime_convTstring",
                                0
                            ) | ("runtime_mapaccess1_faststr", 2)
                        )
                    {
                        *text = printed.text;
                        continue;
                    }
                    let pointer = if recovered_structure && !printed.is_pointer() {
                        "void *".to_owned()
                    } else {
                        ty.to_string()
                    };
                    super::conformed(value, printed, Some(&pointer), ctx)
                }
            };
        }
    } else if let Some(prototype) = ctx.symbols.library_prototypes.get(&callee).or_else(|| {
        crate::analysis::prototypes::of(
            semantic_name.as_deref().unwrap_or(&callee),
            ctx.symbols.target_format == Some(crate::loader::Format::MachO),
        )
    }) {
        let fallback = crate::analysis::prototypes::of(
            semantic_name.as_deref().unwrap_or(&callee),
            ctx.symbols.target_format == Some(crate::loader::Format::MachO),
        );
        for (index, ((text, value), ty)) in args
            .iter_mut()
            .zip(values.iter().flatten())
            .zip(&prototype.params)
            .enumerate()
        {
            if let Some(precision) = precision(Some(ty)) {
                *text = super::expr::float_operand(value, precision, ctx, 0, false);
                continue;
            }
            let pointer = ty.is_pointer().then(|| ty.to_string());
            // A newly typed pointer need not refer to a null-terminated byte string.
            let preserve_address = pointer.is_some()
                && ctx.symbols.library_prototypes.contains_key(&callee)
                && fallback.and_then(|prototype| prototype.params.get(index)) != Some(ty)
                && matches!(value, Expr::Const(address) if ctx.strings.contains_key(address));
            let printed = if preserve_address {
                super::expr::print_address(value, ctx)
            } else {
                super::expr::print_value_at(value, ctx, 64, false)
            };
            *text = super::conformed(value, printed, pointer.as_deref(), ctx);
        }
    }
    // Recovered va_list storage has a different C type from the header's
    // compiler-internal array element. The object address is unchanged.
    if callee == "vprintf"
        && ctx
            .symbols
            .library_prototypes
            .get(&callee)
            .is_some_and(|prototype| {
                matches!(prototype.params.get(1), Some(crate::ir::CType::Pointer(target))
                if target.as_ref() == &crate::ir::CType::Void)
            })
        && let Some((text, value)) = args
            .get_mut(1)
            .zip(values.as_ref().and_then(|values| values.get(1)))
        && super::naming::pointer_target(value, ctx) != Some(crate::ir::CType::Void)
        && !text.starts_with("(void *)")
    {
        *text = format!("(void *)({text})");
    }
    let selector_slot = match values.as_ref().and_then(|args| args.get(1)) {
        Some(Expr::Load { addr, width: 8, .. }) => match addr.as_ref() {
            Expr::Const(slot) => Some(*slot),
            _ => None,
        },
        Some(Expr::Reg { index, width: 64 }) => ctx.call_outputs.selector_slots.get(index).copied(),
        _ => None,
    };
    if callee == "objc_msgSend"
        && let Some(selector) = selector_slot.and_then(|slot| ctx.symbols.objc_selectors.get(&slot))
        && let Some(text) = args.get_mut(1)
    {
        *text = format!("{text} /* @selector({selector}) */");
    }
    let prototype = ctx.symbols.library_prototypes.get(&callee).or_else(|| {
        crate::analysis::prototypes::of(
            semantic_name.as_deref().unwrap_or(&callee),
            ctx.symbols.target_format == Some(crate::loader::Format::MachO),
        )
        .filter(|prototype| {
            return_type(call, ctx) == Some(&prototype.ret)
                || (return_type(call, ctx).is_none() && !returns_used)
        })
    });
    let unmatched = if unknown_arguments {
        Some(return_type(call, ctx).unwrap_or(&crate::ir::CType::U64))
    } else if own
        && parameters
            .as_ref()
            .is_some_and(|params| params.len() != args.len())
    {
        Some(&ctx.ir.ret_type)
    } else if let Some(prototype) = prototype
        && (args.len() < prototype.params.len()
            || (!prototype.variadic && args.len() != prototype.params.len()))
    {
        Some(&prototype.ret)
    } else {
        None
    };
    let callee = if let Some(ret) = unmatched {
        let pointer = super::declaration(ret, "(*)()");
        format!("/* unresolved call signature */ (({pointer}){callee})")
    } else {
        callee
    };
    if unknown_arguments {
        return format!("/* unknown call arguments */ {callee}()");
    }
    // Where nothing declares how many arguments the callee takes, the
    // last registers the caller left unset pass none.
    if parameters.is_none()
        && !own
        && through.is_none()
        && let Some(values) = values
        && values.len() == args.len()
    {
        let unset = |value: &Expr| {
            matches!(
                value,
                Expr::Apply {
                    op: crate::ir::Operation::Undefined,
                    ..
                }
            )
        };
        let kept = values
            .iter()
            .rposition(|value| !unset(value))
            .map_or(0, |last| last + 1);
        args.truncate(kept);
    }
    // The arguments in the order the callee declares its parameters.
    if recovered
        && let Some(order) = target.and_then(|address| ctx.symbols.function_orders.get(&address))
        && order.len() == args.len()
        && order.iter().all(|argument| *argument < args.len())
    {
        args = order
            .iter()
            .map(|argument| args[*argument].clone())
            .collect();
    }
    format!("{callee}({})", args.join(", "))
}

/// The variables the structured function reads exactly once.
pub(super) fn read_once(nodes: &[Node]) -> HashSet<u16> {
    let mut counts = HashMap::new();
    count_nodes(nodes, &mut counts);
    counts
        .into_iter()
        .filter(|(_, count)| *count == 1)
        .map(|(register, _)| register)
        .collect()
}

fn count_nodes(nodes: &[Node], counts: &mut HashMap<u16, usize>) {
    for node in nodes {
        match node {
            Node::Stmt(stmt) => {
                for operand in stmt.operands() {
                    count_expr(operand, counts);
                }
                for (_, source) in stmt.preserved_output_sources() {
                    *counts.entry(source).or_default() += 1;
                }
            }
            Node::If {
                lhs,
                rhs,
                then,
                els,
                ..
            } => {
                count_expr(lhs, counts);
                count_expr(rhs, counts);
                count_nodes(then, counts);
                count_nodes(els, counts);
            }
            Node::DoWhile { lhs, rhs, body, .. } => {
                count_expr(lhs, counts);
                count_expr(rhs, counts);
                count_nodes(body, counts);
            }
            Node::While {
                prefix,
                lhs,
                rhs,
                body,
                ..
            } => {
                count_nodes(prefix, counts);
                count_expr(lhs, counts);
                count_expr(rhs, counts);
                count_nodes(body, counts);
            }
            Node::Forever { body } => count_nodes(body, counts),
            Node::Switch {
                index,
                arms,
                default,
                ..
            } => {
                count_expr(index, counts);
                for (_, body) in arms {
                    count_nodes(body, counts);
                }
                if let Some(body) = default {
                    count_nodes(body, counts);
                }
            }
            Node::Label(_) | Node::Break { .. } | Node::Continue { .. } => {}
        }
    }
}

fn count_expr(expr: &Expr, counts: &mut HashMap<u16, usize>) {
    match expr {
        Expr::Reg { index, .. } => *counts.entry(*index).or_default() += 1,
        _ => {
            for child in crate::ir::visit::children(expr) {
                count_expr(child, counts);
            }
        }
    }
}

/// `call` written into `next`, the node after it, when `next` is the one
/// reader of the call's result, as an argument, a stored
/// or returned value, or one side of an equality test. No other part of
/// `next` reads memory, which the call may change, so the order C leaves
/// open among them does not matter.
pub(super) fn call_in_reader(
    call: &Stmt,
    next: &Node,
    depth: usize,
    ctx: &Ctx<'_>,
) -> Option<String> {
    if !matches!(call, Stmt::Call { args: Some(_), .. }) {
        return None;
    }
    let Some(result) = scalar_fusion(call, ctx) else {
        return None;
    };
    let dest = result.index;
    if dest < VARIABLE_BASE || !ctx.read_once.contains(&dest) {
        return None;
    }
    let Some(declared) = ctx.declared.get(&dest) else {
        return None;
    };
    if !declared.integer {
        return None;
    }
    let is_result_or_masked_result = |expr: &Expr| match expr {
        Expr::Bin {
            op: BinOp::And,
            lhs,
            rhs,
        } if matches!(rhs.as_ref(), Expr::Const(_)) => {
            *lhs.as_ref() == Expr::reg(dest, result.width)
        }
        _ => *expr == Expr::reg(dest, result.width),
    };
    let do_not_read_memory = |exprs: &[&Expr]| exprs.iter().all(|expr| !reads_memory(expr));
    // All operands are evaluated, and none can access memory or fault before
    // the call. Keep conditional evaluation and unmodeled operations separate.
    fn arithmetic(expr: &Expr) -> bool {
        match expr {
            Expr::Reg { .. } | Expr::Const(_) => true,
            Expr::Bin { op, lhs, rhs }
                if !matches!(op, BinOp::DivS | BinOp::DivU | BinOp::ModS | BinOp::ModU) =>
            {
                arithmetic(lhs) && arithmetic(rhs)
            }
            _ => false,
        }
    }
    let reads_result = |expr: &Expr| {
        let mut counts = HashMap::new();
        count_expr(expr, &mut counts);
        counts.get(&dest) == Some(&1) && arithmetic(expr)
    };
    let condition = match next {
        Node::Stmt(Stmt::Call {
            through,
            args: Some(args),
            ..
        }) => {
            let Some(at) = args.iter().position(is_result_or_masked_result) else {
                return None;
            };
            let others: Vec<&Expr> = through
                .iter()
                .chain(
                    args.iter()
                        .enumerate()
                        .filter(|(position, _)| *position != at)
                        .map(|(_, arg)| arg),
                )
                .collect();
            if !do_not_read_memory(&others) {
                return None;
            }
            false
        }
        Node::Stmt(Stmt::Store { addr, value, .. })
            if is_result_or_masked_result(value) && do_not_read_memory(&[addr]) =>
        {
            false
        }
        Node::Stmt(Stmt::Assign { value, .. } | Stmt::Ret { value, .. })
            if is_result_or_masked_result(value) || reads_result(value) =>
        {
            false
        }
        Node::If {
            cond: Cond::Eq | Cond::Ne,
            lhs,
            rhs,
            ..
        } if (is_result_or_masked_result(lhs) && do_not_read_memory(&[rhs]))
            || (is_result_or_masked_result(rhs) && do_not_read_memory(&[lhs])) =>
        {
            true
        }
        _ => return None,
    };
    if !super::via_comment(call, ctx).is_empty() {
        return None;
    }
    let Some(text) = captured(call, ctx) else {
        return None;
    };
    if condition && text.len() > CONDITION_CALL {
        return None;
    }
    let mut rendered = String::new();
    super::render_node(next, depth, &mut rendered, ctx);
    let Some((first, rest)) = rendered.split_once('\n') else {
        return None;
    };
    if !condition && !rest.is_empty() {
        return None;
    }
    let name = ctx.register(dest, 64);
    let Some(at) = only_word(first, &name) else {
        return None;
    };
    let text = if text.starts_with('(') {
        format!("({text})")
    } else {
        text
    };
    let line = format!("{}{text}{}", &first[..at], &first[at + name.len()..]);
    if line.trim_start().len() > LINE {
        return None;
    }
    Some(format!("{line}\n{rest}"))
}

/// Where `word` stands in `line` as a whole word, when it does just once.
pub(super) fn only_word(line: &str, word: &str) -> Option<usize> {
    let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut found = line.match_indices(word).filter(|(at, _)| {
        !line[..*at].ends_with(part) && !line[at + word.len()..].starts_with(part)
    });
    let Some((at, _)) = found.next() else {
        return None;
    };
    found.next().is_none().then_some(at)
}

/// The Linux name of a system call number, for the calls programs make
/// most.
/// How many arguments the Linux system call `name` takes.
pub(crate) fn system_call_arity(name: &str) -> Option<usize> {
    Some(match name {
        "fork" | "getegid" | "geteuid" | "getgid" | "getpgrp" | "getpid" | "getppid" | "gettid"
        | "getuid" | "inotify_init" | "munlockall" | "pause" | "rt_sigreturn" | "sched_yield"
        | "setsid" | "sigreturn" | "sync" | "vhangup" => 0,
        "acct"
        | "adjtimex"
        | "alarm"
        | "brk"
        | "chdir"
        | "chroot"
        | "close"
        | "dup"
        | "epoll_create"
        | "exit"
        | "exit_group"
        | "fchdir"
        | "fdatasync"
        | "fsync"
        | "getpgid"
        | "getsid"
        | "mlockall"
        | "nice"
        | "personality"
        | "rmdir"
        | "sched_get_priority_max"
        | "sched_get_priority_min"
        | "set_thread_area"
        | "set_tid_address"
        | "setfsgid"
        | "setfsuid"
        | "setgid"
        | "setuid"
        | "stime"
        | "swapoff"
        | "syncfs"
        | "sysinfo"
        | "time"
        | "times"
        | "umask"
        | "uname"
        | "unlink"
        | "unshare" => 1,
        "access"
        | "arch_prctl"
        | "capget"
        | "capset"
        | "chmod"
        | "clock_getres"
        | "clock_gettime"
        | "clock_settime"
        | "creat"
        | "delete_module"
        | "dup2"
        | "fchmod"
        | "flock"
        | "fstat"
        | "fstat64"
        | "fstatfs"
        | "ftruncate"
        | "getcwd"
        | "getgroups"
        | "getitimer"
        | "getpriority"
        | "getrlimit"
        | "getrusage"
        | "gettimeofday"
        | "kill"
        | "link"
        | "listen"
        | "lstat"
        | "lstat64"
        | "mkdir"
        | "mlock"
        | "munlock"
        | "munmap"
        | "nanosleep"
        | "pipe2"
        | "pivot_root"
        | "rename"
        | "rt_sigpending"
        | "sched_getparam"
        | "sched_rr_get_interval"
        | "sched_setparam"
        | "setdomainname"
        | "setgroups"
        | "sethostname"
        | "setns"
        | "setpgid"
        | "setregid"
        | "setreuid"
        | "setrlimit"
        | "settimeofday"
        | "shutdown"
        | "sigaltstack"
        | "stat"
        | "stat64"
        | "statfs"
        | "swapon"
        | "symlink"
        | "tkill"
        | "truncate"
        | "umount2"
        | "utime"
        | "utimes" => 2,
        "accept" | "bind" | "chown" | "connect" | "dup3" | "execve" | "faccessat" | "fchmodat"
        | "fchown" | "fcntl" | "fcntl64" | "fstatfs64" | "futimesat" | "getdents"
        | "getdents64" | "getpeername" | "getrandom" | "getresgid" | "getresuid"
        | "getsockname" | "init_module" | "ioctl" | "lchown" | "lseek" | "madvise" | "mincore"
        | "mkdirat" | "mknod" | "mprotect" | "msync" | "open" | "poll" | "read" | "readlink"
        | "readv" | "recvmsg" | "sched_getaffinity" | "sched_setaffinity"
        | "sched_setscheduler" | "sendmsg" | "setitimer" | "setpriority" | "setresgid"
        | "setresuid" | "socket" | "statfs64" | "symlinkat" | "syslog" | "tgkill" | "unlinkat"
        | "waitpid" | "write" | "writev" => 3,
        "clock_nanosleep" | "epoll_ctl" | "epoll_wait" | "fstatat64" | "ftruncate64"
        | "mknodat" | "newfstatat" | "openat" | "prlimit64" | "ptrace" | "quotactl"
        | "readlinkat" | "reboot" | "recv" | "renameat" | "rt_sigaction" | "rt_sigprocmask"
        | "rt_sigtimedwait" | "send" | "sendfile" | "sendfile64" | "socketpair" | "truncate64"
        | "utimensat" | "wait4" => 4,
        "_llseek" | "_newselect" | "clone" | "fchownat" | "getsockopt" | "linkat" | "mount"
        | "mremap" | "prctl" | "select" | "setsockopt" => 5,
        "epoll_pwait" | "futex" | "ipc" | "mmap" | "mmap2" | "pselect6" | "recvfrom" | "sendto"
        | "splice" => 6,
        _ => return None,
    })
}

pub(crate) fn system_call_name(
    convention: crate::ir::Convention,
    number: u64,
) -> Option<&'static str> {
    const X86: &[(u64, &str)] = &[
        (0, "read"),
        (1, "write"),
        (2, "open"),
        (3, "close"),
        (4, "stat"),
        (5, "fstat"),
        (8, "lseek"),
        (9, "mmap"),
        (10, "mprotect"),
        (11, "munmap"),
        (12, "brk"),
        (13, "rt_sigaction"),
        (14, "rt_sigprocmask"),
        (15, "rt_sigreturn"),
        (16, "ioctl"),
        (20, "writev"),
        (24, "sched_yield"),
        (27, "mincore"),
        (28, "madvise"),
        (35, "nanosleep"),
        (39, "getpid"),
        (56, "clone"),
        (57, "fork"),
        (59, "execve"),
        (60, "exit"),
        (61, "wait4"),
        (62, "kill"),
        (63, "uname"),
        (72, "fcntl"),
        (131, "sigaltstack"),
        (158, "arch_prctl"),
        (186, "gettid"),
        (200, "tkill"),
        (202, "futex"),
        (204, "sched_getaffinity"),
        (228, "clock_gettime"),
        (230, "clock_nanosleep"),
        (231, "exit_group"),
        (232, "epoll_wait"),
        (233, "epoll_ctl"),
        (234, "tgkill"),
        (257, "openat"),
        (281, "epoll_pwait"),
        (291, "epoll_create1"),
        (293, "pipe2"),
        (302, "prlimit64"),
        (318, "getrandom"),
    ];
    const ARM: &[(u64, &str)] = &[
        (17, "getcwd"),
        (25, "fcntl"),
        (29, "ioctl"),
        (56, "openat"),
        (57, "close"),
        (62, "lseek"),
        (63, "read"),
        (64, "write"),
        (66, "writev"),
        (93, "exit"),
        (94, "exit_group"),
        (98, "futex"),
        (101, "nanosleep"),
        (113, "clock_gettime"),
        (115, "clock_nanosleep"),
        (122, "sched_getaffinity"),
        (124, "sched_yield"),
        (129, "kill"),
        (130, "tkill"),
        (131, "tgkill"),
        (132, "sigaltstack"),
        (134, "rt_sigaction"),
        (135, "rt_sigprocmask"),
        (139, "rt_sigreturn"),
        (160, "uname"),
        (172, "getpid"),
        (178, "gettid"),
        (214, "brk"),
        (215, "munmap"),
        (220, "clone"),
        (221, "execve"),
        (222, "mmap"),
        (226, "mprotect"),
        (232, "mincore"),
        (233, "madvise"),
        (260, "wait4"),
        (261, "prlimit64"),
        (278, "getrandom"),
    ];
    let table = match convention {
        crate::ir::Convention::SyscallI386 => {
            &[(1, "exit"), (3, "read"), (4, "write"), (252, "exit_group")]
        }
        crate::ir::Convention::SyscallX86 => X86,
        // RISC-V Linux numbers its system calls as AArch64 Linux does.
        crate::ir::Convention::SyscallArm | crate::ir::Convention::SyscallRiscv => ARM,
        crate::ir::Convention::SyscallMips => mips_syscalls::O32,
        _ => return None,
    };
    table
        .iter()
        .find(|(known, _)| *known == number)
        .map(|(_, name)| *name)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use crate::ir::{CType, Convention, Expr, FunctionIr, Param, RegRef, Stmt, VARIABLE_BASE};
    use crate::loader::Isa;

    #[test]
    fn void_call_outputs_keep_identity_values_and_define_other_destinations() {
        for dest in [VARIABLE_BASE, 0] {
            for width in [32, 64] {
                for preserved in [false, true] {
                    let mut call = call(0x1000, vec![]);
                    if let Stmt::Call {
                        outputs, clobbers, ..
                    } = &mut call
                    {
                        *outputs = vec![output(0, dest, width)];
                        if preserved {
                            *clobbers = Some(crate::ir::Registers(0));
                        }
                    }
                    let ir = FunctionIr::single_block(
                        Isa::X86_64,
                        vec![
                            call,
                            Stmt::Ret {
                                value: Expr::reg(dest, width),
                                at: None,
                            },
                        ],
                    );
                    let symbols = crate::render::Symbols {
                        function_returns: HashMap::from([(0x1000, CType::Void)]),
                        ..Default::default()
                    };
                    let text = crate::render::render(&ir, &[], &symbols, &[]);
                    assert!(text.contains("sub_1000();"), "{text}");
                    assert_eq!(
                        text.contains("/* undefined */"),
                        !preserved && (dest >= VARIABLE_BASE || width != 64),
                        "{text}"
                    );
                    if preserved && width == 32 {
                        assert!(text.contains("(uint32_t)"), "{text}");
                    }
                    assert!(!text.contains("also returned by the call"), "{text}");
                }
            }
        }
    }

    #[test]
    fn shared_snapshot_declaration_uses_only_final_blocks() {
        let outputs = super::Outputs {
            temporary: "call_values".into(),
            snapshot_sizes: std::cell::RefCell::new([2, 3, 9].into()),
            ..Default::default()
        };
        let single =
            "    {\n        uint64_t call_values[2];\n        call_values[0] = left;\n    }\n";
        let mut body = single.to_owned();
        assert_eq!(outputs.shared_declaration(&mut body), None);
        assert_eq!(body, single);
        body.push_str(
            "    {\n        uint64_t call_values[3];\n        right = call_values[2];\n    }\n",
        );
        assert_eq!(
            outputs.shared_declaration(&mut body).as_deref(),
            Some("uint64_t call_values[3];\n")
        );
        assert_eq!(
            body,
            "    {\n        call_values[0] = left;\n    }\n    {\n        right = call_values[2];\n    }\n"
        );
    }

    fn call(target: u64, args: Vec<Expr>) -> Stmt {
        Stmt::Call {
            kind: crate::ir::CallKind::Invoke,
            target: Some(target),
            through: None,
            convention: Convention::SysV,
            args: Some(args),
            floats_named: true,
            abi: None,
            outputs: crate::ir::fallback_call_outputs(Convention::SysV, None),
            clobbers: None,
            via: None,
            at: None,
        }
    }

    /// `v1 = f(a0); g(v1, second); return 0;` as the output prints it.
    fn rendered(second: Expr) -> String {
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                call(0x1000, vec![Expr::reg(7, 64)]),
                Stmt::Assign {
                    dest: RegRef {
                        index: VARIABLE_BASE,
                        width: 64,
                    },
                    value: Expr::reg(0, 64),
                    at: None,
                },
                call(0x2000, vec![Expr::reg(VARIABLE_BASE, 64), second]),
                Stmt::Ret {
                    value: Expr::Const(0),
                    at: None,
                },
            ],
        );
        ir.params = vec![
            Param {
                index: 7,
                name: "a0".to_owned(),
                ty: CType::I64,
            },
            Param {
                index: 6,
                name: "a1".to_owned(),
                ty: CType::pointer_to(CType::I64),
            },
        ];
        crate::ssa::split_variables(&mut ir, Convention::SysV.results());
        crate::ssa::take_results_directly(&mut ir);
        crate::render::render(&ir, &[], &crate::render::Symbols::default(), &[])
    }

    #[test]
    fn a_result_read_once_reads_as_the_call() {
        let text = rendered(Expr::Const(1));
        assert!(
            text.contains("sub_2000(((int64_t)(sub_1000(a0))), 1);"),
            "{text}"
        );
        assert!(!text.contains("v1"), "{text}");
    }

    #[test]
    fn a_result_stays_named_beside_a_read_of_memory() {
        let load = Expr::Load {
            addr: Box::new(Expr::reg(6, 64)),
            width: 8,
            signed: false,
        };
        let text = rendered(load);
        assert!(text.contains("v1 = sub_1000(a0);"), "{text}");
    }

    fn output(register: u16, dest: u16, width: u8) -> crate::ir::CallOutput {
        crate::ir::CallOutput {
            register,
            dest: RegRef { index: dest, width },
        }
    }

    #[test]
    fn reordered_outputs_keep_the_primary_and_narrow_secondary_destinations() {
        let (first, second) = (VARIABLE_BASE, VARIABLE_BASE + 1);
        let mut call = call(0x1000, vec![]);
        if let Stmt::Call { outputs, .. } = &mut call {
            *outputs = vec![output(2, second, 32), output(0, first, 64)];
        }
        let ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                call,
                Stmt::Ret {
                    value: Expr::bin(
                        crate::ir::BinOp::Add,
                        Expr::reg(first, 64),
                        Expr::reg(second, 64),
                    ),
                    at: None,
                },
            ],
        );
        let text = crate::render::render(&ir, &[], &Default::default(), &[]);
        for expected in [
            " v1 =",
            "uint64_t v3;",
            "v1 = sub_1000();",
            "v2 = (uint32_t)(v3); /* also returned by the call */",
        ] {
            assert!(text.contains(expected), "{expected}: {text}");
        }
        assert!(!text.contains("return sub_1000()"), "{text}");
        let body = crate::render::Prelude::default().extract(&text);
        assert_eq!(body.matches("sub_1000()").count(), 1, "{text}");
        let setup = crate::ir::eval::Setup {
            seed: 1,
            convention: crate::ir::eval::Convention {
                arguments: &[],
                clobbered: &[],
            },
            registers: &[],
            memory: &[],
            step_limit: 100,
        };
        let state = crate::ir::eval::registers_after(&ir, &setup).expect("call must return");
        let mut wide = ir;
        wide.blocks[0].stmts[0].call_outputs_mut()[0].dest.width = 64;
        let wide_state =
            crate::ir::eval::registers_after(&wide, &setup).expect("wide call must return");
        assert!(wide_state[&second] > u64::from(u32::MAX));
        assert_eq!(state[&second], wide_state[&second] & u64::from(u32::MAX));
        assert_eq!(state[&first], wide_state[&first]);
    }

    #[test]
    fn preserved_output_swaps_snapshot_every_source_before_destination_writes() {
        let mut call = call(0x1000, vec![Expr::reg(7, 64), Expr::reg(6, 64)]);
        if let Stmt::Call {
            outputs, clobbers, ..
        } = &mut call
        {
            *outputs = vec![output(7, 6, 64), output(6, 7, 64)];
            *clobbers = Some(crate::ir::Registers(0));
        }
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                call,
                Stmt::Ret {
                    value: Expr::bin(crate::ir::BinOp::Sub, Expr::reg(7, 64), Expr::reg(6, 64)),
                    at: None,
                },
            ],
        );
        ir.params = [(7, "left"), (6, "right")]
            .into_iter()
            .map(|(index, name)| Param {
                index,
                name: name.to_owned(),
                ty: CType::U64,
            })
            .collect();
        let outcome = crate::ir::eval::run(
            &ir,
            &crate::ir::eval::Setup {
                seed: 1,
                convention: crate::ir::eval::Convention {
                    arguments: &[],
                    clobbered: &[],
                },
                registers: &[(7, 0x31), (6, 0x17)],
                memory: &[],
                step_limit: 100,
            },
        );
        assert_eq!(
            outcome,
            crate::ir::eval::Outcome::Return {
                value: 0x17u64.wrapping_sub(0x31),
                calls: vec![crate::ir::eval::Call {
                    target: Some(0x1000),
                    arguments: vec![0x31, 0x17]
                }],
                memory: Default::default(),
            }
        );
        let text = crate::render::render(&ir, &[], &Default::default(), &[]);
        let mut previous = 0;
        for expected in [
            "call_values[0] = left;",
            "call_values[1] = right;",
            "sub_1000(left, right);",
            "right = call_values[0];",
            "left = call_values[1];",
        ] {
            let at = text
                .find(expected)
                .unwrap_or_else(|| panic!("{expected}: {text}"));
            assert!(at >= previous, "{text}");
            previous = at;
        }
        assert_eq!(text.matches("sub_1000(left, right)").count(), 1, "{text}");
    }

    #[test]
    fn known_float_returns_use_the_recorded_output_register_without_guessing_from_names() {
        let (integer, float) = (VARIABLE_BASE, VARIABLE_BASE + 1);
        let mut call = call(0x1000, vec![]);
        if let Stmt::Call { outputs, .. } = &mut call {
            *outputs = vec![
                output(0, integer, 64),
                output(crate::arch::x86::XMM0, float, 64),
            ];
        }
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                call,
                Stmt::Ret {
                    value: Expr::reg(float, 64),
                    at: None,
                },
            ],
        );
        ir.ret_type = CType::Named("double".to_owned());
        let symbols = crate::render::Symbols {
            functions: HashMap::from([(0x1000, "strtod".to_owned())]),
            function_returns: HashMap::from([(0x1000, CType::Named("double".to_owned()))]),
            ..Default::default()
        };
        let text = crate::render::render(&ir, &[], &symbols, &[]);
        assert!(
            text.contains("v2 = /* unresolved call signature */ ((double (*)())strtod)();"),
            "{text}"
        );
        assert!(
            !text.contains("v1 = /* unresolved call signature */ ((double (*)())strtod)()"),
            "{text}"
        );
        let symbols = crate::render::Symbols {
            function_returns: Default::default(),
            ..symbols
        };
        let text = crate::render::render(&ir, &[], &symbols, &[]);
        assert!(
            !text.contains("v2 = /* unresolved call signature */ ((double (*)())strtod)();"),
            "{text}"
        );
        assert!(text.contains("also returned by the call"), "{text}");
        assert!(text.contains("#include <stdlib.h>"), "{text}");
        assert!(!text.contains("uint64_t strtod();"), "{text}");
    }

    #[test]
    fn a_callee_known_to_return_a_float_gives_the_call_its_value() {
        let float = VARIABLE_BASE;
        let mut call = call(0x1000, vec![]);
        if let Stmt::Call { outputs, .. } = &mut call {
            *outputs = vec![output(crate::arch::x86::XMM0, float, 64)];
        }
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                call,
                Stmt::Ret {
                    value: Expr::reg(float, 64),
                    at: None,
                },
            ],
        );
        ir.ret_type = CType::Named("double".to_owned());
        let symbols = crate::render::Symbols {
            functions: HashMap::from([(0x1000, "twice".to_owned())]),
            ..Default::default()
        };
        // Nothing says what the callee returns: the float register's value
        // is not the call's.
        let text = crate::render::render(&ir, &[], &symbols, &[]);
        assert!(text.contains("also returned by the call"), "{text}");
        ir.callee_float_returns
            .insert(0x1000, CType::Named("double".to_owned()));
        let text = crate::render::render(&ir, &[], &symbols, &[]);
        assert!(!text.contains("also returned by the call"), "{text}");
        assert!(text.contains("double twice();"), "{text}");
        assert!(text.contains("double v1 = twice();"), "{text}");
    }

    #[test]
    fn trailing_arguments_the_caller_left_unset_are_not_passed() {
        let unset = || Expr::Apply {
            op: crate::ir::Operation::Undefined,
            args: Vec::new(),
        };
        let render = |args: Vec<Expr>| {
            let ir = FunctionIr::single_block(
                Isa::X86_64,
                vec![
                    call(0x1000, args),
                    Stmt::Ret {
                        value: Expr::Const(0),
                        at: None,
                    },
                ],
            );
            crate::render::render(&ir, &[], &crate::render::Symbols::default(), &[])
        };
        let text = render(vec![Expr::Const(7), unset(), unset()]);
        assert!(text.contains("sub_1000(7);"), "{text}");
        // One before a set argument holds its place.
        let text = render(vec![unset(), Expr::Const(7)]);
        assert!(text.contains("sub_1000(0 /* undefined */, 7);"), "{text}");
    }

    #[test]
    fn preserved_physical_sources_do_not_capture_another_parameters_name() {
        let mut call = call(0x1000, vec![]);
        if let Stmt::Call {
            outputs, clobbers, ..
        } = &mut call
        {
            *outputs = vec![output(2, VARIABLE_BASE, 64)];
            *clobbers = Some(crate::ir::Registers(0));
        }
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                call,
                Stmt::Ret {
                    value: Expr::reg(VARIABLE_BASE, 64),
                    at: None,
                },
            ],
        );
        ir.params = vec![Param {
            index: 7,
            name: "rdx".to_owned(),
            ty: CType::U64,
        }];
        let text = crate::render::render(&ir, &[], &Default::default(), &[]);
        assert!(text.contains("uint64_t v2;"), "{text}");
        assert!(text.contains("v1 = v2;"), "{text}");
        assert!(!text.contains("call_values[0] = rdx;"), "{text}");
    }

    #[test]
    fn narrow_call_outputs_keep_truncation_when_returned_as_u64() {
        let make = |width| {
            let mut call = call(0x1000, vec![]);
            if let Stmt::Call { outputs, .. } = &mut call {
                *outputs = vec![output(0, VARIABLE_BASE, width)];
            }
            let mut ir = FunctionIr::single_block(
                Isa::X86_64,
                vec![
                    call,
                    Stmt::Ret {
                        value: Expr::reg(VARIABLE_BASE, width),
                        at: None,
                    },
                ],
            );
            ir.ret_type = CType::U64;
            ir
        };
        let (narrow, wide) = (make(32), make(64));
        let mut observed_high = false;
        for seed in 0..4 {
            let setup = crate::ir::eval::Setup {
                seed,
                convention: crate::ir::eval::Convention {
                    arguments: &[],
                    clobbered: &[],
                },
                registers: &[],
                memory: &[],
                step_limit: 100,
            };
            let crate::ir::eval::Outcome::Return {
                value: narrow_value,
                ..
            } = crate::ir::eval::run(&narrow, &setup)
            else {
                panic!("narrow call must return");
            };
            let crate::ir::eval::Outcome::Return {
                value: wide_value, ..
            } = crate::ir::eval::run(&wide, &setup)
            else {
                panic!("wide call must return");
            };
            observed_high |= wide_value > u64::from(u32::MAX);
            assert_eq!(narrow_value, wide_value & u64::from(u32::MAX));
        }
        assert!(observed_high);
        let text = crate::render::render(&narrow, &[], &Default::default(), &[]);
        assert!(text.contains("return (uint32_t)(sub_1000());"), "{text}");
        assert!(!text.contains(" v1;"), "{text}");
        assert!(!text.contains("return sub_1000();"), "{text}");
    }

    #[test]
    fn full_width_self_copies_disappear_but_narrow_copies_keep_their_effect() {
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                Stmt::Assign {
                    dest: RegRef {
                        index: VARIABLE_BASE,
                        width: 64,
                    },
                    value: Expr::reg(7, 64),
                    at: None,
                },
                Stmt::Assign {
                    dest: RegRef {
                        index: VARIABLE_BASE,
                        width: 64,
                    },
                    value: Expr::reg(VARIABLE_BASE, 64),
                    at: None,
                },
                Stmt::Assign {
                    dest: RegRef {
                        index: VARIABLE_BASE,
                        width: 32,
                    },
                    value: Expr::reg(VARIABLE_BASE, 32),
                    at: None,
                },
                Stmt::Ret {
                    value: Expr::reg(VARIABLE_BASE, 64),
                    at: None,
                },
            ],
        );
        ir.params = vec![Param {
            index: 7,
            name: "input".to_owned(),
            ty: CType::U64,
        }];
        ir.ret_type = CType::U64;
        let result = crate::ir::eval::run(
            &ir,
            &crate::ir::eval::Setup {
                seed: 1,
                convention: crate::ir::eval::Convention {
                    arguments: &[],
                    clobbered: &[],
                },
                registers: &[(7, 0x1_0000_0005)],
                memory: &[],
                step_limit: 100,
            },
        );
        assert_eq!(
            result,
            crate::ir::eval::Outcome::Return {
                value: 5,
                calls: vec![],
                memory: Default::default()
            }
        );
        let text = crate::render::render(&ir, &[], &Default::default(), &[]);
        assert!(!text.contains("result = result;"), "{text}");
        assert!(text.contains("result = (uint32_t)result;"), "{text}");
    }

    #[test]
    fn distinct_call_contents_do_not_share_live_outputs() {
        for (target, argument, shared) in
            [(0x2000, 1, false), (0x1000, 2, false), (0x1000, 1, true)]
        {
            let mut first = call(0x1000, vec![Expr::Const(1)]);
            if let Stmt::Call { outputs, .. } = &mut first {
                *outputs = vec![output(2, 2, 64)];
            }
            let mut second = first.clone();
            if let Stmt::Call {
                target: called,
                args,
                ..
            } = &mut second
            {
                *called = Some(target);
                *args = Some(vec![Expr::Const(argument)]);
            }
            let ir = FunctionIr::single_block(
                Isa::X86_64,
                vec![
                    first,
                    Stmt::Store {
                        addr: Expr::Const(0x10000),
                        value: Expr::reg(2, 64),
                        width: 8,
                        at: None,
                    },
                    second,
                    Stmt::Ret {
                        value: Expr::Const(0),
                        at: None,
                    },
                ],
            );
            let outputs =
                super::Outputs::new(&ir, &[], &mut crate::render::names::Names::default());
            let first = &ir.blocks[0].stmts[0];
            let second = &ir.blocks[0].stmts[2];
            assert!(outputs.used(first, &first.call_outputs()[0]));
            assert_eq!(outputs.used(second, &second.call_outputs()[0]), shared);
            assert_eq!(first.call_outputs().len(), 1);
            assert_eq!(second.call_outputs().len(), 1);
        }
    }

    #[test]
    fn canonical_physical_outputs_keep_definitions_without_identity_moves() {
        for width in [32, 64] {
            let mut call = call(0x1000, vec![]);
            if let Stmt::Call { outputs, .. } = &mut call {
                *outputs = vec![output(2, 2, width)];
            }
            let ir = FunctionIr::single_block(
                Isa::X86_64,
                vec![
                    call,
                    Stmt::Ret {
                        value: Expr::reg(2, 64),
                        at: None,
                    },
                ],
            );
            let text = crate::render::render(&ir, &[], &Default::default(), &[]);
            let body = crate::render::Prelude::default().extract(&text);
            assert_eq!(body.matches("sub_1000()").count(), 1, "{text}");
            assert_eq!(text.contains("call_values"), width == 32, "{text}");
            if width == 32 {
                assert!(text.contains("v1 = (uint32_t)(call_values[0]);"), "{text}");
            }
            assert_eq!(ir.blocks[0].stmts[0].call_outputs(), &[output(2, 2, width)]);
        }
    }

    #[test]
    fn fresh_physical_destinations_use_reserved_names_when_parameters_collide() {
        let mut call = call(0x1000, vec![Expr::reg(7, 64)]);
        if let Stmt::Call { outputs, .. } = &mut call {
            *outputs = vec![output(crate::arch::x86::XMM0, crate::arch::x86::XMM0, 64)];
        }
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                call,
                Stmt::Ret {
                    value: Expr::reg(crate::arch::x86::XMM0, 64),
                    at: None,
                },
            ],
        );
        ir.params = vec![Param {
            index: 7,
            name: "xmm0".to_owned(),
            ty: CType::U64,
        }];
        let text = crate::render::render(&ir, &[], &Default::default(), &[]);
        assert!(text.contains("uint64_t v1;"), "{text}");
        assert!(text.contains("sub_1000(xmm0);"), "{text}");
        assert!(text.contains("return v1;"), "{text}");
        assert!(!text.contains("xmm0 ="), "{text}");
        assert!(!text.contains("return xmm0;"), "{text}");
    }

    #[test]
    fn canonical_general_register_destinations_do_not_merge_with_parameters() {
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                call(0x1000, vec![Expr::reg(7, 64)]),
                Stmt::Ret {
                    value: Expr::reg(2, 64),
                    at: None,
                },
            ],
        );
        ir.params = vec![Param {
            index: 7,
            name: "rdx".to_owned(),
            ty: CType::U64,
        }];
        let text = crate::render::render(&ir, &[], &Default::default(), &[]);
        for expected in ["uint64_t v2;", "sub_1000(rdx);", "return v2;"] {
            assert!(text.contains(expected), "{expected}: {text}");
        }
        assert!(!text.contains("rdx ="), "{text}");
        assert_eq!(text.matches("uint64_t rdx;").count(), 0, "{text}");
        assert!(
            ir.blocks[0].stmts[0]
                .call_outputs()
                .iter()
                .any(|output| output.register == 2 && output.dest.index == 2)
        );
    }

    #[test]
    fn projected_call_returns_keep_low_bits_and_natural_signed_return_widths() {
        for ty in [CType::I32, CType::U32, CType::I64, CType::U64] {
            let mut call = call(0x1000, vec![]);
            if let Stmt::Call { outputs, .. } = &mut call {
                *outputs = vec![output(0, VARIABLE_BASE, 32)];
            }
            let mut ir = FunctionIr::single_block(
                Isa::X86_64,
                vec![
                    call,
                    Stmt::Ret {
                        value: Expr::reg(VARIABLE_BASE, 32),
                        at: None,
                    },
                ],
            );
            ir.ret_type = ty.clone();
            let text = crate::render::render(&ir, &[], &Default::default(), &[]);
            let narrow_return = ty.integer().unwrap().0 == 32;
            assert!(
                text.contains(if narrow_return {
                    "return sub_1000();"
                } else {
                    "return (uint32_t)(sub_1000());"
                }),
                "{text}"
            );
            let mut wide = ir.clone();
            wide.blocks[0].stmts[0].call_outputs_mut()[0].dest.width = 64;
            wide.blocks[0].stmts[1] = Stmt::Ret {
                value: Expr::reg(VARIABLE_BASE, 64),
                at: None,
            };
            let mut signs = [false; 2];
            for seed in 0..64 {
                let setup = crate::ir::eval::Setup {
                    seed,
                    convention: crate::ir::eval::Convention {
                        arguments: &[],
                        clobbered: &[],
                    },
                    registers: &[],
                    memory: &[],
                    step_limit: 100,
                };
                let crate::ir::eval::Outcome::Return { value, .. } =
                    crate::ir::eval::run(&ir, &setup)
                else {
                    panic!("projected call must return");
                };
                let crate::ir::eval::Outcome::Return { value: raw, .. } =
                    crate::ir::eval::run(&wide, &setup)
                else {
                    panic!("wide call must return");
                };
                signs[((raw as u32) >> 31) as usize] = true;
                assert_eq!(value, u64::from(raw as u32));
            }
            assert_eq!(signs, [true, true]);
            ir.blocks[0].stmts[1] = Stmt::Ret {
                value: Expr::reg(VARIABLE_BASE, 64),
                at: None,
            };
            ir.ret_type = CType::U64;
            let text = crate::render::render(&ir, &[], &Default::default(), &[]);
            assert!(text.contains("return ((uint32_t)(sub_1000()));"), "{text}");
            assert!(!text.contains("return sub_1000();"), "{text}");
        }
    }
}
