//! Call arguments, output tracking, rendering, and result fusion.

use std::collections::{HashMap, HashSet};

use crate::render::expr::Ctx;
use crate::render::structure::Node;
use velk_ir::ir::visit::reads_memory;
use velk_ir::ir::{BinOp, CallOutput, Cond, Expr, FunctionIr, Stmt, VARIABLE_BASE};

/// The longest statement, without its indentation, a call may be written
/// into.
const LINE: usize = 100;
/// The longest call a condition may take in.
const CONDITION_CALL: usize = 60;

mod expression;
pub(super) mod formats;
mod outputs;

pub(super) use expression::expression;
use outputs::precision;
pub(super) use outputs::{captured, render, returned};

type Bindings = Vec<(u16, u16, u8)>;

#[derive(PartialEq, Eq, Hash)]
struct CallKey {
    target: Option<u64>,
    through: Option<Expr>,
    convention: std::mem::Discriminant<velk_types::types::Convention>,
    args: Option<Vec<Expr>>,
    floats_named: bool,
    clobbers: Option<velk_types::types::Registers>,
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
        let incoming = velk_ir::ir::cfg::live_in(ir);
        let live_outs = velk_ir::ir::cfg::live_outs(ir, &incoming);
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
                let (writes, reads) = velk_ir::ir::visit::statement_registers(stmt);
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
            for register in velk_ir::ir::visit::statement_registers(stmt).0 {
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

    /// The call `to` is the call `from` with other arguments: what is known
    /// of the one holds for the other.
    pub(super) fn same_call(&mut self, from: &Stmt, to: &Stmt) {
        if let Some(live) = self.live.get(&key(from)).cloned() {
            self.live.insert(key(to), live);
        }
        if let Some(count) = self.sites.get(&key(from)).copied() {
            self.sites.insert(key(to), count);
        }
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
        let (writes, mut reads) = velk_ir::ir::visit::statement_registers(stmt);
        if let Stmt::Call {
            target,
            through,
            args,
            ..
        } = stmt
        {
            reads.clear();
            if let Some(through) = through {
                velk_ir::ir::visit::collect_reads(through, &mut reads);
            }
            if through.is_none() && target.is_some_and(|target| ir.listed_callees.contains(&target))
            {
                for value in args.iter().flatten() {
                    velk_ir::ir::visit::collect_reads(value, &mut reads);
                }
            }
        }
        live.retain(|register| !writes.contains(register));
        live.extend(reads);
    };
    let edges = velk_ir::ir::cfg::all_edges(&ir.blocks, &ir.landing_pads);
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
        Some(ty) => velk_prototypes::prototypes::scalar_call_output(call, ty),
        None => call.primary_call_output(),
    }
}

fn return_type<'a>(call: &Stmt, ctx: &'a Ctx<'_>) -> Option<&'a velk_types::types::CType> {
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
            if *width == velk_arch::arch::pointer_bytes(ctx.isa)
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
                            || (prototype.ret == velk_types::types::CType::Void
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

pub(super) fn scalar_fusion(call: &Stmt, ctx: &Ctx<'_>) -> Option<velk_ir::ir::RegRef> {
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
    let void_clobber = return_type(call, ctx) == Some(&velk_types::types::CType::Void)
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
            for child in velk_ir::ir::visit::children(expr) {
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

#[cfg(test)]
mod tests;
