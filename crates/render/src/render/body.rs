mod loops;

use super::{
    BinOp, Ctx, Expr, Node, Stmt, calls, condition, conformed, expr, int, narrow_write,
    render_stmt, type_of,
};

/// The `case` labels for `values`: a run of three or more consecutive values
/// reads as one range, `case 2 ... 9`.
pub(super) fn case_labels(values: &[i64], signed: bool) -> Vec<String> {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let mut labels = Vec::new();
    let mut start = 0;
    while start < sorted.len() {
        let mut end = start;
        while end + 1 < sorted.len()
            && sorted[end].checked_add(1) == Some(sorted[end + 1])
            && (signed || sorted[end] != -1)
        {
            end += 1;
        }
        if end - start >= 2 {
            labels.push(format!("case {} ... {}", sorted[start], sorted[end]));
        } else {
            labels.extend(
                sorted[start..=end]
                    .iter()
                    .map(|value| format!("case {value}")),
            );
        }
        start = end + 1;
    }
    labels
}

pub(super) fn indent(depth: usize, out: &mut String) {
    for _ in 0..depth {
        out.push_str("    ");
    }
}

fn merged_effect_origin(nodes: &[Node]) -> Option<u64> {
    let stores = nodes
        .iter()
        .any(|node| matches!(node, Node::Stmt(Stmt::Store { .. })));
    let mut at = None;
    for node in nodes {
        let Node::Stmt(stmt) = node else {
            return None;
        };
        if stores && !matches!(stmt, Stmt::Store { .. }) {
            continue;
        }
        let Some(origin) = stmt.origin() else {
            return None;
        };
        if at.is_some_and(|at| at != origin) {
            return None;
        }
        at = Some(origin);
    }
    at
}

/// Whether the statements up to the next call leave `rax` alone, and the
/// call, whose arguments are known, reads no more of it than `al`.
fn only_vector_count(rest: &[Node]) -> bool {
    for node in rest {
        let Node::Stmt(stmt) = node else {
            return false;
        };
        let (writes, reads) = velk_ir::ir::visit::statement_registers(stmt);
        match stmt {
            Stmt::Call { args: Some(_), .. } => {
                return !stmt.operands().into_iter().any(|operand| {
                    let mut read = std::collections::HashSet::new();
                    velk_ir::ir::visit::collect_reads(operand, &mut read);
                    read.contains(&velk_arch::arch::RETURN)
                });
            }
            _ if writes.contains(&velk_arch::arch::RETURN)
                || reads.contains(&velk_arch::arch::RETURN) =>
            {
                return false;
            }
            Stmt::Assign { .. } | Stmt::Store { .. } => {}
            _ => return false,
        }
    }
    false
}

pub(super) fn render_nodes(nodes: &[Node], depth: usize, out: &mut String, ctx: &Ctx<'_>) {
    let mut index = 0;
    while index < nodes.len() {
        if let (Node::Stmt(stmt), Some(next)) = (&nodes[index], nodes.get(index + 1))
            && let Some(text) = super::machine::in_condition(stmt, next, depth, ctx)
        {
            out.push_str(&text);
            index += 2;
            continue;
        }
        if let Some((count, text)) = super::aggregates::render(&nodes[index..], ctx)
            .or_else(|| super::transfers::render(&nodes[index..], ctx))
        {
            for line in text.lines() {
                indent(depth, out);
                out.push_str(line);
                out.push('\n');
                if ctx.symbols.addresses && text.lines().count() == 1 {
                    super::addresses::append(
                        out,
                        merged_effect_origin(&nodes[index..index + count]),
                        ctx.symbols.addresses,
                    );
                }
            }
            index += count;
            continue;
        }
        if let Some(count) = compare_exchange(&nodes[index..], depth, out, ctx) {
            index += count;
            continue;
        }
        if let Some(count) = returned_assignment(&nodes[index..], depth, out, ctx) {
            index += count;
            continue;
        }
        // A trap right after a call is the one a compiler puts after a call
        // that never returns; the call already ends the path.
        if matches!(nodes[index], Node::Stmt(Stmt::Trap { .. }))
            && index > 0
            && matches!(nodes[index - 1], Node::Stmt(Stmt::Call { .. }))
        {
            index += 1;
            continue;
        }
        if let Some(count) = unsupported_run(&nodes[index..], depth, out) {
            index += count;
            continue;
        }
        // On x86-64, `al` tells a variadic callee how many vector registers
        // carry arguments; setting it is no part of the call as C writes it.
        if ctx.isa == velk_base::target::Isa::X86_64
            && let Some(Node::Stmt(Stmt::Assign {
                dest,
                value: Expr::Const(0..=8),
                ..
            })) = nodes.get(index)
            && dest.index == velk_arch::arch::RETURN
            && only_vector_count(&nodes[index + 1..])
        {
            index += 1;
            continue;
        }
        if let Some(next) = counted_loop(nodes, index, depth, out, ctx) {
            index = next;
            continue;
        }
        // A call whose returned value the next statement takes reads as one
        // expression: `x = f(a)` or `return f(a)`.
        if let (
            Some(Node::Stmt(
                call @ Stmt::Call {
                    target: Some(target),
                    through: None,
                    ..
                },
            )),
            Some(Node::Stmt(Stmt::Assign { dest, value, .. })),
            Some(Node::Stmt(Stmt::Ret {
                value: returned,
                at,
            })),
        ) = (nodes.get(index), nodes.get(index + 1), nodes.get(index + 2))
            && ctx.callee_signatures.contains_key(target)
            && dest.index >= velk_ir::ir::VARIABLE_BASE
            && *returned == Expr::reg(dest.index, dest.width)
            && let (Some(stored), Some(result)) = (ctx.declared.get(&dest.index), ctx.returned)
            && stored.integer
            && result.integer
            && stored.bits == result.bits
            && u32::from(dest.width) >= stored.bits
            && let Some(text) = calls::call_in_reader(
                call,
                &Node::Stmt(Stmt::Ret {
                    value: value.clone(),
                    at: *at,
                }),
                depth,
                ctx,
            )
        {
            out.push_str(&text);
            index += 3;
            continue;
        }
        if let Some(count) = call_with_reader(&nodes[index..], depth, out, ctx) {
            index += count;
            continue;
        }
        if let (Some(Node::Stmt(call @ Stmt::Call { .. })), Some(next)) =
            (nodes.get(index), nodes.get(index + 1))
            && let Some(text) = calls::call_in_reader(call, next, depth, ctx)
        {
            out.push_str(&text);
            index += 2;
            continue;
        }
        render_node(&nodes[index], depth, out, ctx);
        index += 1;
    }
}

/// Prints a compare-and-exchange at the head of `nodes`: the old value
/// read, and the new one stored in its place when the old one was the
/// expected one. Returns the number of nodes printed.
fn compare_exchange(
    nodes: &[Node],
    depth: usize,
    out: &mut String,
    ctx: &Ctx<'_>,
) -> Option<usize> {
    let (
        Some(Node::Stmt(Stmt::Assign {
            dest,
            value:
                loaded @ Expr::Load {
                    addr,
                    width,
                    signed: false,
                },
            ..
        })),
        Some(Node::Stmt(Stmt::Store {
            addr: stored,
            width: stored_width,
            value:
                Expr::Select {
                    cond: velk_ir::ir::Cond::Eq,
                    lhs,
                    rhs: expected,
                    then: replacement,
                    els,
                },
            ..
        })),
    ) = (nodes.first(), nodes.get(1))
    else {
        return None;
    };
    if stored != addr.as_ref()
        || stored_width != width
        || expr::copy_address(addr, *width, ctx).is_some()
        || !expr::fits(expected, u32::from(*width) * 8, ctx)
        || !matches!(lhs.as_ref(), Expr::Reg { index: read, .. } if *read == dest.index)
        || !matches!(els.as_ref(), Expr::Reg { index: read, .. } if *read == dest.index)
    {
        return None;
    }
    indent(depth, out);
    let address = format!(
        "({} *){}",
        type_of(*width, false),
        expr::print_value_at(addr, ctx, 64, false)
            .within(12, false)
            .text
    );
    let bits = u32::from(*width) * 8;
    let expected = expr::print_value_at(expected, ctx, bits, false).address_integer();
    let replacement = expr::print_value_at(replacement, ctx, bits, false).address_integer();
    let call = int::Printed::new(
        format!(
            "__sync_val_compare_and_swap({address}, {}, {})",
            expected.text, replacement.text
        ),
        int::Int::promoted(bits, false),
        int::ALL,
        13,
    );
    let pointer = ctx.pointer_types.get(&dest.index).map(String::as_str);
    out.push_str(&format!(
        "{} = {};\n",
        ctx.register(dest.index, dest.width),
        narrow_write(
            dest.index,
            dest.width,
            conformed(loaded, call, pointer, ctx),
            ctx
        )
    ));
    super::addresses::append(
        out,
        merged_effect_origin(&nodes[..2]),
        ctx.symbols.addresses,
    );
    Some(2)
}

/// Prints a value assigned only to be returned right away as returned; a
/// constant also through the mask a narrow return puts on it. Returns the
/// number of nodes printed.
fn returned_assignment(
    nodes: &[Node],
    depth: usize,
    out: &mut String,
    ctx: &Ctx<'_>,
) -> Option<usize> {
    if let (
        Some(Node::Stmt(Stmt::Assign { dest, value, .. })),
        Some(Node::Stmt(Stmt::Ret {
            value: returned,
            at,
        })),
    ) = (nodes.first(), nodes.get(1))
        && dest.index >= velk_ir::ir::VARIABLE_BASE
        && !ctx.void_return
        && let Some(value) = match returned {
            Expr::Reg { index: read, width } if *read == dest.index => (dest.width == *width
                || matches!(value, Expr::Const(c) if dest.width < 64 && *c >> dest.width == 0))
            .then(|| value.clone()),
            Expr::Bin {
                op: BinOp::And,
                lhs,
                rhs,
            } => match (lhs.as_ref(), rhs.as_ref(), value) {
                (Expr::Reg { index: read, .. }, Expr::Const(mask), Expr::Const(c))
                    if *read == dest.index =>
                {
                    Some(Expr::Const(c & mask))
                }
                _ => None,
            },
            _ => None,
        }
    {
        indent(depth, out);
        out.push_str(&render_stmt(&Stmt::Ret { value, at: *at }, ctx));
        out.push('\n');
        super::addresses::append(out, *at, ctx.symbols.addresses);
        return Some(2);
    }
    None
}

/// Prints consecutive instructions the lifter could not model as one
/// note instead of one comment per instruction. Returns the number of
/// nodes printed.
fn unsupported_run(nodes: &[Node], depth: usize, out: &mut String) -> Option<usize> {
    let Some(Node::Stmt(Stmt::Unsupported { text, .. })) = nodes.first() else {
        return None;
    };
    let mut merged = text.clone();
    let mut count = 1;
    while let Some(Node::Stmt(Stmt::Unsupported { text, .. })) = nodes.get(count) {
        merged.push_str(", ");
        merged.push_str(text);
        count += 1;
    }
    indent(depth, out);
    if count > 1 {
        out.push_str(&format!(
            "/* unsupported ({} steps): {} */\n",
            count, merged
        ));
    } else {
        out.push_str(&format!("/* unsupported: {} */\n", merged));
    }
    Some(count)
}

/// Prints a counter set before a loop that tests it and steps it last as
/// a `for`, after the statements between the two. Returns the index of
/// the node after the loop.
fn counted_loop(
    nodes: &[Node],
    index: usize,
    depth: usize,
    out: &mut String,
    ctx: &Ctx<'_>,
) -> Option<usize> {
    let Node::Stmt(init) = &nodes[index] else {
        return None;
    };
    let mut next = index + 1;
    while let Some(Node::Stmt(stmt @ Stmt::Assign { .. })) = nodes.get(next) {
        let Stmt::Assign {
            dest,
            value: Expr::Const(_),
            ..
        } = init
        else {
            break;
        };
        let (writes, reads) = velk_ir::ir::visit::statement_registers(stmt);
        if dest.width != 64 || writes.contains(&dest.index) || reads.contains(&dest.index) {
            break;
        }
        next += 1;
    }
    if let Some(looped) = nodes.get(next)
        && let Some(text) = loops::for_loop(init, looped, &nodes[..next], depth, ctx)
    {
        render_nodes(&nodes[index + 1..next], depth, out, ctx);
        out.push_str(&text);
        return Some(next + 1);
    }
    None
}

/// Prints a call and the statement after it as one line, when that
/// statement only takes the call's result. Returns the number of nodes
/// printed.
fn call_with_reader(
    nodes: &[Node],
    depth: usize,
    out: &mut String,
    ctx: &Ctx<'_>,
) -> Option<usize> {
    if let (Some(Node::Stmt(call @ Stmt::Call { .. })), Some(Node::Stmt(next))) =
        (nodes.first(), nodes.get(1))
        && let Some(text) = fused_call(call, next, ctx)
    {
        indent(depth, out);
        out.push_str(&text);
        out.push('\n');
        let at = match next {
            Stmt::Ret { at: None, .. }
                if matches!(
                    call,
                    Stmt::Call {
                        kind: velk_types::types::CallKind::Tail,
                        ..
                    }
                ) =>
            {
                call.origin()
            }
            Stmt::Assign { at, .. } | Stmt::Store { at, .. } | Stmt::Ret { at, .. } => *at,
            _ => None,
        };
        super::addresses::append(out, at, ctx.symbols.addresses);
        return Some(2);
    }
    None
}

/// `call` and the statement after it as one, when that statement only takes
/// the call's result.
fn fused_call(call: &Stmt, next: &Stmt, ctx: &Ctx<'_>) -> Option<String> {
    if let Stmt::Ret { value, .. } = next {
        return calls::returned(call, value, ctx)
            .map(|text| format!("{text}{}", via_comment(call, ctx)));
    }
    let Some(result) = calls::scalar_fusion(call, ctx) else {
        return None;
    };
    if result.width != 64
        || ctx.floats.contains_key(&result.index)
        || ctx
            .declared
            .get(&result.index)
            .is_some_and(|declared| declared.bits < 64)
    {
        return None;
    }
    let Some(call_text) = calls::captured(call, ctx) else {
        return None;
    };
    let comment = via_comment(call, ctx);
    let takes = |value: &Expr| *value == Expr::reg(result.index, result.width);
    match next {
        Stmt::Store {
            value, width: 8, ..
        } if result.index < velk_ir::ir::VARIABLE_BASE
            && ctx.read_once.contains(&result.index)
            && takes(value) =>
        {
            let stored = render_stmt(next, ctx);
            let Some((target, _)) = stored.split_once(" = ") else {
                return None;
            };
            Some(format!("{target} = {call_text};{comment}"))
        }
        Stmt::Assign { value, dest, .. }
            if result.index < velk_ir::ir::VARIABLE_BASE
                && ctx.read_once.contains(&result.index)
                && dest.width == 64
                && takes(value) =>
        {
            let assigned = render_stmt(next, ctx);
            let Some((target, _)) = assigned.split_once(" = ") else {
                return None;
            };
            Some(format!("{target} = {call_text};{comment}"))
        }
        _ => None,
    }
}

/// What a call that was or is indirect reads its callee's address from,
/// as a comment after it.
pub(super) fn via_comment(stmt: &Stmt, ctx: &Ctx<'_>) -> String {
    let mut comment = match stmt {
        Stmt::Call {
            target: None,
            through: Some(through),
            ..
        } => ctx
            .symbols
            .api_hash_comments
            .get(&(ctx.ir.addr, through.clone()))
            .cloned()
            .unwrap_or_default(),
        _ => String::new(),
    };
    let Stmt::Call {
        target,
        via: Some(via),
        ..
    } = stmt
    else {
        return comment;
    };
    let name = |addr: u64| ctx.symbols.function_name(addr);
    comment.push_str(&match target {
        Some(_) => format!(" /* via {} */", via.describe(&name)),
        None => format!(" /* {} */", via.describe(&name)),
    });
    comment
}

pub(super) fn render_node(node: &Node, depth: usize, out: &mut String, ctx: &Ctx<'_>) {
    if let Node::If {
        cond,
        lhs,
        rhs,
        then,
        els,
        at,
    } = node
        && els.is_empty()
        && let [Node::Stmt(init), looped @ Node::DoWhile { .. }] = then.as_slice()
    {
        let guarded = Node::If {
            cond: *cond,
            lhs: lhs.clone(),
            rhs: rhs.clone(),
            then: vec![looped.clone()],
            els: Vec::new(),
            at: None,
        };
        if let Some(text) = loops::for_loop(init, &guarded, &[], depth + 1, ctx) {
            indent(depth, out);
            out.push_str(&format!("if ({}) {{\n", condition(*cond, lhs, rhs, ctx)));
            super::addresses::append(out, *at, ctx.symbols.addresses);
            out.push_str(&text);
            indent(depth, out);
            out.push_str("}\n");
            return;
        }
    }
    match node {
        Node::Stmt(stmt) => {
            let text = format!("{}{}", render_stmt(stmt, ctx), via_comment(stmt, ctx));
            if !text.is_empty() {
                for line in text.lines() {
                    indent(depth, out);
                    out.push_str(line);
                    out.push('\n');
                    if ctx.symbols.addresses
                        && (text.lines().count() == 1
                            || matches!(stmt, Stmt::Ret { .. })
                                && line.trim_start().starts_with("return "))
                    {
                        super::addresses::append(out, stmt.origin(), ctx.symbols.addresses);
                    }
                }
            }
        }
        Node::Label(address) => {
            if let Some(sites) = ctx.landing_pads.get(address) {
                let ranges: Vec<String> = sites
                    .iter()
                    .map(|(start, end)| format!("0x{start:x}-0x{end:x}"))
                    .collect();
                indent(depth.saturating_sub(1), out);
                out.push_str(&format!(
                    "/* landing pad: an exception thrown by a call at {} arrives here */\n",
                    ranges.join(", ")
                ));
            }
            indent(depth.saturating_sub(1), out);
            out.push_str(&format!("L_{address:x}:\n"));
        }
        Node::If {
            cond,
            lhs,
            rhs,
            then,
            els,
            at,
        } => {
            indent(depth, out);
            out.push_str(&format!("if ({}) {{\n", condition(*cond, lhs, rhs, ctx)));
            super::addresses::append(out, *at, ctx.symbols.addresses);
            render_nodes(then, depth + 1, out, ctx);
            // An `else` holding only another `if` continues the chain.
            let mut els = els;
            while let [
                Node::If {
                    cond,
                    lhs,
                    rhs,
                    then,
                    els: rest,
                    at,
                },
            ] = els.as_slice()
            {
                indent(depth, out);
                out.push_str(&format!(
                    "}} else if ({}) {{\n",
                    condition(*cond, lhs, rhs, ctx)
                ));
                super::addresses::append(out, *at, ctx.symbols.addresses);
                render_nodes(then, depth + 1, out, ctx);
                els = rest;
            }
            if !els.is_empty() {
                indent(depth, out);
                out.push_str("} else {\n");
                render_nodes(els, depth + 1, out, ctx);
            }
            indent(depth, out);
            out.push_str("}\n");
        }
        // A switch whose cases only leave it runs its default when the value
        // is none of them.
        Node::Switch {
            index,
            arms,
            default: Some(default),
            at,
        } if !arms.is_empty()
            && arms.iter().map(|(values, _)| values.len()).sum::<usize>() <= 4
            && arms
                .iter()
                .all(|(_, body)| matches!(body.as_slice(), [Node::Break { .. }]))
            && let rest = match default.split_last() {
                Some((Node::Break { .. }, rest)) => rest,
                _ => default.as_slice(),
            }
            && !super::structure::breaks_out(rest) =>
        {
            let tests: Vec<String> = arms
                .iter()
                .flat_map(|(values, _)| values)
                .map(|value| {
                    condition(
                        velk_ir::ir::Cond::Ne,
                        index,
                        &Expr::Const(*value as u64),
                        ctx,
                    )
                })
                .collect();
            indent(depth, out);
            out.push_str(&format!("if ({}) {{\n", tests.join(" && ")));
            super::addresses::append(out, *at, ctx.symbols.addresses);
            render_nodes(rest, depth + 1, out, ctx);
            indent(depth, out);
            out.push_str("}\n");
        }
        Node::Switch {
            index,
            arms,
            default,
            at,
        } => {
            indent(depth, out);
            let printed = expr::switch_index(index, ctx);
            out.push_str(&format!("switch ({}) {{\n", printed.text));
            super::addresses::append(out, *at, ctx.symbols.addresses);
            for (values, body) in arms {
                for label in case_labels(values, printed.ty.signed) {
                    indent(depth, out);
                    out.push_str(&format!("{label}:\n"));
                }
                render_nodes(body, depth + 1, out, ctx);
                if super::structure::case_falls_through(body) {
                    indent(depth + 1, out);
                    out.push_str("/* fallthrough */\n");
                }
            }
            // Cases taking every value a mask leaves need no default.
            let covered = match index {
                Expr::Bin {
                    op: velk_ir::ir::BinOp::And,
                    rhs,
                    ..
                } => match **rhs {
                    Expr::Const(mask) if mask < 4096 => (0..=mask as i64)
                        .all(|value| arms.iter().any(|(values, _)| values.contains(&value))),
                    _ => false,
                },
                _ => false,
            };
            if default.is_some() || !covered {
                indent(depth, out);
                out.push_str("default:\n");
            }
            match default {
                Some(body) => render_nodes(body, depth + 1, out, ctx),
                None if covered => {}
                // A table with no bounds check: the compiler knew no other
                // value reaches it.
                None => {
                    indent(depth + 1, out);
                    out.push_str("__builtin_unreachable();\n");
                }
            }
            indent(depth, out);
            out.push_str("}\n");
        }
        Node::Break { at } => {
            indent(depth, out);
            out.push_str("break;\n");
            super::addresses::append(out, *at, ctx.symbols.addresses);
        }
        Node::Continue { at } => {
            indent(depth, out);
            out.push_str("continue;\n");
            super::addresses::append(out, *at, ctx.symbols.addresses);
        }
        Node::Forever { body } => {
            indent(depth, out);
            out.push_str("for (;;) {\n");
            render_nodes(body, depth + 1, out, ctx);
            indent(depth, out);
            out.push_str("}\n");
        }
        Node::While {
            prefix,
            cond,
            lhs,
            rhs,
            body,
            at,
        } => {
            indent(depth, out);
            if prefix.is_empty() {
                out.push_str(&format!("while ({}) {{\n", condition(*cond, lhs, rhs, ctx)));
                super::addresses::append(out, *at, ctx.symbols.addresses);
                render_nodes(body, depth + 1, out, ctx);
            } else {
                out.push_str("while (true) {\n");
                render_nodes(prefix, depth + 1, out, ctx);
                indent(depth + 1, out);
                out.push_str(&format!(
                    "if ({}) break;\n",
                    condition(cond.invert(), lhs, rhs, ctx)
                ));
                super::addresses::append(out, *at, ctx.symbols.addresses);
                render_nodes(body, depth + 1, out, ctx);
            }
            indent(depth, out);
            out.push_str("}\n");
        }
        Node::DoWhile {
            cond,
            lhs,
            rhs,
            body,
            at,
        } => {
            indent(depth, out);
            out.push_str("do {\n");
            render_nodes(body, depth + 1, out, ctx);
            indent(depth, out);
            out.push_str(&format!(
                "}} while ({});\n",
                condition(*cond, lhs, rhs, ctx)
            ));
            super::addresses::append(out, *at, ctx.symbols.addresses);
        }
    }
}
