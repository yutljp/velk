use super::body::indent;
use super::{Ctx, Node, render_expr, render_stmt};
use velk_ir::ir::{BinOp, Cond, Expr, RegRef, Stmt};

#[cfg(test)]
mod tests;

fn advanced_register(stmt: &Stmt, size: u64) -> Option<RegRef> {
    let Stmt::Assign { dest, value, .. } = stmt else {
        return None;
    };
    if dest.width == 64
        && *value == Expr::bin(BinOp::Add, Expr::reg(dest.index, 64), Expr::Const(size))
    {
        Some(*dest)
    } else {
        None
    }
}

pub(super) fn render(
    init: &Stmt,
    test: (Cond, &Expr, &Expr),
    body: &[Node],
    preceding: &[Node],
    depth: usize,
    ctx: &Ctx<'_>,
) -> Option<String> {
    let Stmt::Assign {
        dest: count,
        value: initial,
        ..
    } = init
    else {
        return None;
    };
    if count.width != 64 || test != (Cond::Ne, &Expr::reg(count.index, 64), &Expr::Const(0)) {
        return None;
    }
    let Some((Node::Stmt(Stmt::Assign { dest, value, .. }), rest)) = body.split_last() else {
        return None;
    };
    let decrement = Expr::bin(BinOp::Sub, Expr::reg(count.index, 64), Expr::Const(1));
    if dest != count
        || (*value != decrement && !(*initial == Expr::Const(1) && *value == Expr::Const(0)))
    {
        return None;
    }
    let Some((
        Node::Stmt(Stmt::Store {
            addr,
            value,
            width,
            at,
        }),
        steps,
    )) = rest.split_first()
    else {
        return None;
    };
    if ![1, 2, 4, 8].contains(width) {
        return None;
    }
    let n = match initial {
        Expr::Const(n) => Some(*n),
        Expr::Reg { width: 64, .. } => None,
        _ => return None,
    };
    let bytes = match n {
        Some(n) => {
            let Some(bytes) = n.checked_mul(u64::from(*width)) else {
                return None;
            };
            Expr::Const(bytes)
        }
        None if *width == 1 => Expr::reg(count.index, 64),
        None => return None,
    };
    let mut pointers = Vec::new();
    for step in steps {
        let Node::Stmt(stmt) = step else {
            return None;
        };
        let Some(pointer) = advanced_register(stmt, u64::from(*width)) else {
            return None;
        };
        if pointer.index == count.index || pointers.contains(&pointer) {
            return None;
        }
        pointers.push(pointer);
    }
    let Expr::Reg {
        index: destination,
        width: 64,
    } = addr
    else {
        return None;
    };
    if !pointers.iter().any(|pointer| pointer.index == *destination) {
        return None;
    }
    let address = |value: &Expr| {
        let text = render_expr(value, ctx);
        if matches!(value, Expr::Reg { index, .. } if ctx.pointer_types.contains_key(index)) {
            format!("(void *)({text})")
        } else {
            format!("(void *)(uint64_t)({text})")
        }
    };
    let call = match value {
        Expr::Load {
            addr: source,
            width: loaded,
            ..
        } if loaded == width && pointers.len() == 2 => {
            let Expr::Const(bytes) = bytes else {
                return None;
            };
            let Expr::Reg { index, width: 64 } = source.as_ref() else {
                return None;
            };
            if *index == *destination || !pointers.iter().any(|p| p.index == *index) {
                return None;
            }
            let facts = super::provenance::Facts::preceding(preceding, ctx);
            if !facts.disjoint(addr, source, bytes, ctx) {
                return None;
            }
            format!(
                "__builtin_memcpy({}, {}, 0x{bytes:x});",
                address(addr),
                address(source)
            )
        }
        _ if pointers.len() == 1 => {
            let mut reads = std::collections::HashSet::new();
            velk_ir::ir::visit::collect_reads(value, &mut reads);
            if velk_ir::ir::visit::reads_memory(value)
                || reads.contains(&count.index)
                || pointers.iter().any(|p| reads.contains(&p.index))
            {
                return None;
            }
            let Some(byte) = fill_byte(value, *width, ctx) else {
                return None;
            };
            format!(
                "__builtin_memset({}, {byte}, {});",
                address(addr),
                render_expr(&bytes, ctx)
            )
        }
        _ => return None,
    };
    let copies = matches!(value, Expr::Load { .. });
    Some(print_replacement(
        Replacement {
            init,
            count: *count,
            constant_count: n,
            bytes,
            call,
            copies,
            pointers,
            at: *at,
        },
        depth,
        ctx,
    ))
}

/// The byte a store of `value` in `width`-byte elements fills memory
/// with: any value for one byte, else a constant whose bytes are equal.
fn fill_byte(value: &Expr, width: u8, ctx: &Ctx<'_>) -> Option<String> {
    if width == 1 {
        return Some(match value {
            Expr::Const(value) => format!("0x{:x}", value & 0xff),
            _ => format!(
                "(uint8_t)({})",
                super::stmt::stored_value(value, 8, ctx).text
            ),
        });
    }
    let Expr::Const(pattern) = value else {
        return None;
    };
    let byte = pattern & 0xff;
    if (0..width).any(|i| (pattern >> (u32::from(i) * 8)) & 0xff != byte) {
        return None;
    }
    Some(format!("0x{byte:x}"))
}

/// What replaces a recognized loop: the call, and the registers the loop
/// leaves advanced and counted down.
struct Replacement<'a> {
    init: &'a Stmt,
    count: velk_ir::ir::RegRef,
    /// The number of elements, when the loop starts from a constant.
    constant_count: Option<u64>,
    bytes: Expr,
    call: String,
    /// Whether the call copies memory rather than fills it.
    copies: bool,
    pointers: Vec<velk_ir::ir::RegRef>,
    at: Option<u64>,
}

/// Prints the call that replaces the loop and the statements that leave
/// its registers as the loop does; a count that is no constant keeps its
/// assignment and guards the call.
fn print_replacement(replacement: Replacement<'_>, depth: usize, ctx: &Ctx<'_>) -> String {
    let Replacement {
        init,
        count,
        constant_count: n,
        bytes,
        call,
        copies,
        pointers,
        at,
    } = replacement;
    let mut out = String::new();
    if n != Some(0) {
        ctx.inline_functions
            .borrow_mut()
            .push(super::InlineFunction {
                function: if copies {
                    "memcpy".to_owned()
                } else {
                    "memset".to_owned()
                },
                bytes: match bytes {
                    Expr::Const(bytes) => Some(bytes),
                    _ => None,
                },
            });
    }
    if n.is_none() {
        indent(depth, &mut out);
        out.push_str(&render_stmt(init, ctx));
        out.push('\n');
    }
    let inner = if n.is_none() {
        indent(depth, &mut out);
        out.push_str(&format!(
            "if ({} != 0) {{\n",
            render_expr(&Expr::reg(count.index, 64), ctx)
        ));
        depth + 1
    } else {
        depth
    };
    if n != Some(0) {
        indent(inner, &mut out);
        out.push_str(&call);
        out.push('\n');
        super::addresses::append(&mut out, at, ctx.symbols.addresses);
        for pointer in pointers {
            let stmt = Stmt::Assign {
                dest: pointer,
                value: Expr::bin(BinOp::Add, Expr::reg(pointer.index, 64), bytes.clone()),
                at: None,
            };
            indent(inner, &mut out);
            out.push_str(&render_stmt(&stmt, ctx));
            out.push('\n');
        }
    }
    if n.is_none() {
        indent(depth, &mut out);
        out.push_str("}\n");
    }
    indent(depth, &mut out);
    out.push_str(&render_stmt(
        &Stmt::Assign {
            dest: count,
            value: Expr::Const(0),
            at: None,
        },
        ctx,
    ));
    out.push('\n');
    out
}
