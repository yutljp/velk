mod condition;
mod context;
mod memo;
mod memory;
mod operation;
pub(super) use context::ParameterRead;
pub(crate) use context::{Ctx, Declared};

use crate::render::globals::View;
use crate::render::naming::global_pointer;
use condition::logic;
pub(crate) use condition::{condition, switch_index};
pub(crate) use memo::Memo;
pub(super) use memory::byte_pointer;
pub(super) use memory::copy_address;
pub(super) use memory::local_offset_integer;
use memory::{byte_sum, load};
pub(crate) use memory::{local_plus_offset, slot_access};
pub(super) use operation::bits_to_float;
pub(super) use operation::float_assignment;
pub(super) use operation::float_bits;
pub(crate) use operation::float_operand;
use operation::operation;
#[cfg(test)]
use operation::unmasked_float;
use velk_types::types::type_of;

use std::collections::HashMap;

use crate::render::int::{
    ALL, Int, Printed, Range, ValueKind, converted, fit, value_width, wrapped,
};
use velk_base::target::Isa;
use velk_ir::ir::{BinOp, Cond, Expr, Operation, reg_name};
use velk_types::types::sanitize;
use velk_types::types::{CType, Member, Precision};

pub(crate) fn operator(op: BinOp) -> &'static str {
    match op {
        BinOp::Add => "+",
        BinOp::Sub => "-",
        BinOp::Mul => "*",
        BinOp::MulHigh => "__umulh",
        BinOp::MulHighS => "__smulh",
        BinOp::And => "&",
        BinOp::Or => "|",
        BinOp::Xor => "^",
        BinOp::Shl => "<<",
        BinOp::Shr => ">>",
        BinOp::Sar => ">>",
        BinOp::DivS => "/",
        BinOp::ModS => "%",
        BinOp::DivU => "/",
        BinOp::ModU => "%",
    }
}

/// The C binding strength of a binary operator.
fn binding(op: BinOp) -> u8 {
    match op {
        BinOp::Or => 4,
        BinOp::Xor => 5,
        BinOp::And => 6,
        BinOp::Shl | BinOp::Shr | BinOp::Sar => 9,
        BinOp::Add | BinOp::Sub => 10,
        BinOp::Mul
        | BinOp::DivS
        | BinOp::DivU
        | BinOp::ModS
        | BinOp::ModU
        | BinOp::MulHigh
        | BinOp::MulHighS => 11,
    }
}

/// C binding strength; higher binds tighter.
fn precedence(expr: &Expr) -> u8 {
    match expr {
        Expr::Select { .. } => 1,
        Expr::Bin { op, .. } => binding(*op),
        Expr::SignExtend { .. } => 12,
        Expr::Apply { op, .. } => match op {
            Operation::FloatAdd(_) | Operation::FloatSub(_) => 10,
            Operation::FloatMul(_) | Operation::FloatDiv(_) => 11,
            Operation::FloatLess(_) | Operation::FloatLessEqual(_) => 8,
            Operation::FloatEqual(_) => 7,
            Operation::IntToFloat { .. }
            | Operation::FloatToInt { .. }
            | Operation::FloatConvert { .. }
            | Operation::FloatNegate(_) => 12,
            _ => 13,
        },
        _ => 13,
    }
}

/// Renders a child of an operator with binding strength `parent`, adding
/// parentheses only when needed; `right` marks the right operand.
pub(crate) fn operand(expr: &Expr, ctx: &Ctx<'_>, parent: u8, right: bool) -> String {
    print(expr, ctx, 64).within(parent, right).text
}

pub(crate) fn render_value(value: &Expr, ctx: &Ctx<'_>) -> String {
    render_value_at(value, ctx, 64, false)
}

/// A value whose reader looks at its low `bits` bits; `integer` marks a
/// reader of an integer type, which takes a function's address as a number.
pub(crate) fn render_value_at(value: &Expr, ctx: &Ctx<'_>, bits: u32, integer: bool) -> String {
    print_value_at(value, ctx, bits, integer).text
}

/// A value after address names have been recovered, with the C category
/// of the recovered expression kept alongside its text.
pub(crate) fn print_value_at(value: &Expr, ctx: &Ctx<'_>, bits: u32, integer: bool) -> Printed {
    let printed = value_at(value, ctx, bits, integer);
    if integer {
        printed.address_integer()
    } else {
        printed
    }
}

fn value_at(value: &Expr, ctx: &Ctx<'_>, bits: u32, integer: bool) -> Printed {
    if integer
        && bits == 64
        && let Some(text) = local_offset_integer(value, ctx)
    {
        return Printed::new(text, Int::U64, ALL, 10);
    }
    if let Some(text) = local_plus_offset(value, ctx) {
        return Printed::pointer(text, 10);
    }
    // The address of a stack local reads as that.
    if matches!(value, Expr::Bin { .. })
        && let Some(name) = ctx.slots.get(&render_expr(value, ctx))
    {
        return Printed::pointer(format!("&{name}"), 12);
    }
    // And the address of a field of an element of an array of structures.
    if matches!(value, Expr::Bin { op: BinOp::Add, .. })
        && let Some(text) = crate::render::naming::field_address(value, ctx)
    {
        return Printed::pointer(text, 12);
    }
    match value {
        // A constant pointing at a string reads as the string.
        Expr::Const(address) if let Some(text) = ctx.strings.get(address) => Printed::pointer(
            format!(
                "\"{}\"",
                text.chars()
                    .flat_map(char::escape_default)
                    .collect::<String>()
            ),
            13,
        ),
        Expr::Const(address)
            if (ctx.symbols.data.contains_key(address)
                || ctx.symbols.import_slots.contains_key(address)
                || ctx.globals.target(*address).is_some())
                && let Some(name) = global_pointer(value, View::Unsigned(1), ctx) =>
        {
            Printed::pointer(name, 13)
        }
        // Only a top-level constant becomes a function name: an immediate
        // inside arithmetic can coincidentally equal a function address.
        // The function is declared ahead of the one printed, and an integer
        // takes its address as a number.
        Expr::Const(address)
            if *address != 0
                && !ctx.symbols.unnamed_functions.contains(address)
                && let Some(name) = ctx.symbols.functions.get(address) =>
        {
            let name = sanitize(name);
            ctx.taken.borrow_mut().insert(name.clone());
            Printed::pointer(name, 13)
        }
        // Each arm of a choice between addresses is a value of its own.
        Expr::Select {
            cond,
            lhs,
            rhs,
            then,
            els,
        } if matches!(then.as_ref(), Expr::Const(_))
            && matches!(els.as_ref(), Expr::Const(_))
            && logic(value, false, ctx).is_none() =>
        {
            selected(
                (*cond, lhs, rhs),
                (then, print_value_at(then, ctx, bits, integer)),
                (els, print_value_at(els, ctx, bits, integer)),
                ctx,
                bits,
            )
        }
        _ => print(value, ctx, bits),
    }
}

/// An operand of an operation C applies to integers only: a pointer is
/// taken as its address, an integer.
fn integral(expr: &Expr, ctx: &Ctx<'_>, bits: u32) -> Printed {
    print(expr, ctx, bits).address_integer()
}

fn shift_count(expr: &Expr, ctx: &Ctx<'_>) -> (Printed, u32) {
    if let Expr::Const(amount) = expr {
        let amount = (amount & 63) as u32;
        return (constant(u64::from(amount), ConstantUse::Number), amount);
    }
    if let Some(range) = value_range(expr, ctx)
        && range.hi <= 63
    {
        (integral(expr, ctx, 64), range.hi as u32)
    } else {
        (masked(expr, 63, ctx, 64), 63)
    }
}

fn shift(op: BinOp, lhs: &Expr, rhs: &Expr, ctx: &Ctx<'_>, bits: u32) -> Printed {
    let (count, maximum) = shift_count(rhs, ctx);
    if op != BinOp::Sar && maximum == 0 {
        return integral(lhs, ctx, bits);
    }
    if op == BinOp::Sar {
        let width = velk_ir::ir::semantics::operand_width(lhs, rhs);
        let mut value = integral(lhs, ctx, width);
        if !value.ty.signed || value.ty.bits > width || value.exact < width {
            value = value.cast(width, true, width);
        }
        if maximum >= value.ty.bits {
            value = value.cast(64, true, width);
        }
        return Printed::new(
            if maximum == 0 {
                value.text
            } else {
                format!(
                    "{} >> {}",
                    value.within(9, false).text,
                    count.within(9, true).text
                )
            },
            value.ty,
            width,
            if maximum == 0 { value.precedence } else { 9 },
        )
        .ranging(Range::Signed(width));
    }

    let amount = match rhs {
        Expr::Const(amount) if op == BinOp::Shl => (amount & 63) as u32,
        _ => 0,
    };
    let read = if op == BinOp::Shl && matches!(rhs, Expr::Const(_)) {
        bits.saturating_sub(amount)
    } else {
        64
    };
    let mut value = print_in(lhs, ctx, read, ConstantUse::Hex).address_integer();
    let value_bits = value.unsigned_bits().min(if value.exact == ALL {
        value_width(lhs, ctx)
    } else {
        ALL
    });
    let result_bits = value_bits.saturating_add(maximum);
    let safe = maximum < value.ty.bits
        && match op {
            BinOp::Shl if value.ty.signed => result_bits < value.ty.bits,
            BinOp::Shl => bits <= value.ty.bits || result_bits <= value.ty.bits,
            _ => !value.ty.signed || value_bits < value.ty.bits,
        };
    if !safe {
        value = if matches!(lhs, Expr::Const(_)) {
            widen(value, /* constant */ true, WidenSign::Unsigned)
        } else {
            let exact = converted(&value, Int::U64);
            value.cast(64, false, exact)
        };
    }
    let exact = if op == BinOp::Shr
        || (value.exact == ALL && result_bits < value.ty.bits + u32::from(!value.ty.signed))
    {
        ALL
    } else {
        wrapped(value.exact.saturating_add(amount), value.ty)
    };
    Printed::new(
        format!(
            "{} {} {}",
            value.within(9, false).text,
            operator(op),
            count.within(9, true).text
        ),
        value.ty,
        exact,
        9,
    )
}

pub(super) fn print_address(value: &Expr, ctx: &Ctx<'_>) -> Printed {
    print_in(value, ctx, 64, ConstantUse::Hex)
}

pub(crate) fn render_expr(value: &Expr, ctx: &Ctx<'_>) -> String {
    print_in(value, ctx, 64, ConstantUse::Hex).text
}

/// `value` as C for a reader that looks at its low `bits` bits.
pub(crate) fn render_at(value: &Expr, ctx: &Ctx<'_>, bits: u32) -> String {
    print(value, ctx, bits).text
}

pub(super) fn integer_sum(expr: &Expr, ctx: &Ctx<'_>) -> Printed {
    match expr {
        Expr::Bin {
            op: BinOp::Add,
            lhs,
            rhs,
        } => binary(
            BinOp::Add,
            (integer_sum(lhs, ctx), lhs),
            (integer_sum(rhs, ctx), rhs),
            64,
            ctx,
        ),
        _ => integral(expr, ctx, 64),
    }
}

/// `expr` as C whose value agrees with the IR's in the low `bits` bits
/// wherever C's types allow it: operations C would compute narrower are
/// widened, and values C would extend otherwise are cast.
pub(crate) fn print(expr: &Expr, ctx: &Ctx<'_>, bits: u32) -> Printed {
    print_in(expr, ctx, bits, ConstantUse::Number)
}

#[derive(Clone, Copy)]
enum ConstantUse {
    Number,
    Hex,
    Bits,
}

fn print_in(expr: &Expr, ctx: &Ctx<'_>, bits: u32, usage: ConstantUse) -> Printed {
    if !matches!(expr, Expr::Load { .. } | Expr::Bin { .. }) {
        return print_anew(expr, ctx, bits, usage);
    }
    ctx.memo.printed(expr, bits, usage as u8, || {
        print_anew(expr, ctx, bits, usage)
    })
}

fn print_anew(expr: &Expr, ctx: &Ctx<'_>, bits: u32, usage: ConstantUse) -> Printed {
    if let Some((_, text)) = ctx
        .frame_addresses
        .iter()
        .find(|(address, _)| address == expr)
    {
        return fit(
            Printed::pointer(text.clone(), 13).address_integer(),
            expr,
            bits,
            ctx,
        );
    }
    fit(unfitted(expr, ctx, bits, usage), expr, bits, ctx)
}

fn unfitted(value: &Expr, ctx: &Ctx<'_>, bits: u32, usage: ConstantUse) -> Printed {
    match value {
        Expr::Apply { op, args } => operation(*op, args, value, ctx),
        Expr::Reg { index, width } => register(*index, *width, ctx),
        // An address page may start in code even when it addresses data
        // later in the page. Express the base through that data object.
        Expr::Const(page)
            if ctx.isa == Isa::AArch64
                && *page >= 0x1000
                && page.is_multiple_of(0x1000)
                && let Some(start) = ctx
                    .data_ranges
                    .iter()
                    .map(|(start, _)| *start)
                    .filter(|start| {
                        start
                            .checked_sub(*page)
                            .is_some_and(|offset| offset < 0x1000)
                    })
                    .min()
                && start > *page =>
        {
            let pointer = ctx.globals.pointer(start, View::Unsigned(1));
            Printed::new(
                format!("(uintptr_t){pointer} - 0x{:x}", start - page),
                Int::U64,
                ALL,
                10,
            )
        }
        // An address in the image's data stays in hexadecimal, however
        // round it is in decimal: it names a place, not a number. Below a
        // page, as in an object file whose sections start at zero, a
        // constant is more likely a number.
        Expr::Const(value)
            if *value >= 0x1000
                && ctx.data_ranges.iter().any(|(start, size)| {
                    value
                        .checked_sub(*start)
                        .is_some_and(|offset| offset < *size)
                }) =>
        {
            constant(*value, ConstantUse::Hex)
        }
        Expr::Const(value) => constant(*value, usage),
        Expr::Bin {
            op: BinOp::Sub,
            lhs,
            rhs,
        } if matches!(lhs.as_ref(), Expr::Const(0)) => {
            // A value equal to the IR's and short of the sign bit negates
            // without overflow.
            let small = value_width(rhs, ctx);
            let keeps = |negated: &Printed| {
                if negated.exact == ALL && negated.ty.signed && small < negated.ty.bits {
                    64
                } else {
                    wrapped(negated.exact, negated.ty)
                }
            };
            let mut negated = widened(integral(rhs, ctx, bits), rhs, bits, keeps);
            let signed_type = negated.ty;
            let wraps = signed_type.signed
                && negated.signed_bits() >= signed_type.bits
                && negated.unsigned_bits() >= signed_type.bits
                && !(negated.exact == ALL && small < signed_type.bits);
            if wraps {
                let unsigned = Int {
                    bits: signed_type.bits,
                    signed: false,
                };
                let exact = converted(&negated, unsigned);
                negated = negated.cast(unsigned.bits, false, exact);
            }
            let exact = keeps(&negated);
            let operand = negated.within(12, false).text;
            let separator = if operand.starts_with('-') { " " } else { "" };
            let printed = Printed::new(format!("-{separator}{operand}"), negated.ty, exact, 12);
            if wraps && signed_type.bits == 64 {
                printed.cast(64, true, exact.min(64))
            } else {
                printed
            }
        }
        Expr::Bin {
            op: BinOp::Xor,
            lhs,
            rhs,
        } if matches!(rhs.as_ref(), Expr::Const(u64::MAX)) => {
            // A signed value inverts its sign bits too, as the IR's 64 bits.
            let keeps = |inverted: &Printed| {
                if inverted.ty.signed {
                    inverted.exact.min(64)
                } else {
                    wrapped(inverted.exact, inverted.ty)
                }
            };
            let inverted = widened(
                print_in(lhs, ctx, bits, ConstantUse::Bits).address_integer(),
                lhs,
                bits,
                keeps,
            );
            let exact = keeps(&inverted);
            Printed::new(
                format!("~{}", inverted.within(12, false).text),
                inverted.ty,
                exact,
                12,
            )
        }
        Expr::Bin {
            op: BinOp::And,
            lhs,
            rhs,
        } if let Expr::Const(mask) = rhs.as_ref()
            && mask.wrapping_add(1).is_power_of_two()
            && *mask != 0 =>
        {
            masked(lhs, *mask, ctx, bits)
        }
        Expr::Bin {
            op: op @ (BinOp::Add | BinOp::Sub),
            lhs,
            rhs,
        } => arithmetic(value, *op, (lhs, rhs), ctx, bits, usage),
        Expr::Bin {
            op: op @ (BinOp::MulHigh | BinOp::MulHighS),
            lhs,
            rhs,
        } => {
            let signed = *op == BinOp::MulHighS;
            high_product(lhs, rhs, signed, ctx).cast(64, signed, if signed { 64 } else { ALL })
        }
        // C divides a signed value with a sign: each operand is read as the
        // signed type of the operation's width unless it already is one.
        Expr::Bin {
            op: op @ (BinOp::DivS | BinOp::ModS),
            lhs,
            rhs,
        } => {
            let width = velk_ir::ir::semantics::operand_width(lhs, rhs);
            // A narrower signed value divides as its extension does, but
            // for the quotient of the least value by -1.
            let narrower = matches!(rhs.as_ref(), Expr::Const(divisor)
                if velk_ir::ir::semantics::sign_extend(*divisor, width) != -1);
            let side = |side: &Expr| match side {
                Expr::Const(value) => signed_constant(*value, width),
                _ => {
                    let printed = integral(side, ctx, width);
                    if printed.ty.signed
                        && (printed.ty.bits == width || (narrower && printed.ty.bits < width))
                        && printed.exact >= width
                    {
                        printed
                    } else {
                        printed.cast(width, true, width)
                    }
                }
            };
            let (dividend, divisor) = (side(lhs), side(rhs));
            if !narrower && width < 32 && *op == BinOp::DivS {
                return Printed::new(
                    format!(
                        "{} / {}",
                        dividend.within(11, false).text,
                        divisor.within(11, true).text
                    ),
                    dividend.ty.common(divisor.ty),
                    width,
                    11,
                )
                .cast(width, true, width);
            }
            if !narrower && width >= 32 && dividend.signed_bits() >= width {
                // The IR wraps MIN / -1; C needs a wider operation even
                // for remainder, whose mathematical result is zero.
                let wide = if width == 64 { "__int128" } else { "int64_t" };
                return Printed::new(
                    format!(
                        "({wide}){} {} {}",
                        dividend.within(12, false).text,
                        operator(*op),
                        divisor.within(11, true).text
                    ),
                    Int {
                        bits: 2 * width,
                        signed: true,
                    },
                    width,
                    11,
                )
                .cast(width, true, width)
                .ranging(Range::Signed(width));
            }
            Printed::new(
                format!(
                    "{} {} {}",
                    dividend.within(11, false).text,
                    operator(*op),
                    divisor.within(11, true).text
                ),
                dividend.ty.common(divisor.ty),
                width,
                11,
            )
            .ranging(Range::Signed(width))
        }
        // C divides without a sign only when the type it converts both
        // operands to has none and holds both whole.
        Expr::Bin {
            op: op @ (BinOp::DivU | BinOp::ModU),
            lhs,
            rhs,
        } => {
            let (mut dividend, mut divisor) = (integral(lhs, ctx, ALL), integral(rhs, ctx, ALL));
            let whole = |dividend: &Printed, divisor: &Printed| {
                let ty = dividend.ty.common(divisor.ty);
                converted(dividend, ty).min(converted(divisor, ty))
            };
            if whole(&dividend, &divisor) < ALL && dividend.exact >= 64 && divisor.exact >= 64 {
                if matches!(lhs.as_ref(), Expr::Const(_)) {
                    divisor = widen(divisor, /* constant */ true, WidenSign::Unsigned);
                } else {
                    dividend = widen(dividend, /* constant */ false, WidenSign::Unsigned);
                }
            }
            let ty = dividend.ty.common(divisor.ty);
            let exact = whole(&dividend, &divisor);
            Printed::new(
                format!(
                    "{} {} {}",
                    dividend.within(11, false).text,
                    operator(*op),
                    divisor.within(11, true).text
                ),
                ty,
                if exact == ALL {
                    ALL
                } else {
                    exact.min(ty.bits)
                },
                11,
            )
        }
        Expr::Bin {
            op: op @ (BinOp::Shl | BinOp::Shr | BinOp::Sar),
            lhs,
            rhs,
        } => shift(*op, lhs, rhs, ctx, bits),
        Expr::Bin { op, lhs, rhs } => {
            let side = |side: &Expr| match side {
                // A bitwise operation reads a constant as its bits.
                Expr::Const(value) if matches!(op, BinOp::And | BinOp::Or | BinOp::Xor) => {
                    constant(*value, ConstantUse::Bits)
                }
                _ => print_in(side, ctx, bits, usage).address_integer(),
            };
            binary(*op, (side(lhs), lhs), (side(rhs), rhs), bits, ctx)
        }
        Expr::Load {
            addr,
            width,
            signed,
        } => load(addr, *width, *signed, ctx),
        // A narrower signed value extends with its sign wherever C widens
        // it, so only a value of another type is cast.
        Expr::SignExtend { value, width } => {
            let from = u32::from(*width) * 8;
            let inner = match value.as_ref() {
                Expr::Load {
                    addr,
                    width: loaded,
                    ..
                } if loaded == width => load(addr, *width, true, ctx).address_integer(),
                _ => integral(value, ctx, from),
            };
            if inner.ty.signed && inner.signed_bits() <= from && inner.exact >= from {
                Printed { exact: 64, ..inner }.ranging(Range::Signed(from))
            } else {
                Printed::new(
                    format!(
                        "({}){}",
                        type_of(*width, true),
                        inner.within(12, false).text
                    ),
                    Int::promoted(from, true),
                    64,
                    12,
                )
                .ranging(Range::Signed(from))
            }
        }
        Expr::Select { .. } if let Some((text, joined)) = logic(value, false, ctx) => Printed::new(
            text,
            Int::INT,
            ALL,
            match joined {
                condition::Joined::Single => 7,
                condition::Joined::And => 3,
                condition::Joined::Or => 2,
            },
        )
        .ranging(Range::Unsigned(1)),
        Expr::Select {
            cond,
            lhs,
            rhs,
            then,
            els,
        } => selected(
            (*cond, lhs, rhs),
            (then, print_in(then, ctx, bits, usage)),
            (els, print_in(els, ctx, bits, usage)),
            ctx,
            bits,
        ),
    }
}

fn arithmetic(
    value: &Expr,
    op: BinOp,
    (lhs, rhs): (&Expr, &Expr),
    ctx: &Ctx<'_>,
    bits: u32,
    usage: ConstantUse,
) -> Printed {
    let (left, right) = (
        print_in(lhs, ctx, bits, usage),
        print_in(rhs, ctx, bits, usage),
    );
    // The IR subtracts addresses as bytes modulo the machine width. C's
    // pointer difference also requires a shared allocation and ptrdiff_t fit.
    if right.is_pointer() && (op == BinOp::Sub || left.is_pointer()) {
        return binary(
            op,
            (left.address_integer(), lhs),
            (right.address_integer(), rhs),
            bits,
            ctx,
        );
    }
    if left.is_pointer() || right.is_pointer() {
        if let Some((name, _, index)) = crate::render::naming::element_index(value, ctx) {
            return match index {
                Expr::Const(0) => Printed::pointer(name, 13),
                Expr::Bin {
                    op: BinOp::Sub,
                    lhs,
                    rhs,
                } if matches!(lhs.as_ref(), Expr::Const(0)) => Printed::pointer(
                    format!(
                        "{name} - {}",
                        print_in(&rhs, ctx, 64, ConstantUse::Hex)
                            .address_integer()
                            .within(10, true)
                            .text
                    ),
                    10,
                ),
                index => Printed::pointer(
                    format!(
                        "{name} + {}",
                        print_in(&index, ctx, 64, ConstantUse::Hex)
                            .address_integer()
                            .within(10, true)
                            .text
                    ),
                    10,
                ),
            };
        }
        if let Some(text) = byte_sum(value, ctx) {
            return Printed::pointer(text, 10);
        }
    }
    let pointer = left.is_pointer() || right.is_pointer();
    let bytes = |expr: &Expr, printed: Printed| {
        if printed.is_pointer()
            && let Some(text) = byte_pointer(expr, ctx)
        {
            Printed::pointer(text, 12)
        } else if pointer && matches!(expr, Expr::Const(_)) {
            print_in(expr, ctx, bits, ConstantUse::Hex)
        } else {
            printed
        }
    };
    let left = bytes(lhs, left);
    let right = bytes(rhs, right);
    let usage = if pointer { ConstantUse::Hex } else { usage };
    match (op, rhs) {
        (BinOp::Add, Expr::Const(value)) if *value >= 1 << 63 => {
            let magnitude = value.wrapping_neg();
            binary(
                BinOp::Sub,
                (left, lhs),
                (constant(magnitude, usage), rhs),
                bits,
                ctx,
            )
        }
        _ => binary(op, (left, lhs), (right, rhs), bits, ctx),
    }
}

fn selected(
    (cond, lhs, rhs): (Cond, &Expr, &Expr),
    (then, mut chosen): (&Expr, Printed),
    (els, mut other): (&Expr, Printed),
    ctx: &Ctx<'_>,
    bits: u32,
) -> Printed {
    let pointer = (chosen.is_pointer() || matches!(then, Expr::Const(0)))
        && (other.is_pointer() || matches!(els, Expr::Const(0)))
        && (chosen.is_pointer() || other.is_pointer());
    if pointer {
        return Printed::pointer(
            format!(
                "({} ? {} : {})",
                condition(cond, lhs, rhs, ctx),
                chosen.within(1, false).text,
                other.within(1, true).text
            ),
            13,
        );
    }
    chosen = chosen.address_integer();
    other = other.address_integer();
    let keeps = |then: &Printed, els: &Printed| {
        let ty = then.ty.common(els.ty);
        converted(then, ty).min(converted(els, ty))
    };
    if keeps(&chosen, &other) < bits && chosen.ty.common(other.ty).bits < 64 {
        if matches!(then, Expr::Const(_)) {
            other = widen(other, matches!(els, Expr::Const(_)), WidenSign::Preserve);
        } else {
            chosen = widen(chosen, /* constant */ false, WidenSign::Preserve);
        }
    }
    let exact = keeps(&chosen, &other);
    let ty = chosen.ty.common(other.ty);
    let kind = if chosen.kind == ValueKind::Opaque || other.kind == ValueKind::Opaque {
        ValueKind::Opaque
    } else {
        ValueKind::Integer
    };
    Printed {
        kind,
        ..Printed::new(
            format!(
                "({} ? {} : {})",
                condition(cond, lhs, rhs, ctx),
                chosen.within(1, false).text,
                other.within(1, true).text
            ),
            ty,
            exact,
            13,
        )
    }
}

/// `lhs op rhs` for an operator C applies at the type it converts both
/// operands to. When that type is narrower than the bits the reader
/// needs, the operand that keeps fewer of them is computed on at 64 bits.
fn binary(
    op: BinOp,
    (lhs, left): (Printed, &Expr),
    (rhs, right): (Printed, &Expr),
    bits: u32,
    ctx: &Ctx<'_>,
) -> Printed {
    let strength = binding(op);
    if lhs.is_pointer() || rhs.is_pointer() {
        return Printed::pointer(
            format!(
                "{} {} {}",
                lhs.within(strength, false).text,
                operator(op),
                rhs.within(strength, true).text
            ),
            strength,
        );
    }
    let (zero_left, zero_right) = (value_width(left, ctx), value_width(right, ctx));
    let keeps = |lhs: &Printed, rhs: &Printed| {
        let ty = lhs.ty.common(rhs.ty);
        let (a, b) = (converted(lhs, ty), converted(rhs, ty));
        // Operands equal to the IR's and too small to overflow C's type
        // give the IR's result.
        let room = ty.bits - u32::from(ty.signed);
        let whole = a == ALL && b == ALL;
        match op {
            BinOp::Add if whole && zero_left.max(zero_right) < room => ALL,
            BinOp::Mul if whole && zero_left + zero_right <= room => ALL,
            BinOp::Sub if whole && ty.signed && zero_left.max(zero_right) < ty.bits => 64,
            BinOp::And => {
                // What an operand equal to the IR's leaves clear is clear on
                // both sides.
                if (a == ALL && b >= zero_left) || (b == ALL && a >= zero_right) {
                    ALL
                } else {
                    a.min(b)
                }
            }
            BinOp::Or | BinOp::Xor => a.min(b),
            _ => wrapped(a.min(b), ty),
        }
    };
    let (mut lhs, mut rhs) = (lhs, rhs);
    if keeps(&lhs, &rhs) < bits && lhs.ty.common(rhs.ty).bits < 64 {
        let ty = lhs.ty.common(rhs.ty);
        let (constant_left, constant_right) = (
            matches!(left, Expr::Const(_)),
            matches!(right, Expr::Const(_)),
        );
        let widen_left = if constant_left == constant_right {
            converted(&lhs, ty) <= converted(&rhs, ty)
        } else {
            constant_right
        };
        if widen_left {
            lhs = widen(lhs, constant_left, WidenSign::Preserve);
        } else {
            rhs = widen(rhs, constant_right, WidenSign::Preserve);
        }
    }
    let mut wrapping_type = None;
    let ty = lhs.ty.common(rhs.ty);
    if ty.signed && matches!(op, BinOp::Add | BinOp::Sub | BinOp::Mul) {
        let signed_bits = |value: &Printed, zero: u32| {
            let bits = value
                .signed_bits()
                .min(value.unsigned_bits().saturating_add(1));
            if value.exact == ALL {
                bits.min(zero.saturating_add(1))
            } else {
                bits
            }
        };
        let (a, b) = (signed_bits(&lhs, zero_left), signed_bits(&rhs, zero_right));
        let safe = if op == BinOp::Mul {
            a.saturating_add(b) <= ty.bits
        } else {
            a.max(b) < ty.bits
        };
        if !safe {
            // A mask on the result does not make signed overflow defined in C.
            let unsigned = Int {
                bits: ty.bits,
                signed: false,
            };
            if matches!(left, Expr::Const(_)) {
                let exact = converted(&rhs, unsigned);
                rhs = rhs.cast(ty.bits, false, exact);
            } else {
                let exact = converted(&lhs, unsigned);
                lhs = lhs.cast(ty.bits, false, exact);
            }
            // Address indexes still need negative 64-bit offsets after wrapping.
            wrapping_type = (ty.bits == 64).then_some(ty);
        }
    }
    let exact = keeps(&lhs, &rhs);
    let ty = lhs.ty.common(rhs.ty);
    let printed = Printed::new(
        format!(
            "{} {} {}",
            lhs.within(strength, false).text,
            operator(op),
            rhs.within(strength, true).text
        ),
        ty,
        exact,
        strength,
    );
    match wrapping_type {
        Some(ty) => printed.cast(ty.bits, true, exact.min(ty.bits)),
        None => printed,
    }
}

#[derive(Clone, Copy)]
enum WidenSign {
    Unsigned,
    Preserve,
}

/// `printed` computed on at 64 bits when what `keeps` says the result
/// keeps falls short of the reader's `bits`.
fn widened(printed: Printed, expr: &Expr, bits: u32, keeps: impl Fn(&Printed) -> u32) -> Printed {
    if keeps(&printed) >= bits || printed.ty.bits >= 64 {
        printed
    } else {
        widen(printed, matches!(expr, Expr::Const(_)), WidenSign::Preserve)
    }
}

/// `printed` converted to the 64-bit type of its sign, so that C computes
/// on it at 64 bits: a constant takes a suffix, which is unsigned when
/// `unsigned` asks for it.
fn widen(printed: Printed, constant: bool, unsigned: WidenSign) -> Printed {
    let unsigned = matches!(unsigned, WidenSign::Unsigned);
    let exact = printed.exact;
    if constant {
        let signed = printed.ty.signed && !unsigned;
        Printed {
            text: format!("{}{}", printed.text, if signed { "LL" } else { "ULL" }),
            ty: Int { bits: 64, signed },
            ..printed
        }
    } else {
        let signed = printed.ty.signed && !unsigned;
        let range = match printed.range {
            Range::Any => Range::Signed(printed.ty.bits),
            known => known,
        };
        let widened = printed.cast(64, signed, exact);
        if signed {
            widened.ranging(range)
        } else {
            widened
        }
    }
}

/// A register read `width` bits wide, as the variable or parameter that
/// holds it is declared.
fn register(index: u16, width: u8, ctx: &Ctx<'_>) -> Printed {
    let text = ctx.register(index, width);
    let read = u32::from(width);
    if let Some(precision) = ctx.floats.get(&index) {
        let bits = float_bits(text, *precision);
        return if read < u32::from(precision.bits()) {
            bits.cast(read, false, ALL)
        } else {
            bits
        };
    }
    if ctx.pointer_types.contains_key(&index) {
        let pointer = Printed::pointer(text, 13);
        return if read < 64 {
            pointer.address_integer().cast(read, false, ALL)
        } else {
            pointer
        };
    }
    let Some(declared) = ctx.declared.get(&index) else {
        let ty = if read <= 32 { Int::U32 } else { Int::U64 };
        return Printed::new(text, ty, ALL, 13);
    };
    // A parameter arrives extended to 64 bits as its type says; a variable
    // holds no more than its own bits, which are all of a value that fits.
    let fits = !declared.param
        && ctx.value_bits.get(&index).is_some_and(|bits| {
            *bits < declared.bits || (*bits == declared.bits && !declared.signed)
        });
    let truncated = read < declared.bits
        && !(fits && ctx.value_bits.get(&index).is_some_and(|bits| *bits <= read));
    let exact = if truncated {
        read
    } else if fits || (!declared.signed && (declared.param || read == declared.bits)) {
        ALL
    } else if declared.param {
        read
    } else {
        declared.bits
    };
    Printed::new(
        text,
        Int::promoted(declared.bits, declared.signed),
        exact,
        13,
    )
    .ranging(if fits {
        Range::Unsigned(ctx.value_bits[&index])
    } else if declared.signed {
        Range::Signed(declared.bits)
    } else {
        Range::Unsigned(declared.bits)
    })
}

fn literal(value: u64, usage: ConstantUse) -> String {
    let decimal = value.to_string();
    if matches!(usage, ConstantUse::Number)
        && (value < 256
            || value.is_multiple_of(1000)
            || (value.is_multiple_of(100) && decimal.len() < format!("0x{value:x}").len()))
    {
        // Decimal spelling must keep the hexadecimal literal's width and sign.
        let suffix = match Int::literal(value) {
            Int {
                bits: 32,
                signed: false,
            } => "U",
            Int {
                bits: 64,
                signed: false,
            } => "ULL",
            Int {
                bits: 64,
                signed: true,
            } => "LL",
            _ => "",
        };
        format!("{decimal}{suffix}")
    } else {
        format!("0x{value:x}")
    }
}

fn constant(value: u64, usage: ConstantUse) -> Printed {
    // A 64-bit constant just below zero is a small negative number.
    if !matches!(usage, ConstantUse::Bits) && value >= 1 << 63 && value.wrapping_neg() < 1 << 31 {
        Printed::new(
            format!(
                "-{}",
                if matches!(usage, ConstantUse::Number) {
                    value.wrapping_neg().to_string()
                } else {
                    literal(value.wrapping_neg(), usage)
                }
            ),
            Int::INT,
            64,
            13,
        )
        .ranging(Range::Signed(32))
    } else {
        Printed::new(literal(value, usage), Int::literal(value), ALL, 13)
    }
}

pub(super) fn print_declared_value(
    value: &Expr,
    ctx: &Ctx<'_>,
    declared: Option<Declared>,
) -> Printed {
    let integer = declared.is_some_and(|declared| declared.integer);
    let mut value = value;
    // An unsigned byte declaration may be _Bool, whose conversion tests
    // for zero instead of truncating to its low bits.
    if let Some(declared) = declared
        && integer
        && (declared.signed || declared.bits > 8)
    {
        let mask = velk_ir::ir::semantics::mask(declared.bits);
        loop {
            value = match value {
                Expr::SignExtend {
                    value: inner,
                    width,
                } if declared.bits <= u32::from(*width) * 8 => inner,
                Expr::Bin {
                    op: BinOp::And,
                    lhs,
                    rhs,
                } if matches!(rhs.as_ref(), Expr::Const(bits) if bits & mask == mask) => lhs,
                _ => break,
            };
        }
    }
    // The destination performs the final truncation of a wide product.
    if integer
        && let Expr::Bin {
            op: op @ (BinOp::MulHigh | BinOp::MulHighS),
            lhs,
            rhs,
        } = value
    {
        return high_product(lhs, rhs, *op == BinOp::MulHighS, ctx);
    }
    let printed = value_at(
        value,
        ctx,
        declared.map_or(64, |declared| declared.bits),
        integer,
    );
    let printed = declared_constant(value, printed, declared);
    if integer {
        // Unsigned bytes can denote _Bool, whose conversion tests the whole value.
        let declared = declared.expect("an integer destination has a declaration");
        let printed = printed.address_integer();
        // Some 32-bit address locals are emitted as uintptr_t, which can be wider
        // when the C is compiled on another architecture.
        let narrow_address = declared.bits <= 32 && velk_arch::arch::pointer_bytes(ctx.isa) == 4;
        if (declared.signed || declared.bits > 8) && !narrow_address {
            printed.assigned(declared.bits)
        } else {
            printed
        }
    } else {
        printed
    }
}

fn high_product(lhs: &Expr, rhs: &Expr, signed: bool, ctx: &Ctx<'_>) -> Printed {
    let wide = if signed {
        "__int128"
    } else {
        "unsigned __int128"
    };
    let lhs = integral(lhs, ctx, 64).cast(64, signed, 64);
    let rhs = integral(rhs, ctx, 64).cast(64, signed, 64);
    Printed::new(
        format!(
            "(({wide}){} * {}) >> 64",
            lhs.within(12, false).text,
            rhs.within(11, true).text
        ),
        Int { bits: 128, signed },
        if signed { 64 } else { ALL },
        9,
    )
}

fn declared_constant(value: &Expr, printed: Printed, declared: Option<Declared>) -> Printed {
    if let Expr::Const(value) = value
        && let Some(declared) = declared
        && !printed.is_pointer()
        && declared.integer
        && declared.signed
    {
        return signed_constant(*value, declared.bits);
    }
    printed
}

/// A constant operand of a signed operation `width` bits wide, as the
/// number of that sign it is.
fn signed_constant(value: u64, width: u32) -> Printed {
    let number = velk_ir::ir::semantics::sign_extend(value, width);
    let magnitude = number.unsigned_abs();
    let long = Int {
        bits: 64,
        signed: true,
    };
    let (text, ty) = if number >= 0 {
        (
            literal(magnitude, ConstantUse::Number),
            Int::literal(magnitude),
        )
    } else if magnitude < 1 << 31 {
        (format!("-{magnitude}"), Int::INT)
    } else if magnitude < 1 << 63 {
        (format!("-{magnitude}LL"), long)
    } else {
        ("(-9223372036854775807LL - 1)".to_owned(), long)
    };
    Printed::new(text, ty, width, 13).ranging(Range::Signed(width))
}

/// `lhs & mask` for a mask of the low bits. The mask is left out when the
/// value already fits in them or the reader looks at no more bits.
fn masked(lhs: &Expr, mask: u64, ctx: &Ctx<'_>, bits: u32) -> Printed {
    let kept = mask.count_ones();
    let inner = integral(lhs, ctx, bits.min(kept));
    let alone = if (inner.exact == ALL && value_width(lhs, ctx) <= kept)
        || (inner.exact >= kept && inner.unsigned_bits() <= kept)
    {
        ALL
    } else {
        inner.exact.min(kept)
    };
    if alone >= bits {
        return Printed {
            exact: alone,
            ..inner
        };
    }
    let ty = inner.ty.common(Int::literal(mask));
    let exact = match converted(&inner, ty) {
        exact if exact >= kept => ALL,
        exact => exact,
    };
    let (text, strength) = if mask == 0xffff_ffff {
        // Arithmetic and shifts bind tighter than `&`, but are
        // parenthesised anyway for readability.
        let left = if inner.precedence > 6 && inner.precedence < 12 {
            format!("({})", inner.text)
        } else {
            inner.within(6, false).text
        };
        (format!("{left} & 0xffffffff"), 6)
    } else {
        (format!("{} & 0x{mask:x}", inner.within(6, false).text), 6)
    };
    Printed::new(text, ty, exact, strength).ranging(Range::Unsigned(kept))
}

/// True when the value provably fits in `bits` bits.
pub(crate) fn fits(expr: &Expr, bits: u32, ctx: &Ctx<'_>) -> bool {
    bits >= 64
        || value_range(expr, ctx)
            .is_some_and(|range| range.hi <= velk_ir::ir::semantics::mask(bits))
}

fn value_range(expr: &Expr, ctx: &Ctx<'_>) -> Option<velk_analysis::ssa::ranges::Fact> {
    velk_analysis::ssa::ranges::expression(expr, &|index, width| {
        let known = ctx.value_bits.get(&index).copied().unwrap_or(64);
        let parameter = ctx
            .declared
            .get(&index)
            .filter(|declared| declared.param && declared.integer && !declared.signed)
            .map_or(64, |declared| declared.bits);
        Some(velk_analysis::ssa::ranges::Fact::width(
            width.min(known).min(parameter),
        ))
    })
}

#[cfg(test)]
mod tests;
