//! What C makes of printed integer expressions: the type the text has after
//! the integer promotions, and how far its value agrees with the IR's. The
//! IR computes on 64-bit values; C computes at the type of its operands,
//! extends a narrower value as its type says, and wraps at its width. The
//! printer compares the two to decide where a cast or a mask is needed.

use std::cmp::Ordering;

use crate::render::expr::Ctx;
use velk_analysis::analysis::value_width::{sign_bits, value_width_in};
use velk_ir::ir::Expr;
use velk_types::types::type_of;

/// The agreement of a value equal to the IR's in every bit.
pub(crate) const ALL: u32 = 128;

/// An integer type as C computes with it: never narrower than `int`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Int {
    pub(crate) bits: u32,
    pub(crate) signed: bool,
}

impl Int {
    pub(crate) const INT: Int = Int {
        bits: 32,
        signed: true,
    };
    pub(crate) const U32: Int = Int {
        bits: 32,
        signed: false,
    };
    pub(crate) const U64: Int = Int {
        bits: 64,
        signed: false,
    };

    /// The type a value of a `bits`-bit type has after the integer promotions.
    pub(crate) fn promoted(bits: u32, signed: bool) -> Int {
        if bits < 32 {
            Int::INT
        } else {
            Int {
                bits: bits.min(64),
                signed,
            }
        }
    }

    /// The type C converts the operands of an arithmetic operator to.
    pub(crate) fn common(self, other: Int) -> Int {
        match self.bits.cmp(&other.bits) {
            Ordering::Greater => self,
            Ordering::Less => other,
            Ordering::Equal => Int {
                bits: self.bits,
                signed: self.signed && other.signed,
            },
        }
    }

    /// The type of a hexadecimal literal.
    pub fn literal(value: u64) -> Int {
        match value {
            0..=0x7fff_ffff => Int::INT,
            0x8000_0000..=0xffff_ffff => Int::U32,
            0x1_0000_0000..=0x7fff_ffff_ffff_ffff => Int {
                bits: 64,
                signed: true,
            },
            _ => Int::U64,
        }
    }
}

/// An expression printed as C.
#[derive(Clone, Debug)]
pub(crate) struct Printed {
    pub(crate) text: String,
    pub(crate) kind: ValueKind,
    /// The type of the text after the integer promotions.
    pub(crate) ty: Int,
    /// How many low bits of the printed value agree with the IR's value
    /// when both are extended without bound, the printed one as its type
    /// extends and the IR's with zeros; `ALL` when they are equal.
    pub(crate) exact: u32,
    /// How tightly the text binds, as the printer's precedence counts.
    pub(crate) precedence: u8,
    /// What the printed value is known to fit in beyond its type.
    pub(crate) range: Range,
    pub(super) conversion: Option<Box<Conversion>>,
}

#[derive(Clone, Debug)]
pub(super) struct Conversion {
    bits: u32,
    operand: Printed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ValueKind {
    Integer,
    Pointer,
    Opaque,
}

/// The values a printed expression can take, as the bits they fit in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Range {
    Any,
    /// From zero below `2^n`.
    Unsigned(u32),
    /// From `-2^(n-1)` below `2^(n-1)`.
    Signed(u32),
}

impl Printed {
    pub(crate) fn new(text: String, ty: Int, exact: u32, precedence: u8) -> Printed {
        Printed {
            text,
            kind: ValueKind::Integer,
            ty,
            exact,
            precedence,
            range: Range::Any,
            conversion: None,
        }
    }

    pub(crate) fn ranging(self, range: Range) -> Printed {
        Printed { range, ..self }
    }

    /// The fewest bits the value fits in without a sign, ALL when unknown.
    pub(crate) fn unsigned_bits(&self) -> u32 {
        let own = match self.range {
            Range::Unsigned(bits) => bits,
            _ => ALL,
        };
        if self.ty.signed {
            own
        } else {
            own.min(self.ty.bits)
        }
    }

    /// The fewest bits the value fits in with a sign, ALL when unknown.
    pub(crate) fn signed_bits(&self) -> u32 {
        let own = match self.range {
            Range::Signed(bits) => bits,
            Range::Unsigned(bits) => bits + 1,
            Range::Any => ALL,
        };
        if self.ty.signed {
            own.min(self.ty.bits)
        } else {
            own
        }
    }

    /// Text whose scalar type the printer does not follow, such as a float.
    pub(crate) fn opaque(text: String, precedence: u8) -> Printed {
        Printed {
            kind: ValueKind::Opaque,
            ..Printed::new(text, Int::U64, ALL, precedence)
        }
    }

    pub(crate) fn pointer(text: String, precedence: u8) -> Printed {
        Printed {
            kind: ValueKind::Pointer,
            ..Printed::new(text, Int::U64, ALL, precedence)
        }
    }

    pub(crate) fn is_pointer(&self) -> bool {
        self.kind == ValueKind::Pointer
    }

    /// A pointer used as machine bits, without C's element scaling or
    /// pointer subtraction restrictions.
    pub(crate) fn address_integer(self) -> Printed {
        if self.is_pointer() {
            Printed::new(
                format!("(uintptr_t){}", self.within(12, false).text),
                Int::U64,
                ALL,
                12,
            )
        } else {
            self
        }
    }

    /// The text as an operand of an operator binding with `parent`,
    /// parenthesized when it binds more loosely; `right` marks the right
    /// operand.
    pub(crate) fn within(&self, parent: u8, right: bool) -> Printed {
        let binds = (self.precedence > parent || (self.precedence == parent && !right))
            && !(parent == 9 && self.precedence == 10)
            && !(matches!(parent, 4..=6) && matches!(self.precedence, 7 | 8));
        if binds || self.precedence >= 12 {
            self.clone()
        } else {
            Printed {
                text: format!("({})", self.text),
                precedence: 13,
                ..self.clone()
            }
        }
    }

    /// The value cast to the `bits`-bit type of the given sign, which then
    /// agrees with the IR's in `exact` bits.
    pub(crate) fn cast(self, bits: u32, signed: bool, exact: u32) -> Printed {
        if self
            .conversion
            .as_ref()
            .is_some_and(|cast| cast.bits >= bits)
        {
            return self.without_casts(bits).cast(bits, signed, exact);
        }
        if self.kind == ValueKind::Integer
            && self.ty == Int::promoted(bits, signed)
            && (bits >= 32
                || if signed {
                    self.signed_bits() <= bits
                } else {
                    self.unsigned_bits() <= bits
                })
        {
            return Printed { exact, ..self };
        }
        let operand = self;
        let mut printed = Printed::new(
            format!(
                "({}){}",
                type_of((bits / 8) as u8, signed),
                operand.within(12, false).text
            ),
            Int::promoted(bits, signed),
            exact,
            12,
        )
        .ranging(if signed {
            Range::Signed(bits)
        } else {
            Range::Unsigned(bits)
        });
        if operand.kind == ValueKind::Integer {
            printed.conversion = Some(Box::new(Conversion { bits, operand }));
        }
        printed
    }

    /// Omits outer integer casts when the destination keeps only `bits` bits.
    /// This must only be used at an integer assignment, return or fixed parameter.
    pub(crate) fn assigned(self, bits: u32) -> Printed {
        if self.kind == ValueKind::Integer {
            self.without_casts(bits)
        } else {
            self
        }
    }

    fn without_casts(mut self, bits: u32) -> Printed {
        while self
            .conversion
            .as_ref()
            .is_some_and(|cast| cast.bits >= bits)
        {
            self = self
                .conversion
                .take()
                .expect("outer cast was present")
                .operand;
        }
        self
    }
}

/// How many low bits of `printed` still agree once C converts it to `to`.
pub(crate) fn converted(printed: &Printed, to: Int) -> u32 {
    let (from, exact) = (printed.ty, printed.exact);
    let kept = if to.bits < from.bits {
        exact.min(to.bits)
    } else if to.signed == from.signed
        || (from.signed && exact == ALL)
        || (to.bits > from.bits && to.signed)
    {
        exact
    } else {
        exact.min(to.bits)
    };
    // An unsigned 64-bit value right in all its bits is the IR's value.
    if kept >= 64 && to == Int::U64 {
        ALL
    } else {
        kept
    }
}

/// The agreement of a result C computes modulo the width of `ty` from
/// operands that agree in `exact` bits.
pub(crate) fn wrapped(exact: u32, ty: Int) -> u32 {
    let kept = exact.min(ty.bits);
    if kept >= 64 && !ty.signed { ALL } else { kept }
}

/// The number of bits the IR's value of `expr` fits in.
pub(crate) fn value_width(expr: &Expr, ctx: &Ctx<'_>) -> u32 {
    value_width_in(expr, &ctx.value_bits)
}

/// Makes `printed` agree with the IR's value of `expr` in `bits` bits where
/// a cast can: one to an unsigned type the value fits in, or to the signed
/// type it is extended from. A value that needs a wider operation is the
/// operation's to widen.
pub(crate) fn fit(mut printed: Printed, expr: &Expr, bits: u32, ctx: &Ctx<'_>) -> Printed {
    if printed.kind != ValueKind::Integer {
        return printed;
    }
    let zero = value_width(expr, ctx);
    // A value right in all the bits of its type is the IR's value when that
    // fits in fewer bits, or in as many without a sign.
    if printed.exact >= printed.ty.bits
        && (zero < printed.ty.bits || (zero == printed.ty.bits && !printed.ty.signed))
    {
        printed.exact = ALL;
    }
    if printed.exact >= bits {
        return printed;
    }
    if let Some(width) = [8, 16, 32, 64].into_iter().find(|width| *width >= zero)
        && width <= printed.exact
    {
        return printed.cast(width, false, ALL);
    }
    if bits <= 64
        && let Some(width) = sign_bits(expr)
        && width <= printed.exact
    {
        return printed.cast(width, true, 64);
    }
    printed
}

#[cfg(test)]
mod tests;
