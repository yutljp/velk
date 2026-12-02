use std::collections::HashMap;

use super::*;
use velk_ir::ir::{BinOp, FunctionIr, Stmt};

#[test]
fn shift_widths_use_wrapped_counts() {
    let known = HashMap::from([(7, 8)]);
    for (amount, left, right) in [(63, 64, 0), (64, 8, 8), (65, 9, 7), (128, 8, 8)] {
        for (op, expected) in [(BinOp::Shl, left), (BinOp::Shr, right)] {
            let value = Expr::bin(op, Expr::reg(7, 64), Expr::Const(amount));
            assert_eq!(value_width_in(&value, &known), expected, "{op:?} {amount}");
        }
    }
}

#[test]
fn shift_width_bounds_cover_evaluated_results() {
    for width in [8, 16, 32, 64] {
        let known = HashMap::from([(7, width)]);
        let source_mask = velk_ir::ir::semantics::mask(width);
        for amount in [0, 1, 31, 32, 40, 63, 64, 65, 127, 128, u64::MAX] {
            for op in [BinOp::Shl, BinOp::Shr] {
                let expr = Expr::bin(op, Expr::reg(7, 64), Expr::Const(amount));
                let bound = value_width_in(&expr, &known);
                for value in [0, 1, 1u64 << (width - 1), source_mask] {
                    let result = velk_ir::ir::semantics::evaluate(&expr, &|index| {
                        (index == 7).then_some(value)
                    })
                    .expect("a register expression");
                    assert!(
                        64 - result.leading_zeros() <= bound,
                        "{width}-bit {value:x} {op:?} {amount}: {result:x} exceeds {bound} bits"
                    );
                }
            }
        }
    }
}

#[test]
fn address_conversion_only_changes_pointer_values() {
    let pointer = Printed::pointer("p + 0x1".to_owned(), 10).address_integer();
    assert_eq!(pointer.kind, ValueKind::Integer);
    assert_eq!(pointer.text, "(uintptr_t)(p + 0x1)");
    assert_eq!(pointer.ty, Int::U64);
    assert_eq!(pointer.exact, ALL);
    let opaque = Printed::opaque("sqrt(x)".to_owned(), 13).address_integer();
    assert_eq!(opaque.kind, ValueKind::Opaque);
    assert_eq!(opaque.text, "sqrt(x)");
}

#[test]
fn destination_conversion_omits_only_outer_integer_casts() {
    let value = printed(Int::U64, ALL);
    assert_eq!(value.clone().cast(32, false, 32).assigned(32).text, "x");
    assert_eq!(
        value.clone().cast(32, false, 32).assigned(64).text,
        "(uint32_t)x"
    );
    assert_eq!(
        value.clone().cast(32, true, 32).cast(16, false, 16).text,
        "(uint16_t)x"
    );
    assert_eq!(value.cast(64, true, 64).cast(64, false, ALL).text, "x");
    assert_eq!(
        Printed::pointer("p".into(), 13)
            .cast(64, false, ALL)
            .assigned(64)
            .text,
        "(uint64_t)p"
    );
}

#[test]
fn pointer_argument_masks_preserve_narrow_register_bits_smt() {
    use velk_smt::smt::Proofs;

    if !Proofs::available() {
        return;
    }
    let mut proofs = Proofs::default();
    for width in [8, 16, 32] {
        proofs.expression(
            format!("pointer argument mask/{width}"),
            &Expr::reg(7, width),
            &Expr::bin(
                velk_ir::ir::BinOp::And,
                Expr::reg(7, 64),
                Expr::Const(velk_ir::ir::semantics::mask(u32::from(width))),
            ),
            64,
        );
    }
    proofs.check();
}

#[test]
fn integer_cast_removal_smt() {
    use velk_smt::smt::{self, Proofs};

    if !Proofs::available() {
        return;
    }
    let mut proofs = Proofs::default();
    for intermediate in [8, 16, 32, 64] {
        for destination in [8, 16, 32, 64] {
            for signed in [false, true] {
                let converted = if signed {
                    smt::signed("r7", intermediate)
                } else {
                    smt::low("r7", intermediate)
                };
                let before = smt::low(&converted, destination);
                let after = smt::low("r7", destination);
                let name = format!("cast/{intermediate}/{signed}/{destination}");
                if intermediate >= destination {
                    proofs.predicate(name, &before, &after);
                } else {
                    proofs.counterexample(name, &before, &after);
                }
            }
        }
    }
    proofs.check();
}

fn printed(ty: Int, exact: u32) -> Printed {
    Printed::new("x".to_owned(), ty, exact, 13)
}

#[test]
fn literals_take_the_first_type_that_holds_them() {
    assert_eq!(Int::literal(0x7fff_ffff), Int::INT);
    assert_eq!(Int::literal(0xffff_ffff), Int::U32);
    assert_eq!(Int::literal(1 << 32).bits, 64);
    assert_eq!(Int::literal(u64::MAX), Int::U64);
}

#[test]
fn the_common_type_is_the_wider_or_the_unsigned_one() {
    let i64 = Int {
        bits: 64,
        signed: true,
    };
    assert_eq!(Int::INT.common(Int::U32), Int::U32);
    assert_eq!(i64.common(Int::U32), i64);
    assert_eq!(Int::INT.common(Int::U64), Int::U64);
}

#[test]
fn converting_a_signed_value_to_a_wider_unsigned_type_keeps_its_own_bits() {
    // A signed int that agrees in 64 bits extends with its sign, which
    // a wider unsigned type keeps for 64 bits.
    assert_eq!(converted(&printed(Int::INT, 64), Int::U64), ALL);
    assert_eq!(converted(&printed(Int::INT, 32), Int::U64), 32);
    // A value equal to the IR's is not negative.
    assert_eq!(converted(&printed(Int::INT, ALL), Int::U32), ALL);
    // An unsigned int read as signed loses what is above its sign.
    assert_eq!(converted(&printed(Int::U32, ALL), Int::INT), 32);
}

#[test]
fn a_result_wraps_at_its_type() {
    assert_eq!(wrapped(ALL, Int::U32), 32);
    assert_eq!(wrapped(64, Int::U64), ALL);
    assert_eq!(
        wrapped(
            ALL,
            Int {
                bits: 64,
                signed: true
            }
        ),
        64
    );
}

#[test]
fn a_variable_fits_in_the_bits_its_values_range_over() {
    use velk_ir::ir::{RegRef, VARIABLE_BASE};
    // v1 = load16(a0) / 0x100 is at most 0xff, which the bits of a
    // division alone would put at 16 bits.
    let ir = FunctionIr::single_block(
        velk_base::target::Isa::X86_64,
        vec![Stmt::Assign {
            dest: RegRef {
                index: VARIABLE_BASE,
                width: 64,
            },
            value: Expr::bin(
                BinOp::DivU,
                Expr::Load {
                    addr: Box::new(Expr::reg(7, 64)),
                    width: 2,
                    signed: false,
                },
                Expr::Const(0x100),
            ),
            at: None,
        }],
    );
    assert_eq!(
        velk_analysis::analysis::value_width::value_bits(&ir).get(&VARIABLE_BASE),
        Some(&8)
    );
}
