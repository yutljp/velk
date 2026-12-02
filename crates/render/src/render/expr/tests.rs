use std::collections::HashMap;

use velk_base::target::Isa;
use velk_ir::ir::{BinOp, Cond, Expr, FunctionIr, Operation, Stmt};
use velk_types::types::{CType, Param, Precision};

fn function(stmts: Vec<Stmt>, params: &[CType]) -> FunctionIr {
    let mut ir = FunctionIr::single_block(Isa::X86_64, stmts);
    ir.params = params
        .iter()
        .zip([7, 6, 2])
        .enumerate()
        .map(|(position, (ty, index))| Param {
            index,
            name: format!("a{position}"),
            ty: ty.clone(),
        })
        .collect();
    ir.ret_type = CType::U64;
    ir
}

fn rendered(stmts: Vec<Stmt>, params: &[CType]) -> String {
    crate::render::render(
        &function(stmts, params),
        &[],
        &crate::render::Symbols::default(),
        &[],
    )
}

fn global_returned(value: Expr, ty: CType, params: &[CType]) -> String {
    let mut ir = function(vec![Stmt::Ret { value, at: None }], params);
    ir.ret_type = ty;
    let symbols = crate::render::Symbols {
        data: HashMap::from([(0x1000, "counter".to_owned())]),
        ..Default::default()
    };
    crate::render::render(&ir, &[], &symbols, &[(0x1000, 0x100)])
}

fn returned(value: Expr, params: &[CType]) -> String {
    rendered(vec![Stmt::Ret { value, at: None }], params)
}

fn pointer() -> CType {
    CType::pointer_to(CType::U32)
}

fn choice(then: Expr, els: Expr) -> Expr {
    Expr::Select {
        cond: Cond::Ne,
        lhs: Box::new(Expr::reg(6, 64)),
        rhs: Box::new(Expr::Const(0)),
        then: Box::new(then),
        els: Box::new(els),
    }
}

#[test]
fn boolean_choices_render_as_truth_values_with_or_without_a_mask() {
    for (then, els, expected) in [(1, 0, "a0 == 0"), (0, 1, "a0 != 0")] {
        let choice = Expr::Select {
            cond: Cond::Eq,
            lhs: Box::new(Expr::reg(7, 32)),
            rhs: Box::new(Expr::Const(0)),
            then: Box::new(Expr::Const(then)),
            els: Box::new(Expr::Const(els)),
        };
        for value in [
            choice.clone(),
            Expr::bin(BinOp::And, choice.clone(), Expr::Const(0xffff_ffff)),
        ] {
            let text = returned(value, &[CType::I32]);
            assert!(text.contains(&format!("return {expected};")), "{text}");
            assert!(!text.contains(" ? "), "{text}");
        }
        let text = returned(Expr::bin(BinOp::Mul, choice, Expr::Const(2)), &[CType::I32]);
        assert!(
            text.contains(&format!("return ({expected}) * 2;")),
            "{text}"
        );
    }
}

#[test]
fn operands_only_group_when_precedence_or_readability_needs_it() {
    let product = Expr::bin(BinOp::Mul, Expr::reg(7, 64), Expr::reg(6, 64));
    let sum = Expr::bin(BinOp::Add, product, Expr::reg(2, 64));
    let text = returned(sum, &[CType::U64, CType::U64, CType::U64]);
    assert!(text.contains("return a0 * a1 + a2;"), "{text}");
    let sum = Expr::bin(BinOp::Add, Expr::reg(7, 64), Expr::Const(1));
    let text = returned(Expr::bin(BinOp::Shr, sum, Expr::Const(3)), &[CType::U64]);
    assert!(text.contains("return (a0 + 0x1) >> 3;"), "{text}");
    let text = returned(
        Expr::SignExtend {
            value: Box::new(Expr::reg(7, 64)),
            width: 1,
        },
        &[CType::U64],
    );
    assert!(text.contains("return (int8_t)a0;"), "{text}");
}

#[test]
fn bitwise_operands_keep_comparisons_grouped() {
    for (op, symbol) in [(BinOp::And, "&"), (BinOp::Or, "|"), (BinOp::Xor, "^")] {
        let value = Expr::bin(op, choice(Expr::Const(1), Expr::Const(0)), Expr::reg(7, 64));
        let text = returned(value, &[CType::U64, CType::U64]);
        assert!(
            text.contains(&format!("return (a1 != 0) {symbol} a0;")),
            "{text}"
        );
    }
}

#[test]
fn float_bits_use_the_union_members_implicit_conversion() {
    use crate::render::int::{ALL, Int, Printed};
    for (text, strength, expected) in [
        ("x", 13, ".bits = x"),
        ("f()", 13, ".bits = f()"),
        ("a + b", 10, ".bits = a + b"),
    ] {
        let value = Printed::new(text.to_owned(), Int::U64, ALL, strength);
        let text = super::operation::bits_to_float(value, Precision::Double);
        assert!(text.contains(expected), "{text}");
    }
}

#[test]
fn shift_update_uses_a_decimal_count() {
    let slot = Expr::bin(BinOp::Add, Expr::reg(4, 64), Expr::Const((-8i64) as u64));
    let load = Expr::Load {
        addr: Box::new(slot.clone()),
        width: 8,
        signed: false,
    };
    let text = rendered(
        vec![
            Stmt::Store {
                addr: slot.clone(),
                value: Expr::reg(7, 64),
                width: 8,
                at: None,
            },
            Stmt::Store {
                addr: slot,
                value: Expr::bin(BinOp::Sar, load.clone(), Expr::Const(3)),
                width: 8,
                at: None,
            },
            Stmt::Ret {
                value: load,
                at: None,
            },
        ],
        &[CType::U64],
    );
    assert!(text.contains("return result >> 3;"), "{text}");
}

#[test]
fn boolean_zero_tests_simplify_on_either_side() {
    let boolean = choice(Expr::Const(1), Expr::Const(0));
    for (cond, expected) in [(Cond::Ne, "a1 != 0"), (Cond::Eq, "a1 == 0")] {
        for (lhs, rhs) in [
            (boolean.clone(), Expr::Const(0)),
            (Expr::Const(0), boolean.clone()),
        ] {
            let value = Expr::Select {
                cond,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                then: Box::new(Expr::Const(1)),
                els: Box::new(Expr::Const(0)),
            };
            let text = returned(value, &[CType::U64, CType::U64]);
            assert!(text.contains(&format!("return {expected};")), "{text}");
        }
    }
}

#[test]
fn a_zero_left_relational_test_keeps_its_direction() {
    let value = Expr::Select {
        cond: Cond::Lt,
        lhs: Box::new(Expr::Const(0)),
        rhs: Box::new(Expr::reg(7, 64)),
        then: Box::new(Expr::Const(1)),
        els: Box::new(Expr::Const(0)),
    };
    let text = returned(value, &[CType::I64]);
    assert!(text.contains("return 0 < a0;"), "{text}");
}

#[test]
fn an_address_choice_still_recovers_the_named_address() {
    let text = global_returned(
        choice(Expr::Const(0x1000), Expr::Const(0)),
        CType::U64,
        &[CType::U64, CType::U64],
    );
    assert!(text.contains("extern uint8_t counter;"), "{text}");
    assert!(
        text.contains("return (a1 != 0 ? (uintptr_t)(&counter) : 0);"),
        "{text}"
    );
}

#[test]
fn signed_global_reads_cast_the_unsigned_storage_at_the_access_width() {
    for (width, ty) in [
        (1, "int8_t"),
        (2, "int16_t"),
        (4, "int32_t"),
        (8, "int64_t"),
    ] {
        for addr in [
            Expr::Const(0x1000),
            Expr::bin(
                BinOp::Add,
                Expr::Const(0x1000),
                Expr::bin(BinOp::Mul, Expr::reg(7, 64), Expr::Const(u64::from(width))),
            ),
        ] {
            let value = Expr::Load {
                addr: Box::new(addr),
                width,
                signed: true,
            };
            let text = global_returned(value, CType::U64, &[CType::U64]);
            assert_eq!(text.contains(&format!("({ty})")), width < 8, "{text}");
            assert!(
                text.contains(&format!("extern uint{}_t counter", width * 8)),
                "{text}"
            );
            assert!(!text.contains(&format!("({ty})(uint64_t)")), "{text}");
        }
    }
}

#[test]
fn covering_masks_keep_matching_float_results_in_float_consumers() {
    for (precision, ty, mask) in [
        (Precision::Single, "float", 0xffff_ffff),
        (Precision::Single, "float", 0xffff_ffff_ffff_ffff),
        (Precision::Double, "double", 0xffff_ffff_ffff_ffff),
    ] {
        let value = Expr::bin(
            BinOp::And,
            Expr::apply(
                Operation::FloatAdd(precision),
                vec![Expr::reg(7, 64), Expr::reg(6, 64)],
            ),
            Expr::Const(mask),
        );
        let text = global_returned(
            value,
            CType::Named(ty.to_owned()),
            &[CType::Named(ty.to_owned()), CType::Named(ty.to_owned())],
        );
        assert!(text.contains("return a0 + a1;"), "{text}");
    }
}

#[test]
fn nested_masked_float_results_keep_precedence_and_fused_operations() {
    let float = CType::Named("float".to_owned());
    let params = [float.clone(), float.clone(), float.clone()];
    let masked = |value| Expr::bin(BinOp::And, value, Expr::Const(0xffff_ffff));
    let source = Expr::apply(
        Operation::FloatSub(Precision::Single),
        vec![Expr::reg(6, 64), Expr::reg(7, 64)],
    );
    let product = Expr::apply(
        Operation::FloatMul(Precision::Single),
        vec![source, Expr::reg(2, 64)],
    );
    let lerp = Expr::apply(
        Operation::FloatAdd(Precision::Single),
        vec![Expr::reg(7, 64), masked(product)],
    );
    let text = global_returned(lerp, float.clone(), &params);
    assert!(text.contains("return a0 + (a1 - a0) * a2;"), "{text}");

    let sum = Expr::apply(
        Operation::FloatAdd(Precision::Single),
        vec![Expr::reg(6, 64), Expr::reg(2, 64)],
    );
    let difference = Expr::apply(
        Operation::FloatSub(Precision::Single),
        vec![Expr::reg(7, 64), masked(sum)],
    );
    let text = global_returned(difference, float.clone(), &params);
    assert!(text.contains("return a0 - (a1 + a2);"), "{text}");

    let fused = Expr::apply(
        Operation::FloatMulAdd(Precision::Single),
        vec![Expr::reg(7, 64), Expr::reg(6, 64), Expr::reg(2, 64)],
    );
    let negated = Expr::apply(
        Operation::FloatNegate(Precision::Single),
        vec![masked(fused)],
    );
    let text = global_returned(negated, float, &params);
    assert!(text.contains("return -(fmaf(a0, a1, a2));"), "{text}");
}

#[test]
fn a_float_mask_view_rejects_changed_bits_and_precision() {
    let float = |precision| {
        Expr::apply(
            Operation::FloatAdd(precision),
            vec![Expr::reg(7, 64), Expr::reg(6, 64)],
        )
    };
    for (source, consumer, mask) in [
        (Precision::Single, Precision::Single, 0x7fff_ffff),
        (Precision::Single, Precision::Single, 0xffff_fffe),
        (Precision::Double, Precision::Single, 0xffff_ffff),
        (Precision::Double, Precision::Single, u64::MAX),
        (Precision::Single, Precision::Double, u64::MAX),
        (Precision::Double, Precision::Double, 0xffff_ffff),
    ] {
        let value = Expr::bin(BinOp::And, float(source), Expr::Const(mask));
        assert!(super::unmasked_float(&value, consumer).is_none());
    }
    let variable_mask = Expr::bin(BinOp::And, float(Precision::Single), Expr::reg(2, 64));
    assert!(super::unmasked_float(&variable_mask, Precision::Single).is_none());
    let integer = Expr::bin(
        BinOp::And,
        Expr::apply(
            Operation::FloatToInt {
                signed: false,
                bits: 32,
                from: Precision::Single,
                rounding: velk_ir::ir::Rounding::TowardZero,
                saturating: false,
            },
            vec![Expr::reg(7, 64)],
        ),
        Expr::Const(0xffff_ffff),
    );
    assert!(super::unmasked_float(&integer, Precision::Single).is_none());
}

#[test]
fn float_global_reads_use_float_views_for_scalar_and_indexed_addresses() {
    for (precision, ty, one) in [
        (Precision::Single, "float", u64::from(1.0f32.to_bits())),
        (Precision::Double, "double", 1.0f64.to_bits()),
    ] {
        let width = precision.bits() / 8;
        let scaled =
            |index, factor| Expr::bin(BinOp::Mul, Expr::reg(index, 64), Expr::Const(factor));
        for addr in [
            Expr::Const(0x1000),
            Expr::bin(BinOp::Add, Expr::Const(0x1000), scaled(7, u64::from(width))),
            Expr::bin(
                BinOp::Add,
                Expr::bin(BinOp::Add, Expr::Const(0x1000), scaled(7, u64::from(width))),
                scaled(6, u64::from(width) * 2),
            ),
        ] {
            let value = Expr::Apply {
                op: Operation::FloatAdd(precision),
                args: vec![
                    Expr::Load {
                        addr: Box::new(addr),
                        width,
                        signed: false,
                    },
                    Expr::Const(one),
                ],
            };
            let text = global_returned(
                value,
                CType::Named(ty.to_owned()),
                &[CType::U64, CType::U64],
            );
            assert!(text.contains(&format!("extern {ty} counter")), "{text}");
            assert!(
                !text.contains(&format!("extern uint{}_t counter", width * 8)),
                "{text}"
            );
            assert!(
                text.contains("counter[") || text.contains("counter +"),
                "{text}"
            );
        }
    }
}

#[test]
fn named_data_address_values_keep_the_address_and_arithmetic_immediates_stay_numeric() {
    let address = global_returned(Expr::Const(0x1000), CType::U64, &[]);
    assert!(address.contains("extern uint8_t counter;"), "{address}");
    assert!(
        address.contains("return (uintptr_t)(&counter);"),
        "{address}"
    );
    assert!(!address.contains("void counter(void);"), "{address}");

    let arithmetic = global_returned(
        Expr::bin(BinOp::Add, Expr::reg(7, 64), Expr::Const(0x1000)),
        CType::U64,
        &[CType::U64],
    );
    assert!(arithmetic.contains("return a0 + 0x1000;"), "{arithmetic}");
    assert!(!arithmetic.contains("counter"), "{arithmetic}");
}

#[test]
fn global_indices_take_pointer_values_as_integer_addresses() {
    let scaled = |index, factor| Expr::bin(BinOp::Mul, Expr::reg(index, 64), Expr::Const(factor));
    for (addr, width, expected) in [
        (
            Expr::bin(BinOp::Add, Expr::Const(0x1000), Expr::reg(7, 64)),
            1,
            "counter[(uintptr_t)a0]",
        ),
        (
            Expr::bin(BinOp::Add, Expr::Const(0x1000), scaled(7, 4)),
            4,
            "counter[(uintptr_t)a0]",
        ),
        (
            Expr::bin(
                BinOp::Add,
                Expr::bin(BinOp::Add, Expr::Const(0x1000), scaled(7, 4)),
                scaled(6, 8),
            ),
            4,
            "counter[(uintptr_t)a0 + (uintptr_t)a1 * 2]",
        ),
    ] {
        let value = Expr::Load {
            addr: Box::new(addr),
            width,
            signed: false,
        };
        let text = global_returned(value, CType::U64, &[pointer(), pointer()]);
        assert!(text.contains(expected), "{expected:?} in {text}");
    }
}

#[test]
fn flat_global_indices_keep_wide_products_and_sums_of_narrow_parameters() {
    let scaled = |index, factor| Expr::bin(BinOp::Mul, Expr::reg(index, 32), Expr::Const(factor));
    for addr in [
        Expr::bin(
            BinOp::Add,
            Expr::bin(BinOp::Add, Expr::Const(0x1000), scaled(7, 8)),
            scaled(6, 4),
        ),
        Expr::bin(
            BinOp::Add,
            Expr::bin(
                BinOp::Add,
                Expr::bin(BinOp::Add, Expr::Const(0x1000), scaled(7, 4)),
                scaled(6, 4),
            ),
            scaled(2, 4),
        ),
    ] {
        let value = Expr::Load {
            addr: Box::new(addr),
            width: 4,
            signed: false,
        };
        let text = global_returned(value, CType::U64, &[CType::U32, CType::U32, CType::U32]);
        assert!(text.contains("counter["), "{text}");
        assert!(text.contains("(uint64_t)a0"), "{text}");
    }
}

#[test]
fn address_sums_and_differences_compute_on_unsigned_machine_addresses() {
    for (op, lhs, rhs, expected) in [
        (
            BinOp::Add,
            Expr::reg(7, 64),
            Expr::reg(6, 64),
            "return (uintptr_t)a0 + (uintptr_t)a1;",
        ),
        (
            BinOp::Sub,
            Expr::reg(7, 64),
            Expr::reg(6, 64),
            "return (uintptr_t)a0 - (uintptr_t)a1;",
        ),
        (
            BinOp::Sub,
            Expr::Const(0x1000),
            Expr::reg(7, 64),
            "return 0x1000 - (uintptr_t)a0;",
        ),
    ] {
        let text = returned(Expr::bin(op, lhs, rhs), &[pointer(), pointer()]);
        assert!(text.contains(expected), "{expected:?} in {text}");
    }
}

#[test]
fn offsets_preserve_pointer_arithmetic_in_bytes() {
    for (op, lhs, rhs, expected) in [
        (
            BinOp::Add,
            Expr::reg(7, 64),
            Expr::Const(4),
            "return (uintptr_t)(a0 + 0x1);",
        ),
        (
            BinOp::Sub,
            Expr::reg(7, 64),
            Expr::Const(4),
            "return (uintptr_t)(a0 - 0x1);",
        ),
        (
            BinOp::Add,
            Expr::Const(4),
            Expr::reg(7, 64),
            "return (uintptr_t)(a0 + 0x1);",
        ),
        (
            BinOp::Add,
            Expr::reg(7, 64),
            Expr::Const(1),
            "return (uintptr_t)((uint8_t *)a0 + 0x1);",
        ),
        (
            BinOp::Add,
            Expr::reg(7, 64),
            Expr::Const(u64::MAX),
            "return (uintptr_t)((uint8_t *)a0 - 0x1);",
        ),
    ] {
        let text = returned(Expr::bin(op, lhs, rhs), &[pointer()]);
        assert!(text.contains(expected), "{expected:?} in {text}");
    }
}

#[test]
fn a_pointer_selected_with_a_nonzero_integer_has_integer_arms() {
    for (value, expected) in [
        (
            choice(Expr::reg(7, 64), Expr::Const(1)),
            "return (a1 != 0 ? (uintptr_t)a0 : 1);",
        ),
        (
            choice(Expr::Const(1), Expr::reg(7, 64)),
            "return (a1 != 0 ? 1 : (uintptr_t)a0);",
        ),
        (
            choice(Expr::reg(7, 64), Expr::Const(0)),
            "return (uintptr_t)(a1 != 0 ? a0 : 0);",
        ),
    ] {
        let text = returned(value, &[pointer(), CType::U64]);
        assert!(text.contains(expected), "{expected:?} in {text}");
    }
}

#[test]
fn integer_operations_read_pointers_as_addresses() {
    for (value, expected) in [
        (
            Expr::bin(BinOp::Sub, Expr::Const(0), Expr::reg(7, 64)),
            "return -(uintptr_t)a0;",
        ),
        (
            Expr::bin(BinOp::And, Expr::reg(7, 64), Expr::Const(7)),
            "return (uintptr_t)a0 & 0x7;",
        ),
        (
            Expr::bin(BinOp::Shl, Expr::Const(1), Expr::reg(7, 64)),
            "<< ((uintptr_t)a0 & 0x3f);",
        ),
        (
            Expr::Apply {
                op: Operation::PopCount(64),
                args: vec![Expr::reg(7, 64)],
            },
            "__builtin_popcountll((uintptr_t)a0)",
        ),
        (
            Expr::Apply {
                op: Operation::IntToFloat {
                    signed: false,
                    bits: 64,
                    to: Precision::Double,
                },
                args: vec![Expr::reg(7, 64)],
            },
            "(double)(uintptr_t)a0",
        ),
    ] {
        let text = returned(value, &[pointer()]);
        assert!(text.contains(expected), "{expected:?} in {text}");
    }
}

#[test]
fn a_narrow_pointer_register_read_stays_integer_during_arithmetic() {
    let text = returned(
        Expr::bin(BinOp::Add, Expr::reg(7, 32), Expr::Const(1)),
        &[pointer()],
    );
    assert!(text.contains("(uint32_t)(uintptr_t)a0"), "{text}");
    assert!(!text.contains("(uint8_t *)a0"), "{text}");
}

#[test]
fn a_whole_pointer_local_load_is_an_address_but_a_partial_load_is_integer() {
    let slot = Expr::bin(BinOp::Add, Expr::reg(4, 64), Expr::Const((-8i64) as u64));
    let loaded = |width| Expr::Load {
        addr: Box::new(slot.clone()),
        width,
        signed: false,
    };
    let setup = || {
        vec![
            Stmt::Store {
                addr: slot.clone(),
                value: Expr::reg(7, 64),
                width: 8,
                at: None,
            },
            Stmt::Store {
                addr: slot.clone(),
                value: Expr::bin(BinOp::Add, loaded(8), Expr::Const(4)),
                width: 8,
                at: None,
            },
            Stmt::Store {
                addr: loaded(8),
                value: Expr::Const(1),
                width: 1,
                at: None,
            },
        ]
    };
    let mut stmts = setup();
    stmts.push(Stmt::Ret {
        value: Expr::bin(BinOp::And, loaded(8), Expr::Const(7)),
        at: None,
    });
    let text = rendered(stmts, &[CType::pointer_to(CType::int(1, false))]);
    assert!(text.contains("uint8_t *result;"), "{text}");
    assert!(text.contains("return (uintptr_t)result & 0x7;"), "{text}");
    let mut stmts = setup();
    stmts.push(Stmt::Ret {
        value: loaded(4),
        at: None,
    });
    let text = rendered(stmts, &[CType::pointer_to(CType::int(1, false))]);
    assert!(text.contains("return *(uint32_t *)&result;"), "{text}");
}

#[test]
fn shift_counts_wrap_at_sixty_four_and_bounded_counts_keep_their_mask() {
    for op in [BinOp::Shl, BinOp::Shr] {
        let identity = returned(
            Expr::bin(op, Expr::reg(7, 64), Expr::Const(64)),
            &[CType::U64],
        );
        assert!(identity.contains("return a0;"), "{identity}");
        let variable = returned(
            Expr::bin(op, Expr::reg(7, 64), Expr::reg(6, 64)),
            &[CType::U64, CType::U64],
        );
        assert!(variable.contains("(a1 & 0x3f)"), "{variable}");
        let bounded = returned(
            Expr::bin(
                op,
                Expr::reg(7, 64),
                Expr::bin(BinOp::And, Expr::reg(6, 64), Expr::Const(31)),
            ),
            &[CType::U64, CType::U64],
        );
        assert!(bounded.contains("(a1 & 0x1f)"), "{bounded}");
        assert!(!bounded.contains("0x3f"), "{bounded}");
    }
}

#[test]
fn wide_right_shift_counts_widen_narrow_c_operands() {
    let logical = returned(
        Expr::bin(BinOp::Shr, Expr::reg(7, 32), Expr::Const(40)),
        &[CType::U32],
    );
    assert!(logical.contains("return (uint64_t)a0 >> 40;"), "{logical}");
    let arithmetic = returned(
        Expr::bin(BinOp::Sar, Expr::reg(7, 32), Expr::Const(40)),
        &[CType::U32],
    );
    assert!(
        arithmetic.contains("(int64_t)(int32_t)a0 >> 40"),
        "{arithmetic}"
    );
    assert!(arithmetic.contains("return (uint32_t)"), "{arithmetic}");
}

#[test]
fn left_shifts_avoid_negative_and_overflowing_signed_c_operands() {
    let signed = returned(
        Expr::bin(BinOp::Shl, Expr::reg(7, 64), Expr::Const(1)),
        &[CType::I64],
    );
    assert!(signed.contains("return (uint64_t)a0 << 1;"), "{signed}");
    let mut ir = function(
        vec![Stmt::Ret {
            value: Expr::bin(BinOp::Shl, Expr::reg(7, 8), Expr::Const(24)),
            at: None,
        }],
        &[CType::int(1, false)],
    );
    ir.ret_type = CType::U32;
    let promoted = crate::render::render(&ir, &[], &crate::render::Symbols::default(), &[]);
    assert!(
        promoted.contains("return (uint64_t)a0 << 24;"),
        "{promoted}"
    );
}

#[test]
fn left_shifts_only_keep_source_truncation_that_the_reader_observes() {
    let value = Expr::bin(BinOp::Shl, Expr::reg(7, 32), Expr::Const(1));
    let mut ir = function(vec![Stmt::Ret { value, at: None }], &[CType::U64]);
    ir.ret_type = CType::U32;
    let narrow = crate::render::render(&ir, &[], &crate::render::Symbols::default(), &[]);
    assert!(narrow.contains("return a0 << 1;"), "{narrow}");
    ir.ret_type = CType::U64;
    let wide = crate::render::render(&ir, &[], &crate::render::Symbols::default(), &[]);
    assert!(wide.contains("(uint32_t)a0"), "{wide}");
    assert!(!wide.contains("return a0 <<"), "{wide}");
}

#[test]
fn masked_wrapping_right_shifts_keep_their_result_mask() {
    for count in [64, 65] {
        let value = Expr::bin(
            BinOp::And,
            Expr::bin(BinOp::Shr, Expr::reg(7, 64), Expr::Const(count)),
            Expr::Const(255),
        );
        let text = returned(value, &[CType::U64]);
        assert!(text.contains("& 0xff"), "{text}");
        assert!(!text.contains("0x40"), "{text}");
        assert!(!text.contains("0x41"), "{text}");
    }
}
