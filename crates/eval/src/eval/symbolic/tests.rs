use super::*;
use crate::emulation::{Executable, Loaded};

#[test]
fn known_widths_preserve_unsigned_bounds() {
    if !smt::Proofs::available() {
        return;
    }
    let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .join("tests/fixtures/alt.o");
    let binary = Loaded::open(&path);
    let address = *binary
        .image()
        .functions
        .keys()
        .next()
        .expect("fixture function");
    let state = State::new(
        &binary,
        &velk_base::addr::format(address),
        &Options::default(),
    )
    .expect("bounds state");
    let value = state.symbolic().expect("symbolic integer");
    let mut proofs = smt::Proofs::default();
    for bits in [0, 1, 8, 16, 32, 64] {
        let narrowed = state.low(&value, bits).expect("narrow value");
        let maximum = semantics::mask(bits);
        assert_eq!(
            state.bounds(&narrowed).expect("unsigned bounds"),
            Some((0, maximum))
        );
        let mut fork = state.clone();
        fork.constrain(Cond::Eq, &narrowed, &Term::constant(maximum), 64)
            .expect("maximum constraint");
        assert_eq!(
            fork.evaluate(&narrowed, 2).expect("maximum value"),
            [maximum]
        );
        proofs.predicate(
            format!("zero upper bits bound {bits}"),
            &format!(
                "(bvule {} {})",
                smt::low("r0", bits),
                smt::constant(maximum)
            ),
            "true",
        );
    }
    let predicate = state
        .predicate(&format!("(= {} {})", value.text, smt::constant(42)))
        .expect("predicate");
    assert_eq!(
        state.evaluate(&predicate, 3).expect("boolean values"),
        [0, 1]
    );
    proofs.predicate(
        "predicate bound",
        &format!(
            "(bvule (ite (= r0 {}) {} {}) {})",
            smt::constant(42),
            smt::constant(1),
            smt::constant(0),
            smt::constant(1)
        ),
        "true",
    );
    proofs.counterexample(
        "byte bound cannot omit bit 7",
        &format!("(bvule {} {})", smt::low("r0", 8), smt::constant(127)),
        "true",
    );
    proofs.check();
}

#[test]
fn an_invalid_switch_target_does_not_discard_other_cases() {
    if !smt::Proofs::available() {
        return;
    }
    let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .join("tests/fixtures/alt.o");
    let binary = Loaded::open(&path);
    let address = *binary
        .image()
        .functions
        .keys()
        .next()
        .expect("fixture function");
    let options = Options {
        arguments: vec![0],
        ..Options::default()
    };
    let mut state =
        State::new(&binary, &velk_base::addr::format(address), &options).expect("switch state");
    let register = state.convention.arguments()[0];
    state.cursor = Cursor {
        blocks: Rc::from(vec![
            Block {
                start: 0,
                stmts: vec![Stmt::Switch {
                    index: Expr::reg(register, 64),
                    cases: vec![(0, u64::MAX), (1, 1)],
                    default: Some(2),
                    at: None,
                }],
            },
            Block {
                start: 1,
                stmts: vec![Stmt::Ret {
                    value: Expr::Const(1),
                    at: None,
                }],
            },
            Block {
                start: 2,
                stmts: vec![Stmt::Ret {
                    value: Expr::Const(0),
                    at: None,
                }],
            },
        ]),
        block: 0,
        statement: 0,
    };
    let Step::Branch(states) = state.step(&binary, &[]).expect("switch successors") else {
        panic!("symbolic switch must fork");
    };
    assert_eq!(states.len(), 3);
    let mut returned = Vec::new();
    let mut invalid = 0;
    for mut state in states {
        match state.step(&binary, &[]).expect("case step") {
            Step::Stopped(reason) if reason == "return" => {
                let term = state
                    .read_register(velk_arch::arch::RETURN)
                    .expect("case return");
                returned.extend(state.evaluate(&term, 1).expect("case value"));
            }
            Step::Stopped(reason) if reason.contains("unmapped executable address") => invalid += 1,
            _ => panic!("unexpected switch case outcome"),
        }
    }
    returned.sort_unstable();
    assert_eq!(returned, [0, 1]);
    assert_eq!(invalid, 1);
}

#[test]
fn smt_defined_bits_survive_partial_writes() {
    use velk_ir::ir::BinOp;
    use velk_smt::smt::Proofs;
    if !Proofs::available() {
        return;
    }
    let mut proofs = Proofs::default();
    for op in [BinOp::And, BinOp::Or, BinOp::Xor, BinOp::Shl, BinOp::Shr] {
        for mask in [0, 0xff, 0xffff, 0xffff_0000, u64::MAX] {
            for constant in [
                None,
                Some(0),
                Some(1),
                Some(8),
                Some(0xff),
                Some(!0xff),
                Some(64),
            ] {
                let mut a = Term::constant(0);
                a.concrete = None;
                a.defined = mask;
                let mut b = Term::constant(constant.unwrap_or(0));
                if constant.is_none() {
                    b.concrete = None;
                    b.defined = mask;
                }
                let defined = smt::constant(defined_binary(op, &a, &b));
                let operation = match op {
                    BinOp::And => "bvand",
                    BinOp::Or => "bvor",
                    BinOp::Xor => "bvxor",
                    BinOp::Shl => "bvshl",
                    BinOp::Shr => "bvlshr",
                    _ => unreachable!(),
                };
                let left = constant.map_or_else(|| "r1".into(), smt::constant);
                let right = constant.map_or_else(|| "r3".into(), smt::constant);
                let left = if matches!(op, BinOp::Shl | BinOp::Shr) {
                    format!("(bvand {left} {})", smt::constant(63))
                } else {
                    left
                };
                let right = if matches!(op, BinOp::Shl | BinOp::Shr) {
                    format!("(bvand {right} {})", smt::constant(63))
                } else {
                    right
                };
                let assumption = format!(
                    "(and (= (bvand r0 {0}) (bvand r2 {0})) (= (bvand r1 {0}) (bvand r3 {0})))",
                    smt::constant(mask)
                );
                proofs.predicate(format!("{op:?} {mask:x} {constant:?}"), &format!("(=> {assumption} (= (bvand ({operation} r0 {left}) {defined}) (bvand ({operation} r2 {right}) {defined})))"), "true");
            }
        }
    }
    proofs.counterexample(
        "undefined high byte",
        "(bvand r0 #xffffffffffffffff)",
        "(bvand r0 #x00000000000000ff)",
    );
    proofs.check();
}
