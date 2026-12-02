use super::*;
use velk_base::target::Isa;
use velk_ir::ir::{FunctionIr, RegRef, Stmt};

fn select(cond: Cond, lhs: Expr, rhs: Expr, then: Expr, els: Expr) -> Expr {
    Expr::Select {
        cond,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        then: Box::new(then),
        els: Box::new(els),
    }
}

#[test]
fn a_zero_arithmetic_shift_still_truncates_its_operand() {
    for bits in [8, 16, 32] {
        let input = raw_bin(BinOp::Add, Expr::reg(0, bits), Expr::reg(0, bits));
        let before = raw_bin(BinOp::Sar, input.clone(), Expr::Const(0));
        assert_eq!(
            before,
            Expr::Bin {
                op: BinOp::Sar,
                lhs: Box::new(input.clone()),
                rhs: Box::new(Expr::Const(0)),
            }
        );
        let after = Expr::bin(BinOp::Sar, input, Expr::Const(0));
        let register = |index| (index == 0).then_some(1u64 << (bits - 1));
        assert_eq!(
            velk_ir::ir::semantics::evaluate(&before, &register),
            Some(0)
        );
        assert_eq!(velk_ir::ir::semantics::evaluate(&after, &register), Some(0));
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![Stmt::Ret {
                value: before,
                at: None,
            }],
        );
        velk_analysis::passes::simplify::simplify(&mut ir);
        let Stmt::Ret { value, .. } = &ir.blocks[0].stmts[0] else {
            panic!("return remains");
        };
        assert_eq!(velk_ir::ir::semantics::evaluate(value, &register), Some(0));
    }
}

#[test]
fn merging_masks_keeps_the_width_of_an_enclosing_signed_operation() {
    let value = raw_bin(
        BinOp::And,
        raw_bin(BinOp::And, Expr::reg(0, 16), Expr::Const(0xff)),
        Expr::Const(0xffff),
    );
    let value = raw_bin(BinOp::Sar, value, Expr::Const(1));
    let register = |index| (index == 0).then_some(0x80);
    assert_eq!(
        velk_ir::ir::semantics::evaluate(&value, &register),
        Some(0x40)
    );
    let mut ir = FunctionIr::single_block(Isa::X86_64, vec![Stmt::Ret { value, at: None }]);
    velk_analysis::passes::simplify::simplify(&mut ir);
    let Stmt::Ret { value, .. } = &ir.blocks[0].stmts[0] else {
        panic!("return remains");
    };
    assert_eq!(
        velk_ir::ir::semantics::evaluate(value, &register),
        Some(0x40)
    );
}

#[test]
fn propagated_constants_keep_the_assignment_truncation() {
    use velk_eval::eval;
    let setup = eval::Setup {
        seed: 0,
        convention: eval::Convention {
            arguments: &[],
            clobbered: &[],
        },
        registers: &[],
        memory: &[],
        step_limit: 16,
    };
    for bits in [8, 16, 32] {
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                Stmt::Assign {
                    dest: RegRef {
                        index: 3,
                        width: bits,
                    },
                    value: Expr::Const(u64::MAX),
                    at: None,
                },
                Stmt::Ret {
                    value: Expr::reg(3, 64),
                    at: None,
                },
            ],
        );
        let original = eval::run(&ir, &setup);
        velk_analysis::passes::simplify::simplify(&mut ir);
        assert_eq!(eval::run(&ir, &setup), original, "assignment width {bits}");
    }
}

#[test]
fn equal_divisions_must_still_evaluate_the_denominator() {
    let divided = raw_bin(BinOp::DivU, Expr::reg(0, 64), Expr::reg(1, 64));
    let registers = |index| match index {
        0 => Some(42),
        1 => Some(0),
        _ => None,
    };
    for op in [BinOp::Sub, BinOp::Xor] {
        let before = raw_bin(op, divided.clone(), divided.clone());
        let after = Expr::bin(op, divided.clone(), divided.clone());
        assert_eq!(velk_ir::ir::semantics::evaluate(&before, &registers), None);
        assert_eq!(velk_ir::ir::semantics::evaluate(&after, &registers), None);
    }
}

#[test]
fn an_eight_byte_extension_keeps_the_high_half_of_a_merge() {
    let value = Expr::SignExtend {
        width: 8,
        value: Box::new(raw_bin(
            BinOp::Or,
            raw_bin(BinOp::And, Expr::reg(0, 64), Expr::Const(!0xffff_ffff)),
            Expr::reg(1, 32),
        )),
    };
    let registers = |index| match index {
        0 => Some(1u64 << 32),
        1 => Some(1),
        _ => None,
    };
    let expected = velk_ir::ir::semantics::evaluate(&value, &registers);
    let mut ir = FunctionIr::single_block(Isa::X86_64, vec![Stmt::Ret { value, at: None }]);
    velk_analysis::passes::simplify::simplify(&mut ir);
    let Stmt::Ret { value, .. } = &ir.blocks[0].stmts[0] else {
        panic!("return remains");
    };
    assert_eq!(
        velk_ir::ir::semantics::evaluate(value, &registers),
        expected
    );
}

pub(super) fn check_rewrite(proofs: &mut Proofs, name: &str, before: &Expr, after: &Expr) {
    if before == after {
        return;
    }
    proofs.expression(name, before, after, 64);
    if velk_ir::ir::semantics::width(before) == velk_ir::ir::semantics::width(after) {
        return;
    }
    for cond in CONDITIONS {
        let original = select(
            cond,
            before.clone(),
            Expr::reg(2, 8),
            Expr::Const(1),
            Expr::Const(0),
        );
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![Stmt::Ret {
                value: original.clone(),
                at: None,
            }],
        );
        velk_analysis::passes::simplify::simplify(&mut ir);
        let Stmt::Ret { value: actual, .. } = &ir.blocks[0].stmts[0] else {
            panic!("return remains");
        };
        proofs.expression(format!("{name}/context/{cond:?}"), &original, actual, 64);
    }
    for amount in [0, 1] {
        let original = raw_bin(BinOp::Sar, before.clone(), Expr::Const(amount));
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![Stmt::Ret {
                value: original.clone(),
                at: None,
            }],
        );
        velk_analysis::passes::simplify::simplify(&mut ir);
        let Stmt::Ret { value: actual, .. } = &ir.blocks[0].stmts[0] else {
            panic!("return remains");
        };
        proofs.expression(format!("{name}/sar/{amount}"), &original, actual, 64);
    }
}

#[test]
fn constructors_and_simplification_are_equivalent() {
    if !Proofs::available() {
        return;
    }
    let mut proofs = Proofs::default();
    for bits in [8, 16, 32, 64] {
        let x = Expr::reg(0, bits);
        let y = Expr::reg(1, bits);
        let c = Expr::Const;
        let mask = velk_ir::ir::semantics::mask(u32::from(bits));
        let mut cases = Vec::new();
        let mut arbitrary = Expr::reg(0, bits);
        for part in 1..64 / bits {
            arbitrary = raw_bin(
                BinOp::Or,
                arbitrary,
                raw_bin(
                    BinOp::Shl,
                    Expr::reg(u16::from(part), bits),
                    Expr::Const(u64::from(part) * u64::from(bits)),
                ),
            );
        }
        proofs.expression(
            format!("zero arithmetic shift/arbitrary value/{bits}"),
            &raw_bin(BinOp::Sar, arbitrary.clone(), c(0)),
            &Expr::bin(BinOp::Sar, arbitrary, c(0)),
            64,
        );
        for op in [BinOp::Sub, BinOp::Xor] {
            let divided = raw_bin(BinOp::DivU, x.clone(), y.clone());
            proofs.expression(
                format!("discard division/{bits}/{op:?}"),
                &raw_bin(op, divided.clone(), divided.clone()),
                &Expr::bin(op, divided.clone(), divided),
                64,
            );
        }
        for op in [
            BinOp::Add,
            BinOp::Sub,
            BinOp::Or,
            BinOp::Xor,
            BinOp::And,
            BinOp::Mul,
            BinOp::Shl,
            BinOp::Shr,
            BinOp::Sar,
        ] {
            for (a, b) in [
                (x.clone(), c(0)),
                (c(0), x.clone()),
                (x.clone(), x.clone()),
                (x.clone(), c(1)),
            ] {
                let before = raw_bin(op, a.clone(), b.clone());
                let after = Expr::bin(op, a, b);
                check_rewrite(
                    &mut proofs,
                    &format!("constructor/{bits}/{op:?}/{before:?}"),
                    &before,
                    &after,
                );
                cases.push(before);
            }
        }
        for a in [0, 1, mask / 2, mask / 2 + 1, mask, u64::MAX] {
            for b in [0, 1, 2, 63, 64, mask, u64::MAX] {
                for op in [
                    BinOp::Add,
                    BinOp::Sub,
                    BinOp::Mul,
                    BinOp::MulHigh,
                    BinOp::MulHighS,
                    BinOp::And,
                    BinOp::Or,
                    BinOp::Xor,
                    BinOp::Shl,
                    BinOp::Shr,
                    BinOp::Sar,
                    BinOp::DivU,
                    BinOp::ModU,
                    BinOp::DivS,
                    BinOp::ModS,
                ] {
                    proofs.expression(
                        format!("constant/{bits}/{op:?}/{a}/{b}"),
                        &raw_bin(op, c(a), c(b)),
                        &Expr::bin(op, c(a), c(b)),
                        64,
                    );
                }
            }
        }
        for k in [0, 1, 7, 8, 15, 16, 31, 32, 63, 64, 65, 127, u64::MAX] {
            let shifted = raw_bin(BinOp::Shl, x.clone(), c(k));
            cases.extend([
                raw_bin(BinOp::Add, x.clone(), shifted.clone()),
                raw_bin(BinOp::Sub, shifted.clone(), x.clone()),
                raw_bin(BinOp::Mul, shifted, c(3)),
                raw_bin(BinOp::Shl, raw_bin(BinOp::Mul, x.clone(), c(3)), c(k)),
                raw_bin(
                    BinOp::Or,
                    x.clone(),
                    raw_bin(
                        BinOp::Shl,
                        raw_bin(BinOp::And, raw_bin(BinOp::Shr, x.clone(), c(k)), c(mask)),
                        c(k),
                    ),
                ),
            ]);
        }
        for offset in [0, 1, 0x80, 0xffff_ffff, 1 << 63, u64::MAX] {
            for delta in [0, 1, 0x100, u64::MAX] {
                for outer in [BinOp::Add, BinOp::Sub] {
                    for inner in [BinOp::Add, BinOp::Sub] {
                        cases.push(raw_bin(
                            outer,
                            raw_bin(inner, x.clone(), c(offset)),
                            c(delta),
                        ));
                    }
                }
            }
        }
        for kept in [0, 1, 0x7f, 0xff, 0xffff, 0xffff_ffff, u64::MAX] {
            cases.extend([
                raw_bin(BinOp::And, raw_bin(BinOp::And, x.clone(), c(kept)), c(mask)),
                raw_bin(
                    BinOp::And,
                    raw_bin(
                        BinOp::Or,
                        raw_bin(BinOp::And, x.clone(), c(!mask)),
                        y.clone(),
                    ),
                    c(kept),
                ),
            ]);
        }
        cases.push(raw_bin(
            BinOp::Sub,
            c(0),
            raw_bin(BinOp::Sub, c(0), x.clone()),
        ));
        for op in [
            BinOp::Add,
            BinOp::Sub,
            BinOp::Mul,
            BinOp::And,
            BinOp::Or,
            BinOp::Xor,
        ] {
            cases.push(raw_bin(
                BinOp::And,
                raw_bin(
                    op,
                    raw_bin(
                        BinOp::And,
                        raw_bin(BinOp::Add, x.clone(), c(1)),
                        c(0xffff_ffff),
                    ),
                    raw_bin(
                        BinOp::And,
                        raw_bin(BinOp::Sub, y.clone(), c(1)),
                        c(0xffff_ffff),
                    ),
                ),
                c(0xffff_ffff),
            ));
        }
        for bytes in [1, 2, 4, 8] {
            let low_mask = velk_ir::ir::semantics::mask(u32::from(bytes) * 8);
            cases.push(Expr::SignExtend {
                width: bytes,
                value: Box::new(raw_bin(BinOp::And, x.clone(), c(low_mask))),
            });
            cases.push(Expr::SignExtend {
                width: bytes,
                value: Box::new(raw_bin(
                    BinOp::Or,
                    raw_bin(BinOp::And, Expr::reg(0, 64), c(!0xffff_ffff)),
                    Expr::reg(1, 32),
                )),
            });
            cases.push(Expr::SignExtend {
                width: bytes,
                value: Box::new(raw_bin(BinOp::And, x.clone(), c(0))),
            });
            cases.push(Expr::SignExtend {
                width: bytes,
                value: Box::new(raw_bin(
                    BinOp::Or,
                    raw_bin(BinOp::And, x.clone(), c(!low_mask)),
                    y.clone(),
                )),
            });
            cases.push(raw_bin(
                BinOp::And,
                Expr::Load {
                    addr: Box::new(x.clone()),
                    width: bytes,
                    signed: false,
                },
                c(low_mask),
            ));
        }
        for cond in CONDITIONS {
            cases.extend([
                select(cond, x.clone(), x.clone(), y.clone(), c(11)),
                select(cond, c(mask), c(0), x.clone(), y.clone()),
            ]);
        }
        for (index, before) in cases.into_iter().enumerate() {
            let mut ir = FunctionIr::single_block(
                Isa::X86_64,
                vec![Stmt::Ret {
                    value: before.clone(),
                    at: None,
                }],
            );
            velk_analysis::passes::simplify::simplify(&mut ir);
            let Stmt::Ret { value: after, .. } = &ir.blocks[0].stmts[0] else {
                panic!("return remains");
            };
            check_rewrite(
                &mut proofs,
                &format!("simplify/{bits}/{index}/{before:?}"),
                &before,
                after,
            );
        }
    }
    proofs.check();
}

#[test]
fn lane_identities_and_bit_counts_are_equivalent() {
    if !Proofs::available() {
        return;
    }
    let mut proofs = Proofs::default();
    for bits in [8, 16, 32, 64] {
        for lane in [
            LaneOp::Equal,
            LaneOp::GreaterEqualSigned,
            LaneOp::GreaterEqualUnsigned,
            LaneOp::Sub,
            LaneOp::GreaterSigned,
            LaneOp::GreaterUnsigned,
        ] {
            let before = Expr::apply(
                Operation::Lanes(lane, bits),
                vec![Expr::reg(0, 64), Expr::reg(0, 64)],
            );
            let mut ir = FunctionIr::single_block(
                Isa::AArch64,
                vec![Stmt::Ret {
                    value: before.clone(),
                    at: None,
                }],
            );
            velk_analysis::passes::simplify::simplify(&mut ir);
            let Stmt::Ret { value: after, .. } = &ir.blocks[0].stmts[0] else {
                panic!("return remains");
            };
            proofs.expression(format!("lanes/{bits}/{lane:?}"), &before, after, 64);
        }
    }
    for lane in [LaneOp::Sub, LaneOp::Equal] {
        let divided = raw_bin(BinOp::DivU, Expr::reg(0, 64), Expr::reg(1, 64));
        let before = Expr::apply(Operation::Lanes(lane, 8), vec![divided.clone(), divided]);
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![Stmt::Ret {
                value: before.clone(),
                at: None,
            }],
        );
        velk_analysis::passes::simplify::simplify(&mut ir);
        let Stmt::Ret { value: after, .. } = &ir.blocks[0].stmts[0] else {
            panic!("return remains");
        };
        proofs.expression(
            format!("lanes preserve division faults/{lane:?}"),
            &before,
            after,
            64,
        );
    }
    for args in [
        vec![Expr::reg(0, 64)],
        vec![Expr::reg(0, 64), Expr::reg(1, 64)],
    ] {
        let two_halves = args.len() == 2;
        let mut counts: Vec<Expr> = args
            .into_iter()
            .map(|arg| {
                Expr::apply(
                    Operation::Lanes(LaneOp::PopCount, 8),
                    vec![arg, Expr::Const(0)],
                )
            })
            .collect();
        if counts.len() == 1 {
            counts.push(Expr::Const(0));
        }
        let before = Expr::apply(
            Operation::SumLanesLong {
                bits: 8,
                signed: false,
            },
            counts,
        );
        let mut ir = FunctionIr::single_block(
            Isa::AArch64,
            vec![Stmt::Ret {
                value: before.clone(),
                at: None,
            }],
        );
        velk_analysis::passes::simplify::simplify(&mut ir);
        let Stmt::Ret { value: after, .. } = &ir.blocks[0].stmts[0] else {
            panic!("return remains");
        };
        if !two_halves {
            proofs.expression("byte popcounts sum", &before, after, 64);
        } else {
            let expected = Expr::bin(
                BinOp::Add,
                Expr::apply(Operation::PopCount(64), vec![Expr::reg(0, 64)]),
                Expr::apply(Operation::PopCount(64), vec![Expr::reg(1, 64)]),
            );
            assert_eq!(after, &expected, "the two halves sum their own counts");
            let sum = raw_bin(BinOp::Add, Expr::reg(0, 8), Expr::reg(1, 8));
            proofs.expression(
                "two byte-count sums fit the widened result",
                &raw_bin(BinOp::And, sum.clone(), Expr::Const(0xffff)),
                &sum,
                64,
            );
        }
    }
    proofs.check();
}

#[test]
fn assignment_rewrites_preserve_truncation() {
    if !Proofs::available() {
        return;
    }
    let mut proofs = Proofs::default();
    let passes = [
        (
            "simplify",
            velk_analysis::passes::simplify::simplify as fn(&mut FunctionIr),
        ),
        ("copies", velk_analysis::passes::copies::copy_propagate),
        (
            "guarded copies",
            velk_analysis::passes::copies::copy_propagate_guarded,
        ),
        (
            "local copies",
            velk_analysis::passes::copies::inline_local_copies,
        ),
        (
            "read once",
            velk_analysis::passes::read_once::fold_values_read_once,
        ),
        ("CSE", velk_analysis::passes::cse::cse),
        ("SSA constants", velk_analysis::ssa::propagate_constants),
        ("SSA ranges", |ir| {
            velk_analysis::ssa::ranges::simplify(ir);
        }),
    ];
    for bits in [8, 16, 32, 64] {
        for read in [8, 16, 32, 64] {
            let mut values = vec![
                Expr::Const(0),
                Expr::Const(1),
                Expr::Const(1u64 << (bits - 1)),
                Expr::Const(u64::MAX),
                Expr::reg(0, 64),
                raw_bin(BinOp::Add, Expr::reg(0, 64), Expr::reg(1, 64)),
                Expr::SignExtend {
                    value: Box::new(Expr::reg(0, 64)),
                    width: bits / 8,
                },
            ];
            for op in [BinOp::Sar, BinOp::And, BinOp::Sub] {
                values.push(raw_bin(op, Expr::reg(0, bits), Expr::Const(1)));
            }
            for (index, assigned) in values.into_iter().enumerate() {
                let mut uses = vec![Expr::reg(3, read)];
                for op in [BinOp::Add, BinOp::Sar, BinOp::DivS, BinOp::ModS] {
                    uses.push(raw_bin(op, Expr::reg(3, read), Expr::Const(3)));
                }
                for cond in CONDITIONS {
                    uses.push(select(
                        cond,
                        Expr::reg(3, read),
                        Expr::Const(0xff),
                        Expr::Const(1),
                        Expr::Const(0),
                    ));
                }
                for (use_index, value) in uses.into_iter().enumerate() {
                    let before = FunctionIr::single_block(
                        Isa::X86_64,
                        vec![
                            Stmt::Assign {
                                dest: RegRef {
                                    index: 3,
                                    width: bits,
                                },
                                value: assigned.clone(),
                                at: None,
                            },
                            Stmt::Ret { value, at: None },
                        ],
                    );
                    for (name, pass) in passes {
                        let mut after = before.clone();
                        pass(&mut after);
                        proofs.program(
                            format!("{name}/{bits}/{read}/{index}/{use_index}"),
                            &before.blocks[0].stmts,
                            &after.blocks[0].stmts,
                        );
                    }
                }
            }
        }
    }
    proofs.check();
}

#[test]
fn nested_frame_offsets_and_alias_differences_are_equivalent() {
    if !Proofs::available() {
        return;
    }
    let mut proofs = Proofs::default();
    for isa in [Isa::I386, Isa::Arm32] {
        let sp = velk_arch::arch::stack_pointer(isa);
        for first in [-512i64, -13, 0, 4, 256] {
            for second in [-32i64, 0, 12, 1024] {
                let nested = raw_bin(
                    BinOp::Sub,
                    raw_bin(BinOp::Add, Expr::reg(sp, 64), Expr::Const(first as u64)),
                    Expr::Const(second as u64),
                );
                let offset =
                    velk_analysis::passes::frame_slots::frame_slot(&nested, 0, sp).unwrap();
                let canonical = raw_bin(BinOp::Add, Expr::reg(sp, 64), Expr::Const(offset as u64));
                proofs.expression(
                    format!("frame offset/{isa:?}/{first}/{second}"),
                    &nested,
                    &canonical,
                    64,
                );
                let before = FunctionIr::single_block(
                    isa,
                    vec![
                        Stmt::Assign {
                            dest: RegRef {
                                index: 0,
                                width: 64,
                            },
                            value: nested,
                            at: None,
                        },
                        Stmt::Assign {
                            dest: RegRef {
                                index: 1,
                                width: 64,
                            },
                            value: raw_bin(BinOp::Add, Expr::reg(sp, 64), Expr::Const(7)),
                            at: None,
                        },
                        Stmt::Ret {
                            value: raw_bin(BinOp::Sub, Expr::reg(0, 64), Expr::reg(1, 64)),
                            at: None,
                        },
                    ],
                );
                let mut after = before.clone();
                velk_analysis::passes::frame_slots::settle(&mut after);
                proofs.program(
                    format!("frame aliases/{isa:?}/{first}/{second}"),
                    &before.blocks[0].stmts,
                    &after.blocks[0].stmts,
                );
            }
        }
    }
    proofs.check();
}

#[test]
fn word_pair_join_is_equivalent() {
    if !Proofs::available() {
        return;
    }
    let mut proofs = Proofs::default();
    let joined = velk_analysis::lift::pairs32::join(Expr::reg(0, 32), Expr::reg(1, 32));
    let expected = format!(
        "(concat ((_ extract 31 0) {}) ((_ extract 31 0) {}))",
        super::term(&Expr::reg(1, 32)),
        super::term(&Expr::reg(0, 32))
    );
    proofs.predicate("join words", &expected, &super::term(&joined));
    proofs.check();
}

#[test]
fn an_operation_names_a_long_argument_and_means_what_it_does_inline() {
    let apply = |op, arg: Expr| Expr::Apply {
        op,
        args: vec![arg],
    };
    let count = |arg| apply(Operation::CountLeadingZeros(64), arg);
    // Each count repeats its argument for every bit: four inline would be
    // some 64^4 copies of the innermost.
    let sum = raw_bin(BinOp::Add, Expr::reg(0, 64), Expr::reg(1, 64));
    let nested = count(count(count(count(raw_bin(BinOp::Mul, sum.clone(), sum)))));
    assert!(term(&nested).len() < 100_000);

    if !Proofs::available() {
        return;
    }
    let mut proofs = Proofs::default();
    let long = Value {
        term: "(bvadd (bvmul r0 #x9e3779b97f4a7c15) (bvxor r1 (bvlshr r2 #x0000000000000007)))"
            .to_owned(),
        defined: "true".to_owned(),
    };
    for op in [
        Operation::CountLeadingZeros(64),
        Operation::CountLeadingZeros(32),
        Operation::CountTrailingZeros(64),
        Operation::ReverseBits(32),
        Operation::PopCount(64),
    ] {
        let named = applied(op, std::slice::from_ref(&long));
        let inline = operation(op, std::slice::from_ref(&long));
        assert!(named.starts_with("(let ((operand0 "), "{named}");
        proofs.predicate(format!("{op:?} of a named argument"), &named, &inline);
        // A name inside the argument of another is the inner one's own.
        let outer = applied(
            op,
            &[Value {
                term: named.clone(),
                defined: "true".to_owned(),
            }],
        );
        let outer_inline = operation(
            op,
            &[Value {
                term: inline,
                defined: "true".to_owned(),
            }],
        );
        proofs.predicate(format!("{op:?} of itself"), &outer, &outer_inline);
    }
    // A short argument stays in place.
    let short = Value {
        term: "r0".to_owned(),
        defined: "true".to_owned(),
    };
    assert_eq!(
        applied(Operation::ReverseBits(8), std::slice::from_ref(&short)),
        operation(Operation::ReverseBits(8), std::slice::from_ref(&short))
    );
    proofs.check();
}
