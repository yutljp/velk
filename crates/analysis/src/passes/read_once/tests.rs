use super::fold_values_read_once;
use velk_base::target::Isa;
use velk_eval::eval::{self, Outcome, Setup};
use velk_ir::ir::{BinOp, Block, Cond, Expr, FunctionIr, RegRef, Stmt, VARIABLE_BASE};
use velk_types::types::{CType, Convention, Param};

const V1: u16 = VARIABLE_BASE;
const V2: u16 = VARIABLE_BASE + 1;

fn assign(index: u16, value: Expr) -> Stmt {
    Stmt::Assign {
        dest: RegRef { index, width: 64 },
        value,
        at: None,
    }
}

fn load(addr: Expr) -> Expr {
    Expr::Load {
        addr: Box::new(addr),
        width: 8,
        signed: false,
    }
}

fn call(args: Vec<Expr>) -> Stmt {
    Stmt::Call {
        kind: velk_types::types::CallKind::Invoke,
        target: Some(0x1000),
        through: None,
        convention: Convention::SysV,
        args: Some(args),
        floats_named: false,
        abi: None,
        outputs: velk_ir::ir::fallback_call_outputs(Convention::SysV, None),
        clobbers: None,
        via: None,
        at: None,
    }
}

fn field(base: u16, offset: u64) -> Expr {
    load(Expr::bin(
        BinOp::Add,
        Expr::reg(base, 64),
        Expr::Const(offset),
    ))
}

fn folded(stmts: Vec<Stmt>) -> Vec<Stmt> {
    let mut ir = FunctionIr::single_block(Isa::X86_64, stmts);
    fold_values_read_once(&mut ir);
    ir.blocks.remove(0).stmts
}

#[test]
fn allocated_frame_loads_cross_only_nonoverlapping_stores() {
    let slot = |offset: i64| Expr::bin(BinOp::Add, Expr::reg(4, 64), Expr::Const(offset as u64));
    for (offset, bottom, moves) in [
        (-16, -64, true),
        (-28, -64, false),
        (-16, 0, false),
        (i64::MAX - 3, -64, false),
    ] {
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                assign(V1, load(slot(-32))),
                Stmt::Store {
                    addr: slot(offset),
                    value: Expr::Const(7),
                    width: 8,
                    at: None,
                },
                Stmt::Ret {
                    value: Expr::reg(V1, 64),
                    at: None,
                },
            ],
        );
        ir.frame_bottom = bottom;
        let before = ir.clone();
        super::fold(&mut ir, super::FrameLoads::Disjoint);
        assert_eq!(ir.blocks[0].stmts.len(), if moves { 2 } else { 3 });
        for value in [0, 1, 0x8000_0000_0000_0000, u64::MAX] {
            let registers = [(4, 0x1000)];
            let memory = [(0xfe0, value)];
            assert_eq!(
                run(&ir, &registers, &memory),
                run(&before, &registers, &memory)
            );
        }
    }
}

#[test]
fn allocated_frame_loads_stay_before_calls_and_atomics() {
    let address = Expr::bin(BinOp::Add, Expr::reg(4, 64), Expr::Const((-32i64) as u64));
    for barrier in [
        call(Vec::new()),
        Stmt::Machine {
            at: None,
            instruction: velk_ir::ir::MachineInstruction::ArmBarrier { kind: 0, option: 0 },
            inputs: Vec::new(),
            outputs: Vec::new(),
        },
    ] {
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                assign(V1, load(address.clone())),
                barrier,
                Stmt::Ret {
                    value: Expr::reg(V1, 64),
                    at: None,
                },
            ],
        );
        ir.frame_bottom = -64;
        assert!(super::frame_load_candidate(&ir).is_none());
    }
}

fn run(ir: &FunctionIr, registers: &[(u16, u64)], memory: &[(u64, u64)]) -> Outcome {
    let outcome = eval::run(
        ir,
        &Setup {
            seed: 0,
            convention: eval::Convention {
                arguments: &[7, 6],
                clobbered: &[],
            },
            registers,
            memory,
            step_limit: 64,
        },
    );
    assert!(matches!(&outcome, Outcome::Return { .. }), "{outcome:?}");
    outcome
}

#[test]
fn a_load_read_once_moves_into_the_call_that_reads_it() {
    // v1 = *(rdi + 8); v2 = *(rdi + 16); f(v1, v2);
    let stmts = folded(vec![
        assign(V1, field(7, 8)),
        assign(V2, field(7, 16)),
        call(vec![Expr::reg(V1, 64), Expr::reg(V2, 64)]),
        Stmt::Ret {
            value: Expr::Const(0),
            at: None,
        },
    ]);
    assert!(
        matches!(&stmts[0], Stmt::Call { args: Some(args), .. } if *args == [field(7, 8), field(7, 16)]),
        "{stmts:?}"
    );
}

#[test]
fn a_load_stays_before_a_store() {
    // v1 = *(rdi + 8); *(rsi) = 0; return v1;
    let stmts = folded(vec![
        assign(V1, field(7, 8)),
        Stmt::Store {
            addr: Expr::reg(6, 64),
            value: Expr::Const(0),
            width: 8,
            at: None,
        },
        Stmt::Ret {
            value: Expr::reg(V1, 64),
            at: None,
        },
    ]);
    assert_eq!(stmts.len(), 3, "{stmts:?}");
}

#[test]
fn a_load_stays_before_a_call() {
    let stmts = folded(vec![
        assign(V1, field(7, 8)),
        call(vec![]),
        Stmt::Ret {
            value: Expr::reg(V1, 64),
            at: None,
        },
    ]);
    assert_eq!(stmts.len(), 3, "{stmts:?}");
}

#[test]
fn a_sum_moves_past_a_call_but_not_past_a_write_to_what_it_reads() {
    let sum = Expr::bin(BinOp::Add, Expr::reg(V2, 64), Expr::Const(1));
    let stmts = folded(vec![
        assign(V1, sum.clone()),
        call(vec![]),
        Stmt::Ret {
            value: Expr::reg(V1, 64),
            at: None,
        },
    ]);
    assert!(
        matches!(stmts.as_slice(), [_, Stmt::Ret { value, .. }] if *value == sum),
        "{stmts:?}"
    );
    let stmts = folded(vec![
        assign(V1, sum),
        assign(V2, Expr::Const(5)),
        Stmt::Ret {
            value: Expr::reg(V1, 64),
            at: None,
        },
    ]);
    assert_eq!(stmts.len(), 3, "{stmts:?}");
}

#[test]
fn a_value_read_twice_stays() {
    let stmts = folded(vec![
        assign(V1, field(7, 8)),
        call(vec![Expr::reg(V1, 64), Expr::reg(V1, 64)]),
        Stmt::Ret {
            value: Expr::Const(0),
            at: None,
        },
    ]);
    assert_eq!(stmts.len(), 3, "{stmts:?}");
}

#[test]
fn a_load_folded_into_a_wide_read_keeps_the_assignment_truncation() {
    let address = 0x3000_0000_0000;
    for signed in [false, true] {
        let loaded = Expr::Load {
            addr: Box::new(Expr::reg(7, 64)),
            width: 4,
            signed,
        };
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                Stmt::Assign {
                    dest: RegRef {
                        index: V1,
                        width: 32,
                    },
                    value: loaded.clone(),
                    at: None,
                },
                Stmt::Ret {
                    value: Expr::reg(V1, 64),
                    at: None,
                },
            ],
        );
        ir.params = vec![Param {
            index: 7,
            name: "p".to_owned(),
            ty: CType::pointer_to(CType::int(4, signed)),
        }];
        assert!(matches!(
            crate::analysis::variables::types(&ir).get(&V1),
            Some(CType::Int { .. })
        ));
        let original = ir.clone();

        fold_values_read_once(&mut ir);

        let expected = if signed {
            Expr::bin(BinOp::And, loaded, Expr::Const(0xffff_ffff))
        } else {
            loaded
        };
        assert!(
            matches!(ir.blocks[0].stmts.as_slice(), [Stmt::Ret { value, .. }] if *value == expected),
            "{}",
            ir.render()
        );
        for word in [0u32, 0x7fff_ffff, 0x8000_0080, 0xffff_ffff] {
            let registers = [(7, address)];
            let memory = [(address, 0x1234_5678_0000_0000 | u64::from(word))];
            let setup = Setup {
                seed: 0,
                convention: eval::Convention {
                    arguments: &[7],
                    clobbered: &[],
                },
                registers: &registers,
                memory: &memory,
                step_limit: 16,
            };
            let before = eval::run(&original, &setup);
            assert!(
                matches!(&before, Outcome::Return { value, .. } if *value == u64::from(word)),
                "{before:?}"
            );
            assert_eq!(
                eval::run(&ir, &setup),
                before,
                "signed={signed}, word={word:#x}"
            );
        }
    }
}

#[test]
fn a_folded_wide_assignment_keeps_the_explicit_narrow_read() {
    let address = 0x3000_0000_2000;
    for (value, registers, memory, expected) in [
        (
            Expr::Load {
                addr: Box::new(Expr::reg(7, 64)),
                width: 4,
                signed: true,
            },
            vec![(7, address)],
            vec![(address, 0x8000_0080)],
            0x8000_0080,
        ),
        (
            Expr::bin(BinOp::Add, Expr::reg(7, 32), Expr::reg(6, 32)),
            vec![(7, 0x8000_0000), (6, 0x8000_0000)],
            Vec::new(),
            0,
        ),
    ] {
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                assign(V1, value.clone()),
                Stmt::Ret {
                    value: Expr::reg(V1, 32),
                    at: None,
                },
            ],
        );
        let original = ir.clone();
        let before = run(&original, &registers, &memory);
        assert!(matches!(&before, Outcome::Return { value, .. } if *value == expected));

        fold_values_read_once(&mut ir);

        let masked = Expr::bin(BinOp::And, value, Expr::Const(0xffff_ffff));
        assert!(
            matches!(ir.blocks[0].stmts.as_slice(), [Stmt::Ret { value, .. }] if *value == masked),
            "{}",
            ir.render()
        );
        assert_eq!(run(&ir, &registers, &memory), before);
    }
}

#[test]
fn a_fold_does_not_change_the_sign_width_of_an_arithmetic_shift() {
    let address = 0x3000_0000_2000;
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![
            Stmt::Assign {
                dest: RegRef {
                    index: V1,
                    width: 32,
                },
                value: Expr::Load {
                    addr: Box::new(Expr::reg(7, 64)),
                    width: 1,
                    signed: true,
                },
                at: None,
            },
            Stmt::Ret {
                value: Expr::bin(BinOp::Sar, Expr::reg(V1, 64), Expr::Const(1)),
                at: None,
            },
        ],
    );
    let original = ir.clone();

    fold_values_read_once(&mut ir);

    assert_eq!(ir.render(), original.render());
    for byte in [5u8, 0x85, 0xff] {
        let registers = [(7, address)];
        let memory = [(address, u64::from(byte))];
        let before = run(&original, &registers, &memory);
        let expected = ((i64::from(byte as i8) as u64) & 0xffff_ffff) >> 1;
        assert!(matches!(&before, Outcome::Return { value, .. } if *value == expected));
        assert_eq!(run(&ir, &registers, &memory), before);
    }
}

#[test]
fn a_fold_does_not_narrow_a_branch_comparison() {
    let address = 0x3000_0000_2000;
    for (cond, rhs, expected) in [
        (Cond::Eq, 0xffff_ffff_ffff_ff85, 0),
        (Cond::Ne, 0xffff_ffff_ffff_ff85, 1),
        (Cond::Lt, 0, 0),
        (Cond::Cs, 0x1_0000_0000, 0),
    ] {
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                Stmt::Assign {
                    dest: RegRef {
                        index: V1,
                        width: 32,
                    },
                    value: Expr::Load {
                        addr: Box::new(Expr::reg(7, 64)),
                        width: 1,
                        signed: true,
                    },
                    at: None,
                },
                Stmt::Brif {
                    cond,
                    lhs: Expr::reg(V1, 64),
                    rhs: Expr::Const(rhs),
                    target: 0x20,
                    at: None,
                },
            ],
        );
        ir.blocks.extend([
            Block {
                start: 0x10,
                stmts: vec![Stmt::Ret {
                    value: Expr::Const(0),
                    at: None,
                }],
            },
            Block {
                start: 0x20,
                stmts: vec![Stmt::Ret {
                    value: Expr::Const(1),
                    at: None,
                }],
            },
        ]);
        let original = ir.clone();
        let registers = [(7, address)];
        let memory = [(address, 0x85)];
        let before = run(&original, &registers, &memory);
        assert!(matches!(&before, Outcome::Return { value, .. } if *value == expected));

        fold_values_read_once(&mut ir);

        assert_eq!(ir.render(), original.render());
        assert_eq!(run(&ir, &registers, &memory), before, "{cond:?}");
    }
}

#[test]
fn a_masked_test_keeps_the_original_comparison_width() {
    let address = 0x3000_0000_2000;
    for rhs in [0, 256] {
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                assign(V1, load(Expr::reg(7, 64))),
                Stmt::Brif {
                    cond: Cond::Eq,
                    lhs: Expr::bin(BinOp::And, Expr::reg(V1, 8), Expr::Const(4)),
                    rhs: Expr::Const(rhs),
                    target: 0x20,
                    at: None,
                },
            ],
        );
        ir.blocks.extend([
            Block {
                start: 0x10,
                stmts: vec![Stmt::Ret {
                    value: Expr::Const(0),
                    at: None,
                }],
            },
            Block {
                start: 0x20,
                stmts: vec![Stmt::Ret {
                    value: Expr::Const(1),
                    at: None,
                }],
            },
        ]);
        let original = ir.clone();

        fold_values_read_once(&mut ir);

        if rhs == 0 {
            assert!(
                matches!(ir.blocks[0].stmts.as_slice(), [Stmt::Brif { .. }]),
                "{}",
                ir.render()
            );
        } else {
            assert_eq!(ir.render(), original.render());
        }
        for word in [0, 4, 256] {
            let registers = [(7, address)];
            let memory = [(address, word)];
            let before = run(&original, &registers, &memory);
            let expected = u64::from(word & 4 == 0);
            assert!(matches!(&before, Outcome::Return { value, .. } if *value == expected));
            assert_eq!(
                run(&ir, &registers, &memory),
                before,
                "rhs={rhs}, word={word}"
            );
        }
    }
}

#[test]
fn a_tested_byte_moves_into_its_branch_in_the_block_after() {
    // v1 = load8(rdi); then, in the only block that follows,
    // if ((v1 & 4) != 0) ...
    let byte = Expr::Load {
        addr: Box::new(Expr::reg(7, 64)),
        width: 1,
        signed: false,
    };
    let mut ir = FunctionIr::single_block(Isa::X86_64, vec![assign(V1, byte.clone())]);
    ir.blocks.push(Block {
        start: 0x10,
        stmts: vec![Stmt::Brif {
            cond: Cond::Ne,
            lhs: Expr::bin(BinOp::And, Expr::reg(V1, 64), Expr::Const(4)),
            rhs: Expr::Const(0),
            target: 0x20,
            at: None,
        }],
    });
    for start in [0x18, 0x20] {
        ir.blocks.push(Block {
            start,
            stmts: vec![Stmt::Ret {
                value: Expr::Const(start),
                at: None,
            }],
        });
    }

    fold_values_read_once(&mut ir);

    assert!(ir.blocks[0].stmts.is_empty(), "{}", ir.render());
    assert!(
        matches!(&ir.blocks[1].stmts[0], Stmt::Brif { lhs, .. }
            if *lhs == Expr::bin(BinOp::And, byte, Expr::Const(4))),
        "{}",
        ir.render()
    );
}
#[test]
fn declared_reads_cannot_receive_an_inlined_load() {
    let mut attached = call(vec![Expr::reg(7, 64)]);
    if let Stmt::Call { abi, .. } = &mut attached {
        *abi = Some(crate::passes::test_call_abi(vec![7], false));
    }
    let original = attached.clone();
    let register = RegRef {
        index: 7,
        width: 64,
    };
    assert_eq!(super::count_operands(&attached, 7), 0);
    assert!(!super::substitute(&mut attached, register, &field(6, 8)));
    assert_eq!(format!("{attached:?}"), format!("{original:?}"));

    let mut unattached = call(vec![Expr::reg(7, 64)]);
    assert_eq!(super::count_operands(&unattached, 7), 1);
    if let Stmt::Call { through, .. } = &mut unattached {
        *through = Some(Expr::bin(BinOp::Add, Expr::reg(7, 64), Expr::reg(7, 64)));
    }
    assert_eq!(super::count_operands(&unattached, 7), 0);
    if let Stmt::Call { through, .. } = &mut unattached {
        *through = None;
    }
    assert!(super::substitute(&mut unattached, register, &field(6, 8)));
    assert!(matches!(unattached, Stmt::Call { args: Some(args), .. } if args == [field(6, 8)]));
}
