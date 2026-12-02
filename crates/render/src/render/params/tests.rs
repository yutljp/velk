use super::*;
use velk_base::target::Isa;
use velk_eval::eval;
use velk_ir::ir::RegRef;
use velk_types::types::{CType, Convention, Param, StackParam};

const OLD: u64 = 0x0706_0504_0302_0100;
const NEW: u64 = 0x96a5_3cc3_f00f_5a69;
const OTHER: u64 = 0xfedc_ba98_7654_3210;

#[test]
fn caller_frame_parameter_spills_preserve_memory() {
    use velk_smt::smt::Proofs;

    if !Proofs::available() {
        return;
    }
    let mut proofs = Proofs::default();
    for isa in [Isa::X86_64, Isa::I386, Isa::AArch64, Isa::Arm32] {
        let sp = stack_pointer(isa);
        for width in [1, 2, 4, 8] {
            for offset in [0, 8, u64::MAX] {
                if width == 1 && offset == u64::MAX {
                    continue;
                }
                let mut before = FunctionIr::single_block(
                    isa,
                    vec![
                        Stmt::Store {
                            addr: Expr::bin(BinOp::Add, Expr::reg(sp, 64), Expr::Const(offset)),
                            value: Expr::reg(0, 64),
                            width,
                            at: None,
                        },
                        Stmt::Ret {
                            value: Expr::Const(0),
                            at: None,
                        },
                    ],
                );
                before.params.push(Param {
                    index: 0,
                    name: "value".into(),
                    ty: CType::int(width, false),
                });
                let mut after = before.clone();
                fold_saved_parameters(&mut after);
                proofs.function(
                    format!("parameter store/{isa:?}/{width}/{offset}"),
                    &before,
                    &after,
                );
            }
        }
    }
    proofs.check();
}

#[test]
fn parameter_result_bindings_stay_when_a_successor_reads_them() {
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![Stmt::Call {
            kind: velk_types::types::CallKind::Invoke,
            target: Some(0x1000),
            through: None,
            convention: Convention::GoAmd64,
            args: Some(Vec::new()),
            floats_named: false,
            abi: None,
            outputs: vec![velk_ir::ir::CallOutput {
                register: 3,
                dest: RegRef {
                    index: 3,
                    width: 64,
                },
            }],
            clobbers: None,
            via: None,
            at: None,
        }],
    );
    ir.params.push(Param {
        index: 3,
        name: "input".into(),
        ty: CType::U64,
    });
    ir.blocks.push(velk_ir::ir::Block {
        start: 1,
        stmts: vec![Stmt::Ret {
            value: Expr::reg(3, 64),
            at: None,
        }],
    });
    drop_unused_parameter_outputs(&mut ir);
    assert_eq!(ir.blocks[0].stmts[0].call_outputs().len(), 1);
    ir.blocks[1].stmts[0] = Stmt::Ret {
        value: Expr::Const(0),
        at: None,
    };
    drop_unused_parameter_outputs(&mut ir);
    assert!(ir.blocks[0].stmts[0].call_outputs().is_empty());
}

fn address(offset: i64) -> Expr {
    Expr::bin(BinOp::Add, Expr::reg(31, 64), Expr::Const(offset as u64))
}

fn load(offset: i64) -> Expr {
    Expr::Load {
        addr: Box::new(address(offset)),
        width: 8,
        signed: false,
    }
}

fn function(input: i64, stmts: Vec<Stmt>) -> FunctionIr {
    let mut ir = FunctionIr::single_block(Isa::AArch64, stmts);
    ir.convention = Convention::Aapcs64;
    ir.params = [0, 1]
        .into_iter()
        .map(|index| Param {
            index,
            name: format!("a{index}"),
            ty: CType::U64,
        })
        .collect();
    ir.stack_params = vec![StackParam {
        offset: input,
        size: 8,
        name: "incoming".to_owned(),
        ty: CType::U64,
        position: 2,
    }];
    ir
}

fn outcome(ir: &FunctionIr, initialized: i64) -> eval::Outcome {
    eval::run(
        ir,
        &eval::Setup {
            seed: 29,
            convention: eval::Convention {
                arguments: &[],
                clobbered: &[],
            },
            registers: &[(0, NEW), (1, OTHER)],
            memory: &[(eval::STACK_TOP.wrapping_add_signed(initialized), OLD)],
            step_limit: 1000,
        },
    )
}

#[test]
fn incoming_reads_before_spills_keep_the_original_value() {
    for (input, slot) in [(0, 0), (8, 4), (8, 12), (-8, -4)] {
        let mut ir = function(
            input,
            vec![
                Stmt::Assign {
                    dest: RegRef {
                        index: VARIABLE_BASE,
                        width: 64,
                    },
                    value: load(slot),
                    at: None,
                },
                Stmt::Store {
                    addr: address(slot),
                    value: Expr::reg(0, 64),
                    width: 8,
                    at: None,
                },
                Stmt::Store {
                    addr: Expr::Const(0x1000),
                    value: load(slot),
                    width: 8,
                    at: None,
                },
                Stmt::Ret {
                    value: Expr::reg(VARIABLE_BASE, 64),
                    at: None,
                },
            ],
        );
        let expected = eval::Outcome::Return {
            value: OLD,
            calls: Vec::new(),
            memory: NEW
                .to_le_bytes()
                .into_iter()
                .enumerate()
                .map(|(byte, value)| (0x1000 + byte as u64, value))
                .collect(),
        };
        assert_eq!(outcome(&ir, slot), expected);
        fold_saved_parameters(&mut ir);
        assert_eq!(outcome(&ir, slot), expected);
    }
}

#[test]
fn only_private_spills_fold() {
    for (input, slot) in [(8, 0), (8, 16), (0, -8)] {
        let mut ir = function(
            input,
            vec![
                Stmt::Store {
                    addr: address(slot),
                    value: Expr::reg(0, 64),
                    width: 8,
                    at: None,
                },
                Stmt::Ret {
                    value: load(slot),
                    at: None,
                },
            ],
        );
        let expected = eval::Outcome::Return {
            value: NEW,
            calls: Vec::new(),
            memory: Default::default(),
        };
        assert_eq!(outcome(&ir, slot), expected);
        fold_saved_parameters(&mut ir);
        assert_eq!(outcome(&ir, slot), expected);
        if slot >= 0 {
            assert!(matches!(
                ir.blocks[0].stmts.first(),
                Some(Stmt::Store { .. })
            ));
            continue;
        }
        assert!(matches!(
            ir.blocks[0].stmts.as_slice(),
            [Stmt::Ret {
                value: Expr::Reg {
                    index: 0,
                    width: 64
                },
                ..
            }]
        ));
    }
}

#[test]
fn overlapping_incoming_accesses_still_invalidate_adjacent_spills() {
    let mut ir = function(
        8,
        vec![
            Stmt::Store {
                addr: address(0),
                value: Expr::reg(0, 64),
                width: 8,
                at: None,
            },
            Stmt::Store {
                addr: address(4),
                value: Expr::reg(1, 64),
                width: 8,
                at: None,
            },
            Stmt::Ret {
                value: load(0),
                at: None,
            },
        ],
    );
    let expected = eval::Outcome::Return {
        value: (NEW & 0xffff_ffff) | ((OTHER & 0xffff_ffff) << 32),
        calls: Vec::new(),
        memory: Default::default(),
    };
    assert_eq!(outcome(&ir, 0), expected);
    fold_saved_parameters(&mut ir);
    assert_eq!(outcome(&ir, 0), expected);
}

#[test]
fn unbounded_storage_does_not_become_a_spill_alias() {
    for (input, size, slot) in [
        (i64::MAX - 3, 8, -8),
        (0, u64::MAX, -8),
        (8, 0, 0),
        (0, 8, i64::MAX - 3),
    ] {
        let mut ir = function(
            input,
            vec![
                Stmt::Store {
                    addr: address(slot),
                    value: Expr::reg(0, 64),
                    width: 8,
                    at: None,
                },
                Stmt::Ret {
                    value: load(slot),
                    at: None,
                },
            ],
        );
        ir.stack_params[0].size = size;
        let before = format!("{ir:?}");
        fold_saved_parameters(&mut ir);
        assert_eq!(format!("{ir:?}"), before);
    }
}
