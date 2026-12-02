use crate::ssa::propagate_constants;
use velk_base::target::Isa;
use velk_ir::ir::{BinOp, Block, Cond, Expr, FunctionIr, Operation, RegRef, Stmt};

fn assign(index: u16, value: Expr) -> Stmt {
    Stmt::Assign {
        dest: RegRef { index, width: 64 },
        value,
        at: None,
    }
}

fn function(blocks: Vec<Vec<Stmt>>) -> FunctionIr {
    let mut ir = FunctionIr::single_block(Isa::AArch64, Vec::new());
    ir.blocks = blocks
        .into_iter()
        .enumerate()
        .map(|(index, stmts)| Block {
            start: 0x10 * index as u64,
            stmts,
        })
        .collect();
    ir
}

#[test]
fn result_groups_preserve_later_pieces_and_propagate_each_constant() {
    for last in [2, 3] {
        let mut ir = function(vec![vec![
            assign(0, Expr::Const(7)),
            assign(1, Expr::Const(last)),
            Stmt::Ret {
                value: Expr::apply(Operation::Results, vec![Expr::reg(0, 64), Expr::reg(1, 64)]),
                at: None,
            },
        ]]);
        propagate_constants(&mut ir);
        assert!(
            matches!(
                ir.blocks[0].stmts.last(),
                Some(Stmt::Ret { value: Expr::Apply { op: Operation::Results, args }, .. })
                    if *args == vec![Expr::Const(7), Expr::Const(last)]
            ),
            "{}",
            ir.render()
        );
    }
}

#[test]
fn a_faulting_later_result_remains_observable() {
    let mut ir = function(vec![vec![
        assign(0, Expr::Const(7)),
        assign(1, Expr::Const(0)),
        Stmt::Ret {
            value: Expr::apply(
                Operation::Results,
                vec![
                    Expr::reg(0, 64),
                    Expr::bin(BinOp::DivU, Expr::Const(1), Expr::reg(1, 64)),
                ],
            ),
            at: None,
        },
    ]]);
    let run = |ir: &FunctionIr| {
        velk_eval::eval::run(
            ir,
            &velk_eval::eval::Setup {
                seed: 0,
                convention: velk_eval::eval::Convention {
                    arguments: &[],
                    clobbered: &[],
                },
                registers: &[],
                memory: &[],
                step_limit: 100,
            },
        )
    };
    assert!(matches!(
        run(&ir),
        velk_eval::eval::Outcome::Unknown("division by zero")
    ));
    propagate_constants(&mut ir);
    crate::passes::simplify::simplify(&mut ir);
    assert!(
        matches!(
            ir.blocks[0].stmts.last(),
            Some(Stmt::Ret { value: Expr::Apply { op: Operation::Results, args }, .. }) if args.len() == 2
        ),
        "{}",
        ir.render()
    );
    assert!(matches!(
        run(&ir),
        velk_eval::eval::Outcome::Unknown("division by zero")
    ));
}

#[test]
fn a_constant_set_before_a_loop_reaches_the_loop() {
    let mut ir = function(vec![
        vec![assign(9, Expr::Const(0x100))],
        vec![
            Stmt::Store {
                addr: Expr::bin(BinOp::Add, Expr::reg(9, 64), Expr::Const(4)),
                value: Expr::reg(8, 64),
                width: 4,
                at: None,
            },
            Stmt::Brif {
                cond: Cond::Ne,
                lhs: Expr::reg(8, 64),
                rhs: Expr::Const(0),
                target: 0x10,
                at: None,
            },
        ],
        vec![Stmt::Ret {
            value: Expr::reg(0, 64),
            at: None,
        }],
    ]);
    propagate_constants(&mut ir);
    assert!(
        matches!(
            &ir.blocks[1].stmts[0],
            Stmt::Store {
                addr: Expr::Const(0x104),
                ..
            }
        ),
        "{}",
        ir.render()
    );
}

#[test]
fn a_branch_a_constant_decides_keeps_one_side_out_of_the_join() {
    // x = 1; if (x == 1) goto set; x = rdi (never runs); set: return x
    let mut ir = function(vec![
        vec![
            assign(0, Expr::Const(1)),
            Stmt::Brif {
                cond: Cond::Eq,
                lhs: Expr::reg(0, 64),
                rhs: Expr::Const(1),
                target: 0x20,
                at: None,
            },
        ],
        vec![assign(0, Expr::reg(7, 64))],
        vec![Stmt::Ret {
            value: Expr::reg(0, 64),
            at: None,
        }],
    ]);
    propagate_constants(&mut ir);
    assert!(
        matches!(
            &ir.blocks[2].stmts[0],
            Stmt::Ret {
                value: Expr::Const(1),
                ..
            }
        ),
        "{}",
        ir.render()
    );
}

#[test]
fn a_constant_under_a_comparison_keeps_the_comparison_width() {
    // x = 0x80000000; return (int32_t)x < 0 ? rdi : 0. As a constant, x
    // would make the comparison 64 bits wide and false.
    let select = Expr::Select {
        cond: Cond::Lt,
        lhs: Box::new(Expr::reg(0, 32)),
        rhs: Box::new(Expr::Const(0)),
        then: Box::new(Expr::reg(7, 64)),
        els: Box::new(Expr::Const(0)),
    };
    let mut ir = function(vec![vec![
        assign(0, Expr::Const(0x8000_0000)),
        Stmt::Ret {
            value: select,
            at: None,
        },
    ]]);
    propagate_constants(&mut ir);
    let Stmt::Ret {
        value: Expr::Select { lhs, .. },
        ..
    } = &ir.blocks[0].stmts[1]
    else {
        panic!("{}", ir.render());
    };
    assert!(
        matches!(lhs.as_ref(), Expr::Reg { width: 32, .. }),
        "{}",
        ir.render()
    );
}

#[test]
fn assignment_width_is_kept_by_wide_consumers_and_constant_branches() {
    use velk_eval::eval::{self, Convention, Outcome, Setup};
    for width in [8, 16, 32, 64] {
        for raw in [0, 1, 0x100, 0x1_0000, 0x1_0000_0000, 1 << 63, u64::MAX] {
            let ir = function(vec![
                vec![
                    Stmt::Assign {
                        dest: RegRef { index: 0, width },
                        value: Expr::Const(raw),
                        at: None,
                    },
                    Stmt::Store {
                        addr: Expr::Const(0x4000),
                        value: Expr::reg(0, 64),
                        width: 8,
                        at: None,
                    },
                    assign(
                        1,
                        Expr::apply(Operation::PopCount(64), vec![Expr::reg(0, 64)]),
                    ),
                    Stmt::Store {
                        addr: Expr::Const(0x4008),
                        value: Expr::reg(1, 64),
                        width: 8,
                        at: None,
                    },
                    Stmt::Brif {
                        cond: Cond::Eq,
                        lhs: Expr::reg(1, 64),
                        rhs: Expr::Const(1),
                        target: 0x20,
                        at: None,
                    },
                ],
                vec![
                    assign(2, Expr::Const(3)),
                    Stmt::Br {
                        target: Some(0x30),
                        at: None,
                    },
                ],
                vec![
                    assign(2, Expr::Const(0)),
                    Stmt::Br {
                        target: Some(0x30),
                        at: None,
                    },
                ],
                vec![Stmt::Ret {
                    value: Expr::reg(2, 64),
                    at: None,
                }],
            ]);
            let truncated = (u128::from(raw) % (1u128 << width)) as u64;
            let population = u64::from(truncated.count_ones());
            let returned = if population == 1 { 0 } else { 3 };
            let memory = [(0x4000, truncated), (0x4008, population)]
                .into_iter()
                .flat_map(|(address, value)| {
                    value
                        .to_le_bytes()
                        .into_iter()
                        .enumerate()
                        .map(move |(offset, byte)| (address + offset as u64, byte))
                })
                .collect();
            let expected = Outcome::Return {
                value: returned,
                calls: Vec::new(),
                memory,
            };
            let setup = Setup {
                seed: 0,
                convention: Convention {
                    arguments: &[],
                    clobbered: &[],
                },
                registers: &[],
                memory: &[],
                step_limit: 40,
            };
            let ssa = crate::ssa::build(&ir).unwrap();
            let constants = super::constants(&ssa);
            for (statement, expected_value) in [(0, truncated), (2, population)] {
                let Stmt::Assign { dest, .. } = &ssa.ir.blocks[0].stmts[statement] else {
                    unreachable!()
                };
                assert_eq!(
                    constants.get(&dest.index),
                    Some(&expected_value),
                    "width {width}, raw {raw:#x}, statement {statement}"
                );
            }
            let lowered = crate::ssa::lower(&ssa);
            let mut folded = ir.clone();
            propagate_constants(&mut folded);
            for candidate in [&ir, &lowered, &folded] {
                assert_eq!(
                    eval::run(candidate, &setup),
                    expected,
                    "width {width}, raw {raw:#x}"
                );
            }
        }
    }
}
