use super::*;
use crate::ir::{BinOp, Cond, Operation};
use std::collections::HashSet;
use velk_types::types::Precision;

#[test]
fn asking_about_one_register_agrees_with_the_set_of_writes() {
    let call = |convention: velk_types::types::Convention, clobbers| Stmt::Call {
        kind: velk_types::types::CallKind::Invoke,
        target: Some(0x1000),
        through: None,
        convention,
        args: Some(Vec::new()),
        floats_named: false,
        abi: None,
        outputs: crate::ir::fallback_call_outputs(convention, None),
        clobbers,
        via: None,
        at: None,
    };
    let mut few = velk_types::types::Registers::default();
    for index in [0, 3, 19, 127] {
        few.insert(index);
    }
    let renamed = {
        let mut stmt = call(velk_types::types::Convention::Aapcs64, None);
        if let Stmt::Call { outputs, .. } = &mut stmt {
            for output in outputs {
                output.dest.index = crate::ir::VALUE_BASE + output.register;
            }
        }
        stmt
    };
    let statements = [
        call(velk_types::types::Convention::Aapcs64, None),
        call(velk_types::types::Convention::SysV, None),
        call(velk_types::types::Convention::Aapcs64, Some(few)),
        call(
            velk_types::types::Convention::GoAmd64,
            Some(velk_types::types::Registers::default()),
        ),
        renamed,
        Stmt::Assign {
            at: None,
            dest: crate::ir::RegRef {
                index: 7,
                width: 32,
            },
            value: Expr::Const(1),
        },
        Stmt::Machine {
            at: None,
            instruction: crate::ir::MachineInstruction::ArmBarrier { kind: 0, option: 0 },
            inputs: vec![Expr::reg(1, 64)],
            outputs: vec![
                crate::ir::RegRef {
                    index: 2,
                    width: 64,
                },
                crate::ir::RegRef {
                    index: crate::ir::TEMP_BASE,
                    width: 64,
                },
            ],
        },
        Stmt::Store {
            at: None,
            addr: Expr::reg(1, 64),
            value: Expr::reg(2, 64),
            width: 8,
        },
        Stmt::Unsupported {
            at: None,
            text: String::new(),
            writes: None,
        },
        Stmt::Unsupported {
            at: None,
            text: String::new(),
            writes: Some(vec![5, 200]),
        },
        Stmt::Trap { at: None },
    ];
    let registers = (0..600).chain([
        crate::ir::TEMP_BASE,
        crate::ir::VARIABLE_BASE,
        crate::ir::VALUE_BASE,
        crate::ir::VALUE_BASE + 1,
        u16::MAX,
    ]);
    for register in registers {
        for stmt in &statements {
            assert_eq!(
                statement_writes_register(stmt, register),
                statement_writes(stmt).contains(&register),
                "{stmt:?}: register {register}"
            );
        }
    }
}

#[test]
fn statement_sets_preserve_temporary_and_ssa_indices() {
    for index in [
        0,
        127,
        128,
        crate::ir::TEMP_BASE,
        crate::ir::VARIABLE_BASE,
        crate::ir::VALUE_BASE,
        u16::MAX,
    ] {
        let stmt = Stmt::Assign {
            dest: crate::ir::RegRef { index, width: 64 },
            value: Expr::reg(index, 64),
            at: None,
        };
        let (writes, reads) = statement_registers(&stmt);
        assert_eq!(writes.len(), 1);
        assert_eq!(reads.len(), 1);
        assert!(writes.contains(&index));
        assert!(reads.contains(&index));
    }
}

#[test]
fn sum_terms_preserve_order_signs_and_unsplit_expressions() {
    let a = Expr::reg(1, 64);
    let b = Expr::reg(2, 64);
    let scaled = Expr::bin(BinOp::Mul, b.clone(), Expr::Const(8));
    let difference = Expr::bin(BinOp::Sub, a.clone(), b);
    let sum = Expr::bin(
        BinOp::Add,
        Expr::bin(BinOp::Sub, a.clone(), Expr::Const(5)),
        Expr::bin(BinOp::Add, scaled.clone(), difference.clone()),
    );
    for negative in [false, true] {
        let mut terms = vec![(&a, false)];
        sum_terms(&sum, negative, &mut terms);
        assert_eq!(
            terms,
            vec![
                (&a, false),
                (&a, negative),
                (&Expr::Const(5), !negative),
                (&scaled, negative),
                (&difference, negative),
            ]
        );
    }
}

#[test]
fn register_collectors_cover_every_expression_and_keep_existing_reads() {
    let expression = Expr::Select {
        cond: Cond::Eq,
        lhs: Box::new(Expr::reg(1, 64)),
        rhs: Box::new(Expr::constant(0)),
        then: Box::new(Expr::Load {
            addr: Box::new(Expr::bin(BinOp::Add, Expr::reg(2, 64), Expr::reg(1, 64))),
            width: 8,
            signed: false,
        }),
        els: Box::new(Expr::apply(
            Operation::FloatAbs(Precision::Single),
            vec![Expr::SignExtend {
                value: Box::new(Expr::reg(3, 8)),
                width: 8,
            }],
        )),
    };
    let expected = HashSet::from([1, 2, 3, 9]);
    let mut collected = HashSet::from([9]);
    collect_reads(&expression, &mut collected);
    assert_eq!(collected, expected);
    let mut reads = HashSet::from([9]);
    expr_reads(&expression, &mut reads);
    assert_eq!(reads, expected);
    let mut narrow = Expr::Bin {
        op: BinOp::And,
        lhs: Box::new(Expr::reg(1, 8)),
        rhs: Box::new(Expr::Const(0xff)),
    };
    rename_registers(
        &mut narrow,
        &std::collections::HashMap::from([(1, 2), (2, 3)]),
    );
    assert_eq!(
        narrow,
        Expr::Bin {
            op: BinOp::And,
            lhs: Box::new(Expr::reg(2, 8)),
            rhs: Box::new(Expr::Const(0xff)),
        }
    );
}
