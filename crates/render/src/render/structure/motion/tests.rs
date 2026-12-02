use super::*;
use velk_base::target::Isa;
use velk_ir::ir::{Block, Cond, RegRef};

fn assign(index: u16, value: Expr) -> Stmt {
    Stmt::Assign {
        dest: RegRef { index, width: 64 },
        value,
        at: None,
    }
}

fn diamond() -> FunctionIr {
    let mut ir = FunctionIr::single_block(Isa::X86_64, Vec::new());
    ir.blocks = vec![
        Block {
            start: 0,
            stmts: vec![Stmt::Brif {
                cond: Cond::Eq,
                lhs: Expr::reg(0, 64),
                rhs: Expr::Const(0),
                target: 20,
                at: None,
            }],
        },
        Block {
            start: 10,
            stmts: vec![
                assign(1, Expr::Const(19)),
                assign(2, Expr::Const(1)),
                Stmt::Br {
                    target: Some(30),
                    at: None,
                },
            ],
        },
        Block {
            start: 20,
            stmts: vec![
                assign(1, Expr::Const(19)),
                assign(2, Expr::Const(8)),
                Stmt::Br {
                    target: Some(30),
                    at: None,
                },
            ],
        },
        Block {
            start: 30,
            stmts: vec![Stmt::Ret {
                value: Expr::reg(1, 64),
                at: None,
            }],
        },
    ];
    ir
}

#[test]
fn sinks_interleaved_constants_but_preserves_observers() {
    let ir = diamond();
    let shared = share_assignments(&ir).unwrap();
    assert!(same_assignment(
        &shared.blocks[3].stmts[0],
        &ir.blocks[1].stmts[0]
    ));
    for observer in [
        assign(2, Expr::reg(1, 64)),
        Stmt::Store {
            addr: Expr::reg(3, 64),
            value: Expr::reg(1, 64),
            width: 8,
            at: None,
        },
        Stmt::Trap { at: None },
        Stmt::unsupported("unknown instruction"),
        assign(
            2,
            Expr::Bin {
                op: velk_ir::ir::BinOp::DivU,
                lhs: Box::new(Expr::Const(1)),
                rhs: Box::new(Expr::reg(3, 64)),
            },
        ),
        assign(
            2,
            Expr::Load {
                addr: Box::new(Expr::reg(3, 64)),
                width: 8,
                signed: false,
            },
        ),
        assign(1, Expr::Const(20)),
    ] {
        let mut ir = diamond();
        ir.blocks[1].stmts[1] = observer;
        // Prevent prefix hoisting so this assertion isolates sinking.
        ir.blocks[0].stmts[0] = Stmt::Brif {
            cond: Cond::Eq,
            lhs: Expr::reg(1, 64),
            rhs: Expr::Const(0),
            target: 20,
            at: None,
        };
        assert!(super::share_assignments(&ir).is_none());
    }
}

#[test]
fn hoists_only_when_the_test_and_all_incoming_edges_allow_it() {
    let mut ir = diamond();
    ir.blocks[2].stmts.pop();
    ir.blocks[2].stmts.push(Stmt::Ret {
        value: Expr::reg(1, 64),
        at: None,
    });
    let result = share_assignments(&ir).unwrap();
    assert!(same_assignment(
        &result.blocks[0].stmts[0],
        &ir.blocks[1].stmts[0]
    ));
    ir.blocks[0].stmts[0] = Stmt::Brif {
        cond: Cond::Eq,
        lhs: Expr::reg(1, 64),
        rhs: Expr::Const(0),
        target: 20,
        at: None,
    };
    assert!(share_assignments(&ir).is_none());
    ir.blocks[0].stmts[0] = Stmt::Brif {
        cond: Cond::Eq,
        lhs: Expr::reg(0, 64),
        rhs: Expr::Const(0),
        target: 20,
        at: None,
    };
    ir.blocks[3].stmts = vec![Stmt::Br {
        target: Some(20),
        at: None,
    }];
    assert!(share_assignments(&ir).is_none());
}

#[test]
fn excludes_unknown_edges_and_exception_entries() {
    let mut ir = diamond();
    ir.landing_pads.push((30, vec![(10, 20)]));
    assert!(share_assignments(&ir).is_none());
    ir.landing_pads.clear();
    ir.blocks[3].stmts = vec![Stmt::BrIndirect {
        target: Expr::reg(0, 64),
        at: None,
    }];
    assert!(share_assignments(&ir).is_none());
}

#[test]
fn sinks_a_sequence_from_explicit_and_fallthrough_edges() {
    let mut ir = diamond();
    for at in [1, 2] {
        ir.blocks[at].stmts.insert(1, assign(3, Expr::reg(1, 64)));
    }
    ir.blocks[2].stmts.pop();
    let result = share_assignments(&ir).unwrap();
    assert!(same_assignment(
        &result.blocks[3].stmts[0],
        &ir.blocks[1].stmts[0]
    ));
    assert!(same_assignment(
        &result.blocks[3].stmts[1],
        &ir.blocks[1].stmts[1]
    ));
    assert_eq!(result.blocks[1].stmts.len(), 2);
    assert_eq!(result.blocks[2].stmts.len(), 1);
}

#[test]
fn switch_requires_every_target_and_counts_repeated_targets_once() {
    let mut ir = diamond();
    ir.blocks[2].stmts.pop();
    ir.blocks[2].stmts.push(Stmt::Ret {
        value: Expr::reg(1, 64),
        at: None,
    });
    ir.blocks[0].stmts = vec![Stmt::Switch {
        index: Expr::reg(0, 64),
        cases: vec![(0, 10), (1, 10), (2, 20)],
        default: Some(20),
        at: None,
    }];
    let result = share_assignments(&ir).unwrap();
    assert!(same_assignment(
        &result.blocks[0].stmts[0],
        &ir.blocks[1].stmts[0]
    ));
    if let Stmt::Switch { cases, .. } = &mut ir.blocks[0].stmts[0] {
        cases.push((3, 999));
    }
    assert!(share_assignments(&ir).is_none());
}

#[test]
fn partial_writes_and_source_changes_block_sinking() {
    for width in [8, 16, 32, 64] {
        let mut ir = diamond();
        ir.blocks[0].stmts = vec![Stmt::Brif {
            cond: Cond::Eq,
            lhs: Expr::reg(1, 64),
            rhs: Expr::Const(0),
            target: 20,
            at: None,
        }];
        ir.blocks[1].stmts[1] = Stmt::Assign {
            dest: RegRef { index: 1, width },
            value: Expr::Const(20),
            at: None,
        };
        assert!(share_assignments(&ir).is_none());
    }
    let mut ir = diamond();
    for at in [1, 2] {
        ir.blocks[at].stmts[0] = assign(1, Expr::reg(2, 64));
    }
    ir.blocks[0].stmts = vec![Stmt::Brif {
        cond: Cond::Eq,
        lhs: Expr::reg(1, 64),
        rhs: Expr::Const(0),
        target: 20,
        at: None,
    }];
    assert!(share_assignments(&ir).is_none());
}
