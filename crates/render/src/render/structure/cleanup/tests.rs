use super::fold_exit_branches;
use crate::render::structure::Node;
use velk_ir::ir::{Cond, Expr, Stmt};

#[test]
fn nested_forward_exits_preserve_return_values_and_memory_smt() {
    use crate::render::structure::lower;
    use velk_base::target::Isa;
    use velk_ir::ir::{BinOp, FunctionIr};
    use velk_smt::smt::Proofs;

    let guard = |register, then, els| Node::If {
        cond: Cond::Eq,
        lhs: Expr::reg(register, 64),
        rhs: Expr::Const(0),
        then,
        els,
        at: None,
    };
    let load = Expr::Load {
        addr: Box::new(Expr::reg(3, 64)),
        width: 8,
        signed: false,
    };
    let store = Node::Stmt(Stmt::Store {
        addr: Expr::reg(3, 64),
        value: Expr::bin(BinOp::Add, load.clone(), Expr::Const(1)),
        width: 8,
        at: None,
    });
    let available = Proofs::available();
    let mut proofs = Proofs::default();
    for isa in [Isa::I386, Isa::X86_64, Isa::AArch64, Isa::Arm32] {
        for depth in 1..=3 {
            for in_else in [false, true] {
                let mut body = vec![
                    guard(
                        0,
                        vec![Node::Stmt(Stmt::Br {
                            target: Some(10),
                            at: None,
                        })],
                        Vec::new(),
                    ),
                    store.clone(),
                ];
                for register in 1..=depth {
                    body = if in_else {
                        vec![guard(register, Vec::new(), body)]
                    } else {
                        vec![guard(register, body, Vec::new())]
                    };
                }
                let mut before = body;
                before.extend([
                    Node::Label(10),
                    store.clone(),
                    Node::Stmt(Stmt::Ret {
                        value: load.clone(),
                        at: None,
                    }),
                ]);
                let mut after = before.clone();
                super::fold_forward_exits(&mut after);
                let mut targets = std::collections::HashSet::new();
                super::collect_targets(&after, &mut targets);
                assert!(targets.is_empty(), "{after:?}");
                if available {
                    let ir = FunctionIr::single_block(isa, Vec::new());
                    proofs.function(
                        format!("nested forward exit {isa:?} depth {depth} else {in_else}"),
                        &lower::lower(&ir, &before),
                        &lower::lower(&ir, &after),
                    );
                }
            }
        }
    }
    if available {
        proofs.check();
    }
}

#[test]
fn forward_exit_moves_only_the_skipped_path() {
    for reverse in [false, true] {
        let jump = vec![Node::Stmt(Stmt::Br {
            target: Some(20),
            at: None,
        })];
        let mut nodes = vec![
            Node::If {
                cond: Cond::Eq,
                lhs: Expr::reg(0, 64),
                rhs: Expr::Const(0),
                then: if reverse { Vec::new() } else { jump.clone() },
                els: if reverse { jump } else { Vec::new() },
                at: None,
            },
            Node::Continue { at: None },
            Node::Label(20),
        ];
        super::fold_forward_exits(&mut nodes);
        assert_eq!(nodes.len(), 2);
        let Node::If {
            cond, then, els, ..
        } = &nodes[0]
        else {
            panic!("expected if");
        };
        assert_eq!(*cond, if reverse { Cond::Eq } else { Cond::Ne });
        assert!(els.is_empty());
        assert!(matches!(then.as_slice(), [Node::Continue { .. }]));
        assert!(matches!(nodes[1], Node::Label(20)));
    }
}

#[test]
fn forward_exit_preserves_another_entry() {
    let mut nodes = vec![
        Node::If {
            cond: Cond::Eq,
            lhs: Expr::reg(0, 64),
            rhs: Expr::Const(0),
            then: vec![Node::Stmt(Stmt::Br {
                target: Some(20),
                at: None,
            })],
            els: Vec::new(),
            at: None,
        },
        Node::Label(10),
        Node::Continue { at: None },
        Node::Label(20),
    ];
    super::fold_forward_exits(&mut nodes);
    assert_eq!(nodes.len(), 2);
    assert!(matches!(&nodes[0], Node::If { then, .. }
        if matches!(then.as_slice(), [Node::Label(10), Node::Continue { .. }])));
}

#[test]
fn nested_terminal_exits_can_share_the_following_code() {
    let mut nodes = vec![
        Node::If {
            cond: Cond::Eq,
            lhs: Expr::reg(0, 64),
            rhs: Expr::Const(0),
            then: vec![Node::If {
                cond: Cond::Eq,
                lhs: Expr::reg(1, 64),
                rhs: Expr::Const(0),
                then: vec![Node::Stmt(Stmt::Br {
                    target: Some(20),
                    at: None,
                })],
                els: vec![Node::Stmt(Stmt::Ret {
                    value: Expr::Const(7),
                    at: None,
                })],
                at: None,
            }],
            els: Vec::new(),
            at: None,
        },
        Node::Continue { at: None },
        Node::Label(20),
    ];
    super::fold_forward_exits(&mut nodes);
    assert_eq!(nodes.len(), 2);
    let Node::If { then, els, .. } = &nodes[0] else {
        panic!("expected if");
    };
    assert!(matches!(els.as_slice(), [Node::Continue { .. }]));
    assert!(matches!(then.as_slice(), [Node::If { then, els, .. }]
        if then.is_empty() && matches!(els.as_slice(), [Node::Stmt(Stmt::Ret { .. })])));
}

#[test]
fn a_nested_exit_with_a_fallthrough_path_keeps_its_jump() {
    let nested = Node::If {
        cond: Cond::Eq,
        lhs: Expr::reg(1, 64),
        rhs: Expr::Const(0),
        then: vec![Node::Stmt(Stmt::Br {
            target: Some(20),
            at: None,
        })],
        els: Vec::new(),
        at: None,
    };
    let mut nodes = vec![
        Node::If {
            cond: Cond::Eq,
            lhs: Expr::reg(0, 64),
            rhs: Expr::Const(0),
            then: vec![nested],
            els: Vec::new(),
            at: None,
        },
        Node::Continue { at: None },
        Node::Label(20),
    ];
    super::fold_forward_exits(&mut nodes);
    assert_eq!(nodes.len(), 3);
    let mut targets = std::collections::HashSet::new();
    super::collect_targets(&nodes, &mut targets);
    assert_eq!(targets, [20].into());
}

fn branch(target: u64) -> Node {
    Node::Stmt(Stmt::Brif {
        cond: Cond::Eq,
        lhs: Expr::reg(0, 64),
        rhs: Expr::constant(0),
        target,
        at: None,
    })
}

#[test]
fn an_exit_from_a_nested_loop_stays_a_branch() {
    // A `break` inside the inner loop or the switch would leave that
    // instead of the loop whose exit is 0x40.
    let mut nodes = vec![
        branch(0x40),
        Node::Forever {
            body: vec![branch(0x40)],
        },
        Node::Switch {
            index: Expr::reg(1, 64),
            arms: vec![(vec![0], vec![branch(0x40)])],
            default: None,
            at: None,
        },
    ];
    fold_exit_branches(&mut nodes, Some(0x40));
    assert!(
        matches!(&nodes[0], Node::If { then, .. } if matches!(then.as_slice(), [Node::Break { .. }]))
    );
    assert!(
        matches!(&nodes[1], Node::Forever { body } if matches!(body.as_slice(), [Node::Stmt(Stmt::Brif { .. })]))
    );
    assert!(
        matches!(&nodes[2], Node::Switch { arms, .. } if matches!(arms[0].1.as_slice(), [Node::Stmt(Stmt::Brif { .. })]))
    );
}

fn conditional_branch(then: Vec<Node>) -> Node {
    Node::If {
        cond: Cond::Ne,
        lhs: Expr::reg(0, 64),
        rhs: Expr::constant(0),
        then,
        els: Vec::new(),
        at: None,
    }
}

fn call() -> Node {
    Node::Stmt(Stmt::Call {
        kind: velk_types::types::CallKind::Invoke,
        target: Some(0x1000),
        through: None,
        convention: velk_types::types::Convention::SysV,
        args: None,
        floats_named: false,
        abi: None,
        outputs: velk_ir::ir::fallback_call_outputs(velk_types::types::Convention::SysV, None),
        clobbers: None,
        via: None,
        at: None,
    })
}

fn return_node() -> Node {
    Node::Stmt(Stmt::Ret {
        value: Expr::constant(0),
        at: None,
    })
}

#[test]
fn a_loop_that_starts_with_its_only_way_on_is_a_while() {
    // for (;;) { if (r0 != 0) { f(); continue; } return 0; }
    let mut nodes = vec![Node::Forever {
        body: vec![
            conditional_branch(vec![call(), Node::Continue { at: None }]),
            return_node(),
        ],
    }];
    super::shape_forever_loops(&mut nodes);
    assert!(
        matches!(nodes.as_slice(), [Node::While { body, .. }, Node::Stmt(Stmt::Ret { .. })]
            if matches!(body.as_slice(), [Node::Stmt(Stmt::Call { .. })])),
        "{nodes:?}"
    );
}

#[test]
fn a_loop_that_continues_on_a_last_test_is_a_do_while() {
    // for (;;) { f(); if (r0 != 0) continue; return 0; }
    let mut nodes = vec![Node::Forever {
        body: vec![
            call(),
            conditional_branch(vec![Node::Continue { at: None }]),
            return_node(),
        ],
    }];
    super::shape_forever_loops(&mut nodes);
    assert!(
        matches!(
            nodes.as_slice(),
            [
                Node::DoWhile { cond: Cond::Ne, .. },
                Node::Stmt(Stmt::Ret { .. })
            ]
        ),
        "{nodes:?}"
    );
    // A continue before the test would go to the test in a do/while.
    let mut nodes = vec![Node::Forever {
        body: vec![
            conditional_branch(vec![Node::Continue { at: None }]),
            call(),
            conditional_branch(vec![Node::Continue { at: None }]),
            return_node(),
        ],
    }];
    super::shape_forever_loops(&mut nodes);
    assert!(
        matches!(nodes.as_slice(), [Node::Forever { .. }]),
        "{nodes:?}"
    );
}

#[test]
fn a_loop_left_by_a_break_keeps_its_shape_and_what_follows() {
    let mut nodes = vec![
        Node::Forever {
            body: vec![conditional_branch(vec![Node::Break { at: None }]), call()],
        },
        return_node(),
    ];
    super::shape_forever_loops(&mut nodes);
    super::prune_unreachable(&mut nodes);
    assert!(matches!(
        nodes.as_slice(),
        [Node::Forever { .. }, Node::Stmt(Stmt::Ret { .. })]
    ));
    // Without a break, nothing after the loop runs; a break in a
    // switch only leaves the switch.
    let mut nodes = vec![
        Node::Forever {
            body: vec![
                Node::Switch {
                    index: Expr::reg(1, 64),
                    arms: vec![(vec![0], vec![Node::Break { at: None }])],
                    default: None,
                    at: None,
                },
                call(),
            ],
        },
        return_node(),
    ];
    super::prune_unreachable(&mut nodes);
    assert!(
        matches!(nodes.as_slice(), [Node::Forever { .. }]),
        "{nodes:?}"
    );
}

#[test]
fn a_continue_at_the_end_of_a_body_becomes_the_inverse_test() {
    // while (...) { f(); if (r0 != 0) continue; f(); }
    let mut nodes = vec![Node::While {
        prefix: Vec::new(),
        cond: Cond::Eq,
        lhs: Expr::reg(1, 64),
        rhs: Expr::constant(0),
        body: vec![
            call(),
            conditional_branch(vec![Node::Continue { at: None }]),
            call(),
        ],
        at: None,
    }];
    super::fold_trailing_continues(&mut nodes);
    let [Node::While { body, .. }] = nodes.as_slice() else {
        panic!("{nodes:?}");
    };
    assert!(
        matches!(body.as_slice(), [Node::Stmt(Stmt::Call { .. }), Node::If { cond: Cond::Eq, then, .. }]
            if matches!(then.as_slice(), [Node::Stmt(Stmt::Call { .. })])),
        "{body:?}"
    );
}

fn switch(arms: Vec<(Vec<i64>, Vec<Node>)>) -> Node {
    Node::Switch {
        index: Expr::reg(0, 32),
        arms,
        default: None,
        at: None,
    }
}

#[test]
fn a_bounds_check_around_a_full_switch_becomes_its_default() {
    // v = w0 - 10; if (v > 1) return 0; else switch (w0) { 10, 11 }.
    let variable = velk_ir::ir::VARIABLE_BASE;
    let arms = vec![
        (vec![10], vec![return_node()]),
        (vec![11], vec![return_node()]),
    ];
    let shape = |arms: Vec<(Vec<i64>, Vec<Node>)>| {
        vec![
            Node::Stmt(Stmt::Assign {
                dest: velk_ir::ir::RegRef {
                    index: variable,
                    width: 64,
                },
                value: Expr::bin(
                    velk_ir::ir::BinOp::Sub,
                    Expr::reg(0, 32),
                    Expr::constant(10),
                ),
                at: None,
            }),
            Node::If {
                cond: Cond::Hi,
                lhs: Expr::reg(variable, 64),
                rhs: Expr::constant(1),
                then: vec![return_node()],
                els: vec![switch(arms)],
                at: None,
            },
        ]
    };
    let mut nodes = shape(arms.clone());
    super::absorb_switch_tests(&mut nodes);
    assert!(
        matches!(nodes.as_slice(), [Node::Switch { default: Some(body), .. }]
            if matches!(body.as_slice(), [Node::Stmt(Stmt::Ret { .. })])),
        "{nodes:?}"
    );
    // Without a case for 11, that value leaves the switch with nothing
    // done, which a default would change.
    let mut nodes = shape(arms[..1].to_vec());
    super::absorb_switch_tests(&mut nodes);
    assert!(
        matches!(nodes.as_slice(), [_, Node::If { .. }]),
        "{nodes:?}"
    );
}

#[test]
fn a_test_for_one_more_value_becomes_a_case() {
    let mut nodes = vec![
        Node::If {
            cond: Cond::Eq,
            lhs: Expr::bin(
                velk_ir::ir::BinOp::And,
                Expr::reg(0, 64),
                Expr::constant(0xffff_ffff),
            ),
            rhs: Expr::constant(1),
            then: vec![return_node()],
            els: Vec::new(),
            at: None,
        },
        switch(vec![(vec![50], vec![return_node()])]),
    ];
    super::absorb_switch_tests(&mut nodes);
    assert!(
        matches!(nodes.as_slice(), [Node::Switch { arms, .. }]
            if arms.iter().map(|(values, _)| values[0]).collect::<Vec<_>>() == [1, 50]),
        "{nodes:?}"
    );
    // A test of the whole register is not one of its low half.
    let mut nodes = vec![
        Node::If {
            cond: Cond::Eq,
            lhs: Expr::reg(0, 64),
            rhs: Expr::constant(1),
            then: vec![return_node()],
            els: Vec::new(),
            at: None,
        },
        switch(vec![(vec![50], vec![return_node()])]),
    ];
    super::absorb_switch_tests(&mut nodes);
    assert_eq!(nodes.len(), 2);
}

#[test]
fn unreachable_exits_after_terminal_nested_switches_are_removed() {
    use velk_base::target::Isa;
    use velk_eval::eval;
    use velk_ir::ir::{Block, FunctionIr};
    use velk_types::types::Registers;
    let leaf = |value| {
        vec![
            Stmt::Store {
                addr: Expr::Const(0x1000),
                value: Expr::Const(value),
                width: 8,
                at: None,
            },
            Stmt::Call {
                kind: velk_types::types::CallKind::Invoke,
                target: Some(0x5000 + value),
                through: None,
                convention: velk_types::types::Convention::Aapcs64,
                args: Some(vec![Expr::Const(value)]),
                floats_named: false,
                abi: None,
                outputs: velk_ir::ir::fallback_call_outputs(
                    velk_types::types::Convention::Aapcs64,
                    Some(Registers(0)),
                ),
                clobbers: Some(Registers(0)),
                via: None,
                at: None,
            },
            Stmt::Trap { at: None },
        ]
    };
    let test = |start, register, value, target| Block {
        start,
        stmts: vec![Stmt::Brif {
            cond: Cond::Eq,
            lhs: Expr::reg(register, 64),
            rhs: Expr::Const(value),
            target,
            at: None,
        }],
    };
    let mut ir = FunctionIr::single_block(Isa::AArch64, Vec::new());
    ir.blocks = vec![
        test(0, 0, 7, 0x70),
        test(0x10, 0, 8, 0x80),
        test(0x20, 0, 11, 0xb0),
        Block {
            start: 0x40,
            stmts: leaf(0x40),
        },
        Block {
            start: 0x70,
            stmts: leaf(0x70),
        },
        test(0x80, 1, 1, 0x81),
        test(0x84, 1, 2, 0x82),
        Block {
            start: 0x83,
            stmts: leaf(0x83),
        },
        Block {
            start: 0x81,
            stmts: leaf(0x81),
        },
        Block {
            start: 0x82,
            stmts: leaf(0x82),
        },
        Block {
            start: 0xb0,
            stmts: leaf(0xb0),
        },
    ];
    let nodes = |stmts: Vec<Stmt>| stmts.into_iter().map(Node::Stmt).collect::<Vec<_>>();
    for exit in [Node::Break { at: None }, Node::Continue { at: None }] {
        let inner = Node::Switch {
            index: Expr::reg(1, 64),
            arms: vec![(vec![1], nodes(leaf(0x81))), (vec![2], nodes(leaf(0x82)))],
            default: Some(nodes(leaf(0x83))),
            at: None,
        };
        let before = vec![Node::Switch {
            index: Expr::reg(0, 64),
            arms: vec![
                (vec![7], nodes(leaf(0x70))),
                (vec![8], vec![inner, exit]),
                (vec![11], nodes(leaf(0xb0))),
            ],
            default: Some(nodes(leaf(0x40))),
            at: None,
        }];
        let mut after = before.clone();
        super::prune_unreachable(&mut after);
        let [Node::Switch { arms, .. }] = after.as_slice() else {
            panic!("{after:?}")
        };
        assert!(matches!(arms[1].1.as_slice(), [Node::Switch { .. }]));
        let before_ir = crate::render::structure::lower::lower(&ir, &before);
        let after_ir = crate::render::structure::lower::lower(&ir, &after);
        for outer in [0, 7, 8, 11] {
            for inner in [0, 1, 2] {
                let registers = [(0, outer), (1, inner)];
                let setup = eval::Setup {
                    seed: 1,
                    convention: eval::Convention {
                        arguments: &[0, 1],
                        clobbered: &[],
                    },
                    registers: &registers,
                    memory: &[],
                    step_limit: 1000,
                };
                let value = match outer {
                    7 => 0x70_u64,
                    11 => 0xb0,
                    8 => match inner {
                        1 => 0x81,
                        2 => 0x82,
                        _ => 0x83,
                    },
                    _ => 0x40,
                };
                let memory = value
                    .to_le_bytes()
                    .into_iter()
                    .enumerate()
                    .map(|(offset, byte)| (0x1000 + offset as u64, byte))
                    .collect();
                let expected = eval::Outcome::Trap {
                    calls: vec![eval::Call {
                        target: Some(0x5000 + value),
                        arguments: vec![value],
                    }],
                    memory,
                };
                assert_eq!(eval::run(&ir, &setup), expected);
                assert_eq!(eval::run(&before_ir, &setup), expected);
                assert_eq!(eval::run(&after_ir, &setup), expected);
            }
        }
    }
}

#[test]
fn conditional_switch_breaks_keep_the_continuation_reachable() {
    let mut nodes = vec![
        Node::Switch {
            index: Expr::reg(0, 64),
            arms: vec![(
                vec![1],
                vec![
                    Node::If {
                        cond: velk_ir::ir::Cond::Eq,
                        lhs: Expr::reg(1, 64),
                        rhs: Expr::Const(0),
                        then: vec![Node::Break { at: None }],
                        els: Vec::new(),
                        at: None,
                    },
                    Node::Stmt(Stmt::Ret {
                        value: Expr::Const(0),
                        at: None,
                    }),
                ],
            )],
            default: Some(vec![Node::Stmt(Stmt::Ret {
                value: Expr::Const(20),
                at: None,
            })]),
            at: None,
        },
        Node::Stmt(Stmt::Ret {
            value: Expr::Const(19),
            at: None,
        }),
    ];
    assert!(!super::ends(&nodes[..1], true));
    super::prune_unreachable(&mut nodes);
    assert_eq!(nodes.len(), 2);
}

#[test]
fn a_reachable_break_after_a_nonterminal_nested_switch_stays() {
    use velk_base::target::Isa;
    use velk_eval::eval;
    use velk_ir::ir::FunctionIr;
    let returning_call = Node::Stmt(Stmt::Call {
        kind: velk_types::types::CallKind::Invoke,
        target: Some(0x123),
        through: None,
        convention: velk_types::types::Convention::Aapcs64,
        args: Some(Vec::new()),
        floats_named: false,
        abi: None,
        outputs: velk_ir::ir::fallback_call_outputs(
            velk_types::types::Convention::Aapcs64,
            Some(velk_types::types::Registers(0)),
        ),
        clobbers: Some(velk_types::types::Registers(0)),
        via: None,
        at: None,
    });
    let before = vec![
        Node::Switch {
            index: Expr::reg(0, 64),
            arms: vec![(
                vec![7],
                vec![
                    Node::Switch {
                        index: Expr::reg(1, 64),
                        arms: vec![(vec![1], vec![returning_call, Node::Break { at: None }])],
                        default: Some(vec![Node::Stmt(Stmt::Trap { at: None })]),
                        at: None,
                    },
                    Node::Break { at: None },
                ],
            )],
            default: Some(vec![Node::Stmt(Stmt::Trap { at: None })]),
            at: None,
        },
        Node::Stmt(Stmt::Ret {
            value: Expr::Const(42),
            at: None,
        }),
    ];
    let mut after = before.clone();
    super::prune_unreachable(&mut after);
    let [Node::Switch { arms, .. }, Node::Stmt(Stmt::Ret { .. })] = after.as_slice() else {
        panic!("{after:?}")
    };
    assert!(matches!(
        arms[0].1.as_slice(),
        [Node::Switch { .. }, Node::Break { .. }]
    ));
    let ir = FunctionIr::single_block(Isa::AArch64, Vec::new());
    let original = crate::render::structure::lower::lower(&ir, &before);
    let rewritten = crate::render::structure::lower::lower(&ir, &after);
    for outer in [0, 7] {
        for inner in [0, 1, 2] {
            let registers = [(0, outer), (1, inner)];
            let setup = eval::Setup {
                seed: 1,
                convention: eval::Convention {
                    arguments: &[0, 1],
                    clobbered: &[],
                },
                registers: &registers,
                memory: &[],
                step_limit: 1000,
            };
            let expected = if outer == 7 && inner == 1 {
                eval::Outcome::Return {
                    value: 42,
                    calls: vec![eval::Call {
                        target: Some(0x123),
                        arguments: Vec::new(),
                    }],
                    memory: Default::default(),
                }
            } else {
                eval::Outcome::Trap {
                    calls: Vec::new(),
                    memory: Default::default(),
                }
            };
            assert_eq!(eval::run(&original, &setup), expected);
            assert_eq!(eval::run(&rewritten, &setup), expected);
        }
    }
}

#[test]
fn reachable_continues_and_label_entries_are_preserved() {
    use velk_base::target::Isa;
    use velk_eval::eval;
    use velk_ir::ir::{BinOp, FunctionIr, RegRef};
    let before = vec![
        Node::Stmt(Stmt::Assign {
            dest: RegRef {
                index: 2,
                width: 64,
            },
            value: Expr::Const(0),
            at: None,
        }),
        Node::Forever {
            body: vec![
                Node::Stmt(Stmt::Assign {
                    dest: RegRef {
                        index: 2,
                        width: 64,
                    },
                    value: Expr::bin(BinOp::Add, Expr::reg(2, 64), Expr::Const(1)),
                    at: None,
                }),
                Node::If {
                    cond: Cond::Cc,
                    lhs: Expr::reg(2, 64),
                    rhs: Expr::Const(3),
                    then: vec![Node::Continue { at: None }],
                    els: vec![Node::Break { at: None }],
                    at: None,
                },
            ],
        },
        Node::Stmt(Stmt::Ret {
            value: Expr::reg(2, 64),
            at: None,
        }),
    ];
    let mut after = before.clone();
    super::prune_unreachable(&mut after);
    let [_, Node::Forever { body }, _] = after.as_slice() else {
        panic!("{after:?}")
    };
    assert!(
        matches!(&body[1], Node::If { then, els, .. } if matches!(then.as_slice(), [Node::Continue { .. }]) && matches!(els.as_slice(), [Node::Break { .. }]))
    );
    let ir = FunctionIr::single_block(Isa::AArch64, Vec::new());
    let setup = eval::Setup {
        seed: 1,
        convention: eval::Convention {
            arguments: &[],
            clobbered: &[],
        },
        registers: &[],
        memory: &[],
        step_limit: 1000,
    };
    let expected = eval::Outcome::Return {
        value: 3,
        calls: Vec::new(),
        memory: Default::default(),
    };
    for nodes in [&before, &after] {
        assert_eq!(
            eval::run(&crate::render::structure::lower::lower(&ir, nodes), &setup),
            expected
        );
    }
    let before = vec![
        Node::If {
            cond: Cond::Eq,
            lhs: Expr::reg(0, 64),
            rhs: Expr::Const(1),
            then: vec![Node::Stmt(Stmt::Br {
                target: Some(0x100),
                at: None,
            })],
            els: vec![Node::Stmt(Stmt::Trap { at: None })],
            at: None,
        },
        Node::Break { at: None },
        Node::Continue { at: None },
        Node::Label(0x100),
        Node::Stmt(Stmt::Store {
            addr: Expr::Const(0x1000),
            value: Expr::Const(99),
            width: 8,
            at: None,
        }),
        Node::Stmt(Stmt::Ret {
            value: Expr::Const(99),
            at: None,
        }),
    ];
    let mut after = before.clone();
    super::prune_unreachable(&mut after);
    assert!(matches!(
        after.as_slice(),
        [
            Node::If { .. },
            Node::Label(0x100),
            Node::Stmt(Stmt::Store { .. }),
            Node::Stmt(Stmt::Ret { .. })
        ]
    ));
    for input in [0, 1] {
        let registers = [(0, input)];
        let setup = eval::Setup {
            seed: 1,
            convention: eval::Convention {
                arguments: &[0],
                clobbered: &[],
            },
            registers: &registers,
            memory: &[],
            step_limit: 1000,
        };
        let expected = if input == 1 {
            eval::Outcome::Return {
                value: 99,
                calls: Vec::new(),
                memory: (0..8)
                    .map(|offset| (0x1000 + offset, if offset == 0 { 99 } else { 0 }))
                    .collect(),
            }
        } else {
            eval::Outcome::Trap {
                calls: Vec::new(),
                memory: Default::default(),
            }
        };
        for nodes in [&before, &after] {
            assert_eq!(
                eval::run(&crate::render::structure::lower::lower(&ir, nodes), &setup),
                expected
            );
        }
    }
}
