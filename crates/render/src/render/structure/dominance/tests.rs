use super::structure;
use crate::render::structure::Node;
use velk_base::target::Isa;
use velk_ir::ir::{BinOp, Block, Cond, Expr, FunctionIr, RegRef, Stmt};

fn cleanup_joins() -> FunctionIr {
    let branch = |target| Stmt::Br {
        target: Some(target),
        at: None,
    };
    let cleanup = |value| {
        let mut statements: Vec<Stmt> = (0..8)
            .map(|offset| Stmt::Store {
                addr: Expr::bin(BinOp::Add, Expr::reg(1, 64), Expr::Const(offset * 8)),
                value: Expr::Const(value + offset),
                width: 8,
                at: None,
            })
            .collect();
        statements.push(branch(60));
        statements
    };
    function(vec![
        (0, vec![brif(40)]),
        (10, vec![branch(60)]),
        (20, vec![branch(40)]),
        (30, vec![branch(60)]),
        (40, cleanup(100)),
        (60, vec![ret()]),
    ])
}

#[test]
fn normal_cleanup_precedes_handlers_and_shared_tails_follow_predecessors() {
    let ir = cleanup_joins();
    let nodes = structure(&ir).unwrap();
    let labels: Vec<u64> = nodes
        .iter()
        .filter_map(|node| match node {
            Node::Label(address) => Some(*address),
            _ => None,
        })
        .collect();
    assert_eq!(labels, [0, 40, 60, 30, 20]);
    assert_eq!(gotos(&nodes), 1, "{nodes:#?}");
}

#[test]
fn cleanup_layout_preserves_each_entry_and_memory_smt() {
    use crate::render::structure::lower;
    use velk_smt::smt::Proofs;

    if !Proofs::available() {
        return;
    }
    let mut proofs = Proofs::default();
    for isa in [Isa::I386, Isa::X86_64, Isa::AArch64, Isa::Arm32] {
        let mut ir = cleanup_joins();
        ir.isa = isa;
        let nodes = structure(&ir).unwrap();
        let lowered = lower::lower(&ir, &nodes);
        for entry in [0, 20, 30, 40, 60] {
            let start = Block {
                start: 1000,
                stmts: vec![Stmt::Br {
                    target: Some(entry),
                    at: None,
                }],
            };
            let mut before = ir.clone();
            before.blocks.insert(0, start.clone());
            let mut after = lowered.clone();
            after.blocks.insert(0, start);
            proofs.function(
                format!("cleanup layout {isa:?} entry {entry}"),
                &before,
                &after,
            );
        }
    }
    proofs.check();
}

#[test]
fn structure_variants_reset_options_when_reusing_the_graph() {
    let ir = function(vec![
        (0, vec![brif(40)]),
        (
            8,
            vec![Stmt::Switch {
                index: Expr::reg(0, 64),
                cases: vec![(0, 16), (1, 24)],
                default: Some(32),
                at: None,
            }],
        ),
        (
            16,
            vec![
                assign(0, Expr::Const(1)),
                Stmt::Br {
                    target: Some(0),
                    at: None,
                },
            ],
        ),
        (
            24,
            vec![
                assign(0, Expr::Const(2)),
                Stmt::Br {
                    target: Some(48),
                    at: None,
                },
            ],
        ),
        (32, vec![ret()]),
        (
            40,
            vec![
                assign(0, Expr::Const(3)),
                Stmt::Br {
                    target: Some(48),
                    at: None,
                },
            ],
        ),
        (48, vec![ret()]),
        (56, vec![Stmt::Trap { at: None }]),
        (64, vec![ret()]),
    ]);
    let mut reused = super::Graph::new(&ir);
    assert_eq!(reused.entries(), vec![64]);
    for _ in 0..2 {
        for absorb in [
            super::Absorb::Every,
            super::Absorb::Nothing,
            super::Absorb::Private,
        ] {
            for switch_cases in [true, false] {
                for order in [super::RootOrder::Address, super::RootOrder::Flow] {
                    let expected = super::Graph::new(&ir).structure(absorb, switch_cases, order);
                    let actual = reused.structure(absorb, switch_cases, order);
                    assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
                    assert_eq!(reused.entries(), vec![64]);
                }
            }
        }
    }
}

#[test]
fn enclosing_headers_keep_loop_size_and_iteration_order() {
    for targets in [[0, 0, 8, 8], [24, 0, 8, 0], [8, 16, 0, 8], [0, 8, 16, 24]] {
        let ir = function(vec![
            (0, vec![brif(targets[0])]),
            (8, vec![brif(targets[1])]),
            (16, vec![brif(targets[2])]),
            (24, vec![brif(targets[3])]),
            (32, vec![ret()]),
        ]);
        let graph = super::Graph::new(&ir);
        for block in 0..ir.blocks.len() {
            let mut expected: Vec<usize> = graph
                .loops
                .iter()
                .filter(|(_, body)| body[block])
                .map(|(header, _)| *header)
                .collect();
            expected
                .sort_by_key(|header| graph.loops[header].iter().filter(|inside| **inside).count());
            assert_eq!(graph.enclosing(block), expected);
        }
    }
}

#[test]
fn indexed_edges_preserve_duplicates_and_stop_unknown_branches() {
    let ir = function(vec![
        (
            0,
            vec![Stmt::Switch {
                index: Expr::reg(0, 64),
                cases: vec![(0, 16), (1, 8), (2, 16), (3, 99)],
                default: Some(8),
                at: None,
            }],
        ),
        (
            8,
            vec![Stmt::Br {
                target: None,
                at: None,
            }],
        ),
        (16, vec![ret()]),
    ]);
    let index = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    assert_eq!(super::successors(&ir.blocks, &index, 0), vec![2, 1, 2, 1]);
    assert!(super::successors(&ir.blocks, &index, 1).is_empty());
    assert_eq!(
        crate::render::structure::compare_chain::successors(&ir, 0),
        vec![2, 1, 2, 1]
    );
    assert_eq!(
        crate::render::structure::compare_chain::successors(&ir, 1),
        vec![2]
    );
}

fn function(blocks: Vec<(u64, Vec<Stmt>)>) -> FunctionIr {
    let mut ir = FunctionIr::single_block(Isa::X86_64, Vec::new());
    ir.blocks = blocks
        .into_iter()
        .map(|(start, stmts)| Block { start, stmts })
        .collect();
    ir
}

fn assign(index: u16, value: Expr) -> Stmt {
    Stmt::Assign {
        dest: RegRef { index, width: 64 },
        value,
        at: None,
    }
}

fn brif(target: u64) -> Stmt {
    Stmt::Brif {
        cond: Cond::Ne,
        lhs: Expr::reg(1, 64),
        rhs: Expr::reg(6, 64),
        target,
        at: None,
    }
}

fn ret() -> Stmt {
    Stmt::Ret {
        value: Expr::reg(0, 64),
        at: None,
    }
}

fn count(nodes: &[Node], matches: &dyn Fn(&Node) -> bool) -> usize {
    nodes
        .iter()
        .map(|node| {
            usize::from(matches(node))
                + match node {
                    Node::If { then, els, .. } => count(then, matches) + count(els, matches),
                    Node::Forever { body } | Node::DoWhile { body, .. } => count(body, matches),
                    Node::While { prefix, body, .. } => {
                        count(prefix, matches) + count(body, matches)
                    }
                    Node::Switch { arms, default, .. } => {
                        arms.iter()
                            .map(|(_, body)| count(body, matches))
                            .sum::<usize>()
                            + default.as_ref().map_or(0, |body| count(body, matches))
                    }
                    _ => 0,
                }
        })
        .sum()
}

fn gotos(nodes: &[Node]) -> usize {
    count(nodes, &|node| matches!(node, Node::Stmt(Stmt::Br { .. })))
}

#[test]
fn a_loop_entered_at_its_test_is_a_while() {
    // rcx = 0; goto test; body: rcx += 1; test: if (rcx != rsi) goto body; return
    let ir = function(vec![
        (
            0x0,
            vec![
                assign(1, Expr::Const(0)),
                Stmt::Br {
                    target: Some(0x20),
                    at: None,
                },
            ],
        ),
        (
            0x10,
            vec![assign(
                1,
                Expr::bin(BinOp::Add, Expr::reg(1, 64), Expr::Const(1)),
            )],
        ),
        (0x20, vec![brif(0x10)]),
        (0x30, vec![ret()]),
    ]);
    let nodes = structure(&ir).expect("structures");
    assert_eq!(
        count(&nodes, &|node| matches!(node, Node::While { .. })),
        1,
        "{nodes:#?}"
    );
    assert_eq!(gotos(&nodes), 0, "{nodes:#?}");
}

#[test]
fn a_block_entered_past_its_dominator_keeps_its_code() {
    // A loop entered both at its body (from 0x20) and at its test (from
    // 0x40): the test's one forward edge comes from 0x40, which does not
    // dominate it, so no branch inlines it.
    let ir = function(vec![
        (0x0, vec![brif(0x40)]),
        (
            0x20,
            vec![Stmt::Br {
                target: Some(0x60),
                at: None,
            }],
        ),
        (
            0x40,
            vec![
                assign(0, Expr::Const(2)),
                Stmt::Br {
                    target: Some(0x70),
                    at: None,
                },
            ],
        ),
        (0x60, vec![assign(0, Expr::Const(1))]),
        (0x70, vec![brif(0x60)]),
        (0x80, vec![ret()]),
    ]);
    let nodes = structure(&ir).expect("structures");
    assert_eq!(
        count(&nodes, &|node| matches!(node, Node::Stmt(Stmt::Ret { .. }))),
        1,
        "the return stays:\n{nodes:#?}"
    );
}

#[test]
fn a_shared_return_reads_in_place() {
    // if (..) goto out; r0 = 1; out: return r0
    let ir = function(vec![
        (0x0, vec![brif(0x20)]),
        (0x10, vec![assign(0, Expr::Const(1))]),
        (0x20, vec![ret()]),
    ]);
    let nodes = structure(&ir).expect("structures");
    assert_eq!(gotos(&nodes), 0, "{nodes:#?}");
}

#[test]
fn switch_values_sharing_a_case_enter_it_once() {
    // switch (r1) { case 0, 1: r0 = 1; } return r0
    let ir = function(vec![
        (
            0x0,
            vec![Stmt::Switch {
                index: Expr::reg(1, 64),
                cases: vec![(0, 0x10), (1, 0x10)],
                default: Some(0x20),
                at: None,
            }],
        ),
        (
            0x10,
            vec![
                assign(0, Expr::Const(1)),
                Stmt::Br {
                    target: Some(0x20),
                    at: None,
                },
            ],
        ),
        (0x20, vec![ret()]),
    ]);
    let nodes = structure(&ir).expect("structures");
    assert_eq!(gotos(&nodes), 0, "{nodes:#?}");
}

#[test]
fn an_inner_loop_ending_its_outer_body_leaves_to_it_by_break() {
    // for (;;) { if (r1 == r6) return; for (;;) { r2 += 1;
    //   if (r2 == r6) continue outer; if (r1 != r6) return; } }
    let ir = function(vec![
        (0x0, vec![assign(1, Expr::Const(0))]),
        (
            0x10,
            vec![Stmt::Brif {
                cond: Cond::Eq,
                lhs: Expr::reg(1, 64),
                rhs: Expr::reg(6, 64),
                target: 0x60,
                at: None,
            }],
        ),
        (
            0x20,
            vec![
                assign(2, Expr::bin(BinOp::Add, Expr::reg(2, 64), Expr::Const(1))),
                Stmt::Brif {
                    cond: Cond::Ne,
                    lhs: Expr::reg(2, 64),
                    rhs: Expr::reg(6, 64),
                    target: 0x40,
                    at: None,
                },
            ],
        ),
        (
            0x30,
            vec![Stmt::Br {
                target: Some(0x10),
                at: None,
            }],
        ),
        (0x40, vec![brif(0x20)]),
        (0x50, vec![ret()]),
        (0x60, vec![ret()]),
    ]);
    let nodes = crate::render::structure::structure_best(&ir);
    assert_eq!(gotos(&nodes), 0, "{nodes:#?}");
}

#[test]
fn a_switch_whose_arms_all_leave_its_loop_breaks_twice() {
    // for (;;) { r2 += 1; if (r2 == r6) continue;
    //   switch (r1) { case 0: r0 = 1; goto out; case 1: r0 = 2; goto out;
    //   case 2: continue; default: return; } }
    // out: a tail too long to copy.
    let tail: Vec<Stmt> = (0..8)
        .map(|offset| Stmt::Store {
            addr: Expr::bin(BinOp::Add, Expr::reg(7, 64), Expr::Const(offset * 8)),
            value: Expr::reg(0, 64),
            width: 8,
            at: None,
        })
        .chain(std::iter::once(ret()))
        .collect();
    let ir = function(vec![
        (0x0, vec![assign(2, Expr::Const(0))]),
        (
            0x10,
            vec![
                assign(2, Expr::bin(BinOp::Add, Expr::reg(2, 64), Expr::Const(1))),
                Stmt::Brif {
                    cond: Cond::Eq,
                    lhs: Expr::reg(2, 64),
                    rhs: Expr::reg(6, 64),
                    target: 0x10,
                    at: None,
                },
            ],
        ),
        (
            0x20,
            vec![Stmt::Switch {
                index: Expr::reg(1, 64),
                cases: vec![(0, 0x30), (1, 0x40), (2, 0x10)],
                default: Some(0x50),
                at: None,
            }],
        ),
        (
            0x30,
            vec![
                assign(0, Expr::Const(1)),
                Stmt::Br {
                    target: Some(0x60),
                    at: None,
                },
            ],
        ),
        (
            0x40,
            vec![
                assign(0, Expr::Const(2)),
                Stmt::Br {
                    target: Some(0x60),
                    at: None,
                },
            ],
        ),
        (0x50, vec![ret()]),
        (0x60, tail),
    ]);
    let nodes = crate::render::structure::structure_best(&ir);
    assert_eq!(gotos(&nodes), 0, "{nodes:#?}");
}

#[test]
fn a_loop_exit_sent_past_a_test_it_decided_meets_the_others_there() {
    // r4 = 0; if (r5 != r6) do { r4 += 1; if (r7 == r6) break; } while (r1 != r4);
    // if (r4 != r1) { ...; return; } then a tail too long to copy, which
    // the loop's end jumps to straight, knowing r4 == r1.
    let tail = |count: u64| -> Vec<Stmt> {
        (0..count)
            .map(|offset| Stmt::Store {
                addr: Expr::bin(BinOp::Add, Expr::reg(7, 64), Expr::Const(offset * 8)),
                value: Expr::reg(0, 64),
                width: 8,
                at: None,
            })
            .chain(std::iter::once(ret()))
            .collect()
    };
    let test = |cond: Cond, lhs: u16, rhs: u16, target: u64| Stmt::Brif {
        cond,
        lhs: Expr::reg(lhs, 64),
        rhs: Expr::reg(rhs, 64),
        target,
        at: None,
    };
    let ir = function(vec![
        (
            0x0,
            vec![assign(4, Expr::Const(0)), test(Cond::Eq, 5, 6, 0x50)],
        ),
        (
            0x10,
            vec![
                assign(4, Expr::bin(BinOp::Add, Expr::reg(4, 64), Expr::Const(1))),
                test(Cond::Eq, 7, 6, 0x50),
            ],
        ),
        (
            0x18,
            vec![assign(8, Expr::reg(4, 64)), test(Cond::Ne, 1, 4, 0x10)],
        ),
        (
            0x20,
            vec![Stmt::Br {
                target: Some(0x60),
                at: None,
            }],
        ),
        (0x50, vec![test(Cond::Eq, 4, 1, 0x60)]),
        (0x58, tail(7)),
        (0x60, tail(8)),
    ]);
    let nodes = crate::render::structure::structure_best(&ir);
    assert_eq!(gotos(&nodes), 0, "{nodes:#?}");
}

#[test]
fn a_test_that_completes_another_joins_it() {
    // if (r1 != r6 && r2 != r6) r0 = 1; else { r2 = ... = r6 = 2; }
    // then a tail too long to copy.
    let stores: Vec<Stmt> = (0..8)
        .map(|offset| Stmt::Store {
            addr: Expr::bin(BinOp::Add, Expr::reg(7, 64), Expr::Const(offset * 8)),
            value: Expr::reg(0, 64),
            width: 8,
            at: None,
        })
        .chain(std::iter::once(ret()))
        .collect();
    let fails = |lhs: u16| Stmt::Brif {
        cond: Cond::Eq,
        lhs: Expr::reg(lhs, 64),
        rhs: Expr::reg(6, 64),
        target: 0x30,
        at: None,
    };
    let ir = function(vec![
        (0x0, vec![fails(1)]),
        (0x10, vec![fails(2)]),
        (
            0x20,
            vec![
                assign(0, Expr::Const(1)),
                Stmt::Br {
                    target: Some(0x40),
                    at: None,
                },
            ],
        ),
        (
            0x30,
            (2..7).map(|index| assign(index, Expr::Const(2))).collect(),
        ),
        (0x40, stores),
    ]);
    let nodes = crate::render::structure::structure_best(&ir);
    assert_eq!(gotos(&nodes), 0, "{nodes:#?}");
}
