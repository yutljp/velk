use super::{block_successors_with_exceptions, successors};
use crate::ir::{Block, Expr, FunctionIr, Stmt};
use velk_base::target::Isa;
use velk_types::types::Convention;

#[test]
fn cyclic_edges_match_start_map_dispatch() {
    use crate::ir::Cond;
    use std::collections::{HashMap, HashSet};
    let branches = vec![
        Vec::new(),
        vec![Stmt::Br {
            target: None,
            at: None,
        }],
        vec![Stmt::Br {
            target: Some(8),
            at: None,
        }],
        vec![Stmt::Br {
            target: Some(99),
            at: None,
        }],
        vec![Stmt::Brif {
            cond: Cond::Eq,
            lhs: Expr::reg(0, 64),
            rhs: Expr::Const(0),
            target: 8,
            at: None,
        }],
        vec![Stmt::BrifFlags {
            cond: Cond::Eq,
            target: 99,
            at: None,
        }],
        vec![Stmt::Switch {
            index: Expr::reg(0, 64),
            cases: vec![(0, 8), (1, 8), (2, 99)],
            default: Some(0),
            at: None,
        }],
        vec![Stmt::Ret {
            value: Expr::Const(0),
            at: None,
        }],
        vec![Stmt::Trap { at: None }],
        vec![Stmt::BrIndirect {
            target: Expr::reg(0, 64),
            at: None,
        }],
    ];
    for starts in [[0, 8, 16], [0, 0, 8], [8, 0, 8]] {
        let index: HashMap<u64, usize> = starts
            .into_iter()
            .enumerate()
            .map(|(position, start)| (start, position))
            .collect();
        for first in &branches {
            for second in &branches {
                for third in &branches {
                    let blocks = vec![
                        Block {
                            start: starts[0],
                            stmts: first.clone(),
                        },
                        Block {
                            start: starts[1],
                            stmts: second.clone(),
                        },
                        Block {
                            start: starts[2],
                            stmts: third.clone(),
                        },
                    ];
                    let mut successors = Vec::new();
                    for block in &blocks {
                        let mut next = Vec::new();
                        match block.stmts.last() {
                            Some(Stmt::Brif { target, .. })
                            | Some(Stmt::BrifFlags { target, .. }) => {
                                if let Some(target) = index.get(target) {
                                    next.push(*target);
                                }
                                next.push(
                                    index
                                        .get(&block.start)
                                        .map(|position| position + 1)
                                        .unwrap_or_default(),
                                );
                            }
                            Some(Stmt::Br {
                                target: Some(target),
                                ..
                            }) => {
                                if let Some(target) = index.get(target) {
                                    next.push(*target);
                                }
                            }
                            Some(Stmt::Switch { cases, default, .. }) => {
                                for (_, target) in cases {
                                    if let Some(target) = index.get(target) {
                                        next.push(*target);
                                    }
                                }
                                if let Some(target) = default
                                    && let Some(target) = index.get(target)
                                {
                                    next.push(*target);
                                }
                            }
                            Some(Stmt::Ret { .. })
                            | Some(Stmt::BrIndirect { .. })
                            | Some(Stmt::Trap { .. }) => {}
                            _ => {
                                if let Some(position) = index.get(&block.start) {
                                    next.push(position + 1);
                                }
                            }
                        }
                        next.retain(|position| *position < blocks.len());
                        let mut actual = super::normal_successors(
                            block.stmts.last(),
                            index.get(&block.start).map(|position| position + 1),
                            |address| index.get(&address).copied(),
                            super::UnknownBranch::Fallthrough,
                        );
                        actual.retain(|position| *position < blocks.len());
                        assert_eq!(actual, next);
                        successors.push(next);
                    }
                    let mut expected = HashSet::new();
                    for start in 0..blocks.len() {
                        let mut seen = HashSet::new();
                        let mut work = successors[start].clone();
                        while let Some(next) = work.pop() {
                            if next == start {
                                expected.insert(start);
                                break;
                            }
                            if seen.insert(next) {
                                work.extend(successors[next].iter().copied());
                            }
                        }
                    }
                    let mut ir = FunctionIr::single_block(Isa::X86_64, Vec::new());
                    ir.blocks = blocks;
                    assert_eq!(super::cyclic_blocks(&ir), expected);
                }
            }
        }
    }
}

#[test]
fn normal_edge_order_and_unknown_branch_policies() {
    let mut blocks = vec![
        Block {
            start: 0,
            stmts: vec![Stmt::Switch {
                index: Expr::reg(0, 64),
                cases: vec![(0, 16), (1, 8), (2, 16), (3, 99)],
                default: Some(8),
                at: None,
            }],
        },
        Block {
            start: 8,
            stmts: Vec::new(),
        },
        Block {
            start: 16,
            stmts: Vec::new(),
        },
    ];
    assert_eq!(super::block_successors(&blocks, 0), vec![2, 1, 2, 1]);
    for branch in [
        Stmt::Br {
            target: None,
            at: None,
        },
        Stmt::BrIndirect {
            target: Expr::reg(0, 64),
            at: None,
        },
    ] {
        let direct = matches!(branch, Stmt::Br { .. });
        blocks[0].stmts = vec![branch];
        assert_eq!(
            super::block_successors(&blocks, 0),
            if direct { vec![1] } else { vec![] }
        );
        assert_eq!(
            super::normal_successors(
                blocks[0].stmts.last(),
                Some(1),
                |address| blocks.iter().position(|block| block.start == address),
                super::UnknownBranch::Stop,
            ),
            Vec::<usize>::new()
        );
    }
}

fn call() -> Stmt {
    Stmt::Call {
        kind: velk_types::types::CallKind::Invoke,
        target: Some(0x1000),
        through: None,
        convention: Convention::Aapcs64,
        args: Some(Vec::new()),
        floats_named: true,
        abi: None,
        outputs: crate::ir::fallback_call_outputs(Convention::Aapcs64, None),
        clobbers: None,
        via: None,
        at: None,
    }
}

#[test]
fn protected_ranges_cover_each_call_block_and_have_half_open_ends() {
    let blocks: Vec<_> = [0, 8, 16, 24, 32]
        .into_iter()
        .map(|start| Block {
            start,
            stmts: vec![call()],
        })
        .collect();
    let pads = [(32, vec![(8, 24)])];
    for (index, expected) in [(0, vec![]), (1, vec![4]), (2, vec![4]), (3, vec![])] {
        let edges = block_successors_with_exceptions(&blocks, index, &pads);
        assert_eq!(edges.exceptional, expected);
        assert!(!edges.unknown_exceptional);
    }
    let mut ir = FunctionIr::single_block(Isa::AArch64, Vec::new());
    ir.blocks = blocks;
    ir.landing_pads = pads.to_vec();
    assert_eq!(successors(&ir, 1), vec![2, 4]);
}

#[test]
fn unknown_normal_and_exception_targets_are_independent() {
    for branch in [
        Stmt::Br {
            target: None,
            at: None,
        },
        Stmt::BrIndirect {
            target: Expr::reg(1, 64),
            at: None,
        },
    ] {
        let blocks = [
            Block {
                start: 0,
                stmts: vec![branch],
            },
            Block {
                start: 8,
                stmts: Vec::new(),
            },
        ];
        let edges = block_successors_with_exceptions(&blocks, 0, &[]);
        assert!(edges.normal.is_empty());
        assert!(edges.unknown_normal);
        assert!(!edges.unknown_exceptional);
    }
    let blocks = [Block {
        start: 0,
        stmts: vec![call()],
    }];
    let edges = block_successors_with_exceptions(&blocks, 0, &[(16, vec![(0, 4)])]);
    assert!(!edges.unknown_normal);
    assert!(edges.unknown_exceptional);
    assert!(edges.exceptional.is_empty());
}

#[test]
fn opaque_protected_blocks_keep_the_exception_edge() {
    let blocks = [
        Block {
            start: 0,
            stmts: vec![Stmt::Unsupported {
                at: None,
                text: "opaque".to_owned(),
                writes: Some(Vec::new()),
            }],
        },
        Block {
            start: 8,
            stmts: vec![Stmt::Ret {
                value: Expr::Const(0),
                at: None,
            }],
        },
    ];
    assert_eq!(
        block_successors_with_exceptions(&blocks, 0, &[(8, vec![(0, 8)])]).exceptional,
        vec![1]
    );
    let known = [Block {
        start: 0,
        stmts: vec![Stmt::Store {
            addr: Expr::Const(0),
            value: Expr::Const(0),
            width: 8,
            at: None,
        }],
    }];
    let edges = block_successors_with_exceptions(&known, 0, &[(8, vec![(0, 8)])]);
    assert!(edges.exceptional.is_empty());
    assert!(!edges.unknown_exceptional);
}
