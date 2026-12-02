use super::{apply_chains, chain_is_available, equality_chain, recover_chains};
use velk_base::target::Isa;
use velk_eval::eval;
use velk_ir::ir::{Block, Cond, Expr, FunctionIr, Stmt};

/// `if (n <op> k) goto target; ...` over one 32-bit value, falling
/// through to a return of the block address.
fn chain(compares: &[(Cond, u64, u64)]) -> FunctionIr {
    let mut ir = FunctionIr::single_block(Isa::AArch64, Vec::new());
    ir.blocks.clear();
    for (position, (cond, k, target)) in compares.iter().enumerate() {
        ir.blocks.push(Block {
            start: position as u64 * 4,
            stmts: vec![Stmt::Brif {
                cond: *cond,
                lhs: Expr::reg(0, 32),
                rhs: Expr::Const(*k),
                target: *target,
                at: None,
            }],
        });
    }
    for start in [compares.len() as u64 * 4, 0x100, 0x200] {
        ir.blocks.push(Block {
            start,
            stmts: vec![Stmt::Ret {
                value: Expr::Const(start),
                at: None,
            }],
        });
    }
    ir
}

#[test]
fn rebuilds_equality_tests_as_a_switch() {
    let chains = recover_chains(&chain(&[(Cond::Eq, 0, 0x100), (Cond::Eq, 1, 0x200)]));
    let [switch] = chains.as_slice() else {
        panic!("one switch");
    };
    assert_eq!(switch.cases, vec![(0, 0x100), (1, 0x200)]);
    assert_eq!(switch.default, Some(8));
}

#[test]
fn a_range_test_wider_than_its_cases_is_no_switch() {
    // `n <= 0` also takes every negative value, which no case covers.
    let ir = chain(&[(Cond::Le, 0, 0x100), (Cond::Ne, 1, 0x200)]);
    assert!(recover_chains(&ir).is_empty());
}

fn dispatch(values: &[u64], width: u8, mixed: bool) -> FunctionIr {
    let mut ir = FunctionIr::single_block(Isa::AArch64, Vec::new());
    ir.blocks.clear();
    let body = |position: usize| Block {
        start: 0x10000 + position as u64 * 0x20,
        stmts: vec![
            Stmt::Store {
                addr: Expr::Const(0x1000),
                value: Expr::Const(position as u64 + 11),
                width: 8,
                at: None,
            },
            Stmt::Ret {
                value: Expr::Const(position as u64 + 11),
                at: None,
            },
        ],
    };
    let mut later = Vec::new();
    for (position, value) in values.iter().enumerate() {
        let inverse = mixed && position % 2 == 1;
        let next = if position + 1 == values.len() {
            0x8000
        } else {
            (position as u64 + 1) * 0x20
        };
        ir.blocks.push(Block {
            start: position as u64 * 0x20,
            stmts: vec![Stmt::Brif {
                cond: if inverse { Cond::Ne } else { Cond::Eq },
                lhs: Expr::reg(0, width),
                rhs: Expr::Const(*value),
                target: if inverse { next } else { body(position).start },
                at: None,
            }],
        });
        if inverse {
            ir.blocks.push(body(position));
        } else {
            later.push(body(position));
        }
    }
    ir.blocks.push(Block {
        start: 0x8000,
        stmts: vec![
            Stmt::Store {
                addr: Expr::Const(0x1000),
                value: Expr::Const(99),
                width: 8,
                at: None,
            },
            Stmt::Ret {
                value: Expr::Const(99),
                at: None,
            },
        ],
    });
    ir.blocks.extend(later);
    ir
}

fn equality_only(ir: &FunctionIr) -> Option<super::ChainSwitch> {
    let positions = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    equality_chain(ir, 0, &positions, &velk_ir::ir::cfg::predecessor_counts(ir))
}

fn compare_dispatch(ir: &FunctionIr, values: &[u64], width: u8, inputs: &[u64]) {
    let chains = recover_chains(ir);
    assert_eq!(chains.len(), 1);
    assert_eq!(chains[0].cases.len(), values.len());
    let mut rewritten = ir.clone();
    apply_chains(&mut rewritten, &chains);
    let nodes = crate::render::structure::structure_best(ir);
    let lowered = crate::render::structure::lower::lower(ir, &nodes);
    for input in inputs {
        let registers = [(0, *input), (1, 17)];
        let setup = eval::Setup {
            seed: 123,
            convention: eval::Convention {
                arguments: &[0],
                clobbered: &[],
            },
            registers: &registers,
            memory: &[(0x1000, 777), (0x1010, 888)],
            step_limit: 4096,
        };
        let original = eval::run(ir, &setup);
        let eval::Outcome::Return {
            value,
            calls,
            memory,
        } = &original
        else {
            panic!("{original:?}")
        };
        let discriminant = if width == 32 {
            *input & 0xffff_ffff
        } else {
            *input
        };
        let expected = values
            .iter()
            .position(|value| *value == discriminant)
            .map_or(99, |position| position as u64 + 11);
        assert_eq!(*value, expected, "input {input:#x}");
        for offset in 0..8 {
            assert_eq!(memory[&(0x1000 + offset)], (expected >> (8 * offset)) as u8);
        }
        let head_call = matches!(ir.blocks[0].stmts.first(), Some(Stmt::Call { .. }));
        assert_eq!(
            calls,
            &if head_call {
                vec![eval::Call {
                    target: Some(0x123),
                    arguments: vec![17],
                }]
            } else {
                Vec::new()
            }
        );
        for offset in 0..8 {
            let expected = if head_call { 123_u64 } else { 888 };
            assert_eq!(memory[&(0x1010 + offset)], (expected >> (8 * offset)) as u8);
        }
        assert_eq!(
            eval::run(&rewritten, &setup),
            original,
            "rewritten {input:#x}"
        );
        assert_eq!(
            eval::run(&lowered, &setup),
            original,
            "structured {input:#x}: {nodes:#?}"
        );
    }
}

#[test]
fn sparse_equality_dispatch_keeps_gaps_and_narrow_input_bits() {
    let values = [1, 1000, 10000];
    compare_dispatch(
        &dispatch(&values, 32, false),
        &values,
        32,
        &[
            0,
            1,
            2,
            999,
            1000,
            1001,
            9999,
            10000,
            10001,
            u64::MAX,
            0x1234_5678_0000_03e8,
        ],
    );
    let mut masked = dispatch(&values, 32, false);
    for block in &mut masked.blocks {
        if let Some(Stmt::Brif { lhs, .. }) = block.stmts.last_mut() {
            *lhs = Expr::bin(
                velk_ir::ir::BinOp::And,
                Expr::reg(0, 64),
                Expr::Const(0xffff_ffff),
            );
        }
    }
    compare_dispatch(
        &masked,
        &values,
        32,
        &[1, 1000, 10000, 0x1234_5678_0000_03e8, u64::MAX],
    );
}

#[test]
fn sparse_inequality_continuations_keep_their_original_default() {
    let values = [1, 1000, 10000, 100000];
    compare_dispatch(
        &dispatch(&values, 64, true),
        &values,
        64,
        &[0, 1, 1000, 10000, 100000, 999, 1001, u64::MAX],
    );
    let values = [1000, 10000];
    compare_dispatch(
        &dispatch(&values, 32, true),
        &values,
        32,
        &[0, 999, 1000, 1001, 9999, 10000, 10001],
    );
}

#[test]
fn sparse_dispatch_preserves_all_head_effects() {
    let values = [1, 1000, 10000];
    let mut ir = dispatch(&values, 64, false);
    ir.blocks[0].stmts.insert(
        0,
        Stmt::Store {
            addr: Expr::Const(0x1010),
            value: Expr::Const(123),
            width: 8,
            at: None,
        },
    );
    ir.blocks[0].stmts.insert(
        0,
        Stmt::Call {
            kind: velk_types::types::CallKind::Invoke,
            target: Some(0x123),
            through: None,
            convention: velk_types::types::Convention::Aapcs64,
            args: Some(vec![Expr::reg(1, 64)]),
            floats_named: false,
            abi: None,
            outputs: velk_ir::ir::fallback_call_outputs(
                velk_types::types::Convention::Aapcs64,
                Some(velk_types::types::Registers(0)),
            ),
            clobbers: Some(velk_types::types::Registers(0)),
            via: None,
            at: None,
        },
    );
    compare_dispatch(&ir, &values, 64, &[0, 1, 1000, 10000, u64::MAX]);
    let mut after = ir.clone();
    apply_chains(&mut after, &recover_chains(&ir));
    assert_eq!(
        format!("{:?}", &after.blocks[0].stmts[..2]),
        format!("{:?}", &ir.blocks[0].stmts[..2])
    );
}

#[test]
fn sparse_dispatch_keeps_all_64_bit_case_patterns() {
    let values = [1, 1 << 63, u64::MAX];
    compare_dispatch(
        &dispatch(&values, 64, true),
        &values,
        64,
        &[
            0,
            1,
            2,
            (1 << 63) - 1,
            1 << 63,
            (1 << 63) + 1,
            u64::MAX - 1,
            u64::MAX,
        ],
    );
}

#[test]
fn sparse_dispatch_keeps_shared_case_bodies() {
    let mut ir = dispatch(&[1, 1000, 10000], 64, false);
    let Stmt::Brif { target, .. } = &mut ir.blocks[1].stmts[0] else {
        unreachable!()
    };
    *target = 0x10000;
    let chains = recover_chains(&ir);
    assert_eq!(chains.len(), 1);
    assert_eq!(
        chains[0].cases,
        vec![(1, 0x10000), (1000, 0x10000), (10000, 0x10040)]
    );
    let mut after = ir.clone();
    apply_chains(&mut after, &chains);
    let nodes = crate::render::structure::structure_best(&ir);
    let lowered = crate::render::structure::lower::lower(&ir, &nodes);
    for input in [0, 1, 1000, 10000, u64::MAX] {
        let registers = [(0, input)];
        let setup = eval::Setup {
            seed: 123,
            convention: eval::Convention {
                arguments: &[0],
                clobbered: &[],
            },
            registers: &registers,
            memory: &[],
            step_limit: 1000,
        };
        let original = eval::run(&ir, &setup);
        let eval::Outcome::Return { value, .. } = original else {
            panic!("{original:?}")
        };
        assert_eq!(
            value,
            match input {
                1 | 1000 => 11,
                10000 => 13,
                _ => 99,
            }
        );
        assert_eq!(eval::run(&after, &setup), original);
        assert_eq!(eval::run(&lowered, &setup), original);
    }
}

#[test]
fn sparse_dispatch_has_a_test_count_bound_instead_of_a_value_span_bound() {
    for (count, accepted) in [(256, true), (257, false)] {
        let values: Vec<_> = (0..count).map(|index| index * 1000).collect();
        assert_eq!(
            equality_only(&dispatch(&values, 64, false)).is_some(),
            accepted
        );
    }
}

#[test]
fn sparse_dispatch_does_not_remove_effectful_or_shared_continuations() {
    let original = dispatch(&[1, 1000, 10000], 64, false);
    for effect in [
        Stmt::Store {
            addr: Expr::Const(0x1000),
            value: Expr::Const(12),
            width: 8,
            at: None,
        },
        Stmt::Assign {
            dest: velk_ir::ir::RegRef {
                index: 0,
                width: 64,
            },
            value: Expr::Const(1000),
            at: None,
        },
        Stmt::Call {
            kind: velk_types::types::CallKind::Invoke,
            target: Some(0x123),
            through: None,
            convention: velk_types::types::Convention::Aapcs64,
            args: Some(Vec::new()),
            floats_named: false,
            abi: None,
            outputs: velk_ir::ir::fallback_call_outputs(
                velk_types::types::Convention::Aapcs64,
                None,
            ),
            clobbers: None,
            via: None,
            at: None,
        },
    ] {
        let mut ir = original.clone();
        ir.blocks[1].stmts.insert(0, effect);
        assert!(equality_only(&ir).is_none());
    }
    let mut ir = original;
    ir.blocks.push(Block {
        start: 0x20000,
        stmts: vec![Stmt::Br {
            target: Some(0x20),
            at: None,
        }],
    });
    assert!(equality_only(&ir).is_none());
}

#[test]
fn sparse_dispatch_rejects_cycles_duplicate_cases_and_missing_targets() {
    let original = dispatch(&[1, 1000, 10000], 64, false);
    for target in [0, 0x20, 0xdead] {
        let mut ir = original.clone();
        let Stmt::Brif {
            target: destination,
            ..
        } = &mut ir.blocks[0].stmts[0]
        else {
            unreachable!()
        };
        *destination = target;
        assert!(equality_only(&ir).is_none());
    }
    assert!(equality_only(&dispatch(&[1, 1, 10000], 64, false)).is_none());
    let mut ir = dispatch(&[1, 1000], 64, true);
    let Stmt::Brif { target, .. } = &mut ir.blocks[1].stmts[0] else {
        unreachable!()
    };
    *target = 0;
    assert!(equality_only(&ir).is_none());
}

#[test]
fn sparse_dispatch_requires_one_pure_integer_register() {
    let original = dispatch(&[1, 1000, 10000], 32, false);
    for lhs in [
        Expr::reg(1, 32),
        Expr::reg(0, 64),
        Expr::Load {
            addr: Box::new(Expr::reg(0, 64)),
            width: 4,
            signed: false,
        },
    ] {
        let mut ir = original.clone();
        for block in &mut ir.blocks {
            if let Some(Stmt::Brif { lhs: value, .. }) = block.stmts.last_mut() {
                *value = lhs.clone();
            }
        }
        if matches!(
            lhs,
            Expr::Reg { index: 1, .. } | Expr::Reg { width: 64, .. }
        ) {
            let Stmt::Brif { lhs, .. } = &mut ir.blocks[0].stmts[0] else {
                unreachable!()
            };
            *lhs = Expr::reg(0, 32);
        }
        assert!(equality_only(&ir).is_none());
    }
    assert!(equality_only(&dispatch(&[1, 0x8000_0000], 32, false)).is_none());
    let mut ir = original;
    let Stmt::Brif { cond, .. } = &mut ir.blocks[0].stmts[0] else {
        unreachable!()
    };
    *cond = Cond::Gt;
    assert!(equality_only(&ir).is_none());
}

#[test]
fn dispatch_recovery_keeps_the_implicit_entry_before_effectful_reentry() {
    for terminate_default in [false, true] {
        let test = |cond, value, target| Stmt::Brif {
            cond,
            lhs: Expr::reg(0, 64),
            rhs: Expr::Const(value),
            target,
            at: None,
        };
        let finish = |start, value| Block {
            start,
            stmts: vec![
                Stmt::Store {
                    addr: Expr::Const(0x1010),
                    value: Expr::Const(value),
                    width: 8,
                    at: None,
                },
                Stmt::Ret {
                    value: Expr::Const(value),
                    at: None,
                },
            ],
        };
        let mut effect = vec![Stmt::Store {
            addr: Expr::Const(0x1000),
            width: 8,
            value: Expr::bin(
                velk_ir::ir::BinOp::Add,
                Expr::Load {
                    addr: Box::new(Expr::Const(0x1000)),
                    width: 8,
                    signed: false,
                },
                Expr::Const(1),
            ),
            at: None,
        }];
        if terminate_default {
            effect.push(Stmt::Assign {
                dest: velk_ir::ir::RegRef {
                    index: 0,
                    width: 64,
                },
                value: Expr::Const(10000),
                at: None,
            });
        }
        effect.push(Stmt::Br {
            target: Some(0x30),
            at: None,
        });
        let mut ir = FunctionIr::single_block(Isa::AArch64, Vec::new());
        ir.blocks = vec![
            Block {
                start: 0,
                stmts: vec![test(Cond::Eq, 1, 0x50)],
            },
            Block {
                start: 0x10,
                stmts: vec![test(Cond::Eq, 1000, 0x60)],
            },
            Block {
                start: 0x20,
                stmts: effect,
            },
            Block {
                start: 0x30,
                stmts: vec![test(Cond::Ne, 10000, 0)],
            },
            finish(0x40, 13),
            finish(0x50, 11),
            finish(0x60, 12),
        ];
        assert_eq!(velk_ir::ir::cfg::predecessor_counts(&ir).get(&0), Some(&1));
        let chains = recover_chains(&ir);
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].blocks, [0, 0x10]);
        let mut rewritten = ir.clone();
        apply_chains(&mut rewritten, &chains);
        assert_eq!(rewritten.blocks[0].start, 0);
        let nodes = crate::render::structure::structure_best(&ir);
        let lowered = crate::render::structure::lower::lower(&ir, &nodes);
        let inputs: &[u64] = if terminate_default {
            &[1, 1000, 10000, 7]
        } else {
            &[1, 1000, 10000]
        };
        for input in inputs {
            let registers = [(0, *input)];
            let setup = eval::Setup {
                seed: 123,
                convention: eval::Convention {
                    arguments: &[0],
                    clobbered: &[],
                },
                registers: &registers,
                memory: &[(0x1000, 0), (0x1010, 0)],
                step_limit: 1000,
            };
            let value = match input {
                1 => 11,
                1000 => 12,
                _ => 13,
            };
            let count = u64::from(!matches!(input, 1 | 1000));
            let memory = [(0x1000, count), (0x1010, value)]
                .into_iter()
                .flat_map(|(address, word)| {
                    word.to_le_bytes()
                        .into_iter()
                        .enumerate()
                        .map(move |(offset, byte)| (address + offset as u64, byte))
                })
                .collect();
            let expected = eval::Outcome::Return {
                value,
                calls: Vec::new(),
                memory,
            };
            assert_eq!(eval::run(&ir, &setup), expected, "original {input}");
            assert_eq!(eval::run(&rewritten, &setup), expected, "rewritten {input}");
            assert_eq!(
                eval::run(&lowered, &setup),
                expected,
                "structured {input}: {nodes:#?}"
            );
        }
    }
}

#[test]
fn dispatch_candidates_cannot_overlap_or_remove_the_entry() {
    let accepted = super::ChainSwitch {
        block_start: 0x20,
        index: Expr::reg(0, 64),
        cases: vec![(1, 0x100), (1000, 0x200)],
        default: Some(0x300),
        blocks: vec![0x20, 0x30],
    };
    assert!(!chain_is_available(&[0x40, 0x20], 0x40, 0, &[accepted]));
    assert!(!chain_is_available(&[0x40, 0], 0x40, 0, &[]));
    assert!(chain_is_available(&[0, 0x10], 0, 0, &[]));
    assert!(chain_is_available(&[0x40, 0x50], 0x40, 0, &[]));
}
