use super::*;
use velk_base::target::Isa;
use velk_eval::eval;
use velk_ir::ir::{Block, RegRef};
use velk_types::types::{Convention, StackParam};

fn at(register: u16, offset: i64) -> Expr {
    address(register, offset)
}

fn load(offset: i64, width: u8) -> Expr {
    Expr::Load {
        addr: Box::new(at(31, offset)),
        width,
        signed: false,
    }
}

fn assign(index: u16, value: Expr) -> Stmt {
    Stmt::Assign {
        dest: RegRef { index, width: 64 },
        value,
        at: None,
    }
}

fn function(stmts: Vec<Stmt>) -> FunctionIr {
    let mut ir = FunctionIr::single_block(Isa::AArch64, stmts);
    ir.convention = Convention::Aapcs64;
    ir.stack_params = (0..3)
        .map(|slot| StackParam {
            offset: slot * 8,
            size: 8,
            name: format!("a{slot}"),
            ty: if slot == 1 { CType::I64 } else { CType::U64 },
            position: slot as usize,
        })
        .collect();
    ir
}

fn outcome(ir: &FunctionIr, root: u16) -> eval::Outcome {
    eval::run(
        ir,
        &eval::Setup {
            seed: 13,
            convention: eval::Convention {
                arguments: &[],
                clobbered: &[],
            },
            registers: &[(root, eval::STACK_TOP)],
            memory: &[
                (eval::STACK_TOP, 0x7766_5544_3322_1100),
                (eval::STACK_TOP + 8, 0xffee_ddcc_bbaa_9988),
                (eval::STACK_TOP + 16, 0x0123_4567_89ab_cdef),
            ],
            step_limit: 1000,
        },
    )
}

#[test]
fn stack_parameter_names_avoid_c_keywords_and_existing_suffixes() {
    for name in [
        "true",
        "false",
        "nullptr",
        "typeof",
        "static_assert",
        "thread_local",
        "alignas",
        "alignof",
        "constexpr",
    ] {
        let mut ir = function(vec![Stmt::Ret {
            value: load(4, 8),
            at: None,
        }]);
        ir.name = Some("stack_keyword".to_owned());
        ir.stack_params[0].name = name.to_owned();
        ir.stack_params[1].name = format!("{name}_2");
        let code = crate::render::render(&ir, &[], &crate::render::Symbols::default(), &[]);
        assert!(code.contains(&format!("uint64_t {name}_3")), "{code}");
    }
}

#[test]
fn held_parameter_addresses_keep_reads_before_writes_without_an_array() {
    let held = velk_ir::ir::VARIABLE_BASE;
    let saved = held + 1;
    let indirect = || Expr::Load {
        addr: Box::new(Expr::reg(held, 64)),
        width: 8,
        signed: false,
    };
    let written = 0x0123_4567_89ab_cdef;
    let original = function(vec![
        assign(held, at(31, 8)),
        assign(saved, indirect()),
        Stmt::Store {
            addr: Expr::reg(held, 64),
            value: Expr::Const(written),
            width: 8,
            at: None,
        },
        Stmt::Store {
            addr: Expr::Const(0x1000),
            value: indirect(),
            width: 8,
            at: None,
        },
        Stmt::Ret {
            value: Expr::reg(saved, 64),
            at: None,
        },
    ]);
    let expected = eval::Outcome::Return {
        value: 0xffee_ddcc_bbaa_9988,
        calls: Vec::new(),
        memory: written
            .to_le_bytes()
            .into_iter()
            .enumerate()
            .map(|(byte, value)| (0x1000 + byte as u64, value))
            .collect(),
    };
    assert_eq!(outcome(&original, u16::MAX), expected);
    let mut normalized = original.clone();
    assert!(prepare(&mut normalized).is_none());
    assert_eq!(outcome(&normalized, u16::MAX), expected);
    assert_eq!(normalized.stack_params, original.stack_params);
    assert!(
        !normalized.blocks[0]
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, Stmt::Assign { dest, .. } if dest.index == held))
    );
    let code = crate::render::render(&original, &[], &super::super::Symbols::default(), &[]);
    assert!(!code.contains("incoming_bytes"), "{code}");
    assert!(!code.contains("(sp"), "{code}");
}

#[test]
fn held_scalar_parts_preserve_signed_extension_without_an_array() {
    let held = velk_ir::ir::VARIABLE_BASE;
    for signed in [false, true] {
        let original = function(vec![
            assign(held, at(31, 8)),
            Stmt::Ret {
                value: Expr::Load {
                    addr: Box::new(at(held, 4)),
                    width: 4,
                    signed,
                },
                at: None,
            },
        ]);
        let expected = eval::Outcome::Return {
            value: if signed {
                (0xffee_ddccu32 as i32) as i64 as u64
            } else {
                0xffee_ddcc
            },
            calls: Vec::new(),
            memory: Default::default(),
        };
        assert_eq!(outcome(&original, u16::MAX), expected);
        let mut normalized = original.clone();
        assert!(prepare(&mut normalized).is_none());
        assert_eq!(outcome(&normalized, u16::MAX), expected);
        let code = crate::render::render(&original, &[], &super::super::Symbols::default(), &[]);
        assert!(!code.contains("incoming_bytes"), "{code}");
        assert!(!code.contains("(sp"), "{code}");
    }
}

#[test]
fn held_and_current_frame_addresses_keep_distinct_offsets_without_an_array() {
    let held = velk_ir::ir::VARIABLE_BASE;
    let original = function(vec![
        assign(held, at(31, 8)),
        assign(31, at(31, 8)),
        Stmt::Ret {
            value: Expr::bin(
                BinOp::Xor,
                Expr::Load {
                    addr: Box::new(Expr::reg(held, 64)),
                    width: 8,
                    signed: false,
                },
                load(8, 8),
            ),
            at: None,
        },
    ]);
    let expected = eval::Outcome::Return {
        value: 0xffee_ddcc_bbaa_9988 ^ 0x0123_4567_89ab_cdef,
        calls: Vec::new(),
        memory: Default::default(),
    };
    assert_eq!(outcome(&original, u16::MAX), expected);
    let mut normalized = original;
    assert!(prepare(&mut normalized).is_none());
    assert_eq!(outcome(&normalized, u16::MAX), expected);
    assert_eq!(normalized.blocks[0].stmts.len(), 1);
}

#[test]
fn unbound_wide_or_escaping_held_accesses_do_not_commit() {
    let held = velk_ir::ir::VARIABLE_BASE;
    let indirect = |width| Expr::Load {
        addr: Box::new(Expr::reg(held, 64)),
        width,
        signed: false,
    };
    for stmts in [
        vec![
            assign(held, at(31, 24)),
            Stmt::Ret {
                value: indirect(8),
                at: None,
            },
        ],
        vec![
            assign(held, at(31, 24)),
            Stmt::Store {
                addr: Expr::reg(held, 64),
                value: Expr::Const(17),
                width: 8,
                at: None,
            },
            Stmt::Ret {
                value: indirect(8),
                at: None,
            },
        ],
        vec![
            assign(held, at(31, 0)),
            Stmt::Ret {
                value: indirect(16),
                at: None,
            },
        ],
        vec![
            assign(held, at(31, 0)),
            Stmt::Ret {
                value: Expr::reg(held, 64),
                at: None,
            },
        ],
    ] {
        let mut ir = function(stmts);
        let before = format!("{ir:?}");
        assert!(prepare(&mut ir).is_none());
        assert_eq!(format!("{ir:?}"), before);
    }
}

#[test]
fn crossing_reads_and_overlapping_writes_preserve_all_words() {
    for width in [2, 4, 8] {
        let original = function(vec![
            Stmt::Store {
                addr: at(31, 7),
                value: load(4, width),
                width,
                at: None,
            },
            Stmt::Store {
                addr: Expr::Const(0x1000),
                value: load(0, 8),
                width: 8,
                at: None,
            },
            Stmt::Store {
                addr: Expr::Const(0x1008),
                value: load(8, 8),
                width: 8,
                at: None,
            },
            Stmt::Store {
                addr: Expr::Const(0x1010),
                value: load(16, 8),
                width: 8,
                at: None,
            },
            Stmt::Ret {
                value: load(4, 8),
                at: None,
            },
        ]);
        let mut rewritten = original.clone();
        let plan = prepare(&mut rewritten).expect("complete raw words");
        assert_eq!(
            outcome(&original, plan.register),
            outcome(&rewritten, plan.register)
        );
        assert_eq!(rewritten.stack_params, original.stack_params);
        assert!(rewritten.declared_signature.is_none());
    }
}

#[test]
fn frame_and_held_addresses_are_normalized_at_their_uses() {
    let held = velk_ir::ir::VARIABLE_BASE;
    let original = function(vec![
        assign(
            31,
            Expr::bin(BinOp::Sub, Expr::reg(31, 64), Expr::Const(32)),
        ),
        assign(29, Expr::reg(31, 64)),
        assign(held, at(29, 36)),
        assign(31, at(31, 16)),
        Stmt::Ret {
            value: Expr::Load {
                addr: Box::new(Expr::reg(held, 64)),
                width: 8,
                signed: false,
            },
            at: None,
        },
    ]);
    let mut rewritten = original.clone();
    let plan = prepare(&mut rewritten).unwrap();
    assert_eq!(
        outcome(&original, plan.register),
        outcome(&rewritten, plan.register)
    );
    assert_eq!(rewritten.blocks[0].stmts.len(), 1);
}

#[test]
fn the_same_address_text_at_different_frame_heights_is_not_conflated() {
    let original = function(vec![
        assign(velk_ir::ir::VARIABLE_BASE, load(4, 8)),
        assign(31, at(31, 8)),
        Stmt::Ret {
            value: Expr::bin(
                BinOp::Xor,
                Expr::reg(velk_ir::ir::VARIABLE_BASE, 64),
                load(4, 8),
            ),
            at: None,
        },
    ]);
    let mut rewritten = original.clone();
    let plan = prepare(&mut rewritten).unwrap();
    assert!(plan.accesses.contains(&(4, 8)));
    assert!(plan.accesses.contains(&(12, 8)));
    assert_eq!(
        outcome(&original, plan.register),
        outcome(&rewritten, plan.register)
    );
}

fn diamond(write_right: bool) -> FunctionIr {
    let store = || Stmt::Store {
        addr: at(31, 8),
        value: Expr::Const(17),
        width: 8,
        at: None,
    };
    let mut ir = function(Vec::new());
    ir.stack_params.truncate(1);
    ir.blocks = vec![
        Block {
            start: 0,
            stmts: vec![Stmt::Brif {
                cond: velk_ir::ir::Cond::Eq,
                lhs: Expr::reg(0, 64),
                rhs: Expr::Const(0),
                target: 20,
                at: None,
            }],
        },
        Block {
            start: 10,
            stmts: vec![
                store(),
                Stmt::Br {
                    target: Some(30),
                    at: None,
                },
            ],
        },
        Block {
            start: 20,
            stmts: if write_right {
                vec![
                    store(),
                    Stmt::Br {
                        target: Some(30),
                        at: None,
                    },
                ]
            } else {
                vec![Stmt::Br {
                    target: Some(30),
                    at: None,
                }]
            },
        },
        Block {
            start: 30,
            stmts: vec![Stmt::Ret {
                value: load(4, 8),
                at: None,
            }],
        },
    ];
    ir
}

#[test]
fn unseeded_bytes_require_initialization_on_every_path() {
    assert!(prepare(&mut diamond(true)).is_some());
    let mut partial = diamond(false);
    let before = format!("{partial:?}");
    assert!(prepare(&mut partial).is_none());
    assert_eq!(format!("{partial:?}"), before);
    let mut stored = function(vec![
        Stmt::Store {
            addr: at(31, 4),
            value: Expr::Const(0x8877_6655_4433_2211),
            width: 8,
            at: None,
        },
        Stmt::Ret {
            value: load(4, 8),
            at: None,
        },
    ]);
    stored.stack_params.clear();
    let original = stored.clone();
    let plan = prepare(&mut stored).unwrap();
    assert!(plan.parameters.is_empty());
    assert_eq!(
        outcome(&original, plan.register),
        outcome(&stored, plan.register)
    );
}

#[test]
fn held_origins_merge_only_when_their_offsets_agree() {
    let held = velk_ir::ir::VARIABLE_BASE;
    for right in [4, 12] {
        let mut ir = function(Vec::new());
        ir.blocks = vec![
            Block {
                start: 0,
                stmts: vec![Stmt::Brif {
                    cond: velk_ir::ir::Cond::Eq,
                    lhs: Expr::reg(0, 64),
                    rhs: Expr::Const(0),
                    target: 20,
                    at: None,
                }],
            },
            Block {
                start: 10,
                stmts: vec![
                    assign(held, at(31, 4)),
                    Stmt::Br {
                        target: Some(30),
                        at: None,
                    },
                ],
            },
            Block {
                start: 20,
                stmts: vec![
                    assign(held, at(31, right)),
                    Stmt::Br {
                        target: Some(30),
                        at: None,
                    },
                ],
            },
            Block {
                start: 30,
                stmts: vec![Stmt::Ret {
                    value: Expr::Load {
                        addr: Box::new(Expr::reg(held, 64)),
                        width: 8,
                        signed: false,
                    },
                    at: None,
                }],
            },
        ];
        assert_eq!(prepare(&mut ir).is_some(), right == 4);
    }
}

#[test]
fn invalid_storage_bounds_and_address_uses_leave_the_ir_unchanged() {
    let cases = [
        vec![Stmt::Ret {
            value: load(-1, 8),
            at: None,
        }],
        vec![Stmt::Ret {
            value: load(508, 8),
            at: None,
        }],
        vec![Stmt::Ret {
            value: load(4, 3),
            at: None,
        }],
        vec![
            Stmt::Store {
                addr: Expr::Const(0x1000),
                value: at(31, 4),
                width: 8,
                at: None,
            },
            Stmt::Ret {
                value: load(4, 8),
                at: None,
            },
        ],
        vec![
            assign(
                31,
                Expr::bin(BinOp::Sub, Expr::reg(31, 64), Expr::reg(0, 64)),
            ),
            Stmt::Ret {
                value: load(4, 8),
                at: None,
            },
        ],
        vec![
            assign(velk_ir::ir::VARIABLE_BASE, Expr::reg(31, 32)),
            Stmt::Ret {
                value: load(4, 8),
                at: None,
            },
        ],
    ];
    for stmts in cases {
        let mut ir = function(stmts);
        let before = format!("{ir:?}");
        assert!(prepare(&mut ir).is_none());
        assert_eq!(format!("{ir:?}"), before);
    }
    for ty in [CType::U32, CType::Named("unknown".to_owned())] {
        let mut ir = function(vec![Stmt::Ret {
            value: load(4, 8),
            at: None,
        }]);
        ir.stack_params[1].ty = ty;
        assert!(prepare(&mut ir).is_none());
    }
}

#[test]
fn known_value_only_calls_survive_but_frame_arguments_do_not() {
    let call = |argument| Stmt::Call {
        kind: velk_types::types::CallKind::Invoke,
        target: Some(0x4000),
        through: None,
        convention: Convention::Aapcs64,
        args: Some(vec![argument]),
        outputs: velk_ir::ir::fallback_call_outputs(Convention::Aapcs64, None),
        clobbers: None,
        floats_named: false,
        abi: None,
        via: None,
        at: None,
    };
    let original = function(vec![
        call(load(4, 8)),
        Stmt::Ret {
            value: load(8, 8),
            at: None,
        },
    ]);
    let mut rewritten = original.clone();
    let plan = prepare(&mut rewritten).unwrap();
    assert_eq!(
        outcome(&original, plan.register),
        outcome(&rewritten, plan.register)
    );
    assert!(matches!(rewritten.blocks[0].stmts[0], Stmt::Call { .. }));
    let mut escaping = function(vec![
        call(at(31, 4)),
        Stmt::Ret {
            value: load(4, 8),
            at: None,
        },
    ]);
    assert!(prepare(&mut escaping).is_none());
    for overwrite in [false, true] {
        let mut stmts = vec![assign(10, at(31, 4)), call(Expr::Const(7))];
        if overwrite {
            stmts.push(assign(10, Expr::Const(0x1000)));
        }
        stmts.push(assign(velk_ir::ir::VARIABLE_BASE, load(4, 8)));
        stmts.push(Stmt::Ret {
            value: Expr::Load {
                addr: Box::new(Expr::reg(10, 64)),
                width: 8,
                signed: false,
            },
            at: None,
        });
        assert_eq!(prepare(&mut function(stmts)).is_some(), overwrite);
    }
}

#[test]
fn hidden_call_reads_reject_frame_addresses_and_unknown_origins() {
    let call = |floats_named| Stmt::Call {
        kind: velk_types::types::CallKind::Invoke,
        target: Some(0x4000),
        through: None,
        convention: Convention::Aapcs64,
        args: Some(vec![]),
        outputs: velk_ir::ir::fallback_call_outputs(Convention::Aapcs64, None),
        clobbers: None,
        floats_named,
        abi: None,
        via: None,
        at: None,
    };
    for (register, floats_named) in [(8, true), (32, false)] {
        for overwritten in [false, true] {
            let mut stmts = vec![assign(register, at(31, 4))];
            if overwritten {
                stmts.push(assign(register, Expr::Const(0x1000)));
            }
            stmts.extend([
                call(floats_named),
                Stmt::Ret {
                    value: load(4, 8),
                    at: None,
                },
            ]);
            let mut ir = function(stmts);
            let before = format!("{ir:?}");
            assert_eq!(prepare(&mut ir).is_some(), overwritten);
            if !overwritten {
                assert_eq!(format!("{ir:?}"), before);
            }
        }
    }
    let mut ir = function(Vec::new());
    ir.blocks = vec![
        Block {
            start: 0,
            stmts: vec![Stmt::Brif {
                cond: velk_ir::ir::Cond::Eq,
                lhs: Expr::reg(0, 64),
                rhs: Expr::Const(0),
                target: 20,
                at: None,
            }],
        },
        Block {
            start: 10,
            stmts: vec![
                assign(8, at(31, 4)),
                Stmt::Br {
                    target: Some(30),
                    at: None,
                },
            ],
        },
        Block {
            start: 20,
            stmts: vec![
                assign(8, at(31, 12)),
                Stmt::Br {
                    target: Some(30),
                    at: None,
                },
            ],
        },
        Block {
            start: 30,
            stmts: vec![
                call(true),
                Stmt::Ret {
                    value: load(4, 8),
                    at: None,
                },
            ],
        },
    ];
    let before = format!("{ir:?}");
    assert!(prepare(&mut ir).is_none());
    assert_eq!(format!("{ir:?}"), before);
}

#[test]
fn hidden_call_reads_also_reject_mapped_frame_origins() {
    let variable = velk_ir::ir::VARIABLE_BASE;
    let call = |floats_named| Stmt::Call {
        kind: velk_types::types::CallKind::Invoke,
        target: Some(0x4000),
        through: None,
        convention: Convention::Aapcs64,
        args: Some(vec![]),
        outputs: velk_ir::ir::fallback_call_outputs(Convention::Aapcs64, None),
        clobbers: None,
        floats_named,
        abi: None,
        via: None,
        at: None,
    };
    for (physical, floats_named) in [(8, true), (32, false)] {
        for overwritten in [false, true] {
            let mut stmts = vec![assign(variable, at(31, 4))];
            if overwritten {
                stmts.push(assign(variable, Expr::Const(0x1000)));
            }
            stmts.extend([
                call(floats_named),
                Stmt::Ret {
                    value: load(4, 8),
                    at: None,
                },
            ]);
            let mut ir = function(stmts);
            ir.variable_registers.insert(variable, physical);
            let before = format!("{ir:?}");
            assert_eq!(prepare(&mut ir).is_some(), overwritten);
            if !overwritten {
                assert_eq!(format!("{ir:?}"), before);
            }
        }
    }
    let mut ir = function(Vec::new());
    ir.variable_registers.insert(variable, 8);
    ir.blocks = vec![
        Block {
            start: 0,
            stmts: vec![Stmt::Brif {
                cond: velk_ir::ir::Cond::Eq,
                lhs: Expr::reg(0, 64),
                rhs: Expr::Const(0),
                target: 20,
                at: None,
            }],
        },
        Block {
            start: 10,
            stmts: vec![
                assign(variable, at(31, 4)),
                Stmt::Br {
                    target: Some(30),
                    at: None,
                },
            ],
        },
        Block {
            start: 20,
            stmts: vec![
                assign(variable, at(31, 12)),
                Stmt::Br {
                    target: Some(30),
                    at: None,
                },
            ],
        },
        Block {
            start: 30,
            stmts: vec![
                call(true),
                Stmt::Ret {
                    value: load(4, 8),
                    at: None,
                },
            ],
        },
    ];
    let before = format!("{ir:?}");
    assert!(prepare(&mut ir).is_none());
    assert_eq!(format!("{ir:?}"), before);
    let mut old_alias = function(vec![
        assign(variable, at(31, 4)),
        assign(8, Expr::Const(0x1000)),
        call(true),
        Stmt::Ret {
            value: load(4, 8),
            at: None,
        },
    ]);
    old_alias.variable_registers.insert(variable, 8);
    assert!(prepare(&mut old_alias).is_none());
}
