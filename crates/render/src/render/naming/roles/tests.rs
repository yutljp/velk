use super::*;
use velk_base::target::Isa;
use velk_ir::ir::{BinOp, CallOutput, RegRef, VARIABLE_BASE};
use velk_types::types::{AbiIssue, CType, CallKind, DeclaredSignature, Param};

fn assign(index: u16, value: Expr) -> Stmt {
    Stmt::Assign {
        dest: RegRef { index, width: 64 },
        value,
        at: None,
    }
}

fn call(ir: &FunctionIr, target: u64, args: Vec<Expr>, dest: u16) -> Stmt {
    Stmt::Call {
        abi: None,
        kind: CallKind::Invoke,
        target: Some(target),
        through: None,
        convention: ir.convention,
        args: Some(args),
        floats_named: true,
        outputs: vec![CallOutput {
            register: ir.convention.results()[0],
            dest: RegRef {
                index: dest,
                width: 64,
            },
        }],
        clobbers: None,
        via: None,
        at: None,
    }
}

fn signature(name: &str) -> DeclaredSignature {
    DeclaredSignature {
        params: vec![(name.to_owned(), CType::U64)],
        ret: CType::U64,
        variadic: false,
        abi: Err(AbiIssue::UnknownLayout),
    }
}

#[test]
fn known_calls_name_values_and_avoid_symbols() {
    let index = VARIABLE_BASE;
    let mut ir = FunctionIr::single_block(Isa::X86_64, vec![]);
    ir.params = vec![Param {
        index: 7,
        name: "a0".into(),
        ty: CType::pointer_to(CType::int(1, false)),
    }];
    ir.blocks[0].stmts = vec![
        call(&ir, 42, vec![Expr::reg(7, 64)], index),
        assign(
            index + 1,
            Expr::bin(BinOp::Add, Expr::reg(index, 64), Expr::reg(index, 64)),
        ),
        Stmt::Ret {
            value: Expr::reg(index + 1, 64),
            at: None,
        },
    ];
    let mut symbols = Symbols::default();
    symbols.functions.insert(42, "strlen".into());
    symbols.data.insert(99, "len".into());
    let text = crate::render::render(&ir, &[], &symbols, &[]);
    assert!(text.contains("*s)"), "{text}");
    assert!(text.contains("len_2 = strlen((const char *)s);"), "{text}");
    assert!(text.contains("len_2 +"), "{text}");
    ir.params[0].name = "text".into();
    let text = crate::render::render(&ir, &[], &symbols, &[]);
    assert!(text.contains("strlen((const char *)text)"), "{text}");
}

#[test]
fn conflicting_call_arguments_use_first_name() {
    let mut ir = FunctionIr::single_block(Isa::X86_64, vec![]);
    ir.params = vec![Param {
        index: 7,
        name: "a0".into(),
        ty: CType::pointer_to(CType::int(1, false)),
    }];
    ir.blocks[0].stmts = vec![
        call(&ir, 42, vec![Expr::reg(7, 64)], VARIABLE_BASE),
        call(&ir, 43, vec![Expr::reg(7, 64)], VARIABLE_BASE + 1),
        Stmt::Ret {
            value: Expr::Const(0),
            at: None,
        },
    ];
    let mut symbols = Symbols::default();
    symbols.functions.insert(42, "strlen".into());
    symbols.functions.insert(43, "free".into());
    assert_eq!(infer(&ir, &symbols).register(7), Some("s"));
    let text = crate::render::render(&ir, &[], &symbols, &[]);
    assert!(text.contains("strlen((const char *)s)"), "{text}");
    assert!(text.contains("free(s)"), "{text}");
}

#[test]
fn declared_and_library_prototypes_supply_parameter_names() {
    let mut ir = FunctionIr::single_block(Isa::X86_64, vec![]);
    ir.blocks[0].stmts = vec![
        call(&ir, 42, vec![Expr::reg(7, 64)], VARIABLE_BASE),
        call(&ir, 43, vec![Expr::reg(8, 64)], VARIABLE_BASE + 1),
        Stmt::Ret {
            value: Expr::Const(0),
            at: None,
        },
    ];
    ir.callee_signatures.insert(42, signature("hFile"));
    let mut symbols = Symbols::default();
    symbols.functions.insert(42, "read_handle".into());
    symbols.functions.insert(43, "ReadBuffer".into());
    symbols.library_prototypes.insert(
        "ReadBuffer".into(),
        velk_prototypes::prototypes::Prototype {
            params: vec![CType::U64],
            parameter_names: vec!["buffer".into()],
            ret: CType::U64,
            variadic: false,
            format: None,
            scans: false,
        },
    );
    let roles = infer(&ir, &symbols);
    assert_eq!(roles.register(7), Some("hFile"));
    assert_eq!(roles.register(8), Some("buffer"));
}

#[test]
fn cpp_unused_and_bundled_prototypes_supply_parameter_names() {
    let mut ir = FunctionIr::single_block(Isa::X86_64, vec![]);
    ir.params = (7..11)
        .map(|index| Param {
            index,
            name: format!("a{}", index - 7),
            ty: CType::U64,
        })
        .collect();
    ir.blocks[0].stmts = vec![
        call(&ir, 42, vec![Expr::reg(7, 64)], VARIABLE_BASE),
        call(&ir, 43, vec![Expr::reg(8, 64)], VARIABLE_BASE + 1),
        call(
            &ir,
            44,
            vec![Expr::reg(9, 64), Expr::reg(10, 64)],
            VARIABLE_BASE + 2,
        ),
        Stmt::Ret {
            value: Expr::Const(0),
            at: None,
        },
    ];
    let mut symbols = Symbols::default();
    symbols.functions.insert(42, "cpp_function".into());
    symbols.functions.insert(43, "unused_function".into());
    symbols.functions.insert(44, "setlocale".into());
    symbols.cpp_signatures.insert(42, signature("cppCount"));
    symbols.unused_parameters.insert(
        43,
        velk_prototypes::prototypes::Prototype {
            params: vec![CType::U64],
            parameter_names: vec!["unusedPath".into()],
            ret: CType::U64,
            variadic: false,
            format: None,
            scans: false,
        },
    );

    let roles = infer(&ir, &symbols);
    assert_eq!(roles.register(7), Some("cppCount"));
    assert_eq!(roles.register(8), Some("unusedPath"));
    assert_eq!(roles.register(9), Some("__category"));
    assert_eq!(roles.register(10), Some("__locale"));

    let text = crate::render::render(&ir, &[], &symbols, &[]);
    for name in ["cppCount", "unusedPath", "__category", "__locale"] {
        assert!(text.contains(name), "{text}");
    }
}

#[test]
fn unusable_parameter_names_are_rejected() {
    for name in ["", "a0", "v12", "local_4", "for", "1value", "not-a-name"] {
        assert_eq!(usable_parameter_name(name), None);
    }
    assert_eq!(usable_parameter_name("__fd"), Some("__fd"));
}

#[test]
fn prototype_names_reach_width_masked_arguments() {
    let mut ir = FunctionIr::single_block(Isa::X86_64, vec![]);
    ir.blocks[0].stmts = vec![
        call(
            &ir,
            42,
            vec![Expr::bin(
                BinOp::And,
                Expr::reg(7, 64),
                Expr::Const(0xffff_ffff),
            )],
            VARIABLE_BASE,
        ),
        Stmt::Ret {
            value: Expr::Const(0),
            at: None,
        },
    ];
    ir.callee_signatures.insert(42, signature("dwProcessId"));
    assert_eq!(
        infer(&ir, &Symbols::default()).register(7),
        Some("dwProcessId")
    );
}

#[test]
fn first_declared_parameter_name_wins_and_names_are_unique() {
    let first = VARIABLE_BASE;
    let second = first + 1;
    let mut ir = FunctionIr::single_block(Isa::X86_64, vec![]);
    ir.blocks[0].stmts = vec![
        assign(first, Expr::Const(1)),
        assign(second, Expr::Const(2)),
        call(
            &ir,
            42,
            vec![Expr::reg(first, 64), Expr::reg(second, 64)],
            first + 2,
        ),
        call(&ir, 43, vec![Expr::reg(first, 64)], first + 3),
        Stmt::Ret {
            value: Expr::Const(0),
            at: None,
        },
    ];
    ir.callee_signatures.insert(
        42,
        DeclaredSignature {
            params: vec![("handle".into(), CType::U64), ("handle".into(), CType::U64)],
            ret: CType::U64,
            variadic: false,
            abi: Err(AbiIssue::UnknownLayout),
        },
    );
    ir.callee_signatures.insert(43, signature("path"));
    let mut symbols = Symbols::default();
    symbols.functions.insert(42, "first_call".into());
    symbols.functions.insert(43, "second_call".into());
    assert_eq!(infer(&ir, &symbols).register(first), Some("handle"));
    assert_eq!(infer(&ir, &symbols).register(second), Some("handle"));

    let text = crate::render::render(&ir, &[], &symbols, &[]);
    assert!(text.contains("handle"), "{text}");
    assert!(text.contains("handle_2"), "{text}");
}

#[test]
fn repeated_return_assignments_use_result() {
    let index = VARIABLE_BASE;
    let ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![
            assign(index, Expr::Const(1)),
            assign(
                index,
                Expr::bin(BinOp::Add, Expr::reg(index, 64), Expr::Const(2)),
            ),
            Stmt::Ret {
                value: Expr::reg(index, 64),
                at: None,
            },
        ],
    );
    let text = crate::render::render(&ir, &[], &Symbols::default(), &[]);
    assert!(text.contains("uint64_t result = 1;"), "{text}");
    assert!(text.contains("return result + 2;"), "{text}");
}
#[test]
fn counted_register_and_stack_loops_use_i_in_printed_c() {
    use velk_ir::ir::{Block, Cond};
    for stack in [false, true] {
        let index = VARIABLE_BASE;
        let addr = Expr::bin(BinOp::Add, Expr::reg(4, 64), Expr::Const((-8i64) as u64));
        let read = || {
            if stack {
                Expr::Load {
                    addr: Box::new(addr.clone()),
                    width: 8,
                    signed: false,
                }
            } else {
                Expr::reg(index, 64)
            }
        };
        let set = |value| {
            if stack {
                Stmt::Store {
                    addr: addr.clone(),
                    width: 8,
                    value,
                    at: None,
                }
            } else {
                assign(index, value)
            }
        };
        let mut ir = FunctionIr::single_block(Isa::X86_64, vec![]);
        ir.blocks = vec![
            Block {
                start: 0,
                stmts: vec![
                    set(Expr::Const(0)),
                    Stmt::Br {
                        target: Some(10),
                        at: None,
                    },
                ],
            },
            Block {
                start: 10,
                stmts: vec![Stmt::Brif {
                    cond: Cond::Cc,
                    lhs: read(),
                    rhs: Expr::Const(10),
                    target: 30,
                    at: None,
                }],
            },
            Block {
                start: 20,
                stmts: vec![
                    set(Expr::bin(BinOp::Add, read(), Expr::Const(1))),
                    Stmt::Br {
                        target: Some(10),
                        at: None,
                    },
                ],
            },
            Block {
                start: 30,
                stmts: vec![Stmt::Ret {
                    value: Expr::Const(0),
                    at: None,
                }],
            },
        ];
        let text = crate::render::render(&ir, &[], &Symbols::default(), &[]);
        assert!(
            text.lines()
                .any(|line| line.trim_start().starts_with("for (") && line.contains("i = 0;")),
            "{text}"
        );
        assert!(text.contains("i++)"), "{text}");
    }
}

#[test]
fn a_parameter_is_named_from_a_loop_only_where_a_statement_steps_it() {
    use velk_ir::ir::{Block, Cond};

    let index = 7;
    let counting = |step: Expr| {
        let mut ir = FunctionIr::single_block(Isa::X86_64, vec![]);
        ir.blocks = vec![
            Block {
                start: 0,
                stmts: vec![
                    assign(index, Expr::Const(0)),
                    Stmt::Br {
                        target: Some(10),
                        at: None,
                    },
                ],
            },
            Block {
                start: 10,
                stmts: vec![Stmt::Brif {
                    cond: Cond::Cc,
                    lhs: Expr::reg(index, 64),
                    rhs: Expr::Const(10),
                    target: 30,
                    at: None,
                }],
            },
            Block {
                start: 20,
                stmts: vec![
                    assign(index, step),
                    Stmt::Br {
                        target: Some(10),
                        at: None,
                    },
                ],
            },
            Block {
                start: 30,
                stmts: vec![Stmt::Ret {
                    value: Expr::Const(0),
                    at: None,
                }],
            },
        ];
        ir.params = vec![Param {
            index,
            name: "a0".into(),
            ty: CType::int(8, true),
        }];
        ir
    };
    let mut stepped = counting(Expr::bin(BinOp::Add, Expr::reg(index, 64), Expr::Const(1)));
    name_parameters(&mut stepped, &Symbols::default());
    assert_eq!(stepped.params[0].name, "i");

    // Written twice, by nothing that reads it: the loops are not
    // found, and finding them would give no name either.
    let mut reset = counting(Expr::reg(8, 64));
    assert_eq!(
        infer(&reset, &Symbols::default()).register(index),
        infer_with_nodes(&reset, &Symbols::default(), &[]).register(index)
    );
    name_parameters(&mut reset, &Symbols::default());
    assert_eq!(reset.params[0].name, "a0");
}

#[test]
fn pointer_loop_values_do_not_receive_counter_names() {
    use crate::render::structure::Node;

    let index = 7;
    let init = assign(index, Expr::Const(0));
    let step = assign(
        index,
        Expr::bin(BinOp::Add, Expr::reg(index, 64), Expr::Const(1)),
    );
    let looped = Node::While {
        prefix: Vec::new(),
        cond: velk_ir::ir::Cond::Cc,
        lhs: Expr::reg(index, 64),
        rhs: Expr::Const(10),
        body: vec![Node::Stmt(step.clone())],
        at: None,
    };
    let nodes = vec![Node::Stmt(init.clone()), looped];
    let mut ir = FunctionIr::single_block(Isa::X86_64, vec![init, step]);
    ir.params = vec![Param {
        index,
        name: "a0".into(),
        ty: CType::pointer_to(CType::int(1, false)),
    }];
    assert_eq!(
        infer_with_nodes(&ir, &Symbols::default(), &nodes).register(index),
        None
    );

    ir.params.clear();
    assert_eq!(
        infer_with_nodes(&ir, &Symbols::default(), &nodes).register(index),
        Some("i")
    );

    let addr = Expr::bin(BinOp::Add, Expr::reg(4, 64), Expr::Const((-8i64) as u64));
    let load = || Expr::Load {
        addr: Box::new(addr.clone()),
        width: 8,
        signed: false,
    };
    let init = Stmt::Store {
        addr: addr.clone(),
        width: 8,
        value: Expr::reg(index, 64),
        at: None,
    };
    let step = Stmt::Store {
        addr: addr.clone(),
        width: 8,
        value: Expr::bin(BinOp::Add, load(), Expr::Const(1)),
        at: None,
    };
    let looped = Node::While {
        prefix: Vec::new(),
        cond: velk_ir::ir::Cond::Cc,
        lhs: load(),
        rhs: Expr::Const(10),
        body: vec![Node::Stmt(step.clone())],
        at: None,
    };
    let nodes = vec![Node::Stmt(init.clone()), looped];
    let mut ir = FunctionIr::single_block(Isa::X86_64, vec![init, step]);
    ir.params = vec![Param {
        index,
        name: "a0".into(),
        ty: CType::pointer_to(CType::int(1, false)),
    }];
    assert_eq!(
        infer_with_nodes(&ir, &Symbols::default(), &nodes).slot(&addr),
        None
    );
}

#[test]
fn counter_names_keep_unknown_integer_steps() {
    use crate::render::structure::Node;

    let index = VARIABLE_BASE;
    let init = assign(index, Expr::Const(0));
    let step = assign(
        index,
        Expr::bin(BinOp::Add, Expr::reg(index, 64), Expr::reg(8, 64)),
    );
    let looped = Node::While {
        prefix: Vec::new(),
        cond: velk_ir::ir::Cond::Cc,
        lhs: Expr::reg(index, 64),
        rhs: Expr::Const(10),
        body: vec![Node::Stmt(step.clone())],
        at: None,
    };
    let nodes = vec![Node::Stmt(init.clone()), looped];
    let ir = FunctionIr::single_block(Isa::X86_64, vec![init, step]);
    assert_eq!(
        infer_with_nodes(&ir, &Symbols::default(), &nodes).register(index),
        Some("i")
    );
}

#[test]
fn bit_shifts_and_binary_search_spans_are_not_counter_names() {
    use crate::render::structure::Node;

    let index = VARIABLE_BASE;
    for value in [
        Expr::bin(BinOp::Shr, Expr::reg(index, 64), Expr::Const(4)),
        Expr::bin(
            BinOp::Sub,
            Expr::reg(index, 64),
            Expr::bin(BinOp::Shr, Expr::reg(index, 64), Expr::Const(1)),
        ),
    ] {
        let init = assign(index, Expr::Const(0));
        let step = assign(index, value);
        let looped = Node::While {
            prefix: Vec::new(),
            cond: velk_ir::ir::Cond::Cc,
            lhs: Expr::reg(index, 64),
            rhs: Expr::Const(10),
            body: vec![Node::Stmt(step.clone())],
            at: None,
        };
        let nodes = vec![Node::Stmt(init.clone()), looped];
        let ir = FunctionIr::single_block(Isa::X86_64, vec![init, step]);
        assert_eq!(
            infer_with_nodes(&ir, &Symbols::default(), &nodes).register(index),
            None
        );
    }
}

#[test]
fn counter_names_accept_masked_constant_steps() {
    use crate::render::structure::Node;

    let index = VARIABLE_BASE;
    let init = assign(index, Expr::Const(0));
    let stepped = Expr::bin(
        BinOp::And,
        Expr::SignExtend {
            value: Box::new(Expr::bin(
                BinOp::Add,
                Expr::SignExtend {
                    value: Box::new(Expr::bin(
                        BinOp::And,
                        Expr::reg(index, 32),
                        Expr::reg(index + 1, 32),
                    )),
                    width: 4,
                },
                Expr::Const(1),
            )),
            width: 4,
        },
        Expr::Const(0xffff_ffff),
    );
    let step = assign(index, stepped);
    let looped = Node::While {
        prefix: Vec::new(),
        cond: velk_ir::ir::Cond::Cc,
        lhs: Expr::reg(index, 64),
        rhs: Expr::Const(10),
        body: vec![Node::Stmt(step.clone())],
        at: None,
    };
    let nodes = vec![Node::Stmt(init.clone()), looped];
    let ir = FunctionIr::single_block(Isa::X86_64, vec![init, step]);
    assert_eq!(
        infer_with_nodes(&ir, &Symbols::default(), &nodes).register(index),
        Some("i")
    );
}
