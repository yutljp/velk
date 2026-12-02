use super::{Object, Source, prepare};
use velk_base::target::Isa;
use velk_ir::ir::{BinOp, Block, Expr, FunctionIr, RegRef, Stmt, VARIABLE_BASE};

fn object(source: Source) -> Object {
    Object {
        name: "value".to_owned(),
        size: 32,
        source,
        output: false,
        defined_bits: vec![(0, 256)],
    }
}

fn assign(index: u16, value: Expr) -> Stmt {
    Stmt::Assign {
        dest: RegRef { index, width: 64 },
        value,
        at: None,
    }
}

fn at(index: u16, offset: i64) -> Expr {
    Expr::bin(BinOp::Add, Expr::reg(index, 64), Expr::Const(offset as u64))
}

fn load(index: u16, offset: i64) -> Expr {
    Expr::Load {
        addr: Box::new(at(index, offset)),
        width: 8,
        signed: false,
    }
}

#[test]
fn indirect_addresses_use_the_copied_object_after_register_reuse() {
    let alias = VARIABLE_BASE;
    let mut ir = FunctionIr::single_block(
        Isa::AArch64,
        vec![
            assign(alias, at(0, 8)),
            assign(0, Expr::Const(7)),
            Stmt::Ret {
                value: Expr::bin(BinOp::Add, load(alias, 8), Expr::reg(0, 64)),
                at: None,
            },
        ],
    );
    ir.variable_registers.insert(alias, 0);
    let bindings = prepare(&mut ir, &[object(Source::Register(0))]).unwrap();
    assert_eq!(ir.blocks[0].stmts.len(), 2);
    let Stmt::Ret {
        value: Expr::Bin { lhs, rhs, .. },
        ..
    } = &ir.blocks[0].stmts[1]
    else {
        panic!("{}", ir.render());
    };
    assert_eq!(lhs.as_ref(), &load(bindings[0].register, 16));
    assert_eq!(rhs.as_ref(), &Expr::reg(0, 64));
}

#[test]
fn stack_object_aliases_keep_entry_offsets_across_stack_adjustments() {
    let sp = velk_arch::arch::stack_pointer(Isa::X86_64);
    let alias = VARIABLE_BASE;
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![
            assign(alias, at(sp, 8)),
            assign(sp, at(sp, -16)),
            Stmt::Store {
                addr: at(sp, 0),
                value: Expr::Const(9),
                width: 8,
                at: None,
            },
            Stmt::Ret {
                value: load(alias, 24),
                at: None,
            },
        ],
    );
    let bindings = prepare(&mut ir, &[object(Source::Stack(8))]).unwrap();
    assert_eq!(ir.blocks[0].stmts.len(), 3);
    let Stmt::Store { addr, .. } = &ir.blocks[0].stmts[1] else {
        panic!("{}", ir.render());
    };
    assert_eq!(addr, &Expr::reg(sp, 64));
    let Stmt::Ret { value, .. } = &ir.blocks[0].stmts[2] else {
        panic!("{}", ir.render());
    };
    assert_eq!(value, &load(bindings[0].register, 24));
}

#[test]
fn pointer_values_and_out_of_bounds_accesses_reject_transactionally() {
    for value in [
        Expr::reg(0, 64),
        Expr::bin(BinOp::And, Expr::reg(0, 64), Expr::Const(255)),
        load(0, 25),
        load(0, -1),
    ] {
        let mut ir = FunctionIr::single_block(Isa::AArch64, vec![Stmt::Ret { value, at: None }]);
        let before = ir.render();
        assert!(prepare(&mut ir, &[object(Source::Register(0))]).is_none());
        assert_eq!(ir.render(), before);
        assert!(ir.params.is_empty());
    }
}

#[test]
fn pointer_stores_and_partial_pointer_copies_are_rejected() {
    let cases = [
        vec![Stmt::Store {
            addr: Expr::Const(0x1000),
            value: Expr::reg(0, 64),
            width: 8,
            at: None,
        }],
        vec![Stmt::Assign {
            dest: RegRef {
                index: VARIABLE_BASE,
                width: 32,
            },
            value: Expr::reg(0, 32),
            at: None,
        }],
    ];
    for stmts in cases {
        let mut ir = FunctionIr::single_block(Isa::AArch64, stmts);
        assert!(prepare(&mut ir, &[object(Source::Register(0))]).is_none());
    }
}

#[test]
fn differing_pointer_origins_at_a_join_are_rejected_when_read() {
    let alias = VARIABLE_BASE;
    let mut ir = FunctionIr::single_block(
        Isa::AArch64,
        vec![Stmt::Brif {
            cond: velk_ir::ir::Cond::Eq,
            lhs: Expr::reg(1, 64),
            rhs: Expr::Const(0),
            target: 0x20,
            at: None,
        }],
    );
    ir.blocks.extend([
        Block {
            start: 0x10,
            stmts: vec![
                assign(alias, at(0, 8)),
                Stmt::Br {
                    target: Some(0x30),
                    at: None,
                },
            ],
        },
        Block {
            start: 0x20,
            stmts: vec![
                assign(alias, at(0, 16)),
                Stmt::Br {
                    target: Some(0x30),
                    at: None,
                },
            ],
        },
        Block {
            start: 0x30,
            stmts: vec![Stmt::Ret {
                value: load(alias, 0),
                at: None,
            }],
        },
    ]);
    assert!(prepare(&mut ir, &[object(Source::Register(0))]).is_none());
}

#[test]
fn only_an_output_objects_unmodified_address_may_be_a_return_echo() {
    let mut output = object(Source::Register(0));
    output.output = true;
    let mut ir = FunctionIr::single_block(
        Isa::AArch64,
        vec![
            Stmt::Store {
                addr: at(0, 0),
                value: Expr::Const(1),
                width: 8,
                at: None,
            },
            Stmt::Store {
                addr: at(0, 8),
                value: Expr::Const(2),
                width: 8,
                at: None,
            },
            Stmt::Store {
                addr: at(0, 16),
                value: Expr::Const(3),
                width: 8,
                at: None,
            },
            Stmt::Store {
                addr: at(0, 24),
                value: Expr::Const(9),
                width: 8,
                at: None,
            },
            Stmt::Ret {
                value: Expr::reg(0, 64),
                at: None,
            },
        ],
    );
    assert!(prepare(&mut ir, &[output]).is_some());
    assert!(matches!(
        ir.blocks[0].stmts.last(),
        Some(Stmt::Ret {
            value: Expr::Const(0),
            ..
        })
    ));
}

#[test]
fn overlapping_stack_objects_and_cross_boundary_accesses_are_rejected() {
    let sp = velk_arch::arch::stack_pointer(Isa::X86_64);
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![Stmt::Ret {
            value: load(sp, 4),
            at: None,
        }],
    );
    assert!(prepare(&mut ir, &[object(Source::Stack(8))]).is_none());
    assert!(
        prepare(
            &mut ir,
            &[object(Source::Stack(8)), object(Source::Stack(16))]
        )
        .is_none()
    );
}

#[test]
fn output_objects_require_writes_on_every_return_path() {
    let mut output = object(Source::Register(0));
    output.output = true;
    let mut ir = FunctionIr::single_block(
        Isa::AArch64,
        vec![
            Stmt::Store {
                addr: at(0, 0),
                value: Expr::Const(1),
                width: 8,
                at: None,
            },
            Stmt::Ret {
                value: Expr::reg(0, 64),
                at: None,
            },
        ],
    );
    assert!(prepare(&mut ir, &[output]).is_none());
}

#[test]
fn output_reads_before_writes_and_input_padding_reads_are_rejected() {
    let mut output = object(Source::Register(0));
    output.output = true;
    let mut ir = FunctionIr::single_block(
        Isa::AArch64,
        vec![
            assign(VARIABLE_BASE, load(0, 0)),
            Stmt::Store {
                addr: at(0, 0),
                value: Expr::Const(1),
                width: 8,
                at: None,
            },
            Stmt::Store {
                addr: at(0, 8),
                value: Expr::Const(2),
                width: 8,
                at: None,
            },
            Stmt::Store {
                addr: at(0, 16),
                value: Expr::Const(3),
                width: 8,
                at: None,
            },
            Stmt::Store {
                addr: at(0, 24),
                value: Expr::Const(4),
                width: 8,
                at: None,
            },
            Stmt::Ret {
                value: Expr::reg(0, 64),
                at: None,
            },
        ],
    );
    assert!(prepare(&mut ir, &[output]).is_none());
    let mut input = object(Source::Register(0));
    input.defined_bits = vec![(0, 32), (64, 64)];
    let mut ir = FunctionIr::single_block(
        Isa::AArch64,
        vec![Stmt::Ret {
            value: load(0, 0),
            at: None,
        }],
    );
    assert!(prepare(&mut ir, &[input]).is_none());
}

#[test]
fn object_accesses_require_supported_scalar_widths() {
    for source in [Source::Register(0), Source::Stack(8)] {
        let address = match source {
            Source::Register(index) => Expr::reg(index, 64),
            Source::Stack(offset) => at(velk_arch::arch::stack_pointer(Isa::AArch64), offset),
        };
        for width in [1, 2, 3, 4, 5, 6, 7, 8, 9, 16] {
            let supported = matches!(width, 1 | 2 | 4 | 8);
            let cases = [
                vec![Stmt::Ret {
                    value: Expr::Load {
                        addr: Box::new(address.clone()),
                        width,
                        signed: false,
                    },
                    at: None,
                }],
                vec![
                    Stmt::Store {
                        addr: address.clone(),
                        value: Expr::Const(7),
                        width,
                        at: None,
                    },
                    Stmt::Ret {
                        value: Expr::Const(0),
                        at: None,
                    },
                ],
            ];
            for stmts in cases {
                let mut ir = FunctionIr::single_block(Isa::AArch64, stmts);
                let before = ir.render();
                assert_eq!(prepare(&mut ir, &[object(source)]).is_some(), supported);
                if !supported {
                    assert_eq!(ir.render(), before);
                    assert!(ir.params.is_empty());
                }
            }
        }
    }
}

#[test]
fn output_initialization_intersects_both_sides_of_a_diamond() {
    for second_written in [false, true] {
        let mut output = object(Source::Register(0));
        output.output = true;
        output.size = 8;
        output.defined_bits = vec![(0, 64)];
        let store = Stmt::Store {
            addr: Expr::reg(0, 64),
            value: Expr::Const(7),
            width: 8,
            at: None,
        };
        let mut ir = FunctionIr::single_block(
            Isa::AArch64,
            vec![Stmt::Brif {
                cond: velk_ir::ir::Cond::Eq,
                lhs: Expr::reg(1, 64),
                rhs: Expr::Const(0),
                target: 0x20,
                at: None,
            }],
        );
        let mut second = Vec::new();
        if second_written {
            second.push(store.clone());
        }
        second.push(Stmt::Br {
            target: Some(0x30),
            at: None,
        });
        ir.blocks.extend([
            Block {
                start: 0x10,
                stmts: vec![
                    store,
                    Stmt::Br {
                        target: Some(0x30),
                        at: None,
                    },
                ],
            },
            Block {
                start: 0x20,
                stmts: second,
            },
            Block {
                start: 0x30,
                stmts: vec![Stmt::Ret {
                    value: Expr::reg(0, 64),
                    at: None,
                }],
            },
        ]);
        assert_eq!(prepare(&mut ir, &[output]).is_some(), second_written);
    }
}
