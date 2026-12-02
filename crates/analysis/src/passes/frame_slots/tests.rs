use super::settle;
use velk_base::target::Isa;
use velk_ir::ir::{BinOp, Expr, FunctionIr, RegRef, Stmt};

#[test]
fn rounding_the_stack_pointer_moves_it_by_what_the_entry_alignment_fixes() {
    use super::{Stack, Step};
    use velk_types::types::EntryAlignment;
    let stack = |isa, alignment: Option<(u64, u64)>| {
        let mut ir = FunctionIr::single_block(isa, Vec::new());
        ir.entry_alignment =
            alignment.map(|(residue, modulus)| EntryAlignment { residue, modulus });
        Stack::of(&ir)
    };
    let sp = |isa| velk_arch::arch::stack_pointer(isa);
    let with =
        |isa, op, constant: u64| Expr::bin(op, Expr::reg(sp(isa), 64), Expr::Const(constant));
    let round = |isa, bytes: u64| with(isa, BinOp::And, bytes.wrapping_neg());
    let called = stack(Isa::X86_64, Some((8, 16)));
    // After `push rbp` the stack pointer is aligned already; one slot
    // lower it is 8 past a multiple of 16.
    assert_eq!(called.step(-8, &round(Isa::X86_64, 16)), Step::Moves(-8));
    assert_eq!(called.step(-16, &round(Isa::X86_64, 16)), Step::Moves(-24));
    // The kernel's entry leaves it aligned: past the argument count it is not.
    let entered = stack(Isa::X86_64, Some((0, 16)));
    assert_eq!(entered.step(8, &round(Isa::X86_64, 16)), Step::Moves(0));
    // A mask finer than what is known, or nothing known.
    assert_eq!(called.step(-8, &round(Isa::X86_64, 32)), Step::Unknown);
    assert_eq!(
        stack(Isa::X86_64, None).step(-8, &round(Isa::X86_64, 16)),
        Step::Unknown
    );
    assert_eq!(
        called.step(0, &with(Isa::X86_64, BinOp::Sub, 24)),
        Step::Moves(-24)
    );
    assert_eq!(
        called.step(0, &with(Isa::X86_64, BinOp::Add, 8)),
        Step::Moves(8)
    );
    assert_eq!(
        called.step(0, &with(Isa::X86_64, BinOp::Or, 8)),
        Step::Unknown
    );
    assert_eq!(called.step(0, &Expr::reg(5, 64)), Step::Other);
    // A 32-bit mask keeps a 32-bit address's high half.
    let i386 = stack(Isa::I386, Some((0, 4)));
    assert_eq!(
        i386.step(-6, &with(Isa::I386, BinOp::And, 0xffff_fffc)),
        Step::Moves(-8)
    );
    assert_eq!(
        i386.step(-8, &with(Isa::I386, BinOp::And, 0xffff_fff0)),
        Step::Unknown
    );
}

#[test]
fn a_frame_with_stores_through_pointers_settles() {
    const RSP: u16 = 4;
    let at = |offset: i64| Expr::bin(BinOp::Add, Expr::reg(RSP, 64), Expr::Const(offset as u64));
    let load = |offset: i64| Expr::Load {
        addr: Box::new(at(offset)),
        width: 8,
        signed: false,
    };
    // rsp -= 0x10; [rsp] = rdi; *(uint8_t *)[rsp] = 1; rsp += 0x10; ret
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![
            Stmt::Assign {
                dest: RegRef {
                    index: RSP,
                    width: 64,
                },
                value: at(-0x10),
                at: None,
            },
            Stmt::Store {
                addr: at(0),
                value: Expr::reg(7, 64),
                width: 8,
                at: None,
            },
            Stmt::Store {
                addr: load(0),
                value: Expr::Const(1),
                width: 1,
                at: None,
            },
            Stmt::Assign {
                dest: RegRef {
                    index: RSP,
                    width: 64,
                },
                value: at(0x10),
                at: None,
            },
            Stmt::Ret {
                value: Expr::reg(0, 64),
                at: None,
            },
        ],
    );
    settle(&mut ir);
    let stmts = &ir.blocks[0].stmts;
    assert!(
        !stmts
            .iter()
            .any(|stmt| matches!(stmt, Stmt::Assign { dest, .. } if dest.index == RSP)),
        "the adjustments go:\n{}",
        ir.render()
    );
    // The pointer's slot reads at its entry-frame offset, where it was stored.
    assert!(
        stmts.iter().any(
            |stmt| matches!(stmt, Stmt::Store { addr: Expr::Load { addr, .. }, .. }
            if **addr == at(-0x10))
        ),
        "{}",
        ir.render()
    );
}

#[test]
fn locals_addressed_through_the_frame_pointer_settle() {
    const RSP: u16 = 4;
    const RBP: u16 = 5;
    let at = |base: u16, offset: i64| {
        Expr::bin(BinOp::Add, Expr::reg(base, 64), Expr::Const(offset as u64))
    };
    let assign = |index, value| Stmt::Assign {
        dest: RegRef { index, width: 64 },
        value,
        at: None,
    };
    let slot = |offset| Expr::Load {
        addr: Box::new(at(RBP, offset)),
        width: 4,
        signed: false,
    };
    // push rbp; mov rbp, rsp; [rbp-4] = edi; eax = [rbp-4]; pop rbp; ret
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![
            assign(RSP, at(RSP, -8)),
            Stmt::Store {
                addr: Expr::reg(RSP, 64),
                value: Expr::reg(RBP, 64),
                width: 8,
                at: None,
            },
            assign(RBP, Expr::reg(RSP, 64)),
            Stmt::Store {
                addr: at(RBP, -4),
                value: Expr::reg(7, 32),
                width: 4,
                at: None,
            },
            assign(0, slot(-4)),
            assign(
                RBP,
                Expr::Load {
                    addr: Box::new(Expr::reg(RSP, 64)),
                    width: 8,
                    signed: false,
                },
            ),
            assign(RSP, at(RSP, 8)),
            Stmt::Ret {
                value: Expr::reg(0, 64),
                at: None,
            },
        ],
    );

    settle(&mut ir);

    let reads_rbp = ir.blocks[0].stmts.iter().any(|stmt| {
        velk_ir::ir::visit::statement_registers(stmt)
            .1
            .contains(&RBP)
    });
    assert!(!reads_rbp, "{}", ir.render());
}

#[test]
fn a_landing_pad_reads_its_call_sites_frame_through_the_frame_pointer() {
    const RSP: u16 = 4;
    const RBP: u16 = 5;
    let at = |base: u16, offset: i64| {
        Expr::bin(BinOp::Add, Expr::reg(base, 64), Expr::Const(offset as u64))
    };
    let assign = |index, value| Stmt::Assign {
        dest: RegRef { index, width: 64 },
        value,
        at: None,
    };
    let call = Stmt::Call {
        kind: velk_types::types::CallKind::Invoke,
        target: Some(0x1000),
        through: None,
        convention: velk_types::types::Convention::SysV,
        args: Some(Vec::new()),
        floats_named: false,
        abi: None,
        outputs: velk_ir::ir::fallback_call_outputs(velk_types::types::Convention::SysV, None),
        clobbers: None,
        via: None,
        at: None,
    };
    // push rbp; mov rbp, rsp; [rbp-8] = edi; call f; ... ret, and a pad
    // at 0x40 for the call that reads [rbp-8].
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![
            assign(RSP, at(RSP, -8)),
            Stmt::Store {
                addr: Expr::reg(RSP, 64),
                value: Expr::reg(RBP, 64),
                width: 8,
                at: None,
            },
            assign(RBP, Expr::reg(RSP, 64)),
            assign(RSP, at(RSP, -0x10)),
            Stmt::Store {
                addr: at(RBP, -8),
                value: Expr::reg(7, 64),
                width: 8,
                at: None,
            },
            call,
            assign(RSP, at(RSP, 0x10)),
            assign(
                RBP,
                Expr::Load {
                    addr: Box::new(Expr::reg(RSP, 64)),
                    width: 8,
                    signed: false,
                },
            ),
            assign(RSP, at(RSP, 8)),
            Stmt::Ret {
                value: Expr::Const(0),
                at: None,
            },
        ],
    );
    ir.blocks.push(velk_ir::ir::Block {
        start: 0x40,
        stmts: vec![Stmt::Ret {
            value: Expr::Load {
                addr: Box::new(at(RBP, -8)),
                width: 8,
                signed: false,
            },
            at: None,
        }],
    });
    ir.landing_pads = vec![(0x40, vec![(0x0, 0x10)])];

    settle(&mut ir);

    let reads_rbp = ir.blocks[1].stmts.iter().any(|stmt| {
        velk_ir::ir::visit::statement_registers(stmt)
            .1
            .contains(&RBP)
    });
    assert!(!reads_rbp, "{}", ir.render());
}
#[test]
fn deferred_call_memory_keeps_the_current_stack_frame() {
    let adjustment = |delta: i64| Stmt::Assign {
        dest: RegRef {
            index: 4,
            width: 64,
        },
        value: Expr::bin(BinOp::Add, Expr::reg(4, 64), Expr::Const(delta as u64)),
        at: None,
    };
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![
            adjustment(-16),
            Stmt::Call {
                kind: velk_types::types::CallKind::Invoke,
                target: Some(0x1000),
                through: None,
                convention: velk_types::types::Convention::SysV,
                args: Some(Vec::new()),
                floats_named: true,
                clobbers: Some(Default::default()),
                outputs: Vec::new(),
                abi: Some(crate::passes::test_call_abi(vec![4], true)),
                via: None,
                at: None,
            },
            adjustment(16),
            Stmt::Ret {
                value: Expr::Const(0),
                at: None,
            },
        ],
    );
    let original = ir.blocks[0].stmts.clone();
    settle(&mut ir);
    assert_eq!(format!("{:?}", ir.blocks[0].stmts), format!("{original:?}"));
}

#[test]
fn direct_register_calls_keep_the_current_stack_frame() {
    for declared in [false, true] {
        let adjustment = |delta: i64| Stmt::Assign {
            dest: RegRef {
                index: 31,
                width: 64,
            },
            value: Expr::bin(BinOp::Add, Expr::reg(31, 64), Expr::Const(delta as u64)),
            at: None,
        };
        let mut ir = FunctionIr::single_block(
            Isa::AArch64,
            vec![
                adjustment(-16),
                Stmt::Store {
                    addr: Expr::reg(31, 64),
                    value: Expr::Const(42),
                    width: 8,
                    at: None,
                },
                Stmt::Call {
                    kind: velk_types::types::CallKind::Invoke,
                    target: Some(0x1000),
                    through: None,
                    convention: velk_types::types::Convention::Aapcs64,
                    args: Some(Vec::new()),
                    floats_named: true,
                    clobbers: Some(Default::default()),
                    outputs: Vec::new(),
                    abi: declared.then(|| crate::passes::test_call_abi(Vec::new(), false)),
                    via: None,
                    at: None,
                },
                adjustment(16),
                Stmt::Ret {
                    value: Expr::Const(0),
                    at: None,
                },
            ],
        );
        let before = format!("{ir:?}");
        settle(&mut ir);
        if declared {
            assert_eq!(format!("{ir:?}"), before);
        } else {
            assert!(!ir.blocks[0].stmts.iter().any(|stmt| matches!(stmt,
                Stmt::Assign { dest, .. } if dest.index == 31)));
        }
    }
}

#[test]
fn code_after_a_landing_pad_reads_the_frame_through_the_frame_pointer() {
    const RSP: u16 = 4;
    const RBP: u16 = 5;
    let at = |base: u16, offset: i64| {
        Expr::bin(BinOp::Add, Expr::reg(base, 64), Expr::Const(offset as u64))
    };
    let assign = |index, value| Stmt::Assign {
        dest: RegRef { index, width: 64 },
        value,
        at: None,
    };
    let call = Stmt::Call {
        kind: velk_types::types::CallKind::Invoke,
        target: Some(0x1000),
        through: None,
        convention: velk_types::types::Convention::SysV,
        args: Some(Vec::new()),
        floats_named: false,
        outputs: velk_ir::ir::fallback_call_outputs(velk_types::types::Convention::SysV, None),
        clobbers: None,
        abi: None,
        via: None,
        at: None,
    };
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![
            assign(RSP, at(RSP, -8)),
            Stmt::Store {
                addr: Expr::reg(RSP, 64),
                value: Expr::reg(RBP, 64),
                width: 8,
                at: None,
            },
            assign(RBP, Expr::reg(RSP, 64)),
            assign(RSP, at(RSP, -0x10)),
            Stmt::Store {
                addr: at(RBP, -8),
                value: Expr::reg(7, 64),
                width: 8,
                at: None,
            },
            call,
            assign(RSP, at(RSP, 0x10)),
            assign(
                RBP,
                Expr::Load {
                    addr: Box::new(Expr::reg(RSP, 64)),
                    width: 8,
                    signed: false,
                },
            ),
            assign(RSP, at(RSP, 8)),
            Stmt::Ret {
                value: Expr::Const(0),
                at: None,
            },
        ],
    );
    // The pad at 0x40 goes on to 0x50, which only the pad reaches.
    ir.blocks.push(velk_ir::ir::Block {
        start: 0x40,
        stmts: vec![Stmt::Br {
            target: Some(0x50),
            at: None,
        }],
    });
    ir.blocks.push(velk_ir::ir::Block {
        start: 0x50,
        stmts: vec![Stmt::Ret {
            value: Expr::Load {
                addr: Box::new(at(RBP, -8)),
                width: 8,
                signed: false,
            },
            at: None,
        }],
    });
    ir.landing_pads = vec![(0x40, vec![(0x0, 0x10)])];

    settle(&mut ir);

    let reads_rbp = ir.blocks[2].stmts.iter().any(|stmt| {
        velk_ir::ir::visit::statement_registers(stmt)
            .1
            .contains(&RBP)
    });
    assert!(!reads_rbp, "{}", ir.render());
}
