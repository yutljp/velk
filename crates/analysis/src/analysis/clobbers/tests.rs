use super::*;
use velk_ir::ir::RegRef;

const RSP: u16 = 4;
const RBX: u16 = 3;
const RBP: u16 = 5;

fn reg(index: u16) -> Expr {
    Expr::reg(index, 64)
}

fn assign(index: u16, value: Expr) -> Stmt {
    Stmt::Assign {
        dest: RegRef { index, width: 64 },
        value,
        at: None,
    }
}

fn push(index: u16) -> [Stmt; 2] {
    [
        assign(RSP, Expr::bin(BinOp::Sub, reg(RSP), Expr::Const(8))),
        Stmt::Store {
            addr: reg(RSP),
            value: reg(index),
            width: 8,
            at: None,
        },
    ]
}

fn pop(index: u16) -> [Stmt; 2] {
    [
        assign(
            index,
            Expr::Load {
                addr: Box::new(reg(RSP)),
                width: 8,
                signed: false,
            },
        ),
        assign(RSP, Expr::bin(BinOp::Add, reg(RSP), Expr::Const(8))),
    ]
}

fn call() -> Stmt {
    Stmt::Call {
        kind: velk_types::types::CallKind::Invoke,
        target: Some(0x2000),
        through: None,
        convention: Convention::SysV,
        args: Some(Vec::new()),
        floats_named: false,
        abi: None,
        outputs: velk_ir::ir::fallback_call_outputs(Convention::SysV, None),
        clobbers: None,
        via: None,
        at: None,
    }
}

fn ret() -> Stmt {
    Stmt::Ret {
        value: reg(0),
        at: None,
    }
}

fn block(start: u64, stmts: Vec<Stmt>) -> Block {
    Block { start, stmts }
}

#[test]
fn a_float_register_saved_and_restored_as_two_words_is_kept() {
    use velk_arch::arch::mips32::SP;
    // $f20 and $f21 are the two words of one register.
    const F20: u16 = velk_arch::arch::mips32::F0 + 10;
    const WORD: u64 = 0xffff_ffff;
    let slot = |offset: u64| Expr::bin(BinOp::Add, reg(SP), Expr::Const(offset));
    let store = |offset: u64, value: Expr| Stmt::Store {
        addr: slot(offset),
        value,
        width: 4,
        at: None,
    };
    let load = |offset: u64| Expr::Load {
        addr: Box::new(slot(offset)),
        width: 4,
        signed: false,
    };
    let call = Stmt::Call {
        kind: velk_types::types::CallKind::Invoke,
        target: Some(0x2000),
        through: None,
        convention: Convention::O32,
        // The address of a local goes to the callee, which may write
        // the object there and what lies above it.
        args: Some(vec![slot(0x8)]),
        floats_named: false,
        abi: None,
        outputs: velk_ir::ir::fallback_call_outputs(Convention::O32, None),
        clobbers: None,
        via: None,
        at: None,
    };
    // addiu $sp, $sp, -32; swc1 $f20, 16($sp); swc1 $f21, 20($sp);
    // $f20 = 1.0; call; lwc1 $f20, 16($sp); ...; lwc1 $f21, 20($sp);
    // addiu $sp, $sp, 32; jr $ra
    let body = |restore_high: bool| {
        let mut stmts = vec![
            assign(SP, Expr::bin(BinOp::Sub, reg(SP), Expr::Const(0x20))),
            store(0x10, Expr::bin(BinOp::And, reg(F20), Expr::Const(WORD))),
            store(0x14, Expr::bin(BinOp::Shr, reg(F20), Expr::Const(32))),
            assign(F20, Expr::Const(0x3ff0_0000_0000_0000)),
            call.clone(),
            assign(
                F20,
                Expr::bin(
                    BinOp::Or,
                    Expr::bin(BinOp::And, reg(F20), Expr::Const(!WORD)),
                    load(0x10),
                ),
            ),
        ];
        if restore_high {
            stmts.push(assign(
                F20,
                Expr::bin(
                    BinOp::Or,
                    Expr::bin(BinOp::And, reg(F20), Expr::Const(WORD)),
                    Expr::bin(BinOp::Shl, load(0x14), Expr::Const(32)),
                ),
            ));
        }
        stmts.push(assign(
            SP,
            Expr::bin(BinOp::Add, reg(SP), Expr::Const(0x20)),
        ));
        stmts.push(ret());
        clobbers(&[block(0x1000, stmts)], Convention::O32, SP).unwrap()
    };
    assert!(!body(true).contains(F20));
    // One word put back leaves the other changed.
    assert!(body(false).contains(F20));
}

#[test]
fn joined_flag_operands_do_not_expose_saved_register_slots() {
    let mut temporaries = velk_ir::ir::FLAG_OPERANDS.to_vec();
    temporaries.extend(velk_ir::ir::FLAG_CARRIED);
    temporaries.push(velk_ir::ir::EXCHANGE);
    for temporary in temporaries {
        let mut entry = push(RBP).to_vec();
        entry.push(assign(temporary, reg(RSP)));
        entry.push(Stmt::Br {
            target: Some(0x1010),
            at: None,
        });
        let mut exit = vec![Stmt::Store {
            addr: reg(7),
            value: Expr::Const(19),
            width: 4,
            at: None,
        }];
        exit.extend(pop(RBP));
        exit.push(ret());
        let blocks = [
            block(0x1000, entry),
            block(
                0x1010,
                vec![
                    assign(temporary, Expr::Const(2)),
                    Stmt::Brif {
                        cond: velk_ir::ir::Cond::Eq,
                        lhs: reg(0),
                        rhs: Expr::Const(0),
                        target: 0x1010,
                        at: None,
                    },
                ],
            ),
            block(0x1020, exit),
        ];
        let changed = clobbers(&blocks, Convention::SysV, RSP).unwrap();
        assert_eq!(changed.contains(RBP), temporary == velk_ir::ir::EXCHANGE);
    }
}

#[test]
fn atomic_heap_accesses_preserve_saved_registers_but_writes_reaching_their_slots_do_not() {
    use velk_ir::ir::{AtomicOp, MachineInstruction, Ordering};

    for ordering in [
        Ordering::Relaxed,
        Ordering::Acquire,
        Ordering::Release,
        Ordering::AcqRel,
        Ordering::SeqCst,
    ] {
        for case in 0..7 {
            let mut stmts: Vec<_> = push(RBX).into();
            stmts.push(assign(RBX, Expr::Const(7)));
            if case == 2 {
                stmts.push(Stmt::Store {
                    addr: reg(7),
                    value: reg(RSP),
                    width: 8,
                    at: None,
                });
            }
            if case == 3 {
                let mut called = call();
                if let Stmt::Call { args, .. } = &mut called {
                    *args = Some(vec![reg(RSP)]);
                }
                stmts.push(called);
            }
            if case >= 5 {
                if case == 6 {
                    stmts.push(assign(7, reg(RSP)));
                }
                let mut called = call();
                if let Stmt::Call { args, .. } = &mut called {
                    *args = None;
                }
                stmts.push(called);
            }
            let addr = match case {
                1 => reg(RSP),
                4 => Expr::bin(BinOp::Add, reg(RSP), Expr::Const(4)),
                _ => reg(7),
            };
            stmts.push(Stmt::Machine {
                at: None,
                instruction: MachineInstruction::Atomic {
                    op: AtomicOp::Add,
                    width: 8,
                    ordering,
                },
                inputs: vec![addr, Expr::Const(1)],
                outputs: Vec::new(),
            });
            stmts.extend(pop(RBX));
            stmts.push(ret());
            let changed = clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap();
            assert_eq!(
                changed.contains(RBX),
                !matches!(case, 0 | 5),
                "case {case}, {ordering:?}"
            );
        }
    }
}

#[test]
fn a_call_below_a_block_of_unknown_size_keeps_the_saves_above_it() {
    // push rbp; rbp = rsp; push rbx; rsp = rsp - rcx; f(); rbx = 7;
    // rsp = rbp - 8; pop rbx; pop rbp; ret
    let body = |lowered: bool| {
        let mut stmts: Vec<Stmt> = push(RBP).into();
        stmts.push(assign(RBP, reg(RSP)));
        stmts.extend(push(RBX));
        stmts.push(assign(
            RSP,
            Expr::bin(
                if lowered { BinOp::Sub } else { BinOp::Add },
                reg(RSP),
                reg(1),
            ),
        ));
        stmts.push(call());
        stmts.push(assign(RBX, Expr::Const(7)));
        stmts.push(assign(RSP, Expr::bin(BinOp::Sub, reg(RBP), Expr::Const(8))));
        stmts.extend(pop(RBX));
        stmts.extend(pop(RBP));
        stmts.push(ret());
        clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap()
    };
    // The block lies below the saves, and the callee's frame below it.
    assert!(!body(true).contains(RBX));
    // A stack pointer moved up by an amount not known may have the
    // callee's frame anywhere.
    assert!(body(false).contains(RBX));
}

#[test]
fn a_block_taken_on_one_path_only_keeps_the_saves_where_the_paths_meet() {
    // push rbp; rbp = rsp; push rbx; if (rdi == 0) skip;
    // rsp = rsp - rcx; skip: f(); rbx = 7; rsp = rbp - 8; pop rbx;
    // pop rbp; ret
    let mut entry: Vec<Stmt> = push(RBP).into();
    entry.push(assign(RBP, reg(RSP)));
    entry.extend(push(RBX));
    entry.push(Stmt::Brif {
        cond: velk_ir::ir::Cond::Eq,
        lhs: reg(7),
        rhs: Expr::Const(0),
        target: 0x1020,
        at: None,
    });
    let taken = vec![assign(RSP, Expr::bin(BinOp::Sub, reg(RSP), reg(1)))];
    let mut rest = vec![call(), assign(RBX, Expr::Const(7))];
    rest.push(assign(RSP, Expr::bin(BinOp::Sub, reg(RBP), Expr::Const(8))));
    rest.extend(pop(RBX));
    rest.extend(pop(RBP));
    rest.push(ret());
    let changed = clobbers(
        &[
            block(0x1000, entry),
            block(0x1010, taken),
            block(0x1020, rest),
        ],
        Convention::SysV,
        RSP,
    )
    .unwrap();
    assert!(!changed.contains(RBX));
    assert!(!changed.contains(RBP));
}

#[test]
fn a_lowered_stack_pointer_given_back_a_saved_value_stays_bounded() {
    // push rbp; rbp = rsp; push rbx; r12 = rsp; rsp = rsp - rcx; f();
    // rsp = load [rdx]; f(); rbx = 7; rsp = rbp - 8; pop rbx; pop rbp; ret
    let mut stmts: Vec<Stmt> = push(RBP).into();
    stmts.push(assign(RBP, reg(RSP)));
    stmts.extend(push(RBX));
    stmts.push(assign(RSP, Expr::bin(BinOp::Sub, reg(RSP), reg(1))));
    stmts.push(call());
    stmts.push(assign(
        RSP,
        Expr::Load {
            addr: Box::new(reg(2)),
            width: 8,
            signed: false,
        },
    ));
    stmts.push(call());
    stmts.push(assign(RBX, Expr::Const(7)));
    stmts.push(assign(RSP, Expr::bin(BinOp::Sub, reg(RBP), Expr::Const(8))));
    stmts.extend(pop(RBX));
    stmts.extend(pop(RBP));
    stmts.push(ret());
    let changed = clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap();
    assert!(!changed.contains(RBX));
}

#[test]
fn cache_zeroing_invalidates_saved_registers_in_the_same_block() {
    let mut stmts = Vec::from(push(RBX));
    stmts.push(Stmt::Machine {
        at: None,
        instruction: velk_ir::ir::MachineInstruction::ArmCacheZero,
        inputs: vec![Expr::bin(BinOp::Add, reg(RSP), Expr::Const(8))],
        outputs: vec![],
    });
    stmts.extend(pop(RBX));
    stmts.push(ret());
    let changed = clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap();
    assert!(changed.contains(RBX));
}

fn atomic_add(addr: Expr) -> Stmt {
    use velk_ir::ir::{AtomicOp, MachineInstruction, Ordering};
    Stmt::Machine {
        at: None,
        instruction: MachineInstruction::Atomic {
            op: AtomicOp::Add,
            width: 8,
            ordering: Ordering::SeqCst,
        },
        inputs: vec![addr, Expr::Const(1)],
        outputs: Vec::new(),
    }
}

#[test]
fn an_atomic_on_other_memory_keeps_the_saves_of_a_frame_whose_locals_escape() {
    // push rbx; sub rsp, 0x20; f(&local); rbx = 7; atomic add [rax];
    // add rsp, 0x20; pop rbx; ret
    let mut stmts: Vec<Stmt> = push(RBX).into();
    stmts.push(assign(
        RSP,
        Expr::bin(BinOp::Sub, reg(RSP), Expr::Const(0x20)),
    ));
    let mut called = call();
    if let Stmt::Call { args, .. } = &mut called {
        *args = Some(vec![Expr::bin(BinOp::Add, reg(RSP), Expr::Const(8))]);
    }
    stmts.push(called);
    stmts.push(assign(RBX, Expr::Const(7)));
    stmts.push(atomic_add(reg(0)));
    stmts.push(assign(
        RSP,
        Expr::bin(BinOp::Add, reg(RSP), Expr::Const(0x20)),
    ));
    stmts.extend(pop(RBX));
    stmts.push(ret());
    let changed = clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap();
    assert!(!changed.contains(RBX));
}

#[test]
fn an_index_into_a_local_does_not_reach_the_saves() {
    let mut stmts: Vec<Stmt> = push(RBX).into();
    stmts.push(assign(
        RSP,
        Expr::bin(BinOp::Sub, reg(RSP), Expr::Const(0x20)),
    ));
    stmts.push(assign(0, Expr::bin(BinOp::Add, reg(RSP), reg(1))));
    stmts.push(Stmt::Store {
        addr: reg(0),
        value: Expr::Const(0),
        width: 1,
        at: None,
    });
    stmts.push(assign(RBX, Expr::Const(7)));
    stmts.push(atomic_add(reg(7)));
    stmts.push(assign(
        RSP,
        Expr::bin(BinOp::Add, reg(RSP), Expr::Const(0x20)),
    ));
    stmts.extend(pop(RBX));
    stmts.push(ret());
    let changed = clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap();
    assert!(!changed.contains(RBX));
}

#[test]
fn a_save_slot_address_kept_in_memory_is_still_written_through() {
    // push rbx; [rdi] = rsp; rsi = [rdi]; [rsi] = 0; pop rbx; ret
    for atomic in [false, true] {
        let mut stmts: Vec<Stmt> = push(RBX).into();
        stmts.push(Stmt::Store {
            addr: reg(7),
            value: reg(RSP),
            width: 8,
            at: None,
        });
        stmts.push(assign(
            6,
            Expr::Load {
                addr: Box::new(reg(7)),
                width: 8,
                signed: false,
            },
        ));
        stmts.push(if atomic {
            atomic_add(reg(6))
        } else {
            Stmt::Store {
                addr: reg(6),
                value: Expr::Const(0),
                width: 8,
                at: None,
            }
        });
        stmts.extend(pop(RBX));
        stmts.push(ret());
        let changed = clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap();
        assert!(changed.contains(RBX), "atomic {atomic}");
    }
}

#[test]
fn a_save_slot_address_held_on_one_way_into_a_join_is_still_written_through() {
    let mut entry: Vec<_> = push(RBX).into();
    entry.push(Stmt::Brif {
        cond: velk_ir::ir::Cond::Eq,
        lhs: reg(0),
        rhs: Expr::Const(0),
        target: 0x1020,
        at: None,
    });
    let mut exit = vec![Stmt::Store {
        addr: reg(6),
        value: Expr::Const(0),
        width: 8,
        at: None,
    }];
    exit.extend(pop(RBX));
    exit.push(ret());
    let blocks = vec![
        block(0x1000, entry),
        block(
            0x1010,
            vec![
                assign(6, reg(RSP)),
                Stmt::Br {
                    target: Some(0x1030),
                    at: None,
                },
            ],
        ),
        block(
            0x1020,
            vec![
                assign(6, reg(7)),
                Stmt::Br {
                    target: Some(0x1030),
                    at: None,
                },
            ],
        ),
        block(0x1030, exit),
    ];
    assert!(
        clobbers(&blocks, Convention::SysV, RSP)
            .unwrap()
            .contains(RBX)
    );
}

#[test]
fn an_exposed_address_reaches_the_rest_of_its_object() {
    // Registers spilled above the return address, as Go spills its
    // arguments, are one object with the slot whose address a callee
    // gets: it may change them all.
    let at = |offset: u64| Expr::bin(BinOp::Add, reg(RSP), Expr::Const(offset));
    let mut called = call();
    if let Stmt::Call { args, .. } = &mut called {
        *args = Some(vec![at(8)]);
    }
    let stmts = vec![
        Stmt::Store {
            addr: at(8),
            value: reg(0),
            width: 8,
            at: None,
        },
        Stmt::Store {
            addr: at(16),
            value: reg(RBX),
            width: 8,
            at: None,
        },
        called,
        assign(
            RBX,
            Expr::Load {
                addr: Box::new(at(16)),
                width: 8,
                signed: false,
            },
        ),
        ret(),
    ];
    let changed = clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap();
    assert!(changed.contains(RBX));
}

#[test]
fn joined_frame_pointers_keep_atomic_aliasing_conservative() {
    use velk_ir::ir::{AtomicOp, MachineInstruction, Ordering};

    let mut entry: Vec<_> = push(RBX).into();
    entry.push(Stmt::Brif {
        cond: velk_ir::ir::Cond::Eq,
        lhs: reg(0),
        rhs: Expr::Const(0),
        target: 0x1020,
        at: None,
    });
    let mut exit = vec![
        Stmt::Store {
            addr: reg(7),
            value: reg(6),
            width: 8,
            at: None,
        },
        Stmt::Machine {
            at: None,
            instruction: MachineInstruction::Atomic {
                op: AtomicOp::Add,
                width: 8,
                ordering: Ordering::SeqCst,
            },
            inputs: vec![reg(7), Expr::Const(1)],
            outputs: Vec::new(),
        },
    ];
    exit.extend(pop(RBX));
    exit.push(ret());
    let blocks = vec![
        block(0x1000, entry),
        block(
            0x1010,
            vec![
                assign(6, reg(RSP)),
                Stmt::Br {
                    target: Some(0x1030),
                    at: None,
                },
            ],
        ),
        block(
            0x1020,
            vec![
                assign(6, Expr::Const(0)),
                Stmt::Br {
                    target: Some(0x1030),
                    at: None,
                },
            ],
        ),
        block(0x1030, exit),
    ];
    assert!(
        clobbers(&blocks, Convention::SysV, RSP)
            .unwrap()
            .contains(RBX)
    );
}

#[test]
fn a_register_pushed_and_popped_back_is_kept() {
    let mut stmts: Vec<Stmt> = push(RBX).into();
    stmts.push(assign(RBX, Expr::Const(7)));
    stmts.push(assign(0, reg(RBX)));
    stmts.extend(pop(RBX));
    stmts.push(ret());
    let changed = clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap();
    assert_eq!(changed.iter().collect::<Vec<_>>(), vec![0]);
}

#[test]
fn a_register_restored_on_one_path_only_is_changed() {
    let mut first: Vec<Stmt> = push(RBX).into();
    first.push(assign(RBX, Expr::Const(7)));
    first.push(Stmt::Brif {
        cond: velk_ir::ir::Cond::Eq,
        lhs: reg(7),
        rhs: Expr::Const(0),
        target: 0x1020,
        at: None,
    });
    let mut restoring: Vec<Stmt> = pop(RBX).into();
    restoring.push(ret());
    let leaving = vec![
        assign(RSP, Expr::bin(BinOp::Add, reg(RSP), Expr::Const(8))),
        ret(),
    ];
    let blocks = [
        block(0x1000, first),
        block(0x1010, restoring),
        block(0x1020, leaving),
    ];
    let changed = clobbers(&blocks, Convention::SysV, RSP).unwrap();
    assert!(changed.contains(RBX));
}

#[test]
fn a_call_changes_what_its_callee_does_and_a_save_survives_it() {
    let mut stmts: Vec<Stmt> = push(RBP).into();
    stmts.push(call());
    stmts.extend(pop(RBP));
    stmts.push(ret());
    let changed = clobbers(&[block(0x1000, stmts.clone())], Convention::SysV, RSP).unwrap();
    assert!(!changed.contains(RBP) && !changed.contains(RBX));
    assert!(changed.contains(0) && changed.contains(11));
    // A callee known to change only rbx changes only rbx.
    stmts[2] = Stmt::Call {
        kind: velk_types::types::CallKind::Invoke,
        target: Some(0x2000),
        through: None,
        convention: Convention::SysV,
        args: Some(Vec::new()),
        floats_named: false,
        abi: None,
        outputs: velk_ir::ir::fallback_call_outputs(
            Convention::SysV,
            Some([RBX].into_iter().collect()),
        ),
        clobbers: Some([RBX].into_iter().collect()),
        via: None,
        at: None,
    };
    let changed = clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap();
    assert_eq!(changed.iter().collect::<Vec<_>>(), vec![RBX]);
}

#[test]
fn precise_callee_effects_override_stale_fallback_outputs() {
    let blocks = [block(0x1000, vec![call(), ret()])];
    let changed = super::clobbers_knowing(&blocks, Convention::SysV, RSP, &|_| {
        Some(Some(Registers::default()))
    })
    .unwrap();
    assert_eq!(changed, Registers::default());
}

#[test]
fn named_outputs_do_not_hide_physical_callee_effects() {
    let mut called = call();
    let Stmt::Call {
        outputs, clobbers, ..
    } = &mut called
    else {
        unreachable!()
    };
    *clobbers = Some([2].into_iter().collect());
    *outputs = vec![velk_ir::ir::CallOutput {
        register: 2,
        dest: RegRef {
            index: velk_ir::ir::VARIABLE_BASE,
            width: 64,
        },
    }];
    let changed =
        super::clobbers(&[block(0x1000, vec![called, ret()])], Convention::SysV, RSP).unwrap();
    assert_eq!(changed.iter().collect::<Vec<_>>(), vec![2]);
}

#[test]
fn preserved_output_destinations_use_one_pre_call_snapshot() {
    let mut called = call();
    let Stmt::Call {
        outputs, clobbers, ..
    } = &mut called
    else {
        unreachable!()
    };
    *clobbers = Some(Registers::default());
    *outputs = vec![
        velk_ir::ir::CallOutput {
            register: 0,
            dest: RegRef {
                index: 2,
                width: 64,
            },
        },
        velk_ir::ir::CallOutput {
            register: 2,
            dest: RegRef {
                index: 0,
                width: 64,
            },
        },
    ];
    let changed =
        super::clobbers(&[block(0x1000, vec![called, ret()])], Convention::SysV, RSP).unwrap();
    assert_eq!(changed.iter().collect::<Vec<_>>(), vec![0, 2]);
}

#[test]
fn an_unknown_way_out_leaves_the_registers_unknown() {
    let blocks = [block(
        0x1000,
        vec![Stmt::BrIndirect {
            target: reg(0),
            at: None,
        }],
    )];
    assert_eq!(clobbers(&blocks, Convention::SysV, RSP), None);
    // So does a return with the stack pointer elsewhere.
    let blocks = [block(
        0x1000,
        push(RBX).into_iter().chain([ret()]).collect(),
    )];
    assert_eq!(clobbers(&blocks, Convention::SysV, RSP), None);
}
