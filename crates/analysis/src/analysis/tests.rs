use std::collections::HashSet;

use velk_base::target::Isa;
use velk_ir::ir::Stmt;
use velk_loader::loader::Image;

#[test]
fn explicit_scalar_return_types_take_precedence_over_pointer_producer_inference() {
    use velk_ir::ir::{CallOutput, Expr, FunctionIr, RegRef, VARIABLE_BASE};
    use velk_types::types::{AbiProfile, CType, Convention, Param};
    for ret in [Some(CType::U64), None] {
        let mut program =
            velk_program::program::Program::new(Image::from_code(Isa::AArch64, 0, Vec::new()));
        program.image.imports.insert(0x1000, "memcpy".to_owned());
        let mut ir = FunctionIr::single_block(
            Isa::AArch64,
            vec![
                Stmt::Call {
                    kind: velk_types::types::CallKind::Invoke,
                    target: None,
                    through: Some(Expr::Load {
                        addr: Box::new(Expr::Const(0x1000)),
                        width: 8,
                        signed: false,
                    }),
                    convention: Convention::Aapcs64,
                    args: Some(vec![Expr::reg(0, 64), Expr::reg(1, 64), Expr::reg(2, 64)]),
                    floats_named: true,
                    abi: None,
                    outputs: vec![CallOutput {
                        register: 0,
                        dest: RegRef {
                            index: VARIABLE_BASE,
                            width: 64,
                        },
                    }],
                    clobbers: Some([0].into_iter().collect()),
                    via: None,
                    at: None,
                },
                Stmt::Store {
                    addr: Expr::reg(3, 64),
                    value: Expr::reg(2, 64),
                    width: 8,
                    at: None,
                },
                Stmt::Ret {
                    value: Expr::reg(VARIABLE_BASE, 64),
                    at: None,
                },
            ],
        );
        ir.name = Some("copy_and_note".to_owned());
        ir.ret_type = CType::I64;
        ir.params = vec![
            Param {
                index: 0,
                name: "dst".to_owned(),
                ty: CType::pointer_to(CType::Void),
            },
            Param {
                index: 1,
                name: "src".to_owned(),
                ty: CType::pointer_to(CType::Void),
            },
            Param {
                index: 2,
                name: "n".to_owned(),
                ty: CType::U64,
            },
            Param {
                index: 3,
                name: "count".to_owned(),
                ty: CType::pointer_to(CType::U64),
            },
        ];
        let types = velk_loader::loader::dwarf::FunctionTypes {
            globals: Vec::new(),
            params: Vec::new(),
            ret: ret.clone(),
            ret_aggregate_size: None,
            param_aggregate_sizes: Vec::new(),
            variadic: false,
            members: Vec::new(),
            definitions: Vec::new(),
            locals: Vec::new(),
            registers: Vec::new(),
            param_layouts: Vec::new(),
            ret_layout: Ok(None),
            abi_profile: Ok(AbiProfile::Aapcs64),
            source: velk_types::types::calls::FunctionSource {
                function: velk_types::types::calls::TypeSource { unit: 0, die: 0 },
                parameters: Vec::new(),
                result: None,
            },
        };
        assert!(super::abi::declaration(&types).is_none());
        let analyzed = super::optimize(
            &program,
            super::lifted::Lifted {
                ir,
                has_jump_tables: false,
                types: Some(types),
            },
            None,
        )
        .unwrap();
        let expected = ret.unwrap_or_else(|| CType::pointer_to(CType::Void));
        assert_eq!(analyzed.ir.ret_type, expected);
    }
}

#[test]
fn a_register_read_after_a_call_is_one_the_call_keeps() {
    use velk_ir::ir::{BinOp, Block, Expr, RegRef};
    use velk_types::types::{CallKind, Convention};
    let call = |args: Option<Vec<Expr>>| Stmt::Call {
        kind: CallKind::Invoke,
        target: None,
        through: Some(Expr::reg(16, 32)),
        convention: Convention::O32,
        args,
        floats_named: false,
        abi: None,
        outputs: velk_ir::ir::fallback_call_outputs(Convention::O32, None),
        clobbers: None,
        via: None,
        at: None,
    };
    let assign = |register: u16, value: Expr| Stmt::Assign {
        dest: RegRef {
            index: register,
            width: 64,
        },
        value,
        at: None,
    };
    let ret = Stmt::Ret {
        value: Expr::reg(0, 32),
        at: None,
    };
    // The registers the first call of `after` a call is taken to
    // change, among a1 and a2.
    let changed = |after: Vec<Stmt>| {
        let mut stmts = vec![call(Some(Vec::new()))];
        stmts.extend(after);
        let mut blocks = vec![Block {
            start: 0x1000,
            stmts,
        }];
        super::mips_calls::keep_registers_read_after_calls(&mut blocks);
        let Stmt::Call { clobbers, .. } = &blocks[0].stmts[0] else {
            panic!("a call");
        };
        let set = Convention::O32.clobbered_by(*clobbers);
        (set.contains(&3), set.contains(&4))
    };
    // call; s1 = a1 + 1: the code counts on a1, not on a2.
    let read = assign(17, Expr::bin(BinOp::Add, Expr::reg(3, 32), Expr::Const(1)));
    assert_eq!(changed(vec![read.clone(), ret.clone()]), (false, true));
    // Written first, it is the new value that is read.
    assert_eq!(
        changed(vec![assign(3, Expr::Const(5)), read, ret.clone()]),
        (true, true)
    );
    // What a later call passes on is no read: its arguments may be
    // more than the code set.
    assert_eq!(
        changed(vec![call(Some(vec![Expr::reg(3, 32)])), ret.clone()]),
        (true, true)
    );
    // A second call in between keeps it too, and so the first does.
    assert_eq!(
        changed(vec![
            call(Some(Vec::new())),
            assign(17, Expr::bin(BinOp::Add, Expr::reg(3, 32), Expr::Const(1)),),
            ret.clone(),
        ]),
        (false, true)
    );
    // v0 returns a value: reading it says nothing of the kind.
    let mut blocks = vec![Block {
        start: 0x1000,
        stmts: vec![call(Some(Vec::new())), assign(17, Expr::reg(0, 32)), ret],
    }];
    super::mips_calls::keep_registers_read_after_calls(&mut blocks);
    assert!(matches!(
        &blocks[0].stmts[0],
        Stmt::Call { clobbers: None, .. }
    ));
}

#[test]
fn a_system_call_takes_its_operation_from_the_blocks_before() {
    use velk_ir::ir::{Block, Cond, Expr, FunctionIr, RegRef};
    use velk_types::types::{CallKind, Convention};
    let assign = |register: u16, value: u64| Stmt::Assign {
        dest: RegRef {
            index: register,
            width: 64,
        },
        value: Expr::Const(value),
        at: None,
    };
    // a1 = 129; if (a2 == 0) goto third; second: a1 = `other`;
    // third: v0 = futex; a2 = 1; syscall
    let arguments = |other: u64| {
        let mut ir = FunctionIr::single_block(Isa::Mips32, Vec::new());
        ir.blocks = vec![
            Block {
                start: 0x1000,
                stmts: vec![
                    assign(3, 129),
                    Stmt::Brif {
                        cond: Cond::Eq,
                        lhs: Expr::reg(4, 32),
                        rhs: Expr::Const(0),
                        target: 0x1020,
                        at: None,
                    },
                ],
            },
            Block {
                start: 0x1010,
                stmts: vec![assign(3, other)],
            },
            Block {
                start: 0x1020,
                stmts: vec![
                    assign(0, 4238),
                    assign(4, 1),
                    Stmt::Call {
                        kind: CallKind::Syscall,
                        target: None,
                        through: None,
                        convention: Convention::SyscallMips,
                        args: None,
                        floats_named: true,
                        abi: None,
                        clobbers: None,
                        outputs: velk_ir::ir::fallback_call_outputs(Convention::SyscallMips, None),
                        via: None,
                        at: None,
                    },
                    Stmt::Ret {
                        value: Expr::reg(0, 32),
                        at: None,
                    },
                ],
            },
        ];
        super::call_arguments::set_up_arguments(&mut ir, None);
        let Stmt::Call {
            args: Some(args), ..
        } = &ir.blocks[2].stmts[2]
        else {
            panic!("arguments");
        };
        args.len()
    };
    // Both ways in wake: the number, the address, the operation and
    // the count.
    assert_eq!(arguments(129), 4);
    // One way in sets another operation: all four argument registers.
    assert_eq!(arguments(7), 5);
}

#[test]
fn mips_system_calls_take_the_registers_their_number_asks_for() {
    use velk_types::types::Convention;
    let registers = |number: u64| {
        super::call_arguments::system_call_arguments(Convention::SyscallMips, number, None)
            .map(<[u16]>::to_vec)
    };
    let arguments = Convention::SyscallMips.arguments();
    // stat64(path, buffer), by its number under O32.
    assert_eq!(
        velk_prototypes::prototypes::syscalls::name(Convention::SyscallMips, 4213),
        Some("stat64")
    );
    assert_eq!(registers(4213), Some(arguments[1..3].to_vec()));
    // getpid takes none, and mmap no more than the four registers.
    assert_eq!(registers(4020), Some(Vec::new()));
    assert_eq!(registers(4090), Some(arguments[1..5].to_vec()));
    // The kernel returns the two ends of a pipe in registers.
    assert_eq!(registers(4042), Some(Vec::new()));
    // A number without a name is given every register, so that a
    // function that only makes the call keeps its parameters.
    assert_eq!(
        velk_prototypes::prototypes::syscalls::name(Convention::SyscallMips, 4999),
        None
    );
    assert_eq!(registers(4999), Some(arguments[1..5].to_vec()));
    // Elsewhere a number without a name still asks for nothing.
    assert_eq!(
        super::call_arguments::system_call_arguments(Convention::SyscallX86, 9999, None),
        None
    );
    // Waking through a futex takes three arguments, waiting four, and
    // an operation not known all there are in registers.
    let futex = |operation| {
        super::call_arguments::system_call_arguments(Convention::SyscallMips, 4238, operation)
            .map(<[u16]>::len)
    };
    assert_eq!(futex(Some(129)), Some(3));
    assert_eq!(futex(Some(128)), Some(4));
    assert_eq!(futex(None), Some(4));
    assert_eq!(
        super::call_arguments::system_call_arguments(Convention::SyscallX86, 202, Some(1))
            .map(<[u16]>::len),
        Some(3)
    );
}

#[test]
fn a_mips_function_whose_float_register_a_caller_reads_returns_a_float() {
    // caller: jal callee; nop; mov.d $f2, $f0; jr $ra; nop; nop; nop; nop
    // callee: mtc1 $zero, $f0; mtc1 $zero, $f1; addiu $v0, $zero, 1;
    //         jr $ra; nop
    let image = |read: u32| {
        let words: [u32; 13] = [
            0x0c00_0408,
            0,
            read,
            0x03e0_0008,
            0,
            0,
            0,
            0,
            0x4480_0000,
            0x4480_0800,
            0x2402_0001,
            0x03e0_0008,
            0,
        ];
        let code = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let mut image = Image::from_code(Isa::Mips32, 0x1000, code);
        for (addr, size) in [(0x1000, 0x20), (0x1020, 0x14)] {
            image.functions.insert(
                addr,
                velk_loader::loader::Function {
                    addr,
                    size: Some(size),
                    size_estimated: false,
                    name: None,
                    aliases: Vec::new(),
                    library: None,
                    sources: Vec::new(),
                },
            );
        }
        image
    };
    // The callee writes v0 after f0, which alone reads as an integer
    // result. The caller's mov.d of f0 says otherwise.
    assert_eq!(
        super::summary(
            &velk_program::program::Program::new(image(0x4620_0086)),
            0x1020
        )
        .float_return,
        8
    );
    // A caller that reads v0 instead leaves it an integer:
    // move $v1, $v0
    assert_eq!(
        super::summary(
            &velk_program::program::Program::new(image(0x0040_1825)),
            0x1020
        )
        .float_return,
        0
    );
}

fn ends_through_pointer(code: Vec<u8>) -> Option<Stmt> {
    let size = code.len() as u64;
    let program = velk_program::program::Program::new(Image::from_code(Isa::X86_64, 0, code));
    let mut blocks = crate::lift::lift(&program, 0, size, &HashSet::new()).expect("lifts");
    super::lifted::tail_calls_through_pointers(&mut blocks, &HashSet::new(), &program.image);
    blocks[0].stmts.iter().rev().nth(1).cloned()
}

#[test]
fn a_jump_through_a_register_is_a_tail_call_only_with_the_stack_as_on_entry() {
    // jmp rax
    assert!(matches!(
        ends_through_pointer(vec![0xff, 0xe0]),
        Some(Stmt::Call { .. })
    ));
    // mov rax, rdi; jmp rax
    assert!(matches!(
        ends_through_pointer(vec![0x48, 0x89, 0xf8, 0xff, 0xe0]),
        Some(Stmt::Call { .. })
    ));
    // lea rax, [rdi + 8]; jmp rax
    assert!(!matches!(
        ends_through_pointer(vec![0x48, 0x8d, 0x47, 0x08, 0xff, 0xe0]),
        Some(Stmt::Call { .. })
    ));
    // push rbx; jmp rax
    assert!(!matches!(
        ends_through_pointer(vec![0x53, 0xff, 0xe0]),
        Some(Stmt::Call { .. })
    ));
}

#[test]
fn scalar_void_return_preserves_output_register_definitions() {
    use velk_ir::ir::{Expr, FunctionIr};
    use velk_types::types::{CType, Convention};
    let mut program =
        velk_program::program::Program::new(Image::from_code(Isa::X86_64, 0, Vec::new()));
    program.image.imports.insert(0x1000, "free".to_owned());
    let mut outputs = velk_ir::ir::fallback_call_outputs(Convention::SysV, None);
    outputs.swap(0, 1);
    let expected = outputs.clone();
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![
            Stmt::Call {
                kind: velk_types::types::CallKind::Invoke,
                target: None,
                through: Some(Expr::Load {
                    addr: Box::new(Expr::Const(0x1000)),
                    width: 8,
                    signed: false,
                }),
                convention: Convention::SysV,
                args: Some(Vec::new()),
                floats_named: true,
                abi: None,
                outputs,
                clobbers: None,
                via: None,
                at: None,
            },
            Stmt::Ret {
                value: Expr::reg(0, 64),
                at: None,
            },
        ],
    );
    ir.ret_type = CType::U64;
    super::call_return::apply_call_return(&mut ir, &program);
    assert_eq!(ir.ret_type, CType::Void);
    assert_eq!(ir.blocks[0].stmts[0].call_outputs(), expected.as_slice());
    assert!(matches!(
        ir.blocks[0].stmts[1],
        Stmt::Ret {
            value: Expr::Const(0),
            ..
        }
    ));
}

#[test]
fn floating_return_evidence_survives_only_preserving_calls() {
    use velk_ir::ir::{Expr, RegRef};
    use velk_types::types::{Convention, Precision};
    for (isa, convention, slot) in [
        (Isa::X86_64, Convention::SysV, velk_arch::arch::x86::XMM0),
        (
            Isa::AArch64,
            Convention::Aapcs64,
            velk_arch::arch::aarch64::V0,
        ),
    ] {
        for changed in [false, true] {
            let clobbers = Some(if changed {
                [slot].into_iter().collect()
            } else {
                Default::default()
            });
            let blocks = [velk_ir::ir::Block {
                start: 0,
                stmts: vec![
                    Stmt::Assign {
                        dest: RegRef {
                            index: slot,
                            width: 64,
                        },
                        value: Expr::Load {
                            addr: Box::new(Expr::Const(0x1000)),
                            width: 4,
                            signed: false,
                        },
                        at: None,
                    },
                    Stmt::Call {
                        kind: velk_types::types::CallKind::Invoke,
                        target: Some(0x2000),
                        through: None,
                        convention,
                        args: Some(Vec::new()),
                        floats_named: true,
                        abi: None,
                        outputs: velk_ir::ir::fallback_call_outputs(convention, clobbers),
                        clobbers,
                        via: None,
                        at: None,
                    },
                    Stmt::Ret {
                        value: Expr::reg(slot, 32),
                        at: None,
                    },
                ],
            }];
            assert_eq!(
                super::float_result::float_result(
                    &blocks,
                    &Image::from_code(isa, 0, Vec::new()),
                    &|_| 0
                ),
                (!changed).then_some(Precision::Single)
            );
            // A callee known to return a double gives that, whatever
            // the call changes.
            assert_eq!(
                super::float_result::float_result(
                    &blocks,
                    &Image::from_code(isa, 0, Vec::new()),
                    &|_| 8
                ),
                Some(if changed {
                    Precision::Double
                } else {
                    Precision::Single
                })
            );
        }
    }
}

#[test]
fn a_pop_that_undoes_an_aligning_push_is_no_integer_result() {
    use velk_ir::ir::{BinOp, Expr, RegRef};
    use velk_types::types::Precision;
    let slot = velk_arch::arch::x86::XMM0;
    let sp = velk_arch::arch::stack_pointer(Isa::X86_64);
    let assign = |index, value| Stmt::Assign {
        dest: RegRef { index, width: 64 },
        value,
        at: None,
    };
    let moved = |by: u64| {
        assign(
            sp,
            Expr::bin(BinOp::Add, Expr::reg(sp, 64), Expr::Const(by)),
        )
    };
    let reload = Expr::Load {
        addr: Box::new(Expr::reg(sp, 64)),
        width: 8,
        signed: false,
    };
    // push rax; xmm0 = load; pop rax; ret
    let body = |pushed: bool| {
        let mut stmts = vec![moved((-8i64) as u64)];
        if pushed {
            stmts.push(Stmt::Store {
                addr: Expr::reg(sp, 64),
                value: Expr::reg(0, 64),
                width: 8,
                at: None,
            });
        }
        stmts.extend([
            assign(
                slot,
                Expr::Load {
                    addr: Box::new(Expr::Const(0x1000)),
                    width: 8,
                    signed: false,
                },
            ),
            assign(0, reload.clone()),
            moved(8),
            Stmt::Ret {
                value: Expr::reg(0, 64),
                at: None,
            },
        ]);
        [velk_ir::ir::Block { start: 0, stmts }]
    };
    let image = Image::from_code(Isa::X86_64, 0, Vec::new());
    assert_eq!(
        super::float_result::float_result(&body(true), &image, &|_| 0),
        Some(Precision::Double)
    );
    // Without the push the load is a value of the function's own.
    assert_eq!(
        super::float_result::float_result(&body(false), &image, &|_| 0),
        None
    );
}

#[test]
fn known_float_forwarding_requires_the_fp_output_register() {
    use velk_ir::ir::{Expr, FunctionIr, VARIABLE_BASE};
    use velk_types::types::{CType, Convention};
    for present in [false, true] {
        let mut program =
            velk_program::program::Program::new(Image::from_code(Isa::X86_64, 0, Vec::new()));
        program.image.imports.insert(0x1000, "strtod".to_owned());
        let mut outputs = velk_ir::ir::fallback_call_outputs(Convention::SysV, None);
        outputs.retain(|output| present || output.register != velk_arch::arch::x86::XMM0);
        outputs.reverse();
        for output in &mut outputs {
            output.dest.index = VARIABLE_BASE + output.register;
        }
        let returned = VARIABLE_BASE
            + if present {
                velk_arch::arch::x86::XMM0
            } else {
                0
            };
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                Stmt::Call {
                    kind: velk_types::types::CallKind::Invoke,
                    target: None,
                    through: Some(Expr::Load {
                        addr: Box::new(Expr::Const(0x1000)),
                        width: 8,
                        signed: false,
                    }),
                    convention: Convention::SysV,
                    args: Some(Vec::new()),
                    floats_named: true,
                    abi: None,
                    outputs,
                    clobbers: None,
                    via: None,
                    at: None,
                },
                Stmt::Ret {
                    value: Expr::reg(returned, 64),
                    at: None,
                },
            ],
        );
        ir.ret_type = CType::U64;
        super::call_return::apply_call_return(&mut ir, &program);
        assert_eq!(
            ir.ret_type,
            if present {
                CType::Named("double".to_owned())
            } else {
                CType::U64
            }
        );
    }
}
