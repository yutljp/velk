use std::collections::HashMap;

use velk_base::target::Isa;
use velk_ir::ir::{Expr, FunctionIr, RegRef, Stmt, VARIABLE_BASE};
use velk_types::types::{CType, Convention, Param};

#[test]
fn void_call_outputs_keep_identity_values_and_define_other_destinations() {
    for dest in [VARIABLE_BASE, 0] {
        for width in [32, 64] {
            for preserved in [false, true] {
                let mut call = call(0x1000, vec![]);
                if let Stmt::Call {
                    outputs, clobbers, ..
                } = &mut call
                {
                    *outputs = vec![output(0, dest, width)];
                    if preserved {
                        *clobbers = Some(velk_types::types::Registers(0));
                    }
                }
                let ir = FunctionIr::single_block(
                    Isa::X86_64,
                    vec![
                        call,
                        Stmt::Ret {
                            value: Expr::reg(dest, width),
                            at: None,
                        },
                    ],
                );
                let symbols = crate::render::Symbols {
                    function_returns: HashMap::from([(0x1000, CType::Void)]),
                    ..Default::default()
                };
                let text = crate::render::render(&ir, &[], &symbols, &[]);
                assert!(text.contains("sub_1000();"), "{text}");
                assert_eq!(
                    text.contains("/* undefined */"),
                    !preserved && (dest >= VARIABLE_BASE || width != 64),
                    "{text}"
                );
                if preserved && width == 32 {
                    assert!(text.contains("(uint32_t)"), "{text}");
                }
                assert!(!text.contains("also returned by the call"), "{text}");
            }
        }
    }
}

#[test]
fn shared_snapshot_declaration_uses_only_final_blocks() {
    let outputs = super::Outputs {
        temporary: "call_values".into(),
        snapshot_sizes: std::cell::RefCell::new([2, 3, 9].into()),
        ..Default::default()
    };
    let single = "    {\n        uint64_t call_values[2];\n        call_values[0] = left;\n    }\n";
    let mut body = single.to_owned();
    assert_eq!(outputs.shared_declaration(&mut body), None);
    assert_eq!(body, single);
    body.push_str(
        "    {\n        uint64_t call_values[3];\n        right = call_values[2];\n    }\n",
    );
    assert_eq!(
        outputs.shared_declaration(&mut body).as_deref(),
        Some("uint64_t call_values[3];\n")
    );
    assert_eq!(
        body,
        "    {\n        call_values[0] = left;\n    }\n    {\n        right = call_values[2];\n    }\n"
    );
}

fn call(target: u64, args: Vec<Expr>) -> Stmt {
    Stmt::Call {
        kind: velk_types::types::CallKind::Invoke,
        target: Some(target),
        through: None,
        convention: Convention::SysV,
        args: Some(args),
        floats_named: true,
        abi: None,
        outputs: velk_ir::ir::fallback_call_outputs(Convention::SysV, None),
        clobbers: None,
        via: None,
        at: None,
    }
}

/// `v1 = f(a0); g(v1, second); return 0;` as the output prints it.
fn rendered(second: Expr) -> String {
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![
            call(0x1000, vec![Expr::reg(7, 64)]),
            Stmt::Assign {
                dest: RegRef {
                    index: VARIABLE_BASE,
                    width: 64,
                },
                value: Expr::reg(0, 64),
                at: None,
            },
            call(0x2000, vec![Expr::reg(VARIABLE_BASE, 64), second]),
            Stmt::Ret {
                value: Expr::Const(0),
                at: None,
            },
        ],
    );
    ir.params = vec![
        Param {
            index: 7,
            name: "a0".to_owned(),
            ty: CType::I64,
        },
        Param {
            index: 6,
            name: "a1".to_owned(),
            ty: CType::pointer_to(CType::I64),
        },
    ];
    velk_analysis::ssa::split_variables(&mut ir, Convention::SysV.results());
    velk_analysis::ssa::take_results_directly(&mut ir);
    crate::render::render(&ir, &[], &crate::render::Symbols::default(), &[])
}

#[test]
fn a_result_read_once_reads_as_the_call() {
    let text = rendered(Expr::Const(1));
    assert!(
        text.contains("sub_2000(((int64_t)(sub_1000(a0))), 1);"),
        "{text}"
    );
    assert!(!text.contains("v1"), "{text}");
}

#[test]
fn a_result_stays_named_beside_a_read_of_memory() {
    let load = Expr::Load {
        addr: Box::new(Expr::reg(6, 64)),
        width: 8,
        signed: false,
    };
    let text = rendered(load);
    assert!(text.contains("v1 = sub_1000(a0);"), "{text}");
}

fn output(register: u16, dest: u16, width: u8) -> velk_ir::ir::CallOutput {
    velk_ir::ir::CallOutput {
        register,
        dest: RegRef { index: dest, width },
    }
}

#[test]
fn reordered_outputs_keep_the_primary_and_narrow_secondary_destinations() {
    let (first, second) = (VARIABLE_BASE, VARIABLE_BASE + 1);
    let mut call = call(0x1000, vec![]);
    if let Stmt::Call { outputs, .. } = &mut call {
        *outputs = vec![output(2, second, 32), output(0, first, 64)];
    }
    let ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![
            call,
            Stmt::Ret {
                value: Expr::bin(
                    velk_ir::ir::BinOp::Add,
                    Expr::reg(first, 64),
                    Expr::reg(second, 64),
                ),
                at: None,
            },
        ],
    );
    let text = crate::render::render(&ir, &[], &Default::default(), &[]);
    for expected in [
        " v1 =",
        "uint64_t v3;",
        "v1 = sub_1000();",
        "v2 = (uint32_t)(v3); /* also returned by the call */",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert!(!text.contains("return sub_1000()"), "{text}");
    let body = crate::render::Prelude::default().extract(&text);
    assert_eq!(body.matches("sub_1000()").count(), 1, "{text}");
    let setup = velk_eval::eval::Setup {
        seed: 1,
        convention: velk_eval::eval::Convention {
            arguments: &[],
            clobbered: &[],
        },
        registers: &[],
        memory: &[],
        step_limit: 100,
    };
    let state = velk_eval::eval::registers_after(&ir, &setup).expect("call must return");
    let mut wide = ir;
    wide.blocks[0].stmts[0].call_outputs_mut()[0].dest.width = 64;
    let wide_state =
        velk_eval::eval::registers_after(&wide, &setup).expect("wide call must return");
    assert!(wide_state[&second] > u64::from(u32::MAX));
    assert_eq!(state[&second], wide_state[&second] & u64::from(u32::MAX));
    assert_eq!(state[&first], wide_state[&first]);
}

#[test]
fn preserved_output_swaps_snapshot_every_source_before_destination_writes() {
    let mut call = call(0x1000, vec![Expr::reg(7, 64), Expr::reg(6, 64)]);
    if let Stmt::Call {
        outputs, clobbers, ..
    } = &mut call
    {
        *outputs = vec![output(7, 6, 64), output(6, 7, 64)];
        *clobbers = Some(velk_types::types::Registers(0));
    }
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![
            call,
            Stmt::Ret {
                value: Expr::bin(velk_ir::ir::BinOp::Sub, Expr::reg(7, 64), Expr::reg(6, 64)),
                at: None,
            },
        ],
    );
    ir.params = [(7, "left"), (6, "right")]
        .into_iter()
        .map(|(index, name)| Param {
            index,
            name: name.to_owned(),
            ty: CType::U64,
        })
        .collect();
    let outcome = velk_eval::eval::run(
        &ir,
        &velk_eval::eval::Setup {
            seed: 1,
            convention: velk_eval::eval::Convention {
                arguments: &[],
                clobbered: &[],
            },
            registers: &[(7, 0x31), (6, 0x17)],
            memory: &[],
            step_limit: 100,
        },
    );
    assert_eq!(
        outcome,
        velk_eval::eval::Outcome::Return {
            value: 0x17u64.wrapping_sub(0x31),
            calls: vec![velk_eval::eval::Call {
                target: Some(0x1000),
                arguments: vec![0x31, 0x17]
            }],
            memory: Default::default(),
        }
    );
    let text = crate::render::render(&ir, &[], &Default::default(), &[]);
    let mut previous = 0;
    for expected in [
        "call_values[0] = left;",
        "call_values[1] = right;",
        "sub_1000(left, right);",
        "right = call_values[0];",
        "left = call_values[1];",
    ] {
        let at = text
            .find(expected)
            .unwrap_or_else(|| panic!("{expected}: {text}"));
        assert!(at >= previous, "{text}");
        previous = at;
    }
    assert_eq!(text.matches("sub_1000(left, right)").count(), 1, "{text}");
}

#[test]
fn known_float_returns_use_the_recorded_output_register_without_guessing_from_names() {
    let (integer, float) = (VARIABLE_BASE, VARIABLE_BASE + 1);
    let mut call = call(0x1000, vec![]);
    if let Stmt::Call { outputs, .. } = &mut call {
        *outputs = vec![
            output(0, integer, 64),
            output(velk_arch::arch::x86::XMM0, float, 64),
        ];
    }
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![
            call,
            Stmt::Ret {
                value: Expr::reg(float, 64),
                at: None,
            },
        ],
    );
    ir.ret_type = CType::Named("double".to_owned());
    let symbols = crate::render::Symbols {
        functions: HashMap::from([(0x1000, "strtod".to_owned())]),
        function_returns: HashMap::from([(0x1000, CType::Named("double".to_owned()))]),
        ..Default::default()
    };
    let text = crate::render::render(&ir, &[], &symbols, &[]);
    assert!(
        text.contains("v2 = /* unresolved call signature */ ((double (*)())strtod)();"),
        "{text}"
    );
    assert!(
        !text.contains("v1 = /* unresolved call signature */ ((double (*)())strtod)()"),
        "{text}"
    );
    let symbols = crate::render::Symbols {
        function_returns: Default::default(),
        ..symbols
    };
    let text = crate::render::render(&ir, &[], &symbols, &[]);
    assert!(
        !text.contains("v2 = /* unresolved call signature */ ((double (*)())strtod)();"),
        "{text}"
    );
    assert!(text.contains("also returned by the call"), "{text}");
    assert!(text.contains("#include <stdlib.h>"), "{text}");
    assert!(!text.contains("uint64_t strtod();"), "{text}");
}

#[test]
fn a_callee_known_to_return_a_float_gives_the_call_its_value() {
    let float = VARIABLE_BASE;
    let mut call = call(0x1000, vec![]);
    if let Stmt::Call { outputs, .. } = &mut call {
        *outputs = vec![output(velk_arch::arch::x86::XMM0, float, 64)];
    }
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![
            call,
            Stmt::Ret {
                value: Expr::reg(float, 64),
                at: None,
            },
        ],
    );
    ir.ret_type = CType::Named("double".to_owned());
    let symbols = crate::render::Symbols {
        functions: HashMap::from([(0x1000, "twice".to_owned())]),
        ..Default::default()
    };
    // Nothing says what the callee returns: the float register's value
    // is not the call's.
    let text = crate::render::render(&ir, &[], &symbols, &[]);
    assert!(text.contains("also returned by the call"), "{text}");
    ir.callee_float_returns
        .insert(0x1000, CType::Named("double".to_owned()));
    let text = crate::render::render(&ir, &[], &symbols, &[]);
    assert!(!text.contains("also returned by the call"), "{text}");
    assert!(text.contains("double twice();"), "{text}");
    assert!(text.contains("double v1 = twice();"), "{text}");
}

#[test]
fn trailing_arguments_the_caller_left_unset_are_not_passed() {
    let unset = || Expr::Apply {
        op: velk_ir::ir::Operation::Undefined,
        args: Vec::new(),
    };
    let render = |args: Vec<Expr>| {
        let ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                call(0x1000, args),
                Stmt::Ret {
                    value: Expr::Const(0),
                    at: None,
                },
            ],
        );
        crate::render::render(&ir, &[], &crate::render::Symbols::default(), &[])
    };
    let text = render(vec![Expr::Const(7), unset(), unset()]);
    assert!(text.contains("sub_1000(7);"), "{text}");
    // One before a set argument holds its place.
    let text = render(vec![unset(), Expr::Const(7)]);
    assert!(text.contains("sub_1000(0 /* undefined */, 7);"), "{text}");
}

#[test]
fn preserved_physical_sources_do_not_capture_another_parameters_name() {
    let mut call = call(0x1000, vec![]);
    if let Stmt::Call {
        outputs, clobbers, ..
    } = &mut call
    {
        *outputs = vec![output(2, VARIABLE_BASE, 64)];
        *clobbers = Some(velk_types::types::Registers(0));
    }
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![
            call,
            Stmt::Ret {
                value: Expr::reg(VARIABLE_BASE, 64),
                at: None,
            },
        ],
    );
    ir.params = vec![Param {
        index: 7,
        name: "rdx".to_owned(),
        ty: CType::U64,
    }];
    let text = crate::render::render(&ir, &[], &Default::default(), &[]);
    assert!(text.contains("uint64_t v2;"), "{text}");
    assert!(text.contains("v1 = v2;"), "{text}");
    assert!(!text.contains("call_values[0] = rdx;"), "{text}");
}

#[test]
fn narrow_call_outputs_keep_truncation_when_returned_as_u64() {
    let make = |width| {
        let mut call = call(0x1000, vec![]);
        if let Stmt::Call { outputs, .. } = &mut call {
            *outputs = vec![output(0, VARIABLE_BASE, width)];
        }
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                call,
                Stmt::Ret {
                    value: Expr::reg(VARIABLE_BASE, width),
                    at: None,
                },
            ],
        );
        ir.ret_type = CType::U64;
        ir
    };
    let (narrow, wide) = (make(32), make(64));
    let mut observed_high = false;
    for seed in 0..4 {
        let setup = velk_eval::eval::Setup {
            seed,
            convention: velk_eval::eval::Convention {
                arguments: &[],
                clobbered: &[],
            },
            registers: &[],
            memory: &[],
            step_limit: 100,
        };
        let velk_eval::eval::Outcome::Return {
            value: narrow_value,
            ..
        } = velk_eval::eval::run(&narrow, &setup)
        else {
            panic!("narrow call must return");
        };
        let velk_eval::eval::Outcome::Return {
            value: wide_value, ..
        } = velk_eval::eval::run(&wide, &setup)
        else {
            panic!("wide call must return");
        };
        observed_high |= wide_value > u64::from(u32::MAX);
        assert_eq!(narrow_value, wide_value & u64::from(u32::MAX));
    }
    assert!(observed_high);
    let text = crate::render::render(&narrow, &[], &Default::default(), &[]);
    assert!(text.contains("return (uint32_t)(sub_1000());"), "{text}");
    assert!(!text.contains(" v1;"), "{text}");
    assert!(!text.contains("return sub_1000();"), "{text}");
}

#[test]
fn full_width_self_copies_disappear_but_narrow_copies_keep_their_effect() {
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![
            Stmt::Assign {
                dest: RegRef {
                    index: VARIABLE_BASE,
                    width: 64,
                },
                value: Expr::reg(7, 64),
                at: None,
            },
            Stmt::Assign {
                dest: RegRef {
                    index: VARIABLE_BASE,
                    width: 64,
                },
                value: Expr::reg(VARIABLE_BASE, 64),
                at: None,
            },
            Stmt::Assign {
                dest: RegRef {
                    index: VARIABLE_BASE,
                    width: 32,
                },
                value: Expr::reg(VARIABLE_BASE, 32),
                at: None,
            },
            Stmt::Ret {
                value: Expr::reg(VARIABLE_BASE, 64),
                at: None,
            },
        ],
    );
    ir.params = vec![Param {
        index: 7,
        name: "input".to_owned(),
        ty: CType::U64,
    }];
    ir.ret_type = CType::U64;
    let result = velk_eval::eval::run(
        &ir,
        &velk_eval::eval::Setup {
            seed: 1,
            convention: velk_eval::eval::Convention {
                arguments: &[],
                clobbered: &[],
            },
            registers: &[(7, 0x1_0000_0005)],
            memory: &[],
            step_limit: 100,
        },
    );
    assert_eq!(
        result,
        velk_eval::eval::Outcome::Return {
            value: 5,
            calls: vec![],
            memory: Default::default()
        }
    );
    let text = crate::render::render(&ir, &[], &Default::default(), &[]);
    assert!(!text.contains("result = result;"), "{text}");
    assert!(text.contains("result = (uint32_t)result;"), "{text}");
}

#[test]
fn distinct_call_contents_do_not_share_live_outputs() {
    for (target, argument, shared) in [(0x2000, 1, false), (0x1000, 2, false), (0x1000, 1, true)] {
        let mut first = call(0x1000, vec![Expr::Const(1)]);
        if let Stmt::Call { outputs, .. } = &mut first {
            *outputs = vec![output(2, 2, 64)];
        }
        let mut second = first.clone();
        if let Stmt::Call {
            target: called,
            args,
            ..
        } = &mut second
        {
            *called = Some(target);
            *args = Some(vec![Expr::Const(argument)]);
        }
        let ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                first,
                Stmt::Store {
                    addr: Expr::Const(0x10000),
                    value: Expr::reg(2, 64),
                    width: 8,
                    at: None,
                },
                second,
                Stmt::Ret {
                    value: Expr::Const(0),
                    at: None,
                },
            ],
        );
        let outputs = super::Outputs::new(&ir, &[], &mut crate::render::names::Names::default());
        let first = &ir.blocks[0].stmts[0];
        let second = &ir.blocks[0].stmts[2];
        assert!(outputs.used(first, &first.call_outputs()[0]));
        assert_eq!(outputs.used(second, &second.call_outputs()[0]), shared);
        assert_eq!(first.call_outputs().len(), 1);
        assert_eq!(second.call_outputs().len(), 1);
    }
}

#[test]
fn canonical_physical_outputs_keep_definitions_without_identity_moves() {
    for width in [32, 64] {
        let mut call = call(0x1000, vec![]);
        if let Stmt::Call { outputs, .. } = &mut call {
            *outputs = vec![output(2, 2, width)];
        }
        let ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                call,
                Stmt::Ret {
                    value: Expr::reg(2, 64),
                    at: None,
                },
            ],
        );
        let text = crate::render::render(&ir, &[], &Default::default(), &[]);
        let body = crate::render::Prelude::default().extract(&text);
        assert_eq!(body.matches("sub_1000()").count(), 1, "{text}");
        assert_eq!(text.contains("call_values"), width == 32, "{text}");
        if width == 32 {
            assert!(text.contains("v1 = (uint32_t)(call_values[0]);"), "{text}");
        }
        assert_eq!(ir.blocks[0].stmts[0].call_outputs(), &[output(2, 2, width)]);
    }
}

#[test]
fn fresh_physical_destinations_use_reserved_names_when_parameters_collide() {
    let mut call = call(0x1000, vec![Expr::reg(7, 64)]);
    if let Stmt::Call { outputs, .. } = &mut call {
        *outputs = vec![output(
            velk_arch::arch::x86::XMM0,
            velk_arch::arch::x86::XMM0,
            64,
        )];
    }
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![
            call,
            Stmt::Ret {
                value: Expr::reg(velk_arch::arch::x86::XMM0, 64),
                at: None,
            },
        ],
    );
    ir.params = vec![Param {
        index: 7,
        name: "xmm0".to_owned(),
        ty: CType::U64,
    }];
    let text = crate::render::render(&ir, &[], &Default::default(), &[]);
    assert!(text.contains("uint64_t v1;"), "{text}");
    assert!(text.contains("sub_1000(xmm0);"), "{text}");
    assert!(text.contains("return v1;"), "{text}");
    assert!(!text.contains("xmm0 ="), "{text}");
    assert!(!text.contains("return xmm0;"), "{text}");
}

#[test]
fn canonical_general_register_destinations_do_not_merge_with_parameters() {
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![
            call(0x1000, vec![Expr::reg(7, 64)]),
            Stmt::Ret {
                value: Expr::reg(2, 64),
                at: None,
            },
        ],
    );
    ir.params = vec![Param {
        index: 7,
        name: "rdx".to_owned(),
        ty: CType::U64,
    }];
    let text = crate::render::render(&ir, &[], &Default::default(), &[]);
    for expected in ["uint64_t v2;", "sub_1000(rdx);", "return v2;"] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert!(!text.contains("rdx ="), "{text}");
    assert_eq!(text.matches("uint64_t rdx;").count(), 0, "{text}");
    assert!(
        ir.blocks[0].stmts[0]
            .call_outputs()
            .iter()
            .any(|output| output.register == 2 && output.dest.index == 2)
    );
}

#[test]
fn projected_call_returns_keep_low_bits_and_natural_signed_return_widths() {
    for ty in [CType::I32, CType::U32, CType::I64, CType::U64] {
        let mut call = call(0x1000, vec![]);
        if let Stmt::Call { outputs, .. } = &mut call {
            *outputs = vec![output(0, VARIABLE_BASE, 32)];
        }
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                call,
                Stmt::Ret {
                    value: Expr::reg(VARIABLE_BASE, 32),
                    at: None,
                },
            ],
        );
        ir.ret_type = ty.clone();
        let text = crate::render::render(&ir, &[], &Default::default(), &[]);
        let narrow_return = ty.integer().unwrap().0 == 32;
        assert!(
            text.contains(if narrow_return {
                "return sub_1000();"
            } else {
                "return (uint32_t)(sub_1000());"
            }),
            "{text}"
        );
        let mut wide = ir.clone();
        wide.blocks[0].stmts[0].call_outputs_mut()[0].dest.width = 64;
        wide.blocks[0].stmts[1] = Stmt::Ret {
            value: Expr::reg(VARIABLE_BASE, 64),
            at: None,
        };
        let mut signs = [false; 2];
        for seed in 0..64 {
            let setup = velk_eval::eval::Setup {
                seed,
                convention: velk_eval::eval::Convention {
                    arguments: &[],
                    clobbered: &[],
                },
                registers: &[],
                memory: &[],
                step_limit: 100,
            };
            let velk_eval::eval::Outcome::Return { value, .. } = velk_eval::eval::run(&ir, &setup)
            else {
                panic!("projected call must return");
            };
            let velk_eval::eval::Outcome::Return { value: raw, .. } =
                velk_eval::eval::run(&wide, &setup)
            else {
                panic!("wide call must return");
            };
            signs[((raw as u32) >> 31) as usize] = true;
            assert_eq!(value, u64::from(raw as u32));
        }
        assert_eq!(signs, [true, true]);
        ir.blocks[0].stmts[1] = Stmt::Ret {
            value: Expr::reg(VARIABLE_BASE, 64),
            at: None,
        };
        ir.ret_type = CType::U64;
        let text = crate::render::render(&ir, &[], &Default::default(), &[]);
        assert!(text.contains("return ((uint32_t)(sub_1000()));"), "{text}");
        assert!(!text.contains("return sub_1000();"), "{text}");
    }
}
