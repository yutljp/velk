use super::*;
use velk_base::target::Isa;
use velk_ir::ir::{Expr, Operation};
use velk_types::types::{AbiProfile, DeclaredSignature, Definition, RegisterClass, SignatureAbi};

fn value(size: u64, register: u16, aggregate: bool) -> ValueAbi {
    ValueAbi {
        aggregate,
        size,
        alignment: 1,
        defined_bits: vec![(0, size * 8)],
        passing: Passing::Direct(vec![AbiPiece {
            location: AbiLocation::Register(register),
            object_offset: 0,
            bytes: size,
            class: Some(velk_types::types::RegisterClass::Integer),
        }]),
    }
}

fn function(size: u64, returned: Expr) -> FunctionIr {
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![Stmt::Ret {
            value: returned,
            at: None,
        }],
    );
    ir.params = vec![Param {
        index: 7,
        name: "a0".to_owned(),
        ty: CType::U64,
    }];
    ir.definitions = vec![Definition {
        name: "struct bytes".to_owned(),
        members: vec![format!("unsigned char bytes[{size}];")],
        fields: vec!["bytes".to_owned()],
        contains: vec![],
        size,
        alignment: Some(1),
        compatible_profiles: vec![AbiProfile::SysV],
    }];
    ir.declared_signature = Some(DeclaredSignature {
        params: vec![("object".to_owned(), CType::Named("struct bytes".to_owned()))],
        ret: CType::U64,
        variadic: false,
        abi: Ok(SignatureAbi {
            profile: AbiProfile::SysV,
            arguments: vec![value(size, 7, true)],
            result: Some(value(8, 0, false)),
        }),
    });
    ir
}

#[test]
fn partial_entry_capture_requires_only_defined_bits() {
    let mut ir = function(
        1,
        Expr::bin(velk_ir::ir::BinOp::And, Expr::reg(7, 64), Expr::Const(0xff)),
    );
    let plan = prepare(&mut ir, &Symbols::default()).unwrap();
    assert_eq!(ir.params[0].ty, CType::U64);
    assert_eq!(plan.declarations()[0], "uint64_t object_bits = 0;");
    assert!(plan.declarations()[1].contains("__builtin_memcpy(&object_bits, &object, 1)"));
    assert_eq!(
        plan.declarations()[1].matches("__builtin_memcpy").count(),
        1
    );
    let mut ir = function(1, Expr::reg(7, 64));
    assert!(prepare(&mut ir, &Symbols::default()).is_none());
    assert_eq!(ir.params[0].name, "a0");
}

#[test]
fn partial_object_padding_is_not_a_register_guarantee() {
    let mut ir = function(8, Expr::reg(7, 64));
    ir.declared_signature
        .as_mut()
        .unwrap()
        .abi
        .as_mut()
        .unwrap()
        .arguments[0]
        .defined_bits = vec![(0, 8), (32, 32)];
    assert!(prepare(&mut ir, &Symbols::default()).is_none());
}

#[test]
fn incompatible_definition_keeps_the_physical_signature() {
    let mut ir = function(8, Expr::reg(7, 64));
    ir.definitions[0].compatible_profiles.clear();
    assert!(prepare(&mut ir, &Symbols::default()).is_none());
    assert_eq!(ir.params[0].ty, CType::U64);
}

#[test]
fn aggregate_result_keeps_every_piece() {
    let mut ir = function(
        8,
        Expr::Apply {
            op: Operation::Results,
            args: vec![Expr::Const(1), Expr::Const(2)],
        },
    );
    ir.definitions[0].size = 16;
    ir.definitions[0].members = vec!["unsigned char bytes[16];".to_owned()];
    let signature = ir.declared_signature.as_mut().unwrap();
    signature.params.clear();
    signature.ret = CType::Named("struct bytes".to_owned());
    let abi = signature.abi.as_mut().unwrap();
    abi.arguments.clear();
    abi.result = Some(ValueAbi {
        aggregate: true,
        size: 16,
        alignment: 1,
        defined_bits: vec![(0, 128)],
        passing: Passing::Direct(vec![
            AbiPiece {
                location: AbiLocation::Register(0),
                object_offset: 0,
                bytes: 8,
                class: Some(RegisterClass::Integer),
            },
            AbiPiece {
                location: AbiLocation::Register(2),
                object_offset: 8,
                bytes: 8,
                class: Some(RegisterClass::Integer),
            },
        ]),
    });
    ir.params.clear();
    let output = super::super::render(&ir, &[], &Symbols::default(), &[]);
    assert!(output.contains("result_bits = 1"), "{output}");
    assert!(output.contains("result_bits_2 = 2"), "{output}");
    assert!(
        output.contains("__builtin_memcpy((unsigned char *)&result + 0x0, &result_bits, 8);"),
        "{output}"
    );
    assert!(
        output.contains("__builtin_memcpy((unsigned char *)&result + 0x8, &result_bits_2, 8);"),
        "{output}"
    );
    assert!(output.contains("return result;"), "{output}");
    assert!(!output.contains("also returns"), "{output}");
}

#[test]
fn a_partial_float_register_read_reinterprets_only_the_read_bits() {
    use velk_ir::ir::{RegRef, VARIABLE_BASE};
    use velk_types::types::Precision;
    let pattern = 0x3ff0_0000_3ff0_0001;
    let low = 0x3ff0_0001;
    for (floating_consumer, masked) in [(false, false), (true, false), (true, true)] {
        let first = VARIABLE_BASE;
        let second = first + 1;
        let read = if masked {
            Expr::bin(
                velk_ir::ir::BinOp::And,
                Expr::reg(first, 64),
                Expr::Const(0xffff_ffff),
            )
        } else {
            Expr::reg(first, 32)
        };
        let mut ir = function(8, read.clone());
        ir.blocks[0].stmts.insert(
            0,
            Stmt::Assign {
                dest: RegRef {
                    index: first,
                    width: 64,
                },
                value: Expr::Apply {
                    op: Operation::FloatAdd(Precision::Double),
                    args: vec![Expr::Const(pattern), Expr::Const(0)],
                },
                at: None,
            },
        );
        if floating_consumer {
            ir.blocks[0].stmts.insert(
                1,
                Stmt::Assign {
                    dest: RegRef {
                        index: second,
                        width: 64,
                    },
                    value: Expr::Apply {
                        op: Operation::FloatAdd(Precision::Double),
                        args: vec![read, Expr::Const(0)],
                    },
                    at: None,
                },
            );
            *ir.blocks[0].stmts.last_mut().unwrap() = Stmt::Ret {
                value: Expr::reg(second, 64),
                at: None,
            };
        }
        let observed = velk_eval::eval::run(
            &ir,
            &velk_eval::eval::Setup {
                seed: 1,
                convention: velk_eval::eval::Convention {
                    arguments: &[],
                    clobbered: &[],
                },
                registers: &[],
                memory: &[],
                step_limit: 32,
            },
        );
        assert!(
            matches!(observed, velk_eval::eval::Outcome::Return { value, .. } if value == low),
            "{observed:?}"
        );
        let output = super::super::render(&ir, &[], &Symbols::default(), &[]);
        assert!(output.contains("double v1 ="), "{output}");
        if masked {
            assert!(output.contains("0xffffffff"), "{output}");
        } else {
            assert!(output.contains("(uint32_t)"), "{output}");
        }
        assert!(output.contains(".bits"), "{output}");
        if floating_consumer {
            assert!(output.contains(".value"), "{output}");
        }
    }
}

#[test]
fn logical_parameter_names_avoid_c_keywords() {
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
        let mut ir = function(8, Expr::reg(7, 64));
        ir.declared_signature.as_mut().unwrap().params[0].0 = name.to_owned();
        let mut plan = prepare(&mut ir, &Symbols::default()).unwrap();
        plan.resolve_names(HashSet::new(), Vec::new());
        assert_eq!(plan.params[0].0, format!("{name}_2"));
        assert_eq!(plan.captures[0].object, format!("{name}_2"));
    }
}

#[test]
fn logical_names_reserve_real_locals_and_keep_struct_tags_available() {
    let mut ir = function(8, Expr::reg(7, 64));
    ir.declared_signature.as_mut().unwrap().params[0].0 = "local_0".to_owned();
    let mut plan = prepare(&mut ir, &Symbols::default()).unwrap();
    plan.resolve_names(HashSet::from(["local_0".to_owned()]), Vec::new());
    assert_eq!(plan.params[0].0, "local_0_2");
    assert_eq!(plan.captures[0].object, "local_0_2");

    ir.declared_signature.as_mut().unwrap().params[0].0 = "uint64_t".to_owned();
    let mut plan = prepare(&mut ir, &Symbols::default()).unwrap();
    plan.resolve_names(HashSet::new(), Vec::new());
    assert_eq!(plan.params[0].0, "uint64_t_2");
    assert_eq!(plan.captures[0].object, "uint64_t_2");

    ir.declared_signature.as_mut().unwrap().params[0].0 = "bytes".to_owned();
    let mut plan = prepare(&mut ir, &Symbols::default()).unwrap();
    plan.resolve_names(HashSet::new(), Vec::new());
    assert_eq!(plan.params[0].0, "bytes");
    assert_eq!(plan.captures[0].object, "bytes");
}

#[test]
fn sanitized_names_keep_each_capture_bound_to_its_parameter() {
    let mut ir = function(
        8,
        Expr::bin(velk_ir::ir::BinOp::Add, Expr::reg(7, 64), Expr::reg(6, 64)),
    );
    ir.params.push(Param {
        index: 6,
        name: "a1".to_owned(),
        ty: CType::U64,
    });
    let signature = ir.declared_signature.as_mut().unwrap();
    signature.params = vec![
        (
            "value.x".to_owned(),
            CType::Named("struct bytes".to_owned()),
        ),
        (
            "value-x".to_owned(),
            CType::Named("struct bytes".to_owned()),
        ),
    ];
    signature
        .abi
        .as_mut()
        .unwrap()
        .arguments
        .push(value(8, 6, true));
    let mut plan = prepare(&mut ir, &Symbols::default()).unwrap();
    plan.resolve_names(HashSet::new(), Vec::new());
    assert_eq!(plan.params[0].0, "value_x");
    assert_eq!(plan.params[1].0, "value_x_2");
    assert_eq!(plan.captures[0].object, "value_x");
    assert_eq!(plan.captures[1].object, "value_x_2");
}

#[test]
fn a_collision_does_not_take_an_available_later_source_name() {
    let mut ir = function(8, Expr::reg(7, 64));
    let signature = ir.declared_signature.as_mut().unwrap();
    signature.params[0].0 = "local_0".to_owned();
    signature.params.push(("local_0_2".to_owned(), CType::U64));
    signature
        .abi
        .as_mut()
        .unwrap()
        .arguments
        .push(value(8, 6, false));
    let mut plan = prepare(&mut ir, &Symbols::default()).unwrap();
    plan.resolve_names(HashSet::from(["local_0".to_owned()]), Vec::new());
    assert_eq!(plan.params[0].0, "local_0_3");
    assert_eq!(plan.params[1].0, "local_0_2");
    assert_eq!(plan.captures[0].object, "local_0_3");
    assert_eq!(plan.captures[1].object, "local_0_2");
}

fn wide_result() -> ValueAbi {
    ValueAbi {
        aggregate: false,
        size: 16,
        alignment: 16,
        defined_bits: vec![(0, 128)],
        passing: Passing::Direct(vec![
            AbiPiece {
                location: AbiLocation::Register(0),
                object_offset: 0,
                bytes: 8,
                class: Some(RegisterClass::Integer),
            },
            AbiPiece {
                location: AbiLocation::Register(2),
                object_offset: 8,
                bytes: 8,
                class: Some(RegisterClass::Integer),
            },
        ]),
    }
}

#[test]
fn wide_scalar_results_keep_both_words_in_a_valid_c_type() {
    for (ty, expected) in [
        (
            CType::Named("__int128 unsigned".to_owned()),
            "unsigned __int128",
        ),
        (
            CType::Int {
                bytes: 16,
                signed: true,
            },
            "__int128",
        ),
    ] {
        let mut ir = function(
            8,
            Expr::Apply {
                op: Operation::Results,
                args: vec![Expr::Const(1), Expr::Const(2)],
            },
        );
        let signature = ir.declared_signature.as_mut().unwrap();
        signature.ret = ty;
        signature.abi.as_mut().unwrap().result = Some(wide_result());
        let output = super::super::render(&ir, &[], &Symbols::default(), &[]);
        assert!(output.contains(&format!("{expected} sub_0(")), "{output}");
        assert!(
            output.contains(&format!("{expected} result = {{0}};")),
            "{output}"
        );
        assert!(output.contains("result_bits = 1"), "{output}");
        assert!(output.contains("result_bits_2 = 2"), "{output}");
        assert!(
            output.contains("__builtin_memcpy((unsigned char *)&result + 0x0, &result_bits, 8);"),
            "{output}"
        );
        assert!(
            output.contains("__builtin_memcpy((unsigned char *)&result + 0x8, &result_bits_2, 8);"),
            "{output}"
        );
        assert!(output.contains("return result;"), "{output}");
        assert!(!output.contains("also returns"), "{output}");
    }
}

#[test]
fn wide_scalar_types_require_a_known_spelling_and_matching_layout() {
    let value = wide_result();
    for name in [
        "uint128_t",
        "u128",
        "i128",
        "unknown",
        "long double",
        "__float128",
    ] {
        assert!(logical_type(&CType::Named(name.to_owned()), &value, true).is_none());
        let mut ir = function(
            8,
            Expr::Apply {
                op: Operation::Results,
                args: vec![Expr::Const(1), Expr::Const(2)],
            },
        );
        let signature = ir.declared_signature.as_mut().unwrap();
        signature.ret = CType::Named(name.to_owned());
        signature.abi.as_mut().unwrap().result = Some(value.clone());
        assert!(prepare(&mut ir, &Symbols::default()).is_none());
        assert_eq!(ir.params[0].name, "a0");
        assert_eq!(ir.ret_type, CType::U64);
    }
    for name in ["__int128", "signed __int128", "__int128 signed"] {
        assert_eq!(
            logical_type(&CType::Named(name.to_owned()), &value, true),
            Some(CType::Named("__int128".to_owned()))
        );
    }
    let ty = CType::Named("unsigned __int128".to_owned());
    let mut malformed = value.clone();
    malformed.size = 8;
    assert!(logical_type(&ty, &malformed, true).is_none());
    malformed = value.clone();
    malformed.alignment = 8;
    assert!(logical_type(&ty, &malformed, true).is_none());
    malformed = value.clone();
    malformed.defined_bits = vec![(0, 64)];
    assert!(logical_type(&ty, &malformed, true).is_none());
    malformed = value.clone();
    if let Passing::Direct(pieces) = &mut malformed.passing {
        pieces[1].class = Some(RegisterClass::Simd);
    }
    assert!(logical_type(&ty, &malformed, true).is_none());
    let mut stack = value;
    stack.passing = Passing::Direct(vec![AbiPiece {
        location: AbiLocation::Stack(8),
        object_offset: 0,
        bytes: 16,
        class: None,
    }]);
    assert_eq!(logical_type(&ty, &stack, false), Some(ty.clone()));
    assert!(logical_type(&ty, &stack, true).is_none());
}
