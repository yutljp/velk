use super::*;
use velk_base::target::Isa;
use velk_ir::ir::{FunctionIr, Stmt};
use velk_types::types::{CType, Definition, Member, Param, Structure};

fn address(offset: u64) -> Expr {
    if offset == 0 {
        Expr::reg(7, 64)
    } else {
        Expr::bin(BinOp::Add, Expr::reg(7, 64), Expr::Const(offset))
    }
}

fn load(offset: u64, width: u8) -> Expr {
    Expr::Load {
        addr: Box::new(address(offset)),
        width,
        signed: false,
    }
}

fn function(stmts: Vec<Stmt>) -> FunctionIr {
    let mut ir = FunctionIr::single_block(Isa::X86_64, stmts);
    ir.params = vec![Param {
        index: 7,
        name: "p".to_owned(),
        ty: CType::pointer_to(CType::Named("struct record".to_owned())),
    }];
    ir
}

fn rendered(ir: &FunctionIr) -> String {
    crate::render::render(ir, &[], &crate::render::Symbols::default(), &[])
}

#[test]
fn debug_storage_without_named_fields_uses_raw_memory_accesses() {
    let mut ir = function(vec![
        Stmt::Store {
            addr: address(0),
            value: Expr::Const(5),
            width: 1,
            at: None,
        },
        Stmt::Ret {
            value: load(0, 1),
            at: None,
        },
    ]);
    ir.definitions = vec![Definition {
        name: "struct record".to_owned(),
        members: vec!["uint8_t gap_0x0[0x4];".to_owned()],
        fields: Vec::new(),
        contains: Vec::new(),
        size: 4,
        alignment: None,
        compatible_profiles: Vec::new(),
    }];
    let text = rendered(&ir);
    assert!(text.contains("*(uint8_t *)(p) = 5;"), "{text}");
    assert!(text.contains("return *(uint8_t *)(p);"), "{text}");
    assert!(!text.contains("f_"), "{text}");
}

#[test]
fn debug_named_fields_remain_named_beside_raw_storage() {
    let mut ir = function(vec![
        Stmt::Store {
            addr: address(4),
            value: Expr::Const(5),
            width: 1,
            at: None,
        },
        Stmt::Ret {
            value: load(0, 4),
            at: None,
        },
    ]);
    ir.definitions = vec![Definition {
        name: "struct record".to_owned(),
        members: vec![
            "uint32_t value;".to_owned(),
            "uint8_t gap_0x4[0x4];".to_owned(),
        ],
        fields: vec!["value".to_owned()],
        contains: Vec::new(),
        size: 8,
        alignment: None,
        compatible_profiles: Vec::new(),
    }];
    ir.members = vec![Member {
        structure: "record".to_owned(),
        offset: 0,
        name: "value".to_owned(),
        ty: CType::U32,
        width: 4,
    }];
    let text = rendered(&ir);
    assert!(text.contains("struct record { uint32_t value;"), "{text}");
    assert!(text.contains("return p->value;"), "{text}");
    assert!(text.contains("*((uint8_t *)p + 0x4) = 5;"), "{text}");
    assert!(!text.contains("f_"), "{text}");
}

#[test]
fn recovered_fields_remain_named_beside_raw_storage() {
    let mut ir = function(vec![
        Stmt::Store {
            addr: address(8),
            value: Expr::Const(5),
            width: 8,
            at: None,
        },
        Stmt::Store {
            addr: address(4),
            value: Expr::Const(6),
            width: 1,
            at: None,
        },
        Stmt::Ret {
            value: load(0, 4),
            at: None,
        },
    ]);
    ir.structures = vec![Structure {
        name: "record".to_owned(),
        fields: vec![(0, CType::U32), (8, CType::U64)],
        size: None,
        elements: Vec::new(),
    }];
    let text = rendered(&ir);
    assert!(text.contains("p->f_8 = 5;"), "{text}");
    assert!(text.contains("return p->f_0;"), "{text}");
    assert!(text.contains("*((uint8_t *)p + 0x4) = 6;"), "{text}");
    assert!(!text.contains("f_4"), "{text}");
}

fn declared_member(stmts: Vec<Stmt>, ty: CType, width: u64, declaration: &str) -> FunctionIr {
    let mut ir = function(stmts);
    ir.members = vec![Member {
        structure: "record".to_owned(),
        offset: 0,
        name: "value".to_owned(),
        ty,
        width,
    }];
    ir.definitions = vec![Definition {
        name: "struct record".to_owned(),
        members: vec![declaration.to_owned()],
        fields: vec!["value".to_owned()],
        contains: Vec::new(),
        size: 0,
        alignment: None,
        compatible_profiles: Vec::new(),
    }];
    ir
}

#[test]
fn a_read_spanning_two_declared_fields_keeps_the_full_memory_width() {
    let ir = declared_member(
        vec![Stmt::Ret {
            value: load(0, 8),
            at: None,
        }],
        CType::U32,
        4,
        "uint32_t value; uint32_t next;",
    );
    let text = rendered(&ir);
    assert!(text.contains("return *(uint64_t *)(p);"), "{text}");
    assert!(!text.contains("p->value"), "{text}");
}

#[test]
fn a_partial_field_store_does_not_replace_the_whole_declared_member() {
    let ir = declared_member(
        vec![
            Stmt::Store {
                addr: address(0),
                width: 1,
                value: Expr::Const(5),
                at: None,
            },
            Stmt::Ret {
                value: load(0, 8),
                at: None,
            },
        ],
        CType::U64,
        8,
        "uint64_t value;",
    );
    let text = rendered(&ir);
    assert!(text.contains("*(uint8_t *)(p) = 5;"), "{text}");
    assert!(text.contains("return p->value;"), "{text}");
    assert!(!text.contains("p->value ="), "{text}");
}

#[test]
fn member_load_extensions_use_the_declared_sign() {
    for (ty, signed, declaration, expected) in [
        (
            CType::I32,
            false,
            "int32_t value;",
            "return (uint32_t)p->value;",
        ),
        (
            CType::U32,
            true,
            "uint32_t value;",
            "return (int32_t)p->value;",
        ),
        (
            CType::Named("char".to_owned()),
            false,
            "char value;",
            "return (uint8_t)p->value;",
        ),
    ] {
        let width = if declaration.starts_with("char") {
            1
        } else {
            4
        };
        let ir = declared_member(
            vec![Stmt::Ret {
                value: Expr::Load {
                    addr: Box::new(address(0)),
                    width,
                    signed,
                },
                at: None,
            }],
            ty,
            u64::from(width),
            declaration,
        );
        let text = rendered(&ir);
        assert!(text.contains(expected), "{expected:?} in {text}");
    }
}

#[test]
fn pointer_members_keep_integer_uses_and_offsets_in_bytes() {
    for (value, expected) in [
        (load(0, 8), "return (uintptr_t)p->value;"),
        (
            Expr::bin(BinOp::Add, load(0, 8), Expr::Const(1)),
            "return (uintptr_t)((uint8_t *)p->value + 0x1);",
        ),
    ] {
        let ir = declared_member(
            vec![Stmt::Ret { value, at: None }],
            CType::pointer_to(CType::U32),
            8,
            "uint32_t *value;",
        );
        let text = rendered(&ir);
        assert!(text.contains(expected), "{expected:?} in {text}");
    }
}

#[test]
fn pointer_elements_preserve_dereference_grouping() {
    let mut ir = function(vec![Stmt::Ret {
        value: Expr::Load {
            addr: Box::new(load(0, 8)),
            width: 4,
            signed: false,
        },
        at: None,
    }]);
    ir.params[0].ty = CType::pointer_to(CType::pointer_to(CType::U32));
    let text = rendered(&ir);
    assert!(text.contains("return *(*p);"), "{text}");
}

#[test]
fn an_unknown_pointee_size_keeps_pointer_member_offsets_in_bytes() {
    let ir = declared_member(
        vec![Stmt::Ret {
            value: Expr::bin(BinOp::Add, load(0, 8), Expr::Const(1)),
            at: None,
        }],
        CType::pointer_to(CType::Named("struct unknown".to_owned())),
        8,
        "struct unknown *value;",
    );
    let text = rendered(&ir);
    assert!(
        text.contains("return (uintptr_t)((uint8_t *)p->value + 0x1);"),
        "{text}"
    );
}

#[test]
fn float_fields_are_named_only_when_read_as_their_declared_precision() {
    let mut ir = declared_member(
        vec![Stmt::Ret {
            value: load(0, 4),
            at: None,
        }],
        CType::Named("float".to_owned()),
        4,
        "float value;",
    );
    let integer = rendered(&ir);
    assert!(integer.contains("return *(uint32_t *)(p);"), "{integer}");
    ir.ret_type = CType::Named("float".to_owned());
    let floating = rendered(&ir);
    assert!(floating.contains("return p->value;"), "{floating}");
}

#[test]
fn boolean_array_and_aggregate_storage_keeps_raw_accesses() {
    for (ty, width, declaration) in [
        (CType::Named("_Bool".to_owned()), 1, "_Bool value;"),
        (
            CType::Array(Box::new(CType::int(1, false))),
            4,
            "uint8_t value[4];",
        ),
        (
            CType::Named("struct inner".to_owned()),
            4,
            "struct inner value;",
        ),
    ] {
        let ir = declared_member(
            vec![
                Stmt::Store {
                    addr: address(0),
                    width,
                    value: Expr::Const(2),
                    at: None,
                },
                Stmt::Ret {
                    value: load(0, width),
                    at: None,
                },
            ],
            ty,
            u64::from(width),
            declaration,
        );
        let text = rendered(&ir);
        assert!(!text.contains("p->value"), "{text}");
        assert!(text.contains(" = 2;"), "{text}");
    }
}

#[test]
fn float_locals_keep_the_bits_of_different_precision_and_partial_stores() {
    let slot = Expr::bin(BinOp::Add, Expr::reg(4, 64), Expr::Const((-8i64) as u64));
    let float_sum = |precision, one| Expr::Apply {
        op: velk_ir::ir::Operation::FloatAdd(precision),
        args: vec![Expr::Const(one), Expr::Const(0)],
    };
    for (width, value, expected) in [
        (
            4,
            float_sum(Precision::Double, 0x3ff0_0000_8000_0000),
            "*(uint32_t *)&local_0 = ((union { double value; uint64_t bits; })",
        ),
        (1, Expr::Const(5), "*(uint8_t *)&local_0 = 5;"),
    ] {
        let mut ir = function(vec![
            Stmt::Store {
                addr: slot.clone(),
                width: 4,
                value: float_sum(Precision::Single, u64::from(1.0f32.to_bits())),
                at: None,
            },
            Stmt::Store {
                addr: slot.clone(),
                width,
                value,
                at: None,
            },
            Stmt::Ret {
                value: Expr::Apply {
                    op: velk_ir::ir::Operation::FloatAdd(Precision::Single),
                    args: vec![
                        Expr::Load {
                            addr: Box::new(slot.clone()),
                            width: 4,
                            signed: false,
                        },
                        Expr::Const(0),
                    ],
                },
                at: None,
            },
        ]);
        ir.params.clear();
        ir.ret_type = CType::Named("float".to_owned());
        let text = rendered(&ir);
        assert!(text.contains("float local_0;"), "{text}");
        assert!(text.contains(expected), "{expected:?} in {text}");
    }
}

#[test]
fn aggregate_stack_parameters_keep_access_widths_and_unknown_offsets() {
    let stack = |offset| Expr::bin(BinOp::Add, Expr::reg(4, 64), Expr::Const(offset));
    let mut ir = declared_member(
        vec![
            Stmt::Store {
                addr: stack(13),
                width: 1,
                value: Expr::Const(5),
                at: None,
            },
            Stmt::Ret {
                value: Expr::Load {
                    addr: Box::new(stack(8)),
                    width: 8,
                    signed: false,
                },
                at: None,
            },
        ],
        CType::U32,
        4,
        "uint32_t value; uint32_t next;",
    );
    ir.params.clear();
    ir.stack_params = vec![velk_types::types::StackParam {
        offset: 8,
        size: 8,
        name: "arg".to_owned(),
        ty: CType::Named("struct record".to_owned()),
        position: 0,
    }];
    let text = rendered(&ir);
    assert!(
        text.contains("*(uint8_t *)((uint8_t *)&arg + 0x5) = 5;"),
        "{text}"
    );
    assert!(
        text.contains("return *(uint64_t *)((uint8_t *)&arg + 0x0);"),
        "{text}"
    );
    assert!(!text.contains("arg.value"), "{text}");
    assert!(!text.contains("f_"), "{text}");
}

#[test]
fn a_float_read_of_aggregate_stack_storage_reinterprets_the_loaded_bits() {
    let mut ir = declared_member(
        vec![Stmt::Ret {
            value: Expr::Apply {
                op: velk_ir::ir::Operation::FloatAdd(Precision::Single),
                args: vec![
                    Expr::Load {
                        addr: Box::new(Expr::bin(BinOp::Add, Expr::reg(4, 64), Expr::Const(8))),
                        width: 4,
                        signed: false,
                    },
                    Expr::Const(0),
                ],
            },
            at: None,
        }],
        CType::U32,
        4,
        "uint32_t value;",
    );
    ir.params.clear();
    ir.ret_type = CType::Named("float".to_owned());
    ir.stack_params = vec![velk_types::types::StackParam {
        offset: 8,
        size: 4,
        name: "arg".to_owned(),
        ty: CType::Named("struct record".to_owned()),
        position: 0,
    }];
    let text = rendered(&ir);
    assert!(
        text.contains("*(float *)&(*(uint32_t *)((uint8_t *)&arg + 0x0))"),
        "{text}"
    );
    assert!(!text.contains("arg.value"), "{text}");
}

#[test]
fn an_integer_read_of_a_float_local_uses_its_memory_bits() {
    let slot = Expr::bin(BinOp::Add, Expr::reg(4, 64), Expr::Const((-8i64) as u64));
    let mut ir = function(vec![
        Stmt::Store {
            addr: slot.clone(),
            width: 4,
            value: Expr::Apply {
                op: velk_ir::ir::Operation::FloatAdd(Precision::Single),
                args: vec![Expr::Const(u64::from(1.0f32.to_bits())), Expr::Const(0)],
            },
            at: None,
        },
        Stmt::Ret {
            value: Expr::Load {
                addr: Box::new(slot),
                width: 4,
                signed: false,
            },
            at: None,
        },
    ]);
    ir.params.clear();
    let text = rendered(&ir);
    assert!(text.contains("float local_0;"), "{text}");
    assert!(text.contains("return *(uint32_t *)&local_0;"), "{text}");
}

#[test]
fn truncated_pointer_addresses_do_not_become_whole_pointer_members() {
    for addr in [
        Expr::reg(7, 32),
        Expr::bin(BinOp::Add, Expr::reg(7, 32), Expr::Const(4)),
        Expr::bin(BinOp::Add, Expr::Const(4), Expr::reg(7, 32)),
        Expr::bin(BinOp::Sub, Expr::reg(7, 32), Expr::Const(4)),
    ] {
        let mut ir = declared_member(
            vec![Stmt::Ret {
                value: Expr::Load {
                    addr: Box::new(addr),
                    width: 4,
                    signed: false,
                },
                at: None,
            }],
            CType::U32,
            4,
            "uint32_t value; uint32_t next;",
        );
        ir.members.extend([
            Member {
                structure: "record".to_owned(),
                offset: 4,
                name: "next".to_owned(),
                ty: CType::U32,
                width: 4,
            },
            Member {
                structure: "record".to_owned(),
                offset: -4,
                name: "before".to_owned(),
                ty: CType::U32,
                width: 4,
            },
        ]);
        let text = rendered(&ir);
        assert!(text.contains("(uint32_t)(uintptr_t)p"), "{text}");
        assert!(!text.contains("p->"), "{text}");
    }
}
