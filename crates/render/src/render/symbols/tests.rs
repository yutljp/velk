use super::*;

#[test]
fn reserving_a_name_reserves_its_short_and_sanitized_forms() {
    let mut symbols = Symbols::default();
    symbols.reserve_name("plain_name");
    assert_eq!(
        symbols.reserved_names,
        HashSet::from(["plain_name".to_owned()])
    );
    let mut symbols = Symbols::default();
    symbols.reserve_name("<a::Kind as b::Show>::fmt");
    assert_eq!(
        symbols.reserved_names,
        HashSet::from([
            "<a::Kind as b::Show>::fmt".to_owned(),
            "_a__Kind_as_b__Show___fmt".to_owned(),
            "Kind::fmt".to_owned(),
            "Kind__fmt".to_owned(),
        ])
    );
}

#[test]
fn macho_names_strip_one_prefix_only_when_safe() {
    let mut symbols = Symbols {
        functions: HashMap::from([
            (1, "_plain".into()),
            (2, "__double".into()),
            (3, "_int".into()),
            (4, "_1digit".into()),
            (5, "_taken".into()),
        ]),
        import_slots: HashMap::from([(6, "_memcpy".into())]),
        library_prototypes: HashMap::from([(
            "_memcpy".into(),
            velk_prototypes::prototypes::of("memcpy", false)
                .unwrap()
                .clone(),
        )]),
        data: HashMap::from([(7, "taken".into()), (8, "_object".into())]),
        ..Default::default()
    };
    symbols.use_macho_c_names();
    for (address, expected) in [
        (1, "plain"),
        (2, "_double"),
        (3, "_int"),
        (4, "_1digit"),
        (5, "_taken"),
    ] {
        assert_eq!(symbols.functions[&address], expected);
        let mut ir = velk_ir::ir::FunctionIr::single_block(
            velk_base::target::Isa::AArch64,
            vec![velk_ir::ir::Stmt::Ret {
                value: velk_ir::ir::Expr::Const(1),
                at: None,
            }],
        );
        ir.addr = address;
        ir.ret_type = velk_types::types::CType::I32;
        let code = super::super::render(&ir, &[], &symbols, &[]);
        assert!(
            code.contains(&format!("int32_t {expected}(void)")),
            "{code}"
        );
    }
    assert_eq!(symbols.import_slots[&6], "memcpy");
    assert!(symbols.library_prototypes.contains_key("memcpy"));
    assert!(!symbols.library_prototypes.contains_key("_memcpy"));
    assert_eq!(symbols.data[&8], "object");
    let mut ir = velk_ir::ir::FunctionIr::single_block(
        velk_base::target::Isa::AArch64,
        vec![velk_ir::ir::Stmt::Ret {
            value: velk_ir::ir::Expr::Load {
                addr: Box::new(velk_ir::ir::Expr::Const(8)),
                width: 32,
                signed: true,
            },
            at: None,
        }],
    );
    ir.ret_type = velk_types::types::CType::I32;
    let code = super::super::render(&ir, &[], &symbols, &[(8, 4)]);
    assert!(code.contains("extern int64_t object;"), "{code}");
    assert!(code.contains("return object;"), "{code}");
}

#[test]
fn shared_names_follow_the_tables_once_told_of_a_change() {
    let mut symbols = Symbols {
        functions: HashMap::from([(0x40, "ns::run".to_owned())]),
        import_slots: HashMap::from([(0x50, "puts".to_owned())]),
        data: HashMap::from([(0x60, "table.1".to_owned())]),
        ..Default::default()
    };
    assert_eq!(
        symbols.shared().functions,
        HashSet::from(["ns__run".to_owned()])
    );
    assert_eq!(
        symbols.written().functions,
        HashSet::from(["ns::run".to_owned()])
    );
    assert_eq!(
        symbols.shared().import_slots,
        HashSet::from(["puts".to_owned()])
    );
    assert_eq!(symbols.shared().data, HashSet::from(["table_1".to_owned()]));
    assert_eq!(
        symbols.written().data,
        HashSet::from(["table.1".to_owned()])
    );
    symbols.functions.insert(0x40, "renamed".to_owned());
    symbols.renamed();
    assert_eq!(
        symbols.shared().functions,
        HashSet::from(["renamed".to_owned()])
    );
    assert_eq!(
        symbols.written().functions,
        HashSet::from(["renamed".to_owned()])
    );
}

#[test]
fn source_names_reserve_their_emitted_forms() {
    let mut symbols = Symbols::default();
    symbols.reserve_name("root::module::Type::method(int)");
    assert_eq!(
        symbols.reserved_names,
        HashSet::from([
            "root::module::Type::method(int)".to_owned(),
            "root__module__Type__method_int_".to_owned(),
            "Type::method".to_owned(),
            "Type__method".to_owned(),
        ])
    );
}

#[test]
fn reserving_aliases_preserves_symbol_bindings() {
    let mut symbols = Symbols {
        functions: HashMap::from([(0x40, "original".to_owned())]),
        import_slots: HashMap::from([(0x40, "imported".to_owned())]),
        data: HashMap::from([(0x40, "object".to_owned())]),
        ..Default::default()
    };
    symbols.reserve_name("velk_x86_fs_base");
    symbols.reserve_name("velk_x86_fs_base");
    assert_eq!(
        symbols.reserved_names,
        HashSet::from(["velk_x86_fs_base".to_owned()])
    );
    assert_eq!(symbols.functions[&0x40], "original");
    assert_eq!(symbols.import_slots[&0x40], "imported");
    assert_eq!(symbols.data[&0x40], "object");
}
