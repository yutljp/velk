use super::stack_locals;
use velk_base::target::Isa;
use velk_ir::ir::{BinOp, Expr, FunctionIr, RegRef, Stmt, VARIABLE_BASE};
use velk_types::types::{CType, Convention, Param, StackParam};

#[test]
fn spilled_pointer_evidence_requires_the_native_width() {
    for isa in [Isa::X86_64, Isa::AArch64, Isa::I386, Isa::Arm32] {
        let sp = velk_arch::arch::stack_pointer(isa);
        let ir = FunctionIr::single_block(
            isa,
            vec![Stmt::Call {
                kind: velk_types::types::CallKind::Invoke,
                target: Some(0x1000),
                through: None,
                convention: Convention::of(isa, velk_base::target::Format::Elf, false),
                args: Some(vec![Expr::Load {
                    addr: Box::new(Expr::bin(BinOp::Sub, Expr::reg(sp, 64), Expr::Const(8))),
                    width: 8,
                    signed: false,
                }]),
                floats_named: false,
                abi: None,
                outputs: Vec::new(),
                clobbers: Some(Default::default()),
                via: None,
                at: None,
            }],
        );
        let symbols = crate::render::Symbols {
            function_parameters: [(0x1000, vec![CType::pointer_to(CType::Void)])].into(),
            ..Default::default()
        };
        let (types, _, _) = super::slot_types(&ir, sp, &[Some(0)], &Default::default(), &symbols);
        assert_eq!(
            types.contains_key(&-8),
            velk_arch::arch::pointer_bytes(isa) == 8
        );
    }
}

#[test]
fn pointer_parameters_retype_spilled_words_without_integer_uses() {
    for integer_use in [false, true] {
        let isa = Isa::X86_64;
        let sp = velk_arch::arch::stack_pointer(isa);
        let slot = Expr::bin(BinOp::Sub, Expr::reg(sp, 64), Expr::Const(8));
        let mut stmts = vec![
            Stmt::Store {
                addr: slot.clone(),
                value: Expr::reg(7, 64),
                width: 8,
                at: None,
            },
            Stmt::Call {
                kind: velk_types::types::CallKind::Invoke,
                target: Some(0x1000),
                through: None,
                convention: Convention::GoAmd64,
                args: Some(vec![
                    Expr::Load {
                        addr: Box::new(slot.clone()),
                        width: 8,
                        signed: false,
                    },
                    Expr::Const(7),
                ]),
                floats_named: false,
                abi: None,
                outputs: Vec::new(),
                clobbers: Some(Default::default()),
                via: None,
                at: None,
            },
        ];
        if integer_use {
            stmts.push(Stmt::Assign {
                dest: RegRef {
                    index: VARIABLE_BASE,
                    width: 64,
                },
                value: Expr::Load {
                    addr: Box::new(slot),
                    width: 8,
                    signed: false,
                },
                at: None,
            });
        }
        let mut ir = FunctionIr::single_block(isa, stmts);
        ir.params.push(Param {
            index: 7,
            name: "word".to_owned(),
            ty: CType::U64,
        });
        let symbols = crate::render::Symbols {
            function_parameters: [(0x1000, vec![CType::pointer_to(CType::Void)])].into(),
            ..Default::default()
        };
        let (types, _, _) = super::slot_types(&ir, sp, &[Some(0)], &Default::default(), &symbols);
        assert_eq!(
            types.get(&-8).is_some_and(CType::is_pointer),
            !integer_use,
            "integer use: {integer_use}, inferred type: {:?}",
            types.get(&-8)
        );
    }
}

#[test]
fn extended_frame_bounds_exclude_incoming_parameter_addresses() {
    let address = |slot: i64| Expr::bin(BinOp::Add, Expr::reg(4, 64), Expr::Const(slot as u64));
    let mut stmts = Vec::new();
    let values = [
        address(-32),
        Expr::bin(BinOp::Add, Expr::reg(VARIABLE_BASE, 64), Expr::Const(8)),
        address(32),
        address(8),
    ];
    let assignments = values.into_iter().enumerate();
    for (index, value) in assignments {
        stmts.push(Stmt::Assign {
            dest: RegRef {
                index: VARIABLE_BASE + index as u16,
                width: 64,
            },
            value,
            at: None,
        });
    }
    let mut ir = FunctionIr::single_block(Isa::X86_64, stmts);
    ir.stack_params.push(StackParam {
        offset: 8,
        size: 8,
        name: "incoming".to_owned(),
        ty: CType::U64,
        position: 0,
    });
    let locals = stack_locals(&ir, &[Some(0)], &Default::default(), &Default::default());
    assert_eq!(locals.declarations.len(), 1);
    let local = &locals.declarations[0];
    let parameter = local.byte_address(8);
    assert!(!locals.parts.values().any(|address| *address == parameter));
    assert!(!locals.bounds.values().any(|address| *address == parameter));
    assert!(
        locals
            .bounds
            .values()
            .any(|address| *address == local.byte_address(32))
    );
}

fn scalar_stack_binding(adjustment: Option<Expr>, slots: i64) -> FunctionIr {
    let loaded = || Expr::Load {
        addr: Box::new(Expr::reg(31, 64)),
        width: 8,
        signed: false,
    };
    let mut stmts = vec![Stmt::Assign {
        dest: RegRef {
            index: VARIABLE_BASE,
            width: 64,
        },
        value: loaded(),
        at: None,
    }];
    if let Some(value) = adjustment {
        stmts.push(Stmt::Assign {
            dest: RegRef {
                index: 31,
                width: 64,
            },
            value,
            at: None,
        });
    }
    stmts.push(Stmt::Ret {
        value: Expr::bin(BinOp::Xor, Expr::reg(VARIABLE_BASE, 64), loaded()),
        at: None,
    });
    let mut ir = FunctionIr::single_block(Isa::AArch64, stmts);
    ir.convention = Convention::Aapcs64;
    ir.ret_type = CType::U64;
    ir.params = vec![Param {
        index: 0,
        name: "adjustment".to_owned(),
        ty: CType::U64,
    }];
    ir.stack_params = (0..slots)
        .map(|slot| StackParam {
            offset: slot * 8,
            size: 8,
            name: format!("incoming_{slot}"),
            ty: CType::U64,
            position: slot as usize + 1,
        })
        .collect();
    ir
}

#[test]
fn legacy_stack_binding_rejects_a_dynamic_sp_origin() {
    let ir = scalar_stack_binding(
        Some(Expr::bin(BinOp::Sub, Expr::reg(31, 64), Expr::reg(0, 64))),
        1,
    );
    let frames = velk_analysis::passes::frame_slots::block_entry_frame_offsets(&ir, 31);
    let locals = stack_locals(&ir, &frames, &Default::default(), &Default::default());
    assert!(locals.slots.is_empty(), "{:?}", locals.slots);
    assert!(locals.parts.is_empty(), "{:?}", locals.parts);
    assert!(locals.parameter_addresses.is_empty());
}

#[test]
fn legacy_stack_binding_rejects_different_constant_sp_origins() {
    let ir = scalar_stack_binding(
        Some(Expr::bin(BinOp::Add, Expr::reg(31, 64), Expr::Const(16))),
        3,
    );
    let frames = velk_analysis::passes::frame_slots::block_entry_frame_offsets(&ir, 31);
    let locals = stack_locals(&ir, &frames, &Default::default(), &Default::default());
    assert!(locals.slots.is_empty(), "{:?}", locals.slots);
    assert!(locals.parts.is_empty(), "{:?}", locals.parts);
    assert!(locals.parameter_addresses.is_empty());
}

#[test]
fn legacy_stack_binding_keeps_a_stable_sp_origin() {
    let ir = scalar_stack_binding(None, 1);
    let frames = velk_analysis::passes::frame_slots::block_entry_frame_offsets(&ir, 31);
    let locals = stack_locals(&ir, &frames, &Default::default(), &Default::default());
    assert_eq!(locals.slots.len(), 1);
    assert!(
        locals.slots.values().any(|name| name == "incoming_0"),
        "{:?}",
        locals.slots
    );
    assert!(locals.parameter_addresses.is_empty());
}
fn set_access_widths(ir: &mut FunctionIr, first: u8, second: u8) {
    let Stmt::Assign {
        value: Expr::Load { width, .. },
        ..
    } = &mut ir.blocks[0].stmts[0]
    else {
        panic!("expected initial load");
    };
    *width = first;
    let Stmt::Ret {
        value: Expr::Bin { rhs, .. },
        ..
    } = ir.blocks[0].stmts.last_mut().unwrap()
    else {
        panic!("expected return expression");
    };
    let Expr::Load { width, .. } = rhs.as_mut() else {
        panic!("expected final load");
    };
    *width = second;
}

#[test]
fn legacy_stack_binding_keeps_a_compatible_partial_view() {
    let mut ir = scalar_stack_binding(None, 1);
    set_access_widths(&mut ir, 8, 4);
    let locals = stack_locals(&ir, &[Some(0)], &Default::default(), &Default::default());
    assert!(locals.slots.values().any(|name| name == "incoming_0"));
    assert_eq!(locals.widths.get("incoming_0"), Some(&8));
    assert_eq!(locals.parameter_addresses.len(), 1);
    assert!(
        locals
            .parameter_addresses
            .keys()
            .any(|(_, width)| *width == 4)
    );
}

#[test]
fn legacy_stack_binding_rejects_an_unsupported_same_address_width() {
    let mut ir = scalar_stack_binding(None, 1);
    set_access_widths(&mut ir, 8, 16);
    let locals = stack_locals(&ir, &[Some(0)], &Default::default(), &Default::default());
    assert!(locals.slots.is_empty(), "{:?}", locals.slots);
    assert!(locals.parts.is_empty());
    assert!(locals.parameter_addresses.is_empty());
}

#[test]
fn legacy_stack_binding_rejects_access_past_actual_scalar_storage() {
    let mut ir = scalar_stack_binding(None, 1);
    ir.stack_params[0].ty = CType::U32;
    set_access_widths(&mut ir, 4, 8);
    let locals = stack_locals(&ir, &[Some(0)], &Default::default(), &Default::default());
    assert!(locals.slots.is_empty(), "{:?}", locals.slots);
    assert!(locals.parts.is_empty());
    assert!(locals.parameter_addresses.is_empty());
}
#[derive(Clone, Copy)]
enum FrameBase {
    Dynamic,
    Fixed,
}

fn address_value_binding(dynamic: FrameBase, indexed: bool) -> super::Locals {
    let dynamic = matches!(dynamic, FrameBase::Dynamic);
    let mut ir = scalar_stack_binding(
        dynamic.then(|| Expr::bin(BinOp::Sub, Expr::reg(31, 64), Expr::reg(0, 64))),
        3,
    );
    let Stmt::Assign {
        value: Expr::Load { addr, .. },
        ..
    } = &mut ir.blocks[0].stmts[0]
    else {
        panic!("expected initial load");
    };
    **addr = Expr::bin(BinOp::Add, Expr::reg(31, 64), Expr::Const(16));
    let address = if indexed {
        Expr::bin(
            BinOp::Add,
            Expr::bin(BinOp::Add, Expr::reg(31, 64), Expr::Const(20)),
            Expr::reg(0, 64),
        )
    } else {
        Expr::bin(BinOp::Add, Expr::reg(31, 64), Expr::Const(16))
    };
    *ir.blocks[0].stmts.last_mut().unwrap() = Stmt::Ret {
        value: address,
        at: None,
    };
    let frames = velk_analysis::passes::frame_slots::block_entry_frame_offsets(&ir, 31);
    stack_locals(&ir, &frames, &Default::default(), &Default::default())
}

#[test]
fn legacy_stack_binding_rejects_a_dynamic_address_value_origin() {
    let locals = address_value_binding(FrameBase::Dynamic, /* indexed */ false);
    assert!(locals.slots.is_empty(), "{:?}", locals.slots);
    assert!(locals.parts.is_empty());
}

#[test]
fn legacy_stack_binding_keeps_a_stable_address_value_origin() {
    let locals = address_value_binding(FrameBase::Fixed, /* indexed */ false);
    assert!(locals.slots.values().any(|name| name == "incoming_2"));
}

#[test]
fn legacy_stack_binding_rejects_a_dynamic_indexed_address_origin() {
    let locals = address_value_binding(FrameBase::Dynamic, /* indexed */ true);
    assert!(locals.slots.is_empty(), "{:?}", locals.slots);
    assert!(locals.parts.is_empty());
}

#[test]
fn legacy_stack_binding_keeps_a_stable_indexed_address_origin() {
    let locals = address_value_binding(FrameBase::Fixed, /* indexed */ true);
    assert!(locals.slots.values().any(|name| name == "incoming_2"));
}

#[test]
fn legacy_stack_binding_keeps_invariant_sp_with_an_indirect_exit() {
    let mut ir = scalar_stack_binding(None, 1);
    *ir.blocks[0].stmts.last_mut().unwrap() = Stmt::BrIndirect {
        target: Expr::reg(0, 64),
        at: None,
    };
    let locals = stack_locals(&ir, &[Some(0)], &Default::default(), &Default::default());
    assert!(locals.slots.values().any(|name| name == "incoming_0"));
}
fn invariant_unknown_entry() -> FunctionIr {
    let mut ir = scalar_stack_binding(None, 1);
    *ir.blocks[0].stmts.last_mut().unwrap() = Stmt::BrIndirect {
        target: Expr::reg(0, 64),
        at: None,
    };
    ir.blocks.push(velk_ir::ir::Block {
        start: 8,
        stmts: vec![Stmt::Ret {
            value: Expr::Load {
                addr: Box::new(Expr::reg(31, 64)),
                width: 8,
                signed: false,
            },
            at: None,
        }],
    });
    ir
}

fn binding_call(clobbers: Option<velk_types::types::Registers>) -> Stmt {
    Stmt::Call {
        kind: velk_types::types::CallKind::Invoke,
        target: Some(0x1000),
        through: None,
        convention: Convention::Aapcs64,
        args: Some(Vec::new()),
        floats_named: false,
        abi: None,
        outputs: velk_ir::ir::fallback_call_outputs(Convention::Aapcs64, clobbers),
        clobbers,
        via: None,
        at: None,
    }
}

#[test]
fn legacy_stack_binding_derives_an_invariant_unknown_entry() {
    let ir = invariant_unknown_entry();
    let locals = stack_locals(
        &ir,
        &[Some(0), None],
        &Default::default(),
        &Default::default(),
    );
    assert!(locals.slots.values().any(|name| name == "incoming_0"));
}

#[test]
fn legacy_stack_binding_derives_an_invariant_exception_entry() {
    let mut ir = invariant_unknown_entry();
    ir.blocks[0].stmts.insert(1, binding_call(None));
    *ir.blocks[0].stmts.last_mut().unwrap() = Stmt::Ret {
        value: Expr::reg(VARIABLE_BASE, 64),
        at: None,
    };
    ir.landing_pads = vec![(8, vec![(0, 4)])];
    let locals = stack_locals(
        &ir,
        &[Some(0), None],
        &Default::default(),
        &Default::default(),
    );
    assert!(locals.slots.values().any(|name| name == "incoming_0"));
}

#[test]
fn legacy_stack_binding_rejects_a_contradictory_known_entry() {
    let ir = invariant_unknown_entry();
    let locals = stack_locals(
        &ir,
        &[Some(0), Some(16)],
        &Default::default(),
        &Default::default(),
    );
    assert!(locals.slots.is_empty());
    assert!(locals.parts.is_empty());
}

#[test]
fn legacy_stack_binding_rejects_an_opaque_unknown_entry() {
    let mut ir = invariant_unknown_entry();
    ir.blocks[1].stmts.insert(
        0,
        Stmt::Unsupported {
            at: None,
            text: "opaque".to_owned(),
            writes: Some(Vec::new()),
        },
    );
    let locals = stack_locals(
        &ir,
        &[Some(0), None],
        &Default::default(),
        &Default::default(),
    );
    assert!(locals.slots.is_empty());
    assert!(locals.parts.is_empty());
}

#[test]
fn legacy_stack_binding_rejects_a_transient_unknown_entry_adjustment() {
    let mut ir = invariant_unknown_entry();
    for (position, op) in [BinOp::Sub, BinOp::Add].into_iter().enumerate() {
        ir.blocks[1].stmts.insert(
            position,
            Stmt::Assign {
                dest: RegRef {
                    index: 31,
                    width: 64,
                },
                value: Expr::bin(op, Expr::reg(31, 64), Expr::Const(16)),
                at: None,
            },
        );
    }
    let locals = stack_locals(
        &ir,
        &[Some(0), None],
        &Default::default(),
        &Default::default(),
    );
    assert!(locals.slots.is_empty());
    assert!(locals.parts.is_empty());
}

#[test]
fn legacy_stack_binding_rejects_a_call_that_clobbers_sp() {
    let mut ir = invariant_unknown_entry();
    ir.blocks[1]
        .stmts
        .insert(0, binding_call(Some([31].into_iter().collect())));
    let locals = stack_locals(
        &ir,
        &[Some(0), None],
        &Default::default(),
        &Default::default(),
    );
    assert!(locals.slots.is_empty());
    assert!(locals.parts.is_empty());
}
