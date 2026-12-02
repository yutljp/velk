mod typed;

use super::recover;
use velk_base::target::Isa;
use velk_ir::ir::{BinOp, Expr, FunctionIr, RegRef, Stmt, VARIABLE_BASE};
use velk_types::types::{CType, Param};

fn store(offset: u64, width: u8) -> Stmt {
    Stmt::Store {
        addr: Expr::bin(BinOp::Add, Expr::reg(7, 64), Expr::Const(offset)),
        value: Expr::Const(0),
        width,
        at: None,
    }
}

fn load(addr: Expr, width: u8, signed: bool) -> Expr {
    Expr::Load {
        addr: Box::new(addr),
        width,
        signed,
    }
}

fn assign(index: u16, value: Expr) -> Stmt {
    Stmt::Assign {
        dest: RegRef { index, width: 64 },
        value,
        at: None,
    }
}

/// `base + index * scale + offset`.
fn element(base: Expr, index: Expr, scale: u64, offset: u64) -> Expr {
    Expr::bin(
        BinOp::Add,
        Expr::bin(
            BinOp::Add,
            base,
            Expr::bin(BinOp::Mul, index, Expr::Const(scale)),
        ),
        Expr::Const(offset),
    )
}

fn pointer_function(stmts: Vec<Stmt>) -> FunctionIr {
    let mut ir = FunctionIr::single_block(Isa::X86_64, stmts);
    ir.params = vec![Param {
        index: 7,
        name: "a0".to_owned(),
        ty: CType::pointer_to(CType::U32),
    }];
    ir
}

#[test]
fn a_pointer_variable_accessed_at_fixed_offsets_points_at_a_structure() {
    // v1 = *a0; v2 = *(a0 + 8); v1->0 = 0; v1->8 = 0; v2->0 = 0; v2->8 = 0.
    let (v1, v2) = (VARIABLE_BASE, VARIABLE_BASE + 1);
    let put = |base: u16, offset: u64| Stmt::Store {
        addr: Expr::bin(BinOp::Add, Expr::reg(base, 64), Expr::Const(offset)),
        value: Expr::Const(0),
        width: 8,
        at: None,
    };
    let mut ir = pointer_function(vec![
        assign(v1, load(Expr::reg(7, 64), 8, false)),
        assign(
            v2,
            load(
                Expr::bin(BinOp::Add, Expr::reg(7, 64), Expr::Const(8)),
                8,
                false,
            ),
        ),
        put(v1, 0),
        put(v1, 8),
        put(v2, 0),
        put(v2, 8),
    ]);
    recover(&mut ir);
    let given = |variable| ir.value_types.get(&variable).map(ToString::to_string);
    // The two share the one layout they have.
    assert_eq!(given(v1), given(v2));
    assert!(
        given(v1).is_some_and(|ty| ty.starts_with("struct ")),
        "{:?}",
        given(v1)
    );
    assert_eq!(ir.structures.len(), 1);
}

#[test]
fn atomic_fields_contribute_to_layout_without_moving_loads() {
    use velk_ir::ir::{AtomicOp, MachineInstruction, Ordering};

    for base in [7, VARIABLE_BASE] {
        let mut stmts = Vec::new();
        if base != 7 {
            stmts.push(assign(base, load(Expr::reg(7, 64), 8, false)));
        }
        stmts.push(assign(
            VARIABLE_BASE + 2,
            load(
                Expr::bin(BinOp::Add, Expr::reg(base, 64), Expr::Const(8)),
                8,
                false,
            ),
        ));
        stmts.push(Stmt::Machine {
            at: None,
            instruction: MachineInstruction::Atomic {
                op: AtomicOp::Add,
                width: 8,
                ordering: Ordering::SeqCst,
            },
            inputs: vec![Expr::reg(base, 64), Expr::Const(1)],
            outputs: vec![RegRef {
                index: VARIABLE_BASE + 1,
                width: 64,
            }],
        });
        stmts.push(Stmt::Ret {
            value: Expr::reg(VARIABLE_BASE + 2, 64),
            at: None,
        });
        let mut ir = pointer_function(stmts);
        let original = ir.blocks.clone();
        recover(&mut ir);
        assert_eq!(format!("{:?}", ir.blocks), format!("{original:?}"));
        assert!(
            ir.structures
                .iter()
                .any(|s| s.fields == vec![(0, CType::U64), (8, CType::U64)])
        );
        let code = velk_render::render::render(&ir, &[], &Default::default(), &[]);
        assert!(code.contains("->f_8"), "{code}");
        assert!(code.contains("__atomic_fetch_add(&"), "{code}");
        assert!(code.contains("->f_0, 0x1, __ATOMIC_SEQ_CST)"), "{code}");
    }
}

#[test]
fn overlapping_atomic_fields_refuse_structure_layout() {
    use velk_ir::ir::{AtomicOp, MachineInstruction, Ordering};

    let mut ir = pointer_function(vec![
        store(4, 8),
        Stmt::Machine {
            at: None,
            instruction: MachineInstruction::Atomic {
                op: AtomicOp::Add,
                width: 8,
                ordering: Ordering::Relaxed,
            },
            inputs: vec![Expr::reg(7, 64), Expr::Const(1)],
            outputs: Vec::new(),
        },
    ]);
    recover(&mut ir);
    assert!(ir.structures.is_empty());
}

#[test]
fn fields_at_fixed_offsets_make_a_structure() {
    let mut ir = pointer_function(vec![store(0, 4), store(8, 8)]);
    recover(&mut ir);
    assert_eq!(ir.params[0].ty.to_string(), "struct sub_0_a0 *");
    assert_eq!(
        ir.structures[0].fields,
        vec![(0, CType::U32), (8, CType::U64)]
    );
    assert_eq!(ir.structures[0].size, None);
}

#[test]
fn overlapping_fields_make_no_structure() {
    let mut ir = pointer_function(vec![store(0, 8), store(4, 4)]);
    recover(&mut ir);
    assert!(ir.structures.is_empty());
    assert_eq!(ir.params[0].ty, CType::pointer_to(CType::U32));
}

#[test]
fn fields_at_a_scaled_index_make_an_array_of_structures() {
    let mut ir = pointer_function(vec![
        Stmt::Store {
            addr: element(Expr::reg(7, 64), Expr::reg(6, 64), 0x10, 0),
            value: Expr::Const(0),
            width: 8,
            at: None,
        },
        Stmt::Ret {
            value: load(
                element(Expr::reg(7, 64), Expr::reg(6, 64), 0x10, 0xc),
                2,
                true,
            ),
            at: None,
        },
    ]);
    recover(&mut ir);
    assert_eq!(ir.params[0].ty.to_string(), "struct sub_0_a0 *");
    let structure = &ir.structures[0];
    assert_eq!(structure.size, Some(0x10));
    assert_eq!(
        structure.fields,
        vec![
            (0, CType::U64),
            (
                0xc,
                CType::Int {
                    bytes: 2,
                    signed: true
                }
            )
        ]
    );
}

#[test]
fn pointers_stepping_through_the_array_place_their_fields() {
    // v1 = a0 + i * 0x18 + 0x10, stepped by whole elements; v2 points
    // at the start of one.
    let (v1, v2) = (VARIABLE_BASE, VARIABLE_BASE + 1);
    let mut ir = pointer_function(vec![
        assign(v1, element(Expr::reg(7, 64), Expr::reg(6, 64), 0x18, 0x10)),
        assign(
            v2,
            Expr::bin(BinOp::Add, Expr::reg(7, 64), Expr::Const(0x30)),
        ),
        assign(
            0,
            Expr::bin(
                BinOp::Add,
                load(
                    Expr::bin(BinOp::Sub, Expr::reg(v1, 64), Expr::Const(8)),
                    8,
                    false,
                ),
                load(Expr::reg(v1, 64), 2, true),
            ),
        ),
        assign(
            v1,
            Expr::bin(BinOp::Add, Expr::reg(v1, 64), Expr::Const(0x18)),
        ),
        Stmt::Store {
            addr: Expr::bin(BinOp::Add, Expr::reg(v2, 64), Expr::Const(8)),
            value: Expr::Const(0),
            width: 8,
            at: None,
        },
        Stmt::Ret {
            value: Expr::reg(0, 64),
            at: None,
        },
    ]);
    recover(&mut ir);
    let structure = &ir.structures[0];
    assert_eq!(structure.size, Some(0x18));
    assert_eq!(
        structure.fields,
        vec![
            (8, CType::U64),
            (
                0x10,
                CType::Int {
                    bytes: 2,
                    signed: true
                }
            )
        ]
    );
    assert_eq!(structure.elements, vec![v1, v2]);
}

#[test]
fn a_parameter_kept_on_the_stack_is_indexed_through_its_slot() {
    let slot = Expr::bin(
        BinOp::Add,
        Expr::reg(4, 64),
        Expr::Const(0xffff_ffff_ffff_fff8),
    );
    let kept = || load(slot.clone(), 8, false);
    let mut ir = pointer_function(vec![
        Stmt::Store {
            addr: slot.clone(),
            value: Expr::reg(7, 64),
            width: 8,
            at: None,
        },
        Stmt::Store {
            addr: element(kept(), Expr::reg(6, 64), 0xc, 0),
            value: Expr::Const(0),
            width: 4,
            at: None,
        },
        Stmt::Store {
            addr: element(kept(), Expr::reg(6, 64), 0xc, 8),
            value: Expr::Const(0),
            width: 4,
            at: None,
        },
    ]);
    recover(&mut ir);
    assert_eq!(ir.structures[0].size, Some(0xc));
    assert_eq!(
        ir.structures[0].fields,
        vec![(0, CType::U32), (8, CType::U32)]
    );
}

/// A loop reading `widths` at successive offsets from a pointer that
/// steps `step` bytes a turn.
fn stepping(widths: &[u8], step: u64) -> FunctionIr {
    let pointer = VARIABLE_BASE;
    let mut stmts = vec![assign(pointer, Expr::reg(7, 64))];
    let mut offset = 0;
    for width in widths {
        stmts.push(assign(
            VARIABLE_BASE + 1 + offset as u16,
            load(
                Expr::bin(BinOp::Add, Expr::reg(pointer, 64), Expr::Const(offset)),
                *width,
                false,
            ),
        ));
        offset += 8;
    }
    stmts.push(assign(
        pointer,
        Expr::bin(BinOp::Add, Expr::reg(pointer, 64), Expr::Const(step)),
    ));
    pointer_function(stmts)
}

#[test]
fn a_loop_taking_two_elements_a_turn_steps_by_one() {
    let mut ir = stepping(&[8, 4, 8, 4], 0x20);
    recover(&mut ir);
    assert_eq!(ir.structures[0].size, Some(0x10));
    assert_eq!(
        ir.structures[0].fields,
        vec![(0, CType::U64), (8, CType::U32)]
    );
}

#[test]
fn a_loop_copying_words_stays_on_scalars() {
    let mut ir = stepping(&[8, 8, 8, 8], 0x20);
    recover(&mut ir);
    assert!(ir.structures.is_empty());
}

#[test]
fn a_loop_over_elements_with_unread_fields_keeps_their_size() {
    let mut ir = stepping(&[4, 4], 0x18);
    recover(&mut ir);
    assert_eq!(ir.structures[0].size, Some(0x18));
}

#[test]
fn an_index_scaled_in_a_register_of_its_own_is_put_back() {
    let scaled = VARIABLE_BASE;
    let at = |offset: u64| {
        Expr::bin(
            BinOp::Add,
            Expr::bin(BinOp::Add, Expr::reg(7, 64), Expr::reg(scaled, 64)),
            Expr::Const(offset),
        )
    };
    let mut ir = pointer_function(vec![
        assign(
            scaled,
            Expr::bin(BinOp::Shl, Expr::reg(6, 64), Expr::Const(4)),
        ),
        Stmt::Store {
            addr: at(0),
            value: Expr::Const(0),
            width: 8,
            at: None,
        },
        Stmt::Ret {
            value: load(at(8), 4, false),
            at: None,
        },
    ]);
    recover(&mut ir);
    assert_eq!(ir.structures[0].size, Some(0x10));
    let stmts = &ir.blocks[0].stmts;
    assert_eq!(stmts.len(), 2, "{stmts:?}");
    assert!(matches!(
        &stmts[0],
        Stmt::Store { addr, .. }
            if *addr == element(Expr::reg(7, 64), Expr::reg(6, 64), 0x10, 0)
    ));
}

#[test]
fn an_integer_only_offset_points_into_an_array() {
    let element = VARIABLE_BASE;
    let mut ir = pointer_function(vec![
        assign(
            element,
            Expr::bin(
                BinOp::Add,
                Expr::bin(BinOp::Mul, Expr::reg(6, 64), Expr::Const(0xc)),
                Expr::reg(7, 64),
            ),
        ),
        Stmt::Store {
            addr: Expr::reg(element, 64),
            value: Expr::Const(0),
            width: 4,
            at: None,
        },
        Stmt::Store {
            addr: Expr::bin(BinOp::Add, Expr::reg(element, 64), Expr::Const(8)),
            value: Expr::Const(0),
            width: 4,
            at: None,
        },
        Stmt::Ret {
            value: Expr::reg(7, 64),
            at: None,
        },
    ]);
    ir.params[0].ty = CType::I64;
    recover(&mut ir);
    assert_eq!(ir.params[0].ty.to_string(), "struct sub_0_a0 *");
    assert_eq!(ir.structures[0].size, Some(0xc));
    assert_eq!(ir.structures[0].elements, vec![element]);
}

#[test]
fn an_integer_computed_with_is_no_pointer() {
    let mut ir = pointer_function(vec![
        Stmt::Store {
            addr: element(Expr::reg(7, 64), Expr::reg(6, 64), 0x10, 0),
            value: Expr::Const(0),
            width: 8,
            at: None,
        },
        Stmt::Store {
            addr: element(Expr::reg(7, 64), Expr::reg(6, 64), 0x10, 8),
            value: Expr::Const(0),
            width: 8,
            at: None,
        },
        Stmt::Ret {
            value: Expr::bin(BinOp::Mul, Expr::reg(7, 64), Expr::Const(3)),
            at: None,
        },
    ]);
    ir.params[0].ty = CType::I64;
    recover(&mut ir);
    assert!(ir.structures.is_empty());
    assert_eq!(ir.params[0].ty, CType::I64);
}

#[test]
fn fields_c_would_place_elsewhere_make_no_array() {
    // A 4-byte field at offset 2 would be padded to offset 4 in C.
    let mut ir = pointer_function(vec![
        Stmt::Store {
            addr: element(Expr::reg(7, 64), Expr::reg(6, 64), 8, 0),
            value: Expr::Const(0),
            width: 2,
            at: None,
        },
        Stmt::Store {
            addr: element(Expr::reg(7, 64), Expr::reg(6, 64), 8, 2),
            value: Expr::Const(0),
            width: 4,
            at: None,
        },
    ]);
    recover(&mut ir);
    assert!(ir.structures.is_empty());
}

#[test]
fn a_scalar_array_stays_one() {
    // a0[i] and a0[i + 1] are the same field of a 4-byte element.
    let mut ir = pointer_function(vec![
        Stmt::Store {
            addr: element(Expr::reg(7, 64), Expr::reg(6, 64), 4, 0),
            value: Expr::Const(0),
            width: 4,
            at: None,
        },
        Stmt::Store {
            addr: element(Expr::reg(7, 64), Expr::reg(6, 64), 4, 4),
            value: Expr::Const(0),
            width: 4,
            at: None,
        },
    ]);
    recover(&mut ir);
    assert!(ir.structures.is_empty());
    assert_eq!(ir.params[0].ty, CType::pointer_to(CType::U32));
}
