use super::{register_writes, returns_32, specialize_widths};
use velk_base::target::Isa;
use velk_ir::ir::{Block, Expr, FunctionIr, Operation, Stmt, VARIABLE_BASE};
use velk_types::types::Convention;

fn two_outputs() -> Stmt {
    let mut outputs =
        velk_ir::ir::fallback_call_outputs(Convention::Aapcs64, Some([0, 1].into_iter().collect()));
    for (index, output) in outputs.iter_mut().enumerate() {
        output.dest.index = VARIABLE_BASE + index as u16;
    }
    outputs.reverse();
    Stmt::Call {
        kind: velk_types::types::CallKind::Invoke,
        target: Some(0x1000),
        through: None,
        convention: Convention::Aapcs64,
        args: Some(Vec::new()),
        floats_named: true,
        abi: None,
        clobbers: Some([0, 1].into_iter().collect()),
        outputs,
        via: None,
        at: None,
    }
}

#[test]
fn narrow_call_return_applies_only_to_primary_provenance() {
    let blocks = vec![Block {
        start: 0,
        stmts: vec![two_outputs()],
    }];
    let writes = register_writes(&blocks, &|_| true);
    assert_eq!(writes[&VARIABLE_BASE], [32]);
    assert_eq!(writes[&(VARIABLE_BASE + 1)], [64]);
    assert!(!writes.contains_key(&0));
    assert!(!writes.contains_key(&1));
}

#[test]
fn a_secondary_only_call_is_not_a_narrow_primary() {
    let mut call = two_outputs();
    if let Stmt::Call { outputs, .. } = &mut call {
        outputs.retain(|output| output.register == 1);
    }
    let blocks = vec![Block {
        start: 0,
        stmts: vec![
            call,
            Stmt::Ret {
                value: Expr::reg(VARIABLE_BASE + 1, 64),
                at: None,
            },
        ],
    }];
    assert!(!returns_32(&blocks, &|_| true));
}

#[test]
fn specializing_a_primary_keeps_secondary_bits_and_provenance() {
    let mut ir = FunctionIr::single_block(
        Isa::AArch64,
        vec![
            two_outputs(),
            Stmt::Ret {
                value: Expr::Apply {
                    op: Operation::Results,
                    args: vec![
                        Expr::bin(
                            velk_ir::ir::BinOp::And,
                            Expr::reg(VARIABLE_BASE, 64),
                            Expr::Const(0xffff_ffff),
                        ),
                        Expr::reg(VARIABLE_BASE + 1, 64),
                    ],
                },
                at: None,
            },
        ],
    );
    let registers_used_only_at_32_bits = specialize_widths(&mut ir, &|_| true);
    assert!(registers_used_only_at_32_bits.contains(&VARIABLE_BASE));
    assert!(!registers_used_only_at_32_bits.contains(&(VARIABLE_BASE + 1)));
    let outputs = ir.blocks[0].stmts[0].call_outputs();
    assert_eq!(
        outputs
            .iter()
            .map(|output| (output.register, output.dest.index, output.dest.width))
            .collect::<Vec<_>>(),
        [(1, VARIABLE_BASE + 1, 64), (0, VARIABLE_BASE, 32),]
    );
}
#[test]
fn pending_call_boundary_keeps_full_physical_output_width() {
    let mut call = two_outputs();
    if let Stmt::Call { abi, .. } = &mut call {
        *abi = Some(crate::passes::test_call_abi(Vec::new(), false));
    }
    let register = call.primary_call_output().unwrap().dest.index;
    let mut ir = FunctionIr::single_block(
        Isa::AArch64,
        vec![
            call,
            Stmt::Ret {
                value: Expr::reg(register, 64),
                at: None,
            },
        ],
    );
    specialize_widths(&mut ir, &|_| true);
    assert_eq!(
        ir.blocks[0].stmts[0]
            .primary_call_output()
            .unwrap()
            .dest
            .width,
        64
    );
    assert!(matches!(
        ir.blocks[0].stmts[1],
        Stmt::Ret {
            value: Expr::Reg { width: 64, .. },
            ..
        }
    ));
}
fn assign(index: u16, value: Expr) -> Stmt {
    Stmt::Assign {
        dest: velk_ir::ir::RegRef { index, width: 64 },
        value,
        at: None,
    }
}

fn word(value: Expr) -> Expr {
    Expr::SignExtend {
        value: Box::new(value),
        width: 4,
    }
}

#[test]
fn a_variable_of_extended_words_becomes_a_32_bit_variable() {
    use velk_ir::ir::{BinOp, Cond};
    let (count, limit) = (VARIABLE_BASE, VARIABLE_BASE + 1);
    let mut ir = FunctionIr::single_block(
        Isa::RiscV64,
        vec![
            assign(count, Expr::Const(u64::MAX)),
            assign(limit, word(Expr::reg(0, 64))),
        ],
    );
    ir.blocks.push(Block {
        start: 1,
        stmts: vec![
            assign(
                count,
                word(Expr::bin(BinOp::Add, Expr::reg(count, 64), Expr::Const(1))),
            ),
            Stmt::Store {
                addr: Expr::reg(1, 64),
                value: Expr::reg(count, 64),
                width: 4,
                at: None,
            },
            Stmt::Brif {
                cond: Cond::Lt,
                lhs: Expr::reg(count, 64),
                rhs: Expr::reg(limit, 64),
                target: 1,
                at: None,
            },
        ],
    });
    ir.blocks.push(Block {
        start: 2,
        stmts: vec![Stmt::Ret {
            value: Expr::reg(count, 64),
            at: None,
        }],
    });
    let words = super::narrow_extended_words(&mut ir);
    assert_eq!(words, [count, limit].into_iter().collect());
    let narrow = |index| Expr::reg(index, 32);
    let stmts: Vec<&Stmt> = ir.blocks.iter().flat_map(|block| &block.stmts).collect();
    assert!(
        matches!(stmts[0], Stmt::Assign { dest, value: Expr::Const(0xffff_ffff), .. }
        if dest.width == 32)
    );
    assert!(matches!(stmts[1], Stmt::Assign { dest, value, .. }
        if dest.width == 32 && *value == Expr::reg(0, 64)));
    assert!(matches!(stmts[2], Stmt::Assign { dest, value, .. }
        if dest.width == 32
            && *value == Expr::bin(BinOp::Add, narrow(count), Expr::Const(1))));
    assert!(matches!(stmts[3], Stmt::Store { value, .. } if *value == narrow(count)));
    assert!(matches!(stmts[4], Stmt::Brif { lhs, rhs, .. }
        if *lhs == narrow(count) && *rhs == narrow(limit)));
    assert!(matches!(stmts[5], Stmt::Ret { value, .. } if *value == word(narrow(count))));
}

#[test]
fn a_variable_that_may_hold_more_than_a_word_is_left_alone() {
    use velk_ir::ir::BinOp;
    let (copy, loaded, mixed, register) = (
        VARIABLE_BASE,
        VARIABLE_BASE + 1,
        VARIABLE_BASE + 2,
        VARIABLE_BASE + 3,
    );
    let stmts = vec![
        // A copy of a register that came in, a 64-bit load, a word in
        // one place and a sum in another, and a variable a call writes.
        assign(copy, Expr::reg(0, 64)),
        assign(
            loaded,
            Expr::Load {
                addr: Box::new(Expr::reg(1, 64)),
                width: 8,
                signed: false,
            },
        ),
        assign(mixed, word(Expr::reg(0, 64))),
        assign(
            mixed,
            Expr::bin(BinOp::Add, Expr::reg(mixed, 64), Expr::Const(1)),
        ),
        assign(register, word(Expr::reg(copy, 64))),
        Stmt::Machine {
            at: None,
            instruction: velk_ir::ir::MachineInstruction::Rdtsc,
            inputs: vec![Expr::reg(register, 64)],
            outputs: Vec::new(),
        },
        // A machine register may hold anything on entry.
        assign(2, word(Expr::reg(0, 64))),
        Stmt::Ret {
            value: Expr::reg(mixed, 64),
            at: None,
        },
    ];
    let mut ir = FunctionIr::single_block(Isa::RiscV64, stmts.clone());
    assert!(super::narrow_extended_words(&mut ir).is_empty());
    assert_eq!(format!("{:?}", ir.blocks[0].stmts), format!("{stmts:?}"));
}

#[test]
fn a_comparison_with_a_value_no_word_holds_stays_wide() {
    use velk_ir::ir::Cond;
    let variable = VARIABLE_BASE;
    let mut ir = FunctionIr::single_block(
        Isa::RiscV64,
        vec![
            assign(variable, word(Expr::reg(0, 64))),
            Stmt::Brif {
                cond: Cond::Cc,
                lhs: Expr::reg(variable, 64),
                rhs: Expr::Const(0x8000_0000),
                target: 0,
                at: None,
            },
        ],
    );
    super::narrow_extended_words(&mut ir);
    assert!(matches!(&ir.blocks[0].stmts[1], Stmt::Brif { lhs, rhs, .. }
        if *lhs == word(Expr::reg(variable, 32)) && *rhs == Expr::Const(0x8000_0000)));
}
