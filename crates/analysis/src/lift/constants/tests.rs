use std::collections::HashSet;

use super::{Facts, Known, Rules, apply, entries, value};
use crate::lift::calls::bare;
use velk_arch::arch::mips32::{FP, GP, SP};
use velk_base::target::Isa;
use velk_ir::ir::{BinOp, Block, Cond, Expr, RegRef, Stmt};
use velk_loader::loader::Image;
use velk_types::types::CallKind;

const START: u64 = 0x1000;
/// t9 and s0, as the IR numbers them.
const T9: u16 = 15;
const S0: u16 = 16;

fn image() -> Image {
    Image::from_code(Isa::Mips32, START, vec![0; 64])
}

fn rules() -> Rules {
    Rules {
        at_entry: Known::from([(T9, START)]),
        fixed: &[GP],
        frame: &[SP, FP],
        saved: &[S0],
        folds: true,
        calls_through_registers: true,
    }
}

fn assign(index: u16, value: Expr) -> Stmt {
    Stmt::Assign {
        dest: RegRef { index, width: 64 },
        value,
        at: None,
    }
}

fn slot(offset: u64) -> Expr {
    Expr::bin(BinOp::Add, Expr::reg(SP, 64), Expr::Const(offset))
}

fn store(addr: Expr, value: Expr) -> Stmt {
    Stmt::Store {
        addr,
        value,
        width: 4,
        at: None,
    }
}

fn load(addr: Expr) -> Expr {
    Expr::Load {
        addr: Box::new(addr),
        width: 4,
        signed: false,
    }
}

fn follow(stmts: &[Stmt]) -> Facts {
    let (image, rules) = (image(), rules());
    let mut known = Facts::of(&rules.at_entry);
    for stmt in stmts {
        apply(&mut known, stmt, &image, &rules);
    }
    known
}

#[test]
fn an_expression_of_known_registers_is_its_value() {
    let (image, rules) = (image(), rules());
    let known = Facts::of(&Known::from([(1, 0x1_0000_0010), (2, 4)]));
    let eval = |expr: &Expr| value(&known, expr, &image, &rules);
    assert_eq!(eval(&Expr::Const(7)), Some(7));
    assert_eq!(eval(&Expr::reg(1, 64)), Some(0x1_0000_0010));
    // A read of 32 bits gives the low word.
    assert_eq!(eval(&Expr::reg(1, 32)), Some(0x10));
    assert_eq!(
        eval(&Expr::bin(BinOp::Add, Expr::reg(1, 32), Expr::reg(2, 64))),
        Some(0x14)
    );
    assert_eq!(eval(&Expr::reg(3, 64)), None);
    assert_eq!(
        eval(&Expr::bin(BinOp::Add, Expr::reg(1, 64), Expr::reg(3, 64))),
        None
    );
}

#[test]
fn an_assignment_makes_its_register_known_or_unknown() {
    let known = follow(&[
        assign(1, Expr::Const(0x40)),
        assign(2, Expr::bin(BinOp::Add, Expr::reg(1, 64), Expr::Const(8))),
        assign(1, load(Expr::reg(5, 64))),
    ]);
    assert_eq!(known.registers.get(&2), Some(&0x48));
    assert_eq!(known.registers.get(&1), None);
    // The function's own address is in t9 where it begins.
    assert_eq!(known.registers.get(&T9), Some(&START));
}

#[test]
fn a_word_stored_in_the_frame_is_read_back() {
    let known = follow(&[
        assign(1, Expr::Const(0x5a_4c90)),
        store(slot(16), Expr::reg(1, 64)),
        assign(2, load(slot(16))),
        // Another slot holds nothing known.
        assign(3, load(slot(20))),
    ]);
    assert_eq!(known.registers.get(&2), Some(&0x5a_4c90));
    assert_eq!(known.registers.get(&3), None);
    // A store of something unknown forgets the slot.
    let known = follow(&[
        store(slot(16), Expr::Const(1)),
        store(slot(16), Expr::reg(9, 64)),
        assign(2, load(slot(16))),
    ]);
    assert_eq!(known.registers.get(&2), None);
}

#[test]
fn moving_the_stack_pointer_forgets_its_slots() {
    let known = follow(&[
        store(slot(16), Expr::Const(1)),
        assign(
            SP,
            Expr::bin(BinOp::Add, Expr::reg(SP, 64), Expr::Const(32)),
        ),
        assign(2, load(slot(16))),
    ]);
    assert_eq!(known.registers.get(&2), None);
}

#[test]
fn a_call_keeps_what_its_convention_keeps() {
    let image = image();
    let known = follow(&[
        assign(GP, Expr::Const(0x5a_4c90)),
        assign(S0, Expr::Const(0x40)),
        assign(2, Expr::Const(0x41)),
        store(slot(16), Expr::Const(7)),
        bare(CallKind::Invoke, &image, Some(0x2000)),
        assign(3, load(slot(16))),
    ]);
    // gp keeps its value through the function, s0 is saved by the callee,
    // an argument register is not, and nothing took the slot's address.
    assert_eq!(known.registers.get(&GP), Some(&0x5a_4c90));
    assert_eq!(known.registers.get(&S0), Some(&0x40));
    assert_eq!(known.registers.get(&2), None);
    assert_eq!(known.registers.get(&3), Some(&7));
}

#[test]
fn a_call_may_write_the_frame_from_an_address_the_code_took() {
    let image = image();
    let known = follow(&[
        store(slot(16), Expr::Const(7)),
        store(slot(32), Expr::Const(8)),
        // The address of the slot at 24 goes to a register: the callee may
        // write from there on.
        assign(2, slot(24)),
        bare(CallKind::Invoke, &image, Some(0x2000)),
        assign(3, load(slot(16))),
        assign(4, load(slot(32))),
    ]);
    assert_eq!(known.registers.get(&3), Some(&7));
    assert_eq!(known.registers.get(&4), None);
}

#[test]
fn a_saved_register_read_back_from_the_frame_keeps_its_value() {
    let known = follow(&[
        assign(S0, Expr::Const(0x40)),
        assign(1, Expr::Const(0x41)),
        // Neither slot was stored with a known value.
        assign(S0, load(slot(20))),
        assign(1, load(slot(24))),
    ]);
    assert_eq!(known.registers.get(&S0), Some(&0x40));
    assert_eq!(known.registers.get(&1), None);
}

fn block(start: u64, stmts: Vec<Stmt>) -> Block {
    Block { start, stmts }
}

fn branch(register: u16, target: u64) -> Stmt {
    Stmt::Brif {
        cond: Cond::Eq,
        lhs: Expr::reg(register, 64),
        rhs: Expr::Const(0),
        target,
        at: None,
    }
}

fn jump(target: u64) -> Stmt {
    Stmt::Br {
        target: Some(target),
        at: None,
    }
}

#[test]
fn a_block_begins_with_what_the_blocks_before_it_agree_on() {
    let (image, rules) = (image(), rules());
    // 0x1000 branches to 0x1020 or falls into 0x1010, which jumps there.
    let blocks = vec![
        block(
            0x1000,
            vec![
                assign(1, Expr::Const(5)),
                assign(2, Expr::Const(6)),
                branch(9, 0x1020),
            ],
        ),
        block(0x1010, vec![assign(2, Expr::Const(7)), jump(0x1020)]),
        block(0x1020, vec![assign(3, Expr::reg(1, 64))]),
    ];
    let begins = entries(&image, &blocks, &HashSet::new(), &rules);
    let joined = &begins[&0x1020];
    assert_eq!(joined.registers.get(&1), Some(&5));
    assert_eq!(joined.registers.get(&2), None);
    assert_eq!(begins[&0x1010].registers.get(&2), Some(&6));
}

#[test]
fn a_fixed_register_is_known_in_every_block() {
    let (image, rules) = (image(), rules());
    // gp is set in the second block; the third is a jump table's case and
    // the fourth has no branch leading to it.
    let blocks = vec![
        block(0x1000, vec![assign(1, Expr::Const(5))]),
        block(
            0x1010,
            vec![assign(GP, Expr::Const(0x5a_4c90)), jump(0x1040)],
        ),
        block(0x1020, vec![jump(0x1040)]),
        block(0x1030, vec![jump(0x1040)]),
        block(0x1040, Vec::new()),
    ];
    let cases = HashSet::from([0x1020]);
    let begins = entries(&image, &blocks, &cases, &rules);
    for start in [0x1020, 0x1030, 0x1040] {
        assert_eq!(
            begins[&start].registers.get(&GP),
            Some(&0x5a_4c90),
            "{start:x}"
        );
        // Nothing else reaches a block the branches do not show the way to.
        assert_eq!(begins[&start].registers.get(&1), None, "{start:x}");
    }
    // Two blocks that set it differently leave it unknown elsewhere.
    let mut differing = blocks;
    differing[2]
        .stmts
        .insert(0, assign(GP, Expr::Const(0x5b_0000)));
    let begins = entries(&image, &differing, &cases, &rules);
    assert!(
        begins
            .get(&0x1030)
            .is_none_or(|known| !known.registers.contains_key(&GP))
    );
}

#[test]
fn a_word_the_first_block_stores_stays_where_nothing_can_change_it() {
    let (image, rules) = (image(), rules());
    let first = vec![
        store(slot(16), Expr::Const(7)),
        store(slot(20), Expr::Const(8)),
    ];
    let read = |blocks: &[Block]| {
        let begins = entries(&image, blocks, &HashSet::from([0x1020]), &rules);
        let mut known = begins.get(&0x1020).cloned().unwrap_or_default();
        apply(&mut known, &assign(1, load(slot(16))), &image, &rules);
        apply(&mut known, &assign(2, load(slot(20))), &image, &rules);
        (
            known.registers.get(&1).copied(),
            known.registers.get(&2).copied(),
        )
    };
    // A jump table's case reads both words.
    let blocks = vec![
        block(0x1000, first),
        block(0x1010, vec![jump(0x1030)]),
        block(0x1020, vec![jump(0x1030)]),
        block(0x1030, Vec::new()),
    ];
    assert_eq!(read(&blocks), (Some(7), Some(8)));
    // A later store to one slot leaves only the other.
    let mut stored = blocks.clone();
    stored[1].stmts.insert(0, store(slot(20), Expr::reg(9, 64)));
    assert_eq!(read(&stored), (Some(7), None));
    // So does a call after the code took an address between the two.
    let mut taken = blocks.clone();
    taken[1].stmts.splice(
        0..0,
        [
            assign(2, slot(20)),
            bare(CallKind::Invoke, &image, Some(0x2000)),
        ],
    );
    assert_eq!(read(&taken), (Some(7), None));
    // Moving the stack pointer in a later block leaves neither.
    let mut moved = blocks;
    moved[3].stmts.push(assign(
        SP,
        Expr::bin(BinOp::Add, Expr::reg(SP, 64), Expr::Const(32)),
    ));
    assert_eq!(read(&moved), (None, None));
}
