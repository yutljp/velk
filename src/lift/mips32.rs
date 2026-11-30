//! Lifting of 32-bit MIPS (MIPS32 release 2, little-endian). A transfer
//! runs the instruction after it, its delay slot, before control leaves;
//! the two are lifted together, the slot first. Floating-point
//! instructions are not modelled.

pub(crate) mod decode;
pub(crate) mod text;

use std::collections::HashSet;

use decode::{Alu, Branch, Instruction, Op};

use super::flags::Flags;
use super::{Decoded, Machine, call};
use crate::arch::mips32::{FP, GP, HI, LO, RA, SP, THREAD, slot};
use crate::ir::{
    BinOp, CallKind, Cond, Convention, Expr, MachineInstruction, Operation, RegRef, Stmt,
};

const WORD: u64 = 0xffff_ffff;
/// The registers that hold a branch's operands while its delay slot,
/// which may write the registers they were read from, runs.
const HELD: [u16; 2] = [crate::ir::TEMP_BASE + 0x62, crate::ir::TEMP_BASE + 0x63];

/// One step of the code: an instruction, and with it what the encoding
/// ties to it.
pub(super) struct Step {
    instruction: Instruction,
    /// The delay slot of a transfer, lifted before the transfer leaves.
    slot: Option<Instruction>,
    /// For the delay slot of a branch that skips it when not taken: where
    /// the branch goes once the slot has run.
    then: Option<u64>,
    /// The other half of an unaligned word access, already matched.
    unaligned: bool,
}

pub(super) struct Lifter<'a> {
    stmts: Vec<Stmt>,
    image: &'a crate::loader::Image,
    summaries: super::Summaries<'a>,
    /// The function's start, which t9 holds on entry to position-
    /// independent code.
    start: u64,
    /// The address each register holds, where the block so far computed
    /// one.
    known: [Option<u32>; 32],
    /// The value the function gives gp, once its entry code has set it.
    global: Option<u32>,
    /// The addresses the entry code leaves in saved registers, as a copy
    /// of gp, until something other than the epilogue writes them.
    saved: [Option<u32>; 32],
    /// For each register, the table entry of an import it was read from.
    imported: [Option<u64>; 32],
    /// Whether the entry block is still being lifted.
    entry: bool,
    /// Whether t9 still holds the function's own address, as the caller
    /// of position-independent code leaves it: in the first block, until
    /// something writes it.
    own_address: bool,
    entered: bool,
}

fn low(value: Expr) -> Expr {
    Expr::bin(BinOp::And, value, Expr::constant(WORD))
}

fn truth(cond: Cond, lhs: Expr, rhs: Expr) -> Expr {
    Expr::Select {
        cond,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        then: Box::new(Expr::constant(1)),
        els: Box::new(Expr::constant(0)),
    }
}

fn sign_extend(value: Expr) -> Expr {
    Expr::SignExtend {
        value: Box::new(value),
        width: 4,
    }
}

impl<'a> Lifter<'a> {
    pub(super) fn new(
        image: &'a crate::loader::Image,
        summaries: super::Summaries<'a>,
        start: u64,
    ) -> Self {
        Self {
            stmts: Vec::new(),
            image,
            summaries,
            start,
            known: [None; 32],
            global: None,
            saved: [None; 32],
            imported: [None; 32],
            entry: true,
            own_address: false,
            entered: false,
        }
    }

    fn global_pointer(&self) -> Option<u64> {
        self.global.map(u64::from).or(self.image.global_pointer)
    }

    /// A register's value: 32 bits, except the stack and frame pointers,
    /// which the stack analysis follows at full width.
    fn read(&self, register: u8) -> Expr {
        match slot(register) {
            None => Expr::constant(0),
            Some(GP) if let Some(address) = self.global_pointer() => Expr::constant(address),
            Some(_) if register == 25 && self.own_address => Expr::constant(self.start),
            Some(index @ (SP | FP)) => Expr::reg(index, 64),
            Some(index) => Expr::reg(index, 32),
        }
    }

    fn assign_slot(&mut self, index: u16, value: Expr) {
        self.stmts.push(Stmt::Assign {
            dest: RegRef { index, width: 64 },
            value,
            at: None,
        });
    }

    fn write(&mut self, register: u8, value: Expr) {
        self.known[usize::from(register & 31)] = None;
        self.imported[usize::from(register & 31)] = None;
        // A saved register read back from the frame is the caller's
        // again, on that path alone: other paths still hold the address.
        let restored = matches!(&value, Expr::Load { addr, .. }
            if matches!(addr.as_ref(), Expr::Bin { lhs, .. }
                if matches!(lhs.as_ref(), Expr::Reg { index: SP | FP, .. }))
                || matches!(addr.as_ref(), Expr::Reg { index: SP | FP, .. }));
        if !restored {
            self.saved[usize::from(register & 31)] = None;
        }
        if register == 25 {
            self.own_address = false;
        }
        let Some(index) = slot(register) else {
            return;
        };
        // An address in the frame keeps its full width.
        let frame = matches!(index, SP | FP)
            && match &value {
                Expr::Reg {
                    index: SP | FP,
                    width: 64,
                } => true,
                Expr::Bin { lhs, .. } => matches!(
                    lhs.as_ref(),
                    Expr::Reg {
                        index: SP | FP,
                        width: 64
                    }
                ),
                _ => false,
            };
        let value = if frame { value } else { low(value) };
        self.assign_slot(index, value);
    }

    /// `base + offset`: at full width from the stack or frame pointer,
    /// else wrapped to 32 bits.
    fn address(&self, base: u8, offset: i64) -> Expr {
        match slot(base) {
            Some(SP | FP) => Expr::bin(BinOp::Add, self.read(base), Expr::constant(offset as u64)),
            _ if offset < 0 => low(Expr::bin(
                BinOp::Sub,
                self.read(base),
                Expr::constant(offset.unsigned_abs()),
            )),
            _ => low(Expr::bin(
                BinOp::Add,
                self.read(base),
                Expr::constant(offset as u64),
            )),
        }
    }

    fn known_address(&self, base: u8, offset: i64) -> Option<u32> {
        let base = self.known[usize::from(base & 31)]
            .or(self.saved[usize::from(base & 31)])
            .or_else(|| match slot(base) {
                Some(GP) => self.global_pointer().map(|address| address as u32),
                _ => None,
            });
        base.map(|base| base.wrapping_add(offset as u32))
    }

    fn unsupported(&mut self, instruction: &Instruction, pc: u64, writes: Option<Vec<u16>>) {
        self.stmts.push(Stmt::Unsupported {
            at: None,
            text: format!("{} at 0x{pc:x}", text::text(instruction, pc)),
            writes,
        });
    }

    fn forget(&mut self) {
        self.known = [None; 32];
        self.imported = [None; 32];
        self.own_address = false;
    }

    fn alu(op: Alu, a: Expr, b: Expr) -> Expr {
        match op {
            Alu::Add => Expr::bin(BinOp::Add, a, b),
            Alu::Sub => Expr::bin(BinOp::Sub, a, b),
            Alu::And => Expr::bin(BinOp::And, a, b),
            Alu::Or => Expr::bin(BinOp::Or, a, b),
            Alu::Xor => Expr::bin(BinOp::Xor, a, b),
            Alu::Nor => Expr::bin(BinOp::Xor, Expr::bin(BinOp::Or, a, b), Expr::constant(WORD)),
            Alu::Less => truth(Cond::Lt, a, b),
            // Below zero's other side, or below one: a test for zero.
            Alu::LessUnsigned if a == Expr::constant(0) => truth(Cond::Ne, b, a),
            Alu::LessUnsigned if b == Expr::constant(1) => truth(Cond::Eq, a, Expr::constant(0)),
            Alu::LessUnsigned => truth(Cond::Cc, a, b),
            Alu::ShiftLeft => Expr::bin(BinOp::Shl, a, b),
            Alu::ShiftRight => Expr::bin(BinOp::Shr, a, b),
            Alu::ShiftRightArithmetic => Expr::bin(BinOp::Sar, a, b),
            Alu::Rotate => super::rotate(a, b, 32, true),
        }
    }

    /// The 64-bit product of two registers.
    fn product(&self, rs: u8, rt: u8, signed: bool) -> Expr {
        let operand = |register: u8| {
            let value = self.read(register);
            if signed { sign_extend(value) } else { value }
        };
        Expr::bin(BinOp::Mul, operand(rs), operand(rt))
    }

    fn set_wide(&mut self, value: Expr) {
        // The value is read twice: hold it so that it is computed once.
        self.assign_slot(crate::ir::EXCHANGE, value);
        let held = Expr::reg(crate::ir::EXCHANGE, 64);
        self.assign_slot(LO, low(held.clone()));
        self.assign_slot(HI, Expr::bin(BinOp::Shr, held, Expr::constant(32)));
    }

    fn wide(&self) -> Expr {
        Expr::bin(
            BinOp::Or,
            Expr::bin(BinOp::Shl, Expr::reg(HI, 32), Expr::constant(32)),
            Expr::reg(LO, 32),
        )
    }

    /// A call that returns past the delay slot.
    fn call(&mut self, target: Option<u64>, through: Option<Expr>) -> bool {
        self.forget();
        match (target, through) {
            (Some(target), _) => {
                let made = call(CallKind::Invoke, self.image, self.summaries, Some(target));
                self.stmts.push(made);
                if (self.summaries)(target).noreturn {
                    self.stmts.push(Stmt::Trap { at: None });
                    return true;
                }
            }
            (None, Some(through)) => {
                self.stmts.push(super::call_through_as(
                    CallKind::Invoke,
                    self.image,
                    through,
                    Convention::O32,
                ));
            }
            (None, None) => {}
        }
        false
    }

    /// An instruction that is no transfer.
    fn plain(&mut self, instruction: &Instruction, pc: u64, unaligned: bool) {
        let Instruction {
            op,
            rs,
            rt,
            rd,
            imm,
            ..
        } = *instruction;
        match op {
            Op::Register(alu) => {
                let shift = matches!(
                    alu,
                    Alu::ShiftLeft | Alu::ShiftRight | Alu::ShiftRightArithmetic | Alu::Rotate
                );
                let known = match (
                    alu,
                    self.known[usize::from(rs)],
                    self.known[usize::from(rt)],
                ) {
                    (Alu::Add, Some(a), Some(b)) => Some(a.wrapping_add(b)),
                    (Alu::Add | Alu::Or, Some(a), None) if rt == 0 => Some(a),
                    _ => None,
                };
                let value = if shift {
                    let count = Expr::bin(BinOp::And, self.read(rs), Expr::constant(31));
                    Self::alu(alu, self.read(rt), count)
                } else {
                    Self::alu(alu, self.read(rs), self.read(rt))
                };
                // Position-independent code sets gp from t9 as it starts.
                if slot(rd) == Some(GP)
                    && let Some(value) = known
                    && self.global.is_none()
                {
                    self.global = Some(value);
                }
                // An address the block has worked out is written as itself.
                let value = match known {
                    Some(address) => Expr::constant(u64::from(address)),
                    None => value,
                };
                self.write(rd, value);
                self.known[usize::from(rd)] = known.filter(|_| rd != 0);
                if self.entry && matches!(rd, 16..=23 | 30) {
                    self.saved[usize::from(rd)] = known;
                }
            }
            Op::Immediate(alu) => {
                let known = match alu {
                    Alu::Add => self.known_address(rs, imm),
                    Alu::Or => self.known[usize::from(rs)].map(|base| base | imm as u32),
                    _ => None,
                }
                .filter(|_| rs != 0 || alu == Alu::Add);
                let frame = matches!(slot(rs), Some(SP | FP)) && alu == Alu::Add;
                let operand = if frame {
                    Expr::constant(imm as u64)
                } else {
                    Expr::constant(u64::from(imm as u32))
                };
                let known = known.filter(|_| rt != 0 && rs != 0);
                // Code at a fixed address sets gp from a constant as it
                // starts.
                if slot(rt) == Some(GP)
                    && self.entry
                    && self.global.is_none()
                    && let Some(value) = known
                {
                    self.global = Some(value);
                }
                let value = match known {
                    Some(address) if !frame => Expr::constant(u64::from(address)),
                    // A negative amount reads as a subtraction.
                    _ if alu == Alu::Add && !frame && rs != 0 && imm < 0 => Expr::bin(
                        BinOp::Sub,
                        self.read(rs),
                        Expr::constant(imm.unsigned_abs()),
                    ),
                    _ => Self::alu(alu, self.read(rs), operand),
                };
                self.write(rt, value);
                self.known[usize::from(rt)] = known;
            }
            Op::Shift(alu) => {
                let value = Self::alu(alu, self.read(rt), Expr::constant(imm as u64));
                self.write(rd, value);
            }
            Op::Lui => {
                self.write(rt, Expr::constant(imm as u64));
                self.known[usize::from(rt)] = (rt != 0).then_some(imm as u32);
            }
            Op::Multiply { signed } => {
                let product = self.product(rs, rt, signed);
                self.set_wide(product);
            }
            Op::MultiplyAdd { signed, subtract } => {
                let product = self.product(rs, rt, signed);
                let op = if subtract { BinOp::Sub } else { BinOp::Add };
                let value = Expr::bin(op, self.wide(), product);
                self.set_wide(value);
            }
            Op::Divide { signed } => {
                let (quotient, remainder) = if signed {
                    (BinOp::DivS, BinOp::ModS)
                } else {
                    (BinOp::DivU, BinOp::ModU)
                };
                let (a, b) = (self.read(rs), self.read(rt));
                self.assign_slot(LO, low(Expr::bin(quotient, a.clone(), b.clone())));
                self.assign_slot(HI, low(Expr::bin(remainder, a, b)));
            }
            Op::MultiplyLow => {
                let value = Expr::bin(BinOp::Mul, self.read(rs), self.read(rt));
                self.write(rd, value);
            }
            Op::MoveFromHi => self.write(rd, Expr::reg(HI, 32)),
            Op::MoveFromLo => self.write(rd, Expr::reg(LO, 32)),
            Op::MoveToHi => {
                let value = self.read(rs);
                self.assign_slot(HI, low(value));
            }
            Op::MoveToLo => {
                let value = self.read(rs);
                self.assign_slot(LO, low(value));
            }
            Op::MoveIfZero | Op::MoveIfNotZero => {
                let cond = if op == Op::MoveIfZero {
                    Cond::Eq
                } else {
                    Cond::Ne
                };
                let value = Expr::Select {
                    cond,
                    lhs: Box::new(self.read(rt)),
                    rhs: Box::new(Expr::constant(0)),
                    then: Box::new(self.read(rs)),
                    els: Box::new(self.read(rd)),
                };
                self.write(rd, value);
            }
            Op::CountLeadingZeros | Op::CountLeadingOnes => {
                let value = if op == Op::CountLeadingOnes {
                    Expr::bin(BinOp::Xor, self.read(rs), Expr::constant(WORD))
                } else {
                    self.read(rs)
                };
                self.write(
                    rd,
                    Expr::apply(Operation::CountLeadingZeros(32), vec![value]),
                );
            }
            Op::Extract => {
                let mask = (1u64 << (u32::from(rd) + 1)) - 1;
                let value = Expr::bin(
                    BinOp::And,
                    Expr::bin(BinOp::Shr, self.read(rs), Expr::constant(imm as u64)),
                    Expr::constant(mask),
                );
                self.write(rt, value);
            }
            Op::Insert => {
                let size = u32::from(rd) + 1 - imm as u32;
                let mask = ((1u64 << size) - 1) << imm;
                let value = Expr::bin(
                    BinOp::Or,
                    Expr::bin(BinOp::And, self.read(rt), Expr::constant(WORD & !mask)),
                    Expr::bin(
                        BinOp::And,
                        Expr::bin(BinOp::Shl, self.read(rs), Expr::constant(imm as u64)),
                        Expr::constant(mask),
                    ),
                );
                self.write(rt, value);
            }
            Op::SignExtendByte | Op::SignExtendHalf => {
                let value = Expr::SignExtend {
                    value: Box::new(self.read(rt)),
                    width: if op == Op::SignExtendByte { 1 } else { 2 },
                };
                self.write(rd, value);
            }
            Op::SwapBytesInHalves => {
                let value = self.read(rt);
                let swapped = Expr::bin(
                    BinOp::Or,
                    Expr::bin(
                        BinOp::Shl,
                        Expr::bin(BinOp::And, value.clone(), Expr::constant(0x00ff_00ff)),
                        Expr::constant(8),
                    ),
                    Expr::bin(
                        BinOp::And,
                        Expr::bin(BinOp::Shr, value, Expr::constant(8)),
                        Expr::constant(0x00ff_00ff),
                    ),
                );
                self.write(rd, swapped);
            }
            Op::Load { bytes, signed } => {
                let address = self.address(rs, imm);
                // A saved gp read back after a call is the function's own.
                if slot(rt) == Some(GP) && self.global.is_some() {
                    return;
                }
                // An entry of the global offset table that names no import
                // holds an address of the image, fixed before it runs.
                let entry = self
                    .known_address(rs, imm)
                    .and_then(|slot| self.image.fixed_table_entry(u64::from(slot)));
                let import = self
                    .known_address(rs, imm)
                    .map(u64::from)
                    .filter(|slot| bytes == 4 && self.image.imports.contains_key(slot));
                match entry {
                    Some(value) if bytes == 4 => {
                        self.write(rt, Expr::constant(value));
                        self.known[usize::from(rt)] = (rt != 0).then_some(value as u32);
                    }
                    _ if let Some(slot) = import => {
                        self.write(
                            rt,
                            Expr::Load {
                                addr: Box::new(Expr::constant(slot)),
                                width: 4,
                                signed: false,
                            },
                        );
                        self.imported[usize::from(rt)] = (rt != 0).then_some(slot);
                    }
                    _ => self.write(
                        rt,
                        Expr::Load {
                            addr: Box::new(address),
                            width: bytes,
                            signed,
                        },
                    ),
                }
            }
            Op::Store { bytes } => {
                let value = self.read(rt);
                self.stmts.push(Stmt::Store {
                    addr: self.address(rs, imm),
                    value: match slot(rt) {
                        Some(index @ (SP | FP)) => Expr::reg(index, 32),
                        _ => value,
                    },
                    width: bytes,
                    at: None,
                });
            }
            // The two halves of an unaligned word, matched as a pair by
            // the decoder: the right half names the word's address.
            Op::LoadRight if unaligned => {
                let value = Expr::Load {
                    addr: Box::new(self.address(rs, imm)),
                    width: 4,
                    signed: false,
                };
                self.write(rt, value);
            }
            Op::StoreRight if unaligned => {
                self.stmts.push(Stmt::Store {
                    addr: self.address(rs, imm),
                    value: self.read(rt),
                    width: 4,
                    at: None,
                });
            }
            Op::LoadLeft | Op::LoadRight => {
                let writes = slot(rt).into_iter().collect();
                self.unsupported(instruction, pc, Some(writes));
                self.known[usize::from(rt)] = None;
            }
            Op::StoreLeft | Op::StoreRight => self.unsupported(instruction, pc, Some(Vec::new())),
            Op::LoadLinked | Op::StoreConditional => {
                let output = RegRef {
                    index: crate::ir::TEMP_BASE + 0x60,
                    width: 64,
                };
                let load = op == Op::LoadLinked;
                let mut inputs = vec![self.address(rs, imm)];
                if !load {
                    inputs.push(self.read(rt));
                }
                self.stmts.push(Stmt::Machine {
                    at: None,
                    instruction: MachineInstruction::ArmExclusive {
                        load,
                        width: 4,
                        pair: false,
                        ordered: false,
                    },
                    inputs,
                    outputs: vec![output],
                });
                // A load gives the word; a store gives one when it took
                // place, where the monitor's status is zero.
                let value = if load {
                    Expr::reg(output.index, 64)
                } else {
                    truth(Cond::Eq, Expr::reg(output.index, 64), Expr::constant(0))
                };
                self.write(rt, value);
            }
            Op::Syscall => {
                self.forget();
                self.stmts.push(Stmt::Call {
                    kind: CallKind::Syscall,
                    target: None,
                    through: None,
                    convention: Convention::SyscallMips,
                    args: None,
                    floats_named: true,
                    abi: None,
                    clobbers: None,
                    outputs: crate::ir::fallback_call_outputs(Convention::SyscallMips, None),
                    via: None,
                    at: None,
                });
            }
            Op::ReadHardware => self.write(rt, Expr::reg(THREAD, 32)),
            // A barrier has no effect on one thread; a conditional trap
            // guards a case, as a division by zero, the IR leaves undefined.
            Op::Sync | Op::Trap { .. } => {}
            Op::Other => self.unsupported(instruction, pc, None),
            Op::Break | Op::Jump { .. } | Op::JumpRegister { .. } | Op::Branch { .. } => {}
        }
    }

    /// The operands of a branch, held aside when the delay slot writes
    /// the registers they are read from.
    fn held(
        &mut self,
        operands: [(u8, Expr); 2],
        slot_instruction: Option<&Instruction>,
    ) -> [Expr; 2] {
        let written = slot_instruction.map(written_register);
        let mut index = 0;
        operands.map(|(register, value)| {
            let place = HELD[index];
            index += 1;
            if register != 0 && written == Some(Some(register)) {
                // A branch compares 32-bit values.
                self.assign_slot(place, low(value));
                Expr::reg(place, 32)
            } else {
                value
            }
        })
    }

    fn step(&mut self, step: &Step, pc: u64) -> bool {
        let instruction = &step.instruction;
        let Instruction { op, rs, rt, rd, .. } = *instruction;
        if !self.entered {
            self.entered = true;
            if pc == self.start {
                self.known[25] = Some(self.start as u32);
                self.own_address = true;
            }
        }
        let slot_pc = pc.wrapping_add(4);
        let ended = match op {
            Op::Branch { test, likely, link } => {
                let Some(target) = text::target(instruction, pc) else {
                    return true;
                };
                let (cond, rhs) = match test {
                    Branch::Equal => (Cond::Eq, self.read(rt)),
                    Branch::NotEqual => (Cond::Ne, self.read(rt)),
                    Branch::LessEqualZero => (Cond::Le, Expr::constant(0)),
                    Branch::GreaterZero => (Cond::Gt, Expr::constant(0)),
                    Branch::LessZero => (Cond::Lt, Expr::constant(0)),
                    Branch::GreaterEqualZero => (Cond::Ge, Expr::constant(0)),
                };
                let compared = match test {
                    Branch::Equal | Branch::NotEqual => rt,
                    _ => 0,
                };
                let always = matches!(test, Branch::Equal | Branch::GreaterEqualZero)
                    && rs == 0
                    && compared == 0;
                if link {
                    self.write(31, Expr::constant(pc.wrapping_add(8)));
                }
                if likely {
                    // The slot runs only when the branch is taken: leave
                    // for the instruction past it otherwise. The slot is
                    // the next step, which then goes to the target.
                    let inverse = match cond {
                        Cond::Eq => Cond::Ne,
                        Cond::Ne => Cond::Eq,
                        Cond::Le => Cond::Gt,
                        Cond::Gt => Cond::Le,
                        Cond::Lt => Cond::Ge,
                        _ => Cond::Lt,
                    };
                    self.stmts.push(Stmt::Brif {
                        cond: inverse,
                        lhs: self.read(rs),
                        rhs,
                        target: pc.wrapping_add(8),
                        at: None,
                    });
                    true
                } else {
                    let [lhs, rhs] =
                        self.held([(rs, self.read(rs)), (compared, rhs)], step.slot.as_ref());
                    if let Some(slot_instruction) = &step.slot {
                        self.plain(slot_instruction, slot_pc, false);
                    }
                    if always && link {
                        self.call(Some(target), None)
                    } else if always {
                        self.stmts.push(Stmt::Br {
                            target: Some(target),
                            at: None,
                        });
                        true
                    } else {
                        self.stmts.push(Stmt::Brif {
                            cond,
                            lhs,
                            rhs,
                            target,
                            at: None,
                        });
                        true
                    }
                }
            }
            Op::Jump { link } => {
                let target = text::target(instruction, pc);
                if link {
                    self.write(31, Expr::constant(pc.wrapping_add(8)));
                }
                if let Some(slot_instruction) = &step.slot {
                    self.plain(slot_instruction, slot_pc, false);
                }
                if link {
                    self.call(target, None)
                } else {
                    self.stmts.push(Stmt::Br { target, at: None });
                    true
                }
            }
            Op::JumpRegister { link } => {
                let known = self.known[usize::from(rs)].map(u64::from);
                let returns = !link && slot(rs) == Some(RA);
                // A call through an import's entry names the entry, so
                // that the import is known where the call is.
                let through = match self.imported[usize::from(rs)] {
                    Some(slot) => Expr::Load {
                        addr: Box::new(Expr::constant(slot)),
                        width: 4,
                        signed: false,
                    },
                    None => self.read(rs),
                };
                let [through, _] =
                    self.held([(rs, through), (0, Expr::constant(0))], step.slot.as_ref());
                if link {
                    self.write(rd, Expr::constant(pc.wrapping_add(8)));
                }
                if let Some(slot_instruction) = &step.slot {
                    self.plain(slot_instruction, slot_pc, false);
                }
                if returns {
                    self.stmts.push(Stmt::Ret {
                        value: Expr::reg(crate::arch::RETURN, 32),
                        at: None,
                    });
                    true
                } else if link {
                    match known {
                        Some(target) => self.call(Some(target), None),
                        None => self.call(None, Some(through)),
                    }
                } else if let Some(target) = known {
                    self.stmts.push(Stmt::Br {
                        target: Some(target),
                        at: None,
                    });
                    true
                } else {
                    self.stmts.push(Stmt::BrIndirect {
                        target: through,
                        at: None,
                    });
                    true
                }
            }
            Op::Break => {
                self.stmts.push(Stmt::Trap { at: None });
                true
            }
            _ => {
                self.plain(instruction, pc, step.unaligned);
                false
            }
        };
        match step.then {
            Some(target) if !ended => {
                self.stmts.push(Stmt::Br {
                    target: Some(target),
                    at: None,
                });
                true
            }
            _ => ended,
        }
    }
}

/// Reads through the registers the function sets once to an address, as a
/// saved copy of gp, and the entries of the global offset table that hold
/// addresses of the image: a jump table's base and the functions called
/// through the table become the constants they are.
pub(super) fn fold_global_table(image: &crate::loader::Image, blocks: &mut [crate::ir::Block]) {
    // The value a saved register had on entry comes back from the frame
    // as the function leaves: that write ends the constant, no more.
    let restores = |stmt: &Stmt| {
        let Stmt::Assign { dest, value, .. } = stmt else {
            return None;
        };
        let loaded = match value {
            Expr::Bin {
                op: BinOp::And,
                lhs,
                rhs,
            } if matches!(rhs.as_ref(), Expr::Const(WORD)) => lhs.as_ref(),
            other => other,
        };
        let Expr::Load { addr, .. } = loaded else {
            return None;
        };
        let mut read = std::collections::HashSet::new();
        crate::ir::visit::expr_reads(addr, &mut read);
        read.contains(&SP).then_some(dest.index)
    };
    // A register every write to which is in the first block, the last of
    // them a constant, holds that constant in every block after.
    let mut written_later = std::collections::HashSet::new();
    for stmt in blocks.iter().skip(1).flat_map(|block| &block.stmts) {
        let restored = restores(stmt);
        for register in crate::ir::visit::statement_registers(stmt).0 {
            if restored != Some(register) {
                written_later.insert(register);
            }
        }
    }
    let mut last: std::collections::HashMap<u16, Option<u64>> = std::collections::HashMap::new();
    for stmt in blocks.first().into_iter().flat_map(|block| &block.stmts) {
        let constant = match stmt {
            Stmt::Assign {
                value: Expr::Const(value),
                ..
            } => Some(*value),
            _ => None,
        };
        for register in crate::ir::visit::statement_registers(stmt).0 {
            last.insert(register, constant);
        }
    }
    let constants: Vec<(u16, Expr)> = last
        .into_iter()
        .filter_map(|(register, value)| match value {
            Some(value)
                if !written_later.contains(&register)
                    && register < crate::arch::mips32::HI
                    && !matches!(register, SP | FP)
                    && value <= WORD =>
            {
                Some((register, Expr::Const(value)))
            }
            _ => None,
        })
        .collect();
    let entry = |address: u64| image.fixed_table_entry(address);
    fn fold(expr: &Expr, entry: &dyn Fn(u64) -> Option<u64>) -> Expr {
        match expr {
            Expr::Bin { op, lhs, rhs } => Expr::bin(*op, fold(lhs, entry), fold(rhs, entry)),
            Expr::Load {
                addr,
                width,
                signed,
            } => {
                let addr = fold(addr, entry);
                if let Expr::Const(address) = addr
                    && *width == 4
                    && let Some(value) = entry(address)
                {
                    return Expr::Const(value);
                }
                Expr::Load {
                    addr: Box::new(addr),
                    width: *width,
                    signed: *signed,
                }
            }
            Expr::SignExtend { value, width } => Expr::SignExtend {
                value: Box::new(fold(value, entry)),
                width: *width,
            },
            Expr::Select {
                cond,
                lhs,
                rhs,
                then,
                els,
            } => Expr::Select {
                cond: *cond,
                lhs: Box::new(fold(lhs, entry)),
                rhs: Box::new(fold(rhs, entry)),
                then: Box::new(fold(then, entry)),
                els: Box::new(fold(els, entry)),
            },
            Expr::Apply { op, args } => Expr::Apply {
                op: *op,
                args: args.iter().map(|arg| fold(arg, entry)).collect(),
            },
            Expr::Reg { .. } | Expr::Const(_) => expr.clone(),
        }
    }
    for (index, block) in blocks.iter_mut().enumerate() {
        // The first block reads what the lifter worked out as it went.
        let mut held = if index == 0 {
            Vec::new()
        } else {
            constants.clone()
        };
        for stmt in &mut block.stmts {
            crate::ir::visit::replace_reads(stmt, &held);
            for operand in stmt.operands_mut() {
                *operand = fold(operand, &entry);
            }
            if let Some(restored) = restores(stmt) {
                held.retain(|(register, _)| *register != restored);
            }
        }
    }
}

/// Reads of the global offset table's fixed entries, once the passes have
/// worked out their addresses, as the addresses the entries hold.
pub(crate) fn fold_fixed_entries(ir: &mut crate::ir::FunctionIr, image: &crate::loader::Image) {
    fn fold(expr: &mut Expr, image: &crate::loader::Image) {
        for child in crate::ir::visit::children_mut(expr) {
            fold(child, image);
        }
        if let Expr::Load { addr, width: 4, .. } = expr
            && let Expr::Const(address) = addr.as_ref()
            && let Some(value) = image.fixed_table_entry(*address)
        {
            *expr = Expr::Const(value);
        }
    }
    for stmt in ir.blocks.iter_mut().flat_map(|block| &mut block.stmts) {
        for operand in stmt.operands_mut() {
            fold(operand, image);
        }
    }
}

/// The general register an instruction writes, if it writes one.
fn written_register(instruction: &Instruction) -> Option<u8> {
    let Instruction { op, rt, rd, .. } = *instruction;
    Some(match op {
        Op::Register(_)
        | Op::Shift(_)
        | Op::MultiplyLow
        | Op::MoveFromHi
        | Op::MoveFromLo
        | Op::MoveIfZero
        | Op::MoveIfNotZero
        | Op::CountLeadingZeros
        | Op::CountLeadingOnes
        | Op::SignExtendByte
        | Op::SignExtendHalf
        | Op::SwapBytesInHalves => rd,
        Op::Immediate(_)
        | Op::Lui
        | Op::Extract
        | Op::Insert
        | Op::Load { .. }
        | Op::LoadLeft
        | Op::LoadRight
        | Op::LoadLinked
        | Op::StoreConditional
        | Op::ReadHardware => rt,
        _ => return None,
    })
}

/// Whether two instructions are the halves of one unaligned word access
/// on a little-endian processor: the left half three bytes past the right.
fn unaligned_pair(first: &Instruction, second: &Instruction) -> Option<Instruction> {
    let (right, left) = match (first.op, second.op) {
        (Op::LoadRight, Op::LoadLeft) | (Op::StoreRight, Op::StoreLeft) => (first, second),
        (Op::LoadLeft, Op::LoadRight) | (Op::StoreLeft, Op::StoreRight) => (second, first),
        _ => return None,
    };
    (right.rs == left.rs
        && right.rt == left.rt
        && left.imm == right.imm + 3
        && (right.rs != right.rt || matches!(right.op, Op::StoreRight)))
    .then_some(*right)
}

/// `sll $zero, $zero, 0`
const NOP: Instruction = Instruction {
    op: Op::Shift(Alu::ShiftLeft),
    rs: 0,
    rt: 0,
    rd: 0,
    imm: 0,
    word: 0,
};

/// The bytes a load or store reaches, as offsets from its base register.
fn bytes_reached(instruction: &Instruction) -> Option<std::ops::Range<i64>> {
    let imm = instruction.imm;
    match instruction.op {
        Op::Load { bytes, .. } | Op::Store { bytes } => Some(imm..imm + i64::from(bytes)),
        Op::LoadLeft | Op::StoreLeft => Some(imm - 3..imm + 1),
        Op::LoadRight | Op::StoreRight => Some(imm..imm + 4),
        _ => None,
    }
}

/// How far past one half of an unaligned access its other half is looked
/// for.
const PAIR_REACH: usize = 8;

/// The other half of the unaligned access `first`, at `index`, begins,
/// when a few instructions that do not disturb the access lie between the
/// two: its index and the access as a whole. Compilers put the loads of
/// what a call takes between the halves.
fn separated_pair(
    at: &impl Fn(usize) -> Option<Instruction>,
    index: usize,
    first: &Instruction,
) -> Option<(usize, Instruction)> {
    let store = match first.op {
        Op::LoadLeft | Op::LoadRight => false,
        Op::StoreLeft | Op::StoreRight => true,
        _ => return None,
    };
    for other in index + 2..=index + PAIR_REACH {
        let between = at(other - 1)?;
        let registers = [between.rs, between.rt, between.rd];
        // The instruction between must leave the value and the address
        // alone, and the memory too: a load reads nothing a store between
        // could change, and a store is seen by no load between.
        let apart = between.rs == first.rs
            && match (bytes_reached(first), bytes_reached(&between)) {
                (Some(access), Some(other)) => {
                    access.end <= other.start || other.end <= access.start
                }
                _ => false,
            };
        let quiet = match between.op {
            Op::Register(_) | Op::Immediate(_) | Op::Shift(_) | Op::Lui => true,
            Op::Load { .. } | Op::LoadLeft | Op::LoadRight => !store || apart,
            Op::Store { .. } | Op::StoreLeft | Op::StoreRight => apart,
            _ => false,
        };
        if !quiet
            || (!store && registers.contains(&first.rt))
            || written_register(&between)
                .is_some_and(|written| written != 0 && (written == first.rt || written == first.rs))
        {
            return None;
        }
        if let Some(whole) = unaligned_pair(first, &at(other)?) {
            return Some((other, whole));
        }
    }
    None
}

pub(super) fn decode(bytes: &[u8], addr: u64) -> (Vec<Decoded<Step>>, Option<String>) {
    let mut decoded = Vec::new();
    let words = bytes.as_chunks::<4>().0;
    let at = |index: usize| words.get(index).and_then(|word| decode::decode(word));
    // The instructions, by index, that a branch in the code goes to.
    let targets: HashSet<usize> = (0..words.len())
        .filter_map(|index| {
            let pc = addr.wrapping_add(index as u64 * 4);
            let target = text::target(&at(index)?, pc)?;
            usize::try_from(target.checked_sub(addr)? / 4).ok()
        })
        .collect();
    let mut joined: HashSet<usize> = HashSet::new();
    let mut index = 0;
    // Where the delay slot of a branch that may skip it goes on to.
    let mut then = None;
    while index < words.len() {
        let pc = addr.wrapping_add(index as u64 * 4);
        let Some(instruction) = at(index) else {
            return (
                decoded,
                Some(format!("undecodable instruction at 0x{pc:x}")),
            );
        };
        let after = then.take();
        // The second half of a pair joined at its first half.
        let instruction = if joined.contains(&index) {
            NOP
        } else {
            instruction
        };
        let likely = matches!(instruction.op, Op::Branch { likely: true, .. });
        let (step, length) = if instruction.has_delay_slot() && !likely && after.is_none() {
            match at(index + 1) {
                // A transfer in a delay slot is not defined.
                Some(slot) if !slot.has_delay_slot() => (
                    Step {
                        instruction,
                        slot: Some(slot),
                        then: None,
                        unaligned: false,
                    },
                    2,
                ),
                _ => {
                    return (
                        decoded,
                        Some(format!("no delay slot for the transfer at 0x{pc:x}")),
                    );
                }
            }
        } else if let Some(next) = at(index + 1)
            && after.is_none()
            && let Some(joined) = unaligned_pair(&instruction, &next)
        {
            (
                Step {
                    instruction: joined,
                    slot: None,
                    then: None,
                    unaligned: true,
                },
                2,
            )
        } else if after.is_none()
            && let Some((other, whole)) = separated_pair(&at, index, &instruction)
            && !targets
                .iter()
                .any(|target| (index + 1..=other).contains(target))
        {
            joined.insert(other);
            (
                Step {
                    instruction: whole,
                    slot: None,
                    then: None,
                    unaligned: true,
                },
                1,
            )
        } else {
            if likely {
                then = text::target(&instruction, pc);
            }
            (
                Step {
                    instruction,
                    slot: None,
                    then: after,
                    unaligned: false,
                },
                1,
            )
        };
        let Some(next) = pc.checked_add(length * 4) else {
            return (
                decoded,
                Some(format!("instruction address overflows at 0x{pc:x}")),
            );
        };
        decoded.push(Decoded {
            pc,
            next,
            instruction: step,
        });
        index += length as usize;
    }
    (decoded, None)
}

/// Whether a branch is taken whatever its registers hold: `b` and `bal`,
/// which compare $zero with itself.
fn always_taken(instruction: &Instruction) -> bool {
    match instruction.op {
        Op::Branch {
            test: Branch::Equal,
            ..
        } => instruction.rs == 0 && instruction.rt == 0,
        Op::Branch {
            test: Branch::GreaterEqualZero,
            ..
        } => instruction.rs == 0,
        _ => false,
    }
}

/// Every direct call and jump in `bytes`, as its address and its target.
pub(crate) fn direct_transfers(bytes: &[u8], base: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for (index, word) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let pc = base.wrapping_add(index as u64 * 4);
        let Some(instruction) = decode::decode(word) else {
            continue;
        };
        if (matches!(instruction.op, Op::Jump { .. }) || always_taken(&instruction))
            && let Some(target) = text::target(&instruction, pc)
        {
            out.push((pc, target));
        }
    }
    out
}

/// Function starts in code without symbols: the target of every call,
/// and the instruction past the delay slot of a return or of a jump that
/// no branch of the same function goes to.
pub(crate) fn function_starts(bytes: &[u8], base: u64) -> Vec<u64> {
    let words = bytes.as_chunks::<4>().0;
    let inside = |address: u64| address >= base && address - base < bytes.len() as u64;
    let instructions: Vec<Option<Instruction>> =
        words.iter().map(|word| decode::decode(word)).collect();
    let mut starts = std::collections::BTreeSet::new();
    let mut spans: Vec<(u64, u64)> = Vec::new();
    let mut jumps: std::collections::HashMap<u64, Vec<u64>> = std::collections::HashMap::new();
    for (index, instruction) in instructions.iter().enumerate() {
        let Some(instruction) = instruction else {
            continue;
        };
        let pc = base.wrapping_add(index as u64 * 4);
        let Some(target) = text::target(instruction, pc) else {
            continue;
        };
        let always = always_taken(instruction);
        match instruction.op {
            Op::Jump { link: true } | Op::Branch { link: true, .. } => {
                if inside(target) && target != pc.wrapping_add(8) {
                    starts.insert(target);
                }
            }
            Op::Branch { .. } if !always => spans.push((pc.min(target), pc.max(target))),
            _ => jumps.entry(target).or_default().push(pc),
        }
    }
    spans.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (low, high) in spans {
        match merged.last_mut() {
            Some(last) if low <= last.1 => last.1 = last.1.max(high),
            _ => merged.push((low, high)),
        }
    }
    let spanned = |address: u64| {
        let after = merged.partition_point(|(low, _)| *low < address);
        after > 0 && address <= merged[after - 1].1
    };
    let mut candidates = Vec::new();
    // Counts down the delay slot of what closed the code.
    let mut closing = 0;
    let mut closed = false;
    for (index, instruction) in instructions.iter().enumerate() {
        let pc = base.wrapping_add(index as u64 * 4);
        let Some(instruction) = instruction else {
            closed = true;
            closing = 0;
            continue;
        };
        if closing == 1 {
            closing = 0;
            closed = true;
            continue;
        }
        if instruction.word == 0 {
            continue;
        }
        if closed && !spanned(pc) {
            candidates.push(pc);
        }
        closed = false;
        let always = matches!(
            instruction.op,
            Op::Branch {
                test: Branch::Equal,
                link: false,
                ..
            }
        ) && instruction.rs == 0
            && instruction.rt == 0;
        let previous_add = index
            .checked_sub(1)
            .and_then(|previous| instructions[previous])
            .is_some_and(|previous| {
                previous.op == Op::Register(Alu::Add) && previous.rd == instruction.rs
            });
        if matches!(instruction.op, Op::Jump { link: false })
            || always
            || instruction.op == Op::Break
            || (matches!(instruction.op, Op::JumpRegister { link: false }) && !previous_add)
        {
            closing = 1;
        }
    }
    loop {
        let function = |address: u64| starts.range(..=address).next_back().copied();
        let found: Vec<u64> = candidates
            .iter()
            .copied()
            .filter(|candidate| !starts.contains(candidate))
            .filter(|candidate| {
                let own = function(candidate.saturating_sub(1));
                !jumps
                    .get(candidate)
                    .is_some_and(|sources| sources.iter().any(|source| function(*source) == own))
            })
            .collect();
        if found.is_empty() {
            break;
        }
        starts.extend(found);
    }
    starts.into_iter().collect()
}

impl Machine for Lifter<'_> {
    type Instruction = Step;

    fn branch_target(&self, step: &Step, pc: u64) -> Option<u64> {
        if let Some(target) = step.then {
            return Some(target);
        }
        match step.instruction.op {
            Op::Branch { likely: true, .. } => Some(pc.wrapping_add(8)),
            Op::Branch { link: false, .. } | Op::Jump { link: false } => {
                text::target(&step.instruction, pc)
            }
            _ => None,
        }
    }

    fn step(&mut self, instruction: &Step, pc: u64) -> bool {
        let first = self.stmts.len();
        let ended = Lifter::step(self, instruction, pc);
        for stmt in &mut self.stmts[first..] {
            if !matches!(stmt, Stmt::Assign { dest, .. } if crate::ir::is_temp(dest.index)) {
                stmt.set_origin(Some(pc));
            }
        }
        ended
    }

    fn take_statements(&mut self) -> Vec<Stmt> {
        std::mem::take(&mut self.stmts)
    }

    fn block_ended(&mut self) {
        self.forget();
        self.entry = false;
    }

    fn block_split(&mut self) {
        self.forget();
    }

    fn exit_flags(&self) -> Option<Flags> {
        None
    }

    fn enter_block(&mut self, _: Option<Flags>) {
        self.forget();
    }

    fn flags_touched(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{HELD, decode, function_starts, text};
    use crate::ir::{FunctionIr, Stmt};
    use crate::loader::{Image, Isa};

    const NOP: u32 = 0;
    /// jr $ra
    const RETURN: u32 = 0x03e0_0008;

    fn code(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    fn lifted(bytes: Vec<u8>) -> FunctionIr {
        let size = bytes.len() as u64;
        let image = Image::from_code(Isa::Mips32, 0x1000, bytes);
        let mut ir = FunctionIr::single_block(Isa::Mips32, Vec::new());
        ir.blocks = crate::lift::lift(&image, 0x1000, size, &HashSet::new()).unwrap();
        ir
    }

    #[test]
    fn instructions_decode_to_their_usual_text() {
        for (word, expected) in [
            (0x0085_1021u32, "addu $v0, $a0, $a1"),
            (0x27bd_ffe8, "addiu $sp, $sp, -0x18"),
            (0xafbf_0014, "sw $ra, 0x14($sp)"),
            (0x8f99_8018, "lw $t9, -0x7fe8($gp)"),
            (0x0320_f809, "jalr $t9"),
            (0x03e0_0008, "jr $ra"),
            (0x0000_0000, "nop"),
            (0x00a0_2025, "move $a0, $a1"),
            (0x1000_0003, "b 0x1010"),
            (0x0411_ffff, "bal 0x1000"),
            (0x1440_0002, "bnez $v0, 0x100c"),
            (0x0081_0018, "mult $a0, $at"),
            (0x7c82_0900, "ext $v0, $a0, 0x4, 0x2"),
            (0x3c02_0012, "lui $v0, 0x12"),
            (0x0000_000c, "syscall"),
        ] {
            let instruction = decode::decode_word(word).unwrap();
            assert_eq!(text::text(&instruction, 0x1000), expected, "{word:#x}");
        }
        // A floating-point instruction decodes, as one the lifter does
        // not model; a reserved word does not.
        assert_eq!(
            decode::decode_word(0x4620_0000).unwrap().op,
            decode::Op::Other
        );
        assert_eq!(decode::decode_word(0x0000_0001), None);
        assert_eq!(decode::decode(&[0, 0]), None);
    }

    #[test]
    fn a_delay_slot_runs_before_the_branch_that_read_its_operands() {
        // beq $a0, $a1, +8; addiu $a0, $a0, 1; jr $ra; nop; jr $ra; nop
        let ir = lifted(code(&[0x1085_0002, 0x2484_0001, RETURN, NOP, RETURN, NOP]));
        let first = &ir.blocks[0].stmts;
        // The operand the slot writes is set aside, then written, then
        // compared as it was.
        assert!(
            matches!(&first[0], Stmt::Assign { dest, .. } if dest.index == HELD[0]),
            "{}",
            ir.render()
        );
        assert!(matches!(&first[1], Stmt::Assign { dest, .. } if dest.index == 2));
        assert!(matches!(
            first.last(),
            Some(Stmt::Brif { target: 0x100c, .. })
        ));
    }

    #[test]
    fn a_branch_that_may_skip_its_slot_splits_in_two() {
        // beql $a0, $a1, +8; addiu $a0, $a0, 5; jr $ra; nop; jr $ra; nop
        let ir = lifted(code(&[0x5085_0002, 0x2484_0005, RETURN, NOP, RETURN, NOP]));
        // Not taken, the branch leaves for the instruction past the slot.
        assert!(matches!(
            ir.blocks[0].stmts.last(),
            Some(Stmt::Brif { target: 0x1008, .. })
        ));
        // Taken, the slot runs and then the branch's target follows.
        let slot = ir
            .blocks
            .iter()
            .find(|block| block.start == 0x1004)
            .unwrap();
        assert!(matches!(
            slot.stmts.last(),
            Some(Stmt::Br {
                target: Some(0x100c),
                ..
            })
        ));
    }

    #[test]
    fn the_two_halves_of_an_unaligned_word_are_one_access() {
        // lwr $v0, 0($a0); lwl $v0, 3($a0); jr $ra; nop
        let ir = lifted(code(&[0x9882_0000, 0x8882_0003, RETURN, NOP]));
        assert!(
            !ir.blocks[0]
                .stmts
                .iter()
                .any(|stmt| matches!(stmt, Stmt::Unsupported { .. })),
            "{}",
            ir.render()
        );
        assert!(ir.render().contains("load32"), "{}", ir.render());
        // A half without its other half is not modelled.
        let ir = lifted(code(&[0x9882_0000, RETURN, NOP]));
        assert!(
            ir.blocks[0]
                .stmts
                .iter()
                .any(|stmt| matches!(stmt, Stmt::Unsupported { .. }))
        );
    }

    #[test]
    fn halves_a_few_instructions_apart_are_one_access() {
        let whole = |words: &[u32]| {
            let ir = lifted(code(words));
            !ir.blocks
                .iter()
                .flat_map(|block| &block.stmts)
                .any(|stmt| matches!(stmt, Stmt::Unsupported { .. }))
        };
        // lwl $v0, 3($a0); lw $t1, 0($sp); lwr $v0, 0($a0); jr $ra; nop
        assert!(whole(&[0x8882_0003, 0x8fa9_0000, 0x9882_0000, RETURN, NOP]));
        // A store between could change the word: sw $t1, 0($a1)
        assert!(!whole(&[
            0x8882_0003,
            0xaca9_0000,
            0x9882_0000,
            RETURN,
            NOP
        ]));
        // So could a change of the address: addiu $a0, $a0, 4
        assert!(!whole(&[
            0x8882_0003,
            0x2484_0004,
            0x9882_0000,
            RETURN,
            NOP
        ]));
        // Or a use of the half-loaded value: addu $t1, $v0, $v0
        assert!(!whole(&[
            0x8882_0003,
            0x0042_4821,
            0x9882_0000,
            RETURN,
            NOP
        ]));
        // swl $v0, 3($a0); sw $t1, 8($a0); swr $v0, 0($a0): the store
        // between is at other bytes from the same base.
        assert!(whole(&[0xa882_0003, 0xac89_0008, 0xb882_0000, RETURN, NOP]));
        // sw $t1, 2($a0) overlaps, and a load between would see one half.
        assert!(!whole(&[
            0xa882_0003,
            0xac89_0002,
            0xb882_0000,
            RETURN,
            NOP
        ]));
        assert!(!whole(&[
            0xa882_0003,
            0x8fa9_0000,
            0xb882_0000,
            RETURN,
            NOP
        ]));
        // A branch to the second half keeps the two apart:
        // beqz $a1, <lwr>; nop; lwl; nop; lwr
        assert!(!whole(&[
            0x10a0_0003,
            NOP,
            0x8882_0003,
            NOP,
            0x9882_0000,
            RETURN,
            NOP
        ]));
    }

    #[test]
    fn gp_set_from_a_constant_stays_known_when_read_back_from_the_frame() {
        // lui $gp, 0x5a; addiu $gp, $gp, 0x4c90; addiu $sp, $sp, -32;
        // sw $gp, 16($sp); lw $gp, 16($sp); addiu $v0, $gp, 4; jr $ra; nop
        let ir = lifted(code(&[
            0x3c1c_005a,
            0x279c_4c90,
            0x27bd_ffe0,
            0xafbc_0010,
            0x8fbc_0010,
            0x2782_0004,
            RETURN,
            NOP,
        ]));
        assert!(ir.render().contains("v0 = #0x5a4c94"), "{}", ir.render());
    }

    #[test]
    fn a_system_call_gives_its_error_flag_and_second_value() {
        // addiu $v0, $zero, 4004; syscall; jr $ra; nop
        let ir = lifted(code(&[0x2402_0fa4, 0x0000_000c, RETURN, NOP]));
        let outputs: Vec<u16> = ir.blocks[0]
            .stmts
            .iter()
            .flat_map(Stmt::call_outputs)
            .map(|output| output.register)
            .collect();
        // v0, v1 and a3.
        assert_eq!(outputs, [0, 1, 5]);
    }

    #[test]
    fn position_independent_code_reads_its_own_address_from_t9() {
        // lui $v0, 2; addiu $v0, $v0, 0x10; addu $gp, $v0, $t9; jr $ra; nop
        let ir = lifted(code(&[0x3c02_0002, 0x2442_0010, 0x0059_e021, RETURN, NOP]));
        assert!(ir.render().contains("gp = #0x21010"), "{}", ir.render());
    }

    #[test]
    fn a_function_starts_past_the_delay_slot_of_a_return() {
        // f: bal h; nop; jr $ra; nop; g: addiu; jr $ra; nop; h: jr $ra; nop
        let bytes = code(&[
            0x0411_0006,
            NOP,
            RETURN,
            NOP,
            0x2484_0001,
            RETURN,
            NOP,
            RETURN,
            NOP,
        ]);
        assert_eq!(function_starts(&bytes, 0x1000), [0x1010, 0x101c]);
        // A block a branch of the same function goes to is not a start:
        // beqz $a0, +12; nop; jr $ra; nop; addiu; jr $ra; nop
        let bytes = code(&[0x1080_0003, NOP, RETURN, NOP, 0x2484_0001, RETURN, NOP]);
        assert_eq!(function_starts(&bytes, 0x1000), [0u64; 0]);
    }
}
