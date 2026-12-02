//! Lifting of 32-bit MIPS (MIPS32 release 2, little-endian). A transfer
//! runs the instruction after it, its delay slot, before control leaves;
//! the two are lifted together, the slot first. Floating-point
//! instructions are not modelled.

pub mod decode;
pub mod text;

use std::collections::HashSet;

use decode::{Alu, Branch, FloatFormat, FloatOp, FloatTest, Instruction, Op, Rounding};

use super::flags::Flags;
use super::{Decoded, Machine, call};
use velk_arch::arch::mips32::{F0, FLAG0, FP, GP, HI, LO, RA, SP, THREAD, slot};
use velk_ir::ir::{BinOp, Cond, Expr, MachineInstruction, Operation, RegRef, Stmt};
use velk_types::types::{CallKind, Convention, Precision};

const WORD: u64 = 0xffff_ffff;
/// The registers that hold a branch's operands while its delay slot,
/// which may write the registers they were read from, runs.
const HELD: [u16; 2] = [velk_ir::ir::TEMP_BASE + 0x62, velk_ir::ir::TEMP_BASE + 0x63];
/// The register that holds the address of one half of an unaligned access.
const HALF_ADDRESS: u16 = velk_ir::ir::TEMP_BASE + 0x64;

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
    /// The pairs of float registers, a bit each, that the code uses for
    /// more than a single in the even register.
    shared_pairs: u16,
}

pub(super) struct Lifter<'a> {
    stmts: Vec<Stmt>,
    image: &'a velk_loader::loader::Image,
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
    /// Whether `global` is a constant gp was set to, which an addition
    /// of t9 in the same block may still complete.
    global_from_constant: bool,
    /// Whether the entry block is still being lifted.
    entry: bool,
    /// Whether the image stores the most significant byte of a word first.
    big: bool,
    /// The registers the block has set to one or zero, the outcome of a
    /// comparison.
    truth: [bool; 32],
    /// The step's `shared_pairs`.
    shared_pairs: u16,
    /// What the block has left in the low two bits of the float control
    /// register, which say how a conversion rounds.
    control: Control,
    /// The low two bits a register is known to hold where its whole value
    /// is not, as after `ori` with 3.
    ends: [Option<u8>; 32],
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

fn apply(op: Operation, args: Vec<Expr>) -> Expr {
    Expr::Apply { op, args }
}

fn precision(double: bool) -> Precision {
    if double {
        Precision::Double
    } else {
        Precision::Single
    }
}

/// The slot of the pair a float register is half of.
fn pair(register: i64) -> u16 {
    F0 + (register & 31) as u16 / 2
}

/// A float register's value: a double is the whole pair, a single the
/// half the register is.
fn read_float(register: i64, p: Precision) -> Expr {
    let whole = Expr::reg(pair(register), 64);
    match p {
        Precision::Double => whole,
        Precision::Single if register & 1 == 1 => Expr::bin(BinOp::Shr, whole, Expr::constant(32)),
        Precision::Single => low(whole),
    }
}

/// What a block has done to the rounding bits of the float control
/// register.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Control {
    Unwritten,
    /// Written with these two bits: 0 to the nearest, 1 toward zero, 2 up,
    /// 3 down.
    Rounds(u8),
    Unknown,
}

/// The least double, or single, whose conversion to a word is defined
/// under `rounding`, as its bits, and whether that value itself is.
fn lowest_word(p: Precision, rounding: velk_ir::ir::Rounding) -> (u64, bool) {
    use velk_ir::ir::Rounding::{Down, NearestAway, NearestEven, TowardZero, Up};
    let least = -2_147_483_648.0_f64;
    match p {
        // No single near this value has a fraction.
        Precision::Single => (u64::from((least as f32).to_bits()), true),
        Precision::Double => match rounding {
            Down => (least.to_bits(), true),
            // A tie goes to the even word, which is this one.
            NearestEven => ((least - 0.5).to_bits(), true),
            NearestAway => ((least - 0.5).to_bits(), false),
            TowardZero | Up => ((least - 1.0).to_bits(), false),
        },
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
        image: &'a velk_loader::loader::Image,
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
            global_from_constant: false,
            entry: true,
            big: image.byte_order() == Some(object::Endianness::Big),
            truth: [false; 32],
            shared_pairs: u16::MAX,
            control: Control::Unwritten,
            ends: [None; 32],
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
        self.truth[usize::from(register & 31)] = register != 0
            && matches!(&value, Expr::Select { then, els, .. }
                if **then == Expr::constant(1) && **els == Expr::constant(0));
        self.known[usize::from(register & 31)] = None;
        self.ends[usize::from(register & 31)] = None;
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

    /// The low two bits `register` is known to hold.
    fn ends(&self, register: u8) -> Option<u8> {
        if register == 0 {
            return Some(0);
        }
        self.ends[usize::from(register)]
            .or_else(|| self.known[usize::from(register)].map(|value| (value & 3) as u8))
    }

    fn forget(&mut self) {
        self.known = [None; 32];
        self.imported = [None; 32];
        self.own_address = false;
        self.truth = [false; 32];
        self.control = Control::Unwritten;
        self.ends = [None; 32];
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
        self.assign_slot(velk_ir::ir::EXCHANGE, value);
        let held = Expr::reg(velk_ir::ir::EXCHANGE, 64);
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
        let known = self.known;
        self.forget();
        match (target, through) {
            (Some(target), _) => {
                let mut made = call(CallKind::Invoke, self.image, self.summaries, Some(target));
                // A callee that takes further arguments is passed as many
                // as its format, the last argument it names, asks for,
                // where the code sets the format's address just before.
                let named = usize::from((self.summaries)(target).further_from);
                if (1..=4).contains(&named) {
                    count_from_format(self.image, &mut made, named, known[3 + named]);
                }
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
                // A constant the same block gave gp before was one term of
                // this sum.
                if slot(rd) == Some(GP)
                    && let Some(value) = known
                    && (self.global.is_none() || self.global_from_constant)
                {
                    self.global = Some(value);
                    self.global_from_constant = false;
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
                let ends = self.ends(rs);
                let set = (imm & 3) as u8;
                let ends = match alu {
                    Alu::Or if set == 3 => Some(3),
                    Alu::And if set == 0 => Some(0),
                    Alu::Or => ends.map(|ends| ends | set),
                    Alu::And => ends.map(|ends| ends & set),
                    Alu::Xor => ends.map(|ends| ends ^ set),
                    _ => None,
                }
                .filter(|_| rt != 0);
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
                    self.global_from_constant = true;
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
                self.ends[usize::from(rt)] = ends;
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
            // One half alone: the bytes of the aligned word from its start
            // to the address, or from the address to its end, go to or
            // come from the high or the low end of the register. The
            // address is held: the destination may be its base.
            Op::LoadLeft | Op::LoadRight | Op::StoreLeft | Op::StoreRight => {
                self.assign_slot(HALF_ADDRESS, self.address(rs, imm));
                let address = Expr::reg(HALF_ADDRESS, 32);
                let aligned = Expr::bin(BinOp::And, address.clone(), Expr::constant(WORD & !3));
                let word = Expr::Load {
                    addr: Box::new(aligned.clone()),
                    width: 4,
                    signed: false,
                };
                // Eight times the address's place in its word, and what
                // is left of 24.
                // On a big-endian processor the word's first byte is its
                // most significant, so the places count from the other end.
                let within = Expr::bin(BinOp::And, address, Expr::constant(3));
                let within = if self.big {
                    Expr::bin(BinOp::Xor, within, Expr::constant(3))
                } else {
                    within
                };
                let place = Expr::bin(BinOp::Shl, within, Expr::constant(3));
                let rest = Expr::bin(BinOp::Sub, Expr::constant(24), place.clone());
                let register = self.read(rt);
                let shifted = |op: BinOp, value: Expr, by: Expr| low(Expr::bin(op, value, by));
                // The bits that keep what was there: all but those the
                // shift of a full word reaches.
                let kept = |op: BinOp, by: Expr| {
                    Expr::bin(
                        BinOp::Xor,
                        shifted(op, Expr::constant(WORD), by),
                        Expr::constant(WORD),
                    )
                };
                let (kept, moved) = match op {
                    // The register keeps its low bytes.
                    Op::LoadLeft => (
                        kept(BinOp::Shl, rest.clone()),
                        shifted(BinOp::Shl, word.clone(), rest),
                    ),
                    // The register keeps its high bytes.
                    Op::LoadRight => (
                        kept(BinOp::Shr, place.clone()),
                        shifted(BinOp::Shr, word.clone(), place),
                    ),
                    // The word keeps its high bytes.
                    Op::StoreLeft => (
                        kept(BinOp::Shr, rest.clone()),
                        shifted(BinOp::Shr, register.clone(), rest),
                    ),
                    // The word keeps its low bytes.
                    _ => (
                        kept(BinOp::Shl, place.clone()),
                        shifted(BinOp::Shl, register.clone(), place),
                    ),
                };
                let old = if matches!(op, Op::LoadLeft | Op::LoadRight) {
                    register
                } else {
                    word
                };
                let value = Expr::bin(BinOp::Or, Expr::bin(BinOp::And, old, kept), moved);
                if matches!(op, Op::LoadLeft | Op::LoadRight) {
                    self.write(rt, value);
                } else {
                    self.stmts.push(Stmt::Store {
                        addr: aligned,
                        value,
                        width: 4,
                        at: None,
                    });
                }
            }
            Op::LoadLinked | Op::StoreConditional => {
                let output = RegRef {
                    index: velk_ir::ir::TEMP_BASE + 0x60,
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
                    outputs: velk_ir::ir::fallback_call_outputs(Convention::SyscallMips, None),
                    via: None,
                    at: None,
                });
            }
            Op::ReadHardware => self.write(rt, Expr::reg(THREAD, 32)),
            // A barrier has no effect on one thread; a conditional trap
            // guards a case, as a division by zero, the IR leaves undefined.
            Op::Sync | Op::Trap { .. } => {}
            Op::Other => self.unsupported(instruction, pc, None),
            Op::Break
            | Op::Jump { .. }
            | Op::JumpRegister { .. }
            | Op::Branch { .. }
            | Op::FloatBranch { .. } => {}
            _ => self.float(instruction, pc),
        }
    }

    fn write_float(&mut self, register: i64, p: Precision, value: Expr) {
        let whole = Expr::reg(pair(register), 64);
        // A single leaves the other half of its pair as it was. Where the
        // code keeps nothing in that half, the pair holds the single alone.
        let alone = self.shared_pairs >> ((register & 31) / 2) & 1 == 0;
        let value = match p {
            Precision::Double => value,
            Precision::Single if alone => value,
            Precision::Single if register & 1 == 1 => Expr::bin(
                BinOp::Or,
                low(whole),
                Expr::bin(BinOp::Shl, value, Expr::constant(32)),
            ),
            Precision::Single => Expr::bin(
                BinOp::Or,
                Expr::bin(BinOp::And, whole, Expr::constant(!WORD)),
                value,
            ),
        };
        self.assign_slot(pair(register), value);
    }

    fn flag(flag: u8) -> Expr {
        Expr::reg(FLAG0 + u16::from(flag & 7), 64)
    }

    /// An instruction of the float coprocessor that is no branch.
    fn float(&mut self, instruction: &Instruction, pc: u64) {
        let Instruction {
            op,
            rs,
            rt,
            rd,
            imm,
            ..
        } = *instruction;
        let (ft, fs, fd) = (i64::from(rt), i64::from(rd), imm);
        match op {
            Op::FloatArithmetic { op, double } => {
                let p = precision(double);
                let a = read_float(fs, p);
                let b = read_float(ft, p);
                let value = match op {
                    FloatOp::Add => apply(Operation::FloatAdd(p), vec![a, b]),
                    FloatOp::Sub => apply(Operation::FloatSub(p), vec![a, b]),
                    FloatOp::Mul => apply(Operation::FloatMul(p), vec![a, b]),
                    FloatOp::Div => apply(Operation::FloatDiv(p), vec![a, b]),
                    FloatOp::Sqrt => apply(Operation::FloatSqrt(p), vec![a]),
                    FloatOp::Abs => apply(Operation::FloatAbs(p), vec![a]),
                    FloatOp::Negate => apply(Operation::FloatNegate(p), vec![a]),
                    FloatOp::Move => a,
                };
                self.write_float(fd, p, value);
            }
            Op::FloatMultiplyAdd {
                subtract,
                negate,
                double,
            } => {
                let p = precision(double);
                let product = apply(
                    Operation::FloatMul(p),
                    vec![read_float(fs, p), read_float(ft, p)],
                );
                let addend = read_float(i64::from(rs), p);
                let sum = if subtract {
                    apply(Operation::FloatSub(p), vec![product, addend])
                } else {
                    apply(Operation::FloatAdd(p), vec![product, addend])
                };
                let value = if negate {
                    apply(Operation::FloatNegate(p), vec![sum])
                } else {
                    sum
                };
                self.write_float(fd, p, value);
            }
            Op::FloatConvert { from, double } => {
                let to = precision(double);
                let value = match from {
                    FloatFormat::Word => apply(
                        Operation::IntToFloat {
                            signed: true,
                            bits: 32,
                            to,
                        },
                        vec![read_float(fs, Precision::Single)],
                    ),
                    FloatFormat::Single | FloatFormat::Double => {
                        let from = precision(from == FloatFormat::Double);
                        apply(
                            Operation::FloatConvert { from, to },
                            vec![read_float(fs, from)],
                        )
                    }
                };
                self.write_float(fd, to, value);
            }
            // After a write of the control register whose low bits are
            // not known the rounding is not known here.
            Op::FloatToWord {
                rounding: Rounding::Current,
                ..
            } if self.control == Control::Unknown => {
                self.unsupported(instruction, pc, Some(vec![pair(fd)]));
            }
            Op::FloatToWord { rounding, double } => {
                let from = precision(double);
                let rounding = match (rounding, self.control) {
                    (Rounding::Zero, _) | (Rounding::Current, Control::Rounds(1)) => {
                        velk_ir::ir::Rounding::TowardZero
                    }
                    (Rounding::Up, _) | (Rounding::Current, Control::Rounds(2)) => {
                        velk_ir::ir::Rounding::Up
                    }
                    (Rounding::Down, _) | (Rounding::Current, Control::Rounds(3)) => {
                        velk_ir::ir::Rounding::Down
                    }
                    // A control register the block has not written is
                    // taken to hold its default.
                    (Rounding::Nearest | Rounding::Current, _) => {
                        velk_ir::ir::Rounding::NearestEven
                    }
                };
                let source = read_float(fs, from);
                let converted = apply(
                    Operation::FloatToInt {
                        signed: true,
                        bits: 32,
                        from,
                        saturating: true,
                        rounding,
                    },
                    vec![source.clone()],
                );
                // A NaN and a value below the least word give the highest
                // word, as one above it does.
                let (least, inclusive) = lowest_word(from, rounding);
                let below = if inclusive {
                    apply(
                        Operation::FloatLess(from),
                        vec![source.clone(), Expr::constant(least)],
                    )
                } else {
                    apply(
                        Operation::FloatLessEqual(from),
                        vec![source.clone(), Expr::constant(least)],
                    )
                };
                let invalid = Expr::bin(
                    BinOp::Or,
                    apply(
                        Operation::FloatUnordered(from),
                        vec![source.clone(), source],
                    ),
                    below,
                );
                let value = Expr::Select {
                    cond: Cond::Ne,
                    lhs: Box::new(invalid),
                    rhs: Box::new(Expr::constant(0)),
                    then: Box::new(Expr::constant(0x7fff_ffff)),
                    els: Box::new(low(converted)),
                };
                self.write_float(fd, Precision::Single, value);
            }
            Op::FloatCompare {
                condition,
                double,
                flag,
            } => {
                let p = precision(double);
                let operands = || vec![read_float(fs, p), read_float(ft, p)];
                let mut terms = Vec::new();
                if condition & 6 == 6 {
                    terms.push(apply(Operation::FloatLessEqual(p), operands()));
                } else if condition & 4 != 0 {
                    terms.push(apply(Operation::FloatLess(p), operands()));
                } else if condition & 2 != 0 {
                    terms.push(apply(Operation::FloatEqual(p), operands()));
                }
                if condition & 1 != 0 {
                    terms.push(apply(Operation::FloatUnordered(p), operands()));
                }
                let value = terms
                    .into_iter()
                    .reduce(|a, b| Expr::bin(BinOp::Or, a, b))
                    .unwrap_or(Expr::constant(0));
                self.assign_slot(FLAG0 + u16::from(flag & 7), value);
            }
            Op::FloatSelect { test, double } => {
                let p = precision(double);
                let (cond, lhs) = match test {
                    FloatTest::Zero => (Cond::Eq, self.read(rt)),
                    FloatTest::NotZero => (Cond::Ne, self.read(rt)),
                    FloatTest::Flag { set: true, flag } => (Cond::Ne, Self::flag(flag)),
                    FloatTest::Flag { set: false, flag } => (Cond::Eq, Self::flag(flag)),
                };
                let value = Expr::Select {
                    cond,
                    lhs: Box::new(lhs),
                    rhs: Box::new(Expr::constant(0)),
                    then: Box::new(read_float(fs, p)),
                    els: Box::new(read_float(fd, p)),
                };
                self.write_float(fd, p, value);
            }
            Op::SelectOnFlag { set, flag } => {
                let value = Expr::Select {
                    cond: if set { Cond::Ne } else { Cond::Eq },
                    lhs: Box::new(Self::flag(flag)),
                    rhs: Box::new(Expr::constant(0)),
                    then: Box::new(self.read(rs)),
                    els: Box::new(self.read(rd)),
                };
                self.write(rd, value);
            }
            Op::FloatTransfer {
                to_float: false,
                high,
            } => {
                let value = read_float(fs | i64::from(high), Precision::Single);
                self.write(rt, value);
            }
            Op::FloatTransfer {
                to_float: true,
                high,
            } => {
                let value = self.read(rt);
                self.write_float(fs | i64::from(high), Precision::Single, value);
            }
            Op::FloatControl { write } => {
                let output = RegRef {
                    index: velk_ir::ir::TEMP_BASE + 0x60,
                    width: 64,
                };
                let (inputs, outputs) = if write {
                    // Register 31 holds the rounding in its low two bits.
                    // Others share those bits or hold none of them.
                    self.control = match self.ends(rt) {
                        Some(ends) if rd == 31 => Control::Rounds(ends),
                        _ => Control::Unknown,
                    };
                    (vec![self.read(rt)], Vec::new())
                } else {
                    (Vec::new(), vec![output])
                };
                self.stmts.push(Stmt::Machine {
                    at: None,
                    instruction: MachineInstruction::MipsFloatControl {
                        register: rd,
                        write,
                    },
                    inputs,
                    outputs,
                });
                if !write {
                    self.write(rt, Expr::reg(output.index, 64));
                }
            }
            Op::FloatLoad { double } => {
                let value = Expr::Load {
                    addr: Box::new(self.address(rs, imm)),
                    width: if double { 8 } else { 4 },
                    signed: false,
                };
                self.write_float(ft, precision(double), value);
            }
            Op::FloatStore { double } => {
                self.stmts.push(Stmt::Store {
                    addr: self.address(rs, imm),
                    value: read_float(ft, precision(double)),
                    width: if double { 8 } else { 4 },
                    at: None,
                });
            }
            Op::FloatLoadIndexed { double } => {
                let addr = low(Expr::bin(BinOp::Add, self.read(rs), self.read(rt)));
                let value = Expr::Load {
                    addr: Box::new(addr),
                    width: if double { 8 } else { 4 },
                    signed: false,
                };
                self.write_float(fd, precision(double), value);
            }
            Op::FloatStoreIndexed { double } => {
                let addr = low(Expr::bin(BinOp::Add, self.read(rs), self.read(rt)));
                self.stmts.push(Stmt::Store {
                    addr,
                    value: read_float(fs, precision(double)),
                    width: if double { 8 } else { 4 },
                    at: None,
                });
            }
            _ => {}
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
        self.shared_pairs = step.shared_pairs;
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
                // The outcome of a comparison is above zero when it is not
                // zero.
                let cond = match cond {
                    Cond::Gt if self.truth[usize::from(rs)] => Cond::Ne,
                    Cond::Le if self.truth[usize::from(rs)] => Cond::Eq,
                    cond => cond,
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
            Op::FloatBranch { set, likely, flag } => {
                let Some(target) = text::target(instruction, pc) else {
                    return true;
                };
                let taken = if set { Cond::Ne } else { Cond::Eq };
                if likely {
                    self.stmts.push(Stmt::Brif {
                        cond: if set { Cond::Eq } else { Cond::Ne },
                        lhs: Self::flag(flag),
                        rhs: Expr::constant(0),
                        target: pc.wrapping_add(8),
                        at: None,
                    });
                } else {
                    // A comparison in the delay slot sets the flag after
                    // the branch has read it.
                    let compares = step
                        .slot
                        .as_ref()
                        .is_some_and(|slot| matches!(slot.op, Op::FloatCompare { .. }));
                    let lhs = if compares {
                        self.assign_slot(HELD[0], Self::flag(flag));
                        Expr::reg(HELD[0], 64)
                    } else {
                        Self::flag(flag)
                    };
                    if let Some(slot_instruction) = &step.slot {
                        self.plain(slot_instruction, slot_pc, false);
                    }
                    self.stmts.push(Stmt::Brif {
                        cond: taken,
                        lhs,
                        rhs: Expr::constant(0),
                        target,
                        at: None,
                    });
                }
                true
            }
            Op::Jump { link } => {
                let target = text::target(instruction, pc);
                if link {
                    self.write(31, Expr::constant(pc.wrapping_add(8)));
                }
                if let Some(slot_instruction) = &step.slot {
                    self.plain(slot_instruction, slot_pc, false);
                }
                // In an object file, a symbol another module defines is
                // reached through the entry that stands for it.
                let outside = self.image.outside_calls.get(&pc).map(|slot| Expr::Load {
                    addr: Box::new(Expr::constant(*slot)),
                    width: 4,
                    signed: false,
                });
                match (link, outside) {
                    (true, Some(through)) => self.call(None, Some(through)),
                    (true, None) => self.call(target, None),
                    (false, Some(through)) => {
                        self.stmts.push(super::call_through_as(
                            CallKind::Tail,
                            self.image,
                            through,
                            Convention::O32,
                        ));
                        self.stmts.push(Stmt::Ret {
                            value: Expr::reg(velk_arch::arch::RETURN, 32),
                            at: None,
                        });
                        true
                    }
                    (false, None) => {
                        self.stmts.push(Stmt::Br { target, at: None });
                        true
                    }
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
                        value: Expr::reg(velk_arch::arch::RETURN, 32),
                        at: None,
                    });
                    true
                } else if link {
                    match known {
                        Some(target) => self.call(Some(target), None),
                        None => self.call(None, Some(through)),
                    }
                } else if let Some(target) = known.filter(|_| rs == 25) {
                    // The ABI calls through t9: a jump through it to a
                    // known address leaves for another function.
                    self.stmts
                        .extend(super::tail_call(self.image, self.summaries, Some(target)));
                    true
                } else if let Some(target) = known {
                    self.stmts.push(Stmt::Br {
                        target: Some(target),
                        at: None,
                    });
                    true
                } else if rs == 25 {
                    // The ABI calls through t9; a table of a switch is
                    // followed through another register. This is a call
                    // that does not return here.
                    self.stmts.push(super::call_through_as(
                        CallKind::Tail,
                        self.image,
                        through,
                        Convention::O32,
                    ));
                    self.stmts.push(Stmt::Ret {
                        value: Expr::reg(velk_arch::arch::RETURN, 32),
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

/// Gives a call to a function that names `named` arguments and takes
/// further ones as many as the format at `address` asks for.
fn count_from_format(
    image: &velk_loader::loader::Image,
    made: &mut Stmt,
    named: usize,
    address: Option<u32>,
) {
    if let Some(address) = address
        && let Some(format) = crate::ssa::c_string(image, u64::from(address))
        && let Stmt::Call { kind, args, .. } = made
    {
        let (words, skipped) = crate::analysis::variadic::o32_argument_words(&format, named);
        *args = super::arguments(
            *kind,
            Convention::O32,
            image.isa,
            Some(words.min(4)),
            words.saturating_sub(4),
        );
        if let Some(args) = args {
            for word in skipped.into_iter().rev() {
                args.remove(word);
            }
        }
    }
}

/// Gives a direct call, made after the block was lifted, the arguments its
/// format asks for, where the statements before it in the block set the
/// format's address whole.
pub(crate) fn count_from_block_format(
    image: &velk_loader::loader::Image,
    summaries: super::Summaries<'_>,
    before: &[Stmt],
    made: &mut Stmt,
) {
    let Stmt::Call {
        target: Some(target),
        convention: Convention::O32,
        ..
    } = made
    else {
        return;
    };
    let named = usize::from(summaries(*target).further_from);
    if !(1..=4).contains(&named) {
        return;
    }
    let register = Convention::O32.arguments()[named - 1];
    let format = before.iter().fold(None, |held, stmt| match stmt {
        Stmt::Assign {
            dest,
            value: Expr::Const(value),
            ..
        } if dest.index == register => u32::try_from(*value).ok(),
        other
            if velk_ir::ir::visit::statement_registers(other)
                .0
                .contains(&register) =>
        {
            None
        }
        _ => held,
    });
    count_from_format(image, made, named, format);
}

/// Names the callee of a call through t9 whose address is set in two
/// instructions with a block's start between them: a branch to the second
/// carries a copy of the first in its delay slot. Every block that comes
/// before must itself give t9 the same constant. A callee that does not
/// return ends the block.
pub(super) fn name_split_calls(
    image: &velk_loader::loader::Image,
    summaries: super::Summaries<'_>,
    blocks: &mut [velk_ir::ir::Block],
) {
    const T9: u16 = 15;
    fn value(expr: &Expr, held: Option<u64>) -> Option<u64> {
        match expr {
            Expr::Const(value) => Some(*value),
            Expr::Reg { index: T9, .. } => held,
            Expr::Bin { op, lhs, rhs } => {
                let (Some(a), Some(b)) = (value(lhs, held), value(rhs, held)) else {
                    return None;
                };
                match op {
                    BinOp::Add => Some(a.wrapping_add(b)),
                    BinOp::Sub => Some(a.wrapping_sub(b)),
                    BinOp::And => Some(a & b),
                    BinOp::Or => Some(a | b),
                    _ => None,
                }
            }
            _ => None,
        }
    }
    fn step(stmt: &Stmt, held: Option<u64>) -> Option<u64> {
        match stmt {
            Stmt::Assign {
                dest, value: set, ..
            } if dest.index == T9 => value(set, held),
            other
                if velk_ir::ir::visit::statement_registers(other)
                    .0
                    .contains(&T9) =>
            {
                None
            }
            _ => held,
        }
    }
    let through_t9 = |stmt: &Stmt| {
        matches!(
            stmt,
            Stmt::Call {
                kind: CallKind::Invoke,
                target: None,
                through: Some(_),
                convention: Convention::O32,
                ..
            }
        )
    };
    if !blocks.iter().flat_map(|block| &block.stmts).any(through_t9) {
        return;
    }
    // What each block leaves in t9 by its own statements alone.
    let left: Vec<Option<u64>> = blocks
        .iter()
        .map(|block| block.stmts.iter().fold(None, |held, stmt| step(stmt, held)))
        .collect();
    let mut entering: Vec<Vec<usize>> = vec![Vec::new(); blocks.len()];
    for index in 0..blocks.len() {
        for next in velk_ir::ir::cfg::block_successors(blocks, index) {
            entering[next].push(index);
        }
    }
    for index in 1..blocks.len() {
        let Some((first, rest)) = entering[index].split_first() else {
            continue;
        };
        let Some(start) = left[*first] else {
            continue;
        };
        if rest.iter().any(|before| left[*before] != Some(start)) {
            continue;
        }
        let mut held = Some(start);
        let mut named = None;
        for (position, stmt) in blocks[index].stmts.iter().enumerate() {
            if through_t9(stmt)
                && let Stmt::Call {
                    through: Some(through),
                    ..
                } = stmt
                && let Some(target) = value(through, held)
                && image.functions.contains_key(&target)
            {
                named = Some((position, target));
                break;
            }
            held = step(stmt, held);
            if held.is_none() {
                break;
            }
        }
        let Some((position, target)) = named else {
            continue;
        };
        let stmts = &mut blocks[index].stmts;
        let mut made = call(CallKind::Invoke, image, summaries, Some(target));
        count_from_block_format(image, summaries, &stmts[..position], &mut made);
        stmts[position] = made;
        if summaries(target).noreturn {
            stmts.truncate(position + 1);
            stmts.push(Stmt::Trap { at: None });
        }
    }
}

/// Counts the arguments of a call from its format where the format's
/// address is set in two instructions with a block's start between them,
/// as `name_split_calls` names a callee: every block that comes before
/// must itself give the register the same constant.
pub(super) fn count_split_formats(
    image: &velk_loader::loader::Image,
    summaries: super::Summaries<'_>,
    blocks: &mut [velk_ir::ir::Block],
) {
    fn value(expr: &Expr, register: u16, held: Option<u64>) -> Option<u64> {
        match expr {
            Expr::Const(value) => Some(*value),
            Expr::Reg { index, .. } if *index == register => held,
            Expr::Bin { op, lhs, rhs } => {
                let (Some(a), Some(b)) = (value(lhs, register, held), value(rhs, register, held))
                else {
                    return None;
                };
                match op {
                    BinOp::Add => Some(a.wrapping_add(b)),
                    BinOp::Sub => Some(a.wrapping_sub(b)),
                    BinOp::And => Some(a & b),
                    BinOp::Or => Some(a | b),
                    _ => None,
                }
            }
            _ => None,
        }
    }
    fn step(stmt: &Stmt, register: u16, held: Option<u64>) -> Option<u64> {
        match stmt {
            Stmt::Assign {
                dest, value: set, ..
            } if dest.index == register => value(set, register, held),
            other
                if velk_ir::ir::visit::statement_registers(other)
                    .0
                    .contains(&register) =>
            {
                None
            }
            _ => held,
        }
    }
    // The calls that take further arguments: block, position, how many
    // arguments the callee names, and whether the call is a jump out of
    // the function, which is made a call only after its block is lifted.
    let mut calls = Vec::new();
    for (index, block) in blocks.iter().enumerate() {
        for (position, stmt) in block.stmts.iter().enumerate() {
            if let Stmt::Call {
                kind: kind @ (CallKind::Invoke | CallKind::Tail),
                target: Some(target),
                through: None,
                convention: Convention::O32,
                ..
            } = stmt
            {
                let named = usize::from(summaries(*target).further_from);
                if (1..=4).contains(&named) {
                    calls.push((index, position, named, *kind == CallKind::Tail));
                }
            }
        }
    }
    if calls.is_empty() {
        return;
    }
    let mut entering: Vec<Vec<usize>> = vec![Vec::new(); blocks.len()];
    for index in 0..blocks.len() {
        for next in velk_ir::ir::cfg::block_successors(blocks, index) {
            entering[next].push(index);
        }
    }
    for (index, position, named, tail) in calls {
        let register = Convention::O32.arguments()[named - 1];
        let through = |from: Option<u64>, stmts: &[Stmt]| {
            stmts
                .iter()
                .fold(from, |held, stmt| step(stmt, register, held))
        };
        let before = &blocks[index].stmts[..position];
        // Set whole in the block: a call that returns has its count
        // already.
        if let Some(address) = through(None, before) {
            if tail {
                count_from_format(
                    image,
                    &mut blocks[index].stmts[position],
                    named,
                    u32::try_from(address).ok(),
                );
            }
            continue;
        }
        let Some((first, rest)) = entering[index].split_first() else {
            continue;
        };
        let Some(start) = through(None, &blocks[*first].stmts) else {
            continue;
        };
        if rest
            .iter()
            .any(|other| through(None, &blocks[*other].stmts) != Some(start))
        {
            continue;
        }
        let Some(address) =
            through(Some(start), before).and_then(|address| u32::try_from(address).ok())
        else {
            continue;
        };
        count_from_format(
            image,
            &mut blocks[index].stmts[position],
            named,
            Some(address),
        );
    }
}

/// Reads the address of a jump table from the frame slot it is kept in:
/// optimized code that runs out of registers stores the address once and
/// loads it before each jump through the table.
///
/// Only a block that ends in a jump through a register is read this way,
/// and only a slot that holds an address of read-only data: no variable of
/// the program is a jump table's address, so the slot is the compiler's
/// own. The slot is at a fixed offset from the stack pointer, which the
/// function moves only as it starts and as it returns, and which it does
/// not copy to a frame pointer. Nothing else is stored over the slot
/// through the stack pointer, and the store comes before the read on
/// every path the code shows.
///
/// `tables` gives, for the jumps through a register whose tables are
/// read, the block each ends and where it goes. Returns whether a slot
/// was read.
pub(crate) fn fold_table_slots(
    image: &velk_loader::loader::Image,
    blocks: &mut [velk_ir::ir::Block],
    cases: &HashSet<u64>,
    tables: &[(u64, Vec<u64>)],
) -> bool {
    if !blocks
        .iter()
        .any(|block| matches!(block.stmts.last(), Some(Stmt::BrIndirect { .. })))
    {
        return false;
    }
    let slot = |addr: &Expr| match addr {
        Expr::Reg { index: SP, .. } => Some(0u64),
        Expr::Bin {
            op: BinOp::Add,
            lhs,
            rhs,
        } => match (lhs.as_ref(), rhs.as_ref()) {
            (Expr::Reg { index: SP, .. }, Expr::Const(offset)) => Some(*offset),
            _ => None,
        },
        _ => None,
    };
    // Where each block's statements have the stack pointer of the body:
    // past the move that opens the frame, before the one that closes it.
    let mut body: Vec<std::ops::Range<usize>> = Vec::with_capacity(blocks.len());
    // The block that opens the frame.
    let mut opening = None;
    for (index, block) in blocks.iter().enumerate() {
        let mut moves = Vec::new();
        for (position, stmt) in block.stmts.iter().enumerate() {
            match stmt {
                Stmt::Assign { dest, value, .. } if dest.index == SP => {
                    let Expr::Bin { op, lhs, rhs } = value else {
                        return false;
                    };
                    let (Expr::Reg { index: SP, .. }, Expr::Const(amount)) =
                        (lhs.as_ref(), rhs.as_ref())
                    else {
                        return false;
                    };
                    // Down by a constant opens the frame, up closes it.
                    let down = (*amount as i64) < 0;
                    match op {
                        BinOp::Sub => moves.push((position, !down)),
                        BinOp::Add => moves.push((position, down)),
                        _ => return false,
                    }
                }
                // A frame pointer names the slots too. The address of a
                // local in that register, as in any other, is not one.
                Stmt::Assign {
                    dest,
                    value: Expr::Reg { index: SP, .. },
                    ..
                } if dest.index == FP => return false,
                _ => {}
            }
        }
        // The frame is closed where the function returns: in the block
        // that does, or as the last thing before one that only returns,
        // which a way out that opens no frame shares.
        let returns = matches!(block.stmts.last(), Some(Stmt::Ret { .. }))
            || (matches!(moves.last(), Some((last, false)) if last + 1 == block.stmts.len())
                && blocks
                    .get(index + 1)
                    .is_some_and(|next| matches!(next.stmts.as_slice(), [Stmt::Ret { .. }])));
        body.push(match moves.as_slice() {
            [] => 0..block.stmts.len(),
            [(opened, true)] if opening.is_none() => {
                opening = Some(index);
                opened + 1..block.stmts.len()
            }
            [(closed, false)] if returns => 0..*closed,
            _ => return false,
        });
    }
    let Some(opening) = opening else {
        return false;
    };
    let successors: Vec<Vec<usize>> = (0..blocks.len())
        .map(|index| velk_ir::ir::cfg::block_successors(blocks, index))
        .collect();
    // Where a jump through a register may go besides where it is known
    // to: the cases of the tables read so far, and every block no path
    // shown reaches, which is a case of a table not read yet.
    let mut entered = vec![false; blocks.len()];
    for next in successors.iter().flatten() {
        entered[*next] = true;
    }
    let landings: Vec<usize> = (1..blocks.len())
        .filter(|index| !entered[*index] || cases.contains(&blocks[*index].start))
        .collect();
    let blocks_start: Vec<u64> = blocks.iter().map(|block| block.start).collect();
    let jumps: Vec<usize> = (0..blocks.len())
        .filter(|index| matches!(blocks[*index].stmts.last(), Some(Stmt::BrIndirect { .. })))
        .collect();
    // Whether the block `upper` comes before the jump through a register
    // that ends `lower` on every way there. The other such jumps may go to
    // any landing; where this one goes is past it.
    let before_jump = |upper: usize, lower: usize| {
        let mut all = successors.clone();
        for jump in jumps.iter().filter(|jump| **jump != lower) {
            match tables
                .iter()
                .find(|(start, _)| *start == blocks_start[*jump])
            {
                // A jump whose table is read goes where the table says.
                Some((_, targets)) => all[*jump].extend(
                    blocks_start
                        .iter()
                        .enumerate()
                        .filter(|(_, start)| targets.contains(start))
                        .map(|(index, _)| index),
                ),
                None => all[*jump].extend(&landings),
            }
        }
        let idom = crate::ssa::dom::dominators(&all).idom;
        let mut at = lower;
        loop {
            match idom[at] {
                Some(next) if next == upper => return true,
                Some(next) if next != at => at = next,
                _ => return false,
            }
        }
    };
    let idom = crate::ssa::dom::dominators(&successors).idom;
    let dominates = |upper: usize, mut lower: usize| {
        loop {
            match idom[lower] {
                Some(next) if next == upper => return true,
                Some(next) if next != lower => lower = next,
                _ => return false,
            }
        }
    };
    // The blocks that have the frame: those every path to which opens
    // it, and those no path shown reaches, which are the cases of the
    // tables not yet read, entered from blocks that have it.
    let framed = |index: usize| {
        index == opening || dominates(opening, index) || (index != 0 && idom[index].is_none())
    };
    let read_only = |address: u64| {
        image
            .section_at(address)
            .is_some_and(|section| section.read_only && !section.executable)
    };
    // Every store through the stack pointer, and those of such addresses.
    type Known = std::collections::HashMap<u16, u64>;
    fn constant(expr: &Expr, known: &Known) -> Option<u64> {
        match expr {
            Expr::Const(value) => Some(*value),
            Expr::Reg { index, .. } => known.get(index).copied(),
            Expr::Bin { op, lhs, rhs } => {
                let (Some(a), Some(b)) = (constant(lhs, known), constant(rhs, known)) else {
                    return None;
                };
                match op {
                    BinOp::Add => Some(a.wrapping_add(b)),
                    BinOp::Sub => Some(a.wrapping_sub(b)),
                    BinOp::And => Some(a & b),
                    BinOp::Or => Some(a | b),
                    _ => None,
                }
            }
            _ => None,
        }
    }
    fn step(stmt: &Stmt, known: &mut Known) {
        let set = match stmt {
            Stmt::Assign {
                dest, value: set, ..
            } => constant(set, known).map(|value| (dest.index, value)),
            _ => None,
        };
        for register in velk_ir::ir::visit::statement_registers(stmt).0 {
            known.remove(&register);
        }
        known.extend(set);
    }
    // The constants each block leaves in registers by its own statements
    // alone. An address is often set in two instructions with a block's
    // start between them: a block begins with what every block that comes
    // before it leaves alike.
    let left: Vec<Known> = blocks
        .iter()
        .map(|block| {
            let mut known = Known::new();
            for stmt in &block.stmts {
                step(stmt, &mut known);
            }
            known
        })
        .collect();
    let mut entering: Vec<Vec<usize>> = vec![Vec::new(); blocks.len()];
    for (index, next) in successors.iter().enumerate() {
        for successor in next {
            entering[*successor].push(index);
        }
    }
    let mut written: Vec<(u64, u8)> = Vec::new();
    let mut constants: Vec<(usize, usize, u64, u64)> = Vec::new();
    for (index, block) in blocks.iter().enumerate() {
        let mut known = match entering[index].split_first() {
            Some((first, rest)) if index != 0 => left[*first]
                .iter()
                .filter(|(register, value)| {
                    rest.iter()
                        .all(|other| left[*other].get(register) == Some(value))
                })
                .map(|(register, value)| (*register, *value))
                .collect(),
            _ => Known::new(),
        };
        for (position, stmt) in block.stmts.iter().enumerate() {
            if let Stmt::Store {
                addr, value, width, ..
            } = stmt
                && let Some(offset) = slot(addr)
            {
                // A store where the frame is not known to be open may be
                // to any slot.
                if !body[index].contains(&position) || !framed(index) {
                    return false;
                }
                written.push((offset, *width));
                if *width == 4
                    && let Some(value) = constant(value, &known).filter(|value| read_only(*value))
                {
                    constants.push((index, position, offset, value));
                }
            }
            step(stmt, &mut known);
        }
    }
    constants.retain(|(_, _, offset, _)| {
        written
            .iter()
            .filter(|(other, width)| *other < offset + 4 && other + u64::from(*width) > *offset)
            .count()
            == 1
    });
    if constants.is_empty() {
        return false;
    }
    fn fold(expr: &mut Expr, read: &dyn Fn(&Expr) -> Option<u64>) -> bool {
        if let Expr::Load { addr, width: 4, .. } = expr
            && let Some(value) = read(addr)
        {
            *expr = Expr::Const(value);
            return true;
        }
        let mut folded = false;
        for child in velk_ir::ir::visit::children_mut(expr) {
            folded |= fold(child, read);
        }
        folded
    }
    let mut folded = false;
    for (index, block) in blocks.iter_mut().enumerate() {
        if !matches!(block.stmts.last(), Some(Stmt::BrIndirect { .. })) {
            continue;
        }
        for (position, stmt) in block.stmts.iter_mut().enumerate() {
            if !body[index].contains(&position) {
                continue;
            }
            let read = |addr: &Expr| {
                let Some(offset) = slot(addr) else {
                    return None;
                };
                constants
                    .iter()
                    .find(|(stored, at, slot, _)| {
                        *slot == offset
                            && if *stored == index {
                                *at < position
                            } else {
                                before_jump(*stored, index)
                            }
                    })
                    .map(|(_, _, _, value)| *value)
            };
            for operand in stmt.operands_mut() {
                folded |= fold(operand, &read);
            }
        }
    }
    folded
}

/// Reads through the registers the function sets once to an address, as a
/// saved copy of gp, and the entries of the global offset table that hold
/// addresses of the image: a jump table's base and the functions called
/// through the table become the constants they are.
pub(super) fn fold_global_table(
    image: &velk_loader::loader::Image,
    blocks: &mut [velk_ir::ir::Block],
) {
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
        velk_ir::ir::visit::expr_reads(addr, &mut read);
        read.contains(&SP).then_some(dest.index)
    };
    // A register every write to which is in the first block, the last of
    // them a constant, holds that constant in every block after.
    let mut written_later = std::collections::HashSet::new();
    for stmt in blocks.iter().skip(1).flat_map(|block| &block.stmts) {
        let restored = restores(stmt);
        for register in velk_ir::ir::visit::statement_registers(stmt).0 {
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
        for register in velk_ir::ir::visit::statement_registers(stmt).0 {
            last.insert(register, constant);
        }
    }
    let constants: Vec<(u16, Expr)> = last
        .into_iter()
        .filter_map(|(register, value)| match value {
            Some(value)
                if !written_later.contains(&register)
                    && register < velk_arch::arch::mips32::HI
                    && !matches!(register, SP | FP)
                    && value <= WORD =>
            {
                Some((register, Expr::Const(value)))
            }
            _ => None,
        })
        .collect();
    // Unoptimized code keeps the table's address in a slot of its frame,
    // written once as the function starts: a word stored through the frame
    // pointer in the first block, at an offset nothing else is stored to,
    // while the frame pointer is set once.
    let frame_offset = |addr: &Expr| match addr {
        Expr::Bin {
            op: BinOp::Add,
            lhs,
            rhs,
        } => match (lhs.as_ref(), rhs.as_ref()) {
            (Expr::Reg { index, .. }, Expr::Const(offset)) if matches!(*index, SP | FP) => {
                Some((*index, *offset))
            }
            _ => None,
        },
        Expr::Reg { index, .. } if matches!(*index, SP | FP) => Some((*index, 0)),
        _ => None,
    };
    let frame_sets = blocks
        .iter()
        .flat_map(|block| &block.stmts)
        .filter(|stmt| {
            restores(stmt).is_none()
                && matches!(stmt, Stmt::Assign { dest, .. } if dest.index == FP)
        })
        .count();
    // The lowest frame offset whose address the code takes as a value: an
    // object there may reach every slot above it, and what holds its
    // address may write it.
    fn taken(expr: &Expr, address: bool, lowest: &mut Option<u64>) {
        let offset = match expr {
            Expr::Reg { index, .. } if matches!(*index, SP | FP) => Some(0),
            Expr::Bin {
                op: BinOp::Add,
                lhs,
                rhs,
            } => match (lhs.as_ref(), rhs.as_ref()) {
                (Expr::Reg { index, .. }, Expr::Const(offset)) if matches!(*index, SP | FP) => {
                    Some(*offset)
                }
                _ => None,
            },
            _ => None,
        };
        if let Some(offset) = offset {
            if !address {
                *lowest = Some(lowest.map_or(offset, |lowest| lowest.min(offset)));
            }
            return;
        }
        if let Expr::Load { addr, .. } = expr {
            taken(addr, true, lowest);
            return;
        }
        for child in velk_ir::ir::visit::children(expr) {
            taken(child, false, lowest);
        }
    }
    let mut lowest_taken = None;
    for stmt in blocks.iter().flat_map(|block| &block.stmts) {
        match stmt {
            // The stack and frame pointers themselves, and their saves.
            Stmt::Assign { dest, .. } if matches!(dest.index, SP | FP) => {}
            Stmt::Store { addr, value, .. } => {
                taken(addr, true, &mut lowest_taken);
                if !matches!(value, Expr::Reg { index, .. } if matches!(*index, SP | FP)) {
                    taken(value, false, &mut lowest_taken);
                }
            }
            _ => {
                for operand in stmt.operands() {
                    taken(operand, false, &mut lowest_taken);
                }
            }
        }
    }
    let mut stored: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    for stmt in blocks.iter().flat_map(|block| &block.stmts) {
        if let Stmt::Store { addr, .. } = stmt
            && let Some((_, offset)) = frame_offset(addr)
        {
            *stored.entry(offset).or_default() += 1;
        }
    }
    // The constants the first block stores to such slots, each with the
    // position of its store.
    let mut slot_stores: Vec<(usize, u64, u64)> = Vec::new();
    let mut known: std::collections::HashMap<u16, u64> = std::collections::HashMap::new();
    for (position, stmt) in blocks
        .first()
        .into_iter()
        .flat_map(|block| &block.stmts)
        .enumerate()
    {
        if let Stmt::Store {
            addr,
            value,
            width: 4,
            ..
        } = stmt
            && frame_sets == 1
            && let Some((FP, offset)) = frame_offset(addr)
            && stored.get(&offset) == Some(&1)
            && lowest_taken.is_none_or(|lowest| lowest > offset)
        {
            let value = match value {
                Expr::Const(value) => Some(*value),
                Expr::Reg { index, .. } => known.get(index).copied(),
                _ => None,
            };
            if let Some(value) = value.filter(|value| *value <= WORD) {
                slot_stores.push((position, offset, value));
            }
        }
        for register in velk_ir::ir::visit::statement_registers(stmt).0 {
            known.remove(&register);
        }
        if let Stmt::Assign {
            dest,
            value: Expr::Const(value),
            ..
        } = stmt
        {
            known.insert(dest.index, *value);
        }
    }
    let slots: Slots = slot_stores
        .iter()
        .map(|(_, offset, value)| (*offset, *value))
        .collect();
    let entry = |address: u64| image.fixed_table_entry(address);
    type Slots = std::collections::HashMap<u64, u64>;
    fn fold(expr: &Expr, entry: &dyn Fn(u64) -> Option<u64>, slots: &Slots) -> Expr {
        match expr {
            Expr::Bin { op, lhs, rhs } => {
                let (lhs, rhs) = (fold(lhs, entry, slots), fold(rhs, entry, slots));
                match (op, &lhs, &rhs) {
                    (BinOp::And, Expr::Const(a), Expr::Const(b)) => Expr::Const(a & b),
                    (BinOp::Add, Expr::Const(a), Expr::Const(b)) => Expr::Const(a.wrapping_add(*b)),
                    (BinOp::Sub, Expr::Const(a), Expr::Const(b)) => Expr::Const(a.wrapping_sub(*b)),
                    _ => Expr::bin(*op, lhs, rhs),
                }
            }
            Expr::Load {
                addr,
                width,
                signed,
            } => {
                if *width == 4
                    && let Expr::Bin {
                        op: BinOp::Add,
                        lhs,
                        rhs,
                    } = addr.as_ref()
                    && matches!(lhs.as_ref(), Expr::Reg { index: FP, .. })
                    && let Expr::Const(offset) = rhs.as_ref()
                    && let Some(value) = slots.get(offset)
                {
                    return Expr::Const(*value);
                }
                let addr = fold(addr, entry, slots);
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
                value: Box::new(fold(value, entry, slots)),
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
                lhs: Box::new(fold(lhs, entry, slots)),
                rhs: Box::new(fold(rhs, entry, slots)),
                then: Box::new(fold(then, entry, slots)),
                els: Box::new(fold(els, entry, slots)),
            },
            Expr::Apply { op, args } => Expr::Apply {
                op: *op,
                args: args.iter().map(|arg| fold(arg, entry, slots)).collect(),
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
        // In the first block a slot holds its constant once it is stored.
        let mut active = if index == 0 {
            Slots::new()
        } else {
            slots.clone()
        };
        for (position, stmt) in block.stmts.iter_mut().enumerate() {
            if index == 0 {
                for (_, offset, value) in slot_stores.iter().filter(|(at, ..)| *at == position) {
                    active.insert(*offset, *value);
                }
            }
            velk_ir::ir::visit::replace_reads(stmt, &held);
            for operand in stmt.operands_mut() {
                *operand = fold(operand, &entry, &active);
            }
            if let Some(restored) = restores(stmt) {
                held.retain(|(register, _)| *register != restored);
            }
            // A register the block now sets to a constant holds it until
            // the block writes the register again.
            if index != 0 && !slots.is_empty() {
                let written = velk_ir::ir::visit::statement_registers(stmt).0;
                held.retain(|(register, _)| !written.contains(register));
                if let Stmt::Assign {
                    dest,
                    value: Expr::Const(value),
                    ..
                } = stmt
                    && !matches!(dest.index, SP | FP)
                    && dest.index < velk_arch::arch::mips32::HI
                {
                    held.push((dest.index, Expr::Const(*value)));
                }
            }
        }
    }
}

/// Reads of the global offset table's fixed entries, once the passes have
/// worked out their addresses, as the addresses the entries hold.
pub(crate) fn fold_fixed_entries(
    ir: &mut velk_ir::ir::FunctionIr,
    image: &velk_loader::loader::Image,
) {
    fn fold(expr: &mut Expr, image: &velk_loader::loader::Image) {
        for child in velk_ir::ir::visit::children_mut(expr) {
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

/// Whether two instructions are the halves of one unaligned word access:
/// the left half, which holds the word's most significant bytes, three
/// bytes past the right on a little-endian processor and three before it
/// on a big-endian one. The access as a whole, at the word's address, in
/// the form of a right half.
fn unaligned_pair(first: &Instruction, second: &Instruction, big: bool) -> Option<Instruction> {
    let (right, left) = match (first.op, second.op) {
        (Op::LoadRight, Op::LoadLeft) | (Op::StoreRight, Op::StoreLeft) => (first, second),
        (Op::LoadLeft, Op::LoadRight) | (Op::StoreLeft, Op::StoreRight) => (second, first),
        _ => return None,
    };
    let (low, high) = if big { (left, right) } else { (right, left) };
    (right.rs == left.rs
        && right.rt == left.rt
        && high.imm == low.imm + 3
        && (right.rs != right.rt || matches!(right.op, Op::StoreRight)))
    .then_some(Instruction {
        imm: low.imm,
        ..*right
    })
}

/// The pairs of float registers an instruction uses for a double, or
/// whose odd register it names: a bit for each.
fn shared_pairs(instruction: &Instruction) -> u16 {
    let Instruction {
        op,
        rs,
        rt,
        rd,
        imm,
        ..
    } = *instruction;
    let (fr, ft, fs, fd) = (i64::from(rs), i64::from(rt), i64::from(rd), imm);
    let operands: &[(i64, bool)] = match op {
        Op::FloatArithmetic { double, .. } => &[(fd, double), (fs, double), (ft, double)],
        Op::FloatMultiplyAdd { double, .. } => {
            &[(fd, double), (fr, double), (fs, double), (ft, double)]
        }
        Op::FloatConvert { from, double } => &[(fd, double), (fs, from == FloatFormat::Double)],
        Op::FloatToWord { double, .. } => &[(fd, false), (fs, double)],
        Op::FloatCompare { double, .. } => &[(fs, double), (ft, double)],
        Op::FloatSelect { double, .. } => &[(fd, double), (fs, double)],
        Op::FloatTransfer { high, .. } => &[(fs, high)],
        Op::FloatLoad { double } | Op::FloatStore { double } => &[(ft, double)],
        Op::FloatLoadIndexed { double } => &[(fd, double)],
        Op::FloatStoreIndexed { double } => &[(fs, double)],
        _ => &[],
    };
    operands
        .iter()
        .filter(|(register, double)| *double || register & 1 == 1)
        .fold(0, |pairs, (register, _)| pairs | 1 << ((register & 31) / 2))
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
fn bytes_reached(instruction: &Instruction, big: bool) -> Option<std::ops::Range<i64>> {
    let imm = instruction.imm;
    // The half at the word's lowest address.
    let first = match instruction.op {
        Op::LoadLeft | Op::StoreLeft => big,
        _ => !big,
    };
    match instruction.op {
        Op::Load { bytes, .. } | Op::Store { bytes } => Some(imm..imm + i64::from(bytes)),
        Op::LoadLeft | Op::StoreLeft | Op::LoadRight | Op::StoreRight if first => {
            Some(imm..imm + 4)
        }
        Op::LoadLeft | Op::StoreLeft | Op::LoadRight | Op::StoreRight => Some(imm - 3..imm + 1),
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
    big: bool,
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
            && match (bytes_reached(first, big), bytes_reached(&between, big)) {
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
        if let Some(whole) = unaligned_pair(first, &at(other)?, big) {
            return Some((other, whole));
        }
    }
    None
}

pub(super) fn decode(bytes: &[u8], addr: u64) -> (Vec<Decoded<Step>>, Option<String>) {
    decode_ordered(bytes, addr, false)
}

/// `decode` for code stored most significant byte first.
pub(super) fn decode_big(bytes: &[u8], addr: u64) -> (Vec<Decoded<Step>>, Option<String>) {
    decode_ordered(bytes, addr, true)
}

fn decode_ordered(bytes: &[u8], addr: u64, big: bool) -> (Vec<Decoded<Step>>, Option<String>) {
    let mut decoded = Vec::new();
    let words = bytes.as_chunks::<4>().0;
    let at = |index: usize| words.get(index).and_then(|word| decode::decode(word, big));
    // The instructions, by index, that a branch in the code goes to.
    let targets: HashSet<usize> = (0..words.len())
        .filter_map(|index| {
            let pc = addr.wrapping_add(index as u64 * 4);
            let target = text::target(&at(index)?, pc)?;
            usize::try_from(target.checked_sub(addr)? / 4).ok()
        })
        .collect();
    let mut joined: HashSet<usize> = HashSet::new();
    let shared_pairs = (0..words.len())
        .filter_map(&at)
        .fold(0, |pairs, instruction| pairs | shared_pairs(&instruction));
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
        let likely = matches!(
            instruction.op,
            Op::Branch { likely: true, .. } | Op::FloatBranch { likely: true, .. }
        );
        let (step, length) = if instruction.has_delay_slot() && !likely && after.is_none() {
            match at(index + 1) {
                // A transfer in a delay slot is not defined.
                Some(slot) if !slot.has_delay_slot() => (
                    Step {
                        instruction,
                        slot: Some(slot),
                        then: None,
                        unaligned: false,
                        shared_pairs,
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
            // A branch to the second half keeps the two apart.
            && !targets.contains(&(index + 1))
            && let Some(joined) = unaligned_pair(&instruction, &next, big)
        {
            (
                Step {
                    instruction: joined,
                    slot: None,
                    then: None,
                    unaligned: true,
                    shared_pairs,
                },
                2,
            )
        } else if after.is_none()
            && let Some((other, whole)) = separated_pair(&at, index, &instruction, big)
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
                    shared_pairs,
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
                    shared_pairs,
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
pub(crate) fn direct_transfers(bytes: &[u8], base: u64, big: bool) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for (index, word) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let pc = base.wrapping_add(index as u64 * 4);
        let Some(instruction) = decode::decode(word, big) else {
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
/// no branch of the same function goes to. One of the latter whose address
/// is in `tabled`, the code addresses read-only data holds, is taken for
/// a case of a switch unless it opens a frame or sets gp, as a function
/// does, or padding comes before it.
pub(crate) fn function_starts(
    bytes: &[u8],
    base: u64,
    big: bool,
    tabled: &HashSet<u64>,
) -> Vec<u64> {
    let words = bytes.as_chunks::<4>().0;
    let inside = |address: u64| address >= base && address - base < bytes.len() as u64;
    let instructions: Vec<Option<Instruction>> =
        words.iter().map(|word| decode::decode(word, big)).collect();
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
            Op::FloatBranch { .. } => spans.push((pc.min(target), pc.max(target))),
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
    // The candidates read-only data points at that do not begin as a
    // function does.
    let mut doubtful = HashSet::new();
    // The candidates that begin by setting gp from a constant.
    let mut entries = HashSet::new();
    // Counts down the delay slot of what closed the code.
    let mut closing = 0;
    let mut closed = false;
    let mut padded = false;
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
            // Past the delay slot this is padding, which aligns a function.
            padded |= closed;
            continue;
        }
        let opens = |index: usize| {
            instructions[index..]
                .iter()
                .take(3)
                .flatten()
                .any(|opening| {
                    (opening.op == Op::Immediate(Alu::Add)
                        && opening.rs == 29
                        && opening.rt == 29
                        && opening.imm < 0)
                        || (opening.op == Op::Lui && opening.rt == 28)
                })
        };
        // gp set from a constant, as a function does first: lui $gp and,
        // next or after one more, addiu $gp, $gp.
        let sets_gp = instruction.op == Op::Lui
            && instruction.rt == 28
            && instructions[index + 1..]
                .iter()
                .take(2)
                .flatten()
                .any(|next| next.op == Op::Immediate(Alu::Add) && next.rs == 28 && next.rt == 28);
        // A call that does not return has the next function right after
        // its delay slot.
        let after_call = index >= 2
            && instructions[index - 2].is_some_and(|before| {
                matches!(
                    before.op,
                    Op::Jump { link: true }
                        | Op::JumpRegister { link: true }
                        | Op::Branch { link: true, .. }
                )
                // A call to the instruction past its slot only reads
                // the address it runs at.
                && text::target(&before, pc.wrapping_sub(8)) != Some(pc)
            });
        // Or second, after it opens its frame.
        let frame_then_gp = instruction.op == Op::Immediate(Alu::Add)
            && instruction.rs == 29
            && instruction.rt == 29
            && instruction.imm < 0
            && instructions
                .get(index + 1)
                .copied()
                .flatten()
                .is_some_and(|next| next.op == Op::Lui && next.rt == 28);
        if closed && !spanned(pc) {
            candidates.push(pc);
            if tabled.contains(&pc) && !opens(index) && !padded {
                doubtful.insert(pc);
            }
            if sets_gp || frame_then_gp {
                entries.insert(pc);
            }
        } else if sets_gp && after_call && !closed && !spanned(pc) {
            candidates.push(pc);
            entries.insert(pc);
        }
        closed = false;
        padded = false;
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
            || (matches!(instruction.op, Op::JumpRegister { link: false }) && !previous_add)
        {
            closing = 1;
        }
        // A break has no delay slot: the code ends with it.
        if instruction.op == Op::Break {
            closed = true;
        }
    }
    let possible: HashSet<u64> = candidates.iter().copied().collect();
    // Every jump, by where it is.
    let mut leaving: Vec<(u64, u64)> = jumps
        .iter()
        .flat_map(|(target, sources)| sources.iter().map(|source| (*source, *target)))
        .collect();
    leaving.sort_unstable();
    loop {
        let function = |address: u64| starts.range(..=address).next_back().copied();
        let found: Vec<u64> = candidates
            .iter()
            .copied()
            .filter(|candidate| !starts.contains(candidate))
            .filter(|candidate| {
                let own = function(candidate.saturating_sub(1));
                // One that sets gp is a function though the code before
                // it jumps there, as a function that ends by going on to
                // the next does.
                entries.contains(candidate)
                    // A jump back to it from further on is the candidate's
                    // own, when it is a function.
                    || !jumps.get(candidate).is_some_and(|sources| {
                        sources
                            .iter()
                            .any(|source| source < candidate && function(*source) == own)
                    })
            })
            // A doubtful one is a function only when a jump from another
            // function goes to it.
            .filter(|candidate| !doubtful.contains(candidate) || jumps.contains_key(candidate))
            // Code that jumps back into the middle of the function before
            // it is a part of that function.
            .filter(|candidate| {
                // The code before the first start found is a function too.
                let own = function(candidate.saturating_sub(1)).unwrap_or(base);
                let end = candidates
                    .iter()
                    .copied()
                    .chain(starts.range(candidate + 1..).next().copied())
                    .filter(|next| next > candidate)
                    .min()
                    .unwrap_or(u64::MAX);
                let first = leaving.partition_point(|(source, _)| source < candidate);
                !leaving[first..]
                    .iter()
                    .take_while(|(source, _)| *source < end)
                    // A jump to what may be a function's start is a call
                    // that does not return here.
                    .any(|(_, target)| {
                        own < *target && target < candidate && !possible.contains(target)
                    })
                    // So is code the function before it jumps into the
                    // middle of.
                    && {
                        let before = leaving.partition_point(|(source, _)| *source < own);
                        !leaving[before..first].iter().any(|(_, target)| {
                            candidate < target && *target < end && !possible.contains(target)
                        })
                    }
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
            Op::Branch { likely: true, .. } | Op::FloatBranch { likely: true, .. } => {
                Some(pc.wrapping_add(8))
            }
            Op::Branch { link: false, .. } | Op::FloatBranch { .. } | Op::Jump { link: false } => {
                text::target(&step.instruction, pc)
            }
            _ => None,
        }
    }

    fn step(&mut self, instruction: &Step, pc: u64) -> bool {
        let first = self.stmts.len();
        let ended = Lifter::step(self, instruction, pc);
        for stmt in &mut self.stmts[first..] {
            if !matches!(stmt, Stmt::Assign { dest, .. } if velk_ir::ir::is_temp(dest.index)) {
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
    use velk_base::target::Isa;
    use velk_ir::ir::{FunctionIr, Stmt};
    use velk_loader::loader::Image;

    const NOP: u32 = 0;
    /// jr $ra
    const RETURN: u32 = 0x03e0_0008;

    fn code(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    fn lifted(bytes: Vec<u8>) -> FunctionIr {
        let size = bytes.len() as u64;
        let program =
            velk_program::program::Program::new(Image::from_code(Isa::Mips32, 0x1000, bytes));
        let mut ir = FunctionIr::single_block(Isa::Mips32, Vec::new());
        ir.blocks = crate::lift::lift(&program, 0x1000, size, &HashSet::new()).unwrap();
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
        // A reserved word does not decode.
        assert_eq!(decode::decode_word(0x0000_0005), None);
        assert_eq!(decode::decode(&[0, 0], false), None);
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
        // A half without its other half reads the aligned word and keeps
        // part of the register.
        let ir = lifted(code(&[0x9882_0000, RETURN, NOP]));
        assert!(
            !ir.blocks[0]
                .stmts
                .iter()
                .any(|stmt| matches!(stmt, Stmt::Unsupported { .. }))
        );
        assert!(ir.render().contains("#0xfffffffc"), "{}", ir.render());
    }

    #[test]
    fn halves_a_few_instructions_apart_are_one_access() {
        // Each half on its own goes through the aligned word.
        let whole = |words: &[u32]| !lifted(code(words)).render().contains("#0xfffffffc");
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
        // So does one when the halves are next to each other:
        // beqz $a1, <lwr>; nop; lwl; lwr
        assert!(!whole(&[
            0x10a0_0002,
            NOP,
            0x8882_0003,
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
    fn gp_set_from_a_constant_and_t9_is_their_sum() {
        // lui $gp, 0x1a; addiu $gp, $gp, 0x2a60; addu $gp, $gp, $t9;
        // addiu $v0, $gp, 4; jr $ra; nop
        let ir = lifted(code(&[
            0x3c1c_001a,
            0x279c_2a60,
            0x0399_e021,
            0x2782_0004,
            RETURN,
            NOP,
        ]));
        assert!(ir.render().contains("v0 = #0x1a3a64"), "{}", ir.render());
    }

    #[test]
    fn a_jump_through_t9_is_a_call_that_does_not_return() {
        // lw $t9, 12($a0); jr $t9; nop
        let ir = lifted(code(&[0x8c99_000c, 0x0320_0008, NOP]));
        let stmts = &ir.blocks[0].stmts;
        assert!(
            matches!(
                stmts[stmts.len() - 2],
                Stmt::Call {
                    kind: velk_types::types::CallKind::Tail,
                    ..
                }
            ),
            "{}",
            ir.render()
        );
        assert!(matches!(stmts.last(), Some(Stmt::Ret { .. })));
        // So is one to an address the code sets:
        // lui $t9, 0x40; addiu $t9, $t9, 0x46a4; jr $t9; nop
        let ir = lifted(code(&[0x3c19_0040, 0x2739_46a4, 0x0320_0008, NOP]));
        let stmts = &ir.blocks[0].stmts;
        assert!(
            matches!(
                stmts[stmts.len() - 2],
                Stmt::Call {
                    kind: velk_types::types::CallKind::Tail,
                    target: Some(0x4046a4),
                    ..
                }
            ),
            "{}",
            ir.render()
        );
        assert!(matches!(stmts.last(), Some(Stmt::Ret { .. })));
        // Through another register it may follow the table of a switch:
        // lw $v0, 12($a0); jr $v0; nop
        let ir = lifted(code(&[0x8c82_000c, 0x0040_0008, NOP]));
        assert!(matches!(
            ir.blocks[0].stmts.last(),
            Some(Stmt::BrIndirect { .. })
        ));
    }

    #[test]
    fn code_that_read_only_data_points_at_is_a_case_unless_it_begins_a_function() {
        // f: bal h; nop; jr $ra; nop; g: move $v0, $a0; jr $ra; nop;
        // h: jr $ra; nop
        let bytes = code(&[
            0x0411_0006,
            NOP,
            RETURN,
            NOP,
            0x0080_1025,
            RETURN,
            NOP,
            RETURN,
            NOP,
        ]);
        let tabled = HashSet::from([0x1010]);
        assert_eq!(function_starts(&bytes, 0x1000, false, &tabled), [0x101c]);
        // It begins one when it opens a frame: addiu $sp, $sp, -24
        let mut framed = bytes;
        framed[16..20].copy_from_slice(&0x27bd_ffe8u32.to_le_bytes());
        assert_eq!(
            function_starts(&framed, 0x1000, false, &tabled),
            [0x1010, 0x101c]
        );
        // Or when padding comes before it.
        let padded = code(&[
            0x0411_0007,
            NOP,
            RETURN,
            NOP,
            NOP,
            0x0080_1025,
            RETURN,
            NOP,
            RETURN,
            NOP,
        ]);
        let tabled = HashSet::from([0x1014]);
        assert_eq!(
            function_starts(&padded, 0x1000, false, &tabled),
            [0x1014, 0x1020]
        );
    }

    #[test]
    fn an_argument_the_callee_does_not_read_keeps_its_place() {
        // jal 0x1010; nop; jr $ra; nop; 0x1010: jr $ra; nop
        let words = [0x0c00_0404, NOP, RETURN, NOP, RETURN, NOP];
        let arguments = |floats: usize| {
            let mut program = velk_program::program::Program::new(Image::from_code(
                Isa::Mips32,
                0x1000,
                code(&words),
            ));
            program.image.functions.insert(
                0x1010,
                velk_loader::loader::Function {
                    addr: 0x1010,
                    size: None,
                    size_estimated: false,
                    name: None,
                    aliases: Vec::new(),
                    library: None,
                    sources: Vec::new(),
                },
            );
            // The callee reads a0 and a3 of its four registers.
            let blocks = crate::lift::lift_shared(&program, 0x1000, 0x10, &|_| {
                velk_loader::loader::Summary {
                    arity: Some(4),
                    floats: Some(floats),
                    inputs: Some([2u16, 5].into_iter().collect()),
                    ..Default::default()
                }
            })
            .unwrap();
            blocks
                .iter()
                .flat_map(|block| &block.stmts)
                .find_map(|stmt| match stmt {
                    Stmt::Call {
                        target: Some(0x1010),
                        args: Some(args),
                        ..
                    } => Some(args.clone()),
                    _ => None,
                })
                .unwrap()
        };
        // The two it does not read are passed as zero, in their places.
        let plain = arguments(0);
        assert_eq!(plain.len(), 4, "{plain:?}");
        assert!(matches!(plain[1], velk_ir::ir::Expr::Const(0)));
        assert!(matches!(plain[2], velk_ir::ir::Expr::Const(0)));
        // Where float arguments take the place of general registers, the
        // call passes only what is read.
        assert_eq!(
            arguments(1)
                .iter()
                .filter(|arg| matches!(arg, velk_ir::ir::Expr::Reg { index: 2..=5, .. }))
                .count(),
            2
        );
    }

    #[test]
    fn a_format_set_across_a_block_start_counts_the_arguments() {
        // beqz $a1, <add>; lui $a0, 0; nop; lui $a0, 0; add: addiu $a0, $a0, 0x1030;
        // jal 0x1040; nop; jr $ra; nop; ...; 0x1030: "none"; 0x1040: jr $ra; nop
        let mut words = [0u32; 18];
        words[0] = 0x10a0_0003;
        words[1] = 0x3c04_0000;
        words[3] = 0x3c04_0000;
        words[4] = 0x2484_1030;
        words[5] = 0x0c00_0410;
        words[7] = RETURN;
        words[12] = u32::from_le_bytes(*b"none");
        words[16] = RETURN;
        let arguments = |words: &[u32]| {
            let mut program = velk_program::program::Program::new(Image::from_code(
                Isa::Mips32,
                0x1000,
                code(words),
            ));
            program.image.functions.insert(
                0x1040,
                velk_loader::loader::Function {
                    addr: 0x1040,
                    size: None,
                    size_estimated: false,
                    name: None,
                    aliases: Vec::new(),
                    library: None,
                    sources: Vec::new(),
                },
            );
            // The callee names one argument and takes further ones.
            let blocks = crate::lift::lift_shared(&program, 0x1000, 0x24, &|_| {
                velk_loader::loader::Summary {
                    arity: Some(4),
                    further_from: 1,
                    ..Default::default()
                }
            })
            .unwrap();
            blocks
                .iter()
                .flat_map(|block| &block.stmts)
                .find_map(|stmt| match stmt {
                    Stmt::Call {
                        target: Some(0x1040),
                        args: Some(args),
                        ..
                    } => Some(args.len()),
                    _ => None,
                })
        };
        // A format without conversions: the format alone.
        assert_eq!(arguments(&words), Some(1));
        // The branch's slot leaves another address in a0: every register.
        words[1] = 0x3c04_0001;
        assert_eq!(arguments(&words), Some(4));
    }

    #[test]
    fn a_call_whose_address_is_set_across_a_block_start_names_its_callee() {
        // beqz $a0, <add>; lui $t9, 0; nop; lui $t9, 0; add: addiu $t9, $t9, 0x1028;
        // jalr $t9; nop; jr $ra; nop
        let words = [
            0x1080_0003,
            0x3c19_0000,
            NOP,
            0x3c19_0000,
            0x2739_1028,
            0x0320_f809,
            NOP,
            RETURN,
            NOP,
        ];
        let lift = |words: &[u32], noreturn: bool| {
            let bytes = code(words);
            let size = bytes.len() as u64;
            let mut program =
                velk_program::program::Program::new(Image::from_code(Isa::Mips32, 0x1000, bytes));
            program.image.functions.insert(
                0x1028,
                velk_loader::loader::Function {
                    addr: 0x1028,
                    size: None,
                    size_estimated: false,
                    name: None,
                    aliases: Vec::new(),
                    library: None,
                    sources: Vec::new(),
                },
            );
            let blocks = crate::lift::lift_shared(&program, 0x1000, size, &|_| {
                velk_loader::loader::Summary {
                    noreturn,
                    ..Default::default()
                }
            })
            .unwrap();
            blocks
                .iter()
                .flat_map(|block| block.stmts.iter().cloned())
                .collect::<Vec<Stmt>>()
        };
        let direct = |stmts: &[Stmt]| {
            stmts.iter().any(|stmt| {
                matches!(
                    stmt,
                    Stmt::Call {
                        target: Some(0x1028),
                        ..
                    }
                )
            })
        };
        let returning = lift(&words, false);
        assert!(direct(&returning), "{returning:?}");
        assert!(
            returning
                .iter()
                .any(|stmt| matches!(stmt, Stmt::Ret { .. }))
        );
        // A callee that does not return ends the code there.
        let ending = lift(&words, true);
        assert!(direct(&ending), "{ending:?}");
        assert!(matches!(ending.last(), Some(Stmt::Trap { .. })));
        // The branch's slot gives t9 another value: lui $t9, 1
        let mut other = words;
        other[1] = 0x3c19_0001;
        assert!(!direct(&lift(&other, false)));
        // Or leaves it as it was: nop
        other[1] = NOP;
        assert!(!direct(&lift(&other, false)));
    }

    #[test]
    fn a_table_address_kept_in_a_frame_slot_is_read_where_the_jump_is() {
        use velk_arch::arch::mips32::SP;
        use velk_ir::ir::{BinOp, Block, Cond, Expr};
        let mut image = Image::from_code(Isa::Mips32, 0x1000, vec![0; 0x40]);
        image.sections.push(velk_loader::loader::Section {
            name: ".rodata".to_owned(),
            vaddr: 0x2000,
            size: 0x100,
            file_offset: None,
            file_size: 0,
            executable: false,
            loaded: true,
            read_only: true,
        });
        let slot = |offset: u64| Expr::bin(BinOp::Add, Expr::reg(SP, 64), Expr::Const(offset));
        let assign = |register: u16, value: Expr| Stmt::Assign {
            dest: velk_ir::ir::RegRef {
                index: register,
                width: 64,
            },
            value,
            at: None,
        };
        let store = |offset: u64, value: Expr| Stmt::Store {
            addr: slot(offset),
            value,
            width: 4,
            at: None,
        };
        let load = |offset: u64| Expr::Load {
            addr: Box::new(slot(offset)),
            width: 4,
            signed: false,
        };
        // sp -= 0x40; v0 = table; [sp + 0x20] = v0; if (a0 == 0) goto third;
        // second: v1 = 1; third: v1 = [sp + 0x20]; jump through [v1 + a1]
        let function = |table: u64, second: Vec<Stmt>| {
            let mut blocks = vec![
                Block {
                    start: 0x1000,
                    stmts: vec![
                        assign(
                            SP,
                            Expr::bin(BinOp::Sub, Expr::reg(SP, 64), Expr::Const(0x40)),
                        ),
                        assign(0, Expr::Const(table)),
                        store(0x20, Expr::reg(0, 32)),
                        Stmt::Brif {
                            cond: Cond::Eq,
                            lhs: Expr::reg(2, 32),
                            rhs: Expr::Const(0),
                            target: 0x1020,
                            at: None,
                        },
                    ],
                },
                Block {
                    start: 0x1010,
                    stmts: second,
                },
                Block {
                    start: 0x1020,
                    stmts: vec![
                        assign(1, load(0x20)),
                        Stmt::BrIndirect {
                            target: Expr::Load {
                                addr: Box::new(Expr::bin(
                                    BinOp::Add,
                                    Expr::reg(1, 32),
                                    Expr::reg(3, 32),
                                )),
                                width: 4,
                                signed: false,
                            },
                            at: None,
                        },
                    ],
                },
            ];
            super::fold_table_slots(&image, &mut blocks, &HashSet::new(), &[]);
            blocks[2].stmts[0].clone()
        };
        let folded = |stmt: &Stmt| {
            matches!(
                stmt,
                Stmt::Assign {
                    value: Expr::Const(0x2000),
                    ..
                }
            )
        };
        assert!(folded(&function(0x2000, vec![assign(1, Expr::Const(1))])));
        // An address of code, or of data the program may write, is not a
        // table's.
        assert!(!folded(&function(0x1008, vec![assign(1, Expr::Const(1))])));
        assert!(!folded(&function(0x5000, vec![assign(1, Expr::Const(1))])));
        // Another store to the slot, whole or in part, leaves it unknown.
        assert!(!folded(&function(
            0x2000,
            vec![store(0x20, Expr::reg(4, 32))]
        )));
        assert!(!folded(&function(
            0x2000,
            vec![Stmt::Store {
                addr: slot(0x22),
                value: Expr::reg(4, 32),
                width: 1,
                at: None,
            }]
        )));
        // So does a stack pointer that moves in between, or a copy of it
        // kept as a frame pointer.
        assert!(!folded(&function(
            0x2000,
            vec![assign(
                SP,
                Expr::bin(BinOp::Sub, Expr::reg(SP, 64), Expr::Const(8))
            )]
        )));
        assert!(!folded(&function(
            0x2000,
            vec![assign(velk_arch::arch::mips32::FP, Expr::reg(SP, 64))]
        )));
    }

    #[test]
    fn a_table_address_set_across_a_block_start_is_still_one_stored() {
        use velk_arch::arch::mips32::SP;
        use velk_ir::ir::{BinOp, Block, Cond, Expr};
        let mut image = Image::from_code(Isa::Mips32, 0x1000, vec![0; 0x40]);
        image.sections.push(velk_loader::loader::Section {
            name: ".rodata".to_owned(),
            vaddr: 0x2000,
            size: 0x100,
            file_offset: None,
            file_size: 0,
            executable: false,
            loaded: true,
            read_only: true,
        });
        let slot = Expr::bin(BinOp::Add, Expr::reg(SP, 64), Expr::Const(0x20));
        let assign = |register: u16, value: Expr| Stmt::Assign {
            dest: velk_ir::ir::RegRef {
                index: register,
                width: 64,
            },
            value,
            at: None,
        };
        let read = Expr::Load {
            addr: Box::new(slot.clone()),
            width: 4,
            signed: false,
        };
        // sp -= 0x40; v0 = 0x2000; if (a0 == 0) goto third;
        // second: v0 = `other`; third: v0 += 0x10; [sp + 0x20] = v0;
        // jump through [[sp + 0x20] + a1]
        let folded = |other: u64| {
            let mut blocks = vec![
                Block {
                    start: 0x1000,
                    stmts: vec![
                        assign(
                            SP,
                            Expr::bin(BinOp::Sub, Expr::reg(SP, 64), Expr::Const(0x40)),
                        ),
                        assign(0, Expr::Const(0x2000)),
                        Stmt::Brif {
                            cond: Cond::Eq,
                            lhs: Expr::reg(2, 32),
                            rhs: Expr::Const(0),
                            target: 0x1020,
                            at: None,
                        },
                    ],
                },
                Block {
                    start: 0x1010,
                    stmts: vec![assign(0, Expr::Const(other))],
                },
                Block {
                    start: 0x1020,
                    stmts: vec![
                        assign(
                            0,
                            Expr::bin(
                                BinOp::And,
                                Expr::bin(BinOp::Add, Expr::reg(0, 32), Expr::Const(0x10)),
                                Expr::Const(0xffff_ffff),
                            ),
                        ),
                        Stmt::Store {
                            addr: slot.clone(),
                            value: Expr::reg(0, 32),
                            width: 4,
                            at: None,
                        },
                        Stmt::BrIndirect {
                            target: Expr::bin(BinOp::Add, read.clone(), Expr::reg(3, 32)),
                            at: None,
                        },
                    ],
                },
            ];
            super::fold_table_slots(&image, &mut blocks, &HashSet::new(), &[]);
            matches!(&blocks[2].stmts[2], Stmt::BrIndirect { target: Expr::Bin { lhs, .. }, .. }
                if **lhs == Expr::Const(0x2010))
        };
        // Both ways in leave the same high part.
        assert!(folded(0x2000));
        // One leaves another: the address stored is not known.
        assert!(!folded(0x2040));
    }

    #[test]
    fn another_jump_through_a_register_may_go_round_the_store() {
        use velk_arch::arch::mips32::SP;
        use velk_ir::ir::{BinOp, Block, Expr};
        let mut image = Image::from_code(Isa::Mips32, 0x1000, vec![0; 0x40]);
        image.sections.push(velk_loader::loader::Section {
            name: ".rodata".to_owned(),
            vaddr: 0x2000,
            size: 0x100,
            file_offset: None,
            file_size: 0,
            executable: false,
            loaded: true,
            read_only: true,
        });
        let slot = Expr::bin(BinOp::Add, Expr::reg(SP, 64), Expr::Const(0x20));
        let read = Expr::Load {
            addr: Box::new(slot.clone()),
            width: 4,
            signed: false,
        };
        let through = |target: Expr| Stmt::BrIndirect { target, at: None };
        // first: sp -= 0x40; jump through a1
        // stores: [sp + 0x20] = table; falls into the jump
        // jumps: jump through [[sp + 0x20] + a1]
        // loose: goto jumps, a block no path shown reaches
        let folded = |first: Stmt, tables: &[(u64, Vec<u64>)]| {
            let mut blocks = vec![
                Block {
                    start: 0x1000,
                    stmts: vec![
                        Stmt::Assign {
                            dest: velk_ir::ir::RegRef {
                                index: SP,
                                width: 64,
                            },
                            value: Expr::bin(BinOp::Sub, Expr::reg(SP, 64), Expr::Const(0x40)),
                            at: None,
                        },
                        first,
                    ],
                },
                Block {
                    start: 0x1010,
                    stmts: vec![Stmt::Store {
                        addr: slot.clone(),
                        value: Expr::Const(0x2000),
                        width: 4,
                        at: None,
                    }],
                },
                Block {
                    start: 0x1020,
                    stmts: vec![through(Expr::bin(
                        BinOp::Add,
                        read.clone(),
                        Expr::reg(3, 32),
                    ))],
                },
                Block {
                    start: 0x1030,
                    stmts: vec![Stmt::Br {
                        target: Some(0x1020),
                        at: None,
                    }],
                },
            ];
            super::fold_table_slots(&image, &mut blocks, &HashSet::new(), tables);
            !matches!(&blocks[2].stmts[0], Stmt::BrIndirect { target: Expr::Bin { lhs, .. }, .. } if **lhs == read)
        };
        // The loose block is a case of the jump that reads the slot: the
        // store comes before that jump on every way to it.
        assert!(folded(
            Stmt::Br {
                target: Some(0x1010),
                at: None,
            },
            &[]
        ));
        // With another jump through a register in the function, the loose
        // block may be a case of that one, reached without the store.
        assert!(!folded(through(Expr::reg(3, 32)), &[]));
        // Once that jump's table is read and goes to the store alone, the
        // loose block is no case of it.
        assert!(folded(through(Expr::reg(3, 32)), &[(0x1000, vec![0x1010])]));
    }

    #[test]
    fn a_frame_closed_before_a_block_that_only_returns_is_closed_there() {
        use velk_arch::arch::mips32::SP;
        use velk_ir::ir::{BinOp, Block, Expr};
        let mut image = Image::from_code(Isa::Mips32, 0x1000, vec![0; 0x40]);
        image.sections.push(velk_loader::loader::Section {
            name: ".rodata".to_owned(),
            vaddr: 0x2000,
            size: 0x100,
            file_offset: None,
            file_size: 0,
            executable: false,
            loaded: true,
            read_only: true,
        });
        let slot = Expr::bin(BinOp::Add, Expr::reg(SP, 64), Expr::Const(0x20));
        let moved = |op: BinOp| Stmt::Assign {
            dest: velk_ir::ir::RegRef {
                index: SP,
                width: 64,
            },
            value: Expr::bin(op, Expr::reg(SP, 64), Expr::Const(0x40)),
            at: None,
        };
        let read = Expr::Load {
            addr: Box::new(slot.clone()),
            width: 4,
            signed: false,
        };
        let ret = Stmt::Ret {
            value: Expr::reg(0, 32),
            at: None,
        };
        // sp -= 0x40; [sp + 0x20] = table; jump through [[sp + 0x20] + a1];
        // case: sp += 0x40; last: return
        let folded = |last: Vec<Stmt>| {
            let mut blocks = vec![
                Block {
                    start: 0x1000,
                    stmts: vec![
                        moved(BinOp::Sub),
                        Stmt::Store {
                            addr: slot.clone(),
                            value: Expr::Const(0x2000),
                            width: 4,
                            at: None,
                        },
                        Stmt::BrIndirect {
                            target: Expr::bin(BinOp::Add, read.clone(), Expr::reg(3, 32)),
                            at: None,
                        },
                    ],
                },
                Block {
                    start: 0x1010,
                    stmts: vec![moved(BinOp::Add)],
                },
                Block {
                    start: 0x1020,
                    stmts: last,
                },
            ];
            super::fold_table_slots(&image, &mut blocks, &HashSet::new(), &[]);
            !matches!(&blocks[0].stmts[2], Stmt::BrIndirect { target: Expr::Bin { lhs, .. }, .. } if **lhs == read)
        };
        assert!(folded(vec![ret.clone()]));
        // A block that does more than return may read the frame.
        assert!(!folded(vec![
            Stmt::Assign {
                dest: velk_ir::ir::RegRef {
                    index: 0,
                    width: 64
                },
                value: Expr::Const(1),
                at: None,
            },
            ret,
        ]));
    }

    #[test]
    fn a_store_on_one_path_only_does_not_give_the_slot_its_value() {
        use velk_arch::arch::mips32::SP;
        use velk_ir::ir::{BinOp, Block, Cond, Expr};
        let mut image = Image::from_code(Isa::Mips32, 0x1000, vec![0; 0x40]);
        image.sections.push(velk_loader::loader::Section {
            name: ".rodata".to_owned(),
            vaddr: 0x2000,
            size: 0x100,
            file_offset: None,
            file_size: 0,
            executable: false,
            loaded: true,
            read_only: true,
        });
        let slot = Expr::bin(BinOp::Add, Expr::reg(SP, 64), Expr::Const(0x20));
        let open = Stmt::Assign {
            dest: velk_ir::ir::RegRef {
                index: SP,
                width: 64,
            },
            value: Expr::bin(BinOp::Sub, Expr::reg(SP, 64), Expr::Const(0x40)),
            at: None,
        };
        let read = Expr::Load {
            addr: Box::new(slot.clone()),
            width: 4,
            signed: false,
        };
        // sp -= 0x40; if (a0 == 0) goto third; second: [sp + 0x20] = table;
        // third: jump through [[sp + 0x20] + a1]
        let mut blocks = vec![
            Block {
                start: 0x1000,
                stmts: vec![
                    open,
                    Stmt::Brif {
                        cond: Cond::Eq,
                        lhs: Expr::reg(2, 32),
                        rhs: Expr::Const(0),
                        target: 0x1020,
                        at: None,
                    },
                ],
            },
            Block {
                start: 0x1010,
                stmts: vec![Stmt::Store {
                    addr: slot,
                    value: Expr::Const(0x2000),
                    width: 4,
                    at: None,
                }],
            },
            Block {
                start: 0x1020,
                stmts: vec![Stmt::BrIndirect {
                    target: Expr::bin(BinOp::Add, read.clone(), Expr::reg(3, 32)),
                    at: None,
                }],
            },
        ];
        super::fold_table_slots(&image, &mut blocks, &HashSet::new(), &[]);
        assert!(
            matches!(&blocks[2].stmts[0], Stmt::BrIndirect { target: Expr::Bin { lhs, .. }, .. } if **lhs == read)
        );
    }

    #[test]
    fn code_that_sets_gp_after_a_call_or_a_jump_to_it_begins_a_function() {
        let none = HashSet::new();
        // jal h; nop; g: lui $gp, 0x5a; addiu $gp, $gp, 0x4c90; jr $ra; nop;
        // nop; nop; h: jr $ra; nop
        let after_call = code(&[
            0x0c00_0408,
            NOP,
            0x3c1c_005a,
            0x279c_4c90,
            RETURN,
            NOP,
            NOP,
            NOP,
            RETURN,
            NOP,
        ]);
        assert_eq!(
            function_starts(&after_call, 0x1000, false, &none),
            [0x1008, 0x1020]
        );
        // A call to the instruction past its slot reads where the code
        // runs, and the code goes on: bal <next>
        let reads_address = code(&[0x0411_0001, NOP, 0x3c1c_005a, 0x279c_4c90, RETURN, NOP]);
        assert_eq!(
            function_starts(&reads_address, 0x1000, false, &none),
            [0u64; 0]
        );
        // A function that ends by going on to the next: b <next>
        let mut goes_on = reads_address;
        goes_on[0..4].copy_from_slice(&0x1000_0001u32.to_le_bytes());
        assert_eq!(function_starts(&goes_on, 0x1000, false, &none), [0x1008]);
        // Code that does not set gp there is a part of the same function:
        // move $v0, $a0; nop
        goes_on[8..12].copy_from_slice(&0x0080_1025u32.to_le_bytes());
        goes_on[12..16].copy_from_slice(&NOP.to_le_bytes());
        assert_eq!(function_starts(&goes_on, 0x1000, false, &none), [0u64; 0]);
        // gp may be set second, after the frame is opened:
        // b <next>; nop; addiu $sp, $sp, -56; lui $gp, 0x5a; addiu $gp, $gp, 0x4c90
        let framed = code(&[
            0x1000_0001,
            NOP,
            0x27bd_ffc8,
            0x3c1c_005a,
            0x279c_4c90,
            RETURN,
            NOP,
        ]);
        assert_eq!(function_starts(&framed, 0x1000, false, &none), [0x1008]);
    }

    #[test]
    fn a_jump_back_to_the_code_past_a_return_is_that_code_s_own() {
        // jr $ra; nop; g: move $v0, $a0; b g; nop
        let bytes = code(&[RETURN, NOP, 0x0080_1025, 0x1000_fffe, NOP]);
        assert_eq!(
            function_starts(&bytes, 0x1000, false, &HashSet::new()),
            [0x1008]
        );
    }

    #[test]
    fn code_the_function_before_it_jumps_into_is_a_part_of_that_function() {
        // b <test>; nop; body: lbu $v1, 0($v0); nop; test: bne $a2, $a0, <body>;
        // nop; jr $ra; nop
        let bytes = code(&[
            0x1000_0003,
            NOP,
            0x9043_0000,
            NOP,
            0x14c4_fffd,
            NOP,
            RETURN,
            NOP,
        ]);
        assert_eq!(
            function_starts(&bytes, 0x1000, false, &HashSet::new()),
            [0u64; 0]
        );
        // Without the jump into it, the code past the return is a function:
        // jr $ra; nop; ...
        let mut apart = bytes;
        apart[0..4].copy_from_slice(&RETURN.to_le_bytes());
        assert_eq!(
            function_starts(&apart, 0x1000, false, &HashSet::new()),
            [0x1008]
        );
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
    fn float_instructions_decode_to_their_usual_text() {
        for (word, expected) in [
            (0x4602_0100u32, "add.s $f4, $f0, $f2"),
            (0x4622_0103, "div.d $f4, $f0, $f2"),
            (0x4620_0104, "sqrt.d $f4, $f0"),
            (0x4600_0106, "mov.s $f4, $f0"),
            (0x4600_0121, "cvt.d.s $f4, $f0"),
            (0x4620_0120, "cvt.s.d $f4, $f0"),
            (0x4620_010d, "trunc.w.d $f4, $f0"),
            (0x4600_0124, "cvt.w.s $f4, $f0"),
            (0x4622_0036, "c.ole.d $f0, $f2"),
            (0x4602_0035, "c.ult.s $f0, $f2"),
            (0x4500_0002, "bc1f 0x100c"),
            (0x0081_1001, "movt $v0, $a0, $fcc0"),
            (0x00a0_1001, "movf $v0, $a1, $fcc0"),
            (0x4484_0000, "mtc1 $a0, $f0"),
            (0x4402_2000, "mfc1 $v0, $f4"),
            (0x4c42_0121, "madd.d $f4, $f2, $f0, $f2"),
            (0x4c00_1138, "nmsub.s $f4, $f0, $f2, $f0"),
        ] {
            let instruction = decode::decode_word(word).unwrap();
            assert_eq!(text::text(&instruction, 0x1000), expected, "{word:#x}");
        }
        // A conversion to the format the value already has is not defined.
        assert_eq!(decode::decode_word(0x4600_0120), None);
        // Another coprocessor's instruction decodes as one not modelled.
        assert_eq!(
            decode::decode_word(0x4080_6000).unwrap().op,
            decode::Op::Other
        );
    }

    #[test]
    fn a_conversion_rounds_as_the_control_register_was_just_told_to() {
        // cfc1 $v0, $31; ori $at, $v0, 3; xori $at, $at, 2; ctc1 $at, $31;
        // cvt.w.d $f0, $f0; ctc1 $v0, $31; mfc1 $v0, $f0; jr $ra; nop
        let mut words = [
            0x4442_f800,
            0x3441_0003,
            0x3821_0002,
            0x44c1_f800,
            0x4620_0024,
            0x44c2_f800,
            0x4402_0000,
            RETURN,
            NOP,
        ];
        let shown = |words: &[u32]| format!("{:?}", lifted(code(words)).blocks);
        // The low two bits written are 01: toward zero. The reads and the
        // writes of the register stay as they are.
        let text = shown(&words);
        assert!(text.contains("TowardZero"), "{text}");
        assert!(!text.contains("Unsupported"), "{text}");
        assert_eq!(text.matches("MipsFloatControl").count(), 3, "{text}");
        // xori $at, $at, 1 leaves 10: up.
        words[2] = 0x3821_0001;
        let text = shown(&words);
        assert!(text.contains("rounding: Up"), "{text}");
        // A value whose low bits are not known: the rounding is not either.
        words[3] = 0x44c4_f800;
        let text = shown(&words);
        assert!(text.contains("Unsupported"), "{text}");
        // Another control register does not say how to round.
        words[3] = 0x44c1_e000;
        let text = shown(&words);
        assert!(text.contains("Unsupported"), "{text}");
        // Without a write the register is taken to hold its default.
        words[3] = NOP;
        words[5] = NOP;
        let text = shown(&words);
        assert!(text.contains("NearestEven"), "{text}");
        assert!(!text.contains("Unsupported"), "{text}");
    }

    #[test]
    fn a_jump_to_a_function_that_takes_a_format_counts_its_arguments() {
        // lui $a0, 0; addiu $a0, $a0, 0x1030; j 0x1040; nop; ...;
        // 0x1030: "none"; 0x1040: jr $ra; nop
        let mut words = [0u32; 18];
        words[0] = 0x3c04_0000;
        words[1] = 0x2484_1030;
        words[2] = 0x0800_0410;
        words[12] = u32::from_le_bytes(*b"none");
        words[16] = RETURN;
        let arguments = |words: &[u32]| {
            let mut program = velk_program::program::Program::new(Image::from_code(
                Isa::Mips32,
                0x1000,
                code(words),
            ));
            program.image.functions.insert(
                0x1040,
                velk_loader::loader::Function {
                    addr: 0x1040,
                    size: None,
                    size_estimated: false,
                    name: None,
                    aliases: Vec::new(),
                    library: None,
                    sources: Vec::new(),
                },
            );
            let blocks = crate::lift::lift_shared(&program, 0x1000, 0x10, &|_| {
                velk_loader::loader::Summary {
                    arity: Some(4),
                    further_from: 1,
                    ..Default::default()
                }
            })
            .unwrap();
            blocks
                .iter()
                .flat_map(|block| &block.stmts)
                .find_map(|stmt| match stmt {
                    Stmt::Call {
                        kind: velk_types::types::CallKind::Tail,
                        target: Some(0x1040),
                        args: Some(args),
                        ..
                    } => Some(args.len()),
                    _ => None,
                })
        };
        // A format without conversions: the format alone.
        assert_eq!(arguments(&words), Some(1));
        // "%d%s": two more.
        words[12] = u32::from_le_bytes(*b"%d%s");
        assert_eq!(arguments(&words), Some(3));
        // An address that is not a string: every register.
        words[1] = 0x2484_2000;
        assert_eq!(arguments(&words), Some(4));
    }

    #[test]
    fn a_single_fills_its_pair_unless_the_code_uses_the_other_half() {
        // mtc1 $a0, $f0; mfc1 $v0, $f0; jr $ra; nop
        let ir = lifted(code(&[0x4484_0000, 0x4402_0000, RETURN, NOP]));
        assert!(ir.render().contains("f0 = a0"), "{}", ir.render());
        // With mtc1 $a1, $f1 the pair holds two singles, and a write of one
        // keeps the other.
        let ir = lifted(code(&[0x4484_0000, 0x4485_0800, 0x4402_0000, RETURN, NOP]));
        assert!(
            ir.render()
                .contains("f0 = ((f0 & #0xffffffff00000000) | a0)"),
            "{}",
            ir.render()
        );
        assert!(
            ir.render()
                .contains("f0 = ((f0 & #0xffffffff) | (a1 << #0x20))"),
            "{}",
            ir.render()
        );
    }

    #[test]
    fn a_float_branch_reads_its_flag_before_a_comparison_in_its_slot() {
        // c.olt.s $f0, $f2; bc1f +8; c.olt.s $f2, $f0; jr $ra; nop; jr $ra; nop
        let ir = lifted(code(&[
            0x4602_0034,
            0x4500_0002,
            0x4600_1034,
            RETURN,
            NOP,
            RETURN,
            NOP,
        ]));
        let first = &ir.blocks[0].stmts;
        assert!(
            matches!(&first[1], Stmt::Assign { dest, .. } if dest.index == HELD[0]),
            "{}",
            ir.render()
        );
        assert!(matches!(
            first.last(),
            Some(Stmt::Brif {
                lhs: velk_ir::ir::Expr::Reg { index, .. },
                target: 0x1010,
                ..
            }) if *index == HELD[0]
        ));
    }

    #[test]
    fn a_branch_on_the_outcome_of_a_comparison_tests_it() {
        // slt $v0, $a0, $a1; bgtz $v0, +8; nop; jr $ra; nop; jr $ra; nop
        let ir = lifted(code(&[
            0x0085_102a,
            0x1c40_0002,
            NOP,
            RETURN,
            NOP,
            RETURN,
            NOP,
        ]));
        assert!(matches!(
            ir.blocks[0].stmts.last(),
            Some(Stmt::Brif {
                cond: velk_ir::ir::Cond::Ne,
                ..
            })
        ));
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
        assert_eq!(
            function_starts(&bytes, 0x1000, false, &HashSet::new()),
            [0x1010, 0x101c]
        );
        // A block a branch of the same function goes to is not a start:
        // beqz $a0, +12; nop; jr $ra; nop; addiu; jr $ra; nop
        let bytes = code(&[0x1080_0003, NOP, RETURN, NOP, 0x2484_0001, RETURN, NOP]);
        assert_eq!(
            function_starts(&bytes, 0x1000, false, &HashSet::new()),
            [0u64; 0]
        );
        // The break a division guards itself with ends no function, and
        // what follows it is no delay slot:
        // bnez $a1, +8; divu $zero, $a0, $a1; break 7; mflo $v0; jr $ra; nop
        let bytes = code(&[
            0x14a0_0002,
            0x0085_001b,
            0x0007_000d,
            0x0000_1012,
            RETURN,
            NOP,
        ]);
        assert_eq!(
            function_starts(&bytes, 0x1000, false, &HashSet::new()),
            [0u64; 0]
        );
        // Code past a return that jumps back into the function is its:
        // f: bal h; nop; move $v0, $a0; jr $ra; nop; b to the move; nop;
        // h: jr $ra; nop
        let bytes = code(&[
            0x0411_0006,
            NOP,
            0x0080_1025,
            RETURN,
            NOP,
            0x1000_fffc,
            NOP,
            RETURN,
            NOP,
        ]);
        assert_eq!(
            function_starts(&bytes, 0x1000, false, &HashSet::new()),
            [0x101c]
        );
    }
}
