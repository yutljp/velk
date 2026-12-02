//! Lifting of 64-bit RISC-V (RV64GC). The integer registers have no
//! flags; a 32-bit result is kept sign-extended in its register, and a
//! single-precision float is kept in the low half of its register with
//! the high half set.

pub mod decode;
pub mod text;

use decode::{Alu, Atomic, Branch, FloatBinary, FloatCompare, Fused, Instruction, Op, Width};

use super::flags::Flags;
use super::{Decoded, Machine, call, tail_call};
use velk_arch::arch::riscv64::{F0, GP, RA, slot};
use velk_ir::ir::{
    AtomicOp, BinOp, Cond, Expr, MachineInstruction, Operation, Ordering, RegRef, Rounding, Stmt,
};
use velk_types::types::{CallKind, Convention, Precision};

const WORD: u64 = 0xffff_ffff;
/// The high half of a float register that holds a single.
const BOXED: u64 = 0xffff_ffff_0000_0000;

/// An instruction, and for a `jalr` right after the `auipc` or `lui` that
/// sets its register, the address the two go to.
pub(super) struct Step {
    instruction: Instruction,
    far: Option<u64>,
}

pub(super) struct Lifter<'a> {
    stmts: Vec<Stmt>,
    image: &'a velk_loader::loader::Image,
    summaries: super::Summaries<'a>,
    /// The address each integer register holds, where the block so far
    /// computed one: a call or jump through it goes to a known place.
    known: [Option<u64>; 32],
}

fn sign_extend_word(value: Expr) -> Expr {
    if let Expr::Const(value) = value {
        return Expr::constant(value as u32 as i32 as i64 as u64);
    }
    Expr::SignExtend {
        value: Box::new(value),
        width: 4,
    }
}

fn low_word(value: Expr) -> Expr {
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

/// `then` where the truth value `test` is one, else `els`.
fn choose(test: Expr, then: Expr, els: Expr) -> Expr {
    Expr::Select {
        cond: Cond::Ne,
        lhs: Box::new(test),
        rhs: Box::new(Expr::constant(0)),
        then: Box::new(then),
        els: Box::new(els),
    }
}

/// The smaller or the larger of two floats as the processor picks it: a
/// NaN loses to a number, two NaNs give the canonical one, and of the two
/// zeros the negative one is the smaller.
fn float_extreme(p: Precision, larger: bool, a: Expr, b: Expr) -> Expr {
    let nan = |value: &Expr| {
        Expr::apply(
            Operation::FloatUnordered(p),
            vec![value.clone(), value.clone()],
        )
    };
    let less =
        |x: &Expr, y: &Expr| Expr::apply(Operation::FloatLess(p), vec![x.clone(), y.clone()]);
    let canonical = Expr::constant(match p {
        Precision::Single => 0x7fc0_0000,
        Precision::Double => 0x7ff8_0000_0000_0000,
    });
    // Equal operands differ at most in the sign of a zero.
    let equal = Expr::bin(
        if larger { BinOp::And } else { BinOp::Or },
        a.clone(),
        b.clone(),
    );
    let (first, second) = if larger { (&b, &a) } else { (&a, &b) };
    let ordered = choose(
        less(&a, &b),
        first.clone(),
        choose(less(&b, &a), second.clone(), equal),
    );
    choose(
        nan(&a),
        choose(nan(&b), canonical, b.clone()),
        choose(nan(&b), a.clone(), ordered),
    )
}

/// The class of a float as `fclass` reports it: one bit of ten, from
/// negative infinity up to positive infinity, then the two kinds of NaN.
fn float_class(p: Precision, value: Expr) -> Expr {
    let (fraction_bits, exponent_ones) = match p {
        Precision::Single => (23, 0xff),
        Precision::Double => (52, 0x7ff),
    };
    let field = |shift: u64, mask: u64| {
        Expr::bin(
            BinOp::And,
            Expr::bin(BinOp::Shr, value.clone(), Expr::constant(shift)),
            Expr::constant(mask),
        )
    };
    let sign = field(
        fraction_bits + if p == Precision::Single { 8 } else { 11 },
        1,
    );
    let exponent = field(fraction_bits, exponent_ones);
    let fraction = field(0, (1 << fraction_bits) - 1);
    let quiet = field(fraction_bits - 1, 1);
    let is = |field: &Expr, constant: u64| truth(Cond::Eq, field.clone(), Expr::constant(constant));
    let signed = |negative: u64, positive: u64| {
        choose(
            sign.clone(),
            Expr::constant(1 << negative),
            Expr::constant(1 << positive),
        )
    };
    choose(
        is(&exponent, exponent_ones),
        choose(
            is(&fraction, 0),
            signed(0, 7),
            choose(quiet, Expr::constant(1 << 9), Expr::constant(1 << 8)),
        ),
        choose(
            is(&exponent, 0),
            choose(is(&fraction, 0), signed(3, 4), signed(2, 5)),
            signed(1, 6),
        ),
    )
}

fn precision(precision: decode::Precision) -> Precision {
    match precision {
        decode::Precision::Single => Precision::Single,
        decode::Precision::Double => Precision::Double,
    }
}

/// The rounding a mode field asks for; the dynamic mode is taken to be the
/// default, to the nearest.
fn rounding(mode: u8) -> Rounding {
    match mode {
        1 => Rounding::TowardZero,
        2 => Rounding::Down,
        3 => Rounding::Up,
        4 => Rounding::NearestAway,
        _ => Rounding::NearestEven,
    }
}

/// Whether arithmetic with this mode field rounds to the nearest, as the
/// float operations of the IR do: the mode itself, or the dynamic one,
/// taken to be the default.
fn rounds_to_nearest(mode: u8) -> bool {
    matches!(mode, 0 | 7)
}

impl<'a> Lifter<'a> {
    pub(super) fn new(
        image: &'a velk_loader::loader::Image,
        summaries: super::Summaries<'a>,
    ) -> Self {
        Self {
            stmts: Vec::new(),
            image,
            summaries,
            known: [None; 32],
        }
    }

    fn read(&self, register: u8) -> Expr {
        match slot(register) {
            None => Expr::constant(0),
            Some(GP) if let Some(address) = self.image.global_pointer => Expr::constant(address),
            Some(index) => Expr::reg(index, 64),
        }
    }

    fn write(&mut self, register: u8, value: Expr) {
        self.known[usize::from(register & 31)] = None;
        let Some(index) = slot(register) else {
            return;
        };
        self.stmts.push(Stmt::Assign {
            dest: RegRef { index, width: 64 },
            value,
            at: None,
        });
    }

    fn address(&self, base: u8, offset: i64) -> Expr {
        Expr::bin(BinOp::Add, self.read(base), Expr::constant(offset as u64))
    }

    fn read_float(register: u8, precision: Precision) -> Expr {
        let whole = Expr::reg(F0 + u16::from(register & 31), 64);
        match precision {
            Precision::Double => whole,
            Precision::Single => low_word(whole),
        }
    }

    fn write_float(&mut self, register: u8, precision: Precision, value: Expr) {
        let value = match precision {
            Precision::Double => value,
            Precision::Single => Expr::bin(BinOp::Or, value, Expr::constant(BOXED)),
        };
        self.stmts.push(Stmt::Assign {
            dest: RegRef {
                index: F0 + u16::from(register & 31),
                width: 64,
            },
            value,
            at: None,
        });
    }

    fn unsupported(&mut self, instruction: &Instruction, pc: u64, writes: Vec<u16>) {
        self.stmts.push(Stmt::Unsupported {
            at: None,
            text: format!("{} at 0x{pc:x}", text::text(instruction, pc)),
            writes: Some(writes),
        });
    }

    /// Copies `value` into a register of its own and reads it from there.
    fn hold(&mut self, value: Expr) -> Expr {
        self.stmts.push(Stmt::Assign {
            dest: RegRef {
                index: velk_ir::ir::EXCHANGE,
                width: 64,
            },
            value,
            at: None,
        });
        Expr::reg(velk_ir::ir::EXCHANGE, 64)
    }

    fn forget(&mut self) {
        self.known = [None; 32];
    }

    fn alu(&self, op: Alu, word: bool, a: Expr, b: Expr) -> Expr {
        if word {
            let count = || Expr::bin(BinOp::And, b.clone(), Expr::constant(31));
            let narrow = |op, a: Expr, b: Expr| sign_extend_word(Expr::bin(op, a, b));
            return match op {
                Alu::Add => narrow(BinOp::Add, a, b),
                Alu::Sub => narrow(BinOp::Sub, a, b),
                Alu::Multiply => narrow(BinOp::Mul, a, b),
                Alu::ShiftLeft => narrow(BinOp::Shl, a, count()),
                Alu::ShiftRight => narrow(BinOp::Shr, low_word(a), count()),
                // Shifting the sign-extended word keeps the shift from
                // depending on the width of the count.
                Alu::ShiftRightArithmetic => narrow(BinOp::Sar, sign_extend_word(a), count()),
                Alu::Divide => narrow(BinOp::DivS, low_word(a), low_word(b)),
                Alu::DivideUnsigned => narrow(BinOp::DivU, low_word(a), low_word(b)),
                Alu::Remainder => narrow(BinOp::ModS, low_word(a), low_word(b)),
                Alu::RemainderUnsigned => narrow(BinOp::ModU, low_word(a), low_word(b)),
                // The decoder gives no word form of the rest.
                _ => Expr::constant(0),
            };
        }
        match op {
            Alu::Add => Expr::bin(BinOp::Add, a, b),
            Alu::Sub => Expr::bin(BinOp::Sub, a, b),
            Alu::ShiftLeft => Expr::bin(BinOp::Shl, a, b),
            Alu::Less => truth(Cond::Lt, a, b),
            Alu::LessUnsigned => truth(Cond::Cc, a, b),
            Alu::Xor => Expr::bin(BinOp::Xor, a, b),
            Alu::ShiftRight => Expr::bin(BinOp::Shr, a, b),
            Alu::ShiftRightArithmetic => Expr::bin(BinOp::Sar, a, b),
            Alu::Or => Expr::bin(BinOp::Or, a, b),
            Alu::And => Expr::bin(BinOp::And, a, b),
            Alu::Multiply => Expr::bin(BinOp::Mul, a, b),
            Alu::MultiplyHigh => Expr::bin(BinOp::MulHighS, a, b),
            Alu::MultiplyHighUnsigned => Expr::bin(BinOp::MulHigh, a, b),
            // The unsigned high product, less the second operand where the
            // first is negative.
            Alu::MultiplyHighSignedUnsigned => Expr::bin(
                BinOp::Sub,
                Expr::bin(BinOp::MulHigh, a.clone(), b.clone()),
                Expr::bin(BinOp::And, Expr::bin(BinOp::Sar, a, Expr::constant(63)), b),
            ),
            Alu::Divide => Expr::bin(BinOp::DivS, a, b),
            Alu::DivideUnsigned => Expr::bin(BinOp::DivU, a, b),
            Alu::Remainder => Expr::bin(BinOp::ModS, a, b),
            Alu::RemainderUnsigned => Expr::bin(BinOp::ModU, a, b),
        }
    }

    fn link(&mut self, register: u8, next: u64) {
        self.write(register, Expr::constant(next));
    }

    /// A call that returns to `next`, to `target` or through `through`.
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
                self.stmts
                    .extend(super::stack_results(self.image, self.summaries, target));
            }
            (None, Some(through)) => {
                self.stmts.push(super::call_through_as(
                    CallKind::Invoke,
                    self.image,
                    through,
                    Convention::of(self.image.isa, self.image.format, self.image.go),
                ));
            }
            (None, None) => {}
        }
        false
    }

    fn float(&mut self, instruction: &Instruction, pc: u64) {
        let Instruction {
            op,
            rd,
            rs1,
            rs2,
            rs3,
            imm,
            rounding: mode,
            ..
        } = *instruction;
        let apply = Expr::apply;
        match op {
            Op::FloatLoad(p) => {
                let p = precision(p);
                let value = Expr::Load {
                    addr: Box::new(self.address(rs1, imm)),
                    width: p.bits() / 8,
                    signed: false,
                };
                self.write_float(rd, p, value);
            }
            Op::FloatStore(p) => {
                let p = precision(p);
                self.stmts.push(Stmt::Store {
                    addr: self.address(rs1, imm),
                    value: Self::read_float(rs2, p),
                    width: p.bits() / 8,
                    at: None,
                });
            }
            Op::Fused { op, precision: p } if rounds_to_nearest(mode) => {
                let p = precision(p);
                let negate = |value: Expr| apply(Operation::FloatNegate(p), vec![value]);
                let (a, b, c) = (
                    Self::read_float(rs1, p),
                    Self::read_float(rs2, p),
                    Self::read_float(rs3, p),
                );
                let (a, c) = match op {
                    Fused::MultiplyAdd => (a, c),
                    Fused::MultiplySub => (a, negate(c)),
                    Fused::NegatedMultiplySub => (negate(a), c),
                    Fused::NegatedMultiplyAdd => (negate(a), negate(c)),
                };
                self.write_float(rd, p, apply(Operation::FloatMulAdd(p), vec![a, b, c]));
            }
            Op::FloatBinary { op, precision: p } => {
                let p = precision(p);
                let (a, b) = (Self::read_float(rs1, p), Self::read_float(rs2, p));
                let sign = Expr::constant(match p {
                    Precision::Single => 0x8000_0000,
                    Precision::Double => 0x8000_0000_0000_0000,
                });
                let magnitude = Expr::constant(match p {
                    Precision::Single => 0x7fff_ffff,
                    Precision::Double => 0x7fff_ffff_ffff_ffff,
                });
                let arithmetic = |operation| apply(operation, vec![a.clone(), b.clone()]);
                let value = match op {
                    FloatBinary::Add if rounds_to_nearest(mode) => {
                        arithmetic(Operation::FloatAdd(p))
                    }
                    FloatBinary::Sub if rounds_to_nearest(mode) => {
                        arithmetic(Operation::FloatSub(p))
                    }
                    FloatBinary::Multiply if rounds_to_nearest(mode) => {
                        arithmetic(Operation::FloatMul(p))
                    }
                    FloatBinary::Divide if rounds_to_nearest(mode) => {
                        arithmetic(Operation::FloatDiv(p))
                    }
                    FloatBinary::Min => float_extreme(p, false, a, b),
                    FloatBinary::Max => float_extreme(p, true, a, b),
                    FloatBinary::Sign if rs1 == rs2 => a,
                    FloatBinary::SignNegated if rs1 == rs2 => {
                        apply(Operation::FloatNegate(p), vec![a])
                    }
                    FloatBinary::SignXor if rs1 == rs2 => apply(Operation::FloatAbs(p), vec![a]),
                    FloatBinary::Sign => Expr::bin(
                        BinOp::Or,
                        Expr::bin(BinOp::And, a, magnitude),
                        Expr::bin(BinOp::And, b, sign),
                    ),
                    FloatBinary::SignNegated => Expr::bin(
                        BinOp::Or,
                        Expr::bin(BinOp::And, a, magnitude),
                        Expr::bin(BinOp::Xor, Expr::bin(BinOp::And, b, sign.clone()), sign),
                    ),
                    FloatBinary::SignXor => {
                        Expr::bin(BinOp::Xor, a, Expr::bin(BinOp::And, b, sign))
                    }
                    _ => {
                        self.rounded(instruction, pc);
                        return;
                    }
                };
                self.write_float(rd, p, value);
            }
            Op::FloatSqrt(p) if rounds_to_nearest(mode) => {
                let p = precision(p);
                let value = apply(Operation::FloatSqrt(p), vec![Self::read_float(rs1, p)]);
                self.write_float(rd, p, value);
            }
            Op::FloatCompare { op, precision: p } => {
                let p = precision(p);
                let operation = match op {
                    FloatCompare::Equal => Operation::FloatEqual(p),
                    FloatCompare::Less => Operation::FloatLess(p),
                    FloatCompare::LessEqual => Operation::FloatLessEqual(p),
                };
                let value = apply(
                    operation,
                    vec![Self::read_float(rs1, p), Self::read_float(rs2, p)],
                );
                self.write(rd, value);
            }
            Op::FloatConvert { to }
                if to == decode::Precision::Double || rounds_to_nearest(mode) =>
            {
                let to = precision(to);
                let from = match to {
                    Precision::Single => Precision::Double,
                    Precision::Double => Precision::Single,
                };
                let value = apply(
                    Operation::FloatConvert { from, to },
                    vec![Self::read_float(rs1, from)],
                );
                self.write_float(rd, to, value);
            }
            Op::FloatToInt { from, word, signed } => {
                let from = precision(from);
                let source = Self::read_float(rs1, from);
                let bits = if word { 32 } else { 64 };
                let converted = apply(
                    Operation::FloatToInt {
                        signed,
                        bits,
                        from,
                        saturating: true,
                        rounding: rounding(mode),
                    },
                    vec![source.clone()],
                );
                // A NaN converts to the highest value, not to zero.
                let highest = match (word, signed) {
                    (true, true) => 0x7fff_ffff,
                    (true, false) => WORD,
                    (false, true) => i64::MAX as u64,
                    (false, false) => u64::MAX,
                };
                let value = Expr::Select {
                    cond: Cond::Ne,
                    lhs: Box::new(apply(
                        Operation::FloatUnordered(from),
                        vec![source.clone(), source],
                    )),
                    rhs: Box::new(Expr::constant(0)),
                    then: Box::new(Expr::constant(highest)),
                    els: Box::new(converted),
                };
                let value = if word { sign_extend_word(value) } else { value };
                self.write(rd, value);
            }
            Op::IntToFloat { to, word, signed }
                if rounds_to_nearest(mode) || (word && to == decode::Precision::Double) =>
            {
                let to = precision(to);
                let source = if word {
                    low_word(self.read(rs1))
                } else {
                    self.read(rs1)
                };
                let value = apply(
                    Operation::IntToFloat {
                        signed,
                        bits: if word { 32 } else { 64 },
                        to,
                    },
                    vec![source],
                );
                self.write_float(rd, to, value);
            }
            Op::FloatBits(p) => {
                let p = precision(p);
                let value = match p {
                    Precision::Double => Self::read_float(rs1, p),
                    Precision::Single => sign_extend_word(Self::read_float(rs1, p)),
                };
                self.write(rd, value);
            }
            Op::BitsToFloat(p) => {
                let p = precision(p);
                let value = match p {
                    Precision::Double => self.read(rs1),
                    Precision::Single => low_word(self.read(rs1)),
                };
                self.write_float(rd, p, value);
            }
            Op::FloatClass(p) => {
                let p = precision(p);
                let value = float_class(p, Self::read_float(rs1, p));
                self.write(rd, value);
            }
            _ => self.rounded(instruction, pc),
        }
    }

    /// A float instruction whose mode field asks for a rounding the IR's
    /// arithmetic does not do: a machine statement on the operands' bits.
    fn rounded(&mut self, instruction: &Instruction, pc: u64) {
        let Instruction {
            op,
            rd,
            rs1,
            rs2,
            rs3,
            rounding: mode,
            ..
        } = *instruction;
        let suffixed = |single: &'static str, double: &'static str, p: decode::Precision| match p {
            decode::Precision::Single => single,
            decode::Precision::Double => double,
        };
        let float = |register: u8, p: decode::Precision| Self::read_float(register, precision(p));
        let (mnemonic, inputs, result) = match op {
            Op::FloatBinary { op, precision: p } => {
                let mnemonic = match op {
                    FloatBinary::Add => suffixed("fadd.s", "fadd.d", p),
                    FloatBinary::Sub => suffixed("fsub.s", "fsub.d", p),
                    FloatBinary::Multiply => suffixed("fmul.s", "fmul.d", p),
                    FloatBinary::Divide => suffixed("fdiv.s", "fdiv.d", p),
                    _ => {
                        self.unsupported(instruction, pc, vec![F0 + u16::from(rd)]);
                        return;
                    }
                };
                (mnemonic, vec![float(rs1, p), float(rs2, p)], p)
            }
            Op::FloatSqrt(p) => (suffixed("fsqrt.s", "fsqrt.d", p), vec![float(rs1, p)], p),
            Op::Fused { op, precision: p } => {
                let mnemonic = match op {
                    Fused::MultiplyAdd => suffixed("fmadd.s", "fmadd.d", p),
                    Fused::MultiplySub => suffixed("fmsub.s", "fmsub.d", p),
                    Fused::NegatedMultiplySub => suffixed("fnmsub.s", "fnmsub.d", p),
                    Fused::NegatedMultiplyAdd => suffixed("fnmadd.s", "fnmadd.d", p),
                };
                (
                    mnemonic,
                    vec![float(rs1, p), float(rs2, p), float(rs3, p)],
                    p,
                )
            }
            Op::FloatConvert {
                to: decode::Precision::Single,
            } => (
                "fcvt.s.d",
                vec![float(rs1, decode::Precision::Double)],
                decode::Precision::Single,
            ),
            Op::IntToFloat { to, word, signed } => {
                let mnemonic = match (to, word, signed) {
                    (decode::Precision::Single, true, true) => "fcvt.s.w",
                    (decode::Precision::Single, true, false) => "fcvt.s.wu",
                    (decode::Precision::Single, false, true) => "fcvt.s.l",
                    (decode::Precision::Single, false, false) => "fcvt.s.lu",
                    (decode::Precision::Double, true, true) => "fcvt.d.w",
                    (decode::Precision::Double, true, false) => "fcvt.d.wu",
                    (decode::Precision::Double, false, true) => "fcvt.d.l",
                    (decode::Precision::Double, false, false) => "fcvt.d.lu",
                };
                (mnemonic, vec![self.read(rs1)], to)
            }
            _ => {
                self.unsupported(instruction, pc, vec![F0 + u16::from(rd)]);
                return;
            }
        };
        let output = RegRef {
            index: velk_ir::ir::TEMP_BASE + 0x60,
            width: 64,
        };
        self.stmts.push(Stmt::Machine {
            at: None,
            instruction: MachineInstruction::RiscvRounded { mnemonic, mode },
            inputs,
            outputs: vec![output],
        });
        let result = precision(result);
        let bits = match result {
            Precision::Double => Expr::reg(output.index, 64),
            Precision::Single => low_word(Expr::reg(output.index, 64)),
        };
        self.write_float(rd, result, bits);
    }

    fn atomic(&mut self, instruction: &Instruction) {
        let Instruction {
            op,
            rd,
            rs1,
            rs2,
            rounding: order,
            ..
        } = *instruction;
        let output = RegRef {
            index: velk_ir::ir::TEMP_BASE + 0x60,
            width: 64,
        };
        let address = self.read(rs1);
        let extend = |width: Width, value: Expr| match width {
            Width::Word => sign_extend_word(value),
            _ => value,
        };
        let operand = |width: Width, value: Expr| match width {
            Width::Word => low_word(value),
            _ => value,
        };
        match op {
            Op::LoadReserved(width) => {
                self.stmts.push(Stmt::Machine {
                    at: None,
                    instruction: MachineInstruction::ArmExclusive {
                        load: true,
                        width: width.bytes(),
                        pair: false,
                        ordered: order != 0,
                    },
                    inputs: vec![address],
                    outputs: vec![output],
                });
                self.write(rd, extend(width, Expr::reg(output.index, 64)));
            }
            Op::StoreConditional(width) => {
                let value = operand(width, self.read(rs2));
                self.stmts.push(Stmt::Machine {
                    at: None,
                    instruction: MachineInstruction::ArmExclusive {
                        load: false,
                        width: width.bytes(),
                        pair: false,
                        ordered: order != 0,
                    },
                    inputs: vec![address, value],
                    outputs: vec![output],
                });
                self.write(rd, Expr::reg(output.index, 64));
            }
            Op::Atomic { op, width } => {
                let op = match op {
                    Atomic::Swap => AtomicOp::Exchange,
                    Atomic::Add => AtomicOp::Add,
                    Atomic::Xor => AtomicOp::Xor,
                    Atomic::And => AtomicOp::And,
                    Atomic::Or => AtomicOp::Or,
                    Atomic::Min => AtomicOp::Min,
                    Atomic::Max => AtomicOp::Max,
                    Atomic::MinUnsigned => AtomicOp::MinUnsigned,
                    Atomic::MaxUnsigned => AtomicOp::MaxUnsigned,
                };
                let ordering = match order & 3 {
                    0 => Ordering::Relaxed,
                    1 => Ordering::Release,
                    2 => Ordering::Acquire,
                    _ => Ordering::AcqRel,
                };
                let value = operand(width, self.read(rs2));
                self.stmts.push(Stmt::Machine {
                    at: None,
                    instruction: MachineInstruction::Atomic {
                        op,
                        width: width.bytes(),
                        ordering,
                    },
                    inputs: vec![address, value],
                    outputs: vec![RegRef {
                        index: output.index,
                        width: width.bytes() * 8,
                    }],
                });
                self.write(
                    rd,
                    extend(width, Expr::reg(output.index, width.bytes() * 8)),
                );
            }
            _ => {}
        }
    }

    /// Appends the instruction's statements and reports whether it ends
    /// the block.
    fn instruction(&mut self, step: &Step, pc: u64) -> bool {
        let instruction = &step.instruction;
        let Instruction {
            op,
            rd,
            rs1,
            rs2,
            imm,
            length,
            ..
        } = *instruction;
        let next = pc.wrapping_add(u64::from(length));
        match op {
            Op::Lui => {
                self.write(rd, Expr::constant(imm as u64));
                self.known[usize::from(rd)] = Some(imm as u64);
            }
            Op::Auipc => {
                let value = pc.wrapping_add(imm as u64);
                self.write(rd, Expr::constant(value));
                self.known[usize::from(rd)] = Some(value);
            }
            Op::Jal => {
                let target = match self.image.relocations.get(&pc) {
                    Some(target) => *target,
                    None => pc.wrapping_add(imm as u64),
                };
                if rd == 0 {
                    // In an object a jump to itself is an unresolved
                    // reference to another function.
                    if target == pc && self.image.relocatable {
                        self.stmts
                            .extend(tail_call(self.image, self.summaries, None));
                        return true;
                    }
                    self.stmts.push(Stmt::Br {
                        target: Some(target),
                        at: None,
                    });
                    return true;
                }
                self.link(rd, next);
                return self.call(Some(target), None);
            }
            Op::Jalr => {
                // A jump goes to a known place only where the instructions
                // alone show it, so that the place starts a block; a call
                // may also use what the block computed.
                // In an object file, the instruction before gives the
                // place of a symbol another module defines.
                let outside = self
                    .image
                    .relocations
                    .get(&pc.wrapping_sub(4))
                    .copied()
                    .filter(|_| self.image.relocatable && step.far.is_some());
                let known = outside.or(step.far).or_else(|| {
                    self.known[usize::from(rs1)]
                        .filter(|_| rs1 != 0 && rd != 0)
                        .map(|base| base.wrapping_add(imm as u64))
                });
                if rd == 0 {
                    if slot(rs1) == Some(RA) && imm == 0 {
                        self.stmts.push(Stmt::Ret {
                            value: Expr::reg(velk_arch::arch::RETURN, 64),
                            at: None,
                        });
                    } else if let Some(target) = known {
                        self.stmts.push(Stmt::Br {
                            target: Some(target),
                            at: None,
                        });
                    } else {
                        self.stmts.push(Stmt::BrIndirect {
                            target: self.address(rs1, imm),
                            at: None,
                        });
                    }
                    return true;
                }
                if let Some(target) = known {
                    self.link(rd, next);
                    return self.call(Some(target), None);
                }
                // `jalr ra, 0(ra)` calls the address ra held before the link.
                let through = self.address(rs1, imm);
                let through = if rs1 == rd {
                    self.hold(through)
                } else {
                    through
                };
                self.link(rd, next);
                return self.call(None, Some(through));
            }
            Op::Branch(branch) => {
                let cond = match branch {
                    Branch::Equal => Cond::Eq,
                    Branch::NotEqual => Cond::Ne,
                    Branch::Less => Cond::Lt,
                    Branch::GreaterEqual => Cond::Ge,
                    Branch::LessUnsigned => Cond::Cc,
                    Branch::GreaterEqualUnsigned => Cond::Cs,
                };
                self.stmts.push(Stmt::Brif {
                    cond,
                    lhs: self.read(rs1),
                    rhs: self.read(rs2),
                    target: pc.wrapping_add(imm as u64),
                    at: None,
                });
                return true;
            }
            Op::Load { width, signed } => {
                let value = Expr::Load {
                    addr: Box::new(self.address(rs1, imm)),
                    width: width.bytes(),
                    signed: signed && width != Width::Double,
                };
                self.write(rd, value);
            }
            Op::Store(width) => {
                let value = match width {
                    Width::Double => self.read(rs2),
                    _ => low_word(self.read(rs2)),
                };
                self.stmts.push(Stmt::Store {
                    addr: self.address(rs1, imm),
                    value,
                    width: width.bytes(),
                    at: None,
                });
            }
            Op::Immediate { op, word } => {
                let known = self.known[usize::from(rs1)]
                    .filter(|_| op == Alu::Add && !word && rs1 != 0)
                    .map(|base| base.wrapping_add(imm as u64));
                let value = if word && op == Alu::Add && imm == 0 {
                    sign_extend_word(self.read(rs1))
                } else {
                    self.alu(op, word, self.read(rs1), Expr::constant(imm as u64))
                };
                self.write(rd, value);
                self.known[usize::from(rd)] = known.filter(|_| rd != 0);
            }
            Op::Register { op, word } => {
                let value = self.alu(op, word, self.read(rs1), self.read(rs2));
                self.write(rd, value);
            }
            Op::Fence | Op::FenceInstructions => {}
            Op::Ecall => {
                self.forget();
                self.stmts.push(Stmt::Call {
                    kind: CallKind::Syscall,
                    target: None,
                    through: None,
                    convention: Convention::SyscallRiscv,
                    args: None,
                    // The kernel reads no floating-point register.
                    floats_named: true,
                    abi: None,
                    clobbers: None,
                    outputs: velk_ir::ir::fallback_call_outputs(Convention::SyscallRiscv, None),
                    via: None,
                    at: None,
                });
            }
            Op::Ebreak => {
                self.stmts.push(Stmt::Trap { at: None });
                return true;
            }
            Op::Csr { op, immediate } => {
                let change = match op {
                    decode::Csr::Write => 1,
                    decode::Csr::Set => 2,
                    decode::Csr::Clear => 3,
                };
                // Setting or clearing no bits only reads the register.
                let reads_only = change != 1 && rs1 == 0;
                let inputs = if reads_only {
                    Vec::new()
                } else if immediate {
                    vec![Expr::constant(u64::from(rs1))]
                } else {
                    vec![self.read(rs1)]
                };
                let output = RegRef {
                    index: velk_ir::ir::TEMP_BASE + 0x60,
                    width: 64,
                };
                // A read with no destination still happens when nothing
                // is written, so that the statement has an effect to show.
                let outputs = if rd != 0 || reads_only {
                    vec![output]
                } else {
                    Vec::new()
                };
                self.stmts.push(Stmt::Machine {
                    at: None,
                    instruction: MachineInstruction::RiscvCsr {
                        register: imm as u16,
                        change,
                    },
                    inputs,
                    outputs,
                });
                self.write(rd, Expr::reg(output.index, 64));
            }
            Op::LoadReserved(_) | Op::StoreConditional(_) | Op::Atomic { .. } => {
                self.atomic(instruction);
            }
            Op::FloatLoad(_)
            | Op::FloatStore(_)
            | Op::Fused { .. }
            | Op::FloatBinary { .. }
            | Op::FloatSqrt(_)
            | Op::FloatCompare { .. }
            | Op::FloatConvert { .. }
            | Op::FloatToInt { .. }
            | Op::IntToFloat { .. }
            | Op::FloatBits(_)
            | Op::BitsToFloat(_)
            | Op::FloatClass(_) => self.float(instruction, pc),
        }
        false
    }
}

/// The address the startup code at the image's entry leaves in gp: the
/// sum of the `auipc gp` and `addi gp, gp` it begins with.
pub(crate) fn global_pointer_at_entry(image: &velk_loader::loader::Image) -> Option<u64> {
    let Some(entry) = image.entry else {
        return None;
    };
    let Some(section) = image.section_at(entry) else {
        return None;
    };
    let available = section.vaddr.saturating_add(section.size) - entry;
    let Some(bytes) = image.read_vaddr(entry, available.min(64)) else {
        return None;
    };
    let mut upper = None;
    for step in decode(bytes, entry).0 {
        let Instruction {
            op, rd, rs1, imm, ..
        } = step.instruction.instruction;
        match op {
            Op::Auipc if rd == 3 => upper = Some(step.pc.wrapping_add(imm as u64)),
            Op::Immediate {
                op: Alu::Add,
                word: false,
            } if rd == 3 && rs1 == 3 => {
                return upper.map(|upper| upper.wrapping_add(imm as u64));
            }
            _ => {}
        }
    }
    None
}

/// The instructions of `bytes` taken one after another; where one does not
/// decode, two bytes are skipped and None stands for the gap.
fn sweep(bytes: &[u8], base: u64) -> Vec<Option<Decoded<Step>>> {
    let mut out = Vec::new();
    let mut offset = 0;
    while offset + 1 < bytes.len() {
        let (decoded, stop) = decode(&bytes[offset..], base.wrapping_add(offset as u64));
        for step in decoded {
            offset += usize::from(step.instruction.instruction.length);
            out.push(Some(step));
        }
        if stop.is_none() {
            break;
        }
        out.push(None);
        offset += 2;
    }
    out
}

/// Function starts in code without symbols: the target of every call,
/// and the first instruction after a return, a jump, a trap or data,
/// unless a branch of the same function goes to it. A jump from another
/// function is a tail call, and what it goes to starts a function too.
pub(crate) fn function_starts(bytes: &[u8], base: u64) -> Vec<u64> {
    let steps = sweep(bytes, base);
    let inside = |address: u64| address >= base && address - base < bytes.len() as u64;
    let mut jumps: std::collections::HashMap<u64, Vec<u64>> = std::collections::HashMap::new();
    let mut starts = std::collections::BTreeSet::new();
    // A conditional branch stays in its function, so nothing between it
    // and where it goes starts another.
    let mut spans: Vec<(u64, u64)> = Vec::new();
    for step in steps.iter().flatten() {
        let Instruction { op, rd, imm, .. } = step.instruction.instruction;
        if matches!(op, Op::Branch(_)) {
            let target = step.pc.wrapping_add(imm as u64);
            spans.push((step.pc.min(target), step.pc.max(target)));
        }
        let target = match op {
            Op::Jal | Op::Branch(_) => Some(step.pc.wrapping_add(imm as u64)),
            Op::Jalr => step.instruction.far,
            _ => None,
        };
        let Some(target) = target else {
            continue;
        };
        if matches!(op, Op::Jal | Op::Jalr) && rd != 0 {
            if inside(target) && target != step.next {
                starts.insert(target);
            }
        } else {
            jumps.entry(target).or_default().push(step.pc);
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
    // The places straight-line code cannot reach.
    let mut candidates = Vec::new();
    let mut closed = false;
    let mut previous: Option<&Instruction> = None;
    for step in &steps {
        let Some(step) = step else {
            closed = true;
            previous = None;
            continue;
        };
        let instruction = &step.instruction.instruction;
        let padding = matches!(
            instruction.op,
            Op::Immediate {
                op: Alu::Add,
                word: false
            }
        ) && instruction.rd == 0;
        if padding {
            continue;
        }
        // A frame is not opened right after a call that returns: the
        // caller's frame is still open there. So that call does not
        // return, and a function starts.
        let opens_frame = matches!(
            instruction.op,
            Op::Immediate {
                op: Alu::Add,
                word: false
            }
        ) && instruction.rd == 2
            && instruction.rs1 == 2
            && instruction.imm < 0;
        let after_call = previous
            .is_some_and(|previous| matches!(previous.op, Op::Jal | Op::Jalr) && previous.rd != 0);
        if (closed || (opens_frame && after_call)) && !spanned(step.pc) {
            candidates.push(step.pc);
        }
        closed = match instruction.op {
            Op::Jal => instruction.rd == 0,
            Op::Ebreak => true,
            // A jump through a register ends a function, as a return or a
            // tail call, unless the sum before it chose a jump table's case.
            Op::Jalr if instruction.rd == 0 => {
                step.instruction.far.is_some()
                    || !previous.is_some_and(|previous| {
                        matches!(
                            previous.op,
                            Op::Register {
                                op: Alu::Add,
                                word: false
                            }
                        ) && previous.rd == instruction.rs1
                    })
            }
            _ => false,
        };
        previous = Some(instruction);
    }
    // A candidate stays inside its function while a jump from that same
    // function goes to it; each start found may put a jump's two ends in
    // different functions, so the rest are looked at again.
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

/// Whether code begins at the start of `bytes`: neither zeros nor a no-op.
pub(crate) fn opens(bytes: &[u8]) -> bool {
    !matches!(
        bytes,
        [] | [_] | [0, 0, ..] | [1, 0, ..] | [0x13, 0, 0, 0, ..]
    )
}

/// Every direct call and jump in `bytes`, as its address and its target:
/// a `jal`, and an `auipc` with the `jalr` through its register after it.
pub(crate) fn direct_transfers(bytes: &[u8], base: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut offset = 0;
    let mut upper: Option<(u8, u64)> = None;
    while offset + 1 < bytes.len() {
        let pc = base.wrapping_add(offset as u64);
        // Data among the code is stepped over two bytes at a time, the
        // alignment of every instruction.
        let Some(instruction) = decode::decode(&bytes[offset..]) else {
            upper = None;
            offset += 2;
            continue;
        };
        let held = upper.take();
        match instruction.op {
            Op::Jal => out.push((pc, pc.wrapping_add(instruction.imm as u64))),
            Op::Auipc => upper = Some((instruction.rd, pc.wrapping_add(instruction.imm as u64))),
            Op::Jalr => {
                if let Some((register, value)) = held
                    && register == instruction.rs1
                {
                    out.push((pc, value.wrapping_add(instruction.imm as u64)));
                }
            }
            _ => {}
        }
        offset += usize::from(instruction.length);
    }
    out
}

fn branch_target(step: &Step, pc: u64) -> Option<u64> {
    let instruction = &step.instruction;
    match instruction.op {
        Op::Jal if instruction.rd == 0 => Some(pc.wrapping_add(instruction.imm as u64)),
        Op::Jalr if instruction.rd == 0 => step.far,
        Op::Branch(_) => Some(pc.wrapping_add(instruction.imm as u64)),
        _ => None,
    }
}

pub(super) fn decode(bytes: &[u8], addr: u64) -> (Vec<Decoded<Step>>, Option<String>) {
    let mut decoded = Vec::new();
    let mut offset = 0;
    let mut upper: Option<(u8, u64)> = None;
    while offset < bytes.len() {
        let pc = addr.wrapping_add(offset as u64);
        let Some(instruction) = decode::decode(&bytes[offset..]) else {
            return (
                decoded,
                Some(format!("undecodable instruction at 0x{pc:x}")),
            );
        };
        let length = usize::from(instruction.length);
        let Some(next) = pc.checked_add(length as u64) else {
            return (
                decoded,
                Some(format!("instruction address overflows at 0x{pc:x}")),
            );
        };
        let held = upper.take();
        let mut far = None;
        match instruction.op {
            Op::Auipc => upper = Some((instruction.rd, pc.wrapping_add(instruction.imm as u64))),
            Op::Lui => upper = Some((instruction.rd, instruction.imm as u64)),
            Op::Jalr => {
                if let Some((register, value)) = held
                    && register == instruction.rs1
                    && register != 0
                {
                    far = Some(value.wrapping_add(instruction.imm as u64));
                }
            }
            _ => {}
        }
        decoded.push(Decoded {
            pc,
            next,
            instruction: Step { instruction, far },
        });
        offset += length;
    }
    (decoded, None)
}

impl Machine for Lifter<'_> {
    type Instruction = Step;

    fn branch_target(&self, step: &Step, pc: u64) -> Option<u64> {
        if let Some(target) = self.image.relocations.get(&pc)
            && matches!(step.instruction.op, Op::Jal if step.instruction.rd == 0)
        {
            return Some(*target);
        }
        branch_target(step, pc)
    }

    fn step(&mut self, instruction: &Step, pc: u64) -> bool {
        let first = self.stmts.len();
        let ended = self.instruction(instruction, pc);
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

    use super::{decode, function_starts, text};
    use velk_base::target::Isa;
    use velk_eval::eval;
    use velk_ir::ir::{FunctionIr, Stmt};
    use velk_loader::loader::Image;

    const RET: u32 = 0x0000_8067;
    const NOP: u32 = 0x0000_0013;

    fn jal(rd: u32, offset: i32) -> u32 {
        let offset = offset as u32;
        (offset >> 20 & 1) << 31
            | (offset >> 1 & 0x3ff) << 21
            | (offset >> 11 & 1) << 20
            | (offset >> 12 & 0xff) << 12
            | rd << 7
            | 0x6f
    }

    fn beqz(rs1: u32, offset: i32) -> u32 {
        let offset = offset as u32;
        (offset >> 12 & 1) << 31
            | (offset >> 5 & 0x3f) << 25
            | rs1 << 15
            | (offset >> 1 & 0xf) << 8
            | (offset >> 11 & 1) << 7
            | 0x63
    }

    fn addi(rd: u32, rs1: u32, immediate: i32) -> u32 {
        (immediate as u32 & 0xfff) << 20 | rs1 << 15 | rd << 7 | 0x13
    }

    fn code(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    fn lifted(bytes: Vec<u8>) -> FunctionIr {
        let size = bytes.len() as u64;
        let program =
            velk_program::program::Program::new(Image::from_code(Isa::RiscV64, 0x1000, bytes));
        let mut ir = FunctionIr::single_block(Isa::RiscV64, Vec::new());
        ir.blocks = crate::lift::lift(&program, 0x1000, size, &HashSet::new()).unwrap();
        ir
    }

    #[test]
    fn instructions_decode_to_their_usual_text() {
        for (bytes, expected) in [
            (&[0x33, 0x85, 0xa5, 0x00][..], "add a0, a1, a0"),
            (&[0x82, 0x80], "ret"),
            (&[0x01, 0x00], "nop"),
            (&[0x41, 0x11], "addi sp, sp, -0x10"),
            (&[0x06, 0xe4], "sd ra, 0x8(sp)"),
            (&[0x13, 0x05, 0xb0, 0x07], "li a0, 0x7b"),
            (&[0x3b, 0x05, 0xb5, 0x00], "addw a0, a0, a1"),
            (&[0x53, 0x75, 0xb5, 0x02], "fadd.d fa0, fa0, fa1"),
            (&[0x73, 0x00, 0x00, 0x00], "ecall"),
            (&[0x2f, 0xa5, 0xc5, 0x00], "amoadd.w a0, a2, (a1)"),
        ] {
            let instruction = decode::decode(bytes).unwrap();
            assert_eq!(usize::from(instruction.length), bytes.len());
            assert_eq!(text::text(&instruction, 0x1000), expected);
        }
        assert_eq!(
            text::text(&decode::decode(&jal(0, -8).to_le_bytes()).unwrap(), 0x1000),
            "j 0xff8"
        );
        assert_eq!(
            text::text(
                &decode::decode(&beqz(10, 12).to_le_bytes()).unwrap(),
                0x1000
            ),
            "beqz a0, 0x100c"
        );
    }

    #[test]
    fn words_no_extension_defines_do_not_decode() {
        for bytes in [
            &[0x00, 0x00][..],
            // A rounding mode that is reserved.
            &[0x53, 0x55, 0xb5, 0x02],
            // A longer encoding.
            &[0x1f, 0x00, 0x00, 0x00, 0x00, 0x00],
            // Half of a 32-bit instruction.
            &[0x33, 0x85],
            &[0x33],
            &[],
        ] {
            assert_eq!(decode::decode(bytes), None, "{bytes:x?}");
        }
    }

    #[test]
    fn a_function_starts_after_a_return_unless_its_own_branch_goes_there() {
        // 0x00 f: beqz a0, +12; ret; nop; [0x0c] addi; ret
        // 0x14 g: addi; ret
        let bytes = code(&[
            beqz(10, 12),
            RET,
            NOP,
            addi(10, 10, 1),
            RET,
            addi(10, 10, 2),
            RET,
        ]);
        assert_eq!(function_starts(&bytes, 0x1000), [0x1014]);
    }

    #[test]
    fn a_tail_called_function_starts_where_another_function_jumps() {
        // 0x00 f: j h
        // 0x04 g: addi; ret
        // 0x0c h: addi; ret, reached only by the jump in f
        // 0x14 k: jal ra, m; ret
        // 0x1c m: beqz a0, +8; j +8 (to 0x28, in m); [0x24] ret; [0x28] ret
        let bytes = code(&[
            jal(0, 0x0c),
            addi(10, 10, 1),
            RET,
            addi(10, 10, 2),
            RET,
            jal(1, 0x08),
            RET,
            beqz(10, 8),
            jal(0, 8),
            RET,
            RET,
        ]);
        assert_eq!(
            function_starts(&bytes, 0x1000),
            [0x1004, 0x100c, 0x1014, 0x101c]
        );
    }

    #[test]
    fn a_frame_opened_after_a_call_starts_a_function() {
        // f: jal ra, +16 (a call that does not return); g: addi sp, sp, -16;
        // addi sp, sp, 16; ret; h: ret
        let bytes = code(&[jal(1, 16), addi(2, 2, -16), addi(2, 2, 16), RET, RET]);
        assert_eq!(function_starts(&bytes, 0x1000), [0x1004, 0x1010]);
        // After a call that returns, the frame is closed, not opened.
        let bytes = code(&[jal(1, 16), addi(2, 2, 16), RET, NOP, RET]);
        assert_eq!(function_starts(&bytes, 0x1000), [0x1010]);
    }

    #[test]
    fn a_jump_table_dispatch_does_not_end_its_function() {
        // add a5, a5, a4; jr a5; the cases follow.
        let dispatch = code(&[0x00e7_87b3, 0x0007_8067, addi(10, 0, 1), RET]);
        assert_eq!(function_starts(&dispatch, 0x1000), [0u64; 0]);
        // ld a5, 0(a0); jr a5 is a tail call.
        let tail = code(&[0x0005_3783, 0x0007_8067, addi(10, 0, 1), RET]);
        assert_eq!(function_starts(&tail, 0x1000), [0x1008]);
    }

    #[test]
    fn a_far_jump_goes_to_a_block_of_the_function() {
        // auipc t1, 0; jr 12(t1); li a0, 9; [0x0c] addi a0, a0, 1; ret
        let ir = lifted(code(&[
            0x0000_0317,
            0x00c3_0067,
            addi(10, 0, 9),
            addi(10, 10, 1),
            RET,
        ]));
        assert!(
            ir.blocks.iter().any(|block| block.start == 0x100c),
            "{}",
            ir.render()
        );
        assert!(matches!(
            ir.blocks[0].stmts.last(),
            Some(Stmt::Br {
                target: Some(0x100c),
                ..
            })
        ));
        let setup = eval::Setup {
            seed: 0,
            convention: eval::Convention {
                arguments: &[],
                clobbered: &[],
            },
            registers: &[(0, 5)],
            memory: &[],
            step_limit: 100,
        };
        assert!(matches!(
            eval::run(&ir, &setup),
            eval::Outcome::Return { value: 6, .. }
        ));
    }

    #[test]
    fn a_far_call_names_its_target() {
        // auipc ra, 0; jalr ra, 16(ra); ret
        let ir = lifted(code(&[0x0000_0097, 0x0100_80e7, RET]));
        assert!(
            ir.blocks[0].stmts.iter().any(|stmt| matches!(
                stmt,
                Stmt::Call {
                    target: Some(0x1010),
                    ..
                }
            )),
            "{}",
            ir.render()
        );
    }

    #[test]
    fn the_global_pointer_is_read_from_the_startup_code() {
        // auipc gp, 0x2; addi gp, gp, -0x800; ret
        let mut image =
            Image::from_code(Isa::RiscV64, 0x1000, code(&[0x0000_2197, 0x8001_8193, RET]));
        assert_eq!(super::global_pointer_at_entry(&image), None);
        image.entry = Some(0x1000);
        assert_eq!(super::global_pointer_at_entry(&image), Some(0x2800));
        // addi a0, gp, 16 reads the address it names.
        image.global_pointer = Some(0x2800);
        let mut later = Image::from_code(Isa::RiscV64, 0x1000, code(&[0x0101_8513, RET]));
        later.global_pointer = Some(0x2800);
        let mut ir = FunctionIr::single_block(Isa::RiscV64, Vec::new());
        ir.blocks = crate::lift::lift(
            &velk_program::program::Program::new(later),
            0x1000,
            8,
            &HashSet::new(),
        )
        .unwrap();
        assert!(ir.render().contains("#0x2810"), "{}", ir.render());
    }

    #[test]
    fn control_register_accesses_are_machine_statements() {
        use velk_ir::ir::MachineInstruction;
        // frcsr a0; fsrm a0, a1; csrci fflags, 1; ret
        let ir = lifted(code(&[0x0030_2573, 0x0025_9573, 0x0010_f073, RET]));
        let machine: Vec<_> = ir.blocks[0]
            .stmts
            .iter()
            .filter_map(|stmt| match stmt {
                Stmt::Machine {
                    instruction,
                    inputs,
                    outputs,
                    ..
                } => Some((*instruction, inputs.len(), outputs.len())),
                _ => None,
            })
            .collect();
        assert_eq!(
            machine,
            [
                (
                    MachineInstruction::RiscvCsr {
                        register: 3,
                        change: 2
                    },
                    0,
                    1
                ),
                (
                    MachineInstruction::RiscvCsr {
                        register: 2,
                        change: 1
                    },
                    1,
                    1
                ),
                (
                    MachineInstruction::RiscvCsr {
                        register: 1,
                        change: 3
                    },
                    1,
                    0
                ),
            ],
            "{}",
            ir.render()
        );
        assert!(
            !ir.blocks[0]
                .stmts
                .iter()
                .any(|stmt| matches!(stmt, Stmt::Unsupported { .. }))
        );
        let printed = velk_render::render::render(&ir, &[], &Default::default(), &[]);
        for expected in ["csrr %0, 0x3", "csrrw %0, 0x2, %1", "csrc 0x1, %0"] {
            assert!(printed.contains(expected), "{printed}");
        }
    }

    #[test]
    fn a_static_rounding_mode_makes_a_machine_statement() {
        use velk_ir::ir::MachineInstruction;
        // fadd.d fa0, fa0, fa1, rtz; fcvt.s.w fa0, a0, rup; fadd.d fa0, fa0, fa1; ret
        let ir = lifted(code(&[0x02b5_1553, 0xd005_3553, 0x02b5_7553, RET]));
        let machine: Vec<_> = ir.blocks[0]
            .stmts
            .iter()
            .filter_map(|stmt| match stmt {
                Stmt::Machine {
                    instruction,
                    inputs,
                    ..
                } => Some((*instruction, inputs.len())),
                _ => None,
            })
            .collect();
        assert_eq!(
            machine,
            [
                (
                    MachineInstruction::RiscvRounded {
                        mnemonic: "fadd.d",
                        mode: 1
                    },
                    2
                ),
                (
                    MachineInstruction::RiscvRounded {
                        mnemonic: "fcvt.s.w",
                        mode: 3
                    },
                    1
                ),
            ],
            "{}",
            ir.render()
        );
        assert!(
            !ir.blocks[0]
                .stmts
                .iter()
                .any(|stmt| matches!(stmt, Stmt::Unsupported { .. }))
        );
        let printed = velk_render::render::render(&ir, &[], &Default::default(), &[]);
        for expected in [
            "fmv.d.x ft0, %1; fmv.d.x ft1, %2; fadd.d ft0, ft0, ft1, rtz; fmv.x.d %0, ft0",
            "fcvt.s.w ft0, %1, rup; fmv.x.w %0, ft0",
        ] {
            assert!(printed.contains(expected), "{printed}");
        }
    }
}
