mod atomic;
mod exclusive;
mod float;
mod integer;
mod lanes;
mod memory;
mod simd;
mod structures;
mod system;
mod vector;

pub(super) use atomic::recover_atomic_loops;
#[cfg(test)]
use float::half_immediate;
use float::{lift_float, lift_vector_float};
use integer::{
    destination, extend_shift, immediate, lift_alu, lift_bic, lift_bitfield, lift_bitfield_insert,
    lift_conditional_compare, lift_count, lift_cs_family, lift_csel, lift_extract, lift_inverted,
    lift_long_multiply, lift_madd, lift_mov, lift_movk, lift_msub, lift_mul_high, lift_reverse,
    lift_variable_shift, lift_with_carry, mask_bits, register_width,
};
use lanes::{
    absolute_difference, by_halves, complement, doubling_mul_high, halves, immediate_lane, lane,
    lane_shift, lane_value, lanewise, narrowed, replicate, replicated, reverse_lanes,
    rounding_shift, shift_count, simd, source_halves, unzip, vector, widened, window, write_narrow,
};
use memory::{lift_load, lift_pair, lift_store};
use vector::lift_vector;

use yaxpeax_arch::{Decoder, ReaderBuilder};
use yaxpeax_arm::armv8::a64::{self, Instruction, Operand, SizeCode};

use super::flags::{Flags, Test};
use super::{
    Decoded, Machine, Write, call, flags, preserve_compare, reverse_bytes, rotate, tail_call,
};
use velk_arch::arch::aarch64::LR;
use velk_ir::ir::{BinOp, Cond, Expr, LaneOp, Operation, RegRef, Rounding, Stmt};
use velk_types::types::{CallKind, Precision};

#[derive(Clone, Copy)]
pub(super) enum LaneParity {
    Odd,
    Even,
}

#[derive(Clone, Copy)]
pub(super) enum VectorHalf {
    Upper,
    Lower,
}

#[derive(Clone, Copy)]
pub(super) enum MemoryAccess {
    Store,
    Load,
}

#[derive(Clone, Copy)]
pub(super) enum FlagUpdate {
    Set,
    Preserve,
}

#[derive(Clone, Copy)]
pub(super) enum Signedness {
    Signed,
    Unsigned,
}

pub(super) struct Lifter<'a> {
    stmts: Vec<Stmt>,
    /// Whether an operand of the instruction being lifted was one the
    /// lifter cannot express, so that its effect would be lost.
    incomplete: std::cell::Cell<bool>,
    /// Whether an instruction of the current block may have changed the flags.
    flags_touched: bool,
    last_compare: Option<Flags>,
    image: &'a velk_loader::loader::Image,
    summaries: super::Summaries<'a>,
    /// The convention of a call through a register: the procedure call
    /// standard's in Go's assembly, which calls C code such as the vDSO
    /// that way and keeps values in the registers C preserves.
    indirect: velk_types::types::Convention,
}

impl<'a> Lifter<'a> {
    pub(super) fn new(
        image: &'a velk_loader::loader::Image,
        summaries: super::Summaries<'a>,
        addr: u64,
    ) -> Self {
        let indirect = if crate::lift::convention_of(image, addr).go_assembly() {
            velk_types::types::Convention::Aapcs64
        } else {
            velk_types::types::Convention::of(image.isa, image.format, image.go)
        };
        Self {
            stmts: Vec::new(),
            incomplete: Default::default(),
            flags_touched: false,
            last_compare: None,
            image,
            summaries,
            indirect,
        }
    }

    /// A pending relocation overrides the encoded branch offset.
    fn target_of(&self, operand: Operand, pc: u64) -> Option<u64> {
        if let Some(target) = self.image.relocations.get(&pc) {
            return Some(*target);
        }
        relative_target(operand, pc)
    }

    /// `cond` under the flags; flags set in another block are unknown.
    fn test(&self, cond: Cond) -> Test {
        self.last_compare.as_ref().map_or(Test::Unknown, |flags| {
            flags.test(cond, velk_base::target::Isa::AArch64)
        })
    }

    /// Copies `value` into a register of its own and reads it from there.
    fn hold(&mut self, value: Expr) -> Expr {
        preserve_compare(
            &mut self.last_compare,
            Write::Register(velk_ir::ir::EXCHANGE, None),
            &mut self.stmts,
        );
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

    /// The low `bits` of a vector register.
    fn read_simd(&self, slot: u16, bits: u16) -> Expr {
        let register = Expr::reg(slot, 64);
        if bits >= 64 {
            register
        } else {
            Expr::bin(BinOp::And, register, Expr::constant((1 << bits) - 1))
        }
    }

    /// A write of `bits` to a vector register, given as its low and high
    /// halves: below 128 bits the high half is zero, and a scalar clears
    /// the bits above it.
    fn write_simd(&mut self, slot: u16, bits: u16, (low, high): (Expr, Expr)) {
        let low = if bits < 64 {
            Expr::bin(BinOp::And, low, Expr::constant((1 << bits) - 1))
        } else {
            low
        };
        self.assign(
            RegRef {
                index: slot,
                width: 64,
            },
            low,
        );
        self.assign(
            RegRef {
                index: slot + 1,
                width: 64,
            },
            high,
        );
    }

    /// A write of a vector's halves; a 64-bit vector clears the high half.
    /// The high half is held first when it reads the low one it replaces.
    fn write_vector(&mut self, (slot, full, _): (u16, bool, u8), low: Expr, high: Expr) {
        let high = if full {
            let mut read = std::collections::HashSet::new();
            velk_ir::ir::visit::collect_reads(&high, &mut read);
            if read.contains(&slot) {
                self.hold(high)
            } else {
                high
            }
        } else {
            Expr::constant(0)
        };
        self.write_simd(slot, 128, (low, high));
    }

    fn simd_store(&mut self, slot: u16, bits: u16, address: &Expr) {
        preserve_compare(&mut self.last_compare, Write::Memory, &mut self.stmts);
        if bits == 128 {
            let high = Expr::bin(BinOp::Add, address.clone(), Expr::constant(8));
            self.stmts.push(Stmt::Store {
                addr: address.clone(),
                value: Expr::reg(slot, 64),
                width: 8,
                at: None,
            });
            self.stmts.push(Stmt::Store {
                addr: high,
                value: Expr::reg(slot + 1, 64),
                width: 8,
                at: None,
            });
        } else {
            self.stmts.push(Stmt::Store {
                addr: address.clone(),
                value: self.read_simd(slot, bits),
                width: (bits / 8) as u8,
                at: None,
            });
        }
    }

    /// The condition encoded as `code`; `al` and `nv` both always hold.
    fn test_code(&self, code: u8) -> Test {
        match Cond::from_code(code) {
            Some(cond) => self.test(cond),
            None => Test::Always,
        }
    }

    /// Writes `then` or `els` to `dest` as `test` decides.
    fn select(&mut self, dest: RegRef, test: Test, then: Expr, els: Expr) {
        match test.select(then, els) {
            Some(value) => self.assign(dest, value),
            None => self.stmts.push(Stmt::unsupported(
                "conditional select on flags not modelled here".to_owned(),
            )),
        }
    }

    fn read_reg(index: u16, width: u8) -> Expr {
        if index == 31 && width == 32 {
            return Expr::constant(0);
        }
        let slot = Expr::reg(index, 64);
        if width == 32 {
            Expr::bin(BinOp::And, slot, Expr::constant(0xffff_ffff))
        } else {
            slot
        }
    }

    fn assign(&mut self, dest: RegRef, value: Expr) {
        preserve_compare(
            &mut self.last_compare,
            Write::Register(dest.index, Some(&value)),
            &mut self.stmts,
        );
        let value = if dest.width == 32 {
            Expr::bin(BinOp::And, value, Expr::constant(0xffff_ffff))
        } else {
            value
        };
        self.stmts.push(Stmt::Assign {
            dest: RegRef {
                index: dest.index,
                width: 64,
            },
            value,
            at: None,
        });
    }

    fn operand(&self, operand: Operand, width: u8) -> Option<Expr> {
        match operand {
            Operand::Register(_, 31) => Some(Expr::constant(0)),
            Operand::Register(_, index) => Some(Self::read_reg(index, width)),
            Operand::RegisterOrSP(_, 31) => Some(Expr::reg(31, 64)),
            // A 32-bit operand reads only the register's low half.
            Operand::RegisterOrSP(size, index) => {
                if size == SizeCode::X {
                    Some(Expr::reg(index, 64))
                } else {
                    Some(Self::read_reg(index, 32))
                }
            }
            Operand::Immediate(value) => Some(Expr::constant(value as u64)),
            Operand::Imm16(value) => Some(Expr::constant(value as u64)),
            Operand::Imm64(value) => Some(Expr::constant(value)),
            Operand::ImmShift(value, shift) => Some(Expr::constant((value as u64) << shift)),
            Operand::RegShift(style, amount, size, index) => {
                let source = if size == SizeCode::X { 64 } else { 32 };
                let value = if index == 31 {
                    Expr::constant(0)
                } else {
                    Self::read_reg(index, source)
                };
                let extended = extend_shift(style, amount as u64, value, size)?;
                // A sign-extended source of a 32-bit operation keeps its low half.
                let signed = matches!(
                    style,
                    a64::ShiftStyle::SXTB
                        | a64::ShiftStyle::SXTH
                        | a64::ShiftStyle::SXTW
                        | a64::ShiftStyle::SXTX
                );
                Some(if width == 32 && signed {
                    Expr::bin(BinOp::And, extended, Expr::constant(0xffff_ffff))
                } else {
                    extended
                })
            }
            Operand::PCOffset(offset) => Some(Expr::constant(offset as u64)),
            Operand::Nothing => None,
            // A vector operand, which the scalar handlers cannot express.
            _ => {
                self.incomplete.set(true);
                None
            }
        }
    }
}

/// Whether an instruction writes NZCV; `msr` stands for the writes to PSTATE
/// (`cfinv`, `axflag`) the decoder shows as one.
fn sets_flags(opcode: a64::Opcode) -> bool {
    use a64::Opcode as O;
    matches!(
        opcode,
        O::ADDS
            | O::SUBS
            | O::ANDS
            | O::BICS
            | O::ADCS
            | O::SBCS
            | O::CCMP
            | O::CCMN
            | O::FCMP
            | O::FCMPE
            | O::FCCMP
            | O::FCCMPE
            | O::MSR
            | O::RMIF
            | O::SETF8
            | O::SETF16
            | O::SUBPS
    )
}

/// The registers, as the IR numbers them, an instruction may write: every
/// register it names, and a base it writes back.
fn possibly_written_registers(instruction: &Instruction) -> Vec<u16> {
    let vector = |number: u16| {
        let slot = velk_arch::arch::aarch64::V0 + 2 * number;
        [slot, slot + 1]
    };
    let mut out = Vec::new();
    for operand in instruction.operands {
        match operand {
            Operand::Register(_, 31) => {}
            Operand::Register(_, index) | Operand::RegisterOrSP(_, index) => out.push(index),
            Operand::SIMDRegister(_, number)
            | Operand::SIMDRegisterElements(_, number, _)
            | Operand::SIMDRegisterElementsLane(_, number, ..)
            | Operand::SIMDRegisterElementsMultipleLane(_, number, ..) => {
                out.extend(vector(number))
            }
            Operand::SIMDRegisterGroup(_, number, _, count)
            | Operand::SIMDRegisterGroupLane(number, _, count, _) => {
                for offset in 0..u16::from(count) {
                    out.extend(vector((number + offset) % 32));
                }
            }
            Operand::RegPreIndex(base, _, true)
            | Operand::RegPostIndex(base, _)
            | Operand::RegPostIndexReg(base, _) => out.push(base),
            _ => {}
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// A call's write of the address after it, at `pc`, to the link register.
fn link(lifter: &mut Lifter, pc: u64) {
    let dest = RegRef {
        index: LR,
        width: 64,
    };
    lifter.assign(dest, Expr::constant(pc.wrapping_add(4)));
}

fn relative_target(operand: Operand, pc: u64) -> Option<u64> {
    match operand {
        Operand::PCOffset(offset) => Some(pc.wrapping_add(offset as u64)),
        _ => None,
    }
}

fn lift_conditional_branch(lifter: &mut Lifter, operands: [Operand; 4], code: u8, pc: u64) -> bool {
    let Some(target) = lifter.target_of(operands[0], pc) else {
        lifter
            .stmts
            .push(Stmt::unsupported("branch target".to_owned()));
        return true;
    };
    let test = lifter.test_code(code);
    // Only a condition the flags here leave open names itself in the branch.
    let cond = Cond::from_code(code).unwrap_or(Cond::Eq);
    lifter.stmts.extend(test.branch(cond, target));
    true
}

fn lift_compare_branch(
    lifter: &mut Lifter,
    operands: [Operand; 4],
    pc: u64,
    non_zero: bool,
) -> bool {
    // `cbz w0` tests only the low half.
    let width = destination(operands[0]).map_or(64, |register| register.width);
    let Some(value) = lifter.operand(operands[0], width) else {
        return true;
    };
    let Some(target) = relative_target(operands[1], pc) else {
        return true;
    };
    lifter.stmts.push(Stmt::Brif {
        cond: if non_zero { Cond::Ne } else { Cond::Eq },
        lhs: value,
        rhs: Expr::constant(0),
        target,
        at: None,
    });
    true
}

fn lift_test_branch(lifter: &mut Lifter, operands: [Operand; 4], pc: u64, non_zero: bool) -> bool {
    let Some(value) = lifter.operand(operands[0], 64) else {
        return true;
    };
    let Some(bit) = immediate(operands[1]) else {
        return true;
    };
    let Some(target) = relative_target(operands[2], pc) else {
        return true;
    };
    let masked = Expr::bin(BinOp::And, value, Expr::constant(1u64 << (bit & 63)));
    lifter.stmts.push(Stmt::Brif {
        cond: if non_zero { Cond::Ne } else { Cond::Eq },
        lhs: masked,
        rhs: Expr::constant(0),
        target,
        at: None,
    });
    true
}

fn lift_instruction(lifter: &mut Lifter, instruction: &Instruction, pc: u64) -> bool {
    if atomic::lift(lifter, instruction)
        || exclusive::lift(lifter, instruction)
        || structures::lift(lifter, instruction)
        || simd::lift(lifter, instruction)
        || system::lift(lifter, instruction)
    {
        return false;
    }
    use a64::Opcode as O;
    let operands = instruction.operands;
    if lift_float(lifter, instruction).is_some()
        || lift_vector(lifter, instruction).is_some()
        || lift_vector_float(lifter, instruction).is_some()
    {
        return false;
    }
    // Only loads and stores handle vector operands past this point.
    let vector_operand = instruction.operands.iter().any(|operand| {
        matches!(
            operand,
            Operand::SIMDRegister(..)
                | Operand::SIMDRegisterElements(..)
                | Operand::SIMDRegisterElementsLane(..)
                | Operand::SIMDRegisterElementsMultipleLane(..)
                | Operand::SIMDRegisterGroup(..)
                | Operand::SIMDRegisterGroupLane(..)
        )
    });
    if vector_operand
        && !matches!(
            instruction.opcode,
            O::LDR | O::LDUR | O::STR | O::STUR | O::LDP | O::STP | O::LDNP | O::STNP
        )
    {
        lifter.stmts.push(Stmt::unsupported(format!(
            "{:?} at 0x{pc:x}",
            instruction.opcode
        )));
        return false;
    }

    match instruction.opcode {
        O::ADD => lift_alu(lifter, operands, BinOp::Add, false),
        O::ADDS => lift_alu(lifter, operands, BinOp::Add, true),
        O::SUB => lift_alu(lifter, operands, BinOp::Sub, false),
        O::SUBS => lift_alu(lifter, operands, BinOp::Sub, true),
        O::AND => lift_alu(lifter, operands, BinOp::And, false),
        O::ANDS => lift_alu(lifter, operands, BinOp::And, true),
        O::ORR => lift_alu(lifter, operands, BinOp::Or, false),
        O::EOR => lift_alu(lifter, operands, BinOp::Xor, false),
        O::BIC => lift_bic(lifter, operands, false),
        O::BICS => lift_bic(lifter, operands, true),
        O::MUL => lift_madd(lifter, operands, false),
        O::UMULH => lift_mul_high(lifter, operands, false),
        O::SMULH => lift_mul_high(lifter, operands, true),
        O::MADD => lift_madd(lifter, operands, true),
        O::CSEL => lift_csel(lifter, operands),
        O::CSINC | O::CSINV | O::CSNEG => lift_cs_family(lifter, operands, instruction.opcode),
        O::MSUB => lift_msub(lifter, operands),
        O::UMADDL => {
            lift_long_multiply(
                lifter,
                operands,
                Signedness::Unsigned,
                /* subtract */ false,
            )
        }
        O::SMADDL => lift_long_multiply(
            lifter,
            operands,
            Signedness::Signed,
            /* subtract */ false,
        ),
        O::UMSUBL => {
            lift_long_multiply(
                lifter,
                operands,
                Signedness::Unsigned,
                /* subtract */ true,
            )
        }
        O::SMSUBL => lift_long_multiply(
            lifter,
            operands,
            Signedness::Signed,
            /* subtract */ true,
        ),
        O::CCMP => lift_conditional_compare(lifter, operands, false),
        O::CCMN => lift_conditional_compare(lifter, operands, true),
        O::ADC => lift_with_carry(
            lifter,
            operands,
            /* subtract */ false,
            FlagUpdate::Preserve,
        ),
        O::ADCS => lift_with_carry(lifter, operands, /* subtract */ false, FlagUpdate::Set),
        O::SBC => lift_with_carry(
            lifter,
            operands,
            /* subtract */ true,
            FlagUpdate::Preserve,
        ),
        O::SBCS => lift_with_carry(lifter, operands, /* subtract */ true, FlagUpdate::Set),
        O::BFM => lift_bitfield_insert(lifter, operands),
        O::MOVZ => lift_mov(lifter, operands, false),
        O::MOVN => lift_mov(lifter, operands, true),
        O::MOVK => lift_movk(lifter, operands),
        O::UBFM => lift_bitfield(lifter, operands, false),
        O::SBFM => lift_bitfield(lifter, operands, true),
        O::LSLV => lift_variable_shift(lifter, operands, a64::ShiftStyle::LSL),
        O::LSRV => lift_variable_shift(lifter, operands, a64::ShiftStyle::LSR),
        O::ASRV => lift_variable_shift(lifter, operands, a64::ShiftStyle::ASR),
        O::RORV => lift_variable_shift(lifter, operands, a64::ShiftStyle::ROR),
        O::EXTR => lift_extract(lifter, operands),
        O::ORN => lift_inverted(lifter, operands, BinOp::Or),
        O::EON => lift_inverted(lifter, operands, BinOp::Xor),
        O::REV => lift_reverse(lifter, operands, None),
        O::CLZ | O::CLS | O::RBIT => lift_count(lifter, operands, instruction.opcode),
        O::REV16 => lift_reverse(lifter, operands, Some(2)),
        O::REV32 => lift_reverse(lifter, operands, Some(4)),
        O::LDR | O::LDRAA | O::LDRAB => lift_load(lifter, operands, O::LDR, pc),
        O::LDRB => lift_load(lifter, operands, O::LDRB, pc),
        O::LDRH => lift_load(lifter, operands, O::LDRH, pc),
        O::LDRSB => lift_load(lifter, operands, O::LDRSB, pc),
        O::LDRSH => lift_load(lifter, operands, O::LDRSH, pc),
        O::LDRSW => lift_load(lifter, operands, O::LDRSW, pc),
        O::STR => lift_store(lifter, operands, O::STR),
        O::STRB => lift_store(lifter, operands, O::STRB),
        O::STRH => lift_store(lifter, operands, O::STRH),
        // The unscaled forms differ only in how the offset is encoded.
        O::LDUR => lift_load(lifter, operands, O::LDR, pc),
        O::LDURB => lift_load(lifter, operands, O::LDRB, pc),
        O::LDURH => lift_load(lifter, operands, O::LDRH, pc),
        O::LDURSB => lift_load(lifter, operands, O::LDRSB, pc),
        O::LDURSH => lift_load(lifter, operands, O::LDRSH, pc),
        O::LDURSW => lift_load(lifter, operands, O::LDRSW, pc),
        O::STUR => lift_store(lifter, operands, O::STR),
        O::STURB => lift_store(lifter, operands, O::STRB),
        O::STURH => lift_store(lifter, operands, O::STRH),
        O::SDIV => lift_alu(lifter, operands, BinOp::DivS, false),
        O::UDIV => lift_alu(lifter, operands, BinOp::DivU, false),
        O::LDP | O::LDNP => lift_pair(
            lifter,
            operands,
            MemoryAccess::Load,
            /* signed */ false,
        ),
        O::LDPSW => lift_pair(lifter, operands, MemoryAccess::Load, /* signed */ true),
        O::STP | O::STNP => lift_pair(
            lifter,
            operands,
            MemoryAccess::Store,
            /* signed */ false,
        ),
        O::B => {
            let target = lifter.target_of(operands[0], pc);
            // In an object a branch to itself is an unresolved reference to
            // another function; lift it as a tail call. In a linked image it
            // is an endless loop.
            if target == Some(pc) && lifter.image.relocatable {
                lifter
                    .stmts
                    .extend(tail_call(lifter.image, lifter.summaries, None));
                return true;
            }
            // Whether a branch out of the function is a tail call is
            // decided once its blocks are known.
            lifter.stmts.push(Stmt::Br { target, at: None });
            return true;
        }
        O::Bcc(code) => return lift_conditional_branch(lifter, operands, code, pc),
        O::CBZ => return lift_compare_branch(lifter, operands, pc, false),
        O::CBNZ => return lift_compare_branch(lifter, operands, pc, true),
        O::TBZ => return lift_test_branch(lifter, operands, pc, false),
        O::TBNZ => return lift_test_branch(lifter, operands, pc, true),
        O::BR | O::BRAA | O::BRAAZ | O::BRAB | O::BRABZ => {
            if let Some(target) = lifter.operand(operands[0], 64) {
                lifter.stmts.push(Stmt::BrIndirect { target, at: None });
            }
            return true;
        }
        O::BLR | O::BLRAA | O::BLRAAZ | O::BLRAB | O::BLRABZ => {
            // A call leaves the flags undefined.
            lifter.last_compare = None;
            if let Some(through) = lifter.operand(operands[0], 64) {
                // `blr x30` jumps to the address x30 held before the link.
                let through = if matches!(through, Expr::Reg { index: LR, .. }) {
                    lifter.hold(through)
                } else {
                    through
                };
                link(lifter, pc);
                lifter.stmts.push(super::call_through_as(
                    CallKind::Invoke,
                    lifter.image,
                    through,
                    lifter.indirect,
                ));
            }
        }
        O::BL => {
            let target = lifter.target_of(operands[0], pc);
            // An outlined sequence runs as part of its caller: it reads and
            // leaves flags and registers no call would.
            if let Some(body) = target.and_then(|target| outlined_body(lifter.image, target)) {
                link(lifter, pc);
                for step in &body {
                    Machine::step(lifter, &step.instruction, step.pc);
                }
                return false;
            }
            lifter.last_compare = None;
            link(lifter, pc);
            let made = call(CallKind::Invoke, lifter.image, lifter.summaries, target);
            lifter.stmts.push(made);
            if target.is_some_and(|target| (lifter.summaries)(target).noreturn) {
                lifter.stmts.push(Stmt::Trap { at: None });
                return true;
            }
            if let Some(target) = target {
                lifter
                    .stmts
                    .extend(super::stack_results(lifter.image, lifter.summaries, target));
            }
        }
        O::BRK | O::UDF => {
            lifter.stmts.push(Stmt::Trap { at: None });
            return true;
        }
        O::RET | O::RETAA | O::RETAB => {
            let value = Lifter::read_reg(0, 64);
            lifter.stmts.push(Stmt::Ret { value, at: None });
            return true;
        }
        O::ADRP => {
            if let (Some(dest), Operand::PCOffset(offset)) = (destination(operands[0]), operands[1])
            {
                let page = pc & !0xfff;
                let value = Expr::constant(page.wrapping_add(offset as u64));
                lifter.assign(dest, value);
            }
        }
        O::ADR => {
            if let (Some(dest), Operand::PCOffset(offset)) = (destination(operands[0]), operands[1])
            {
                let value = Expr::constant(pc.wrapping_add(offset as u64));
                lifter.assign(dest, value);
            }
        }
        // Pointers hold valid addresses without authentication codes in this model.
        // Signing, authentication and stripping therefore preserve their values.
        O::PACIA
        | O::PACIB
        | O::PACDA
        | O::PACDB
        | O::AUTIA
        | O::AUTIB
        | O::AUTDA
        | O::AUTDB
        | O::PACIZA
        | O::PACIZB
        | O::PACDZA
        | O::PACDZB
        | O::AUTIZA
        | O::AUTIZB
        | O::AUTDZA
        | O::AUTDZB
        | O::PACIASP
        | O::PACIAZ
        | O::PACIA1716
        | O::PACIBSP
        | O::PACIBZ
        | O::PACIB1716
        | O::AUTIASP
        | O::AUTIAZ
        | O::AUTIA1716
        | O::AUTIBSP
        | O::AUTIBZ
        | O::AUTIB1716
        | O::XPACI
        | O::XPACD
        | O::XPACLRI
        | O::HINT => {}
        O::CRC32B
        | O::CRC32H
        | O::CRC32W
        | O::CRC32X
        | O::CRC32CB
        | O::CRC32CH
        | O::CRC32CW
        | O::CRC32CX => {
            let (castagnoli, bits) = match instruction.opcode {
                O::CRC32B => (false, 8),
                O::CRC32H => (false, 16),
                O::CRC32W => (false, 32),
                O::CRC32X => (false, 64),
                O::CRC32CB => (true, 8),
                O::CRC32CH => (true, 16),
                O::CRC32CW => (true, 32),
                _ => (true, 64),
            };
            if let (Some(dest), Some(crc), Some(data)) = (
                destination(operands[0]),
                lifter.operand(operands[1], 32),
                lifter.operand(operands[2], bits.max(32)),
            ) {
                let value = Expr::apply(Operation::Crc32 { castagnoli, bits }, vec![crc, data]);
                lifter.assign(dest, value);
            }
        }
        // The kernel's call: its number and arguments in registers.
        O::SVC
            if matches!(
                operands[0],
                Operand::Immediate(0) | Operand::Imm16(0) | Operand::Imm64(0)
            ) =>
        {
            lifter.stmts.push(Stmt::Call {
                kind: CallKind::Syscall,
                target: None,
                through: None,
                convention: velk_types::types::Convention::SyscallArm,
                args: None,
                // The kernel reads no floating-point register.
                floats_named: true,
                abi: None,
                clobbers: None,
                outputs: velk_ir::ir::fallback_call_outputs(
                    velk_types::types::Convention::SyscallArm,
                    None,
                ),
                via: None,
                at: None,
            })
        }
        other => {
            lifter
                .stmts
                .push(Stmt::unsupported(format!("{other:?} at 0x{pc:x}")));
        }
    }
    false
}

/// The most instructions of an outlined sequence written into its caller.
const OUTLINED_LIMIT: usize = 32;

/// The instructions of the outlined sequence at `address`, without the
/// return that ends it: the compiler moved them out of several functions
/// and calls them with whatever registers and flags they need. Only a
/// sequence named as one, with no branch or call in it, is taken.
fn outlined_body(
    image: &velk_loader::loader::Image,
    address: u64,
) -> Option<Vec<Decoded<Instruction>>> {
    use a64::Opcode as O;
    let Some(function) = image.functions.get(&address) else {
        return None;
    };
    let named = function.name.iter().chain(&function.aliases).any(|name| {
        name.trim_start_matches('_')
            .starts_with("OUTLINED_FUNCTION_")
    });
    let Some(size) = function.size else {
        return None;
    };
    if !named || function.size_estimated || size == 0 || size > (OUTLINED_LIMIT as u64 + 1) * 4 {
        return None;
    }
    let Some(bytes) = image.read_vaddr(address, size) else {
        return None;
    };
    // The sequence returns through the link register.
    if !bytes.ends_with(&0xd65f_03c0u32.to_le_bytes()) {
        return None;
    }
    let (mut body, stop) = decode(bytes, address);
    if stop.is_some() || body.len() as u64 * 4 != size {
        return None;
    }
    body.pop();
    let straight = body.iter().all(|step| {
        !matches!(
            step.instruction.opcode,
            O::B | O::Bcc(_)
                | O::BL
                | O::BLR
                | O::BR
                | O::CBZ
                | O::CBNZ
                | O::TBZ
                | O::TBNZ
                | O::RET
                | O::RETAA
                | O::RETAB
                | O::BRK
                | O::UDF
                | O::SVC
        )
    });
    straight.then_some(body)
}

fn branch_target(instruction: &Instruction, pc: u64) -> Option<u64> {
    use a64::Opcode as O;
    match instruction.opcode {
        O::B | O::Bcc(_) | O::BL => relative_target(instruction.operands[0], pc),
        O::CBZ | O::CBNZ => relative_target(instruction.operands[1], pc),
        O::TBZ | O::TBNZ => relative_target(instruction.operands[2], pc),
        _ => None,
    }
}

/// Gives a write to a system register the register its word names. The
/// decoder reads four of the five bits, so `msr dit, xzr` came out as
/// writing x15.
pub fn written_register(word: &[u8], instruction: &mut Instruction) {
    if instruction.opcode == a64::Opcode::MSR
        && let Operand::Register(_, register) = &mut instruction.operands[1]
        && let Some(first) = word.first()
    {
        *register = u16::from(first & 31);
    }
}

/// The undefined instruction Go writes where control never arrives.
const GO_UNDEFINED: u32 = 0xbea7_1700;

pub(super) fn decode(bytes: &[u8], addr: u64) -> (Vec<Decoded<Instruction>>, Option<String>) {
    let mut reader = ReaderBuilder::<u64, u8>::read_at(bytes, 0);
    let decoder = a64::InstDecoder::default();
    let count = bytes.len() / 4;
    let mut decoded = Vec::new();
    let mut pc = addr;
    for _ in 0..count {
        let Some(next) = pc.checked_add(4) else {
            return (
                decoded,
                Some(format!("instruction address overflows at 0x{pc:x}")),
            );
        };
        match decoder.decode(&mut reader) {
            Ok(mut instruction) => {
                if let Some(word) = bytes.get((pc - addr) as usize..(next - addr) as usize) {
                    written_register(word, &mut instruction);
                }
                decoded.push(Decoded {
                    pc,
                    next,
                    instruction,
                });
            }
            // Go's assembler marks code that is never reached with this
            // word, which no processor decodes: it traps like `udf`.
            Err(_)
                if bytes.get((pc - addr) as usize..(next - addr) as usize)
                    == Some(&GO_UNDEFINED.to_le_bytes()[..])
                    && let Ok(instruction) = decoder
                        .decode(&mut ReaderBuilder::<u64, u8>::read_at(&[0u8; 4][..], 0)) =>
            {
                decoded.push(Decoded {
                    pc,
                    next,
                    instruction,
                });
            }
            Err(error) => {
                return (
                    decoded,
                    Some(format!("undecodable instruction at 0x{pc:x}: {error}")),
                );
            }
        }
        pc = next;
    }
    (decoded, None)
}

impl Machine for Lifter<'_> {
    type Instruction = Instruction;

    fn branch_target(&self, instruction: &Instruction, pc: u64) -> Option<u64> {
        // In an object file a call or jump whose target the linker fills
        // in encodes its own address: its relocation says where it goes.
        if matches!(instruction.opcode, a64::Opcode::B | a64::Opcode::BL)
            && let Some(target) = self.image.relocations.get(&pc)
        {
            return Some(*target);
        }
        branch_target(instruction, pc)
    }

    fn step(&mut self, instruction: &Instruction, pc: u64) -> bool {
        self.incomplete.set(false);
        let first = self.stmts.len();
        let ended = lift_instruction(self, instruction, pc);
        if self.incomplete.get() {
            self.stmts.push(Stmt::unsupported(format!(
                "{:?} operands at 0x{pc:x}",
                instruction.opcode
            )));
        }
        let changed = possibly_written_registers(instruction);
        let mut unsupported = false;
        for stmt in &mut self.stmts[first..] {
            if let Stmt::Unsupported { writes, .. } = stmt {
                unsupported = true;
                if writes.is_none() {
                    *writes = Some(changed.clone());
                }
            }
        }
        let selects = matches!(
            instruction.opcode,
            a64::Opcode::CSEL | a64::Opcode::CSINC | a64::Opcode::CSINV | a64::Opcode::CSNEG
        );
        self.flags_touched |= (unsupported && !selects) || sets_flags(instruction.opcode);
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
        self.last_compare = None;
    }

    /// Other paths may enter a branch target with other flags; flags carry
    /// into it only where every block before it leaves the same kind.
    fn block_split(&mut self) {
        self.last_compare = None;
    }

    fn exit_flags(&self) -> Option<Flags> {
        self.last_compare.clone()
    }

    fn enter_block(&mut self, flags: Option<Flags>) {
        self.last_compare = flags;
        self.flags_touched = false;
    }

    fn flags_touched(&self) -> bool {
        self.flags_touched
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    #[test]
    fn the_undefined_word_of_go_decodes_as_a_trap_and_other_unknown_words_do_not() {
        let (decoded, stop) = super::decode(&0xbea7_1700u32.to_le_bytes(), 0x1000);
        assert!(stop.is_none(), "{stop:?}");
        let [instruction] = decoded.as_slice() else {
            panic!("expected one instruction");
        };
        assert_eq!((instruction.pc, instruction.next), (0x1000, 0x1004));
        assert_eq!(instruction.instruction.opcode, super::a64::Opcode::UDF);
        let (decoded, stop) = super::decode(&0xbea7_1701u32.to_le_bytes(), 0x1000);
        assert!(decoded.is_empty());
        assert!(stop.is_some());
    }

    use velk_arch::arch::aarch64::V0;
    use velk_base::target::Isa;
    use velk_eval::eval::{self, Convention, Outcome, Setup};
    use velk_ir::ir::{FunctionIr, Stmt};
    use velk_loader::loader::Image;

    const RET: u32 = 0xd65f_03c0;

    fn lifted(words: &[u32]) -> FunctionIr {
        let code: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let size = code.len() as u64;
        let program = velk_program::program::Program::new(Image::from_code(Isa::AArch64, 0, code));
        let mut ir = FunctionIr::single_block(Isa::AArch64, Vec::new());
        ir.blocks = crate::lift::lift(&program, 0, size, &HashSet::new()).expect("decoded lift");
        ir
    }

    /// A caller of the sequence at 12, lifted alone: `bl 12; csinc x0, x9,
    /// xzr, ne; ret`, then the sequence `words` under `name`.
    fn calling_a_sequence(name: Option<&str>, words: &[u32]) -> FunctionIr {
        let caller = [0x9400_0003, 0x9a9f_1520, RET];
        let code: Vec<_> = caller
            .iter()
            .chain(words)
            .flat_map(|word| word.to_le_bytes())
            .collect();
        let mut program =
            velk_program::program::Program::new(Image::from_code(Isa::AArch64, 0, code));
        program.image.functions.insert(
            12,
            velk_loader::loader::Function {
                addr: 12,
                size: Some(words.len() as u64 * 4),
                size_estimated: false,
                name: name.map(str::to_owned),
                aliases: Vec::new(),
                library: None,
                sources: Vec::new(),
            },
        );
        let mut ir = FunctionIr::single_block(Isa::AArch64, Vec::new());
        ir.blocks = crate::lift::lift(&program, 0, 12, &HashSet::new()).expect("decoded lift");
        ir
    }

    fn calls(ir: &FunctionIr) -> usize {
        ir.blocks
            .iter()
            .flat_map(|block| &block.stmts)
            .filter(|stmt| matches!(stmt, Stmt::Call { .. }))
            .count()
    }

    #[test]
    fn a_named_outlined_sequence_runs_in_its_caller_with_its_flags_and_registers() {
        // cmp x0, #0; csel x9, xzr, x1, eq; ret
        let sequence = [0xf100_001f, 0x9a81_03e9, RET];
        let ir = calling_a_sequence(Some("_OUTLINED_FUNCTION_0"), &sequence);
        assert_eq!(calls(&ir), 0, "{}", ir.render());
        assert!(!ir.render().contains("unsupported"), "{}", ir.render());
        for (x0, x1, expected) in [(0u64, 7u64, 1u64), (5, 7, 7), (u64::MAX, 0, 0)] {
            let registers = [(0, x0), (1, x1)];
            match eval::run(&ir, &setup(&registers)) {
                Outcome::Return { value, .. } => assert_eq!(value, expected, "{x0} {x1}"),
                other => panic!("{other:?}\n{}", ir.render()),
            }
        }
    }

    #[test]
    fn other_callees_stay_calls() {
        let sequence = [0xf100_001f, 0x9a81_03e9, RET];
        // No name says the callee is an outlined sequence.
        assert_eq!(calls(&calling_a_sequence(None, &sequence)), 1);
        assert_eq!(calls(&calling_a_sequence(Some("compare"), &sequence)), 1);
        // A branch inside, `b .+8`, or an end that is no return.
        let branching = [0xf100_001f, 0x1400_0002, 0x9a81_03e9, RET];
        assert_eq!(
            calls(&calling_a_sequence(
                Some("_OUTLINED_FUNCTION_0"),
                &branching
            )),
            1
        );
        let unfinished = [0xf100_001f, 0x9a81_03e9];
        assert_eq!(
            calls(&calling_a_sequence(
                Some("_OUTLINED_FUNCTION_0"),
                &unfinished
            )),
            1
        );
    }

    #[test]
    fn arm64_literal_loads_use_the_instruction_address_and_load_width() {
        const REGION: u64 = 0x3000_0000_0000;
        for (word, expected) in [
            (0x18000040u32, 0x80000001u64),
            (0x58000040, 0x1234567880000001),
            (0x98000040, 0xffffffff80000001),
        ] {
            let bytes = [word.to_le_bytes(), 0xd65f03c0u32.to_le_bytes()].concat();
            let program =
                velk_program::program::Program::new(Image::from_code(Isa::AArch64, REGION, bytes));
            let mut ir = FunctionIr::single_block(Isa::AArch64, vec![]);
            ir.name = Some("literal_load".into());
            ir.blocks = crate::lift::lift(&program, REGION, 8, &Default::default()).unwrap();
            let code = velk_render::render::render(&ir, &[], &Default::default(), &[]);
            assert!(!code.contains("unsupported"), "{code}");
            assert!(code.contains("0x300000000008"), "{code}");
            crate::lift::atomic_tests::compile_run(
                &format!(
                    "#define _GNU_SOURCE\n#include <stdint.h>\n#include <sys/mman.h>\n{code}\nint main(void) {{ void *p = mmap((void *)0x{REGION:x}ULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0); if (p == MAP_FAILED) return 2; *(uint64_t *)((char *)p + 8) = 0x1234567880000001ULL; return literal_load() != 0x{expected:x}ULL; }}"
                ),
                &format!("literal_{word:x}"),
            );
        }
    }

    fn setup(registers: &[(u16, u64)]) -> Setup<'_> {
        Setup {
            seed: 0,
            convention: Convention {
                arguments: &[],
                clobbered: &[],
            },
            registers,
            memory: &[],
            step_limit: 100,
        }
    }

    fn edge(bits: u8, index: usize) -> u64 {
        let limit = 1i64 << (bits - 1);
        let values = [
            -limit,
            -limit + 1,
            -limit / 2,
            -1,
            0,
            1,
            limit / 2,
            limit - 2,
            limit - 1,
        ];
        values[index % values.len()] as u64 & ((1u64 << bits) - 1)
    }

    #[derive(Clone, Copy)]
    enum TestOperand {
        Second,
        First,
    }

    fn fill(
        registers: &mut [(u16, u64)],
        number: u16,
        bits: u8,
        full: bool,
        row: usize,
        second: TestOperand,
    ) {
        let second = matches!(second, TestOperand::Second);
        for half in 0..if full { 2 } else { 1 } {
            let mut value = 0;
            for lane in 0..64 / usize::from(bits) {
                let position = half * (64 / usize::from(bits)) + lane;
                let index = if second {
                    row / 9 + position * 3
                } else {
                    row % 9 + position
                };
                value |= edge(bits, index) << (lane * usize::from(bits));
            }
            let slot = V0 + 2 * number + half as u16;
            registers
                .iter_mut()
                .find(|(index, _)| *index == slot)
                .expect("vector slot")
                .1 = value;
        }
    }

    fn product_reference(a: u64, b: u64, bits: u8) -> u64 {
        let mask = (1u64 << bits) - 1;
        let limit = 1i128 << (bits - 1);
        let signed = |value: u64| {
            let value = i128::from(value & mask);
            if value >= limit {
                value - 2 * limit
            } else {
                value
            }
        };
        (0..64 / u32::from(bits)).fold(0, |out, lane| {
            let shift = lane * u32::from(bits);
            let product = 2 * signed(a >> shift) * signed(b >> shift);
            let result = product.div_euclid(1i128 << bits).clamp(-limit, limit - 1);
            out | (result as u64 & mask) << shift
        })
    }

    #[test]
    fn sqdmulh_vectors_match_signed_saturating_products() {
        let mut checked = 0;
        for (bits, full, base) in [
            (16, false, 0x0e60_b400),
            (16, true, 0x4e60_b400),
            (32, false, 0x0ea0_b400),
            (32, true, 0x4ea0_b400),
        ] {
            for (d, n, m) in [
                (0u16, 1u16, 2u16),
                (1, 1, 2),
                (2, 1, 2),
                (0, 1, 1),
                (1, 1, 1),
            ] {
                let word = base | u32::from(m) << 16 | u32::from(n) << 5 | u32::from(d);
                let decoded = super::decode(&word.to_le_bytes(), 0);
                assert!(decoded.1.is_none() && decoded.0.len() == 1, "{word:#010x}");
                assert_eq!(
                    decoded.0[0].instruction.opcode,
                    yaxpeax_arm::armv8::a64::Opcode::SQDMULH
                );
                let ir = lifted(&[word, RET]);
                assert!(
                    !ir.blocks
                        .iter()
                        .flat_map(|block| &block.stmts)
                        .any(|stmt| matches!(stmt, Stmt::Unsupported { .. })),
                    "{}",
                    ir.render()
                );
                for row in 0..if n == m { 9 } else { 81 } {
                    let mut registers: Vec<_> = (0..8u16)
                        .chain(V0..V0 + 64)
                        .map(|index| (index, 0x8877_6655_4433_2211 ^ (u64::from(index) << 32)))
                        .collect();
                    fill(&mut registers, n, bits, full, row, TestOperand::First);
                    if n != m {
                        fill(&mut registers, m, bits, full, row, TestOperand::Second);
                    }
                    let before = |index| {
                        registers
                            .iter()
                            .find(|(slot, _)| *slot == index)
                            .expect("initial slot")
                            .1
                    };
                    let low = product_reference(before(V0 + 2 * n), before(V0 + 2 * m), bits);
                    let high = if full {
                        product_reference(before(V0 + 2 * n + 1), before(V0 + 2 * m + 1), bits)
                    } else {
                        0
                    };
                    let (after, memory) =
                        eval::state_after(&ir, &setup(&registers)).expect("modeled vector result");
                    assert!(memory.is_empty());
                    for &(index, initial) in &registers {
                        let expected = if index == V0 + 2 * d {
                            low
                        } else if index == V0 + 2 * d + 1 {
                            high
                        } else {
                            initial
                        };
                        assert_eq!(
                            after.get(&index).copied().unwrap_or(initial),
                            expected,
                            "word {word:#010x}, row {row}, register {index}"
                        );
                    }
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, 1044);
    }

    #[test]
    fn a_system_register_write_reads_the_register_its_word_names() {
        // msr dit, xzr; msr dit, x16; msr dit, x3
        for (word, expected) in [
            (0xd51b_42bfu32, velk_ir::ir::Expr::constant(0)),
            (0xd51b_42b0, velk_ir::ir::Expr::reg(16, 64)),
            (0xd51b_42a3, velk_ir::ir::Expr::reg(3, 64)),
        ] {
            let ir = lifted(&[word, RET]);
            let written: Vec<_> = ir
                .blocks
                .iter()
                .flat_map(|block| &block.stmts)
                .filter_map(|stmt| match stmt {
                    Stmt::Machine {
                        instruction: velk_ir::ir::MachineInstruction::ArmSystem { write: true, .. },
                        inputs,
                        ..
                    } => Some(inputs.clone()),
                    _ => None,
                })
                .collect();
            assert_eq!(written, [vec![expected]], "word {word:#010x}");
        }
    }

    #[test]
    fn sqdmulh_status_accesses_stay_unsupported_after_optimization() {
        const SQDMULH: u32 = 0x4ea2_b420;
        const MRS: u32 = 0xd53b_4420;
        const MSR: u32 = 0xd51b_4420;
        for words in [
            vec![0xd280_0aa0, SQDMULH, MRS, RET],
            vec![MSR, SQDMULH, MRS, RET],
            vec![SQDMULH, 0x1400_0002, 0xd503_201f, MRS, RET],
        ] {
            let mut ir = lifted(&words);
            for optimized in [false, true] {
                if optimized {
                    crate::passes::optimize(&mut ir, false);
                }
                let statements: Vec<_> = ir.blocks.iter().flat_map(|block| &block.stmts).collect();
                assert!(
                    statements.iter().any(|stmt| matches!(stmt,
                    Stmt::Unsupported { text, writes: Some(writes) , .. }
                    if text.starts_with("MRS") && writes.contains(&0))),
                    "{}",
                    ir.render()
                );
                if words.contains(&MSR) {
                    assert!(statements.iter().any(|stmt| matches!(stmt,
                        Stmt::Unsupported { text, .. } if text.starts_with("MSR"))));
                }
                assert!(statements.iter().any(|stmt| matches!(stmt,
                    Stmt::Assign { dest, .. } if dest.index == V0)));
                assert_eq!(
                    eval::run(&ir, &setup(&[(0, 0x55)])),
                    Outcome::Unknown("unsupported instruction")
                );
                assert!(crate::ssa::entry_demands(&ir, &[]).is_none());
                let rendered = velk_render::render::render(
                    &ir,
                    &[],
                    &velk_render::render::Symbols::default(),
                    &[],
                );
                assert!(rendered.contains("unsupported: MRS"), "{rendered}");
            }
        }
    }

    #[test]
    fn sqdmulh_scalar_and_indexed_forms_stay_unsupported() {
        for word in [0x5e62_b420, 0x5ea2_b420, 0x0f42_c020, 0x4fa2_c820] {
            let ir = lifted(&[word, RET]);
            assert!(
                ir.blocks
                    .iter()
                    .flat_map(|block| &block.stmts)
                    .any(|stmt| matches!(stmt,
                Stmt::Unsupported { text, .. } if text.starts_with("SQDMULH"))),
                "{}",
                ir.render()
            );
            assert_eq!(
                eval::run(&ir, &setup(&[])),
                Outcome::Unknown("unsupported instruction")
            );
        }
    }

    #[test]
    fn sqdmulh_preserves_a_retained_integer_comparison() {
        for value in [0, 1, u64::MAX] {
            // cmp x0, #0; sqdmulh v0.4s, v1.4s, v2.4s; b.eq true; return 0/1.
            let ir = lifted(&[
                0xf100_001f,
                0x4ea2_b420,
                0x5400_0060,
                0xd280_0000,
                RET,
                0xd280_0020,
                RET,
            ]);
            assert!(
                !ir.blocks
                    .iter()
                    .flat_map(|block| &block.stmts)
                    .any(|stmt| matches!(stmt, Stmt::Unsupported { .. } | Stmt::BrifFlags { .. }))
            );
            let Outcome::Return {
                value: returned, ..
            } = eval::run(&ir, &setup(&[(0, value)]))
            else {
                panic!("modeled comparison");
            };
            assert_eq!(returned, u64::from(value == 0));
        }
    }
    #[test]
    fn scalar_half_immediates_preserve_exact_bits_and_other_registers() {
        let registers: Vec<_> = (0u16..96)
            .map(|index| {
                let value = if index == velk_arch::arch::stack_pointer(Isa::AArch64) {
                    eval::STACK_TOP
                } else {
                    eval::hash(0x5eed, u64::from(index))
                };
                (index, value)
            })
            .collect();
        let mut checked = 0;
        for immediate in 0u32..256 {
            let bit = u64::from(immediate >> 6 & 1);
            let expected = u64::from(immediate >> 7) << 15
                | (bit ^ 1) << 14
                | (bit * 3) << 12
                | u64::from(immediate & 63) << 6;
            for destination in 0u16..32 {
                let word = 0x1ee0_1000 | immediate << 13 | u32::from(destination);
                let ir = lifted(&[word, RET]);
                assert!(
                    !ir.blocks.iter().flat_map(|block| &block.stmts).any(|stmt| {
                        matches!(
                            stmt,
                            Stmt::Unsupported { .. } | Stmt::Call { .. } | Stmt::Store { .. }
                        )
                    }),
                    "{word:#010x}: {}",
                    ir.render()
                );
                let (after, memory) = eval::state_after(&ir, &setup(&registers))
                    .expect("a scalar immediate move has complete integer semantics");
                assert!(memory.is_empty());
                let slot = V0 + 2 * destination;
                for &(index, initial) in &registers {
                    let wanted = if index == slot {
                        expected
                    } else if index == slot + 1 {
                        0
                    } else {
                        initial
                    };
                    assert_eq!(
                        after.get(&index).copied().unwrap_or(initial),
                        wanted,
                        "{word:#010x}, register {index}"
                    );
                }
                checked += 1;
            }
        }
        assert_eq!(checked, 8192);
    }
    #[test]
    fn scalar_half_immediate_rejects_nonencodable_decoded_values() {
        for value in [
            0.0,
            -0.0,
            0.0625,
            32.0,
            1.03125,
            1.1,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
            f64::from_bits(1),
        ] {
            assert!(super::half_immediate(value).is_none(), "{value:?}");
        }
        for (value, bits) in [
            (0.125, 0x3000),
            (-0.125, 0xb000),
            (1.0, 0x3c00),
            (-1.0, 0xbc00),
            (1.0625, 0x3c40),
            (31.0, 0x4fc0),
        ] {
            assert_eq!(super::half_immediate(value), Some(bits), "{value:?}");
        }
    }

    #[test]
    fn scalar_half_immediate_does_not_enable_other_half_operations() {
        use yaxpeax_arm::armv8::a64::Opcode;

        for (word, opcode) in [
            (0x1ee2_2820u32, Opcode::FADD),
            (0x1ee2_4020, Opcode::FCVT),
            (0x0f03_fe00, Opcode::FMOV),
        ] {
            let (decoded, issue) = super::decode(&word.to_le_bytes(), 0);
            assert!(issue.is_none(), "{word:#010x}: {issue:?}");
            assert_eq!(decoded.len(), 1);
            assert_eq!(decoded[0].instruction.opcode, opcode, "{word:#010x}");
            let mut ir = lifted(&[word, RET]);
            for optimized in [false, true] {
                if optimized {
                    crate::passes::optimize(&mut ir, false);
                }
                assert!(
                    ir.blocks
                        .iter()
                        .flat_map(|block| &block.stmts)
                        .any(|stmt| matches!(stmt, Stmt::Unsupported { .. })),
                    "{word:#010x}, optimized={optimized}: {}",
                    ir.render()
                );
                assert!(matches!(eval::run(&ir, &setup(&[])), Outcome::Unknown(_)));
            }
        }
    }

    mod half_immediate_decoder {
        use yaxpeax_arch::{Decoder, ReaderBuilder};
        use yaxpeax_arm::armv8::a64::{InstDecoder, Opcode, Operand, SIMDSizeCode};

        #[test]
        fn scalar_half_immediate_decodes_every_constant_and_destination() {
            let mut checked = 0;
            for immediate in 0u32..256 {
                let exponent = if immediate & 0x40 == 0 { 0x400 } else { 0x3fc }
                    | u64::from(immediate >> 4 & 3);
                let expected = u64::from(immediate >> 7) << 63
                    | exponent << 52
                    | u64::from(immediate & 15) << 48;
                for destination in 0u16..32 {
                    let word = 0x1ee0_1000 | immediate << 13 | u32::from(destination);
                    let bytes = word.to_le_bytes();
                    let mut reader = ReaderBuilder::<u64, u8>::read_from(&bytes[..]);
                    let decoded = InstDecoder::default()
                        .decode(&mut reader)
                        .unwrap_or_else(|error| panic!("{word:#010x}: {error}"));
                    assert_eq!(decoded.opcode, Opcode::FMOV, "{word:#010x}");
                    assert!(
                        matches!(decoded.operands[0], Operand::SIMDRegister(SIMDSizeCode::H, number) if number == destination)
                    );
                    let Operand::ImmediateDouble(value) = decoded.operands[1] else {
                        panic!("{word:#010x}: {:?}", decoded.operands);
                    };
                    assert_eq!(value.to_bits(), expected, "{word:#010x}");
                    assert!(
                        decoded.operands[2..]
                            .iter()
                            .all(|operand| matches!(operand, Operand::Nothing))
                    );
                    checked += 1;
                }
            }
            assert_eq!(checked, 8192);
        }
    }

    fn precise_calls(ir: &mut FunctionIr, changed: &[u16]) {
        let mut registers = velk_types::types::Registers::default();
        for register in changed {
            registers.insert(*register);
        }
        for stmt in ir.blocks.iter_mut().flat_map(|block| &mut block.stmts) {
            if let Stmt::Call { clobbers, .. } = stmt {
                *clobbers = Some(registers);
            }
        }
    }

    #[test]
    fn decoded_bl_defines_original_next_pc_before_a_preserving_leaf() {
        let mut ir = lifted(&[0x9400_0008, 0xaa1e_03e0, RET]);
        precise_calls(&mut ir, &[]);
        let statements = &ir.blocks[0].stmts;
        let call = statements
            .iter()
            .position(|stmt| matches!(stmt, Stmt::Call { .. }))
            .unwrap();
        assert!(matches!(
            statements[call - 1],
            Stmt::Assign {
                dest: velk_ir::ir::RegRef {
                    index: 30,
                    width: 64
                },
                value: velk_ir::ir::Expr::Const(4),
                ..
            }
        ));
        assert!(matches!(
            statements[call],
            Stmt::Call {
                kind: velk_types::types::CallKind::Invoke,
                target: Some(32),
                ..
            }
        ));
        assert!(!statements[call].call_clobbers().contains(&30));
        let Outcome::Return { value, calls, .. } = eval::run(&ir, &setup(&[(30, 0x9876)])) else {
            panic!("modeled BL");
        };
        assert_eq!(value, 4);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].target, Some(32));
    }

    #[test]
    fn decoded_blr_x30_captures_old_target_before_link_definition_once() {
        let mut ir = lifted(&[0xd63f_03c0, 0xaa1e_03e0, RET]);
        precise_calls(&mut ir, &[]);
        let statements = &ir.blocks[0].stmts;
        let call = statements
            .iter()
            .position(|stmt| matches!(stmt, Stmt::Call { .. }))
            .unwrap();
        assert!(matches!(
            statements[call - 2],
            Stmt::Assign {
                dest: velk_ir::ir::RegRef {
                    index: velk_ir::ir::EXCHANGE,
                    width: 64
                },
                value: velk_ir::ir::Expr::Reg {
                    index: 30,
                    width: 64
                },
                ..
            }
        ));
        assert!(matches!(
            statements[call - 1],
            Stmt::Assign {
                dest: velk_ir::ir::RegRef {
                    index: 30,
                    width: 64
                },
                value: velk_ir::ir::Expr::Const(4),
                ..
            }
        ));
        assert!(matches!(
            statements[call],
            Stmt::Call {
                through: Some(velk_ir::ir::Expr::Reg {
                    index: velk_ir::ir::EXCHANGE,
                    width: 64
                }),
                ..
            }
        ));
        let Outcome::Return { value, calls, .. } = eval::run(&ir, &setup(&[(30, 0x8765)])) else {
            panic!("modeled BLR");
        };
        assert_eq!(value, 4);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].target, Some(0x8765));
    }

    #[test]
    fn decoded_blr_other_register_defines_link_without_an_unneeded_snapshot() {
        let mut ir = lifted(&[0xd63f_0000, 0xaa1e_03e0, RET]);
        precise_calls(&mut ir, &[]);
        assert!(!ir.blocks.iter().flat_map(|block| &block.stmts).any(
            |stmt| matches!(stmt, Stmt::Assign { dest, .. } if dest.index == velk_ir::ir::EXCHANGE)
        ));
        let Outcome::Return { value, calls, .. } =
            eval::run(&ir, &setup(&[(0, 0x7654), (30, 0x9999)]))
        else {
            panic!("modeled BLR");
        };
        assert_eq!(value, 4);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].target, Some(0x7654));
    }

    #[test]
    fn callee_link_clobbers_are_separate_from_the_decoded_link_definition() {
        for precise in [false, true] {
            let mut ir = lifted(&[0x9400_0008, 0xaa1e_03e0, RET]);
            if precise {
                precise_calls(&mut ir, &[30]);
            }
            let call = ir
                .blocks
                .iter()
                .flat_map(|block| &block.stmts)
                .find(|stmt| matches!(stmt, Stmt::Call { .. }))
                .unwrap();
            assert!(call.call_clobbers().contains(&30));
            assert!(
                velk_ir::ir::visit::statement_registers(call)
                    .0
                    .contains(&30)
            );
            assert!(
                !call
                    .preserved_output_sources()
                    .iter()
                    .any(|(_, register)| *register == 30)
            );
            let Outcome::Return { value, .. } = eval::run(&ir, &setup(&[(30, 0x9876)])) else {
                panic!("modeled BL");
            };
            assert_eq!(value, 0);
        }
    }

    #[test]
    fn branches_and_system_calls_write_no_link_value() {
        for words in [&[0xd61f_03c0][..], &[0xd400_0001, RET][..]] {
            let ir = lifted(words);
            assert!(
                !ir.blocks
                    .iter()
                    .flat_map(|block| &block.stmts)
                    .any(|stmt| matches!(stmt, Stmt::Assign { dest, .. } if dest.index == 30))
            );
        }
    }
}
