//! Assembly text of a decoded instruction, with the registers' ABI names
//! and the usual shorter spellings (`move`, `nop`, `b`, `beqz`, ...).

use super::decode::{Alu, Branch, Instruction, Op, Trap};

const NAMES: [&str; 32] = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
    "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "fp",
    "ra",
];

pub(crate) fn register_name(register: u8) -> &'static str {
    NAMES[usize::from(register & 31)]
}

fn hex(value: i64) -> String {
    if value < 0 {
        format!("-0x{:x}", value.unsigned_abs())
    } else {
        format!("0x{value:x}")
    }
}

/// The address a branch or jump at `pc` goes to; None for one through a
/// register.
pub(crate) fn target(instruction: &Instruction, pc: u64) -> Option<u64> {
    let slot = pc.wrapping_add(4);
    match instruction.op {
        Op::Branch { .. } => Some(slot.wrapping_add(instruction.imm as u64) & 0xffff_ffff),
        Op::Jump { .. } => Some(slot & 0xf000_0000 | instruction.imm as u64),
        _ => None,
    }
}

pub(crate) fn text(instruction: &Instruction, pc: u64) -> String {
    let Instruction {
        op,
        rs,
        rt,
        rd,
        imm,
        word,
    } = *instruction;
    let r = |register: u8| format!("${}", register_name(register));
    let destination = target(instruction, pc).unwrap_or(0);
    let trapping = word & 1 == 0;
    match op {
        Op::Register(alu) => {
            let name = match alu {
                Alu::Add if trapping => "add",
                Alu::Add => "addu",
                Alu::Sub if trapping => "sub",
                Alu::Sub => "subu",
                Alu::And => "and",
                Alu::Or => "or",
                Alu::Xor => "xor",
                Alu::Nor => "nor",
                Alu::Less => "slt",
                Alu::LessUnsigned => "sltu",
                Alu::ShiftLeft => "sllv",
                Alu::ShiftRight => "srlv",
                Alu::ShiftRightArithmetic => "srav",
                Alu::Rotate => "rotrv",
            };
            match alu {
                Alu::ShiftLeft | Alu::ShiftRight | Alu::ShiftRightArithmetic | Alu::Rotate => {
                    format!("{name} {}, {}, {}", r(rd), r(rt), r(rs))
                }
                Alu::Or | Alu::Add if rt == 0 && !(alu == Alu::Add && trapping) => {
                    format!("move {}, {}", r(rd), r(rs))
                }
                Alu::Sub if rs == 0 => format!(
                    "{} {}, {}",
                    if trapping { "neg" } else { "negu" },
                    r(rd),
                    r(rt)
                ),
                Alu::Nor if rt == 0 => format!("not {}, {}", r(rd), r(rs)),
                _ => format!("{name} {}, {}, {}", r(rd), r(rs), r(rt)),
            }
        }
        Op::Immediate(alu) => {
            let name = match alu {
                Alu::Add if word >> 26 == 8 => "addi",
                Alu::Add => "addiu",
                Alu::Less => "slti",
                Alu::LessUnsigned => "sltiu",
                Alu::And => "andi",
                Alu::Or => "ori",
                _ => "xori",
            };
            format!("{name} {}, {}, {}", r(rt), r(rs), hex(imm))
        }
        Op::Shift(alu) => {
            let name = match alu {
                Alu::ShiftLeft => "sll",
                Alu::ShiftRight => "srl",
                Alu::Rotate => "rotr",
                _ => "sra",
            };
            match (alu, rd, rt, imm) {
                (Alu::ShiftLeft, 0, 0, 0) => "nop".to_owned(),
                (Alu::ShiftLeft, 0, 0, 1) => "ssnop".to_owned(),
                (Alu::ShiftLeft, 0, 0, 3) => "ehb".to_owned(),
                (Alu::ShiftLeft, 0, 0, 5) => "pause".to_owned(),
                _ => format!("{name} {}, {}, {}", r(rd), r(rt), hex(imm)),
            }
        }
        Op::Lui => format!("lui {}, {}", r(rt), hex(imm >> 16)),
        Op::Multiply { signed } => format!(
            "{} {}, {}",
            if signed { "mult" } else { "multu" },
            r(rs),
            r(rt)
        ),
        Op::MultiplyAdd { signed, subtract } => format!(
            "{}{} {}, {}",
            if subtract { "msub" } else { "madd" },
            if signed { "" } else { "u" },
            r(rs),
            r(rt)
        ),
        Op::Divide { signed } => format!(
            "{} $zero, {}, {}",
            if signed { "div" } else { "divu" },
            r(rs),
            r(rt)
        ),
        Op::MultiplyLow => format!("mul {}, {}, {}", r(rd), r(rs), r(rt)),
        Op::MoveFromHi => format!("mfhi {}", r(rd)),
        Op::MoveFromLo => format!("mflo {}", r(rd)),
        Op::MoveToHi => format!("mthi {}", r(rs)),
        Op::MoveToLo => format!("mtlo {}", r(rs)),
        Op::MoveIfZero => format!("movz {}, {}, {}", r(rd), r(rs), r(rt)),
        Op::MoveIfNotZero => format!("movn {}, {}, {}", r(rd), r(rs), r(rt)),
        Op::CountLeadingZeros => format!("clz {}, {}", r(rd), r(rs)),
        Op::CountLeadingOnes => format!("clo {}, {}", r(rd), r(rs)),
        Op::Extract => format!(
            "ext {}, {}, {}, {}",
            r(rt),
            r(rs),
            hex(imm),
            hex(i64::from(rd) + 1)
        ),
        Op::Insert => format!(
            "ins {}, {}, {}, {}",
            r(rt),
            r(rs),
            hex(imm),
            hex(i64::from(rd) + 1 - imm)
        ),
        Op::SignExtendByte => format!("seb {}, {}", r(rd), r(rt)),
        Op::SignExtendHalf => format!("seh {}, {}", r(rd), r(rt)),
        Op::SwapBytesInHalves => format!("wsbh {}, {}", r(rd), r(rt)),
        Op::Load { bytes, signed } => {
            let name = match (bytes, signed) {
                (1, true) => "lb",
                (1, false) => "lbu",
                (2, true) => "lh",
                (2, false) => "lhu",
                _ => "lw",
            };
            format!("{name} {}, {}({})", r(rt), hex(imm), r(rs))
        }
        Op::Store { bytes } => {
            let name = match bytes {
                1 => "sb",
                2 => "sh",
                _ => "sw",
            };
            format!("{name} {}, {}({})", r(rt), hex(imm), r(rs))
        }
        Op::LoadLeft => format!("lwl {}, {}({})", r(rt), hex(imm), r(rs)),
        Op::LoadRight => format!("lwr {}, {}({})", r(rt), hex(imm), r(rs)),
        Op::StoreLeft => format!("swl {}, {}({})", r(rt), hex(imm), r(rs)),
        Op::StoreRight => format!("swr {}, {}({})", r(rt), hex(imm), r(rs)),
        Op::LoadLinked => format!("ll {}, {}({})", r(rt), hex(imm), r(rs)),
        Op::StoreConditional => format!("sc {}, {}({})", r(rt), hex(imm), r(rs)),
        Op::Jump { link } => format!("{} 0x{destination:x}", if link { "jal" } else { "j" }),
        Op::JumpRegister { link } => {
            // Bit 10 asks the processor to clear hazards on the way.
            let hazard = if word & 0x400 == 0 { "" } else { ".hb" };
            match (link, rd) {
                (false, _) => format!("jr{hazard} {}", r(rs)),
                (true, 31) => format!("jalr{hazard} {}", r(rs)),
                (true, _) => format!("jalr{hazard} {}, {}", r(rd), r(rs)),
            }
        }
        Op::Branch { test, likely, link } => {
            let l = if likely { "l" } else { "" };
            match test {
                Branch::Equal if rs == 0 && rt == 0 && !likely => format!("b 0x{destination:x}"),
                Branch::Equal if rt == 0 => format!("beqz{l} {}, 0x{destination:x}", r(rs)),
                Branch::NotEqual if rt == 0 => format!("bnez{l} {}, 0x{destination:x}", r(rs)),
                Branch::Equal => format!("beq{l} {}, {}, 0x{destination:x}", r(rs), r(rt)),
                Branch::NotEqual => format!("bne{l} {}, {}, 0x{destination:x}", r(rs), r(rt)),
                Branch::GreaterEqualZero if link && rs == 0 && !likely => {
                    format!("bal 0x{destination:x}")
                }
                _ => {
                    let name = match test {
                        Branch::LessEqualZero => "blez",
                        Branch::GreaterZero => "bgtz",
                        Branch::LessZero => "bltz",
                        _ => "bgez",
                    };
                    format!(
                        "{name}{}{l} {}, 0x{destination:x}",
                        if link { "al" } else { "" },
                        r(rs)
                    )
                }
            }
        }
        Op::Syscall if imm == 0 => "syscall".to_owned(),
        Op::Syscall => format!("syscall {}", hex(imm)),
        Op::Break => match (imm >> 10, imm & 0x3ff) {
            (0, 0) => "break".to_owned(),
            (first, 0) => format!("break {}", hex(first)),
            (first, second) => format!("break {}, {}", hex(first), hex(second)),
        },
        Op::Trap { test, immediate } => {
            let name = match test {
                Trap::GreaterEqual => "tge",
                Trap::GreaterEqualUnsigned => "tgeu",
                Trap::Less => "tlt",
                Trap::LessUnsigned => "tltu",
                Trap::Equal => "teq",
                Trap::NotEqual => "tne",
            };
            if immediate {
                let name = match test {
                    Trap::GreaterEqualUnsigned => "tgeiu".to_owned(),
                    Trap::LessUnsigned => "tltiu".to_owned(),
                    _ => format!("{name}i"),
                };
                format!("{name} {}, {}", r(rs), hex(imm))
            } else if imm == 0 {
                format!("{name} {}, {}", r(rs), r(rt))
            } else {
                format!("{name} {}, {}, {}", r(rs), r(rt), hex(imm))
            }
        }
        Op::Sync if imm == 0 => "sync".to_owned(),
        Op::Sync => format!("sync {}", hex(imm)),
        Op::ReadHardware => format!("rdhwr {}, ${}", r(rt), rd),
        Op::Other => format!(".word 0x{word:08x}"),
    }
}
