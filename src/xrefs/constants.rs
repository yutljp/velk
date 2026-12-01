//! Decoded instruction immediates, excluding data and branch displacements.
use crate::deadline::passed;
use crate::error::Result;
use crate::loader::{ArmMode, Image};
use crate::target::Isa;
use iced_x86::{Decoder, DecoderOptions, OpKind};
use serde::Serialize;
use std::time::Instant;
use yaxpeax_arch::{Decoder as _, ReaderBuilder};
use yaxpeax_arm::armv7::{self, Opcode, Operand};
use yaxpeax_arm::armv8::a64;

#[derive(Debug, Serialize)]
pub struct Constant {
    #[serde(serialize_with = "crate::addr::serialize")]
    pub instruction: u64,
    #[serde(serialize_with = "crate::addr::serialize")]
    pub value: u64,
    pub operand: usize,
    #[serde(serialize_with = "crate::addr::serialize_option")]
    pub function: Option<u64>,
}

pub fn search(image: &Image, value: u64, deadline: Option<Instant>) -> Result<Vec<Constant>> {
    scan(image, Some(value), deadline)
}

pub(crate) fn all(image: &Image, deadline: Option<Instant>) -> Result<Vec<Constant>> {
    // These instruction decoders consume little-endian instruction bytes.
    if image.byte_order() != Some(object::Endianness::Little) {
        return Ok(Vec::new());
    }
    scan(image, None, deadline)
}

fn scan(image: &Image, value: Option<u64>, deadline: Option<Instant>) -> Result<Vec<Constant>> {
    let mut result = Vec::new();
    for section in image.sections.iter().filter(|s| s.executable && s.loaded) {
        let Some(bytes) = crate::memory::section_bytes(image, section) else {
            continue;
        };
        let mut add = |instruction, operand, immediate| {
            if value.is_some_and(|value| immediate != value) {
                return;
            }
            let function = image
                .functions
                .range(..=instruction)
                .next_back()
                .filter(|(addr, f)| {
                    instruction
                        < addr.saturating_add(f.size.unwrap_or(crate::analysis::UNKNOWN_SIZE))
                })
                .map(|(addr, _)| *addr);
            result.push(Constant {
                instruction,
                operand,
                value: immediate,
                function,
            });
        };
        match image.isa {
            Isa::I386 | Isa::X86_64 => {
                if let Err(error) = scan_x86(image.isa, bytes, section.vaddr, deadline, &mut add) {
                    return Err(error);
                }
            }
            Isa::AArch64 => {
                if let Err(error) = scan_aarch64(bytes, section.vaddr, deadline, &mut add) {
                    return Err(error);
                }
            }
            Isa::Arm32 => {
                if let Err(error) = scan_arm32(image, bytes, section.vaddr, deadline, &mut add) {
                    return Err(error);
                }
            }
            Isa::RiscV64 => {
                if let Err(error) = scan_riscv64(bytes, section.vaddr, deadline, &mut add) {
                    return Err(error);
                }
            }
            Isa::Mips32 => {
                if let Err(error) = scan_mips32(
                    bytes,
                    section.vaddr,
                    image.byte_order() == Some(object::Endianness::Big),
                    deadline,
                    &mut add,
                ) {
                    return Err(error);
                }
            }
            Isa::Unsupported => {}
        }
    }
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    Ok(result)
}

fn scan_x86(
    isa: Isa,
    bytes: &[u8],
    base: u64,
    deadline: Option<Instant>,
    add: &mut impl FnMut(u64, usize, u64),
) -> Result<()> {
    let bitness = if isa == Isa::I386 { 32 } else { 64 };
    let mut decoder = Decoder::with_ip(bitness, bytes, base, DecoderOptions::NONE);
    let mut count = 0usize;
    while decoder.can_decode() {
        if count.is_multiple_of(1024)
            && let Err(error) = passed(deadline)
        {
            return Err(error);
        }
        count += 1;
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            continue;
        }
        for operand in 0..instruction.op_count() {
            let immediate = match instruction.op_kind(operand) {
                OpKind::Immediate8 => instruction.immediate8() as u64,
                OpKind::Immediate8_2nd => instruction.immediate8_2nd() as u64,
                OpKind::Immediate16 => instruction.immediate16() as u64,
                OpKind::Immediate32 => instruction.immediate32() as u64,
                OpKind::Immediate64 => instruction.immediate64(),
                OpKind::Immediate8to16 => instruction.immediate8to16() as u16 as u64,
                OpKind::Immediate8to32 => instruction.immediate8to32() as u32 as u64,
                OpKind::Immediate8to64 => instruction.immediate8to64() as u64,
                OpKind::Immediate32to64 => instruction.immediate32to64() as u64,
                _ => continue,
            };
            add(instruction.ip(), operand as usize, immediate);
        }
    }
    Ok(())
}

fn scan_aarch64(
    bytes: &[u8],
    base: u64,
    deadline: Option<Instant>,
    add: &mut impl FnMut(u64, usize, u64),
) -> Result<()> {
    let mut reader = ReaderBuilder::<u64, u8>::read_at(bytes, 0);
    let decoder = a64::InstDecoder::default();
    for offset in 0..bytes.len() / 4 {
        if offset.is_multiple_of(1024)
            && let Err(error) = passed(deadline)
        {
            return Err(error);
        }
        let Some(pc) = base.checked_add((offset as u64).saturating_mul(4)) else {
            break;
        };
        let Ok(instruction) = decoder.decode(&mut reader) else {
            continue;
        };
        for (operand, operand_value) in instruction.operands.iter().enumerate() {
            match operand_value {
                a64::Operand::Immediate(immediate) => add(pc, operand, *immediate as u64),
                a64::Operand::Imm64(immediate) => add(pc, operand, *immediate),
                a64::Operand::ImmShift(immediate, shift) => {
                    if let Some(immediate) = (*immediate as u64).checked_shl(*shift as u32) {
                        add(pc, operand, immediate);
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// The immediates of RISC-V instructions other than jumps, branches and
/// memory offsets; an `addi` or `addiw` after the `lui` of its register
/// also gives the constant the two build.
fn scan_riscv64(
    bytes: &[u8],
    base: u64,
    deadline: Option<Instant>,
    add: &mut impl FnMut(u64, usize, u64),
) -> Result<()> {
    use crate::lift::riscv64::decode::{Alu, Op, decode};
    let mut offset = 0usize;
    let mut upper: Option<(u8, i64)> = None;
    let mut count = 0usize;
    while offset + 1 < bytes.len() {
        count += 1;
        if count.is_multiple_of(1024)
            && let Err(error) = passed(deadline)
        {
            return Err(error);
        }
        let Some(pc) = base.checked_add(offset as u64) else {
            break;
        };
        let Some(instruction) = decode(&bytes[offset..]) else {
            upper = None;
            offset += 2;
            continue;
        };
        offset += usize::from(instruction.length);
        let held = upper.take();
        match instruction.op {
            Op::Lui => {
                add(pc, 1, instruction.imm as u64);
                upper = Some((instruction.rd, instruction.imm));
            }
            Op::Immediate { op, word } => {
                add(pc, 2, instruction.imm as u64);
                if op == Alu::Add
                    && let Some((register, high)) = held
                    && register == instruction.rs1
                {
                    let sum = high.wrapping_add(instruction.imm);
                    add(
                        pc,
                        2,
                        if word {
                            u64::from(sum as u32)
                        } else {
                            sum as u64
                        },
                    );
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// The immediates of MIPS instructions other than branches and memory
/// offsets; an `addiu` or `ori` after the `lui` of its register also gives
/// the constant the two build.
fn scan_mips32(
    bytes: &[u8],
    base: u64,
    big: bool,
    deadline: Option<Instant>,
    add: &mut impl FnMut(u64, usize, u64),
) -> Result<()> {
    use crate::lift::mips32::decode::{Alu, Op, decode};
    let mut upper: Option<(u8, i64)> = None;
    for (index, word) in bytes.as_chunks::<4>().0.iter().enumerate() {
        if index.is_multiple_of(1024)
            && let Err(error) = passed(deadline)
        {
            return Err(error);
        }
        let Some(pc) = base.checked_add(index as u64 * 4) else {
            break;
        };
        let held = upper.take();
        let Some(instruction) = decode(word, big) else {
            continue;
        };
        match instruction.op {
            Op::Lui => {
                add(pc, 1, instruction.imm as u64);
                upper = Some((instruction.rt, instruction.imm));
            }
            Op::Immediate(alu) => {
                add(pc, 2, u64::from(instruction.imm as u32));
                if let Some((register, high)) = held
                    && register == instruction.rs
                    && matches!(alu, Alu::Add | Alu::Or)
                {
                    let joined = match alu {
                        Alu::Add => high.wrapping_add(instruction.imm),
                        _ => high | instruction.imm,
                    };
                    add(pc, 2, u64::from(joined as u32));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn scan_arm32(
    image: &Image,
    bytes: &[u8],
    base: u64,
    deadline: Option<Instant>,
    add: &mut impl FnMut(u64, usize, u64),
) -> Result<()> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        if let Err(error) = passed(deadline) {
            return Err(error);
        }
        let Some(pc) = base.checked_add(offset as u64) else {
            break;
        };
        let mode = image.arm_mode(pc);
        if mode == ArmMode::Data {
            offset += 1;
            continue;
        }
        let decoder = armv7::InstDecoder::default()
            .allow_nonconforming(false)
            .with_thumb_mode(mode == ArmMode::Thumb);
        let mut reader = ReaderBuilder::<u32, u8>::read_at(&bytes[offset..], 0);
        let Ok(instruction) = decoder.decode(&mut reader) else {
            offset += if mode == ArmMode::Thumb { 2 } else { 4 };
            continue;
        };
        offset += if instruction.thumb && !instruction.wide {
            2
        } else {
            4
        };
        if matches!(
            instruction.opcode,
            Opcode::B | Opcode::BL | Opcode::BLX | Opcode::CBZ | Opcode::CBNZ | Opcode::IT
        ) {
            continue;
        }
        for (operand, operand_value) in instruction.operands.iter().enumerate() {
            let immediate = match operand_value {
                Operand::Imm12(value) => u64::from(*value),
                Operand::Imm32(value) => u64::from(*value),
                _ => continue,
            };
            let immediate = if instruction.opcode == Opcode::MOVT {
                immediate << 16
            } else {
                immediate
            };
            add(pc, operand, immediate);
        }
    }
    Ok(())
}
