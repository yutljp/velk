//! The inputs the behavior checks run a function on: argument registers
//! with small, boundary and hashed values, in the calling convention of the
//! image's code, and the state Go code expects on entry.

use super::{Convention, Setup, hash};
use velk_base::target::{Format, Isa};
use velk_loader::loader::Image;
use velk_types::types::CType;

pub const TRIALS: u64 = 12;
pub const STEP_LIMIT: usize = 20_000;
const BOUNDARY_VALUES: [u64; 10] = [
    0,
    1,
    2,
    7,
    u64::MAX,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ffff,
    0x8000_0000_0000_0000,
    0x7fff_ffff_ffff_ffff,
];

/// Go keeps the current goroutine in r14, and every function first compares
/// the stack pointer with the goroutine's stack guard; a zero guard always passes.
const GO_GOROUTINE_ADDRESS: u64 = 0x5000_0000;
const GO_STACK_GUARD: u64 = 0x10;
const R14: u16 = 14;

pub fn initial_memory(image: &Image) -> Vec<(u64, u64)> {
    if image.go {
        return vec![(GO_GOROUTINE_ADDRESS + GO_STACK_GUARD, 0)];
    }
    // A MIPS image's global offset table holds what the image gives it:
    // the passes read its fixed entries as constants.
    if image.isa == Isa::Mips32
        && let Some(table) = image.sections.iter().find(|section| section.name == ".got")
        && let Some(bytes) = image.read_vaddr(table.vaddr, table.size)
    {
        return bytes
            .chunks(8)
            .enumerate()
            .map(|(index, chunk)| {
                let mut word = [0; 8];
                word[..chunk.len()].copy_from_slice(chunk);
                // The interpreter stores each in the image's byte order.
                let value = if image.byte_order() == Some(object::Endianness::Big) {
                    u64::from_be_bytes(word)
                } else {
                    u64::from_le_bytes(word)
                };
                (table.vaddr + index as u64 * 8, value)
            })
            .collect();
    }
    Vec::new()
}

/// The calling convention of the image's code.
pub fn convention(image: &Image) -> Convention<'static> {
    match image.isa {
        Isa::Arm32 => Convention {
            arguments: &[0, 1, 2, 3],
            clobbered: &[0, 1, 2, 3, 12, 14],
        },
        Isa::AArch64 => Convention {
            arguments: &[0, 1, 2, 3, 4, 5, 6, 7],
            clobbered: &[
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
            ],
        },
        // Go's internal ABI: everything but rsp, rbp, r14 (the goroutine) and r15.
        Isa::X86_64 if image.go => Convention {
            arguments: &[0, 3, 1, 7, 6, 8, 9, 10, 11],
            clobbered: &[0, 1, 2, 3, 6, 7, 8, 9, 10, 11, 12, 13],
        },
        Isa::X86_64 if matches!(image.format, Format::Pe | Format::Coff) => Convention {
            arguments: &[1, 2, 8, 9],
            clobbered: &[0, 1, 2, 8, 9, 10, 11],
        },
        Isa::X86_64 => Convention {
            arguments: &[7, 6, 2, 1, 8, 9],
            clobbered: &[0, 1, 2, 6, 7, 8, 9, 10, 11],
        },
        Isa::I386 => Convention {
            arguments: &[],
            clobbered: &[0, 1, 2],
        },
        Isa::RiscV64 => Convention {
            arguments: &[0, 1, 2, 3, 4, 5, 6, 7],
            clobbered: &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 27],
        },
        Isa::Mips32 => Convention {
            arguments: &[2, 3, 4, 5],
            clobbered: &[
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 24, 30, 31, 32,
            ],
        },
        Isa::Unsupported => Convention {
            arguments: &[],
            clobbered: &[],
        },
    }
}

pub fn setup<'a>(
    image: &Image,
    trial: u64,
    registers: &'a [(u16, u64)],
    memory: &'a [(u64, u64)],
) -> Setup<'a> {
    Setup {
        seed: trial,
        convention: convention(image),
        registers,
        memory,
        step_limit: STEP_LIMIT,
    }
}

/// Argument registers for one trial. A third of the trials use small values,
/// so loops over a count finish; the rest use boundary values or hashed ones.
pub fn registers(image: &Image, trial: u64) -> Vec<(u16, u64)> {
    convention(image)
        .arguments
        .iter()
        .enumerate()
        .map(|(position, register)| {
            let pick = hash(trial, position as u64);
            let value = match trial % 3 {
                0 => pick % 16,
                1 => BOUNDARY_VALUES[pick as usize % BOUNDARY_VALUES.len()],
                _ => pick,
            };
            // The MIPS lifter keeps each 32-bit register zero-extended.
            let value = if image.isa == Isa::Mips32 {
                value & 0xffff_ffff
            } else {
                value
            };
            (*register, value)
        })
        .chain(entry_state(image))
        .collect()
}

/// The registers Go code expects set on entry: r14 holds the goroutine,
/// and on x86-64 xmm15 is zero.
pub fn entry_state(image: &Image) -> Vec<(u16, u64)> {
    let goroutine = image.go.then_some((R14, GO_GOROUTINE_ADDRESS));
    let zero = (image.go && image.isa == Isa::X86_64)
        .then_some([
            (velk_arch::arch::x86::XMM0 + 30, 0),
            (velk_arch::arch::x86::XMM0 + 31, 0),
        ])
        .into_iter()
        .flatten();
    goroutine.into_iter().chain(zero).collect()
}

/// The first core register of a logical integer parameter held in two
/// registers: on ARM32 one of r0 to r3, on MIPS one of a0 to a3.
#[must_use]
pub fn register_pair(
    ir: &velk_ir::ir::FunctionIr,
    param: &velk_types::types::Param,
) -> Option<u16> {
    let first = velk_analysis::lift::pairs32::PARAMETER_BASE;
    let registers = match ir.isa {
        Isa::Arm32 => first..first + 4,
        Isa::Mips32 => first + 2..first + 6,
        _ => return None,
    };
    if registers.contains(&param.index) && velk_analysis::lift::pairs32::wide(&param.ty) {
        Some(param.index - first)
    } else {
        None
    }
}

/// Joins the physical input words of an ARM32 logical integer parameter.
#[must_use]
pub fn pair_input(register: u16, registers: &[(u16, u64)], seed: u64, high_first: bool) -> u64 {
    let word = |index| {
        registers
            .iter()
            .find(|(register, _)| *register == index)
            .map_or_else(
                || hash(seed, 0x1_0000 + u64::from(index)),
                |(_, value)| *value,
            )
            & 0xffff_ffff
    };
    let second = register.checked_add(1).map_or(0, word);
    if high_first {
        second | word(register) << 32
    } else {
        word(register) | second << 32
    }
}

#[must_use]
pub fn return_bits(return_type: &CType) -> Option<u32> {
    match return_type {
        CType::Void | CType::Function { .. } => None,
        CType::Int { bytes, .. } => Some(u32::from(*bytes) * 8),
        CType::Named(_) => Some(return_type.integer().map_or(64, |(bits, _)| bits)),
        CType::Pointer(_) | CType::Array(_) => Some(64),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_return_widths_include_fixed_width_integer_types() {
        for (name, bits) in [
            ("int32_t", 32),
            ("uint32_t", 32),
            ("int16_t", 16),
            ("int64_t", 64),
            ("long", 64),
            ("unsigned short", 16),
        ] {
            assert_eq!(return_bits(&CType::Named(name.into())), Some(bits));
        }
    }
}
