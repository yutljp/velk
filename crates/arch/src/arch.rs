use velk_base::target::Isa;

pub const RETURN: u16 = 0;

/// How far on either side of the stack pointer a function starts with an
/// address is taken to be in the stack.
pub const STACK_SPAN: u64 = 1 << 24;

pub mod x86 {
    /// The word size of the code in bits: 32 or 64.
    #[must_use]
    pub fn bits(isa: super::Isa) -> u32 {
        if isa == super::Isa::I386 { 32 } else { 64 }
    }

    pub const RAX: u16 = 0;
    pub const RDX: u16 = 2;
    pub const RSP: u16 = 4;
    /// The segment bases thread-local storage is addressed through.
    pub const FS_BASE: u16 = 16;
    pub const GS_BASE: u16 = 17;
    /// The low 64 bits of xmm0; each xmm register is a pair of slots, low
    /// half first.
    pub const XMM0: u16 = 18;
    /// Bits 128 to 191 of ymm0, then 192 to 255; each ymm register's upper
    /// half is a pair of slots in the same order as the xmm ones.
    pub const YMM_UPPER: u16 = 50;

    /// The slot that holds the bits 128 above those of an xmm slot.
    #[must_use]
    pub fn upper(slot: u16) -> u16 {
        YMM_UPPER + (slot - XMM0)
    }
}

pub mod aarch64 {
    /// The EL0 software thread identifier, used as the thread-local base.
    pub const TPIDR_EL0: u16 = 96;
    /// x30, where a call leaves the address it returns to.
    pub const LR: u16 = 30;
    pub const SP: u16 = 31;
    /// The low 64 bits of v0; each vector register is a pair of slots, low
    /// half first.
    pub const V0: u16 = 32;
}

pub mod riscv64 {
    /// a0 to a7 come first, so that a0 is the return register; then the
    /// temporaries t0 to t6, the saved s0 to s11, and ra, sp, gp and tp.
    pub const RA: u16 = 27;
    pub const SP: u16 = 28;
    pub const GP: u16 = 29;
    pub const TP: u16 = 30;
    pub const S0: u16 = 15;
    /// f0; each float register is one slot.
    pub const F0: u16 = 32;
    /// fa0, the first float argument and result.
    pub const FA0: u16 = F0 + 10;

    /// The slot of integer register `number`; None for x0, which is zero.
    #[must_use]
    pub fn slot(number: u8) -> Option<u16> {
        let number = u16::from(number & 31);
        Some(match number {
            0 => return None,
            1 => RA,
            2 => SP,
            3 => GP,
            4 => TP,
            5..=7 => number + 3,
            8 | 9 => number + 7,
            10..=17 => number - 10,
            18..=27 => number - 1,
            _ => number - 17,
        })
    }

    pub const NAMES: [&str; 31] = [
        "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
        "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "ra", "sp", "gp",
        "tp",
    ];

    /// The names of f0 to f31.
    pub const FLOAT_NAMES: [&str; 32] = [
        "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0", "fs1", "fa0", "fa1", "fa2",
        "fa3", "fa4", "fa5", "fa6", "fa7", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7", "fs8", "fs9",
        "fs10", "fs11", "ft8", "ft9", "ft10", "ft11",
    ];
}

pub mod mips32 {
    /// v0 and v1 come first, so that v0 is the return register; then a0 to
    /// a3, t0 to t9, s0 to s7, and at, k0, k1, gp, sp, fp and ra.
    pub const GP: u16 = 27;
    pub const SP: u16 = 28;
    pub const FP: u16 = 29;
    pub const RA: u16 = 30;
    /// The two halves of a product, or a remainder and its quotient.
    pub const HI: u16 = 31;
    pub const LO: u16 = 32;
    /// The thread pointer, read through hardware register 29.
    pub const THREAD: u16 = 33;
    /// f0 and f1; each pair of float registers, which together hold one
    /// double, is one slot, with the even register in its low half.
    pub const F0: u16 = 34;
    /// The first of the eight condition flags a float comparison sets.
    pub const FLAG0: u16 = 50;

    /// The slot of general register `number`; None for $zero.
    #[must_use]
    pub fn slot(number: u8) -> Option<u16> {
        let number = u16::from(number & 31);
        Some(match number {
            0 => return None,
            1 => 24,
            2..=15 => number - 2,
            16..=23 => number,
            24 | 25 => number - 10,
            26 | 27 => number - 1,
            28 => GP,
            29 => SP,
            30 => FP,
            _ => RA,
        })
    }

    pub const NAMES: [&str; 58] = [
        "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8",
        "t9", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "at", "k0", "k1", "gp", "sp", "fp",
        "ra", "hi", "lo", "tp", "f0", "f2", "f4", "f6", "f8", "f10", "f12", "f14", "f16", "f18",
        "f20", "f22", "f24", "f26", "f28", "f30", "fcc0", "fcc1", "fcc2", "fcc3", "fcc4", "fcc5",
        "fcc6", "fcc7",
    ];
}

pub mod arm32 {
    /// D0; each pair of D registers also forms one Q register.
    pub const D0: u16 = 64;
}

/// The supported architectures' register slots: general registers, segment
/// bases, and vector halves.
#[must_use]
pub fn machine_registers() -> std::ops::Range<u16> {
    0..aarch64::V0 + 64
}

/// Whether `index` is half of a vector register: Some(true) for a high
/// half, Some(false) for a low one, which also holds a scalar float.
#[must_use]
pub fn vector_half(isa: Isa, index: u16) -> Option<bool> {
    let (base, length) = match isa {
        Isa::I386 | Isa::X86_64 => (x86::XMM0, 64),
        Isa::AArch64 => (aarch64::V0, 64),
        Isa::Arm32 => (arm32::D0, 32),
        Isa::RiscV64 => {
            return (riscv64::F0..riscv64::F0 + 32)
                .contains(&index)
                .then_some(false);
        }
        // Each slot is a pair of float registers: one double, or two
        // singles.
        Isa::Mips32 => {
            return (mips32::F0..mips32::F0 + 16)
                .contains(&index)
                .then_some(false);
        }
        Isa::Unsupported => return None,
    };
    (base..base + length)
        .contains(&index)
        .then(|| (index - base) % 2 == 1)
}

#[must_use]
pub fn frame_pointer(isa: Isa) -> u16 {
    match isa {
        Isa::AArch64 => 29,
        Isa::Arm32 => 11,
        Isa::RiscV64 => riscv64::S0,
        Isa::Mips32 => mips32::FP,
        Isa::I386 | Isa::X86_64 | Isa::Unsupported => 5,
    }
}

#[must_use]
pub fn stack_pointer(isa: Isa) -> u16 {
    match isa {
        Isa::AArch64 => aarch64::SP,
        Isa::Arm32 => 13,
        Isa::RiscV64 => riscv64::SP,
        Isa::Mips32 => mips32::SP,
        Isa::I386 | Isa::X86_64 | Isa::Unsupported => x86::RSP,
    }
}

/// The register that holds the return address where a function begins;
/// none on x86, where the call pushes it.
#[must_use]
pub fn link_register(isa: Isa) -> Option<u16> {
    match isa {
        Isa::AArch64 => Some(aarch64::LR),
        Isa::Arm32 => Some(14),
        Isa::RiscV64 => Some(riscv64::RA),
        Isa::Mips32 => Some(mips32::RA),
        Isa::I386 | Isa::X86_64 | Isa::Unsupported => None,
    }
}

pub fn code_address(isa: Isa, address: u64) -> u64 {
    if isa == Isa::Arm32 {
        address & !1
    } else {
        address
    }
}

/// Whether code keeps a 32-bit value sign-extended in its 64-bit register,
/// as RISC-V does: there a sign extension from 32 bits is how any `int` is
/// held, and does not show a 64-bit value.
#[must_use]
pub fn extends_words(isa: Isa) -> bool {
    isa == Isa::RiscV64
}

/// The general registers that the IR keeps to 32 bits: reading one gives
/// no more than its low 32 bits.
#[must_use]
pub fn narrow_registers(isa: Isa) -> std::ops::Range<u16> {
    match isa {
        Isa::I386 => 0..8,
        Isa::Arm32 => 0..16,
        Isa::X86_64 | Isa::AArch64 | Isa::RiscV64 | Isa::Mips32 | Isa::Unsupported => 0..0,
    }
}

/// The size of a pointer and an integer stack slot, in bytes.
#[must_use]
pub fn pointer_bytes(isa: Isa) -> u8 {
    match isa {
        Isa::I386 | Isa::Arm32 | Isa::Mips32 => 4,
        Isa::X86_64 | Isa::AArch64 | Isa::RiscV64 | Isa::Unsupported => 8,
    }
}
