//! What a program was built for: its instruction set and its file format.

use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Elf,
    Pe,
    Coff,
    MachO,
    Other,
    Raw,
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Format::Elf => "elf",
            Format::Pe => "pe",
            Format::Coff => "coff",
            Format::MachO => "macho",
            Format::Other => "other",
            Format::Raw => "raw",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Isa {
    #[serde(rename = "x86_64")]
    X86_64,
    #[serde(rename = "i386")]
    I386,
    #[serde(rename = "aarch64")]
    AArch64,
    #[serde(rename = "arm32")]
    Arm32,
    #[serde(rename = "riscv64")]
    RiscV64,
    #[serde(rename = "mips32")]
    Mips32,
    #[serde(rename = "unsupported")]
    Unsupported,
}

impl fmt::Display for Isa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Isa::X86_64 => "x86_64",
            Isa::I386 => "i386",
            Isa::AArch64 => "aarch64",
            Isa::Arm32 => "arm32",
            Isa::RiscV64 => "riscv64",
            Isa::Mips32 => "mips32",
            Isa::Unsupported => "unsupported",
        })
    }
}

/// Whether code is `AArch64` code of a Mach-O file. Its convention differs
/// from the standard one: unnamed arguments go on the stack, and a result
/// narrower than a word is extended to 32 bits.
#[must_use]
pub fn apple_arm64(isa: Isa, format: Format) -> bool {
    isa == Isa::AArch64 && format == Format::MachO
}
