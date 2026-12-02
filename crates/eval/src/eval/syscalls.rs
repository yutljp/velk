//! Linux system calls with deterministic standard stream models.

use velk_base::target::Isa;
use velk_types::types::Convention;

#[derive(Clone, Copy)]
pub(super) enum Operation {
    Read,
    Write,
    Exit,
    Protect,
}

pub(super) fn operation(convention: Convention, number: u64) -> Option<Operation> {
    use Operation::*;
    match (convention, number) {
        (Convention::SyscallX86, 0)
        | (Convention::SyscallI386, 3)
        | (Convention::SyscallArm | Convention::SyscallRiscv, 63)
        | (Convention::SyscallMips, 4003) => Some(Read),
        (Convention::SyscallX86, 1)
        | (Convention::SyscallI386, 4)
        | (Convention::SyscallArm | Convention::SyscallRiscv, 64)
        | (Convention::SyscallMips, 4004) => Some(Write),
        (Convention::SyscallX86, 60 | 231)
        | (Convention::SyscallI386, 1 | 252)
        | (Convention::SyscallArm | Convention::SyscallRiscv, 93 | 94)
        | (Convention::SyscallMips, 4001 | 4246) => Some(Exit),
        (Convention::SyscallX86, 10)
        | (Convention::SyscallI386, 125)
        | (Convention::SyscallArm | Convention::SyscallRiscv, 226)
        | (Convention::SyscallMips, 4125) => Some(Protect),
        _ => None,
    }
}

/// Linux numbers of the system calls that the `syscall` library function is
/// modelled for.
#[derive(Clone, Copy)]
pub(super) struct LibraryCallNumbers {
    pub(super) ptrace: u64,
    pub(super) getppid: u64,
    pub(super) prctl: u64,
    pub(super) mprotect: u64,
}

/// Returns the numbers used on `isa`, or `None` where the `syscall` library
/// function is not modelled.
pub(super) fn library_call_numbers(isa: Isa) -> Option<LibraryCallNumbers> {
    let (ptrace, getppid, prctl, mprotect) = match isa {
        Isa::X86_64 => (101, 110, 157, 10),
        Isa::I386 => (26, 64, 172, 125),
        Isa::AArch64 => (117, 173, 167, 226),
        Isa::Arm32 | Isa::RiscV64 | Isa::Mips32 | Isa::Unsupported => return None,
    };
    Some(LibraryCallNumbers {
        ptrace,
        getppid,
        prctl,
        mprotect,
    })
}
