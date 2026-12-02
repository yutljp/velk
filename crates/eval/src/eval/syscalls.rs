//! Linux system calls with deterministic standard stream models.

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
