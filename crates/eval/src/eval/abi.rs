//! Calling-convention facts that the interpreters share.

use velk_base::target::Isa;

/// The number of bytes a call pushes on the stack for its return address:
/// the pointer size on x86, and zero where the return address is passed in a
/// register.
pub(super) fn return_address_bytes(isa: Isa) -> u64 {
    match isa {
        Isa::X86_64 | Isa::I386 => u64::from(velk_arch::arch::pointer_bytes(isa)),
        Isa::AArch64 | Isa::Arm32 | Isa::RiscV64 | Isa::Mips32 | Isa::Unsupported => 0,
    }
}

/// The register that carries the address of a returned class object, or
/// `None` when that address is passed as the first argument.
pub(super) fn indirect_result_register(isa: Isa) -> Option<u16> {
    match isa {
        Isa::AArch64 => Some(8),
        Isa::X86_64 | Isa::I386 | Isa::Arm32 | Isa::RiscV64 | Isa::Mips32 | Isa::Unsupported => {
            None
        }
    }
}
