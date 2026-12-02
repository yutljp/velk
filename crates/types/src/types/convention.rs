use super::Registers;

/// The integer calling convention a call follows: which registers carry
/// its arguments and which it may overwrite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Convention {
    Aapcs64,
    Aapcs32,
    /// The RISC-V convention with 64-bit integers and floats in registers:
    /// integers in a0 to a7 and floats in fa0 to fa7.
    Lp64,
    /// The 32-bit MIPS convention: four integer arguments in a0 to a3, the
    /// rest on the stack past the 16 bytes kept for those four.
    O32,
    SysV,
    Win64,
    Cdecl,
    Stdcall,
    Fastcall,
    Thiscall,
    /// Go's internal register ABI on x86-64.
    GoAmd64,
    /// Go's internal register ABI on `AArch64`: integers in x0 to x15 and
    /// floating-point values in v0 to v15, both ways.
    GoArm64,
    /// A Linux system call on x86-64: the number in rax, then the
    /// arguments; it overwrites rax, rcx and r11.
    SyscallX86,
    /// A Linux i386 interrupt: eax, ebx, ecx, edx, esi, edi, ebp.
    SyscallI386,
    /// A Linux system call on `AArch64`: the number in x8, then the
    /// arguments; it overwrites x0.
    SyscallArm,
    /// A Linux system call on 32-bit MIPS: the number in v0, then the
    /// arguments in a0 to a3; it overwrites v0, v1 and a3.
    SyscallMips,
    /// A Linux system call on RISC-V: the number in a7, then the arguments
    /// in a0 to a5; it overwrites a0.
    SyscallRiscv,
    /// Go's write barrier on x86-64: it takes nothing, keeps every other
    /// register, and returns in r11 where to record the pointers about to
    /// be written.
    GoWriteBarrier,
    /// Go's assembly ABI on x86-64: arguments and results on the stack.
    GoAbi0,
    /// Go's assembly ABI on `AArch64`: arguments and results on the stack,
    /// past the slot at the stack pointer, which the call pushes nothing to.
    GoAbi0Arm64,
}

/// What a function knows of its stack pointer on entry: it leaves
/// `residue` when divided by `modulus`, a power of two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryAlignment {
    pub residue: u64,
    pub modulus: u64,
}

impl Convention {
    /// The alignment of the stack pointer on entry to a function the
    /// convention calls: the processor-specific ABIs align it before the
    /// call, so on x86-64 the return address leaves it 8 past a multiple of
    /// 16. None for Go's and the system call conventions, which promise
    /// nothing a function may rely on.
    #[must_use]
    pub fn entry_alignment(self) -> Option<EntryAlignment> {
        let (residue, modulus) = match self {
            Self::SysV | Self::Win64 => (8, 16),
            Self::Aapcs64 | Self::Lp64 => (0, 16),
            Self::Aapcs32 | Self::O32 => (0, 8),
            Self::Cdecl | Self::Stdcall | Self::Fastcall | Self::Thiscall => (0, 4),
            Self::GoAmd64
            | Self::GoArm64
            | Self::GoAbi0
            | Self::GoAbi0Arm64
            | Self::GoWriteBarrier
            | Self::SyscallX86
            | Self::SyscallI386
            | Self::SyscallArm
            | Self::SyscallMips
            | Self::SyscallRiscv => return None,
        };
        Some(EntryAlignment { residue, modulus })
    }

    #[must_use]
    pub fn of(isa: velk_base::target::Isa, format: velk_base::target::Format, go: bool) -> Self {
        use velk_base::target::{Format, Isa};
        match isa {
            Isa::AArch64 if go => Self::GoArm64,
            Isa::AArch64 => Self::Aapcs64,
            Isa::Arm32 => Self::Aapcs32,
            Isa::RiscV64 => Self::Lp64,
            Isa::Mips32 => Self::O32,
            Isa::I386 => Self::Cdecl,
            _ if go => Self::GoAmd64,
            _ if matches!(format, Format::Pe | Format::Coff) => Self::Win64,
            _ => Self::SysV,
        }
    }

    /// Integer argument registers, in order.
    #[must_use]
    pub fn arguments(self) -> &'static [u16] {
        match self {
            Self::Cdecl | Self::Stdcall => &[],
            Self::Fastcall => &[1, 2],
            Self::Thiscall => &[1],
            Self::Aapcs64 | Self::Lp64 => &[0, 1, 2, 3, 4, 5, 6, 7],
            Self::Aapcs32 => &[0, 1, 2, 3],
            Self::O32 => &[2, 3, 4, 5],
            Self::SysV => &[7, 6, 2, 1, 8, 9],
            Self::Win64 => &[1, 2, 8, 9],
            // rax, rbx, rcx, rdi, rsi, r8, r9, r10, r11.
            Self::GoAmd64 => &[0, 3, 1, 7, 6, 8, 9, 10, 11],
            Self::GoArm64 => &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            Self::SyscallX86 => &[0, 7, 6, 2, 10, 8, 9],
            Self::SyscallI386 => &[0, 3, 1, 2, 6, 7, 5],
            Self::SyscallArm => &[8, 0, 1, 2, 3, 4, 5],
            Self::SyscallRiscv => &[7, 0, 1, 2, 3, 4, 5],
            Self::SyscallMips => &[0, 2, 3, 4, 5],
            Self::GoWriteBarrier | Self::GoAbi0 | Self::GoAbi0Arm64 => &[],
        }
    }

    /// Whether the convention is Go's assembly ABI, which passes arguments
    /// and results on the stack.
    #[must_use]
    pub fn go_assembly(self) -> bool {
        matches!(self, Self::GoAbi0 | Self::GoAbi0Arm64)
    }

    /// Whether a function may return more than one integer in registers:
    /// Go's register ABI returns each result in one, and the System V and
    /// `AArch64` conventions return a value of two words in two.
    #[must_use]
    pub fn several_results(self) -> bool {
        self.go_registers() || matches!(self, Self::SysV | Self::Aapcs64 | Self::Lp64)
    }

    /// Whether the convention is Go's register ABI, whose callee spills its
    /// register arguments to the area the caller reserves for them.
    #[must_use]
    pub fn go_registers(self) -> bool {
        matches!(self, Self::GoAmd64 | Self::GoArm64)
    }

    /// Where the arguments past the registers start, from the stack pointer
    /// on entry: past the return address on x86-64, and past the space
    /// Windows reserves for the register ones.
    #[must_use]
    pub fn stack_arguments(self) -> Option<i64> {
        match self {
            Self::Cdecl | Self::Stdcall | Self::Fastcall | Self::Thiscall => Some(4),
            Self::SysV => Some(8),
            Self::Win64 => Some(40),
            Self::Aapcs64 | Self::Aapcs32 | Self::Lp64 => Some(0),
            Self::O32 => Some(16),
            Self::GoAbi0 | Self::GoAbi0Arm64 | Self::GoAmd64 | Self::GoArm64 => Some(8),
            Self::SyscallI386
            | Self::SyscallX86
            | Self::SyscallArm
            | Self::SyscallMips
            | Self::SyscallRiscv
            | Self::GoWriteBarrier => None,
        }
    }

    /// Bytes a call pushes before the callee runs: the return address.
    #[must_use]
    pub fn pushed_by_call(self) -> i64 {
        match self {
            Self::Cdecl | Self::Stdcall | Self::Fastcall | Self::Thiscall => 4,
            Self::Aapcs32
            | Self::Aapcs64
            | Self::Lp64
            | Self::O32
            | Self::SyscallI386
            | Self::SyscallX86
            | Self::SyscallArm
            | Self::SyscallMips
            | Self::SyscallRiscv
            | Self::GoArm64
            | Self::GoAbi0Arm64 => 0,
            Self::SysV | Self::Win64 | Self::GoAmd64 | Self::GoWriteBarrier | Self::GoAbi0 => 8,
        }
    }

    /// Floating-point argument registers, in order: the low halves of xmm0
    /// to xmm7 (xmm3 on Windows, xmm14 in Go's ABI), or of v0 to v7.
    #[must_use]
    pub fn float_arguments(self) -> &'static [u16] {
        match self {
            Self::Aapcs64 => &[32, 34, 36, 38, 40, 42, 44, 46],
            Self::Lp64 => &[42, 43, 44, 45, 46, 47, 48, 49],
            // f12 and f14.
            Self::O32 => &[40, 41],
            Self::SysV => &[18, 20, 22, 24, 26, 28, 30, 32],
            Self::Win64 => &[18, 20, 22, 24],
            Self::GoAmd64 => &[18, 20, 22, 24, 26, 28, 30, 32, 34, 36, 38, 40, 42, 44, 46],
            Self::GoArm64 => &[
                32, 34, 36, 38, 40, 42, 44, 46, 48, 50, 52, 54, 56, 58, 60, 62,
            ],
            Self::Cdecl
            | Self::Stdcall
            | Self::Fastcall
            | Self::Thiscall
            | Self::Aapcs32
            | Self::SyscallI386
            | Self::SyscallX86
            | Self::SyscallArm
            | Self::SyscallMips
            | Self::SyscallRiscv
            | Self::GoWriteBarrier
            | Self::GoAbi0
            | Self::GoAbi0Arm64 => &[],
        }
    }

    /// Registers a call may read: its arguments, the floating-point ones,
    /// and the ones in `call_extra`.
    pub fn call_reads(self) -> impl Iterator<Item = u16> {
        self.arguments()
            .iter()
            .chain(self.float_arguments())
            .chain(self.call_extra())
            .copied()
    }

    /// The registers a call of unknown arguments may read, where the address
    /// called is computed from the registers in `addressing`. One holding
    /// that address is no vector count: a variadic call sets al after
    /// choosing another register for the address.
    /// With `floats_named`, the floating-point arguments are named apart.
    #[must_use]
    pub fn call_reads_through(
        self,
        addressing: &rustc_hash::FxHashSet<u16>,
        floats_named: bool,
    ) -> Vec<u16> {
        let floats: &[u16] = if floats_named {
            &[]
        } else {
            self.float_arguments()
        };
        self.arguments()
            .iter()
            .chain(floats)
            .copied()
            .chain(
                self.call_extra()
                    .iter()
                    .copied()
                    .filter(|register| !addressing.contains(register)),
            )
            .collect()
    }

    /// Registers a call whose integer arguments are named still reads: the
    /// floating-point arguments and `AArch64`'s indirect result register.
    /// `SysV`'s vector count in al is left out: only a variadic callee reads
    /// it, and the pseudo-C leaves its setting out. With `floats_named`, the
    /// floating-point arguments are named too.
    #[must_use]
    pub fn unnamed_reads(self, floats_named: bool) -> Vec<u16> {
        let extra: &[u16] = match self {
            Self::SysV => &[],
            other => other.call_extra(),
        };
        let floats: &[u16] = if floats_named {
            &[]
        } else {
            self.float_arguments()
        };
        floats.iter().chain(extra).copied().collect()
    }

    /// The register a caller passes the address of a result returned in
    /// memory in, where that is no argument register.
    #[must_use]
    pub fn indirect_result(self) -> Option<u16> {
        (self == Self::Aapcs64).then_some(8)
    }

    /// Registers a call may read besides its arguments: `AArch64`'s indirect
    /// result register and the vector count a variadic `SysV` call takes in al.
    #[must_use]
    pub fn call_extra(self) -> &'static [u16] {
        match self {
            Self::Aapcs64 => &[8],
            Self::SysV => &[0],
            Self::Cdecl
            | Self::Stdcall
            | Self::Fastcall
            | Self::Thiscall
            | Self::Aapcs32
            | Self::Lp64
            | Self::O32
            | Self::SyscallMips
            | Self::Win64
            | Self::GoAmd64
            | Self::GoArm64
            | Self::SyscallI386
            | Self::SyscallX86
            | Self::SyscallArm
            | Self::SyscallRiscv
            | Self::GoWriteBarrier
            | Self::GoAbi0
            | Self::GoAbi0Arm64 => &[],
        }
    }

    /// Registers a call returns values in, integer and floating-point: the
    /// first, and those that carry a second half or further results. A
    /// call into Go's assembly ABI returns on the stack; the lifter moves
    /// its results there from the registers Go's register ABI returns
    /// integers in, which the call leaves changed.
    #[must_use]
    pub fn results(self) -> &'static [u16] {
        match self {
            Self::Cdecl | Self::Stdcall | Self::Fastcall | Self::Thiscall => &[0, 2],
            Self::SysV => &[0, 2, 18, 20],
            Self::Win64 => &[0, 18],
            Self::Aapcs64 => &[0, 1, 32, 34],
            Self::Aapcs32 => &[0, 1],
            // v0 and v1; f0 and f2.
            Self::O32 => &[0, 1, 34, 35],
            Self::Lp64 => &[0, 1, 42, 43],
            Self::GoAmd64 => &[0, 3, 1, 7, 6, 8, 9, 10, 11, 18, 20, 22, 24],
            Self::GoArm64 => &[
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 32, 34, 36, 38,
            ],
            Self::SyscallI386 | Self::SyscallX86 | Self::SyscallArm | Self::SyscallRiscv => &[0],
            // v0, v1, which a call such as pipe gives a second value in,
            // and a3, which is not zero when the call failed.
            Self::SyscallMips => &[0, 1, 5],
            Self::GoWriteBarrier => &[11],
            Self::GoAbi0 => &[0, 3, 1, 7, 6, 8, 9, 10, 11],
            Self::GoAbi0Arm64 => &[0, 1, 2, 3, 4, 5, 6, 7, 9],
        }
    }

    /// Registers a call may leave changed: those the callee's summary
    /// names, when it knows them, or else those the convention lets it.
    #[must_use]
    pub fn clobbered_by(self, known: Option<Registers>) -> Vec<u16> {
        match known {
            Some(known) => known.iter().collect(),
            None => self.clobbered().to_vec(),
        }
    }

    /// Registers the convention keeps whatever the callee does: the stack
    /// pointer, and under Go's register ABI the goroutine, in r14 or x28,
    /// and on x86-64 the zero in xmm15.
    #[must_use]
    pub fn fixed(self) -> &'static [u16] {
        match self {
            Self::Cdecl | Self::Stdcall | Self::Fastcall | Self::Thiscall => &[4],
            Self::GoAmd64 => &[4, 14, 48, 49],
            Self::Aapcs32 => &[13],
            Self::Aapcs64 | Self::SyscallArm | Self::GoAbi0Arm64 => &[31],
            // And gp and tp, which no function changes.
            Self::Lp64 | Self::SyscallRiscv => &[28, 29, 30],
            Self::O32 | Self::SyscallMips => &[28],
            Self::GoArm64 => &[28, 31],
            Self::SysV
            | Self::Win64
            | Self::SyscallI386
            | Self::SyscallX86
            | Self::GoWriteBarrier
            | Self::GoAbi0 => &[4],
        }
    }

    /// Registers a call may leave changed.
    #[must_use]
    pub fn clobbered(self) -> &'static [u16] {
        match self {
            // And the link register x30, v0 to v7 and v16 to v31, and the
            // high halves of v8 to v15.
            Self::Aapcs64 => &[
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 30, 32, 33, 34,
                35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 49, 51, 53, 55, 57, 59, 61, 63,
                64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84,
                85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95,
            ],
            // And every xmm and ymm register.
            Self::SysV => &[
                0, 1, 2, 6, 7, 8, 9, 10, 11, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30,
                31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51,
                52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72,
                73, 74, 75, 76, 77, 78, 79, 80, 81,
            ],
            // And xmm0 to xmm5, and the upper halves of every ymm register.
            Self::Win64 => &[
                0, 1, 2, 8, 9, 10, 11, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 50, 51, 52,
                53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73,
                74, 75, 76, 77, 78, 79, 80, 81,
            ],
            // Everything but rsp, rbp, r14 (the goroutine), r15 and xmm15,
            // which stays zero.
            Self::GoAmd64 | Self::GoAbi0 => &[
                0, 1, 2, 3, 6, 7, 8, 9, 10, 11, 12, 13, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
                29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 50, 51,
                52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72,
                73, 74, 75, 76, 77, 78, 79, 80, 81,
            ],
            Self::Aapcs32 => &[
                0, 1, 2, 3, 12, 14, 64, 65, 66, 67, 68, 69, 70, 71, 80, 81, 82, 83, 84, 85, 86, 87,
                88, 89, 90, 91, 92, 93, 94, 95,
            ],
            Self::Cdecl | Self::Stdcall | Self::Fastcall | Self::Thiscall => &[
                0, 1, 2, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33,
            ],
            // a0 to a7, t0 to t6 and ra; ft0 to ft7, fa0 to fa7 and ft8 to
            // ft11.
            Self::Lp64 => &[
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 27, 32, 33, 34, 35, 36, 37, 38,
                39, 42, 43, 44, 45, 46, 47, 48, 49, 60, 61, 62, 63,
            ],
            // v0, v1, a0 to a3, t0 to t9, at, gp, which a callee sets for
            // itself, ra, HI and LO; f0 to f18 and the condition flags.
            Self::O32 => &[
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 24, 27, 30, 31, 32, 34, 35,
                36, 37, 38, 39, 40, 41, 42, 43, 50, 51, 52, 53, 54, 55, 56, 57,
            ],
            Self::SyscallMips => &[0, 1, 5],
            Self::SyscallX86 => &[0, 1, 11],
            Self::SyscallArm | Self::SyscallI386 | Self::SyscallRiscv => &[0],
            Self::GoWriteBarrier => &[11],
            // Everything but the stack pointer, the goroutine in x28 and the
            // frame pointer in x29, as on x86-64. A function that does set
            // x28, as setg, says so in the summary of its code.
            Self::GoArm64 | Self::GoAbi0Arm64 => &[
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 30, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46,
                47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67,
                68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88,
                89, 90, 91, 92, 93, 94, 95,
            ],
        }
    }
}

/// How control reaches a callee, which decides what the transfer pushes
/// on the stack before the callee's first instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallKind {
    /// A call that returns here.
    Invoke,
    /// A jump to the callee in place of this function's return: the callee
    /// finds the stack as this function found it.
    Tail,
    /// A system call, which takes nothing on the stack.
    Syscall,
}

impl CallKind {
    /// Bytes the transfer pushes before the callee runs; None when the kind
    /// does not go with the ISA and convention.
    #[must_use]
    pub fn push_bytes(self, isa: velk_base::target::Isa, convention: Convention) -> Option<i64> {
        use velk_base::target::Isa;
        let syscall = match (isa, convention) {
            (Isa::AArch64, Convention::Aapcs64 | Convention::GoArm64 | Convention::GoAbi0Arm64)
            | (Isa::Arm32, Convention::Aapcs32)
            | (Isa::RiscV64, Convention::Lp64)
            | (Isa::Mips32, Convention::O32) => false,
            (
                Isa::I386,
                Convention::Cdecl
                | Convention::Stdcall
                | Convention::Fastcall
                | Convention::Thiscall,
            ) => false,
            (
                Isa::X86_64,
                Convention::SysV
                | Convention::Win64
                | Convention::GoAmd64
                | Convention::GoWriteBarrier
                | Convention::GoAbi0,
            ) => false,
            (Isa::AArch64, Convention::SyscallArm)
            | (Isa::RiscV64, Convention::SyscallRiscv)
            | (Isa::Mips32, Convention::SyscallMips)
            | (Isa::I386, Convention::SyscallI386)
            | (Isa::X86_64, Convention::SyscallX86) => true,
            _ => return None,
        };
        match (self, syscall) {
            (Self::Invoke, false) => Some(convention.pushed_by_call()),
            (Self::Tail, false) | (Self::Syscall, true) => Some(0),
            _ => None,
        }
    }

    /// Where the stack slot the callee finds at `callee_offset` from its
    /// entry stack pointer lies from the stack pointer at the transfer;
    /// None for a system call, a kind that does not fit, or an overflow.
    #[must_use]
    pub fn stack_offset(
        self,
        isa: velk_base::target::Isa,
        convention: Convention,
        callee_offset: i64,
    ) -> Option<i64> {
        if self == Self::Syscall {
            return None;
        }
        let Some(pushed) = self.push_bytes(isa, convention) else {
            return None;
        };
        callee_offset.checked_sub(pushed)
    }
}

#[cfg(test)]
mod tests {
    use super::{CallKind, Convention};
    use velk_base::target::Isa;

    #[test]
    fn call_stack_coordinates_distinguish_invoke_tail_and_syscall() {
        for (isa, convention, entry, invoke) in [
            (Isa::I386, Convention::Cdecl, 4, 0),
            (Isa::X86_64, Convention::SysV, 8, 0),
            (Isa::X86_64, Convention::Win64, 40, 32),
            (Isa::X86_64, Convention::GoAbi0, 8, 0),
            (Isa::AArch64, Convention::Aapcs64, 0, 0),
            (Isa::AArch64, Convention::GoAbi0Arm64, 8, 8),
            (Isa::AArch64, Convention::GoArm64, 8, 8),
        ] {
            assert_eq!(
                CallKind::Invoke.stack_offset(isa, convention, entry),
                Some(invoke)
            );
            assert_eq!(
                CallKind::Tail.stack_offset(isa, convention, entry),
                Some(entry)
            );
            assert_eq!(CallKind::Tail.push_bytes(isa, convention), Some(0));
        }
        for (isa, convention) in [
            (Isa::X86_64, Convention::SyscallX86),
            (Isa::AArch64, Convention::SyscallArm),
        ] {
            assert_eq!(CallKind::Syscall.push_bytes(isa, convention), Some(0));
            assert_eq!(CallKind::Syscall.stack_offset(isa, convention, 0), None);
            assert_eq!(CallKind::Invoke.push_bytes(isa, convention), None);
            assert_eq!(CallKind::Tail.push_bytes(isa, convention), None);
        }
    }

    #[test]
    fn call_stack_coordinates_refuse_a_mismatch_and_an_overflow() {
        for convention in [
            Convention::SysV,
            Convention::Win64,
            Convention::GoAmd64,
            Convention::GoAbi0,
            Convention::GoWriteBarrier,
        ] {
            assert_eq!(CallKind::Invoke.push_bytes(Isa::AArch64, convention), None);
        }
        for (kind, isa, convention) in [
            (CallKind::Invoke, Isa::X86_64, Convention::Aapcs64),
            (CallKind::Syscall, Isa::X86_64, Convention::SyscallArm),
            (CallKind::Syscall, Isa::AArch64, Convention::SyscallX86),
            (CallKind::Invoke, Isa::Unsupported, Convention::SysV),
            (CallKind::Syscall, Isa::X86_64, Convention::SysV),
        ] {
            assert_eq!(kind.push_bytes(isa, convention), None);
        }
        assert_eq!(
            CallKind::Invoke.stack_offset(Isa::X86_64, Convention::SysV, i64::MIN),
            None
        );
        assert_eq!(
            CallKind::Tail.stack_offset(Isa::X86_64, Convention::SysV, i64::MIN),
            Some(i64::MIN)
        );
    }
}
