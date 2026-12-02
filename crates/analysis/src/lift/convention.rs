//! The calling convention each function of an image follows.

mod i386;

use velk_base::target::Isa;
use velk_loader::loader::Image;

/// The calling convention the function at `addr` follows.
pub fn convention_of(image: &Image, addr: u64) -> velk_types::types::Convention {
    if image.isa == Isa::I386 {
        return i386::properties(image, addr).0;
    }
    if image.go
        && matches!(image.isa, Isa::X86_64 | Isa::AArch64)
        && image
            .go_abi0
            .get_or_init(|| assembly_callees(image))
            .contains(&addr)
    {
        return if image.isa == Isa::AArch64 {
            velk_types::types::Convention::GoAbi0Arm64
        } else {
            velk_types::types::Convention::GoAbi0
        };
    }
    velk_types::types::Convention::of(image.isa, image.format, image.go)
}

pub fn callee_cleanup(image: &Image, addr: u64) -> Option<u16> {
    if image.isa == Isa::I386 {
        i386::properties(image, addr).1
    } else {
        Some(0)
    }
}

/// The targets of the direct calls `xorps xmm15, xmm15` follows: Go
/// zeroes xmm15 again after calling into the assembly ABI, which uses it.
/// On `AArch64`, the functions written in assembly that reach their
/// caller's frame.
fn assembly_callees(image: &Image) -> std::collections::HashSet<u64> {
    if image.isa == Isa::AArch64 {
        return arm64_assembly_callees(image);
    }
    let mut callees = std::collections::HashSet::new();
    // ABI0-to-register wrappers initialize the fixed registers before
    // their call, rather than restoring them after an assembly call.
    for function in image.functions.values() {
        let Some(size) = function.size else {
            continue;
        };
        let Some(bytes) = image.read_vaddr(function.addr, size.min(128)) else {
            continue;
        };
        let mut decoder =
            iced_x86::Decoder::with_ip(64, bytes, function.addr, iced_x86::DecoderOptions::NONE);
        while decoder.can_decode() {
            let at = decoder.position();
            let instruction = decoder.decode();
            if instruction.is_invalid() {
                break;
            }
            if bytes.get(at..at.saturating_add(18)).is_some_and(|window| {
                window[..14]
                    == [
                        0x45, 0x0f, 0x57, 0xff, // xorps xmm15, xmm15
                        0x64, 0x4c, 0x8b, 0x34, 0x25, 0xf8, 0xff, 0xff,
                        0xff, // mov r14, fs:[-8]
                        0xe8,
                    ]
            }) {
                callees.insert(function.addr);
                break;
            }
            if matches!(
                instruction.flow_control(),
                iced_x86::FlowControl::Return
                    | iced_x86::FlowControl::UnconditionalBranch
                    | iced_x86::FlowControl::IndirectBranch
            ) {
                break;
            }
        }
    }
    for section in image.sections.iter().filter(|section| section.executable) {
        let Some(bytes) = image.read_vaddr(section.vaddr, section.size) else {
            continue;
        };
        for at in 0..bytes.len().saturating_sub(8) {
            if bytes[at] != 0xe8 || bytes[at + 5..at + 9] != [0x45, 0x0f, 0x57, 0xff] {
                continue;
            }
            let displacement =
                i32::from_le_bytes(bytes[at + 1..at + 5].try_into().expect("four bytes"));
            callees
                .insert((section.vaddr + at as u64 + 5).wrapping_add(displacement as i64 as u64));
        }
    }
    callees
}

/// The functions the pclntab flags as written in assembly whose code
/// loads or stores past the stack pointer it found on entry: arguments
/// and results, which Go's assembly ABI passes on the stack. The others,
/// such as `memmove`, take Go's register ABI, which leaves the caller's
/// frame to the caller, or take nothing.
fn arm64_assembly_callees(image: &Image) -> std::collections::HashSet<u64> {
    use yaxpeax_arch::Decoder;
    use yaxpeax_arm::armv8::a64::{InstDecoder, Opcode, Operand};
    let Some(assembly) = velk_loader::loader::go::assembly_functions(image) else {
        return std::collections::HashSet::new();
    };
    let decoder = InstDecoder::default();
    assembly
        .into_iter()
        .filter(|addr| {
            let Some(size) = image.functions.get(addr).and_then(|function| function.size) else {
                return false;
            };
            let Some(bytes) = image.read_vaddr(*addr, size) else {
                return false;
            };
            // How far the code moved the stack pointer down, counting
            // each move down and none back up: code after a return may
            // still run in the frame the return left.
            let mut frame: i64 = 0;
            for word in bytes.as_chunks::<4>().0 {
                let mut reader = yaxpeax_arch::U8Reader::new(word);
                let Ok(instruction) = decoder.decode(&mut reader) else {
                    continue;
                };
                let operands = &instruction.operands;
                if instruction.opcode == Opcode::SUB
                    && matches!(operands[0], Operand::RegisterOrSP(_, 31))
                    && matches!(operands[1], Operand::RegisterOrSP(_, 31))
                {
                    match operands[2] {
                        Operand::Immediate(value) => frame += i64::from(value),
                        Operand::ImmShift(value, shift) => {
                            frame += i64::from(value) << shift;
                        }
                        _ => {}
                    }
                    continue;
                }
                for operand in operands {
                    match *operand {
                        Operand::RegPreIndex(31, offset, true) if offset < 0 => {
                            frame -= i64::from(offset);
                        }
                        Operand::RegPreIndex(31, offset, false)
                            if i64::from(offset) >= frame + 8 =>
                        {
                            return true;
                        }
                        _ => {}
                    }
                }
            }
            false
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use velk_types::types::Convention;

    #[test]
    fn arm64_assembly_functions_that_reach_the_callers_frame_take_the_assembly_abi() {
        let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
            .join("tests/fixtures/go_probe_arm64");
        let program = velk_program::program::Program::new(crate::lift::load(&path).unwrap());
        let at = |name: &str| {
            program
                .image
                .functions
                .values()
                .find(|function| function.name.as_deref() == Some(name))
                .map(|function| function.addr)
                .unwrap()
        };
        // Arguments on the stack, a result on the stack, and Go's register
        // ABI in assembly and in Go.
        for (name, convention) in [
            ("runtime.usleep", Convention::GoAbi0Arm64),
            ("runtime.nanotime1", Convention::GoAbi0Arm64),
            ("runtime.walltime", Convention::GoAbi0Arm64),
            ("runtime.memmove", Convention::GoArm64),
            ("runtime.send", Convention::GoArm64),
        ] {
            assert_eq!(
                convention_of(&program.image, at(name)),
                convention,
                "{name}"
            );
        }
        assert_eq!(
            crate::analysis::summary::summary(&program, at("runtime.usleep")).stack,
            1
        );
        // The goroutine in x28 survives an assembly call, except one whose
        // code sets it.
        let changes_g = |name: &str| {
            let summary = crate::analysis::summary::summary(&program, at(name));
            let convention = convention_of(&program.image, at(name));
            convention.clobbered_by(summary.clobbers).contains(&28)
        };
        assert!(changes_g("runtime.setg"));
        assert!(!changes_g("runtime.usleep"));
        assert!(!changes_g("runtime.systemstack"));
        // The function table gives bootstrapRand no argument bytes: calls
        // pass it nothing, whatever registers its body reads.
        let random = crate::analysis::summary::summary(&program, at("runtime.bootstrapRand"));
        assert_eq!((random.arity, random.floats), (Some(0), Some(0)));
        let nanotime = at("runtime.nanotime1");
        assert_eq!(
            crate::analysis::summary::summary(&program, nanotime).stack_results[0],
            (0, 8)
        );
        // runtime.send stores what nanotime1 returns on the stack.
        let send = program.image.functions.get(&at("runtime.send")).unwrap();
        let analysis = crate::analysis::analyze(&program, send, None).unwrap();
        let stored = analysis.ir.blocks.iter().any(|block| {
            let Some(call) = block.stmts.iter().position(|stmt| {
                matches!(stmt, velk_ir::ir::Stmt::Call { target: Some(target), .. } if *target == nanotime)
            }) else {
                return false;
            };
            let results: Vec<u16> = block.stmts[call]
                .call_outputs()
                .iter()
                .map(|output| output.dest.index)
                .collect();
            block.stmts[call + 1..].iter().any(|stmt| {
                let velk_ir::ir::Stmt::Store { value, .. } = stmt else {
                    return false;
                };
                let mut reads = std::collections::HashSet::new();
                velk_ir::ir::visit::collect_reads(value, &mut reads);
                results.iter().any(|result| reads.contains(result))
            })
        });
        assert!(stored);
        // Go's register ABI returns findObject's third value in x2, which
        // wbBufFlush1 reads.
        let find = at("runtime.findObject");
        let flush = program
            .image
            .functions
            .get(&at("runtime.wbBufFlush1"))
            .unwrap();
        let lifted = crate::analysis::analyze(&program, flush, None).unwrap().ir;
        let outputs: Vec<u16> = lifted
            .blocks
            .iter()
            .flat_map(|block| &block.stmts)
            .find(|stmt| {
                matches!(stmt, velk_ir::ir::Stmt::Call { target: Some(target), .. } if *target == find)
            })
            .unwrap()
            .call_outputs()
            .iter()
            .map(|output| output.register)
            .collect();
        assert!(outputs.contains(&2), "{outputs:?}");
        // walltime's assembly calls the vDSO through a register under the
        // procedure call standard, which keeps x20 and x21.
        let walltime = program
            .image
            .functions
            .get(&at("runtime.walltime"))
            .unwrap();
        let lifted = crate::analysis::analyze(&program, walltime, None)
            .unwrap()
            .ir;
        let conventions: Vec<Convention> = lifted
            .blocks
            .iter()
            .flat_map(|block| &block.stmts)
            .filter_map(|stmt| match stmt {
                velk_ir::ir::Stmt::Call {
                    through: Some(_),
                    convention,
                    ..
                } => Some(*convention),
                _ => None,
            })
            .collect();
        assert!(!conventions.is_empty());
        assert!(
            conventions
                .iter()
                .all(|convention| *convention == Convention::Aapcs64)
        );
    }

    #[test]
    fn abi0_wrappers_initialize_fixed_registers_before_the_call() {
        let code = vec![
            0x45, 0x0f, 0x57, 0xff, 0x64, 0x4c, 0x8b, 0x34, 0x25, 0xf8, 0xff, 0xff, 0xff, 0xe8, 0,
            0, 0, 0, 0xc3,
        ];
        for (bytes, expected) in [
            (code.clone(), Convention::GoAbi0),
            (code[..14].to_vec(), Convention::GoAmd64),
            ([vec![0xb8], code.clone()].concat(), Convention::GoAmd64),
            ([vec![0xc3], code].concat(), Convention::GoAmd64),
        ] {
            let length = bytes.len();
            let mut image = Image::from_code(Isa::X86_64, 0x1000, bytes);
            image.go = true;
            velk_loader::loader::upsert(
                &mut image.functions,
                0x1000,
                Some("wrapper".into()),
                Some(length as u64),
                velk_loader::loader::NameSource::Pclntab,
            );
            assert_eq!(convention_of(&image, 0x1000), expected);
        }
    }
}
