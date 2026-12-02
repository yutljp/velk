use std::collections::HashSet;

#[test]
fn the_undefined_word_of_go_decodes_as_a_trap_and_other_unknown_words_do_not() {
    let (decoded, stop) = super::decode(&0xbea7_1700u32.to_le_bytes(), 0x1000);
    assert!(stop.is_none(), "{stop:?}");
    let [instruction] = decoded.as_slice() else {
        panic!("expected one instruction");
    };
    assert_eq!((instruction.pc, instruction.next), (0x1000, 0x1004));
    assert_eq!(instruction.instruction.opcode, super::a64::Opcode::UDF);
    let (decoded, stop) = super::decode(&0xbea7_1701u32.to_le_bytes(), 0x1000);
    assert!(decoded.is_empty());
    assert!(stop.is_some());
}

use velk_arch::arch::aarch64::V0;
use velk_base::target::Isa;
use velk_eval::eval::{self, Convention, Outcome, Setup};
use velk_ir::ir::{FunctionIr, Stmt};
use velk_loader::loader::Image;

const RET: u32 = 0xd65f_03c0;

fn lifted(words: &[u32]) -> FunctionIr {
    let code: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let size = code.len() as u64;
    let program = velk_program::program::Program::new(Image::from_code(Isa::AArch64, 0, code));
    let mut ir = FunctionIr::single_block(Isa::AArch64, Vec::new());
    ir.blocks = crate::lift::lift(&program, 0, size, &HashSet::new()).expect("decoded lift");
    ir
}

/// A caller of the sequence at 12, lifted alone: `bl 12; csinc x0, x9,
/// xzr, ne; ret`, then the sequence `words` under `name`.
fn calling_a_sequence(name: Option<&str>, words: &[u32]) -> FunctionIr {
    let caller = [0x9400_0003, 0x9a9f_1520, RET];
    let code: Vec<_> = caller
        .iter()
        .chain(words)
        .flat_map(|word| word.to_le_bytes())
        .collect();
    let mut program = velk_program::program::Program::new(Image::from_code(Isa::AArch64, 0, code));
    program.image.functions.insert(
        12,
        velk_loader::loader::Function {
            addr: 12,
            size: Some(words.len() as u64 * 4),
            size_estimated: false,
            name: name.map(str::to_owned),
            aliases: Vec::new(),
            library: None,
            sources: Vec::new(),
        },
    );
    let mut ir = FunctionIr::single_block(Isa::AArch64, Vec::new());
    ir.blocks = crate::lift::lift(&program, 0, 12, &HashSet::new()).expect("decoded lift");
    ir
}

fn calls(ir: &FunctionIr) -> usize {
    ir.blocks
        .iter()
        .flat_map(|block| &block.stmts)
        .filter(|stmt| matches!(stmt, Stmt::Call { .. }))
        .count()
}

#[test]
fn a_named_outlined_sequence_runs_in_its_caller_with_its_flags_and_registers() {
    // cmp x0, #0; csel x9, xzr, x1, eq; ret
    let sequence = [0xf100_001f, 0x9a81_03e9, RET];
    let ir = calling_a_sequence(Some("_OUTLINED_FUNCTION_0"), &sequence);
    assert_eq!(calls(&ir), 0, "{}", ir.render());
    assert!(!ir.render().contains("unsupported"), "{}", ir.render());
    for (x0, x1, expected) in [(0u64, 7u64, 1u64), (5, 7, 7), (u64::MAX, 0, 0)] {
        let registers = [(0, x0), (1, x1)];
        match eval::run(&ir, &setup(&registers)) {
            Outcome::Return { value, .. } => assert_eq!(value, expected, "{x0} {x1}"),
            other => panic!("{other:?}\n{}", ir.render()),
        }
    }
}

#[test]
fn other_callees_stay_calls() {
    let sequence = [0xf100_001f, 0x9a81_03e9, RET];
    // No name says the callee is an outlined sequence.
    assert_eq!(calls(&calling_a_sequence(None, &sequence)), 1);
    assert_eq!(calls(&calling_a_sequence(Some("compare"), &sequence)), 1);
    // A branch inside, `b .+8`, or an end that is no return.
    let branching = [0xf100_001f, 0x1400_0002, 0x9a81_03e9, RET];
    assert_eq!(
        calls(&calling_a_sequence(
            Some("_OUTLINED_FUNCTION_0"),
            &branching
        )),
        1
    );
    let unfinished = [0xf100_001f, 0x9a81_03e9];
    assert_eq!(
        calls(&calling_a_sequence(
            Some("_OUTLINED_FUNCTION_0"),
            &unfinished
        )),
        1
    );
}

#[test]
fn arm64_literal_loads_use_the_instruction_address_and_load_width() {
    const REGION: u64 = 0x3000_0000_0000;
    for (word, expected) in [
        (0x18000040u32, 0x80000001u64),
        (0x58000040, 0x1234567880000001),
        (0x98000040, 0xffffffff80000001),
    ] {
        let bytes = [word.to_le_bytes(), 0xd65f03c0u32.to_le_bytes()].concat();
        let program =
            velk_program::program::Program::new(Image::from_code(Isa::AArch64, REGION, bytes));
        let mut ir = FunctionIr::single_block(Isa::AArch64, vec![]);
        ir.name = Some("literal_load".into());
        ir.blocks = crate::lift::lift(&program, REGION, 8, &Default::default()).unwrap();
        let code = velk_render::render::render(&ir, &[], &Default::default(), &[]);
        assert!(!code.contains("unsupported"), "{code}");
        assert!(code.contains("0x300000000008"), "{code}");
        crate::lift::atomic_tests::compile_run(
            &format!(
                "#define _GNU_SOURCE\n#include <stdint.h>\n#include <sys/mman.h>\n{code}\nint main(void) {{ void *p = mmap((void *)0x{REGION:x}ULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0); if (p == MAP_FAILED) return 2; *(uint64_t *)((char *)p + 8) = 0x1234567880000001ULL; return literal_load() != 0x{expected:x}ULL; }}"
            ),
            &format!("literal_{word:x}"),
        );
    }
}

fn setup(registers: &[(u16, u64)]) -> Setup<'_> {
    Setup {
        seed: 0,
        convention: Convention {
            arguments: &[],
            clobbered: &[],
        },
        registers,
        memory: &[],
        step_limit: 100,
    }
}

fn edge(bits: u8, index: usize) -> u64 {
    let limit = 1i64 << (bits - 1);
    let values = [
        -limit,
        -limit + 1,
        -limit / 2,
        -1,
        0,
        1,
        limit / 2,
        limit - 2,
        limit - 1,
    ];
    values[index % values.len()] as u64 & ((1u64 << bits) - 1)
}

#[derive(Clone, Copy)]
enum TestOperand {
    Second,
    First,
}

fn fill(
    registers: &mut [(u16, u64)],
    number: u16,
    bits: u8,
    full: bool,
    row: usize,
    second: TestOperand,
) {
    let second = matches!(second, TestOperand::Second);
    for half in 0..if full { 2 } else { 1 } {
        let mut value = 0;
        for lane in 0..64 / usize::from(bits) {
            let position = half * (64 / usize::from(bits)) + lane;
            let index = if second {
                row / 9 + position * 3
            } else {
                row % 9 + position
            };
            value |= edge(bits, index) << (lane * usize::from(bits));
        }
        let slot = V0 + 2 * number + half as u16;
        registers
            .iter_mut()
            .find(|(index, _)| *index == slot)
            .expect("vector slot")
            .1 = value;
    }
}

fn product_reference(a: u64, b: u64, bits: u8) -> u64 {
    let mask = (1u64 << bits) - 1;
    let limit = 1i128 << (bits - 1);
    let signed = |value: u64| {
        let value = i128::from(value & mask);
        if value >= limit {
            value - 2 * limit
        } else {
            value
        }
    };
    (0..64 / u32::from(bits)).fold(0, |out, lane| {
        let shift = lane * u32::from(bits);
        let product = 2 * signed(a >> shift) * signed(b >> shift);
        let result = product.div_euclid(1i128 << bits).clamp(-limit, limit - 1);
        out | (result as u64 & mask) << shift
    })
}

#[test]
fn sqdmulh_vectors_match_signed_saturating_products() {
    let mut checked = 0;
    for (bits, full, base) in [
        (16, false, 0x0e60_b400),
        (16, true, 0x4e60_b400),
        (32, false, 0x0ea0_b400),
        (32, true, 0x4ea0_b400),
    ] {
        for (d, n, m) in [
            (0u16, 1u16, 2u16),
            (1, 1, 2),
            (2, 1, 2),
            (0, 1, 1),
            (1, 1, 1),
        ] {
            let word = base | u32::from(m) << 16 | u32::from(n) << 5 | u32::from(d);
            let decoded = super::decode(&word.to_le_bytes(), 0);
            assert!(decoded.1.is_none() && decoded.0.len() == 1, "{word:#010x}");
            assert_eq!(
                decoded.0[0].instruction.opcode,
                yaxpeax_arm::armv8::a64::Opcode::SQDMULH
            );
            let ir = lifted(&[word, RET]);
            assert!(
                !ir.blocks
                    .iter()
                    .flat_map(|block| &block.stmts)
                    .any(|stmt| matches!(stmt, Stmt::Unsupported { .. })),
                "{}",
                ir.render()
            );
            for row in 0..if n == m { 9 } else { 81 } {
                let mut registers: Vec<_> = (0..8u16)
                    .chain(V0..V0 + 64)
                    .map(|index| (index, 0x8877_6655_4433_2211 ^ (u64::from(index) << 32)))
                    .collect();
                fill(&mut registers, n, bits, full, row, TestOperand::First);
                if n != m {
                    fill(&mut registers, m, bits, full, row, TestOperand::Second);
                }
                let before = |index| {
                    registers
                        .iter()
                        .find(|(slot, _)| *slot == index)
                        .expect("initial slot")
                        .1
                };
                let low = product_reference(before(V0 + 2 * n), before(V0 + 2 * m), bits);
                let high = if full {
                    product_reference(before(V0 + 2 * n + 1), before(V0 + 2 * m + 1), bits)
                } else {
                    0
                };
                let (after, memory) =
                    eval::state_after(&ir, &setup(&registers)).expect("modeled vector result");
                assert!(memory.is_empty());
                for &(index, initial) in &registers {
                    let expected = if index == V0 + 2 * d {
                        low
                    } else if index == V0 + 2 * d + 1 {
                        high
                    } else {
                        initial
                    };
                    assert_eq!(
                        after.get(&index).copied().unwrap_or(initial),
                        expected,
                        "word {word:#010x}, row {row}, register {index}"
                    );
                }
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 1044);
}

#[test]
fn a_system_register_write_reads_the_register_its_word_names() {
    // msr dit, xzr; msr dit, x16; msr dit, x3
    for (word, expected) in [
        (0xd51b_42bfu32, velk_ir::ir::Expr::constant(0)),
        (0xd51b_42b0, velk_ir::ir::Expr::reg(16, 64)),
        (0xd51b_42a3, velk_ir::ir::Expr::reg(3, 64)),
    ] {
        let ir = lifted(&[word, RET]);
        let written: Vec<_> = ir
            .blocks
            .iter()
            .flat_map(|block| &block.stmts)
            .filter_map(|stmt| match stmt {
                Stmt::Machine {
                    instruction: velk_ir::ir::MachineInstruction::ArmSystem { write: true, .. },
                    inputs,
                    ..
                } => Some(inputs.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(written, [vec![expected]], "word {word:#010x}");
    }
}

#[test]
fn sqdmulh_status_accesses_stay_unsupported_after_optimization() {
    const SQDMULH: u32 = 0x4ea2_b420;
    const MRS: u32 = 0xd53b_4420;
    const MSR: u32 = 0xd51b_4420;
    for words in [
        vec![0xd280_0aa0, SQDMULH, MRS, RET],
        vec![MSR, SQDMULH, MRS, RET],
        vec![SQDMULH, 0x1400_0002, 0xd503_201f, MRS, RET],
    ] {
        let mut ir = lifted(&words);
        for optimized in [false, true] {
            if optimized {
                crate::passes::optimize(&mut ir, false);
            }
            let statements: Vec<_> = ir.blocks.iter().flat_map(|block| &block.stmts).collect();
            assert!(
                statements.iter().any(|stmt| matches!(stmt,
                Stmt::Unsupported { text, writes: Some(writes) , .. }
                if text.starts_with("MRS") && writes.contains(&0))),
                "{}",
                ir.render()
            );
            if words.contains(&MSR) {
                assert!(statements.iter().any(|stmt| matches!(stmt,
                    Stmt::Unsupported { text, .. } if text.starts_with("MSR"))));
            }
            assert!(statements.iter().any(|stmt| matches!(stmt,
                Stmt::Assign { dest, .. } if dest.index == V0)));
            assert_eq!(
                eval::run(&ir, &setup(&[(0, 0x55)])),
                Outcome::Unknown("unsupported instruction")
            );
            assert!(crate::ssa::entry_demands(&ir, &[]).is_none());
            let rendered = velk_render::render::render(
                &ir,
                &[],
                &velk_render::render::Symbols::default(),
                &[],
            );
            assert!(rendered.contains("unsupported: MRS"), "{rendered}");
        }
    }
}

#[test]
fn sqdmulh_scalar_and_indexed_forms_stay_unsupported() {
    for word in [0x5e62_b420, 0x5ea2_b420, 0x0f42_c020, 0x4fa2_c820] {
        let ir = lifted(&[word, RET]);
        assert!(
            ir.blocks
                .iter()
                .flat_map(|block| &block.stmts)
                .any(|stmt| matches!(stmt,
            Stmt::Unsupported { text, .. } if text.starts_with("SQDMULH"))),
            "{}",
            ir.render()
        );
        assert_eq!(
            eval::run(&ir, &setup(&[])),
            Outcome::Unknown("unsupported instruction")
        );
    }
}

#[test]
fn sqdmulh_preserves_a_retained_integer_comparison() {
    for value in [0, 1, u64::MAX] {
        // cmp x0, #0; sqdmulh v0.4s, v1.4s, v2.4s; b.eq true; return 0/1.
        let ir = lifted(&[
            0xf100_001f,
            0x4ea2_b420,
            0x5400_0060,
            0xd280_0000,
            RET,
            0xd280_0020,
            RET,
        ]);
        assert!(
            !ir.blocks
                .iter()
                .flat_map(|block| &block.stmts)
                .any(|stmt| matches!(stmt, Stmt::Unsupported { .. } | Stmt::BrifFlags { .. }))
        );
        let Outcome::Return {
            value: returned, ..
        } = eval::run(&ir, &setup(&[(0, value)]))
        else {
            panic!("modeled comparison");
        };
        assert_eq!(returned, u64::from(value == 0));
    }
}
#[test]
fn scalar_half_immediates_preserve_exact_bits_and_other_registers() {
    let registers: Vec<_> = (0u16..96)
        .map(|index| {
            let value = if index == velk_arch::arch::stack_pointer(Isa::AArch64) {
                eval::STACK_TOP
            } else {
                eval::hash(0x5eed, u64::from(index))
            };
            (index, value)
        })
        .collect();
    let mut checked = 0;
    for immediate in 0u32..256 {
        let bit = u64::from(immediate >> 6 & 1);
        let expected = u64::from(immediate >> 7) << 15
            | (bit ^ 1) << 14
            | (bit * 3) << 12
            | u64::from(immediate & 63) << 6;
        for destination in 0u16..32 {
            let word = 0x1ee0_1000 | immediate << 13 | u32::from(destination);
            let ir = lifted(&[word, RET]);
            assert!(
                !ir.blocks.iter().flat_map(|block| &block.stmts).any(|stmt| {
                    matches!(
                        stmt,
                        Stmt::Unsupported { .. } | Stmt::Call { .. } | Stmt::Store { .. }
                    )
                }),
                "{word:#010x}: {}",
                ir.render()
            );
            let (after, memory) = eval::state_after(&ir, &setup(&registers))
                .expect("a scalar immediate move has complete integer semantics");
            assert!(memory.is_empty());
            let slot = V0 + 2 * destination;
            for &(index, initial) in &registers {
                let wanted = if index == slot {
                    expected
                } else if index == slot + 1 {
                    0
                } else {
                    initial
                };
                assert_eq!(
                    after.get(&index).copied().unwrap_or(initial),
                    wanted,
                    "{word:#010x}, register {index}"
                );
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 8192);
}
#[test]
fn scalar_half_immediate_rejects_nonencodable_decoded_values() {
    for value in [
        0.0,
        -0.0,
        0.0625,
        32.0,
        1.03125,
        1.1,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::NAN,
        f64::from_bits(1),
    ] {
        assert!(super::half_immediate(value).is_none(), "{value:?}");
    }
    for (value, bits) in [
        (0.125, 0x3000),
        (-0.125, 0xb000),
        (1.0, 0x3c00),
        (-1.0, 0xbc00),
        (1.0625, 0x3c40),
        (31.0, 0x4fc0),
    ] {
        assert_eq!(super::half_immediate(value), Some(bits), "{value:?}");
    }
}

#[test]
fn scalar_half_immediate_does_not_enable_other_half_operations() {
    use yaxpeax_arm::armv8::a64::Opcode;

    for (word, opcode) in [
        (0x1ee2_2820u32, Opcode::FADD),
        (0x1ee2_4020, Opcode::FCVT),
        (0x0f03_fe00, Opcode::FMOV),
    ] {
        let (decoded, issue) = super::decode(&word.to_le_bytes(), 0);
        assert!(issue.is_none(), "{word:#010x}: {issue:?}");
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].instruction.opcode, opcode, "{word:#010x}");
        let mut ir = lifted(&[word, RET]);
        for optimized in [false, true] {
            if optimized {
                crate::passes::optimize(&mut ir, false);
            }
            assert!(
                ir.blocks
                    .iter()
                    .flat_map(|block| &block.stmts)
                    .any(|stmt| matches!(stmt, Stmt::Unsupported { .. })),
                "{word:#010x}, optimized={optimized}: {}",
                ir.render()
            );
            assert!(matches!(eval::run(&ir, &setup(&[])), Outcome::Unknown(_)));
        }
    }
}

mod half_immediate_decoder {
    use yaxpeax_arch::{Decoder, ReaderBuilder};
    use yaxpeax_arm::armv8::a64::{InstDecoder, Opcode, Operand, SIMDSizeCode};

    #[test]
    fn scalar_half_immediate_decodes_every_constant_and_destination() {
        let mut checked = 0;
        for immediate in 0u32..256 {
            let exponent =
                if immediate & 0x40 == 0 { 0x400 } else { 0x3fc } | u64::from(immediate >> 4 & 3);
            let expected =
                u64::from(immediate >> 7) << 63 | exponent << 52 | u64::from(immediate & 15) << 48;
            for destination in 0u16..32 {
                let word = 0x1ee0_1000 | immediate << 13 | u32::from(destination);
                let bytes = word.to_le_bytes();
                let mut reader = ReaderBuilder::<u64, u8>::read_from(&bytes[..]);
                let decoded = InstDecoder::default()
                    .decode(&mut reader)
                    .unwrap_or_else(|error| panic!("{word:#010x}: {error}"));
                assert_eq!(decoded.opcode, Opcode::FMOV, "{word:#010x}");
                assert!(
                    matches!(decoded.operands[0], Operand::SIMDRegister(SIMDSizeCode::H, number) if number == destination)
                );
                let Operand::ImmediateDouble(value) = decoded.operands[1] else {
                    panic!("{word:#010x}: {:?}", decoded.operands);
                };
                assert_eq!(value.to_bits(), expected, "{word:#010x}");
                assert!(
                    decoded.operands[2..]
                        .iter()
                        .all(|operand| matches!(operand, Operand::Nothing))
                );
                checked += 1;
            }
        }
        assert_eq!(checked, 8192);
    }
}

fn precise_calls(ir: &mut FunctionIr, changed: &[u16]) {
    let mut registers = velk_types::types::Registers::default();
    for register in changed {
        registers.insert(*register);
    }
    for stmt in ir.blocks.iter_mut().flat_map(|block| &mut block.stmts) {
        if let Stmt::Call { clobbers, .. } = stmt {
            *clobbers = Some(registers);
        }
    }
}

#[test]
fn decoded_bl_defines_original_next_pc_before_a_preserving_leaf() {
    let mut ir = lifted(&[0x9400_0008, 0xaa1e_03e0, RET]);
    precise_calls(&mut ir, &[]);
    let statements = &ir.blocks[0].stmts;
    let call = statements
        .iter()
        .position(|stmt| matches!(stmt, Stmt::Call { .. }))
        .unwrap();
    assert!(matches!(
        statements[call - 1],
        Stmt::Assign {
            dest: velk_ir::ir::RegRef {
                index: 30,
                width: 64
            },
            value: velk_ir::ir::Expr::Const(4),
            ..
        }
    ));
    assert!(matches!(
        statements[call],
        Stmt::Call {
            kind: velk_types::types::CallKind::Invoke,
            target: Some(32),
            ..
        }
    ));
    assert!(!statements[call].call_clobbers().contains(&30));
    let Outcome::Return { value, calls, .. } = eval::run(&ir, &setup(&[(30, 0x9876)])) else {
        panic!("modeled BL");
    };
    assert_eq!(value, 4);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].target, Some(32));
}

#[test]
fn decoded_blr_x30_captures_old_target_before_link_definition_once() {
    let mut ir = lifted(&[0xd63f_03c0, 0xaa1e_03e0, RET]);
    precise_calls(&mut ir, &[]);
    let statements = &ir.blocks[0].stmts;
    let call = statements
        .iter()
        .position(|stmt| matches!(stmt, Stmt::Call { .. }))
        .unwrap();
    assert!(matches!(
        statements[call - 2],
        Stmt::Assign {
            dest: velk_ir::ir::RegRef {
                index: velk_ir::ir::EXCHANGE,
                width: 64
            },
            value: velk_ir::ir::Expr::Reg {
                index: 30,
                width: 64
            },
            ..
        }
    ));
    assert!(matches!(
        statements[call - 1],
        Stmt::Assign {
            dest: velk_ir::ir::RegRef {
                index: 30,
                width: 64
            },
            value: velk_ir::ir::Expr::Const(4),
            ..
        }
    ));
    assert!(matches!(
        statements[call],
        Stmt::Call {
            through: Some(velk_ir::ir::Expr::Reg {
                index: velk_ir::ir::EXCHANGE,
                width: 64
            }),
            ..
        }
    ));
    let Outcome::Return { value, calls, .. } = eval::run(&ir, &setup(&[(30, 0x8765)])) else {
        panic!("modeled BLR");
    };
    assert_eq!(value, 4);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].target, Some(0x8765));
}

#[test]
fn decoded_blr_other_register_defines_link_without_an_unneeded_snapshot() {
    let mut ir = lifted(&[0xd63f_0000, 0xaa1e_03e0, RET]);
    precise_calls(&mut ir, &[]);
    assert!(!ir.blocks.iter().flat_map(|block| &block.stmts).any(
        |stmt| matches!(stmt, Stmt::Assign { dest, .. } if dest.index == velk_ir::ir::EXCHANGE)
    ));
    let Outcome::Return { value, calls, .. } = eval::run(&ir, &setup(&[(0, 0x7654), (30, 0x9999)]))
    else {
        panic!("modeled BLR");
    };
    assert_eq!(value, 4);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].target, Some(0x7654));
}

#[test]
fn callee_link_clobbers_are_separate_from_the_decoded_link_definition() {
    for precise in [false, true] {
        let mut ir = lifted(&[0x9400_0008, 0xaa1e_03e0, RET]);
        if precise {
            precise_calls(&mut ir, &[30]);
        }
        let call = ir
            .blocks
            .iter()
            .flat_map(|block| &block.stmts)
            .find(|stmt| matches!(stmt, Stmt::Call { .. }))
            .unwrap();
        assert!(call.call_clobbers().contains(&30));
        assert!(
            velk_ir::ir::visit::statement_registers(call)
                .0
                .contains(&30)
        );
        assert!(
            !call
                .preserved_output_sources()
                .iter()
                .any(|(_, register)| *register == 30)
        );
        let Outcome::Return { value, .. } = eval::run(&ir, &setup(&[(30, 0x9876)])) else {
            panic!("modeled BL");
        };
        assert_eq!(value, 0);
    }
}

#[test]
fn branches_and_system_calls_write_no_link_value() {
    for words in [&[0xd61f_03c0][..], &[0xd400_0001, RET][..]] {
        let ir = lifted(words);
        assert!(
            !ir.blocks
                .iter()
                .flat_map(|block| &block.stmts)
                .any(|stmt| matches!(stmt, Stmt::Assign { dest, .. } if dest.index == 30))
        );
    }
}
