use std::collections::HashMap;

use super::patch_aarch64;
use object::elf;

fn patched(instruction: u32, pc: u64, value: u64, r_type: elf::RelocationType) -> u32 {
    let mut bytes = instruction.to_le_bytes().to_vec();
    patch_aarch64(&mut bytes, 0, pc, value, r_type).expect("a modeled relocation");
    u32::from_le_bytes(bytes.try_into().expect("four bytes"))
}

#[test]
fn page_and_offset_relocations_address_the_target() {
    // adrp x8, 0 -> adrp x8, page 1; add x8, x8, #0 -> add x8, x8, #0x28.
    assert_eq!(
        patched(0x9000_0008, 0x10, 0x1028, elf::R_AARCH64_ADR_PREL_PG_HI21),
        0xb000_0008
    );
    assert_eq!(
        patched(0x9100_0108, 0x14, 0x1028, elf::R_AARCH64_ADD_ABS_LO12_NC),
        0x9100_a108
    );
    for (kind, expected) in [
        (elf::R_AARCH64_LDST8_ABS_LO12_NC, 0xffc00),
        (elf::R_AARCH64_LDST16_ABS_LO12_NC, 0x7fc00),
        (elf::R_AARCH64_LDST32_ABS_LO12_NC, 0x3fc00),
        (elf::R_AARCH64_LDST64_ABS_LO12_NC, 0x1fc00),
        (elf::R_AARCH64_LDST128_ABS_LO12_NC, 0xfc00),
    ] {
        assert_eq!(
            patched(0x8000_0001, 0, 0x13ff, kind),
            0x8000_0001 | expected
        );
    }
    // ldr x8, [x8] scales the offset by its 8-byte access.
    assert_eq!(
        patched(0xf940_0108, 0x14, 0x1028, elf::R_AARCH64_LDST64_ABS_LO12_NC),
        0xf940_1508
    );
}

#[test]
fn a_call_relocation_encodes_the_displacement() {
    // bl 0 at 0x20 calling 0x8: two words back.
    assert_eq!(
        patched(0x9400_0000, 0x20, 0x8, elf::R_AARCH64_CALL26),
        0x97ff_fffa
    );
}

/// The displacement the instruction at the start of `bytes` holds
/// after a RISC-V relocation of `r_type` to `value`.
fn riscv_patched(bytes: &mut [u8], pc: u64, value: u64, r_type: elf::RelocationType) -> i64 {
    super::patch_riscv(bytes, 0, pc, value, r_type, &HashMap::new());
    velk_analysis::lift::riscv64::decode::decode(bytes)
        .unwrap()
        .imm
}

#[test]
fn riscv_branches_and_jumps_encode_the_displacement() {
    for displacement in [-4096i64, -2050, -2, 2, 14, 2046, 4094] {
        // beq a0, a1, .
        let mut branch = 0x00b5_0063u32.to_le_bytes();
        let target = 0x10_0000u64.wrapping_add_signed(displacement);
        assert_eq!(
            riscv_patched(&mut branch, 0x10_0000, target, elf::R_RISCV_BRANCH),
            displacement
        );
    }
    for displacement in [-1048576i64, -4098, -2, 2, 2048, 4096, 1048574] {
        // jal ra, .
        let mut jump = 0x0000_00efu32.to_le_bytes();
        let target = 0x20_0000u64.wrapping_add_signed(displacement);
        assert_eq!(
            riscv_patched(&mut jump, 0x20_0000, target, elf::R_RISCV_JAL),
            displacement
        );
    }
    for displacement in [-256i64, -2, 2, 30, 254] {
        // c.beqz a0, .
        let mut branch = 0xc101u16.to_le_bytes();
        let target = 0x1000u64.wrapping_add_signed(displacement);
        assert_eq!(
            riscv_patched(&mut branch, 0x1000, target, elf::R_RISCV_RVC_BRANCH),
            displacement
        );
    }
    for displacement in [-2048i64, -2, 2, 34, 1024, 2046] {
        // c.j .
        let mut jump = 0xa001u16.to_le_bytes();
        let target = 0x1000u64.wrapping_add_signed(displacement);
        assert_eq!(
            riscv_patched(&mut jump, 0x1000, target, elf::R_RISCV_RVC_JUMP),
            displacement
        );
    }
}

#[test]
fn riscv_address_pairs_reach_the_target() {
    let decode = velk_analysis::lift::riscv64::decode::decode;
    for displacement in [
        -0x12345i64,
        -0x801,
        -0x800,
        -1,
        0,
        0x7ff,
        0x800,
        0x7654_3210,
    ] {
        let pc = 0x4000_0000u64;
        let target = pc.wrapping_add_signed(displacement);
        // auipc ra, 0; jalr ra, 0(ra)
        let mut call = [0x0000_0097u32.to_le_bytes(), 0x0000_80e7u32.to_le_bytes()].concat();
        super::patch_riscv(
            &mut call,
            0,
            pc,
            target,
            elf::R_RISCV_CALL_PLT,
            &HashMap::new(),
        );
        let reached = decode(&call).unwrap().imm + decode(&call[4..]).unwrap().imm;
        assert_eq!(reached, displacement);
        // auipc a0, 0; addi a0, a0, 0; sd a1, 0(a0), the last two
        // completing the address of the first.
        let high_parts = HashMap::from([(pc, target)]);
        let mut pair = [
            0x0000_0517u32.to_le_bytes(),
            0x0005_0513u32.to_le_bytes(),
            0x00b5_3023u32.to_le_bytes(),
        ]
        .concat();
        super::patch_riscv(
            &mut pair,
            0,
            pc,
            target,
            elf::R_RISCV_PCREL_HI20,
            &high_parts,
        );
        super::patch_riscv(
            &mut pair,
            4,
            pc + 4,
            pc,
            elf::R_RISCV_PCREL_LO12_I,
            &high_parts,
        );
        super::patch_riscv(
            &mut pair,
            8,
            pc + 8,
            pc,
            elf::R_RISCV_PCREL_LO12_S,
            &high_parts,
        );
        let high = decode(&pair).unwrap().imm;
        assert_eq!(high + decode(&pair[4..]).unwrap().imm, displacement);
        assert_eq!(high + decode(&pair[8..]).unwrap().imm, displacement);
    }
    // lui a0, 0; addi a0, a0, 0 with an absolute address.
    for address in [0u64, 0x7ff, 0x800, 0x1234_5678, 0x7fff_f7ff] {
        let mut pair = [0x0000_0537u32.to_le_bytes(), 0x0005_0513u32.to_le_bytes()].concat();
        super::patch_riscv(&mut pair, 0, 0, address, elf::R_RISCV_HI20, &HashMap::new());
        super::patch_riscv(
            &mut pair,
            4,
            4,
            address,
            elf::R_RISCV_LO12_I,
            &HashMap::new(),
        );
        assert_eq!(
            (decode(&pair).unwrap().imm + decode(&pair[4..]).unwrap().imm) as u64,
            address
        );
    }
}

#[test]
fn riscv_sums_and_differences_change_the_stored_value() {
    let mut data = 0x1000u32.to_le_bytes();
    super::patch_riscv(&mut data, 0, 0, 0x234, elf::R_RISCV_ADD32, &HashMap::new());
    super::patch_riscv(&mut data, 0, 0, 0x34, elf::R_RISCV_SUB32, &HashMap::new());
    assert_eq!(u32::from_le_bytes(data), 0x1200);
    let mut byte = [0xc5u8];
    super::patch_riscv(&mut byte, 0, 0, 0x2a, elf::R_RISCV_SET6, &HashMap::new());
    assert_eq!(byte, [0xea]);
    super::patch_riscv(&mut byte, 0, 0, 0x0a, elf::R_RISCV_SUB6, &HashMap::new());
    assert_eq!(byte, [0xe0]);
    // A place the bytes do not hold is left alone.
    let mut short = [0u8; 2];
    super::patch_riscv(&mut short, 0, 0, 8, elf::R_RISCV_JAL, &HashMap::new());
    assert_eq!(short, [0, 0]);
}
