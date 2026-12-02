use std::collections::HashMap;

use crate::loader::Image;
use crate::target::Isa;

use super::{
    DisassemblyLine, RawInstruction, Reference, ReferenceKind, comment, format_lines, listing,
    quoted,
};

#[test]
fn resolves_x86_pc_relative_and_i386_absolute_memory() {
    let mut x86 = Image::from_code(
        Isa::X86_64,
        0x1000,
        vec![0x48, 0x8d, 0x3d, 0xf9, 0x0f, 0x00, 0x00],
    );
    x86.data_symbols.insert(0x2000, "g_name".to_owned());
    let lines = listing(&x86, 0x1000, 7, 1, &[]).expect("x86 listing");
    assert_eq!(lines[0].comment.as_deref(), Some("g_name"));

    let mut i386 = Image::from_code(Isa::I386, 0x1000, vec![0xa1, 0x00, 0x20, 0x00, 0x00]);
    i386.data_symbols.insert(0x2000, "g_counter".to_owned());
    let lines = listing(&i386, 0x1000, 5, 1, &[]).expect("i386 listing");
    assert_eq!(lines[0].comment.as_deref(), Some("g_counter"));
}

#[test]
fn resolves_aarch64_adrp_add_pair() {
    let code: Vec<u8> = [0x90000000u32, 0x9100c000, 0xd65f03c0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let mut image = Image::from_code(Isa::AArch64, 0x1000, code);
    image.data_symbols.insert(0x1030, "g_counter".to_owned());
    let lines = listing(&image, 0x1000, 12, 3, &[]).expect("AArch64 listing");
    assert_eq!(lines[1].comment.as_deref(), Some("g_counter"));
}

#[test]
fn relocatable_operands_need_a_named_relocation() {
    let mut image = Image::from_code(Isa::X86_64, 0x1000, vec![0xe8, 0, 0, 0, 0]);
    image.relocatable = true;
    let lines = listing(&image, 0x1000, 5, 1, &[]).expect("relocatable listing");
    assert_eq!(lines[0].comment, None);

    image
        .relocation_symbols
        .insert(0x1001, "external_call".to_owned());
    let lines = listing(&image, 0x1000, 5, 1, &[]).expect("relocated listing");
    assert_eq!(lines[0].comment.as_deref(), Some("external_call"));

    let instruction = RawInstruction {
        addr: 0x1000,
        end: 0x1005,
        text: "call 0x1005".to_owned(),
        reference: Some(Reference {
            address: 0x1005,
            kind: ReferenceKind::Branch,
        }),
    };
    let literals = HashMap::from([(0x1005, "placeholder".to_owned())]);
    assert_eq!(
        comment(&image, &instruction, &literals, &[]).as_deref(),
        Some("external_call")
    );
}

#[test]
fn resolves_memory_references_to_imports() {
    let mut image = Image::from_code(Isa::X86_64, 0x1000, vec![0x90]);
    image.imports.insert(0x2000, "imported_data".to_owned());
    let instruction = RawInstruction {
        addr: 0x1000,
        end: 0x1001,
        text: "mov rax, [0x2000]".to_owned(),
        reference: Some(Reference {
            address: 0x2000,
            kind: ReferenceKind::Memory,
        }),
    };
    assert_eq!(
        comment(&image, &instruction, &HashMap::new(), &[]).as_deref(),
        Some("imported_data")
    );
}

#[test]
fn string_comments_precede_symbols_and_are_escaped_and_truncated() {
    let image = Image::from_code(
        Isa::X86_64,
        0x1000,
        vec![0x48, 0x8d, 0x3d, 0xf9, 0x0f, 0x00, 0x00],
    );
    let instruction = RawInstruction {
        addr: 0x1000,
        end: 0x1007,
        text: "lea rdi, [rip + 0xff9]".to_owned(),
        reference: Some(Reference {
            address: 0x2000,
            kind: ReferenceKind::Memory,
        }),
    };
    let mut image = image;
    image.data_symbols.insert(0x2000, "g_name".to_owned());
    let literals = HashMap::from([(0x2000, "a\"bc".to_owned())]);
    assert_eq!(
        comment(&image, &instruction, &literals, &[]).as_deref(),
        Some("\"a\\\"bc\"")
    );
    assert_eq!(quoted(&"x".repeat(50)), format!("\"{}…\"", "x".repeat(48)));
    let wide = HashMap::from([(0x2000, "wide😀".to_owned())]);
    assert_eq!(
        comment(&image, &instruction, &wide, &[]).as_deref(),
        Some("\"wide😀\"")
    );
}

#[test]
fn uses_a_previously_decoded_string_at_the_referenced_address() {
    let image = Image::from_code(
        Isa::X86_64,
        0x1000,
        vec![0x48, 0x8d, 0x3d, 0xf9, 0x0f, 0x00, 0x00],
    );
    let decoded = crate::eval::emulation::DecodedString {
        addr: 0x2000,
        function: 0x1000,
        site: 0x1000,
        decoder: 0x1000,
        decoder_name: None,
        key: None,
        stack: false,
        encoding: "utf8",
        text: "decoded-name".to_owned(),
        evidence: Vec::new(),
        target: None,
    };
    let lines = listing(&image, 0x1000, 7, 1, &[decoded]).expect("listing with a decoded string");
    assert_eq!(lines[0].comment.as_deref(), Some("\"decoded-name\""));
}

#[test]
fn comments_align_in_text_output() {
    let lines = [
        DisassemblyLine {
            addr: 0x10,
            instruction: "ret".to_owned(),
            comment: Some("return".to_owned()),
        },
        DisassemblyLine {
            addr: 0x20,
            instruction: "call 0x30".to_owned(),
            comment: Some("target".to_owned()),
        },
    ];
    let rendered = format_lines(&lines);
    let first_semicolon = rendered[0].find(';').expect("first comment");
    let second_semicolon = rendered[1].find(';').expect("second comment");
    assert_eq!(first_semicolon, second_semicolon);
    assert!(rendered[1].ends_with("; target"));
}
