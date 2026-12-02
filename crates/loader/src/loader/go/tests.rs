use crate::loader::{Image, Section};
use velk_base::target::Isa;

#[test]
fn discovers_functions_after_an_unreadable_section() {
    for unreadable in [false, true] {
        let mut image = table_image(Isa::X86_64);
        if unreadable {
            image.sections.insert(
                0,
                Section {
                    name: ".bss".into(),
                    vaddr: 0x8000,
                    size: 8,
                    file_offset: None,
                    file_size: 0,
                    executable: false,
                    loaded: true,
                    read_only: false,
                },
            );
        }
        image.add_go_functions();
        assert!(image.go, "unreadable section: {unreadable}");
        assert_eq!(image.functions.len(), 1);
        assert_eq!(image.functions[&0x1020].name.as_deref(), Some("main.work"));
    }
}

fn table_image(isa: Isa) -> Image {
    let mut image = Image::from_code(isa, 0x1000, vec![0xc3; 64]);
    let mut data = vec![0; 184];
    for (offset, value) in [
        (0, 0x4000u64),
        (8, 0x5000),
        (16, 128),
        (104, 0x6000),
        (112, 256),
        (128, 0x7000),
        (136, 2),
        (176, 0x1000),
    ] {
        data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    let mut names = vec![0; 128];
    names[..10].copy_from_slice(b"main.work\0");
    let mut table = vec![0; 16];
    table[..4].copy_from_slice(&0x20u32.to_le_bytes());
    for (name, vaddr, bytes) in [
        (".data", 0x2000, data),
        (".gopclntab", 0x4000, vec![0; 8]),
        (".names", 0x5000, names),
        (".funcdata", 0x6000, vec![0; 512]),
        (".functab", 0x7000, table),
    ] {
        image.sections.push(Section {
            name: name.into(),
            vaddr,
            size: bytes.len() as u64,
            file_offset: (image.bytes.len() as u64).checked_add(image.slice_offset),
            file_size: bytes.len() as u64,
            executable: false,
            loaded: true,
            read_only: false,
        });
        image.bytes.extend(bytes);
    }
    image
}

fn write_word(image: &mut Image, section: &str, offset: usize, bytes: &[u8]) {
    let section = image
        .sections
        .iter()
        .find(|item| item.name == section)
        .unwrap();
    let start = section.file_offset.unwrap() as usize + offset;
    image.bytes[start..start + bytes.len()].copy_from_slice(bytes);
}

#[test]
fn invalid_table_offsets_do_not_name_functions() {
    for isa in [Isa::X86_64, Isa::AArch64] {
        for (section, offset, bytes) in [
            (".functab", 4, (-8i32).to_le_bytes().to_vec()),
            (".functab", 4, i32::MIN.to_le_bytes().to_vec()),
            (".functab", 4, 256i32.to_le_bytes().to_vec()),
            (".functab", 4, 252i32.to_le_bytes().to_vec()),
            (".funcdata", 4, (-1i32).to_le_bytes().to_vec()),
            (".funcdata", 4, 128i32.to_le_bytes().to_vec()),
            (".data", 16, 9u64.to_le_bytes().to_vec()),
            (".data", 112, 7u64.to_le_bytes().to_vec()),
            (".data", 136, 3u64.to_le_bytes().to_vec()),
            (".functab", 0, 64u32.to_le_bytes().to_vec()),
        ] {
            let mut image = table_image(isa);
            write_word(&mut image, section, offset, &bytes);
            assert!(
                super::functions(&image).is_empty(),
                "{isa:?}: {section}, {offset}, {bytes:?}"
            );
        }
    }
}

#[test]
fn wrapped_tables_and_code_addresses_are_rejected() {
    for isa in [Isa::X86_64, Isa::AArch64] {
        for (name, field) in [(".functab", 128), (".funcdata", 104), (".names", 8)] {
            let mut image = table_image(isa);
            let base = u64::MAX - 3;
            write_word(&mut image, ".data", field, &base.to_le_bytes());
            image
                .sections
                .iter_mut()
                .find(|section| section.name == name)
                .unwrap()
                .vaddr = base;
            let mut low = image
                .sections
                .iter()
                .find(|section| section.name == ".funcdata")
                .unwrap()
                .clone();
            low.name = ".low".into();
            low.vaddr = 0;
            low.size = 128;
            low.file_size = 128;
            image.sections.push(low);
            assert!(super::functions(&image).is_empty(), "{isa:?}: {name}");
        }
        let mut image = table_image(isa);
        let base = u64::MAX - 16;
        write_word(&mut image, ".data", 176, &base.to_le_bytes());
        image.sections[0].vaddr = base;
        assert!(super::functions(&image).is_empty(), "{isa:?}: text");
    }
}

#[test]
fn negative_function_offsets_do_not_read_before_the_table() {
    for isa in [Isa::X86_64, Isa::AArch64] {
        let mut image = table_image(isa);
        write_word(&mut image, ".functab", 4, &(-8i32).to_le_bytes());
        write_word(&mut image, ".data", 104, &0x6008u64.to_le_bytes());
        assert!(super::functions(&image).is_empty());
    }
}

#[test]
fn names_at_the_end_of_the_table_are_bounded() {
    for isa in [Isa::X86_64, Isa::AArch64] {
        let mut image = table_image(isa);
        write_word(&mut image, ".data", 16, &10u64.to_le_bytes());
        let functions = super::functions(&image);
        assert_eq!(functions.len(), 1);
        assert_eq!(functions[0].name, "main.work");
        write_word(&mut image, ".data", 16, &9u64.to_le_bytes());
        assert!(super::functions(&image).is_empty());
    }
}

fn table_functions(entries: &[u8], data: &[u8], names: &[u8], text: u64) -> Vec<super::GoFunction> {
    let mut functions = Vec::new();
    super::walk_table(entries, data, names, text, |addr, name, _args| {
        functions.push(super::GoFunction {
            addr,
            name: String::from_utf8_lossy(name).into_owned(),
        });
    });
    functions
}

#[test]
fn invalid_entries_do_not_hide_later_valid_entries() {
    let mut entries = [0; 24];
    entries[4..8].copy_from_slice(&(-1i32).to_le_bytes());
    entries[8..12].copy_from_slice(&32u32.to_le_bytes());
    let functions = table_functions(&entries, &[0; 8], b"main.work\0", 0x1000);
    assert_eq!(functions.len(), 1);
    assert_eq!(functions[0].addr, 0x1020);
    assert_eq!(functions[0].name, "main.work");
    for length in 0..16 {
        assert!(table_functions(&entries[..length], &[0; 8], b"main.work\0", 0x1000).is_empty());
    }
    assert!(table_functions(&entries, &[0; 8], b"main.work", 0x1000).is_empty());
}

#[test]
fn function_argument_size_is_bounded_and_rejects_negative_values() {
    let mut entries = [0; 16];
    entries[..4].copy_from_slice(&0x20u32.to_le_bytes());
    let mut data = [0; 12];
    data[8..].copy_from_slice(&24u32.to_le_bytes());
    let mut sizes = Vec::new();
    super::walk_table(&entries, &data, b"main.work\0", 0x1000, |_, _, args| {
        sizes.push(args);
    });
    assert_eq!(sizes, [Some(24)]);

    data[8..].copy_from_slice(&(-1i32).to_le_bytes());
    super::walk_table(&entries, &data, b"main.work\0", 0x1000, |_, _, args| {
        sizes.push(args);
    });
    assert_eq!(sizes, [Some(24), None]);
}
