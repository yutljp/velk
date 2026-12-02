use super::*;

fn fixture() -> Image {
    let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .join("tests/fixtures/seh.O2.dll");
    crate::loader::load_file(&path).unwrap()
}

fn write_word(image: &mut Image, address: u64, value: u32) {
    let offset = image.virtual_offset(address).unwrap() as usize;
    image.bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn bad_scope_rows_and_counts_preserve_later_tables() {
    let original = fixture();
    let first = &original.exception_handlers[0];
    let table = first.data;
    let function = first.function;
    let later = original.exception_handlers[1].function;
    assert_eq!(first.scopes.len(), 1);
    for (offset, value) in [
        (0, u32::MAX),
        (4, 0),
        (8, u32::MAX),
        (12, 0x7fff_ffff),
        (16, u32::MAX),
    ] {
        let mut image = fixture();
        write_word(&mut image, table + offset, value);
        let handlers = read(&image);
        assert!(
            handlers
                .iter()
                .find(|h| h.function == function)
                .is_none_or(|h| h.scopes.is_empty()),
            "offset {offset}"
        );
        assert_eq!(
            handlers
                .iter()
                .find(|h| h.function == later)
                .unwrap()
                .scopes
                .len(),
            1
        );
    }
}

#[test]
fn malformed_cpp_tables_are_bounded() {
    let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .join("tests/fixtures/seh_cpp.O2.dll");
    for offset in [0, 12, 16] {
        let mut image = crate::loader::load_file(&path).unwrap();
        let function_info_address = image.exception_handlers[0].data;
        write_word(&mut image, function_info_address + offset, u32::MAX);
        let handlers = read(&image);
        assert!(!handlers.is_empty());
        assert!(handlers.iter().all(|h| h.catches.is_empty()));
    }
}
