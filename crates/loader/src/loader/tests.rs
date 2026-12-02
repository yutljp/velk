use super::*;
use object::Endianness;
use std::path::Path;
use velk_base::target::{Format, Isa};

#[test]
fn pointer_and_word_decoding() {
    let mut image = Image::from_code(Isa::AArch64, 0x1000, (1..=8).collect());
    assert!(matches!(
        image.read_pointer(0x1000),
        Some(Pointer::Address(0x0807_0605_0403_0201))
    ));
    assert_eq!(image_reads::word(&image, 0x1000, 4), Some(0x0403_0201));
    assert_eq!(image_reads::word(&image, 0x1000, 9), None);
    assert!(image.read_pointer(0x1001).is_none());
    image.byte_order = Some(Endianness::Big);
    assert!(matches!(
        image.read_pointer(0x1000),
        Some(Pointer::Address(0x0102_0304_0506_0708))
    ));
    image.byte_order = None;
    assert!(image.read_pointer(0x1000).is_none());
}

fn parsed_elf(byte_order: Endianness) -> Image {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let object = object::write::Object::new(
        object::BinaryFormat::Elf,
        object::Architecture::Aarch64,
        byte_order,
    );
    let bytes = object.write().expect("ELF object");
    let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "velk-byte-order-{}-{sequence}.o",
        std::process::id()
    ));
    std::fs::write(&path, bytes).expect("scratch object");
    let image = crate::loader::load_file(&path);
    std::fs::remove_file(&path).expect("remove scratch object");
    image.expect("parsed ELF object")
}

#[test]
fn byte_order_raw_code_has_the_explicit_ir_contract() {
    for isa in [Isa::X86_64, Isa::AArch64] {
        assert_eq!(
            Image::from_code(isa, 0, Vec::new()).byte_order(),
            Some(Endianness::Little)
        );
    }
    assert_eq!(
        Image::from_code(Isa::Unsupported, 0, Vec::new()).byte_order(),
        None
    );
}

#[test]
fn byte_order_elf_comes_from_the_object_reader() {
    for order in [Endianness::Little, Endianness::Big] {
        let image = parsed_elf(order);
        assert_eq!(image.format, Format::Elf);
        assert_eq!(image.isa, Isa::AArch64);
        assert_eq!(image.byte_order(), Some(order));
    }
}

#[test]
fn byte_order_existing_pe_coff_and_macho_are_preserved() {
    let fixtures = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../..")).join("tests/fixtures");
    for (name, format) in [
        ("pe64.exe", Format::Pe),
        ("pe64.obj", Format::Coff),
        ("arm64_macho.o", Format::MachO),
    ] {
        let image = crate::loader::load_file(&fixtures.join(name))
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(image.format, format, "{name}");
        assert_eq!(image.byte_order(), Some(Endianness::Little), "{name}");
    }
}

#[test]
fn byte_order_debug_information_is_read_in_the_images_order() {
    // An image of either order with no debug information has none to
    // read, and reading it is no error.
    for order in [Endianness::Big, Endianness::Little] {
        let image = parsed_elf(order);
        assert!(dwarf::function_types(&image, 0).is_none());
        assert!(dwarf::functions(&image).is_empty());
        assert!(dwarf::calls::call_index(&image).is_ok());
    }
    assert_eq!(
        dwarf::order(&parsed_elf(Endianness::Big)),
        gimli::RunTimeEndian::Big
    );
    assert_eq!(
        dwarf::order(&parsed_elf(Endianness::Little)),
        gimli::RunTimeEndian::Little
    );
}
