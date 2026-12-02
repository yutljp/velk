use object::{Object as _, ObjectSection as _};

use super::*;

fn fixture(name: &str) -> velk_loader::loader::Image {
    let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .join("tests/fixtures")
        .join(name);
    velk_analysis::lift::load(&path).expect("a PE fixture")
}

fn change(address: u64, bytes: &[u8]) -> crate::emulation::MemoryChange {
    crate::emulation::MemoryChange {
        address: velk_base::addr::format(address),
        bytes: bytes.to_vec(),
        hex: String::new(),
    }
}

fn imports(file: &object::File<'_>) -> Vec<(String, String)> {
    file.imports()
        .expect("the imports")
        .map(|import| {
            let import = import.expect("an import");
            let name = match import.name() {
                object::NameOrOrdinal::Name(name) => String::from_utf8_lossy(name).into_owned(),
                object::NameOrOrdinal::Ordinal(ordinal) => format!("#{ordinal}"),
            };
            (String::from_utf8_lossy(import.library()).into_owned(), name)
        })
        .collect()
}

#[test]
fn memory_replaces_section_bytes_and_the_entry_moves() {
    let image = fixture("pe64.exe");
    let base = 0x1_4000_0000u64;
    let rebuilt = rebuild(
        image.input(),
        &[change(base + 0x1010, &[0xb8, 42, 0, 0, 0, 0xc3])],
        base + 0x1010,
        &[],
        &BTreeMap::new(),
        1 << 20,
    )
    .expect("a rebuilt image");
    let file = object::File::parse(rebuilt.as_slice()).expect("a PE file");
    assert_eq!(file.entry(), base + 0x1010);
    let text = file.section_by_name(".text").expect("the code section");
    let bytes = text.data().expect("its bytes");
    assert_eq!(&bytes[0x10..0x16], [0xb8, 42, 0, 0, 0, 0xc3]);
    // Bytes nothing wrote are the input's.
    let original = image.read_vaddr(base + 0x1000, 0x10).expect("input bytes");
    assert_eq!(&bytes[..0x10], original);
    // With nothing resolved, no section is added.
    assert_eq!(file.sections().count(), image.sections.len());
}

#[test]
fn a_mapped_program_needs_its_headers_and_the_room() {
    let image = fixture("pe64.exe");
    let base = 0x3000_0000u64;
    let headers = change(base, &image.input()[..0x400]);
    let file = mapped(std::slice::from_ref(&headers), base, 1 << 20).expect("a file");
    let parsed = object::File::parse(file.as_slice()).expect("a PE file");
    assert_eq!(parsed.relative_address_base(), base);
    // Each section is where memory has it.
    for section in parsed.sections() {
        let (offset, _) = section.file_range().expect("its place in the file");
        assert_eq!(offset, section.address() - base);
    }
    assert!(mapped(std::slice::from_ref(&headers), base, 0x400).is_err());
    assert!(mapped(&[change(base, b"MZ")], base, 1 << 20).is_err());
}

#[test]
fn data_after_the_last_section_is_kept() {
    let source = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .join("tests/fixtures/pe64.exe");
    let mut bytes = std::fs::read(source).expect("the fixture");
    let plain = fixture("pe64.exe");
    let base = 0x1_4000_0000u64;
    let without = rebuild(
        plain.input(),
        &[],
        base + 0x1010,
        &[],
        &BTreeMap::new(),
        1 << 20,
    )
    .expect("a rebuilt image");
    let tail = b"data the program reads from its own file";
    bytes.extend_from_slice(tail);
    let directory = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .join("target/unpack-tests");
    std::fs::create_dir_all(&directory).expect("a directory for the input");
    let path = directory.join("pe64-with-trailing-data.exe");
    std::fs::write(&path, &bytes).expect("writing the input");
    let image = velk_analysis::lift::load(&path).expect("the input");
    let rebuilt = rebuild(
        image.input(),
        &[],
        base + 0x1010,
        &[],
        &BTreeMap::new(),
        1 << 20,
    )
    .expect("a rebuilt image");
    assert!(rebuilt.ends_with(tail));
    assert_eq!(rebuilt.len(), without.len() + tail.len());
    let file = object::File::parse(rebuilt.as_slice()).expect("a PE file");
    assert_eq!(file.entry(), base + 0x1010);
    // A limit the data does not fit in stops the rebuild.
    assert!(rebuild(image.input(), &[], base + 0x1010, &[], &BTreeMap::new(), 0).is_err());
}

#[test]
fn resolved_addresses_become_an_import_table() {
    for (name, base, slots, width) in [
        ("pe64.exe", 0x1_4000_0000u64, 0x20e0u64, 8usize),
        ("crt_windows.i686.exe", 0x40_0000, 0x3100, 4),
    ] {
        let image = fixture(name);
        let exports: BTreeMap<u64, String> = [
            (0x3003_8000, "user32.dll!MessageBoxA"),
            (0x3003_8010, "user32.dll!GetDesktopWindow"),
            (0x3004_8000, "kernel32.dll!GetTickCount"),
        ]
        .into_iter()
        .map(|(address, name)| (address, name.to_owned()))
        .collect();
        // Two functions of one library side by side, then one of
        // another with no word between.
        let mut written = Vec::new();
        for address in [0x3003_8000u64, 0x3003_8010, 0x3004_8000] {
            written.extend_from_slice(&address.to_le_bytes()[..width]);
        }
        let rebuilt = rebuild(
            image.input(),
            &[change(base + slots, &written)],
            base + 0x1000,
            &[],
            &exports,
            1 << 20,
        )
        .expect("a rebuilt image");
        let file = object::File::parse(rebuilt.as_slice()).expect("a PE file");
        let found = imports(&file);
        let resolved: Vec<(&str, &str)> = found
            .iter()
            .rev()
            .take(3)
            .rev()
            .map(|(library, name)| (library.as_str(), name.as_str()))
            .collect();
        assert_eq!(
            resolved,
            [
                ("user32.dll", "MessageBoxA"),
                ("user32.dll", "GetDesktopWindow"),
                ("kernel32.dll", "GetTickCount"),
            ],
            "{name}"
        );
        // The imports the input lists are kept, before them.
        let kept = image.qualified_imports.len();
        assert_eq!(found.len(), kept + 3, "{name}: {found:?}");
        let table = file.section_by_name(".idata").expect("the import section");
        assert!(table.address() > base + slots, "{name}");
        // The loader of this crate names the slots as well.
        let directory =
            std::env::temp_dir().join(format!("velk-pe-rebuild-{}-{name}", std::process::id()));
        std::fs::write(&directory, &rebuilt).expect("writing the rebuilt image");
        let reloaded = velk_analysis::lift::load(&directory);
        std::fs::remove_file(&directory).expect("removing the rebuilt image");
        let reloaded = reloaded.expect("loading the rebuilt image");
        assert_eq!(
            reloaded
                .qualified_imports
                .get(&(base + slots + 2 * width as u64))
                .map(String::as_str),
            Some("kernel32.dll!GetTickCount"),
            "{name}"
        );
    }
}

#[test]
fn an_entry_or_a_region_the_image_cannot_address_is_refused() {
    let image = fixture("pe64.exe");
    let base = 0x1_4000_0000u64;
    let none = BTreeMap::new();
    let below = rebuild(image.input(), &[], base - 0x1000, &[], &none, 1 << 20);
    assert!(below.is_err());
    let region = Section {
        vaddr: 0x3000_0000,
        size: 0x1000,
        ..image.sections[0].clone()
    };
    let outside = rebuild(image.input(), &[], base + 0x1000, &[region], &none, 1 << 20);
    assert!(
        outside
            .err()
            .is_some_and(|error| error.to_string().contains("outside what the PE image")),
    );
    // A limit below the size of the sections stops the rebuild.
    assert!(rebuild(image.input(), &[], base + 0x1000, &[], &none, 0x100).is_err());
}
