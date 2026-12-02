//! Debug information written by hand, for tests that read it.

use crate::loader::Image;

/// A version 4 compilation unit with 8-byte addresses holding `dies`.
pub fn information(dies: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 4];
    bytes.extend(4u16.to_le_bytes());
    bytes.extend(0u32.to_le_bytes());
    bytes.push(8);
    bytes.extend(dies);
    let length = u32::try_from(bytes.len() - 4).expect("unit length");
    bytes[..4].copy_from_slice(&length.to_le_bytes());
    bytes
}

/// An image whose only sections are the given debug information.
pub fn image(information: &[u8], abbreviations: &[u8]) -> Image {
    let mut bytes = Vec::new();
    let mut sections = Vec::new();
    for (name, data) in [
        (".debug_info", information),
        (".debug_abbrev", abbreviations),
    ] {
        sections.push(crate::loader::Section {
            name: name.to_owned(),
            vaddr: 0,
            size: data.len() as u64,
            file_offset: Some(bytes.len() as u64),
            file_size: data.len() as u64,
            executable: false,
            loaded: false,
            read_only: true,
        });
        bytes.extend(data);
    }
    let mut image = Image::from_code(velk_base::target::Isa::AArch64, 0, bytes);
    image.sections = sections;
    image
}

pub fn abbreviations() -> Vec<u8> {
    let mut bytes = Vec::new();
    type Abbreviation = (u8, u8, bool, &'static [(u8, u8)]);
    let entries: &[Abbreviation] = &[
        (1, 0x11, true, &[(0x13, 0x05)]),
        (2, 0x2e, true, &[(0x11, 0x01), (0x31, 0x13)]),
        (3, 0x2e, true, &[(0x27, 0x0c), (0x49, 0x13), (0x36, 0x0b)]),
        (4, 0x05, false, &[(0x49, 0x13)]),
        (5, 0x05, false, &[(0x31, 0x13)]),
        (6, 0x24, false, &[(0x03, 0x08), (0x0b, 0x0b), (0x3e, 0x0b)]),
        (7, 0x2e, false, &[(0x55, 0x17), (0x27, 0x0c), (0x49, 0x13)]),
        (8, 0x2e, true, &[(0x11, 0x01), (0x31, 0x10)]),
        (
            9,
            0x2e,
            false,
            &[(0x55, 0x17), (0x27, 0x0c), (0x49, 0x13), (0x52, 0x01)],
        ),
        (10, 0x2e, false, &[(0x11, 0x01), (0x27, 0x0c), (0x49, 0x13)]),
        (11, 0x0f, false, &[(0x49, 0x13)]),
        (12, 0x01, true, &[(0x49, 0x13)]),
        (13, 0x21, false, &[(0x37, 0x0b)]),
        (14, 0x13, true, &[(0x03, 0x08), (0x0b, 0x0b)]),
        (
            15,
            0x0d,
            false,
            &[(0x03, 0x08), (0x49, 0x13), (0x6b, 0x0b), (0x0d, 0x0b)],
        ),
        (16, 0x04, true, &[(0x03, 0x08), (0x49, 0x13)]),
        (17, 0x28, false, &[(0x03, 0x08), (0x1c, 0x0b)]),
    ];
    for (code, tag, children, attributes) in entries {
        bytes.extend([*code, *tag, u8::from(*children)]);
        for (name, form) in *attributes {
            bytes.extend([*name, *form]);
        }
        bytes.extend([0, 0]);
    }
    bytes.push(0);
    bytes
}

pub fn reference(dies: &mut Vec<u8>) -> usize {
    let at = dies.len();
    dies.extend(0u32.to_le_bytes());
    at
}

pub fn patch(dies: &mut [u8], at: usize, target: usize) {
    dies[at..at + 4].copy_from_slice(&u32::try_from(target).expect("offset").to_le_bytes());
}

pub fn function(dies: &mut Vec<u8>) -> usize {
    dies.push(10);
    dies.extend(0x1000u64.to_le_bytes());
    dies.push(1);
    reference(dies)
}
