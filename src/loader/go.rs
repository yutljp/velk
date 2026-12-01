//! Go binary function-name recovery through the pclntab/moduledata tables.

use std::collections::HashSet;

use crate::loader::Image;

mod stack;
pub(crate) mod types;

pub(crate) fn stack_spills(image: &Image, addr: u64) -> Option<(i64, i64)> {
    if !image.go {
        return None;
    }
    image
        .go_stack_spills
        .get_or_init(|| stack::ranges(image))
        .get(&addr)
        .copied()
}

/// How many registers pass the arguments of the Go function at `addr`,
/// where its function data lists them all.
pub(crate) fn argument_registers(image: &Image, addr: u64) -> Option<usize> {
    if !image.go {
        return None;
    }
    image
        .go_argument_registers
        .get_or_init(|| stack::argument_registers(image))
        .get(&addr)
        .copied()
}

const MODULE_NAMES: u64 = 8;
const MODULE_PC_TABLE: u64 = 104;
const MODULE_FUNCTION_TABLE: u64 = 128;
const MODULE_TEXT: u64 = 176;
const MODULE_TEXT_END: u64 = 184;
const MODULE_TYPES: u64 = 296;

/// Where the module data holds what Go releases have moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ModuleLayout {
    /// The end of the type region.
    pub(super) types_end: u64,
    /// The base that function data offsets are from.
    pub(super) function_data: u64,
    /// The slice of type offsets and the slice of interface tables, in
    /// the releases that keep them.
    pub(super) links: Option<(u64, u64)>,
}

/// The layout of the module data at `module`, told by where the slice of
/// text sections sits: its length is no more than its capacity, both
/// small, and what precedes it is an address. Go 1.26 put the end of the
/// function table before that slice; Go 1.27 also added the size of the
/// type descriptors and the place of the interface tables before it and
/// dropped the two slices of links after it. `None` when the words fit no
/// known layout, or more than one.
pub(super) fn module_layout(image: &Image, module: u64, pclntab: u64) -> Option<ModuleLayout> {
    let word = |offset: u64| {
        module
            .checked_add(offset)
            .and_then(|address| u64_at(image, address))
    };
    let mapped = |address: u64| image.section_at(address).is_some();
    let sections = |offset: u64| {
        matches!(
            (word(offset), word(offset + 8), word(offset + 16)),
            (Some(pointer), Some(length), Some(capacity))
                if mapped(pointer) && length != 0 && length <= capacity && capacity < 0x1_0000
        )
    };
    let after = |offset: u64, start: u64| matches!((word(offset), word(start)), (Some(end), Some(start)) if end >= start);
    let table_end = |offset: u64| word(offset).is_some_and(|end| end > pclntab);
    let mut found = Vec::new();
    if sections(328) && after(304, MODULE_TYPES) && word(320).is_some_and(mapped) {
        found.push(ModuleLayout {
            types_end: 304,
            function_data: 320,
            links: Some((352, 376)),
        });
    }
    if sections(336) && after(304, MODULE_TYPES) && table_end(328) {
        found.push(ModuleLayout {
            types_end: 304,
            function_data: 320,
            links: Some((360, 384)),
        });
    }
    if sections(360)
        && after(312, MODULE_TYPES)
        && table_end(352)
        && matches!(
            (word(MODULE_TYPES), word(304), word(312)),
            (Some(start), Some(length), Some(end)) if start.checked_add(length).is_some_and(|sum| sum <= end)
        )
    {
        found.push(ModuleLayout {
            types_end: 312,
            function_data: 344,
            links: None,
        });
    }
    match found.as_slice() {
        [layout] => Some(*layout),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct GoFunction {
    pub addr: u64,
    pub name: String,
}

fn u64_at(image: &Image, addr: u64) -> Option<u64> {
    let Some(bytes) = super::image_reads::bounded_bytes(image, addr, 8) else {
        return None;
    };
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn slice_at(image: &Image, addr: u64) -> Option<(u64, u64)> {
    let Some(length) = addr.checked_add(8) else {
        return None;
    };
    match (u64_at(image, addr), u64_at(image, length)) {
        (Some(pointer), Some(length)) => Some((pointer, length)),
        _ => None,
    }
}

fn c_string(bytes: &[u8]) -> Option<&[u8]> {
    let bytes = &bytes[..bytes.len().min(128)];
    let Some(end) = bytes.iter().position(|byte| *byte == 0) else {
        return None;
    };
    if end < 3 {
        return None;
    }
    let text = &bytes[..end];
    if !text
        .iter()
        .all(|byte| (0x20..0x7f).contains(byte) || *byte == b'\t')
    {
        return None;
    }
    Some(text)
}

fn pclntab(image: &Image) -> Option<&crate::loader::Section> {
    image.sections.iter().find(|section| {
        section
            .name
            .trim_start_matches(['.', '_'])
            .starts_with("gopclntab")
    })
}

fn moduledata(image: &Image, pclntab: u64) -> Option<u64> {
    for section in &image.sections {
        if section.executable || section.size < 8 {
            continue;
        }
        let Some(bytes) = super::image_reads::bounded_bytes(image, section.vaddr, section.size)
        else {
            continue;
        };
        for (index, word) in bytes.as_chunks::<8>().0.iter().enumerate() {
            let value = u64::from_le_bytes(*word);
            if value == pclntab {
                let Some(candidate) = (index as u64)
                    .checked_mul(8)
                    .and_then(|offset| section.vaddr.checked_add(offset))
                else {
                    continue;
                };
                if candidate.checked_add(MODULE_TEXT_END).is_none() {
                    continue;
                }
                let Some(text_addr) = candidate.checked_add(MODULE_TEXT) else {
                    continue;
                };
                let pclntable = slice_at(image, candidate + MODULE_PC_TABLE);
                let ftab = slice_at(image, candidate + MODULE_FUNCTION_TABLE);
                let text = u64_at(image, text_addr);
                let funcnametab = slice_at(image, candidate + MODULE_NAMES);
                if let (
                    Some((table, _)),
                    Some((ftab_ptr, ftab_len)),
                    Some(text),
                    Some((names, names_len)),
                ) = (pclntable, ftab, text, funcnametab)
                {
                    let in_image = |address: u64| image.section_at(address).is_some();
                    if in_image(table)
                        && in_image(ftab_ptr)
                        && in_image(names)
                        && ftab_len > 1
                        && ftab_len < 1_000_000
                        && names_len > 0
                        && image
                            .section_at(text)
                            .is_some_and(|section| section.executable)
                    {
                        return Some(candidate);
                    }
                }
            }
        }
    }
    None
}

pub fn functions(image: &Image) -> Vec<GoFunction> {
    functions_with_args(image)
        .into_iter()
        .map(|(function, _)| function)
        .collect()
}

/// The function table, the function data and names it points into, and
/// the start of the text the entries are offsets into.
struct Tables<'a> {
    entries: &'a [u8],
    data: &'a [u8],
    names: &'a [u8],
    text: u64,
}

fn tables(image: &Image) -> Option<Tables<'_>> {
    let Some(tab) = pclntab(image) else {
        return None;
    };
    let Some(data) = moduledata(image, tab.vaddr) else {
        return None;
    };
    let (
        Some((pclntable, pclntable_len)),
        Some((ftab_ptr, ftab_len)),
        Some(text),
        Some((names, names_len)),
    ) = (
        slice_at(image, data + MODULE_PC_TABLE),
        slice_at(image, data + MODULE_FUNCTION_TABLE),
        u64_at(image, data + MODULE_TEXT),
        slice_at(image, data + MODULE_NAMES),
    )
    else {
        return None;
    };
    if ftab_len <= 1 || ftab_len > 1_000_000 {
        return None;
    }

    let Some(ftab_size) = ftab_len.checked_mul(8) else {
        return None;
    };
    let (Some(entries), Some(data), Some(names)) = (
        super::image_reads::bounded_bytes(image, ftab_ptr, ftab_size),
        super::image_reads::bounded_bytes(image, pclntable, pclntable_len),
        super::image_reads::bounded_bytes(image, names, names_len),
    ) else {
        return None;
    };
    Some(Tables {
        entries,
        data,
        names,
        text,
    })
}

pub(crate) fn functions_with_args(image: &Image) -> Vec<(GoFunction, Option<u32>)> {
    let Some(Tables {
        entries,
        data,
        names,
        text,
    }) = tables(image)
    else {
        return Vec::new();
    };
    let mut functions = Vec::new();
    walk_table(entries, data, names, text, |addr, name, args| {
        if image
            .section_at(addr)
            .is_some_and(|section| section.executable)
        {
            functions.push((
                GoFunction {
                    addr,
                    name: String::from_utf8_lossy(name).into_owned(),
                },
                args,
            ));
        }
    });
    functions
}

/// Go's flag for a function written in assembly, in its table entry.
const FUNC_FLAG_ASM: u8 = 4;

/// The functions the table flags as written in assembly; none when its
/// layout is not Go 1.20's or a later one's, or it flags none, as a table
/// of a version without the flag would.
pub(crate) fn assembly_functions(image: &Image) -> Option<HashSet<u64>> {
    let tab = pclntab(image)?;
    let magic = super::image_reads::bounded_bytes(image, tab.vaddr, 4)?;
    if magic != [0xf1, 0xff, 0xff, 0xff].as_slice() {
        return None;
    }
    let Tables {
        entries,
        data,
        text,
        ..
    } = tables(image)?;
    let count = (entries.len() / 8).saturating_sub(1).min(200_000);
    let mut functions = HashSet::new();
    for entry in entries.as_chunks::<8>().0.iter().take(count) {
        let entry_off = u32::from_le_bytes(entry[..4].try_into().expect("four bytes"));
        let func_off = i32::from_le_bytes(entry[4..].try_into().expect("four bytes"));
        // entryOff, nameOff, args, deferreturn, pcsp, pcfile, pcln,
        // npcdata, cuOffset and startLine take four bytes each, then
        // funcID one: the flags follow.
        let flags = usize::try_from(func_off)
            .ok()
            .and_then(|function| function.checked_add(41))
            .and_then(|at| data.get(at));
        if flags.is_some_and(|flags| flags & FUNC_FLAG_ASM != 0) {
            functions.insert(text.wrapping_add(u64::from(entry_off)));
        }
    }
    (!functions.is_empty()).then_some(functions)
}

fn walk_table(
    entries: &[u8],
    data: &[u8],
    names: &[u8],
    text: u64,
    mut emit: impl FnMut(u64, &[u8], Option<u32>),
) {
    let count = (entries.len() / 8).saturating_sub(1).min(200_000);
    for entry in entries.as_chunks::<8>().0.iter().take(count) {
        let entry_off = u32::from_le_bytes(entry[..4].try_into().expect("four bytes"));
        let func_off = i32::from_le_bytes(entry[4..].try_into().expect("four bytes"));
        let Ok(function) = usize::try_from(func_off) else {
            continue;
        };
        let Some(name_field) = function.checked_add(4) else {
            continue;
        };
        let Some(name_off) = super::discover::read_word(data, name_field) else {
            continue;
        };
        let Ok(name_offset) = usize::try_from(name_off as i32) else {
            continue;
        };
        let Some(name_bytes) = names.get(name_offset..) else {
            continue;
        };
        let Some(name) = c_string(name_bytes) else {
            continue;
        };
        let args = function
            .checked_add(8)
            .and_then(|offset| super::discover::read_word(data, offset))
            .and_then(|args| i32::try_from(args).ok())
            .and_then(|args| u32::try_from(args).ok());
        let Some(addr) = text.checked_add(u64::from(entry_off)) else {
            continue;
        };
        emit(addr, name, args);
    }
}

#[cfg(test)]
mod tests {
    use crate::loader::{Image, Section};
    use crate::target::Isa;
    use crate::types::Convention;

    #[test]
    fn arm64_assembly_functions_that_reach_the_callers_frame_take_the_assembly_abi() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/go_probe_arm64");
        let program = crate::program::Program::new(crate::lift::load(&path).unwrap());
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
                crate::lift::convention_of(&program.image, at(name)),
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
            let convention = crate::lift::convention_of(&program.image, at(name));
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
                matches!(stmt, crate::ir::Stmt::Call { target: Some(target), .. } if *target == nanotime)
            }) else {
                return false;
            };
            let results: Vec<u16> = block.stmts[call]
                .call_outputs()
                .iter()
                .map(|output| output.dest.index)
                .collect();
            block.stmts[call + 1..].iter().any(|stmt| {
                let crate::ir::Stmt::Store { value, .. } = stmt else {
                    return false;
                };
                let mut reads = std::collections::HashSet::new();
                crate::ir::visit::collect_reads(value, &mut reads);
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
                matches!(stmt, crate::ir::Stmt::Call { target: Some(target), .. } if *target == find)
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
                crate::ir::Stmt::Call {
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
            crate::loader::upsert(
                &mut image.functions,
                0x1000,
                Some("wrapper".into()),
                Some(length as u64),
                crate::loader::NameSource::Pclntab,
            );
            assert_eq!(crate::lift::convention_of(&image, 0x1000), expected);
        }
    }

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
            assert_eq!(
                crate::lift::convention_of(&image, 0x1020),
                Convention::GoAmd64
            );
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

    fn table_functions(
        entries: &[u8],
        data: &[u8],
        names: &[u8],
        text: u64,
    ) -> Vec<super::GoFunction> {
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
            assert!(
                table_functions(&entries[..length], &[0; 8], b"main.work\0", 0x1000).is_empty()
            );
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
}

#[cfg(kani)]
mod proofs {
    #[kani::proof]
    #[kani::unwind(9)]
    fn go_table_walk() {
        let entries: [u8; 24] = kani::any();
        let table_bytes: [u8; 16] = kani::any();
        let names: [u8; 8] = kani::any();
        let entries_len: usize = kani::any();
        let data_len: usize = kani::any();
        let names_len: usize = kani::any();
        kani::assume(entries_len <= entries.len());
        kani::assume(data_len <= table_bytes.len());
        kani::assume(names_len <= names.len());
        let text: u64 = kani::any();
        let mut count = 0;
        super::walk_table(
            &entries[..entries_len],
            &table_bytes[..data_len],
            &names[..names_len],
            text,
            |addr, name, _args| {
                count += 1;
                assert!(addr >= text);
                assert!(addr - text <= u64::from(u32::MAX));
                assert!(name.len() >= 3 && name.len() < names_len);
            },
        );
        assert!(count <= (entries_len / 8).saturating_sub(1));
        kani::cover!(count == 2, "two function entries are accepted");
        kani::cover!(
            count == 1
                && entries_len == 24
                && i32::from_le_bytes(entries[4..8].try_into().unwrap()) < 0,
            "a rejected first entry does not hide the second"
        );
    }

    #[kani::proof]
    #[kani::unwind(17)]
    fn go_table_offsets() {
        let entry: u32 = kani::any();
        let offset: i32 = kani::any();
        let name_offset: i32 = kani::any();
        let text: u64 = kani::any();
        let mut entries = [0; 16];
        entries[..4].copy_from_slice(&entry.to_le_bytes());
        entries[4..8].copy_from_slice(&offset.to_le_bytes());
        let mut table_bytes = [0; 8];
        table_bytes[4..].copy_from_slice(&name_offset.to_le_bytes());
        let valid = offset == 0
            && name_offset >= 0
            && name_offset <= 6
            && u64::from(entry) <= u64::MAX - text;
        let mut count = 0;
        super::walk_table(
            &entries,
            &table_bytes,
            b"main.work\0",
            text,
            |addr, name, _args| {
                count += 1;
                assert!(valid);
                assert_eq!(addr, text + u64::from(entry));
                assert_eq!(name, &b"main.work"[name_offset as usize..]);
            },
        );
        assert_eq!(count, usize::from(valid));
        kani::cover!(
            valid && entry != 0 && name_offset == 6,
            "a nonzero address and final valid name suffix are accepted"
        );
        kani::cover!(
            u64::from(entry) > u64::MAX - text && count == 0,
            "an overflowing function address is rejected"
        );
    }
}
