//! Loading a file into an image, stage by stage.

use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use object::read::{File as ObjFile, Object, ObjectSection, ObjectSegment, ObjectSymbol};
use vlk_base::error::{Error, Result};
use vlk_base::target::{Format, Isa};

use super::discover::{self, Scan, estimate_sizes};
use super::{Architecture, ArmMode, Function, Image, NameSource, RawOptions, Section, upsert};
use super::{
    bytes, classes, codeview, input, macho, objc, packed, plt, relocate, seh, universal, unwind,
};

pub(crate) fn limited_exports<T>(exports: impl Iterator<Item = T>) -> impl Iterator<Item = T> {
    exports.take(MAX_EXPORTS)
}

/// Upper bound on export entries read from one file; a cyclic or self-sharing export trie
/// would otherwise be walked for ever.
pub(crate) const MAX_EXPORTS: usize = 1 << 20;

static NEXT_UNPACKED_IMAGE: AtomicU64 = AtomicU64::new(0);

/// Loads a normal or explicitly described raw image. `scan` gives what
/// finds functions in the code of an instruction set, when nothing in the
/// file names them. `restore` may put back what an earlier load found
/// and return true, and the rest of loading is then left out.
pub fn load(
    path: &Path,
    arch: Option<Architecture>,
    raw: Option<&RawOptions>,
    scan: &dyn Fn(Isa) -> Option<&'static dyn Scan>,
    restore: impl FnOnce(&mut Image) -> bool,
) -> Result<Image> {
    if let Some(raw) = raw {
        if arch.is_some() {
            return Err(Error::Raw(
                "raw and Mach-O architecture options conflict".to_owned(),
            ));
        }
        return input::load_raw(path, raw, scan, restore);
    }
    let InputFile {
        input,
        digest: input_digest,
        packing,
        recovered,
    } = match read_input(path) {
        Ok(file) => file,
        Err(error) => return Err(error),
    };
    let (bytes, slices, slice_offset) = match universal::select(&input, arch) {
        Ok(selection) => selection,
        Err(error) => return Err(error),
    };
    let object_error = |source| Error::Object {
        path: path.to_owned(),
        source,
    };
    let kind = match object::FileKind::parse(bytes) {
        Ok(kind) => kind,
        Err(source) => return Err(object_error(source)),
    };
    let file = match ObjFile::parse(bytes) {
        Ok(file) => file,
        Err(source) => return Err(object_error(source)),
    };
    let bases = relocate::layout(&file);
    let mut relocated = std::borrow::Cow::Borrowed(bytes);
    relocate::apply(&file, &bases, &mut relocated);
    // A MIPS object: its table follows the file's bytes.
    let mips_table = relocate::apply_mips(&file, &bases, &mut relocated);
    let mips_table_offset = relocated.len() as u64;
    if let Some(table) = &mips_table {
        relocated.to_mut().extend_from_slice(&table.bytes);
    }
    relocate::apply_dynamic(&file, &mut relocated);
    let bindings = match macho::fixups::apply(&file, &mut relocated) {
        Ok(bindings) => bindings,
        Err(cause) => return Err(Error::MachOFixups(cause)),
    };

    let mut sections = Vec::new();
    let load_segments = elf_load_segments(&file, bytes, slice_offset);
    sections.extend(file_sections(&file, &bases, slice_offset));

    if let Some(table) = &mips_table {
        sections.push(Section {
            name: ".got".to_owned(),
            vaddr: table.address,
            size: table.bytes.len() as u64,
            file_offset: mips_table_offset.checked_add(slice_offset),
            file_size: table.bytes.len() as u64,
            executable: false,
            loaded: true,
            read_only: is_read_only(object::SectionKind::Data, ".got"),
        });
    }

    let BranchRelocations {
        mut relocations,
        relocation_symbols,
        outside,
    } = branch_relocations(&file, &bases, bytes, &mut sections);
    relocations.extend(plt::local_branches(&file));

    let data_symbols = data_symbols(&file, &bases);

    let arm = isa_of(file.architecture()) == Isa::Arm32;
    let mut arm_modes = if arm {
        arm_modes(&file, &bases)
    } else {
        BTreeMap::new()
    };
    let mut functions = symbol_functions(&file, &bases, arm, outside);
    let entry = entry_point(&file, kind, arm, &mut arm_modes, &mut functions);

    retain_code_functions(&sections, &mut functions);
    estimate_sizes(&sections, &mut functions);

    let codeview = codeview::read(path, &file, &bases);
    let stripped = !functions
        .values()
        .any(|function| function.name.is_some() && function.sources.contains(&NameSource::Symtab));
    let (literal_sections, literal_relocations) = literal_regions(&file);
    let constant_sections = constant_regions(&file, &bases);
    let mut image = Image {
        input_digest,
        debug_path: debug_path(path, bytes),
        slices,
        slice_offset,
        codeview,
        format: format_of(kind),
        packing,
        recovered,
        isa: isa_of(file.architecture()),
        global_pointer: file
            .symbols()
            .find(|symbol| matches!(symbol.name(), Ok("__global_pointer$" | "_gp")))
            .map(|symbol| symbol.address()),
        arm_modes,
        literal_sections,
        literal_relocations,
        constant_sections,
        byte_order: Some(if file.is_little_endian() {
            object::Endianness::Little
        } else {
            object::Endianness::Big
        }),
        entry,
        stripped,
        bytes: match relocated {
            std::borrow::Cow::Owned(bytes) => bytes::Bytes::Owned(bytes),
            std::borrow::Cow::Borrowed(bytes) => match input.slice(slice_offset, bytes.len()) {
                Some(bytes) => bytes,
                None => {
                    return Err(Error::Architecture(
                        "selected slice is outside the input".to_owned(),
                    ));
                }
            },
        },
        sections,
        load_segments,
        functions,
        data_symbols,
        objc_selectors: BTreeMap::new(),
        fragments: BTreeMap::new(),
        call_declarations: Default::default(),
        outside_calls: Default::default(),
        go_types: Default::default(),
        go_stack_spills: Default::default(),
        go_argument_registers: Default::default(),
        go_argument_sizes: Default::default(),
        go_abi0: Default::default(),
        stack_rows: Default::default(),
        landing_sites: Default::default(),
        relocations,
        relocation_symbols,
        relocatable: file.kind() == object::ObjectKind::Relocatable,
        imports: plt::imports(&file).into_iter().collect(),
        import_addends: BTreeMap::new(),
        qualified_imports: plt::qualified_imports(&file),
        landing_pads: BTreeMap::new(),
        exception_regions: Vec::new(),
        exception_handlers: Vec::new(),
        go: false,
        vtables: Default::default(),
        classes: Default::default(),
    };

    if let Some(table) = mips_table {
        image.global_pointer = Some(table.global_pointer);
        image.imports.extend(table.imports);
        image.outside_calls.extend(table.outside_calls);
    }
    find_global_pointer(&mut image, scan);
    for (address, binding) in bindings {
        image.imports.insert(address, binding.name);
        image.import_addends.insert(address, binding.addend);
    }
    if restore(&mut image) {
        return Ok(image);
    }
    let scan = scan(image.isa);
    discover(&mut image, &file, scan);
    Ok(image)
}

/// What `read_input` returns: the bytes to parse, with the digest of the
/// file as it was read and the report and recovered bytes of a packed file.
struct InputFile {
    input: bytes::Bytes,
    digest: [u8; 32],
    packing: Option<packed::Report>,
    recovered: Option<Vec<u8>>,
}

/// Reads the file at `path` and, when it is packed, unpacks it. The digest is
/// of the bytes as read, before unpacking.
fn read_input(path: &Path) -> Result<InputFile> {
    let input = match bytes::Bytes::read(path) {
        Ok(bytes) => bytes,
        Err(error) => return Err(error),
    };
    let input_digest = input.digest();
    let (input, packing, recovered) = if let Some(mut report) = packed::detect(&input) {
        let recovered = match packed::unpack(&input, &mut report) {
            Ok(bytes) => bytes,
            Err(error) => return Err(error),
        };
        (
            bytes::Bytes::Owned(recovered.clone()),
            Some(report),
            Some(recovered),
        )
    } else {
        (input, None, None)
    };
    Ok(InputFile {
        input,
        digest: input_digest,
        packing,
        recovered,
    })
}

/// Makes a section for each loadable segment of an ELF file, rounded out to
/// whole pages. Other formats have none.
fn elf_load_segments(file: &ObjFile, bytes: &[u8], slice_offset: u64) -> Vec<Section> {
    let mut load_segments = Vec::new();
    if file.format() == object::BinaryFormat::Elf {
        for segment in file.segments() {
            let object::SegmentFlags::Elf { p_flags, .. } = segment.flags() else {
                continue;
            };
            let start = segment.address();
            if segment.size() == 0 {
                continue;
            }
            let Some(end) = start.checked_add(segment.size()) else {
                continue;
            };
            let Some(page_end) = end.checked_add(4095).map(|end| end & !4095) else {
                continue;
            };
            let (offset, size) = segment.file_range();
            if size > segment.size() {
                continue;
            }
            let prefix = start & 4095;
            let Some(offset) = offset.checked_sub(prefix) else {
                continue;
            };
            let Some(file_size) = size.checked_add(prefix) else {
                continue;
            };
            let Some(file_offset) = offset.checked_add(slice_offset) else {
                continue;
            };
            let page_start = start - prefix;
            // BSS clears the file tail; without BSS the remaining file-page bytes
            // are still visible, up to the end of the file.
            let file_size = if size == segment.size() {
                (bytes.len() as u64)
                    .saturating_sub(offset)
                    .min(page_end - page_start)
            } else {
                file_size
            };
            load_segments.push(Section {
                name: "PT_LOAD".to_owned(),
                vaddr: page_start,
                size: page_end - page_start,
                file_offset: Some(file_offset),
                file_size,
                executable: p_flags & object::elf::PF_X == object::elf::PF_X,
                loaded: true,
                read_only: p_flags & object::elf::PF_W != object::elf::PF_W,
            });
        }
    }
    load_segments
}

/// Makes a section for each section of the file, placed where `bases` puts
/// it, leaving out those that would run past the end of the address space.
fn file_sections(
    file: &ObjFile,
    bases: &HashMap<object::SectionIndex, u64>,
    slice_offset: u64,
) -> Vec<Section> {
    let mut sections = Vec::new();
    for section in file.sections() {
        let vaddr = bases
            .get(&section.index())
            .copied()
            .unwrap_or(section.address());
        // A damaged header can place a section past the end of the address
        // space; nothing in it is reachable.
        if vaddr.checked_add(section.size()).is_none() {
            continue;
        }
        let file_range = section.file_range();
        let file_offset = file_range.and_then(|(offset, _)| offset.checked_add(slice_offset));
        sections.push(Section {
            name: section.name().unwrap_or("<unnamed>").to_owned(),
            vaddr,
            size: section.size(),
            file_offset,
            file_size: file_range.map_or(0, |(_, size)| size),
            executable: is_executable(section.kind()),
            loaded: relocate::allocated(&section),
            read_only: is_read_only(section.kind(), section.name().unwrap_or("")),
        });
    }

    sections
}

/// What `branch_relocations` finds: the target of each branch by address, the
/// symbol names of relocations by address, and the places given to outside symbols.
struct BranchRelocations {
    relocations: BTreeMap<u64, u64>,
    relocation_symbols: BTreeMap<u64, String>,
    outside: Vec<(String, u64)>,
}

/// Finds the branches that a relocatable object leaves to its relocations,
/// as the address of each and its target, and the addresses of relocations
/// that name a symbol. Also returns the places given to the symbols the object
/// does not define, by name, and adds a `.plt` section to `sections` to hold them.
fn branch_relocations(
    file: &ObjFile,
    bases: &HashMap<object::SectionIndex, u64>,
    bytes: &[u8],
    sections: &mut Vec<Section>,
) -> BranchRelocations {
    let isa = isa_of(file.architecture());
    let x86 = matches!(isa, Isa::I386 | Isa::X86_64);
    let mut relocations = BTreeMap::new();
    let mut relocation_symbols = BTreeMap::new();
    // A symbol the object calls and does not define gets a place past the
    // laid-out sections to stand for it, as a linkage stub of a linked
    // program does: the place of each, by name.
    let outside_base = relocate::end_of_sections(file, bases, 0x1000);
    let mut outside: Vec<(String, u64)> = Vec::new();
    for section in file.sections() {
        // Data sections such as `.eh_frame` also hold PC-relative relocations;
        // since every section of an object starts at zero, their offsets would
        // collide with instruction addresses.
        if !is_executable(section.kind()) {
            continue;
        }
        let base = bases
            .get(&section.index())
            .copied()
            .unwrap_or(section.address());
        for (offset, relocation) in section.relocations() {
            if let object::RelocationTarget::Symbol(index) = relocation.target()
                && let Ok(symbol) = file.symbol_by_index(index)
                && let Some(name) = symbol_name(&symbol)
                && let Some(address) = base.checked_add(offset)
            {
                relocation_symbols.entry(address).or_insert(name);
            }
            let typed_branch = has_branch_type(isa, file, &relocation);
            if isa == Isa::RiscV64 && !typed_branch {
                continue;
            }
            if !typed_branch
                && !matches!(
                    relocation.kind(),
                    object::RelocationKind::Relative | object::RelocationKind::PltRelative
                )
            {
                continue;
            }
            let object::RelocationTarget::Symbol(index) = relocation.target() else {
                continue;
            };
            let Ok(symbol) = file.symbol_by_index(index) else {
                continue;
            };
            // Whether the relocation is of a call or a jump: on x86 the
            // opcode before the field says so below.
            let branch = typed_branch
                || x86
                || matches!(
                    relocation.flags(),
                    object::RelocationFlags::Elf {
                        r_type: object::elf::R_AARCH64_CALL26 | object::elf::R_AARCH64_JUMP26
                    }
                ) && isa == Isa::AArch64;
            if symbol.is_undefined() && !branch {
                continue;
            }
            let address = if x86 {
                let Some(address) = x86_branch_address(&section, base, offset, bytes) else {
                    continue;
                };
                address
            } else {
                base.wrapping_add(offset)
            };
            let target = if symbol.is_undefined() {
                let (Some(base), Some(name)) = (outside_base, symbol_name(&symbol)) else {
                    continue;
                };
                match outside.iter().find(|(known, _)| *known == name) {
                    Some((_, place)) => *place,
                    None => {
                        let place = base + outside.len() as u64 * 16;
                        outside.push((name, place));
                        place
                    }
                }
            } else {
                relocate::symbol_address(&symbol, bases)
            };
            relocations.insert(address, target);
        }
    }
    if let (Some(base), false) = (outside_base, outside.is_empty()) {
        sections.push(Section {
            name: ".plt".to_owned(),
            vaddr: base,
            size: outside.len() as u64 * 16,
            file_offset: None,
            file_size: 0,
            executable: true,
            loaded: true,
            read_only: true,
        });
    }

    BranchRelocations {
        relocations,
        relocation_symbols,
        outside,
    }
}

/// Whether the type of a relocation says it is of a branch: the 32-bit ARM
/// and RISC-V branch types, and a RISC-V call of a symbol the object does not
/// define.
fn has_branch_type(isa: Isa, file: &ObjFile, relocation: &object::Relocation) -> bool {
    let object::RelocationFlags::Elf { r_type } = relocation.flags() else {
        return false;
    };
    match isa {
        Isa::Arm32 => matches!(
            r_type,
            object::elf::R_ARM_CALL
                | object::elf::R_ARM_JUMP24
                | object::elf::R_ARM_THM_PC22
                | object::elf::R_ARM_THM_JUMP24
                | object::elf::R_ARM_PC24
        ),
        Isa::RiscV64 => match r_type {
            object::elf::R_RISCV_JAL | object::elf::R_RISCV_RVC_JUMP => true,
            // A RISC-V call is two instructions with one relocation at
            // the first. For a symbol the object defines the relocation
            // is applied to them; for another, the first is given the
            // place that stands for the symbol.
            object::elf::R_RISCV_CALL | object::elf::R_RISCV_CALL_PLT => {
                matches!(relocation.target(), object::RelocationTarget::Symbol(index)
                    if file.symbol_by_index(index).is_ok_and(|symbol| symbol.is_undefined()))
            }
            _ => false,
        },
        _ => false,
    }
}

/// The address of the x86 call or jump whose 32-bit field the relocation at
/// `offset` in `section` fills, or `None` when another instruction holds the
/// field. The relocation points one byte after the opcode.
fn x86_branch_address(
    section: &object::Section,
    base: u64,
    offset: u64,
    bytes: &[u8],
) -> Option<u64> {
    let Some((section_file_offset, _)) = section.file_range() else {
        return None;
    };
    let Some(field_offset) = usize::try_from(section_file_offset).ok().and_then(|base| {
        usize::try_from(offset)
            .ok()
            .and_then(|offset| base.checked_add(offset))
    }) else {
        return None;
    };
    let Some(opcode_offset) = field_offset.checked_sub(1) else {
        return None;
    };
    if !matches!(bytes.get(opcode_offset), Some(0xe8 | 0xe9)) {
        return None;
    }
    Some(base.wrapping_add(offset.saturating_sub(1)))
}

/// Names the addresses of the data symbols of the file.
fn data_symbols(
    file: &ObjFile,
    bases: &HashMap<object::SectionIndex, u64>,
) -> BTreeMap<u64, String> {
    let mut data_symbols = BTreeMap::new();
    for sym in file.symbols().chain(file.dynamic_symbols()) {
        if sym.kind() == object::SymbolKind::Data
            && !sym.is_undefined()
            && let Some(name) = symbol_name(&sym)
        {
            data_symbols
                .entry(relocate::symbol_address(&sym, bases))
                .or_insert(name);
        }
    }
    data_symbols
}

/// Finds the instruction set mode of the code at each address of a 32-bit ARM
/// file, from the low bit of its function symbols and from its mapping symbols.
fn arm_modes(file: &ObjFile, bases: &HashMap<object::SectionIndex, u64>) -> BTreeMap<u64, ArmMode> {
    let mut arm_modes = BTreeMap::new();
    for sym in file.symbols().chain(file.dynamic_symbols()) {
        let address = relocate::symbol_address(&sym, bases);
        if sym.kind() == object::SymbolKind::Text && !sym.is_undefined() {
            arm_modes.insert(
                address & !1,
                if address & 1 == 0 {
                    ArmMode::Arm
                } else {
                    ArmMode::Thumb
                },
            );
        }
    }
    for sym in file.symbols() {
        let address = relocate::symbol_address(&sym, bases);
        let mode = match sym.name().unwrap_or("").split('.').next().unwrap_or("") {
            "$a" => Some(ArmMode::Arm),
            "$t" => Some(ArmMode::Thumb),
            "$d" => Some(ArmMode::Data),
            _ => None,
        };
        if let Some(mode) = mode {
            arm_modes.insert(address & !1, mode);
        }
    }
    arm_modes
}

/// The address the code at `address` is at: on ARM the low bit tells the mode
/// and is not part of it.
fn physical(address: u64, arm: bool) -> u64 {
    if arm { address & !1 } else { address }
}

/// Makes the functions that the symbol tables, the linkage stubs, the places
/// given to outside symbols and the exports of the file name.
fn symbol_functions(
    file: &ObjFile,
    bases: &HashMap<object::SectionIndex, u64>,
    arm: bool,
    outside: Vec<(String, u64)>,
) -> BTreeMap<u64, Function> {
    let mut functions = BTreeMap::new();
    for sym in file.symbols() {
        if sym.kind() != object::SymbolKind::Text || sym.is_undefined() {
            continue;
        }
        upsert(
            &mut functions,
            physical(relocate::symbol_address(&sym, bases), arm),
            symbol_name(&sym),
            (sym.size() > 0).then_some(sym.size()),
            NameSource::Symtab,
        );
    }
    for (address, name) in plt::stubs(file) {
        upsert(&mut functions, address, Some(name), None, NameSource::Plt);
    }
    for (name, address) in outside {
        upsert(&mut functions, address, Some(name), None, NameSource::Plt);
    }
    for sym in file.dynamic_symbols() {
        if sym.kind() != object::SymbolKind::Text || sym.is_undefined() {
            continue;
        }
        upsert(
            &mut functions,
            physical(sym.address(), arm),
            symbol_name(&sym),
            (sym.size() > 0).then_some(sym.size()),
            NameSource::Dynamic,
        );
    }

    if let Ok(exports) = file.exports() {
        for export in limited_exports(exports.into_iter()).flatten() {
            let object::read::ExportTarget::Address { address } = export.target() else {
                continue;
            };
            let name = match export.name() {
                object::read::NameOrOrdinal::Name(bytes) => {
                    Some(String::from_utf8_lossy(bytes).into_owned())
                }
                object::read::NameOrOrdinal::Ordinal(_) => None,
            };
            upsert(&mut functions, address, name, None, NameSource::Dynamic);
        }
    }
    functions
}

/// Adds the entry of the file to `functions` and returns its address, unless
/// the file has none. On ARM it also records the mode of the entry.
fn entry_point(
    file: &ObjFile,
    kind: object::FileKind,
    arm: bool,
    arm_modes: &mut BTreeMap<u64, ArmMode>,
    functions: &mut BTreeMap<u64, Function>,
) -> Option<u64> {
    if arm && file.entry() != 0 {
        arm_modes
            .entry(file.entry() & !1)
            .or_insert(if file.entry() & 1 == 0 {
                ArmMode::Arm
            } else {
                ArmMode::Thumb
            });
    }
    let address = physical(file.entry(), arm);
    let entry = (file.entry() != 0
        && !(format_of(kind) == Format::Pe && address == file.relative_address_base()))
    .then_some(address);
    if let Some(entry) = entry {
        upsert(functions, entry, None, None, NameSource::Entry);
    }
    entry
}

/// Finds, in a 32-bit ARM executable, the read-only code sections that may
/// hold literals and the addresses its dynamic relocations apply to.
fn literal_regions(file: &ObjFile) -> (Vec<std::ops::Range<u64>>, std::collections::BTreeSet<u64>) {
    let mut literal_sections = Vec::new();
    let mut literal_relocations = std::collections::BTreeSet::new();
    if file.architecture() == object::Architecture::Arm
        && file.kind() == object::ObjectKind::Executable
    {
        for section in file.sections() {
            if section.kind() != object::SectionKind::Text {
                continue;
            }
            let object::SectionFlags::Elf { sh_flags, .. } = section.flags() else {
                continue;
            };
            if sh_flags.contains(object::elf::SHF_WRITE) {
                continue;
            }
            if let Some(end) = section.address().checked_add(section.size()) {
                literal_sections.push(section.address()..end);
            }
        }
        if let Some(relocations) = file.dynamic_relocations() {
            literal_relocations.extend(relocations.map(|(address, _)| address));
        }
    }
    (literal_sections, literal_relocations)
}

/// Finds the file-backed read-only data sections of a linked image that no
/// relocation, fixup or binding writes.
fn constant_regions(
    file: &ObjFile,
    bases: &HashMap<object::SectionIndex, u64>,
) -> Vec<std::ops::Range<u64>> {
    use object::SectionKind;
    if file.kind() == object::ObjectKind::Relocatable {
        return Vec::new();
    }
    let relocated: std::collections::BTreeSet<u64> = file
        .dynamic_relocations()
        .map(|relocations| relocations.map(|(address, _)| address).collect())
        .unwrap_or_default();
    let mut regions = Vec::new();
    for section in file.sections() {
        if !matches!(
            section.kind(),
            SectionKind::ReadOnlyData | SectionKind::ReadOnlyString
        ) {
            continue;
        }
        // The dynamic loader binds and rebases pointers in every Mach-O
        // segment but the one that holds the code.
        if file.format() == object::BinaryFormat::MachO
            && section.segment_name().ok().flatten() != Some("__TEXT")
        {
            continue;
        }
        let Some((_, file_size)) = section.file_range() else {
            continue;
        };
        let start = bases
            .get(&section.index())
            .copied()
            .unwrap_or(section.address());
        let Some(end) = start.checked_add(file_size.min(section.size())) else {
            continue;
        };
        if relocated
            .range(start.saturating_sub(7)..end)
            .next()
            .is_none()
        {
            regions.push(start..end);
        }
    }
    regions
}

/// Finds the global pointer when the symbols did not give it: from the
/// register information of a MIPS file, then from the code.
fn find_global_pointer(image: &mut Image, scan: &dyn Fn(Isa) -> Option<&'static dyn Scan>) {
    // Without the linker's symbol, the register information the linker
    // writes still gives gp: its last word.
    if image.isa == Isa::Mips32
        && image.global_pointer.is_none()
        && let Some(section) = image
            .sections
            .iter()
            .find(|section| section.name == ".reginfo" && section.size == 24)
        && let Some(bytes) = image.read_vaddr(section.vaddr + 20, 4)
    {
        image.global_pointer = Some(image.value(bytes)).filter(|gp| *gp != 0);
    }
    if image.global_pointer.is_none()
        && let Some(scan) = scan(image.isa)
    {
        image.global_pointer = scan.global_pointer(image);
    }
}

/// Adds to a parsed image the functions that its debug information, unwind
/// tables, language runtimes and code give beyond its symbols, with the
/// exception data that goes with them, and settles their sizes.
fn discover(image: &mut Image, file: &ObjFile, scan: Option<&'static dyn Scan>) {
    image.add_go_functions();
    image.add_dwarf_functions();
    for function in image.codeview.functions() {
        upsert_authoritative(
            &mut image.functions,
            function.addr,
            Some(function.name),
            Some(function.size),
            NameSource::CodeView,
        );
    }
    image.add_unwind_functions();
    macho::add_functions(file, image);
    objc::read(image);
    image.exception_handlers = seh::read(image);
    seh::discover(image);
    image.exception_regions = unwind::exception_regions(image);
    for handler in &image.exception_handlers {
        image
            .exception_regions
            .extend(handler.regions.iter().cloned());
    }
    for region in &image.exception_regions {
        if image.format == Format::Pe {
            continue;
        }
        image
            .landing_pads
            .entry(region.landing_pad)
            .or_default()
            .push((region.start, region.end));
    }
    // Only an image without symbols, debug info or a Go pclntab needs the
    // prologue scan, and only for the code no unwind entry covers.
    let exported = scan.is_some_and(Scan::scans_beside_exports);
    if image.functions.values().all(|function| {
        function.sources.iter().all(|source| {
            matches!(
                source,
                NameSource::Entry | NameSource::Unwind | NameSource::Plt | NameSource::Objc
            ) || (exported && *source == NameSource::Dynamic)
        })
    }) && let Some(scan) = scan
    {
        image.scan_prologues(scan);
    }
    if let Some(scan) = scan {
        discover::startup_main(image, scan);
    }
    let decode = scan.and_then(Scan::decoder);
    if let Some(decode) = decode {
        discover::direct_calls(image, decode);
    }
    image.retain_code_functions();
    classes::discover(image);
    // An estimated size may cover starts found later; cut it at the next start.
    let starts: Vec<u64> = image.functions.keys().copied().collect();
    for (index, function) in image.functions.values_mut().enumerate() {
        if !function.size_estimated {
            continue;
        }
        let end = function.addr.saturating_add(function.size.unwrap_or(0));
        if end <= function.addr {
            continue;
        }
        let next_start = starts.get(index + 1).copied().filter(|start| *start < end);
        let next_fragment = image
            .fragments
            .range((Bound::Excluded(function.addr), Bound::Excluded(end)))
            .next()
            .map(|(&start, _)| start);
        if let Some(next) = next_start.into_iter().chain(next_fragment).min() {
            function.size = Some(next - function.addr);
        }
    }
    estimate_sizes(&image.sections, &mut image.functions);
    if let Some(decode) = decode {
        discover::refine_sizes(image, decode);
    }
}

impl Image {
    /// Adds function starts recognized by their prologues, which follow the
    /// padding that ends the previous function.
    pub(super) fn scan_prologues(&mut self, scan: &dyn discover::Scan) {
        let mut found: Vec<u64> = Vec::new();
        for section in &self.sections {
            if !section.executable || plt::is_stub_section(&section.name) {
                continue;
            }
            let Some(bytes) = self.read_vaddr(section.vaddr, section.size) else {
                continue;
            };
            let mut starts = scan.function_starts(self, bytes, section.vaddr);
            // Code begins with a function unless padding opens the section.
            if scan.opens(bytes) {
                starts.insert(0, section.vaddr);
            }
            found.extend(starts);
        }
        for address in found {
            // An address inside a function of known size is not a new start;
            // an estimated size may be too long to trust.
            if self
                .functions
                .range(..=address)
                .next_back()
                .is_some_and(|(start, function)| {
                    let size = function.size.unwrap_or(0);
                    *start != address
                        && !function.size_estimated
                        && size != 0
                        && address < start.saturating_add(size)
                })
                || self.fragment_at(address).is_some()
            {
                continue;
            }
            upsert(
                &mut self.functions,
                address,
                None,
                None,
                NameSource::Prologue,
            );
        }
    }

    /// Removes the given starts where only the prologue scan found them, and
    /// estimates again the sizes they cut short. Returns whether any went.
    pub fn drop_scanned_starts(
        &mut self,
        starts: &std::collections::HashSet<u64>,
        scan: Option<&dyn Scan>,
    ) -> bool {
        let before = self.functions.len();
        self.functions.retain(|address, function| {
            !(starts.contains(address)
                && function
                    .sources
                    .iter()
                    .all(|source| *source == NameSource::Prologue))
        });
        if self.functions.len() == before {
            return false;
        }
        for function in self.functions.values_mut() {
            if function.size_estimated {
                function.size = None;
                function.size_estimated = false;
            }
        }
        estimate_sizes(&self.sections, &mut self.functions);
        if let Some(decode) = scan.and_then(Scan::decoder) {
            discover::refine_sizes(self, decode);
        }
        true
    }

    /// Drops functions outside executable sections, such as data symbols.
    fn retain_code_functions(&mut self) {
        retain_code_functions(&self.sections, &mut self.functions);
    }

    pub(super) fn add_go_functions(&mut self) {
        let mut discovered = crate::loader::go::functions_with_args(self);
        self.go = !discovered.is_empty();
        discovered.sort_by_key(|(function, _)| function.addr);
        discovered.dedup_by_key(|(function, _)| function.addr);
        let argument_sizes: HashMap<u64, u32> = discovered
            .iter()
            .filter_map(|(function, size)| size.map(|size| (function.addr, size)))
            .collect();
        self.go_argument_sizes
            .set(argument_sizes)
            .expect("Go argument sizes are stored once during loading");
        let addresses: Vec<u64> = discovered
            .iter()
            .map(|(function, _)| function.addr)
            .collect();
        for (index, (function, _)) in discovered.into_iter().enumerate() {
            let size = addresses
                .get(index + 1)
                .map(|next| next.saturating_sub(function.addr))
                .filter(|size| *size > 0 && *size <= 0x4000);
            upsert(
                &mut self.functions,
                function.addr,
                Some(function.name),
                size,
                NameSource::Pclntab,
            );
        }
    }

    fn add_unwind_functions(&mut self) {
        for frame in unwind::frames(self) {
            // Linkage stubs are found from their slots, one by one.
            if self
                .section_at(frame.start)
                .is_some_and(|section| plt::is_stub_section(&section.name))
            {
                continue;
            }
            if frame.kind == unwind::FrameKind::Entry {
                upsert_authoritative(
                    &mut self.functions,
                    frame.start,
                    None,
                    Some(frame.size),
                    NameSource::Unwind,
                );
            } else if frame.kind == unwind::FrameKind::Fragment {
                // Code that starts inside a frame is no function, even when
                // a symbol names it.
                self.functions.remove(&frame.start);
                self.fragments.insert(frame.start, frame.size);
            }
        }
    }

    fn add_dwarf_functions(&mut self) {
        let discovered = crate::loader::dwarf::functions(self);
        for function in discovered {
            upsert_authoritative(
                &mut self.functions,
                function.addr,
                Some(function.name),
                Some(function.size),
                NameSource::Dwarf,
            );
        }
    }
}

fn retain_code_functions(sections: &[Section], functions: &mut BTreeMap<u64, Function>) {
    functions.retain(|address, _| {
        sections.iter().any(|section| {
            section.executable
                && *address >= section.vaddr
                && *address < section.vaddr.saturating_add(section.size)
        })
    });
}

/// The instruction set of an object-file architecture; `Isa::Unsupported`
/// for one that has none here.
pub fn isa_of(arch: object::Architecture) -> Isa {
    match arch {
        object::Architecture::X86_64 => Isa::X86_64,
        object::Architecture::I386 => Isa::I386,
        object::Architecture::Aarch64 => Isa::AArch64,
        object::Architecture::Arm => Isa::Arm32,
        object::Architecture::Riscv64 => Isa::RiscV64,
        object::Architecture::Mips => Isa::Mips32,
        _ => Isa::Unsupported,
    }
}

fn format_of(kind: object::FileKind) -> Format {
    use object::FileKind as K;
    match kind {
        K::Elf32 | K::Elf64 => Format::Elf,
        K::Pe32 | K::Pe64 => Format::Pe,
        K::Coff | K::CoffBig => Format::Coff,
        K::MachO32 | K::MachO64 | K::MachOFat32 | K::MachOFat64 => Format::MachO,
        _ => Format::Other,
    }
}

fn is_executable(kind: object::SectionKind) -> bool {
    matches!(kind, object::SectionKind::Text)
}

/// Whether a section holds constants. A relocated one the loader makes
/// read-only after applying its relocations, as `.data.rel.ro` and the
/// global offset table, counts too.
fn is_read_only(kind: object::SectionKind, name: &str) -> bool {
    use object::SectionKind;
    matches!(
        kind,
        SectionKind::ReadOnlyData | SectionKind::ReadOnlyDataWithRel | SectionKind::ReadOnlyString
    ) || name.starts_with(".data.rel.ro")
        || name == ".got"
}

fn upsert_authoritative(
    functions: &mut BTreeMap<u64, Function>,
    addr: u64,
    name: Option<String>,
    size: Option<u64>,
    source: NameSource,
) {
    if let Some(existing) = functions.get_mut(&addr)
        && existing.size_estimated
    {
        existing.size = None;
        existing.size_estimated = false;
    }
    upsert(functions, addr, name, size, source);
}

fn symbol_name<'data, S: ObjectSymbol<'data>>(symbol: &S) -> Option<String> {
    symbol
        .name()
        .ok()
        .filter(|n| !n.is_empty())
        .map(str::to_owned)
}

/// Where the debug information of a PE file is kept: the file its debug
/// directory names, beside the binary.
pub fn debug_path(binary: &Path, bytes: &[u8]) -> Option<std::path::PathBuf> {
    let Ok(file) = object::File::parse(bytes) else {
        return None;
    };
    let Ok(Some(pdb_info)) = file.pdb_info() else {
        return None;
    };
    let filename = pdb_info
        .path()
        .rsplit(|byte| matches!(byte, b'/' | b'\\'))
        .next()
        .unwrap_or_default();
    let Ok(filename) = std::str::from_utf8(filename) else {
        return None;
    };
    if matches!(filename, "" | "." | "..") {
        return None;
    }
    Some(binary.with_file_name(filename))
}

/// The image that unpacking `packed` recovered, loaded from its bytes.
pub fn load_unpacked(
    packed: &Image,
    recovered: Vec<u8>,
    scan: &dyn Fn(Isa) -> Option<&'static dyn Scan>,
) -> Result<Image> {
    let mut unpacked = match load_dumped(&recovered, scan) {
        Ok(unpacked) => unpacked,
        Err(error) => return Err(error),
    };
    unpacked.input_digest = packed.input_digest;
    unpacked.debug_path = packed.debug_path.clone();
    unpacked.packing = packed.packing.clone();
    unpacked.recovered = Some(recovered);
    Ok(unpacked)
}

fn load_dumped(bytes: &[u8], scan: &dyn Fn(Isa) -> Option<&'static dyn Scan>) -> Result<Image> {
    use std::io::Write;

    for _ in 0..8 {
        let sequence = NEXT_UNPACKED_IMAGE.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("vlk-image-{}-{sequence}.bin", std::process::id()));
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(Error::Emulation(format!(
                    "cannot create an image snapshot: {error}"
                )));
            }
        };
        if let Err(error) = file.write_all(bytes) {
            let _ = std::fs::remove_file(&path);
            return Err(Error::Emulation(format!(
                "cannot write the unpacked image snapshot: {error}"
            )));
        }
        drop(file);
        let result = load(&path, None, None, scan, |_| false);
        if let Err(error) = std::fs::remove_file(&path) {
            return Err(Error::Emulation(format!(
                "cannot remove the image snapshot: {error}"
            )));
        }
        return result;
    }
    Err(Error::Emulation(
        "cannot create a unique image snapshot".to_owned(),
    ))
}

/// The function of that name.
#[cfg(test)]
pub(crate) fn named<'a>(image: &'a Image, name: &str) -> &'a Function {
    image
        .functions
        .values()
        .find(|function| function.name.as_deref() == Some(name))
        .expect("function")
}

/// Loads a file as the tests of this crate need it: nothing scans its code.
#[cfg(test)]
pub(crate) fn load_file(path: &Path) -> Result<Image> {
    load(path, None, None, &|_| None, |_| false)
}
