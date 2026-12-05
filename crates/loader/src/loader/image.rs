//! The loaded image and the records it holds.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use vlk_base::error::{Error, Result};
use vlk_base::target::{Format, Isa};

use super::image_reads::{self, read_range};
use super::symbols::demangle;
use super::{Slice, bytes, classes, codeview, dwarf, go, library, packed, seh, unwind};

#[derive(Debug, Clone, Serialize)]
pub struct Section {
    pub name: String,
    #[serde(rename = "addr", serialize_with = "vlk_base::addr::serialize")]
    pub vaddr: u64,
    pub size: u64,
    #[serde(skip)]
    pub file_offset: Option<u64>,
    /// Bytes backed by file data; the remaining loaded bytes are zero-filled.
    #[serde(skip)]
    pub file_size: u64,
    pub executable: bool,
    /// The section occupies memory when the image is loaded.
    #[serde(skip)]
    pub loaded: bool,
    /// Data the program does not write once loaded, relocated data included.
    #[serde(skip)]
    pub read_only: bool,
}

/// Where a function's start, name or size was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NameSource {
    Symtab,
    Dynamic,
    Entry,
    Pclntab,
    Dwarf,
    CodeView,
    Unwind,
    #[serde(rename = "function-starts")]
    FunctionStarts,
    Objc,
    Plt,
    Prologue,
    /// A reachable call targets this address directly or through runtime startup.
    Call,
    Signature,
    /// A method or adjustment target found through C++ runtime type information.
    Rtti,
}

impl fmt::Display for NameSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NameSource::Symtab => "symtab",
            NameSource::Dynamic => "dynamic",
            NameSource::Entry => "entry",
            NameSource::Pclntab => "pclntab",
            NameSource::Dwarf => "dwarf",
            NameSource::CodeView => "codeview",
            NameSource::Unwind => "unwind",
            NameSource::FunctionStarts => "function-starts",
            NameSource::Objc => "objc",
            NameSource::Plt => "plt",
            NameSource::Prologue => "prologue",
            NameSource::Call => "call",
            NameSource::Signature => "signature",
            NameSource::Rtti => "rtti",
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Function {
    #[serde(
        serialize_with = "vlk_base::addr::serialize",
        deserialize_with = "vlk_base::addr::deserialize"
    )]
    pub addr: u64,
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub size_estimated: bool,
    pub name: Option<String>,
    /// Further names other symbols give the same address.
    pub aliases: Vec<String>,
    #[serde(rename = "nameSources")]
    pub sources: Vec<NameSource>,
    /// Library signature evidence, including candidates that remain unnamed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library: Option<Box<library::Evidence>>,
}

impl Function {
    pub(super) fn merge(&mut self, name: Option<String>, size: Option<u64>, source: NameSource) {
        if let Some(name) = name {
            let name = demangle(&name).unwrap_or(name);
            match &self.name {
                None => self.name = Some(name),
                Some(current) if *current != name && !self.aliases.contains(&name) => {
                    self.aliases.push(name)
                }
                Some(_) => {}
            }
        }
        if self.size.is_none() {
            self.size = size;
        }
        if !self.sources.contains(&source) {
            self.sources.push(source);
        }
    }
}

/// What a call needs to know of its callee.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    /// Whether recovered parameter types may change under C's default argument promotions.
    #[serde(default)]
    pub promoted_parameters: Option<bool>,
    /// How many integer argument registers it reads, when known.
    pub arity: Option<usize>,
    /// How many floating-point argument registers it reads, when known.
    pub floats: Option<usize>,
    /// The incoming registers the body uses, excluding unused argument positions.
    pub inputs: Option<vlk_types::types::Registers>,
    /// The integer arguments it takes as pointers, one bit for each.
    pub pointers: u32,
    /// How many 8-byte arguments it reads past the registers.
    pub stack: usize,
    /// How many bytes it reads of each of its first stack arguments, where
    /// fewer than eight; zero where it reads all eight.
    pub stack_widths: [u8; 16],
    /// The results it writes past its stack arguments under Go's assembly
    /// ABI, in order: offset from the first argument, and width in bytes.
    /// A zero width ends them.
    pub stack_results: [(u16, u8); 9],
    /// It reads `AArch64`'s indirect result register: it returns through
    /// memory the caller points it at.
    pub indirect_result: bool,
    /// Every value it returns is 32 bits wide: a call to it writes only
    /// the low half of the return register.
    pub narrow_return: bool,
    /// The bytes of the float it returns in the float return register: 4
    /// or 8, or 0 when it returns none there or that is not known.
    #[serde(default)]
    pub float_return: u8,
    /// The registers it may return with changed, when every way out of it
    /// is known; the ones it saves and restores are not among them.
    pub clobbers: Option<vlk_types::types::Registers>,
    /// How many integer arguments it names before the further ones it
    /// takes, when its code shows that it takes further ones; else zero.
    #[serde(default)]
    pub further_from: u8,

    /// No path through it returns.
    pub noreturn: bool,
}

#[derive(Debug)]
pub struct Image {
    /// Architectures and byte ranges in a universal Mach-O file.
    pub slices: Vec<Slice>,
    /// Offset of the selected Mach-O slice in the input file.
    pub slice_offset: u64,
    pub codeview: codeview::CodeViewData,
    pub format: Format,
    /// Successful recovery of a packed input, when applicable.
    pub packing: Option<packed::Report>,
    pub(super) recovered: Option<Vec<u8>>,
    pub isa: Isa,
    /// The address RISC-V code keeps in gp, when the image names it.
    pub global_pointer: Option<u64>,
    /// ARM mapping symbols and function entry modes, keyed by physical address.
    pub arm_modes: BTreeMap<u64, ArmMode>,
    /// Immutable code sections of fixed-address ARM executables, which also hold literal pools.
    pub literal_sections: Vec<std::ops::Range<u64>>,
    pub literal_relocations: std::collections::BTreeSet<u64>,
    /// Read-only data of a linked image whose bytes neither relocations nor
    /// the dynamic loader change, such as `.rodata` or `__TEXT,__const`:
    /// what code reads there is the same on every run.
    pub constant_sections: Vec<std::ops::Range<u64>>,
    /// The byte order of the file's data, which its debug information
    /// is read in; None when unknown.
    pub(super) byte_order: Option<object::Endianness>,
    pub entry: Option<u64>,
    /// The regular symbol table has no named, defined code symbols.
    pub stripped: bool,
    pub bytes: bytes::Bytes,
    pub input_digest: [u8; 32],
    pub debug_path: Option<std::path::PathBuf>,
    pub sections: Vec<Section>,
    pub load_segments: Vec<Section>,
    pub functions: BTreeMap<u64, Function>,
    /// The names of the data objects the symbol tables define.
    pub data_symbols: BTreeMap<u64, String>,
    pub objc_selectors: BTreeMap<u64, String>,
    /// Code split off a function, such as its cold part, by start and size:
    /// it belongs to the functions that branch into it.
    pub fragments: BTreeMap<u64, u64>,
    /// The debug-information declarations of callees, read on demand.
    pub call_declarations: dwarf::calls::Declarations,
    /// The direct calls and jumps of a MIPS object file to symbols it does
    /// not define: the address of each, and the table entry that stands
    /// for its symbol.
    pub outside_calls: HashMap<u64, u64>,
    /// Go functions called through the assembly ABI: their callers zero
    /// xmm15 again right after each call. Built on first use.
    pub go_abi0: std::sync::OnceLock<std::collections::HashSet<u64>>,
    /// The unwind table's rows, by address. Built on first use.
    pub(super) stack_rows: std::sync::OnceLock<Vec<unwind::StackRow>>,
    /// The call ranges of `landing_pads` in address order, each with the
    /// furthest end among the ranges up to it. Built on first use.
    pub(super) landing_sites: std::sync::OnceLock<Vec<LandingSite>>,
    /// Resolved targets from branch relocations and local linkage stubs,
    /// keyed by instruction address.
    pub relocations: BTreeMap<u64, u64>,
    /// Names from relocations in executable sections, keyed by the relocated field.
    pub relocation_symbols: BTreeMap<u64, String>,
    /// The file is a relocatable object, whose branches to other modules
    /// stay unresolved.
    pub relocatable: bool,
    /// The slots the dynamic linker fills with another module's function or
    /// object, by its name: calls through them call it.
    pub imports: BTreeMap<u64, String>,
    /// Byte addends for imported pointers, keyed by the slots that hold them.
    pub import_addends: BTreeMap<u64, i64>,
    /// DLL-qualified names of PE imports, keyed by their slots.
    pub qualified_imports: HashMap<u64, String>,
    pub exception_regions: Vec<unwind::Region>,
    /// The landing pads of the exception tables, each with the code ranges
    /// whose calls unwind into it. Changed through `set_landing_pad` once
    /// functions have been analyzed.
    pub landing_pads: BTreeMap<u64, Vec<(u64, u64)>>,
    pub exception_handlers: Vec<seh::Handler>,
    /// The image carries a Go pclntab, so its functions follow the Go ABI.
    pub go: bool,
    pub go_types: std::sync::OnceLock<go::types::Types>,
    pub(crate) go_stack_spills: std::sync::OnceLock<HashMap<u64, (i64, i64)>>,
    pub(crate) go_argument_registers: std::sync::OnceLock<HashMap<u64, usize>>,
    /// The stack argument byte sizes stored in Go's pclntab, by function entry.
    pub go_argument_sizes: std::sync::OnceLock<HashMap<u64, u32>>,
    /// The C++ virtual tables, by address point. Built on first use.
    pub vtables: std::sync::OnceLock<std::collections::BTreeSet<u64>>,
    pub classes: std::sync::OnceLock<Vec<classes::Class>>,
}

/// The instruction mode or data selected by ARM mapping symbols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArmMode {
    Arm,
    Thumb,
    Data,
}

/// A loaded pointer, including a symbolic address supplied by another image.
#[derive(Debug, PartialEq, Eq)]
pub enum Pointer<'image> {
    /// An address in the image's preferred address space.
    Address(u64),
    /// An imported symbol address plus a byte displacement.
    Import { name: &'image str, addend: i64 },
}

/// One call range of a landing pad.
#[derive(Debug)]
pub(super) struct LandingSite {
    from: u64,
    to: u64,
    pad: u64,
    /// The furthest end among this range and those that start before it.
    furthest: u64,
}

impl Image {
    pub fn code_address(&self, address: u64) -> u64 {
        vlk_arch::arch::code_address(self.isa, address)
    }

    /// The ARM instruction mode at an address, including its Thumb bit.
    pub fn arm_mode(&self, address: u64) -> ArmMode {
        if address & 1 != 0 {
            return ArmMode::Thumb;
        }
        self.arm_modes
            .range(..=address)
            .next_back()
            .map_or(ArmMode::Arm, |(_, mode)| *mode)
    }

    pub fn section_file_size(&self, section: &Section) -> u64 {
        section.file_size.min(section.size)
    }

    pub fn byte_order(&self) -> Option<object::Endianness> {
        self.byte_order
    }

    /// The address a 32-bit MIPS image keeps in the entry of its global
    /// offset table at `address`: fixed before the image runs, unless the
    /// entry names an import.
    pub fn fixed_table_entry(&self, address: u64) -> Option<u64> {
        if self.isa != Isa::Mips32
            || self.imports.contains_key(&address)
            || !self
                .section_at(address)
                .is_some_and(|section| section.name == ".got")
        {
            return None;
        }
        let Some(bytes) = self.read_vaddr(address, 4) else {
            return None;
        };
        Some(self.value(bytes)).filter(|value| *value != 0)
    }

    /// An image holding only little-endian `code`, mapped executable at
    /// `addr`.
    pub(super) fn code_image(isa: Isa, addr: u64, code: bytes::Bytes) -> Self {
        Self {
            input_digest: code.digest(),
            debug_path: None,
            slices: Vec::new(),
            slice_offset: 0,
            codeview: Default::default(),
            format: Format::Elf,
            packing: None,
            recovered: None,
            isa,
            global_pointer: None,
            arm_modes: BTreeMap::new(),
            literal_sections: Vec::new(),
            literal_relocations: Default::default(),
            constant_sections: Vec::new(),
            byte_order: match isa {
                Isa::I386
                | Isa::X86_64
                | Isa::AArch64
                | Isa::Arm32
                | Isa::RiscV64
                | Isa::Mips32 => Some(object::Endianness::Little),
                Isa::Unsupported => None,
            },
            entry: None,
            stripped: false,
            load_segments: Vec::new(),
            sections: vec![Section {
                name: ".text".to_owned(),
                vaddr: addr,
                size: code.len() as u64,
                file_offset: Some(0),
                file_size: code.len() as u64,
                executable: true,
                loaded: true,
                read_only: false,
            }],
            bytes: code,
            functions: BTreeMap::new(),
            data_symbols: BTreeMap::new(),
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
            imports: BTreeMap::new(),
            import_addends: BTreeMap::new(),
            qualified_imports: HashMap::new(),
            landing_pads: BTreeMap::new(),
            exception_regions: Vec::new(),
            exception_handlers: Vec::new(),
            relocations: BTreeMap::new(),
            relocation_symbols: BTreeMap::new(),
            relocatable: false,
            go: false,
            vtables: Default::default(),
            classes: Default::default(),
        }
    }

    pub fn from_code(isa: Isa, addr: u64, code: Vec<u8>) -> Self {
        Self::code_image(isa, addr, bytes::Bytes::Owned(code))
    }

    /// Saves the complete recovered file, refusing to overwrite an existing path.
    pub fn save_unpacked(&self, path: &Path) -> Result<()> {
        use std::io::Write;
        let Some(bytes) = &self.recovered else {
            return Err(Error::Packed("the input was not unpacked".to_owned()));
        };
        let mut output = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
        {
            Ok(output) => output,
            Err(source) => {
                return Err(Error::Io {
                    path: path.to_owned(),
                    source,
                });
            }
        };
        if let Err(source) = output.write_all(bytes) {
            let _ = std::fs::remove_file(path);
            return Err(Error::Io {
                path: path.to_owned(),
                source,
            });
        }
        Ok(())
    }

    pub fn section_at(&self, vaddr: u64) -> Option<&Section> {
        let section = section_holding(&self.sections, vaddr);
        if section.is_some()
            || self.format != Format::Elf
            || self.sections.iter().any(|section| section.loaded)
        {
            return section;
        }
        // Program headers remain available when an ELF has no section table.
        section_holding(&self.load_segments, vaddr)
    }

    pub fn virtual_offset(&self, vaddr: u64) -> Option<u64> {
        let Some(section) = self.section_at(vaddr) else {
            return None;
        };
        let Some(start) = section.file_offset else {
            return None;
        };
        let Some(offset) = start.checked_add(vaddr - section.vaddr) else {
            return None;
        };
        let Some(relative) = offset.checked_sub(self.slice_offset) else {
            return None;
        };
        (relative < self.bytes.len() as u64).then_some(offset)
    }

    /// The addresses of branch instructions the linker has not bound yet.
    pub fn relocated_branches(&self) -> std::collections::HashSet<u64> {
        self.relocations.keys().copied().collect()
    }

    /// The addresses of code that read-only data holds, as a table of a
    /// switch holds those of its cases.
    pub fn code_addresses_in_data(&self) -> std::collections::HashSet<u64> {
        let code = |address: u64| {
            address.is_multiple_of(4)
                && self
                    .section_at(address)
                    .is_some_and(|section| section.executable)
        };
        let mut found = std::collections::HashSet::new();
        for section in &self.sections {
            if section.executable || !section.loaded || !section.read_only {
                continue;
            }
            let Some(bytes) = self.read_vaddr(section.vaddr, section.file_size) else {
                continue;
            };
            found.extend(
                bytes
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|word| self.value(word))
                    .filter(|address| code(*address)),
            );
        }
        found
    }

    pub fn section_data(&self, name: &str) -> Option<&[u8]> {
        let Some(section) = self.sections.iter().find(|section| section.name == name) else {
            return None;
        };
        let Some(start) = section.file_offset else {
            return None;
        };
        let Some(end) = start.checked_add(section.size) else {
            return None;
        };
        self.read(start, end - start)
    }

    /// The bytes of the input the image was read from.
    pub fn input(&self) -> &[u8] {
        &self.bytes
    }

    pub fn read(&self, offset: u64, len: u64) -> Option<&[u8]> {
        read_range(&self.bytes, self.slice_offset, offset, len)
    }

    /// The value of up to eight bytes of the image, in its byte order.
    pub fn value(&self, bytes: &[u8]) -> u64 {
        image_reads::unsigned(
            &bytes[..bytes.len().min(8)],
            self.byte_order != Some(object::Endianness::Big),
        )
    }

    /// Relocated image bytes at a virtual address; absent for unbacked data.
    /// Chained rebases contain addresses. Unresolved chained imports contain zero;
    /// use `read_pointer` to retain their symbol names and byte addends.
    pub fn read_vaddr(&self, vaddr: u64, len: u64) -> Option<&[u8]> {
        self.virtual_offset(vaddr)
            .and_then(|offset| self.read(offset, len))
    }

    /// Reads an image-sized pointer, retaining unresolved imports and their addends.
    pub fn read_pointer(&self, address: u64) -> Option<Pointer<'_>> {
        if let Some(name) = self.imports.get(&address) {
            return Some(Pointer::Import {
                name,
                addend: self.import_addends.get(&address).copied().unwrap_or(0),
            });
        }
        let width = u64::from(vlk_arch::arch::pointer_bytes(self.isa));
        let Some(section) = self.section_at(address) else {
            return None;
        };
        let (Some(end), Some(section_end)) = (
            address.checked_add(width),
            section.vaddr.checked_add(section.size),
        ) else {
            return None;
        };
        if end > section_end {
            return None;
        }
        let Some(bytes) = self.read_vaddr(address, width) else {
            return None;
        };
        let little = match self.byte_order {
            Some(object::Endianness::Little) => true,
            Some(object::Endianness::Big) => false,
            None => return None,
        };
        Some(Pointer::Address(image_reads::unsigned(bytes, little)))
    }

    /// The landing pads inside `extent` or reached from calls in it, in
    /// address order, each with all its call ranges.
    pub fn landing_pads_of(&self, extent: std::ops::Range<u64>) -> Vec<(u64, Vec<(u64, u64)>)> {
        let sites = self.landing_sites.get_or_init(|| {
            let mut sites: Vec<_> = self
                .landing_pads
                .iter()
                .flat_map(|(&pad, sites)| sites.iter().map(move |&(from, to)| (from, to, pad)))
                .filter(|(from, to, _)| from < to)
                .collect();
            sites.sort_unstable();
            let mut furthest = 0;
            sites
                .into_iter()
                .map(|(from, to, pad)| {
                    furthest = furthest.max(to);
                    LandingSite {
                        from,
                        to,
                        pad,
                        furthest,
                    }
                })
                .collect()
        });
        let mut pads: std::collections::BTreeSet<u64> = self
            .landing_pads
            .range(extent.clone())
            .map(|(&pad, _)| pad)
            .collect();
        let before = sites.partition_point(|site| site.from < extent.end);
        pads.extend(
            sites[..before]
                .iter()
                .rev()
                .take_while(|site| extent.start < site.furthest)
                .filter(|site| extent.start < site.to)
                .map(|site| site.pad),
        );
        pads.into_iter()
            .map(|pad| (pad, self.landing_pads[&pad].clone()))
            .collect()
    }

    /// Gives `pad` the call ranges `sites`.
    pub fn set_landing_pad(&mut self, pad: u64, sites: Vec<(u64, u64)>) {
        self.landing_pads.insert(pad, sites);
        self.landing_sites = Default::default();
    }

    /// Whether the unwind table has the stack pointer where it was on the
    /// function's entry at `pc`; `None` where no table covers `pc`.
    pub fn stack_at_entry(&self, pc: u64) -> Option<bool> {
        let rows = self.stack_rows.get_or_init(|| unwind::stack_rows(self));
        let Some(index) = rows.partition_point(|row| row.start <= pc).checked_sub(1) else {
            return None;
        };
        let row = rows[index];
        (pc < row.end).then_some(row.at_entry)
    }

    /// The fragment holding `address`, as its start and size.
    pub fn fragment_at(&self, address: u64) -> Option<(u64, u64)> {
        self.fragments
            .range(..=address)
            .next_back()
            .filter(|(start, size)| address < start.saturating_add(**size))
            .map(|(start, size)| (*start, *size))
    }
}

/// The loaded section among `sections` that holds `vaddr`: an executable
/// one before others, and the smallest of those.
fn section_holding(sections: &[Section], vaddr: u64) -> Option<&Section> {
    sections
        .iter()
        .filter(|s| s.loaded && vaddr >= s.vaddr && vaddr < s.vaddr.saturating_add(s.size))
        .min_by_key(|s| (!s.executable, s.size))
}

pub fn upsert(
    functions: &mut BTreeMap<u64, Function>,
    addr: u64,
    name: Option<String>,
    size: Option<u64>,
    source: NameSource,
) {
    functions
        .entry(addr)
        .or_insert_with(|| Function {
            addr,
            size: None,
            size_estimated: false,
            name: None,
            aliases: Vec::new(),
            library: None,
            sources: Vec::new(),
        })
        .merge(name, size, source);
}
