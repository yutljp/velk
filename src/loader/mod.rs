pub(crate) mod arm_linkage;
mod bytes;
pub(crate) use bytes::hex;
pub mod classes;
mod codeview;
mod discover;
pub mod dwarf;
pub mod go;
mod i386;
pub(crate) mod image_reads;
mod input;
pub mod packed;
pub use input::{ByteOrder, OpenOptions, RawArchitecture, RawOptions};
mod macho;
mod objc;
mod plt;
#[cfg(kani)]
mod proofs;
mod relocate;
pub(crate) mod seh;
mod symbols;
mod universal;
pub(crate) mod unwind;

use image_reads::read_range;

fn limited_exports<T>(exports: impl Iterator<Item = T>) -> impl Iterator<Item = T> {
    exports.take(MAX_EXPORTS)
}

/// Upper bound on export entries read from one file; a cyclic or self-sharing export trie
/// would otherwise be walked for ever.
pub(crate) const MAX_EXPORTS: usize = 1 << 20;

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use std::fmt;
use std::ops::Bound;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::loader::discover::aarch64_prologues;
use crate::loader::discover::estimate_sizes;
use crate::loader::discover::is_aarch64_padding;
use crate::loader::discover::read_word;
use crate::loader::discover::x86_prologues;
use crate::loader::symbols::demangle;
use object::read::{File as ObjFile, Object, ObjectSection, ObjectSegment, ObjectSymbol};

static NEXT_UNPACKED_IMAGE: AtomicU64 = AtomicU64::new(0);

pub(crate) fn demangle_name(name: &str) -> String {
    symbols::demangle(name).unwrap_or_else(|| name.to_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Elf,
    Pe,
    Coff,
    MachO,
    Other,
    Raw,
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Format::Elf => "elf",
            Format::Pe => "pe",
            Format::Coff => "coff",
            Format::MachO => "macho",
            Format::Other => "other",
            Format::Raw => "raw",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Isa {
    #[serde(rename = "x86_64")]
    X86_64,
    #[serde(rename = "i386")]
    I386,
    #[serde(rename = "aarch64")]
    AArch64,
    #[serde(rename = "arm32")]
    Arm32,
    #[serde(rename = "riscv64")]
    RiscV64,
    #[serde(rename = "mips32")]
    Mips32,
    #[serde(rename = "unsupported")]
    Unsupported,
}

impl fmt::Display for Isa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Isa::X86_64 => "x86_64",
            Isa::I386 => "i386",
            Isa::AArch64 => "aarch64",
            Isa::Arm32 => "arm32",
            Isa::RiscV64 => "riscv64",
            Isa::Mips32 => "mips32",
            Isa::Unsupported => "unsupported",
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Section {
    pub name: String,
    #[serde(rename = "addr", serialize_with = "crate::addr::serialize")]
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
        serialize_with = "crate::addr::serialize",
        deserialize_with = "crate::addr::deserialize"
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
    pub library: Option<Box<crate::sigs::Evidence>>,
}

impl Function {
    fn merge(&mut self, name: Option<String>, size: Option<u64>, source: NameSource) {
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
    pub inputs: Option<crate::ir::Registers>,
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
    pub clobbers: Option<crate::ir::Registers>,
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
    codeview: codeview::CodeViewData,
    pub format: Format,
    /// Successful recovery of a packed input, when applicable.
    pub packing: Option<packed::Report>,
    /// Result of an explicit emulation based unpacking run, when requested.
    pub unpacking: Option<crate::unpack::Report>,
    recovered: Option<Vec<u8>>,
    pub isa: Isa,
    /// The address RISC-V code keeps in gp, when the image names it.
    pub global_pointer: Option<u64>,
    /// ARM mapping symbols and function entry modes, keyed by physical address.
    pub arm_modes: BTreeMap<u64, ArmMode>,
    /// Immutable code sections of fixed-address ARM executables, which also hold literal pools.
    pub(crate) literal_sections: Vec<std::ops::Range<u64>>,
    pub(crate) literal_relocations: std::collections::BTreeSet<u64>,
    /// The byte order of the file's data, which its debug information
    /// is read in; None when unknown.
    byte_order: Option<object::Endianness>,
    pub entry: Option<u64>,
    /// The regular symbol table has no named, defined code symbols.
    pub stripped: bool,
    bytes: bytes::Bytes,
    pub(crate) input_digest: [u8; 32],
    pub(crate) debug_path: Option<std::path::PathBuf>,
    pub sections: Vec<Section>,
    pub(crate) load_segments: Vec<Section>,
    pub functions: BTreeMap<u64, Function>,
    /// The names of the data objects the symbol tables define.
    pub data_symbols: BTreeMap<u64, String>,
    pub objc_selectors: BTreeMap<u64, String>,
    /// Code split off a function, such as its cold part, by start and size:
    /// it belongs to the functions that branch into it.
    pub fragments: BTreeMap<u64, u64>,
    /// What is known of each function as a callee, filled on demand.
    pub summaries: std::sync::RwLock<HashMap<u64, Summary>>,
    /// The debug-information declarations of callees, read on demand.
    pub(crate) call_declarations: crate::analysis::calls::Declarations,
    /// The direct calls and jumps the code makes, by target: the address of
    /// each instruction. Built on first use.
    pub branches_to: std::sync::OnceLock<HashMap<u64, Vec<u64>>>,
    /// The addresses the code computes relative to the program counter, as
    /// where a table begins. Built on first use.
    pub addressed: std::sync::OnceLock<std::collections::HashSet<u64>>,
    /// The functions some caller reads the float return register after,
    /// before anything else writes it. Built on first use.
    pub(crate) float_readers: std::sync::OnceLock<std::collections::HashSet<u64>>,
    /// The direct calls and jumps of a MIPS object file to symbols it does
    /// not define: the address of each, and the table entry that stands
    /// for its symbol.
    pub(crate) outside_calls: HashMap<u64, u64>,
    /// Go functions called through the assembly ABI: their callers zero
    /// xmm15 again right after each call. Built on first use.
    pub go_abi0: std::sync::OnceLock<std::collections::HashSet<u64>>,
    /// The unwind table's rows, by address. Built on first use.
    stack_rows: std::sync::OnceLock<Vec<unwind::StackRow>>,
    /// The call ranges of `landing_pads` in address order, each with the
    /// furthest end among the ranges up to it. Built on first use.
    landing_sites: std::sync::OnceLock<Vec<LandingSite>>,
    /// Whether some caller reads what the function returns, filled on
    /// demand.
    pub result_reads: std::sync::Mutex<HashMap<u64, bool>>,
    /// How many integer results past the first the callers of each Go
    /// function read, for each number of callers in a row that may pass
    /// the results on by returning them; filled on demand.
    pub(crate) further_results: std::sync::Mutex<HashMap<(u64, u8), usize>>,
    /// What each function returns as its own analysis decides, for the
    /// callers that return its result; filled on demand.
    pub(crate) returned_types: std::sync::Mutex<HashMap<u64, Option<crate::ir::CType>>>,
    /// The lifts made so far, shared by everything that lifts the same.
    pub lifts: crate::lift::Lifts,
    pub(crate) word_pairs: crate::lift::pairs32::inference::Cache,
    /// Resolved targets from branch relocations and local linkage stubs,
    /// keyed by instruction address.
    pub relocations: BTreeMap<u64, u64>,
    /// Names from relocations in executable sections, keyed by the relocated field.
    pub(crate) relocation_symbols: BTreeMap<u64, String>,
    /// The file is a relocatable object, whose branches to other modules
    /// stay unresolved.
    pub relocatable: bool,
    /// The slots the dynamic linker fills with another module's function or
    /// object, by its name: calls through them call it.
    pub imports: BTreeMap<u64, String>,
    /// Byte addends for imported pointers, keyed by the slots that hold them.
    pub import_addends: BTreeMap<u64, i64>,
    /// DLL-qualified names of PE imports, keyed by their slots.
    pub(crate) qualified_imports: HashMap<u64, String>,
    pub(crate) exception_regions: Vec<unwind::Region>,
    /// The landing pads of the exception tables, each with the code ranges
    /// whose calls unwind into it. Changed through `set_landing_pad` once
    /// functions have been analyzed.
    pub landing_pads: BTreeMap<u64, Vec<(u64, u64)>>,
    pub(crate) exception_handlers: Vec<seh::Handler>,
    /// The image carries a Go pclntab, so its functions follow the Go ABI.
    pub go: bool,
    pub(crate) go_types: std::sync::OnceLock<go::types::Types>,
    pub(crate) go_stack_spills: std::sync::OnceLock<HashMap<u64, (i64, i64)>>,
    pub(crate) go_argument_registers: std::sync::OnceLock<HashMap<u64, usize>>,
    /// The stack argument byte sizes stored in Go's pclntab, by function entry.
    pub(crate) go_argument_sizes: std::sync::OnceLock<HashMap<u64, u32>>,
    /// The C++ virtual tables, by address point. Built on first use.
    pub vtables: std::sync::OnceLock<std::collections::BTreeSet<u64>>,
    pub(crate) classes: std::sync::OnceLock<Vec<classes::Class>>,
    /// The table each function leaves at the start of the object its first
    /// argument points to, as a constructor does, filled on demand.
    pub installs: std::sync::Mutex<HashMap<u64, Option<u64>>>,
}

/// The instruction mode or data selected by ARM mapping symbols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArmMode {
    Arm,
    Thumb,
    Data,
}

pub use universal::{Architecture, Slice};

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
struct LandingSite {
    from: u64,
    to: u64,
    pad: u64,
    /// The furthest end among this range and those that start before it.
    furthest: u64,
}

impl Image {
    pub(crate) fn code_address(&self, address: u64) -> u64 {
        crate::arch::code_address(self.isa, address)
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

    pub(crate) fn section_file_size(&self, section: &Section) -> u64 {
        section.file_size.min(section.size)
    }

    pub(crate) fn byte_order(&self) -> Option<object::Endianness> {
        self.byte_order
    }

    /// The address a 32-bit MIPS image keeps in the entry of its global
    /// offset table at `address`: fixed before the image runs, unless the
    /// entry names an import.
    pub(crate) fn fixed_table_entry(&self, address: u64) -> Option<u64> {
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

    /// The calling convention the function at `addr` follows.
    pub fn convention_of(&self, addr: u64) -> crate::ir::Convention {
        if self.isa == Isa::I386 {
            return i386::properties(self, addr).0;
        }
        if self.go
            && matches!(self.isa, Isa::X86_64 | Isa::AArch64)
            && self
                .go_abi0
                .get_or_init(|| self.assembly_callees())
                .contains(&addr)
        {
            return if self.isa == Isa::AArch64 {
                crate::ir::Convention::GoAbi0Arm64
            } else {
                crate::ir::Convention::GoAbi0
            };
        }
        crate::ir::Convention::of(self.isa, self.format, self.go)
    }

    pub(crate) fn callee_cleanup(&self, addr: u64) -> Option<u16> {
        if self.isa == Isa::I386 {
            i386::properties(self, addr).1
        } else {
            Some(0)
        }
    }

    /// The targets of the direct calls `xorps xmm15, xmm15` follows: Go
    /// zeroes xmm15 again after calling into the assembly ABI, which uses it.
    /// On `AArch64`, the functions written in assembly that reach their
    /// caller's frame.
    fn assembly_callees(&self) -> std::collections::HashSet<u64> {
        if self.isa == Isa::AArch64 {
            return self.arm64_assembly_callees();
        }
        let mut callees = std::collections::HashSet::new();
        // ABI0-to-register wrappers initialize the fixed registers before
        // their call, rather than restoring them after an assembly call.
        for function in self.functions.values() {
            let Some(size) = function.size else {
                continue;
            };
            let Some(bytes) = self.read_vaddr(function.addr, size.min(128)) else {
                continue;
            };
            let mut decoder = iced_x86::Decoder::with_ip(
                64,
                bytes,
                function.addr,
                iced_x86::DecoderOptions::NONE,
            );
            while decoder.can_decode() {
                let at = decoder.position();
                let instruction = decoder.decode();
                if instruction.is_invalid() {
                    break;
                }
                if bytes.get(at..at.saturating_add(18)).is_some_and(|window| {
                    window[..14]
                        == [
                            0x45, 0x0f, 0x57, 0xff, // xorps xmm15, xmm15
                            0x64, 0x4c, 0x8b, 0x34, 0x25, 0xf8, 0xff, 0xff,
                            0xff, // mov r14, fs:[-8]
                            0xe8,
                        ]
                }) {
                    callees.insert(function.addr);
                    break;
                }
                if matches!(
                    instruction.flow_control(),
                    iced_x86::FlowControl::Return
                        | iced_x86::FlowControl::UnconditionalBranch
                        | iced_x86::FlowControl::IndirectBranch
                ) {
                    break;
                }
            }
        }
        for section in self.sections.iter().filter(|section| section.executable) {
            let Some(bytes) = self.read_vaddr(section.vaddr, section.size) else {
                continue;
            };
            for at in 0..bytes.len().saturating_sub(8) {
                if bytes[at] != 0xe8 || bytes[at + 5..at + 9] != [0x45, 0x0f, 0x57, 0xff] {
                    continue;
                }
                let displacement =
                    i32::from_le_bytes(bytes[at + 1..at + 5].try_into().expect("four bytes"));
                callees.insert(
                    (section.vaddr + at as u64 + 5).wrapping_add(displacement as i64 as u64),
                );
            }
        }
        callees
    }

    /// The functions the pclntab flags as written in assembly whose code
    /// loads or stores past the stack pointer it found on entry: arguments
    /// and results, which Go's assembly ABI passes on the stack. The others,
    /// such as `memmove`, take Go's register ABI, which leaves the caller's
    /// frame to the caller, or take nothing.
    fn arm64_assembly_callees(&self) -> std::collections::HashSet<u64> {
        use yaxpeax_arch::Decoder;
        use yaxpeax_arm::armv8::a64::{InstDecoder, Opcode, Operand};
        let Some(assembly) = go::assembly_functions(self) else {
            return std::collections::HashSet::new();
        };
        let decoder = InstDecoder::default();
        assembly
            .into_iter()
            .filter(|addr| {
                let Some(size) = self.functions.get(addr).and_then(|function| function.size) else {
                    return false;
                };
                let Some(bytes) = self.read_vaddr(*addr, size) else {
                    return false;
                };
                // How far the code moved the stack pointer down, counting
                // each move down and none back up: code after a return may
                // still run in the frame the return left.
                let mut frame: i64 = 0;
                for word in bytes.as_chunks::<4>().0 {
                    let mut reader = yaxpeax_arch::U8Reader::new(word);
                    let Ok(instruction) = decoder.decode(&mut reader) else {
                        continue;
                    };
                    let operands = &instruction.operands;
                    if instruction.opcode == Opcode::SUB
                        && matches!(operands[0], Operand::RegisterOrSP(_, 31))
                        && matches!(operands[1], Operand::RegisterOrSP(_, 31))
                    {
                        match operands[2] {
                            Operand::Immediate(value) => frame += i64::from(value),
                            Operand::ImmShift(value, shift) => {
                                frame += i64::from(value) << shift;
                            }
                            _ => {}
                        }
                        continue;
                    }
                    for operand in operands {
                        match *operand {
                            Operand::RegPreIndex(31, offset, true) if offset < 0 => {
                                frame -= i64::from(offset);
                            }
                            Operand::RegPreIndex(31, offset, false)
                                if i64::from(offset) >= frame + 8 =>
                            {
                                return true;
                            }
                            _ => {}
                        }
                    }
                }
                false
            })
            .collect()
    }

    /// An image holding only little-endian `code`, mapped executable at
    /// `addr`.
    fn code_image(isa: Isa, addr: u64, code: bytes::Bytes) -> Self {
        Self {
            input_digest: code.digest(),
            debug_path: None,
            slices: Vec::new(),
            slice_offset: 0,
            codeview: Default::default(),
            format: Format::Elf,
            packing: None,
            unpacking: None,
            recovered: None,
            isa,
            global_pointer: None,
            arm_modes: BTreeMap::new(),
            literal_sections: Vec::new(),
            literal_relocations: Default::default(),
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
            summaries: Default::default(),
            call_declarations: Default::default(),
            branches_to: Default::default(),
            addressed: Default::default(),
            float_readers: Default::default(),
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
            result_reads: Default::default(),
            further_results: Default::default(),
            returned_types: Default::default(),
            lifts: Default::default(),
            word_pairs: Default::default(),
            relocations: BTreeMap::new(),
            relocation_symbols: BTreeMap::new(),
            relocatable: false,
            go: false,
            vtables: Default::default(),
            classes: Default::default(),
            installs: Default::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_code(isa: Isa, addr: u64, code: Vec<u8>) -> Self {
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
        let section = self
            .sections
            .iter()
            .filter(|s| s.loaded && vaddr >= s.vaddr && vaddr < s.vaddr.saturating_add(s.size))
            .min_by_key(|s| (!s.executable, s.size));
        if section.is_some()
            || self.format != Format::Elf
            || self.sections.iter().any(|section| section.loaded)
        {
            return section;
        }
        // Program headers remain available when an ELF has no section table.
        self.load_segments
            .iter()
            .filter(|s| s.loaded && vaddr >= s.vaddr && vaddr < s.vaddr.saturating_add(s.size))
            .min_by_key(|s| (!s.executable, s.size))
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
    fn relocated_branches(&self) -> std::collections::HashSet<u64> {
        self.relocations.keys().copied().collect()
    }

    /// Adds function starts recognized by their prologues, which follow the
    /// padding that ends the previous function.
    fn scan_prologues(&mut self) {
        let mut found: Vec<u64> = Vec::new();
        let relocated_branches = (self.isa == Isa::AArch64).then(|| self.relocated_branches());
        // The addresses of code that read-only data holds, as a table of
        // a switch holds those of its cases.
        let mut tabled = std::collections::HashSet::new();
        if self.isa == Isa::Mips32 {
            let code = |address: u64| {
                address.is_multiple_of(4)
                    && self
                        .section_at(address)
                        .is_some_and(|section| section.executable)
            };
            for section in &self.sections {
                if section.executable || !section.loaded || !section.read_only {
                    continue;
                }
                let Some(bytes) = self.read_vaddr(section.vaddr, section.file_size) else {
                    continue;
                };
                tabled.extend(
                    bytes
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|word| self.value(word))
                        .filter(|address| code(*address)),
                );
            }
        }
        for section in &self.sections {
            if !section.executable || plt::is_stub_section(&section.name) {
                continue;
            }
            let Some(bytes) = self.read_vaddr(section.vaddr, section.size) else {
                continue;
            };
            let mut starts = match self.isa {
                crate::loader::Isa::AArch64 => aarch64_prologues(
                    bytes,
                    section.vaddr,
                    relocated_branches
                        .as_ref()
                        .expect("AArch64 relocations were collected"),
                ),
                crate::loader::Isa::I386 | crate::loader::Isa::X86_64 => x86_prologues(
                    bytes,
                    section.vaddr,
                    if self.isa == Isa::I386 { 32 } else { 64 },
                ),
                crate::loader::Isa::RiscV64 => {
                    crate::lift::riscv64::function_starts(bytes, section.vaddr)
                }
                crate::loader::Isa::Mips32 => crate::lift::mips32::function_starts(
                    bytes,
                    section.vaddr,
                    self.byte_order == Some(object::Endianness::Big),
                    &tabled,
                ),
                crate::loader::Isa::Arm32 | crate::loader::Isa::Unsupported => continue,
            };
            // Code begins with a function unless padding opens the section.
            let opens = match self.isa {
                crate::loader::Isa::AArch64 => {
                    read_word(bytes, 0).is_some_and(|word| !is_aarch64_padding(word))
                }
                crate::loader::Isa::RiscV64 => crate::lift::riscv64::opens(bytes),
                _ => bytes
                    .first()
                    .is_some_and(|byte| !matches!(byte, 0x90 | 0xcc | 0x00)),
            };
            if opens {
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
    pub fn drop_scanned_starts(&mut self, starts: &std::collections::HashSet<u64>) -> bool {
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
        discover::refine_sizes(self);
        true
    }

    /// Drops functions outside executable sections, such as data symbols.
    fn retain_code_functions(&mut self) {
        retain_code_functions(&self.sections, &mut self.functions);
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
    pub(crate) fn input(&self) -> &[u8] {
        &self.bytes
    }

    pub fn read(&self, offset: u64, len: u64) -> Option<&[u8]> {
        read_range(&self.bytes, self.slice_offset, offset, len)
    }

    /// Relocated image bytes at a virtual address; absent for unbacked data.
    /// Chained rebases contain addresses. Unresolved chained imports contain zero;
    /// use `read_pointer` to retain their symbol names and byte addends.
    /// The value of up to eight bytes of the image, in its byte order.
    pub(crate) fn value(&self, bytes: &[u8]) -> u64 {
        image_reads::unsigned(
            &bytes[..bytes.len().min(8)],
            self.byte_order != Some(object::Endianness::Big),
        )
    }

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
        let width = u64::from(crate::arch::pointer_bytes(self.isa));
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

    fn add_go_functions(&mut self) {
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

    /// The landing pads inside `extent` or reached from calls in it, in
    /// address order, each with all its call ranges.
    pub(crate) fn landing_pads_of(
        &self,
        extent: std::ops::Range<u64>,
    ) -> Vec<(u64, Vec<(u64, u64)>)> {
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
    #[cfg(test)]
    pub(crate) fn set_landing_pad(&mut self, pad: u64, sites: Vec<(u64, u64)>) {
        self.landing_pads.insert(pad, sites);
        self.landing_sites = Default::default();
    }

    /// Whether the unwind table has the stack pointer where it was on the
    /// function's entry at `pc`; `None` where no table covers `pc`.
    pub(crate) fn stack_at_entry(&self, pc: u64) -> Option<bool> {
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

fn isa_of(arch: object::Architecture) -> Isa {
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

fn upsert(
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

fn symbol_name<'data, S: ObjectSymbol<'data>>(symbol: &S) -> Option<String> {
    symbol
        .name()
        .ok()
        .filter(|n| !n.is_empty())
        .map(str::to_owned)
}

pub fn load(path: &Path) -> Result<Image> {
    load_with_arch(path, None)
}

/// Loads a binary, selecting a universal Mach-O slice when requested.
pub fn load_with_arch(path: &Path, arch: Option<Architecture>) -> Result<Image> {
    load_input(
        path,
        &OpenOptions {
            arch,
            raw: None,
            unpack: None,
            cache: None,
        },
    )
}

/// Loads a normal or explicitly described raw image.
pub fn load_input(path: &Path, options: &OpenOptions) -> Result<Image> {
    load_input_with_saved(path, options, |_| None)
}

pub(crate) fn load_input_with_saved(
    path: &Path,
    options: &OpenOptions,
    saved: impl FnOnce(&Image) -> Option<crate::service::cache::Saved>,
) -> Result<Image> {
    if let Some(raw) = &options.raw {
        if options.unpack.is_some() {
            return Err(Error::Emulation(
                "emulation based unpacking requires an ELF image".to_owned(),
            ));
        }
        if options.arch.is_some() {
            return Err(Error::Raw(
                "raw and Mach-O architecture options conflict".to_owned(),
            ));
        }
        return input::load_raw(path, raw, saved);
    }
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
    let (bytes, slices, slice_offset) = match universal::select(&input, options.arch) {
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

    // Relocatable objects leave branch displacements unresolved; the targets
    // are only in the relocations.
    let mut relocations = BTreeMap::new();
    let mut relocation_symbols = BTreeMap::new();
    // A symbol the object calls and does not define gets a place past the
    // laid-out sections to stand for it, as a linkage stub of a linked
    // program does: the place of each, by name.
    let outside_base = file
        .sections()
        .filter_map(|section| {
            bases
                .get(&section.index())
                .and_then(|base| base.checked_add(section.size()))
        })
        .max()
        .and_then(|end| end.checked_next_multiple_of(0x1000));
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
            let arm_branch = isa_of(file.architecture()) == Isa::Arm32
                && matches!(
                    relocation.flags(),
                    object::RelocationFlags::Elf {
                        r_type: object::elf::R_ARM_CALL
                            | object::elf::R_ARM_JUMP24
                            | object::elf::R_ARM_THM_PC22
                            | object::elf::R_ARM_THM_JUMP24
                            | object::elf::R_ARM_PC24
                    }
                );
            let riscv_branch = isa_of(file.architecture()) == Isa::RiscV64
                && matches!(
                    relocation.flags(),
                    object::RelocationFlags::Elf {
                        r_type: object::elf::R_RISCV_JAL | object::elf::R_RISCV_RVC_JUMP
                    }
                );
            // A RISC-V call is two instructions with one relocation at
            // the first. For a symbol the object defines the relocation
            // is applied to them; for another, the first is given the
            // place that stands for the symbol.
            let riscv_call = isa_of(file.architecture()) == Isa::RiscV64
                && matches!(
                    relocation.flags(),
                    object::RelocationFlags::Elf {
                        r_type: object::elf::R_RISCV_CALL | object::elf::R_RISCV_CALL_PLT
                    }
                )
                && matches!(relocation.target(), object::RelocationTarget::Symbol(index)
                    if file.symbol_by_index(index).is_ok_and(|symbol| symbol.is_undefined()));
            let riscv_branch = riscv_branch || riscv_call;
            if isa_of(file.architecture()) == Isa::RiscV64 && !riscv_branch {
                continue;
            }
            if !arm_branch
                && !riscv_branch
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
            let branch = arm_branch
                || riscv_branch
                || matches!(isa_of(file.architecture()), Isa::I386 | Isa::X86_64)
                || matches!(
                    relocation.flags(),
                    object::RelocationFlags::Elf {
                        r_type: object::elf::R_AARCH64_CALL26 | object::elf::R_AARCH64_JUMP26
                    }
                ) && isa_of(file.architecture()) == Isa::AArch64;
            if symbol.is_undefined() && !branch {
                continue;
            }
            let address = if matches!(isa_of(file.architecture()), Isa::I386 | Isa::X86_64) {
                // x86 relocations point at the rel32 field, one byte after
                // the E8/E9 opcode; key them by instruction address instead.
                let Some((section_file_offset, _)) = section.file_range() else {
                    continue;
                };
                let Some(field_offset) =
                    usize::try_from(section_file_offset).ok().and_then(|base| {
                        usize::try_from(offset)
                            .ok()
                            .and_then(|offset| base.checked_add(offset))
                    })
                else {
                    continue;
                };
                let Some(opcode_offset) = field_offset.checked_sub(1) else {
                    continue;
                };
                if !matches!(bytes.get(opcode_offset), Some(0xe8 | 0xe9)) {
                    continue;
                }
                base.wrapping_add(offset.saturating_sub(1))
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
                relocate::symbol_address(&symbol, &bases)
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

    relocations.extend(plt::local_branches(&file));

    let mut data_symbols = BTreeMap::new();
    for sym in file.symbols().chain(file.dynamic_symbols()) {
        if sym.kind() == object::SymbolKind::Data
            && !sym.is_undefined()
            && let Some(name) = symbol_name(&sym)
        {
            data_symbols
                .entry(relocate::symbol_address(&sym, &bases))
                .or_insert(name);
        }
    }

    let arm = isa_of(file.architecture()) == Isa::Arm32;
    let mut arm_modes = BTreeMap::new();
    if arm {
        for sym in file.symbols().chain(file.dynamic_symbols()) {
            let address = relocate::symbol_address(&sym, &bases);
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
            let address = relocate::symbol_address(&sym, &bases);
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
    }
    let physical = |address: u64| if arm { address & !1 } else { address };
    let mut functions = BTreeMap::new();
    for sym in file.symbols() {
        if sym.kind() != object::SymbolKind::Text || sym.is_undefined() {
            continue;
        }
        upsert(
            &mut functions,
            physical(relocate::symbol_address(&sym, &bases)),
            symbol_name(&sym),
            (sym.size() > 0).then_some(sym.size()),
            NameSource::Symtab,
        );
    }
    for (address, name) in plt::stubs(&file) {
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
            physical(sym.address()),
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

    if arm && file.entry() != 0 {
        arm_modes
            .entry(file.entry() & !1)
            .or_insert(if file.entry() & 1 == 0 {
                ArmMode::Arm
            } else {
                ArmMode::Thumb
            });
    }
    let address = physical(file.entry());
    let entry = (file.entry() != 0
        && !(format_of(kind) == Format::Pe && address == file.relative_address_base()))
    .then_some(address);
    if let Some(entry) = entry {
        upsert(&mut functions, entry, None, None, NameSource::Entry);
    }

    retain_code_functions(&sections, &mut functions);
    estimate_sizes(&sections, &mut functions);

    let codeview = codeview::read(path, &file, &bases);
    let stripped = !functions
        .values()
        .any(|function| function.name.is_some() && function.sources.contains(&NameSource::Symtab));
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
    let mut image = Image {
        input_digest,
        debug_path: crate::service::cache::debug_path(path, bytes),
        slices,
        slice_offset,
        codeview,
        format: format_of(kind),
        packing,
        unpacking: None,
        recovered,
        isa: isa_of(file.architecture()),
        global_pointer: file
            .symbols()
            .find(|symbol| matches!(symbol.name(), Ok("__global_pointer$" | "_gp")))
            .map(|symbol| symbol.address()),
        arm_modes,
        literal_sections,
        literal_relocations,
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
        summaries: Default::default(),
        call_declarations: Default::default(),
        branches_to: Default::default(),
        addressed: Default::default(),
        float_readers: Default::default(),
        outside_calls: Default::default(),
        go_types: Default::default(),
        go_stack_spills: Default::default(),
        go_argument_registers: Default::default(),
        go_argument_sizes: Default::default(),
        go_abi0: Default::default(),
        stack_rows: Default::default(),
        landing_sites: Default::default(),
        result_reads: Default::default(),
        further_results: Default::default(),
        returned_types: Default::default(),
        lifts: Default::default(),
        word_pairs: Default::default(),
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
        installs: Default::default(),
    };

    if let Some(table) = mips_table {
        image.global_pointer = Some(table.global_pointer);
        image.imports.extend(table.imports);
        image.outside_calls.extend(table.outside_calls);
    }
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
    if image.isa == Isa::RiscV64 && image.global_pointer.is_none() {
        image.global_pointer = crate::lift::riscv64::global_pointer_at_entry(&image);
    }
    for (address, binding) in bindings {
        image.imports.insert(address, binding.name);
        image.import_addends.insert(address, binding.addend);
    }
    if options.unpack.is_none()
        && let Some(saved) = saved(&image)
    {
        saved.restore(&mut image);
        return Ok(image);
    }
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
    macho::add_functions(&file, &mut image);
    objc::read(&mut image);
    image.exception_handlers = seh::read(&image);
    seh::discover(&mut image);
    image.exception_regions = unwind::exception_regions(&image);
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
    // prologue scan, and only for the code no unwind entry covers. RISC-V
    // and MIPS images often carry no unwind entries, so the names they
    // export do not stand for the functions inside.
    let exported = matches!(image.isa, Isa::RiscV64 | Isa::Mips32);
    if image.functions.values().all(|function| {
        function.sources.iter().all(|source| {
            matches!(
                source,
                NameSource::Entry | NameSource::Unwind | NameSource::Plt | NameSource::Objc
            ) || (exported && *source == NameSource::Dynamic)
        })
    }) {
        image.scan_prologues();
    }
    discover::direct_calls(&mut image);
    image.retain_code_functions();
    classes::discover(&mut image);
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
    discover::refine_sizes(&mut image);
    if let Some(unpack_options) = &options.unpack {
        let output = match crate::unpack::run_image(&image, unpack_options) {
            Ok(output) => output,
            Err(error) => return Err(error),
        };
        image.unpacking = Some(output.report.clone());
        if let Some(recovered) = output.image {
            let mut unpacked = match load_dumped(&recovered) {
                Ok(unpacked) => unpacked,
                Err(error) => return Err(error),
            };
            unpacked.input_digest = image.input_digest;
            unpacked.debug_path = image.debug_path.clone();
            unpacked.packing = image.packing.clone();
            unpacked.unpacking = Some(output.report);
            unpacked.recovered = Some(recovered);
            return Ok(unpacked);
        }
    }
    Ok(image)
}

fn load_dumped(bytes: &[u8]) -> Result<Image> {
    use std::io::Write;

    for _ in 0..8 {
        let sequence = NEXT_UNPACKED_IMAGE.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("velk-image-{}-{sequence}.bin", std::process::id()));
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
        let result = load_input(&path, &OpenOptions::default());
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

#[cfg(test)]
mod byte_order_tests {
    use super::*;
    use object::Endianness;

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
        let image = load(&path);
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
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        for (name, format) in [
            ("pe64.exe", Format::Pe),
            ("pe64.obj", Format::Coff),
            ("arm64_macho.o", Format::MachO),
        ] {
            let image =
                load(&fixtures.join(name)).unwrap_or_else(|error| panic!("{name}: {error}"));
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
}
