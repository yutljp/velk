//! Conservative instruction signatures for objects, archives, and loaded binaries.

use std::collections::HashSet;
use std::path::Path;
use std::time::Instant;

use object::{Object, ObjectSection, ObjectSymbol};

use super::{Database, Entry};
use velk_base::deadline::passed;
use velk_base::error::{Error, Result};
use velk_base::target::Isa;
use velk_loader::loader::{ArmMode, Function, Image, NameSource, isa_of};

mod constants;
mod discover;
pub use discover::arm32 as discover_arm32;
mod matching;
mod normalize;
mod registers;
pub use matching::{MatchScope, identify};
#[cfg(test)]
use normalize::normalize;

const MIN_BYTES: usize = 4;
const MIN_NAMED_BYTES: usize = 32;
const MAX_BYTES: u64 = 1 << 20;

#[derive(Debug, PartialEq)]
struct DirectCall {
    offset: usize,
    width: usize,
    target: u64,
}

struct ConstantRead {
    offset: usize,
    next: usize,
    target: u64,
    size: usize,
}

struct Body {
    bytes: Vec<u8>,
    calls: Vec<DirectCall>,
    references: Vec<ConstantRead>,
    name_eligible: bool,
}

fn make_entry(
    name: String,
    isa: Isa,
    body: Body,
    calls: Vec<String>,
    constants: Vec<Vec<u8>>,
) -> Entry {
    Entry {
        name,
        isa,
        size: body.bytes.len() as u64,
        hash: String::new(),
        tokens: Vec::new(),
        bytes: body.bytes,
        calls,
        set: None,
        constants,
    }
}

pub fn has_unnamed_candidates(image: &Image) -> bool {
    // Normalization cannot lengthen a body, so shorter functions cannot produce naming evidence.
    // ARM discovery can find functions outside the current function extents.
    for function in image.functions.values() {
        if function.name.is_some() || call_inside_named_function(image, function) {
            continue;
        }
        if image.isa == Isa::Arm32 {
            return true;
        }
        let Some(size) = function
            .size
            .filter(|size| (MIN_NAMED_BYTES as u64..=MAX_BYTES).contains(size))
        else {
            continue;
        };
        if function.sources == [NameSource::Call] {
            let Some(bytes) = image.read_vaddr(function.addr, size) else {
                continue;
            };
            if !normalize::normalize(image.isa, bytes, function.addr, &HashSet::new())
                .is_some_and(|body| body.name_eligible)
            {
                continue;
            }
        }
        return true;
    }
    false
}

fn call_inside_named_function(image: &Image, function: &Function) -> bool {
    function.sources == [NameSource::Call]
        && image
            .functions
            .range(..function.addr)
            .rev()
            .any(|(_, enclosing)| {
                enclosing.name.is_some()
                    && enclosing.size.is_some_and(|size| {
                        enclosing
                            .addr
                            .checked_add(size)
                            .is_some_and(|end| function.addr < end)
                    })
            })
}

/// Whether signatures cover code of that instruction set in that byte order:
/// 32-bit and 64-bit ARM code only when little-endian.
fn covers_byte_order(isa: Isa, order: Option<object::Endianness>) -> bool {
    !matches!(isa, Isa::Arm32 | Isa::AArch64) || order == Some(object::Endianness::Little)
}

/// Whether the code at `address` is 32-bit ARM code in another mode than
/// ARM, which signatures do not cover.
fn outside_arm_mode(image: &Image, address: u64) -> bool {
    image.isa == Isa::Arm32 && image.arm_mode(address) != ArmMode::Arm
}

pub fn image_entries(image: &Image, deadline: Option<Instant>) -> Result<Vec<Entry>> {
    if !covers_byte_order(image.isa, image.byte_order()) {
        return Ok(Vec::new());
    }
    let functions: Vec<_> = image.functions.values().collect();
    let found = velk_base::parallel::map(&functions, |function| {
        if let Err(error) = passed(deadline) {
            return Err(error);
        }
        let (Some(name), Some(size)) = (&function.name, function.size) else {
            return Ok(None);
        };
        if size > MAX_BYTES || outside_arm_mode(image, function.addr) {
            return Ok(None);
        }
        let Some(bytes) = image.read_vaddr(function.addr, size) else {
            return Ok(None);
        };
        let Some(body) = normalize::normalize(image.isa, bytes, function.addr, &HashSet::new())
        else {
            return Ok(None);
        };
        let calls: Option<Vec<_>> = body
            .calls
            .iter()
            .map(|call| {
                image
                    .functions
                    .get(&call.target)
                    .and_then(|function| function.name.clone())
            })
            .collect();
        let Some(calls) = calls else {
            return Ok(None);
        };
        let Some(constants) = constants::image_constants(image, &body) else {
            return Ok(None);
        };
        Ok(Some(make_entry(
            name.clone(),
            image.isa,
            body,
            calls,
            constants,
        )))
    });
    let mut entries = Vec::new();
    for result in found {
        match result {
            Ok(Some(entry)) => entries.push(entry),
            Ok(None) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(entries)
}

/// Builds signatures directly from an object or archive without lifting its functions.
pub fn build(path: &Path, deadline: Option<Instant>) -> Result<Database> {
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    let file_bytes = match std::fs::read(path) {
        Ok(file_bytes) => file_bytes,
        Err(source) => {
            return Err(Error::Io {
                path: path.to_owned(),
                source,
            });
        }
    };
    let mut entries = Vec::new();
    let mut sources = Vec::new();
    let source = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    if file_bytes.starts_with(b"!<arch>\n") {
        if let Err(error) = archive_entries(
            path,
            &file_bytes,
            &source,
            &mut entries,
            &mut sources,
            deadline,
        ) {
            return Err(error);
        }
    } else if let Ok(file) = object::File::parse(file_bytes.as_slice())
        && file.kind() == object::ObjectKind::Relocatable
    {
        if let Err(error) = object_entries(&file, &mut entries, deadline) {
            return Err(error);
        }
        sources.push(source);
    } else {
        let image = match velk_analysis::lift::load(path) {
            Ok(image) => image,
            Err(error) => return Err(error),
        };
        entries = match image_entries(&image, deadline) {
            Ok(entries) => entries,
            Err(error) => return Err(error),
        };
        sources.push(source);
    }
    let mut database = Database::new(entries);
    database.sources = sources;
    Ok(database)
}

/// Adds the signatures of each object in an archive to `entries`, and the
/// name of each such member after `source` to `sources`. Members that are
/// not object files are passed over.
fn archive_entries(
    path: &Path,
    file_bytes: &[u8],
    source: &str,
    entries: &mut Vec<Entry>,
    sources: &mut Vec<String>,
    deadline: Option<Instant>,
) -> Result<()> {
    let archive = match object::read::archive::ArchiveFile::parse(file_bytes) {
        Ok(archive) => archive,
        Err(source) => {
            return Err(Error::Object {
                path: path.to_owned(),
                source,
            });
        }
    };
    for member in archive.members() {
        if let Err(error) = passed(deadline) {
            return Err(error);
        }
        let member = match member {
            Ok(member) => member,
            Err(source) => {
                return Err(Error::Object {
                    path: path.to_owned(),
                    source,
                });
            }
        };
        let bytes = match member.data(file_bytes) {
            Ok(bytes) => bytes,
            Err(source) => {
                return Err(Error::Object {
                    path: path.to_owned(),
                    source,
                });
            }
        };
        if let Ok(file) = object::File::parse(bytes) {
            if let Err(error) = object_entries(&file, entries, deadline) {
                return Err(error);
            }
            sources.push(format!(
                "{}:{}",
                source,
                String::from_utf8_lossy(member.name())
            ));
        }
    }
    Ok(())
}

fn object_entries(
    file: &object::File<'_>,
    entries: &mut Vec<Entry>,
    deadline: Option<Instant>,
) -> Result<()> {
    let isa = isa_of(file.architecture());
    if !matches!(isa, Isa::X86_64 | Isa::AArch64 | Isa::I386 | Isa::Arm32) {
        return Ok(());
    }
    if !covers_byte_order(isa, Some(file.endianness())) {
        return Ok(());
    }
    for section in file.sections() {
        if section.kind() != object::SectionKind::Text {
            continue;
        }
        let Ok(section_bytes) = section.data() else {
            continue;
        };
        let mut symbols: Vec<_> = file
            .symbols()
            .filter(|symbol| {
                symbol.kind() == object::SymbolKind::Text
                    && symbol.section_index() == Some(section.index())
            })
            .collect();
        symbols.sort_by_key(|symbol| symbol.address());
        let relocations: Vec<_> = section.relocations().collect();
        for (index, symbol) in symbols.iter().enumerate() {
            if let Err(error) = passed(deadline) {
                return Err(error);
            }
            if isa == Isa::Arm32 && symbol.address() & 1 != 0 {
                continue;
            }
            let Some(range) = symbol_range(section.address(), section_bytes.len(), &symbols, index)
            else {
                continue;
            };
            let Some(bytes) = section_bytes.get(range.clone()) else {
                continue;
            };
            let code = SymbolCode {
                symbol,
                bytes,
                offset: range.start,
            };
            if let Some(entry) = symbol_entry(file, isa, &code, &relocations) {
                entries.push(entry);
            }
        }
    }
    Ok(())
}

/// The code a function symbol of an object file names.
struct SymbolCode<'a, 'data, 'file> {
    symbol: &'a object::Symbol<'data, 'file>,
    bytes: &'a [u8],
    /// Where `bytes` starts in the symbol's section.
    offset: usize,
}

/// The bytes of its section that the function `symbols[index]` covers. It
/// ends where its size says, or without a size at the next symbol of a
/// higher address, or at the end of the section.
fn symbol_range(
    section_address: u64,
    section_len: usize,
    symbols: &[object::Symbol],
    index: usize,
) -> Option<std::ops::Range<usize>> {
    let symbol = &symbols[index];
    let Some(offset) = symbol
        .address()
        .checked_sub(section_address)
        .and_then(|v| usize::try_from(v).ok())
    else {
        return None;
    };
    let end = if symbol.size() != 0 {
        symbol.address().checked_add(symbol.size())
    } else {
        symbols[index + 1..]
            .iter()
            .find(|candidate| candidate.address() > symbol.address())
            .map(|symbol| symbol.address())
            .or_else(|| section_address.checked_add(section_len as u64))
    };
    end.and_then(|v| v.checked_sub(section_address))
        .and_then(|v| usize::try_from(v).ok())
        .map(|end| offset..end)
}

/// The signature of one function of an object file. `None` when the symbol
/// has no name, its code cannot be normalized, one of its relocations is
/// neither a constant load nor a direct branch to a symbol, or one of its
/// callees has no name.
fn symbol_entry(
    file: &object::File<'_>,
    isa: Isa,
    code: &SymbolCode,
    section_relocations: &[(u64, object::Relocation)],
) -> Option<Entry> {
    let SymbolCode {
        symbol,
        bytes,
        offset,
    } = *code;
    let Ok(name) = symbol.name() else {
        return None;
    };
    let end = offset + bytes.len();
    let relocations: Vec<_> = section_relocations
        .iter()
        .filter(|(at, _)| (*at as u128) >= offset as u128 && (*at as u128) < end as u128)
        .collect();
    let relocation_offsets: HashSet<usize> = relocations
        .iter()
        .map(|(at, _)| (*at as usize).saturating_sub(offset))
        .collect();
    let Some(body) = normalize::normalize(isa, bytes, symbol.address(), &relocation_offsets) else {
        return None;
    };
    let Some(constants) = constants::object_constants(file, &body, &relocations, offset) else {
        return None;
    };
    // Constant loads were checked above; remaining relocations must be direct branches.
    for (at, relocation) in &relocations {
        let relative = (*at as usize).saturating_sub(offset);
        if body
            .references
            .iter()
            .any(|reference| reference.offset == relative)
        {
            continue;
        }
        if !matches!(relocation.target(), object::RelocationTarget::Symbol(_))
            || !body
                .calls
                .iter()
                .any(|call| call.offset == relative && fills_call(isa, bytes, call, relocation))
        {
            return None;
        }
    }
    let Some(calls) = callee_names(file, symbol, &body.calls, &relocations, offset) else {
        return None;
    };
    Some(make_entry(
        velk_loader::loader::demangle_name(name),
        isa,
        body,
        calls,
        constants,
    ))
}

/// Whether `relocation` is the kind that fills the displacement of the
/// direct call or jump `call`, whose field in `bytes` still holds the value
/// the assembler leaves for the linker.
fn fills_call(isa: Isa, bytes: &[u8], call: &DirectCall, relocation: &object::Relocation) -> bool {
    let relative = matches!(
        relocation.kind(),
        object::RelocationKind::Relative | object::RelocationKind::PltRelative
    );
    let Some(encoded) = bytes.get(call.offset..call.offset.saturating_add(call.width)) else {
        return false;
    };
    let word = |encoded: &[u8]| u32::from_le_bytes(encoded.try_into().unwrap_or_default());
    match isa {
        Isa::X86_64 | Isa::I386 => {
            (encoded.iter().all(|byte| *byte == 0)
                || (isa == Isa::I386 && encoded == [0xfc, 0xff, 0xff, 0xff]))
                && call.width == 4
                && relative
                && relocation.size() == 32
                && (relocation.addend() == -4
                    || (isa == Isa::I386 && relocation.has_implicit_addend()))
        }
        Isa::AArch64 => {
            encoded.len() == 4
                && word(encoded) & 0x03ff_ffff == 0
                && relocation.size() == 26
                && relative
                && match relocation.flags() {
                    object::RelocationFlags::MachO { r_type, .. } => r_type.0 == 2,
                    object::RelocationFlags::Elf { r_type } => {
                        matches!(r_type.0, 282 | 283)
                    }
                    _ => false,
                }
                && relocation.addend() == 0
        }
        Isa::Arm32 => {
            encoded.len() == 4
                && word(encoded) & 0x00ff_ffff == 0x00ff_fffe
                && matches!(relocation.flags(), object::RelocationFlags::Elf { r_type } if matches!(r_type.0, 28 | 29))
                && relocation.has_implicit_addend()
                && relocation.addend() == 0
        }
        Isa::RiscV64 | Isa::Mips32 | Isa::Unsupported => false,
    }
}

/// The names of the functions `calls` reach, in order: the symbol of the
/// relocation at a call, or without one the function symbol at its target
/// in the caller's section. `None` when one has no name.
fn callee_names(
    file: &object::File<'_>,
    caller: &object::Symbol,
    calls: &[DirectCall],
    relocations: &[&(u64, object::Relocation)],
    offset: usize,
) -> Option<Vec<String>> {
    let mut names = Vec::new();
    for call in calls {
        let relocation = relocations
            .iter()
            .find(|(at, _)| (*at as usize).saturating_sub(offset) == call.offset);
        let name = match relocation {
            Some((_, relocation)) => {
                let object::RelocationTarget::Symbol(index) = relocation.target() else {
                    return None;
                };
                file.symbol_by_index(index)
                    .ok()
                    .filter(|symbol| {
                        matches!(
                            symbol.kind(),
                            object::SymbolKind::Text | object::SymbolKind::Unknown
                        )
                    })
                    .and_then(|symbol| symbol.name().ok().map(str::to_owned))
            }
            None => file
                .symbols()
                .find(|symbol| {
                    symbol.kind() == object::SymbolKind::Text
                        && symbol.section_index() == caller.section_index()
                        && symbol.address() == call.target
                })
                .and_then(|symbol| symbol.name().ok().map(str::to_owned)),
        };
        let Some(name) = name else {
            return None;
        };
        names.push(velk_loader::loader::demangle_name(&name));
    }
    Some(names)
}

#[cfg(test)]
mod diagnostics;
#[cfg(test)]
mod tests;
