//! The prototypes of common library and runtime functions, for calls into
//! code the binary only imports: the type of each parameter and of the
//! result. A variadic function that takes a format string names it, and its
//! conversions count the arguments that follow.
//!
//! Platform declarations and record layouts come from generated header libraries.
//! Declarations they do not cover come from the tables written by hand.
//!
//! The declarations are written as C declares them, with two
//! simplifications: an array parameter is written as the pointer
//! it decays to, and a typedef is used only where its width and sign agree
//! between Linux on x86-64 and `AArch64` and macOS on arm64.

use std::collections::HashMap;
use std::sync::OnceLock;

use velk_ir::ir::Stmt;
use velk_loader::loader::{Image, NameSource};
use velk_types::types::CType;

pub mod effects;
mod generated;
pub mod syscalls;
mod tables;
pub use generated::variable;
use tables::{DEMANGLED, LAYOUTS, LIBRARY, RUNTIME};

/// A scalar data object declared by a target library header.
#[derive(Clone)]
pub struct LibraryVariable {
    /// The variable name declared by the header.
    pub name: String,
    /// The type declared by the header.
    pub ty: CType,
    /// The object's size in bytes on the target.
    pub size: u64,
    /// The header that declares the object.
    pub header: String,
}

/// A target header's structure layout and supported fields.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LibraryRecord {
    /// The C structure tag, including `struct`.
    pub name: String,
    /// Size in bytes for the selected target.
    pub size: u64,
    /// Alignment in bytes for the selected target.
    pub alignment: u64,
    /// Whether the library withholds the structure definition.
    pub opaque: bool,
    /// Supported fields in byte offset order; omitted bytes remain padding.
    pub fields: Vec<LibraryField>,
}

/// One field of a header-derived structure.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LibraryField {
    /// The field's C identifier.
    pub name: String,
    /// Byte offset from the beginning of the structure.
    pub offset: u64,
    /// Size in bytes for the selected target.
    pub width: u64,
    /// The field's abstract C type.
    pub c_type: String,
    /// Signature when this field is a pointer to a function.
    pub function: Option<LibraryFunction>,
}

/// The prototype stored in a function pointer field.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LibraryFunction {
    /// Abstract C types in source parameter order.
    pub parameters: Vec<String>,
    /// The abstract C result type.
    pub return_type: String,
    /// The calling convention: c, stdcall, fastcall, thiscall, or win64.
    pub calling_convention: String,
    /// Whether additional arguments follow the fixed parameters.
    pub variadic: bool,
}

/// A header-defined IID or CLSID found as sixteen little-endian GUID bytes.
#[derive(Debug, Clone, serde::Serialize)]
pub struct LibraryGuid {
    /// All matching header identifiers, in alphabetical order.
    pub names: Vec<String>,
    /// The conventional hexadecimal GUID spelling.
    pub value: String,
    /// The bytes as stored in Windows data.
    pub bytes: [u8; 16],
}

/// Recognizes an IID or CLSID entirely within a read-only Windows data section.
#[must_use]
pub fn guid_at(image: &Image, address: u64) -> Option<LibraryGuid> {
    generated::guid_at(image, address)
}

/// Returns a generated structure layout for the image's format and architecture.
#[must_use]
pub fn record(name: &str, image: &Image) -> Option<LibraryRecord> {
    generated::record(name, image)
}

pub use generated::{
    apply_records, i386_import, is_i386_com_interface, is_library_record, library_functions,
    record_name,
};

/// What a function takes and returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prototype {
    /// The parameters before any variadic ones, in order.
    pub params: Vec<CType>,
    /// Names supplied by a target library declaration, in parameter order.
    pub parameter_names: Vec<String>,
    pub ret: CType,
    pub variadic: bool,
    /// The position among the integer arguments of the format string whose
    /// conversions count the variadic arguments.
    pub format: Option<usize>,
    /// Its format string's conversions read input, through pointers.
    pub scans: bool,
}

impl Prototype {
    /// How many integer and pointer arguments it takes before any variadic
    /// ones.
    #[must_use]
    pub fn fixed(&self) -> usize {
        self.params.iter().filter(|ty| !ty.is_sse_float()).count()
    }

    /// How many floating-point arguments it takes.
    #[must_use]
    pub fn floats(&self) -> usize {
        self.params.iter().filter(|ty| ty.is_sse_float()).count()
    }

    /// The types of the integer and pointer arguments, in the order the
    /// argument registers take them.
    pub fn integer_params(&self) -> impl Iterator<Item = &CType> {
        self.params.iter().filter(|ty| !ty.is_sse_float())
    }

    /// The integer arguments it takes as pointers, one bit for each.
    #[must_use]
    pub fn pointers(&self) -> u32 {
        self.integer_params()
            .enumerate()
            .take(32)
            .filter(|(_, ty)| ty.is_pointer())
            .fold(0, |bits, (position, _)| bits | 1 << position)
    }

    /// It returns a 32-bit integer, which leaves the upper half of the
    /// return register unspecified.
    #[must_use]
    pub fn narrow_return(&self) -> bool {
        self.ret.integer().is_some_and(|(bits, _)| bits == 32)
    }
}

/// Standard library counterparts that accept the same fixed parameters and a `va_list`.
pub fn va_list_counterpart(name: &str) -> Option<(&'static str, &'static str)> {
    const PAIRS: &[(&str, &str, &str)] = &[
        ("printf", "vprintf", "stdio.h"),
        ("fprintf", "vfprintf", "stdio.h"),
        ("sprintf", "vsprintf", "stdio.h"),
        ("snprintf", "vsnprintf", "stdio.h"),
        ("scanf", "vscanf", "stdio.h"),
        ("fscanf", "vfscanf", "stdio.h"),
        ("sscanf", "vsscanf", "stdio.h"),
        ("wprintf", "vwprintf", "wchar.h"),
        ("fwprintf", "vfwprintf", "wchar.h"),
        ("swprintf", "vswprintf", "wchar.h"),
        ("wscanf", "vwscanf", "wchar.h"),
        ("fwscanf", "vfwscanf", "wchar.h"),
        ("swscanf", "vswscanf", "wchar.h"),
        ("dprintf", "vdprintf", "stdio.h"),
        ("asprintf", "vasprintf", "stdio.h"),
        ("syslog", "vsyslog", "syslog.h"),
    ];
    for &(variadic, counterpart, header) in PAIRS {
        if name == variadic {
            return Some((counterpart, header));
        }
    }
    None
}

type Table = HashMap<&'static str, Prototype>;

fn table(declarations: &'static [&'static str]) -> Table {
    declarations
        .iter()
        .map(|declaration| parse(declaration))
        .collect()
}

fn library(name: &str) -> Option<&'static Prototype> {
    static TABLE: OnceLock<HashMap<&'static str, (Prototype, OnceLock<Prototype>)>> =
        OnceLock::new();
    let functions = TABLE.get_or_init(|| {
        table(LIBRARY)
            .into_iter()
            .map(|(name, prototype)| (name, (prototype, OnceLock::new())))
            .collect()
    });
    let Some((prototype, named)) = functions.get(name) else {
        return None;
    };
    Some(named.get_or_init(|| {
        let mut prototype = prototype.clone();
        generated::inherit_parameter_name(name, &mut prototype);
        prototype
    }))
}

fn runtime_table() -> &'static Table {
    static TABLE: OnceLock<Table> = OnceLock::new();
    TABLE.get_or_init(|| table(RUNTIME))
}

fn unprototyped_runtime_table() -> &'static Table {
    static TABLE: OnceLock<Table> = OnceLock::new();
    TABLE.get_or_init(|| {
        runtime_table()
            .iter()
            .map(|(name, prototype)| {
                let mut prototype = prototype.clone();
                prototype.params.clear();
                prototype.format = None;
                (*name, prototype)
            })
            .collect()
    })
}

/// A declaration from the tables as its name and prototype.
fn parse(declaration: &'static str) -> (&'static str, Prototype) {
    let open = declaration.find('(').expect("a parameter list");
    let (head, rest) = declaration.split_at(open);
    let list = rest[1..]
        .strip_suffix(')')
        .expect("a closed parameter list");
    let at = head.rfind([' ', '*']).map_or(0, |at| at + 1);
    let (ret, name) = head.split_at(at);
    let mut params = Vec::new();
    let mut variadic = false;
    let mut format = None;
    for piece in split_parameters(list) {
        match piece {
            "void" | "" => {}
            "..." => variadic = true,
            _ => {
                let ty = match piece.strip_suffix("format") {
                    Some(ty) => {
                        format = Some(
                            params
                                .iter()
                                .filter(|ty: &&CType| !ty.is_sse_float())
                                .count(),
                        );
                        ty
                    }
                    None => piece,
                };
                params.push(parse_type(ty));
            }
        }
    }
    (
        name,
        Prototype {
            params,
            parameter_names: Vec::new(),
            ret: parse_type(ret),
            variadic,
            format,
            scans: name.contains("scanf"),
        },
    )
}

fn split_parameters(list: &str) -> Vec<&str> {
    let mut depth = 0_u32;
    let mut start = 0;
    let mut pieces = Vec::new();
    for (at, c) in list.char_indices() {
        match c {
            '(' => depth = depth.saturating_add(1),
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                pieces.push(list[start..at].trim());
                start = at + 1;
            }
            _ => {}
        }
    }
    pieces.push(list[start..].trim());
    pieces
}

/// `const char *` as the pointer to `const char` it is.
pub fn parse_type(text: &str) -> CType {
    let text = text.trim();
    if let Some(open) = text.find("(*") {
        let head = text[..open].trim();
        let rest = &text[open + 1..];
        let pointers = rest.bytes().take_while(|byte| *byte == b'*').count();
        if let Some(list) = rest[pointers..]
            .strip_prefix(")(")
            .and_then(|s| s.strip_suffix(')'))
        {
            let (result, convention) =
                if let Some(result) = head.strip_suffix("__attribute__((stdcall))") {
                    (result, velk_types::types::Convention::Stdcall)
                } else if let Some(result) = head.strip_suffix("__attribute__((ms_abi))") {
                    (result, velk_types::types::Convention::Win64)
                } else if let Some(result) = head.strip_suffix("__attribute__((fastcall))") {
                    (result, velk_types::types::Convention::Fastcall)
                } else if let Some(result) = head.strip_suffix("__attribute__((thiscall))") {
                    (result, velk_types::types::Convention::Thiscall)
                } else {
                    (head, velk_types::types::Convention::Cdecl)
                };
            let mut params = Vec::new();
            let mut variadic = false;
            for param in split_parameters(list) {
                match param {
                    "" | "void" => {}
                    "..." => variadic = true,
                    param => params.push(parse_type(param)),
                }
            }
            let mut ty = CType::Function {
                params,
                ret: Box::new(parse_type(result)),
                variadic,
                convention,
            };
            for _ in 0..pointers {
                ty = CType::pointer_to(ty);
            }
            return ty;
        }
    }
    match text.strip_suffix('*') {
        Some(target) => CType::pointer_to(parse_type(target)),
        None if text == "void" => CType::Void,
        None => CType::Named(text.to_owned()),
    }
}

/// The name a library function goes by without the decorations its
/// symbol carries: `@plt` or a version, and Mach-O's `$` variants.
fn undecorated(name: &str, macho: bool) -> &str {
    let name = name.split('@').next().unwrap_or(name);
    if !macho {
        return name;
    }
    name.split('$').next().unwrap_or(name)
}

/// The prototype a library function's name gives, whatever symbol
/// decorations it carries.
#[must_use]
pub fn of(name: &str, macho: bool) -> Option<&'static Prototype> {
    let name = undecorated(name, macho);
    let c_name = if macho {
        name.strip_prefix('_').unwrap_or(name)
    } else {
        name
    };
    for candidate in [c_name, name] {
        let candidate = DEMANGLED
            .iter()
            .find(|(demangled, _)| *demangled == candidate)
            .map_or(candidate, |(_, mangled)| mangled);
        if macho && let Some(prototype) = generated::of(candidate) {
            return Some(prototype);
        }
        if let Some(prototype) = library(candidate) {
            return Some(prototype);
        }
    }
    None
}

/// Look up a declaration only in the library for the input's format and target.
pub fn for_image(name: &str, image: &Image) -> Option<&'static Prototype> {
    if let Some(prototype) = generated::for_image(name, image) {
        return Some(prototype);
    }
    let c_name = undecorated(name, image.format == velk_base::target::Format::MachO);
    let c_name = if image.format == velk_base::target::Format::MachO {
        c_name.strip_prefix('_').unwrap_or(c_name)
    } else {
        c_name
    };
    if c_name == "vprintf"
        && image.isa == velk_base::target::Isa::X86_64
        && matches!(
            image.format,
            velk_base::target::Format::Elf | velk_base::target::Format::MachO
        )
    {
        // The array va_list parameter decays to a pointer on System V x86-64.
        // Its element tag is compiler-internal, so use an untyped object pointer.
        static VPRINTF: OnceLock<Prototype> = OnceLock::new();
        return Some(VPRINTF.get_or_init(|| parse("int vprintf(const char *, void *)").1));
    }
    of(name, image.format == velk_base::target::Format::MachO).or_else(|| runtime(name))
}

/// The prototype of a function of the Go or Rust runtime, by its name.
#[must_use]
pub fn runtime(name: &str) -> Option<&'static Prototype> {
    let name = name.strip_prefix("__rustc::").unwrap_or(name);
    runtime_table().get(name)
}

pub fn pointer_slot(image: &Image, through: &velk_ir::ir::Expr) -> Option<u64> {
    let velk_ir::ir::Expr::Load { addr, width, .. } = through else {
        return None;
    };
    if *width != velk_arch::arch::pointer_bytes(image.isa) {
        return None;
    }
    let velk_ir::ir::Expr::Const(slot) = addr.as_ref() else {
        return None;
    };
    Some(*slot)
}

/// The name of the import whose slot `through` loads.
pub fn import_name<'a>(image: &'a Image, through: &velk_ir::ir::Expr) -> Option<&'a str> {
    let Some(slot) = pointer_slot(image, through) else {
        return None;
    };
    if image
        .import_addends
        .get(&slot)
        .is_some_and(|addend| *addend != 0)
    {
        return None;
    }
    image.imports.get(&slot).map(String::as_str)
}

/// The prototype of the function a call reaches: an import, through its
/// linkage stub or its slot, or a runtime function the binary defines.
pub fn called(image: &Image, stmt: &Stmt) -> Option<&'static Prototype> {
    let Stmt::Call {
        target, through, ..
    } = stmt
    else {
        return None;
    };
    if let Some(through) = through {
        return import_name(image, through).and_then(|name| for_image(name, image));
    }
    let Some(target) = target else {
        return None;
    };
    let Some(function) = image.functions.get(target) else {
        return None;
    };
    let Some(name) = function.name.as_deref() else {
        return None;
    };
    if function.sources.contains(&NameSource::Plt) {
        for_image(name, image)
    } else if image.go && name.starts_with("runtime.") {
        unprototyped_runtime_table().get(name)
    } else {
        runtime(name)
    }
}

pub fn scalar_call_output<'a>(stmt: &'a Stmt, ret: &CType) -> Option<&'a velk_ir::ir::CallOutput> {
    if ret.is_sse_float() {
        let Stmt::Call { convention, .. } = stmt else {
            return None;
        };
        let register = match convention {
            velk_types::types::Convention::SysV | velk_types::types::Convention::Win64 => {
                velk_arch::arch::x86::XMM0
            }
            velk_types::types::Convention::Aapcs64 => velk_arch::arch::aarch64::V0,
            velk_types::types::Convention::Lp64 => velk_arch::arch::riscv64::FA0,
            velk_types::types::Convention::O32 => velk_arch::arch::mips32::F0,
            _ => return None,
        };
        stmt.call_outputs()
            .iter()
            .find(|output| output.register == register)
    } else if ret.integer().is_some() || ret.is_pointer() {
        stmt.primary_call_output()
    } else {
        None
    }
}

/// The members of a structure whose layout is known, by offset.
#[must_use]
pub fn layout(structure: &str) -> Option<&'static [(i64, &'static str)]> {
    LAYOUTS
        .iter()
        .find(|(name, _)| *name == structure)
        .map(|(_, members)| *members)
}

/// The type that says more of a value two uses give a type: a pointer to
/// something rather than to nothing in particular; otherwise the first.
#[must_use]
pub fn preferred(first: CType, second: &CType) -> CType {
    if void_pointer(&first) && second.is_pointer() {
        second.clone()
    } else {
        first
    }
}

/// `void *` or `const void *`, which say only that a value is a pointer.
#[must_use]
pub fn void_pointer(ty: &CType) -> bool {
    match ty {
        CType::Pointer(target) => match target.as_ref() {
            CType::Void => true,
            CType::Named(name) => name == "const void",
            _ => false,
        },
        _ => false,
    }
}

/// The types of the integer and pointer arguments a format string's
/// conversions take, in order, with each `*` width or precision an `int`;
/// `%%` takes none, and a floating-point value goes in a vector register
/// rather than an argument register. The conversions of a function that
/// `scans` its input take pointers to what they read.
#[must_use]
pub fn conversion_types(format: &str, scans: bool) -> Vec<CType> {
    let mut types = all_conversion_types(format, scans);
    types.retain(|ty| !ty.is_sse_float() && *ty != CType::Named("long double".into()));
    types
}

pub fn all_conversion_types(format: &str, scans: bool) -> Vec<CType> {
    let named = |name: &str| CType::Named(name.to_owned());
    let mut types = Vec::new();
    let mut chars = format.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            continue;
        }
        if chars.peek() == Some(&'%') {
            chars.next();
            continue;
        }
        // Flags, width, precision and length, up to the conversion letter.
        let mut length = String::new();
        // In input, `*` reads a value and stores it nowhere.
        let mut suppressed = false;
        while let Some(&next) = chars.peek() {
            chars.next();
            if next == '*' {
                if scans {
                    suppressed = true;
                } else {
                    types.push(named("int"));
                }
            } else if matches!(next, 'h' | 'l' | 'q' | 'j' | 'z' | 't' | 'L') {
                length.push(next);
            } else if next.is_ascii_alphabetic() || next == '[' {
                let integer = |signed: bool| {
                    let base = match length.as_str() {
                        "l" | "j" | "t" => "long",
                        "ll" | "q" => "long long",
                        "z" if signed => "ssize_t",
                        "z" => "size_t",
                        "h" if scans => "short",
                        "hh" if scans => "char",
                        _ => "int",
                    };
                    match (signed, base) {
                        (false, "ssize_t" | "size_t") => named("size_t"),
                        (false, base) => named(&format!("unsigned {base}")),
                        (true, base) => named(base),
                    }
                };
                let ty = match next {
                    _ if suppressed => {
                        if next == '[' {
                            for c in chars.by_ref().skip(1) {
                                if c == ']' {
                                    break;
                                }
                            }
                        }
                        break;
                    }
                    'd' | 'i' => integer(true),
                    'u' | 'x' | 'X' | 'o' => integer(false),
                    'c' if !scans => named("int"),
                    // glibc's `%m` prints the error `errno` holds.
                    'm' => break,
                    'c' | 's' | '[' if scans => {
                        // A scanned set runs to its closing bracket.
                        if next == '[' {
                            if chars.peek() == Some(&']') {
                                chars.next();
                            }
                            for c in chars.by_ref() {
                                if c == ']' {
                                    break;
                                }
                            }
                        }
                        types.push(CType::pointer_to(named("char")));
                        break;
                    }
                    's' => CType::pointer_to(named("const char")),
                    'p' => CType::pointer_to(CType::Void),
                    'n' => CType::pointer_to(named("int")),
                    'f' | 'F' | 'e' | 'E' | 'g' | 'G' | 'a' | 'A' if scans => {
                        let float = match length.as_str() {
                            "l" => "double",
                            "L" => "long double",
                            _ => "float",
                        };
                        types.push(CType::pointer_to(named(float)));
                        break;
                    }
                    'f' | 'F' | 'e' | 'E' | 'g' | 'G' | 'a' | 'A' => named(if length == "L" {
                        "long double"
                    } else {
                        "double"
                    }),
                    // Some other letter: an argument of no type known.
                    _ => CType::U64,
                };
                types.push(if scans { CType::pointer_to(ty) } else { ty });
                break;
            }
        }
    }
    types
}

#[cfg(test)]
mod tests;
