//! Reading an executable, object file or raw code into an [`Image`].

pub mod arm_linkage;
mod bytes;
pub mod classes;
mod codeview;
pub mod discover;
pub mod dwarf;
pub mod go;
mod image;
pub mod image_reads;
mod input;
pub mod library;
mod load;
mod macho;
mod objc;
pub mod packed;
mod plt;
#[cfg(kani)]
mod proofs;
mod relocate;
pub mod seh;
mod symbols;
#[cfg(test)]
mod tests;
mod universal;
pub mod unwind;

pub use bytes::hex;
pub use discover::Scan;
pub use image::{ArmMode, Function, Image, NameSource, Pointer, Section, Summary, upsert};
pub use input::{ByteOrder, RawArchitecture, RawOptions};
#[cfg(kani)]
pub(crate) use load::MAX_EXPORTS;
pub(crate) use load::limited_exports;
pub use load::{debug_path, isa_of, load, load_unpacked};
#[cfg(test)]
pub(crate) use load::{load_file, named};
pub use universal::{Architecture, Slice};

/// The name as its language writes it, or the name itself when it is not mangled.
pub fn demangle_name(name: &str) -> String {
    symbols::demangle(name).unwrap_or_else(|| name.to_owned())
}
