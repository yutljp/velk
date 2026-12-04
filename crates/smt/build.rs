//! Digests the source the whole-function check is built from, so that a
//! verdict kept from an earlier run is reused only by the same check.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// This crate and the crates the check reads the IR through; the passes,
/// which only produce what is checked, are not among them.
const SOURCES: [&str; 6] = [
    "src",
    "../ir/src",
    "../arch/src",
    "../types/src",
    "../base/src",
    "../../Cargo.lock",
];

fn files(path: &Path, found: &mut Vec<PathBuf>) {
    if path.is_dir() {
        for entry in std::fs::read_dir(path).expect("read a source directory") {
            files(&entry.expect("a directory entry").path(), found);
        }
    } else {
        found.push(path.to_owned());
    }
}

fn main() {
    let mut found = Vec::new();
    // A published package holds only this crate; the version stands in for the others.
    for source in SOURCES
        .into_iter()
        .filter(|source| Path::new(source).exists())
    {
        println!("cargo::rerun-if-changed={source}");
        files(Path::new(source), &mut found);
    }
    found.sort();
    let mut digest = Sha256::new();
    digest.update(env!("CARGO_PKG_VERSION").as_bytes());
    for file in &found {
        let contents = std::fs::read(file).expect("read a source file");
        digest.update(file.to_string_lossy().as_bytes());
        digest.update((contents.len() as u64).to_le_bytes());
        digest.update(&contents);
    }
    let hex: String = digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    println!("cargo::rustc-env=VLK_CHECK_SOURCE={hex}");
}
