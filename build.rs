use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

fn hash_build_inputs(path: &Path, hash: &mut Sha256) {
    if path.is_dir() {
        let mut paths: Vec<_> = fs::read_dir(path)
            .expect("source directory")
            .map(|entry| entry.expect("source entry").path())
            .collect();
        paths.sort();
        for path in paths {
            hash_build_inputs(&path, hash);
        }
    } else {
        println!("cargo::rerun-if-changed={}", path.display());
        hash.update(path.to_string_lossy().as_bytes());
        let bytes = fs::read(path).expect("build input");
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
    }
}

fn main() {
    let mut hash = Sha256::new();
    for path in [
        "src",
        "crates",
        "signatures",
        "Cargo.toml",
        "Cargo.lock",
        "build.rs",
    ] {
        hash_build_inputs(Path::new(path), &mut hash);
    }
    let digest: String = hash
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    println!("cargo::rustc-env=VELK_ANALYSIS_BUILD={digest}");
}
