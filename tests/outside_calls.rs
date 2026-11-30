mod common;

use std::process::Command;

use velk::service::Binary;

/// A direct call in an object file to a function another module defines
/// is named by the symbol its relocation gives, on each architecture whose
/// calls carry such a relocation. An architecture the compiler on PATH has
/// no target for is skipped.
#[test]
fn object_calls_to_outside_functions_are_named() {
    let scratch = common::root().join("target/outside-calls");
    std::fs::create_dir_all(&scratch).unwrap();
    let source = scratch.join("outside.c");
    std::fs::write(
        &source,
        "int sink(int);\nint other(int, int);\n\
         int twice(int x) { return sink(x + 1) + other(x, 2); }\n",
    )
    .unwrap();
    let mut checked = 0;
    for target in [
        "x86_64-linux-gnu",
        "i386-linux-gnu",
        "armv7-linux-gnueabihf",
        "aarch64-linux-gnu",
        "riscv64-linux-gnu",
    ] {
        let object = scratch.join(format!("outside.{target}.o"));
        let compiled = Command::new("clang")
            .arg(format!("--target={target}"))
            .args(["-O1", "-c"])
            .arg(&source)
            .arg("-o")
            .arg(&object)
            .output();
        if !compiled.is_ok_and(|output| output.status.success()) {
            eprintln!("skipping {target}: no compiler for the target on PATH");
            continue;
        }
        let mut binary = Binary::open(&object).unwrap();
        let address = binary.find("twice").unwrap().addr;
        let code = binary.decompile(address, None, None).unwrap();
        // Each call passes the registers set before it. On x86 the
        // arguments are on the stack, and their number is not known.
        if target != "i386-linux-gnu" {
            assert!(code.contains("a0 + 1)"), "{target}:\n{code}");
            assert!(code.contains(", 2)"), "{target}:\n{code}");
        }
        assert!(code.contains("sink"), "{target}:\n{code}");
        assert!(code.contains("other"), "{target}:\n{code}");
        assert!(!code.contains("sub_"), "{target}:\n{code}");
        checked += 1;
    }
    eprintln!("checked {checked} architectures");
}
