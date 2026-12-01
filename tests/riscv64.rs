mod common;

use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::process::Command;

use velk::eval;
use velk::ir::Stmt;
use velk::service::Binary;
use velk::target::Isa;

const HEADER: &str = "#include <stdint.h>\n#include <stdbool.h>\n#include <stddef.h>\n#include <stdio.h>\n#include <math.h>\n#include <string.h>\n#include <stdlib.h>\n";

/// a0 to a7, t0 to t6 and ra.
const CLOBBERED: [u16; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 27];
const SP: u16 = 28;
const RA: u16 = 27;

fn fixtures() -> Vec<std::path::PathBuf> {
    common::fixtures()
        .into_iter()
        .filter(|path| path.starts_with("riscv64"))
        .collect()
}

#[test]
fn every_riscv64_fixture_function_has_valid_c_syntax() {
    let fixtures = fixtures();
    assert_eq!(fixtures.len(), 80);
    let scratch = common::root().join("target/riscv64-syntax");
    std::fs::create_dir_all(&scratch).unwrap();
    let mut results = String::new();
    let mut failures = Vec::new();
    for fixture in fixtures {
        let mut binary = Binary::open(&common::fixtures_dir().join(&fixture)).unwrap();
        assert_eq!(binary.image().isa, Isa::RiscV64);
        let functions: Vec<_> = binary.image().functions.values().cloned().collect();
        assert!(!functions.is_empty(), "{}", fixture.display());
        let mut complete = 0;
        let mut lifted = 0;
        let mut compiled = 0;
        for function in &functions {
            let size = function.size.unwrap();
            let Ok(blocks) =
                velk::lift::lift(binary.program(), function.addr, size, &HashSet::new())
            else {
                continue;
            };
            lifted += 1;
            complete += usize::from(
                !blocks
                    .iter()
                    .flat_map(|block| &block.stmts)
                    .any(|stmt| matches!(stmt, Stmt::Unsupported { .. } | Stmt::BrifFlags { .. })),
            );
            let rendered = binary.decompile(function.addr, None, None).unwrap();
            let symbols = velk::render::callee_names(binary.program());
            // The headers declare the imported library functions.
            let imported =
                |address: &u64| {
                    binary.image().functions.get(address).is_some_and(|callee| {
                        callee.sources.contains(&velk::loader::NameSource::Plt)
                    })
                };
            let mut callees: BTreeSet<_> = symbols
                .functions
                .iter()
                .filter(|(address, _)| **address != function.addr && !imported(address))
                .map(|(_, name)| name.clone())
                .collect();
            for stmt in blocks.iter().flat_map(|block| &block.stmts) {
                if let Stmt::Call {
                    target: Some(target),
                    ..
                } = stmt
                    && *target != function.addr
                    && !symbols.functions.contains_key(target)
                {
                    callees.insert(format!("sub_{target:x}"));
                }
            }
            let declarations: String = callees
                .iter()
                .filter(|name| {
                    !rendered.lines().any(|line| {
                        !line.starts_with(char::is_whitespace)
                            && line.ends_with(';')
                            && line.contains(&format!(" {name}("))
                    })
                })
                .map(|name| format!("extern uint64_t {name}();\n"))
                .collect();
            let source = scratch.join("check.c");
            std::fs::write(&source, format!("{HEADER}{declarations}{rendered}")).unwrap();
            let output = Command::new("clang")
                .args([
                    "-std=c17",
                    "-fsyntax-only",
                    "-Werror=implicit-function-declaration",
                    "-Werror=int-conversion",
                    "-Wno-incompatible-library-redeclaration",
                    "-Wno-unused-value",
                ])
                .arg(&source)
                .output()
                .unwrap();
            if output.status.success() {
                compiled += 1;
            } else {
                failures.push(format!(
                    "{} {}: {}\n{rendered}",
                    fixture.display(),
                    function.name.as_deref().unwrap_or("?"),
                    String::from_utf8_lossy(&output.stderr)
                ));
            }
        }
        assert_eq!(
            lifted,
            functions.len(),
            "{} has functions that do not lift",
            fixture.display()
        );
        writeln!(
            results,
            "{}: functions {}, complete lifts {}, syntax {}/{}, does not lift {}",
            fixture.display(),
            functions.len(),
            complete,
            compiled,
            lifted,
            functions.len() - lifted
        )
        .unwrap();
    }
    std::fs::write(scratch.join("failures.txt"), failures.join("\n")).unwrap();
    let difference =
        common::check_expected(&common::root().join("tests/golden/riscv64.txt"), &results);
    assert!(
        failures.is_empty(),
        "{} syntax failures; see target/riscv64-syntax/failures.txt",
        failures.len()
    );
    assert!(difference.is_none(), "{}", difference.unwrap_or_default());
}

/// Compiles `source` at two optimization levels and runs each; the program
/// returns zero when every check in it holds.
fn compile_and_run(source: &std::path::Path, context: &str) {
    for level in ["-O0", "-O2"] {
        let executable = source.with_extension(level.trim_start_matches('-'));
        let output = Command::new("clang")
            .args([
                "-fwrapv",
                "-fno-strict-aliasing",
                "-Werror=implicit-function-declaration",
                level,
            ])
            .arg(source)
            .arg("-o")
            .arg(&executable)
            .output()
            .expect("running the C compiler");
        assert!(
            output.status.success(),
            "{context}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            Command::new(&executable)
                .status()
                .expect("running the compiled checks")
                .success(),
            "{context} {level}"
        );
    }
}

#[test]
fn riscv64_arithmetic_matches_independent_oracles_and_printed_c() {
    let scratch = common::root().join("target/riscv64-semantics");
    std::fs::create_dir_all(&scratch).unwrap();
    for case in ["l0_arith", "l1_branch"] {
        for variant in ["O0", "O2", "O2.nodebug"] {
            let path = common::fixtures_dir().join(format!("riscv64/{case}.{variant}.elf"));
            let mut binary = Binary::open(&path).unwrap();
            let mut code = String::new();
            let mut assertions = String::new();
            let names: &[&str] = if case == "l0_arith" {
                &["add3", "scale", "pick", "negate"]
            } else {
                &["classify", "clamp", "sign_of"]
            };
            for &name in names {
                let function = binary.find(name).unwrap().clone();
                let mut ir = binary.analysis(function.addr, None).unwrap().ir.clone();
                ir.blocks = velk::lift::lift(
                    binary.program(),
                    function.addr,
                    function.size.unwrap(),
                    &HashSet::new(),
                )
                .unwrap();
                code.push_str(&binary.decompile(function.addr, None, None).unwrap());
                for a in [0u32, 1, 7, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
                    for b in [0u32, 3, u32::MAX] {
                        let expected = match name {
                            "add3" => a.wrapping_add(b).wrapping_add(5),
                            "scale" => a.wrapping_mul(7).wrapping_add(3),
                            "pick" => {
                                if (a as i32) > (b as i32) {
                                    a
                                } else {
                                    b
                                }
                            }
                            "negate" => a.wrapping_neg(),
                            "classify" | "sign_of" => {
                                if (a as i32) < 0 {
                                    u32::MAX
                                } else if a == 0 {
                                    0
                                } else {
                                    1
                                }
                            }
                            "clamp" => {
                                if (a as i32) < (b as i32) {
                                    b
                                } else if (a as i32) > 5 {
                                    5
                                } else {
                                    a
                                }
                            }
                            _ => unreachable!(),
                        };
                        // The caller passes an `int` sign-extended, and
                        // the function returns one the same way.
                        let extended = |value: u32| value as i32 as i64 as u64;
                        let registers = [
                            (0, extended(a)),
                            (1, extended(b)),
                            (2, 5),
                            (SP, eval::stack_top(Isa::RiscV64)),
                            (RA, 0x200000),
                        ];
                        let setup = eval::Setup {
                            seed: 0,
                            convention: eval::Convention {
                                arguments: &[0, 1, 2, 3, 4, 5, 6, 7],
                                clobbered: &CLOBBERED,
                            },
                            registers: &registers,
                            memory: &[],
                            step_limit: 1000,
                        };
                        let outcome = eval::run(&ir, &setup);
                        assert!(
                            matches!(outcome, eval::Outcome::Return { value, .. } if value == extended(expected)),
                            "{variant} {name}({a}, {b}): {outcome:?}\n{}",
                            ir.render()
                        );
                        let args = match name {
                            "add3" | "clamp" => format!("(int32_t){a}u, (int32_t){b}u, 5"),
                            "pick" => format!("(int32_t){a}u, (int32_t){b}u"),
                            _ => format!("(int32_t){a}u"),
                        };
                        writeln!(
                            assertions,
                            "if ((uint32_t){name}({args}) != {expected}u) return 1;"
                        )
                        .unwrap();
                    }
                }
            }
            code.push_str(&format!("int main(void) {{\n{assertions}return 0;\n}}\n"));
            let source = scratch.join(format!("{case}.{variant}.c"));
            std::fs::write(&source, format!("{HEADER}{}", velk::render::combine(&code))).unwrap();
            compile_and_run(&source, &format!("{case} {variant}"));
        }
    }
}

#[test]
fn riscv64_stack_arguments_match_the_interpreter_and_printed_c() {
    let scratch = common::root().join("target/riscv64-stack");
    std::fs::create_dir_all(&scratch).unwrap();
    for variant in ["O0", "O2", "O2.nodebug"] {
        let mut binary =
            Binary::open(&common::fixtures_dir().join(format!("riscv64/calls.{variant}.elf")))
                .unwrap();
        let function = binary.find("sum9").unwrap().clone();
        let mut ir = binary.analysis(function.addr, None).unwrap().ir.clone();
        ir.blocks = velk::lift::lift(
            binary.program(),
            function.addr,
            function.size.unwrap(),
            &HashSet::new(),
        )
        .unwrap();
        let code = binary.decompile(function.addr, None, None).unwrap();
        let mut assertions = String::new();
        for a in [0u64, 7, 0x7fff_ffff_ffff_ffff, u64::MAX] {
            let values = [a, 2, 3, 5, 11, 13, 17, 19, 23];
            let expected = values
                .iter()
                .fold(0u64, |sum, value| sum.wrapping_add(*value));
            let top = eval::stack_top(Isa::RiscV64);
            let registers = [
                (0, a),
                (1, 2),
                (2, 3),
                (3, 5),
                (4, 11),
                (5, 13),
                (6, 17),
                (7, 19),
                (SP, top),
                (RA, 0x200000),
            ];
            // The ninth argument is the first on the stack.
            let memory = [(top, 23)];
            let setup = eval::Setup {
                seed: 0,
                convention: eval::Convention {
                    arguments: &[0, 1, 2, 3, 4, 5, 6, 7],
                    clobbered: &CLOBBERED,
                },
                registers: &registers,
                memory: &memory,
                step_limit: 200,
            };
            assert!(
                matches!(eval::run(&ir, &setup), eval::Outcome::Return { value, .. } if value == expected),
                "{variant}\n{}",
                ir.render()
            );
            writeln!(
                assertions,
                "if ((uint64_t)sum9({a}u, 2, 3, 5, 11, 13, 17, 19, 23) != {expected}u) return 1;"
            )
            .unwrap();
        }
        let source = scratch.join(format!("{variant}.c"));
        std::fs::write(
            &source,
            format!("{HEADER}{code}\nint main(void) {{ {assertions} return 0; }}"),
        )
        .unwrap();
        compile_and_run(&source, variant);
    }
}

/// The listing of every fixture, instruction by instruction, against the
/// one the toolchain's disassembler prints. Skipped without that tool.
#[test]
fn riscv64_listings_match_the_toolchain_disassembler() {
    let available = Command::new("llvm-objdump")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    if !available {
        eprintln!("skipping the listing comparison: no disassembler on PATH");
        return;
    }
    let mut compared = 0;
    for fixture in fixtures() {
        // The disassembler shows an object's code before relocation.
        if fixture
            .extension()
            .is_some_and(|extension| extension == "o")
        {
            continue;
        }
        let path = common::fixtures_dir().join(&fixture);
        let output = Command::new("llvm-objdump")
            .args(["-d", "--no-show-raw-insn"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(output.status.success());
        let mut expected = std::collections::BTreeMap::new();
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let fields: Vec<&str> = line.split('\t').collect();
            let Some((address, _)) = fields[0].split_once(':') else {
                continue;
            };
            let Ok(address) = u64::from_str_radix(address.trim(), 16) else {
                continue;
            };
            if fields.len() < 2 {
                continue;
            }
            let text = fields[1..].join(" ");
            let text = text.split(" <").next().unwrap().trim().to_owned();
            expected.insert(address, text);
        }
        let binary = Binary::open(&path).unwrap();
        let functions: Vec<_> = binary.image().functions.values().cloned().collect();
        for function in functions {
            let lines = velk::disasm::listing(
                binary.image(),
                function.addr,
                function.size.unwrap(),
                usize::MAX,
                &[],
            )
            .unwrap();
            assert!(!lines.is_empty());
            for line in lines {
                assert_eq!(
                    Some(&line.instruction),
                    expected.get(&line.addr),
                    "{} at {:#x}",
                    fixture.display(),
                    line.addr
                );
                compared += 1;
            }
        }
    }
    assert!(compared > 5000, "{compared}");
}

#[test]
fn riscv64_imports_are_named_and_unnamed_code_is_found() {
    let path = common::fixtures_dir().join("riscv64/imports.O2.stripped.so");
    let mut binary = Binary::open(&path).unwrap();
    let names: BTreeSet<String> = binary
        .functions()
        .into_iter()
        .filter_map(|function| function.name)
        .collect();
    for name in [
        "puts", "strlen", "memcpy", "report", "forward", "chain", "copy",
    ] {
        assert!(names.contains(name), "{name}: {names:?}");
    }
    // The two static functions carry no name; calls and the scan find them.
    let unnamed = binary
        .functions()
        .iter()
        .filter(|function| function.name.is_none())
        .count();
    assert_eq!(unnamed, 2);
    let report = binary.find("report").unwrap().addr;
    let code = binary.decompile(report, None, None).unwrap();
    assert!(code.contains("puts("), "{code}");
    assert!(code.contains("strlen("), "{code}");
    // A jump to a stub is a call that returns for this function.
    let forward = binary.find("forward").unwrap().addr;
    let code = binary.decompile(forward, None, None).unwrap();
    assert!(code.contains("return puts("), "{code}");
    let listing = binary.disasm(report, usize::MAX).unwrap();
    let comments: Vec<&str> = listing
        .iter()
        .filter_map(|line| line.comment.as_deref())
        .collect();
    assert!(comments.contains(&"puts"), "{comments:?}");
    assert!(comments.contains(&"strlen"), "{comments:?}");
}

#[test]
fn riscv64_listings_name_the_data_an_address_pair_reaches() {
    let path = common::fixtures_dir().join("riscv64/strings.O2.elf");
    let binary = Binary::open(&path).unwrap();
    let pick = binary.find("pick").unwrap().addr;
    let listing = binary.disasm(pick, usize::MAX).unwrap();
    assert!(
        listing
            .iter()
            .any(|line| line.comment.as_deref() == Some("kName")),
        "{listing:?}"
    );
}

#[test]
fn riscv64_constant_search_joins_the_two_halves_of_a_constant() {
    let path = common::fixtures_dir().join("riscv64/control.O2.elf");
    let binary = Binary::open(&path).unwrap();
    // `lui a1, 0x2` and `addi a1, a1, 0x710` build 10000.
    let found = velk::xrefs::constants::search(binary.image(), 10000, None).unwrap();
    assert_eq!(found.len(), 1, "{found:?}");
    let upper = velk::xrefs::constants::search(binary.image(), 0x2000, None).unwrap();
    assert!(!upper.is_empty());
}

#[test]
fn riscv64_object_files_are_relocated() {
    let path = common::fixtures_dir().join("riscv64/calls.O2.o");
    let mut binary = Binary::open(&path).unwrap();
    for (caller, callee) in [
        ("is_odd", "is_even("),
        ("is_even", "is_odd("),
        ("call_sum9", "sum9("),
    ] {
        let address = binary.find(caller).unwrap().addr;
        let code = binary.decompile(address, None, None).unwrap();
        assert!(code.contains(callee), "{code}");
    }
    // The branches inside a function reach their blocks: the loop of
    // `factorial` multiplies.
    let address = binary.find("factorial").unwrap().addr;
    let code = binary.decompile(address, None, None).unwrap();
    assert!(code.contains("do {") || code.contains("while ("), "{code}");
}

/// Calls between functions of the image that pass and return floats, in
/// code compiled here. Skipped without the compiler or the linker.
#[test]
fn riscv64_calls_pass_and_return_floats() {
    let scratch = common::root().join("target/riscv64-float-calls");
    std::fs::create_dir_all(&scratch).unwrap();
    let source = scratch.join("calls.c");
    std::fs::write(
        &source,
        "__attribute__((noinline)) double scale(double x, int k) { return x * k; }\n\
         __attribute__((noinline)) float lerp(float a, float b, float t) { return a + (b - a) * t; }\n\
         double use_scale(double v, int n) { return scale(v, n + 1) + 1.0; }\n\
         float use_lerp(float p, float q) { return lerp(q, p, 0.25f) + 1.0f; }\n",
    )
    .unwrap();
    let object = scratch.join("calls.o");
    let compiled = Command::new("clang")
        .args(["--target=riscv64-unknown-elf", "-march=rv64gc"])
        .args(["-O2", "-g", "-c"])
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output();
    if !compiled.is_ok_and(|output| output.status.success()) {
        eprintln!("skipping the float call check: no compiler for the target on PATH");
        return;
    }
    let linked = Command::new("ld.lld")
        .args(["-m", "elf64lriscv"])
        .args(["--entry=0", "-o"])
        .arg(scratch.join("calls.elf"))
        .arg(&object)
        .output();
    if !linked.is_ok_and(|output| output.status.success()) {
        eprintln!("skipping the float call check: no linker on PATH");
        return;
    }
    let mut binary = Binary::open(&scratch.join("calls.elf")).unwrap();
    let code = |binary: &mut Binary, name: &str| {
        let address = binary.find(name).unwrap().addr;
        binary.decompile(address, None, None).unwrap()
    };
    // The call's value is what the callee returns, and the arguments are
    // the floats in the order the callee declares them.
    let scaled = code(&mut binary, "use_scale");
    assert!(scaled.contains("= scale(v, "), "{scaled}");
    assert!(!scaled.contains("also returned by the call"), "{scaled}");
    let mixed = code(&mut binary, "use_lerp");
    assert!(mixed.contains("= lerp(q, p, "), "{mixed}");
    assert!(!mixed.contains("also returned by the call"), "{mixed}");
}
