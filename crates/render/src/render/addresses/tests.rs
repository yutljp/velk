use super::*;
use crate::render::{FunctionSymbols, Symbols};
use velk_base::target::Isa;
use velk_ir::ir::{Expr, FunctionIr, Stmt};

#[test]
fn conditional_break_keeps_the_branch_origin_and_executes_as_c() {
    use std::fs;
    use std::process::Command;

    use velk_ir::ir::{BinOp, Block, Cond, RegRef};
    use velk_types::types::{CType, Param};

    let mut ir = FunctionIr::single_block(Isa::X86_64, Vec::new());
    ir.addr = 0x1000;
    ir.name = Some("loop_effect".into());
    ir.params = vec![
        Param {
            index: 7,
            name: "value".into(),
            ty: CType::U64,
        },
        Param {
            index: 6,
            name: "pointer".into(),
            ty: CType::pointer_to(CType::U32),
        },
    ];
    let mut tail = Vec::new();
    for offset in 0..8 {
        tail.push(Stmt::Store {
            addr: Expr::bin(BinOp::Add, Expr::reg(6, 64), Expr::Const(offset * 4)),
            value: Expr::Const(offset),
            width: 4,
            at: Some(0x1040 + offset * 4),
        });
    }
    tail.push(Stmt::Ret {
        value: Expr::reg(7, 64),
        at: Some(0x1060),
    });
    ir.blocks = vec![
        Block {
            start: 0x1000,
            stmts: vec![Stmt::Brif {
                cond: Cond::Eq,
                lhs: Expr::reg(7, 64),
                rhs: Expr::Const(0),
                target: 0x1040,
                at: Some(0x1005),
            }],
        },
        Block {
            start: 0x1010,
            stmts: vec![
                Stmt::Store {
                    addr: Expr::reg(6, 64),
                    value: Expr::Const(1),
                    width: 4,
                    at: Some(0x1010),
                },
                Stmt::Brif {
                    cond: Cond::Eq,
                    lhs: Expr::reg(7, 64),
                    rhs: Expr::Const(7),
                    target: 0x1040,
                    at: Some(0x1015),
                },
            ],
        },
        Block {
            start: 0x1020,
            stmts: vec![
                Stmt::Assign {
                    dest: RegRef {
                        index: 7,
                        width: 64,
                    },
                    value: Expr::bin(BinOp::Sub, Expr::reg(7, 64), Expr::Const(1)),
                    at: Some(0x1020),
                },
                Stmt::Br {
                    target: Some(0x1000),
                    at: Some(0x1025),
                },
            ],
        },
        Block {
            start: 0x1040,
            stmts: tail,
        },
    ];
    let symbols = Symbols::default();
    let mut view = FunctionSymbols::new(&symbols);
    view.addresses = true;
    let rendered = crate::render::function::render_with_symbols(&ir, &[], &view, &[]);
    assert!(
        rendered
            .code
            .lines()
            .any(|line| line.trim_start().starts_with("break;") && line.contains("/* 0x1015 */")),
        "{}",
        rendered.code
    );
    let mut source = crate::render::combine(&rendered.code);
    source.push_str("int main(void) { for (unsigned value = 0; value < 16; ++value) { uint32_t words[8] = {0}; if (loop_effect(value, words) != (value >= 7 ? 7 : 0)) return 1; for (unsigned i = 0; i < 8; ++i) if (words[i] != i) return 2; } return 0; }\n");
    let directory = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .join("target/instruction-address-loop");
    fs::create_dir_all(&directory).unwrap();
    let input = directory.join("loop.c");
    let executable = directory.join("loop");
    fs::write(&input, source).unwrap();
    let compiled = Command::new("clang")
        .args(["-std=c11", "-Werror=implicit-function-declaration"])
        .arg(&input)
        .arg("-o")
        .arg(&executable)
        .output()
        .unwrap();
    assert!(compiled.status.success(), "{compiled:?}");
    assert!(Command::new(executable).status().unwrap().success());
}

#[test]
fn summaries_require_one_return_origin_on_every_path() {
    let body = "    return strlen(text);\n";
    for (other, expected) in [(Some(0x20), Some(0x20)), (Some(0x30), None), (None, None)] {
        let ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![
                Stmt::Ret {
                    value: Expr::Const(0),
                    at: Some(0x20),
                },
                Stmt::Ret {
                    value: Expr::Const(1),
                    at: other,
                },
            ],
        );
        assert_eq!(line_origin(&summary_returns(body, &ir)).1, expected);
    }
}

#[test]
fn map_skips_literals_and_preserves_line_numbers_and_full_addresses() {
    let code = "puts(\" /* 0x42 */\"); /* 0x0 */ /* annotation */\n// /* 0x43 */\nreturn 7; /* 0xffffffffffffffff */\n/* 0x10000000000000000 */\n";
    assert_eq!(
        instruction_addresses(code),
        BTreeMap::from([
            (1, vec!["0x0".to_owned()]),
            (3, vec!["0xffffffffffffffff".to_owned()]),
        ])
    );
}

#[test]
fn text_rewrites_preserve_only_unambiguous_lines() {
    let plain = "x = 1;\nx = 1;\ny = 2;\nz = 3;\n";
    let annotated = "x = 1; /* 0x1 */\nx = 1; /* 0x2 */\ny = 2; /* 0x3 */\n";
    assert_eq!(
        reconcile(plain, annotated),
        "x = 1;\nx = 1;\ny = 2; /* 0x3 */\nz = 3;\n"
    );
    assert_eq!(reconcile("x = 1;\nx = 1;\ny = 2;\n", annotated), annotated);
}

#[test]
fn zero_and_maximum_origins_survive_rendering_and_unknown_stays_absent() {
    let symbols = Symbols::default();
    let mut view = FunctionSymbols::new(&symbols);
    for at in [None, Some(0), Some(u64::MAX)] {
        let ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![Stmt::Ret {
                value: Expr::Const(7),
                at,
            }],
        );
        view.addresses = false;
        let plain = crate::render::function::render_with_symbols(&ir, &[], &view, &[]);
        view.addresses = true;
        let annotated = crate::render::function::render_with_symbols(&ir, &[], &view, &[]);
        match at {
            Some(address) => assert!(
                annotated
                    .code
                    .contains(&format!("return 7; /* 0x{address:x} */")),
                "{}",
                annotated.code
            ),
            None => assert_eq!(annotated, plain),
        }
        assert!(!plain.code.contains("/* 0x"));
    }
}

#[test]
fn comments_align_when_they_fit_and_wide_statements_keep_one_space() {
    let wide = "x".repeat(100);
    let input =
        format!("    return 0; /* 0x0 */\n    value = 7; /* 0xffff */\n{wide}; /* 0x8 */\n}}\n");
    let output = align(&input);
    let lines: Vec<_> = output.lines().collect();
    assert_eq!(lines[0].find("/*"), lines[1].find("/*"));
    assert_eq!(lines[2], format!("{wide}; /* 0x8 */"));
    assert_eq!(lines[3], "}");
}
