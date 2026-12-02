use super::*;
use velk_base::target::Isa;
use velk_ir::ir::{CallOutput, RegRef, VARIABLE_BASE};
use velk_types::types::{CallKind, Convention};

#[test]
fn runtime_pointer_summaries_preserve_all_return_bits() {
    for fixture in ["go_probe", "go_probe_arm64"] {
        let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
            .join("tests/fixtures")
            .join(fixture);
        let program = velk_program::program::Program::new(crate::lift::load(&path).unwrap());
        for function in program.image.functions.values() {
            let Some(prototype) = runtime(&program.image, function.addr) else {
                continue;
            };
            let summary = crate::analysis::summary::summary(&program, function.addr);
            assert_eq!(summary.arity, Some(prototype.fixed()));
            assert_eq!(summary.pointers, 0, "{fixture}: {:?}", function.name);
            if prototype.ret.is_pointer() {
                assert!(!summary.narrow_return, "{fixture}: {:?}", function.name);
            }
        }
    }
}

#[test]
fn standalone_shape_requires_a_full_field_access() {
    for (offset, width, expected) in [(0, 8, true), (8, 8, true), (16, 8, false), (8, 4, false)] {
        let stmt = Stmt::Ret {
            value: Expr::Load {
                addr: Box::new(Expr::bin(
                    velk_ir::ir::BinOp::Add,
                    Expr::reg(7, 64),
                    Expr::Const(offset),
                )),
                width,
                signed: false,
            },
            at: None,
        };
        assert_eq!(shape_access(&stmt, 7, 16), expected);
        assert!(!shape_access(&stmt, 8, 16));
    }
}

#[test]
fn allocated_runtime_record_fields_compile_and_preserve_bits() {
    let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .join("tests/fixtures/go_stripped");
    let image = crate::lift::load(&path).unwrap();
    let types = velk_loader::loader::go::types::read(&image);
    let (descriptor, layout, member) = types
        .layouts
        .iter()
        .find_map(|(addr, layout)| {
            layout
                .members
                .iter()
                .find(|member| {
                    member.width == 8 && member.ty.integer().is_some() && !member.name.contains('.')
                })
                .map(|member| (*addr, layout, member))
        })
        .expect("a scalar field in a runtime record");
    let target = image
        .functions
        .values()
        .find(|function| function.name.as_deref() == Some("runtime.newobject"))
        .unwrap()
        .addr;
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![
            Stmt::Call {
                kind: CallKind::Invoke,
                target: Some(target),
                through: None,
                convention: Convention::GoAmd64,
                args: Some(vec![Expr::Const(descriptor)]),
                floats_named: true,
                abi: None,
                outputs: vec![CallOutput {
                    register: 0,
                    dest: RegRef {
                        index: VARIABLE_BASE,
                        width: 64,
                    },
                }],
                clobbers: Some([0].into_iter().collect()),
                via: None,
                at: None,
            },
            Stmt::Ret {
                value: Expr::Load {
                    addr: Box::new(Expr::bin(
                        velk_ir::ir::BinOp::Add,
                        Expr::reg(VARIABLE_BASE, 64),
                        Expr::Const(member.offset as u64),
                    )),
                    width: 8,
                    signed: false,
                },
                at: None,
            },
        ],
    );
    ir.name = Some("read_record".into());
    ir.ret_type = CType::U64;
    ir.convention = Convention::GoAmd64;
    apply(&mut ir, &image);
    assert_eq!(
        ir.value_types[&VARIABLE_BASE],
        CType::pointer_to(CType::Named(layout.definition.name.clone()))
    );
    let symbols = velk_render::render::Symbols {
        functions: [(target, "runtime_newobject".into())].into(),
        function_returns: [(target, CType::pointer_to(CType::Void))].into(),
        ..Default::default()
    };
    let code = velk_render::render::render(&ir, &[], &symbols, &[]);
    assert!(code.contains(&format!("->{}", member.name)), "{code}");
    let source = format!(
        "#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n_Alignas(8) static uint8_t storage[{}];\nstatic void *runtime_newobject(uint64_t t) {{ (void)t; return storage; }}\n{code}\nint main(void) {{ for (uint64_t i = 0; i < 100; ++i) {{ uint64_t value = i * UINT64_C(0xfedcba987654321); memcpy(storage + {}, &value, 8); if (read_record() != value) return 1; }} return 0; }}\n",
        layout.definition.size, member.offset
    );
    let scratch = std::env::temp_dir().join(format!("velk-go-types-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).unwrap();
    let input = scratch.join("record.c");
    std::fs::write(&input, &source).unwrap();
    for level in ["-O0", "-O2"] {
        let executable = scratch.join(format!("record{level}"));
        let output = std::process::Command::new("clang")
            .args([
                "-fwrapv",
                "-fno-strict-aliasing",
                "-Werror=implicit-function-declaration",
                level,
            ])
            .arg(&input)
            .arg("-o")
            .arg(&executable)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{source}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            std::process::Command::new(executable)
                .status()
                .unwrap()
                .success()
        );
    }
    std::fs::remove_dir_all(scratch).unwrap();
}
