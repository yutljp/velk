//! The same programs built by compilers from about four years back to the
//! latest release, from `tests/scripts/make_compiler_fixtures.sh`.

mod common;

use vlk::service::Binary;

fn compiled(prefix: &str, count: usize) -> Vec<std::path::PathBuf> {
    let fixtures: Vec<_> = common::fixtures()
        .into_iter()
        .filter(|path| {
            path.starts_with("compilers")
                && path
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with(prefix))
        })
        .collect();
    assert_eq!(fixtures.len(), count, "compilers/{prefix}*: {fixtures:?}");
    fixtures
}

fn decompiles(fixture: &std::path::Path, names: &[&str]) {
    let mut binary = Binary::open(&common::fixtures_dir().join(fixture))
        .unwrap_or_else(|error| panic!("{}: {error}", fixture.display()));
    for name in names {
        let address = binary
            .find(name)
            .unwrap_or_else(|_| panic!("{}: {name} not found", fixture.display()))
            .addr;
        let code = binary
            .decompile(address, None, None)
            .unwrap_or_else(|error| panic!("{}: {name}: {error}", fixture.display()));
        assert!(
            !code.contains("/* unsupported"),
            "{}: {name}\n{code}",
            fixture.display()
        );
    }
}

#[test]
fn go_names_come_from_every_release() {
    common::in_parallel(&compiled("go_probe.", 9), |fixture| {
        decompiles(
            fixture,
            &[
                "main.add",
                "main.divmod",
                "main.sumSlice",
                "main.kindName",
                "main.main",
            ],
        );
    });
}

#[test]
fn rust_names_are_demangled_from_every_release() {
    common::in_parallel(&compiled("rust_probe.", 5), |fixture| {
        decompiles(fixture, &["rust_probe::main"]);
    });
}

#[test]
fn c_functions_decompile_from_every_compiler() {
    // Eight cases from five GCC and nine clang releases.
    let fixtures: Vec<_> = compiled("", 9 + 5 + 8 * 14)
        .into_iter()
        .filter(|path| path.extension().is_some_and(|extension| extension == "elf"))
        .collect();
    assert_eq!(fixtures.len(), 8 * 14);
    common::in_parallel(&fixtures, |fixture| {
        let mut binary = Binary::open(&common::fixtures_dir().join(fixture)).unwrap();
        let functions: Vec<_> = binary.image().functions.keys().copied().collect();
        assert!(!functions.is_empty(), "{}", fixture.display());
        for address in functions {
            let code = binary.decompile(address, None, None).unwrap();
            assert!(
                !code.contains("/* unsupported"),
                "{}\n{code}",
                fixture.display()
            );
        }
    });
}
