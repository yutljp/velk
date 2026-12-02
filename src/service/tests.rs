use super::*;
use crate::ir::{Expr, FunctionIr, Stmt};
use crate::loader::library::Certainty;
use crate::sigs::MatchScope;
use crate::target::Isa;
use crate::types::CType;

fn fixture(name: &str) -> Binary {
    Binary::open_input(
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
        None,
        &OpenOptions {
            cache: Some(CacheLocation::Enabled(false)),
            ..OpenOptions::default()
        },
    )
    .expect("fixture loads")
}

#[test]
fn ioc_api_kinds_match_supported_imports() {
    for name in [
        "CreateMutexA",
        "CreateMutexW",
        "OpenMutexA",
        "OpenMutexW",
        "CreateEventA",
        "CreateEventW",
    ] {
        assert_eq!(ioc_api_kind(name), Some("mutexEventName"), "{name}");
    }
    for name in ["InternetOpenA", "InternetOpenW", "WinHttpOpen"] {
        assert_eq!(ioc_api_kind(name), Some("userAgent"), "{name}");
    }
    assert_eq!(ioc_api_kind("CreateFileA"), None);
}

#[test]
fn similarity_index_reuses_analyses_and_discards_interrupted_builds() {
    let mut binary = fixture("arm64.o");
    assert!(matches!(
        binary.similarity_index(Some(Instant::now())),
        Err(Error::TimedOut)
    ));
    assert!(binary.similarity.is_none());
    let addr = binary.find("pair_sum").unwrap().addr;
    let first = serde_json::to_value(binary.similar(addr, 3, None).unwrap()).unwrap();
    let count = binary.analyses.len();
    let shared_count = binary.shared_analyses.len();
    let original = binary.similarity.as_ref().unwrap() as *const _;
    let second = serde_json::to_value(binary.similar(addr, 3, None).unwrap()).unwrap();
    assert_eq!(original, binary.similarity.as_ref().unwrap() as *const _);
    assert_eq!(first, second);
    assert_eq!(count, binary.analyses.len());
    assert_eq!(shared_count, binary.shared_analyses.len());
    binary.identify(&Database::new(Vec::new()), None).unwrap();
    assert!(binary.similarity.is_none());
}

#[test]
fn similarity_index_keeps_candidates_after_one_analysis_fails() {
    let mut binary = fixture("arm64.o");
    let failed = binary.find("pair_sum").unwrap().addr;
    binary
        .shared_analyses
        .insert(failed, Err(LiftError::Unreadable));
    let index = binary.similarity_index(None).unwrap();
    assert!(index.features(failed).is_none());
    let addr = binary.find("sum3").unwrap().addr;
    let report = binary.similar(addr, usize::MAX, None).unwrap();
    assert!(!report.matches.is_empty());
    assert!(
        report
            .matches
            .iter()
            .all(|candidate| candidate.function.addr != failed)
    );
    assert!(
        report
            .failures
            .iter()
            .any(|failure| failure.function == failed)
    );
    assert!(matches!(
        binary.similar(failed, 1, None),
        Err(Error::Lift { .. })
    ));
}

#[test]
fn exact_names_prefer_definitions_over_linkage_stubs() {
    let mut binary = fixture("arm64.o");
    let definition = binary.find("pair_sum").unwrap().clone();
    let mut stub = definition.clone();
    stub.addr = definition.addr.saturating_sub(1);
    stub.sources = vec![loader::NameSource::Plt];
    binary
        .program
        .image
        .functions
        .insert(stub.addr, stub.clone());
    assert_eq!(binary.find("pair_sum").unwrap().addr, definition.addr);
    binary.program.image.functions.remove(&definition.addr);
    assert_eq!(binary.find("pair_sum").unwrap().addr, stub.addr);
}

#[test]
fn shared_layouts_do_not_depend_on_request_order() {
    let mut forward = fixture("cpp_virtual_x64.elf");
    let addresses: Vec<_> = forward.program.image.functions.keys().copied().collect();
    let mut expected = HashMap::new();
    for addr in &addresses {
        expected.insert(*addr, forward.decompile(*addr, None, None).unwrap());
    }
    let mut reverse = fixture("cpp_virtual_x64.elf");
    for addr in addresses.iter().rev() {
        assert_eq!(
            reverse.decompile(*addr, None, None).unwrap(),
            expected[addr]
        );
    }
    for addr in addresses {
        assert_eq!(
            forward.decompile(addr, None, None).unwrap(),
            expected[&addr]
        );
    }
}

#[test]
fn default_signature_databases_are_shared_between_binaries() {
    let first = fixture("cpp_virtual_x64_stripped.elf");
    let second = fixture("cpp_virtual_x64_stripped.elf");
    assert!(matches!(first.signature_database, Cow::Borrowed(_)));
    assert!(std::ptr::eq(
        first.signature_database.as_ref(),
        second.signature_database.as_ref(),
    ));
}

#[test]
fn symbolic_identification_checks_named_functions_with_default_signatures() {
    use std::io::Read as _;

    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/library_signatures/xxhash.x86_64.O2.elf.gz");
    let compressed = std::fs::read(path).expect("read library fixture");
    let mut decoder = flate2::read::GzDecoder::new(compressed.as_slice());
    let mut bytes = Vec::new();
    decoder
        .read_to_end(&mut bytes)
        .expect("decode library fixture");
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join(format!("symbolic-signatures-{}.elf", std::process::id()));
    std::fs::write(&path, bytes).expect("write library fixture");
    let mut binary = Binary::open_with_signatures(
        &path,
        None,
        None,
        &SignatureOptions {
            defaults: false,
            files: Vec::new(),
        },
    )
    .expect("open named library fixture");
    binary.signature_options.defaults = true;
    assert!(binary.signature_database.entries.is_empty());
    let address = binary.find_address("XXH32").expect("named function");
    let matches = binary
        .symbolic_identifications()
        .expect("identify functions");
    let evidence = matches
        .get(&address)
        .expect("named function identification");
    assert_eq!(evidence.certainty, Certainty::Exact);
    assert!(
        evidence
            .candidates
            .iter()
            .any(|candidate| candidate.name == "XXH32")
    );
    std::fs::remove_file(path).expect("remove library fixture");
}

#[test]
fn short_unnamed_functions_do_not_load_default_signatures() {
    let mut binary = fixture("pe64.exe");
    assert!(binary.signature_database.entries.is_empty());
    let mut eager = fixture("pe64.exe");
    let result = eager
        .apply_signatures(
            sigs::bundled_for_isa(eager.program.image.isa),
            None,
            MatchScope::Unnamed,
        )
        .unwrap();
    assert!(result.matches.is_empty());
    assert!(result.candidates.is_empty());
    for function in binary.functions() {
        assert_eq!(
            binary.decompile(function.addr, None, None).unwrap(),
            eager.decompile(function.addr, None, None).unwrap(),
        );
    }
}

#[test]
fn single_function_analysis_is_bounded_and_reused() {
    let mut binary = fixture("go_probe");
    assert!(
        binary
            .program
            .image
            .functions
            .values()
            .all(|function| function.name.is_some()
                || function.sources == [loader::NameSource::Call])
    );
    assert!(binary.signature_database.entries.is_empty());
    assert!(
        binary
            .program
            .image
            .functions
            .values()
            .all(|function| function.library.is_none())
    );
    let addr = binary.find("main.main").unwrap().addr;
    let code = binary.decompile(addr, None, None).unwrap();
    assert!(binary.analyses.len() <= 9);
    let count = binary.analyses.len();
    assert_eq!(binary.decompile(addr, None, None).unwrap(), code);
    assert_eq!(binary.analyses.len(), count);
    assert_eq!(binary.shared_analyses.len(), 1);
}

#[test]
fn rust_single_function_skips_unprinted_callee_optimization() {
    for name in ["rust_probe", "rust_probe_arm64"] {
        let mut binary = fixture(name);
        let addr = binary.find("rust_probe::main").unwrap().addr;
        let code = binary.decompile(addr, None, None).unwrap();
        assert!(code.contains("stdio___print("), "{code}");
        assert_eq!(binary.analyses.len(), 1, "{name}");
        assert_eq!(binary.decompile(addr, None, None).unwrap(), code);
    }
}

#[test]
fn timed_out_analysis_is_not_cached() {
    let mut binary = fixture("arm64.o");
    let addr = binary.find("pair_sum").expect("fixture function").addr;
    assert!(matches!(
        binary.analysis(addr, Some(Instant::now())),
        Err(Error::TimedOut)
    ));
    assert!(!binary.analyses.contains_key(&addr));
    let code = binary
        .decompile(addr, None, None)
        .expect("unlimited analysis");
    assert!(code.contains("pair_sum"));
    assert!(matches!(binary.analyses.get(&addr), Some(Ok(_))));
    assert_eq!(binary.decompile(addr, None, None).unwrap(), code);
}

#[test]
fn decompile_string_wrapper_preserves_dependency_free_output() {
    let mut binary = fixture("arm64.o");
    let addr = binary.find("pair_sum").expect("fixture function").addr;
    let rendered = binary
        .decompile_with_dependencies(addr, None, None)
        .expect("typed decompilation");
    assert!(rendered.segment_bases.is_empty());
    assert_eq!(binary.decompile(addr, None, None).unwrap(), rendered.code);
    assert!(matches!(
        binary.decompile_with_dependencies(u64::MAX, None, None),
        Err(Error::NoFunctionAt(u64::MAX))
    ));
}

#[test]
fn decompile_keeps_dependencies_from_cached_analysis() {
    let mut binary = fixture("x64_div.o");
    let addr = binary.find("smod3x").expect("fixture function").addr;
    let mut ir = FunctionIr::single_block(
        Isa::X86_64,
        vec![Stmt::Ret {
            value: Expr::Reg {
                index: crate::arch::x86::FS_BASE,
                width: 64,
            },
            at: None,
        }],
    );
    ir.addr = addr;
    ir.ret_type = CType::U64;
    binary.analyses.insert(
        addr,
        Ok(Analysis {
            callee_parameters: Default::default(),
            callee_orders: Default::default(),
            unused_parameters: Default::default(),
            import_parameters: Default::default(),
            ir,
            references: Vec::new(),
            simplification: Default::default(),
        }),
    );
    let rendered = binary
        .decompile_with_dependencies(addr, None, None)
        .expect("typed decompilation");
    assert_eq!(rendered.segment_bases.len(), 1);
    let dependency = &rendered.segment_bases[0];
    assert_eq!(dependency.segment, render::SegmentBase::Fs);
    assert!(
        rendered
            .code
            .contains(&format!("uint64_t {}(void);", dependency.provider))
    );
    assert_eq!(binary.decompile(addr, None, None).unwrap(), rendered.code);
}
