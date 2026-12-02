use super::{LIBRARY, RUNTIME, conversion_types, layout, of, parse, parse_type, runtime};
use velk_types::types::CType;

#[test]
fn function_pointer_types_retain_signatures_and_conventions() {
    for (text, convention) in [
        (
            "int (*)(const void *, const void *)",
            velk_types::types::Convention::Cdecl,
        ),
        (
            "int __attribute__((stdcall)) (*)(struct IUnknown *, const int *, void **)",
            velk_types::types::Convention::Stdcall,
        ),
        (
            "void * __attribute__((ms_abi)) (*)(unsigned int)",
            velk_types::types::Convention::Win64,
        ),
        ("void (*)(void)", velk_types::types::Convention::Cdecl),
        (
            "int (*)(const char *, ...)",
            velk_types::types::Convention::Cdecl,
        ),
        (
            "int (*)(void (*)(int), void *)",
            velk_types::types::Convention::Cdecl,
        ),
    ] {
        let ty = parse_type(text);
        let CType::Pointer(target) = &ty else {
            panic!("{text}")
        };
        let CType::Function {
            convention: actual, ..
        } = target.as_ref()
        else {
            panic!("{text}")
        };
        assert_eq!(*actual, convention, "{text}");
        assert_eq!(parse_type(&ty.to_string()), ty, "{text}");
        let declaration = ty.declaration("Method");
        assert!(declaration.contains("(*Method)("), "{declaration}");
    }
    let ty = parse_type("void (**)(int)");
    assert_eq!(ty.to_string(), "void (**)(int)");
    assert_eq!(ty.declaration("methods"), "void (**methods)(int)");
}

#[test]
fn library_names_give_their_arity() {
    assert_eq!(of("fputs", false).map(|p| p.fixed()), Some(2));
    assert_eq!(of("memcpy@GLIBC_2.14", false).map(|p| p.fixed()), Some(3));
    assert_eq!(of("_strlen", true).map(|p| p.fixed()), Some(1));
    for name in ["memcpy", "_memcpy", "memset", "_memset"] {
        assert_eq!(of(name, true).map(|p| p.fixed()), Some(3));
    }
    for name in ["__memcpy_chk", "___memcpy_chk"] {
        assert_eq!(of(name, true).map(|p| p.fixed()), Some(4));
    }
    for name in ["_Unwind_Resume", "__Unwind_Resume"] {
        assert_eq!(of(name, true).map(|p| p.fixed()), Some(1));
    }
    let printf = of("__printf_chk", false).expect("known");
    assert_eq!((printf.fixed(), printf.format), (2, Some(1)));
    let open = of("open", false).expect("known");
    assert_eq!((open.fixed(), open.variadic, open.format), (2, true, None));
}

#[test]
fn declarations_give_the_types_of_parameters_and_results() {
    let strlen = of("strlen", false).expect("known");
    assert_eq!(strlen.ret, CType::Named("size_t".to_owned()));
    assert_eq!(
        strlen.params,
        [CType::pointer_to(CType::Named("const char".to_owned()))]
    );
    assert_eq!(strlen.params[0].to_string(), "const char *");
    let qsort = of("qsort", false).expect("known");
    assert_eq!(qsort.params.len(), 4);
    assert_eq!(
        qsort.params[3].to_string(),
        "int (*)(const void *, const void *)"
    );
    assert_eq!(qsort.ret, CType::Void);
    assert_eq!(qsort.pointers(), 0b1001);
    let strtol = of("strtol", false).expect("known");
    assert_eq!(strtol.params[1].to_string(), "char **");
    assert!(of("strcmp", false).expect("known").narrow_return());
    assert!(!of("strlen", false).expect("known").narrow_return());
}

#[test]
fn float_arguments_are_counted_apart() {
    let ldexp = of("ldexp", false).expect("known");
    assert_eq!((ldexp.fixed(), ldexp.floats()), (1, 1));
    let pow = of("_pow", true).expect("known");
    assert_eq!((pow.fixed(), pow.floats()), (0, 2));
}

#[test]
fn decorated_and_demangled_names_find_their_prototypes() {
    assert_eq!(of("_stat$INODE64", true), of("stat", false));
    assert_eq!(of("operator new(unsigned long)", false), of("_Znwm", false));
    assert_eq!(runtime("__rustc::__rust_alloc").map(|p| p.fixed()), Some(2));
    assert_eq!(runtime("runtime.memmove").map(|p| p.fixed()), Some(3));
    assert_eq!(runtime("runtime.mcall").map(|p| p.fixed()), Some(1));
    assert_eq!(runtime("runtime.gopark").map(|p| p.fixed()), Some(5));
    assert_eq!(runtime("runtime.semacquire1").map(|p| p.fixed()), Some(5));
    assert!(runtime("strlen").is_none());
}

#[test]
fn every_declaration_parses_into_a_type_the_analysis_knows() {
    for declaration in LIBRARY.iter().chain(RUNTIME) {
        let (name, prototype) = parse(declaration);
        assert!(!name.is_empty(), "{declaration}");
        for ty in prototype.params.iter().chain([&prototype.ret]) {
            // Every scalar has a known width; anything else is a pointer
            // or a float.
            assert!(
                matches!(ty, CType::Void | CType::Pointer(_))
                    || ty.is_sse_float()
                    || ty.integer().is_some(),
                "{declaration}: {ty}"
            );
        }
    }
}

#[test]
fn known_layouts_name_their_members() {
    assert_eq!(
        layout("timespec").map(|members| members[1].1),
        Some("tv_nsec")
    );
    assert!(layout("stat").is_none());
}

#[test]
fn stack_format_types_include_floating_point_values() {
    assert_eq!(
        super::all_conversion_types("%d %f %Lf %lld", false),
        ["int", "double", "long double", "long long"].map(|name| CType::Named(name.into()))
    );
    assert_eq!(
        conversion_types("%d %f %Lf", false),
        [CType::Named("int".into())]
    );
}

#[test]
fn conversions_count_the_variadic_arguments() {
    let count = |format: &str| conversion_types(format, false).len();
    assert_eq!(count("missing key %d among %d"), 2);
    assert_eq!(count("  %s=%d\n"), 2);
    assert_eq!(count("100%% %*.*ld"), 3);
    assert_eq!(count("no conversions"), 0);
    assert_eq!(count("%d %.2f"), 1);
}

#[test]
fn conversions_give_the_types_of_the_variadic_arguments() {
    let types = |format: &str, scans: bool| -> Vec<String> {
        conversion_types(format, scans)
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    assert_eq!(
        types("%s=%lu (%zu) %p %x", false),
        [
            "const char *",
            "unsigned long",
            "size_t",
            "void *",
            "unsigned int"
        ]
    );
    assert_eq!(
        types("%*d %lld %c", false),
        ["int", "int", "long long", "int"]
    );
    assert_eq!(
        types("%d %15s %lf %[^,] %hhu", true),
        ["int *", "char *", "double *", "char *", "unsigned char *"]
    );
    assert_eq!(
        types("%d %15s %*d %lf %[^,] %*[]x] %hhu", true),
        ["int *", "char *", "double *", "char *", "unsigned char *"]
    );
}
