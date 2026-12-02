//! Known library effects used by rendering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Allocation {
    Fresh,
    Reallocated,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SizeRule {
    Argument(usize),
    Product(usize, usize),
    Unknown,
}
pub struct Buffer {
    pub arguments: &'static [usize],
    pub size_argument: usize,
}
pub struct Naming {
    pub parameters: &'static [&'static str],
    pub result: Option<&'static str>,
}
pub struct Effects {
    pub buffer: Option<Buffer>,
    pub allocation: Option<Allocation>,
    pub result_size: SizeRule,
    pub naming: Option<Naming>,
}
pub fn lookup(name: &str) -> Option<&'static Effects> {
    EFFECTS
        .iter()
        .find_map(|(symbol, effects)| (*symbol == name).then_some(effects))
}
const PATTERN: Effects = Effects {
    buffer: Some(Buffer {
        arguments: &[0],
        size_argument: 2,
    }),
    allocation: None,
    result_size: SizeRule::Argument(0),
    naming: None,
};

const ALLOCATE: Effects = Effects {
    buffer: None,
    allocation: Some(Allocation::Fresh),
    result_size: SizeRule::Argument(0),
    naming: None,
};

const EFFECTS: &[(&str, Effects)] = &[
    (
        "strlen",
        Effects {
            buffer: None,
            allocation: None,
            result_size: SizeRule::Argument(0),
            naming: Some(Naming {
                parameters: &["s"],
                result: Some("len"),
            }),
        },
    ),
    (
        "strnlen",
        Effects {
            buffer: None,
            allocation: None,
            result_size: SizeRule::Argument(0),
            naming: Some(Naming {
                parameters: &["s", "n"],
                result: Some("len"),
            }),
        },
    ),
    (
        "memcpy",
        Effects {
            buffer: Some(Buffer {
                arguments: &[0, 1],
                size_argument: 2,
            }),
            allocation: None,
            result_size: SizeRule::Argument(0),
            naming: Some(Naming {
                parameters: &["dst", "src", "n"],
                result: None,
            }),
        },
    ),
    (
        "memmove",
        Effects {
            buffer: Some(Buffer {
                arguments: &[0, 1],
                size_argument: 2,
            }),
            allocation: None,
            result_size: SizeRule::Argument(0),
            naming: Some(Naming {
                parameters: &["dst", "src", "n"],
                result: None,
            }),
        },
    ),
    (
        "memset",
        Effects {
            buffer: Some(Buffer {
                arguments: &[0],
                size_argument: 2,
            }),
            allocation: None,
            result_size: SizeRule::Argument(0),
            naming: Some(Naming {
                parameters: &["dst", "c", "n"],
                result: None,
            }),
        },
    ),
    (
        "strcmp",
        Effects {
            buffer: None,
            allocation: None,
            result_size: SizeRule::Argument(0),
            naming: Some(Naming {
                parameters: &["s1", "s2"],
                result: None,
            }),
        },
    ),
    (
        "strncmp",
        Effects {
            buffer: None,
            allocation: None,
            result_size: SizeRule::Argument(0),
            naming: Some(Naming {
                parameters: &["s1", "s2", "n"],
                result: None,
            }),
        },
    ),
    (
        "malloc",
        Effects {
            buffer: None,
            allocation: Some(Allocation::Fresh),
            result_size: SizeRule::Argument(0),
            naming: Some(Naming {
                parameters: &["size"],
                result: Some("p"),
            }),
        },
    ),
    (
        "calloc",
        Effects {
            buffer: None,
            allocation: Some(Allocation::Fresh),
            result_size: SizeRule::Product(0, 1),
            naming: Some(Naming {
                parameters: &["n", "size"],
                result: Some("buf"),
            }),
        },
    ),
    (
        "realloc",
        Effects {
            buffer: None,
            allocation: Some(Allocation::Reallocated),
            result_size: SizeRule::Argument(1),
            naming: Some(Naming {
                parameters: &["ptr", "size"],
                result: Some("buf"),
            }),
        },
    ),
    (
        "free",
        Effects {
            buffer: None,
            allocation: None,
            result_size: SizeRule::Argument(0),
            naming: Some(Naming {
                parameters: &["ptr"],
                result: None,
            }),
        },
    ),
    (
        "open",
        Effects {
            buffer: None,
            allocation: None,
            result_size: SizeRule::Argument(0),
            naming: Some(Naming {
                parameters: &["path", "flags"],
                result: Some("fd"),
            }),
        },
    ),
    (
        "read",
        Effects {
            buffer: None,
            allocation: None,
            result_size: SizeRule::Argument(0),
            naming: Some(Naming {
                parameters: &["fd", "buf", "n"],
                result: Some("n"),
            }),
        },
    ),
    (
        "write",
        Effects {
            buffer: None,
            allocation: None,
            result_size: SizeRule::Argument(0),
            naming: Some(Naming {
                parameters: &["fd", "buf", "n"],
                result: Some("n"),
            }),
        },
    ),
    ("memset_pattern16", PATTERN),
    ("memset_pattern8", PATTERN),
    ("memset_pattern4", PATTERN),
    ("rust_alloc", ALLOCATE),
    ("rust_alloc_zeroed", ALLOCATE),
    ("rdl_alloc", ALLOCATE),
    ("rdl_alloc_zeroed", ALLOCATE),
    ("runtime.mallocgc", ALLOCATE),
    (
        "runtime.newobject",
        Effects {
            buffer: None,
            allocation: Some(Allocation::Fresh),
            result_size: SizeRule::Unknown,
            naming: None,
        },
    ),
    (
        "Znwm",
        Effects {
            buffer: None,
            allocation: Some(Allocation::Fresh),
            result_size: SizeRule::Argument(0),
            naming: None,
        },
    ),
    (
        "Znam",
        Effects {
            buffer: None,
            allocation: Some(Allocation::Fresh),
            result_size: SizeRule::Argument(0),
            naming: None,
        },
    ),
    (
        "Znwj",
        Effects {
            buffer: None,
            allocation: Some(Allocation::Fresh),
            result_size: SizeRule::Argument(0),
            naming: None,
        },
    ),
    (
        "Znaj",
        Effects {
            buffer: None,
            allocation: Some(Allocation::Fresh),
            result_size: SizeRule::Argument(0),
            naming: None,
        },
    ),
    (
        "operator new(unsigned long)",
        Effects {
            buffer: None,
            allocation: Some(Allocation::Fresh),
            result_size: SizeRule::Argument(0),
            naming: None,
        },
    ),
    (
        "operator new[](unsigned long)",
        Effects {
            buffer: None,
            allocation: Some(Allocation::Fresh),
            result_size: SizeRule::Argument(0),
            naming: None,
        },
    ),
    (
        "operator new(unsigned int)",
        Effects {
            buffer: None,
            allocation: Some(Allocation::Fresh),
            result_size: SizeRule::Argument(0),
            naming: None,
        },
    ),
    (
        "operator new[](unsigned int)",
        Effects {
            buffer: None,
            allocation: Some(Allocation::Fresh),
            result_size: SizeRule::Argument(0),
            naming: None,
        },
    ),
    (
        "rust_realloc",
        Effects {
            buffer: None,
            allocation: Some(Allocation::Reallocated),
            result_size: SizeRule::Argument(3),
            naming: None,
        },
    ),
    (
        "rdl_realloc",
        Effects {
            buffer: None,
            allocation: Some(Allocation::Reallocated),
            result_size: SizeRule::Argument(3),
            naming: None,
        },
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffer_positions_and_naming_remain_distinct() {
        for name in ["memcpy", "memmove"] {
            let effects = lookup(name).unwrap();
            let buffer = effects.buffer.as_ref().unwrap();
            assert_eq!(buffer.arguments, &[0, 1]);
            assert_eq!(buffer.size_argument, 2);
            let naming = effects.naming.as_ref().unwrap();
            assert_eq!(naming.parameters, &["dst", "src", "n"]);
            assert_eq!(naming.result, None);
        }
        for name in [
            "memset",
            "memset_pattern4",
            "memset_pattern8",
            "memset_pattern16",
        ] {
            let effects = lookup(name).unwrap();
            let buffer = effects.buffer.as_ref().unwrap();
            assert_eq!(buffer.arguments, &[0]);
            assert_eq!(buffer.size_argument, 2);
            assert_eq!(effects.naming.is_some(), name == "memset");
        }
        for name in ["unknown", "_malloc", "__rustc::__rust_alloc"] {
            assert!(lookup(name).is_none());
        }
        let mut names = std::collections::HashSet::new();
        for (name, _) in EFFECTS {
            assert!(names.insert(name));
        }
    }
}
