use std::fmt::Write;

use velk_loader::loader::seh::Handler;

pub fn comments(handlers: &[Handler], function: u64) -> String {
    let mut output = String::new();
    for handler in handlers
        .iter()
        .filter(|handler| handler.function == function)
    {
        let name = match handler.name.as_deref() {
            Some("__C_specific_handler") => "__C_specific_handler",
            Some("__CxxFrameHandler3") => "__CxxFrameHandler3",
            Some("__CxxFrameHandler4") => "__CxxFrameHandler4 (compressed tables not decoded)",
            _ => "unknown (tables not decoded)",
        };
        let _ = writeln!(
            output,
            "/* Windows x64 exception handler: {name} at {:#x}, data at {:#x}. */",
            handler.address, handler.data
        );
        let _ = writeln!(
            output,
            "/* Exception metadata only; exception dispatch is not represented by standard C. */"
        );
        for scope in &handler.scopes {
            let _ = write!(output, "/* __try [{:#x}, {:#x}): ", scope.begin, scope.end);
            if let Some(target) = scope.target {
                if scope.filter == 1 {
                    output.push_str("__except (1)");
                } else {
                    let _ = write!(output, "__except (filter at {:#x})", scope.handler);
                }
                let _ = writeln!(output, "; handler block at {target:#x}. */");
            } else {
                let _ = writeln!(
                    output,
                    "__finally (termination handler at {:#x}). */",
                    scope.handler
                );
            }
        }
        for &(low, high, address) in &handler.catches {
            let _ = writeln!(
                output,
                "/* C++ try states [{low}, {high}]: catch handler at {address:#x}. */"
            );
        }
    }
    output
}

pub fn cpp_comments(regions: &[velk_loader::loader::unwind::Region], function: u64) -> String {
    let mut output = String::new();
    let mut grouped = std::collections::BTreeMap::<(u64, u64), Vec<_>>::new();
    for region in regions {
        if region.function == function && !region.catches.is_empty() {
            grouped
                .entry((region.start, region.end))
                .or_default()
                .push(region);
        }
    }
    for ((start, end), regions) in grouped {
        let _ = writeln!(output, "/* try {{ protected code [{start:#x}, {end:#x}) }}");
        for region in regions {
            for name in &region.catches {
                let name = name.replace("*/", "* /");
                let _ = writeln!(
                    output,
                    "   catch ({name}) {{ handler L_{:x}; }}",
                    region.landing_pad
                );
            }
            if region.cleanup {
                let _ = writeln!(
                    output,
                    "   cleanup {{ handler L_{:x}; }}",
                    region.landing_pad
                );
            }
        }
        output.push_str("   Exception dispatch is described by unwind metadata. */\n");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use velk_loader::loader::Image;
    use velk_loader::loader::seh::{discover, read};

    fn fixture() -> Image {
        let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
            .join("tests/fixtures/seh.O2.dll");
        velk_analysis::lift::load(&path).unwrap()
    }

    fn write_word(image: &mut Image, address: u64, value: u32) {
        let offset = image.virtual_offset(address).unwrap() as usize;
        image.bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn unknown_personalities_are_not_read_as_scope_tables() {
        let mut image = fixture();
        let table = image.exception_handlers[0].data;
        let address = image.exception_handlers[0].address;
        image.functions.get_mut(&address).unwrap().name = Some("unknown_personality*/".to_owned());
        let handlers = read(&image);
        assert!(handlers.iter().all(|h| h.scopes.is_empty()));
        let output = comments(&handlers, handlers[0].function);
        assert!(!output.contains("unknown_personality"));
        assert!(output.contains("unknown (tables not decoded)"));
        // The count is not interpreted for an unidentified personality.
        write_word(&mut image, table, u32::MAX);
        assert_eq!(read(&image).len(), handlers.len());
    }

    #[test]
    fn only_one_is_a_constant_filter_and_invalid_filter_addresses_are_rejected() {
        for value in [0, 1, u32::MAX] {
            let mut image = fixture();
            let table = image.exception_handlers[0].data;
            let address = image.exception_handlers[0].function;
            write_word(&mut image, table + 12, value);
            let handlers = read(&image);
            let output = comments(&handlers, address);
            if value == 1 {
                assert_eq!(handlers[0].scopes[0].filter, 1);
                assert!(output.contains("__except (1)"));
            } else {
                assert!(handlers[0].scopes.is_empty());
                assert!(!output.contains("__except ("));
            }
            image.exception_handlers = handlers;
            let filter_name = "seh_except__except_filter_0";
            image
                .functions
                .retain(|_, f| f.name.as_deref() != Some(filter_name));
            discover(&mut image);
            assert!(
                !image
                    .functions
                    .values()
                    .any(|f| f.name.as_deref() == Some(filter_name))
            );
        }
    }
}
