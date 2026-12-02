//! The symbols of a whole program.

use super::Symbols;
use std::collections::{HashMap, HashSet};
use velk_loader::loader::{Function, Image, NameSource};
use velk_program::program::Program;
use velk_types::types::sanitize;

/// The names of the functions and data objects, by address, and of the
/// imports by the slots that hold them. A function goes by its name without
/// the parameter list a demangled name ends in, when no other function has
/// that name too.
pub fn callee_names(program: &Program) -> Symbols {
    let image = &program.image;
    let import_wrappers = image.isa == velk_base::target::Isa::I386
        && matches!(
            image.format,
            velk_base::target::Format::Pe | velk_base::target::Format::Coff
        );
    let named = named_functions(image, import_wrappers);
    let functions = distinct_names(&named, import_wrappers);
    let mut symbols = Symbols {
        import_thunks: image
            .functions
            .iter()
            .filter_map(|(address, function)| {
                (!import_wrappers && is_import_stub(function)).then_some(*address)
            })
            .collect(),
        objc_selectors: image
            .objc_selectors
            .iter()
            .map(|(address, name)| (*address, name.clone()))
            .collect(),
        target_format: (image.byte_order() == Some(object::Endianness::Little))
            .then_some(image.format),
        library_prototypes: image
            .imports
            .values()
            .filter_map(|name| {
                velk_prototypes::prototypes::for_image(name, image)
                    .map(|prototype| (sanitize(name), prototype.clone()))
            })
            .collect(),
        variadic_functions: velk_loader::loader::dwarf::variadic::functions(image),
        runtime_parameters: image
            .functions
            .keys()
            .filter_map(|address| {
                velk_analysis::analysis::go_types::runtime(image, *address)
                    .map(|prototype| (*address, prototype.params.clone()))
            })
            .collect(),
        functions,
        cpp_classes: image.classes().to_vec(),
        cpp_signatures: image
            .classes()
            .iter()
            .flat_map(|class| &class.vtables)
            .flat_map(|table| &table.methods)
            .filter_map(|method| {
                velk_analysis::analysis::calls::virtual_signature(program, method.address)
                    .map(|signature| (method.address, signature))
            })
            .collect(),
        cpp_methods: method_names(image),
        go_types: super::super::go_values::type_names(image)
            .into_iter()
            .map(|(address, _)| address)
            .collect(),
        go_value_shapes: image
            .functions
            .iter()
            .filter_map(|(addr, function)| {
                let Some(name) = function.name.as_deref() else {
                    return None;
                };
                super::super::go_values::shape(name).map(|_| (*addr, name.to_owned()))
            })
            .collect(),
        allocator_names: image
            .functions
            .iter()
            .filter_map(|(address, function)| {
                let Some(name) = function.name.as_ref() else {
                    return None;
                };
                if super::super::provenance::allocation_is_reallocated(name).is_some() {
                    Some((*address, name.clone()))
                } else {
                    None
                }
            })
            .collect(),
        function_returns: function_returns(image),
        import_returns: image
            .imports
            .iter()
            .filter_map(|(address, name)| {
                let prototype = velk_prototypes::prototypes::for_image(name, image);
                let Some(prototype) = prototype else {
                    return None;
                };
                Some((*address, prototype.ret.clone()))
            })
            .collect(),
        import_slots: image
            .imports
            .iter()
            .map(|(address, name)| {
                let name = match velk_prototypes::prototypes::variable(name, image) {
                    Some(variable) => format!("data_{}", variable.name),
                    None => name.clone(),
                };
                (*address, name)
            })
            .collect(),
        import_addends: image
            .import_addends
            .iter()
            .map(|(slot, addend)| (*slot, *addend))
            .collect(),
        library_variables: image
            .data_symbols
            .iter()
            .filter_map(|(address, name)| {
                velk_prototypes::prototypes::variable(name, image)
                    .map(|variable| (*address, variable))
            })
            .collect(),
        data: image
            .data_symbols
            .iter()
            .map(|(address, name)| (*address, name.clone()))
            .chain(
                super::super::go_values::type_names(image)
                    .into_iter()
                    .filter(|(address, _)| !image.data_symbols.contains_key(address)),
            )
            .collect(),
        ..Symbols::default()
    };
    super::super::classes::name_tables(image, &mut symbols);
    symbols.constant_names = velk_loader::tables::names(image).into_iter().collect();
    reserve_names(image, named, &mut symbols);
    symbols
}

/// A named function: its address, the function, the C identifier made
/// from its name, and the name without its parameter list.
type Named<'image> = (u64, &'image Function, String, String);

/// Whether the function is the stub that forwards a call to an import.
fn is_import_stub(function: &Function) -> bool {
    function.sources.contains(&NameSource::Plt)
}

/// Each named function of the image with the identifier its name gives.
fn named_functions(image: &Image, import_wrappers: bool) -> Vec<Named<'_>> {
    let base_name = |function: &Function, name: &str, short: &str| {
        let base = sanitize(short);
        if import_wrappers && is_import_stub(function) {
            format!("{base}_plt")
        } else if !is_import_stub(function)
            && velk_prototypes::prototypes::runtime(name).is_none()
            && velk_prototypes::prototypes::for_image(name, image).is_some()
        {
            // A defined body may implement a stub with a different signature.
            // Keep its recovered types without redeclaring a header's identifier.
            format!("{base}_{:x}", function.addr)
        } else {
            base
        }
    };
    let with_names: Vec<(u64, &Function, &str)> = image
        .functions
        .iter()
        .filter_map(|(&address, function)| {
            function
                .name
                .as_deref()
                .map(|name| (address, function, name))
        })
        .collect();
    velk_base::parallel::map(&with_names, |&(address, function, name)| {
        let short = velk_types::types::short_name(name);
        let base = base_name(function, name, &short);
        (address, function, base, short)
    })
}

/// The name each function goes by: its identifier, with its address
/// appended where another function has the same identifier.
fn distinct_names(named: &[Named<'_>], import_wrappers: bool) -> HashMap<u64, String> {
    let mut bases: HashMap<&str, usize> = HashMap::new();
    for (_, function, base, _) in named {
        if !import_wrappers && is_import_stub(function) {
            continue;
        }
        *bases.entry(base.as_str()).or_default() += 1;
    }
    let mut used = HashSet::new();
    named
        .iter()
        .map(|(address, function, base, _)| {
            if !import_wrappers && is_import_stub(function) {
                return (*address, base.clone());
            }
            let mut name = base.clone();
            if bases.get(base.as_str()) != Some(&1) {
                let candidate = format!("{base}_{address:x}");
                name = candidate.clone();
                let mut suffix = 2usize;
                while bases.contains_key(name.as_str()) || used.contains(&name) {
                    name = format!("{candidate}_{suffix}");
                    suffix += 1;
                }
            }
            used.insert(name.clone());
            (*address, name)
        })
        .collect()
}

/// The method name and parameter list of each function whose name is a
/// C++ member function, by address.
fn method_names(image: &Image) -> HashMap<u64, String> {
    image
        .functions
        .iter()
        .filter_map(|(addr, function)| {
            let Some(source) = function.name.as_deref() else {
                return None;
            };
            if let Some(decorated) = source.strip_prefix('?')
                && let Some((method, _)) = decorated.split_once('@')
                && !method.is_empty()
                && sanitize(method) == method
                && !velk_types::types::reserved_identifier(method)
            {
                return Some((*addr, format!("{method}()")));
            }
            let Some((head, tail)) = source.split_once('(') else {
                return None;
            };
            let Some((_, method)) = head.rsplit_once("::") else {
                return None;
            };
            Some((*addr, format!("{method}({tail}")))
        })
        .collect()
}

/// The return type of each function a library prototype is known for.
fn function_returns(image: &Image) -> HashMap<u64, velk_types::types::CType> {
    image
        .functions
        .iter()
        .filter_map(|(address, function)| {
            let Some(name) = function.name.as_deref() else {
                return None;
            };
            let prototype = if is_import_stub(function) {
                velk_prototypes::prototypes::for_image(name, image)
            } else {
                velk_prototypes::prototypes::runtime(name)
            };
            let Some(prototype) = prototype else {
                return None;
            };
            Some((*address, prototype.ret.clone()))
        })
        .collect()
}

/// Reserves every name the program already uses, so that no generated
/// name collides with one.
fn reserve_names(image: &Image, named: Vec<Named<'_>>, symbols: &mut Symbols) {
    for variable in symbols.library_variables.values() {
        symbols.reserved_names.insert(variable.name.clone());
    }
    for (_, function, _, short) in named {
        if let Some(name) = &function.name {
            symbols.reserve_shortened(name, short);
        }
    }
    for name in image
        .functions
        .values()
        .flat_map(|function| &function.aliases)
        .chain(image.imports.values())
        .chain(image.data_symbols.values())
    {
        symbols.reserve_name(name);
    }
    if image.format == velk_base::target::Format::MachO {
        symbols.use_macho_c_names();
    }
    for name in symbols
        .functions
        .values()
        .chain(symbols.import_slots.values())
        .chain(symbols.data.values())
        .chain(symbols.constant_names.values())
        .cloned()
        .collect::<Vec<_>>()
    {
        symbols.reserve_name(&name);
    }
}
