mod abi;
mod abi_objects;
mod addresses;
mod aggregates;
mod body;
mod calls;
pub mod classes;
mod com_calls;
mod cost;
mod expr;
mod forwarding;
mod frame_registers;
pub(crate) mod function;
mod globals;
mod go_values;
mod initializers;
mod int;
mod jumps;
mod layouts;
mod locals;
mod machine;
mod names;
mod naming;
mod params;
mod prelude;
mod provenance;
mod results;
pub mod seh;
mod stack_bytes;
mod stmt;
mod string_functions;
mod string_loops;
pub mod structure;
mod support;
mod symbols;
mod transfers;
mod variables;
mod variadic;
mod vector_helpers;
mod vector_values;
mod virtual_calls;

pub use addresses::instruction_addresses;
use body::{indent, render_node, render_nodes, via_comment};
pub use function::code_mentions;
pub(crate) use function::declaration;
pub use function::render_with_symbols;
pub use function::structure_definition;
pub use function::{render, render_with_dependencies};
use function::{vacant_name, variable_name};
pub use prelude::project_section;
pub use prelude::{Prelude, combine, combine_owned};
pub(crate) use stmt::render_stmt;
use stmt::{argument, conformed, narrow_write, returned};
pub use symbols::FunctionSymbols;
pub use symbols::Symbols;
use velk_program::program::Program;
use velk_types::types::sanitize;

/// An x86 segment base supplied by the target execution context.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SegmentBase {
    Fs,
    Gs,
}

/// The external C binding for one required entry segment base.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SegmentBaseRead {
    pub segment: SegmentBase,
    pub provider: String,
}

/// Printed code and the target state it requires from its caller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rendered {
    pub code: String,
    pub segment_bases: Vec<SegmentBaseRead>,
    /// Memory and string effects replaced by standard function calls.
    pub inline_functions: Vec<InlineFunction>,
}

/// One recovered memory operation in the selected C body.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct InlineFunction {
    /// Standard function implementing the effect.
    pub function: String,
    /// Constant byte extent, or absent for a runtime count.
    pub bytes: Option<u64>,
}

use expr::condition;
use std::collections::HashMap;
use velk_arch::arch::stack_pointer;

use crate::render::expr::Ctx;
use crate::render::expr::render_at;
use crate::render::expr::render_expr;
use crate::render::expr::render_value;
use crate::render::expr::slot_access;
use crate::render::locals::Locals;
#[cfg(test)]
use crate::render::locals::stack_locals;
use crate::render::naming::member_access;
use crate::render::structure::{Node, structure_best};
use velk_analysis::analysis::refs::Reference;
use velk_analysis::analysis::widths::narrow_registers;
use velk_analysis::passes::frame_slots::block_entry_frame_offsets;
use velk_ir::ir::{BinOp, Expr, FunctionIr, Stmt};
use velk_types::types::CType;
use velk_types::types::type_of;

/// The loaded, non-executable ranges, where a constant address names data.
pub fn data_ranges(image: &velk_loader::loader::Image) -> Vec<(u64, u64)> {
    image
        .sections
        .iter()
        .filter(|section| section.loaded && !section.executable)
        .map(|section| (section.vaddr, section.size))
        .collect()
}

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
    let base_name = |function: &velk_loader::loader::Function, name: &str, short: &str| {
        let base = sanitize(short);
        if import_wrappers
            && function
                .sources
                .contains(&velk_loader::loader::NameSource::Plt)
        {
            format!("{base}_plt")
        } else if !function
            .sources
            .contains(&velk_loader::loader::NameSource::Plt)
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
    let with_names: Vec<(u64, &velk_loader::loader::Function, &str)> = image
        .functions
        .iter()
        .filter_map(|(&address, function)| {
            function
                .name
                .as_deref()
                .map(|name| (address, function, name))
        })
        .collect();
    let named: Vec<(u64, &velk_loader::loader::Function, String, String)> =
        velk_base::parallel::map(&with_names, |&(address, function, name)| {
            let short = velk_types::types::short_name(name);
            let base = base_name(function, name, &short);
            (address, function, base, short)
        });
    let mut bases: HashMap<&str, usize> = HashMap::new();
    for (_, function, base, _) in &named {
        if !import_wrappers
            && function
                .sources
                .contains(&velk_loader::loader::NameSource::Plt)
        {
            continue;
        }
        *bases.entry(base.as_str()).or_default() += 1;
    }
    let mut used = std::collections::HashSet::new();
    let functions: HashMap<u64, String> = named
        .iter()
        .map(|(address, function, base, _)| {
            if !import_wrappers
                && function
                    .sources
                    .contains(&velk_loader::loader::NameSource::Plt)
            {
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
        .collect();
    let mut symbols = Symbols {
        import_thunks: image
            .functions
            .iter()
            .filter_map(|(address, function)| {
                (!import_wrappers
                    && function
                        .sources
                        .contains(&velk_loader::loader::NameSource::Plt))
                .then_some(*address)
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
        cpp_methods: image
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
            .collect(),
        go_types: go_values::type_names(image)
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
                go_values::shape(name).map(|_| (*addr, name.to_owned()))
            })
            .collect(),
        allocator_names: image
            .functions
            .iter()
            .filter_map(|(address, function)| {
                let Some(name) = function.name.as_ref() else {
                    return None;
                };
                if provenance::allocation_is_reallocated(name).is_some() {
                    Some((*address, name.clone()))
                } else {
                    None
                }
            })
            .collect(),
        function_returns: image
            .functions
            .iter()
            .filter_map(|(address, function)| {
                let Some(name) = function.name.as_deref() else {
                    return None;
                };
                let prototype = if function
                    .sources
                    .contains(&velk_loader::loader::NameSource::Plt)
                {
                    velk_prototypes::prototypes::for_image(name, image)
                } else {
                    velk_prototypes::prototypes::runtime(name)
                };
                let Some(prototype) = prototype else {
                    return None;
                };
                Some((*address, prototype.ret.clone()))
            })
            .collect(),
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
                go_values::type_names(image)
                    .into_iter()
                    .filter(|(address, _)| !image.data_symbols.contains_key(address)),
            )
            .collect(),
        ..Symbols::default()
    };
    classes::name_tables(image, &mut symbols);
    symbols.constant_names = velk_loader::tables::names(image).into_iter().collect();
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
    symbols
}

#[cfg(test)]
mod tests;

/// Inspect frame storage using the same layout that the renderer uses.
pub fn project_locals(
    ir: &velk_ir::ir::FunctionIr,
) -> Vec<(i64, String, velk_types::types::CType, u64)> {
    let types = velk_analysis::analysis::variables::types(ir);
    let frames = velk_analysis::passes::frame_slots::block_entry_frame_offsets(
        ir,
        velk_arch::arch::stack_pointer(ir.isa),
    );
    let roles = naming::roles::infer(ir, &Symbols::default());
    let locals =
        locals::stack_locals_with_roles(ir, &frames, &types, &Symbols::default(), &roles, &[]);
    let mut seen = std::collections::HashSet::new();
    locals
        .declarations
        .iter()
        .flat_map(|local| local.named())
        .filter(|local| seen.insert(local.slot))
        .map(|local| {
            (
                local.slot,
                local.name.clone(),
                local
                    .ty
                    .clone()
                    .unwrap_or_else(|| velk_types::types::CType::int(local.width, local.signed)),
                if local.views.is_empty() {
                    u64::try_from(local.size)
                        .unwrap_or(0)
                        .max(u64::from(local.width))
                } else {
                    0
                },
            )
        })
        .collect()
}
