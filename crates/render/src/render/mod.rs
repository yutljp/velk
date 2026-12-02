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
use names::{vacant_name, variable_name};
pub use prelude::project_section;
pub use prelude::{Prelude, combine, combine_owned};
pub(crate) use stmt::render_stmt;
use stmt::{argument, conformed, narrow_write, returned};
pub use symbols::FunctionSymbols;
pub use symbols::Symbols;
pub use symbols::callee_names;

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
