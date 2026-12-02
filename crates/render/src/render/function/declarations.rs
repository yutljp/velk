//! Local declaration emission and initializer placement candidates.

use super::{
    CType, Ctx, FunctionIr, SegmentBase, abi, declaration, expr, indent, stack_bytes, type_of,
    union_declaration, variables,
};

#[derive(Clone, Copy)]
pub(super) struct Input<'a> {
    pub(super) ir: &'a FunctionIr,
    pub(super) ctx: &'a Ctx<'a>,
    pub(super) mentions: &'a variables::Mentions<'a>,
    pub(super) variadic: Option<&'a super::super::variadic::Plan>,
    pub(super) logical: Option<&'a abi::Plan>,
    pub(super) incoming: Option<&'a stack_bytes::Plan>,
    pub(super) stack_provider: Option<&'a str>,
    pub(super) stack_name: &'a str,
    pub(super) caller_argument: Option<&'a super::super::locals::CallerArgument>,
    pub(super) segment_bases: &'a [&'a (SegmentBase, u16, String, String)],
    pub(super) machine: &'a [(u16, String)],
    pub(super) float_entries: &'a std::collections::HashSet<u16>,
    pub(super) shared_call_values: Option<&'a str>,
    pub(super) go_groups: &'a [super::super::go_values::Group],
    pub(super) vector_groups: &'a [super::super::vector_values::Group],
    pub(super) variable_types: &'a std::collections::BTreeMap<u16, CType>,
    pub(super) decls: &'a [super::super::locals::Local],
}

pub struct Declarations {
    pub(super) text: String,
    pub(super) candidates: Vec<(String, String)>,
}

pub(super) fn emit(input: Input<'_>) -> Declarations {
    let Input {
        ctx,
        go_groups,
        vector_groups,
        variable_types,
        ..
    } = input;
    let mut out = String::new();
    declare_entry_values(input, &mut out);
    declare_machine_registers(input, &mut out);
    declare_call_values(input, &mut out);
    for group in go_groups {
        indent(1, &mut out);
        if group.initial.is_empty() {
            out.push_str(&format!("{} {};\n", group.ty, group.name));
        } else {
            out.push_str(&format!(
                "{} {} = {{ {} }};\n",
                group.ty,
                group.name,
                group.initial.join(", ")
            ));
        }
    }
    declare_variables(input, &mut out);
    for group in vector_groups {
        if input.mentions.contains(&group.name) {
            indent(1, &mut out);
            out.push_str(&format!("struct velk_vector {};\n", group.name));
        }
    }
    declare_locals(input, &mut out);
    if !out.is_empty() {
        out.push('\n');
    }
    let candidates = variable_types
        .iter()
        .filter_map(|(index, ty)| {
            if matches!(ty, CType::Array(_)) {
                return None;
            }
            let name = ctx.register(*index, 64);
            Some((name.clone(), declaration(ty, &name)))
        })
        .chain(vector_groups.iter().map(|group| {
            (
                group.name.clone(),
                format!("struct velk_vector {}", group.name),
            )
        }))
        .collect();
    Declarations {
        text: out,
        candidates,
    }
}

/// The registers a 32-bit body uses as addresses: those a frame address
/// starts from and the base of each address it reads or writes.
fn address_registers(ir: &FunctionIr, ctx: &Ctx<'_>) -> std::collections::HashSet<u16> {
    let mut addresses = std::collections::HashSet::new();
    if velk_arch::arch::pointer_bytes(ir.isa) == 4 {
        addresses.extend(ctx.frame_origins.keys().copied());
        fn base(expr: &velk_ir::ir::Expr) -> Option<u16> {
            match expr {
                velk_ir::ir::Expr::Reg { index, .. } => Some(*index),
                velk_ir::ir::Expr::Bin {
                    op: velk_ir::ir::BinOp::Add | velk_ir::ir::BinOp::Sub | velk_ir::ir::BinOp::And,
                    lhs,
                    ..
                } => base(lhs),
                _ => None,
            }
        }
        for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
            if let velk_ir::ir::Stmt::Store { addr, .. } = stmt {
                addresses.extend(base(addr));
            }
            let mut pending = stmt.operands();
            while let Some(expr) = pending.pop() {
                if let velk_ir::ir::Expr::Load { addr, .. } = expr {
                    addresses.extend(base(addr));
                }
                pending.extend(velk_ir::ir::visit::children(expr));
            }
        }
    }
    addresses
}

/// Declares what the body holds from entry: the variable argument list,
/// the entry stack pointer, the caller's argument area, the parameters'
/// storage and the segment bases.
fn declare_entry_values(input: Input<'_>, out: &mut String) {
    let Input {
        ir,
        mentions,
        variadic,
        logical,
        incoming,
        stack_provider,
        stack_name,
        caller_argument,
        segment_bases,
        ..
    } = input;
    if let Some(plan) = variadic {
        out.push_str(&format!(
            "    va_list {};\n    va_start({}, {});\n",
            plan.name,
            plan.name,
            ir.params
                .last()
                .map(|param| param.name.as_str())
                .unwrap_or(&plan.last)
        ));
    }
    if let Some(provider) = stack_provider {
        indent(1, out);
        out.push_str(&format!("uint64_t {stack_name} = {provider}();\n"));
    }
    if let Some(argument) = caller_argument
        && mentions.contains(&argument.name)
    {
        out.push_str(&format!(
            "    uint8_t *{} = {};\n",
            argument.name, argument.provider
        ));
    }
    if let Some(logical) = logical {
        for declaration in logical.declarations() {
            if logical.pointers.iter().any(|binding| {
                declaration.starts_with(&format!("uint8_t *{} =", binding.name))
                    && !mentions.contains(&binding.name)
            }) {
                continue;
            }
            indent(1, out);
            out.push_str(&declaration);
            out.push('\n');
        }
    }
    if let Some(incoming) = incoming {
        for declaration in incoming.declarations() {
            indent(1, out);
            out.push_str(&declaration);
            out.push('\n');
        }
    }
    for (_, _, provider, snapshot) in segment_bases {
        indent(1, out);
        out.push_str(&format!("uint64_t {snapshot} = {provider}();\n"));
    }
}

/// Declares each machine register the body names that is no variable.
fn declare_machine_registers(input: Input<'_>, out: &mut String) {
    let Input {
        ir,
        mentions,
        machine,
        float_entries,
        variable_types,
        ..
    } = input;
    // A register the body uses beyond the parameters holds what it holds
    // on entry until the body sets it.
    for (index, name) in machine {
        if mentions.contains(name) && !variable_types.contains_key(index) {
            indent(1, out);
            if float_entries.contains(index) {
                let param = ir
                    .params
                    .iter()
                    .find(|param| param.index == *index)
                    .expect("a floating formal");
                let precision = param
                    .ty
                    .precision()
                    .expect("a floating entry representation");
                let bits = expr::float_bits(param.name.clone(), precision).text;
                out.push_str(&format!("uint64_t {name} = {bits};\n"));
            } else {
                out.push_str(&format!("uint64_t {name};\n"));
            }
        }
    }
}

/// Declares the variables that hold what calls return.
fn declare_call_values(input: Input<'_>, out: &mut String) {
    let Input {
        ctx,
        mentions,
        shared_call_values,
        ..
    } = input;
    if let Some(declaration) = shared_call_values {
        indent(1, out);
        out.push_str(declaration);
    }
    for name in &ctx.call_outputs.declarations {
        if mentions.contains(name) {
            indent(1, out);
            out.push_str(&format!("uint64_t {name};\n"));
        }
    }
    for (count, name) in &ctx.call_outputs.results {
        if mentions.contains(name) {
            indent(1, out);
            out.push_str(&format!(
                "{} {name};\n",
                crate::render::results::type_name(*count)
            ));
        }
    }
}

/// Declares each typed variable the body names that is no parameter and
/// no field of a grouped value.
fn declare_variables(input: Input<'_>, out: &mut String) {
    let Input {
        ir,
        ctx,
        mentions,
        go_groups,
        vector_groups,
        variable_types,
        ..
    } = input;
    let addresses = address_registers(ir, ctx);
    for (index, ty) in variable_types {
        if ir.params.iter().any(|param| param.index == *index) {
            continue;
        }
        if vector_groups
            .iter()
            .any(|group| group.fields.iter().any(|(field, _)| field == index))
        {
            continue;
        }
        if go_groups
            .iter()
            .any(|group| group.fields.iter().any(|(field, _, _)| field == index))
        {
            continue;
        }
        let name = ctx.register(*index, 64);
        // What a landing pad receives is no variable of the function.
        if matches!(*index, velk_ir::ir::EXCEPTION | velk_ir::ir::SELECTOR)
            || !mentions.contains(&name)
        {
            continue;
        }
        indent(1, out);
        let address_type = CType::Named("uintptr_t".to_owned());
        let ty = if addresses.contains(index) && ty.integer().is_some_and(|(bits, _)| bits <= 32) {
            &address_type
        } else {
            ty
        };
        out.push_str(&format!("{};\n", declaration(ty, &name)));
    }
}

/// Declares each stack local the body names, with its frame offset.
fn declare_locals(input: Input<'_>, out: &mut String) {
    let Input {
        mentions, decls, ..
    } = input;
    for local in decls {
        if local.width == 0 || !mentions.contains(&local.name) {
            continue;
        }
        indent(1, out);
        out.push_str(&format!(
            "{}; /* [sp{}{:x}] */\n",
            match &local.ty {
                _ if !local.fields.is_empty() && local.ty.is_none() => {
                    field_layout(local)
                }
                Some(CType::Array(element)) if local.size > 0 => {
                    let size = super::super::locals::scalar_storage_size(element).unwrap_or(1);
                    format!(
                        "_Alignas(16) {}[0x{:x}]",
                        declaration(element, &local.name),
                        local.size / i64::from(size)
                    )
                }
                Some(ty) if local.size > 0 =>
                    format!("_Alignas(16) {}", declaration(ty, &local.name)),
                _ if local.size > 0 =>
                    format!("_Alignas(16) uint8_t {}[0x{:x}]", local.name, local.size),
                Some(ty) => declaration(ty, &local.name),
                None => format!("{} {}", type_of(local.width, local.signed), local.name),
            },
            if local.slot < 0 { "-" } else { "+" },
            local.slot.unsigned_abs()
        ));
    }
}

fn field_layout(local: &super::super::locals::Local) -> String {
    let mut fields = Vec::new();
    let mut end = 0;
    for field in &local.fields {
        let offset = field.slot.saturating_sub(local.slot);
        if offset > end {
            fields.push(format!("uint8_t gap_{end:x}[0x{:x}];", offset - end));
        }
        let name = field
            .name
            .rsplit('.')
            .next()
            .expect("splitting a string always yields at least one component");
        fields.push(format!(
            "{};",
            match &field.ty {
                _ if !field.views.is_empty() => union_declaration(field, name),
                Some(ty) => declaration(ty, name),
                None => format!("{} {name}", type_of(field.width, field.signed)),
            }
        ));
        end = offset.saturating_add(i64::from(field.width));
    }
    if local.size > end {
        fields.push(format!("uint8_t gap_{end:x}[0x{:x}];", local.size - end));
    }
    format!(
        "_Alignas(16) struct __attribute__((packed)) {{ {} }} {}",
        fields.join(" "),
        local.name
    )
}
