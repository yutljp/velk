mod declarations;
mod definitions;
mod prototypes;
mod register_names;
mod signature;
mod types;

pub use definitions::structure_definition;
use definitions::{debug_definitions, drop_unused_structures, union_views};
use register_names::{
    debug_register_names, entry_names, exception_providers, function_reservations, machine_names,
    name_incoming_bytes, name_segment_bases, project_names, resolve_logical_names,
    return_slot_provider, role_names, variable_reservations,
};
pub(crate) use signature::declaration;
use signature::{definition_heading, union_declaration, unused_signature};
use types::{
    StructureMembers, body_variable_types, capture_declaration, declared, declared_types,
    float_registers, local_element_types, local_floats, local_pointer_types, machine_registers,
    plain_char_names, readonly_floats, register_element_types, register_pointer_types,
    scaled_locals, scaled_registers, signed_locals, structure_layouts, structure_members,
    type_machine_integers,
};

use super::{
    CType, Ctx, Expr, FunctionIr, FunctionSymbols, HashMap, Locals, Node, Reference, Rendered,
    SegmentBase, SegmentBaseRead, Stmt, Symbols, abi, block_entry_frame_offsets, calls, expr,
    globals, indent, naming, narrow_registers, params, render_expr, render_nodes, stack_bytes,
    stack_pointer, type_of, variables,
};
// A reviewed function names this path.
pub(super) use super::names::vacant_name;
use velk_ir::ir::MachineInstruction;
use velk_types::types::sanitize;
use velk_types::types::unions::MemberIndex;

#[must_use]
pub fn render(
    ir: &FunctionIr,
    references: &[Reference],
    symbols: &Symbols,
    data_ranges: &[(u64, u64)],
) -> String {
    render_with_dependencies(ir, references, symbols, data_ranges).code
}

/// Print entry segment reads as external providers without choosing their values.
#[must_use]
pub fn render_with_dependencies(
    ir: &FunctionIr,
    references: &[Reference],
    symbols: &Symbols,
    data_ranges: &[(u64, u64)],
) -> Rendered {
    render_with_symbols(ir, references, &FunctionSymbols::new(symbols), data_ranges)
}

pub fn render_with_symbols(
    ir: &FunctionIr,
    references: &[Reference],
    symbols: &FunctionSymbols<'_>,
    data_ranges: &[(u64, u64)],
) -> Rendered {
    let mut rendered = render_unaligned(ir, references, symbols, data_ranges);
    if symbols.addresses {
        let mut plain_symbols = symbols.clone();
        plain_symbols.addresses = false;
        let plain = render_unaligned(ir, references, &plain_symbols, data_ranges);
        rendered.code = super::addresses::reconcile(&plain.code, &rendered.code);
        rendered.code = super::addresses::align(&rendered.code);
        rendered.segment_bases = plain.segment_bases;
        rendered.inline_functions = plain.inline_functions;
    }
    rendered
}

fn render_unaligned(
    ir: &FunctionIr,
    references: &[Reference],
    symbols: &FunctionSymbols<'_>,
    data_ranges: &[(u64, u64)],
) -> Rendered {
    velk_base::timing::scope!("render/function::render_with_dependencies");
    if symbols.import_thunks.contains(&ir.addr) {
        let name = symbols
            .functions
            .get(&ir.addr)
            .map(String::as_str)
            .unwrap_or("function");
        let code = match symbols.library_prototypes.get(name).or_else(|| {
            velk_prototypes::prototypes::of(
                name,
                symbols.target_format == Some(velk_base::target::Format::MachO),
            )
        }) {
            Some(prototype) => {
                let declaration = super::support::prototype(name, prototype, symbols.target_format);
                super::prelude::combine(&format!(
                    "{}{}",
                    super::support::definitions(&declaration),
                    super::prelude::section(&declaration)
                ))
            }
            None => String::new(),
        };
        return Rendered {
            code,
            segment_bases: Vec::new(),
            inline_functions: Vec::new(),
        };
    }
    if let Some(code) = super::forwarding::render(ir, symbols) {
        return Rendered {
            code: super::prelude::combine(&format!("{}{code}", super::support::definitions(&code))),
            segment_bases: Vec::new(),
            inline_functions: Vec::new(),
        };
    }
    let Some(merged) = super::structure::merge_exits::merged(ir) else {
        return render_function(ir, references, symbols, data_ranges, Variables::Split);
    };
    let original = render_function(ir, references, symbols, data_ranges, Variables::Merged);
    let candidate = render_function(&merged, references, symbols, data_ranges, Variables::Merged);
    let lines = candidate.code.lines().count();
    let gotos = candidate.code.matches("goto ").count();
    let original_lines = original.code.lines().count();
    let original_gotos = original.code.matches("goto ").count();
    if lines <= original_lines
        && gotos <= original_gotos
        && (lines < original_lines || gotos < original_gotos)
    {
        render_function(&merged, references, symbols, data_ranges, Variables::Split)
    } else {
        render_function(ir, references, symbols, data_ranges, Variables::Split)
    }
}

#[derive(Clone, Copy)]
enum Variables {
    Merged,
    Split,
}

fn render_function(
    ir: &FunctionIr,
    references: &[Reference],
    symbols: &FunctionSymbols<'_>,
    data_ranges: &[(u64, u64)],
    variables: Variables,
) -> Rendered {
    let original = ir;
    let mut folded = ir.clone();
    for block in &mut folded.blocks {
        block.stmts.retain(|stmt| {
            !matches!(stmt,
                Stmt::Assign { dest, value: Expr::Reg { index, width: 64 }, .. }
                    if dest.width == 64 && dest.index == *index
            )
        });
    }
    super::virtual_calls::prepare(&mut folded, symbols);
    super::com_calls::prepare(&mut folded, symbols);
    let variadic = super::variadic::prepare(&mut folded, symbols);
    velk_analysis::analysis::variadic::drop_register_saves(&mut folded);
    params::fold_saved_parameters(&mut folded);
    let candidate = params::mutable_copy_candidate(&folded)
        .or_else(|| params::integer_copy_candidate(&folded))
        .or_else(|| velk_analysis::passes::copies::integer_expression_candidate(&folded))
        .or_else(|| velk_analysis::passes::read_once::frame_load_candidate(&folded));
    let baseline = render_prepared(
        original,
        folded,
        references,
        symbols,
        data_ranges,
        variadic.as_ref(),
        variables,
    );
    let Some(candidate) = candidate else {
        return baseline;
    };
    let candidate = render_prepared(
        original,
        candidate,
        references,
        symbols,
        data_ranges,
        variadic.as_ref(),
        variables,
    );
    if super::cost::casts(&candidate.code) <= super::cost::casts(&baseline.code)
        && candidate.code.lines().count() <= baseline.code.lines().count()
        && candidate.code.matches("goto ").count() <= baseline.code.matches("goto ").count()
    {
        candidate
    } else {
        baseline
    }
}

fn render_prepared(
    original: &FunctionIr,
    mut folded: FunctionIr,
    references: &[Reference],
    symbols: &FunctionSymbols<'_>,
    data_ranges: &[(u64, u64)],
    variadic: Option<&super::variadic::Plan>,
    variables: Variables,
) -> Rendered {
    // A saved parameter returned reads as the parameter now.
    velk_analysis::analysis::typing::apply_pointer_return(&mut folded);
    naming::roles::name_parameters(&mut folded, symbols);
    for param in &mut folded.params {
        if let Some(name) = symbols.variable_names.get(&(folded.addr, param.index)) {
            param.name = name.clone();
        }
    }
    params::standard_main(&mut folded, symbols);
    stack_bytes::protect_parameter_names(&mut folded);
    let float_entries = physical_float_parameters(&mut folded);
    let mut logical = abi::prepare(&mut folded, symbols);
    variables::call_pointer_types(&mut folded, symbols);
    let mut incoming = if logical.is_none() {
        stack_bytes::prepare(&mut folded)
    } else {
        None
    };
    let objects = super::frame_registers::rebase(&mut folded);
    if !folded.debug_locals.is_empty()
        && velk_analysis::passes::copies::fold_stack_locals(&mut folded)
    {
        velk_analysis::passes::read_once::fold_values_read_once(&mut folded);
    }
    let mut types = velk_analysis::analysis::variables::variable_types(
        &folded,
        &narrow_registers(&folded),
        folded.ret_type.precision(),
        velk_analysis::analysis::variables::MixedAccess::Untyped,
    );
    types.extend(
        symbols
            .variable_types
            .iter()
            .filter(|((addr, _), _)| *addr == folded.addr)
            .map(|((_, index), ty)| (*index, ty.clone())),
    );
    velk_analysis::analysis::variables::pointer_fields(&mut folded, &types);
    let ir = &folded;
    let (mut nodes, structured_ir) = super::structure::best_structure(ir);
    let strings: HashMap<u64, &str> = references
        .iter()
        .filter_map(|reference| Some((reference.addr, reference.text.as_deref()?)))
        .collect();
    let trimmed_calls = super::calls::formats::trim(&mut nodes, ir, &strings);
    super::locals::fold_returns(ir, &mut nodes);
    let block_addresses = structured_ir
        .blocks
        .iter()
        .map(|block| block.start)
        .collect();
    let frames = block_entry_frame_offsets(ir, stack_pointer(ir.isa));
    let variable_types = velk_analysis::analysis::variables::variable_types(
        ir,
        &narrow_registers(ir),
        ir.ret_type.precision(),
        velk_analysis::analysis::variables::MixedAccess::Untyped,
    );
    let roles = naming::roles::infer_with_nodes(ir, symbols, &nodes);
    let mut locals = super::locals::stack_locals_with_roles(
        ir,
        &frames,
        &variable_types,
        symbols,
        &roles,
        &objects,
    );
    locals.bind_register_tops(original);
    #[cfg(test)]
    let classification = (structured_ir.clone().into_owned(), nodes.clone());
    let (mut split, split_locations) = match variables {
        Variables::Merged => (folded.clone(), None),
        Variables::Split => match super::structure::lower::split_variables_before_copy_coalescing(
            &structured_ir,
            &mut nodes,
        ) {
            Some((split, locations)) => (split, Some(locations)),
            None => (structured_ir.as_ref().clone(), None),
        },
    };
    variables::call_pointer_types(&mut split, symbols);
    let placement = match variables {
        Variables::Merged => super::initializers::Placement::Assignments,
        Variables::Split => super::initializers::Placement::Scoped,
    };
    let variable_types = velk_analysis::analysis::variables::variable_types(
        &split,
        &narrow_registers(&split),
        split.ret_type.precision(),
        velk_analysis::analysis::variables::MixedAccess::Bytes,
    );
    if let Some(locations) = split_locations {
        super::structure::lower::coalesce_render_variables(
            &mut split,
            &mut nodes,
            &locations,
            &variable_types,
        );
    }
    let ir = &split;
    let roles = naming::roles::infer_with_nodes(ir, symbols, &nodes);
    if let Some(logical) = &mut logical {
        resolve_logical_names(logical, ir, &locals, &variable_types);
    }
    if let Some(incoming) = &mut incoming {
        name_incoming_bytes(incoming, ir, symbols, &locals, &variable_types);
    }
    render_with(
        ir,
        references,
        locals,
        symbols,
        data_ranges,
        EntryStorage {
            variadic,
            logical: logical.as_ref(),
            incoming: incoming.as_ref(),
            float_entries,
        },
        PreparedBody {
            nodes,
            trimmed_calls,
            #[cfg(test)]
            classification,
            roles,
            block_addresses,
            landing_pads: folded.landing_pads.clone(),
            placement,
        },
    )
}

struct EntryStorage<'a> {
    variadic: Option<&'a super::variadic::Plan>,
    logical: Option<&'a abi::Plan>,
    incoming: Option<&'a stack_bytes::Plan>,
    float_entries: std::collections::HashSet<u16>,
}

struct PreparedBody {
    nodes: Vec<Node>,
    /// The calls left fewer arguments, as they were and as they are.
    trimmed_calls: Vec<(velk_ir::ir::Stmt, velk_ir::ir::Stmt)>,
    #[cfg(test)]
    classification: (FunctionIr, Vec<Node>),
    block_addresses: std::collections::HashSet<u64>,
    landing_pads: Vec<(u64, Vec<(u64, u64)>)>,
    roles: naming::roles::Roles,
    placement: super::initializers::Placement,
}

fn render_with(
    ir: &FunctionIr,
    references: &[Reference],
    locals: Locals,
    symbols: &FunctionSymbols<'_>,
    data_ranges: &[(u64, u64)],
    entry: EntryStorage<'_>,
    body: PreparedBody,
) -> Rendered {
    let PreparedBody {
        mut nodes,
        trimmed_calls,
        #[cfg(test)]
        classification,
        roles,
        block_addresses,
        landing_pads,
        placement,
    } = body;
    let EntryStorage {
        variadic,
        logical,
        incoming,
        float_entries,
    } = entry;
    let mut names = entry_names(ir, incoming, logical);
    let wide_parameters: std::collections::HashSet<u16> = ir
        .params
        .iter()
        .filter(|param| !param.ty.is_narrow())
        .map(|param| param.index)
        .collect();
    let narrow_registers = narrow_registers(ir);
    let float_return = ir.ret_type.precision();
    let mut variable_types = body_variable_types(
        ir,
        symbols,
        &narrow_registers,
        float_return,
        incoming,
        logical,
    );
    let mut machine_reserved =
        variable_reservations(ir, symbols, &names, &locals, &variable_types, logical);
    // Any other machine register the body uses is a variable of its own;
    // Go keeps the running goroutine in r14.
    let (used_registers, written_registers) = machine_registers(ir);
    let readonly_floats = readonly_floats(ir, &float_entries, &written_registers);
    let project_names = project_names(ir, symbols, &variable_types, &names, &mut machine_reserved);
    for (index, name) in &project_names {
        names.insert(*index, name);
    }
    let debug_names = debug_register_names(ir, &variable_types, &names, &mut machine_reserved);
    for (index, name) in &debug_names {
        names.insert(*index, name);
    }
    let role_names = role_names(&roles, &variable_types, &names, &mut machine_reserved);
    for (index, name) in &role_names {
        names.insert(*index, name);
    }
    let machine = machine_names(
        ir,
        symbols,
        &roles,
        used_registers,
        &names,
        &mut machine_reserved,
    );
    for (index, name) in &machine {
        names.insert(*index, name);
    }
    type_machine_integers(
        ir,
        &machine,
        &written_registers,
        &narrow_registers,
        &mut variable_types,
    );
    variable_types.extend(
        symbols
            .variable_types
            .iter()
            .filter(|((addr, _), _)| *addr == ir.addr)
            .map(|((_, index), ty)| (*index, ty.clone())),
    );
    let original_word_types = variable_types
        .iter()
        .map(|(index, ty)| (*index, ty.clone()))
        .chain(
            ir.params
                .iter()
                .map(|param| (param.index, param.ty.clone())),
        )
        .collect::<HashMap<_, _>>();
    let go_groups =
        super::go_values::groups(ir, symbols, &mut variable_types, &mut machine_reserved);
    let vector_groups = super::vector_values::groups(ir, &variable_types, &mut machine_reserved);
    for group in &vector_groups {
        for (index, name) in &group.fields {
            names.insert(*index, name);
        }
    }
    for group in &go_groups {
        for (index, name, _) in &group.fields {
            names.insert(*index, name);
        }
    }
    let mut declared_registers =
        declared_types(ir, &variable_types, machine.iter().map(|(index, _)| *index));
    for group in &go_groups {
        for (index, _, ty) in &group.fields {
            if let Some(ty) = declared(ty, false) {
                declared_registers.insert(*index, ty);
            }
        }
    }
    let floats = float_registers(ir, &variable_types);
    let StructureMembers {
        members,
        member_views,
    } = structure_members(ir);
    let arrays = structure_layouts(ir);
    let scaled = scaled_registers(ir, &variable_types, &go_groups);
    let element_types = register_element_types(ir, &variable_types);
    let plain_chars = plain_char_names(ir, &variable_types, &names, &locals);
    // With the names of every function and import slot, which the sets
    // made from these share with the whole binary.
    let shared_code = [&symbols.shared().functions, &symbols.shared().import_slots];
    let shared_all = [
        &symbols.shared().functions,
        &symbols.shared().import_slots,
        &symbols.reserved_names,
        &symbols.shared().data,
    ];
    let mut reserved =
        function_reservations(ir, symbols, &names, &locals, &variable_types, logical);
    let return_slot = return_slot_provider(ir, shared_all, &mut reserved);
    let segment_bases = name_segment_bases(
        ir,
        &names,
        shared_all,
        &mut reserved,
        &mut declared_registers,
    );
    for (_, index, _, snapshot) in &segment_bases {
        names.insert(*index, snapshot);
    }
    let mut call_reserved = super::names::Names::over(shared_all, reserved.iter().cloned());
    let mut call_outputs = calls::Outputs::new(ir, &machine, &mut call_reserved);
    for (from, to) in &trimmed_calls {
        call_outputs.same_call(from, to);
    }
    if !symbols.objc_selectors.is_empty() {
        call_outputs.find_selector_slots(ir);
    }
    if !call_outputs.temporary.is_empty() {
        reserved.push(call_outputs.temporary.clone());
    }
    reserved.extend(call_outputs.declarations.iter().cloned());
    let exception_providers = exception_providers(&mut call_reserved);
    for (index, expression, _) in &exception_providers {
        names.insert(*index, expression);
    }
    let mut value_bits = velk_analysis::analysis::value_width::value_bits(ir);
    for index in &float_entries {
        value_bits.remove(index);
    }
    if let Some(logical) = logical {
        for capture in &logical.captures {
            declared_registers.insert(capture.register, capture_declaration(ir, capture.register));
            value_bits.remove(&capture.register);
        }
    }
    let caller_argument = locals.caller_argument;
    let results = super::results::count(ir);
    let mut ctx = Ctx {
        inline_functions: Default::default(),
        ir,
        variadic,
        callee_signatures: ir.callee_signatures.clone(),
        go_word_types: go_groups
            .iter()
            .flat_map(|group| &group.fields)
            .filter_map(|(index, _, _)| {
                original_word_types
                    .get(index)
                    .map(|ty| (*index, ty.clone()))
            })
            .collect(),
        abi: logical,
        call_outputs,
        virtual_tables: super::virtual_calls::Tables::new(ir, symbols, &mut call_reserved),
        block_addresses,
        jump_provider: vacant_name("velk_jump_target", &mut call_reserved),
        isa: ir.isa,
        results,
        void_return: ir.ret_type == CType::Void,
        float_return,
        readonly_floats,
        names,
        landing_pads: landing_pads.into_iter().collect(),
        strings: referenced_strings(references),
        slots: locals.slots,
        parameter_addresses: locals.parameter_addresses,
        parameter_reads: locals.parameter_reads,
        local_parts: locals.parts,
        frame_bounds: locals.bounds,
        call_returns_used: Default::default(),
        transfer_addresses: locals.transfer_addresses,
        frame_origins: super::provenance::frame_origins(ir),
        frame_addresses: Vec::new(),
        local_widths: locals.widths,
        local_aggregates: super::aggregates::layouts(&locals.declarations),
        local_views: locals.views,
        local_pointer_types: local_pointer_types(&locals.declarations),
        local_floats: local_floats(&locals.declarations),
        signed_locals: signed_locals(&locals.declarations),
        local_element_types: local_element_types(&locals.declarations),
        local_scaled: scaled_locals(&locals.declarations),
        wide_parameters,
        symbols,
        globals: {
            let mut globals = globals::Globals::new(symbols, shared_code, reserved);
            globals.add_types(ir, &arrays);
            globals.add_guids(references);
            globals
        },
        data_ranges,
        members,
        member_views,
        element_types,
        plain_chars,
        arrays,
        scaled_offsets: velk_analysis::analysis::scales::address_register_scales(ir),
        narrow_registers,
        floats,
        scaled,
        returned: if results > 0 {
            declared(&CType::I64, false)
        } else {
            declared(&ir.ret_type, false)
        },
        declared: declared_registers,
        pointer_types: register_pointer_types(ir, &variable_types),
        return_pointer_type: (results == 0 && ir.ret_type.is_pointer())
            .then(|| ir.ret_type.to_string().trim_end().to_owned()),
        value_bits,
        read_once: Default::default(),
        transfer_values: super::transfers::single_use_loads(ir),
        taken: Default::default(),
        memo: Default::default(),
    };
    super::go_values::bind_stack(&go_groups, &mut ctx);
    type_exception_registers(&mut ctx);
    if let Some(incoming) = incoming {
        bind_incoming_bytes(incoming, &mut ctx);
    }
    if let Some(provider) = &return_slot {
        super::locals::bind_return_slot(ir, provider, &mut ctx);
    }
    let mut out = String::new();
    out.push_str(&super::prelude::section(&super::go_values::definitions(
        &go_groups,
    )));
    out.push_str(&super::prelude::section(
        &super::vector_helpers::definitions(ir),
    ));
    let name = ir
        .name
        .clone()
        .unwrap_or_else(|| format!("sub_{:x}", ir.addr));
    out.push_str(&leading_comments(ir, references, &name, &ctx));
    // The function goes by the name its callers use.
    let name = symbols.functions.get(&ir.addr).cloned().unwrap_or(name);
    // Each definition, to drop the ones nothing in the function names once
    // it is written: folding values into their readers can leave a
    // structure without its variable.
    let mut definitions: Vec<(String, String)> = Vec::new();
    let definitions_at = out.len();
    for structure in &ir.structures {
        let definition = structure_definition(structure);
        out.push_str(&definition);
        definitions.push((structure.name.clone(), definition));
    }
    if uses_machine_instruction(ir, |instruction| {
        matches!(
            instruction,
            MachineInstruction::Cpuid
                | MachineInstruction::Xgetbv
                | MachineInstruction::Rdtsc
                | MachineInstruction::Rdtscp
                | MachineInstruction::ReadFlags
                | MachineInstruction::WriteFlags
        )
    }) {
        out.push_str(&super::prelude::section(
            "#include <cpuid.h>\n\n#include <x86intrin.h>\n\n",
        ));
    }
    let prototypes_at = out.len();
    if uses_machine_instruction(ir, |instruction| {
        matches!(instruction, MachineInstruction::Xgetbv)
    }) {
        out.push_str("__attribute__((target(\"xsave\")))\n");
    }
    out.push_str(&definition_heading(
        ir,
        symbols,
        &name,
        results,
        logical,
        &mut call_reserved,
    ));
    let decls = locals.declarations;
    // The body is rendered first so only slots it names get declared.
    let mut body = render_body(
        ir,
        &mut nodes,
        &mut ctx,
        &decls,
        &variable_types,
        &vector_groups,
    );
    let shared_call_values = ctx.call_outputs.shared_declaration(&mut body);
    // A function whose address the body takes is declared ahead of it,
    // with no type known for it.
    let own = sanitize(&name);
    let stack_name = velk_ir::ir::reg_name(ir.isa, stack_pointer(ir.isa), 64);
    if velk_arch::arch::pointer_bytes(ir.isa) == 4 {
        super::frame_registers::drop_unused_adjustments(&mut body, &stack_name);
    }
    let mentions = variables::Mentions::new(&body);
    let code_names: rustc_hash::FxHashSet<&str> = code_names(&body).collect();
    let segment_bases: Vec<_> = segment_bases
        .iter()
        .filter(|(_, _, _, snapshot)| code_names.contains(snapshot.as_str()))
        .collect();
    let stack_provider = (!ctx.names.contains_key(&stack_pointer(ir.isa))
        && mentions.contains(&stack_name))
    .then(|| vacant_name("velk_entry_stack_pointer", &mut call_reserved));
    let mut prototypes = prototypes::callees(&prototypes::Input {
        ir,
        symbols,
        own: &own,
        body: &body,
        mentions: &mentions,
        code_names: &code_names,
        taken: &ctx.taken.borrow(),
        call_returns_used: &ctx.call_returns_used.borrow(),
    });
    prototypes.push_str(&provider_prototypes(
        &Providers {
            stack: stack_provider.as_deref(),
            caller_argument: caller_argument.as_ref(),
            exceptions: &exception_providers,
            segment_bases: &segment_bases,
            return_slot: return_slot.as_deref(),
        },
        &ctx,
        &mentions,
        &code_names,
    ));
    out.insert_str(prototypes_at, &super::prelude::section(&prototypes));
    let tables = ctx.virtual_tables.declarations(&body);
    out.insert_str(prototypes_at, &tables);
    out.insert_str(
        prototypes_at,
        &super::prelude::section(&super::results::definitions(
            ir,
            results,
            |address| {
                let name = symbols.function_name(address);
                code_names.contains(name.as_str())
            },
            ctx.call_outputs
                .site_results()
                .filter(|count| body.contains(&super::results::type_name(*count))),
        )),
    );
    let declarations::Declarations {
        text: mut declarations,
        candidates,
    } = declarations::emit(declarations::Input {
        ir,
        ctx: &ctx,
        mentions: &mentions,
        variadic,
        logical,
        incoming,
        stack_provider: stack_provider.as_deref(),
        stack_name: &stack_name,
        caller_argument: caller_argument.as_ref(),
        segment_bases: &segment_bases,
        machine: &machine,
        float_entries: &float_entries,
        shared_call_values: shared_call_values.as_deref(),
        go_groups: &go_groups,
        vector_groups: &vector_groups,
        variable_types: &variable_types,
        decls: &decls,
    });
    let mut initialized =
        super::initializers::fold(&mut declarations, &body, candidates.into_iter(), placement);
    for group in &vector_groups {
        initialized = initialized.replace(
            &format!("struct velk_vector {} = (struct velk_vector){{", group.name),
            &format!("struct velk_vector {} = {{", group.name),
        );
    }
    if declarations.trim().is_empty() {
        declarations.clear();
    }
    out.push_str(&declarations);
    out.push_str(&initialized);
    out.push_str("}\n");
    let mut out = drop_unused_structures(out, definitions);
    let globals = ctx.globals.finish(&body, &mut out);
    out.insert_str(definitions_at, &super::prelude::section(&globals));
    let debug = debug_definitions(ir, &out, &ctx.arrays, &symbols.user_definitions);
    out.insert_str(definitions_at, &debug);
    if vector_groups
        .iter()
        .any(|group| mentions.contains(&group.name))
    {
        out.insert_str(
            0,
            &super::prelude::section(super::vector_helpers::VALUE_DEFINITION),
        );
    }
    out.insert_str(0, &super::support::definitions(&out));
    let rendered = Rendered {
        inline_functions: ctx.inline_functions.take(),
        code: super::prelude::combine(&if variadic.is_some() {
            format!("{}{out}", super::prelude::section("#include <stdarg.h>\n"))
        } else {
            out
        }),
        segment_bases: segment_bases
            .into_iter()
            .map(|(segment, _, provider, _)| SegmentBaseRead {
                segment: *segment,
                provider: provider.clone(),
            })
            .collect(),
    };
    #[cfg(test)]
    super::structure::classify::record(&classification.0, &classification.1, &rendered.code);
    rendered
}

/// The text of each referenced string that is not reached through a
/// pointer, by address.
fn referenced_strings(references: &[Reference]) -> HashMap<u64, String> {
    references
        .iter()
        .filter(|reference| reference.pointer.is_none())
        .filter_map(|reference| reference.text.clone().map(|text| (reference.addr, text)))
        .collect()
}

/// Types the registers a landing pad receives as plain 64-bit integers.
fn type_exception_registers(ctx: &mut Ctx<'_>) {
    for index in [velk_ir::ir::EXCEPTION, velk_ir::ir::SELECTOR] {
        ctx.pointer_types.remove(&index);
        ctx.element_types.remove(&index);
        ctx.floats.remove(&index);
        ctx.declared
            .insert(index, declared(&CType::U64, false).expect("an integer"));
    }
}

/// Types the register that holds the incoming stack bytes and records the
/// address of each access into them.
fn bind_incoming_bytes(incoming: &stack_bytes::Plan, ctx: &mut Ctx<'_>) {
    ctx.pointer_types
        .insert(incoming.register, "unsigned char *".to_owned());
    for &(offset, width) in &incoming.accesses {
        let address = render_expr(&incoming.address(offset), ctx);
        ctx.parameter_addresses
            .insert((address.clone(), width), address);
    }
}

/// The comments ahead of the definition: its name and address, each
/// reference, and the fields seen through each pointer read as a structure.
fn leading_comments(
    ir: &FunctionIr,
    references: &[Reference],
    name: &str,
    ctx: &Ctx<'_>,
) -> String {
    let mut out = format!("/* velk pseudo-C: {name} @ 0x{:x} */\n", ir.addr);
    for reference in references {
        out.push_str(&format!(
            "/* ref: {} */\n",
            reference.describe().replace("*/", "* /")
        ));
    }
    // A pointer read as one scalar is no structure, and one to a structure
    // the debug info names needs no note of its fields.
    for (access, line) in ir.accesses.iter().zip(ir.access_lines()) {
        if naming::element_pointer(&Expr::reg(access.register, 64), ctx).is_none()
            && !ctx.element_types.get(&access.register).is_some_and(
                |target| matches!(target, CType::Named(name) if name.starts_with("struct ")),
            )
        {
            out.push_str(&format!("/* struct: {line} */\n"));
        }
    }
    out
}

/// Whether the body holds a machine instruction that `wanted` accepts.
fn uses_machine_instruction(
    ir: &FunctionIr,
    wanted: impl Fn(&velk_ir::ir::MachineInstruction) -> bool,
) -> bool {
    ir.blocks
        .iter()
        .flat_map(|block| &block.stmts)
        .any(|stmt| matches!(stmt, Stmt::Machine { instruction, .. } if wanted(instruction)))
}

/// The external functions and objects that stand for machine state the
/// body reads without defining it.
struct Providers<'a> {
    stack: Option<&'a str>,
    caller_argument: Option<&'a super::locals::CallerArgument>,
    exceptions: &'a [(u16, String, String)],
    segment_bases: &'a [&'a (SegmentBase, u16, String, String)],
    return_slot: Option<&'a str>,
}

/// A declaration for each provider the body names.
fn provider_prototypes(
    providers: &Providers<'_>,
    ctx: &Ctx<'_>,
    mentions: &variables::Mentions<'_>,
    code_names: &rustc_hash::FxHashSet<&str>,
) -> String {
    let mut prototypes = String::new();
    if let Some(provider) = providers.stack {
        prototypes.push_str(&format!(
            "uint64_t {provider}(void); /* target entry stack pointer */\n"
        ));
    }
    if let Some(argument) = providers.caller_argument
        && mentions.contains(&argument.name)
    {
        prototypes.push_str(&format!(
            "extern uint8_t *{}; /* entry stack offset: 0x{:x} */\n",
            argument.provider, argument.offset
        ));
    }
    for (_, _, provider) in providers.exceptions {
        if code_names.contains(provider.as_str()) {
            prototypes.push_str(&format!("uint64_t {provider}(void);\n"));
        }
    }
    let provider = &ctx.call_outputs.dynamic_target;
    if !provider.is_empty() && code_names.contains(provider.as_str()) {
        prototypes.push_str(&format!("uint64_t {provider}(void);\n"));
    }
    if code_names.contains(ctx.jump_provider.as_str()) {
        prototypes.push_str(&format!("uint64_t {}(uint64_t);\n", ctx.jump_provider));
    }
    for (_, _, provider, _) in providers.segment_bases {
        prototypes.push_str(&format!("uint64_t {provider}(void);\n"));
    }
    if let Some(provider) = providers
        .return_slot
        .filter(|provider| code_names.contains(provider))
    {
        prototypes.push_str(&format!(
            "uint64_t *{provider}(void); /* target frame's return-address slot */\n"
        ));
    }
    prototypes
}

fn render_body(
    ir: &FunctionIr,
    nodes: &mut Vec<Node>,
    ctx: &mut Ctx<'_>,
    decls: &[super::locals::Local],
    variable_types: &std::collections::BTreeMap<u16, CType>,
    vector_groups: &[super::vector_values::Group],
) -> String {
    if let Some(body) = super::string_functions::render(nodes, ctx) {
        if ctx.symbols.addresses {
            return super::addresses::summary_returns(&body, ir);
        }
        return body;
    }
    let mut body = String::new();
    // A function that returns nothing needs no return at its end, unless a
    // label stands before it.
    if ctx.void_return
        && matches!(nodes.last(), Some(Node::Stmt(Stmt::Ret { .. })))
        && !matches!(nodes.iter().rev().nth(1), Some(Node::Label(_)))
    {
        nodes.pop();
    }
    ctx.read_once = calls::read_once(nodes);
    {
        let _kept = ctx.memo.keep();
        render_nodes(nodes, 1, &mut body, ctx);
    }
    let mut folded = nodes.clone();
    if super::locals::fold_values(ir, &mut folded, ctx) {
        let original_functions = ctx.inline_functions.take();
        let mut candidate = String::new();
        ctx.read_once = calls::read_once(&folded);
        {
            let _kept = ctx.memo.keep();
            render_nodes(&folded, 1, &mut candidate, ctx);
        }
        if super::cost::casts(&candidate) <= super::cost::casts(&body)
            && candidate.lines().count() <= body.lines().count()
            && candidate.matches("goto ").count() <= body.matches("goto ").count()
        {
            body = candidate;
        } else {
            ctx.inline_functions.replace(original_functions);
            ctx.read_once = calls::read_once(nodes);
        }
    }
    super::initializers::drop_unused_constants(
        &mut body,
        decls
            .iter()
            .filter(|local| local.size == 0 && local.fields.is_empty() && local.views.is_empty())
            .map(|local| local.name.clone())
            .chain(variable_types.iter().filter_map(|(index, ty)| {
                if ty.integer().is_none()
                    || matches!(ty, CType::Named(name)
                        if name.split_whitespace().any(|word| word == "volatile"))
                {
                    return None;
                }
                Some(ctx.register(*index, 64))
            })),
    );
    if !vector_groups.is_empty() {
        body = super::vector_values::whole_writes(&body, vector_groups);
    }
    body
}

pub fn code_mentions(text: &str, name: &str) -> bool {
    code_names(text).any(|identifier| identifier == name)
}

pub(super) fn code_names(text: &str) -> impl Iterator<Item = &str> {
    let bytes = text.as_bytes();
    let mut at = 0;
    let mut member = false;
    std::iter::from_fn(move || {
        while at < bytes.len() {
            if bytes[at..].starts_with(b"//") {
                while at < bytes.len() && bytes[at] != b'\n' {
                    at += 1;
                }
            } else if bytes[at..].starts_with(b"/*") {
                at += 2;
                while at < bytes.len() && !bytes[at..].starts_with(b"*/") {
                    at += 1;
                }
                at = (at + 2).min(bytes.len());
            } else if matches!(bytes[at], b'\'' | b'"') {
                member = false;
                let quote = bytes[at];
                at += 1;
                while at < bytes.len() {
                    let next = bytes[at];
                    at += 1;
                    if next == b'\\' {
                        at = (at + 1).min(bytes.len());
                    } else if next == quote {
                        break;
                    }
                }
            } else if bytes[at..].starts_with(b"->") {
                member = true;
                at += 2;
            } else if bytes[at].is_ascii_alphabetic() || bytes[at] == b'_' {
                let start = at;
                while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_') {
                    at += 1;
                }
                let is_member = member;
                member = false;
                if !is_member {
                    return Some(&text[start..at]);
                }
            } else {
                if !bytes[at].is_ascii_whitespace() {
                    member = bytes[at] == b'.';
                }
                at += 1;
            }
        }
        None
    })
}

fn physical_float_parameters(ir: &mut FunctionIr) -> std::collections::HashSet<u16> {
    let mut captured = std::collections::HashSet::new();
    if !ir.params.iter().any(|param| {
        param.ty.is_sse_float() && velk_arch::arch::vector_half(ir.isa, param.index).is_some()
    }) {
        return captured;
    }
    let reads = if ir.landing_pads.is_empty() {
        velk_analysis::ssa::entry_demands(ir, &[])
    } else {
        None
    };
    for param in &mut ir.params {
        if velk_arch::arch::vector_half(ir.isa, param.index).is_none() {
            continue;
        }
        let Some(precision) = param.ty.precision() else {
            continue;
        };
        let supplied = velk_ir::ir::semantics::mask(u32::from(precision.bits()));
        if reads
            .as_ref()
            .is_none_or(|reads| reads.get(&param.index).copied().unwrap_or(0) & !supplied != 0)
        {
            param.ty = CType::U64;
        } else if reads
            .as_ref()
            .is_some_and(|reads| reads.contains_key(&param.index))
        {
            captured.insert(param.index);
        }
    }
    captured
}
