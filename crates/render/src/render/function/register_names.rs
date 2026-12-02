//! The names the registers and providers of one function go by.

use super::{
    CType, FunctionIr, FunctionSymbols, HashMap, Locals, SegmentBase, Stmt, abi, declared, expr,
    naming, sanitize, stack_bytes,
};
use crate::render::names::{vacant_name, variable_name};

/// Gives the logical parameters names that no local, machine register or
/// type of the function already uses.
pub(super) fn resolve_logical_names(
    logical: &mut abi::Plan,
    ir: &FunctionIr,
    locals: &Locals,
    variable_types: &std::collections::BTreeMap<u16, CType>,
) {
    let params: std::collections::HashSet<_> = ir.params.iter().map(|param| param.index).collect();
    let mut reserved: std::collections::HashSet<String> = locals
        .declarations
        .iter()
        .flat_map(|local| local.named())
        .map(|local| local.name.clone())
        .collect();
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        let (writes, reads) = velk_ir::ir::visit::statement_registers(stmt);
        for register in writes
            .into_iter()
            .chain(reads)
            .filter(|register| !params.contains(register))
        {
            reserved.insert(velk_ir::ir::reg_name(ir.isa, register, 64));
            reserved.insert(velk_ir::ir::reg_name(ir.isa, register, 32));
        }
    }
    logical.resolve_names(
        reserved,
        variable_types
            .values()
            .chain(
                locals
                    .declarations
                    .iter()
                    .flat_map(|local| local.named())
                    .filter_map(|local| local.ty.as_ref()),
            )
            .chain(ir.members.iter().map(|member| &member.ty))
            .chain(std::iter::once(&ir.ret_type))
            .map(ToString::to_string),
    );
}

/// Names the pointer to the incoming stack bytes so that it collides with
/// no symbol, parameter, local, register or type name.
pub(super) fn name_incoming_bytes(
    incoming: &mut stack_bytes::Plan,
    ir: &FunctionIr,
    symbols: &FunctionSymbols<'_>,
    locals: &Locals,
    variable_types: &std::collections::BTreeMap<u16, CType>,
) {
    let mut reserved = super::super::names::Names::over(
        [
            &symbols.shared().functions,
            &symbols.shared().import_slots,
            &symbols.shared().data,
            &symbols.reserved_names,
        ],
        ir.params
            .iter()
            .map(|param| param.name.clone())
            .chain(ir.stack_params.iter().map(|param| param.name.clone()))
            .chain(
                locals
                    .declarations
                    .iter()
                    .flat_map(|local| local.named())
                    .map(|local| local.name.clone()),
            ),
    );
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        let (writes, reads) = velk_ir::ir::visit::statement_registers(stmt);
        reserved.extend(
            writes
                .into_iter()
                .chain(reads)
                .map(|index| velk_ir::ir::reg_name(ir.isa, index, 64)),
        );
    }
    reserved.insert("__builtin_memcpy".to_owned());
    if let Some(name) = &ir.name {
        reserved.insert(sanitize(name));
    }
    for ty in ir
        .params
        .iter()
        .map(|param| &param.ty)
        .chain(ir.stack_params.iter().map(|param| &param.ty))
        .chain(variable_types.values())
        .chain(
            locals
                .declarations
                .iter()
                .flat_map(|local| local.named())
                .filter_map(|local| local.ty.as_ref()),
        )
        .chain(ir.members.iter().map(|member| &member.ty))
        .chain(std::iter::once(&ir.ret_type))
    {
        reserved.extend(
            ty.to_string()
                .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
                .filter(|part| !part.is_empty())
                .map(str::to_owned),
        );
    }
    incoming.name = vacant_name("incoming_bytes", &mut reserved);
}

pub(super) fn type_reservations(
    ir: &FunctionIr,
    variable_types: &std::collections::BTreeMap<u16, CType>,
    locals: &Locals,
) -> Vec<String> {
    let mut reserved = Vec::new();
    for ty in ir
        .params
        .iter()
        .map(|param| &param.ty)
        .chain(ir.stack_params.iter().map(|param| &param.ty))
        .chain(variable_types.values())
        .chain(
            locals
                .declarations
                .iter()
                .flat_map(|local| local.named())
                .filter_map(|local| local.ty.as_ref()),
        )
        .chain(std::iter::once(&ir.ret_type))
    {
        reserved.extend(
            ty.to_string()
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .filter(|name| !name.is_empty())
                .map(str::to_owned),
        );
    }
    reserved
}

/// The names the project gives to variables of this function that have a
/// type and no name yet.
pub(super) fn project_names(
    ir: &FunctionIr,
    symbols: &FunctionSymbols<'_>,
    variable_types: &std::collections::BTreeMap<u16, CType>,
    names: &HashMap<u16, &str>,
    reserved: &mut impl super::super::names::Taken,
) -> Vec<(u16, String)> {
    symbols
        .variable_names
        .iter()
        .filter(|((addr, index), _)| {
            *addr == ir.addr && variable_types.contains_key(index) && !names.contains_key(index)
        })
        .map(|((_, index), name)| (*index, vacant_name(name, reserved)))
        .collect()
}

/// A name for each typed variable that has none yet and whose use in the
/// body suggests one.
pub(super) fn role_names(
    roles: &naming::roles::Roles,
    variable_types: &std::collections::BTreeMap<u16, CType>,
    names: &HashMap<u16, &str>,
    reserved: &mut impl super::super::names::Taken,
) -> Vec<(u16, String)> {
    variable_types
        .keys()
        .copied()
        .filter(|index| !names.contains_key(index))
        .filter_map(|index| {
            roles
                .register(index)
                .map(|role| (index, vacant_name(role, reserved)))
        })
        .collect()
}

/// Names the external function that stands for the frame's return-address
/// slot, under the conventions whose bodies may address that slot.
pub(super) fn return_slot_provider(
    ir: &FunctionIr,
    shared: [&std::collections::HashSet<String>; 4],
    reserved: &mut Vec<String>,
) -> Option<String> {
    if ir.isa != velk_base::target::Isa::X86_64
        || !matches!(
            ir.convention,
            velk_types::types::Convention::GoAmd64
                | velk_types::types::Convention::GoAbi0
                | velk_types::types::Convention::Win64
        )
    {
        return None;
    }
    let mut used = super::super::names::Names::over(shared, reserved.iter().cloned());
    let provider = vacant_name("velk_return_address_slot", &mut used);
    reserved.push(provider.clone());
    Some(provider)
}

/// For each register a landing pad receives: its index, the call that
/// reads it in the body, and the name of the external function called.
pub(super) fn exception_providers(
    reserved: &mut impl super::super::names::Taken,
) -> Vec<(u16, String, String)> {
    [
        (velk_ir::ir::EXCEPTION, "velk_exception_value"),
        (velk_ir::ir::SELECTOR, "velk_exception_selector"),
    ]
    .into_iter()
    .map(|(index, base)| {
        let provider = vacant_name(base, reserved);
        (index, format!("{provider}()"), provider)
    })
    .collect()
}

/// The names the parameters and the plans for the entry storage give to
/// registers.
pub(super) fn entry_names<'a>(
    ir: &'a FunctionIr,
    incoming: Option<&'a stack_bytes::Plan>,
    logical: Option<&'a abi::Plan>,
) -> HashMap<u16, &'a str> {
    let mut names: HashMap<u16, &str> = ir
        .params
        .iter()
        .filter(|param| {
            !(param.ty.is_sse_float()
                && velk_arch::arch::vector_half(ir.isa, param.index).is_some())
        })
        .map(|param| (param.index, param.name.as_str()))
        .collect();
    if let Some(incoming) = incoming {
        names.insert(incoming.register, &incoming.name);
    }
    if let Some(logical) = logical {
        for capture in &logical.captures {
            if let Some(direct) = &capture.direct {
                names.insert(capture.register, direct);
            }
        }
    }
    names
}

/// The names a new variable of the function may not take: those of its
/// parameters, locals and registers, its own name and the words of its types.
pub(super) fn variable_reservations<'a>(
    ir: &FunctionIr,
    symbols: &'a FunctionSymbols<'_>,
    names: &HashMap<u16, &str>,
    locals: &Locals,
    variable_types: &std::collections::BTreeMap<u16, CType>,
    logical: Option<&abi::Plan>,
) -> super::super::names::Names<'a> {
    let mut machine_reserved = super::super::names::Names::over(
        [
            &symbols.reserved_names,
            &symbols.shared().functions,
            &symbols.shared().import_slots,
            &symbols.shared().data,
        ],
        names
            .values()
            .map(|name| (*name).to_owned())
            .chain(ir.params.iter().map(|param| param.name.clone()))
            .chain(
                locals
                    .declarations
                    .iter()
                    .flat_map(|local| local.named())
                    .map(|local| local.name.clone()),
            )
            .chain(ir.stack_params.iter().map(|param| param.name.clone()))
            .chain(
                variable_types
                    .keys()
                    .map(|index| velk_ir::ir::reg_name(ir.isa, *index, 64)),
            ),
    );
    if let Some(logical) = logical {
        machine_reserved.extend(logical.reserved_names());
    }
    machine_reserved.insert(sanitize(
        &symbols
            .functions
            .get(&ir.addr)
            .cloned()
            .or_else(|| ir.name.clone())
            .unwrap_or_else(|| format!("sub_{:x}", ir.addr)),
    ));
    machine_reserved.extend(type_reservations(ir, variable_types, locals));
    machine_reserved
}

/// The source names of the variables that are the only one held in a
/// register the debug information names once.
pub(super) fn debug_register_names(
    ir: &FunctionIr,
    variable_types: &std::collections::BTreeMap<u16, CType>,
    names: &HashMap<u16, &str>,
    machine_reserved: &mut super::super::names::Names<'_>,
) -> Vec<(u16, String)> {
    let mut debug_names = Vec::new();
    for (register, source_name) in &ir.debug_registers {
        if ir.params.iter().any(|param| param.index == *register) {
            continue;
        }
        if ir
            .debug_registers
            .iter()
            .filter(|(other, _)| other == register)
            .count()
            != 1
        {
            continue;
        }
        let mut candidates = variable_types.keys().copied().filter(|index| {
            ir.variable_registers.get(index) == Some(register) && !names.contains_key(index)
        });
        let Some(index) = candidates.next() else {
            continue;
        };
        if candidates.next().is_some() {
            continue;
        }
        let base = if velk_types::types::reserved_identifier(source_name) {
            format!("{source_name}_2")
        } else {
            source_name.clone()
        };
        debug_names.push((index, vacant_name(&base, machine_reserved)));
    }
    debug_names
}

/// Names each machine register the body uses that has no name yet.
pub(super) fn machine_names(
    ir: &FunctionIr,
    symbols: &FunctionSymbols<'_>,
    roles: &naming::roles::Roles,
    used_registers: std::collections::BTreeSet<u16>,
    names: &HashMap<u16, &str>,
    machine_reserved: &mut super::super::names::Names<'_>,
) -> Vec<(u16, String)> {
    used_registers
        .into_iter()
        .filter(|index| !names.contains_key(index))
        .map(|index| {
            let name = if let Some(name) = symbols.variable_names.get(&(ir.addr, index)) {
                vacant_name(name, machine_reserved)
            } else if (index == 14 && ir.convention == velk_types::types::Convention::GoAmd64)
                || (index == 28 && ir.convention == velk_types::types::Convention::GoArm64)
            {
                vacant_name("g", machine_reserved)
            } else if let Some(role) = roles.register(index) {
                vacant_name(role, machine_reserved)
            } else {
                variable_name(machine_reserved)
            };
            (index, name)
        })
        .collect()
}

/// The names used inside the function that a global or a call value may
/// not take: its variables, locals, callees without a name of their own,
/// its own name and the words of its types.
pub(super) fn function_reservations(
    ir: &FunctionIr,
    symbols: &FunctionSymbols<'_>,
    names: &HashMap<u16, &str>,
    locals: &Locals,
    variable_types: &std::collections::BTreeMap<u16, CType>,
    logical: Option<&abi::Plan>,
) -> Vec<String> {
    let mut reserved: Vec<String> = names
        .values()
        .map(|name| (*name).to_owned())
        .chain(
            locals
                .declarations
                .iter()
                .flat_map(|local| local.named())
                .map(|local| local.name.clone()),
        )
        .chain(ir.stack_params.iter().map(|param| param.name.clone()))
        .chain(
            variable_types
                .keys()
                .map(|index| velk_ir::ir::reg_name(ir.isa, *index, 64)),
        )
        .collect();
    if let Some(logical) = logical {
        reserved.extend(logical.reserved_names());
    }
    reserved.push(sanitize(
        &symbols
            .functions
            .get(&ir.addr)
            .cloned()
            .or_else(|| ir.name.clone())
            .unwrap_or_else(|| format!("sub_{:x}", ir.addr)),
    ));
    reserved.extend(ir.blocks.iter().flat_map(|block| &block.stmts).filter_map(
        |stmt| match stmt {
            Stmt::Call {
                target: Some(target),
                through: None,
                ..
            } if !symbols.functions.contains_key(target) => Some(format!("sub_{target:x}")),
            _ => None,
        },
    ));
    reserved.extend(type_reservations(ir, variable_types, locals));
    reserved
}

/// Names a provider and a variable for each x86 segment base the body
/// reads, and declares the register that holds it.
pub(super) fn name_segment_bases(
    ir: &FunctionIr,
    names: &HashMap<u16, &str>,
    shared: [&std::collections::HashSet<String>; 4],
    reserved: &mut Vec<String>,
    declared_registers: &mut HashMap<u16, expr::Declared>,
) -> Vec<(SegmentBase, u16, String, String)> {
    let mut reads = std::collections::HashSet::new();
    if matches!(
        ir.isa,
        velk_base::target::Isa::X86_64 | velk_base::target::Isa::I386
    ) {
        for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
            for value in stmt.operands() {
                velk_ir::ir::visit::expr_reads(value, &mut reads);
            }
        }
    }
    let needed: Vec<_> = [
        (SegmentBase::Fs, velk_arch::arch::x86::FS_BASE, "fs"),
        (SegmentBase::Gs, velk_arch::arch::x86::GS_BASE, "gs"),
    ]
    .into_iter()
    .filter(|(_, index, _)| reads.contains(index) && !names.contains_key(index))
    .collect();
    let mut segment_bases = Vec::new();
    if !needed.is_empty() {
        let mut segment_reserved =
            super::super::names::Names::over(shared, reserved.iter().cloned());
        for (segment, index, base) in needed {
            let provider = vacant_name(&format!("velk_x86_{base}_base"), &mut segment_reserved);
            let snapshot = vacant_name(&format!("{base}_base"), &mut segment_reserved);
            reserved.extend([provider.clone(), snapshot.clone()]);
            declared_registers.insert(index, declared(&CType::U64, false).expect("an integer"));
            segment_bases.push((segment, index, provider, snapshot));
        }
    }
    segment_bases
}
