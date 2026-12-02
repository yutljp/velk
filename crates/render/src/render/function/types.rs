//! The types of the registers and locals of one function, as the context
//! of its body holds them.

use super::{
    CType, FunctionIr, FunctionSymbols, HashMap, Locals, MemberIndex, Stmt, abi, expr, naming,
    stack_bytes, stack_pointer, union_views,
};

/// Whether C scales arithmetic on a pointer of this type: it points at
/// something wider than a byte.
pub(super) fn scales(ty: &CType) -> bool {
    match ty {
        CType::Pointer(target) => {
            !matches!(target.as_ref(), CType::Void) && ty.pointee_size() != Some(1)
        }
        _ => false,
    }
}

/// How a register that captures an entry value is declared: as its
/// parameter's type, or as a 64-bit integer when it is no parameter.
pub(super) fn capture_declaration(ir: &FunctionIr, register: u16) -> expr::Declared {
    declared(
        &ir.params
            .iter()
            .find(|param| param.index == register)
            .map_or(CType::U64, |param| param.ty.clone()),
        false,
    )
    .expect("an integer")
}

/// The printed type of each parameter and variable that is a pointer.
pub(super) fn register_pointer_types(
    ir: &FunctionIr,
    variable_types: &std::collections::BTreeMap<u16, CType>,
) -> HashMap<u16, String> {
    ir.params
        .iter()
        .map(|param| (param.index, &param.ty))
        .chain(variable_types.iter().map(|(index, ty)| (*index, ty)))
        .filter(|(_, ty)| ty.is_pointer())
        .map(|(index, ty)| (index, ty.to_string().trim_end().to_owned()))
        .collect()
}

/// The types of the variables the body declares, with the types the
/// project sets and without the registers the entry storage plans declare.
pub(super) fn body_variable_types(
    ir: &FunctionIr,
    symbols: &FunctionSymbols<'_>,
    narrow_registers: &std::collections::HashSet<u16>,
    float_return: Option<velk_types::types::Precision>,
    incoming: Option<&stack_bytes::Plan>,
    logical: Option<&abi::Plan>,
) -> std::collections::BTreeMap<u16, CType> {
    let mut variable_types = velk_analysis::analysis::variables::variable_types(
        ir,
        narrow_registers,
        float_return,
        velk_analysis::analysis::variables::MixedAccess::Bytes,
    );
    variable_types.extend(
        symbols
            .variable_types
            .iter()
            .filter(|((addr, _), _)| *addr == ir.addr)
            .map(|((_, index), ty)| (*index, ty.clone())),
    );
    if let Some(incoming) = incoming {
        variable_types.remove(&incoming.register);
    }
    if let Some(logical) = logical {
        for capture in &logical.captures {
            variable_types.remove(&capture.register);
        }
        for pointer in &logical.pointers {
            variable_types.remove(&pointer.register);
        }
    }
    variable_types
}

/// The floating-point parameters that arrive in a register the body
/// never writes, with their names and precisions.
pub(super) fn readonly_floats(
    ir: &FunctionIr,
    float_entries: &std::collections::HashSet<u16>,
    written_registers: &std::collections::HashSet<u16>,
) -> HashMap<u16, (String, velk_types::types::Precision)> {
    ir.params.iter()
        .filter(|param| float_entries.contains(&param.index) && !written_registers.contains(&param.index))
        .filter(|param| matches!(&param.ty, CType::Named(name) if name.split_whitespace().all(|word| matches!(word, "const" | "float" | "double"))))
        .filter_map(|param| param.ty.precision().map(|precision| (param.index, (param.name.clone(), precision))))
        .collect()
}

/// Gives the machine registers that hold integers the width their uses
/// need.
pub(super) fn type_machine_integers(
    ir: &FunctionIr,
    machine: &[(u16, String)],
    written_registers: &std::collections::HashSet<u16>,
    narrow_registers: &std::collections::HashSet<u16>,
    variable_types: &mut std::collections::BTreeMap<u16, CType>,
) {
    // The printer introduces reads of physical call results not present as IR operands.
    let machine_integers = machine
        .iter()
        .map(|(index, _)| *index)
        .filter(|index| {
            written_registers.contains(index)
                && velk_arch::arch::vector_half(ir.isa, *index).is_none()
                && !ir.blocks.iter().flat_map(|block| &block.stmts).any(|stmt| {
                    stmt.call_outputs()
                        .iter()
                        .any(|output| output.register == *index)
                })
        })
        .collect();
    let machine_widths = velk_analysis::analysis::widths::narrow_variables(
        ir,
        &machine_integers,
        narrow_registers,
        &Default::default(),
    );
    for (index, width) in machine_widths {
        variable_types.insert(index, CType::int((width.bits().max(32) / 8) as u8, false));
    }
}

/// The registers typed `float` or `double`, with their precision.
pub(super) fn float_registers(
    ir: &FunctionIr,
    variable_types: &std::collections::BTreeMap<u16, CType>,
) -> HashMap<u16, velk_types::types::Precision> {
    variable_types
        .iter()
        .chain(
            ir.params
                .iter()
                .filter(|param| velk_arch::arch::vector_half(ir.isa, param.index).is_none())
                .map(|param| (&param.index, &param.ty)),
        )
        .filter_map(|(index, ty)| match ty.to_string().as_str() {
            "double" => Some((*index, velk_types::types::Precision::Double)),
            "float" => Some((*index, velk_types::types::Precision::Single)),
            _ => None,
        })
        .collect()
}

/// The size of each structure the function or its debug information
/// defines, by name.
pub(super) fn structure_layouts(ir: &FunctionIr) -> HashMap<String, naming::Layout> {
    let mut arrays: HashMap<String, naming::Layout> = ir
        .structures
        .iter()
        .filter_map(|structure| {
            let Some(size) = structure.size else {
                return None;
            };
            let layout = naming::Layout { size };
            Some((structure.name.clone(), layout))
        })
        .collect();
    super::super::layouts::add_debug(ir, &mut arrays);
    arrays
}

/// The registers typed as pointers whose arithmetic C scales.
pub(super) fn scaled_registers(
    ir: &FunctionIr,
    variable_types: &std::collections::BTreeMap<u16, CType>,
    go_groups: &[super::super::go_values::Group],
) -> std::collections::HashSet<u16> {
    let mut scaled: std::collections::HashSet<u16> = ir
        .params
        .iter()
        .map(|param| (param.index, &param.ty))
        .chain(variable_types.iter().map(|(index, ty)| (*index, ty)))
        .filter(|(_, ty)| scales(ty))
        .map(|(index, _)| index)
        .collect();
    for group in go_groups {
        for (index, _, ty) in &group.fields {
            if !scales(ty) {
                scaled.remove(index);
            }
        }
    }
    scaled
}

/// What each register typed as a pointer points at.
pub(super) fn register_element_types(
    ir: &FunctionIr,
    variable_types: &std::collections::BTreeMap<u16, CType>,
) -> HashMap<u16, CType> {
    ir.params
        .iter()
        .map(|param| (param.index, &param.ty))
        .chain(variable_types.iter().map(|(index, ty)| (*index, ty)))
        .filter_map(|(index, ty)| match ty {
            CType::Pointer(target) => Some((index, target.as_ref().clone())),
            _ => None,
        })
        .collect()
}

/// The names of the parameters, variables and locals typed as pointers
/// to plain `char`.
pub(super) fn plain_char_names(
    ir: &FunctionIr,
    variable_types: &std::collections::BTreeMap<u16, CType>,
    names: &HashMap<u16, &str>,
    locals: &Locals,
) -> std::collections::HashSet<String> {
    // `char` alone, which is neither `signed char` nor `unsigned char`.
    let plain_char = |ty: &CType| match ty {
        CType::Pointer(target) => match target.as_ref() {
            CType::Named(name) => name
                .split_whitespace()
                .filter(|word| !matches!(*word, "const" | "volatile"))
                .eq(["char"]),
            _ => false,
        },
        _ => false,
    };
    let mut plain_chars: std::collections::HashSet<String> = ir
        .params
        .iter()
        .filter(|param| plain_char(&param.ty))
        .map(|param| param.name.clone())
        .collect();
    plain_chars.extend(
        variable_types
            .iter()
            .filter(|(_, ty)| plain_char(ty))
            .map(|(index, _)| match names.get(index) {
                Some(name) => (*name).to_owned(),
                None => velk_ir::ir::reg_name(ir.isa, *index, 64),
            }),
    );
    plain_chars.extend(
        locals
            .declarations
            .iter()
            .flat_map(|local| local.named())
            .filter(|local| local.ty.as_ref().is_some_and(plain_char))
            .map(|local| local.name.clone()),
    );
    plain_chars
}

/// The type of each local that is a pointer, by name.
pub(super) fn local_pointer_types(
    locals: &[super::super::locals::Local],
) -> HashMap<String, String> {
    locals
        .iter()
        .flat_map(|local| local.named())
        .filter_map(|local| {
            let Some(ty) = local.ty.as_ref().filter(|ty| ty.is_pointer()) else {
                return None;
            };
            Some((local.name.clone(), ty.to_string().trim_end().to_owned()))
        })
        .collect()
}

/// What each local that is a pointer points at, by name.
pub(super) fn local_element_types(
    locals: &[super::super::locals::Local],
) -> HashMap<String, CType> {
    locals
        .iter()
        .flat_map(|local| local.named())
        .filter_map(|local| match &local.ty {
            Some(CType::Pointer(target)) => Some((local.name.clone(), target.as_ref().clone())),
            _ => None,
        })
        .collect()
}

/// The names of the locals whose pointer arithmetic C scales.
pub(super) fn scaled_locals(
    locals: &[super::super::locals::Local],
) -> std::collections::HashSet<String> {
    locals
        .iter()
        .flat_map(|local| local.named())
        .filter(|local| local.ty.as_ref().is_some_and(scales))
        .map(|local| local.name.clone())
        .collect()
}

/// The precision of each local typed `float` or `double`, by name.
pub(super) fn local_floats(
    locals: &[super::super::locals::Local],
) -> HashMap<String, velk_types::types::Precision> {
    locals
        .iter()
        .flat_map(|local| local.named())
        .filter_map(|local| {
            let Some(ty) = &local.ty else {
                return None;
            };
            let precision = match ty.to_string().as_str() {
                "double" => velk_types::types::Precision::Double,
                "float" => velk_types::types::Precision::Single,
                _ => return None,
            };
            Some((local.name.clone(), precision))
        })
        .collect()
}

/// The names of the locals that hold signed integers.
pub(super) fn signed_locals(
    locals: &[super::super::locals::Local],
) -> std::collections::HashSet<String> {
    locals
        .iter()
        .flat_map(|local| local.named())
        .filter(|local| match &local.ty {
            Some(ty) => ty.integer().is_some_and(|(_, signed)| signed),
            None => local.signed,
        })
        .map(|local| local.name.clone())
        .collect()
}

pub(super) struct StructureMembers {
    pub(super) members: HashMap<(String, i64), velk_types::types::Member>,
    pub(super) member_views: HashMap<(String, i64), Vec<velk_types::types::Member>>,
}

pub(super) fn structure_members(ir: &FunctionIr) -> StructureMembers {
    // Each field of a recovered structure, and for the fields that share a
    // cell, the union member naming each.
    let mut member_views: HashMap<(String, i64), Vec<velk_types::types::Member>> = HashMap::new();
    let mut members: HashMap<(String, i64), velk_types::types::Member> = ir
        .members
        .iter()
        .cloned()
        .map(|member| ((member.structure.clone(), member.offset), member))
        .collect();
    for structure in &ir.structures {
        for (start, size, fields) in velk_types::types::unions::cells(&structure.fields) {
            let Ok(start) = i64::try_from(start) else {
                continue;
            };
            let name = format!("f_{start:x}");
            if let [(_, ty)] = fields.as_slice() {
                members.insert(
                    (structure.name.clone(), start),
                    velk_types::types::Member {
                        structure: structure.name.clone(),
                        offset: start,
                        name,
                        ty: ty.clone(),
                        width: size,
                    },
                );
                continue;
            }
            let Ok(start_u64) = u64::try_from(start) else {
                continue;
            };
            let views = union_views(start_u64, &fields);
            for (offset, width, signed) in &views {
                let indexed = views
                    .iter()
                    .any(|(other, size, _)| size == width && *other != 0);
                let member = velk_types::types::unions::member(
                    *width,
                    *signed,
                    *offset,
                    if indexed {
                        MemberIndex::Array
                    } else {
                        MemberIndex::Scalar
                    },
                );
                let at = start.saturating_add(*offset);
                member_views
                    .entry((structure.name.clone(), at))
                    .or_default()
                    .push(velk_types::types::Member {
                        structure: structure.name.clone(),
                        offset: at,
                        name: format!("{name}.{member}"),
                        ty: CType::int(*width, *signed),
                        width: u64::from(*width),
                    });
            }
        }
    }
    StructureMembers {
        members,
        member_views,
    }
}

/// The general and vector slots the body reads or writes, except the stack pointer.
pub(super) fn machine_registers(
    ir: &FunctionIr,
) -> (
    std::collections::BTreeSet<u16>,
    std::collections::HashSet<u16>,
) {
    let general = match ir.isa {
        velk_base::target::Isa::I386 => 0..8,
        velk_base::target::Isa::X86_64 => 0..16,
        velk_base::target::Isa::AArch64 => 0..31,
        velk_base::target::Isa::Arm32 => 0..15,
        velk_base::target::Isa::RiscV64 => 0..31,
        velk_base::target::Isa::Mips32 => 0..33,
        velk_base::target::Isa::Unsupported => 0..0,
    };
    let mut used = std::collections::HashSet::new();
    let mut written = std::collections::HashSet::new();
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        written.extend(velk_ir::ir::visit::statement_registers(stmt).0);
        for value in stmt.operands() {
            velk_ir::ir::visit::expr_reads(value, &mut used);
        }
        if let Stmt::Assign { dest, .. } = stmt {
            used.insert(dest.index);
        }
        used.extend(stmt.call_outputs().iter().map(|output| output.dest.index));
    }
    let used = used
        .into_iter()
        .filter(|index| {
            (general.contains(index) || velk_arch::arch::vector_half(ir.isa, *index).is_some())
                && *index != stack_pointer(ir.isa)
        })
        .collect();
    (used, written)
}

/// How each parameter, variable and register named for the body is
/// declared, where its type is an integer or a pointer.
pub(super) fn declared_types(
    ir: &FunctionIr,
    variables: &std::collections::BTreeMap<u16, CType>,
    machine: impl Iterator<Item = u16>,
) -> HashMap<u16, expr::Declared> {
    let mut types: HashMap<u16, expr::Declared> = machine
        .map(|index| (index, declared(&CType::U64, false).expect("an integer")))
        .collect();
    for (index, ty) in variables {
        types.extend(declared(ty, false).map(|declared| (*index, declared)));
    }
    for param in &ir.params {
        types.extend(declared(&param.ty, true).map(|declared| (param.index, declared)));
    }
    types
}

/// How a value of type `ty` is declared, for an integer or a pointer.
pub(super) fn declared(ty: &CType, param: bool) -> Option<expr::Declared> {
    match ty.integer() {
        Some((bits, signed)) => Some(expr::Declared {
            bits,
            signed,
            param,
            integer: true,
        }),
        None => ty.is_pointer().then_some(expr::Declared {
            bits: 64,
            signed: false,
            param,
            integer: false,
        }),
    }
}
