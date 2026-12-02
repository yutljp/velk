//! Structure and type definitions printed ahead of a function.

use super::{CType, FunctionIr, HashMap, declaration, naming};

/// Removes each structure definition nothing else in `out` names, and
/// sets the others apart as sections.
pub(super) fn drop_unused_structures(
    mut out: String,
    definitions: Vec<(String, String)>,
) -> String {
    // The definition is the one place a structure nothing uses is named.
    for (name, definition) in definitions {
        if out.matches(&format!("struct {name} ")).count() == 1 {
            out = out.replacen(&definition, "", 1);
        } else {
            out = out.replacen(&definition, &super::super::prelude::section(&definition), 1);
        }
    }
    out
}

/// A structure's definition: on one line when short, else a member a line.
pub fn structure_definition(structure: &velk_types::types::Structure) -> String {
    let mut members = Vec::new();
    let mut end = 0;
    for (offset, size, fields) in velk_types::types::unions::cells(&structure.fields) {
        if offset > end {
            members.push(format!("uint8_t gap_0x{end:x}[0x{:x}];", offset - end));
        }
        let name = format!("f_{offset:x}");
        match fields.as_slice() {
            [(_, ty)] => members.push(format!("{};", declaration(ty, &name))),
            _ => members.push(format!(
                "union {{ {} }} {name};",
                velk_types::types::unions::members(
                    u8::try_from(size).unwrap_or(8),
                    &union_views(offset, &fields)
                )
                .join(" ")
            )),
        }
        end = offset.saturating_add(size);
    }
    if let Some(size) = structure.size
        && size > end
    {
        members.push(format!("uint8_t gap_0x{end:x}[0x{:x}];", size - end));
    }
    defined(&format!("struct {}", structure.name), &members)
}

/// The accesses a structure's cell at `start` shares: each field's offset
/// into the cell, width and sign.
pub(super) fn union_views(start: u64, fields: &[(u64, CType)]) -> Vec<(i64, u8, bool)> {
    fields
        .iter()
        .filter_map(|(offset, ty)| {
            let (bits, signed) = ty.integer()?;
            let width = u8::try_from(bits / 8).ok()?;
            let offset = i64::try_from(offset.checked_sub(start)?).ok()?;
            Some((offset, width, signed))
        })
        .collect()
}

pub(super) fn defined(name: &str, members: &[String]) -> String {
    let line = format!("{name} {{ {} }};", members.join(" "));
    if line.len() <= MAX_INLINE_STRUCTURE_LENGTH {
        return format!("{line}\n");
    }
    let mut text = format!("{name} {{\n");
    for member in members {
        text.push_str(&format!("    {member}\n"));
    }
    format!("{text}}};\n")
}

/// The definitions from the debug info that the printed code needs to
/// compile: those reached by member access, held by value, or sized for
/// pointer arithmetic, after those they hold by value in turn.
pub(super) fn debug_definitions(
    ir: &FunctionIr,
    code: &str,
    arrays: &HashMap<String, naming::Layout>,
    user_definitions: &std::collections::HashSet<String>,
) -> String {
    let named = |name: &str| {
        code.match_indices(name).any(|(at, _)| {
            !code[at + name.len()..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        })
    };
    let needed = |definition: &velk_types::types::Definition| {
        named(&definition.name)
            && (definition
                .name
                .strip_prefix("struct ")
                .is_some_and(|name| arrays.contains_key(name))
                || definition.fields.iter().any(|field| {
                    code.contains(&format!("->{field}")) || code.contains(&format!(".{field}"))
                })
                || code
                    .match_indices(&format!("{} ", definition.name))
                    .any(|(at, _)| !code[at + definition.name.len() + 1..].starts_with('*')))
    };
    let mut ordered: Vec<&velk_types::types::Definition> = Vec::new();
    fn place<'a>(
        definition: &'a velk_types::types::Definition,
        all: &'a [velk_types::types::Definition],
        members: &[velk_types::types::Member],
        code: &str,
        ordered: &mut Vec<&'a velk_types::types::Definition>,
        visited: &mut std::collections::HashSet<String>,
        depth: usize,
    ) {
        if depth > 8 || !visited.insert(definition.name.clone()) {
            return;
        }
        for inner in &definition.contains {
            if let Some(inner) = all.iter().find(|candidate| candidate.name == *inner) {
                place(inner, all, members, code, ordered, visited, depth + 1);
            }
        }
        for member in members {
            if definition.name.strip_prefix("struct ") != Some(member.structure.as_str())
                || !code.contains(&format!("->{}", member.name))
            {
                continue;
            }
            let Some(name) = velk_prototypes::prototypes::record_name(&member.ty) else {
                continue;
            };
            if let Some(inner) = all.iter().find(|candidate| candidate.name == name) {
                place(inner, all, members, code, ordered, visited, depth + 1);
            }
        }
        ordered.push(definition);
    }
    let mut visited = std::collections::HashSet::new();
    for definition in ir
        .definitions
        .iter()
        .filter(|definition| needed(definition))
    {
        place(
            definition,
            &ir.definitions,
            &ir.members,
            code,
            &mut ordered,
            &mut visited,
            0,
        );
    }
    let mut forwards = Vec::new();
    for definition in &ordered {
        if !definition
            .members
            .iter()
            .any(|member| member.contains("(*"))
        {
            continue;
        }
        for member in &definition.members {
            let words: Vec<&str> = member
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .filter(|word| !word.is_empty())
                .collect();
            for pair in words.windows(2) {
                if matches!(pair[0], "struct" | "union") {
                    forwards.push(format!("{} {};\n", pair[0], pair[1]));
                }
            }
        }
    }
    forwards.sort();
    forwards.dedup();
    let declarations: String = ordered
        .iter()
        .filter(|definition| !user_definitions.contains(&definition.name))
        .map(|definition| {
            let mut members = definition.members.clone();
            if let Some(alignment) = definition.alignment
                && alignment.is_power_of_two()
                && !definition.compatible_profiles.is_empty()
                && let Some(first) = members.first_mut()
            {
                *first = format!("__attribute__((aligned({alignment}))) {first}");
            }
            let text = defined(&definition.name, &members);
            if definition.name.starts_with("struct go_")
                || velk_prototypes::prototypes::is_library_record(definition)
                || code.contains("; /* address: 0x")
            {
                super::super::prelude::section(&format!("{text}\n"))
            } else {
                text
            }
        })
        .collect();
    if forwards.is_empty() {
        declarations
    } else {
        format!(
            "{}{declarations}",
            super::super::prelude::section(&forwards.concat())
        )
    }
}

/// The longest structure definition written on one line.
pub(super) const MAX_INLINE_STRUCTURE_LENGTH: usize = 100;
