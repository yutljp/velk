//! Merging, typing and naming the storage of stack locals.

use super::{
    CType, FrameAccess, FunctionIr, HashMap, Local, MemberIndex, debug, slot_types, ty_width,
};

pub(super) fn declaration_order(
    accesses: &[FrameAccess],
    within: &HashMap<i64, i64>,
    slot_names: &HashMap<i64, Local>,
) -> Vec<i64> {
    let mut order: Vec<i64> = Vec::new();
    for slot in accesses.iter().filter_map(|(slot, ..)| *slot) {
        let slot = within.get(&slot).copied().unwrap_or(slot);
        if slot_names.contains_key(&slot) && !order.contains(&slot) {
            order.push(slot);
        }
    }
    order
}

pub(super) fn name_fields(slot_names: &mut HashMap<i64, Local>) {
    for local in slot_names.values_mut() {
        for field in &mut local.fields {
            field.name = if field.name.starts_with('[') {
                format!("{}{}", local.name, field.name)
            } else {
                format!("{}.{}", local.name, field.name)
            };
            for view in &mut field.views {
                view.name = format!("{}.{}", field.name, view.name);
            }
        }
    }
}

pub(super) fn merge_overlapping_slots(
    slot_names: &mut HashMap<i64, Local>,
    sign_loads: &std::collections::HashSet<i64>,
    zero_loads: &std::collections::HashSet<i64>,
) -> HashMap<i64, i64> {
    // An untyped address still needs scalar storage when no extent is known.
    for local in slot_names.values_mut() {
        if local.width == 0 {
            local.width = if local.size > 0 { 1 } else { 8 };
        }
        // Only a load's extension says how the value is signed: one of 32
        // bits or fewer that no load extends with its sign is read whole
        // without one.
        local.signed = if local.width <= 4 {
            sign_loads.contains(&local.slot)
        } else {
            !zero_loads.contains(&local.slot)
        };
    }
    let mut ordered: Vec<_> = slot_names.keys().copied().collect();
    ordered.sort_unstable();
    let mut outer: Option<i64> = None;
    for slot in ordered {
        if let Some(start) = outer {
            let end = start.saturating_add(
                slot_names[&start]
                    .size
                    .max(i64::from(slot_names[&start].width)),
            );
            if slot < end {
                let next_end = slot.saturating_add(
                    slot_names[&slot]
                        .size
                        .max(i64::from(slot_names[&slot].width)),
                );
                if (next_end > end || slot_names[&start].size > 0 || slot_names[&slot].size > 0)
                    && let Some(local) = slot_names.get_mut(&start)
                {
                    local.size = end.max(next_end).saturating_sub(start);
                }
                continue;
            }
        }
        outer = Some(slot);
    }
    // A slot that lies within a wider local is part of it: as a local of its
    // own, the wider one would not see what is written there.
    let within: HashMap<i64, i64> = slot_names
        .keys()
        .filter_map(|inner| {
            let end = inner.saturating_add(
                slot_names[inner]
                    .size
                    .max(i64::from(slot_names[inner].width)),
            );
            slot_names
                .values()
                .filter(|outer| {
                    outer.slot < *inner
                        && end
                            <= outer
                                .slot
                                .saturating_add(outer.size.max(i64::from(outer.width)))
                })
                .map(|outer| outer.slot)
                .min()
                .map(|outer| (*inner, outer))
        })
        .collect();
    within
}

pub(super) fn type_storage(
    ir: &FunctionIr,
    sp: u16,
    frames: &[Option<i64>],
    variables: &std::collections::BTreeMap<u16, CType>,
    symbols: &super::super::Symbols,
    slot_names: &mut HashMap<i64, Local>,
) {
    let (mut types, signs, points_to) = slot_types(ir, sp, frames, variables, symbols);
    // A local holding another's address points at what that one holds.
    for (slot, target) in points_to {
        let Some(target) = slot_names.get(&target) else {
            continue;
        };
        let element = target
            .ty
            .clone()
            .unwrap_or_else(|| CType::int(target.width, target.signed));
        types.entry(slot).or_insert(CType::pointer_to(element));
    }
    for (slot, ty) in types {
        if let Some(local) = slot_names.get_mut(&slot)
            && ty_width(&ty) == Some(local.width)
        {
            local.ty = Some(ty);
        }
    }
    // A signed operation on a local makes it signed, and an unsigned one
    // unsigned unless a signed one reads it too.
    for (slot, signed) in signs {
        if let Some(local) = slot_names.get_mut(&slot) {
            local.signed = signed;
        }
    }
}

pub(super) fn name_storage(
    ir: &FunctionIr,
    symbols: &super::super::Symbols,
    roles: &super::super::naming::roles::Roles,
    accesses: &[FrameAccess],
    order: &[i64],
    slot_names: &mut HashMap<i64, Local>,
    reserved: &mut super::super::names::Names<'_>,
) {
    for (number, slot) in order.iter().enumerate() {
        if let Some(local) = slot_names.get_mut(slot) {
            local.name = format!("local_{number}");
        }
    }
    for local in slot_names.values_mut() {
        if local.size > 0 {
            local.ty = None;
        }
    }
    let mut debug_slots = debug::apply(ir, symbols, slot_names, accesses);
    for ((function, offset), name) in &symbols.stack_names {
        if *function != ir.addr {
            continue;
        }
        if let Some(local) = slot_names.get_mut(offset) {
            local.name = super::super::vacant_name(name, reserved);
            debug_slots.insert(*offset);
        } else {
            for local in slot_names.values_mut() {
                if let Some(field) = local.fields.iter_mut().find(|field| field.slot == *offset) {
                    field.name = super::super::vacant_name(name, reserved);
                    debug_slots.insert(local.slot);
                }
            }
        }
    }
    for ((function, offset), ty) in &symbols.stack_types {
        if *function != ir.addr {
            continue;
        }
        if let Some(local) = slot_names.get_mut(offset) {
            local.ty = Some(ty.clone());
            local.signed = ty.integer().is_some_and(|(_, signed)| signed);
        } else {
            for local in slot_names.values_mut() {
                if let Some(field) = local.fields.iter_mut().find(|field| field.slot == *offset) {
                    field.ty = Some(ty.clone());
                    field.signed = ty.integer().is_some_and(|(_, signed)| signed);
                }
            }
        }
    }
    reserved.extend(slot_names.values().map(|local| local.name.clone()));
    for slot in order {
        if debug_slots.contains(slot) {
            continue;
        }
        let role = accesses
            .iter()
            .filter(|(at, ..)| at == &Some(*slot))
            .find_map(|(_, address, ..)| roles.slot(address));
        if let Some(local) = slot_names.get_mut(slot)
            && local.fields.is_empty()
            && local.size == 0
            && let Some(role) = role
        {
            local.name = super::super::vacant_name(role, reserved);
        }
    }
}

/// The field of the region at `outer` that the overlapping accesses `group`
/// (slot and width, sorted) make: a plain one for a single access, or a
/// union whose members are the accesses' views of one aligned cell.
pub(super) fn region_field(
    outer: i64,
    group: &[(i64, u8)],
    slot_names: &HashMap<i64, Local>,
    accesses: &[FrameAccess],
) -> Option<Local> {
    let Some(&(start, _)) = group.first() else {
        return None;
    };
    let name = format!("f_{:x}", start.saturating_sub(outer));
    if let [(slot, width)] = group {
        let Some(local) = slot_names.get(slot) else {
            return None;
        };
        if !matches!(width, 1 | 2 | 4 | 8) {
            return None;
        }
        return Some(Local {
            name,
            slot: *slot,
            width: *width,
            size: 0,
            signed: local.signed,
            ty: local.ty.clone(),
            fields: Vec::new(),
            views: Vec::new(),
        });
    }
    let Some(stop) = group
        .iter()
        .map(|(slot, width)| slot.saturating_add(i64::from(*width)))
        .max()
    else {
        return None;
    };
    let relative: Vec<(i64, u8)> = group
        .iter()
        .map(|(slot, width)| (slot.saturating_sub(outer), *width))
        .collect();
    let Some(cell) = velk_types::types::unions::cell(&relative) else {
        let Ok(span) = u8::try_from(stop - start) else {
            return None;
        };
        return layered_field(outer, group, span, slot_names, accesses);
    };
    // One member per width, signed when a load of that width extends a
    // sign; an array of them when one is read past the cell's start.
    let signed = |width: u8| {
        if width == 8 {
            return slot_names
                .get(&start)
                .is_none_or(|local| local.width != 8 || local.signed);
        }
        accesses.iter().any(|(slot, _, at, sign)| {
            *at == width
                && *sign == Some(true)
                && slot.is_some_and(|slot| slot >= start && slot < stop)
        })
    };
    let views = group
        .iter()
        .map(|(slot, width)| {
            let signed = signed(*width);
            let indexed = group
                .iter()
                .any(|(other, size)| size == width && *other != start);
            let name = velk_types::types::unions::member(
                *width,
                signed,
                slot - start,
                if indexed {
                    MemberIndex::Array
                } else {
                    MemberIndex::Scalar
                },
            );
            Local {
                name,
                slot: *slot,
                width: *width,
                size: 0,
                signed,
                ty: None,
                fields: Vec::new(),
                views: Vec::new(),
            }
        })
        .collect();
    Some(Local {
        name,
        slot: start,
        width: cell,
        size: 0,
        signed: false,
        ty: None,
        fields: Vec::new(),
        views,
    })
}

/// The union for overlapping accesses that fill no aligned cell, as a copy
/// of a few bytes through two overlapping moves does: each layer of
/// accesses that do not overlap one another is a packed structure in it,
/// whose fields are named by their offsets in the region.
pub(super) fn layered_field(
    outer: i64,
    group: &[(i64, u8)],
    span: u8,
    slot_names: &HashMap<i64, Local>,
    accesses: &[FrameAccess],
) -> Option<Local> {
    let Some(&(start, _)) = group.first() else {
        return None;
    };
    if group
        .iter()
        .any(|(_, width)| !matches!(width, 1 | 2 | 4 | 8))
    {
        return None;
    }
    let mut ends: Vec<i64> = Vec::new();
    let mut views = Vec::new();
    for (slot, width) in group {
        let end = slot.saturating_add(i64::from(*width));
        let layer = match ends.iter().position(|last| *last <= *slot) {
            Some(layer) => {
                ends[layer] = end;
                layer
            }
            None => {
                ends.push(end);
                ends.len() - 1
            }
        };
        let signed = match slot_names.get(slot) {
            Some(local) if local.width == *width => local.signed,
            _ => accesses.iter().any(|(at, _, size, sign)| {
                *at == Some(*slot) && size == width && *sign == Some(true)
            }),
        };
        views.push(Local {
            name: format!("s{layer}.f_{:x}", slot.saturating_sub(outer)),
            slot: *slot,
            width: *width,
            size: 0,
            signed,
            ty: None,
            fields: Vec::new(),
            views: Vec::new(),
        });
    }
    Some(Local {
        name: format!("f_{:x}", start.saturating_sub(outer)),
        slot: start,
        width: span,
        size: 0,
        signed: false,
        ty: None,
        fields: Vec::new(),
        views,
    })
}
