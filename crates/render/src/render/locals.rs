mod accesses;
mod buffers;
mod caller_arguments;
mod copies;
mod debug;
mod indexed;
mod returns;
mod storage;
mod values;

pub(crate) use accesses::offset_local;
use accesses::{FrameAccess, build_regions, frame_accesses, frame_after, stack_arguments};
use buffers::{buffer_extents, indexed_end, indexed_start, lowest_frame};
pub(super) use caller_arguments::CallerArgument;
pub(super) use returns::fold as fold_returns;
use storage::{
    declaration_order, merge_overlapping_slots, name_fields, name_storage, region_field,
    type_storage,
};
pub(super) use values::fold as fold_values;

use std::collections::HashMap;
use velk_arch::arch::stack_pointer;
use velk_types::types::unions::MemberIndex;

use crate::render::expr::Ctx;
use crate::render::expr::render_expr;
use velk_analysis::passes::frame_slots::{Stack, Step, frame_slot};
use velk_ir::ir::{BinOp, Expr, FunctionIr, Stmt};
use velk_types::types::CType;
use velk_types::types::type_of;

/// A named frame slot with its access type and byte-array extent.
pub(super) struct Local {
    pub(super) name: String,
    pub(super) slot: i64,
    pub(super) width: u8,
    pub(super) size: i64,
    pub(super) signed: bool,
    pub(super) ty: Option<CType>,
    pub(super) fields: Vec<Local>,
    /// For a field the overlapping accesses of a region share: its union's
    /// members, one per slot and width read or written there.
    pub(super) views: Vec<Local>,
}

impl Local {
    /// The local, its fields and their union members.
    pub(super) fn named(&self) -> impl Iterator<Item = &Local> {
        std::iter::once(self)
            .chain(&self.fields)
            .chain(self.fields.iter().flat_map(|field| &field.views))
    }

    fn byte_address(&self, slot: i64) -> String {
        let offset = slot.saturating_sub(self.slot);
        if self.size > 0 && self.ty.is_some() {
            return if offset == 0 {
                format!("(uint8_t *)&{}", self.name)
            } else {
                format!("(uint8_t *)&{} + 0x{offset:x}", self.name)
            };
        }
        let mut start = 0;
        let mut gap = (self.size > 0 && self.fields.is_empty() && self.ty.is_none())
            .then_some(self.name.clone());
        for field in &self.fields {
            let field_offset = field.slot.saturating_sub(self.slot);
            if offset >= start && offset < field_offset {
                gap = Some(format!("{}.gap_{start:x}", self.name));
                break;
            }
            start = field_offset.saturating_add(i64::from(field.width));
        }
        if gap.is_none() && !self.fields.is_empty() && offset >= start && offset < self.size {
            gap = Some(format!("{}.gap_{start:x}", self.name));
        }
        let (base, delta) = match gap {
            Some(base) => (base, offset.saturating_sub(start)),
            None => (format!("(uint8_t *)&{}", self.name), offset),
        };
        if delta == 0 {
            base
        } else {
            format!("{base} + 0x{delta:x}")
        }
    }
}

pub(crate) struct Locals {
    pub(super) slots: HashMap<String, String>,
    pub(super) parts: HashMap<String, String>,
    pub(super) bounds: HashMap<String, String>,
    pub(super) transfer_addresses: HashMap<String, (String, u64)>,
    pub(super) widths: HashMap<String, u8>,
    /// For a union member named at an address, the other members there,
    /// by width.
    pub(super) views: HashMap<String, Vec<(u8, String)>>,
    pub(super) parameter_addresses: HashMap<(String, u8), String>,
    pub(super) parameter_reads: HashMap<(String, u8), super::expr::ParameterRead>,
    pub(super) declarations: Vec<Local>,
    pub(super) caller_argument: Option<CallerArgument>,
}

impl Locals {
    pub(super) fn bind_register_tops(&mut self, ir: &FunctionIr) {
        let Some(saves) = velk_analysis::analysis::variadic::register_saves(ir) else {
            return;
        };
        let sp = stack_pointer(ir.isa);
        let frames = velk_analysis::passes::frame_slots::block_entry_frame_offsets(ir, sp);
        let mut starts = std::collections::HashSet::new();
        let mut ends = std::collections::HashSet::new();
        for (position, block) in ir.blocks.iter().enumerate() {
            let mut frame = frames.get(position).copied().flatten();
            for (index, stmt) in block.stmts.iter().enumerate() {
                if saves.stores.contains(&(position, index))
                    && let Stmt::Store { addr, width, .. } = stmt
                    && let Some(slot) = frame.and_then(|frame| frame_slot(addr, frame, sp))
                    && let Some(end) = slot.checked_add(i64::from(*width))
                {
                    starts.insert(slot);
                    ends.insert(end);
                }
                frame = frame_after(stmt, frame, sp);
            }
        }
        ends.retain(|end| !starts.contains(end));
        for local in &self.declarations {
            if local.size == 0 {
                continue;
            }
            let Some(end) = local.slot.checked_add(local.size) else {
                continue;
            };
            if !ends.contains(&end) {
                continue;
            }
            for next in self.declarations.iter().filter(|next| next.slot == end) {
                for (key, name) in &self.slots {
                    if *name == next.name {
                        self.parts.insert(key.clone(), local.byte_address(end));
                    }
                }
            }
        }
    }
}

/// Names frame slots in order of first use. Accesses to one slot
/// share the name even when the stack pointer moved between them; a rendered
/// address that maps to two different slots stays unnamed.
#[cfg(test)]
pub(crate) fn stack_locals(
    ir: &FunctionIr,
    frames: &[Option<i64>],
    variables: &std::collections::BTreeMap<u16, CType>,
    symbols: &super::Symbols,
) -> Locals {
    let roles = super::naming::roles::infer(ir, symbols);
    stack_locals_with_roles(ir, frames, variables, symbols, &roles, &[])
}

pub(super) fn stack_slot_types(ir: &FunctionIr, symbols: &super::Symbols) -> Vec<(Expr, CType)> {
    let sp = stack_pointer(ir.isa);
    let frames = velk_analysis::passes::frame_slots::block_entry_frame_offsets(ir, sp);
    let variables = velk_analysis::analysis::variables::types(ir);
    let (types, _, _) = slot_types(ir, sp, &frames, &variables, symbols);
    let mut result = Vec::new();
    for (position, block) in ir.blocks.iter().enumerate() {
        let Some(frame) = frames.get(position).copied().flatten() else {
            continue;
        };
        for stmt in &block.stmts {
            let Stmt::Store { addr, .. } = stmt else {
                continue;
            };
            let Some(slot) = frame_slot(addr, frame, sp) else {
                continue;
            };
            let Some(ty) = types.get(&slot) else {
                continue;
            };
            if !result.iter().any(|(address, _)| address == addr) {
                result.push((addr.clone(), ty.clone()));
            }
        }
    }
    result
}

pub(super) fn stack_locals_with_roles(
    ir: &FunctionIr,
    frames: &[Option<i64>],
    variables: &std::collections::BTreeMap<u16, CType>,
    symbols: &super::Symbols,
    roles: &super::naming::roles::Roles,
    objects: &[(i64, i64)],
) -> Locals {
    let sp = stack_pointer(ir.isa);
    let empty_symbols = super::Symbols::default();
    let empty_symbols = super::FunctionSymbols::new(&empty_symbols);
    let base = Ctx {
        inline_functions: Default::default(),
        ir,
        variadic: None,
        go_word_types: Default::default(),
        callee_signatures: Default::default(),
        abi: None,
        call_outputs: Default::default(),
        virtual_tables: Default::default(),
        block_addresses: Default::default(),
        jump_provider: String::new(),
        isa: ir.isa,
        results: 0,
        void_return: ir.ret_type == CType::Void,
        float_return: None,
        names: HashMap::new(),
        landing_pads: HashMap::new(),
        strings: HashMap::new(),
        slots: HashMap::new(),
        parameter_addresses: HashMap::new(),
        parameter_reads: HashMap::new(),
        local_parts: HashMap::new(),
        frame_bounds: HashMap::new(),
        call_returns_used: Default::default(),
        transfer_addresses: HashMap::new(),
        frame_origins: HashMap::new(),
        frame_addresses: Vec::new(),
        local_widths: HashMap::new(),
        local_aggregates: HashMap::new(),
        local_views: HashMap::new(),
        local_element_types: HashMap::new(),
        local_scaled: std::collections::HashSet::new(),
        local_floats: HashMap::new(),
        signed_locals: std::collections::HashSet::new(),
        wide_parameters: std::collections::HashSet::new(),
        symbols: &empty_symbols,
        globals: Default::default(),
        scaled_offsets: Default::default(),
        data_ranges: &[],
        members: HashMap::new(),
        member_views: HashMap::new(),
        element_types: HashMap::new(),
        plain_chars: std::collections::HashSet::new(),
        arrays: HashMap::new(),
        narrow_registers: std::collections::HashSet::new(),
        floats: HashMap::new(),
        readonly_floats: HashMap::new(),
        scaled: std::collections::HashSet::new(),
        returned: None,
        declared: HashMap::new(),
        pointer_types: HashMap::new(),
        local_pointer_types: HashMap::new(),
        return_pointer_type: None,
        value_bits: HashMap::new(),
        read_once: Default::default(),
        transfer_values: Default::default(),
        taken: Default::default(),
        memo: Default::default(),
    };
    // `base` never changes, so what it prints can be kept throughout.
    let _kept = base.memo.keep();
    let (accesses, elements) = frame_accesses(ir, sp, frames);
    let mut reserved = super::naming::roles::reserved(ir, symbols);
    reserved.extend((0..accesses.len()).map(|index| format!("local_{index}")));
    let mut slot_names: HashMap<i64, Local> = HashMap::new();
    let mut rendered: HashMap<String, Option<i64>> = HashMap::new();
    // The slots some load extends with zeros below 32 bits, or takes as a
    // buffer, and those some load extends with its sign.
    let mut zero_loads = std::collections::HashSet::new();
    let mut sign_loads = std::collections::HashSet::new();
    for (slot, address, width, signed) in &accesses {
        let Some(slot) = slot else {
            continue;
        };
        if !velk_analysis::passes::memory::private_slot(
            *slot,
            *width,
            velk_analysis::passes::memory::spill_range(ir),
        ) {
            continue;
        }
        if !slot_names.contains_key(slot) {
            let name = format!("local_{}", slot_names.len());
            slot_names.insert(
                *slot,
                Local {
                    name,
                    slot: *slot,
                    width: 0,
                    size: 0,
                    signed: true,
                    ty: None,
                    fields: Vec::new(),
                    views: Vec::new(),
                },
            );
        }
        if let Some(local) = slot_names.get_mut(slot) {
            local.width = local.width.max(*width);
            match signed {
                Some(true) => {
                    sign_loads.insert(*slot);
                }
                Some(false) if *width < 4 => {
                    zero_loads.insert(*slot);
                }
                _ => {}
            }
        }
        let key = render_expr(address, &base);
        match rendered.get(&key) {
            Some(Some(existing)) if existing != slot => {
                rendered.insert(key, None);
            }
            Some(_) => {}
            None => {
                rendered.insert(key, Some(*slot));
            }
        }
    }
    debug::extend(ir, &mut slot_names);
    let extents = buffer_extents(ir, sp, symbols, &accesses);
    let indexed_extents = indexed::extents(ir, sp);
    let buffers: std::collections::HashSet<i64> = accesses
        .iter()
        .filter(|(_, _, width, _)| *width == 0)
        .filter_map(|(slot, ..)| *slot)
        .collect();
    // Buffers read at an index may reach one another, as the fields of an
    // array of records each indexed from their own address do.
    let indexed: std::collections::HashSet<i64> = accesses
        .iter()
        .filter(|(_, _, width, signed)| *width == 0 && *signed == Some(false))
        .filter_map(|(slot, ..)| *slot)
        .collect();
    // A leaf function may use the bytes below the stack pointer, too.
    let bottom = accesses
        .iter()
        .filter_map(|(slot, ..)| *slot)
        .fold(lowest_frame(ir, frames, sp).min(ir.frame_bottom), i64::min);
    let mut merged_ranges: Vec<(i64, i64)> = objects.to_vec();
    let argument_accesses = stack_arguments(ir, sp, frames);
    let in_parameter = |slot: i64| {
        ir.stack_params.iter().any(|param| {
            slot.checked_sub(param.offset)
                .is_some_and(|within| within >= 0 && (within as u64) < param.size)
        })
    };
    let frame_pointer_indexed =
        !ir.variadic && !buffers.is_empty() && indexed::offsets_frame_pointer(ir, sp, frames);
    let frame_end = if frame_pointer_indexed {
        // An induction pointer can advance past the last access before its
        // exit test. Keep such addresses in the same object as the frame.
        argument_accesses
            .iter()
            .filter_map(|(_, slot, width)| slot.filter(|_| *width == 0))
            .filter(|slot| {
                !argument_accesses
                    .iter()
                    .any(|(_, at, width)| at == &Some(*slot) && *width > 0)
                    && !in_parameter(*slot)
            })
            .max()
            .unwrap_or(0)
            .max(0)
    } else {
        0
    };
    if frame_pointer_indexed && bottom < 0 {
        // Separate slots do not establish separate objects when a pointer
        // reaches them at offsets whose bounds have not been proved.
        merged_ranges.push((bottom, frame_end));
    }
    // Where the function's own storage ends: on MIPS it takes in the
    // bytes the caller keeps for the arguments in registers.
    let top = match velk_analysis::passes::memory::spill_range(ir) {
        Some((0, end)) if ir.isa == velk_base::target::Isa::Mips32 => end,
        _ => 0,
    };
    for (slot, _, width, signed) in &accesses {
        let Some(slot) = slot else { continue };
        if *slot >= top || *width != 0 {
            continue;
        }
        // An address taken as a value may reach anything up to another
        // buffer or the top of the frame: what is done through it is not
        // seen here. An index reaches its elements too. In a variadic
        // function an address may be the end of the register save area,
        // which reaches below it instead.
        let next = match signed {
            Some(false) => indexed_end(
                *slot,
                elements.get(slot).copied().flatten(),
                &accesses,
                &buffers,
                &indexed,
                &ir.saved_slots,
            ),
            _ if !ir.variadic => indexed_end(
                *slot,
                None,
                &accesses,
                &buffers,
                &Default::default(),
                &ir.saved_slots,
            ),
            _ => slot_names
                .keys()
                .copied()
                .filter(|next| next > slot)
                .min()
                .unwrap_or(0),
        };
        let proven = extents
            .iter()
            .filter(|(start, _)| **start >= *slot && (**start < next || **start == *slot))
            .map(|(_, end)| *end)
            .max();
        let end = if velk_arch::arch::pointer_bytes(ir.isa) == 4
            && proven.is_none()
            && signed.is_none()
        {
            // An escaping pointer can advance across other local objects.
            merged_ranges.push((bottom, top));
            top
        } else {
            proven.unwrap_or(next)
        };
        let end = end.max(indexed_extents.get(slot).copied().unwrap_or(end));
        if let Some(size) = end.checked_sub(*slot)
            && size >= i64::from(slot_names[slot].width)
            && (size > 8 || *signed == Some(false) || proven.is_some())
            && size > 0
            && let Some(local) = slot_names.get_mut(slot)
        {
            local.size = size;
        }
        // An index may be negative too: it reaches down to the bytes below
        // as far as it reaches up.
        if *signed == Some(false)
            && let Some(start) = indexed_start(
                *slot,
                elements.get(slot).copied().flatten(),
                &accesses,
                &buffers,
                &indexed,
                &ir.saved_slots,
                bottom,
            )
            && start < *slot
        {
            merged_ranges.push((start, end.max(slot.saturating_add(1))));
        }
    }
    for (start, end) in merged_ranges {
        let local = slot_names.entry(start).or_insert_with(|| Local {
            name: String::new(),
            slot: start,
            width: 0,
            size: 0,
            signed: true,
            ty: None,
            fields: Vec::new(),
            views: Vec::new(),
        });
        local.size = local.size.max(end.saturating_sub(start));
    }
    let enclosing_slots = merge_overlapping_slots(&mut slot_names, &sign_loads, &zero_loads);
    type_storage(ir, sp, frames, variables, symbols, &mut slot_names);
    build_regions(&mut slot_names, &enclosing_slots, &accesses);
    slot_names.retain(|slot, _| !enclosing_slots.contains_key(slot));
    let order = declaration_order(&accesses, &enclosing_slots, &slot_names);
    name_storage(
        ir,
        symbols,
        roles,
        &accesses,
        &order,
        &mut slot_names,
        &mut reserved,
    );
    let mut parts: HashMap<String, String> = rendered
        .iter()
        .filter_map(|(key, slot)| {
            let Some(slot) = slot else {
                return None;
            };
            let outer = enclosing_slots.get(slot).copied().unwrap_or(*slot);
            let Some(local) = slot_names.get(&outer) else {
                return None;
            };
            if outer == *slot && local.size == 0 {
                return None;
            }
            Some((key.clone(), local.byte_address(*slot)))
        })
        .collect();
    let mut slots: HashMap<String, String> = rendered
        .iter()
        .filter_map(|(key, slot)| {
            let Some(slot) = slot else {
                return None;
            };
            slot_names
                .get(slot)
                .filter(|local| local.size == 0)
                .map(|local| (key.clone(), local.name.clone()))
        })
        .collect();
    let mut widths: HashMap<String, u8> = slot_names
        .values()
        .map(|local| (local.name.clone(), local.width))
        .collect();
    name_fields(&mut slot_names);
    // An address names the field there, or the widest union member there,
    // whose other members of the same address are its views.
    let mut views: HashMap<String, Vec<(u8, String)>> = HashMap::new();
    for (key, slot) in &rendered {
        let Some(slot) = slot else { continue };
        let outer = enclosing_slots.get(slot).copied().unwrap_or(*slot);
        let Some(local) = slot_names.get(&outer) else {
            continue;
        };
        let Some(field) = local
            .fields
            .iter()
            .find(|field| field.slot == *slot || field.views.iter().any(|view| view.slot == *slot))
        else {
            continue;
        };
        let at: Vec<&Local> = field
            .views
            .iter()
            .filter(|view| view.slot == *slot)
            .collect();
        let named = at
            .iter()
            .copied()
            .max_by_key(|view| view.width)
            .unwrap_or(field);
        slots.insert(key.clone(), named.name.clone());
        widths.insert(named.name.clone(), named.width);
        parts.insert(key.clone(), format!("&{}", named.name));
        if at.len() > 1 {
            views.insert(
                named.name.clone(),
                at.iter()
                    .map(|view| (view.width, view.name.clone()))
                    .collect(),
            );
        }
    }
    // An index into a region with fields counts bytes from the region's
    // first byte, not from a field C would scale it by or bound it to.
    for (key, slot) in &rendered {
        let Some(slot) = slot else { continue };
        if !indexed.contains(slot) && !(frame_pointer_indexed && buffers.contains(slot)) {
            continue;
        }
        let outer = enclosing_slots.get(slot).copied().unwrap_or(*slot);
        let Some(local) = slot_names
            .get(&outer)
            .filter(|local| !local.fields.is_empty())
        else {
            continue;
        };
        let offset = slot.saturating_sub(local.slot);
        let address = if offset == 0 {
            format!("(uint8_t *)&{}", local.name)
        } else {
            format!("(uint8_t *)&{} + 0x{offset:x}", local.name)
        };
        parts.insert(key.clone(), address);
    }
    let mut parameter_reads = HashMap::new();
    let parameter_addresses =
        scalar_parameter_addresses(ir, &argument_accesses, &base, &mut parameter_reads);
    let mut origins: HashMap<String, Option<i64>> = HashMap::new();
    let mut part_origins: HashMap<String, Option<i64>> = HashMap::new();
    let mut access_widths: HashMap<String, Vec<u8>> = HashMap::new();
    for (address, slot, width) in &argument_accesses {
        let key = render_expr(address, &base);
        // A register-valued address consults parts, but not whole-slot names.
        if *width != 0 || !matches!(address, Expr::Reg { .. }) {
            let origin = origins.entry(key.clone()).or_insert(*slot);
            if *origin != *slot {
                *origin = None;
            }
        }
        let origin = part_origins.entry(key.clone()).or_insert(*slot);
        if *origin != *slot {
            *origin = None;
        }
        if *width != 0 {
            let seen = access_widths.entry(key).or_default();
            if !seen.contains(width) {
                seen.push(*width);
            }
        }
    }
    parts.retain(|key, _| !matches!(part_origins.get(key), Some(None)));
    for (key, slot) in &origins {
        if slot.is_none() || slot.is_some_and(in_parameter) {
            slots.remove(key);
            parts.remove(key);
        }
    }
    let mut bounds = HashMap::new();
    // A boundary used only as an address can be one past an existing object.
    for (address, slot, width) in &argument_accesses {
        let Some(slot) = slot else { continue };
        let key = render_expr(address, &base);
        if *width != 0
            || in_parameter(*slot)
            || parts.contains_key(&key)
            || part_origins.get(&key) != Some(&Some(*slot))
            || argument_accesses
                .iter()
                .any(|(_, at, width)| at == &Some(*slot) && *width != 0)
        {
            continue;
        }
        let Some(local) = slot_names
            .values()
            .filter(|local| {
                local.slot < 0
                    && *slot <= frame_end
                    && local.slot < *slot
                    && local
                        .slot
                        .checked_add(local.size.max(i64::from(local.width)))
                        .is_some_and(|end| *slot <= end)
                    && !enclosing_slots.contains_key(&local.slot)
            })
            .min_by_key(|local| local.slot)
        else {
            continue;
        };
        let address = local.byte_address(*slot);
        bounds.insert(key.clone(), address.clone());
        // Incoming variadic storage does not belong to the callee's frame object.
        if !ir.variadic || *slot < 0 {
            parts.insert(key, address);
        }
    }
    let mut bindings: HashMap<String, Option<(String, u8)>> = HashMap::new();
    for (address, slot, width) in &argument_accesses {
        if *width == 0 {
            continue;
        }
        let key = render_expr(address, &base);
        let binding = (|| {
            let Some(slot) = *slot else {
                return None;
            };
            if origins.get(&key) != Some(&Some(slot)) || !matches!(*width, 1 | 2 | 4 | 8) {
                return None;
            }
            let mut parameters = ir.stack_params.iter().filter(|param| {
                slot.checked_sub(param.offset).is_some_and(|within| {
                    within >= 0
                        && (within as u64)
                            .checked_add(u64::from(*width))
                            .is_some_and(|end| end <= param.size)
                })
            });
            let Some(param) = parameters.next() else {
                return None;
            };
            if parameters.next().is_some() {
                return None;
            }
            let Some(within) = slot.checked_sub(param.offset) else {
                return None;
            };
            let spelling = param.ty.to_string();
            let aggregate = spelling.starts_with("struct ") || spelling.starts_with("union ");
            let name = if aggregate {
                format!(
                    "*({} *)((uint8_t *)&{} + 0x{within:x})",
                    type_of(*width, false),
                    param.name
                )
            } else if scalar_storage_size(&param.ty) == Some(*width) && within == 0 {
                param.name.clone()
            } else {
                // Partial scalar accesses use the width-specific byte address below.
                return None;
            };
            if access_widths[&key].iter().any(|other| {
                other != width
                    && (aggregate || !parameter_addresses.contains_key(&(key.clone(), *other)))
            }) {
                return None;
            }
            Some((name, *width))
        })();
        // A partial scalar view does not compete with its whole-storage name.
        if binding.is_none() && parameter_addresses.contains_key(&(key.clone(), *width)) {
            continue;
        }
        let entry = bindings.entry(key).or_insert_with(|| binding.clone());
        if *entry != binding {
            *entry = None;
        }
    }
    for (key, binding) in bindings {
        if let Some((name, width)) = binding {
            widths.insert(name.clone(), width);
            slots.insert(key, name);
        }
    }
    let transfer_addresses = part_origins
        .iter()
        .filter_map(|(key, slot)| {
            let Some(slot) = slot else { return None };
            if !parts.contains_key(key) {
                return None;
            }
            let outer = enclosing_slots.get(slot).copied().unwrap_or(*slot);
            let Some(local) = slot_names.get(&outer).filter(|local| local.size > 0) else {
                return None;
            };
            let Some(offset) = slot.checked_sub(local.slot).filter(|offset| *offset >= 0) else {
                return None;
            };
            let Some(remaining) = local.size.checked_sub(offset).filter(|size| *size > 0) else {
                return None;
            };
            Some((
                key.clone(),
                (
                    format!("(uint8_t *)&{} + 0x{offset:x}", local.name),
                    remaining as u64,
                ),
            ))
        })
        .collect();
    let mut locals = Locals {
        caller_argument: None,
        slots,
        parts,
        bounds,
        transfer_addresses,
        widths,
        views,
        parameter_addresses,
        parameter_reads,
        declarations: order
            .into_iter()
            .filter_map(|slot| slot_names.remove(&slot))
            .collect(),
    };
    locals.caller_argument = locals.bind_caller_arguments(ir, &argument_accesses, symbols, &base);
    locals
}

pub(super) fn scalar_storage_size(ty: &CType) -> Option<u8> {
    if ty.is_pointer() {
        Some(8)
    } else if ty.is_sse_float() {
        Some(if ty.to_string().contains("double") {
            8
        } else {
            4
        })
    } else {
        ty.integer()
            .and_then(|(bits, _)| matches!(bits, 8 | 16 | 32 | 64).then_some((bits / 8) as u8))
    }
}

fn stack_offset(expr: &Expr, frame: i64, sp: u16) -> Option<i64> {
    velk_analysis::passes::frame_slots::checked_frame_slot(expr, frame, sp)
}

fn scalar_parameter_addresses(
    ir: &FunctionIr,
    accesses: &[(Expr, Option<i64>, u8)],
    ctx: &Ctx<'_>,
    reads: &mut HashMap<(String, u8), super::expr::ParameterRead>,
) -> HashMap<(String, u8), String> {
    type Source = (String, Option<super::expr::ParameterRead>);
    let mut addresses: HashMap<(String, u8), Option<Source>> = HashMap::new();
    for (addr, slot, width) in accesses {
        let source = (|| {
            if !matches!(*width, 1 | 2 | 4 | 8) {
                return None;
            }
            let Some(slot) = *slot else {
                return None;
            };
            let mut parts = ir.stack_params.iter().filter_map(|param| {
                let Some(size) = scalar_storage_size(&param.ty) else {
                    return None;
                };
                let extent = param.size.min(u64::from(size));
                let Some(within) = slot.checked_sub(param.offset) else {
                    return None;
                };
                let Some(end) = within.checked_add(i64::from(*width)) else {
                    return None;
                };
                (within >= 0 && end <= extent as i64).then_some((param, within, size))
            });
            let Some((param, within, size)) = parts.next() else {
                return None;
            };
            if parts.next().is_some() || (within == 0 && *width == size) {
                return None;
            }
            // Extract bytes in the order memory holds them.
            let place = if ir.big_endian {
                i64::from(size) - within - i64::from(*width)
            } else {
                within
            };
            let read = param
                .ty
                .integer()
                .map(|(_, signed)| super::expr::ParameterRead {
                    name: param.name.clone(),
                    size,
                    shift: place as u32 * 8,
                    signed,
                });
            Some((format!("(uint8_t *)&{} + 0x{within:x}", param.name), read))
        })();
        let key = (render_expr(addr, ctx), *width);
        let entry = addresses.entry(key).or_insert_with(|| source.clone());
        if *entry != source {
            *entry = None;
        }
    }
    let mut result = HashMap::new();
    for (key, source) in addresses {
        let Some((address, read)) = source else {
            continue;
        };
        if let Some(read) = read {
            reads.insert(key.clone(), read);
        }
        result.insert(key, address);
    }
    result
}

fn ty_width(ty: &CType) -> Option<u8> {
    match ty {
        CType::Pointer(_) => Some(8),
        CType::Named(name) if name == "double" => Some(8),
        CType::Named(name) if name == "float" => Some(4),
        _ => None,
    }
}

/// `float` or `double`.
fn float_type(precision: velk_types::types::Precision) -> CType {
    CType::Named(
        match precision {
            velk_types::types::Precision::Single => "float",
            velk_types::types::Precision::Double => "double",
        }
        .to_owned(),
    )
}

/// The float or pointer type of each local slot: the type of a variable or
/// parameter stored in it or loaded from it, where those agree, or else a
/// float when a float operation reads it, and a pointer when an address
/// adds offsets to it. Pointers that disagree on what they point at point
/// at `void`.
fn slot_types(
    ir: &FunctionIr,
    sp: u16,
    frames: &[Option<i64>],
    variables: &std::collections::BTreeMap<u16, CType>,
    symbols: &super::Symbols,
) -> (HashMap<i64, CType>, HashMap<i64, bool>, HashMap<i64, i64>) {
    let typed = |index: u16| -> Option<CType> {
        let Some(ty) = variables.get(&index).cloned().or_else(|| {
            ir.params
                .iter()
                .find(|param| param.index == index)
                .map(|param| param.ty.clone())
        }) else {
            return None;
        };
        ty_width(&ty).map(|_| ty)
    };
    let stack = Stack::at(ir, sp);
    let mut walk = Walk {
        frame: 0,
        sp,
        strong: Vec::new(),
        weak: Vec::new(),
        signs: Vec::new(),
        integer_uses: std::collections::HashSet::new(),
        offsets: std::collections::HashSet::new(),
    };
    let mut points_to: HashMap<i64, Option<i64>> = HashMap::new();
    let mut constant_slots = std::collections::HashSet::new();
    let literal_offsets = velk_analysis::analysis::variables::literal_offsets(ir);
    for (position, block) in ir.blocks.iter().enumerate() {
        let Some(frame) = frames[position] else {
            continue;
        };
        walk.frame = frame;
        for stmt in &block.stmts {
            match stmt {
                Stmt::Store {
                    addr, value, width, ..
                } => {
                    if let Some(slot) = walk.local(addr) {
                        if *width == 8
                            && (matches!(value, Expr::Const(_))
                                || matches!(value, Expr::Reg { index, .. } if literal_offsets.contains(index)))
                        {
                            constant_slots.insert(slot);
                        }
                        let ty = match value {
                            Expr::Reg { index, .. } => typed(*index),
                            Expr::Apply { op, .. } => op.result_precision().map(float_type),
                            _ => None,
                        };
                        if let Some(ty) = ty.filter(|ty| ty_width(ty) == Some(*width)) {
                            walk.strong.push((slot, ty));
                        }
                        if let Some(target) = walk.local(value) {
                            points_to.entry(slot).or_insert(Some(target));
                            if points_to[&slot] != Some(target) {
                                points_to.insert(slot, None);
                            }
                        }
                    }
                    walk.address(addr, CType::int(*width, false));
                }
                Stmt::Assign { dest, value, .. } => {
                    if let Expr::Load { addr, width, .. } = value
                        && let Some(slot) = walk.local(addr)
                    {
                        match typed(dest.index) {
                            Some(ty) => walk.strong.push((slot, ty)),
                            // A value loaded into a variable no type is known
                            // for is used as an integer.
                            None if *width == 8 && dest.width == 64 => {
                                walk.strong.push((slot, CType::int(8, false)))
                            }
                            None => {}
                        }
                        if !typed(dest.index).is_some_and(|ty| ty.is_pointer()) {
                            walk.integer_uses.insert(slot);
                        }
                    }
                }
                Stmt::Brif { cond, lhs, rhs, .. } => walk.compare(*cond, &[lhs, rhs]),
                Stmt::Call {
                    target: Some(target),
                    through: None,
                    args: Some(args),
                    ..
                } => {
                    let parameters: Option<Vec<&CType>> = ir
                        .callee_signatures
                        .get(target)
                        .map(|signature| signature.params.iter().map(|(_, ty)| ty).collect())
                        .or_else(|| {
                            symbols
                                .function_parameters
                                .get(target)
                                .map(|parameters| parameters.iter().collect())
                        })
                        .or_else(|| {
                            symbols
                                .runtime_parameters
                                .get(target)
                                .map(|parameters| parameters.iter().collect())
                        });
                    if let Some(parameters) = parameters
                        && parameters.len() <= args.len()
                    {
                        let fixed = parameters.len();
                        for (arg, ty) in args.iter().zip(parameters) {
                            if velk_arch::arch::pointer_bytes(ir.isa) == 8
                                && ty.is_pointer()
                                && let Expr::Load { addr, width: 8, .. } = arg
                                && let Some(slot) = walk.local(addr)
                            {
                                walk.weak.push((slot, ty.clone()));
                            } else if !ty.is_pointer() {
                                walk.integer_use(arg);
                            }
                        }
                        for arg in args.iter().skip(fixed) {
                            walk.integer_use(arg);
                        }
                    } else {
                        for arg in args {
                            walk.integer_use(arg);
                        }
                    }
                }
                Stmt::Call {
                    through: Some(_),
                    args: Some(args),
                    ..
                } => {
                    for arg in args {
                        walk.integer_use(arg);
                    }
                }
                Stmt::Ret { value, .. } if !ir.ret_type.is_pointer() => walk.integer_use(value),
                _ => {}
            }
            match stmt {
                Stmt::Store { addr, value, .. } => {
                    walk.visit_address(addr);
                    walk.visit(value);
                }
                Stmt::Machine {
                    instruction: velk_ir::ir::MachineInstruction::Atomic { width, .. },
                    inputs,
                    ..
                } => {
                    if let Some(addr) = inputs.first() {
                        walk.address(addr, CType::int(*width, false));
                        walk.visit_address(addr);
                        for value in inputs.iter().skip(1) {
                            walk.visit(value);
                        }
                    }
                }
                other => {
                    for value in other.operands() {
                        walk.visit(value);
                    }
                }
            }
            if let Stmt::Assign { dest, value, .. } = stmt
                && dest.index == sp
            {
                match stack.step(walk.frame, value) {
                    Step::Moves(next) => walk.frame = next,
                    // The rest of the block is in a frame no slot names.
                    Step::Unknown => break,
                    Step::Other => {}
                }
            }
        }
    }
    let settle = |evidence: Vec<(i64, CType)>| {
        let mut found: HashMap<i64, Option<CType>> = HashMap::new();
        for (slot, ty) in evidence {
            match found.get_mut(&slot) {
                None => {
                    found.insert(slot, Some(ty));
                }
                Some(Some(known)) if *known == ty => {}
                Some(Some(CType::Pointer(_))) if matches!(ty, CType::Pointer(_)) => {
                    found.insert(slot, Some(CType::pointer_to(CType::Void)));
                }
                Some(entry) => *entry = None,
            }
        }
        found
    };
    let strong = settle(std::mem::take(&mut walk.strong));
    let weak = settle(std::mem::take(&mut walk.weak));
    let mut types: HashMap<i64, CType> = weak
        .into_iter()
        .filter_map(|(slot, ty)| ty.map(|ty| (slot, ty)))
        .collect();
    for (slot, ty) in strong {
        match ty {
            Some(ty)
                if ty.integer().is_some_and(|(bits, _)| bits == 64)
                    && types.get(&slot).is_some_and(CType::is_pointer)
                    && !walk.integer_uses.contains(&slot)
                    && !walk.offsets.contains(&slot)
                    && !constant_slots.contains(&slot) => {}
            Some(ty) => {
                types.insert(slot, ty);
            }
            None => {
                types.remove(&slot);
            }
        }
    }
    constant_slots.retain(|slot| walk.offsets.contains(slot));
    types.retain(|slot, ty| !constant_slots.contains(slot) || !ty.is_pointer());
    let mut signs: HashMap<i64, bool> = HashMap::new();
    for (slot, signed) in walk.signs {
        *signs.entry(slot).or_insert(signed) |= signed;
    }
    let points_to = points_to
        .into_iter()
        .filter_map(|(slot, target)| target.map(|target| (slot, target)))
        .filter(|(slot, _)| !types.contains_key(slot) && !constant_slots.contains(slot))
        .collect();
    (types, signs, points_to)
}

/// The walk `slot_types` makes, with the evidence it gathers by slot:
/// what is stored and loaded, and how the slot is used.
struct Walk {
    frame: i64,
    sp: u16,
    strong: Vec<(i64, CType)>,
    weak: Vec<(i64, CType)>,
    /// The slots signed (`true`) and unsigned operations read.
    signs: Vec<(i64, bool)>,
    integer_uses: std::collections::HashSet<i64>,
    /// Offset arithmetic outside a memory address reads a spilled pointer as an integer.
    offsets: std::collections::HashSet<i64>,
}

impl Walk {
    /// The local slot an address names.
    fn local(&self, addr: &Expr) -> Option<i64> {
        frame_slot(addr, self.frame, self.sp).filter(|slot| *slot < 0)
    }

    fn loaded(&self, expr: &Expr) -> Option<i64> {
        match expr {
            Expr::Load { addr, .. } => self.local(addr),
            Expr::Bin {
                op: BinOp::And,
                lhs,
                rhs,
            } if matches!(rhs.as_ref(), Expr::Const(0xffff_ffff)) => self.loaded(lhs),
            Expr::SignExtend { value, .. } => self.loaded(value),
            _ => None,
        }
    }

    /// Notes the slots loaded anywhere in the operands of an operation of
    /// the given sign, other than for an address.
    fn sign(&mut self, signed: bool, operands: &[&Expr]) {
        for operand in operands {
            if let Some(slot) = self.loaded(operand) {
                self.signs.push((slot, signed));
                self.integer_uses.insert(slot);
            } else if !matches!(operand, Expr::Load { .. }) {
                self.sign(signed, &velk_ir::ir::visit::children(operand));
            }
        }
    }

    fn integer_use(&mut self, expr: &Expr) {
        if let Some(slot) = self.loaded(expr) {
            self.integer_uses.insert(slot);
            return;
        }
        if !matches!(expr, Expr::Load { .. }) {
            for child in velk_ir::ir::visit::children(expr) {
                self.integer_use(child);
            }
        }
    }

    fn compare(&mut self, cond: velk_ir::ir::Cond, operands: &[&Expr]) {
        use velk_ir::ir::Cond;
        match cond {
            Cond::Lt | Cond::Le | Cond::Gt | Cond::Ge => self.sign(true, operands),
            Cond::Cc | Cond::Cs | Cond::Hi | Cond::Ls => self.sign(false, operands),
            Cond::Eq | Cond::Ne
                if !operands
                    .iter()
                    .any(|operand| matches!(operand, Expr::Const(0))) =>
            {
                for operand in operands {
                    self.integer_use(operand);
                }
            }
            _ => {}
        }
    }

    fn visit(&mut self, expr: &Expr) {
        self.visit_in_address(expr, false);
    }

    fn visit_address(&mut self, expr: &Expr) {
        self.visit_in_address(expr, true);
    }

    fn visit_in_address(&mut self, expr: &Expr, address: bool) {
        match expr {
            Expr::Load { addr, width, .. } => {
                self.address(addr, CType::int(*width, false));
                self.visit_in_address(addr, true);
                return;
            }
            Expr::Apply { op, args } => {
                for arg in args {
                    // A float read from memory: the slot holds one, or the
                    // pointer it goes through points at one.
                    if let (Some(precision), Expr::Load { addr, width, .. }) =
                        (op.argument_precision(), arg)
                        && u32::from(*width) * 8 == u32::from(precision.bits())
                    {
                        match self.loaded(arg) {
                            Some(slot) => self.weak.push((slot, float_type(precision))),
                            None => self.address(addr, float_type(precision)),
                        }
                        self.visit_in_address(addr, true);
                    } else {
                        self.visit_in_address(arg, address);
                    }
                }
                return;
            }
            Expr::Bin { op, lhs, rhs } => match op {
                BinOp::Add | BinOp::Sub => {
                    for operand in [lhs, rhs] {
                        if !address && let Some(slot) = self.loaded(operand) {
                            self.offsets.insert(slot);
                        }
                    }
                }
                BinOp::DivS | BinOp::ModS => self.sign(true, &[lhs, rhs]),
                BinOp::DivU | BinOp::ModU => self.sign(false, &[lhs, rhs]),
                BinOp::Sar => self.sign(true, &[lhs]),
                BinOp::Shr => self.sign(false, &[lhs]),
                _ => {
                    self.integer_use(lhs);
                    self.integer_use(rhs);
                }
            },
            Expr::SignExtend { value, .. } => self.sign(true, &[value]),
            Expr::Select { cond, lhs, rhs, .. } => self.compare(*cond, &[lhs, rhs]),
            _ => {}
        }
        for child in velk_ir::ir::visit::children(expr) {
            self.visit_in_address(child, address);
        }
    }

    /// A slot is the base only when every other term is an offset. Another
    /// register or load could be the base, leaving the slot an index.
    fn address(&mut self, addr: &Expr, element: CType) {
        let mut terms = vec![addr];
        let mut bases = Vec::new();
        while let Some(term) = terms.pop() {
            match term {
                Expr::Bin {
                    op: BinOp::Add,
                    lhs,
                    rhs,
                } => terms.extend([lhs.as_ref(), rhs.as_ref()]),
                Expr::Bin {
                    op: BinOp::Sub,
                    lhs,
                    rhs,
                } if matches!(rhs.as_ref(), Expr::Const(_)) => terms.push(lhs),
                Expr::Load { width: 8, .. } if let Some(slot) = self.loaded(term) => {
                    bases.push(slot);
                }
                Expr::Const(_)
                | Expr::Bin {
                    op: BinOp::Mul | BinOp::Shl,
                    ..
                } => {}
                _ => return,
            }
        }
        if let [slot] = bases.as_slice() {
            self.weak.push((*slot, CType::pointer_to(element)));
        }
    }
}

/// How far above a buffer's start another indexed place still counts as
/// inside it.
pub(crate) const BUFFER_REACH: i64 = 16;

pub(super) fn bind_return_slot(ir: &FunctionIr, provider: &str, ctx: &mut Ctx<'_>) {
    let sp = stack_pointer(ir.isa);
    let frames = velk_analysis::passes::frame_slots::block_entry_frame_offsets(ir, sp);
    let home = ir.convention == velk_types::types::Convention::Win64
        && ir.stack_params.is_empty()
        && frame_accesses(ir, sp, &frames)
            .0
            .iter()
            .any(|(slot, _, width, _)| {
                *width == 0 && slot.is_some_and(|slot| (8..40).contains(&slot))
            });
    let accesses: Vec<_> = stack_arguments(ir, sp, &frames)
        .into_iter()
        .map(|(address, slot, width)| {
            let key = render_expr(&address, ctx);
            (address, key, slot, width)
        })
        .collect();
    let mut origins = HashMap::new();
    for (_, key, slot, _) in &accesses {
        let origin = origins.entry(key.clone()).or_insert(*slot);
        if *origin != *slot {
            *origin = None;
        }
    }
    for (address, key, slot, width) in &accesses {
        if origins.get(key) != Some(slot) {
            continue;
        }
        match (slot, width) {
            (Some(offset), width) if home && (8..40).contains(offset) => {
                let pointer = format!("((uint8_t *){provider}() + 0x{offset:x})");
                ctx.local_parts.insert(key.clone(), pointer.clone());
                if *width == 0 {
                    ctx.frame_addresses.push((address.clone(), pointer));
                } else if matches!(*width, 1 | 2 | 4 | 8) {
                    let name = format!("*({} *){pointer}", type_of(*width, false));
                    ctx.local_widths.insert(name.clone(), *width);
                    ctx.slots.insert(key.clone(), name);
                }
            }
            (Some(0), 8) => {
                let name = format!("*{provider}()");
                ctx.local_widths.insert(name.clone(), 8);
                ctx.slots.entry(key.clone()).or_insert(name);
                ctx.local_parts
                    .entry(key.clone())
                    .or_insert_with(|| format!("{provider}()"));
            }
            (Some(0), 0) if ir.convention == velk_types::types::Convention::Win64 => {
                ctx.frame_addresses
                    .push((address.clone(), format!("{provider}()")));
            }
            (Some(8), 0) => {
                ctx.frame_addresses
                    .push((address.clone(), format!("({provider}() + 1)")));
            }
            _ => {}
        }
    }
    for (address, key, _, _) in accesses {
        let renamed = render_expr(&address, ctx);
        if let Some(name) = ctx.slots.get(&key).cloned() {
            ctx.slots.insert(renamed.clone(), name);
        }
        if let Some(part) = ctx.local_parts.get(&key).cloned() {
            ctx.local_parts.insert(renamed.clone(), part);
        }
        for width in [1, 2, 4, 8] {
            if let Some(read) = ctx.parameter_reads.get(&(key.clone(), width)).cloned() {
                ctx.parameter_reads.insert((renamed.clone(), width), read);
            }
            if let Some(part) = ctx.parameter_addresses.get(&(key.clone(), width)).cloned() {
                ctx.parameter_addresses
                    .insert((renamed.clone(), width), part);
            }
        }
    }
}

#[cfg(test)]
mod tests;
