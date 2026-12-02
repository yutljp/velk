use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::stack_bytes::{address, contains_origin};
use velk_ir::ir::{BinOp, Expr, FunctionIr, Stmt};
use velk_types::types::{CType, Param};

#[derive(Clone, Copy)]
pub(super) enum Source {
    Register(u16),
    Stack(i64),
}

pub struct Object {
    pub name: String,
    pub size: u64,
    pub source: Source,
    pub output: bool,
    pub defined_bits: Vec<(u64, u64)>,
}

pub(super) struct Binding {
    pub register: u16,
    pub name: String,
    pub object: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Origin {
    Object(usize, i64),
    Stack(i64),
    Unknown,
}

type State = BTreeMap<u16, Origin>;

pub(super) fn prepare(ir: &mut FunctionIr, objects: &[Object]) -> Option<Vec<Binding>> {
    if objects.is_empty() {
        return Some(Vec::new());
    }
    let mut prepared = ir.clone();
    let Some(bindings) = prepare_inner(&mut prepared, objects) else {
        return None;
    };
    *ir = prepared;
    Some(bindings)
}

fn prepare_inner(ir: &mut FunctionIr, objects: &[Object]) -> Option<Vec<Binding>> {
    if ir.blocks.is_empty() || !ir.landing_pads.is_empty() {
        return None;
    }
    let sp = velk_arch::arch::stack_pointer(ir.isa);
    let mut entry = State::new();
    entry.insert(sp, Origin::Stack(0));
    for (index, object) in objects.iter().enumerate() {
        if object.size == 0 || object.size > i64::MAX as u64 {
            return None;
        }
        if let Source::Register(register) = object.source
            && (register == sp || entry.insert(register, Origin::Object(index, 0)).is_some())
        {
            return None;
        }
        if let Source::Stack(offset) = object.source {
            let Some(end) = offset.checked_add(object.size as i64) else {
                return None;
            };
            if objects[..index].iter().any(|other| match other.source {
                Source::Stack(start) => {
                    start < end && offset < start.saturating_add(other.size as i64)
                }
                Source::Register(_) => false,
            }) {
                return None;
            }
        }
    }
    for (variable, register) in &ir.variable_registers {
        if entry.contains_key(register) && !entry.contains_key(variable) {
            entry.insert(*variable, Origin::Unknown);
        }
    }
    let Some(entries) = block_entries(ir, &entry) else {
        return None;
    };
    let Some(_) = validate_object_initialization(ir, objects, &entries, &entry) else {
        return None;
    };
    let mut used: BTreeSet<u16> = ir.params.iter().map(|param| param.index).collect();
    used.extend(ir.variable_registers.keys());
    used.extend(ir.variable_registers.values());
    used.extend(ir.value_types.keys());
    let mut names: BTreeSet<String> = ir.params.iter().map(|param| param.name.clone()).collect();
    names.extend(ir.stack_params.iter().map(|param| param.name.clone()));
    names.extend(objects.iter().map(|object| object.name.clone()));
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        let (writes, reads) = velk_ir::ir::visit::statement_registers(stmt);
        used.extend(writes);
        used.extend(reads);
    }
    let mut next = used
        .last()
        .copied()
        .unwrap_or(velk_ir::ir::VARIABLE_BASE)
        .max(velk_ir::ir::VARIABLE_BASE);
    let mut bindings = Vec::new();
    for object in objects {
        next = match next.checked_add(1) {
            Some(value) => value,
            None => return None,
        };
        let base = format!("{}_address", object.name);
        let mut name = base.clone();
        let mut suffix = 1;
        while names.contains(&name) {
            name = format!("{base}_{suffix}");
            suffix += 1;
        }
        names.insert(name.clone());
        bindings.push(Binding {
            register: next,
            name,
            object: object.name.clone(),
        });
    }
    for (index, block) in ir.blocks.iter_mut().enumerate() {
        let mut state = entries[index].clone().unwrap_or_else(|| entry.clone());
        let mut stmts = Vec::new();
        for mut stmt in std::mem::take(&mut block.stmts) {
            let Some(remove) = rewrite_statement(&mut stmt, &state, sp, objects, &bindings) else {
                return None;
            };
            transfer(&stmt, &mut state);
            if !remove {
                stmts.push(stmt);
            }
        }
        block.stmts = stmts;
    }
    ir.params.retain(|param| {
        !objects
            .iter()
            .any(|object| matches!(object.source, Source::Register(index) if index == param.index))
    });
    ir.params.extend(bindings.iter().map(|binding| Param {
        index: binding.register,
        name: binding.name.clone(),
        ty: CType::pointer_to(CType::int(1, false)),
    }));
    Some(bindings)
}

fn block_entries(ir: &FunctionIr, entry: &State) -> Option<Vec<Option<State>>> {
    let mut entries = vec![None; ir.blocks.len()];
    entries[0] = Some(entry.clone());
    let mut pending = VecDeque::from([0]);
    while let Some(index) = pending.pop_front() {
        let Some(mut state) = entries[index].clone() else {
            return None;
        };
        for stmt in &ir.blocks[index].stmts {
            if matches!(
                stmt,
                Stmt::Call { .. }
                    | Stmt::Unsupported { .. }
                    | Stmt::BrIndirect { .. }
                    | Stmt::Br { target: None, .. }
            ) {
                return None;
            }
            transfer(stmt, &mut state);
        }
        for successor in velk_ir::ir::cfg::successors(ir, index) {
            let changed = match &mut entries[successor] {
                None => {
                    entries[successor] = Some(state.clone());
                    true
                }
                Some(existing) => {
                    let keys: BTreeSet<u16> =
                        existing.keys().chain(state.keys()).copied().collect();
                    let mut changed = false;
                    for key in keys {
                        if existing.get(&key) != state.get(&key)
                            && existing.get(&key) != Some(&Origin::Unknown)
                        {
                            existing.insert(key, Origin::Unknown);
                            changed = true;
                        }
                    }
                    changed
                }
            };
            if changed && !pending.contains(&successor) {
                pending.push_back(successor);
            }
        }
    }
    Some(entries)
}

fn transfer(stmt: &Stmt, state: &mut State) {
    if let Stmt::Assign { dest, value, .. } = stmt {
        let value = if dest.width == 64 {
            origin(value, state)
        } else if contains_origin(value, state) {
            Some(Origin::Unknown)
        } else {
            None
        };
        match value {
            Some(value) => {
                state.insert(dest.index, value);
            }
            None => {
                state.remove(&dest.index);
            }
        }
    }
}

fn origin(expr: &Expr, state: &State) -> Option<Origin> {
    match expr {
        Expr::Reg { index, width: 64 } => state.get(index).copied(),
        Expr::Bin {
            op: BinOp::Add,
            lhs,
            rhs,
        } => match (lhs.as_ref(), rhs.as_ref()) {
            (value, Expr::Const(offset)) | (Expr::Const(offset), value) => {
                let Some(base_origin) = origin(value, state) else {
                    return None;
                };
                offset_origin(base_origin, *offset as i64)
            }
            _ => None,
        },
        Expr::Bin {
            op: BinOp::Sub,
            lhs,
            rhs,
        } => match rhs.as_ref() {
            Expr::Const(offset) => {
                let Some(left_origin) = origin(lhs, state) else {
                    return None;
                };
                let Some(negated) = (*offset as i64).checked_neg() else {
                    return None;
                };
                offset_origin(left_origin, negated)
            }
            _ => None,
        },
        _ => None,
    }
}

fn offset_origin(value: Origin, offset: i64) -> Option<Origin> {
    Some(match value {
        Origin::Object(object, base) => {
            let Some(sum) = base.checked_add(offset) else {
                return None;
            };
            Origin::Object(object, sum)
        }
        Origin::Stack(base) => {
            let Some(sum) = base.checked_add(offset) else {
                return None;
            };
            Origin::Stack(sum)
        }
        Origin::Unknown => Origin::Unknown,
    })
}

fn rewrite_statement(
    stmt: &mut Stmt,
    state: &State,
    sp: u16,
    objects: &[Object],
    bindings: &[Binding],
) -> Option<bool> {
    match stmt {
        Stmt::Assign { dest, value, .. } => {
            if let Some(address) = origin(value, state) {
                if dest.width != 64 || address == Origin::Unknown {
                    return None;
                }
                if dest.index == sp {
                    return matches!(address, Origin::Stack(_)).then_some(false);
                }
                return Some(true);
            }
            let Some(_) = rewrite_value(value, state, sp, objects, bindings) else {
                return None;
            };
        }
        Stmt::Store {
            addr, value, width, ..
        } => {
            let Some(_) = rewrite_address(addr, *width, state, sp, objects, bindings) else {
                return None;
            };
            let Some(_) = rewrite_value(value, state, sp, objects, bindings) else {
                return None;
            };
        }
        Stmt::Ret { value, .. } => {
            if let Some(Origin::Object(index, 0)) = origin(value, state)
                && objects[index].output
            {
                *value = Expr::Const(0);
            } else {
                let Some(_) = rewrite_value(value, state, sp, objects, bindings) else {
                    return None;
                };
            }
        }
        Stmt::Call { .. }
        | Stmt::Unsupported { .. }
        | Stmt::BrIndirect { .. }
        | Stmt::Br { target: None, .. } => return None,
        _ => {
            for value in stmt.operands_mut() {
                let Some(_) = rewrite_value(value, state, sp, objects, bindings) else {
                    return None;
                };
            }
        }
    }
    Some(false)
}

fn rewrite_value(
    expr: &mut Expr,
    state: &State,
    sp: u16,
    objects: &[Object],
    bindings: &[Binding],
) -> Option<()> {
    if let Expr::Load { addr, width, .. } = expr {
        return rewrite_address(addr, *width, state, sp, objects, bindings);
    }
    if let Expr::Reg { index, .. } = expr
        && state.contains_key(index)
    {
        return None;
    }
    for child in velk_ir::ir::visit::children_mut(expr) {
        let Some(_) = rewrite_value(child, state, sp, objects, bindings) else {
            return None;
        };
    }
    Some(())
}

fn rewrite_address(
    expr: &mut Expr,
    width: u8,
    state: &State,
    sp: u16,
    objects: &[Object],
    bindings: &[Binding],
) -> Option<()> {
    if let Some((index, offset)) = match object_access(expr, width, state, objects) {
        Some(value) => value,
        None => return None,
    } {
        *expr = address(bindings[index].register, offset as i64);
        return Some(());
    }
    match origin(expr, state) {
        Some(Origin::Stack(offset)) => {
            let Some(Origin::Stack(frame)) = state.get(&sp) else {
                return None;
            };
            *expr = address(
                sp,
                match offset.checked_sub(*frame) {
                    Some(value) => value,
                    None => return None,
                },
            );
            Some(())
        }
        None => rewrite_value(expr, state, sp, objects, bindings),
        _ => None,
    }
}

type WrittenBitRanges = Vec<Vec<(u64, u64)>>;

fn validate_object_initialization(
    ir: &FunctionIr,
    objects: &[Object],
    origins: &[Option<State>],
    entry: &State,
) -> Option<()> {
    for object in objects {
        let Some(bits) = object.size.checked_mul(8) else {
            return None;
        };
        let mut end = 0;
        for &(offset, count) in &object.defined_bits {
            if count == 0 || offset < end {
                return None;
            }
            end = match offset.checked_add(count) {
                Some(value) => value,
                None => return None,
            };
            if end > bits {
                return None;
            }
        }
    }
    let empty = vec![Vec::new(); objects.len()];
    let mut entries: Vec<Option<WrittenBitRanges>> = vec![None; ir.blocks.len()];
    entries[0] = Some(empty.clone());
    let mut pending = VecDeque::from([0]);
    while let Some(index) = pending.pop_front() {
        let Some(mut written) = entries[index].clone() else {
            return None;
        };
        let Some(mut state) = origins[index].clone() else {
            return None;
        };
        for stmt in &ir.blocks[index].stmts {
            let Some(_) = record_store(stmt, &state, objects, &mut written) else {
                return None;
            };
            transfer(stmt, &mut state);
        }
        for successor in velk_ir::ir::cfg::successors(ir, index) {
            let next = match &entries[successor] {
                None => written.clone(),
                Some(previous) => previous
                    .iter()
                    .zip(&written)
                    .map(|(left, right)| intersection(left, right))
                    .collect(),
            };
            if entries[successor].as_ref() != Some(&next) {
                entries[successor] = Some(next);
                if !pending.contains(&successor) {
                    pending.push_back(successor);
                }
            }
        }
    }
    for (index, block) in ir.blocks.iter().enumerate() {
        let mut state = origins[index].clone().unwrap_or_else(|| entry.clone());
        let mut written = entries[index].clone().unwrap_or_else(|| empty.clone());
        for stmt in &block.stmts {
            for value in stmt.operands() {
                let Some(_) = initialized_loads(value, &state, objects, &written) else {
                    return None;
                };
            }
            if matches!(stmt, Stmt::Ret { .. }) {
                for (index, object) in objects
                    .iter()
                    .enumerate()
                    .filter(|(_, object)| object.output)
                {
                    if object
                        .defined_bits
                        .iter()
                        .any(|&(offset, count)| !covered(&written[index], offset, count))
                    {
                        return None;
                    }
                }
            }
            let Some(_) = record_store(stmt, &state, objects, &mut written) else {
                return None;
            };
            transfer(stmt, &mut state);
        }
    }
    Some(())
}

fn initialized_loads(
    expr: &Expr,
    state: &State,
    objects: &[Object],
    written: &WrittenBitRanges,
) -> Option<()> {
    if let Expr::Load { addr, width, .. } = expr
        && let Some((index, offset)) = (match object_access(addr, *width, state, objects) {
            Some(value) => value,
            None => return None,
        })
    {
        let Some(offset) = offset.checked_mul(8) else {
            return None;
        };
        let count = u64::from(*width) * 8;
        let object = &objects[index];
        let ranges = if object.output {
            &written[index]
        } else {
            &object.defined_bits
        };
        if !covered(ranges, offset, count) {
            return None;
        }
    }
    for child in velk_ir::ir::visit::children(expr) {
        let Some(_) = initialized_loads(child, state, objects, written) else {
            return None;
        };
    }
    Some(())
}

fn record_store(
    stmt: &Stmt,
    state: &State,
    objects: &[Object],
    written: &mut WrittenBitRanges,
) -> Option<()> {
    if let Stmt::Store { addr, width, .. } = stmt
        && let Some((index, offset)) = (match object_access(addr, *width, state, objects) {
            Some(value) => value,
            None => return None,
        })
        && objects[index].output
    {
        let Some(start) = offset.checked_mul(8) else {
            return None;
        };
        let Some(end) = start.checked_add(u64::from(*width) * 8) else {
            return None;
        };
        let ranges = &mut written[index];
        ranges.push((start, end - start));
        velk_types::types::abi::merge_ranges(ranges);
    }
    Some(())
}

fn covered(ranges: &[(u64, u64)], offset: u64, count: u64) -> bool {
    let Some(end) = offset.checked_add(count) else {
        return false;
    };
    let mut reached = offset;
    for &(start, count) in ranges {
        if start > reached {
            break;
        }
        reached = reached.max(start.saturating_add(count));
        if reached >= end {
            return true;
        }
    }
    false
}

fn intersection(left: &[(u64, u64)], right: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut common = Vec::new();
    for &(a, length_a) in left {
        for &(b, length_b) in right {
            let start = a.max(b);
            let end = (a + length_a).min(b + length_b);
            if start < end {
                common.push((start, end - start));
            }
        }
    }
    common
}

fn object_access(
    expr: &Expr,
    width: u8,
    state: &State,
    objects: &[Object],
) -> Option<Option<(usize, u64)>> {
    let (index, offset) = match origin(expr, state) {
        Some(Origin::Object(index, offset)) => (index, offset),
        Some(Origin::Stack(offset)) => {
            let Some(end) = offset.checked_add(i64::from(width)) else {
                return None;
            };
            let mut found = None;
            for (index, object) in objects.iter().enumerate() {
                if let Source::Stack(start) = object.source
                    && start < end
                    && offset
                        < (match start.checked_add(object.size as i64) {
                            Some(value) => value,
                            None => return None,
                        })
                {
                    if found.is_some() {
                        return None;
                    }
                    found = Some((
                        index,
                        (match offset.checked_sub(start) {
                            Some(value) => value,
                            None => return None,
                        }),
                    ));
                }
            }
            let Some(found) = found else {
                return Some(None);
            };
            found
        }
        Some(Origin::Unknown) => return None,
        None => return Some(None),
    };
    if !matches!(width, 1 | 2 | 4 | 8)
        || offset < 0
        || (match (offset as u64).checked_add(u64::from(width)) {
            Some(value) => value,
            None => return None,
        }) > objects[index].size
    {
        return None;
    }
    Some(Some((index, offset as u64)))
}

#[cfg(test)]
mod tests;
