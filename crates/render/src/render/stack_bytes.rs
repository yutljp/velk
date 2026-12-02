use std::collections::{BTreeMap, BTreeSet, VecDeque};

use velk_ir::ir::{BinOp, Expr, FunctionIr, Stmt};
use velk_types::types::CType;

const MAX_FRAME_BYTES: usize = 64 * 8;
pub(super) type Origins = BTreeMap<u16, Option<i64>>;
type InitializedBytes = [bool; MAX_FRAME_BYTES];

#[derive(Clone, Copy)]
struct Frame {
    sp: u16,
    start: i64,
    limit: i64,
}

pub(super) struct Plan {
    pub register: u16,
    pub name: String,
    pub size: usize,
    pub parameters: Vec<(usize, String)>,
    pub accesses: BTreeSet<(usize, u8)>,
}

impl Plan {
    pub fn declarations(&self) -> Vec<String> {
        let mut lines = vec![format!("unsigned char {}[0x{:x}];", self.name, self.size)];
        lines.extend(self.parameters.iter().map(|(offset, name)| {
            format!(
                "__builtin_memcpy({} + 0x{offset:x}, &(uint64_t){{(uint64_t){name}}}, 8);",
                self.name
            )
        }));
        lines
    }

    pub fn address(&self, offset: usize) -> Expr {
        address(self.register, offset as i64)
    }
}

/// Normalize proven frame addresses, adding storage only for crossing accesses.
pub(super) fn prepare(ir: &mut FunctionIr) -> Option<Plan> {
    let mut rewritten = ir.clone();
    let Some(plan) = prepare_inner(&mut rewritten) else {
        return None;
    };
    *ir = rewritten;
    plan
}

/// The stack parameters of a function by their offset from the first
/// incoming byte, the bytes they initialize, and the extent they cover.
struct IncomingParameters {
    parameters: Vec<(usize, String)>,
    initialized: InitializedBytes,
    size: usize,
}

/// The stack parameters starting `start` bytes above the entry stack
/// pointer; `None` unless each is an aligned 8-byte integer inside the
/// frame limit and no two overlap.
fn incoming_parameters(ir: &FunctionIr, start: i64) -> Option<IncomingParameters> {
    let mut parameters = Vec::new();
    let mut initialized = [false; MAX_FRAME_BYTES];
    let mut size = 0;
    for param in &ir.stack_params {
        if param.size != 8 || !matches!(param.ty, CType::Int { bytes: 8, .. }) {
            return None;
        }
        let Some(offset) = param.offset.checked_sub(start) else {
            return None;
        };
        let Ok(offset) = usize::try_from(offset) else {
            return None;
        };
        let Some(end) = offset.checked_add(8) else {
            return None;
        };
        if offset % 8 != 0
            || end > MAX_FRAME_BYTES
            || initialized[offset..end].iter().any(|bit| *bit)
        {
            return None;
        }
        initialized[offset..end].fill(true);
        parameters.push((offset, param.name.clone()));
        size = size.max(end);
    }
    Some(IncomingParameters {
        parameters,
        initialized,
        size,
    })
}

/// A variable register above every register the function uses, or `None`
/// when no index is left below the value registers.
fn unused_register(ir: &FunctionIr) -> Option<u16> {
    let mut used = BTreeSet::new();
    used.extend(ir.params.iter().map(|param| param.index));
    used.extend(ir.variable_registers.keys().copied());
    used.extend(ir.variable_registers.values().copied());
    used.extend(ir.value_types.keys().copied());
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        let (writes, reads) = velk_ir::ir::visit::statement_registers(stmt);
        used.extend(writes);
        used.extend(reads);
    }
    let Some(register) = used.last().copied() else {
        return None;
    };
    let Some(register) = register.max(velk_ir::ir::VARIABLE_BASE).checked_add(1) else {
        return None;
    };
    if register >= velk_ir::ir::VALUE_BASE {
        return None;
    }
    Some(register)
}

fn prepare_inner(ir: &mut FunctionIr) -> Option<Option<Plan>> {
    if ir.blocks.is_empty() || !ir.landing_pads.is_empty() || ir.variadic {
        return None;
    }
    let Some(start) = ir.convention.stack_arguments() else {
        return None;
    };
    let Some(limit) = start.checked_add(MAX_FRAME_BYTES as i64) else {
        return None;
    };
    let sp = velk_arch::arch::stack_pointer(ir.isa);
    let frame = Frame { sp, start, limit };
    let mut entry = Origins::from([(sp, Some(0))]);
    for (&variable, &register) in &ir.variable_registers {
        if register == sp && variable != sp {
            entry.insert(variable, None);
        }
    }
    let Some(entries) = origins(ir, &entry) else {
        return None;
    };
    let Some(IncomingParameters {
        parameters,
        initialized,
        size,
    }) = incoming_parameters(ir, start)
    else {
        return None;
    };
    let Some(register) = unused_register(ir) else {
        return None;
    };
    let mut plan = Plan {
        register,
        name: String::new(),
        size,
        parameters,
        accesses: BTreeSet::new(),
    };
    let mut crossing = false;
    let mut block_accesses = Vec::new();
    let variable_registers = &ir.variable_registers;
    for (block, body) in ir.blocks.iter_mut().enumerate() {
        let Some(mut state) = entries[block].clone() else {
            return None;
        };
        let mut rewritten = Vec::new();
        let mut block_facts = Vec::new();
        for mut stmt in std::mem::take(&mut body.stmts) {
            let unnamed = stmt.unnamed_call_reads();
            if state.keys().any(|register| {
                unnamed.contains(register)
                    || variable_registers
                        .get(register)
                        .is_some_and(|physical| unnamed.contains(physical))
            }) {
                return None;
            }
            let original = stmt.clone();
            let mut accesses = Vec::new();
            let remove = if let Stmt::Assign { dest, value, .. } = &stmt {
                match origin(value, &state) {
                    Some(Some(_)) if dest.width == 64 => true,
                    Some(_) => return None,
                    None if dest.index == sp => return None,
                    None => false,
                }
            } else {
                false
            };
            if !remove {
                match &mut stmt {
                    Stmt::Store {
                        addr, value, width, ..
                    } => {
                        let Some(_) = rewrite_value(value, &state, frame, &mut plan, &mut accesses)
                        else {
                            return None;
                        };
                        if let Some(offset) = match rewrite_address(
                            addr,
                            *width,
                            &state,
                            frame,
                            &mut plan,
                            &mut accesses,
                        ) {
                            Some(value) => value,
                            None => return None,
                        } {
                            accesses.push((offset, *width, true));
                        }
                    }
                    Stmt::Call { args: None, .. } => return None,
                    Stmt::Unsupported { .. }
                    | Stmt::BrIndirect { .. }
                    | Stmt::Br { target: None, .. } => return None,
                    _ => {
                        for value in stmt.operands_mut() {
                            let Some(_) =
                                rewrite_value(value, &state, frame, &mut plan, &mut accesses)
                            else {
                                return None;
                            };
                        }
                    }
                }
                for &(offset, width, _) in &accesses {
                    crossing |= offset % 8 + usize::from(width) > 8;
                }
                block_facts.extend(accesses);
                rewritten.push(stmt);
            }
            transfer(&original, &mut state);
        }
        body.stmts = rewritten;
        block_accesses.push(block_facts);
    }
    let Some(_) = validate_initialized_reads(ir, &block_accesses, initialized) else {
        return None;
    };
    if !crossing {
        if plan.accesses.is_empty()
            || plan.accesses.iter().any(|&(offset, width)| {
                !plan
                    .parameters
                    .iter()
                    .any(|&(start, _)| start <= offset && offset + usize::from(width) <= start + 8)
            })
        {
            return None;
        }
        let root = Origins::from([(plan.register, Some(start))]);
        for stmt in ir.blocks.iter_mut().flat_map(|block| &mut block.stmts) {
            for value in stmt.operands_mut() {
                let Some(_) = restore_frame(value, &root, sp) else {
                    return None;
                };
            }
        }
        return Some(None);
    }
    protect_parameter_names(ir);
    plan.parameters = ir
        .stack_params
        .iter()
        .map(|param| {
            (
                usize::try_from(param.offset - start).expect("validated incoming offset"),
                param.name.clone(),
            )
        })
        .collect();
    Some(Some(plan))
}

fn restore_frame(expr: &mut Expr, root: &Origins, sp: u16) -> Option<()> {
    if let Some(offset) = origin(expr, root) {
        *expr = address(
            sp,
            match offset {
                Some(value) => value,
                None => return None,
            },
        );
        return Some(());
    }
    for child in velk_ir::ir::visit::children_mut(expr) {
        let Some(_) = restore_frame(child, root, sp) else {
            return None;
        };
    }
    Some(())
}

pub(super) fn protect_parameter_names(ir: &mut FunctionIr) {
    let mut reserved: std::collections::HashSet<_> = ir
        .params
        .iter()
        .map(|param| velk_types::types::sanitize(&param.name))
        .chain(
            ir.stack_params
                .iter()
                .map(|param| velk_types::types::sanitize(&param.name)),
        )
        .collect();
    for name in ir
        .params
        .iter_mut()
        .map(|param| &mut param.name)
        .chain(ir.stack_params.iter_mut().map(|param| &mut param.name))
    {
        if velk_types::types::reserved_identifier(name) {
            *name = super::vacant_name(name, &mut reserved);
        }
    }
}

pub(super) fn origin(expr: &Expr, state: &Origins) -> Option<Option<i64>> {
    match expr {
        Expr::Reg { index, width: 64 } => state.get(index).copied(),
        Expr::Bin {
            op: BinOp::Add,
            lhs,
            rhs,
        } => match (lhs.as_ref(), rhs.as_ref()) {
            (value, Expr::Const(delta)) | (Expr::Const(delta), value) => origin(value, state)
                .map(|base| base.and_then(|base| base.checked_add(*delta as i64))),
            _ => None,
        },
        Expr::Bin {
            op: BinOp::Sub,
            lhs,
            rhs,
        } => {
            let Expr::Const(delta) = rhs.as_ref() else {
                return None;
            };
            origin(lhs, state).map(|base| base.and_then(|base| base.checked_sub(*delta as i64)))
        }
        _ => None,
    }
}

/// Whether `expr` reads a register that `state` tracks.
pub(super) fn contains_origin<Origin>(expr: &Expr, state: &BTreeMap<u16, Origin>) -> bool {
    match expr {
        Expr::Reg { index, .. } => state.contains_key(index),
        _ => velk_ir::ir::visit::children(expr)
            .into_iter()
            .any(|child| contains_origin(child, state)),
    }
}

pub(super) fn transfer(stmt: &Stmt, state: &mut Origins) {
    let assigned = match stmt {
        Stmt::Assign { dest, value, .. } if dest.width == 64 => origin(value, state),
        Stmt::Assign { value, .. } if contains_origin(value, state) => Some(None),
        _ => None,
    };
    for register in velk_ir::ir::visit::statement_registers(stmt).0 {
        if let Some(origin) = state.get_mut(&register) {
            *origin = None;
        }
    }
    if let Stmt::Assign { dest, .. } = stmt {
        if let Some(value) = assigned {
            state.insert(dest.index, value);
        } else {
            state.remove(&dest.index);
        }
    }
}

pub(super) fn origins(ir: &FunctionIr, entry: &Origins) -> Option<Vec<Option<Origins>>> {
    let mut entries = vec![None; ir.blocks.len()];
    entries[0] = Some(entry.clone());
    let successors = velk_ir::ir::cfg::all_successors(ir);
    let mut pending = VecDeque::from([0]);
    while let Some(block) = pending.pop_front() {
        let Some(mut state) = entries[block].clone() else {
            return None;
        };
        for stmt in &ir.blocks[block].stmts {
            transfer(stmt, &mut state);
        }
        for &next in &successors[block] {
            let changed = match &mut entries[next] {
                None => {
                    entries[next] = Some(state.clone());
                    true
                }
                Some(previous) => {
                    let mut changed = false;
                    for (register, origin) in previous.iter_mut() {
                        if origin.is_some() && state.get(register) != Some(origin) {
                            *origin = None;
                            changed = true;
                        }
                    }
                    for register in state.keys() {
                        if !previous.contains_key(register) {
                            previous.insert(*register, None);
                            changed = true;
                        }
                    }
                    changed
                }
            };
            if changed && !pending.contains(&next) {
                pending.push_back(next);
            }
        }
    }
    Some(entries)
}

fn rewrite_value(
    expr: &mut Expr,
    state: &Origins,
    frame: Frame,
    plan: &mut Plan,
    block_accesses: &mut Vec<(usize, u8, bool)>,
) -> Option<()> {
    if let Expr::Load { addr, width, .. } = expr {
        if let Some(offset) =
            match rewrite_address(addr, *width, state, frame, plan, block_accesses) {
                Some(value) => value,
                None => return None,
            }
        {
            block_accesses.push((offset, *width, false));
        }
        return Some(());
    }
    if matches!(expr, Expr::Reg { index, .. } if state.contains_key(index)) {
        return None;
    }
    for child in velk_ir::ir::visit::children_mut(expr) {
        let Some(_) = rewrite_value(child, state, frame, plan, block_accesses) else {
            return None;
        };
    }
    Some(())
}

fn rewrite_address(
    expr: &mut Expr,
    width: u8,
    state: &Origins,
    frame: Frame,
    plan: &mut Plan,
    block_accesses: &mut Vec<(usize, u8, bool)>,
) -> Option<Option<usize>> {
    match origin(expr, state) {
        Some(Some(offset)) => {
            if !matches!(width, 1 | 2 | 4 | 8) {
                return None;
            }
            let Some(end) = offset.checked_add(i64::from(width)) else {
                return None;
            };
            if offset < frame.start {
                if end > frame.start {
                    return None;
                }
                *expr = address(frame.sp, offset);
                return Some(None);
            }
            if end > frame.limit {
                return None;
            }
            let Some(offset) = offset.checked_sub(frame.start) else {
                return None;
            };
            let Ok(offset) = usize::try_from(offset) else {
                return None;
            };
            plan.size = plan.size.max(match offset.checked_add(usize::from(width)) {
                Some(value) => value,
                None => return None,
            });
            plan.accesses.insert((offset, width));
            *expr = plan.address(offset);
            Some(Some(offset))
        }
        Some(None) => None,
        None => {
            // A non-frame address may itself be loaded from the incoming frame.
            let Some(_) = rewrite_value(expr, state, frame, plan, block_accesses) else {
                return None;
            };
            Some(None)
        }
    }
}

/// The address `offset` bytes from the value of `register`.
pub(super) fn address(register: u16, offset: i64) -> Expr {
    if offset == 0 {
        Expr::reg(register, 64)
    } else {
        Expr::bin(
            BinOp::Add,
            Expr::reg(register, 64),
            Expr::Const(offset as u64),
        )
    }
}

fn validate_initialized_reads(
    ir: &FunctionIr,
    block_accesses: &[Vec<(usize, u8, bool)>],
    seeded: InitializedBytes,
) -> Option<()> {
    let mut entries = vec![None; ir.blocks.len()];
    entries[0] = Some(seeded);
    let mut pending = VecDeque::from([0]);
    while let Some(block) = pending.pop_front() {
        let Some(mut written) = entries[block] else {
            return None;
        };
        for &(offset, width, store) in &block_accesses[block] {
            if store {
                written[offset..offset + usize::from(width)].fill(true);
            }
        }
        for next in velk_ir::ir::cfg::successors(ir, block) {
            let merged = match entries[next] {
                None => written,
                Some(previous) => std::array::from_fn(|byte| previous[byte] && written[byte]),
            };
            if entries[next] != Some(merged) {
                entries[next] = Some(merged);
                pending.push_back(next);
            }
        }
    }
    for (block, accesses) in block_accesses.iter().enumerate() {
        let Some(mut written) = entries[block] else {
            return None;
        };
        for &(offset, width, store) in accesses {
            let bytes = &mut written[offset..offset + usize::from(width)];
            if store {
                bytes.fill(true);
            } else if bytes.iter().any(|bit| !*bit) {
                return None;
            }
        }
    }
    Some(())
}

#[cfg(test)]
mod tests;
