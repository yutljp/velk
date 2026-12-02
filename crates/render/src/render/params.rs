//! Parameters kept across calls elsewhere. A function that needs an
//! argument after a call copies it to a register the call keeps, or spills
//! it to the stack, and copies it back where it passes it on. In the
//! pseudo-C the parameter holds its value all along, so those copies go and
//! the parameter's name reads in their place.

use std::collections::{HashMap, HashSet};

use velk_analysis::passes::copies::left_by_call;
use velk_arch::arch::stack_pointer;
use velk_ir::ir::{BinOp, Expr, FunctionIr, Stmt, VARIABLE_BASE};

pub(super) fn standard_main(ir: &mut FunctionIr, symbols: &super::Symbols) {
    let name = symbols
        .original_or_printed_function_name(ir.addr)
        .map(String::as_str)
        .or(ir.name.as_deref());
    if !matches!(name, Some("main" | "_main")) {
        return;
    }
    let arguments = ir.convention.arguments();
    let register_count = ir
        .params
        .iter()
        .filter_map(|param| {
            arguments
                .iter()
                .position(|index| *index == param.index)
                .map(|position| position + 1)
        })
        .max()
        .unwrap_or(0);
    let stack_count = ir
        .stack_params
        .iter()
        .map(|param| param.position.saturating_add(1))
        .max()
        .unwrap_or(0);
    let count = register_count.max(stack_count);
    let max_count = if symbols.target_format == Some(velk_base::target::Format::MachO) {
        4
    } else {
        3
    };
    if count > max_count {
        return;
    }
    let count = if count == 1 { 2 } else { count };
    for (position, name) in ["argc", "argv", "envp", "apple"]
        .into_iter()
        .enumerate()
        .take(count)
    {
        let ty = if position == 0 {
            velk_types::types::CType::Named("int".into())
        } else {
            velk_types::types::CType::pointer_to(velk_types::types::CType::pointer_to(
                velk_types::types::CType::Named("char".into()),
            ))
        };
        if let Some(param) = ir
            .stack_params
            .iter_mut()
            .find(|param| param.position == position)
        {
            param.name = name.into();
            param.ty = ty;
        } else if let Some(index) = arguments.get(position) {
            if let Some(param) = ir.params.iter_mut().find(|param| param.index == *index) {
                param.name = name.into();
                param.ty = ty;
            } else {
                ir.params.push(velk_types::types::Param {
                    index: *index,
                    name: name.into(),
                    ty,
                });
            }
        } else if let Some(base) = ir.convention.stack_arguments() {
            let size = u64::from(velk_arch::arch::pointer_bytes(ir.isa));
            let offset = base.saturating_add(
                (position.saturating_sub(arguments.len()) as i64).saturating_mul(size as i64),
            );
            ir.stack_params.push(velk_types::types::StackParam {
                offset,
                size,
                name: name.into(),
                ty,
                position,
            });
        }
    }
    ir.params
        .sort_by_key(|param| arguments.iter().position(|index| *index == param.index));
    ir.stack_params.sort_by_key(|param| param.position);
    ir.ret_type = velk_types::types::CType::Named("int".into());
    ir.declared_signature = None;
    ir.variadic = false;
}

pub(super) fn fold_saved_parameters(ir: &mut FunctionIr) {
    drop_unused_parameter_outputs(ir);
    let params: Vec<u16> = ir.params.iter().map(|param| param.index).collect();
    for param in params {
        fold_parameter_copies(ir, param, IntegerTypes::Exact);
    }
}

fn drop_unused_parameter_outputs(ir: &mut FunctionIr) {
    let params: HashSet<u16> = ir
        .params
        .iter()
        .filter(|param| param.ty.is_pointer() || param.ty.integer().is_some())
        .map(|param| param.index)
        .collect();
    if !ir.landing_pads.is_empty() || ir.blocks.iter().any(velk_ir::ir::cfg::opaque) {
        return;
    }
    let live_in = velk_ir::ir::cfg::live_in(ir);
    let exits = velk_ir::ir::cfg::live_outs(ir, &live_in);
    for (block, mut live) in ir.blocks.iter_mut().zip(exits) {
        for stmt in block.stmts.iter_mut().rev() {
            let (writes, reads) = velk_ir::ir::visit::statement_registers(stmt);
            // An unused result in an argument register does not overwrite the
            // C parameter. Keep declared result bindings unchanged.
            if let Stmt::Call {
                outputs, abi: None, ..
            } = stmt
            {
                outputs.retain(|output| {
                    output.dest.width != 64
                        || output.dest.index != output.register
                        || !params.contains(&output.dest.index)
                        || live.contains(&output.dest.index)
                });
            }
            for written in writes {
                live.remove(&written);
            }
            live.extend(reads);
        }
    }
}

#[derive(Clone, Copy)]
enum IntegerTypes {
    Exact,
    SameWidth,
}

/// Try copies with a different integer sign; the renderer checks conversion costs.
pub(super) fn integer_copy_candidate(ir: &FunctionIr) -> Option<FunctionIr> {
    if ir.params.iter().any(|param| {
        matches!(&param.ty, velk_types::types::CType::Named(name)
            if name.split_whitespace().any(|word| word == "volatile"))
    }) {
        return None;
    }
    let params: Vec<u16> = ir
        .params
        .iter()
        .filter_map(|param| {
            let Some((bits, signed)) = param.ty.integer() else {
                return None;
            };
            ir.value_types
                .values()
                .any(|ty| ty.integer() == Some((bits, !signed)))
                .then_some(param.index)
        })
        .collect();
    if params.is_empty() {
        return None;
    }
    let mut candidate = ir.clone();
    let before: usize = ir.blocks.iter().map(|block| block.stmts.len()).sum();
    for param in params {
        fold_parameter_copies(&mut candidate, param, IntegerTypes::SameWidth);
    }
    let after: usize = candidate.blocks.iter().map(|block| block.stmts.len()).sum();
    (after < before).then_some(candidate)
}

/// Reuse an integer parameter after its only read initializes a mutable copy.
pub(super) fn mutable_copy_candidate(ir: &FunctionIr) -> Option<FunctionIr> {
    if !ir.landing_pads.is_empty()
        || ir.blocks.iter().any(velk_ir::ir::cfg::opaque)
        || ir
            .blocks
            .iter()
            .flat_map(|block| &block.stmts)
            .any(|stmt| matches!(stmt, Stmt::Call { .. } | Stmt::Machine { .. }))
    {
        return None;
    }
    let Some(entry) = ir.blocks.first() else {
        return None;
    };
    if (0..ir.blocks.len()).any(|block| velk_ir::ir::cfg::successors(ir, block).contains(&0)) {
        return None;
    }
    let types = velk_analysis::analysis::variables::types(ir);
    for (position, stmt) in entry.stmts.iter().enumerate() {
        let Stmt::Assign {
            dest,
            value: Expr::Reg {
                index: source,
                width,
            },
            ..
        } = stmt
        else {
            continue;
        };
        let Some(param) = ir.params.iter().find(|param| param.index == *source) else {
            continue;
        };
        let Some((bits, _)) = param.ty.integer() else {
            continue;
        };
        if dest.index < VARIABLE_BASE
            || !matches!(bits, 32 | 64)
            || u32::from(dest.width) != bits
            || u32::from(*width) < bits
            || types
                .get(&dest.index)
                .and_then(|ty| ty.integer())
                .map(|(bits, _)| bits)
                != Some(bits)
            || matches!(types.get(&dest.index), Some(velk_types::types::CType::Named(name))
                if name.split_whitespace().any(|word| word == "volatile"))
            || matches!(&param.ty, velk_types::types::CType::Named(name)
                if name.split_whitespace().any(|word| matches!(word, "volatile" | "bool" | "_Bool")))
        {
            continue;
        }
        let mut valid = true;
        let mut modified = false;
        for (block, body) in ir.blocks.iter().enumerate() {
            for (at, stmt) in body.stmts.iter().enumerate() {
                if block == 0 && at == position {
                    continue;
                }
                let (writes, reads) = velk_ir::ir::visit::statement_registers(stmt);
                modified |= writes.contains(&dest.index);
                if writes.contains(source)
                    || reads.contains(source)
                    || (block == 0
                        && at < position
                        && (writes.contains(&dest.index) || reads.contains(&dest.index)))
                    || (writes.contains(&dest.index)
                        && !matches!(stmt, Stmt::Assign { dest: other, .. } if other.width == dest.width))
                {
                    valid = false;
                }
            }
        }
        if !valid || !modified {
            continue;
        }
        let mut candidate = ir.clone();
        candidate.blocks[0].stmts.remove(position);
        let renamed = HashMap::from([(dest.index, *source)]);
        for stmt in candidate
            .blocks
            .iter_mut()
            .flat_map(|block| &mut block.stmts)
        {
            velk_analysis::passes::coalesce::rename(stmt, &renamed);
        }
        return Some(candidate);
    }
    None
}

/// Where a copy comes from.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Source {
    Register(u16),
    /// The stack offset from the stack pointer.
    Slot(u64),
}

fn slot_accesses(ir: &FunctionIr, slot_of: &impl Fn(&Expr) -> Option<u64>) -> Vec<(u64, u8, bool)> {
    fn loads(expr: &Expr, slot_of: &impl Fn(&Expr) -> Option<u64>, out: &mut Vec<(u64, u8, bool)>) {
        if let Expr::Load { addr, width, .. } = expr
            && let Some(slot) = slot_of(addr)
        {
            out.push((slot, *width, false));
        }
        for child in velk_ir::ir::visit::children(expr) {
            loads(child, slot_of, out);
        }
    }
    let mut accesses: Vec<(u64, u8, bool)> = Vec::new();
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        if let Stmt::Store { addr, width, .. } = stmt
            && let Some(slot) = slot_of(addr)
        {
            accesses.push((slot, *width, true));
        }
        for operand in stmt.operands() {
            loads(operand, slot_of, &mut accesses);
        }
    }
    accesses
}

fn fold_parameter_copies(ir: &mut FunctionIr, param: u16, integer_types: IntegerTypes) {
    let sp = stack_pointer(ir.isa);
    let atomics = ir
        .blocks
        .iter()
        .flat_map(|block| &block.stmts)
        .any(velk_analysis::passes::memory::memory_ordering_barrier);
    let private_frame = velk_analysis::passes::memory::fixed_private_frame(ir, sp);
    // A slot whose address the code uses for anything but its own loads and
    // stores may change unseen, and a call of unknown arguments may read one
    // as an argument, so then only registers count.
    let slots = stack_only_as_slots(ir, sp)
        && !ir
            .blocks
            .iter()
            .flat_map(|block| &block.stmts)
            .any(|stmt| matches!(stmt, Stmt::Call { args: None, .. }));
    let spill_range = velk_analysis::passes::memory::spill_range(ir);
    let slot_of = |addr: &Expr| match addr {
        _ if !slots
            || !velk_analysis::passes::frame_slots::checked_frame_slot(addr, 0, sp)
                .is_some_and(|offset| {
                    velk_analysis::passes::memory::private_slot(offset, 1, spill_range)
                })
            || (atomics
                && (!private_frame
                    || !velk_analysis::passes::memory::private_address(addr, 8, sp))) =>
        {
            None
        }
        Expr::Reg { index, .. } if *index == sp => Some(0),
        Expr::Bin {
            op: BinOp::Add,
            lhs,
            rhs,
        } => match (lhs.as_ref(), rhs.as_ref()) {
            (Expr::Reg { index, .. }, Expr::Const(offset)) if *index == sp => Some(*offset),
            _ => None,
        },
        _ => None,
    };
    // A 32-bit parameter is copied in its 32-bit register.
    let narrow = ir
        .params
        .iter()
        .any(|held| held.index == param && held.ty.integer().is_some_and(|(bits, _)| bits == 32));
    let small_spill = ir
        .params
        .iter()
        .find(|held| held.index == param)
        .and_then(|held| {
            held.ty.integer().and_then(|(bits, _)| match bits {
                8 | 16 => Some((bits / 8) as u8),
                _ => None,
            })
        });
    let source_of = |value: &Expr| match value {
        Expr::Reg { index, width: 64 } => Some(Source::Register(*index)),
        Expr::Reg { index, width: 32 } if narrow => Some(Source::Register(*index)),
        Expr::Bin {
            op: BinOp::And,
            lhs,
            rhs,
        } if narrow && matches!(rhs.as_ref(), Expr::Const(0xffff_ffff)) => match lhs.as_ref() {
            Expr::Reg {
                index,
                width: 32 | 64,
            } => Some(Source::Register(*index)),
            _ => None,
        },
        Expr::Load { addr, width: 8, .. } => slot_of(addr).map(Source::Slot),
        Expr::Load { addr, width: 4, .. } if narrow => slot_of(addr).map(Source::Slot),
        _ => None,
    };
    // What each register and slot is given; `None` for anything but a copy.
    // A register a call before in the block left changed holds what the call
    // left there, such as a further result, not what it held on entry.
    let before_call = |stmts: &[Stmt], source: Option<Source>| {
        source.filter(|source| match source {
            Source::Register(index) => !left_by_call(stmts, *index),
            Source::Slot(_) => true,
        })
    };
    let mut defined: HashMap<Source, Vec<Option<Source>>> = HashMap::new();
    // The registers given more than the 32 bits of a narrow parameter.
    let mut given_wide: HashSet<u16> = HashSet::new();
    // The narrowest store to each slot: a wider load reads bytes it left.
    let mut stored: HashMap<u64, u8> = HashMap::new();
    for block in &ir.blocks {
        for (position, stmt) in block.stmts.iter().enumerate() {
            let earlier = &block.stmts[..position];
            match stmt {
                Stmt::Assign { dest, value, .. } => {
                    let zero_extended = dest.width == 32
                        || matches!(
                            value,
                            Expr::Reg { width: 32, .. }
                                | Expr::Load {
                                    width: 4,
                                    signed: false,
                                    ..
                                }
                                | Expr::Bin { op: BinOp::And, .. }
                        );
                    if !zero_extended {
                        given_wide.insert(dest.index);
                    }
                    defined
                        .entry(Source::Register(dest.index))
                        .or_default()
                        .push(before_call(
                            earlier,
                            source_of(value)
                                .filter(|_| dest.width == 64 || (narrow && dest.width == 32)),
                        ))
                }
                Stmt::Store {
                    addr, value, width, ..
                } => {
                    if let Some(slot) = slot_of(addr) {
                        defined
                            .entry(Source::Slot(slot))
                            .or_default()
                            .push(before_call(
                                earlier,
                                match value {
                                    Expr::Reg { index, width: 64 } if *width == 8 => {
                                        Some(Source::Register(*index))
                                    }
                                    // Unoptimized code spills a 32-bit parameter
                                    // as its 32-bit register.
                                    Expr::Reg {
                                        index,
                                        width: 32 | 64,
                                    } if narrow && *width == 4 => Some(Source::Register(*index)),
                                    Expr::Reg {
                                        index,
                                        width: 32 | 64,
                                    } if small_spill == Some(*width) && *index == param => {
                                        Some(Source::Register(*index))
                                    }
                                    _ => None,
                                },
                            ));
                        let narrowest = stored.entry(slot).or_insert(*width);
                        *narrowest = (*narrowest).min(*width);
                        // A narrower store over part of a slot changes it too.
                        if *width != 8 && !(narrow && *width == 4) && small_spill != Some(*width) {
                            defined.entry(Source::Slot(slot)).or_default().push(None);
                        }
                    }
                }
                Stmt::Machine { outputs, .. } => {
                    for output in outputs {
                        defined
                            .entry(Source::Register(output.index))
                            .or_default()
                            .push(None);
                    }
                }
                Stmt::Call { .. } => {
                    for output in stmt.call_outputs() {
                        defined
                            .entry(Source::Register(output.dest.index))
                            .or_default()
                            .push(None);
                    }
                }
                _ => {}
            }
        }
    }
    // A slot read wider than its narrowest store, or touched at another
    // offset among its bytes, holds more than the value stored there.
    let accesses = slot_accesses(ir, &slot_of);
    let mixed = |slot: u64| {
        let narrowest = stored.get(&slot).copied().unwrap_or(8);
        let extent = accesses
            .iter()
            .filter(|(at, _, _)| *at == slot)
            .map(|(_, width, _)| u64::from(*width))
            .max()
            .unwrap_or(8);
        let start = slot as i64;
        let Some(end) = start.checked_add(extent as i64) else {
            return true;
        };
        accesses.iter().any(|(at, width, store)| {
            if *at == slot {
                !store && *width > narrowest
            } else {
                let other = *at as i64;
                let Some(other_end) = other.checked_add(i64::from(*width)) else {
                    return true;
                };
                other < end && start < other_end
            }
        })
    };
    // Incoming storage already holds a value independent of a later spill.
    let separate_input = |slot: u64| {
        let extent = accesses
            .iter()
            .filter(|(at, _, _)| *at == slot)
            .map(|(_, width, _)| i64::from(*width))
            .max()
            .unwrap_or(0);
        let start = slot as i64;
        let Some(end) = start.checked_add(extent).filter(|_| {
            extent > 0
                && u8::try_from(extent).is_ok_and(|width| {
                    velk_analysis::passes::memory::private_slot(start, width, spill_range)
                })
        }) else {
            return false;
        };
        ir.stack_params.iter().all(|param| {
            let Some(size) = i64::try_from(param.size).ok().filter(|size| *size > 0) else {
                return false;
            };
            let Some(input_end) = param.offset.checked_add(size) else {
                return false;
            };
            end <= param.offset || input_end <= start
        })
    };
    // The variables and slots holding nothing but the parameter's value.
    let origin = Source::Register(param);
    let parameter_integer = ir
        .params
        .iter()
        .find(|held| held.index == param)
        .and_then(|held| held.ty.integer());
    let mut aliases: HashSet<Source> = HashSet::new();
    loop {
        let before = aliases.len();
        for (place, sources) in &defined {
            let renamable = match place {
                Source::Register(index) => {
                    *index >= VARIABLE_BASE
                        && ir.value_types.get(index).is_none_or(|ty| {
                            let integer = ty.integer();
                            integer.is_none()
                                || integer == parameter_integer
                                || (matches!(integer_types, IntegerTypes::SameWidth)
                                    && integer.map(|(bits, _)| bits)
                                        == parameter_integer.map(|(bits, _)| bits)
                                    && !matches!(ty, velk_types::types::CType::Named(name)
                                        if name.split_whitespace().any(|word| matches!(word, "volatile" | "bool" | "_Bool"))))
                        })
                }
                Source::Slot(slot) => !mixed(*slot) && separate_input(*slot),
            };
            if renamable
                && !aliases.contains(place)
                && sources.iter().all(|source| {
                    source.is_some_and(|source| source == origin || aliases.contains(&source))
                })
            {
                aliases.insert(*place);
            }
        }
        if aliases.len() == before {
            break;
        }
    }
    if aliases.is_empty() {
        return;
    }
    // The parameter's register may only get one of them back.
    let restored_only = defined.get(&origin).is_none_or(|sources| {
        sources
            .iter()
            .all(|source| source.is_some_and(|source| aliases.contains(&source)))
    });
    if !restored_only {
        return;
    }
    // A load no wider than the slot's stores reads the parameter's low bytes.
    let held = |value: &Expr| match value {
        Expr::Load { addr, width, .. } => slot_of(addr).is_some_and(|slot| {
            aliases.contains(&Source::Slot(slot))
                && stored
                    .get(&slot)
                    .is_some_and(|narrowest| width <= narrowest)
        }),
        _ => source_of(value).is_some_and(|source| aliases.contains(&source)),
    };
    let renames: Vec<(u16, Expr)> = aliases
        .iter()
        .filter_map(|alias| match alias {
            // One that holds only a narrow parameter's 32 bits reads them.
            Source::Register(index) if narrow && !given_wide.contains(index) => {
                Some((*index, Expr::reg(param, 32)))
            }
            Source::Register(index) => Some((*index, Expr::reg(param, 64))),
            Source::Slot(_) => None,
        })
        .collect();
    for block in &mut ir.blocks {
        block.stmts.retain(|stmt| match stmt {
            Stmt::Assign { dest, .. } => {
                dest.index != param && !aliases.contains(&Source::Register(dest.index))
            }
            Stmt::Store { addr, .. } => {
                !slot_of(addr).is_some_and(|slot| aliases.contains(&Source::Slot(slot)))
            }
            _ => true,
        });
        for stmt in &mut block.stmts {
            velk_ir::ir::visit::replace_reads(stmt, &renames);
            // A load of a slot holding the parameter reads the parameter.
            replace_loads(stmt, &held, param);
        }
    }
}

/// Rewrites each load `held` accepts as a read of `param`.
fn replace_loads(stmt: &mut Stmt, held: &impl Fn(&Expr) -> bool, param: u16) {
    fn walk(expr: &mut Expr, held: &impl Fn(&Expr) -> bool, param: u16) {
        if held(expr)
            && let Expr::Load { width, signed, .. } = expr
        {
            *expr = match (*width, *signed) {
                (8, _) => Expr::reg(param, 64),
                (width, false) => Expr::reg(param, width * 8),
                (width, true) => Expr::SignExtend {
                    value: Box::new(Expr::reg(param, width * 8)),
                    width,
                },
            };
            return;
        }
        for child in velk_ir::ir::visit::children_mut(expr) {
            walk(child, held, param);
        }
    }
    for expr in stmt.operands_mut() {
        walk(expr, held, param);
    }
}

/// True when the stack pointer appears only as the whole address of a load
/// or store, or as such an address plus a constant.
fn stack_only_as_slots(ir: &FunctionIr, sp: u16) -> bool {
    fn stack_pointer_use_is_safe(expr: &Expr, sp: u16, address: bool) -> bool {
        match expr {
            Expr::Reg { index, .. } => *index != sp || address,
            Expr::Bin {
                op: BinOp::Add,
                lhs,
                rhs,
            } if address
                && matches!(lhs.as_ref(), Expr::Reg { index, .. } if *index == sp)
                && matches!(rhs.as_ref(), Expr::Const(_)) =>
            {
                true
            }
            Expr::Load { addr, .. } => stack_pointer_use_is_safe(addr, sp, true),
            other => velk_ir::ir::visit::children(other)
                .into_iter()
                .all(|child| stack_pointer_use_is_safe(child, sp, false)),
        }
    }
    ir.blocks
        .iter()
        .flat_map(|block| &block.stmts)
        .all(|stmt| match stmt {
            Stmt::Store { addr, value, .. } => {
                stack_pointer_use_is_safe(addr, sp, true)
                    && stack_pointer_use_is_safe(value, sp, false)
            }
            Stmt::Assign { dest, value, .. } => {
                dest.index != sp && stack_pointer_use_is_safe(value, sp, false)
            }
            other => other
                .operands()
                .into_iter()
                .all(|expr| stack_pointer_use_is_safe(expr, sp, false)),
        })
}

#[cfg(test)]
mod tests;
