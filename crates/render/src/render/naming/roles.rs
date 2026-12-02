use std::collections::{BTreeMap, BTreeSet};

use crate::render::Symbols;
use crate::render::structure::Node;
use velk_ir::ir::{BinOp, Expr, FunctionIr, Stmt};
use velk_types::types::CType;

#[derive(Clone, PartialEq, Eq)]
pub(in crate::render) enum NamedPlace {
    Register(u16),
    Slot(Expr),
}

fn reads(expr: &Expr, counter: &NamedPlace) -> bool {
    match (counter, expr) {
        (NamedPlace::Register(index), Expr::Reg { index: read, .. }) => index == read,
        (NamedPlace::Slot(addr), Expr::Load { addr: read, .. }) if addr == read.as_ref() => true,
        _ => velk_ir::ir::visit::children(expr)
            .into_iter()
            .any(|child| reads(child, counter)),
    }
}

fn loop_counter(init: &Stmt, looped: &Node) -> Option<NamedPlace> {
    match looped {
        Node::While {
            prefix,
            lhs,
            rhs,
            body,
            ..
        } if prefix.is_empty() => counted_name(init, lhs, rhs, body),
        Node::DoWhile { lhs, rhs, body, .. } => counted_name(init, lhs, rhs, body),
        Node::If { then, els, .. } if els.is_empty() => {
            let [looped @ Node::DoWhile { .. }] = then.as_slice() else {
                return None;
            };
            loop_counter(init, looped)
        }
        _ => None,
    }
}

pub(in crate::render) fn counted(
    init: &Stmt,
    lhs: &Expr,
    rhs: &Expr,
    body: &[Node],
) -> Option<NamedPlace> {
    let Some((Node::Stmt(step), _)) = body.split_last() else {
        return None;
    };
    let counter = match init {
        Stmt::Assign { dest, .. } => NamedPlace::Register(dest.index),
        Stmt::Store { addr, .. } => NamedPlace::Slot(addr.clone()),
        _ => return None,
    };
    let steps = match (&counter, step) {
        (NamedPlace::Register(index), Stmt::Assign { dest, value, .. }) => {
            dest.index == *index && reads(value, &counter)
        }
        (
            NamedPlace::Slot(addr),
            Stmt::Store {
                addr: written,
                value,
                ..
            },
        ) => written == addr && reads(value, &counter),
        _ => false,
    };
    (steps && (reads(lhs, &counter) || reads(rhs, &counter))).then_some(counter)
}

fn counted_name(init: &Stmt, lhs: &Expr, rhs: &Expr, body: &[Node]) -> Option<NamedPlace> {
    let Some(counter) = counted(init, lhs, rhs, body) else {
        return None;
    };
    let Some(Node::Stmt(step)) = body.last() else {
        return None;
    };
    let (Stmt::Assign { value, .. } | Stmt::Store { value, .. }) = step else {
        return None;
    };
    if non_counting_step(value, &counter) || reads(lhs, &counter) == reads(rhs, &counter) {
        return None;
    }
    Some(counter)
}

fn non_counting_step(value: &Expr, counter: &NamedPlace) -> bool {
    match value {
        Expr::SignExtend { value, .. } => non_counting_step(value, counter),
        Expr::Bin {
            op: BinOp::And,
            lhs,
            rhs,
        } if is_width_mask(rhs) => non_counting_step(lhs, counter),
        Expr::Bin {
            op: BinOp::Shr,
            lhs,
            ..
        } => matches_place(lhs, counter),
        Expr::Bin {
            op: BinOp::Sub,
            lhs,
            rhs,
        } => matches_place(lhs, counter) && shifted_counter(rhs, counter),
        _ => false,
    }
}

fn shifted_counter(expr: &Expr, counter: &NamedPlace) -> bool {
    match expr {
        Expr::SignExtend { value, .. } => shifted_counter(value, counter),
        Expr::Bin {
            op: BinOp::And,
            lhs,
            rhs,
        } if is_width_mask(rhs) => shifted_counter(lhs, counter),
        Expr::Bin {
            op: BinOp::Shr,
            lhs,
            ..
        } => matches_place(lhs, counter),
        _ => false,
    }
}

fn matches_place(expr: &Expr, place: &NamedPlace) -> bool {
    match (place, expr) {
        (NamedPlace::Register(index), Expr::Reg { index: read, .. }) => index == read,
        (NamedPlace::Slot(addr), Expr::Load { addr: read, .. }) => addr == read.as_ref(),
        (_, Expr::SignExtend { value, .. }) => matches_place(value, place),
        (
            _,
            Expr::Bin {
                op: BinOp::And,
                lhs,
                ..
            },
        ) => matches_place(lhs, place),
        _ => false,
    }
}

fn is_width_mask(expr: &Expr) -> bool {
    matches!(expr, Expr::Const(mask)
        if *mask == u64::MAX || mask.checked_add(1).is_some_and(u64::is_power_of_two))
}

#[derive(Default)]
pub(in crate::render) struct Roles {
    candidates: Vec<(NamedPlace, Option<String>)>,
}

impl Roles {
    fn suggest_first(&mut self, place: NamedPlace, name: impl Into<String>) {
        if !self.candidates.iter().any(|(key, _)| *key == place) {
            self.candidates.push((place, Some(name.into())));
        }
    }

    fn prefer(&mut self, other: Self) {
        self.candidates
            .retain(|(key, _)| !other.candidates.iter().any(|(other, _)| key == other));
        self.candidates.extend(other.candidates);
    }

    pub(in crate::render) fn register(&self, index: u16) -> Option<&str> {
        self.candidates.iter().find_map(|(key, name)| {
            (*key == NamedPlace::Register(index))
                .then_some(name.as_deref())
                .flatten()
        })
    }

    pub(in crate::render) fn slot(&self, addr: &Expr) -> Option<&str> {
        self.candidates.iter().find_map(|(key, name)| {
            matches!(key, NamedPlace::Slot(key) if key == addr)
                .then_some(name.as_deref())
                .flatten()
        })
    }
}

fn named_place(expr: &Expr) -> Option<NamedPlace> {
    match expr {
        Expr::Reg { index, .. } => Some(NamedPlace::Register(*index)),
        Expr::Load { addr, .. } => Some(NamedPlace::Slot(addr.as_ref().clone())),
        Expr::SignExtend { value, .. } => named_place(value),
        Expr::Bin {
            op: BinOp::And,
            lhs,
            rhs,
        } if is_width_mask(rhs) => named_place(lhs),
        _ => None,
    }
}

fn integer_or_unknown(
    ir: &FunctionIr,
    symbols: &Symbols,
    types: &std::collections::BTreeMap<u16, CType>,
    slot_types: &mut Option<Vec<(Expr, CType)>>,
    place: &NamedPlace,
) -> bool {
    match place {
        NamedPlace::Register(index) => {
            if let Some(param) = ir.params.iter().find(|param| param.index == *index) {
                return param.ty.integer().is_some();
            }
            match types.get(index) {
                Some(ty) => ty.integer().is_some(),
                None => true,
            }
        }
        NamedPlace::Slot(addr) => {
            let slot_types = slot_types
                .get_or_insert_with(|| crate::render::locals::stack_slot_types(ir, symbols));
            slot_types
                .iter()
                .find(|(address, _)| address == addr)
                .is_none_or(|(_, ty)| ty.integer().is_some())
        }
    }
}

fn suggest_loop_names(
    nodes: &[Node],
    depth: usize,
    candidates: &mut Vec<(NamedPlace, &'static str)>,
) {
    for (position, node) in nodes.iter().enumerate() {
        if let Node::Stmt(init) = node
            && let Some(looped) = nodes.get(position + 1)
            && let Some(counter) = loop_counter(init, looped)
            && !candidates.iter().any(|(place, _)| *place == counter)
        {
            candidates.push((counter, ["i", "j", "k"][depth.min(2)]));
        }
        match node {
            Node::While { body, .. } | Node::DoWhile { body, .. } | Node::Forever { body } => {
                suggest_loop_names(body, depth.saturating_add(1), candidates);
            }
            Node::If { then, els, .. } => {
                suggest_loop_names(then, depth, candidates);
                suggest_loop_names(els, depth, candidates);
            }
            Node::Switch { arms, default, .. } => {
                for (_, body) in arms {
                    suggest_loop_names(body, depth, candidates);
                }
                if let Some(body) = default {
                    suggest_loop_names(body, depth, candidates);
                }
            }
            _ => {}
        }
    }
}

pub(in crate::render) fn infer(ir: &FunctionIr, symbols: &Symbols) -> Roles {
    infer_with_nodes(ir, symbols, &crate::render::structure_best(ir))
}

pub(in crate::render) fn infer_with_nodes(
    ir: &FunctionIr,
    symbols: &Symbols,
    nodes: &[Node],
) -> Roles {
    let mut roles = Roles::default();
    let mut writes = BTreeMap::<u16, usize>::new();
    let mut returned = Vec::new();
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        if let Stmt::Assign { dest, .. } = stmt {
            *writes.entry(dest.index).or_default() += 1;
        }
        if let Stmt::Ret { value: expr, .. } = stmt {
            returned.push(named_place(expr));
        }
        let Stmt::Call {
            target,
            through,
            args,
            outputs,
            convention,
            ..
        } = stmt
        else {
            continue;
        };
        let name = target
            .and_then(|address| symbols.original_or_printed_function_name(address))
            .or_else(|| match through {
                Some(Expr::Load { addr, width: 8, .. }) => match addr.as_ref() {
                    Expr::Const(slot) => symbols.import_name(slot),
                    _ => None,
                },
                _ => None,
            });
        let signature = target
            .and_then(|target| ir.callee_signatures.get(&target))
            .or_else(|| target.and_then(|target| symbols.cpp_signatures.get(&target)));
        let callee = name.map(|name| name.strip_prefix('_').unwrap_or(name));
        let prototype = target
            .and_then(|target| symbols.unused_parameters.get(&target))
            .or_else(|| {
                callee.and_then(|name| {
                    symbols
                        .library_prototypes
                        .get(&velk_types::types::sanitize(name))
                        .or_else(|| {
                            velk_prototypes::prototypes::of(
                                name,
                                symbols.target_format == Some(velk_base::target::Format::MachO),
                            )
                        })
                })
            });
        let hints = callee.and_then(velk_prototypes::prototypes::effects::lookup);
        let naming = hints.and_then(|effects| effects.naming.as_ref());
        if let Some(args) = args {
            for (position, arg) in args.iter().enumerate() {
                if let Some(counter) = named_place(arg) {
                    let source_name = signature
                        .and_then(|signature| signature.params.get(position))
                        .map(|(name, _)| name.as_str())
                        .and_then(usable_parameter_name)
                        .or_else(|| {
                            naming
                                .and_then(|naming| naming.parameters.get(position))
                                .copied()
                                .and_then(usable_parameter_name)
                        })
                        .or_else(|| {
                            prototype
                                .and_then(|prototype| prototype.parameter_names.get(position))
                                .map(String::as_str)
                                .and_then(usable_parameter_name)
                        });
                    if let Some(name) = source_name {
                        roles.suggest_first(counter, name);
                    }
                }
            }
        }
        if let Some(name) = naming.and_then(|naming| naming.result) {
            for output in outputs {
                if convention.results().first() == Some(&output.register) {
                    roles.suggest_first(NamedPlace::Register(output.dest.index), name);
                }
            }
        }
    }
    if let Some(Some(counter)) = returned.first()
        && returned.iter().all(|other| other.as_ref() == Some(counter))
    {
        let assigned = match counter {
            NamedPlace::Register(index) => {
                if ir.blocks.iter().flat_map(|block| &block.stmts).any(|stmt| {
                    stmt.call_outputs()
                        .iter()
                        .any(|output| output.dest.index == *index)
                }) {
                    0
                } else {
                    writes.get(index).copied().unwrap_or(0)
                }
            }
            NamedPlace::Slot(addr) => ir
                .blocks
                .iter()
                .flat_map(|block| &block.stmts)
                .filter(|stmt| matches!(stmt, Stmt::Store { addr: written, .. } if written == addr))
                .count(),
        };
        if assigned > 1 {
            roles.suggest_first(counter.clone(), "result");
        }
    }
    let mut candidates = Vec::new();
    suggest_loop_names(nodes, 0, &mut candidates);
    let mut types = None;
    let mut slot_types = None;
    let mut counters = Roles::default();
    for (counter, name) in candidates {
        if integer_or_unknown(
            ir,
            symbols,
            types.get_or_insert_with(|| velk_analysis::analysis::variables::types(ir)),
            &mut slot_types,
            &counter,
        ) {
            counters.suggest_first(counter, name);
        }
    }
    roles.prefer(counters);
    roles
}

fn usable_parameter_name(name: &str) -> Option<&str> {
    if crate::render::globals::identifier(name) != name
        || name.strip_prefix('a').is_some_and(|suffix| {
            !suffix.is_empty() && suffix.chars().all(|character| character.is_ascii_digit())
        })
        || name.strip_prefix('v').is_some_and(|suffix| {
            !suffix.is_empty() && suffix.chars().all(|character| character.is_ascii_digit())
        })
        || name.strip_prefix("local_").is_some_and(|suffix| {
            !suffix.is_empty() && suffix.chars().all(|character| character.is_ascii_digit())
        })
    {
        return None;
    }
    Some(name)
}

pub(in crate::render) fn reserved<'symbols>(
    ir: &FunctionIr,
    symbols: &'symbols Symbols,
) -> crate::render::names::Names<'symbols> {
    let shared = symbols.shared();
    let mut names = crate::render::names::Names::over(
        [
            &shared.functions,
            &shared.import_slots,
            &shared.data,
            &symbols.reserved_names,
        ],
        ir.params
            .iter()
            .map(|param| param.name.clone())
            .chain(ir.stack_params.iter().map(|param| param.name.clone())),
    );
    if let Some(name) = &ir.name {
        names.insert(velk_types::types::sanitize(name));
    }
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        let (writes, reads) = velk_ir::ir::visit::statement_registers(stmt);
        names.extend(
            writes
                .into_iter()
                .chain(reads)
                .map(|index| velk_ir::ir::reg_name(ir.isa, index, 64)),
        );
    }
    for ty in ir
        .value_types
        .values()
        .chain(ir.params.iter().map(|param| &param.ty))
        .chain(ir.stack_params.iter().map(|param| &param.ty))
        .chain(ir.members.iter().map(|member| &member.ty))
        .chain(
            ir.structures
                .iter()
                .flat_map(|structure| structure.fields.iter().map(|(_, ty)| ty)),
        )
        .chain(std::iter::once(&ir.ret_type))
    {
        names.extend(
            ty.to_string()
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .filter(|name| !name.is_empty())
                .map(str::to_owned),
        );
    }
    for definition in &ir.definitions {
        names.extend(definition.name.split_whitespace().map(str::to_owned));
    }
    names
}

pub(in crate::render) fn name_parameters(ir: &mut FunctionIr, symbols: &Symbols) {
    // A source declaration owns its parameter names, including names like a0.
    if ir.declared_signature.is_some()
        || !ir
            .params
            .iter()
            .enumerate()
            .any(|(position, param)| param.name == format!("a{position}"))
    {
        return;
    }
    // A loop names its counter only where a statement sets it before the
    // loop and another steps it inside, reading it, so a parameter written
    // less than twice, or by no statement that reads it, gets no name from
    // the loops and they need not be found.
    let mut writes = BTreeMap::<u16, usize>::new();
    let mut stepped = BTreeSet::new();
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        if let Stmt::Assign { dest, value, .. } = stmt {
            *writes.entry(dest.index).or_default() += 1;
            if reads(value, &NamedPlace::Register(dest.index)) {
                stepped.insert(dest.index);
            }
        }
    }
    let counted = ir.params.iter().enumerate().any(|(position, param)| {
        param.name == format!("a{position}")
            && writes.get(&param.index).is_some_and(|n| *n >= 2)
            && stepped.contains(&param.index)
    });
    let roles = if counted {
        infer(ir, symbols)
    } else {
        infer_with_nodes(ir, symbols, &[])
    };
    let mut reserved = reserved(ir, symbols);
    for (position, param) in ir.params.iter_mut().enumerate() {
        if param.name == format!("a{position}")
            && let Some(role) = roles.register(param.index)
        {
            param.name = crate::render::vacant_name(role, &mut reserved);
        }
    }
}

#[cfg(test)]
mod tests;
