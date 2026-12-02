//! Copies whose source still holds the copied value at every use.

use std::collections::{HashMap, HashSet};

use velk_ir::ir::visit;
use velk_ir::ir::{Expr, FunctionIr, Stmt, VARIABLE_BASE};
use velk_types::types::CType;

pub fn redundant_copy_renames(ir: &FunctionIr) -> Option<HashMap<u16, u16>> {
    if ir.blocks.is_empty()
        || !ir.landing_pads.is_empty()
        || ir.blocks.iter().any(velk_ir::ir::cfg::opaque)
    {
        return None;
    }
    let types = crate::analysis::variables::types(ir);
    let mut copies = HashMap::new();
    let mut excluded = HashSet::new();
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        let (writes, reads) = visit::statement_registers(stmt);
        let copy = match stmt {
            Stmt::Assign {
                dest,
                value: Expr::Reg { index, width: 64 },
                ..
            } if dest.width == 64 && dest.index >= VARIABLE_BASE && dest.index != *index => {
                let source = types.get(index);
                let same_type = source == types.get(&dest.index)
                    && source.is_some_and(|ty| matches!(ty, CType::Int { .. } | CType::Pointer(_)));
                same_type.then_some((dest.index, *index))
            }
            _ => None,
        };
        for written in writes {
            if let Some((dest, source)) = copy
                && dest == written
            {
                if copies.insert(dest, source).is_some_and(|old| old != source) {
                    excluded.insert(dest);
                }
            } else {
                excluded.insert(written);
            }
        }
        excluded.extend(stmt.declared_call_reads());
        excluded.extend(stmt.unnamed_call_reads());
        if matches!(stmt, Stmt::Call { .. }) {
            excluded.extend(reads);
        }
        excluded.extend(
            stmt.preserved_output_sources()
                .iter()
                .map(|(_, source)| *source),
        );
    }
    copies.retain(|dest, _| !excluded.contains(dest));
    if copies.is_empty() {
        return None;
    }
    let reached = velk_ir::ir::cfg::reached(ir);
    let mut incoming = vec![Vec::new(); ir.blocks.len()];
    let mut disconnected = HashSet::new();
    for (index, block) in ir.blocks.iter().enumerate() {
        if !reached.contains(&block.start) {
            // Unreachable code can have an entry outside the modeled graph.
            for stmt in &block.stmts {
                let (writes, reads) = visit::statement_registers(stmt);
                disconnected.extend(writes);
                disconnected.extend(reads);
            }
            continue;
        }
        for next in velk_ir::ir::cfg::successors(ir, index) {
            incoming[next].push(index);
        }
    }
    copies.retain(|dest, source| !disconnected.contains(dest) && !disconnected.contains(source));
    if copies.is_empty() {
        return None;
    }
    let all: HashSet<u16> = copies.keys().copied().collect();
    let mut exits = vec![all; ir.blocks.len()];
    let entry = |index: usize, exits: &[HashSet<u16>]| {
        if index == 0 || incoming[index].is_empty() {
            return HashSet::new();
        }
        let mut available = exits[incoming[index][0]].clone();
        for from in &incoming[index][1..] {
            available.retain(|dest| exits[*from].contains(dest));
        }
        available
    };
    loop {
        let mut changed = false;
        for (index, block) in ir.blocks.iter().enumerate() {
            let mut available = entry(index, &exits);
            for stmt in &block.stmts {
                transfer(stmt, &copies, &mut available);
            }
            changed |= available != exits[index];
            exits[index] = available;
        }
        if !changed {
            break;
        }
    }
    let mut valid: HashSet<u16> = copies.keys().copied().collect();
    for (index, block) in ir.blocks.iter().enumerate() {
        let mut available = entry(index, &exits);
        for stmt in &block.stmts {
            let (_, reads) = visit::statement_registers(stmt);
            valid.retain(|dest| !reads.contains(dest) || available.contains(dest));
            transfer(stmt, &copies, &mut available);
        }
    }
    copies.retain(|dest, _| valid.contains(dest));
    if copies.is_empty() {
        return None;
    }
    // Keep dependent copies: removing them together could introduce source reads
    // after the source's own copy stopped being available.
    let destinations: HashSet<u16> = copies.keys().copied().collect();
    copies.retain(|_, source| !destinations.contains(source));
    (!copies.is_empty()).then_some(copies)
}

fn transfer(stmt: &Stmt, copies: &HashMap<u16, u16>, available: &mut HashSet<u16>) {
    let (writes, _) = visit::statement_registers(stmt);
    available.retain(|dest| !writes.contains(dest) && !writes.contains(&copies[dest]));
    if let Stmt::Assign {
        dest,
        value: Expr::Reg { index, width: 64 },
        ..
    } = stmt
        && dest.width == 64
        && copies.get(&dest.index) == Some(index)
    {
        available.insert(dest.index);
    }
}

#[cfg(test)]
mod tests;
