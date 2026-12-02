use std::collections::HashSet;

use crate::ir::visit::statement_registers;
use crate::ir::{Block, Expr, FunctionIr, Stmt};

/// How many edges, normal and exceptional, enter each block, by its start.
pub fn predecessor_counts(ir: &FunctionIr) -> std::collections::HashMap<u64, usize> {
    let mut counts: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    for edges in all_edges(&ir.blocks, &ir.landing_pads) {
        for successor in edges.normal.into_iter().chain(edges.exceptional) {
            *counts.entry(ir.blocks[successor].start).or_default() += 1;
        }
    }
    counts
}

/// Normal successors and the landing pads of protected calls in the block.
/// Unwinding can leave before the block's later statements execute.
pub fn successors(ir: &FunctionIr, index: usize) -> Vec<usize> {
    block_successors_with_exceptions(&ir.blocks, index, &ir.landing_pads).merged()
}

/// `successors` of every block, finding each branch target in one table.
pub fn all_successors(ir: &FunctionIr) -> Vec<Vec<usize>> {
    all_edges(&ir.blocks, &ir.landing_pads)
        .into_iter()
        .map(BlockSuccessors::merged)
        .collect()
}

/// `block_successors_with_exceptions` of every block, finding each branch
/// target in one table.
pub fn all_edges(
    blocks: &[Block],
    landing_pads: &[(u64, Vec<(u64, u64)>)],
) -> Vec<BlockSuccessors> {
    // The first block at each start, as a search from the front finds.
    let mut positions: rustc_hash::FxHashMap<u64, usize> = Default::default();
    for (position, block) in blocks.iter().enumerate() {
        positions.entry(block.start).or_insert(position);
    }
    (0..blocks.len())
        .map(|index| {
            edges(blocks, index, landing_pads, |address| {
                positions.get(&address).copied()
            })
        })
        .collect()
}

pub struct BlockSuccessors {
    pub normal: Vec<usize>,
    pub exceptional: Vec<usize>,
    pub unknown_normal: bool,
    pub unknown_exceptional: bool,
}

impl BlockSuccessors {
    /// The normal edges, then the exceptional ones not already among them.
    fn merged(self) -> Vec<usize> {
        let mut out = self.normal;
        for next in self.exceptional {
            if !out.contains(&next) {
                out.push(next);
            }
        }
        out
    }
}

pub fn block_successors_with_exceptions(
    blocks: &[Block],
    index: usize,
    landing_pads: &[(u64, Vec<(u64, u64)>)],
) -> BlockSuccessors {
    edges(blocks, index, landing_pads, |address| {
        blocks.iter().position(|block| block.start == address)
    })
}

fn edges(
    blocks: &[Block],
    index: usize,
    landing_pads: &[(u64, Vec<(u64, u64)>)],
    find: impl Fn(u64) -> Option<usize>,
) -> BlockSuccessors {
    let block = &blocks[index];
    let unknown_normal = matches!(
        block.stmts.last(),
        Some(Stmt::BrIndirect { .. } | Stmt::Br { target: None, .. })
    );
    let mut edges = BlockSuccessors {
        normal: if unknown_normal {
            Vec::new()
        } else {
            normal_successors(
                block.stmts.last(),
                (index + 1 < blocks.len()).then_some(index + 1),
                &find,
                UnknownBranch::Fallthrough,
            )
        },
        exceptional: Vec::new(),
        unknown_normal,
        unknown_exceptional: false,
    };
    if !block
        .stmts
        .iter()
        .any(|stmt| matches!(stmt, Stmt::Call { .. } | Stmt::Unsupported { .. }))
    {
        return edges;
    }
    let start = block.start;
    let end = blocks.get(index + 1).map_or(u64::MAX, |next| next.start);
    for (pad, sites) in landing_pads {
        if !sites
            .iter()
            .any(|(from, to)| from < to && start < *to && *from < end)
        {
            continue;
        }
        match find(*pad) {
            Some(next) if !edges.exceptional.contains(&next) => edges.exceptional.push(next),
            Some(_) => {}
            None => edges.unknown_exceptional = true,
        }
    }
    edges
}

/// The starts of the blocks some path from the entry reaches.
pub fn reached(ir: &FunctionIr) -> HashSet<u64> {
    let mut seen = vec![false; ir.blocks.len()];
    let mut pending = vec![0];
    while let Some(at) = pending.pop() {
        if at < ir.blocks.len() && !std::mem::replace(&mut seen[at], true) {
            pending.extend(successors(ir, at));
        }
    }
    ir.blocks
        .iter()
        .zip(seen)
        .filter(|(_, seen)| *seen)
        .map(|(block, _)| block.start)
        .collect()
}

pub fn block_successors(blocks: &[Block], index: usize) -> Vec<usize> {
    normal_successors(
        blocks[index].stmts.last(),
        (index + 1 < blocks.len()).then_some(index + 1),
        |address| blocks.iter().position(|block| block.start == address),
        UnknownBranch::Fallthrough,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UnknownBranch {
    Fallthrough,
    Stop,
}

/// Normal edges in terminator order, retaining repeated destinations.
pub fn normal_successors(
    terminator: Option<&Stmt>,
    fallthrough: Option<usize>,
    find: impl Fn(u64) -> Option<usize>,
    unknown_branch: UnknownBranch,
) -> Vec<usize> {
    let mut out = Vec::new();
    match terminator {
        Some(Stmt::Br {
            target: Some(target),
            ..
        }) => out.extend(find(*target)),
        Some(Stmt::Brif { target, .. }) | Some(Stmt::BrifFlags { target, .. }) => {
            out.extend(find(*target));
            out.extend(fallthrough);
        }
        Some(Stmt::Switch { cases, default, .. }) => {
            for (_, target) in cases {
                out.extend(find(*target));
            }
            if let Some(target) = default {
                out.extend(find(*target));
            }
        }
        Some(Stmt::Ret { .. }) | Some(Stmt::BrIndirect { .. }) | Some(Stmt::Trap { .. }) => {}
        Some(Stmt::Br { target: None, .. }) if unknown_branch == UnknownBranch::Stop => {}
        _ => out.extend(fallthrough),
    }
    out
}

/// The blocks that can reach themselves: the bodies of the loops.
pub fn cyclic_blocks(ir: &FunctionIr) -> std::collections::HashSet<usize> {
    let index: std::collections::HashMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    let successors: Vec<Vec<usize>> = ir
        .blocks
        .iter()
        .map(|block| {
            let fallthrough = index.get(&block.start).map(|position| position + 1);
            let mut next = normal_successors(
                block.stmts.last(),
                fallthrough,
                |address| index.get(&address).copied(),
                UnknownBranch::Fallthrough,
            );
            next.retain(|position| *position < ir.blocks.len());
            next
        })
        .collect();
    let mut cyclic = std::collections::HashSet::new();
    // The walk that last visited each block, one walk per start.
    let mut seen = vec![usize::MAX; ir.blocks.len()];
    let mut stack = Vec::new();
    for start in 0..ir.blocks.len() {
        stack.clear();
        stack.extend(successors[start].iter().copied());
        while let Some(next) = stack.pop() {
            if next == start {
                cyclic.insert(start);
                break;
            }
            if std::mem::replace(&mut seen[next], start) != start {
                stack.extend(successors[next].iter().copied());
            }
        }
    }
    cyclic
}

/// An unmodeled instruction or an indirect jump may read anything, so a block
/// holding one keeps every definition and reads everything.
pub fn opaque(block: &Block) -> bool {
    block.stmts.iter().any(|stmt| {
        matches!(
            stmt,
            Stmt::Unsupported { .. } | Stmt::BrIndirect { .. } | Stmt::Br { target: None, .. }
        )
    })
}

/// The registers live on entry to each block. Computed over dense bit sets
/// of the registers the function names, from each block's upward-exposed
/// reads and its writes; a block with an unmodeled effect may read any of
/// them.
pub fn live_in(ir: &FunctionIr) -> Vec<HashSet<u16>> {
    let count = ir.blocks.len();
    let registers = registers_used_or_machine(ir);
    let register_positions: rustc_hash::FxHashMap<u16, usize> = registers
        .iter()
        .enumerate()
        .map(|(position, register)| (*register, position))
        .collect();
    let words = registers.len().div_ceil(64);
    let set = |bits: &mut [u64], register: u16| {
        let at = register_positions[&register];
        bits[at / 64] |= 1 << (at % 64);
    };
    let clear = |bits: &mut [u64], register: u16| {
        let at = register_positions[&register];
        bits[at / 64] &= !(1 << (at % 64));
    };
    // What each block reads before writing it, and what it writes.
    let mut uses = vec![vec![0u64; words]; count];
    let mut defs = vec![vec![0u64; words]; count];
    for (index, block) in ir.blocks.iter().enumerate() {
        for stmt in block.stmts.iter().rev() {
            let (writes, reads) = statement_registers(stmt);
            for written in writes {
                clear(&mut uses[index], written);
                set(&mut defs[index], written);
            }
            for read in reads {
                set(&mut uses[index], read);
            }
        }
        if opaque(block) {
            uses[index].fill(u64::MAX);
        }
    }
    let successors = all_successors(ir);
    let mut live = vec![vec![0u64; words]; count];
    // The sets only grow, so this reaches a fixpoint.
    loop {
        let mut changed = false;
        for index in (0..count).rev() {
            let mut next = uses[index].clone();
            for successor in &successors[index] {
                for word in 0..words {
                    next[word] |= live[*successor][word] & !defs[index][word];
                }
            }
            if next != live[index] {
                live[index] = next;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    live.iter()
        .map(|bits| {
            registers
                .iter()
                .enumerate()
                .filter(|(position, _)| bits[position / 64] >> (position % 64) & 1 == 1)
                .map(|(_, register)| *register)
                .collect()
        })
        .collect()
}

/// The registers live on leaving block `index`, given `live_in`.
pub fn live_out(ir: &FunctionIr, live_in: &[HashSet<u16>], index: usize) -> HashSet<u16> {
    if opaque(&ir.blocks[index]) {
        return registers_used_or_machine(ir).into_iter().collect();
    }
    live_out_of(live_in, &successors(ir, index))
}

/// `live_out` of every block.
pub fn live_outs(ir: &FunctionIr, live_in: &[HashSet<u16>]) -> Vec<HashSet<u16>> {
    let successors = all_successors(ir);
    let mut every = None;
    (0..ir.blocks.len())
        .map(|index| {
            if opaque(&ir.blocks[index]) {
                return every
                    .get_or_insert_with(|| {
                        registers_used_or_machine(ir)
                            .into_iter()
                            .collect::<HashSet<u16>>()
                    })
                    .clone();
            }
            live_out_of(live_in, &successors[index])
        })
        .collect()
}

/// Every register the function's statements name, and the machine registers
/// of either architecture, which an unmodeled effect may read.
fn registers_used_or_machine(ir: &FunctionIr) -> Vec<u16> {
    let mut registers: std::collections::BTreeSet<u16> = velk_arch::arch::machine_registers()
        .chain(crate::ir::FLAG_OPERANDS)
        .chain([crate::ir::EXCHANGE])
        .collect();
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        let (writes, reads) = statement_registers(stmt);
        registers.extend(writes);
        registers.extend(reads);
    }
    registers.into_iter().collect()
}

fn live_out_of(live_in: &[HashSet<u16>], successors: &[usize]) -> HashSet<u16> {
    successors
        .iter()
        .flat_map(|next| live_in[*next].iter().copied())
        .collect()
}

/// The value of the last return that is not a tail call, which returns
/// whatever its callee does.
pub fn own_return(blocks: &[Block]) -> Option<&Expr> {
    blocks
        .iter()
        .rev()
        .find_map(|block| match block.stmts.as_slice() {
            [.., Stmt::Call { .. }, Stmt::Ret { .. }] => None,
            [.., Stmt::Ret { value, .. }] => Some(value),
            _ => None,
        })
}

#[cfg(test)]
mod tests;
