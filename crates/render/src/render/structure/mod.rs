mod build;
#[cfg(test)]
pub(super) mod classify;
mod cleanup;
pub(in crate::render) use cleanup::children_mut;
pub mod compare_chain;
mod dominance;
mod duplicate;
pub mod lower;
pub(super) mod merge_exits;
mod motion;
mod short_circuit;

use std::borrow::Cow;
use std::collections::HashMap;

use crate::render::structure::build::{Structurer, branch_targets};
use crate::render::structure::cleanup::collect_targets;
use crate::render::structure::cleanup::flatten_early_returns;
use crate::render::structure::cleanup::prune_labels;
use crate::render::structure::cleanup::prune_unreachable;
use velk_ir::ir::{Cond, Expr, FunctionIr, Stmt};

#[derive(Debug, Clone, PartialEq, Hash)]
pub enum Node {
    Stmt(Stmt),
    Label(u64),
    If {
        at: Option<u64>,
        cond: Cond,
        lhs: Expr,
        rhs: Expr,
        then: Vec<Node>,
        els: Vec<Node>,
    },
    DoWhile {
        at: Option<u64>,
        cond: Cond,
        lhs: Expr,
        rhs: Expr,
        body: Vec<Node>,
    },
    /// `for (;;)`: a loop whose only exits are `break`, `return` or `goto`.
    Forever {
        body: Vec<Node>,
    },
    Break {
        at: Option<u64>,
    },
    Continue {
        at: Option<u64>,
    },
    /// A dispatch with the case bodies inlined.
    Switch {
        at: Option<u64>,
        index: Expr,
        arms: Vec<(Vec<i64>, Vec<Node>)>,
        default: Option<Vec<Node>>,
    },
    While {
        at: Option<u64>,
        prefix: Vec<Node>,
        cond: Cond,
        lhs: Expr,
        rhs: Expr,
        body: Vec<Node>,
    },
}

impl Node {
    pub(crate) fn origin(&self) -> Option<u64> {
        match self {
            Self::Stmt(stmt) => stmt.origin(),
            Self::If { at, .. }
            | Self::While { at, .. }
            | Self::DoWhile { at, .. }
            | Self::Switch { at, .. }
            | Self::Break { at }
            | Self::Continue { at } => *at,
            Self::Label(_) | Self::Forever { .. } => None,
        }
    }

    fn set_origin(&mut self, address: Option<u64>) {
        match self {
            Self::Stmt(stmt) => stmt.set_origin(address),
            Self::If { at, .. }
            | Self::While { at, .. }
            | Self::DoWhile { at, .. }
            | Self::Switch { at, .. }
            | Self::Break { at }
            | Self::Continue { at } => *at = address,
            Self::Label(_) | Self::Forever { .. } => {}
        }
    }
}

fn merge_origins(nodes: &mut [Node], other: &[Node]) {
    for (node, other) in nodes.iter_mut().zip(other) {
        if node.origin() != other.origin() {
            node.set_origin(None);
        }
        let bodies = cleanup::children_mut(node);
        let others = cleanup::children(other);
        for (body, other) in bodies.into_iter().zip(others) {
            merge_origins(body, other);
        }
    }
}

/// Whether a break leaves the enclosing loop or switch, rather than a nested one.
pub(super) fn breaks_out(nodes: &[Node]) -> bool {
    nodes.iter().any(|node| match node {
        Node::Break { .. } => true,
        Node::If { then, els, .. } => breaks_out(then) || breaks_out(els),
        _ => false,
    })
}

/// Structures the function by its dominator tree, also with compare chains
/// rebuilt as switches, keeping the result with the fewest labels, and of
/// those the fewest gotos. A function
/// that tree cannot cover, such as one with code only an indirect jump
/// reaches, is structured in address order instead.
#[must_use]
pub fn structure_best(ir: &FunctionIr) -> Vec<Node> {
    best_structure(ir).0
}

/// The same, with the function as the chosen structure reads it: the
/// variant whose blocks were structured.
pub(crate) fn best_structure(ir: &FunctionIr) -> (Vec<Node>, Cow<'_, FunctionIr>) {
    velk_base::timing::scope!("render/structure/mod::best_structure");
    let mut best = structure_variants(Cow::Borrowed(ir));
    if label_count(&best.0) == 0 {
        return best;
    }
    // A branch to a block that only jumps on can go where the jump does.
    if let Some(threaded) = duplicate::threaded(ir) {
        let candidate = structure_variants(Cow::Owned(threaded));
        if cost(&candidate.0) < cost(&best.0) {
            best = candidate;
        }
    }
    if label_count(&best.0) == 0 {
        return best;
    }
    // A test copied into several branches can be made once where they meet.
    if let Some(merged) = duplicate::merged_checks(ir) {
        let merged = duplicate::threaded(&merged).unwrap_or(merged);
        let candidate = structure_variants(Cow::Owned(merged));
        if cost(&candidate.0) < cost(&best.0) {
            best = candidate;
        }
    }
    if label_count(&best.0) == 0 {
        return best;
    }
    // A branch sent past a test it decided can go through the test again.
    if let Some(unthreaded) = duplicate::unthreaded(&best.1) {
        let candidate = structure_variants(Cow::Owned(unthreaded));
        if cost(&candidate.0) < cost(&best.0) {
            best = candidate;
        }
    }
    if label_count(&best.0) == 0 {
        return best;
    }
    // Tests that only complete another one can join it as `&&` or `||`.
    if let Some(joined) = short_circuit::short_circuited(&best.1) {
        let candidate = structure_variants(Cow::Owned(joined));
        if cost(&candidate.0) < cost(&best.0) {
            best = candidate;
        }
    }
    best
}

fn structure_variants(ir: Cow<'_, FunctionIr>) -> (Vec<Node>, Cow<'_, FunctionIr>) {
    let best = structure_chosen(ir.clone());
    if label_count(&best.0) == 0 {
        return best;
    }
    // Copying short shared blocks into the branches that enter them can
    // leave fewer labels.
    if let Some(duplicated) = duplicate::tail_duplicated(&ir) {
        let candidate = structure_chosen(Cow::Owned(duplicated));
        if cost(&candidate.0) < cost(&best.0) {
            return candidate;
        }
    }
    best
}

fn structure_chosen(ir: Cow<'_, FunctionIr>) -> (Vec<Node>, Cow<'_, FunctionIr>) {
    let Some(primary) = by_dominance(&ir) else {
        return (by_layout(&ir), ir);
    };
    // A compare tree over one value reads as a switch, unless that leaves
    // more labels.
    let chains = crate::render::structure::compare_chain::recover_chains(&ir);
    if !chains.is_empty() {
        let mut chained = ir.clone().into_owned();
        crate::render::structure::compare_chain::apply_chains(&mut chained, &chains);
        if let Some(candidate) = by_dominance(&chained)
            && cost(&candidate) <= cost(&primary)
            && labels_resolve(&ir, &candidate)
        {
            return (candidate, Cow::Owned(chained));
        }
    }
    (primary, ir)
}

/// Drops labels nothing jumps to but the `kept` ones, code after a jump,
/// and jumps to where the code goes next anyway; hoisting an `else` after
/// a branch that leaves can bring a jump right before its label.
fn cleanup_structure(nodes: &mut Vec<Node>, kept: std::collections::HashSet<u64>, ir: &FunctionIr) {
    let prune = |nodes: &mut Vec<Node>| {
        let mut used = kept.clone();
        collect_targets(nodes, &mut used);
        prune_labels(nodes, &used);
    };
    cleanup::drop_jumps_to_next(nodes, None);
    cleanup::fold_forward_exits(nodes);
    cleanup::inline_return_tails(nodes);
    prune(nodes);
    prune_unreachable(nodes);
    cleanup::shape_forever_loops(nodes);
    cleanup::fold_trailing_continues(nodes);
    cleanup::absorb_switch_tests(nodes);
    flatten_early_returns(nodes);
    cleanup::drop_jumps_to_next(nodes, None);
    prune(nodes);
    cleanup::undo_loop_inversion(nodes);
    cleanup::return_known_constants(nodes);
    short_circuit::fold_conditions(nodes);
    if contains_switch(nodes) {
        cleanup::fold_switch_exits(nodes);
        prune_unreachable(nodes);
        cleanup::order_switch_cases(nodes);
        prune(nodes);
        cleanup::share_switch_tails(nodes, /* merge_calls */ ir.landing_pads.is_empty());
    }
    cleanup::fold_forward_exits(nodes);
    cleanup::drop_jumps_to_next(nodes, None);
    prune(nodes);
    short_circuit::fold_conditions(nodes);
}

fn contains_switch(nodes: &[Node]) -> bool {
    nodes.iter().any(|node| {
        matches!(node, Node::Switch { .. })
            || cleanup::children(node)
                .into_iter()
                .any(|body| contains_switch(body))
    })
}

pub(super) fn case_falls_through(nodes: &[Node]) -> bool {
    !cleanup::ends(nodes, true)
}

fn by_dominance(ir: &FunctionIr) -> Option<Vec<Node>> {
    let mut graph = dominance::Graph::new(ir);
    let Some(mut nodes) = graph.structure(
        dominance::Absorb::Nothing,
        /* switch_cases */ false,
        dominance::RootOrder::Address,
    ) else {
        return None;
    };
    // Code the entry does not reach keeps its label, which names where it starts.
    let entries: std::collections::HashSet<u64> = graph.entries().into_iter().collect();
    // Two settings often structure the function the same way, and the
    // second of them can never win. A hash stands for each structuring, so
    // that a large function is not kept once per setting.
    let hash = |candidate: &Vec<Node>| {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        candidate.hash(&mut hasher);
        hasher.finish()
    };
    let mut tried = vec![hash(&nodes)];
    let mut untried = |candidate: &Vec<Node>| {
        let candidate = hash(candidate);
        let new = !tried.contains(&candidate);
        if new {
            tried.push(candidate);
        }
        new
    };
    cleanup_structure(&mut nodes, entries.clone(), ir);
    if label_count(&nodes) == 0 {
        return Some(nodes);
    }
    // A loop's exits that one branch alone enters can sit where it leaves
    // to them, when that leaves fewer labels.
    let mut best = nodes;
    let switches = ir
        .blocks
        .iter()
        .any(|block| matches!(block.stmts.last(), Some(Stmt::Switch { .. })));
    for order in [dominance::RootOrder::Address, dominance::RootOrder::Flow] {
        if order == dominance::RootOrder::Flow && entries.is_empty() {
            continue;
        }
        for absorb in [
            dominance::Absorb::Nothing,
            dominance::Absorb::Private,
            dominance::Absorb::Every,
        ] {
            if (order != dominance::RootOrder::Address || absorb != dominance::Absorb::Nothing)
                && let Some(mut absorbing) =
                    graph.structure(absorb, /* switch_cases */ false, order)
                && untried(&absorbing)
            {
                cleanup_structure(&mut absorbing, entries.clone(), ir);
                if cost(&absorbing) < cost(&best) && labels_resolve(ir, &absorbing) {
                    best = absorbing;
                }
            }
            if switches
                && label_count(&best) != 0
                && let Some(mut candidate) =
                    graph.structure(absorb, /* switch_cases */ true, order)
                && untried(&candidate)
            {
                cleanup_structure(&mut candidate, entries.clone(), ir);
                if cost(&candidate) < cost(&best) && labels_resolve(ir, &candidate) {
                    best = candidate;
                }
            }
            if label_count(&best) == 0 {
                return Some(best);
            }
        }
    }
    Some(best)
}

/// The address-order structuring and its variants, keeping the one with the
/// fewest labels.
fn by_layout(ir: &FunctionIr) -> Vec<Node> {
    let primary = structure(ir);
    if label_count(&primary) == 0 {
        return primary;
    }
    let mut candidates = Vec::new();
    let mut alternative = ir.clone();
    velk_analysis::passes::layout::normalize_layout(&mut alternative);
    candidates.push(structure_with(&alternative, true));
    let mut chained = ir.clone();
    let chains = crate::render::structure::compare_chain::recover_chains(&chained);
    if !chains.is_empty() {
        crate::render::structure::compare_chain::apply_chains(&mut chained, &chains);
        candidates.push(structure(&chained));
    }
    // A variant wins only with fewer labels and every goto into the function
    // reaching exactly one of them.
    let mut best = primary;
    for candidate in candidates {
        if cost(&candidate) < cost(&best) && labels_resolve(ir, &candidate) {
            best = candidate;
        }
    }
    best
}

/// True when every jump to a block of the function has exactly one label.
fn labels_resolve(ir: &FunctionIr, nodes: &[Node]) -> bool {
    fn labels(nodes: &[Node], found: &mut Vec<u64>) {
        for node in nodes {
            match node {
                Node::Label(address) => found.push(*address),
                Node::If { then, els, .. } => {
                    labels(then, found);
                    labels(els, found);
                }
                Node::DoWhile { body, .. } | Node::Forever { body } => labels(body, found),
                Node::While { prefix, body, .. } => {
                    labels(prefix, found);
                    labels(body, found);
                }
                Node::Switch { arms, default, .. } => {
                    for (_, body) in arms {
                        labels(body, found);
                    }
                    if let Some(body) = default {
                        labels(body, found);
                    }
                }
                Node::Stmt(_) | Node::Break { .. } | Node::Continue { .. } => {}
            }
        }
    }
    let mut found = Vec::new();
    labels(nodes, &mut found);
    let mut targets = std::collections::HashSet::new();
    collect_targets(nodes, &mut targets);
    targets
        .iter()
        .filter(|target| ir.blocks.iter().any(|block| block.start == **target))
        .all(|target| found.iter().filter(|label| *label == target).count() == 1)
}

/// What a structure leaves to read as jumps: its labels, then its gotos.
fn cost(nodes: &[Node]) -> (usize, usize) {
    fn gotos(nodes: &[Node]) -> usize {
        nodes
            .iter()
            .map(|node| match node {
                Node::Stmt(Stmt::Br {
                    target: Some(_), ..
                }) => 1,
                Node::If { then, els, .. } => gotos(then) + gotos(els),
                Node::DoWhile { body, .. } | Node::Forever { body } => gotos(body),
                Node::While { prefix, body, .. } => gotos(prefix) + gotos(body),
                Node::Switch { arms, default, .. } => {
                    arms.iter().map(|(_, body)| gotos(body)).sum::<usize>()
                        + default.as_ref().map_or(0, |body| gotos(body))
                }
                _ => 0,
            })
            .sum()
    }
    (label_count(nodes), gotos(nodes))
}

fn label_count(nodes: &[Node]) -> usize {
    nodes
        .iter()
        .map(|node| match node {
            Node::Label(_) => 1,
            Node::If { then, els, .. } => label_count(then) + label_count(els),
            Node::DoWhile { body, .. } | Node::Forever { body } => label_count(body),
            Node::While { prefix, body, .. } => label_count(prefix) + label_count(body),
            Node::Switch { arms, default, .. } => {
                arms.iter()
                    .map(|(_, body)| label_count(body))
                    .sum::<usize>()
                    + default.as_ref().map_or(0, |body| label_count(body))
            }
            _ => 0,
        })
        .sum()
}

#[must_use]
pub fn structure(ir: &FunctionIr) -> Vec<Node> {
    structure_with(ir, false)
}

/// The blocks only an indirect jump can enter: nothing branches or falls
/// through into them, so they keep a label instead of being pruned. Padding
/// that only traps is left out.
fn indirect_entries(ir: &FunctionIr) -> std::collections::HashSet<u64> {
    let indirect = ir
        .blocks
        .iter()
        .any(|block| matches!(block.stmts.last(), Some(Stmt::BrIndirect { .. })));
    if !indirect {
        return std::collections::HashSet::new();
    }
    let mut seen = vec![false; ir.blocks.len()];
    let mut pending = vec![0];
    while let Some(index) = pending.pop() {
        if index >= seen.len() || seen[index] {
            continue;
        }
        seen[index] = true;
        pending.extend(compare_chain::successors(ir, index));
    }
    ir.blocks
        .iter()
        .zip(seen)
        .filter(|(block, seen)| {
            !seen
                && !block
                    .stmts
                    .iter()
                    .all(|stmt| matches!(stmt, Stmt::Trap { .. }))
        })
        .map(|(block, _)| block.start)
        .collect()
}

fn structure_with(ir: &FunctionIr, reordered: bool) -> Vec<Node> {
    let index: HashMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    let entries = indirect_entries(ir);
    let mut structurer = Structurer {
        blocks: &ir.blocks,
        index,
        targeted: ir
            .blocks
            .iter()
            .flat_map(branch_targets)
            .chain(entries.iter().copied())
            .collect(),
        reordered,
    };
    let mut nodes = structurer.emit(0, ir.blocks.len());
    cleanup_structure(&mut nodes, entries, ir);
    nodes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_nested_effects_keep_only_matching_origins() {
        let body = |at| {
            vec![Node::If {
                at: Some(0x10),
                cond: Cond::Eq,
                lhs: Expr::reg(0, 64),
                rhs: Expr::Const(0),
                then: vec![Node::Stmt(Stmt::Ret {
                    value: Expr::Const(7),
                    at,
                })],
                els: vec![Node::Break { at: Some(0x30) }],
            }]
        };
        let mut shared = body(Some(0x20));
        merge_origins(&mut shared, &body(Some(0x21)));
        assert_eq!(shared[0].origin(), Some(0x10));
        let Node::If { then, els, .. } = &shared[0] else {
            unreachable!()
        };
        assert_eq!(then[0].origin(), None);
        assert_eq!(els[0].origin(), Some(0x30));
    }

    #[test]
    fn breaks_bind_only_through_conditionals() {
        use std::slice;

        let conditional = |then, els| Node::If {
            cond: Cond::Eq,
            lhs: Expr::reg(0, 64),
            rhs: Expr::Const(0),
            then,
            els,
            at: None,
        };
        assert!(!breaks_out(&[]));
        assert!(breaks_out(&[Node::Break { at: None }]));
        assert!(breaks_out(&[conditional(
            Vec::new(),
            vec![conditional(vec![Node::Break { at: None }], Vec::new())]
        )]));
        let nested = [
            Node::Forever {
                body: vec![Node::Break { at: None }],
            },
            Node::DoWhile {
                cond: Cond::Eq,
                lhs: Expr::reg(0, 64),
                rhs: Expr::Const(0),
                body: vec![Node::Break { at: None }],
                at: None,
            },
            Node::While {
                prefix: vec![Node::Break { at: None }],
                cond: Cond::Eq,
                lhs: Expr::reg(0, 64),
                rhs: Expr::Const(0),
                body: vec![Node::Break { at: None }],
                at: None,
            },
            Node::Switch {
                index: Expr::reg(0, 64),
                arms: vec![(vec![0], vec![Node::Break { at: None }])],
                default: Some(vec![Node::Break { at: None }]),
                at: None,
            },
            Node::Continue { at: None },
        ];
        for node in nested {
            assert!(!breaks_out(slice::from_ref(&node)), "{node:?}");
            assert!(!breaks_out(&[conditional(vec![node], Vec::new())]));
        }
    }
}
