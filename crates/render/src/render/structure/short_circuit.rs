//! Tests that only complete another one, joined with it as `&&` or `||`.
//! A compiler lowers `if (a && b)` to two branches that share where the
//! test fails, so the block after the whole condition has two entries and
//! structuring it as nested tests needs a goto. Joined, the condition is
//! one test again, a choice of truth values that reads as `&&` and `||`
//! and, like C's operators, evaluates its second test only when needed.

use std::collections::HashMap;

use super::Node;
use velk_ir::ir::cfg::predecessor_counts;
use velk_ir::ir::{Cond, Expr, FunctionIr, Stmt};

/// The most tests one joined condition holds.
const MAX_TESTS: usize = 4;

pub(super) fn fold_conditions(nodes: &mut Vec<Node>) {
    for node in nodes.iter_mut() {
        match node {
            Node::If { then, els, .. } => {
                fold_conditions(then);
                fold_conditions(els);
            }
            Node::While { prefix, body, .. } => {
                fold_conditions(prefix);
                fold_conditions(body);
            }
            Node::DoWhile { body, .. } | Node::Forever { body } => fold_conditions(body),
            Node::Switch { arms, default, .. } => {
                for (_, body) in arms {
                    fold_conditions(body);
                }
                if let Some(body) = default {
                    fold_conditions(body);
                }
            }
            _ => {}
        }
    }
    let mut at = 0;
    while at < nodes.len() {
        if let Some(combined) = nested_guard(&nodes[at]) {
            nodes[at] = combined;
            continue;
        }
        if let Some(next) = nodes.get(at + 1)
            && let Some(combined) = terminal_guards(&nodes[at], next)
        {
            nodes[at] = combined;
            nodes.remove(at + 1);
            continue;
        }
        at += 1;
    }
}

fn selected_guard(node: &Node) -> Option<(Expr, &[Node])> {
    let Node::If {
        cond,
        lhs,
        rhs,
        then,
        els,
        ..
    } = node
    else {
        return None;
    };
    if !value_comparison(*cond) {
        return None;
    }
    let condition = truth(*cond, lhs, rhs);
    if els.is_empty() && !then.is_empty() {
        Some((condition, then))
    } else if then.is_empty() && !els.is_empty() {
        Some((truth(Cond::Eq, &condition, &Expr::Const(0)), els))
    } else {
        None
    }
}

fn combined_guard(first: Expr, second: Expr, body: &[Node], either: bool) -> Option<Node> {
    let (then, els) = if either {
        (Expr::Const(1), second)
    } else {
        (second, Expr::Const(0))
    };
    let condition = Expr::Select {
        cond: Cond::Ne,
        lhs: Box::new(first),
        rhs: Box::new(Expr::Const(0)),
        then: Box::new(then),
        els: Box::new(els),
    };
    if comparison_count(&condition) > MAX_TESTS {
        return None;
    }
    Some(Node::If {
        cond: Cond::Ne,
        lhs: condition,
        rhs: Expr::Const(0),
        then: body.to_vec(),
        els: Vec::new(),
        at: None,
    })
}

fn nested_guard(node: &Node) -> Option<Node> {
    let Some((first, body)) = selected_guard(node) else {
        return None;
    };
    let [inner] = body else {
        return None;
    };
    let Some((second, body)) = selected_guard(inner) else {
        return None;
    };
    combined_guard(first, second, body, false)
}

fn terminal_guards(first: &Node, second: &Node) -> Option<Node> {
    use super::merge_exits::comparable_statement;

    let (Some((first, body)), Some((second, other))) =
        (selected_guard(first), selected_guard(second))
    else {
        return None;
    };
    let (Some((last, prefix)), Some((other_last, other_prefix))) =
        (body.split_last(), other.split_last())
    else {
        return None;
    };
    let same = match (last, other_last) {
        (
            Node::Stmt(
                one @ (Stmt::Ret { .. }
                | Stmt::Br {
                    target: Some(_), ..
                }),
            ),
            Node::Stmt(two),
        ) => comparable_statement(one) == comparable_statement(two),
        (Node::Stmt(Stmt::Trap { .. }), Node::Stmt(Stmt::Trap { .. }))
        | (Node::Break { .. }, Node::Break { .. })
        | (Node::Continue { .. }, Node::Continue { .. }) => true,
        _ => false,
    };
    if !same || prefix.len() != other_prefix.len() {
        return None;
    }
    for (one, two) in prefix.iter().zip(other_prefix) {
        let (Node::Stmt(one @ (Stmt::Assign { .. } | Stmt::Store { .. })), Node::Stmt(two)) =
            (one, two)
        else {
            return None;
        };
        if comparable_statement(one) != comparable_statement(two) {
            return None;
        }
    }
    let mut shared = body.to_vec();
    super::merge_origins(&mut shared, other);
    combined_guard(first, second, &shared, true)
}

/// The function with each block that only tests, entered from one test
/// alone and going where that test goes on one side, joined into it.
pub(super) fn short_circuited(ir: &FunctionIr) -> Option<FunctionIr> {
    if ir
        .blocks
        .iter()
        .any(|block| matches!(block.stmts.last(), Some(Stmt::BrIndirect { .. })))
    {
        return None;
    }
    let mut ir = ir.clone();
    let mut changed = false;
    let mut block = 0;
    let mut entries = predecessor_counts(&ir);
    let mut index = block_positions(&ir);
    while block < ir.blocks.len() {
        match join(&ir, &entries, &index, block) {
            Some((stmt, removed)) => {
                *ir.blocks[block].stmts.last_mut().expect("a test") = stmt;
                ir.blocks.remove(removed);
                entries = predecessor_counts(&ir);
                index = block_positions(&ir);
                changed = true;
                // The joined test may complete the one before it in turn.
                block = block.saturating_sub(1);
            }
            None => block += 1,
        }
    }
    changed.then_some(ir)
}

fn block_positions(ir: &FunctionIr) -> HashMap<u64, usize> {
    ir.blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect()
}

// These conditions read processor flags rather than compare the two values.
fn value_comparison(cond: Cond) -> bool {
    !matches!(cond, Cond::Mi | Cond::Pl | Cond::Vs | Cond::Vc)
}

/// A test the condition can join: a comparison of values, not of flags.
fn test(stmt: Option<&Stmt>) -> Option<(Cond, &Expr, &Expr, u64)> {
    match stmt {
        Some(Stmt::Brif {
            cond,
            lhs,
            rhs,
            target,
            ..
        }) if value_comparison(*cond) => Some((*cond, lhs, rhs, *target)),
        _ => None,
    }
}

/// The test ending `block` joined with the block after it, or the one it
/// branches to, when that one only tests and nothing else enters it: the
/// new test and the position of the block it takes in.
fn join(
    ir: &FunctionIr,
    entries: &HashMap<u64, usize>,
    index: &HashMap<u64, usize>,
    block: usize,
) -> Option<(Stmt, usize)> {
    let Some((first, lhs, rhs, taken)) = test(ir.blocks[block].stmts.last()) else {
        return None;
    };
    let starts = |position: usize| ir.blocks.get(position).map(|block| block.start);
    let Some(fallthrough) = starts(block + 1) else {
        return None;
    };
    let position = |start: u64| index.get(&start).copied();
    let same = |one: u64, other: u64| same_place(ir, index, one, other);
    let first_test = || (first, lhs.clone(), rhs.clone());
    for second in [Some(block + 1), position(taken)].into_iter().flatten() {
        let candidate = &ir.blocks[second];
        if second == 0
            || second == block
            || entries.get(&candidate.start) != Some(&1)
            || candidate.stmts.len() != 1
        {
            continue;
        }
        let Some((cond, other_lhs, other_rhs, other)) = test(candidate.stmts.last()) else {
            continue;
        };
        let Some(after) = starts(second + 1) else {
            continue;
        };
        if [other, after].contains(&candidate.start) {
            continue;
        }
        let holds = truth(cond, other_lhs, other_rhs);
        let fails = truth(cond.invert(), other_lhs, other_rhs);
        let (test, then, els, target) = if second == block + 1 {
            if same(other, taken) {
                // a || b goes where both go; otherwise on.
                (first_test(), Expr::Const(1), holds, taken)
            } else if same(after, taken) {
                // !a && b goes where b goes; otherwise where both go.
                (
                    (first.invert(), lhs.clone(), rhs.clone()),
                    holds,
                    Expr::Const(0),
                    other,
                )
            } else {
                continue;
            }
        } else if same(other, fallthrough) {
            // a && !b goes where b falls; otherwise on.
            (first_test(), fails, Expr::Const(0), after)
        } else if same(after, fallthrough) {
            // a && b goes where b goes; otherwise on.
            (first_test(), holds, Expr::Const(0), other)
        } else {
            continue;
        };
        let (cond, lhs, rhs) = test;
        let joined = Expr::Select {
            cond,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            then: Box::new(then),
            els: Box::new(els),
        };
        if comparison_count(&joined) > MAX_TESTS {
            continue;
        }
        let stmt = Stmt::Brif {
            cond: Cond::Ne,
            lhs: joined,
            rhs: Expr::Const(0),
            target,
            at: None,
        };
        return Some((stmt, second));
    }
    None
}

/// Whether going to `one` does what going to `other` does: they lead to
/// the same block, or to blocks that only return the same value.
fn same_place(ir: &FunctionIr, index: &HashMap<u64, usize>, one: u64, other: u64) -> bool {
    let (one, other) = (
        follow_branches(ir, index, one),
        follow_branches(ir, index, other),
    );
    if one == other {
        return true;
    }
    let stmts = |start: u64| {
        index
            .get(&start)
            .map(|position| ir.blocks[*position].stmts.as_slice())
    };
    match (stmts(one), stmts(other)) {
        (Some([Stmt::Ret { value: a, .. }]), Some([Stmt::Ret { value: b, .. }])) => a == b,
        (Some([Stmt::Trap { .. }]), Some([Stmt::Trap { .. }])) => true,
        _ => false,
    }
}

/// Where control goes from a block start, past blocks that only jump.
pub(super) fn follow_branches(
    ir: &FunctionIr,
    index: &HashMap<u64, usize>,
    mut target: u64,
) -> u64 {
    for _ in 0..8 {
        match index
            .get(&target)
            .map(|position| ir.blocks[*position].stmts.as_slice())
        {
            Some(
                [
                    Stmt::Br {
                        target: Some(next), ..
                    },
                ],
            ) if *next != target => target = *next,
            _ => break,
        }
    }
    target
}

/// A test as a truth value, one when it holds; a joined test already is one.
fn truth(cond: Cond, lhs: &Expr, rhs: &Expr) -> Expr {
    if cond == Cond::Ne && matches!(rhs, Expr::Const(0)) && is_truth(lhs) {
        return lhs.clone();
    }
    Expr::Select {
        cond,
        lhs: Box::new(lhs.clone()),
        rhs: Box::new(rhs.clone()),
        then: Box::new(Expr::Const(1)),
        els: Box::new(Expr::Const(0)),
    }
}

/// A choice whose every outcome is zero or one.
fn is_truth(expr: &Expr) -> bool {
    match expr {
        Expr::Select { then, els, .. } => [then, els]
            .into_iter()
            .all(|value| matches!(value.as_ref(), Expr::Const(0 | 1)) || is_truth(value)),
        _ => false,
    }
}

/// How many comparisons a truth value makes.
fn comparison_count(expr: &Expr) -> usize {
    match expr {
        Expr::Select { lhs, then, els, .. } => {
            let own = if is_truth(lhs) {
                comparison_count(lhs)
            } else {
                1
            };
            own + [then, els]
                .into_iter()
                .map(|value| {
                    if is_truth(value) {
                        comparison_count(value)
                    } else {
                        0
                    }
                })
                .sum::<usize>()
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests;
