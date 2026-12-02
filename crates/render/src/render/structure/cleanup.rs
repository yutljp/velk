mod returns;
mod switch;

pub(crate) use returns::{flatten_early_returns, inline_return_tails, return_known_constants};
pub(crate) use switch::absorb_switch_tests;
pub(crate) use switch::fold_switch_exits;
pub(crate) use switch::order_switch_cases;
pub(crate) use switch::share_switch_tails;

use super::breaks_out;
use crate::render::structure::Node;
use velk_ir::ir::{Expr, Stmt};

/// A conditional branch to the block right after the loop reads as `break`.
/// Inside a nested loop or a switch a `break` would leave that instead, so
/// branches there stay.
pub(crate) fn fold_exit_branches(nodes: &mut [Node], exit: Option<u64>) {
    let Some(exit) = exit else {
        return;
    };
    for node in nodes.iter_mut() {
        match node {
            Node::Stmt(Stmt::Brif {
                cond,
                lhs,
                rhs,
                target,
                at,
            }) if *target == exit => {
                *node = Node::If {
                    cond: *cond,
                    lhs: lhs.clone(),
                    rhs: rhs.clone(),
                    then: vec![Node::Break { at: *at }],
                    els: Vec::new(),
                    at: *at,
                };
            }
            Node::If { then, els, .. } => {
                fold_exit_branches(then, Some(exit));
                fold_exit_branches(els, Some(exit));
            }
            _ => {}
        }
    }
}

/// `if (c) goto L; ...; L:` inside one body is `if (!c) { ... } L:`. The label
/// stays for other jumps to it; unused labels are pruned later.
pub(crate) fn fold_label_branches(nodes: &mut Vec<Node>) {
    let mut label_at = 0;
    while label_at < nodes.len() {
        let Node::Label(target) = nodes[label_at] else {
            label_at += 1;
            continue;
        };
        let branch_at = (0..label_at).rev().find(|position| {
            matches!(
                &nodes[*position],
                Node::Stmt(Stmt::Brif { target: inner, .. }) if *inner == target
            )
        });
        if let Some(branch_at) = branch_at
            && let Node::Stmt(Stmt::Brif {
                cond, lhs, rhs, at, ..
            }) = nodes[branch_at].clone()
        {
            let body: Vec<Node> = nodes
                .splice(branch_at + 1..label_at, std::iter::empty())
                .collect();
            nodes[branch_at] = Node::If {
                cond: cond.invert(),
                lhs,
                rhs,
                then: body,
                els: Vec::new(),
                at,
            };
            label_at = branch_at + 1;
        }
        label_at += 1;
    }
}

fn terminates(nodes: &[Node]) -> bool {
    matches!(
        nodes.last(),
        Some(Node::Stmt(
            Stmt::Ret { .. } | Stmt::Br { .. } | Stmt::BrIndirect { .. } | Stmt::Switch { .. }
        ))
    )
}

/// Moves the statements skipped by one arm into the other arm, so the
/// skipping arm can fall through to the shared label without a jump.
pub(super) fn fold_forward_exits(nodes: &mut Vec<Node>) {
    fold_forward_exits_to(nodes, None);
}

fn fold_forward_exits_to(nodes: &mut Vec<Node>, follow: Option<u64>) {
    fn fallthroughs(nodes: &[Node]) -> usize {
        match nodes.last() {
            Some(Node::If { then, els, .. }) => {
                fallthroughs(then).saturating_add(fallthroughs(els))
            }
            _ => usize::from(!ends(nodes, /* break_leaves */ true)),
        }
    }
    fn can_distribute(then: &[Node], els: &[Node], skipped: &[Node]) -> bool {
        let copies = fallthroughs(then).saturating_add(fallthroughs(els));
        skipped.len() <= 3
            && skipped.iter().all(|node| {
                matches!(
                    node,
                    Node::Stmt(Stmt::Assign { .. } | Stmt::Store { .. } | Stmt::Call { .. })
                )
            })
            && copies.saturating_sub(1).saturating_mul(skipped.len()) <= returns::TAIL_LINES
    }
    fn distribute(nodes: &mut Vec<Node>, target: u64, skipped: &[Node]) {
        let falls = !ends(nodes, /* break_leaves */ true);
        match nodes.last_mut() {
            Some(Node::Stmt(Stmt::Br {
                target: Some(jump), ..
            })) if *jump == target => {
                nodes.pop();
            }
            Some(Node::If { then, els, .. }) => {
                distribute(then, target, skipped);
                distribute(els, target, skipped);
            }
            _ if falls => nodes.extend_from_slice(skipped),
            _ => {}
        }
    }
    fn tail_targets(nodes: &[Node], targets: &mut Vec<u64>) {
        match nodes.last() {
            Some(Node::Stmt(Stmt::Br {
                target: Some(target),
                ..
            })) => targets.push(*target),
            Some(Node::If { then, els, .. }) => {
                tail_targets(then, targets);
                tail_targets(els, targets);
            }
            _ => {}
        }
    }
    for position in 0..nodes.len() {
        let next = match nodes.get(position + 1) {
            Some(Node::Label(label)) => Some(*label),
            Some(_) => None,
            None => follow,
        };
        if let Node::If { then, els, .. } = &mut nodes[position] {
            fold_forward_exits_to(then, next);
            fold_forward_exits_to(els, next);
        } else {
            for child in children_mut(&mut nodes[position]) {
                fold_forward_exits_to(child, None);
            }
        }
    }
    let mut index = nodes.len();
    while let Some(position) = index.checked_sub(1) {
        index = position;
        let Node::If { then, els, .. } = &nodes[position] else {
            continue;
        };
        let destination = [then, els].into_iter().enumerate().find_map(|(arm, body)| {
            let closed = ends(body, /* break_leaves */ true);
            let mut targets = Vec::new();
            tail_targets(body, &mut targets);
            for (offset, node) in nodes[position + 1..].iter().enumerate() {
                if let Node::Label(label) = node
                    && targets.contains(label)
                    && (closed
                        || can_distribute(then, els, &nodes[position + 1..position + 1 + offset]))
                {
                    return Some((arm, position + 1 + offset, *label, closed));
                }
            }
            match follow {
                Some(target)
                    if targets.contains(&target)
                        && (closed || can_distribute(then, els, &nodes[position + 1..])) =>
                {
                    Some((arm, nodes.len(), target, closed))
                }
                _ => None,
            }
        });
        let Some((arm, destination, target, closed)) = destination else {
            continue;
        };
        let skipped: Vec<Node> = nodes.drain(position + 1..destination).collect();
        let Node::If {
            cond, then, els, ..
        } = &mut nodes[position]
        else {
            unreachable!("the branch remains in place");
        };
        if !closed {
            distribute(then, target, &skipped);
            distribute(els, target, &skipped);
        } else if arm == 0 {
            drop_jumps_to_next(then, Some(target));
            els.extend(skipped);
        } else {
            drop_jumps_to_next(els, Some(target));
            then.extend(skipped);
        }
        if then.is_empty() && !els.is_empty() {
            *cond = cond.invert();
            std::mem::swap(then, els);
        }
    }
}

/// Folds a loop header's temporary reads into the exit test, so
/// `x8 = local_0; if (x8 == 0) break;` reads as `while (local_0 != 0)`.
/// Only values that merely move a register or read memory fold, only when
/// the body cannot observe the temporary first, and only when no other block,
/// such as the code after the loop, in `elsewhere` reads it.
pub(crate) fn fold_header(
    prefix: Vec<Node>,
    lhs: &Expr,
    rhs: &Expr,
    body: &[Node],
    elsewhere: &std::collections::HashSet<u16>,
) -> (Vec<Node>, Expr, Expr) {
    if prefix.is_empty() {
        return (prefix, lhs.clone(), rhs.clone());
    }
    let mut values: Vec<(u16, Expr)> = Vec::new();
    for node in &prefix {
        let Node::Stmt(Stmt::Assign { dest, value, .. }) = node else {
            return (prefix, lhs.clone(), rhs.clone());
        };
        if !moves_value(value) {
            return (prefix, lhs.clone(), rhs.clone());
        }
        let mut reads = std::collections::HashSet::new();
        velk_ir::ir::visit::collect_reads(value, &mut reads);
        if reads.contains(&dest.index) {
            return (prefix, lhs.clone(), rhs.clone());
        }
        let value = velk_ir::ir::visit::substitute_values(value.clone(), &values);
        values.retain(|(register, _)| *register != dest.index);
        values.push((dest.index, value));
    }
    // The body must not read a temporary before it overwrites it.
    let mut reads = std::collections::HashSet::new();
    collect_node_reads(body, &mut reads);
    let killed: Option<u16> = body.first().and_then(|node| match node {
        Node::Stmt(Stmt::Assign { dest, value, .. }) => {
            let mut own = std::collections::HashSet::new();
            velk_ir::ir::visit::collect_reads(value, &mut own);
            (!own.contains(&dest.index)).then_some(dest.index)
        }
        _ => None,
    });
    if values.iter().any(|(register, _)| {
        (reads.contains(register) && killed != Some(*register)) || elsewhere.contains(register)
    }) {
        return (prefix, lhs.clone(), rhs.clone());
    }
    let lhs = velk_ir::ir::visit::substitute_values(lhs.clone(), &values);
    let rhs = velk_ir::ir::visit::substitute_values(rhs.clone(), &values);
    (Vec::new(), lhs, rhs)
}

/// A plain register or memory read, optionally masked with `&`.
fn moves_value(value: &Expr) -> bool {
    match value {
        Expr::Reg { .. } | Expr::Load { .. } => true,
        Expr::Bin { op, lhs, .. } => {
            matches!(op, velk_ir::ir::BinOp::And)
                && matches!(lhs.as_ref(), Expr::Reg { .. } | Expr::Load { .. })
        }
        _ => false,
    }
}

fn collect_node_reads(nodes: &[Node], reads: &mut std::collections::HashSet<u16>) {
    for node in nodes {
        match node {
            Node::Stmt(stmt) => {
                reads.extend(velk_ir::ir::visit::statement_reads(stmt));
            }
            Node::If {
                lhs,
                rhs,
                then,
                els,
                ..
            } => {
                velk_ir::ir::visit::collect_reads(lhs, reads);
                velk_ir::ir::visit::collect_reads(rhs, reads);
                collect_node_reads(then, reads);
                collect_node_reads(els, reads);
            }
            Node::While {
                prefix,
                lhs,
                rhs,
                body,
                ..
            } => {
                collect_node_reads(prefix, reads);
                velk_ir::ir::visit::collect_reads(lhs, reads);
                velk_ir::ir::visit::collect_reads(rhs, reads);
                collect_node_reads(body, reads);
            }
            Node::DoWhile { lhs, rhs, body, .. } => {
                velk_ir::ir::visit::collect_reads(lhs, reads);
                velk_ir::ir::visit::collect_reads(rhs, reads);
                collect_node_reads(body, reads);
            }
            Node::Forever { body } => collect_node_reads(body, reads),
            Node::Switch { arms, default, .. } => {
                for (_, body) in arms {
                    collect_node_reads(body, reads);
                }
                if let Some(body) = default {
                    collect_node_reads(body, reads);
                }
            }
            Node::Break { .. } | Node::Continue { .. } | Node::Label(_) => {}
        }
    }
}

/// A branch to the loop's exit is a `break`, and a branch back to its
/// header is a `continue`. Nested loops keep their own exits, so their
/// bodies are left alone.
pub(crate) fn rewrite_loop_exits(nodes: &mut [Node], exit: Option<u64>, header: Option<u64>) {
    for node in nodes.iter_mut() {
        match node {
            Node::Stmt(Stmt::Br {
                target: Some(target),
                at,
            }) => {
                if Some(*target) == exit {
                    *node = Node::Break { at: *at };
                } else if Some(*target) == header {
                    *node = Node::Continue { at: *at };
                }
            }
            Node::Stmt(Stmt::Brif {
                cond,
                lhs,
                rhs,
                target,
                at,
            }) => {
                if Some(*target) == exit {
                    *node = Node::If {
                        cond: *cond,
                        lhs: lhs.clone(),
                        rhs: rhs.clone(),
                        then: vec![Node::Break { at: *at }],
                        els: Vec::new(),
                        at: *at,
                    };
                } else if Some(*target) == header {
                    *node = Node::If {
                        cond: *cond,
                        lhs: lhs.clone(),
                        rhs: rhs.clone(),
                        then: vec![Node::Continue { at: *at }],
                        els: Vec::new(),
                        at: *at,
                    };
                }
            }
            Node::If { then, els, .. } => {
                rewrite_loop_exits(then, exit, header);
                rewrite_loop_exits(els, exit, header);
            }
            Node::Switch { arms, default, .. } => {
                for (_, body) in arms {
                    rewrite_loop_exits(body, exit, header);
                }
                if let Some(body) = default {
                    rewrite_loop_exits(body, exit, header);
                }
            }
            _ => {}
        }
    }
}

pub(crate) fn prune_unreachable(nodes: &mut Vec<Node>) {
    let mut reachable = true;
    nodes.retain(|node| match node {
        Node::Stmt(stmt) => {
            if !reachable {
                return false;
            }
            if matches!(
                stmt,
                Stmt::Br { .. }
                    | Stmt::BrIndirect { .. }
                    | Stmt::Switch { .. }
                    | Stmt::Ret { .. }
                    | Stmt::Trap { .. }
            ) {
                reachable = false;
            }
            true
        }
        Node::Label(_) => {
            reachable = true;
            true
        }
        Node::Break { .. } | Node::Continue { .. } => {
            if !reachable {
                return false;
            }
            reachable = false;
            true
        }
        // Nothing after an `if` or a `switch` runs when every way through
        // it leaves.
        Node::If { .. } | Node::Switch { .. } => {
            if !reachable {
                return false;
            }
            reachable = !ends(std::slice::from_ref(node), true);
            true
        }
        // Only a `break` leaves a `for (;;)`; a label after it is reached
        // by its own jumps.
        Node::Forever { body } => {
            reachable = breaks_out(body);
            true
        }
        Node::DoWhile { .. } | Node::While { .. } => {
            reachable = true;
            true
        }
    });
    for node in nodes.iter_mut() {
        match node {
            Node::If { then, els, .. } => {
                prune_unreachable(then);
                prune_unreachable(els);
            }
            Node::DoWhile { body, .. } | Node::Forever { body } => prune_unreachable(body),
            Node::Switch { arms, default, .. } => {
                for (_, body) in arms {
                    prune_unreachable(body);
                }
                if let Some(body) = default {
                    prune_unreachable(body);
                }
            }
            Node::While { prefix, body, .. } => {
                prune_unreachable(prefix);
                prune_unreachable(body);
            }
            _ => {}
        }
    }
}

/// Whether a `continue` in `nodes` goes to the loop they are the body of.
fn continues_out(nodes: &[Node]) -> bool {
    nodes.iter().any(|node| match node {
        Node::Continue { .. } => true,
        Node::If { then, els, .. } => continues_out(then) || continues_out(els),
        Node::Switch { arms, default, .. } => {
            arms.iter().any(|(_, body)| continues_out(body))
                || default.as_deref().is_some_and(continues_out)
        }
        _ => false,
    })
}

/// Gives `for (;;)` loops the shape their tests have:
/// `for (;;) { if (c) { s } r }` where `s` never runs into `r` and `r`
/// leaves the function is `while (c) { s } r`, the `continue`s of `s`
/// going back to the test either way; and a body that ends in
/// `if (c) continue; t` with `t` leaving the function is
/// `do { ... } while (c); t`, when nothing before it continues, which a
/// `do`/`while` would send to the test instead of the top.
pub(crate) fn shape_forever_loops(nodes: &mut Vec<Node>) {
    for node in nodes.iter_mut() {
        for body in children_mut(node) {
            shape_forever_loops(body);
        }
    }
    let mut shaped = Vec::with_capacity(nodes.len());
    for node in std::mem::take(nodes) {
        let Node::Forever { body } = node else {
            shaped.push(node);
            continue;
        };
        if breaks_out(&body) {
            shaped.push(Node::Forever { body });
            continue;
        }
        let leaves = |tail: &[Node]| !tail.is_empty() && ends(tail, false) && !continues_out(tail);
        if let [Node::If { then, els, .. }, rest @ ..] = body.as_slice()
            && els.is_empty()
            && ends(then, false)
            && leaves(rest)
        {
            let mut body = body;
            let rest = body.split_off(1);
            let Some(Node::If {
                cond,
                lhs,
                rhs,
                mut then,
                at,
                ..
            }) = body.pop()
            else {
                unreachable!("the body starts with an if");
            };
            if matches!(then.last(), Some(Node::Continue { .. })) {
                then.pop();
            }
            shaped.push(Node::While {
                prefix: Vec::new(),
                cond,
                lhs,
                rhs,
                body: then,
                at,
            });
            shaped.extend(rest);
            continue;
        }
        let test = body.iter().position(|node| {
            matches!(node, Node::If { then, els, .. }
                if els.is_empty() && matches!(then.as_slice(), [Node::Continue { .. }]))
        });
        if let Some(test) = test
            && leaves(&body[test + 1..])
            && !continues_out(&body[..test])
        {
            let mut body = body;
            let tail = body.split_off(test + 1);
            let Some(Node::If {
                cond, lhs, rhs, at, ..
            }) = body.pop()
            else {
                unreachable!("the test is an if");
            };
            shaped.push(Node::DoWhile {
                cond,
                lhs,
                rhs,
                body,
                at,
            });
            shaped.extend(tail);
            continue;
        }
        shaped.push(Node::Forever { body });
    }
    *nodes = shaped;
}

/// Writes `if (c) continue; t` at the end of a loop's body as
/// `if (!c) { t }`: running off the end of the body goes on with the loop
/// as `continue` does. A tail with a label stays, as jumps enter it.
pub(crate) fn fold_trailing_continues(nodes: &mut [Node]) {
    for node in nodes.iter_mut() {
        if let Node::Forever { body } | Node::DoWhile { body, .. } | Node::While { body, .. } = node
        {
            fold_tail(body);
        }
        for body in children_mut(node) {
            fold_trailing_continues(body);
        }
    }
    fn fold_tail(body: &mut Vec<Node>) {
        let Some(test) = body.iter().rposition(|node| {
            matches!(node, Node::If { then, els, .. }
                if els.is_empty() && matches!(then.as_slice(), [Node::Continue { .. }]))
        }) else {
            return;
        };
        if body[test + 1..]
            .iter()
            .any(|node| matches!(node, Node::Label(_)))
        {
            return;
        }
        let tail = body.split_off(test + 1);
        let Some(Node::If {
            cond, lhs, rhs, at, ..
        }) = body.pop()
        else {
            unreachable!("the test is an if");
        };
        if !tail.is_empty() {
            body.push(Node::If {
                cond: cond.invert(),
                lhs,
                rhs,
                then: tail,
                els: Vec::new(),
                at,
            });
        }
    }
}

/// Whether control never runs off the end of `nodes`: they end in a return,
/// a jump or a trap, or in an `if` or a `switch` with a default all of whose
/// ways end so. A `break` leaves too where `break_leaves` says, as it does
/// out of a loop, but not out of a `switch`, after which it carries on.
pub(super) fn ends(nodes: &[Node], break_leaves: bool) -> bool {
    if !break_leaves && breaks_out(nodes) {
        return false;
    }
    match nodes.last() {
        Some(Node::Stmt(stmt)) => matches!(
            stmt,
            Stmt::Ret { .. }
                | Stmt::Br { .. }
                | Stmt::BrIndirect { .. }
                | Stmt::Switch { .. }
                | Stmt::Trap { .. }
        ),
        Some(Node::Continue { .. }) => true,
        Some(Node::Break { .. }) => break_leaves,
        Some(Node::Forever { body }) => !breaks_out(body),
        Some(Node::If { then, els, .. }) => ends(then, break_leaves) && ends(els, break_leaves),
        Some(Node::Switch {
            arms,
            default: Some(default),
            ..
        }) => arms.iter().all(|(_, body)| ends(body, false)) && ends(default, false),
        _ => false,
    }
}

pub(crate) fn collect_targets(nodes: &[Node], used: &mut std::collections::HashSet<u64>) {
    for node in nodes {
        match node {
            Node::Stmt(Stmt::Brif { target, .. }) | Node::Stmt(Stmt::BrifFlags { target, .. }) => {
                used.insert(*target);
            }
            Node::Stmt(Stmt::Br {
                target: Some(target),
                ..
            }) => {
                used.insert(*target);
            }
            Node::Stmt(Stmt::Switch { cases, default, .. }) => {
                for (_, target) in cases {
                    used.insert(*target);
                }
                if let Some(target) = default {
                    used.insert(*target);
                }
            }
            Node::If { then, els, .. } => {
                collect_targets(then, used);
                collect_targets(els, used);
            }
            Node::DoWhile { body, .. } | Node::Forever { body } => collect_targets(body, used),
            Node::Switch { arms, default, .. } => {
                for (_, body) in arms {
                    collect_targets(body, used);
                }
                if let Some(body) = default {
                    collect_targets(body, used);
                }
            }
            Node::While { prefix, body, .. } => {
                collect_targets(prefix, used);
                collect_targets(body, used);
            }
            _ => {}
        }
    }
}

pub(crate) fn prune_labels(nodes: &mut Vec<Node>, used: &std::collections::HashSet<u64>) {
    nodes.retain(|node| match node {
        Node::Label(address) => used.contains(address),
        _ => true,
    });
    for node in nodes.iter_mut() {
        for child in children_mut(node) {
            prune_labels(child, used);
        }
    }
}

/// The node lists directly inside a node.
pub(super) fn children(node: &Node) -> Vec<&Vec<Node>> {
    match node {
        Node::If { then, els, .. } => vec![then, els],
        Node::DoWhile { body, .. } | Node::Forever { body } => vec![body],
        Node::While { prefix, body, .. } => vec![prefix, body],
        Node::Switch { arms, default, .. } => arms
            .iter()
            .map(|(_, body)| body)
            .chain(default.iter())
            .collect(),
        Node::Stmt(_) | Node::Label(_) | Node::Break { .. } | Node::Continue { .. } => Vec::new(),
    }
}

/// The same, to change.
pub(in crate::render) fn children_mut(node: &mut Node) -> Vec<&mut Vec<Node>> {
    match node {
        Node::If { then, els, .. } => vec![then, els],
        Node::DoWhile { body, .. } | Node::Forever { body } => vec![body],
        Node::While { prefix, body, .. } => vec![prefix, body],
        Node::Switch { arms, default, .. } => arms
            .iter_mut()
            .map(|(_, body)| body)
            .chain(default.iter_mut())
            .collect(),
        Node::Stmt(_) | Node::Label(_) | Node::Break { .. } | Node::Continue { .. } => Vec::new(),
    }
}

/// Undoes the inversion compilers make of a counting loop: after a test
/// that leaves unless `n >= 1`, `i = 0; do { ...; i += 1; } while (i != n);`
/// runs as `while (i < n)`, which reads as the `for` loop it was. The body
/// may change neither `i` nor `n` but at its last step.
pub(crate) fn undo_loop_inversion(nodes: &mut Vec<Node>) {
    invert_loops(nodes, &std::collections::HashSet::new());
}

/// The same, with `known` the registers an enclosing test leaves at least
/// one.
fn invert_loops(nodes: &mut Vec<Node>, known: &std::collections::HashSet<u16>) {
    use velk_ir::ir::{BinOp, Cond, Expr};
    let register = |expr: &Expr| match expr {
        Expr::Reg { index, .. } => Some(*index),
        Expr::Bin {
            op: BinOp::And,
            lhs,
            rhs,
        } if matches!(rhs.as_ref(), Expr::Const(0xffff_ffff)) => match lhs.as_ref() {
            Expr::Reg { index, .. } => Some(*index),
            _ => None,
        },
        _ => None,
    };
    let below_one = |cond: &Cond, lhs: &Expr, rhs: &Expr| match (cond, register(lhs), rhs) {
        (Cond::Lt, Some(n), Expr::Const(1)) | (Cond::Le, Some(n), Expr::Const(0)) => Some(n),
        _ => None,
    };
    let mut known = known.clone();
    let mut index = 0;
    while index < nodes.len() {
        // What a test that leaves here guarantees holds for what follows.
        if let Node::If {
            cond,
            lhs,
            rhs,
            then,
            els,
            ..
        } = &nodes[index]
            && els.is_empty()
            && ends(then, false)
            && let Some(limit) = below_one(cond, lhs, rhs)
        {
            known.insert(limit);
        }
        for child in children_mut(&mut nodes[index]) {
            let mut inner = std::collections::HashSet::new();
            if !known.is_empty() {
                let mut written = rustc_hash::FxHashSet::default();
                writes_in(child, &mut written);
                inner.extend(known.iter().filter(|register| !written.contains(register)));
            }
            invert_loops(child, &inner);
        }
        if let Node::Stmt(stmt) = &nodes[index] {
            velk_ir::ir::visit::for_each_write(stmt, |written| {
                known.remove(&written);
            });
        }
        let Node::DoWhile {
            cond: Cond::Ne,
            lhs,
            rhs,
            body,
            ..
        } = &nodes[index]
        else {
            index += 1;
            continue;
        };
        // The counter steps by one at the end of the body.
        let Some((Node::Stmt(Stmt::Assign { dest, value, .. }), rest)) = body.split_last() else {
            index += 1;
            continue;
        };
        let counter = dest.index;
        let steps = matches!(value, Expr::Bin { op: BinOp::Add, lhs: base, rhs: one }
            if register(base) == Some(counter) && matches!(one.as_ref(), Expr::Const(1)))
            || matches!(value, Expr::Bin { op: BinOp::And, lhs: inner, rhs: mask }
                if matches!(mask.as_ref(), Expr::Const(0xffff_ffff))
                    && matches!(inner.as_ref(), Expr::Bin { op: BinOp::Add, lhs: base, rhs: one }
                        if register(base) == Some(counter) && matches!(one.as_ref(), Expr::Const(1))));
        let limit = match (register(lhs), register(rhs)) {
            (Some(a), Some(b)) if a == counter => b,
            (Some(a), Some(b)) if b == counter => a,
            _ => u16::MAX,
        };
        if !steps || limit == u16::MAX || !known.contains(&limit) {
            index += 1;
            continue;
        }
        let mut written = rustc_hash::FxHashSet::default();
        writes_in(rest, &mut written);
        if written.contains(&counter) || written.contains(&limit) {
            index += 1;
            continue;
        }
        // The counter set to zero before the loop, with what comes between
        // leaving it alone.
        let mut start = None;
        let reversed_nodes = nodes[..index].iter().enumerate().rev();
        for (at, before) in reversed_nodes {
            match before {
                Node::Stmt(Stmt::Assign { dest, value, .. }) if dest.index == counter => {
                    if matches!(value, Expr::Const(0)) {
                        start = Some(at);
                    }
                    break;
                }
                Node::Stmt(stmt @ (Stmt::Assign { .. } | Stmt::Store { .. })) => {
                    let (writes, reads) = velk_ir::ir::visit::statement_registers(stmt);
                    if writes.contains(&counter) || reads.contains(&counter) {
                        break;
                    }
                }
                _ => break,
            }
        }
        let Some(start) = start else {
            index += 1;
            continue;
        };
        let Node::DoWhile {
            lhs, rhs, body, at, ..
        } = nodes[index].clone()
        else {
            index += 1;
            continue;
        };
        let (lhs, rhs) = if register(&lhs) == Some(counter) {
            (lhs, rhs)
        } else {
            (rhs, lhs)
        };
        nodes[index] = Node::While {
            prefix: Vec::new(),
            cond: Cond::Lt,
            lhs,
            rhs,
            body,
            at,
        };
        // The counter's start goes right before the loop, as a `for` has it.
        let init = nodes.remove(start);
        nodes.insert(index - 1, init);
        index += 1;
    }
}

/// The registers the nodes write, at any depth.
fn writes_in(nodes: &[Node], out: &mut rustc_hash::FxHashSet<u16>) {
    for node in nodes {
        if let Node::Stmt(stmt) = node {
            velk_ir::ir::visit::for_each_write(stmt, |register| {
                out.insert(register);
            });
        }
        for child in children(node) {
            writes_in(child, out);
        }
    }
}

/// Drops a jump to the label that comes next anyway: at the end of a
/// sequence, or of an `if` branch, that the label follows.
pub(crate) fn drop_jumps_to_next(nodes: &mut Vec<Node>, follow: Option<u64>) {
    let mut index = 0;
    while index < nodes.len() {
        let next = match nodes.get(index + 1) {
            Some(Node::Label(label)) => Some(*label),
            Some(_) => None,
            None => follow,
        };
        match &mut nodes[index] {
            Node::Stmt(Stmt::Br {
                target: Some(target),
                at,
            }) if Some(*target) == next => {
                nodes.remove(index);
                continue;
            }
            Node::If { then, els, .. } => {
                drop_jumps_to_next(then, next);
                drop_jumps_to_next(els, next);
            }
            Node::DoWhile { body, .. } | Node::Forever { body } => drop_jumps_to_next(body, None),
            Node::While { prefix, body, .. } => {
                drop_jumps_to_next(prefix, None);
                drop_jumps_to_next(body, None);
            }
            Node::Switch { arms, default, .. } => {
                for (_, body) in arms {
                    drop_jumps_to_next(body, None);
                }
                if let Some(body) = default {
                    drop_jumps_to_next(body, None);
                }
            }
            _ => {}
        }
        index += 1;
    }
}

#[cfg(test)]
mod tests;
