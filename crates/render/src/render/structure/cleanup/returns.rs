use super::{children, children_mut, terminates, writes_in};
use crate::render::structure::Node;
use std::collections::HashMap;
use velk_ir::ir::Stmt;

/// The most statements a copied return tail runs before it returns.
const TAIL_STATEMENTS: usize = 6;

/// The most lines the copies of one return tail may add in all.
pub(super) const TAIL_LINES: usize = 8;

pub(crate) fn flatten_early_returns(nodes: &mut Vec<Node>) {
    for node in nodes.iter_mut() {
        for child in children_mut(node) {
            flatten_early_returns(child);
        }
    }

    let mut flattened = Vec::with_capacity(nodes.len());
    for node in nodes.drain(..) {
        match node {
            Node::If {
                at,
                cond,
                lhs,
                rhs,
                then,
                els,
                ..
            } if !els.is_empty() && terminates(&then) => {
                flattened.push(Node::If {
                    cond,
                    lhs,
                    rhs,
                    then,
                    els: Vec::new(),
                    at,
                });
                flattened.extend(els);
            }
            other => flattened.push(other),
        }
    }
    *nodes = flattened;
}

/// Replaces each jump to a label that only runs a few statements before
/// returning, or before trapping after a call that does not return, with
/// those statements, while that adds no more than a few lines in all. A
/// tail that reads as one line, as `return f(x);` does, is copied to every
/// jump: the copy takes no more room than the goto.
pub(crate) fn inline_return_tails(nodes: &mut Vec<Node>) {
    fn jumps(nodes: &[Node], counts: &mut HashMap<u64, usize>) {
        for node in nodes {
            if let Node::Stmt(
                Stmt::Br {
                    target: Some(target),
                    ..
                }
                | Stmt::Brif { target, .. },
            ) = node
            {
                *counts.entry(*target).or_default() += 1;
            }
            for child in children(node) {
                jumps(child, counts);
            }
        }
    }
    fn bounded(nodes: &[Node], remaining: &mut usize, known: &HashMap<u64, Vec<Node>>) -> bool {
        fn cleanup(nodes: &[Node]) -> bool {
            nodes.iter().any(|node| match node {
                Node::Stmt(Stmt::Store { .. } | Stmt::Call { .. }) => true,
                Node::If { then, els, .. } => cleanup(then) || cleanup(els),
                _ => false,
            })
        }
        for node in nodes {
            if let Node::Stmt(Stmt::Br {
                target: Some(target),
                ..
            }) = node
            {
                let Some(tail) = known.get(target) else {
                    return false;
                };
                if !cleanup(tail) || !bounded(tail, remaining, known) {
                    return false;
                }
                continue;
            }
            let Some(left) = remaining.checked_sub(1) else {
                return false;
            };
            *remaining = left;
            match node {
                Node::Stmt(
                    Stmt::Assign { .. }
                    | Stmt::Store { .. }
                    | Stmt::Call { .. }
                    | Stmt::Unsupported { .. }
                    | Stmt::Ret { .. }
                    | Stmt::Trap { .. },
                ) => {}
                Node::Stmt(Stmt::Brif { target, .. }) => {
                    let Some(tail) = known.get(target) else {
                        return false;
                    };
                    if !cleanup(tail) || !bounded(tail, remaining, known) {
                        return false;
                    }
                }
                Node::If { then, els, .. } => {
                    if !bounded(then, remaining, known) || !bounded(els, remaining, known) {
                        return false;
                    }
                }
                _ => return false,
            }
        }
        true
    }
    fn collect(
        nodes: &[Node],
        following: &[&Node],
        known: &HashMap<u64, Vec<Node>>,
        tails: &mut HashMap<u64, Vec<Node>>,
    ) {
        for index in 0..nodes.len() {
            if let Node::Label(label) = nodes[index]
                && !known.contains_key(&label)
            {
                let mut tail = Vec::new();
                let mut remaining = TAIL_STATEMENTS + 1;
                let following_nodes = nodes[index + 1..].iter().chain(following.iter().copied());
                for next in following_nodes {
                    if matches!(next, Node::Label(_)) {
                        continue;
                    }
                    if !bounded(std::slice::from_ref(next), &mut remaining, known) {
                        break;
                    }
                    let mut expanded = vec![next.clone()];
                    replace(&mut expanded, known);
                    tail.extend(expanded);
                    if super::ends(&tail, false) {
                        tails.insert(label, tail);
                        break;
                    }
                }
            }
            if let Node::If { then, els, .. } = &nodes[index] {
                // Either arm falls through to the enclosing sequence. Keep
                // only as much of that sequence as a bounded tail can use.
                let continuation: Vec<&Node> = nodes[index + 1..]
                    .iter()
                    .chain(following.iter().copied())
                    .filter(|node| !matches!(node, Node::Label(_)))
                    .take(TAIL_STATEMENTS + 1)
                    .collect();
                collect(then, &continuation, known, tails);
                collect(els, &continuation, known, tails);
            } else {
                // Loop bodies repeat and switch cases may fall into another
                // case, so neither inherits the enclosing continuation.
                for child in children(&nodes[index]) {
                    collect(child, &[], known, tails);
                }
            }
        }
    }
    fn replace(nodes: &mut Vec<Node>, tails: &HashMap<u64, Vec<Node>>) {
        let mut index = 0;
        while index < nodes.len() {
            if let Node::Stmt(Stmt::Brif {
                cond,
                lhs,
                rhs,
                target,
                at,
            }) = &nodes[index]
                && let Some(tail) = tails.get(target)
            {
                nodes[index] = Node::If {
                    cond: *cond,
                    lhs: lhs.clone(),
                    rhs: rhs.clone(),
                    then: tail.clone(),
                    els: Vec::new(),
                    at: *at,
                };
                index += 1;
                continue;
            }
            if let Node::Stmt(Stmt::Br {
                target: Some(target),
                ..
            }) = &nodes[index]
                && let Some(tail) = tails.get(target)
            {
                let tail = tail.clone();
                let length = tail.len();
                nodes.splice(index..=index, tail);
                index += length;
                continue;
            }
            for child in children_mut(&mut nodes[index]) {
                replace(child, tails);
            }
            index += 1;
        }
    }
    let mut tails = HashMap::new();
    // A cleanup may jump to another short cleanup before returning or
    // resuming unwinding. Only expand tails already known to terminate;
    // cycles stay as branches, and the expanded body keeps the same bound.
    for _ in 0..=TAIL_STATEMENTS {
        let mut found = HashMap::new();
        collect(nodes, &[], &tails, &mut found);
        if found.is_empty() {
            break;
        }
        tails.extend(found);
    }
    let mut counts = HashMap::new();
    jumps(nodes, &mut counts);
    tails.retain(|label, tail| {
        let added = added_lines(tail);
        added.saturating_mul(counts.get(label).copied().unwrap_or(0)) <= TAIL_LINES
    });
    if !tails.is_empty() {
        replace(nodes, &tails);
    }
}

/// How many more lines a copy of `tail` takes than the goto it replaces:
/// one per statement before the last, but a return of what a call just
/// returned prints with the call.
fn added_lines(tail: &[Node]) -> usize {
    let fused = matches!(
        tail,
        [
            ..,
            Node::Stmt(Stmt::Call { .. }),
            Node::Stmt(Stmt::Ret { .. })
        ]
    );
    let lines: usize = tail
        .iter()
        .map(|node| match node {
            Node::If { then, els, .. } => {
                2 + added_lines(then)
                    + usize::from(!then.is_empty())
                    + if els.is_empty() {
                        0
                    } else {
                        1 + added_lines(els) + 1
                    }
            }
            _ => 1,
        })
        .sum();
    lines.saturating_sub(1 + usize::from(fused))
}

/// Returns the constant a variable holds on each path to a return, where
/// the path set it last, and drops assignments nothing reads any more.
pub(crate) fn return_known_constants(nodes: &mut Vec<Node>) {
    use velk_ir::ir::Expr;
    type Known = std::collections::HashMap<u16, u64>;
    fn walk(nodes: &mut [Node], known: &mut Known) {
        for node in nodes.iter_mut() {
            // A jump into a nested body can bypass the assignments before it.
            if !known.is_empty() && super::super::label_count(std::slice::from_ref(node)) != 0 {
                known.clear();
            }
            match node {
                Node::Stmt(Stmt::Ret { value, .. }) => {
                    let replaced = match value {
                        Expr::Reg { index, .. } => known.get(index).map(|c| Expr::Const(*c)),
                        Expr::Bin {
                            op: velk_ir::ir::BinOp::And,
                            lhs,
                            rhs,
                        } => match (lhs.as_ref(), rhs.as_ref()) {
                            (Expr::Reg { index, .. }, Expr::Const(mask)) => {
                                known.get(index).map(|c| Expr::Const(c & mask))
                            }
                            _ => None,
                        },
                        _ => None,
                    };
                    if let Some(replaced) = replaced {
                        *value = replaced;
                    }
                }
                Node::Stmt(stmt) => {
                    velk_ir::ir::visit::for_each_write(stmt, |written| {
                        known.remove(&written);
                    });
                    if let Stmt::Assign {
                        dest,
                        value: Expr::Const(c),
                        ..
                    } = stmt
                        && dest.index >= velk_ir::ir::VARIABLE_BASE
                        && dest.width == 64
                    {
                        known.insert(dest.index, *c);
                    }
                }
                Node::If { then, els, .. } => {
                    walk(then, &mut known.clone());
                    walk(els, &mut known.clone());
                    if !known.is_empty() {
                        let mut written = rustc_hash::FxHashSet::default();
                        writes_in(then, &mut written);
                        writes_in(els, &mut written);
                        known.retain(|variable, _| !written.contains(variable));
                    }
                }
                // A loop's body may run after its own later writes; a
                // label may be entered from anywhere.
                other => {
                    for child in children_mut(other) {
                        walk(child, &mut Known::new());
                    }
                    if matches!(other, Node::Label(_)) {
                        known.clear();
                    }
                    if !known.is_empty() {
                        let mut written = rustc_hash::FxHashSet::default();
                        writes_in(std::slice::from_ref(other), &mut written);
                        known.retain(|variable, _| !written.contains(variable));
                    }
                }
            }
        }
    }
    walk(nodes, &mut Known::new());
    // Assignments to variables nothing reads now go.
    let mut read = std::collections::HashSet::new();
    reads_in(nodes, &mut read);
    drop_unread(nodes, &read);
}

/// The registers the nodes read, at any depth.
fn reads_in(nodes: &[Node], out: &mut std::collections::HashSet<u16>) {
    for node in nodes {
        match node {
            Node::Stmt(stmt) => velk_ir::ir::visit::collect_statement_reads(stmt, out),
            Node::If {
                lhs,
                rhs,
                then,
                els,
                ..
            } => {
                velk_ir::ir::visit::collect_reads(lhs, out);
                velk_ir::ir::visit::collect_reads(rhs, out);
                reads_in(then, out);
                reads_in(els, out);
            }
            Node::DoWhile { lhs, rhs, body, .. } => {
                velk_ir::ir::visit::collect_reads(lhs, out);
                velk_ir::ir::visit::collect_reads(rhs, out);
                reads_in(body, out);
            }
            Node::While {
                prefix,
                lhs,
                rhs,
                body,
                ..
            } => {
                velk_ir::ir::visit::collect_reads(lhs, out);
                velk_ir::ir::visit::collect_reads(rhs, out);
                reads_in(prefix, out);
                reads_in(body, out);
            }
            Node::Forever { body } => reads_in(body, out),
            Node::Switch {
                index,
                arms,
                default,
                ..
            } => {
                velk_ir::ir::visit::collect_reads(index, out);
                for (_, body) in arms {
                    reads_in(body, out);
                }
                if let Some(body) = default {
                    reads_in(body, out);
                }
            }
            Node::Label(_) | Node::Break { .. } | Node::Continue { .. } => {}
        }
    }
}

/// Drops the assignments of constants to variables `read` does not hold,
/// and those right before a return that does not read them.
fn drop_unread(nodes: &mut Vec<Node>, read: &std::collections::HashSet<u16>) {
    nodes.retain(|node| {
        !matches!(node, Node::Stmt(Stmt::Assign { dest, value: velk_ir::ir::Expr::Const(_), .. })
            if dest.index >= velk_ir::ir::VARIABLE_BASE && !read.contains(&dest.index))
    });
    let mut index = 0;
    while index + 1 < nodes.len() {
        if let (
            Node::Stmt(Stmt::Assign {
                dest,
                value: velk_ir::ir::Expr::Const(_),
                ..
            }),
            Node::Stmt(ret @ Stmt::Ret { .. }),
        ) = (&nodes[index], &nodes[index + 1])
            && dest.index >= velk_ir::ir::VARIABLE_BASE
            && !velk_ir::ir::visit::statement_registers(ret)
                .1
                .contains(&dest.index)
        {
            nodes.remove(index);
            continue;
        }
        index += 1;
    }
    for node in nodes.iter_mut() {
        for child in children_mut(node) {
            drop_unread(child, read);
        }
    }
}

#[cfg(test)]
mod tests;
