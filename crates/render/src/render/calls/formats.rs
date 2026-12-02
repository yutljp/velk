//! Calls whose arguments a format string counts, where one call in the
//! code is printed once for each way of reaching it.

use std::collections::HashMap;

use velk_ir::ir::{Expr, FunctionIr, Stmt};
use velk_types::types::Convention;

use crate::render::structure::Node;

/// Leaves a call to a function that reads a format only the arguments the
/// format asks for, where the statements before the call in its sequence
/// set the format to one string. A call reached with several formats
/// passes what the longest of them reads; printed once for each, it
/// passes what that one reads. `strings` gives the text at an address.
/// Returns each call changed, as it was and as it is.
pub(in crate::render) fn trim(
    nodes: &mut [Node],
    ir: &FunctionIr,
    strings: &HashMap<u64, &str>,
) -> Vec<(Stmt, Stmt)> {
    let mut changed = Vec::new();
    if !ir.callee_named_arguments.is_empty() {
        trim_sequence(nodes, ir, strings, &mut changed);
    }
    changed
}

fn trim_sequence(
    nodes: &mut [Node],
    ir: &FunctionIr,
    strings: &HashMap<u64, &str>,
    changed: &mut Vec<(Stmt, Stmt)>,
) {
    let mut held: HashMap<u16, u64> = HashMap::new();
    for node in nodes {
        match node {
            Node::Stmt(stmt) => statement(stmt, ir, strings, &mut held, changed),
            other => {
                held.clear();
                for body in crate::render::structure::children_mut(other) {
                    trim_sequence(body, ir, strings, changed);
                }
            }
        }
    }
}

/// Follows the constants `stmt` leaves in variables and trims it where it
/// is such a call.
fn statement(
    stmt: &mut Stmt,
    ir: &FunctionIr,
    strings: &HashMap<u64, &str>,
    held: &mut HashMap<u16, u64>,
    changed: &mut Vec<(Stmt, Stmt)>,
) {
    let before = stmt.clone();
    let mut trimmed = false;
    if let Stmt::Call {
        target: Some(target),
        convention: Convention::O32,
        args: Some(args),
        ..
    } = stmt
        && let Some(named) = ir.callee_named_arguments.get(target)
        && let Some(format) = args.get(usize::from(*named) - 1)
        && let Some(address) = match format {
            Expr::Const(address) => Some(*address),
            Expr::Reg { index, .. } => held.get(index).copied(),
            _ => None,
        }
        && let Some(text) = strings.get(&address)
    {
        let (words, skipped) =
            velk_analysis::analysis::variadic::o32_argument_words(text, usize::from(*named));
        // Each argument printed is one word while none was skipped.
        if skipped.is_empty() && words < args.len() {
            args.truncate(words);
            trimmed = true;
        }
    }
    if trimmed {
        changed.push((before, stmt.clone()));
    }
    match stmt {
        Stmt::Assign {
            dest,
            value: Expr::Const(value),
            ..
        } => {
            held.insert(dest.index, *value);
        }
        other => {
            for register in velk_ir::ir::visit::statement_registers(other).0 {
                held.remove(&register);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::trim;
    use crate::render::structure::Node;
    use velk_base::target::Isa;
    use velk_ir::ir::{Cond, Expr, FunctionIr, RegRef, Stmt};
    use velk_types::types::{CallKind, Convention};

    const CALLEE: u64 = 0x2000;

    fn call(args: Vec<Expr>) -> Stmt {
        Stmt::Call {
            kind: CallKind::Invoke,
            target: Some(CALLEE),
            through: None,
            convention: Convention::O32,
            args: Some(args),
            floats_named: true,
            abi: None,
            outputs: velk_ir::ir::fallback_call_outputs(Convention::O32, None),
            clobbers: None,
            via: None,
            at: None,
        }
    }

    fn set(index: u16, value: u64) -> Node {
        Node::Stmt(Stmt::Assign {
            dest: RegRef { index, width: 64 },
            value: Expr::Const(value),
            at: None,
        })
    }

    fn arguments(node: &Node) -> usize {
        match node {
            Node::Stmt(Stmt::Call {
                args: Some(args), ..
            }) => args.len(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_call_keeps_what_the_format_of_its_own_path_reads() {
        let mut ir = FunctionIr::single_block(Isa::Mips32, Vec::new());
        ir.callee_named_arguments.insert(CALLEE, 1);
        let strings = HashMap::from([(0x100, "no value"), (0x200, "%d of %s"), (0x300, "%lld")]);
        let four = || {
            vec![
                Expr::reg(70, 64),
                Expr::reg(1, 64),
                Expr::reg(2, 64),
                Expr::reg(3, 64),
            ]
        };
        let mut nodes = vec![Node::If {
            at: None,
            cond: Cond::Eq,
            lhs: Expr::reg(9, 64),
            rhs: Expr::Const(0),
            then: vec![set(70, 0x100), Node::Stmt(call(four()))],
            els: vec![set(70, 0x200), Node::Stmt(call(four()))],
        }];
        // The format is set outside the sequence the call is in: left alone.
        nodes.push(Node::Stmt(call(four())));
        // A 64-bit value skips a word, so the words are not the arguments.
        nodes.push(set(70, 0x300));
        nodes.push(Node::Stmt(call(four())));
        // A constant format with nothing more to read.
        let mut constant = four();
        constant[0] = Expr::Const(0x100);
        nodes.push(Node::Stmt(call(constant)));
        let changed = trim(&mut nodes, &ir, &strings);
        let Node::If { then, els, .. } = &nodes[0] else {
            panic!("{nodes:?}");
        };
        assert_eq!(arguments(&then[1]), 1);
        assert_eq!(arguments(&els[1]), 3);
        assert_eq!(arguments(&nodes[1]), 4);
        assert_eq!(arguments(&nodes[3]), 4);
        assert_eq!(arguments(&nodes[4]), 1);
        assert_eq!(changed.len(), 3);
        // A function with no such callee is left as it is.
        ir.callee_named_arguments.clear();
        let mut nodes = vec![set(70, 0x100), Node::Stmt(call(four()))];
        assert!(trim(&mut nodes, &ir, &strings).is_empty());
        assert_eq!(arguments(&nodes[1]), 4);
    }
}
