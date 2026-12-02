use std::collections::{HashMap, HashSet};

use velk_ir::ir::{Expr, FunctionIr, Stmt};
use velk_types::types::CType;

/// Types values used exclusively as matching pointer arguments.
pub(super) fn call_pointer_types(ir: &mut FunctionIr, symbols: &super::Symbols) {
    let mut types = HashMap::<u16, CType>::new();
    let mut rejected = HashSet::new();
    let mut copies = Vec::new();
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        let mut accepted = HashSet::new();
        if let Stmt::Assign {
            dest,
            value: Expr::Reg { index, width: 64 },
            ..
        } = stmt
            && dest.width == 64
            && velk_ir::ir::is_temp(dest.index)
            && velk_ir::ir::is_temp(*index)
        {
            copies.push((dest.index, *index));
            accepted.insert(*index);
        }
        if let Stmt::Call {
            target: Some(target),
            through: None,
            args: Some(args),
            ..
        } = stmt
        {
            let parameters: Option<Vec<&CType>> = match ir.callee_signatures.get(target) {
                Some(signature) => Some(signature.params.iter().map(|(_, ty)| ty).collect()),
                None => symbols
                    .function_parameters
                    .get(target)
                    .map(|types| types.iter().collect())
                    .or_else(|| {
                        symbols
                            .original_or_printed_function_name(*target)
                            .and_then(|name| {
                                let name = velk_types::types::sanitize(name);
                                symbols
                                    .library_prototypes
                                    .get(&name)
                                    .or_else(|| {
                                        velk_prototypes::prototypes::of(
                                            &name,
                                            symbols.target_format
                                                == Some(velk_base::target::Format::MachO),
                                        )
                                    })
                                    .map(|prototype| prototype.params.iter().collect())
                            })
                    }),
            };
            if let Some(parameters) = parameters
                && parameters.len() <= args.len()
            {
                for (arg, ty) in args.iter().zip(parameters) {
                    if let Expr::Reg { index, width: 64 } = arg
                        && velk_ir::ir::is_temp(*index)
                        && ty.is_pointer()
                    {
                        accepted.insert(*index);
                        pointer_constraint(&mut types, &mut rejected, *index, ty);
                    } else {
                        velk_ir::ir::visit::expr_reads(arg, &mut rejected);
                    }
                }
            }
        }
        if let Stmt::Call {
            target: Some(target),
            through: None,
            ..
        } = stmt
            && let Some(output) = stmt.primary_call_output()
            && output.dest.width == 64
            && let Some(ty) = ir
                .callee_signatures
                .get(target)
                .map(|signature| &signature.ret)
                .or_else(|| symbols.function_returns.get(target))
            && ty.is_pointer()
        {
            pointer_constraint(&mut types, &mut rejected, output.dest.index, ty);
        }
        if let Stmt::Ret {
            value: Expr::Reg { index, width: 64 },
            ..
        } = stmt
            && ir.ret_type.is_pointer()
        {
            accepted.insert(*index);
            pointer_constraint(&mut types, &mut rejected, *index, &ir.ret_type);
        }
        if let Stmt::Brif {
            cond: velk_ir::ir::Cond::Eq | velk_ir::ir::Cond::Ne,
            lhs,
            rhs,
            ..
        } = stmt
        {
            for (value, other) in [(lhs, rhs), (rhs, lhs)] {
                if other == &Expr::Const(0)
                    && let Expr::Reg { index, width: 64 } = value
                    && types.get(index).is_some_and(CType::is_pointer)
                {
                    accepted.insert(*index);
                }
            }
        }
        for value in stmt.operands() {
            if let Expr::Reg { index, width: 64 } = value
                && accepted.contains(index)
            {
                continue;
            }
            velk_ir::ir::visit::expr_reads(value, &mut rejected);
        }
        if let Stmt::Assign { dest, .. } = stmt
            && dest.width != 64
        {
            rejected.insert(dest.index);
        }
        if let Stmt::Assign { dest, value, .. } = stmt
            && velk_analysis::analysis::variables::base(value)
                == Some(velk_arch::arch::stack_pointer(ir.isa))
        {
            rejected.insert(dest.index);
        }
        if let Stmt::Machine { outputs, .. } = stmt {
            rejected.extend(outputs.iter().map(|output| output.index));
        }
        for output in stmt.call_outputs() {
            if output.dest.width != 64 {
                rejected.insert(output.dest.index);
            }
        }
    }
    loop {
        let mut changed = false;
        for &(dest, source) in &copies {
            for (from, to) in [(dest, source), (source, dest)] {
                if rejected.contains(&from) {
                    changed |= rejected.insert(to);
                }
                if let Some(ty) = types.get(&from).cloned() {
                    changed |= pointer_constraint(&mut types, &mut rejected, to, &ty);
                }
            }
        }
        if !changed {
            break;
        }
    }
    for (index, ty) in types {
        if rejected.contains(&index)
            || ir
                .value_types
                .get(&index)
                .is_some_and(|given| !matches!(given, CType::Int { bytes: 8, .. }))
        {
            continue;
        }
        if !ir.pointer_values.contains(&index) {
            ir.pointer_values.push(index);
        }
        ir.value_types.insert(index, ty);
    }
}

fn pointer_constraint(
    types: &mut HashMap<u16, CType>,
    rejected: &mut HashSet<u16>,
    index: u16,
    ty: &CType,
) -> bool {
    match types.get(&index) {
        Some(previous) if previous == ty => false,
        Some(previous)
            if velk_prototypes::prototypes::void_pointer(ty)
                && !matches!(previous, CType::Pointer(target) if matches!(target.as_ref(), CType::Function { .. })) =>
        {
            false
        }
        Some(previous) if !velk_prototypes::prototypes::void_pointer(previous) => {
            rejected.insert(index)
        }
        _ => {
            types.insert(index, ty.clone());
            true
        }
    }
}

/// Whether `name` stands in `text` as a whole word.
pub(crate) fn mentions(text: &str, name: &str) -> bool {
    WordSearch::new(name).contains(text)
}

/// A whole-word search whose substring finder can be reused across lines.
pub(super) struct WordSearch<'a> {
    finder: memchr::memmem::Finder<'a>,
}

impl<'a> WordSearch<'a> {
    pub(super) fn new(name: &'a str) -> Self {
        Self {
            finder: memchr::memmem::Finder::new(name),
        }
    }

    pub(super) fn contains(&self, text: &str) -> bool {
        let word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
        let bytes = text.as_bytes();
        let name = self.finder.needle();
        if name.is_empty() {
            // Empty string matches occur only at UTF-8 character boundaries.
            return text.match_indices("").any(|(at, _)| {
                (at == 0 || !word(bytes[at - 1])) && !bytes.get(at).copied().is_some_and(word)
            });
        }
        self.finder.find_iter(bytes).any(|at| {
            (at == 0 || !word(bytes[at - 1]))
                && !bytes.get(at + name.len()).copied().is_some_and(word)
        })
    }
}

/// Whole words borrowed from a rendered body, including comments and literals.
pub(super) struct Mentions<'a> {
    text: &'a str,
    words: rustc_hash::FxHashSet<&'a str>,
}

impl<'a> Mentions<'a> {
    pub(super) fn new(text: &'a str) -> Self {
        let words = text
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .collect();
        Self { text, words }
    }

    pub(super) fn contains(&self, name: &str) -> bool {
        if !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            self.words.contains(name)
        } else {
            mentions(self.text, name)
        }
    }
}
