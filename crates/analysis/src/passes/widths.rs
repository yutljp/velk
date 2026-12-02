use std::collections::HashMap;

use velk_ir::ir::{Block, Expr, FunctionIr, Stmt};

/// Whether the function at an address returns only 32-bit values.
pub type NarrowReturn<'a> = &'a dyn Fn(u64) -> bool;

/// The widths each register is written at. A write is 32-bit when the
/// lifter wrapped the value in a zero-extension mask, or when it is the
/// result of a call to a function returning 32 bits; a constant that fits
/// in 32 bits is width 0, as wide as whatever else the register holds;
/// anything else writes all 64 bits.
fn register_writes(blocks: &[Block], narrow_return: NarrowReturn<'_>) -> HashMap<u16, Vec<u8>> {
    use velk_ir::ir::BinOp;

    let mut writes: HashMap<u16, Vec<u8>> = HashMap::new();
    for block in blocks {
        for stmt in &block.stmts {
            match stmt {
                Stmt::Assign { dest, value, .. } => {
                    let width = match value {
                        Expr::Bin {
                            op: BinOp::And,
                            rhs,
                            ..
                        } if matches!(rhs.as_ref(), Expr::Const(0xffff_ffff)) => 32,
                        Expr::Const(value) if *value <= 0xffff_ffff => 0,
                        _ => 64,
                    };
                    writes.entry(dest.index).or_default().push(width);
                }
                Stmt::Call { target, .. } => {
                    let narrow = !stmt.has_declared_call() && target.is_some_and(narrow_return);
                    let returned = stmt.primary_call_output().map(|output| output.dest.index);
                    for written in velk_ir::ir::visit::statement_registers(stmt).0 {
                        let width = if narrow && Some(written) == returned {
                            32
                        } else {
                            64
                        };
                        writes.entry(written).or_default().push(width);
                    }
                }
                _ => {
                    for written in velk_ir::ir::visit::statement_registers(stmt).0 {
                        writes.entry(written).or_default().push(64);
                    }
                }
            }
        }
    }
    writes
}

fn only_32_bit_writes(writes: &HashMap<u16, Vec<u8>>, register: u16) -> bool {
    writes
        .get(&register)
        .is_some_and(|widths| !widths.is_empty() && widths.iter().all(|width| *width == 32))
}

/// Whether every return of the lifted `blocks` returns a register written
/// at 32 bits, and otherwise only with constants that fit, so the function
/// returns 32-bit values.
pub fn returns_32(blocks: &[Block], narrow_return: NarrowReturn<'_>) -> bool {
    let writes = register_writes(blocks, narrow_return);
    let mut returns = blocks
        .iter()
        .filter_map(|block| match block.stmts.last() {
            Some(Stmt::Ret { value, .. }) => Some(value),
            _ => None,
        })
        .peekable();
    returns.peek().is_some()
        && returns.all(|value| {
            let Expr::Reg { index, width: 64 } = value else {
                return false;
            };
            writes.get(index).is_some_and(|widths| {
                widths.contains(&32) && widths.iter().all(|width| *width <= 32)
            })
        })
}

/// Registers read and written only as 32-bit values become 32-bit variables
/// without the lifter's zero-extension masks; returns those registers.
pub fn specialize_widths(
    ir: &mut FunctionIr,
    narrow_return: NarrowReturn<'_>,
) -> std::collections::HashSet<u16> {
    use std::collections::HashSet;
    use velk_ir::ir::BinOp;

    let writes = register_writes(&ir.blocks, narrow_return);

    // A returned register that is only ever written at 32 bits returns its
    // 32-bit view.
    for block in &mut ir.blocks {
        for stmt in &mut block.stmts {
            let Stmt::Ret { value, .. } = stmt else {
                continue;
            };
            let Expr::Reg { index, width: 64 } = value else {
                continue;
            };
            if only_32_bit_writes(&writes, *index) {
                *value = Expr::Reg {
                    index: *index,
                    width: 32,
                };
            }
        }
    }

    // A register under a `& 0xffffffff` mask is a 32-bit read; any other
    // reference reads at its own width.
    let mut reads: HashMap<u16, Vec<u8>> = HashMap::new();
    for block in &mut ir.blocks {
        for stmt in &mut block.stmts {
            map_stmt(stmt, &mut |expr| {
                let expr = expr.clone();
                fn visit(expr: &Expr, reads: &mut HashMap<u16, Vec<u8>>) {
                    match expr {
                        Expr::Const(_) => {}
                        Expr::Reg { index, width } => {
                            reads.entry(*index).or_default().push(*width);
                        }
                        Expr::Bin {
                            op: BinOp::And,
                            lhs,
                            rhs,
                            ..
                        } if matches!(rhs.as_ref(), Expr::Const(0xffff_ffff)) => match lhs.as_ref()
                        {
                            Expr::Reg { index, .. } => {
                                reads.entry(*index).or_default().push(32);
                            }
                            other => visit(other, reads),
                        },
                        Expr::Bin { lhs, rhs, .. } => {
                            visit(lhs, reads);
                            visit(rhs, reads);
                        }
                        Expr::Load { addr, .. } => visit(addr, reads),
                        Expr::SignExtend { value, .. } => visit(value, reads),
                        Expr::Select {
                            lhs,
                            rhs,
                            then,
                            els,
                            ..
                        } => {
                            visit(lhs, reads);
                            visit(rhs, reads);
                            visit(then, reads);
                            visit(els, reads);
                        }
                        Expr::Apply { args, .. } => {
                            for arg in args {
                                visit(arg, reads);
                            }
                        }
                    }
                }
                visit(&expr, &mut reads);
                expr
            });
        }
    }

    let registers_used_only_at_32_bits: HashSet<u16> = reads
        .keys()
        .chain(writes.keys())
        .copied()
        .filter(|index| {
            let read_all_32 = reads
                .get(index)
                .is_none_or(|widths| widths.iter().all(|width| *width == 32));
            let write_all_32 = writes
                .get(index)
                .is_none_or(|widths| widths.iter().all(|width| *width == 32));
            *index != u16::MAX && read_all_32 && write_all_32
        })
        .collect();

    for block in &mut ir.blocks {
        for stmt in &mut block.stmts {
            map_stmt(stmt, &mut |expr| {
                rewrite_read_masks(expr, &registers_used_only_at_32_bits)
            });
            for dest in velk_ir::ir::visit::statement_destinations_mut(stmt) {
                if registers_used_only_at_32_bits.contains(&dest.index) {
                    dest.width = 32;
                }
            }
            if let Stmt::Assign { dest, value, .. } = stmt
                && registers_used_only_at_32_bits.contains(&dest.index)
                && let Expr::Bin {
                    op: BinOp::And,
                    lhs,
                    rhs,
                } = value
                && matches!(rhs.as_ref(), Expr::Const(0xffff_ffff))
            {
                *value = (**lhs).clone();
            }
        }
    }

    registers_used_only_at_32_bits
}

/// Whether `value` always is the sign extension of its low 32 bits, given
/// the variables in `words` are.
fn extended_word(value: &Expr, words: &std::collections::HashSet<u16>) -> bool {
    use velk_ir::ir::{BinOp, Operation};
    match value {
        Expr::SignExtend { width, .. } => *width <= 4,
        Expr::Const(value) => *value as i64 == i64::from(*value as i32),
        Expr::Load { width, signed, .. } => (*signed && *width <= 4) || *width <= 2,
        Expr::Reg { index, width: 64 } => words.contains(index),
        Expr::Select { then, els, .. } => extended_word(then, words) && extended_word(els, words),
        Expr::Bin {
            op: BinOp::And,
            rhs,
            ..
        } => matches!(rhs.as_ref(), Expr::Const(mask) if *mask <= 0x7fff_ffff),
        Expr::Apply { op, .. } => matches!(
            op,
            Operation::FloatEqual(_)
                | Operation::FloatLess(_)
                | Operation::FloatLessEqual(_)
                | Operation::FloatUnordered(_)
        ),
        _ => false,
    }
}

/// `value` with the sign extensions from 32 bits dropped that its low 32
/// bits do not depend on: under sums, products, bitwise operations and the
/// shifted operand of a left shift.
fn low_word(value: Expr) -> Expr {
    use velk_ir::ir::BinOp;
    match value {
        Expr::SignExtend { value, width: 4 } => low_word(*value),
        Expr::Bin { op, lhs, rhs }
            if matches!(
                op,
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::And | BinOp::Or | BinOp::Xor
            ) =>
        {
            Expr::Bin {
                op,
                lhs: Box::new(low_word(*lhs)),
                rhs: Box::new(low_word(*rhs)),
            }
        }
        Expr::Bin {
            op: BinOp::Shl,
            lhs,
            rhs,
        } if matches!(rhs.as_ref(), Expr::Const(count) if *count < 32) => Expr::Bin {
            op: BinOp::Shl,
            lhs: Box::new(low_word(*lhs)),
            rhs,
        },
        Expr::Select {
            cond,
            lhs,
            rhs,
            then,
            els,
        } => Expr::Select {
            cond,
            lhs,
            rhs,
            then: Box::new(low_word(*then)),
            els: Box::new(low_word(*els)),
        },
        other => other,
    }
}

/// The operand of a comparison of sign-extended words, as a 32-bit value:
/// comparing the words gives what comparing their extensions gives.
fn compared_word(value: &Expr) -> Option<Expr> {
    use velk_ir::ir::BinOp;
    match value {
        Expr::SignExtend { value, width: 4 } => Some(match value.as_ref() {
            Expr::Reg { width: 32, .. } => (**value).clone(),
            other => Expr::Bin {
                op: BinOp::And,
                lhs: Box::new(low_word(other.clone())),
                rhs: Box::new(Expr::Const(0xffff_ffff)),
            },
        }),
        Expr::Const(value) if *value as i64 == i64::from(*value as i32) => {
            Some(Expr::Const(value & 0xffff_ffff))
        }
        _ => None,
    }
}

fn compare_words(cond: velk_ir::ir::Cond, lhs: &mut Expr, rhs: &mut Expr) {
    use velk_ir::ir::Cond;
    if !matches!(
        cond,
        Cond::Eq
            | Cond::Ne
            | Cond::Lt
            | Cond::Ge
            | Cond::Gt
            | Cond::Le
            | Cond::Cc
            | Cond::Cs
            | Cond::Hi
            | Cond::Ls
    ) || !(matches!(lhs, Expr::SignExtend { .. }) || matches!(rhs, Expr::SignExtend { .. }))
    {
        return;
    }
    if let (Some(left), Some(right)) = (compared_word(lhs), compared_word(rhs)) {
        *lhs = left;
        *rhs = right;
    }
}

/// Rewrites every expression inside `expr`, children first.
fn rewrite_words(expr: &Expr, words: &std::collections::HashSet<u16>) -> Expr {
    let again = |expr: &Expr| rewrite_words(expr, words);
    match expr {
        Expr::Reg { index, width: 64 } if words.contains(index) => Expr::SignExtend {
            value: Box::new(Expr::Reg {
                index: *index,
                width: 32,
            }),
            width: 4,
        },
        Expr::Reg { .. } | Expr::Const(_) => expr.clone(),
        Expr::Bin { op, lhs, rhs } => Expr::Bin {
            op: *op,
            lhs: Box::new(again(lhs)),
            rhs: Box::new(again(rhs)),
        },
        Expr::Load {
            addr,
            width,
            signed,
        } => Expr::Load {
            addr: Box::new(again(addr)),
            width: *width,
            signed: *signed,
        },
        Expr::SignExtend { value, width } => {
            let value = again(value);
            Expr::SignExtend {
                value: Box::new(if *width == 4 { low_word(value) } else { value }),
                width: *width,
            }
        }
        Expr::Select {
            cond,
            lhs,
            rhs,
            then,
            els,
        } => {
            let (mut lhs, mut rhs) = (again(lhs), again(rhs));
            compare_words(*cond, &mut lhs, &mut rhs);
            Expr::Select {
                cond: *cond,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                then: Box::new(again(then)),
                els: Box::new(again(els)),
            }
        }
        Expr::Apply { op, args } => Expr::Apply {
            op: *op,
            args: args.iter().map(again).collect(),
        },
    }
}

/// On a processor that keeps a 32-bit value sign-extended in its 64-bit
/// register, the variables every assignment gives such a value become
/// 32-bit variables: their assignments lose the extension, their reads
/// gain it, and a comparison of two extended words compares the words.
/// Returns those variables.
pub fn narrow_extended_words(ir: &mut FunctionIr) -> std::collections::HashSet<u16> {
    use std::collections::HashSet;

    // A variable a statement other than an assignment writes or reads in
    // a way this does not rewrite stays as it is.
    let mut excluded: HashSet<u16> = HashSet::new();
    let mut words: HashSet<u16> = HashSet::new();
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        match stmt {
            Stmt::Assign { dest, .. } if dest.width == 64 && velk_ir::ir::is_temp(dest.index) => {
                words.insert(dest.index);
            }
            Stmt::Assign { dest, .. } => {
                excluded.insert(dest.index);
            }
            Stmt::Store { .. }
            | Stmt::Brif { .. }
            | Stmt::Ret { .. }
            | Stmt::BrIndirect { .. }
            | Stmt::Switch { .. } => {}
            Stmt::Call { .. } => {
                excluded.extend(velk_ir::ir::visit::statement_registers(stmt).0);
            }
            other => {
                excluded.extend(velk_ir::ir::visit::statement_registers(other).0);
                for value in other.operands() {
                    velk_ir::ir::visit::expr_reads(value, &mut excluded);
                }
            }
        }
    }
    words.retain(|index| !excluded.contains(index));
    loop {
        let unfit: Vec<u16> = ir
            .blocks
            .iter()
            .flat_map(|block| &block.stmts)
            .filter_map(|stmt| match stmt {
                Stmt::Assign { dest, value, .. }
                    if words.contains(&dest.index) && !extended_word(value, &words) =>
                {
                    Some(dest.index)
                }
                _ => None,
            })
            .collect();
        if unfit.is_empty() {
            break;
        }
        for index in unfit {
            words.remove(&index);
        }
    }
    for stmt in ir.blocks.iter_mut().flat_map(|block| &mut block.stmts) {
        map_stmt(stmt, &mut |expr| rewrite_words(expr, &words));
        match stmt {
            Stmt::Assign { dest, value, .. } if words.contains(&dest.index) => {
                dest.width = 32;
                *value = match low_word(std::mem::replace(value, Expr::Const(0))) {
                    Expr::Const(value) => Expr::Const(value & 0xffff_ffff),
                    other => other,
                };
            }
            Stmt::Store { value, width, .. } if *width <= 4 => {
                *value = low_word(std::mem::replace(value, Expr::Const(0)));
            }
            Stmt::Brif { cond, lhs, rhs, .. } => compare_words(*cond, lhs, rhs),
            _ => {}
        }
    }
    words
}

fn rewrite_read_masks(
    expr: &Expr,
    registers_used_only_at_32_bits: &std::collections::HashSet<u16>,
) -> Expr {
    use velk_ir::ir::BinOp;

    if let Expr::Bin {
        op: BinOp::And,
        lhs,
        rhs,
    } = expr
        && matches!(rhs.as_ref(), Expr::Const(0xffff_ffff))
        && let Expr::Reg { index, .. } = lhs.as_ref()
        && registers_used_only_at_32_bits.contains(index)
    {
        return Expr::Reg {
            index: *index,
            width: 32,
        };
    }
    match expr {
        Expr::Bin { op, lhs, rhs } => Expr::bin(
            *op,
            rewrite_read_masks(lhs, registers_used_only_at_32_bits),
            rewrite_read_masks(rhs, registers_used_only_at_32_bits),
        ),
        Expr::Load {
            addr,
            width,
            signed,
        } => Expr::Load {
            addr: Box::new(rewrite_read_masks(addr, registers_used_only_at_32_bits)),
            width: *width,
            signed: *signed,
        },
        Expr::SignExtend { value, width } => Expr::SignExtend {
            value: Box::new(rewrite_read_masks(value, registers_used_only_at_32_bits)),
            width: *width,
        },
        Expr::Select {
            cond,
            lhs,
            rhs,
            then,
            els,
        } => Expr::Select {
            cond: *cond,
            lhs: Box::new(rewrite_read_masks(lhs, registers_used_only_at_32_bits)),
            rhs: Box::new(rewrite_read_masks(rhs, registers_used_only_at_32_bits)),
            then: Box::new(rewrite_read_masks(then, registers_used_only_at_32_bits)),
            els: Box::new(rewrite_read_masks(els, registers_used_only_at_32_bits)),
        },
        Expr::Apply { op, args } => Expr::Apply {
            op: *op,
            args: args
                .iter()
                .map(|arg| rewrite_read_masks(arg, registers_used_only_at_32_bits))
                .collect(),
        },
        other => other.clone(),
    }
}

fn map_stmt(stmt: &mut Stmt, map: &mut dyn FnMut(&Expr) -> Expr) {
    match stmt {
        Stmt::Assign { value, .. } => *value = map(&*value),
        Stmt::Store { addr, value, .. } => {
            *addr = map(&*addr);
            *value = map(&*value);
        }
        Stmt::Brif { lhs, rhs, .. } => {
            *lhs = map(&*lhs);
            *rhs = map(&*rhs);
        }
        Stmt::Ret { value, .. } => *value = map(&*value),
        Stmt::BrIndirect { target, .. } => *target = map(&*target),
        Stmt::Switch { index, .. } => *index = map(&*index),
        Stmt::Call { through, args, .. } => {
            for value in through.iter_mut().chain(args.iter_mut().flatten()) {
                *value = map(&*value);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::{register_writes, returns_32, specialize_widths};
    use velk_base::target::Isa;
    use velk_ir::ir::{Block, Expr, FunctionIr, Operation, Stmt, VARIABLE_BASE};
    use velk_types::types::Convention;

    fn two_outputs() -> Stmt {
        let mut outputs = velk_ir::ir::fallback_call_outputs(
            Convention::Aapcs64,
            Some([0, 1].into_iter().collect()),
        );
        for (index, output) in outputs.iter_mut().enumerate() {
            output.dest.index = VARIABLE_BASE + index as u16;
        }
        outputs.reverse();
        Stmt::Call {
            kind: velk_types::types::CallKind::Invoke,
            target: Some(0x1000),
            through: None,
            convention: Convention::Aapcs64,
            args: Some(Vec::new()),
            floats_named: true,
            abi: None,
            clobbers: Some([0, 1].into_iter().collect()),
            outputs,
            via: None,
            at: None,
        }
    }

    #[test]
    fn narrow_call_return_applies_only_to_primary_provenance() {
        let blocks = vec![Block {
            start: 0,
            stmts: vec![two_outputs()],
        }];
        let writes = register_writes(&blocks, &|_| true);
        assert_eq!(writes[&VARIABLE_BASE], [32]);
        assert_eq!(writes[&(VARIABLE_BASE + 1)], [64]);
        assert!(!writes.contains_key(&0));
        assert!(!writes.contains_key(&1));
    }

    #[test]
    fn a_secondary_only_call_is_not_a_narrow_primary() {
        let mut call = two_outputs();
        if let Stmt::Call { outputs, .. } = &mut call {
            outputs.retain(|output| output.register == 1);
        }
        let blocks = vec![Block {
            start: 0,
            stmts: vec![
                call,
                Stmt::Ret {
                    value: Expr::reg(VARIABLE_BASE + 1, 64),
                    at: None,
                },
            ],
        }];
        assert!(!returns_32(&blocks, &|_| true));
    }

    #[test]
    fn specializing_a_primary_keeps_secondary_bits_and_provenance() {
        let mut ir = FunctionIr::single_block(
            Isa::AArch64,
            vec![
                two_outputs(),
                Stmt::Ret {
                    value: Expr::Apply {
                        op: Operation::Results,
                        args: vec![
                            Expr::bin(
                                velk_ir::ir::BinOp::And,
                                Expr::reg(VARIABLE_BASE, 64),
                                Expr::Const(0xffff_ffff),
                            ),
                            Expr::reg(VARIABLE_BASE + 1, 64),
                        ],
                    },
                    at: None,
                },
            ],
        );
        let registers_used_only_at_32_bits = specialize_widths(&mut ir, &|_| true);
        assert!(registers_used_only_at_32_bits.contains(&VARIABLE_BASE));
        assert!(!registers_used_only_at_32_bits.contains(&(VARIABLE_BASE + 1)));
        let outputs = ir.blocks[0].stmts[0].call_outputs();
        assert_eq!(
            outputs
                .iter()
                .map(|output| (output.register, output.dest.index, output.dest.width))
                .collect::<Vec<_>>(),
            [(1, VARIABLE_BASE + 1, 64), (0, VARIABLE_BASE, 32),]
        );
    }
    #[test]
    fn pending_call_boundary_keeps_full_physical_output_width() {
        let mut call = two_outputs();
        if let Stmt::Call { abi, .. } = &mut call {
            *abi = Some(crate::passes::test_call_abi(Vec::new(), false));
        }
        let register = call.primary_call_output().unwrap().dest.index;
        let mut ir = FunctionIr::single_block(
            Isa::AArch64,
            vec![
                call,
                Stmt::Ret {
                    value: Expr::reg(register, 64),
                    at: None,
                },
            ],
        );
        specialize_widths(&mut ir, &|_| true);
        assert_eq!(
            ir.blocks[0].stmts[0]
                .primary_call_output()
                .unwrap()
                .dest
                .width,
            64
        );
        assert!(matches!(
            ir.blocks[0].stmts[1],
            Stmt::Ret {
                value: Expr::Reg { width: 64, .. },
                ..
            }
        ));
    }
    fn assign(index: u16, value: Expr) -> Stmt {
        Stmt::Assign {
            dest: velk_ir::ir::RegRef { index, width: 64 },
            value,
            at: None,
        }
    }

    fn word(value: Expr) -> Expr {
        Expr::SignExtend {
            value: Box::new(value),
            width: 4,
        }
    }

    #[test]
    fn a_variable_of_extended_words_becomes_a_32_bit_variable() {
        use velk_ir::ir::{BinOp, Cond};
        let (count, limit) = (VARIABLE_BASE, VARIABLE_BASE + 1);
        let mut ir = FunctionIr::single_block(
            Isa::RiscV64,
            vec![
                assign(count, Expr::Const(u64::MAX)),
                assign(limit, word(Expr::reg(0, 64))),
            ],
        );
        ir.blocks.push(Block {
            start: 1,
            stmts: vec![
                assign(
                    count,
                    word(Expr::bin(BinOp::Add, Expr::reg(count, 64), Expr::Const(1))),
                ),
                Stmt::Store {
                    addr: Expr::reg(1, 64),
                    value: Expr::reg(count, 64),
                    width: 4,
                    at: None,
                },
                Stmt::Brif {
                    cond: Cond::Lt,
                    lhs: Expr::reg(count, 64),
                    rhs: Expr::reg(limit, 64),
                    target: 1,
                    at: None,
                },
            ],
        });
        ir.blocks.push(Block {
            start: 2,
            stmts: vec![Stmt::Ret {
                value: Expr::reg(count, 64),
                at: None,
            }],
        });
        let words = super::narrow_extended_words(&mut ir);
        assert_eq!(words, [count, limit].into_iter().collect());
        let narrow = |index| Expr::reg(index, 32);
        let stmts: Vec<&Stmt> = ir.blocks.iter().flat_map(|block| &block.stmts).collect();
        assert!(
            matches!(stmts[0], Stmt::Assign { dest, value: Expr::Const(0xffff_ffff), .. }
            if dest.width == 32)
        );
        assert!(matches!(stmts[1], Stmt::Assign { dest, value, .. }
            if dest.width == 32 && *value == Expr::reg(0, 64)));
        assert!(matches!(stmts[2], Stmt::Assign { dest, value, .. }
            if dest.width == 32
                && *value == Expr::bin(BinOp::Add, narrow(count), Expr::Const(1))));
        assert!(matches!(stmts[3], Stmt::Store { value, .. } if *value == narrow(count)));
        assert!(matches!(stmts[4], Stmt::Brif { lhs, rhs, .. }
            if *lhs == narrow(count) && *rhs == narrow(limit)));
        assert!(matches!(stmts[5], Stmt::Ret { value, .. } if *value == word(narrow(count))));
    }

    #[test]
    fn a_variable_that_may_hold_more_than_a_word_is_left_alone() {
        use velk_ir::ir::BinOp;
        let (copy, loaded, mixed, register) = (
            VARIABLE_BASE,
            VARIABLE_BASE + 1,
            VARIABLE_BASE + 2,
            VARIABLE_BASE + 3,
        );
        let stmts = vec![
            // A copy of a register that came in, a 64-bit load, a word in
            // one place and a sum in another, and a variable a call writes.
            assign(copy, Expr::reg(0, 64)),
            assign(
                loaded,
                Expr::Load {
                    addr: Box::new(Expr::reg(1, 64)),
                    width: 8,
                    signed: false,
                },
            ),
            assign(mixed, word(Expr::reg(0, 64))),
            assign(
                mixed,
                Expr::bin(BinOp::Add, Expr::reg(mixed, 64), Expr::Const(1)),
            ),
            assign(register, word(Expr::reg(copy, 64))),
            Stmt::Machine {
                at: None,
                instruction: velk_ir::ir::MachineInstruction::Rdtsc,
                inputs: vec![Expr::reg(register, 64)],
                outputs: Vec::new(),
            },
            // A machine register may hold anything on entry.
            assign(2, word(Expr::reg(0, 64))),
            Stmt::Ret {
                value: Expr::reg(mixed, 64),
                at: None,
            },
        ];
        let mut ir = FunctionIr::single_block(Isa::RiscV64, stmts.clone());
        assert!(super::narrow_extended_words(&mut ir).is_empty());
        assert_eq!(format!("{:?}", ir.blocks[0].stmts), format!("{stmts:?}"));
    }

    #[test]
    fn a_comparison_with_a_value_no_word_holds_stays_wide() {
        use velk_ir::ir::Cond;
        let variable = VARIABLE_BASE;
        let mut ir = FunctionIr::single_block(
            Isa::RiscV64,
            vec![
                assign(variable, word(Expr::reg(0, 64))),
                Stmt::Brif {
                    cond: Cond::Cc,
                    lhs: Expr::reg(variable, 64),
                    rhs: Expr::Const(0x8000_0000),
                    target: 0,
                    at: None,
                },
            ],
        );
        super::narrow_extended_words(&mut ir);
        assert!(matches!(&ir.blocks[0].stmts[1], Stmt::Brif { lhs, rhs, .. }
            if *lhs == word(Expr::reg(variable, 32)) && *rhs == Expr::Const(0x8000_0000)));
    }
}
