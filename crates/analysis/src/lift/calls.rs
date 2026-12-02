//! Completes the calls a lifter leaves bare, as the blocks are built: the
//! convention, arguments and results of each come from its target, and a
//! call through a register that holds a known address is a call to it.

use std::collections::HashMap;

use velk_base::target::Isa;
use velk_ir::ir::{BinOp, Expr, Stmt, Table, Via};
use velk_loader::loader::Image;
use velk_types::types::{CallKind, Convention};

use super::Summaries;
use super::constants::{Facts, Rules, apply, frame_load, value, word};

/// A call to `target`, or to an unresolved function when there is none,
/// for `Calls::settle` to complete.
pub(super) fn bare(kind: CallKind, image: &Image, target: Option<u64>) -> Stmt {
    Stmt::Call {
        kind,
        target,
        through: None,
        convention: Convention::of(image.isa, image.format, image.go),
        args: None,
        floats_named: false,
        abi: None,
        clobbers: None,
        outputs: Vec::new(),
        via: None,
        at: None,
    }
}

/// The stack pointer's move past the arguments that the callee at `target`
/// removes itself.
fn cleanup(image: &Image, target: u64) -> Option<Stmt> {
    let Some(bytes) = crate::lift::callee_cleanup(image, target).filter(|bytes| *bytes != 0) else {
        return None;
    };
    let sp = velk_arch::arch::stack_pointer(image.isa);
    let moved = Expr::bin(
        BinOp::Add,
        Expr::reg(sp, 64),
        Expr::constant(u64::from(bytes)),
    );
    let value = if velk_arch::arch::pointer_bytes(image.isa) == 4 {
        Expr::bin(BinOp::And, moved, Expr::constant(0xffff_ffff))
    } else {
        moved
    };
    Some(Stmt::Assign {
        dest: velk_ir::ir::RegRef {
            index: sp,
            width: 64,
        },
        value,
        at: None,
    })
}

/// What the statements of the block so far leave in the registers.
pub(super) struct Calls {
    rules: Rules,
    /// Where the function begins.
    start: u64,
    known: Facts,
    /// The import slot whose word each register was loaded with.
    loaded: HashMap<u16, u64>,
}

/// The word at an import's slot, as a call through it reads it.
fn slot_word(slot: u64) -> Expr {
    Expr::Load {
        addr: Box::new(Expr::Const(slot)),
        width: 4,
        signed: false,
    }
}

impl Calls {
    pub(super) fn new(rules: Rules, start: u64) -> Self {
        Self {
            rules,
            start,
            known: Facts::default(),
            loaded: HashMap::new(),
        }
    }

    /// The block at `address` begins, with `known` in the registers where
    /// an earlier lift found what the blocks before it leave there.
    pub(super) fn enter(&mut self, address: u64, known: Option<&Facts>) {
        self.known = match known {
            Some(known) => known.clone(),
            None if address == self.start => Facts::of(&self.rules.at_entry),
            None => Facts::default(),
        };
        self.loaded.clear();
    }

    /// Writes what is known into the statement at `index`. Returns whether
    /// the statement was left out instead.
    fn fold(&mut self, image: &Image, stmts: &mut Vec<Stmt>, index: usize) -> bool {
        // A register that keeps an address through the function, or holds
        // a copy of one in a register the function saves, is read as it.
        let fixed: Vec<(u16, Expr)> = self
            .rules
            .fixed
            .iter()
            .chain(self.rules.saved)
            .filter_map(|register| {
                self.known
                    .registers
                    .get(register)
                    .map(|value| (*register, Expr::Const(*value)))
            })
            .collect();
        // The reload of a register that keeps its value says nothing.
        if let Stmt::Assign { dest, value, .. } = &stmts[index]
            && self.rules.fixed.contains(&dest.index)
            && self.known.registers.contains_key(&dest.index)
            && frame_load(self.rules.frame, value)
        {
            stmts.remove(index);
            return true;
        }
        let stmt = &mut stmts[index];
        velk_ir::ir::visit::replace_reads(stmt, &fixed);
        match stmt {
            Stmt::Assign {
                value: assigned, ..
            } => {
                if let Some(constant) = value(&self.known, assigned, image, &self.rules) {
                    *assigned = Expr::Const(constant);
                } else if let Expr::Load { addr, width: 4, .. } = word(assigned)
                    && let Some(address) = value(&self.known, addr, image, &self.rules)
                {
                    if let Some(entry) = image.fixed_table_entry(address) {
                        *assigned = Expr::Const(entry);
                    } else if image.imports.contains_key(&address) {
                        *assigned =
                            Expr::bin(BinOp::And, slot_word(address), Expr::Const(0xffff_ffff));
                    }
                }
            }
            Stmt::Call {
                through: Some(through),
                ..
            }
            | Stmt::BrIndirect {
                target: through, ..
            } => {
                if let Expr::Reg { index, .. } = through
                    && let Some(slot) = self.loaded.get(index)
                {
                    *through = slot_word(*slot);
                }
            }
            _ => {}
        }
        false
    }

    /// Follows what `stmt` loads from import slots.
    fn load(&mut self, image: &Image, stmt: &Stmt) {
        match stmt {
            Stmt::Assign { dest, value, .. } => {
                let slot = match word(value) {
                    Expr::Load { addr, width: 4, .. } => match addr.as_ref() {
                        Expr::Const(slot) if image.imports.contains_key(slot) => Some(*slot),
                        _ => None,
                    },
                    Expr::Reg { index, .. } => self.loaded.get(index).copied(),
                    _ => None,
                };
                match slot {
                    Some(slot) => self.loaded.insert(dest.index, slot),
                    None => self.loaded.remove(&dest.index),
                };
            }
            Stmt::Call { .. } => self.loaded.clear(),
            stmt => {
                for register in velk_ir::ir::visit::statement_registers(stmt).0 {
                    self.loaded.remove(&register);
                }
            }
        }
    }

    /// Completes the calls among `stmts[from..]`, the statements of the
    /// instruction at `pc`. Returns whether one of them ends the block: a
    /// call to a function that does not return.
    pub(super) fn settle(
        &mut self,
        image: &Image,
        summaries: Summaries<'_>,
        stmts: &mut Vec<Stmt>,
        from: usize,
        pc: u64,
    ) -> bool {
        let mut index = from;
        while index < stmts.len() {
            if self.rules.folds && self.fold(image, stmts, index) {
                continue;
            }
            match &stmts[index] {
                Stmt::Call {
                    kind,
                    target,
                    through,
                    ..
                } if *kind != CallKind::Syscall => {
                    let through_known = target.is_none();
                    let target = target.or_else(|| {
                        through
                            .as_ref()
                            .and_then(|expr| value(&self.known, expr, image, &self.rules))
                    });
                    if let (None, Some(through)) = (target, through) {
                        // The address may now name an import's slot.
                        if self.rules.folds {
                            let mut made = super::call_through_as(
                                *kind,
                                image,
                                through.clone(),
                                Convention::of(image.isa, image.format, image.go),
                            );
                            made.set_origin(stmts[index].origin());
                            stmts[index] = made;
                        }
                        apply(&mut self.known, &stmts[index], image, &self.rules);
                        self.loaded.clear();
                        index += 1;
                        continue;
                    }
                    let kind = *kind;
                    let mut call = super::call(kind, image, summaries, target);
                    // The call the machine code makes is through a register.
                    if let (true, Some(_), false, Stmt::Call { via, .. }) = (
                        through_known,
                        target,
                        self.rules.calls_through_registers,
                        &mut call,
                    ) {
                        *via = Some(Box::new(Via {
                            table: Table::Register,
                            slot: 0,
                            candidates: Vec::new(),
                        }));
                    }
                    if image.isa == Isa::Mips32 && kind == CallKind::Invoke {
                        super::mips32::count_format(image, summaries, &mut call, |register| {
                            self.known.registers.get(&register).copied()
                        });
                    }
                    apply(&mut self.known, &call, image, &self.rules);
                    self.loaded.clear();
                    let mut made = vec![call];
                    let ends = kind == CallKind::Invoke
                        && target.is_some_and(|target| summaries(target).noreturn);
                    let tail_ends = kind == CallKind::Tail
                        && target.is_some_and(|target| summaries(target).noreturn);
                    if ends {
                        made.push(Stmt::Trap { at: None });
                    } else if let (CallKind::Invoke, Some(target)) = (kind, target) {
                        made.extend(cleanup(image, target));
                        made.extend(super::stack_results(image, summaries, target));
                    }
                    for stmt in &mut made {
                        if !matches!(stmt, Stmt::Assign { dest, .. } if velk_ir::ir::is_temp(dest.index))
                        {
                            stmt.set_origin(Some(pc));
                        }
                    }
                    for stmt in &made[1..] {
                        apply(&mut self.known, stmt, image, &self.rules);
                    }
                    let count = made.len();
                    stmts.splice(index..=index, made);
                    if ends {
                        // Nothing of the instruction runs after the call.
                        stmts.truncate(index + count);
                        return true;
                    }
                    if kind == CallKind::Tail
                        && let Some(after @ Stmt::Ret { .. }) = stmts.get_mut(index + count)
                    {
                        let at = after.origin();
                        if tail_ends {
                            // A jump to a function that does not return
                            // ends in it, not in a return to the caller.
                            *after = Stmt::Trap { at };
                        } else if through_known {
                            // As a jump to the function returns.
                            *after = Stmt::Ret {
                                value: Expr::reg(velk_arch::arch::RETURN, 64),
                                at,
                            };
                        }
                    }
                    index += count;
                    continue;
                }
                Stmt::BrIndirect { target, at } if self.rules.folds => {
                    if let Some(target) = value(&self.known, target, image, &self.rules) {
                        stmts[index] = Stmt::Br {
                            target: Some(target),
                            at: *at,
                        };
                    }
                }
                stmt => {
                    apply(&mut self.known, stmt, image, &self.rules);
                    if self.rules.folds {
                        self.load(image, stmt);
                    }
                }
            }
            index += 1;
        }
        false
    }
}

/// Gives the jumps to other functions, which are known as calls only once
/// the blocks are built, the arguments their formats ask for. `begins`
/// gives what is known where each block begins.
pub(super) fn count_tail_formats(
    image: &Image,
    summaries: Summaries<'_>,
    rules: &Rules,
    start: u64,
    begins: &HashMap<u64, Facts>,
    blocks: &mut [velk_ir::ir::Block],
) {
    for block in blocks {
        let mut known = match begins.get(&block.start) {
            Some(known) => known.clone(),
            None if block.start == start => Facts::of(&rules.at_entry),
            None => Facts::default(),
        };
        for stmt in &mut block.stmts {
            if matches!(
                stmt,
                Stmt::Call {
                    kind: CallKind::Tail,
                    ..
                }
            ) {
                super::mips32::count_format(image, summaries, stmt, |register| {
                    known.registers.get(&register).copied()
                });
            }
            apply(&mut known, stmt, image, rules);
        }
    }
}
