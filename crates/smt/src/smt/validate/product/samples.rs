//! Candidate equations that concrete runs of both sides break, dropped
//! before the solver is asked about them.
//!
//! Each run starts both sides in one state the function's start allows and
//! runs them block by block, as the product does, with what the solver may
//! choose fixed to particular values: a call leaves the same values on both
//! sides, the 32-bit ones a narrow result needs, and the original side's
//! memory as it was before the call, which keeps every byte a call keeps;
//! an operation without a model is a function of its arguments; an
//! undefined value of the original is any value. Every state a run enters a
//! block in is then one the solver's model reaches, so an equation false
//! there is in no invariant the inference could find: it keeps only
//! equations that hold from the start and that every edge keeps. Dropping
//! such an equation before asking changes nothing the inference ends with,
//! and spares queries with a counterexample, which the solver can take long
//! to find.
//!
//! A run ends at a return, and stops where the model leaves a choice this
//! does not make: a division by zero, a floating-point result the processor
//! running velk would choose, a statement other than an assignment, store,
//! call or branch. A rewritten side with undefined values of its own, or
//! with calls that change or set other registers than the original's, is
//! not run: the product takes those from the original.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use velk_ir::ir::semantics::{fold, holds, mask, operand_width, scalar, sign_extend};
use velk_ir::ir::{Block, Expr, Operation, RegRef, Stmt};

use super::{Application, Candidate, NARROW_STACK};
use crate::smt::validate::modeled;

/// How many runs start from different states.
const RUNS: u64 = 8;
/// How many statements both sides run at most in one run.
const STEPS: usize = 40_000;

/// For each block, the candidates some run breaks on entering it.
pub(super) fn broken(application: &Application, candidates: &[Candidate]) -> Vec<BTreeSet<usize>> {
    let mut broken = vec![BTreeSet::new(); application.before.len()];
    if !runnable(application) {
        return broken;
    }
    for seed in 0..RUNS {
        sample(application, candidates, seed, &mut broken);
    }
    broken
}

/// Whether the rewritten side has no undefined value and every call of it
/// changes and sets the registers the original's in its place does.
fn runnable(application: &Application) -> bool {
    let calls = |block: &Block| -> Vec<_> {
        block
            .stmts
            .iter()
            .filter(|stmt| matches!(stmt, Stmt::Call { .. }))
            .map(|stmt| (stmt.call_clobbers(), stmt.call_outputs().to_vec()))
            .collect()
    };
    application.before.len() == application.after.len()
        && application
            .before
            .iter()
            .zip(&application.after)
            .all(|(old, new)| {
                old.start == new.start
                    && calls(old) == calls(new)
                    && !new
                        .stmts
                        .iter()
                        .flat_map(Stmt::operands)
                        .any(applies_undefined)
            })
}

fn applies_undefined(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Apply {
            op: Operation::Undefined,
            ..
        }
    ) || velk_ir::ir::visit::children(expr)
        .into_iter()
        .any(applies_undefined)
}

/// A value that `parts` fix: the same wherever they are the same.
fn chosen(parts: &[u64]) -> u64 {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    for &part in parts {
        state = (state ^ part).wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        state = z ^ (z >> 31);
    }
    state
}

/// What one side holds.
#[derive(Clone)]
struct State {
    seed: u64,
    registers: BTreeMap<u16, u64>,
    /// The bytes written; any other holds what `chosen` gives its address.
    memory: HashMap<u64, u8>,
}

impl State {
    fn register(&self, index: u16) -> u64 {
        self.registers
            .get(&index)
            .copied()
            .unwrap_or_else(|| chosen(&[self.seed, 1, u64::from(index)]))
    }

    fn load(&self, address: u64, width: u8) -> u64 {
        (0..u64::from(width)).fold(0, |value, byte| {
            let at = address.wrapping_add(byte);
            let held = self
                .memory
                .get(&at)
                .copied()
                .unwrap_or_else(|| chosen(&[self.seed, 2, at]) as u8);
            value | (u64::from(held) << (8 * byte))
        })
    }

    fn store(&mut self, address: u64, value: u64, width: u8) {
        for byte in 0..u64::from(width) {
            self.memory
                .insert(address.wrapping_add(byte), (value >> (8 * byte)) as u8);
        }
    }

    /// The value of `expr`, each undefined value it applies being what
    /// `undefined` gives next; none where the model gives no one value.
    fn evaluate(&self, expr: &Expr, undefined: &mut dyn FnMut() -> u64) -> Option<u64> {
        Some(match expr {
            Expr::Const(value) => *value,
            Expr::Reg { index, width } => self.register(*index) & mask(u32::from(*width)),
            Expr::Load {
                addr,
                width,
                signed,
            } => {
                let loaded = self.load(self.evaluate(addr, undefined)?, *width);
                if *signed {
                    sign_extend(loaded, u32::from(*width) * 8) as u64
                } else {
                    loaded
                }
            }
            Expr::SignExtend { value, width } => {
                sign_extend(self.evaluate(value, undefined)?, u32::from(*width) * 8) as u64
            }
            Expr::Bin { op, lhs, rhs } => scalar(
                *op,
                self.evaluate(lhs, undefined)?,
                self.evaluate(rhs, undefined)?,
                operand_width(lhs, rhs),
            )?,
            Expr::Select {
                cond,
                lhs,
                rhs,
                then,
                els,
            } => {
                let a = self.evaluate(lhs, undefined)?;
                let b = self.evaluate(rhs, undefined)?;
                if holds(*cond, a, b, operand_width(lhs, rhs)) {
                    self.evaluate(then, undefined)?
                } else {
                    self.evaluate(els, undefined)?
                }
            }
            Expr::Apply {
                op: Operation::Undefined,
                ..
            } => undefined(),
            Expr::Apply { op, args } => {
                let values = args
                    .iter()
                    .map(|arg| self.evaluate(arg, undefined))
                    .collect::<Option<Vec<u64>>>()?;
                if modeled(*op) {
                    fold(*op, &values)?
                } else {
                    let mut parts: Vec<u64> = format!("{op:?}").bytes().map(u64::from).collect();
                    parts.extend(values);
                    chosen(&parts)
                }
            }
        })
    }
}

/// Runs both sides from one start, recording the candidates broken at each
/// block entered.
fn sample(
    application: &Application,
    candidates: &[Candidate],
    seed: u64,
    broken: &mut [BTreeSet<usize>],
) {
    let Some(start) = starting(application, seed) else {
        return;
    };
    let index: BTreeMap<u64, usize> = application
        .before
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    let (mut old, mut new) = (start.clone(), start);
    let mut block = 0;
    let mut steps = 0;
    let mut visits: BTreeMap<usize, u64> = BTreeMap::new();
    loop {
        let mut none = || chosen(&[seed, 3]);
        for (number, (old_expr, new_expr)) in candidates.iter().enumerate() {
            if applies_undefined(old_expr) || applies_undefined(new_expr) {
                continue;
            }
            if let (Some(a), Some(b)) = (
                old.evaluate(old_expr, &mut none),
                new.evaluate(new_expr, &mut none),
            ) && a != b
            {
                broken[block].insert(number);
            }
        }
        let visit = visits.entry(block).or_default();
        *visit += 1;
        let key = [seed, block as u64, *visit];
        let (before, after) = (&application.before[block], &application.after[block]);
        steps += before.stmts.len() + after.stmts.len();
        if steps > STEPS {
            return;
        }
        let mut memories = Vec::new();
        let old_exit = run(&mut old, before, &index, key, Calls::Record(&mut memories));
        let new_exit = run(&mut new, after, &index, key, Calls::Find(&memories));
        match (old_exit, new_exit) {
            (Some(a), Some(b)) if a == b => {
                let next = a.unwrap_or(block + 1);
                if next >= application.before.len() {
                    return;
                }
                block = next;
            }
            _ => return,
        }
    }
}

/// The state both sides start the function in, with the facts that
/// `run::start` and `run::starting` state of it.
fn starting(application: &Application, seed: u64) -> Option<State> {
    let mut state = State {
        seed,
        registers: BTreeMap::new(),
        memory: HashMap::new(),
    };
    for &register in &application.narrow_registers {
        let value = state.register(register) & 0xffff_ffff;
        state.registers.insert(register, value);
    }
    for (&parameter, &(low, high)) in &application.entry_pairs {
        let joined = (state.register(high) << 32) | (state.register(low) & 0xffff_ffff);
        state.registers.insert(parameter, joined);
    }
    let sp = application.stack_entries.0;
    let mut stack = state.register(sp);
    if let Some(narrow) = application.narrow_stack {
        if narrow != sp {
            return None;
        }
        stack = NARROW_STACK.0 + stack % (NARROW_STACK.1 - NARROW_STACK.0);
    }
    if let Some((register, alignment)) = application.entry_alignment {
        if register != sp {
            return None;
        }
        stack = (stack & !(alignment.modulus - 1)) | alignment.residue;
        if application.narrow_stack.is_some() && !(NARROW_STACK.0..=NARROW_STACK.1).contains(&stack)
        {
            return None;
        }
    }
    state.registers.insert(sp, stack);
    Some(state)
}

/// What a side's calls do with memory: the original's keep it and record
/// it, the rewritten's find what the original's had.
enum Calls<'a> {
    Record(&'a mut Vec<HashMap<u64, u8>>),
    Find(&'a [HashMap<u64, u8>]),
}

/// Runs one side's `block`, the `key[1]`-th, entered for the `key[2]`-th
/// time in run `key[0]`: where it goes, a block or, by falling through,
/// none; or none at all where the run stops.
fn run(
    state: &mut State,
    block: &Block,
    index: &BTreeMap<u64, usize>,
    key: [u64; 3],
    mut calls: Calls,
) -> Option<Option<usize>> {
    let mut made = 0;
    let mut undefined_values = 0u64;
    let jump = |target: u64| index.get(&target).map(|&next| Some(next));
    for (number, stmt) in block.stmts.iter().enumerate() {
        let mut undefined = || {
            undefined_values += 1;
            chosen(&[key[0], key[1], key[2], 4, number as u64, undefined_values])
        };
        match stmt {
            Stmt::Assign { dest, value, .. } => {
                let value = state.evaluate(value, &mut undefined)?;
                set(state, *dest, value);
            }
            Stmt::Store {
                addr, value, width, ..
            } => {
                let address = state.evaluate(addr, &mut undefined)?;
                let value = state.evaluate(value, &mut undefined)?;
                state.store(address, value, *width);
            }
            Stmt::Call { .. } => {
                // A changed register an output takes keeps its value, the
                // output's destination taking the new one, as the product
                // has the passes read a call.
                let routed: BTreeSet<u16> = stmt
                    .call_outputs()
                    .iter()
                    .map(|output| output.register)
                    .collect();
                let fresh: BTreeMap<u16, u64> = stmt
                    .call_clobbers()
                    .into_iter()
                    .map(|register| {
                        let parts = [key[0], key[1], key[2], 5, made, u64::from(register)];
                        (register, chosen(&parts) & 0xffff_ffff)
                    })
                    .collect();
                let outputs: Vec<(RegRef, u64)> = stmt
                    .call_outputs()
                    .iter()
                    .map(|output| {
                        let value = fresh
                            .get(&output.register)
                            .copied()
                            .unwrap_or_else(|| state.register(output.register));
                        (output.dest, value)
                    })
                    .collect();
                for (&register, &value) in &fresh {
                    if !routed.contains(&register) {
                        state.registers.insert(register, value);
                    }
                }
                for (dest, value) in outputs {
                    set(state, dest, value);
                }
                match &mut calls {
                    Calls::Record(memories) => memories.push(state.memory.clone()),
                    Calls::Find(memories) => {
                        state
                            .memory
                            .clone_from(memories.get(usize::try_from(made).ok()?)?);
                    }
                }
                made += 1;
            }
            Stmt::Brif {
                cond,
                lhs,
                rhs,
                target,
                ..
            } => {
                let a = state.evaluate(lhs, &mut undefined)?;
                let b = state.evaluate(rhs, &mut undefined)?;
                if holds(*cond, a, b, operand_width(lhs, rhs)) {
                    return jump(*target);
                }
            }
            Stmt::Br {
                target: Some(target),
                ..
            } => return jump(*target),
            Stmt::Switch {
                index: value,
                cases,
                default,
                ..
            } => {
                let value = state.evaluate(value, &mut undefined)?;
                let target = cases
                    .iter()
                    .find(|(case, _)| *case as u64 == value)
                    .map(|(_, target)| *target)
                    .or(*default)?;
                return jump(target);
            }
            _ => return None,
        }
    }
    Some(None)
}

/// Writes `value` to `dest`, which an assignment of any width writes whole.
fn set(state: &mut State, dest: RegRef, value: u64) {
    state
        .registers
        .insert(dest.index, value & mask(u32::from(dest.width)));
}
