//! The registers a function may return with changed. A walk over its blocks
//! follows what each register holds (its value on entry, an address in the
//! frame, or anything else) and what each frame slot holds, so a register
//! stored on entry and loaded back before every return, as a push and a pop
//! or a pair store and a pair load do, keeps its value for the caller.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use velk_ir::ir::{BinOp, Block, Expr, Stmt};
use velk_types::types::{Convention, Registers};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    /// What the register held on entry.
    Entry(u16),
    /// The stack pointer on entry, plus an offset.
    Frame(i64),
    /// Bits still computed from a frame address, possibly pointing anywhere in it.
    Derived(u64),
    /// The stack pointer after an amount not known was taken from it, as
    /// for a block of a size computed as the function runs: at or below
    /// this offset from the stack pointer on entry.
    Beneath(i64),
    Constant(u64),
    /// A 64-bit value by its low and high halves. Code for a 32-bit
    /// machine saves and restores a 64-bit float register as two words.
    Halves(Half, Half),
    /// A 32-bit value: the high half of what the register held on entry.
    High(u16),
    Other,
}

/// One half of a 64-bit value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Half {
    Zero,
    /// That half of what the register held on entry.
    Of(u16),
    Other,
}

/// How many machine registers there are.
const MACHINE_REGISTER_COUNT: usize = velk_arch::arch::aarch64::V0 as usize + 64;

#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    sp: u16,
    /// How many of the first machine registers hold 32-bit values; none
    /// where registers are 64 bits wide.
    narrow: u16,
    /// What each machine register holds.
    machine: [Value; MACHINE_REGISTER_COUNT],
    /// What the lifter's other registers, as those it keeps flag operands
    /// in, hold where it is known; one not listed holds nothing known,
    /// which is never any machine register's entry value either.
    other_registers: BTreeMap<u16, Value>,
    /// What each saved frame slot holds, by its offset from the stack
    /// pointer on entry; a slot not listed holds nothing known.
    slots: BTreeMap<i64, (u8, Value)>,
    /// The frame offsets an address the walk no longer follows may point
    /// at: one stored, passed on, offset by an unknown index, or held
    /// differently on the ways into a join.
    exposed: BTreeSet<i64>,
    /// Whether a frame address was let go at an offset not known.
    lost: bool,
}

impl State {
    fn forget_above_entry(&mut self) {
        self.slots.retain(|slot, (width, _)| {
            slot.checked_add(i64::from(*width))
                .is_some_and(|end| end <= 0)
        });
    }

    fn entry(sp: u16, narrow: u16) -> Self {
        State {
            sp,
            narrow,
            machine: std::array::from_fn(|index| {
                if index == usize::from(sp) {
                    Value::Frame(0)
                } else {
                    Value::Entry(index as u16)
                }
            }),
            other_registers: BTreeMap::new(),
            slots: BTreeMap::new(),
            exposed: BTreeSet::new(),
            lost: false,
        }
    }

    fn register(&self, index: u16) -> Value {
        match self.machine.get(usize::from(index)) {
            Some(value) => *value,
            None => self
                .other_registers
                .get(&index)
                .copied()
                .unwrap_or(Value::Other),
        }
    }

    fn set(&mut self, index: u16, value: Value) {
        match self.machine.get_mut(usize::from(index)) {
            Some(held) => *held = value,
            None if value == Value::Other => {
                self.other_registers.remove(&index);
            }
            None => {
                self.other_registers.insert(index, value);
            }
        }
    }

    fn value(&self, expr: &Expr) -> Value {
        self.class(expr).0
    }

    /// Whether `expr` is computed from a frame address, other than by
    /// reading memory through one.
    fn involves_frame(&self, expr: &Expr) -> bool {
        let (value, indexed) = self.class(expr);
        indexed || matches!(value, Value::Frame(_) | Value::Derived(_))
    }

    /// What `expr` holds, and whether it is a frame address plus an index
    /// not known: an address into an object of the frame, which no write
    /// through it leaves, as one through any address the walk does not
    /// follow.
    fn class(&self, expr: &Expr) -> (Value, bool) {
        match expr {
            Expr::Const(value) => return (Value::Constant(*value), false),
            Expr::Bin {
                op: op @ (BinOp::And | BinOp::Or | BinOp::Xor),
                lhs,
                rhs,
            } => {
                let left = self.class(lhs);
                let right = self.class(rhs);
                if let (Value::Constant(a), Value::Constant(b)) = (left.0, right.0) {
                    let value = match op {
                        BinOp::And => a & b,
                        BinOp::Or => a | b,
                        _ => a ^ b,
                    };
                    return (Value::Constant(value), false);
                }
                if *op == BinOp::And
                    && (right.0 == Value::Constant(0xffff_ffff))
                    && match left.0 {
                        Value::Frame(_) => self.narrow != 0,
                        Value::Entry(register) => register < self.narrow,
                        _ => false,
                    }
                {
                    return left;
                }
                // The halves of a register wider than the machine's words.
                if self.narrow != 0 {
                    let wide = |register: u16| register >= self.narrow;
                    let halves = |value: Value| match value {
                        Value::Entry(register) if wide(register) => {
                            Some((Half::Of(register), Half::Of(register)))
                        }
                        Value::Halves(low, high) => Some((low, high)),
                        Value::Other => Some((Half::Other, Half::Other)),
                        Value::Constant(value) => {
                            let half = |bits: u64| {
                                if bits == 0 { Half::Zero } else { Half::Other }
                            };
                            Some((half(value & 0xffff_ffff), half(value >> 32)))
                        }
                        _ => None,
                    };
                    let whole = |low: Half, high: Half| match (low, high) {
                        (Half::Of(low), Half::Of(high)) if low == high => Value::Entry(low),
                        (Half::Other, Half::Other) => Value::Other,
                        _ => Value::Halves(low, high),
                    };
                    match (op, left, right.0) {
                        (BinOp::And, (Value::High(_), _), Value::Constant(0xffff_ffff)) => {
                            return left;
                        }
                        (BinOp::And, (value, false), Value::Constant(0xffff_ffff)) => {
                            if let Some((low @ Half::Of(_), _)) = halves(value) {
                                return (Value::Halves(low, Half::Zero), false);
                            }
                        }
                        (BinOp::And, (value, false), Value::Constant(0xffff_ffff_0000_0000)) => {
                            if let Some((_, high)) = halves(value) {
                                return (Value::Halves(Half::Zero, high), false);
                            }
                        }
                        (BinOp::Or, (a, false), b) => {
                            if let (Some((low, Half::Zero)), Some((Half::Zero, high)))
                            | (Some((Half::Zero, high)), Some((low, Half::Zero))) =
                                (halves(a), halves(b))
                            {
                                return (whole(low, high), false);
                            }
                        }
                        _ => {}
                    }
                }
                if *op == BinOp::Or
                    && let (Value::Frame(at), Value::Constant(mask))
                    | (Value::Constant(mask), Value::Frame(at)) = (left.0, right.0)
                {
                    let address = Expr::bin(BinOp::Or, Expr::reg(self.sp, 64), Expr::Const(mask));
                    if let Some(offset) =
                        crate::passes::frame_slots::frame_slot(&address, at, self.sp)
                    {
                        return (Value::Frame(offset), false);
                    }
                }
                let bits = |value| match value {
                    (_, true) | (Value::Frame(_), _) => u64::MAX,
                    (Value::Derived(bits), _) => bits,
                    _ => 0,
                };
                let mut derived = bits(left) | bits(right);
                if *op == BinOp::And {
                    if let Value::Constant(mask) = right.0 {
                        derived = bits(left) & mask;
                    } else if let Value::Constant(mask) = left.0 {
                        derived = bits(right) & mask;
                    }
                }
                return if derived == 0 {
                    (Value::Other, false)
                } else {
                    (Value::Derived(derived), false)
                };
            }
            Expr::Reg { index, width }
                if *width == 64 || (*width == 32 && *index < self.narrow) =>
            {
                return (self.register(*index), false);
            }
            Expr::Load { addr, width, .. } => {
                let value = match (width, self.value(addr)) {
                    (width, Value::Frame(at)) => self
                        .slots
                        .get(&at)
                        .filter(|(saved_width, _)| *saved_width == *width)
                        .map_or(Value::Other, |(_, value)| *value),
                    _ => Value::Other,
                };
                return (value, false);
            }
            Expr::Bin {
                op: op @ (BinOp::Shr | BinOp::Shl),
                lhs,
                rhs,
            } if self.narrow != 0 && matches!(rhs.as_ref(), Expr::Const(32)) => {
                match (op, self.value(lhs)) {
                    (BinOp::Shr, Value::Entry(register)) if register >= self.narrow => {
                        return (Value::High(register), false);
                    }
                    (BinOp::Shr, Value::Halves(_, Half::Of(register))) => {
                        return (Value::High(register), false);
                    }
                    (BinOp::Shl, Value::High(register)) => {
                        return (Value::Halves(Half::Zero, Half::Of(register)), false);
                    }
                    _ => {}
                }
            }
            Expr::Bin { op, lhs, rhs } if matches!(op, BinOp::Add | BinOp::Sub) => {
                let (left, right) = (self.class(lhs), self.class(rhs));
                let based =
                    |(value, indexed): (Value, bool)| indexed || matches!(value, Value::Frame(_));
                let involved = |(value, indexed): (Value, bool)| {
                    indexed || matches!(value, Value::Frame(_) | Value::Derived(_))
                };
                match (op, left.0, right.0) {
                    (BinOp::Add, Value::Frame(at), Value::Constant(delta))
                    | (BinOp::Add, Value::Constant(delta), Value::Frame(at)) => {
                        return (Value::Frame(at.wrapping_add(delta as i64)), false);
                    }
                    (BinOp::Sub, Value::Frame(at), Value::Constant(delta)) => {
                        return (Value::Frame(at.wrapping_sub(delta as i64)), false);
                    }
                    _ => {}
                }
                let indexed = match op {
                    BinOp::Add => {
                        (based(left) && !involved(right)) || (based(right) && !involved(left))
                    }
                    _ => based(left) && !involved(right),
                };
                if indexed {
                    return (Value::Other, true);
                }
                if involved(left) || involved(right) {
                    return (Value::Derived(u64::MAX), false);
                }
                return (Value::Other, false);
            }
            _ => {}
        }
        // Anything else computed from a frame address may still point into
        // the frame, at an offset the walk does not know.
        let constant = |index| match self.register(index) {
            Value::Constant(value) => Some(value),
            _ => None,
        };
        if let Some(value) = velk_ir::ir::semantics::evaluate(expr, &constant) {
            return (Value::Constant(value), false);
        }
        let derived = velk_ir::ir::visit::children(expr)
            .into_iter()
            .any(|child| self.involves_frame(child));
        if derived {
            (Value::Derived(u64::MAX), false)
        } else {
            (Value::Other, false)
        }
    }

    /// Takes in what `other` may hold too; whether anything changed.
    fn join(&mut self, other: &State) -> bool {
        let mut changed = false;
        // A frame address held on one way in only is no longer followed; a
        // register keeps one computed from it as such, other storage not.
        for (held, incoming) in self.machine.iter_mut().zip(&other.machine) {
            if held == incoming {
                continue;
            }
            // A stack pointer lowered on one way in, or by another amount,
            // is at or below the higher of the two.
            if let (Value::Beneath(a), Value::Beneath(b) | Value::Frame(b))
            | (Value::Frame(a), Value::Beneath(b)) = (*held, *incoming)
            {
                let joined = Value::Beneath(a.max(b));
                if *held != joined {
                    *held = joined;
                    changed = true;
                }
                continue;
            }
            for value in [*held, *incoming] {
                if let Value::Frame(at) = value {
                    changed |= self.exposed.insert(at);
                }
            }
            let joined =
                if matches!(held, Value::Derived(_)) || matches!(incoming, Value::Derived(_)) {
                    Value::Derived(u64::MAX)
                } else {
                    Value::Other
                };
            if *held != joined {
                *held = joined;
                changed = true;
            }
        }
        let mut incoming_value_pairs: Vec<(Value, Value)> = self
            .other_registers
            .keys()
            .chain(other.other_registers.keys())
            // Flag operands describe comparisons, never addresses used by memory operations.
            .filter(|index| {
                !velk_ir::ir::FLAG_OPERANDS.contains(index)
                    && !velk_ir::ir::FLAG_CARRIED.contains(index)
            })
            .map(|index| (self.register(*index), other.register(*index)))
            .collect();
        incoming_value_pairs.extend(self.slots.keys().chain(other.slots.keys()).map(|slot| {
            (
                self.slots
                    .get(slot)
                    .map_or(Value::Other, |(_, value)| *value),
                other
                    .slots
                    .get(slot)
                    .map_or(Value::Other, |(_, value)| *value),
            )
        }));
        let mut lost = other.lost;
        for (a, b) in incoming_value_pairs {
            if a == b {
                continue;
            }
            for value in [a, b] {
                match value {
                    Value::Frame(at) => changed |= self.exposed.insert(at),
                    Value::Derived(_) => lost = true,
                    _ => {}
                }
            }
        }
        for at in &other.exposed {
            changed |= self.exposed.insert(*at);
        }
        if lost && !self.lost {
            self.lost = true;
            changed = true;
        }
        let before = (self.other_registers.len(), self.slots.len());
        self.other_registers
            .retain(|index, value| other.other_registers.get(index) == Some(value));
        self.slots
            .retain(|at, value| other.slots.get(at) == Some(value));
        changed || before != (self.other_registers.len(), self.slots.len())
    }

    /// The frame slots a store of `width` bytes at `at` overlaps.
    fn forget_slots(&mut self, at: i64, width: u8) {
        let Some(end) = at.checked_add(i64::from(width)) else {
            self.slots.clear();
            return;
        };
        self.slots.retain(|slot, (width, _)| {
            *slot >= end
                || slot
                    .checked_add(i64::from(*width))
                    .is_some_and(|end| end <= at)
        });
    }

    /// Takes note of the frame addresses `expr` lets out of the walk's view.
    fn expose(&mut self, expr: &Expr) {
        if let Expr::Select {
            lhs,
            rhs,
            then,
            els,
            ..
        } = expr
        {
            self.lost |= self.involves_frame(lhs) || self.involves_frame(rhs);
            self.expose(then);
            self.expose(els);
            return;
        }
        match self.value(expr) {
            Value::Frame(at) => {
                self.exposed.insert(at);
            }
            Value::Derived(_) => self.lost = true,
            _ => {}
        }
    }
    /// A write at `addr` other than into a slot the walk follows.
    fn write_through(&mut self, addr: &Expr, width: u8, clobbered: &[u16]) {
        match self.value(addr) {
            Value::Frame(at) => self.forget_slots(at, width),
            Value::Derived(_) => {
                self.slots.clear();
                self.lost |= self.narrow != 0;
            }
            _ => self.write_unplaced(clobbered),
        }
    }

    /// A write the walk cannot place, as through an exposed address: that
    /// reaches the object there and so the slots from it up, but not a slot
    /// below the entry stack pointer saving a register the convention
    /// preserves, which belongs to no object, unless the address is the
    /// slot's own. Once a frame address was lost it may reach any slot.
    fn write_unplaced(&mut self, clobbered: &[u16]) {
        if self.lost {
            self.slots.clear();
            return;
        }
        let exposed = &self.exposed;
        self.slots.retain(|slot, (width, value)| {
            let end = slot.saturating_add(i64::from(*width));
            let save = end <= 0
                && matches!(
                    value,
                    Value::Entry(register)
                    | Value::Halves(Half::Of(register), Half::Zero)
                    | Value::High(register) if !clobbered.contains(register)
                );
            if save {
                exposed.range(*slot..end).next().is_none()
            } else {
                exposed.range(..end).next().is_none()
            }
        });
    }
}

/// How far the walk may go, in block visits per block, before it gives up.
const VISITS_PER_BLOCK: usize = 64;

/// The registers the function `blocks` lift may return with changed, under
/// its own `convention`; None when some way out of it is not known, as a
/// jump through a register, or the stack pointer is not back where it was.
pub(crate) fn clobbers(blocks: &[Block], convention: Convention, sp: u16) -> Option<Registers> {
    clobbers_knowing(blocks, convention, sp, &|_| None)
}

/// `clobbers`, a call to a function `known` names changing what it says
/// in place of what the call holds.
pub(crate) fn clobbers_knowing(
    blocks: &[Block],
    convention: Convention,
    sp: u16,
    known: &dyn Fn(u64) -> Option<Option<Registers>>,
) -> Option<Registers> {
    if blocks.is_empty() {
        return None;
    }
    let clobbered = convention.clobbered();
    let narrow = match convention {
        Convention::Cdecl
        | Convention::Stdcall
        | Convention::Fastcall
        | Convention::Thiscall
        | Convention::Aapcs32 => 16,
        // The general registers; HI and LO follow them.
        Convention::O32 => velk_arch::arch::mips32::HI,
        _ => 0,
    };
    let starts: HashMap<u64, usize> = blocks
        .iter()
        .enumerate()
        .map(|(index, block)| (block.start, index))
        .collect();
    let mut entry_states: Vec<Option<State>> = vec![None; blocks.len()];
    entry_states[0] = Some(State::entry(sp, narrow));
    let mut pending = std::collections::BTreeSet::from([0]);
    let mut changed = Registers::default();
    let mut visits = 0;
    while let Some(index) = pending.pop_first() {
        visits += 1;
        if visits > VISITS_PER_BLOCK * blocks.len() {
            return None;
        }
        let mut state = entry_states[index]
            .clone()
            .expect("a block is queued once entered");
        let mut successors: Vec<(u64, State)> = Vec::new();
        let mut block_terminated = false;
        for stmt in &blocks[index].stmts {
            match stmt {
                Stmt::Machine {
                    instruction,
                    inputs,
                    outputs,
                    ..
                } => {
                    if *instruction == velk_ir::ir::MachineInstruction::ArmCacheZero {
                        state.slots.clear();
                    }
                    if let velk_ir::ir::MachineInstruction::ArmExclusive {
                        load: false,
                        width,
                        pair,
                        ..
                    } = instruction
                    {
                        for value in inputs.iter().skip(1) {
                            state.expose(value);
                        }
                        match inputs.first() {
                            Some(addr) => state.write_through(
                                addr,
                                width.saturating_mul(if *pair { 2 } else { 1 }),
                                clobbered,
                            ),
                            None => state.slots.clear(),
                        }
                    }
                    if let velk_ir::ir::MachineInstruction::Atomic { width, .. } = instruction {
                        for value in inputs.iter().skip(1) {
                            state.expose(value);
                        }
                        // An atomic writes its own address, as a store does;
                        // its ordering only makes visible what other threads
                        // write, which reaches no slot an address of the
                        // function's own does not.
                        match inputs.first() {
                            Some(addr) => state.write_through(addr, *width, clobbered),
                            None => state.write_unplaced(clobbered),
                        }
                        // The caller's frame above the entry stack pointer is
                        // memory another thread may share.
                        state.forget_above_entry();
                    } else {
                        for value in inputs {
                            state.expose(value);
                        }
                        if matches!(
                            instruction,
                            velk_ir::ir::MachineInstruction::ArmBarrier { .. }
                                | velk_ir::ir::MachineInstruction::ArmLoadAcquire { .. }
                                | velk_ir::ir::MachineInstruction::ArmExclusive { .. }
                        ) {
                            state.forget_above_entry();
                        }
                    }
                    for output in outputs {
                        state.set(output.index, Value::Other);
                    }
                }
                Stmt::Assign { dest, value, .. } => {
                    // A choice between frame addresses is followed as each of them.
                    let computed = if dest.width == 64 && !matches!(value, Expr::Select { .. }) {
                        state.value(value)
                    } else {
                        state.expose(value);
                        Value::Other
                    };
                    // The stack grows down: what is taken from the stack
                    // pointer leaves it no higher.
                    let lowered = match (value, state.register(sp)) {
                        (
                            Expr::Bin {
                                op: BinOp::Sub,
                                lhs,
                                ..
                            },
                            Value::Frame(top) | Value::Beneath(top),
                        ) if dest.index == sp
                            && !matches!(computed, Value::Frame(_))
                            && matches!(lhs.as_ref(), Expr::Reg { index, .. } if *index == sp) =>
                        {
                            Some(Value::Beneath(top))
                        }
                        // Clearing low bits of it aligns it downward.
                        (
                            Expr::Bin {
                                op: BinOp::And,
                                lhs,
                                rhs,
                            },
                            Value::Beneath(top),
                        ) if dest.index == sp
                            && matches!(lhs.as_ref(), Expr::Reg { index, .. } if *index == sp)
                            && matches!(rhs.as_ref(), Expr::Const(_)) =>
                        {
                            Some(Value::Beneath(top))
                        }
                        // A value not followed, given to a stack pointer
                        // that was lowered: code puts back one it saved
                        // before lowering it, and none above its frame.
                        (_, Value::Beneath(top))
                            if dest.index == sp && computed == Value::Other =>
                        {
                            Some(Value::Beneath(top))
                        }
                        _ => None,
                    };
                    state.set(dest.index, lowered.unwrap_or(computed));
                }
                Stmt::Store {
                    addr, value, width, ..
                } => {
                    state.expose(value);
                    match state.value(addr) {
                        Value::Frame(at) => {
                            state.forget_slots(at, *width);
                            if *width == 8 || (state.narrow != 0 && *width == 4) {
                                let value = state.value(value);
                                state.slots.insert(at, (*width, value));
                            }
                        }
                        _ => state.write_through(addr, *width, clobbered),
                    }
                }
                Stmt::Call {
                    target,
                    convention,
                    outputs,
                    clobbers,
                    ..
                } => {
                    for value in stmt.operands() {
                        state.expose(value);
                    }
                    for index in stmt.unnamed_call_reads() {
                        state.expose(&Expr::reg(index, 64));
                    }
                    state.write_unplaced(clobbered);
                    let physical = target
                        .and_then(known)
                        .unwrap_or(*clobbers)
                        .unwrap_or_else(|| convention.clobbered().iter().copied().collect());
                    let values: Vec<_> = outputs
                        .iter()
                        .map(|output| {
                            let value =
                                if !physical.contains(output.register) && output.dest.width == 64 {
                                    state.register(output.register)
                                } else {
                                    Value::Other
                                };
                            (output.dest.index, value)
                        })
                        .collect();
                    for register in physical.iter() {
                        state.set(register, Value::Other);
                    }
                    for (destination, value) in values {
                        state.set(destination, value);
                    }
                    // The callee's frame lies below the stack pointer.
                    match state.register(sp) {
                        Value::Frame(top) | Value::Beneath(top) => {
                            state.slots.retain(|slot, _| *slot >= top);
                        }
                        _ => state.slots.clear(),
                    }
                }
                Stmt::Unsupported { writes, .. } => {
                    state.lost = true;
                    match writes {
                        Some(writes) => {
                            for register in writes {
                                state.set(*register, Value::Other);
                            }
                        }
                        None => state.machine = [Value::Other; MACHINE_REGISTER_COUNT],
                    }
                }
                Stmt::Brif { target, .. } | Stmt::BrifFlags { target, .. } => {
                    successors.push((*target, state.clone()));
                }
                Stmt::Br {
                    target: Some(target),
                    ..
                } => {
                    successors.push((*target, state.clone()));
                    block_terminated = true;
                    break;
                }
                Stmt::Switch { cases, default, .. } => {
                    let targets = cases.iter().map(|(_, target)| target).chain(default);
                    for target in targets {
                        successors.push((*target, state.clone()));
                    }
                    block_terminated = true;
                    break;
                }
                Stmt::Ret { .. } => {
                    if state.register(sp) != Value::Frame(0) || (state.narrow != 0 && state.lost) {
                        return None;
                    }
                    let entry = State::entry(sp, narrow);
                    let machine_pairs = state.machine.iter().zip(&entry.machine).enumerate();
                    for (index, (held, was)) in machine_pairs {
                        if held != was {
                            changed.insert(index as u16);
                        }
                    }
                    block_terminated = true;
                    break;
                }
                Stmt::Trap { .. } => {
                    block_terminated = true;
                    break;
                }
                Stmt::Br { target: None, .. } | Stmt::BrIndirect { .. } => return None,
            }
        }
        if !block_terminated {
            // Code that runs off the end of what was lifted may go anywhere.
            let Some(next) = blocks.get(index + 1) else {
                return None;
            };
            successors.push((next.start, state));
        }
        for (target, state) in successors {
            let Some(&target) = starts.get(&target) else {
                return None;
            };
            let grew = match &mut entry_states[target] {
                Some(known) => known.join(&state),
                none => {
                    *none = Some(state);
                    true
                }
            };
            if grew {
                pending.insert(target);
            }
        }
    }
    for register in convention.fixed() {
        changed.0 &= !(1 << register);
    }
    Some(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use velk_ir::ir::RegRef;

    const RSP: u16 = 4;
    const RBX: u16 = 3;
    const RBP: u16 = 5;

    fn reg(index: u16) -> Expr {
        Expr::reg(index, 64)
    }

    fn assign(index: u16, value: Expr) -> Stmt {
        Stmt::Assign {
            dest: RegRef { index, width: 64 },
            value,
            at: None,
        }
    }

    fn push(index: u16) -> [Stmt; 2] {
        [
            assign(RSP, Expr::bin(BinOp::Sub, reg(RSP), Expr::Const(8))),
            Stmt::Store {
                addr: reg(RSP),
                value: reg(index),
                width: 8,
                at: None,
            },
        ]
    }

    fn pop(index: u16) -> [Stmt; 2] {
        [
            assign(
                index,
                Expr::Load {
                    addr: Box::new(reg(RSP)),
                    width: 8,
                    signed: false,
                },
            ),
            assign(RSP, Expr::bin(BinOp::Add, reg(RSP), Expr::Const(8))),
        ]
    }

    fn call() -> Stmt {
        Stmt::Call {
            kind: velk_types::types::CallKind::Invoke,
            target: Some(0x2000),
            through: None,
            convention: Convention::SysV,
            args: Some(Vec::new()),
            floats_named: false,
            abi: None,
            outputs: velk_ir::ir::fallback_call_outputs(Convention::SysV, None),
            clobbers: None,
            via: None,
            at: None,
        }
    }

    fn ret() -> Stmt {
        Stmt::Ret {
            value: reg(0),
            at: None,
        }
    }

    fn block(start: u64, stmts: Vec<Stmt>) -> Block {
        Block { start, stmts }
    }

    #[test]
    fn a_float_register_saved_and_restored_as_two_words_is_kept() {
        use velk_arch::arch::mips32::SP;
        // $f20 and $f21 are the two words of one register.
        const F20: u16 = velk_arch::arch::mips32::F0 + 10;
        const WORD: u64 = 0xffff_ffff;
        let slot = |offset: u64| Expr::bin(BinOp::Add, reg(SP), Expr::Const(offset));
        let store = |offset: u64, value: Expr| Stmt::Store {
            addr: slot(offset),
            value,
            width: 4,
            at: None,
        };
        let load = |offset: u64| Expr::Load {
            addr: Box::new(slot(offset)),
            width: 4,
            signed: false,
        };
        let call = Stmt::Call {
            kind: velk_types::types::CallKind::Invoke,
            target: Some(0x2000),
            through: None,
            convention: Convention::O32,
            // The address of a local goes to the callee, which may write
            // the object there and what lies above it.
            args: Some(vec![slot(0x8)]),
            floats_named: false,
            abi: None,
            outputs: velk_ir::ir::fallback_call_outputs(Convention::O32, None),
            clobbers: None,
            via: None,
            at: None,
        };
        // addiu $sp, $sp, -32; swc1 $f20, 16($sp); swc1 $f21, 20($sp);
        // $f20 = 1.0; call; lwc1 $f20, 16($sp); ...; lwc1 $f21, 20($sp);
        // addiu $sp, $sp, 32; jr $ra
        let body = |restore_high: bool| {
            let mut stmts = vec![
                assign(SP, Expr::bin(BinOp::Sub, reg(SP), Expr::Const(0x20))),
                store(0x10, Expr::bin(BinOp::And, reg(F20), Expr::Const(WORD))),
                store(0x14, Expr::bin(BinOp::Shr, reg(F20), Expr::Const(32))),
                assign(F20, Expr::Const(0x3ff0_0000_0000_0000)),
                call.clone(),
                assign(
                    F20,
                    Expr::bin(
                        BinOp::Or,
                        Expr::bin(BinOp::And, reg(F20), Expr::Const(!WORD)),
                        load(0x10),
                    ),
                ),
            ];
            if restore_high {
                stmts.push(assign(
                    F20,
                    Expr::bin(
                        BinOp::Or,
                        Expr::bin(BinOp::And, reg(F20), Expr::Const(WORD)),
                        Expr::bin(BinOp::Shl, load(0x14), Expr::Const(32)),
                    ),
                ));
            }
            stmts.push(assign(
                SP,
                Expr::bin(BinOp::Add, reg(SP), Expr::Const(0x20)),
            ));
            stmts.push(ret());
            clobbers(&[block(0x1000, stmts)], Convention::O32, SP).unwrap()
        };
        assert!(!body(true).contains(F20));
        // One word put back leaves the other changed.
        assert!(body(false).contains(F20));
    }

    #[test]
    fn joined_flag_operands_do_not_expose_saved_register_slots() {
        let mut temporaries = velk_ir::ir::FLAG_OPERANDS.to_vec();
        temporaries.extend(velk_ir::ir::FLAG_CARRIED);
        temporaries.push(velk_ir::ir::EXCHANGE);
        for temporary in temporaries {
            let mut entry = push(RBP).to_vec();
            entry.push(assign(temporary, reg(RSP)));
            entry.push(Stmt::Br {
                target: Some(0x1010),
                at: None,
            });
            let mut exit = vec![Stmt::Store {
                addr: reg(7),
                value: Expr::Const(19),
                width: 4,
                at: None,
            }];
            exit.extend(pop(RBP));
            exit.push(ret());
            let blocks = [
                block(0x1000, entry),
                block(
                    0x1010,
                    vec![
                        assign(temporary, Expr::Const(2)),
                        Stmt::Brif {
                            cond: velk_ir::ir::Cond::Eq,
                            lhs: reg(0),
                            rhs: Expr::Const(0),
                            target: 0x1010,
                            at: None,
                        },
                    ],
                ),
                block(0x1020, exit),
            ];
            let changed = clobbers(&blocks, Convention::SysV, RSP).unwrap();
            assert_eq!(changed.contains(RBP), temporary == velk_ir::ir::EXCHANGE);
        }
    }

    #[test]
    fn atomic_heap_accesses_preserve_saved_registers_but_writes_reaching_their_slots_do_not() {
        use velk_ir::ir::{AtomicOp, MachineInstruction, Ordering};

        for ordering in [
            Ordering::Relaxed,
            Ordering::Acquire,
            Ordering::Release,
            Ordering::AcqRel,
            Ordering::SeqCst,
        ] {
            for case in 0..7 {
                let mut stmts: Vec<_> = push(RBX).into();
                stmts.push(assign(RBX, Expr::Const(7)));
                if case == 2 {
                    stmts.push(Stmt::Store {
                        addr: reg(7),
                        value: reg(RSP),
                        width: 8,
                        at: None,
                    });
                }
                if case == 3 {
                    let mut called = call();
                    if let Stmt::Call { args, .. } = &mut called {
                        *args = Some(vec![reg(RSP)]);
                    }
                    stmts.push(called);
                }
                if case >= 5 {
                    if case == 6 {
                        stmts.push(assign(7, reg(RSP)));
                    }
                    let mut called = call();
                    if let Stmt::Call { args, .. } = &mut called {
                        *args = None;
                    }
                    stmts.push(called);
                }
                let addr = match case {
                    1 => reg(RSP),
                    4 => Expr::bin(BinOp::Add, reg(RSP), Expr::Const(4)),
                    _ => reg(7),
                };
                stmts.push(Stmt::Machine {
                    at: None,
                    instruction: MachineInstruction::Atomic {
                        op: AtomicOp::Add,
                        width: 8,
                        ordering,
                    },
                    inputs: vec![addr, Expr::Const(1)],
                    outputs: Vec::new(),
                });
                stmts.extend(pop(RBX));
                stmts.push(ret());
                let changed = clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap();
                assert_eq!(
                    changed.contains(RBX),
                    !matches!(case, 0 | 5),
                    "case {case}, {ordering:?}"
                );
            }
        }
    }

    #[test]
    fn a_call_below_a_block_of_unknown_size_keeps_the_saves_above_it() {
        // push rbp; rbp = rsp; push rbx; rsp = rsp - rcx; f(); rbx = 7;
        // rsp = rbp - 8; pop rbx; pop rbp; ret
        let body = |lowered: bool| {
            let mut stmts: Vec<Stmt> = push(RBP).into();
            stmts.push(assign(RBP, reg(RSP)));
            stmts.extend(push(RBX));
            stmts.push(assign(
                RSP,
                Expr::bin(
                    if lowered { BinOp::Sub } else { BinOp::Add },
                    reg(RSP),
                    reg(1),
                ),
            ));
            stmts.push(call());
            stmts.push(assign(RBX, Expr::Const(7)));
            stmts.push(assign(RSP, Expr::bin(BinOp::Sub, reg(RBP), Expr::Const(8))));
            stmts.extend(pop(RBX));
            stmts.extend(pop(RBP));
            stmts.push(ret());
            clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap()
        };
        // The block lies below the saves, and the callee's frame below it.
        assert!(!body(true).contains(RBX));
        // A stack pointer moved up by an amount not known may have the
        // callee's frame anywhere.
        assert!(body(false).contains(RBX));
    }

    #[test]
    fn a_block_taken_on_one_path_only_keeps_the_saves_where_the_paths_meet() {
        // push rbp; rbp = rsp; push rbx; if (rdi == 0) skip;
        // rsp = rsp - rcx; skip: f(); rbx = 7; rsp = rbp - 8; pop rbx;
        // pop rbp; ret
        let mut entry: Vec<Stmt> = push(RBP).into();
        entry.push(assign(RBP, reg(RSP)));
        entry.extend(push(RBX));
        entry.push(Stmt::Brif {
            cond: velk_ir::ir::Cond::Eq,
            lhs: reg(7),
            rhs: Expr::Const(0),
            target: 0x1020,
            at: None,
        });
        let taken = vec![assign(RSP, Expr::bin(BinOp::Sub, reg(RSP), reg(1)))];
        let mut rest = vec![call(), assign(RBX, Expr::Const(7))];
        rest.push(assign(RSP, Expr::bin(BinOp::Sub, reg(RBP), Expr::Const(8))));
        rest.extend(pop(RBX));
        rest.extend(pop(RBP));
        rest.push(ret());
        let changed = clobbers(
            &[
                block(0x1000, entry),
                block(0x1010, taken),
                block(0x1020, rest),
            ],
            Convention::SysV,
            RSP,
        )
        .unwrap();
        assert!(!changed.contains(RBX));
        assert!(!changed.contains(RBP));
    }

    #[test]
    fn a_lowered_stack_pointer_given_back_a_saved_value_stays_bounded() {
        // push rbp; rbp = rsp; push rbx; r12 = rsp; rsp = rsp - rcx; f();
        // rsp = load [rdx]; f(); rbx = 7; rsp = rbp - 8; pop rbx; pop rbp; ret
        let mut stmts: Vec<Stmt> = push(RBP).into();
        stmts.push(assign(RBP, reg(RSP)));
        stmts.extend(push(RBX));
        stmts.push(assign(RSP, Expr::bin(BinOp::Sub, reg(RSP), reg(1))));
        stmts.push(call());
        stmts.push(assign(
            RSP,
            Expr::Load {
                addr: Box::new(reg(2)),
                width: 8,
                signed: false,
            },
        ));
        stmts.push(call());
        stmts.push(assign(RBX, Expr::Const(7)));
        stmts.push(assign(RSP, Expr::bin(BinOp::Sub, reg(RBP), Expr::Const(8))));
        stmts.extend(pop(RBX));
        stmts.extend(pop(RBP));
        stmts.push(ret());
        let changed = clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap();
        assert!(!changed.contains(RBX));
    }

    #[test]
    fn cache_zeroing_invalidates_saved_registers_in_the_same_block() {
        let mut stmts = Vec::from(push(RBX));
        stmts.push(Stmt::Machine {
            at: None,
            instruction: velk_ir::ir::MachineInstruction::ArmCacheZero,
            inputs: vec![Expr::bin(BinOp::Add, reg(RSP), Expr::Const(8))],
            outputs: vec![],
        });
        stmts.extend(pop(RBX));
        stmts.push(ret());
        let changed = clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap();
        assert!(changed.contains(RBX));
    }

    fn atomic_add(addr: Expr) -> Stmt {
        use velk_ir::ir::{AtomicOp, MachineInstruction, Ordering};
        Stmt::Machine {
            at: None,
            instruction: MachineInstruction::Atomic {
                op: AtomicOp::Add,
                width: 8,
                ordering: Ordering::SeqCst,
            },
            inputs: vec![addr, Expr::Const(1)],
            outputs: Vec::new(),
        }
    }

    #[test]
    fn an_atomic_on_other_memory_keeps_the_saves_of_a_frame_whose_locals_escape() {
        // push rbx; sub rsp, 0x20; f(&local); rbx = 7; atomic add [rax];
        // add rsp, 0x20; pop rbx; ret
        let mut stmts: Vec<Stmt> = push(RBX).into();
        stmts.push(assign(
            RSP,
            Expr::bin(BinOp::Sub, reg(RSP), Expr::Const(0x20)),
        ));
        let mut called = call();
        if let Stmt::Call { args, .. } = &mut called {
            *args = Some(vec![Expr::bin(BinOp::Add, reg(RSP), Expr::Const(8))]);
        }
        stmts.push(called);
        stmts.push(assign(RBX, Expr::Const(7)));
        stmts.push(atomic_add(reg(0)));
        stmts.push(assign(
            RSP,
            Expr::bin(BinOp::Add, reg(RSP), Expr::Const(0x20)),
        ));
        stmts.extend(pop(RBX));
        stmts.push(ret());
        let changed = clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap();
        assert!(!changed.contains(RBX));
    }

    #[test]
    fn an_index_into_a_local_does_not_reach_the_saves() {
        let mut stmts: Vec<Stmt> = push(RBX).into();
        stmts.push(assign(
            RSP,
            Expr::bin(BinOp::Sub, reg(RSP), Expr::Const(0x20)),
        ));
        stmts.push(assign(0, Expr::bin(BinOp::Add, reg(RSP), reg(1))));
        stmts.push(Stmt::Store {
            addr: reg(0),
            value: Expr::Const(0),
            width: 1,
            at: None,
        });
        stmts.push(assign(RBX, Expr::Const(7)));
        stmts.push(atomic_add(reg(7)));
        stmts.push(assign(
            RSP,
            Expr::bin(BinOp::Add, reg(RSP), Expr::Const(0x20)),
        ));
        stmts.extend(pop(RBX));
        stmts.push(ret());
        let changed = clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap();
        assert!(!changed.contains(RBX));
    }

    #[test]
    fn a_save_slot_address_kept_in_memory_is_still_written_through() {
        // push rbx; [rdi] = rsp; rsi = [rdi]; [rsi] = 0; pop rbx; ret
        for atomic in [false, true] {
            let mut stmts: Vec<Stmt> = push(RBX).into();
            stmts.push(Stmt::Store {
                addr: reg(7),
                value: reg(RSP),
                width: 8,
                at: None,
            });
            stmts.push(assign(
                6,
                Expr::Load {
                    addr: Box::new(reg(7)),
                    width: 8,
                    signed: false,
                },
            ));
            stmts.push(if atomic {
                atomic_add(reg(6))
            } else {
                Stmt::Store {
                    addr: reg(6),
                    value: Expr::Const(0),
                    width: 8,
                    at: None,
                }
            });
            stmts.extend(pop(RBX));
            stmts.push(ret());
            let changed = clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap();
            assert!(changed.contains(RBX), "atomic {atomic}");
        }
    }

    #[test]
    fn a_save_slot_address_held_on_one_way_into_a_join_is_still_written_through() {
        let mut entry: Vec<_> = push(RBX).into();
        entry.push(Stmt::Brif {
            cond: velk_ir::ir::Cond::Eq,
            lhs: reg(0),
            rhs: Expr::Const(0),
            target: 0x1020,
            at: None,
        });
        let mut exit = vec![Stmt::Store {
            addr: reg(6),
            value: Expr::Const(0),
            width: 8,
            at: None,
        }];
        exit.extend(pop(RBX));
        exit.push(ret());
        let blocks = vec![
            block(0x1000, entry),
            block(
                0x1010,
                vec![
                    assign(6, reg(RSP)),
                    Stmt::Br {
                        target: Some(0x1030),
                        at: None,
                    },
                ],
            ),
            block(
                0x1020,
                vec![
                    assign(6, reg(7)),
                    Stmt::Br {
                        target: Some(0x1030),
                        at: None,
                    },
                ],
            ),
            block(0x1030, exit),
        ];
        assert!(
            clobbers(&blocks, Convention::SysV, RSP)
                .unwrap()
                .contains(RBX)
        );
    }

    #[test]
    fn an_exposed_address_reaches_the_rest_of_its_object() {
        // Registers spilled above the return address, as Go spills its
        // arguments, are one object with the slot whose address a callee
        // gets: it may change them all.
        let at = |offset: u64| Expr::bin(BinOp::Add, reg(RSP), Expr::Const(offset));
        let mut called = call();
        if let Stmt::Call { args, .. } = &mut called {
            *args = Some(vec![at(8)]);
        }
        let stmts = vec![
            Stmt::Store {
                addr: at(8),
                value: reg(0),
                width: 8,
                at: None,
            },
            Stmt::Store {
                addr: at(16),
                value: reg(RBX),
                width: 8,
                at: None,
            },
            called,
            assign(
                RBX,
                Expr::Load {
                    addr: Box::new(at(16)),
                    width: 8,
                    signed: false,
                },
            ),
            ret(),
        ];
        let changed = clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap();
        assert!(changed.contains(RBX));
    }

    #[test]
    fn joined_frame_pointers_keep_atomic_aliasing_conservative() {
        use velk_ir::ir::{AtomicOp, MachineInstruction, Ordering};

        let mut entry: Vec<_> = push(RBX).into();
        entry.push(Stmt::Brif {
            cond: velk_ir::ir::Cond::Eq,
            lhs: reg(0),
            rhs: Expr::Const(0),
            target: 0x1020,
            at: None,
        });
        let mut exit = vec![
            Stmt::Store {
                addr: reg(7),
                value: reg(6),
                width: 8,
                at: None,
            },
            Stmt::Machine {
                at: None,
                instruction: MachineInstruction::Atomic {
                    op: AtomicOp::Add,
                    width: 8,
                    ordering: Ordering::SeqCst,
                },
                inputs: vec![reg(7), Expr::Const(1)],
                outputs: Vec::new(),
            },
        ];
        exit.extend(pop(RBX));
        exit.push(ret());
        let blocks = vec![
            block(0x1000, entry),
            block(
                0x1010,
                vec![
                    assign(6, reg(RSP)),
                    Stmt::Br {
                        target: Some(0x1030),
                        at: None,
                    },
                ],
            ),
            block(
                0x1020,
                vec![
                    assign(6, Expr::Const(0)),
                    Stmt::Br {
                        target: Some(0x1030),
                        at: None,
                    },
                ],
            ),
            block(0x1030, exit),
        ];
        assert!(
            clobbers(&blocks, Convention::SysV, RSP)
                .unwrap()
                .contains(RBX)
        );
    }

    #[test]
    fn a_register_pushed_and_popped_back_is_kept() {
        let mut stmts: Vec<Stmt> = push(RBX).into();
        stmts.push(assign(RBX, Expr::Const(7)));
        stmts.push(assign(0, reg(RBX)));
        stmts.extend(pop(RBX));
        stmts.push(ret());
        let changed = clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap();
        assert_eq!(changed.iter().collect::<Vec<_>>(), vec![0]);
    }

    #[test]
    fn a_register_restored_on_one_path_only_is_changed() {
        let mut first: Vec<Stmt> = push(RBX).into();
        first.push(assign(RBX, Expr::Const(7)));
        first.push(Stmt::Brif {
            cond: velk_ir::ir::Cond::Eq,
            lhs: reg(7),
            rhs: Expr::Const(0),
            target: 0x1020,
            at: None,
        });
        let mut restoring: Vec<Stmt> = pop(RBX).into();
        restoring.push(ret());
        let leaving = vec![
            assign(RSP, Expr::bin(BinOp::Add, reg(RSP), Expr::Const(8))),
            ret(),
        ];
        let blocks = [
            block(0x1000, first),
            block(0x1010, restoring),
            block(0x1020, leaving),
        ];
        let changed = clobbers(&blocks, Convention::SysV, RSP).unwrap();
        assert!(changed.contains(RBX));
    }

    #[test]
    fn a_call_changes_what_its_callee_does_and_a_save_survives_it() {
        let mut stmts: Vec<Stmt> = push(RBP).into();
        stmts.push(call());
        stmts.extend(pop(RBP));
        stmts.push(ret());
        let changed = clobbers(&[block(0x1000, stmts.clone())], Convention::SysV, RSP).unwrap();
        assert!(!changed.contains(RBP) && !changed.contains(RBX));
        assert!(changed.contains(0) && changed.contains(11));
        // A callee known to change only rbx changes only rbx.
        stmts[2] = Stmt::Call {
            kind: velk_types::types::CallKind::Invoke,
            target: Some(0x2000),
            through: None,
            convention: Convention::SysV,
            args: Some(Vec::new()),
            floats_named: false,
            abi: None,
            outputs: velk_ir::ir::fallback_call_outputs(
                Convention::SysV,
                Some([RBX].into_iter().collect()),
            ),
            clobbers: Some([RBX].into_iter().collect()),
            via: None,
            at: None,
        };
        let changed = clobbers(&[block(0x1000, stmts)], Convention::SysV, RSP).unwrap();
        assert_eq!(changed.iter().collect::<Vec<_>>(), vec![RBX]);
    }

    #[test]
    fn precise_callee_effects_override_stale_fallback_outputs() {
        let blocks = [block(0x1000, vec![call(), ret()])];
        let changed = super::clobbers_knowing(&blocks, Convention::SysV, RSP, &|_| {
            Some(Some(Registers::default()))
        })
        .unwrap();
        assert_eq!(changed, Registers::default());
    }

    #[test]
    fn named_outputs_do_not_hide_physical_callee_effects() {
        let mut called = call();
        let Stmt::Call {
            outputs, clobbers, ..
        } = &mut called
        else {
            unreachable!()
        };
        *clobbers = Some([2].into_iter().collect());
        *outputs = vec![velk_ir::ir::CallOutput {
            register: 2,
            dest: RegRef {
                index: velk_ir::ir::VARIABLE_BASE,
                width: 64,
            },
        }];
        let changed =
            super::clobbers(&[block(0x1000, vec![called, ret()])], Convention::SysV, RSP).unwrap();
        assert_eq!(changed.iter().collect::<Vec<_>>(), vec![2]);
    }

    #[test]
    fn preserved_output_destinations_use_one_pre_call_snapshot() {
        let mut called = call();
        let Stmt::Call {
            outputs, clobbers, ..
        } = &mut called
        else {
            unreachable!()
        };
        *clobbers = Some(Registers::default());
        *outputs = vec![
            velk_ir::ir::CallOutput {
                register: 0,
                dest: RegRef {
                    index: 2,
                    width: 64,
                },
            },
            velk_ir::ir::CallOutput {
                register: 2,
                dest: RegRef {
                    index: 0,
                    width: 64,
                },
            },
        ];
        let changed =
            super::clobbers(&[block(0x1000, vec![called, ret()])], Convention::SysV, RSP).unwrap();
        assert_eq!(changed.iter().collect::<Vec<_>>(), vec![0, 2]);
    }

    #[test]
    fn an_unknown_way_out_leaves_the_registers_unknown() {
        let blocks = [block(
            0x1000,
            vec![Stmt::BrIndirect {
                target: reg(0),
                at: None,
            }],
        )];
        assert_eq!(clobbers(&blocks, Convention::SysV, RSP), None);
        // So does a return with the stack pointer elsewhere.
        let blocks = [block(
            0x1000,
            push(RBX).into_iter().chain([ret()]).collect(),
        )];
        assert_eq!(clobbers(&blocks, Convention::SysV, RSP), None);
    }
}
