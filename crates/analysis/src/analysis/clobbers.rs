//! The registers a function may return with changed. A walk over its blocks
//! follows what each register holds (its value on entry, an address in the
//! frame, or anything else) and what each frame slot holds, so a register
//! stored on entry and loaded back before every return, as a push and a pop
//! or a pair store and a pair load do, keeps its value for the caller.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use velk_ir::ir::{BinOp, Block, Expr, MachineInstruction, RegRef, Stmt};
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

    /// The effect of a machine instruction: the values it reads are exposed,
    /// the slots it may write are forgotten, and its outputs hold nothing
    /// known.
    fn run_machine(
        &mut self,
        instruction: &MachineInstruction,
        inputs: &[Expr],
        outputs: &[RegRef],
        clobbered: &[u16],
    ) {
        if *instruction == MachineInstruction::ArmCacheZero {
            self.slots.clear();
        }
        if let MachineInstruction::ArmExclusive {
            load: false,
            width,
            pair,
            ..
        } = instruction
        {
            for value in inputs.iter().skip(1) {
                self.expose(value);
            }
            match inputs.first() {
                Some(addr) => self.write_through(
                    addr,
                    width.saturating_mul(if *pair { 2 } else { 1 }),
                    clobbered,
                ),
                None => self.slots.clear(),
            }
        }
        if let MachineInstruction::Atomic { width, .. } = instruction {
            for value in inputs.iter().skip(1) {
                self.expose(value);
            }
            // An atomic writes its own address, as a store does;
            // its ordering only makes visible what other threads
            // write, which reaches no slot an address of the
            // function's own does not.
            match inputs.first() {
                Some(addr) => self.write_through(addr, *width, clobbered),
                None => self.write_unplaced(clobbered),
            }
            // The caller's frame above the entry stack pointer is
            // memory another thread may share.
            self.forget_above_entry();
        } else {
            for value in inputs {
                self.expose(value);
            }
            if matches!(
                instruction,
                MachineInstruction::ArmBarrier { .. }
                    | MachineInstruction::ArmLoadAcquire { .. }
                    | MachineInstruction::ArmExclusive { .. }
            ) {
                self.forget_above_entry();
            }
        }
        for output in outputs {
            self.set(output.index, Value::Other);
        }
    }

    /// The effect of giving `dest` the value of `value`.
    fn assign(&mut self, dest: RegRef, value: &Expr) {
        // A choice between frame addresses is followed as each of them.
        let computed = if dest.width == 64 && !matches!(value, Expr::Select { .. }) {
            self.value(value)
        } else {
            self.expose(value);
            Value::Other
        };
        // The stack grows down: what is taken from the stack
        // pointer leaves it no higher.
        let lowered = match (value, self.register(self.sp)) {
            (
                Expr::Bin {
                    op: BinOp::Sub,
                    lhs,
                    ..
                },
                Value::Frame(top) | Value::Beneath(top),
            ) if dest.index == self.sp
                && !matches!(computed, Value::Frame(_))
                && matches!(lhs.as_ref(), Expr::Reg { index, .. } if *index == self.sp) =>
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
            ) if dest.index == self.sp
                && matches!(lhs.as_ref(), Expr::Reg { index, .. } if *index == self.sp)
                && matches!(rhs.as_ref(), Expr::Const(_)) =>
            {
                Some(Value::Beneath(top))
            }
            // A value not followed, given to a stack pointer
            // that was lowered: code puts back one it saved
            // before lowering it, and none above its frame.
            (_, Value::Beneath(top)) if dest.index == self.sp && computed == Value::Other => {
                Some(Value::Beneath(top))
            }
            _ => None,
        };
        self.set(dest.index, lowered.unwrap_or(computed));
    }

    /// The effect of the call `stmt`. `known` is what is known of the
    /// registers its callee changes, in place of what the call holds.
    fn call(&mut self, stmt: &Stmt, known: Option<Option<Registers>>, clobbered: &[u16]) {
        let Stmt::Call {
            convention,
            outputs,
            clobbers,
            ..
        } = stmt
        else {
            return;
        };
        for value in stmt.operands() {
            self.expose(value);
        }
        for index in stmt.unnamed_call_reads() {
            self.expose(&Expr::reg(index, 64));
        }
        self.write_unplaced(clobbered);
        let physical = known
            .unwrap_or(*clobbers)
            .unwrap_or_else(|| convention.clobbered().iter().copied().collect());
        let values: Vec<_> = outputs
            .iter()
            .map(|output| {
                let value = if !physical.contains(output.register) && output.dest.width == 64 {
                    self.register(output.register)
                } else {
                    Value::Other
                };
                (output.dest.index, value)
            })
            .collect();
        for register in physical.iter() {
            self.set(register, Value::Other);
        }
        for (destination, value) in values {
            self.set(destination, value);
        }
        // The callee's frame lies below the stack pointer.
        match self.register(self.sp) {
            Value::Frame(top) | Value::Beneath(top) => {
                self.slots.retain(|slot, _| *slot >= top);
            }
            _ => self.slots.clear(),
        }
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
                } => state.run_machine(instruction, inputs, outputs, clobbered),
                Stmt::Assign { dest, value, .. } => state.assign(*dest, value),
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
                Stmt::Call { target, .. } => {
                    state.call(stmt, target.and_then(known), clobbered);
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
mod tests;
