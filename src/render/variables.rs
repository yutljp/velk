use std::collections::{BTreeMap, HashMap, HashSet};

use crate::analysis::typing::SignEvidence;
use crate::ir::{BinOp, Expr, FunctionIr, Operation, Stmt};
use crate::render::widths::Narrow;
use crate::types::{CType, Precision};

/// Keep layout inference untyped; choose byte pointers only for the final expressions.
#[derive(Clone, Copy)]
pub(crate) enum MixedAccess {
    Untyped,
    Bytes,
}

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
            && crate::ir::is_temp(dest.index)
            && crate::ir::is_temp(*index)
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
                                let name = crate::types::sanitize(name);
                                symbols
                                    .library_prototypes
                                    .get(&name)
                                    .or_else(|| {
                                        crate::analysis::prototypes::of(
                                            &name,
                                            symbols.target_format
                                                == Some(crate::target::Format::MachO),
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
                        && crate::ir::is_temp(*index)
                        && ty.is_pointer()
                    {
                        accepted.insert(*index);
                        pointer_constraint(&mut types, &mut rejected, *index, ty);
                    } else {
                        crate::ir::visit::expr_reads(arg, &mut rejected);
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
            cond: crate::ir::Cond::Eq | crate::ir::Cond::Ne,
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
            crate::ir::visit::expr_reads(value, &mut rejected);
        }
        if let Stmt::Assign { dest, .. } = stmt
            && dest.width != 64
        {
            rejected.insert(dest.index);
        }
        if let Stmt::Assign { dest, value, .. } = stmt
            && base(value) == Some(crate::arch::stack_pointer(ir.isa))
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
            if crate::analysis::prototypes::void_pointer(ty)
                && !matches!(previous, CType::Pointer(target) if matches!(target.as_ref(), CType::Function { .. })) =>
        {
            false
        }
        Some(previous) if !crate::analysis::prototypes::void_pointer(previous) => {
            rejected.insert(index)
        }
        _ => {
            types.insert(index, ty.clone());
            true
        }
    }
}

/// The C type of each variable, from how the body uses it: a float when
/// float operations compute or read it, a pointer when it addresses memory
/// and takes no part in arithmetic beyond adding offsets, and otherwise an
/// integer as wide as its reads and as signed as the operations on it.
pub(crate) fn variable_types(
    ir: &FunctionIr,
    narrow: &HashSet<u16>,
    float_return: Option<Precision>,
    mixed: MixedAccess,
) -> BTreeMap<u16, CType> {
    let mut uses = Uses::default();
    let mut pointer_copies = Vec::new();
    let mut integer_copies = HashSet::new();
    let literal_offsets = literal_offsets(ir);
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        match stmt {
            Stmt::Assign {
                dest,
                value:
                    Expr::Bin {
                        op: BinOp::Add | BinOp::Sub | BinOp::Mul,
                        ..
                    },
                ..
            } if dest.width >= 32 => {
                uses.wrapping.insert(dest.index);
            }
            Stmt::Ret { value, .. } if ir.ret_type.integer().is_some_and(|(_, signed)| signed) => {
                if let Some(index) = copied(value) {
                    uses.signed_context.insert(index);
                }
            }
            Stmt::Call {
                args: Some(args), ..
            } => {
                for argument in args {
                    if let Some(index) = copied(argument) {
                        uses.signed_context.insert(index);
                    }
                }
            }
            _ => {}
        }
        match stmt {
            Stmt::Assign {
                dest,
                value: Expr::Reg { width: 64, .. },
                ..
            } if dest.width == 64 => {}
            Stmt::Store { value, .. } => integer_reads(value, &mut integer_copies),
            Stmt::Machine {
                instruction: crate::ir::MachineInstruction::Atomic { .. },
                inputs,
                ..
            } => {
                for value in inputs.iter().skip(1) {
                    integer_reads(value, &mut integer_copies);
                }
            }
            Stmt::Ret { .. } if ir.ret_type.is_pointer() => {}
            Stmt::Ret {
                value: Expr::Reg { width: 64, .. },
                ..
            } if ir.ret_type.integer().is_some_and(|(bits, _)| bits == 64) => {}
            other => {
                for value in other.operands() {
                    integer_reads(value, &mut integer_copies);
                }
            }
        }
        match stmt {
            Stmt::Assign { dest, value, .. } => {
                uses.seen.insert(dest.index);
                let mut dependencies = HashSet::new();
                crate::ir::visit::expr_reads(value, &mut dependencies);
                uses.dependencies
                    .entry(dest.index)
                    .or_default()
                    .extend(dependencies);
                if dest.width == 64
                    && let Expr::Reg { index, width: 64 } = value
                {
                    pointer_copies.push((dest.index, *index));
                }
                if let Expr::Load { addr, .. } = value
                    && let Some(base) = base(addr)
                {
                    uses.loaded.push((dest.index, base));
                }
                if let Some(base) = base(value) {
                    uses.derived.entry(dest.index).or_default().push(base);
                } else {
                    uses.derived.entry(dest.index).or_default().push(u16::MAX);
                }
                if let Expr::Apply { op, .. } = value
                    && let Some(precision) = op.result_precision()
                {
                    uses.float(dest.index, precision);
                }
                if let Some(source) = copied(value) {
                    uses.copies.push((dest.index, source));
                }
                if let Expr::Select { then, els, .. } = value {
                    for branch in [then, els] {
                        if let Some(source) = copied(branch) {
                            uses.copies.push((dest.index, source));
                        }
                    }
                }
                if let Expr::Apply { op, .. } = value
                    && op.result_precision().is_none()
                    && op.argument_precision().is_none()
                {
                    uses.bits.insert(dest.index);
                }
            }
            Stmt::Store { addr, width, .. } => uses.address(addr, *width),
            Stmt::Ret { value, .. } => {
                if let (Some(precision), Some(source)) = (float_return, copied(value)) {
                    uses.float(source, precision);
                }
            }
            Stmt::Machine {
                instruction,
                inputs,
                outputs,
                ..
            } => {
                if let crate::ir::MachineInstruction::Atomic { width, .. } = instruction
                    && let Some(addr) = inputs.first()
                {
                    uses.address(addr, *width);
                }
                for output in outputs {
                    uses.seen.insert(output.index);
                    uses.bits.insert(output.index);
                    uses.arithmetic.insert(output.index);
                    uses.floats.insert(output.index, None);
                }
            }
            Stmt::Call { .. } => {
                uses.seen
                    .extend(stmt.call_outputs().iter().map(|output| output.dest.index));
            }
            _ => {}
        }
        for value in stmt.operands() {
            uses.walk(value);
        }
    }
    loop {
        let mut sources = Vec::new();
        for (index, dependencies) in &uses.dependencies {
            if uses.address_values.contains(index) {
                sources.extend(dependencies.iter().copied());
            }
        }
        let mut changed = false;
        for source in sources {
            changed |= uses.address_values.insert(source);
        }
        if !changed {
            break;
        }
    }
    uses.spread_floats();
    uses.preserve_upper_bits();
    // Small literal offsets remain integers: pointer arithmetic requires
    // an actual object even when adding the image base would reach one.
    for index in &literal_offsets {
        if uses.addresses.contains_key(index) {
            uses.arithmetic.insert(*index);
            uses.bits.insert(*index);
        }
    }
    uses.spread_accesses(&pointer_copies, &integer_copies);
    // What a float variable is loaded from holds floats.
    for &(dest, base) in &uses.loaded {
        if let Some(Some(precision)) = uses.floats.get(&dest).copied() {
            uses.float_elements.insert(base, precision);
        }
    }
    let signs = SignEvidence::of_variables(ir);
    let mut signed_values = uses.signed_context.clone();
    signed_values.extend(signs.signed.iter().copied());
    for (&index, ty) in &ir.value_types {
        if ty.integer().is_some_and(|(_, signed)| signed) {
            signed_values.insert(index);
        }
    }
    loop {
        let mut changed = false;
        for &(destination, source) in &uses.copies {
            if signed_values.contains(&destination) {
                changed |= signed_values.insert(source);
            }
        }
        if !changed {
            break;
        }
    }
    let mut types = BTreeMap::new();
    let mut ints = HashSet::new();
    for &index in &uses.seen {
        if !crate::ir::is_temp(index) {
            continue;
        }
        let ty = if let Some(Some(precision)) = uses.floats.get(&index) {
            CType::Named(
                match precision {
                    Precision::Single => "float",
                    Precision::Double => "double",
                }
                .to_owned(),
            )
        } else if let Some(widths) = uses.addresses.get(&index)
            && !uses.arithmetic.contains(&index)
            && !narrow.contains(&index)
        {
            match ir
                .structures
                .iter()
                .find(|structure| structure.elements.contains(&index))
            {
                Some(structure) => {
                    CType::pointer_to(CType::Named(format!("struct {}", structure.name)))
                }
                // The structure its accesses at fixed offsets make.
                None => match ir.value_types.get(&index) {
                    Some(given) if given.pointee_struct().is_some() => given.clone(),
                    _ => CType::Pointer(Box::new(element(ir, &uses, index, widths, mixed))),
                },
            }
        } else if ir.pointer_values.contains(&index)
            && !uses.arithmetic.contains(&index)
            && !narrow.contains(&index)
        {
            // A callee takes it as a pointer.
            match ir.value_types.get(&index) {
                Some(given)
                    if given.is_pointer()
                        && (given.pointee_struct().is_some()
                            || !uses.derived.get(&index).is_some_and(|sources| {
                                sources.contains(&crate::arch::stack_pointer(ir.isa))
                            })) =>
                {
                    given.clone()
                }
                _ => CType::pointer_to(CType::Void),
            }
        } else {
            ints.insert(index);
            continue;
        };
        let ty = if ty.is_pointer() && !ir.definitions.is_empty() {
            derived_structure(ir, index).unwrap_or(ty)
        } else {
            ty
        };
        types.insert(index, ty);
    }
    let pointers: HashSet<u16> = types
        .iter()
        .filter(|(_, ty)| ty.is_pointer())
        .map(|(index, _)| *index)
        .chain(
            ir.params
                .iter()
                .filter(|param| param.ty.is_pointer())
                .map(|param| param.index),
        )
        .chain([crate::arch::stack_pointer(ir.isa)])
        .collect();
    let narrowed = crate::render::widths::narrow_variables(ir, &ints, narrow, &pointers);
    for index in ints {
        let wrapping_unsigned = uses.wrapping.contains(&index)
            && !signed_values.contains(&index)
            && !uses.address_values.contains(&index);
        let signed =
            !uses.bits.contains(&index) && signs.mostly_signed(index) && !wrapping_unsigned;
        let ty = match narrowed.get(&index) {
            // A byte or a half word no signed operation reads is taken for
            // one without a sign, as is one a reader extends with zeros.
            Some(Narrow::Read { bits, extended }) => CType::Int {
                bytes: (bits / 8) as u8,
                signed: signed && ((!extended && *bits == 32) || signs.signed.contains(&index)),
            },
            Some(Narrow::Held { bits }) => CType::Int {
                bytes: (bits / 8) as u8,
                signed: false,
            },
            None => CType::Int { bytes: 8, signed },
        };
        let ty = match ir.value_types.get(&index) {
            Some(given) => compatible_type(
                ty,
                given,
                narrow.contains(&index),
                if uses.arithmetic.contains(&index) {
                    PointerUse::Arithmetic
                } else {
                    PointerUse::Access
                },
            ),
            None => ty,
        };
        types.insert(index, ty);
    }
    if !ir.members.is_empty() {
        for index in super::naming::scaled_offsets(ir).keys() {
            types.insert(*index, CType::I64);
        }
    }
    types
}

fn derived_structure(ir: &FunctionIr, index: u16) -> Option<CType> {
    let mut assignments = ir
        .blocks
        .iter()
        .flat_map(|block| &block.stmts)
        .filter(|stmt| {
            crate::ir::visit::statement_registers(stmt)
                .0
                .contains(&index)
        });
    let Some(Stmt::Assign { dest, value, .. }) = assignments.next() else {
        return None;
    };
    if dest.width != 64 || assignments.next().is_some() {
        return None;
    }
    let Some(source) = base(value) else {
        return None;
    };
    let Some(param) = ir.params.iter().find(|param| param.index == source) else {
        return None;
    };
    let Some(name) = param.ty.pointee_struct() else {
        return None;
    };
    let Some(definition) = ir
        .definitions
        .iter()
        .find(|definition| definition.name.strip_prefix("struct ") == Some(name))
    else {
        return None;
    };
    if ir
        .definitions
        .iter()
        .filter(|other| other.name == definition.name)
        .count()
        != 1
        || !super::layouts::usable(ir, definition, name)
    {
        return None;
    }
    let Expr::Bin {
        op: BinOp::Add,
        lhs,
        rhs,
    } = value
    else {
        return None;
    };
    let offset = match (lhs.as_ref(), rhs.as_ref()) {
        (Expr::Reg { index, width: 64 }, offset) | (offset, Expr::Reg { index, width: 64 })
            if *index == source =>
        {
            offset
        }
        _ => return None,
    };
    is_multiple_of_size(offset, definition.size).then(|| param.ty.clone())
}

fn is_multiple_of_size(expr: &Expr, size: u64) -> bool {
    match expr {
        Expr::Const(offset) => (*offset as i64).unsigned_abs().is_multiple_of(size),
        Expr::Bin {
            op: BinOp::Add | BinOp::Sub,
            lhs,
            rhs,
        } => is_multiple_of_size(lhs, size) && is_multiple_of_size(rhs, size),
        Expr::Bin {
            op: BinOp::Mul,
            lhs,
            rhs,
        } => match (lhs.as_ref(), rhs.as_ref()) {
            (_, Expr::Const(scale)) | (Expr::Const(scale), _) => scale.is_multiple_of(size),
            _ => false,
        },
        Expr::Bin {
            op: BinOp::Shl,
            rhs,
            ..
        } => {
            matches!(rhs.as_ref(), Expr::Const(shift)
                if *shift < 64 && (1u64 << shift).is_multiple_of(size))
        }
        _ => false,
    }
}

pub(super) fn literal_offsets(ir: &FunctionIr) -> HashSet<u16> {
    let sp = crate::arch::stack_pointer(ir.isa);
    let statements = || ir.blocks.iter().flat_map(|block| &block.stmts);
    let mut known: HashSet<u16> = statements()
        .filter_map(|stmt| match stmt {
            Stmt::Assign {
                dest,
                value: Expr::Const(value),
                ..
            } if (-0xfff..0x1000).contains(&(*value as i64)) => Some(dest.index),
            _ => None,
        })
        .collect();
    if known.is_empty()
        || statements().any(|stmt| matches!(stmt, Stmt::Assign { dest, .. } if dest.index == sp))
    {
        return known;
    }
    let frame = |addr: &Expr| {
        crate::passes::frame_slots::frame_slot(addr, 0, sp).is_some_and(|offset| offset < 0)
    };
    let mut slots = HashSet::new();
    loop {
        let before = known.len() + slots.len();
        for stmt in statements() {
            match stmt {
                Stmt::Store {
                    addr,
                    value: Expr::Reg { index, width: 64 },
                    width: 8,
                    ..
                } if frame(addr) && known.contains(index) => {
                    slots.insert(addr.clone());
                }
                Stmt::Assign {
                    dest,
                    value: Expr::Load { addr, width: 8, .. },
                    ..
                } if slots.contains(addr.as_ref()) => {
                    known.insert(dest.index);
                }
                Stmt::Assign {
                    dest,
                    value: Expr::Reg { index, .. },
                    ..
                } if known.contains(index) => {
                    known.insert(dest.index);
                }
                _ => {}
            }
        }
        if known.len() + slots.len() == before {
            return known;
        }
    }
}

/// Gives each field of a recovered structure that only ever holds pointers
/// a pointer type: every eight-byte value stored there and every variable
/// loaded from there is a pointer under `types`, so neither needs a
/// conversion. Fields holding pointers of more than one type are `void *`.
pub(crate) fn pointer_fields(ir: &mut FunctionIr, types: &BTreeMap<u16, CType>) {
    let type_of = |index: u16| {
        types.get(&index).cloned().or_else(|| {
            ir.params
                .iter()
                .find(|param| param.index == index)
                .map(|param| param.ty.clone())
        })
    };
    // The structure and offset an address names a field at.
    let field = |addr: &Expr| -> Option<(String, u64)> {
        let (index, offset) = match addr {
            Expr::Reg { index, width: 64 } => (*index, 0),
            Expr::Bin {
                op: BinOp::Add,
                lhs,
                rhs,
            } => match (lhs.as_ref(), rhs.as_ref()) {
                (Expr::Reg { index, width: 64 }, Expr::Const(offset)) => (*index, *offset),
                _ => return None,
            },
            _ => return None,
        };
        let Some(ty) = type_of(index) else {
            return None;
        };
        ty.pointee_struct().map(|name| (name.to_owned(), offset))
    };
    // What each field holds: the pointer types seen, or None once anything
    // else is.
    let mut held: HashMap<(String, u64), Option<Vec<CType>>> = HashMap::new();
    let mut note = |key: (String, u64), ty: Option<CType>| {
        let entry = held.entry(key).or_insert_with(|| Some(Vec::new()));
        match (entry.as_mut(), ty) {
            (Some(seen), Some(ty)) if ty.is_pointer() => seen.push(ty),
            _ => *entry = None,
        }
    };
    // Loads of each field, and those a variable takes whole.
    let mut loads: HashMap<(String, u64), usize> = HashMap::new();
    let mut whole: HashMap<(String, u64), usize> = HashMap::new();
    fn count_loads(
        expr: &Expr,
        field: &dyn Fn(&Expr) -> Option<(String, u64)>,
        loads: &mut HashMap<(String, u64), usize>,
    ) {
        if let Expr::Load { addr, .. } = expr
            && let Some(key) = field(addr)
        {
            *loads.entry(key).or_default() += 1;
        }
        for child in crate::ir::visit::children(expr) {
            count_loads(child, field, loads);
        }
    }
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        for value in stmt.operands() {
            count_loads(value, &field, &mut loads);
        }
        match stmt {
            Stmt::Store {
                addr, value, width, ..
            } => {
                if let Some(key) = field(addr) {
                    match (width, value) {
                        (8, Expr::Reg { index, width: 64 }) => note(key, type_of(*index)),
                        // A null pointer is any pointer.
                        (8, Expr::Const(0)) => {}
                        _ => note(key, None),
                    }
                }
            }
            Stmt::Assign { dest, value, .. } => {
                if let Expr::Load { addr, width: 8, .. } = value
                    && dest.width == 64
                    && let Some(key) = field(addr)
                {
                    note(key.clone(), type_of(dest.index));
                    *whole.entry(key).or_default() += 1;
                }
            }
            Stmt::Machine { inputs, .. } => {
                if let Some(key) = inputs.first().and_then(field) {
                    note(key, None);
                }
            }
            _ => {}
        }
    }
    // A field read any other way holds a value used otherwise.
    for (key, count) in loads {
        if whole.get(&key).copied().unwrap_or(0) < count {
            note(key, None);
        }
    }
    for structure in &mut ir.structures {
        // A field sharing its cell with others is a member of a union.
        let shared: HashSet<u64> = crate::render::unions::cells(&structure.fields)
            .into_iter()
            .filter(|(_, _, fields)| fields.len() > 1)
            .flat_map(|(_, _, fields)| fields.into_iter().map(|(offset, _)| offset))
            .collect();
        for (offset, ty) in &mut structure.fields {
            if ty.integer().map(|(bits, _)| bits) != Some(64) || shared.contains(offset) {
                continue;
            }
            let Some(Some(seen)) = held.get(&(structure.name.clone(), *offset)) else {
                continue;
            };
            let Some(first) = seen.first() else {
                continue;
            };
            *ty = if seen.iter().all(|other| other == first) {
                first.clone()
            } else {
                CType::pointer_to(CType::Void)
            };
        }
    }
}

/// Reads of a value rather than of the memory it addresses.
fn integer_reads(expr: &Expr, reads: &mut HashSet<u16>) {
    match expr {
        Expr::Load { .. } => {}
        Expr::Reg { index, .. } => {
            reads.insert(*index);
        }
        other => {
            for child in crate::ir::visit::children(other) {
                integer_reads(child, reads);
            }
        }
    }
}

#[derive(Clone, Copy)]
enum PointerUse {
    Arithmetic,
    Access,
}

/// The type a prototype gives a variable where it agrees with how the body
/// uses it: a pointer the body does no arithmetic on, and that the
/// accesses through it say no more of; an integer as wide as its reads.
fn compatible_type(used: CType, given: &CType, narrow: bool, arithmetic: PointerUse) -> CType {
    let arithmetic = matches!(arithmetic, PointerUse::Arithmetic);
    if used.is_sse_float() || used.pointee_struct().is_some() {
        return used;
    }
    if given.pointee_struct().is_some() && !narrow {
        return given.clone();
    }
    if given.is_pointer() {
        let vague = crate::analysis::prototypes::void_pointer(given) && used.is_pointer();
        return if narrow || arithmetic || vague {
            used
        } else {
            given.clone()
        };
    }
    match given.integer() {
        Some((bits, _)) if !used.is_pointer() && (bits <= 32) == narrow => given.clone(),
        _ => used,
    }
}

/// What a pointer variable points at: the type of the parameter it moves
/// along, or else scalars as wide as every access through it.
fn element(ir: &FunctionIr, uses: &Uses, index: u16, widths: &[u8], mixed: MixedAccess) -> CType {
    let width = widths[0];
    if widths.iter().any(|other| *other != width) {
        return match mixed {
            MixedAccess::Untyped => CType::Void,
            MixedAccess::Bytes => CType::int(1, false),
        };
    }
    let sources = uses.derived.get(&index).map(Vec::as_slice).unwrap_or(&[]);
    let mut from_params = sources
        .iter()
        .filter(|source| **source != index)
        .map(|source| {
            ir.params
                .iter()
                .find(|param| param.index == *source && param.ty.pointee_size() == Some(width))
        });
    if let Some(Some(param)) = from_params.next()
        && from_params.all(|other| other.is_some_and(|other| other.ty == param.ty))
        && let CType::Pointer(target) = &param.ty
    {
        return target.as_ref().clone();
    }
    match uses.float_elements.get(&index) {
        Some(Precision::Double) if width == 8 => CType::Named("double".to_owned()),
        Some(Precision::Single) if width == 4 => CType::Named("float".to_owned()),
        // Elements every load extends with the sign are signed.
        _ => CType::Int {
            bytes: width,
            signed: width < 8
                && uses
                    .extended
                    .get(&index)
                    .is_some_and(|signs| signs.iter().all(|signed| *signed)),
        },
    }
}

#[derive(Default)]
struct Uses {
    seen: HashSet<u16>,
    /// The precision of each float register; `None` once two disagree.
    floats: HashMap<u16, Option<Precision>>,
    /// The widths of the accesses each register addresses.
    addresses: HashMap<u16, Vec<u8>>,
    /// Registers some operation other than adding an offset reads.
    arithmetic: HashSet<u16>,
    /// Registers holding lanes or bit counts, which have no sign.
    bits: HashSet<u16>,
    /// Registers assigned by or read in wrapping integer arithmetic.
    wrapping: HashSet<u16>,
    /// Registers read while computing addresses.
    address_values: HashSet<u16>,
    /// The registers read in each assignment.
    dependencies: HashMap<u16, HashSet<u16>>,
    /// Registers whose signed values must reach an output unchanged.
    signed_context: HashSet<u16>,
    /// Registers whose upper 32 bits are read.
    upper_reads: HashSet<u16>,
    /// `(destination, source)` of each copy.
    copies: Vec<(u16, u16)>,
    /// `(destination, pointer)` of each load through a pointer.
    loaded: Vec<(u16, u16)>,
    /// Pointers floats are loaded through, with their precision.
    float_elements: HashMap<u16, Precision>,
    /// The pointer each assignment offsets, `u16::MAX` for any other value.
    derived: HashMap<u16, Vec<u16>>,
    /// Whether each load through a pointer extends with the sign.
    extended: HashMap<u16, Vec<bool>>,
}

impl Uses {
    fn spread_accesses(&mut self, copies: &[(u16, u16)], integer_copies: &HashSet<u16>) {
        loop {
            let mut changed = false;
            for &(dest, source) in copies {
                for (from, to) in [(source, dest), (dest, source)] {
                    if integer_copies.contains(&to) {
                        continue;
                    }
                    let Some(widths) = self.addresses.get(&from).cloned() else {
                        continue;
                    };
                    let known = self.addresses.entry(to).or_default();
                    for width in widths {
                        if !known.contains(&width) {
                            known.push(width);
                            changed = true;
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }
    }

    fn float(&mut self, index: u16, precision: Precision) {
        let entry = self.floats.entry(index).or_insert(Some(precision));
        if *entry != Some(precision) {
            *entry = None;
        }
    }

    /// A copy holds the same value as its source, so the float type of
    /// either is the other's.
    fn spread_floats(&mut self) {
        loop {
            let mut changed = false;
            for &(dest, source) in &self.copies {
                for (from, to) in [(source, dest), (dest, source)] {
                    if let Some(Some(precision)) = self.floats.get(&from).copied()
                        && !self.floats.contains_key(&to)
                    {
                        self.floats.insert(to, Some(precision));
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
    }

    fn preserve_upper_bits(&mut self) {
        loop {
            let mut changed = false;
            for &(destination, source) in &self.copies {
                if self.upper_reads.contains(&destination) {
                    changed |= self.upper_reads.insert(source);
                }
                if self.upper_reads.contains(&source) {
                    changed |= self.upper_reads.insert(destination);
                }
            }
            if !changed {
                break;
            }
        }
        for index in &self.upper_reads {
            if self.floats.get(index) == Some(&Some(Precision::Single)) {
                self.floats.insert(*index, None);
            }
        }
    }

    fn address(&mut self, addr: &Expr, width: u8) {
        crate::ir::visit::expr_reads(addr, &mut self.address_values);
        if let Some(base) = base(addr) {
            self.addresses.entry(base).or_default().push(width);
        }
    }

    fn walk(&mut self, expr: &Expr) {
        match expr {
            Expr::Reg { index, .. } => {
                self.seen.insert(*index);
            }
            Expr::Load {
                addr,
                width,
                signed,
            } => {
                self.address(addr, *width);
                if let Some(base) = base(addr) {
                    self.extended.entry(base).or_default().push(*signed);
                }
            }
            Expr::Bin { op, lhs, rhs } => {
                if matches!(op, BinOp::Add | BinOp::Sub | BinOp::Mul) {
                    crate::ir::visit::expr_reads(lhs, &mut self.wrapping);
                    crate::ir::visit::expr_reads(rhs, &mut self.wrapping);
                }
                if matches!(op, BinOp::Shr | BinOp::Sar)
                    && matches!(rhs.as_ref(), Expr::Const(shift) if *shift >= 32 && *shift < 64)
                    && let Some(index) = copied(lhs)
                {
                    self.upper_reads.insert(index);
                }
                if !matches!(op, BinOp::Add | BinOp::Sub) {
                    for side in [lhs, rhs] {
                        if let Some(index) = copied(side) {
                            self.arithmetic.insert(index);
                        }
                    }
                }
            }
            Expr::SignExtend { value, .. } => {
                if let Some(index) = copied(value) {
                    self.arithmetic.insert(index);
                }
            }
            Expr::Apply { op, args } => {
                for arg in args {
                    if let (Some(precision), Expr::Load { addr, .. }) =
                        (op.argument_precision(), arg)
                        && let Some(base) = base(addr)
                    {
                        self.float_elements.insert(base, precision);
                    }
                    let Some(index) = copied(arg) else {
                        continue;
                    };
                    self.arithmetic.insert(index);
                    match op.argument_precision() {
                        Some(precision) => self.float(index, precision),
                        None if !matches!(op, Operation::IntToFloat { .. }) => {
                            self.bits.insert(index);
                        }
                        None => {}
                    }
                }
            }
            _ => {}
        }
        for child in crate::ir::visit::children(expr) {
            self.walk(child);
        }
    }
}

/// The register a value is, or the low half of.
fn copied(expr: &Expr) -> Option<u16> {
    match expr {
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
    }
}

/// The one register an address adds offsets to: constants, and indexes
/// scaled by a multiply or a shift.
fn base(addr: &Expr) -> Option<u16> {
    fn terms<'e>(expr: &'e Expr, out: &mut Vec<&'e Expr>) {
        match expr {
            Expr::Bin {
                op: BinOp::Add,
                lhs,
                rhs,
            } => {
                terms(lhs, out);
                terms(rhs, out);
            }
            Expr::Bin {
                op: BinOp::Sub,
                lhs,
                rhs,
            } if matches!(rhs.as_ref(), Expr::Const(_)) => terms(lhs, out),
            other => out.push(other),
        }
    }
    let mut found = Vec::new();
    terms(addr, &mut found);
    let mut registers = found.iter().filter_map(|term| match term {
        Expr::Reg { index, width: 64 } => Some(*index),
        _ => None,
    });
    let Some(register) = registers.next() else {
        return None;
    };
    let rest_are_offsets = found.iter().all(|term| match term {
        Expr::Reg { index, .. } => *index == register,
        Expr::Const(_) => true,
        Expr::Bin {
            op: BinOp::Mul | BinOp::Shl,
            ..
        } => true,
        _ => false,
    });
    (registers.next().is_none() && rest_are_offsets).then_some(register)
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
