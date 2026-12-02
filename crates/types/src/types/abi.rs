use super::{AbiIssue, AbiProfile, Precision, RegisterClass};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeLayout {
    pub size: u64,
    pub alignment: Option<u64>,
    pub kind: LayoutKind,
    pub trivial: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayoutKind {
    Integer,
    Boolean,
    Pointer,
    Float(Precision),
    Array {
        element: Box<TypeLayout>,
        count: u64,
    },
    Struct(Vec<LayoutField>),
    Union(Vec<LayoutField>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutField {
    pub bit_offset: u64,
    pub bit_size: Option<u64>,
    pub defined: bool,
    pub layout: TypeLayout,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedValue {
    pub aggregate: bool,
    pub size: u64,
    pub alignment: u64,
    pub natural_alignment: u64,
    pub defined_bits: Vec<(u64, u64)>,
    pub passing: ValueClass,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueClass {
    Registers(Vec<ClassPiece>),
    Memory,
    Indirect,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassPiece {
    pub object_offset: u64,
    pub bytes: u64,
    pub class: RegisterClass,
}

/// The layout with the alignment filled in where it is not given: an
/// array takes its element's, a structure or union the largest of its
/// fields'. Fails where a scalar has none or an alignment is not valid.
pub fn canonical(layout: &TypeLayout) -> Result<TypeLayout, AbiIssue> {
    fn resolve(layout: &TypeLayout, depth: u8, budget: &mut usize) -> Result<TypeLayout, AbiIssue> {
        if let Err(issue) = spend(budget) {
            return Err(issue);
        }
        if depth >= 64 {
            return Err(AbiIssue::UnknownLayout);
        }
        let mut resolved = layout.clone();
        resolved.kind = match &layout.kind {
            LayoutKind::Array { element, count } => {
                let resolved = match resolve(element, depth + 1, budget) {
                    Ok(value) => value,
                    Err(error) => return Err(error),
                };
                LayoutKind::Array {
                    element: Box::new(resolved),
                    count: *count,
                }
            }
            LayoutKind::Struct(fields) | LayoutKind::Union(fields) => {
                let fields: Result<Vec<_>, _> = fields
                    .iter()
                    .map(|field| {
                        let mut field = field.clone();
                        field.layout = match resolve(&field.layout, depth + 1, budget) {
                            Ok(value) => value,
                            Err(error) => return Err(error),
                        };
                        Ok(field)
                    })
                    .collect();
                if matches!(layout.kind, LayoutKind::Struct(_)) {
                    let fields = match fields {
                        Ok(value) => value,
                        Err(error) => return Err(error),
                    };
                    LayoutKind::Struct(fields)
                } else {
                    let fields = match fields {
                        Ok(value) => value,
                        Err(error) => return Err(error),
                    };
                    LayoutKind::Union(fields)
                }
            }
            kind => kind.clone(),
        };
        if resolved.alignment.is_none() {
            resolved.alignment = Some(match &resolved.kind {
                LayoutKind::Array { element, .. } => {
                    match element.alignment.ok_or(AbiIssue::UnknownLayout) {
                        Ok(value) => value,
                        Err(error) => return Err(error),
                    }
                }
                LayoutKind::Struct(fields) | LayoutKind::Union(fields) => {
                    let alignments = match fields
                        .iter()
                        .map(|field| field.layout.alignment.ok_or(AbiIssue::UnknownLayout))
                        .collect::<Result<Vec<_>, _>>()
                    {
                        Ok(value) => value,
                        Err(error) => return Err(error),
                    };
                    match alignments.into_iter().max().ok_or(AbiIssue::UnknownLayout) {
                        Ok(value) => value,
                        Err(error) => return Err(error),
                    }
                }
                _ => return Err(AbiIssue::UnknownLayout),
            });
        }
        if let Err(error) = valid_alignment(&resolved) {
            return Err(error);
        }
        Ok(resolved)
    }
    resolve(layout, 0, &mut 65536)
}

/// Every layout the given one may stand for: where an alignment is not
/// known, one layout for each power of two that divides the size.
pub fn alternatives(layout: &TypeLayout) -> Result<Vec<TypeLayout>, AbiIssue> {
    fn expand(
        layout: &TypeLayout,
        depth: u8,
        budget: &mut usize,
    ) -> Result<Vec<TypeLayout>, AbiIssue> {
        if let Err(issue) = spend(budget) {
            return Err(issue);
        }
        if depth >= 64 || layout.size == 0 || layout.size.checked_mul(8).is_none() {
            return Err(AbiIssue::UnknownLayout);
        }
        let mut layouts = vec![layout.clone()];
        match &layout.kind {
            LayoutKind::Array { element, count } => {
                layouts = match expand(element, depth + 1, budget) {
                    Ok(value) => value,
                    Err(issue) => return Err(issue),
                }
                .into_iter()
                .map(|element| {
                    let mut alternative = layout.clone();
                    alternative.kind = LayoutKind::Array {
                        element: Box::new(element),
                        count: *count,
                    };
                    alternative
                })
                .collect();
            }
            LayoutKind::Struct(fields) | LayoutKind::Union(fields) => {
                for (index, field) in fields.iter().enumerate() {
                    let variants = match expand(&field.layout, depth + 1, budget) {
                        Ok(value) => value,
                        Err(issue) => return Err(issue),
                    };
                    let mut combined = Vec::new();
                    for previous in &layouts {
                        for variant in &variants {
                            if let Err(issue) = spend(budget) {
                                return Err(issue);
                            }
                            if combined.len() == 256 {
                                return Err(AbiIssue::UnknownLayout);
                            }
                            let mut alternative = previous.clone();
                            let (LayoutKind::Struct(fields) | LayoutKind::Union(fields)) =
                                &mut alternative.kind
                            else {
                                unreachable!()
                            };
                            fields[index].layout = variant.clone();
                            combined.push(alternative);
                        }
                    }
                    layouts = combined;
                }
            }
            _ if layout.alignment.is_none() => return Err(AbiIssue::UnknownLayout),
            _ => {}
        }
        let alignments = match layout.alignment {
            Some(alignment) => vec![alignment],
            None => {
                let mut values = Vec::new();
                let mut alignment = 1;
                while layout.size.is_multiple_of(alignment) {
                    values.push(alignment);
                    let Some(next) = alignment.checked_mul(2) else {
                        break;
                    };
                    alignment = next;
                }
                values
            }
        };
        let mut resolved = Vec::new();
        for layout in layouts {
            for &alignment in &alignments {
                if let Err(issue) = spend(budget) {
                    return Err(issue);
                }
                if resolved.len() == 256 {
                    return Err(AbiIssue::UnknownLayout);
                }
                let mut alternative = layout.clone();
                alternative.alignment = Some(alignment);
                if let Err(issue) = valid_alignment(&alternative) {
                    return Err(issue);
                }
                resolved.push(alternative);
            }
        }
        Ok(resolved)
    }
    expand(layout, 0, &mut 65536)
}

fn spend(budget: &mut usize) -> Result<(), AbiIssue> {
    *budget = match budget.checked_sub(1).ok_or(AbiIssue::UnknownLayout) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    Ok(())
}

fn valid_alignment(layout: &TypeLayout) -> Result<(), AbiIssue> {
    let alignment = match layout.alignment.ok_or(AbiIssue::UnknownLayout) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    if layout.size == 0
        || layout.size.checked_mul(8).is_none()
        || !alignment.is_power_of_two()
        || !layout.size.is_multiple_of(alignment)
    {
        return Err(AbiIssue::UnknownLayout);
    }
    Ok(())
}

/// How a value of the layout is passed under `profile`: in which
/// registers or in memory, and which of its bits hold data.
pub fn classify(profile: AbiProfile, layout: &TypeLayout) -> Result<ClassifiedValue, AbiIssue> {
    let mut inspection = Inspection {
        budget: 65536,
        ranges: Vec::new(),
        slots: [None; 2],
        unaligned: false,
    };
    if let Err(issue) = inspect(layout, 0, 0, &mut inspection) {
        return Err(issue);
    }
    let Inspection {
        mut ranges,
        slots,
        unaligned,
        ..
    } = inspection;
    merge_ranges(&mut ranges);
    let Some(alignment) = layout.alignment else {
        return Err(AbiIssue::UnknownLayout);
    };
    let aggregate = matches!(
        layout.kind,
        LayoutKind::Array { .. } | LayoutKind::Struct(_) | LayoutKind::Union(_)
    );
    let integer_pieces = || {
        (0..layout.size.div_ceil(8))
            .map(|index| ClassPiece {
                object_offset: index * 8,
                bytes: (layout.size - index * 8).min(8),
                class: RegisterClass::Integer,
            })
            .collect()
    };
    let passing = match profile {
        AbiProfile::SysV if layout.size > 16 || unaligned => ValueClass::Memory,
        AbiProfile::SysV => ValueClass::Registers(
            slots
                .iter()
                .enumerate()
                .filter_map(|(index, class)| {
                    class.map(|class| ClassPiece {
                        object_offset: index as u64 * 8,
                        bytes: (layout.size - index as u64 * 8).min(8),
                        class,
                    })
                })
                .collect(),
        ),
        AbiProfile::Aapcs64 => {
            if let Some(pieces) = homogeneous(layout) {
                ValueClass::Registers(pieces)
            } else if layout.size > 16 {
                ValueClass::Indirect
            } else {
                ValueClass::Registers(integer_pieces())
            }
        }
        AbiProfile::Win64 if !aggregate && matches!(layout.kind, LayoutKind::Float(_)) => {
            ValueClass::Registers(vec![ClassPiece {
                object_offset: 0,
                bytes: layout.size,
                class: RegisterClass::Simd,
            }])
        }
        AbiProfile::Win64 if matches!(layout.size, 1 | 2 | 4 | 8) => {
            ValueClass::Registers(integer_pieces())
        }
        AbiProfile::Win64 if aggregate => ValueClass::Indirect,
        AbiProfile::Win64 => return Err(AbiIssue::UnsupportedType),
    };
    if matches!(&passing, ValueClass::Registers(pieces) if pieces.is_empty()) {
        return Err(AbiIssue::UnsupportedType);
    }
    Ok(ClassifiedValue {
        aggregate,
        size: layout.size,
        alignment,
        natural_alignment: if profile == AbiProfile::Aapcs64 {
            match natural_alignment(layout) {
                Ok(alignment) => alignment,
                Err(issue) => return Err(issue),
            }
        } else {
            alignment
        },
        defined_bits: ranges,
        passing,
    })
}

fn natural_alignment(layout: &TypeLayout) -> Result<u64, AbiIssue> {
    match &layout.kind {
        LayoutKind::Array { element, .. } => {
            let element_alignment = match element.alignment.ok_or(AbiIssue::UnknownLayout) {
                Ok(value) => value,
                Err(error) => return Err(error),
            };
            Ok(element_alignment.min(16))
        }
        LayoutKind::Struct(fields) | LayoutKind::Union(fields) => {
            fields.iter().try_fold(1, |alignment, field| {
                let field_alignment = match field.layout.alignment.ok_or(AbiIssue::UnknownLayout) {
                    Ok(value) => value,
                    Err(error) => return Err(error),
                };
                Ok(alignment.max(field_alignment).min(16))
            })
        }
        _ => Ok(layout.size.min(16)),
    }
}

/// Checks that a value of the `generated` layout is passed as one of the
/// `original` layout is, whatever alignments the original leaves open:
/// the same size and place, with every bit the original defines defined.
pub fn compatible(
    profile: AbiProfile,
    original: &TypeLayout,
    generated: &TypeLayout,
) -> Result<(), AbiIssue> {
    let canonical_layout = match canonical(generated) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let generated = match classify(profile, &canonical_layout) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let mut baseline: Option<ClassifiedValue> = None;
    let alternative_layouts = match alternatives(original) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    for original in alternative_layouts {
        let original = match classify(profile, &original) {
            Ok(value) => value,
            Err(issue) => return Err(issue),
        };
        if original.aggregate != generated.aggregate
            || original.size != generated.size
            || original.passing != generated.passing
            || original.defined_bits.iter().any(|&(offset, count)| {
                let index = generated
                    .defined_bits
                    .partition_point(|&(start, bits)| start + bits <= offset);
                generated
                    .defined_bits
                    .get(index)
                    .is_none_or(|&(start, bits)| start > offset || start + bits < offset + count)
            })
            || baseline
                .as_ref()
                .is_some_and(|baseline| baseline.defined_bits != original.defined_bits)
        {
            return Err(AbiIssue::IncompatibleDefinition);
        }
        baseline = Some(original);
    }
    Ok(())
}

struct Inspection {
    budget: usize,
    ranges: Vec<(u64, u64)>,
    slots: [Option<RegisterClass>; 2],
    unaligned: bool,
}

/// Records a scalar of `bits` bits at `offset` with the register class
/// that carries it.
fn inspect_scalar(
    layout: &TypeLayout,
    alignment: u64,
    offset: u64,
    bits: u64,
    inspection: &mut Inspection,
) -> Result<(), AbiIssue> {
    let class = match layout.kind {
        LayoutKind::Float(precision) if layout.size * 8 == u64::from(precision.bits()) => {
            RegisterClass::Simd
        }
        LayoutKind::Float(_) => return Err(AbiIssue::UnsupportedType),
        LayoutKind::Pointer if layout.size == 8 => RegisterClass::Integer,
        LayoutKind::Boolean if layout.size == 1 && alignment == 1 => RegisterClass::Integer,
        LayoutKind::Integer if matches!(layout.size, 1 | 2 | 4 | 8 | 16) => RegisterClass::Integer,
        _ => return Err(AbiIssue::UnsupportedType),
    };
    inspection.ranges.push((
        offset,
        if matches!(layout.kind, LayoutKind::Boolean) {
            1
        } else {
            bits
        },
    ));
    mark(&mut inspection.slots, offset, bits, class);
    Ok(())
}

/// Records a bit-field of `width` bits at `offset`: an integer or a
/// boolean no wider than its storage.
fn inspect_bit_field(
    field: &LayoutField,
    width: u64,
    offset: u64,
    inspection: &mut Inspection,
) -> Result<(), AbiIssue> {
    if !field.layout.trivial {
        return Err(AbiIssue::NonTrivial);
    }
    let Some(storage_bits) = field.layout.size.checked_mul(8) else {
        return Err(AbiIssue::UnknownLayout);
    };
    let Some(alignment) = field.layout.alignment else {
        return Err(AbiIssue::UnknownLayout);
    };
    if field.layout.size == 0
        || !alignment.is_power_of_two()
        || !field.layout.size.is_multiple_of(alignment)
    {
        return Err(AbiIssue::UnknownLayout);
    }
    if !matches!(field.layout.kind, LayoutKind::Integer | LayoutKind::Boolean)
        || !matches!(field.layout.size, 1 | 2 | 4 | 8 | 16)
        || width > storage_bits
    {
        return Err(AbiIssue::UnsupportedType);
    }
    if matches!(field.layout.kind, LayoutKind::Boolean)
        && (field.layout.size != 1 || alignment != 1 || width > 1)
    {
        return Err(AbiIssue::UnsupportedType);
    }
    if width != 0 {
        inspection.ranges.push((offset, width));
        mark(&mut inspection.slots, offset, width, RegisterClass::Integer);
    }
    Ok(())
}

fn inspect(
    layout: &TypeLayout,
    offset: u64,
    depth: u8,
    inspection: &mut Inspection,
) -> Result<(), AbiIssue> {
    inspection.budget = match inspection.budget.checked_sub(1) {
        Some(value) => value,
        None => return Err(AbiIssue::UnknownLayout),
    };
    if depth >= 64 {
        return Err(AbiIssue::UnknownLayout);
    }
    if !layout.trivial {
        return Err(AbiIssue::NonTrivial);
    }
    let Some(alignment) = layout.alignment else {
        return Err(AbiIssue::UnknownLayout);
    };
    if layout.size == 0 || !alignment.is_power_of_two() || !layout.size.is_multiple_of(alignment) {
        return Err(AbiIssue::UnknownLayout);
    }
    let Some(bits) = layout.size.checked_mul(8) else {
        return Err(AbiIssue::UnknownLayout);
    };
    if offset.checked_add(bits).is_none() {
        return Err(AbiIssue::UnknownLayout);
    }
    inspection.unaligned |= !offset.is_multiple_of(alignment * 8);
    match &layout.kind {
        LayoutKind::Integer | LayoutKind::Boolean | LayoutKind::Pointer | LayoutKind::Float(_) => {
            if let Err(issue) = inspect_scalar(layout, alignment, offset, bits, inspection) {
                return Err(issue);
            }
        }
        LayoutKind::Array { element, count } => {
            if *count == 0 || element.size.checked_mul(*count) != Some(layout.size) {
                return Err(AbiIssue::UnknownLayout);
            }
            for index in 0..*count {
                if let Err(issue) = inspect(
                    element,
                    offset + index * element.size * 8,
                    depth + 1,
                    inspection,
                ) {
                    return Err(issue);
                }
            }
        }
        LayoutKind::Struct(fields) | LayoutKind::Union(fields) => {
            if fields.is_empty() {
                return Err(AbiIssue::UnsupportedType);
            }
            let union = matches!(layout.kind, LayoutKind::Union(_));
            let mut end = 0;
            for field in fields {
                inspection.budget = match inspection.budget.checked_sub(1) {
                    Some(value) => value,
                    None => return Err(AbiIssue::UnknownLayout),
                };
                let first_range = inspection.ranges.len();
                let field_bits = field
                    .bit_size
                    .unwrap_or(match field.layout.size.checked_mul(8) {
                        Some(value) => value,
                        None => return Err(AbiIssue::UnknownLayout),
                    });
                let Some(field_end) = field.bit_offset.checked_add(field_bits) else {
                    return Err(AbiIssue::UnknownLayout);
                };
                if field_end > bits
                    || (!union && field.bit_offset < end)
                    || (union && field.bit_offset != 0)
                {
                    return Err(AbiIssue::UnknownLayout);
                }
                end = field_end;
                let field_offset = offset + field.bit_offset;
                if let Some(width) = field.bit_size {
                    if let Err(issue) = inspect_bit_field(field, width, field_offset, inspection) {
                        return Err(issue);
                    }
                } else {
                    if let Err(issue) = inspect(&field.layout, field_offset, depth + 1, inspection)
                    {
                        return Err(issue);
                    }
                }
                if !field.defined {
                    inspection.ranges.truncate(first_range);
                }
            }
        }
    }
    Ok(())
}

fn mark(slots: &mut [Option<RegisterClass>; 2], offset: u64, bits: u64, class: RegisterClass) {
    for (index, slot) in slots.iter_mut().enumerate() {
        if offset < (index as u64 + 1) * 64 && offset + bits > index as u64 * 64 {
            *slot = Some(match (*slot, class) {
                (Some(RegisterClass::Integer), _) | (_, RegisterClass::Integer) => {
                    RegisterClass::Integer
                }
                _ => RegisterClass::Simd,
            });
        }
    }
}

/// Sorts ranges of `(offset, length)` and joins those that touch or
/// overlap.
pub fn merge_ranges(ranges: &mut Vec<(u64, u64)>) {
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for &(offset, bits) in ranges.iter() {
        if let Some((previous, count)) = merged.last_mut()
            && offset <= previous.saturating_add(*count)
        {
            *count = previous
                .saturating_add(*count)
                .max(offset.saturating_add(bits))
                - *previous;
        } else {
            merged.push((offset, bits));
        }
    }
    *ranges = merged;
}

fn homogeneous(layout: &TypeLayout) -> Option<Vec<ClassPiece>> {
    fn members(layout: &TypeLayout, offset: u64, found: &mut Vec<(u64, Precision)>) -> Option<()> {
        match &layout.kind {
            LayoutKind::Float(precision) => found.push((offset, *precision)),
            LayoutKind::Array { element, count } if *count <= 4 => {
                for index in 0..*count {
                    let Some(()) = members(element, offset + index * element.size, found) else {
                        return None;
                    };
                }
            }
            LayoutKind::Struct(fields) | LayoutKind::Union(fields) => {
                for field in fields {
                    if field.bit_size.is_some() || field.bit_offset % 8 != 0 {
                        return None;
                    }
                    let Some(()) = members(&field.layout, offset + field.bit_offset / 8, found)
                    else {
                        return None;
                    };
                }
            }
            _ => return None,
        }
        found.sort_unstable_by_key(|member| member.0);
        found.dedup();
        (found.len() <= 4).then_some(())
    }
    let mut found = Vec::new();
    let Some(()) = members(layout, 0, &mut found) else {
        return None;
    };
    let Some(value) = found.first() else {
        return None;
    };
    let precision = value.1;
    let bytes = u64::from(precision.bits()) / 8;
    if (found.len() as u64).checked_mul(bytes) != Some(layout.size)
        || found
            .iter()
            .enumerate()
            .any(|(index, &(offset, member))| member != precision || offset != index as u64 * bytes)
    {
        return None;
    }
    Some(
        found
            .into_iter()
            .map(|(object_offset, _)| ClassPiece {
                object_offset,
                bytes,
                class: RegisterClass::Simd,
            })
            .collect(),
    )
}

/// The calling-convention profile whose classification rules are
/// modelled for the target; an error for any other target.
pub fn profile(
    isa: velk_base::target::Isa,
    format: velk_base::target::Format,
) -> Result<AbiProfile, AbiIssue> {
    use velk_base::target::{Format, Isa};
    match (isa, format) {
        (Isa::X86_64, Format::Elf | Format::Raw) => Ok(AbiProfile::SysV),
        (Isa::X86_64, Format::Pe | Format::Coff) => Ok(AbiProfile::Win64),
        (Isa::AArch64, Format::Elf | Format::Raw) => Ok(AbiProfile::Aapcs64),
        _ => Err(AbiIssue::UnsupportedProfile),
    }
}

#[cfg(test)]
mod tests;
