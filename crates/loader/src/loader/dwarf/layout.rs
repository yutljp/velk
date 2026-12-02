use super::{attribute, attribute_string, byte_count, plausible_type, type_name, type_size};
use gimli::{AttributeValue, Dwarf, EndianSlice, RunTimeEndian, Unit};
use velk_types::types::abi::{LayoutField, LayoutKind, TypeLayout};
use velk_types::types::{AbiIssue, Precision};

type Reader<'a> = EndianSlice<'a, RunTimeEndian>;

pub(super) fn function_profile(
    unit: &Unit<Reader<'_>>,
    function: &gimli::DebuggingInformationEntry<Reader<'_>>,
) -> Result<(), AbiIssue> {
    let mut entries = unit.entries();
    let dfs = match entries.next_dfs().map_err(|_| AbiIssue::UnknownLayout) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let root = match dfs.ok_or(AbiIssue::UnknownLayout) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    if !matches!(
        attribute(root, gimli::DW_AT_language),
        Some(AttributeValue::Language(
            gimli::DW_LANG_C
                | gimli::DW_LANG_C89
                | gimli::DW_LANG_C99
                | gimli::DW_LANG_C11
                | gimli::DW_LANG_C17
        ))
    ) {
        return Err(AbiIssue::UnsupportedProfile);
    }
    match attribute(function, gimli::DW_AT_calling_convention) {
        None | Some(AttributeValue::CallingConvention(gimli::DW_CC_normal)) => Ok(()),
        _ => Err(AbiIssue::UnsupportedProfile),
    }
}

pub(super) fn number(value: AttributeValue<Reader<'_>>) -> Option<u64> {
    match value {
        AttributeValue::Sdata(value) => value.try_into().ok(),
        value => byte_count(value),
    }
}

fn alignment(value: Option<AttributeValue<Reader<'_>>>) -> Result<Option<u64>, AbiIssue> {
    value
        .map(|value| {
            number(value)
                .filter(|n| n.is_power_of_two())
                .ok_or(AbiIssue::UnknownLayout)
        })
        .transpose()
}

fn type_offset(
    entry: &gimli::DebuggingInformationEntry<Reader<'_>>,
) -> Result<gimli::UnitOffset, AbiIssue> {
    match attribute(entry, gimli::DW_AT_type) {
        Some(AttributeValue::UnitRef(offset)) => Ok(offset),
        _ => Err(AbiIssue::UnknownLayout),
    }
}

pub fn read(
    unit: &Unit<Reader<'_>>,
    offset: gimli::UnitOffset,
    depth: usize,
) -> Result<TypeLayout, AbiIssue> {
    if depth == 0 {
        return Err(AbiIssue::UnknownLayout);
    }
    let entry = match unit.entry(offset).map_err(|_| AbiIssue::UnknownLayout) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let explicit_alignment = match alignment(attribute(&entry, gimli::DW_AT_alignment)) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let byte_size = attribute(&entry, gimli::DW_AT_byte_size).and_then(number);
    if matches!(
        entry.tag(),
        gimli::DW_TAG_typedef
            | gimli::DW_TAG_const_type
            | gimli::DW_TAG_volatile_type
            | gimli::DW_TAG_restrict_type
            | gimli::DW_TAG_atomic_type
    ) {
        let target = match type_offset(&entry) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        let mut layout = match read(unit, target, depth - 1) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        if explicit_alignment.is_some() {
            layout.alignment = explicit_alignment;
        }
        return Ok(layout);
    }
    let (size, natural_alignment, kind, trivial) = match entry.tag() {
        gimli::DW_TAG_pointer_type => {
            let size = byte_size.unwrap_or(u64::from(unit.encoding().address_size));
            (size, Some(size), LayoutKind::Pointer, true)
        }
        gimli::DW_TAG_base_type => {
            let size = match byte_size.ok_or(AbiIssue::UnknownLayout) {
                Ok(value) => value,
                Err(error) => return Err(error),
            };
            let kind = match attribute(&entry, gimli::DW_AT_encoding) {
                Some(AttributeValue::Encoding(
                    gimli::DW_ATE_signed
                    | gimli::DW_ATE_unsigned
                    | gimli::DW_ATE_signed_char
                    | gimli::DW_ATE_unsigned_char,
                )) => LayoutKind::Integer,
                Some(AttributeValue::Encoding(gimli::DW_ATE_boolean)) if size == 1 => {
                    LayoutKind::Boolean
                }
                Some(AttributeValue::Encoding(gimli::DW_ATE_float)) => match size {
                    4 => LayoutKind::Float(Precision::Single),
                    8 => LayoutKind::Float(Precision::Double),
                    _ => return Err(AbiIssue::UnsupportedType),
                },
                _ => return Err(AbiIssue::UnsupportedType),
            };
            if !matches!(size, 1 | 2 | 4 | 8 | 16) {
                return Err(AbiIssue::UnsupportedType);
            }
            (size, Some(size), kind, true)
        }
        gimli::DW_TAG_enumeration_type => {
            let type_target = match type_offset(&entry) {
                Ok(value) => value,
                Err(error) => return Err(error),
            };
            let mut layout = match read(unit, type_target, depth - 1) {
                Ok(value) => value,
                Err(error) => return Err(error),
            };
            if !matches!(layout.kind, LayoutKind::Integer) {
                return Err(AbiIssue::UnsupportedType);
            }
            if explicit_alignment.is_some() {
                layout.alignment = explicit_alignment;
            }
            return Ok(layout);
        }
        gimli::DW_TAG_array_type => match array_layout(unit, offset, &entry, byte_size, depth) {
            Ok(parts) => parts,
            Err(error) => return Err(error),
        },
        gimli::DW_TAG_structure_type | gimli::DW_TAG_union_type | gimli::DW_TAG_class_type => {
            match aggregate_layout(unit, offset, &entry, byte_size, depth) {
                Ok(parts) => parts,
                Err(error) => return Err(error),
            }
        }
        _ => return Err(AbiIssue::UnsupportedType),
    };
    Ok(TypeLayout {
        size,
        alignment: explicit_alignment.or(natural_alignment),
        kind,
        trivial,
    })
}

/// The size, natural alignment, kind and triviality of a type.
type LayoutParts = (u64, Option<u64>, LayoutKind, bool);

/// The layout of the array type at `offset`: its element's layout
/// repeated by its count.
fn array_layout(
    unit: &Unit<Reader<'_>>,
    offset: gimli::UnitOffset,
    entry: &gimli::DebuggingInformationEntry<Reader<'_>>,
    byte_size: Option<u64>,
    depth: usize,
) -> Result<LayoutParts, AbiIssue> {
    let type_target = match type_offset(entry) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let element = match read(unit, type_target, depth - 1) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let count = match array_count(unit, offset) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    if attribute(entry, gimli::DW_AT_byte_stride)
        .and_then(number)
        .is_some_and(|stride| stride != element.size)
        || attribute(entry, gimli::DW_AT_bit_stride).is_some()
    {
        return Err(AbiIssue::UnsupportedType);
    }
    let size = match element
        .size
        .checked_mul(count)
        .ok_or(AbiIssue::UnknownLayout)
    {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    if byte_size.is_some_and(|declared| declared != size) {
        return Err(AbiIssue::UnknownLayout);
    }
    let alignment = element.alignment;
    let trivial = element.trivial;
    Ok((
        size,
        alignment,
        LayoutKind::Array {
            element: Box::new(element),
            count,
        },
        trivial,
    ))
}

/// The layout of the structure, union or class at `offset`, from its data
/// members. Base classes and member functions make it non-trivial.
fn aggregate_layout(
    unit: &Unit<Reader<'_>>,
    offset: gimli::UnitOffset,
    entry: &gimli::DebuggingInformationEntry<Reader<'_>>,
    byte_size: Option<u64>,
    depth: usize,
) -> Result<LayoutParts, AbiIssue> {
    if attribute(entry, gimli::DW_AT_declaration).is_some() {
        return Err(AbiIssue::UnknownLayout);
    }
    let size = match byte_size.ok_or(AbiIssue::UnknownLayout) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let union = entry.tag() == gimli::DW_TAG_union_type;
    let mut trivial = entry.tag() != gimli::DW_TAG_class_type
        && matches!(
            attribute(entry, gimli::DW_AT_calling_convention),
            None | Some(AttributeValue::CallingConvention(
                gimli::DW_CC_normal | gimli::DW_CC_pass_by_value
            ))
        );
    let mut fields = Vec::new();
    let mut tree = match unit
        .entries_tree(Some(offset))
        .map_err(|_| AbiIssue::UnknownLayout)
    {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let root = match tree.root().map_err(|_| AbiIssue::UnknownLayout) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let mut children = root.children();
    loop {
        let child = match children.next().map_err(|_| AbiIssue::UnknownLayout) {
            Ok(Some(child)) => child,
            Ok(None) => break,
            Err(error) => return Err(error),
        };

        let child = child.entry();
        if matches!(
            child.tag(),
            gimli::DW_TAG_inheritance | gimli::DW_TAG_subprogram
        ) {
            trivial = false;
        }
        if child.tag() != gimli::DW_TAG_member {
            continue;
        }
        if attribute(child, gimli::DW_AT_external) == Some(AttributeValue::Flag(true)) {
            continue;
        }
        if attribute(child, gimli::DW_AT_alignment).is_some() {
            return Err(AbiIssue::UnsupportedType);
        }
        let type_target = match type_offset(child) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        let field_layout = match read(unit, type_target, depth - 1) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        trivial &= field_layout.trivial;
        let bit_size = attribute(child, gimli::DW_AT_bit_size).and_then(number);
        let byte_offset = if union || attribute(child, gimli::DW_AT_data_bit_offset).is_some() {
            0
        } else {
            match attribute(child, gimli::DW_AT_data_member_location)
                .and_then(number)
                .ok_or(AbiIssue::UnknownLayout)
            {
                Ok(value) => value,
                Err(error) => return Err(error),
            }
        };
        let bit_offset = match field_bit_offset(child, byte_offset, field_layout.size, bit_size) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        let defined = bit_size.is_none() || attribute(child, gimli::DW_AT_name).is_some();
        fields.push(LayoutField {
            bit_offset,
            bit_size,
            layout: field_layout,
            defined,
        });
    }
    let kind = if union {
        LayoutKind::Union(fields)
    } else {
        LayoutKind::Struct(fields)
    };
    Ok((size, None, kind, trivial))
}

fn field_bit_offset(
    entry: &gimli::DebuggingInformationEntry<Reader<'_>>,
    byte_offset: u64,
    storage_size: u64,
    bit_size: Option<u64>,
) -> Result<u64, AbiIssue> {
    if let Some(offset) = attribute(entry, gimli::DW_AT_data_bit_offset) {
        return number(offset).ok_or(AbiIssue::UnknownLayout);
    }
    let start = match byte_offset.checked_mul(8).ok_or(AbiIssue::UnknownLayout) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    match attribute(entry, gimli::DW_AT_bit_offset) {
        Some(offset) => {
            let offset = match number(offset).ok_or(AbiIssue::UnknownLayout) {
                Ok(value) => value,
                Err(error) => return Err(error),
            };
            let size = match bit_size.ok_or(AbiIssue::UnknownLayout) {
                Ok(value) => value,
                Err(error) => return Err(error),
            };
            let low = match storage_size
                .checked_mul(8)
                .and_then(|storage| storage.checked_sub(offset))
                .and_then(|high| high.checked_sub(size))
                .ok_or(AbiIssue::UnknownLayout)
            {
                Ok(value) => value,
                Err(error) => return Err(error),
            };
            start.checked_add(low).ok_or(AbiIssue::UnknownLayout)
        }
        None => Ok(start),
    }
}

pub(super) fn array_count(
    unit: &Unit<Reader<'_>>,
    offset: gimli::UnitOffset,
) -> Result<u64, AbiIssue> {
    let mut tree = match unit
        .entries_tree(Some(offset))
        .map_err(|_| AbiIssue::UnknownLayout)
    {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let root = match tree.root().map_err(|_| AbiIssue::UnknownLayout) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let mut children = root.children();
    let mut count = None;
    loop {
        let child = match children.next().map_err(|_| AbiIssue::UnknownLayout) {
            Ok(Some(child)) => child,
            Ok(None) => break,
            Err(error) => return Err(error),
        };

        let child = child.entry();
        if child.tag() != gimli::DW_TAG_subrange_type {
            continue;
        }
        let lower = match attribute(child, gimli::DW_AT_lower_bound) {
            Some(value) => match number(value).ok_or(AbiIssue::UnknownLayout) {
                Ok(value) => value,
                Err(error) => return Err(error),
            },
            None => 0,
        };
        let length = match match attribute(child, gimli::DW_AT_count) {
            Some(value) => number(value),
            None => attribute(child, gimli::DW_AT_upper_bound)
                .and_then(number)
                .and_then(|upper| upper.checked_sub(lower))
                .and_then(|n| n.checked_add(1)),
        }
        .ok_or(AbiIssue::UnknownLayout)
        {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        let total_count = match count
            .unwrap_or(1u64)
            .checked_mul(length)
            .ok_or(AbiIssue::UnknownLayout)
        {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        count = Some(total_count);
    }
    count.ok_or(AbiIssue::UnknownLayout)
}

pub(super) fn declaration(
    dwarf: &Dwarf<Reader<'_>>,
    unit: &Unit<Reader<'_>>,
    offset: gimli::UnitOffset,
    name: &str,
    depth: usize,
) -> Option<String> {
    if depth == 0 {
        return None;
    }
    let Some(entry) = unit.entry(offset).ok() else {
        return None;
    };
    match entry.tag() {
        gimli::DW_TAG_typedef
        | gimli::DW_TAG_const_type
        | gimli::DW_TAG_volatile_type
        | gimli::DW_TAG_restrict_type
        | gimli::DW_TAG_atomic_type => {
            let Some(target) = type_offset(&entry).ok() else {
                return None;
            };
            declaration(dwarf, unit, target, name, depth - 1)
        }
        gimli::DW_TAG_array_type => {
            let Some(count) = array_count(unit, offset).ok() else {
                return None;
            };
            let Some(element_type) = type_offset(&entry).ok() else {
                return None;
            };
            declaration(
                dwarf,
                unit,
                element_type,
                &format!("{name}[{count}]"),
                depth - 1,
            )
        }
        _ => {
            let Some(ty) = type_name(dwarf, unit, offset, depth).filter(plausible_type) else {
                return None;
            };
            let separator = if ty.is_pointer() { "" } else { " " };
            Some(format!("{ty}{separator}{name};"))
        }
    }
}

fn bytes(size: u64) -> TypeLayout {
    TypeLayout {
        size,
        alignment: Some(1),
        kind: LayoutKind::Array {
            element: Box::new(TypeLayout {
                size: 1,
                alignment: Some(1),
                kind: LayoutKind::Integer,
                trivial: true,
            }),
            count: size,
        },
        trivial: true,
    }
}

fn rounded(value: u64, alignment: u64) -> Result<u64, AbiIssue> {
    value
        .checked_add(alignment - 1)
        .map(|value| value & !(alignment - 1))
        .ok_or(AbiIssue::UnknownLayout)
}

pub(super) fn generated(
    dwarf: &Dwarf<Reader<'_>>,
    unit: &Unit<Reader<'_>>,
    offset: gimli::UnitOffset,
    depth: usize,
) -> Result<TypeLayout, AbiIssue> {
    let member_layout = match read(unit, offset, depth) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let original = match velk_types::types::abi::canonical(&member_layout) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let entry = match unit.entry(offset).map_err(|_| AbiIssue::UnknownLayout) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    match entry.tag() {
        gimli::DW_TAG_typedef
        | gimli::DW_TAG_const_type
        | gimli::DW_TAG_volatile_type
        | gimli::DW_TAG_restrict_type
        | gimli::DW_TAG_atomic_type => {
            let target = match type_offset(&entry) {
                Ok(value) => value,
                Err(error) => return Err(error),
            };
            generated(dwarf, unit, target, depth - 1)
        }
        gimli::DW_TAG_array_type => generated_array(dwarf, unit, offset, &entry, depth),
        gimli::DW_TAG_structure_type | gimli::DW_TAG_union_type => {
            let union = entry.tag() == gimli::DW_TAG_union_type;
            generated_aggregate(dwarf, unit, offset, union, &original, depth)
        }
        _ => Ok(original),
    }
}

/// The layout of the array at `offset` as its generated definition lays it
/// out: the generated layout of its element, repeated.
fn generated_array(
    dwarf: &Dwarf<Reader<'_>>,
    unit: &Unit<Reader<'_>>,
    offset: gimli::UnitOffset,
    entry: &gimli::DebuggingInformationEntry<Reader<'_>>,
    depth: usize,
) -> Result<TypeLayout, AbiIssue> {
    let type_target = match type_offset(entry) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let element = match generated(dwarf, unit, type_target, depth - 1) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let count = match array_count(unit, offset) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let array_size = match element
        .size
        .checked_mul(count)
        .ok_or(AbiIssue::UnknownLayout)
    {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    Ok(TypeLayout {
        size: array_size,
        alignment: element.alignment,
        trivial: element.trivial,
        kind: LayoutKind::Array {
            element: Box::new(element),
            count,
        },
    })
}

/// The layout of the structure or union at `offset` as its generated
/// definition lays it out: its declared members, with bytes for each range
/// no declared member covers. A member the definition would place elsewhere
/// than the source does makes the definition incompatible.
fn generated_aggregate(
    dwarf: &Dwarf<Reader<'_>>,
    unit: &Unit<Reader<'_>>,
    offset: gimli::UnitOffset,
    union: bool,
    original: &TypeLayout,
    depth: usize,
) -> Result<TypeLayout, AbiIssue> {
    let mut fields = Vec::new();
    let mut source_end = 0;
    let mut generated_end = 0;
    let mut natural_alignment = 1;
    let mut tree = match unit
        .entries_tree(Some(offset))
        .map_err(|_| AbiIssue::UnknownLayout)
    {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let root = match tree.root().map_err(|_| AbiIssue::UnknownLayout) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let mut children = root.children();
    loop {
        let child = match children.next().map_err(|_| AbiIssue::UnknownLayout) {
            Ok(Some(child)) => child,
            Ok(None) => break,
            Err(error) => return Err(error),
        };

        let child = child.entry();
        if child.tag() != gimli::DW_TAG_member {
            continue;
        }
        let byte_offset = if union {
            0
        } else {
            attribute(child, gimli::DW_AT_data_member_location)
                .and_then(number)
                .unwrap_or(0)
        };
        let offset = match type_offset(child) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        let width = match type_size(unit, offset, 8).ok_or(AbiIssue::UnknownLayout) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        if byte_offset < source_end {
            continue;
        }
        let named = attribute(child, gimli::DW_AT_name)
            .and_then(|value| attribute_string(dwarf, unit, value));
        let declared = named.and_then(|name| {
            if type_name(dwarf, unit, offset, 8)
                .filter(plausible_type)
                .is_none()
            {
                return None;
            }
            attribute(child, gimli::DW_AT_bit_size)
                .is_none()
                .then(|| declaration(dwarf, unit, offset, &name, 16))
                .flatten()
        });
        let field = if declared.is_some() {
            match generated(dwarf, unit, offset, depth - 1) {
                Ok(value) => value,
                Err(error) => return Err(error),
            }
        } else if union {
            continue;
        } else {
            bytes(width.min(original.size.saturating_sub(byte_offset)))
        };
        if field.size == 0 {
            continue;
        }
        if !union && byte_offset > source_end {
            let gap = bytes(byte_offset - source_end);
            fields.push(LayoutField {
                bit_offset: generated_end * 8,
                bit_size: None,
                layout: gap,
                defined: true,
            });
            generated_end = match generated_end
                .checked_add(byte_offset - source_end)
                .ok_or(AbiIssue::UnknownLayout)
            {
                Ok(value) => value,
                Err(error) => return Err(error),
            };
        }
        let alignment = match field.alignment.ok_or(AbiIssue::UnknownLayout) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        natural_alignment = natural_alignment.max(alignment);
        let placed = if union {
            0
        } else {
            match rounded(generated_end, alignment) {
                Ok(value) => value,
                Err(error) => return Err(error),
            }
        };
        if placed != byte_offset {
            return Err(AbiIssue::IncompatibleDefinition);
        }
        let field_end = match placed
            .checked_add(field.size)
            .ok_or(AbiIssue::UnknownLayout)
        {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        generated_end = generated_end.max(field_end);
        source_end = if union {
            0
        } else {
            match byte_offset
                .checked_add(field.size)
                .ok_or(AbiIssue::UnknownLayout)
            {
                Ok(value) => value,
                Err(error) => return Err(error),
            }
        };
        let placed_bits = match placed.checked_mul(8).ok_or(AbiIssue::UnknownLayout) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        fields.push(LayoutField {
            bit_offset: placed_bits,
            bit_size: None,
            layout: field,
            defined: true,
        });
    }
    if union && fields.is_empty() {
        fields.push(LayoutField {
            bit_offset: 0,
            bit_size: None,
            layout: bytes(original.size),
            defined: true,
        });
        generated_end = original.size;
    } else if !union && original.size > source_end {
        let gap = bytes(original.size - source_end);
        let gap_bit_offset = match generated_end.checked_mul(8).ok_or(AbiIssue::UnknownLayout) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        fields.push(LayoutField {
            bit_offset: gap_bit_offset,
            bit_size: None,
            layout: gap,
            defined: true,
        });
        generated_end = match generated_end
            .checked_add(original.size - source_end)
            .ok_or(AbiIssue::UnknownLayout)
        {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
    }
    let alignment = match original.alignment.ok_or(AbiIssue::UnknownLayout) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    if alignment < natural_alignment {
        return Err(AbiIssue::IncompatibleDefinition);
    }
    let rounded = match rounded(generated_end, alignment) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    Ok(TypeLayout {
        size: rounded,
        alignment: Some(alignment),
        kind: if union {
            LayoutKind::Union(fields)
        } else {
            LayoutKind::Struct(fields)
        },
        trivial: original.trivial,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use velk_types::types::{AbiProfile, RegisterClass};

    #[test]
    fn aggregate_debug_layouts_preserve_fields_and_bit_ranges() {
        for (isa, profile) in [
            ("x86_64", AbiProfile::SysV),
            ("aarch64", AbiProfile::Aapcs64),
        ] {
            for level in ["O0", "O2"] {
                let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
                    .join(format!(
                        "tests/fixtures/metrics/structs.{isa}.{level}.debug.elf"
                    ));
                let image = crate::loader::load_file(&path).expect("fixture");
                let types = |name| {
                    let function = crate::loader::named(&image, name);
                    super::super::function_types(&image, function.addr).expect("types")
                };
                let point = types("point_add");
                assert_eq!(point.abi_profile, Ok(profile));
                assert_eq!(point.param_layouts.len(), 2);
                for layout in &point.param_layouts {
                    let layout = layout.as_ref().expect("point layout");
                    assert_eq!((layout.size, layout.alignment), (8, None));
                    let LayoutKind::Struct(fields) = &layout.kind else {
                        panic!("point fields");
                    };
                    assert_eq!(
                        fields
                            .iter()
                            .map(|field| field.bit_offset)
                            .collect::<Vec<_>>(),
                        [0, 32]
                    );
                }
                assert_eq!(
                    point
                        .ret_layout
                        .as_ref()
                        .expect("result")
                        .as_ref()
                        .expect("point")
                        .size,
                    8
                );
                let flags = types("flags_level");
                let layout = flags.param_layouts[0].as_ref().expect("flags layout");
                assert_eq!((layout.size, layout.alignment), (4, None));
                let canonical = velk_types::types::abi::canonical(layout).expect("canonical flags");
                assert_eq!(canonical.alignment, Some(4));
                let classified = velk_types::types::abi::classify(profile, &canonical)
                    .expect("flags classification");
                assert_eq!(classified.defined_bits, [(0, 8)]);
                let definition = flags
                    .definitions
                    .iter()
                    .find(|definition| definition.name == "struct flags")
                    .expect("flags definition");
                assert_eq!((definition.size, definition.alignment), (4, Some(4)));
                assert_eq!(definition.compatible_profiles, [profile]);
                assert!(
                    definition
                        .members
                        .iter()
                        .all(|member| member.starts_with("uint8_t gap_"))
                );
                let word = types("word_low_byte");
                let layout = word.param_layouts[0].as_ref().expect("union layout");
                let LayoutKind::Union(fields) = &layout.kind else {
                    panic!("union alternatives");
                };
                assert_eq!(fields.len(), 3);
                assert!(fields.iter().any(|field| matches!(
                    field.layout.kind,
                    LayoutKind::Float(Precision::Single)
                )));
                assert!(
                    fields.iter().any(|field| matches!(
                        field.layout.kind,
                        LayoutKind::Array { count: 4, .. }
                    ))
                );
                let canonical = velk_types::types::abi::canonical(layout).expect("canonical union");
                let classified = velk_types::types::abi::classify(profile, &canonical)
                    .expect("union classification");
                let velk_types::types::abi::ValueClass::Registers(pieces) = classified.passing
                else {
                    panic!("union register");
                };
                assert_eq!(pieces.len(), 1);
                assert_eq!(pieces[0].class, RegisterClass::Integer);
            }
        }
    }

    #[test]
    fn nested_debug_layouts_do_not_lose_pointer_and_tail_members() {
        for isa in ["a64", "x64"] {
            let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
                .join(format!("tests/fixtures/member_types_{isa}.elf"));
            let image = crate::loader::load_file(&path).expect("fixture");
            let function = crate::loader::named(&image, "read_outer");
            let types = super::super::function_types(&image, function.addr).expect("types");
            let definition = types
                .definitions
                .iter()
                .find(|definition| definition.name == "struct outer")
                .expect("outer definition");
            assert_eq!((definition.size, definition.alignment), (24, Some(8)));
            assert_eq!(definition.compatible_profiles.len(), 1);
        }
    }
}
