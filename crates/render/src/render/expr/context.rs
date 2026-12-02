//! What printing an expression knows about the function it belongs to.

use super::{CType, Expr, HashMap, Isa, Member, Memo, Precision, reg_name};

/// How a parameter or variable is declared.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Declared {
    pub(crate) bits: u32,
    pub(crate) signed: bool,
    /// A parameter, which arrives extended to 64 bits as its type says.
    pub(crate) param: bool,
    /// Of an integer type, which takes a function's address as a number.
    pub(crate) integer: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::render) struct ParameterRead {
    pub(in crate::render) name: String,
    pub(in crate::render) size: u8,
    pub(in crate::render) shift: u32,
    pub(in crate::render) signed: bool,
}

pub(crate) struct Ctx<'a> {
    pub(in crate::render) inline_functions: std::cell::RefCell<Vec<super::super::InlineFunction>>,
    pub(in crate::render) ir: &'a velk_ir::ir::FunctionIr,
    pub(in crate::render) variadic: Option<&'a super::super::variadic::Plan>,
    pub(in crate::render) abi: Option<&'a super::super::abi::Plan>,
    pub(in crate::render) call_outputs: super::super::calls::Outputs,
    pub(in crate::render) virtual_tables: super::super::virtual_calls::Tables,
    pub(in crate::render) block_addresses: std::collections::HashSet<u64>,
    pub(in crate::render) jump_provider: String,
    pub(in crate::render) isa: Isa,
    /// How many values the function returns in one structure, when more
    /// than one.
    pub(in crate::render) results: usize,
    /// The function returns nothing: a `return` carries no value.
    pub(in crate::render) void_return: bool,
    /// The precision of a float the function returns.
    pub(in crate::render) float_return: Option<Precision>,
    pub(in crate::render) names: HashMap<u16, &'a str>,
    pub(in crate::render) go_word_types: HashMap<u16, CType>,
    /// The declarations used to print calls and function addresses.
    pub(in crate::render) callee_signatures:
        std::collections::BTreeMap<u64, velk_types::types::DeclaredSignature>,
    /// The landing pads, with the code ranges whose calls unwind into each.
    pub(in crate::render) landing_pads: HashMap<u64, Vec<(u64, u64)>>,
    /// The strings constants point at.
    pub(in crate::render) strings: HashMap<u64, String>,
    /// Rendered stack address to local name, computed once per function so a
    /// load and its store share a name even after the stack pointer moves.
    pub(in crate::render) slots: HashMap<String, String>,
    /// Byte addresses proven to fit a scalar stack parameter at this access width.
    pub(in crate::render) parameter_addresses: HashMap<(String, u8), String>,
    pub(in crate::render) parameter_reads: HashMap<(String, u8), ParameterRead>,
    /// Rendered stack address within a wider local to that address as bytes
    /// into the local.
    pub(in crate::render) local_parts: HashMap<String, String>,
    pub(in crate::render) frame_bounds: HashMap<String, String>,
    pub(in crate::render) call_returns_used: std::cell::RefCell<HashMap<String, bool>>,
    /// Frame addresses within one declared object, with their remaining byte extent.
    pub(in crate::render) transfer_addresses: HashMap<String, (String, u64)>,
    pub(in crate::render) frame_origins: HashMap<u16, i64>,
    pub(in crate::render) frame_addresses: Vec<(Expr, String)>,
    /// Declared width of each local, so a mask to that width can be dropped.
    pub(in crate::render) local_widths: HashMap<String, u8>,
    pub(in crate::render) local_aggregates: HashMap<String, super::super::aggregates::Aggregate>,
    /// For a union member of a local, the other members at its address,
    /// by width.
    pub(in crate::render) local_views: HashMap<String, Vec<(u8, String)>>,
    pub(in crate::render) local_element_types: HashMap<String, CType>,
    /// Pointer locals whose arithmetic C scales by a pointee wider than a byte.
    pub(in crate::render) local_scaled: std::collections::HashSet<String>,
    /// Locals holding floats, with their precision.
    pub(in crate::render) local_floats: HashMap<String, Precision>,
    /// Locals declared as signed integers.
    pub(in crate::render) signed_locals: std::collections::HashSet<String>,
    /// Parameters wider than 32 bits: masking one is a real truncation.
    pub(in crate::render) wide_parameters: std::collections::HashSet<u16>,
    pub(in crate::render) symbols: &'a super::super::FunctionSymbols<'a>,
    pub(in crate::render) globals: crate::render::globals::Globals<'a>,
    /// Non-executable `(start, size)` ranges: a constant address inside one is a global.
    pub(in crate::render) data_ranges: &'a [(u64, u64)],
    /// Structure fields the debug info names, by struct and byte offset.
    pub(in crate::render) members: HashMap<(String, i64), Member>,
    /// For a field that shares a cell with others, the union members there
    /// by offset, one per width.
    pub(in crate::render) member_views: HashMap<(String, i64), Vec<Member>>,
    pub(in crate::render) element_types: HashMap<u16, CType>,
    /// The pointers, by name, to `char`, whose sign the platform decides.
    pub(in crate::render) plain_chars: std::collections::HashSet<String>,
    /// The recovered structures arrays are made of, by name.
    pub(in crate::render) arrays: HashMap<String, crate::render::naming::Layout>,
    pub(in crate::render) scaled_offsets: HashMap<u16, u64>,
    /// Registers whose readers only ever look at the low 32 bits.
    pub(in crate::render) narrow_registers: std::collections::HashSet<u16>,
    /// Variables holding floats, with their precision.
    pub(in crate::render) floats: HashMap<u16, Precision>,
    pub(in crate::render) readonly_floats: HashMap<u16, (String, Precision)>,
    /// Pointers whose arithmetic C scales by a pointee wider than a byte.
    pub(in crate::render) scaled: std::collections::HashSet<u16>,
    /// The integer or pointer type the function returns.
    pub(in crate::render) returned: Option<Declared>,
    /// The pointer type each named register is declared with, as a cast
    /// names it, and the function's return type when it is a pointer.
    pub(in crate::render) pointer_types: HashMap<u16, String>,
    /// The pointer type each pointer local is declared with.
    pub(in crate::render) local_pointer_types: HashMap<String, String>,
    pub(in crate::render) return_pointer_type: Option<String>,
    /// The integer type each named register is declared with.
    pub(in crate::render) declared: HashMap<u16, Declared>,
    /// The bits each variable's values fit in.
    pub(in crate::render) value_bits: HashMap<u16, u32>,
    /// The variables the structured body reads just once.
    pub(in crate::render) read_once: std::collections::HashSet<u16>,
    pub(in crate::render) transfer_values: std::collections::HashSet<(u16, Expr)>,
    /// The functions whose address the body takes, to declare ahead of it.
    pub(in crate::render) taken: std::cell::RefCell<std::collections::BTreeSet<String>>,
    pub(in crate::render) memo: Memo,
}

impl Ctx<'_> {
    pub(in crate::render) fn raw_vector(&self, index: u16) -> bool {
        velk_arch::arch::vector_half(self.isa, index).is_some()
            && self
                .declared
                .get(&index)
                .is_some_and(|declared| declared.integer)
    }

    pub(super) fn bit_values(&self) -> bool {
        matches!(
            self.isa,
            velk_base::target::Isa::Arm32 | velk_base::target::Isa::Mips32
        ) || self.abi.is_some()
            || self.declared.keys().any(|index| self.raw_vector(*index))
            || self
                .floats
                .keys()
                .any(|index| velk_arch::arch::vector_half(self.isa, *index).is_some())
    }

    pub(in crate::render) fn register(&self, index: u16, width: u8) -> String {
        match self.names.get(&index) {
            Some(name) => (*name).to_owned(),
            None => self
                .call_outputs
                .sources
                .get(&index)
                .cloned()
                .unwrap_or_else(|| {
                    let width = if index == velk_arch::arch::stack_pointer(self.isa) {
                        64
                    } else {
                        width
                    };
                    reg_name(self.isa, index, width)
                }),
        }
    }
}
