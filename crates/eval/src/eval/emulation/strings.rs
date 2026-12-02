//! Conservative observation of buffer transformations during strict execution.

mod returns;

use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Instant;

use crate::emulation::Options;
use velk_analysis::ssa::ranges::Fact;
use velk_ir::ir::{BinOp, Expr};
use velk_program::program::Program;
use velk_types::types::{CallKind, Convention};

use super::{Runner, Stop};

const READ: u8 = 1;
const TRANSFORMED: u8 = 2;
const LITERAL: u8 = 4;
const MAX_BUFFER_BYTES: u64 = 4096;
const MAX_MEMORY_BYTES: usize = 65536;

pub(super) struct Recovery {
    pub(super) function: u64,
    pub(super) registers: HashMap<u16, u8>,
    memory: BTreeMap<u64, MemoryByte>,
    writes: Vec<u64>,
    results: Vec<DecodedString>,
    pub(super) depth: usize,
    inline_writes: HashSet<u64>,
    returns: HashMap<usize, returns::ReturnAddress>,
}

struct MemoryByte {
    value: Fact,
    origin: u8,
}

pub(super) struct Candidate {
    buffers: Vec<Buffer>,
    first_write: usize,
    stack_arguments: Vec<u64>,
}

pub struct Buffer {
    address: u64,
    size: u64,
    key: Option<u64>,
    initial_text: Option<String>,
}

pub fn recover_strings(
    program: &Program,
    function: u64,
    deadline: Option<Instant>,
) -> Option<Vec<DecodedString>> {
    let image = &program.image;
    if image.go {
        return Some(Vec::new());
    }
    let options = Options {
        step_limit: 200_000,
        ..Options::default()
    };
    let recovery = Recovery {
        function,
        registers: HashMap::new(),
        memory: BTreeMap::new(),
        writes: Vec::new(),
        results: Vec::new(),
        depth: 0,
        inline_writes: HashSet::new(),
        returns: HashMap::new(),
    };
    match super::run_with_recovery(program, function, &options, deadline, Some(recovery), None) {
        Ok((report, _)) if report.reason == "time limit" => None,
        Ok((_, Some(recovery))) => Some(recovery.results),
        _ => Some(Vec::new()),
    }
}

impl Runner<'_> {
    pub(super) fn recovery_load(
        &self,
        address: u64,
        width: u8,
        signed: bool,
    ) -> Result<Fact, Stop> {
        if width == 0 || width > 8 {
            return Err(Stop::Error("invalid load width".to_owned()));
        }
        let recovery = self.recovery.as_ref().expect("automatic execution state");
        let memory = self.machine.strict_memory.as_ref().expect("strict memory");
        if !memory.check(address, u64::from(width), /* write */ false) {
            return match self.memory_error() {
                Err(stop) => Err(stop),
                Ok(()) => Err(Stop::Error("invalid memory read".to_owned())),
            };
        }
        let mut zeros = 0;
        let mut ones = 0;
        for offset in 0..u64::from(width) {
            let at = address + offset;
            let fact = if let Some(byte) = recovery.memory.get(&at) {
                byte.value
            } else if let Some(byte) = self.machine.memory.get(&at) {
                Fact::constant(u64::from(*byte))
            } else if self.program.image.section_at(at).is_some() {
                Fact::constant(u64::from(memory.byte(at)))
            } else {
                Fact::TOP
            };
            zeros |= (fact.zeros & 255) << (offset * 8);
            ones |= (fact.ones & 255) << (offset * 8);
        }
        let fact = Fact::bits(zeros, ones)
            .unwrap_or(Fact::TOP)
            .truncate(u32::from(width) * 8);
        if signed {
            Ok(fact.sign_extend(u32::from(width) * 8))
        } else {
            Ok(fact)
        }
    }

    pub(super) fn recovery_store(
        &mut self,
        address: u64,
        width: u8,
        fact: Fact,
        origin: u8,
    ) -> Result<(), Stop> {
        if width == 0 || width > 8 {
            return Err(Stop::Error("invalid store width".to_owned()));
        }
        if !self
            .machine
            .strict_memory
            .as_ref()
            .expect("strict memory")
            .check(address, u64::from(width), /* write */ true)
        {
            return self.memory_error();
        }
        let recovery = self.recovery.as_mut().expect("automatic execution state");
        if recovery.memory.len().saturating_add(usize::from(width)) > MAX_MEMORY_BYTES
            || recovery.writes.len().saturating_add(usize::from(width)) > 200_000
        {
            return Err(Stop::Error("automatic decoding memory limit".to_owned()));
        }
        for offset in 0..u64::from(width) {
            let byte = stored_byte(fact, offset);
            recovery.memory.insert(
                address + offset,
                MemoryByte {
                    value: byte,
                    origin,
                },
            );
            if recovery.depth == 0 {
                recovery.inline_writes.insert(address + offset);
            } else {
                recovery.inline_writes.remove(&(address + offset));
            }
            recovery.writes.push(address + offset);
            if let Some(value) = byte.singleton() {
                self.machine.memory.insert(address + offset, value as u8);
            } else {
                self.machine.memory.remove(&(address + offset));
            }
        }
        Ok(())
    }

    pub(super) fn origin(&self, expression: &Expr) -> u8 {
        let Some(recovery) = &self.recovery else {
            return 0;
        };
        match expression {
            Expr::Const(_) => LITERAL,
            Expr::Reg { index, .. } => recovery.registers.get(index).copied().unwrap_or(0),
            Expr::Load { addr, width, .. } => {
                let Ok(address) = self.eval(addr) else {
                    return 0;
                };
                let mut origin = READ;
                for offset in 0..u64::from(*width) {
                    if let Some(at) = address.checked_add(offset)
                        && let Some(stored) = recovery.memory.get(&at)
                    {
                        origin |= stored.origin & TRANSFORMED;
                    }
                }
                origin
            }
            Expr::SignExtend { value, .. } => self.origin(value),
            Expr::Bin {
                op: BinOp::And,
                lhs,
                rhs,
            } => {
                let constant = match (lhs.as_ref(), rhs.as_ref()) {
                    (other, Expr::Const(mask)) | (Expr::Const(mask), other) => Some((mask, other)),
                    _ => None,
                };
                if let Some((mask, other)) = constant {
                    return if mask & 255 == 0 {
                        LITERAL
                    } else {
                        self.origin(other)
                    };
                }
                self.origin(lhs) | self.origin(rhs)
            }
            Expr::Bin {
                op: BinOp::Or,
                lhs,
                rhs,
            } => {
                let left_origin = self.origin(lhs);
                let right_origin = self.origin(rhs);
                let mut origin = left_origin | right_origin;
                if left_origin & READ != 0 && right_origin & READ != 0 {
                    origin |= TRANSFORMED;
                }
                origin
            }
            Expr::Bin {
                op: BinOp::Shl,
                lhs,
                rhs,
            } => {
                if let Expr::Const(shift) = rhs.as_ref()
                    && *shift >= 8
                {
                    return LITERAL;
                }
                self.origin(lhs)
            }
            Expr::Bin {
                op: BinOp::Shr | BinOp::Sar,
                lhs,
                ..
            } => self.origin(lhs),
            _ => {
                let mut origin = 0;
                for child in velk_ir::ir::visit::children(expression) {
                    origin |= self.origin(child);
                }
                if origin & READ != 0 {
                    origin |= TRANSFORMED;
                }
                origin
            }
        }
    }

    fn is_buffer_pointer(&self, value: u64) -> bool {
        let top = super::super::stack_top(self.program.image.isa);
        (top.saturating_sub(65536)..top).contains(&value)
            || (self.heap_base..self.heap_base.saturating_add(crate::emulation::HEAP_SIZE))
                .contains(&value)
            || self
                .program
                .image
                .section_at(value)
                .is_some_and(|s| s.loaded && !s.executable)
    }

    pub(super) fn recovery_candidate(
        &self,
        convention: Convention,
        kind: CallKind,
        stack: u64,
    ) -> Option<Candidate> {
        let Some(recovery) = self.recovery.as_ref() else {
            return None;
        };
        let mut arguments = Vec::new();
        let mut stack_arguments = Vec::new();
        let width = u64::from(velk_arch::arch::pointer_bytes(self.program.image.isa));
        for index in 0..8 {
            let value = self.argument(index, convention, kind).ok();
            if value.is_some()
                && index >= convention.arguments().len()
                && let Some(base) = convention.stack_arguments()
                && let Some(offset) = kind.stack_offset(self.program.image.isa, convention, base)
                && let Some(address) = stack.checked_add_signed(offset).and_then(|base| {
                    base.checked_add((index - convention.arguments().len()) as u64 * width)
                })
            {
                stack_arguments.push(address);
            }
            arguments.push(value);
        }
        let mut buffers = Vec::new();
        for (index, argument) in arguments.iter().enumerate() {
            let Some(address) = argument.filter(|value| self.is_buffer_pointer(*value)) else {
                continue;
            };
            for (length_index, value) in arguments[index + 1..].iter().enumerate() {
                if let Some(size) = value.filter(|value| (1..=MAX_BUFFER_BYTES).contains(value)) {
                    let mut bytes = Vec::new();
                    for offset in 0..size.saturating_add(2).min(MAX_BUFFER_BYTES) {
                        let Some(at) = address.checked_add(offset) else {
                            break;
                        };
                        let Ok(fact) = self.recovery_load(at, 1, false) else {
                            break;
                        };
                        let Some(byte) = fact.singleton() else {
                            break;
                        };
                        if offset >= size && byte != 0 {
                            break;
                        }
                        bytes.push(byte as u8);
                    }
                    let initial_text = decode_text(&bytes).map(|(_, text)| text);
                    buffers.push(Buffer {
                        address,
                        size,
                        key: arguments.get(index + length_index + 2).copied().flatten(),
                        initial_text,
                    });
                    break;
                }
            }
        }
        Some(Candidate {
            buffers,
            first_write: recovery.writes.len(),
            stack_arguments,
        })
    }

    fn observe_buffer(
        &mut self,
        buffer: &Buffer,
        decoder: u64,
        site: u64,
        target: Option<u64>,
        literal: bool,
        first_write: usize,
    ) {
        let pointer = buffer.address;
        let top = super::super::stack_top(self.program.image.isa);
        let on_stack = (top.saturating_sub(65536)..top).contains(&pointer);
        let Some(recovery) = &self.recovery else {
            return;
        };
        if recovery.results.len() >= 64 {
            return;
        }
        let mut bytes = Vec::new();
        let mut transformed_bytes = 0;
        let mut constructed_bytes = 0;
        for offset in 0..buffer.size.saturating_add(2).min(MAX_BUFFER_BYTES) {
            let Some(at) = pointer.checked_add(offset) else {
                return;
            };
            let Ok(fact) = self.recovery_load(at, 1, false) else {
                return;
            };
            let Some(byte) = fact.singleton() else {
                break;
            };
            if offset >= buffer.size && byte != 0 {
                break;
            }
            bytes.push(byte as u8);
            if let Some(byte) = recovery.memory.get(&at) {
                transformed_bytes += usize::from(byte.origin & TRANSFORMED != 0);
                constructed_bytes += usize::from(byte.origin & (LITERAL | READ) == LITERAL);
            }
            // UTF-16 needs two zero bytes on a code-unit boundary.
            if byte == 0 && offset >= 1 && bytes[bytes.len() - 2] == 0 && offset % 2 == 1 {
                break;
            }
            if byte == 0 && bytes.get(1).is_some_and(|byte| *byte != 0) {
                break;
            }
        }
        let Some((encoding, text)) = decode_text(&bytes) else {
            return;
        };
        if buffer.initial_text.as_ref() == Some(&text) {
            return;
        }
        let size = if encoding == "utf16le" {
            text.encode_utf16().count() * 2
        } else {
            text.len()
        };
        if transformed_bytes < size / 2 && !(literal && on_stack && constructed_bytes >= size) {
            return;
        }
        let end = pointer.saturating_add(size as u64);
        let terminator = if encoding == "utf16le" { 2 } else { 1 };
        if decoder != recovery.function
            && recovery.writes[first_write..].iter().any(|at| {
                *at >= end.saturating_add(terminator) && *at < pointer.saturating_add(buffer.size)
            })
        {
            return;
        }
        if decoder == recovery.function
            && !recovery
                .inline_writes
                .iter()
                .any(|at| *at >= pointer && *at < end)
        {
            return;
        }
        if decoder == recovery.function {
            let top = super::super::stack_top(self.program.image.isa);
            if recovery.inline_writes.iter().any(|at| {
                !(top.saturating_sub(65536)..top).contains(at)
                    && !(*at >= pointer && *at < end.saturating_add(terminator))
            }) {
                return;
            }
        }
        if !recovery.writes[first_write..]
            .iter()
            .any(|at| *at >= pointer && *at < end)
        {
            return;
        }
        let string = DecodedString {
            addr: pointer,
            function: recovery.function,
            site,
            decoder,
            decoder_name: self
                .program
                .image
                .functions
                .get(&decoder)
                .and_then(|f| f.name.clone()),
            key: buffer.key,
            stack: on_stack,
            encoding,
            text,
            evidence: Vec::new(),
            target,
        };
        let recovery = self.recovery.as_mut().expect("automatic execution state");
        if !recovery.results.contains(&string) {
            recovery.results.push(string);
        }
    }

    pub(super) fn finish_candidate(
        &mut self,
        candidate: Option<Candidate>,
        decoder: u64,
        site: u64,
        stack: u64,
    ) {
        let Some(candidate) = candidate else {
            return;
        };
        let Some(recovery) = &self.recovery else {
            return;
        };
        let top = super::super::stack_top(self.program.image.isa);
        for at in &recovery.writes[candidate.first_write..] {
            if (top.saturating_sub(65536)..stack).contains(at) {
                continue;
            }
            if candidate.stack_arguments.iter().any(|address| {
                *at >= *address
                    && at.saturating_sub(*address)
                        < u64::from(velk_arch::arch::pointer_bytes(self.program.image.isa))
            }) {
                continue;
            }
            if !candidate
                .buffers
                .iter()
                .any(|p| *at >= p.address && at.saturating_sub(p.address) < p.size)
            {
                return;
            }
        }
        for buffer in candidate.buffers {
            self.observe_buffer(
                &buffer,
                decoder,
                site,
                Some(decoder),
                false,
                candidate.first_write,
            );
        }
    }

    pub(super) fn recover_inline(&mut self, target: u64, convention: Convention, kind: CallKind) {
        let Some(recovery) = &self.recovery else {
            return;
        };
        let function = recovery.function;
        let name = self
            .program
            .image
            .imports
            .get(&target)
            .or_else(|| {
                self.program
                    .image
                    .functions
                    .get(&target)
                    .and_then(|f| f.name.as_ref())
            })
            .map(|s| s.trim_start_matches('_').split('@').next().unwrap_or(s));
        let parser = match name {
            Some(name @ ("strtok" | "strtok_r" | "strsep")) => Some(name),
            Some(name @ ("strtol" | "strtoul" | "strtoll" | "strtoull")) => Some(name),
            Some(name @ ("sscanf" | "vsscanf" | "scanf")) => Some(name),
            _ => None,
        };
        if let Some(evidence) = parser {
            let mut buffers = Vec::new();
            for index in 0..4 {
                if let Ok(pointer) = self.argument(index, convention, kind) {
                    buffers.push(pointer);
                }
            }
            if let Some(recovery) = self.recovery.as_mut() {
                for string in &mut recovery.results {
                    let length = if string.encoding == "utf16le" {
                        string.text.encode_utf16().count() as u64 * 2
                    } else {
                        string.text.len() as u64
                    };
                    if buffers.iter().any(|pointer| {
                        *pointer >= string.addr && pointer.saturating_sub(string.addr) < length
                    }) && !string.evidence.iter().any(|v| v == evidence)
                    {
                        string.evidence.push(evidence.to_owned());
                    }
                }
            }
        }
        let literal = matches!(
            name,
            Some("puts" | "strlen" | "strcmp" | "strncmp" | "strcpy")
        );
        for index in 0..4 {
            if let Ok(pointer) = self.argument(index, convention, kind)
                && self.is_buffer_pointer(pointer)
            {
                self.observe_buffer(
                    &Buffer {
                        address: pointer,
                        size: MAX_BUFFER_BYTES,
                        key: None,
                        initial_text: None,
                    },
                    function,
                    self.address,
                    Some(target),
                    literal,
                    0,
                );
            }
        }
    }
}

fn stored_byte(fact: Fact, offset: u64) -> Fact {
    Fact::bits(fact.zeros >> (offset * 8), fact.ones >> (offset * 8))
        .unwrap_or(Fact::TOP)
        .truncate(8)
}

/// A terminated string observed after a decoder returns or before a string use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecodedString {
    /// Address of the output buffer in the emulated address space.
    #[serde(serialize_with = "velk_base::addr::serialize")]
    pub addr: u64,
    /// Function containing the call or inline decoding instructions.
    #[serde(serialize_with = "velk_base::addr::serialize")]
    pub function: u64,
    /// Instruction at the decoder call or the subsequent string use.
    #[serde(serialize_with = "velk_base::addr::serialize")]
    pub site: u64,
    /// Function that produced the bytes; the containing function for inline code.
    #[serde(serialize_with = "velk_base::addr::serialize")]
    pub decoder: u64,
    /// Loaded name of the decoding function, when available.
    pub decoder_name: Option<String>,
    /// Constant argument immediately after the buffer length, when available.
    pub key: Option<u64>,
    /// Whether the buffer belongs to the emulated stack.
    pub stack: bool,
    /// Strictly validated encoding: UTF-8 or little-endian UTF-16.
    pub encoding: &'static str,
    /// Recovered text, excluding its terminator.
    pub text: String,
    /// Parsing operations that consumed this buffer.
    pub evidence: Vec<String>,
    #[serde(skip)]
    pub target: Option<u64>,
}

/// The text `bytes` hold up to their terminator, with its encoding, when
/// it reads as text.
pub(crate) fn decode_text(bytes: &[u8]) -> Option<(&'static str, String)> {
    let printable = |text: &str| {
        text.chars().count() >= 4
            && text
                .chars()
                .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
    };
    if let Some(end) = bytes.iter().position(|byte| *byte == 0)
        && let Ok(text) = std::str::from_utf8(&bytes[..end])
        && printable(text)
    {
        return Some(("utf8", text.to_owned()));
    }
    let mut units = Vec::new();
    for pair in bytes.as_chunks::<2>().0 {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            return match String::from_utf16(&units) {
                Ok(text) if printable(&text) => Some(("utf16le", text)),
                _ => None,
            };
        }
        units.push(unit);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use velk_smt::smt::Proofs;

    #[test]
    fn text_requires_a_terminator_and_valid_printable_characters() {
        assert_eq!(decode_text(b"hello\0").unwrap().1, "hello");
        assert!(decode_text(b"hello").is_none());
        assert!(decode_text(b"abc\0").is_none());
        assert!(decode_text(b"ab\x01cd\0").is_none());
        assert!(decode_text(&[0xff, 0xff, 0xff, 0]).is_none());
        let wide: Vec<u8> = "wide sample\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(
            decode_text(&wide).unwrap(),
            ("utf16le", "wide sample".to_owned())
        );
        assert!(decode_text(&[0, 0xd8, 0, 0]).is_none());
    }

    #[test]
    fn smt_stored_byte_facts_contain_every_permitted_input() {
        if !Proofs::available() {
            return;
        }
        let mut proofs = Proofs::default();
        for fact in [
            Fact::TOP,
            Fact::width(32),
            Fact::constant(0x1234_5678_90ab_cdef),
            Fact::bits(0x8040_2010_0804_0201, 0x0102_0408_1020_4080).unwrap(),
        ] {
            for offset in 0..8 {
                let byte = stored_byte(fact, offset);
                let input = format!(
                    "(and (= (bvand r0 {}) {}) (= (bvand r0 {}) {}))",
                    velk_smt::smt::constant(fact.ones),
                    velk_smt::smt::constant(fact.ones),
                    velk_smt::smt::constant(fact.zeros),
                    velk_smt::smt::constant(0)
                );
                let value = format!(
                    "(bvand (bvlshr r0 {}) {})",
                    velk_smt::smt::constant(offset * 8),
                    velk_smt::smt::constant(255)
                );
                let output = format!(
                    "(and (= (bvand {value} {}) {}) (= (bvand {value} {}) {}))",
                    velk_smt::smt::constant(byte.ones),
                    velk_smt::smt::constant(byte.ones),
                    velk_smt::smt::constant(byte.zeros),
                    velk_smt::smt::constant(0)
                );
                proofs.predicate(
                    format!("stored byte {offset} {fact:?}"),
                    &format!("(=> {input} {output})"),
                    "true",
                );
            }
        }
        proofs.check();
    }
}
