//! Concrete adapters for standard C++ stream calls.

use super::{Runner, Stop};
use crate::eval::cxx::{self, Call, Direction, Layout, Machine};
use velk_types::types::{CallKind, Convention};

struct Adapter<'runner, 'image> {
    runner: &'runner mut Runner<'image>,
    convention: Convention,
    kind: CallKind,
}

impl Runner<'_> {
    pub(super) fn initialize_cxx(&mut self) -> Result<(), Stop> {
        let image = &self.program.image;
        self.cxx_locale = match cxx::initialize(
            &mut Adapter {
                runner: self,
                convention: Convention::SysV,
                kind: CallKind::Invoke,
            },
            image,
        ) {
            Ok(locale) => locale,
            Err(stop) => return Err(stop),
        };
        Ok(())
    }

    pub(super) fn cxx(
        &mut self,
        call: Call,
        convention: Convention,
        kind: CallKind,
    ) -> Result<u64, Stop> {
        if velk_arch::arch::pointer_bytes(self.program.image.isa) != 8
            || !matches!(
                self.program.image.format,
                velk_base::target::Format::Elf | velk_base::target::Format::MachO
            )
        {
            return Err(Stop::Error(
                "unsupported C++ ABI: requires 64-bit ELF or Mach-O".into(),
            ));
        }
        cxx::execute(
            &mut Adapter {
                runner: self,
                convention,
                kind,
            },
            call,
        )
    }
}

// Every argument and memory failure aborts the call.
impl Machine for Adapter<'_, '_> {
    type Byte = u8;
    type Value = u64;
    fn result(&self, value: u64) -> u64 {
        value
    }
    type Error = Stop;
    fn bound(&self) -> usize {
        crate::emulation::HEAP_SIZE as usize
    }
    fn error(&self, message: &str) -> Stop {
        Stop::Error(message.into())
    }
    fn constant(&self, value: u8) -> u8 {
        value
    }
    fn argument(&mut self, index: usize) -> Result<u64, Stop> {
        self.runner.argument(index, self.convention, self.kind)
    }
    fn indirect_result(&mut self) -> Result<u64, Stop> {
        match velk_types::types::Convention::of(self.isa(), self.format(), false).indirect_result()
        {
            Some(register) => self.runner.eval(&velk_ir::ir::Expr::reg(register, 64)),
            None => self.argument(0),
        }
    }
    fn isa(&self) -> velk_base::target::Isa {
        self.runner.program.image.isa
    }
    fn format(&self) -> velk_base::target::Format {
        self.runner.program.image.format
    }
    fn locale(&self) -> Option<cxx::Locale> {
        self.runner.cxx_locale
    }
    fn character_result(&self, byte: u8) -> Result<u64, Stop> {
        // Darwin's arm64 ABI extends signed char results to 32 bits.
        let image = &self.runner.program.image;
        if velk_base::target::apple_arm64(image.isa, image.format) {
            Ok(u64::from(i32::from(byte as i8) as u32))
        } else {
            Ok(u64::from(byte))
        }
    }
    fn character_int_result(&self, byte: u8) -> Result<u64, Stop> {
        Ok(u64::from(byte))
    }
    fn read(&mut self, address: u64, length: usize) -> Result<Vec<u8>, Stop> {
        if let Err(error) =
            self.runner
                .check_memory_range(address, length as u64, /* write */ false)
        {
            return Err(error);
        }
        let mut bytes = Vec::new();
        for offset in 0..length {
            let byte = match self.runner.read_byte(address + offset as u64) {
                Ok(value) => value,
                Err(error) => return Err(error),
            };
            bytes.push(byte);
        }
        Ok(bytes)
    }
    fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), Stop> {
        if let Err(error) =
            self.runner
                .check_memory_range(address, bytes.len() as u64, /* write */ true)
        {
            return Err(error);
        }
        for (offset, &byte) in bytes.iter().enumerate() {
            if let Err(error) = self.runner.write_byte(address + offset as u64, byte) {
                return Err(error);
            }
        }
        Ok(())
    }
    fn character(&mut self, index: usize) -> Result<u8, Stop> {
        let argument = match self.argument(index) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        Ok(argument as u8)
    }
    fn ascii(&mut self, byte: &u8) -> Result<bool, Stop> {
        Ok(byte.is_ascii())
    }
    fn byte_value(&mut self, byte: u8) -> Result<u8, Stop> {
        Ok(byte)
    }
    fn word(&mut self, address: u64) -> Result<u64, Stop> {
        let bytes = match self.read(address, 8) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        Ok(u64::from_le_bytes(
            bytes.try_into().expect("eight-byte read"),
        ))
    }
    fn relocate(&mut self, address: u64, value: u64) -> Result<(), Stop> {
        if let Err(error) = self
            .runner
            .check_memory_range(address, 8, /* write */ false)
        {
            return Err(error);
        }
        for (offset, byte) in value.to_le_bytes().into_iter().enumerate() {
            self.runner
                .machine
                .memory
                .insert(address + offset as u64, byte);
        }
        Ok(())
    }
    fn store_word(&mut self, address: u64, value: u64) -> Result<(), Stop> {
        self.write(address, &value.to_le_bytes())
    }
    fn allocate(&mut self, length: usize) -> Result<u64, Stop> {
        let pointer = self.runner.allocate(length as u64);
        if pointer == 0 {
            return Err(self.error("C++ string allocation exceeds heap"));
        }
        Ok(pointer)
    }
    fn equal(&mut self, byte: &u8, value: u8) -> Result<bool, Stop> {
        Ok(*byte == value)
    }
    fn same_byte(&mut self, left: &u8, right: &u8) -> Result<bool, Stop> {
        Ok(left == right)
    }
    fn whitespace(&mut self, byte: &u8) -> Result<bool, Stop> {
        Ok(byte.is_ascii_whitespace())
    }
    fn input(&mut self, consume: bool) -> Result<Option<u8>, Stop> {
        if let Err(error) = self.runner.tick() {
            return Err(error);
        }
        let byte = self.runner.input.get(self.runner.input_position).copied();
        if consume && byte.is_some() {
            self.runner.input_position += 1;
        }
        Ok(byte)
    }
    fn output(&mut self, bytes: Vec<u8>) -> Result<(), Stop> {
        self.runner.emit(1, &bytes)
    }
    fn integer(&mut self, signed: bool, bits: u8, direction: Direction) -> Result<(), Stop> {
        match direction {
            Direction::Input => self.input_integer(signed, bits),
            Direction::Output => self.output_integer(signed, bits),
        }
    }
    fn compare(&mut self, left: &[u8], right: &[u8], layout: Layout) -> Result<u64, Stop> {
        for (&left, &right) in left.iter().zip(right) {
            if left != right {
                return Ok(u64::from((i32::from(left) - i32::from(right)) as u32));
            }
        }
        let difference = left.len() as i32 - right.len() as i32;
        Ok(u64::from(
            if matches!(layout, Layout::Gnu | Layout::GnuCow) {
                difference as u32
            } else {
                difference.signum() as u32
            },
        ))
    }
    fn string_equal(&mut self, left: &[u8], right: &[u8]) -> Result<u64, Stop> {
        Ok(u64::from(left == right))
    }
    fn stream(&mut self, address: u64, input: bool) -> Result<(), Stop> {
        if let Some(layout) = cxx::stream_object(&self.runner.program.image, address, input) {
            return cxx::validate_stream(self, address, input, layout);
        }
        for (&slot, symbol) in &self.runner.program.image.imports {
            if cxx::stream_symbol(symbol) == Some(input) {
                let word = match self.word(slot) {
                    Ok(value) => value,
                    Err(error) => return Err(error),
                };
                if word == address {
                    if let Err(error) = self.runner.memory_error() {
                        return Err(error);
                    }
                    let layout = if cxx::name(symbol).starts_with("_ZSt") {
                        Layout::Gnu
                    } else {
                        Layout::Llvm
                    };
                    return cxx::validate_stream(self, address, input, layout);
                }
            }
        }
        Err(self.error("unsupported C++ stream: expected std::cin or std::cout"))
    }
    fn stream_failed(&mut self, address: u64, input: bool) -> Result<bool, Stop> {
        let offset = if input { 48 } else { 40 };
        let Some(location) = address.checked_add(offset) else {
            return Err(self.error("C++ stream state address overflows"));
        };
        let flags = match self.word(location) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        if flags & 2 != 0
            && let Err(error) = self.set_stream_state(address, input, 4)
        {
            return Err(error);
        }
        Ok(flags != 0)
    }
    fn set_stream_state(&mut self, address: u64, input: bool, flags: u64) -> Result<(), Stop> {
        let offset = if input { 48 } else { 40 };
        let Some(location) = address.checked_add(offset) else {
            return Err(self.error("C++ stream state address overflows"));
        };
        let current = match self.word(location) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        self.store_word(location, current | flags)
    }
    fn end_input(&mut self, address: u64) -> Result<(), Stop> {
        cxx::eof(self, address)
    }
    fn manipulator(&mut self, address: u64) -> Result<Call, Stop> {
        let call = self
            .runner
            .program
            .image
            .imports
            .get(&address)
            .and_then(|name| cxx::find(name))
            .or_else(|| {
                self.runner
                    .program
                    .image
                    .functions
                    .get(&address)
                    .and_then(|function| function.name.as_deref())
                    .and_then(|name| cxx::imported_name(&self.runner.program.image, name))
                    .and_then(cxx::find)
            });
        let call = call
            .or_else(|| cxx::local_name(&self.runner.program.image, address).and_then(cxx::find));
        match call {
            Some(call @ (Call::Endl | Call::Flush)) => Ok(call),
            _ => Err(self.error("unsupported C++ stream manipulator")),
        }
    }
}

impl Adapter<'_, '_> {
    /// Reads a decimal integer of `bits` bits from standard input into the
    /// second argument, and marks the stream failed when none is there or it
    /// does not fit.
    fn input_integer(&mut self, signed: bool, bits: u8) -> Result<(), Stop> {
        let stream = match self.argument(0) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        let destination = match self.argument(1) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        loop {
            let next_byte = match self.input(false) {
                Ok(value) => value,
                Err(error) => return Err(error),
            };
            if !next_byte.is_some_and(|byte| byte.is_ascii_whitespace()) {
                break;
            }

            if let Err(error) = self.input(true) {
                return Err(error);
            }
        }
        let next_byte = match self.input(false) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        let Some(first) = next_byte else {
            if let Err(error) = self.set_stream_state(stream, true, 4) {
                return Err(error);
            }
            return Ok(());
        };
        let negative = first == b'-';
        if (negative || first == b'+')
            && let Err(error) = self.input(true)
        {
            return Err(error);
        }
        let limit = if signed {
            (1u64 << (bits - 1)) - u64::from(!negative)
        } else {
            u64::MAX >> (64 - bits)
        };
        let mut value = 0u64;
        let mut count = 0;
        let mut overflow = false;
        loop {
            let byte = match self.input(false) {
                Ok(Some(byte)) => byte,
                Ok(None) => break,
                Err(error) => return Err(error),
            };

            if !byte.is_ascii_digit() {
                break;
            }
            let digit = u64::from(byte - b'0');
            if !overflow && (digit > limit || value > (limit - digit.min(limit)) / 10) {
                value = limit;
                overflow = true;
            } else if !overflow {
                value = value * 10 + digit;
            }
            count += 1;
            if let Err(error) = self.input(true) {
                return Err(error);
            }
        }
        if count == 0 {
            if let Err(error) = self.set_stream_state(stream, true, 4) {
                return Err(error);
            }
            if let Err(error) =
                self.write(destination, &0u64.to_le_bytes()[..usize::from(bits / 8)])
            {
                return Err(error);
            }
            return Ok(());
        }
        if overflow && let Err(error) = self.set_stream_state(stream, true, 4) {
            return Err(error);
        }
        if negative {
            value = if overflow && !signed {
                limit
            } else {
                value.wrapping_neg()
            };
        }
        self.write(destination, &value.to_le_bytes()[..usize::from(bits / 8)])
    }

    /// Writes the second argument to standard output as a decimal integer of
    /// `bits` bits.
    fn output_integer(&mut self, signed: bool, bits: u8) -> Result<(), Stop> {
        let value = match self.argument(1) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        let shift = 64 - bits;
        let text = if signed {
            ((value.wrapping_shl(shift.into()) as i64) >> shift).to_string()
        } else {
            (value & (u64::MAX >> shift)).to_string()
        };
        self.output(text.into_bytes())
    }
}
