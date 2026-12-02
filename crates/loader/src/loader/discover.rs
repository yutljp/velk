use std::collections::BTreeMap;

use crate::loader::Function;
use crate::loader::NameSource;
use crate::loader::Section;

mod extents;

pub use extents::refine as refine_sizes;

/// What finding the functions of code needs of its instruction set, where
/// nothing in the file names them.
pub trait Scan: Sync {
    /// Where functions start in the executable section `bytes` of `image`,
    /// loaded at `base`.
    fn function_starts(&self, image: &super::Image, bytes: &[u8], base: u64) -> Vec<u64>;

    /// Whether the section's code begins with a function and not with
    /// padding.
    fn opens(&self, bytes: &[u8]) -> bool;

    /// The global pointer the code at the entry sets, for an instruction
    /// set that has one and a file that does not give it.
    fn global_pointer(&self, _image: &super::Image) -> Option<u64> {
        None
    }

    /// Whether the names a file exports can leave functions between them
    /// unnamed, so that code is scanned though exports name some of it.
    fn scans_beside_exports(&self) -> bool {
        false
    }

    /// What decodes the instructions, for an instruction set whose code
    /// is followed to find called functions and the extents of functions.
    fn decoder(&self) -> Option<&dyn Decode> {
        None
    }

    /// The address the startup code at the entry passes to the C runtime
    /// as `main`.
    fn startup_main(&self, _image: &super::Image) -> Option<u64> {
        None
    }
}

/// Decodes the instructions of one instruction set.
pub trait Decode: Sync {
    /// The instruction that `bytes` begin with at `address`, or none where
    /// they are no instruction.
    fn step(&self, bytes: &[u8], address: u64) -> Option<Step>;
}

/// One decoded instruction, as following code needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// The address of the instruction after it.
    pub next: u64,
    pub transfer: Transfer,
}

/// How control leaves an instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transfer {
    /// To the next instruction, as also after an indirect call.
    Next,
    /// A direct call.
    Call(u64),
    /// A conditional branch.
    Branch(u64),
    /// An unconditional branch.
    Jump(u64),
    IndirectJump,
    Return,
    /// An instruction that raises an exception.
    Fault,
    /// A breakpoint or a halt.
    Stop,
}

/// Keep the enclosing extent available to entries that share its instructions.
pub fn add_entry(image: &mut super::Image, address: u64) {
    if image.functions.contains_key(&address) {
        return;
    }
    let end = image
        .functions
        .range(..address)
        .rev()
        .find_map(|(_, function)| {
            let end = function.addr.checked_add(function.size.unwrap_or(0));
            end.filter(|end| address < *end)
        });
    let size = end.map(|end| end - address);
    super::upsert(&mut image.functions, address, None, size, NameSource::Call);
    if let Some(function) = image.functions.get_mut(&address) {
        function.size_estimated = size.is_some();
    }
}

/// Follows the instructions reachable from the known functions and adds
/// the targets of their direct calls, including calls in code inside
/// symbol ranges.
pub fn direct_calls(image: &mut super::Image, decode: &dyn Decode) {
    let mut pending: Vec<u64> = image.functions.keys().copied().collect();
    let mut seen = std::collections::HashSet::new();
    let mut called = std::collections::BTreeSet::new();
    loop {
        while let Some(address) = pending.pop() {
            let Some(section) = image
                .section_at(address)
                .filter(|section| section.executable)
            else {
                continue;
            };
            if super::plt::is_stub_section(&section.name) {
                continue;
            }
            // The selected mapping can change at its end or another section's start.
            let mut mapping_end = section.vaddr.saturating_add(section.size);
            for next in &image.sections {
                if next.loaded && next.vaddr > address {
                    mapping_end = mapping_end.min(next.vaddr);
                }
            }
            let available = section.file_size.saturating_sub(address - section.vaddr);
            let contiguous = image.read_vaddr(address, available);
            let Some(bytes) = contiguous.or_else(|| image.read_vaddr(address, available.min(15)))
            else {
                continue;
            };
            let mut at = address;
            loop {
                if !(section.vaddr..mapping_end).contains(&at) {
                    pending.push(at);
                    break;
                }
                let Some(rest) = bytes
                    .get((at - address) as usize..)
                    .filter(|rest| !rest.is_empty())
                else {
                    break;
                };
                if !seen.insert(at) {
                    break;
                }
                let Some(step) = decode.step(rest, at) else {
                    break;
                };
                match step.transfer {
                    Transfer::Call(target) => {
                        let target = relocated(image, at, target);
                        if target != step.next
                            && image
                                .section_at(target)
                                .is_some_and(|section| section.executable)
                        {
                            called.insert(target);
                        }
                    }
                    Transfer::Branch(target) => pending.push(relocated(image, at, target)),
                    Transfer::Jump(target) => {
                        pending.push(relocated(image, at, target));
                        break;
                    }
                    Transfer::Return | Transfer::IndirectJump | Transfer::Fault => break,
                    Transfer::Next | Transfer::Stop => {}
                }
                if contiguous.is_none() {
                    pending.push(step.next);
                    break;
                }
                at = step.next;
            }
        }
        let mut added = false;
        while let Some(address) = called.pop_first() {
            if image.functions.contains_key(&address) || image.fragment_at(address).is_some() {
                continue;
            }
            add_entry(image, address);
            pending.push(address);
            added = true;
            break;
        }
        if !added {
            break;
        }
    }
}

/// The target a relocation gives the branch at `address`, or the one its
/// instruction encodes.
fn relocated(image: &super::Image, address: u64, target: u64) -> u64 {
    image.relocations.get(&address).copied().unwrap_or(target)
}

/// Names the function that ELF startup code passes to the C runtime `main`.
pub fn startup_main(image: &mut super::Image, scan: &dyn Scan) {
    if image.format != velk_base::target::Format::Elf {
        return;
    }
    let Some(target) = scan.startup_main(image) else {
        return;
    };
    if image
        .section_at(target)
        .is_some_and(|section| section.executable)
    {
        if image.fragment_at(target).is_none() {
            add_entry(image, target);
        }
        if let Some(function) = image.functions.get_mut(&target) {
            function.merge(Some("main".to_owned()), None, NameSource::Call);
        }
    }
}

pub fn read_word(bytes: &[u8], offset: usize) -> Option<u32> {
    let Some(end) = offset.checked_add(4) else {
        return None;
    };
    let Some(slice) = bytes.get(offset..end) else {
        return None;
    };
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[cfg(kani)]
mod proofs {
    #[kani::proof]
    fn instruction_word() {
        let bytes: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let offset: usize = kani::any();
        let result = super::read_word(&bytes[..len], offset);
        assert_eq!(result.is_some(), offset <= len && len - offset >= 4);
        if let Some(value) = result {
            assert_eq!(value.to_le_bytes(), bytes[offset..offset + 4]);
        }
        kani::cover!(
            len == 8 && offset == 4 && result.is_some(),
            "the last complete word is read"
        );
        kani::cover!(
            offset == usize::MAX && result.is_none(),
            "an overflowing offset is rejected"
        );
    }
}

pub(crate) fn estimate_sizes(sections: &[Section], functions: &mut BTreeMap<u64, Function>) {
    let addrs: Vec<u64> = functions.keys().copied().collect();

    for (index, addr) in addrs.iter().enumerate() {
        let Some(func) = functions.get(addr) else {
            continue;
        };
        if func.size.is_some() {
            continue;
        }
        let Some(section) = sections
            .iter()
            .find(|s| s.executable && *addr >= s.vaddr && *addr < s.vaddr.saturating_add(s.size))
        else {
            continue;
        };
        let next = addrs
            .get(index + 1)
            .copied()
            .filter(|next| *next < section.vaddr.saturating_add(section.size));
        let end = next.unwrap_or_else(|| section.vaddr.saturating_add(section.size));
        let delta = end - addr;
        // Code between two starts the symbol table gives belongs to the
        // first, however large.
        let named = |start: &u64| {
            functions
                .get(start)
                .is_some_and(|function| function.sources.contains(&NameSource::Symtab))
        };
        let bounded = named(addr) && next.as_ref().is_some_and(named);
        if delta >= 1 && (bounded || delta <= 0x4000) {
            let func = functions.get_mut(addr).expect("entry exists");
            func.size = Some(delta);
            func.size_estimated = true;
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn instruction_words_reject_overflow_and_truncation() {
        for offset in [usize::MAX, usize::MAX - 1, usize::MAX - 3, 1, 4] {
            assert_eq!(super::read_word(&[1, 2, 3, 4], offset), None);
        }
        for len in 0..4 {
            assert_eq!(super::read_word(&[1, 2, 3, 4][..len], 0), None);
        }
        assert_eq!(super::read_word(&[1, 2, 3, 4], 0), Some(0x0403_0201));
    }

    #[test]
    fn estimated_sizes_respect_nearby_starts_explicit_sizes_and_section_ends() {
        use crate::loader::{Function, Image, NameSource};
        use velk_base::target::Isa;

        let mut image = Image::from_code(Isa::X86_64, 0, vec![0xc3; 0x10020]);
        for (addr, size) in [
            (0, None),
            (3, Some(2)),
            (7, None),
            (0x10010, None),
            (0x20000, None),
        ] {
            image.functions.insert(
                addr,
                Function {
                    addr,
                    size,
                    size_estimated: false,
                    name: None,
                    aliases: Vec::new(),
                    library: None,
                    sources: vec![NameSource::Symtab],
                },
            );
        }
        super::estimate_sizes(&image.sections, &mut image.functions);
        for (addr, size, estimated) in [
            (0, Some(3), true),
            (3, Some(2), false),
            (7, Some(0x10009), true),
            (0x10010, Some(16), true),
            (0x20000, None, false),
        ] {
            let function = &image.functions[&addr];
            assert_eq!((function.size, function.size_estimated), (size, estimated));
        }
        image.functions.get_mut(&7).unwrap().size = None;
        image.functions.get_mut(&0x10010).unwrap().sources = vec![NameSource::Entry];
        super::estimate_sizes(&image.sections, &mut image.functions);
        assert_eq!(image.functions[&7].size, None);
    }
}
