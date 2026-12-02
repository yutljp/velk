//! Class names, inheritance and virtual tables described by C++ RTTI.

mod itanium;
mod msvc;
mod references;

pub(crate) use itanium::type_name as itanium_type_name;
pub(crate) use msvc::type_name as msvc_type_name;

use serde::{Deserialize, Serialize};

use super::Image;
use velk_base::target::{Format, Isa};

/// A class identified by runtime type information.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Class {
    /// Demangled runtime name.
    pub name: String,
    /// Address of the runtime type descriptor.
    #[serde(
        serialize_with = "velk_base::addr::serialize",
        deserialize_with = "velk_base::addr::deserialize"
    )]
    pub type_info: u64,
    /// Direct bases, in runtime descriptor order.
    pub bases: Vec<Base>,
    /// Virtual tables for this class, including secondary address points.
    pub vtables: Vec<Vtable>,
}

/// One direct base relationship. RTTI does not describe data member sizes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Base {
    /// Runtime name of the base class.
    pub name: String,
    /// Byte offset in a complete object, if fixed or resolved from its table.
    pub offset: Option<i64>,
    /// Whether inheritance is virtual.
    pub is_virtual: bool,
    /// Whether the base is publicly accessible.
    pub is_public: bool,
    /// Itanium vtable displacement used to look up a virtual base offset.
    pub vtable_offset: Option<i64>,
    /// MSVC vbptr offset and vbtable displacement for a virtual base.
    pub vbtable: Option<VirtualBase>,
}

/// MSVC's dynamic virtual base location.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualBase {
    /// Offset of the vbptr in the object.
    pub pointer_offset: i32,
    /// Byte offset of the signed displacement in the vbtable.
    pub entry_offset: i32,
    /// Fixed displacement added after the virtual adjustment.
    pub member_offset: i32,
}

/// A virtual table address point, where the first method pointer resides.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Vtable {
    /// Address of the first method pointer.
    #[serde(
        serialize_with = "velk_base::addr::serialize",
        deserialize_with = "velk_base::addr::deserialize"
    )]
    pub address: u64,
    /// Offset of this table's subobject within the complete object.
    pub offset: i64,
    /// MSVC displacement to a construction-time vtordisp field; absent for Itanium.
    pub construction_displacement: Option<u32>,
    /// Methods in slot order, ending at the first unrecognized entry.
    pub methods: Vec<Method>,
}

/// One virtual method entry. Names absent from the file remain unknown.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Method {
    /// Zero-based pointer slot.
    pub slot: u64,
    /// Code address, which may be an adjustment thunk.
    #[serde(
        serialize_with = "velk_base::addr::serialize",
        deserialize_with = "velk_base::addr::deserialize"
    )]
    pub address: u64,
    /// Symbol or debug name, when available.
    pub name: Option<String>,
}

impl Image {
    /// Returns C++ classes supported by validated runtime descriptors.
    pub fn classes(&self) -> &[Class] {
        self.classes.get_or_init(|| {
            if !matches!(
                self.isa,
                Isa::I386 | Isa::X86_64 | Isa::Arm32 | Isa::AArch64 | Isa::RiscV64 | Isa::Mips32
            ) || self.byte_order() != Some(object::Endianness::Little)
                || self.go
            {
                return Vec::new();
            }
            match self.format {
                Format::Elf | Format::MachO => itanium::read(self),
                Format::Pe => msvc::read(self),
                _ => Vec::new(),
            }
        })
    }
}

pub use super::image_reads::word;

pub(super) fn text(image: &Image, address: u64) -> Option<&str> {
    let Some(section) = image.section_at(address) else {
        return None;
    };
    let size = section
        .vaddr
        .saturating_add(section.size)
        .saturating_sub(address)
        .min(4096);
    let Some(bytes) = image.read_vaddr(address, size) else {
        return None;
    };
    let Some(end) = bytes.iter().position(|byte| *byte == 0) else {
        return None;
    };
    std::str::from_utf8(&bytes[..end]).ok()
}

fn methods(image: &Image, address: u64) -> Vec<Method> {
    let mut methods = Vec::new();
    let width = u64::from(velk_arch::arch::pointer_bytes(image.isa));
    for slot in 0..4096 {
        let Some(at) = address.checked_add(slot * width) else {
            break;
        };
        let Some(target) = word(image, at, width) else {
            break;
        };
        let target = image.code_address(target);
        if !image
            .section_at(target)
            .is_some_and(|section| section.executable)
        {
            // Undefined pure virtual entries may still have dynamic relocations.
            if image
                .import_addends
                .get(&at)
                .is_none_or(|addend| *addend == 0)
                && let Some(name) = image.imports.get(&at)
                && matches!(
                    name.trim_start_matches('_'),
                    "cxa_pure_virtual" | "cxa_deleted_virtual" | "purecall"
                )
            {
                methods.push(Method {
                    slot,
                    address: target,
                    name: Some(super::demangle_name(name)),
                });
                continue;
            }
            break;
        }
        methods.push(Method {
            slot,
            address: target,
            name: image
                .functions
                .get(&target)
                .and_then(|function| function.name.clone()),
        });
    }
    methods
}

#[cfg(test)]
mod tests;

pub(super) fn discover(image: &mut Image) {
    if image.relocatable {
        return;
    }
    let mut addresses = std::collections::BTreeSet::new();
    let mut thumb_addresses = std::collections::BTreeSet::new();
    for class in image.classes() {
        for table in &class.vtables {
            for method in &table.methods {
                if image.isa == Isa::Arm32
                    && let Some(at) = method
                        .slot
                        .checked_mul(4)
                        .and_then(|offset| table.address.checked_add(offset))
                    && word(image, at, 4).is_some_and(|pointer| pointer & 1 != 0)
                {
                    thumb_addresses.insert(method.address);
                }
                if !image.functions.contains_key(&method.address)
                    && image
                        .section_at(method.address)
                        .is_some_and(|section| section.executable)
                {
                    addresses.insert(method.address);
                }
            }
        }
    }
    for address in thumb_addresses {
        image.arm_modes.insert(address, super::ArmMode::Thumb);
    }
    let mut thunks = Vec::new();
    if image.format == Format::Pe && image.isa == Isa::X86_64 {
        for &address in &addresses {
            if let Some(thunk) = msvc::adjustment_thunk(image, address) {
                thunks.push((address, thunk));
            }
        }
    }
    for address in addresses {
        super::upsert(
            &mut image.functions,
            address,
            None,
            None,
            super::NameSource::Rtti,
        );
    }
    for (address, thunk) in thunks {
        super::upsert(
            &mut image.functions,
            thunk.target,
            None,
            None,
            super::NameSource::Rtti,
        );
        if let Some(function) = image.functions.get_mut(&address) {
            function.size = Some(thunk.size);
            function.size_estimated = false;
        }
    }
}

/// Includes every recovered class that inherits from the named class.
fn derived_classes<'a>(classes: &'a [Class], name: &'a str) -> std::collections::HashSet<&'a str> {
    let mut names = std::collections::HashSet::from([name]);
    loop {
        let mut changed = false;
        for class in classes {
            if class
                .bases
                .iter()
                .any(|base| names.contains(base.name.as_str()))
            {
                changed |= names.insert(class.name.as_str());
            }
        }
        if !changed {
            return names;
        }
    }
}

/// Possible methods at a slot of a pointer to the named base subobject.
pub fn virtual_targets(classes: &[Class], name: &str, slot: u64) -> std::collections::HashSet<u64> {
    let names = derived_classes(classes, name);
    let mut targets = std::collections::HashSet::new();
    for class in classes {
        if !names.contains(class.name.as_str()) {
            continue;
        }
        let mut pending = vec![(class.name.as_str(), 0i64)];
        let mut visited = std::collections::HashSet::new();
        let mut offsets = std::collections::HashSet::new();
        let mut unknown = false;
        while let Some((current, offset)) = pending.pop() {
            if visited.len() >= 4096 {
                unknown = true;
                break;
            }
            if !visited.insert((current, offset)) {
                continue;
            }
            if current == name {
                offsets.insert(offset);
                continue;
            }
            let Some(current) = classes.iter().find(|class| class.name == current) else {
                unknown = true;
                continue;
            };
            for base in &current.bases {
                if base.is_virtual && current.name != class.name {
                    unknown = true;
                    continue;
                }
                let Some(next) = base.offset.and_then(|base| offset.checked_add(base)) else {
                    unknown = true;
                    continue;
                };
                pending.push((base.name.as_str(), next));
            }
        }
        for table in &class.vtables {
            if unknown || offsets.contains(&table.offset) {
                for method in &table.methods {
                    if method.slot == slot {
                        targets.insert(method.address);
                    }
                }
            }
        }
    }
    targets
}
