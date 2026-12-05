//! Values that code reads at fixed addresses of constant data.

use vlk_ir::ir::{Expr, FunctionIr, Stmt};
use vlk_loader::loader::Image;

/// Replaces each load at a constant address of read-only data with the
/// value stored there, as a vector constant a compiler keeps in `.rodata`.
/// Printed as a reference instead, such a value would need a definition
/// that only the binary holds.
pub(super) fn fold_constant_data(ir: &mut FunctionIr, image: &Image) {
    if image.constant_sections.is_empty() {
        return;
    }
    fn fold(expr: &mut Expr, image: &Image) {
        for child in vlk_ir::ir::visit::children_mut(expr) {
            fold(child, image);
        }
        if let Expr::Load {
            addr,
            width,
            signed,
        } = expr
            && let Expr::Const(address) = addr.as_ref()
            && let Some(value) = constant(image, *address, *width)
        {
            let value = Expr::constant(value);
            *expr = if *signed {
                Expr::SignExtend {
                    value: Box::new(value),
                    width: *width,
                }
            } else {
                value
            };
        }
    }
    for block in &mut ir.blocks {
        for stmt in &mut block.stmts {
            match stmt {
                Stmt::Assign { value, .. } | Stmt::Ret { value, .. } => fold(value, image),
                Stmt::Store { addr, value, .. } => {
                    fold(addr, image);
                    fold(value, image);
                }
                Stmt::Brif { lhs, rhs, .. } => {
                    fold(lhs, image);
                    fold(rhs, image);
                }
                Stmt::Call { through, args, .. } => {
                    if let Some(through) = through {
                        fold(through, image);
                    }
                    for arg in args.iter_mut().flatten() {
                        fold(arg, image);
                    }
                }
                _ => {}
            }
        }
    }
}

/// The `width` bytes at `address` when they lie in data that is the same
/// on every run.
fn constant(image: &Image, address: u64, width: u8) -> Option<u64> {
    if !matches!(width, 1 | 2 | 4 | 8) {
        return None;
    }
    let Some(end) = address.checked_add(u64::from(width)) else {
        return None;
    };
    if !image
        .constant_sections
        .iter()
        .any(|section| section.start <= address && end <= section.end)
        || image
            .imports
            .range(address.saturating_sub(7)..end)
            .next()
            .is_some()
    {
        return None;
    }
    let Some(bytes) = image.read_vaddr(address, u64::from(width)) else {
        return None;
    };
    Some(image.value(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use vlk_base::target::Isa;
    use vlk_ir::ir::BinOp;
    use vlk_loader::loader::Section;

    const DATA: u64 = 0x2000;

    fn data_image() -> Image {
        let mut bytes = vec![0xc3; 16];
        bytes.extend([0x65, 0x1e, 0x5c, 0xe8, 0x11, 0x22, 0x33, 0x44]);
        bytes.extend([0xff; 8]);
        let mut image = Image::from_code(Isa::X86_64, 0x1000, bytes);
        image.sections[0].size = 16;
        image.sections[0].file_size = 16;
        image.sections.push(Section {
            name: ".rodata".to_owned(),
            vaddr: DATA,
            size: 24,
            file_offset: Some(16),
            file_size: 16,
            executable: false,
            loaded: true,
            read_only: true,
        });
        image.constant_sections.push(DATA..DATA + 16);
        image
    }

    fn load(address: u64, width: u8, signed: bool) -> Expr {
        Expr::Load {
            addr: Box::new(Expr::Const(address)),
            width,
            signed,
        }
    }

    fn folded(image: &Image, value: Expr) -> Expr {
        let mut ir = FunctionIr::single_block(Isa::X86_64, vec![Stmt::Ret { value, at: None }]);
        fold_constant_data(&mut ir, image);
        let Some(Stmt::Ret { value, .. }) = ir.blocks[0].stmts.pop() else {
            panic!("the return stays");
        };
        value
    }

    #[test]
    fn read_only_data_at_fixed_addresses_becomes_constants() {
        let image = data_image();
        assert_eq!(
            folded(&image, load(DATA, 8, false)),
            Expr::constant(0x4433_2211_e85c_1e65)
        );
        assert_eq!(
            folded(&image, load(DATA + 2, 2, true)),
            Expr::SignExtend {
                value: Box::new(Expr::constant(0xe85c)),
                width: 2
            }
        );
        let sum = Expr::bin(BinOp::Add, load(DATA + 8, 4, false), Expr::reg(0, 64));
        assert_eq!(
            folded(&image, sum),
            Expr::bin(BinOp::Add, Expr::constant(0xffff_ffff), Expr::reg(0, 64))
        );
    }

    #[test]
    fn other_memory_keeps_its_loads() {
        let image = data_image();
        for kept in [
            // Past the constant data.
            load(DATA + 12, 8, false),
            load(DATA + 16, 4, false),
            // Code, indexed reads, and widths that are not one value.
            load(0x1000, 4, false),
            Expr::Load {
                addr: Box::new(Expr::bin(BinOp::Add, Expr::Const(DATA), Expr::reg(0, 64))),
                width: 4,
                signed: false,
            },
            load(DATA, 16, false),
            load(0x9000, 4, false),
        ] {
            assert_eq!(folded(&image, kept.clone()), kept);
        }
        let mut written = data_image();
        written.constant_sections.clear();
        assert_eq!(folded(&written, load(DATA, 4, false)), load(DATA, 4, false));
        let mut imported = data_image();
        imported.imports.insert(DATA + 4, "import".to_owned());
        assert_eq!(
            folded(&imported, load(DATA, 8, false)),
            load(DATA, 8, false)
        );
        // The slot is the eight bytes from its start.
        assert_eq!(
            folded(&imported, load(DATA + 8, 4, false)),
            load(DATA + 8, 4, false)
        );
        assert_eq!(
            folded(&imported, load(DATA, 2, false)),
            Expr::constant(0x1e65)
        );
    }
}
