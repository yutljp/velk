//! Go runtime signatures and types proven by allocation descriptors.

use std::collections::{BTreeMap, HashMap};

use velk_ir::ir::{Expr, FunctionIr, Stmt};
use velk_loader::loader::Image;
use velk_types::types::CType;

pub fn runtime(
    image: &Image,
    address: u64,
) -> Option<&'static velk_prototypes::prototypes::Prototype> {
    if !image.go
        || !matches!(
            (image.isa, crate::lift::convention_of(image, address)),
            (
                velk_base::target::Isa::X86_64,
                velk_types::types::Convention::GoAmd64
            ) | (
                velk_base::target::Isa::AArch64,
                velk_types::types::Convention::GoArm64
            )
        )
    {
        return None;
    }
    let Some(name) = image
        .functions
        .get(&address)
        .and_then(|function| function.name.as_deref())
    else {
        return None;
    };
    // Assembly helpers may use ABI0 even when the image uses register arguments.
    if matches!(
        name,
        "runtime.memmove"
            | "runtime.memclrNoHeapPointers"
            | "runtime.memequal"
            | "runtime.memhash"
            | "runtime.nanotime1"
            | "runtime.usleep"
            | "runtime.exit"
    ) {
        return None;
    }
    velk_prototypes::prototypes::runtime(name)
}

pub(super) fn apply_runtime_signature(ir: &mut FunctionIr, image: &Image) {
    let Some(prototype) = runtime(image, ir.addr) else {
        return;
    };
    let mut params = Vec::new();
    for (position, (register, ty)) in ir
        .convention
        .arguments()
        .iter()
        .zip(&prototype.params)
        .enumerate()
    {
        let mut param = ir
            .params
            .iter()
            .find(|param| param.index == *register)
            .cloned()
            .unwrap_or_else(|| velk_types::types::Param {
                index: *register,
                name: format!("a{position}"),
                ty: ty.clone(),
            });
        if !param.ty.is_pointer() || !velk_prototypes::prototypes::void_pointer(ty) {
            param.ty = ty.clone();
        }
        params.push(param);
    }
    ir.params = params;
    ir.ret_type = prototype.ret.clone();
}

pub(super) fn apply(ir: &mut FunctionIr, image: &Image) {
    if !image.go {
        return;
    }
    let types = image
        .go_types
        .get_or_init(|| velk_loader::loader::go::types::read(image));
    // Only a variable with exactly one definition can keep an allocation's type
    // throughout the function, including across branches and loops.
    let mut writes = HashMap::<u16, usize>::new();
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        for index in velk_ir::ir::visit::statement_registers(stmt).0 {
            *writes.entry(index).or_default() += 1;
        }
    }
    let mut layouts = BTreeMap::new();
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        let Stmt::Call {
            target: Some(target),
            args: Some(args),
            ..
        } = stmt
        else {
            continue;
        };
        if image
            .functions
            .get(target)
            .and_then(|function| function.name.as_deref())
            != Some("runtime.newobject")
        {
            continue;
        }
        let (Some(Expr::Const(descriptor)), Some(output)) =
            (args.first(), stmt.primary_call_output())
        else {
            continue;
        };
        if output.dest.width != 64 || writes.get(&output.dest.index) != Some(&1) {
            continue;
        }
        let Some(layout) = types.layout(image, *descriptor) else {
            continue;
        };
        if matches!(
            layout.definition.name.as_str(),
            "struct go_string" | "struct go_slice" | "struct go_iface"
        ) && !ir
            .blocks
            .iter()
            .flat_map(|block| &block.stmts)
            .any(|stmt| shape_access(stmt, output.dest.index, layout.definition.size))
        {
            continue;
        }
        if matches!(
            layout.definition.name.as_str(),
            "struct go_string" | "struct go_slice" | "struct go_iface"
        ) && ir.blocks.iter().flat_map(|block| &block.stmts).any(|stmt| {
            let Stmt::Store {
                addr,
                value,
                width: 8,
                ..
            } = stmt
            else {
                return false;
            };
            let offset = match addr {
                Expr::Reg { index, width: 64 } if *index == output.dest.index => 0,
                Expr::Bin {
                    op: velk_ir::ir::BinOp::Add,
                    lhs,
                    rhs,
                } => match (lhs.as_ref(), rhs.as_ref()) {
                    (Expr::Reg { index, width: 64 }, Expr::Const(offset))
                    | (Expr::Const(offset), Expr::Reg { index, width: 64 })
                        if *index == output.dest.index =>
                    {
                        *offset
                    }
                    _ => return false,
                },
                _ => return false,
            };
            if offset != 0 && !(layout.definition.name == "struct go_iface" && offset == 8) {
                return false;
            }
            match value {
                Expr::Const(0) => false,
                Expr::Reg { index, width: 64 } => !ir
                    .value_types
                    .get(index)
                    .or_else(|| {
                        ir.params
                            .iter()
                            .find(|param| param.index == *index)
                            .map(|param| &param.ty)
                    })
                    .is_some_and(CType::is_pointer),
                _ => true,
            }
        }) {
            continue;
        }
        let ty = CType::pointer_to(CType::Named(layout.definition.name.clone()));
        if matches!(
            layout.definition.name.as_str(),
            "struct go_string" | "struct go_slice" | "struct go_iface"
        ) {
            for structure in &mut ir.structures {
                structure
                    .elements
                    .retain(|index| *index != output.dest.index);
            }
        }
        ir.value_types.insert(output.dest.index, ty);
        ir.pointer_values.push(output.dest.index);
        layouts.insert(*descriptor, layout);
    }
    let mut added = std::collections::HashSet::new();
    for layout in layouts.into_values() {
        if !added.insert(layout.definition.name.clone()) {
            continue;
        }
        ir.members.extend(layout.members);
        if !ir
            .definitions
            .iter()
            .any(|definition| definition.name == layout.definition.name)
        {
            ir.definitions.push(layout.definition);
        }
    }
    if ir
        .definitions
        .iter()
        .any(|definition| definition.name.starts_with("struct go_"))
    {
        for definition in velk_loader::loader::go::types::shapes() {
            if !ir
                .definitions
                .iter()
                .any(|existing| existing.name == definition.name)
            {
                ir.definitions.push(definition);
            }
        }
    }
}

fn shape_access(stmt: &Stmt, register: u16, size: u64) -> bool {
    fn address(expr: &Expr, register: u16, size: u64) -> bool {
        let offset = match expr {
            Expr::Reg { index, width: 64 } if *index == register => 0,
            Expr::Bin {
                op: velk_ir::ir::BinOp::Add,
                lhs,
                rhs,
            } => match (lhs.as_ref(), rhs.as_ref()) {
                (Expr::Reg { index, width: 64 }, Expr::Const(offset))
                | (Expr::Const(offset), Expr::Reg { index, width: 64 })
                    if *index == register =>
                {
                    *offset
                }
                _ => return false,
            },
            _ => return false,
        };
        offset % 8 == 0 && offset < size
    }
    fn loads(expr: &Expr, register: u16, size: u64) -> bool {
        if let Expr::Load { addr, width: 8, .. } = expr
            && address(addr, register, size)
        {
            return true;
        }
        velk_ir::ir::visit::children(expr)
            .into_iter()
            .any(|child| loads(child, register, size))
    }
    match stmt {
        Stmt::Store {
            addr, value, width, ..
        } => {
            (*width == 8 && address(addr, register, size))
                || loads(addr, register, size)
                || loads(value, register, size)
        }
        Stmt::Assign { value, .. } | Stmt::Ret { value, .. } => loads(value, register, size),
        Stmt::Brif { lhs, rhs, .. } => loads(lhs, register, size) || loads(rhs, register, size),
        Stmt::BrIndirect { target, .. } => loads(target, register, size),
        Stmt::Switch { index, .. } => loads(index, register, size),
        Stmt::Machine { inputs, .. } => inputs.iter().any(|expr| loads(expr, register, size)),
        Stmt::Call { through, args, .. } => through
            .iter()
            .chain(args.iter().flatten())
            .any(|expr| loads(expr, register, size)),
        _ => false,
    }
}

#[cfg(test)]
mod tests;
