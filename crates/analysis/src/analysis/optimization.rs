//! Optimization scheduling before and after variable splitting and type recovery.

use std::collections::HashSet;
use std::time::Instant;
use velk_program::program::Program;
use velk_prototypes::prototypes;

use crate::passes;
use velk_base::deadline::passed;
use velk_base::error::Error;
use velk_ir::ir::{FunctionIr, Stmt};

use super::{
    Analysis, Lifted, apply_call_return, constant_spills, drop_dead_constant_reads,
    drop_folded_away, drop_stack_protector, drop_unread_indirect_result, go_types,
    name_indirect_result, refs, set_up_arguments, structures, summary, typing, variadic,
};

pub(super) fn optimize(
    program: &Program,
    lifted: Lifted,
    deadline: Option<Instant>,
) -> Result<Analysis, Error> {
    let image = &program.image;
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    let Lifted {
        mut ir,
        has_jump_tables,
        types,
    } = lifted;
    if ir.isa == velk_base::target::Isa::I386 {
        passes::checked("analysis::com::recover_i386", &mut ir, |ir| {
            super::com::recover_i386(ir, image, types.as_ref())
        });
        passes::checked("ssa::count_variadic_arguments", &mut ir, |ir| {
            crate::ssa::count_variadic_arguments(ir, image)
        });
        passes::frame_slots::settle_i386(&mut ir);
    } else if ir.isa == velk_base::target::Isa::Arm32 {
        passes::frame_slots::settle(&mut ir);
    }
    let declared_return = types.as_ref().is_some_and(|types| types.ret.is_some())
        || go_types::runtime(image, ir.addr).is_some();
    let narrow_return = |target| summary::summary(program, target).narrow_return;
    let called = callees(&ir, program);
    let uniform_32 = passes::checked_assuming(
        "passes::widths::specialize_widths",
        &mut ir,
        &called,
        |ir| passes::widths::specialize_widths(ir, &narrow_return),
    );
    // Before the stack adjustments a call reads unseen, such as the push
    // of an argument, are dropped as dead.
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    if ir.isa != velk_base::target::Isa::I386 {
        passes::checked("ssa::count_variadic_arguments", &mut ir, |ir| {
            crate::ssa::count_variadic_arguments(ir, image)
        });
    }
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    crate::ssa::undefine_clobbered_reads(&mut ir);
    let reached = velk_ir::ir::cfg::reached(&ir);
    let mut simplification =
        match cleanup_before_split(&mut ir, program, has_jump_tables, &reached, deadline) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
    // Guessed register arguments do not bound a callee's stack arguments.
    // Calls that save execution state can also reach the frame implicitly.
    let promote_slots = ir.blocks.iter().flat_map(|block| &block.stmts).all(|stmt| {
        let Stmt::Call {
            kind,
            target,
            through,
            args,
            ..
        } = stmt
        else {
            return true;
        };
        if *kind == velk_types::types::CallKind::Syscall {
            return true;
        }
        if args.is_none() {
            return false;
        }
        let name = target
            .and_then(|target| image.functions.get(&target))
            .and_then(|function| function.name.as_deref())
            .or_else(|| match through {
                Some(through) => velk_prototypes::prototypes::import_name(image, through),
                None => None,
            });
        !name.is_some_and(|name| {
            matches!(
                name.trim_start_matches('_'),
                "setjmp"
                    | "sigsetjmp"
                    | "longjmp"
                    | "siglongjmp"
                    | "longjmp_chk"
                    | "savectx"
                    | "getcontext"
                    | "swapcontext"
            )
        })
    });
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::checked("analysis::set_up_arguments", &mut ir, |ir| {
        set_up_arguments(ir, types.as_ref())
    });
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::dce::dce(&mut ir);
    // Every general register becomes the variables it holds, apart from the
    // stack pointer, and the frame pointer while it addresses the frame.
    // So do the vector registers, each half on its own, and the registers
    // the lifter keeps flag operands and exchanged values in.
    let sp = velk_arch::arch::stack_pointer(ir.isa);
    let fp = velk_arch::arch::frame_pointer(ir.isa);
    let addresses_frame = ir
        .blocks
        .iter()
        .flat_map(|block| &block.stmts)
        .any(|stmt| match stmt {
            Stmt::Assign { dest, value, .. } if dest.index == fp => {
                let mut read = HashSet::new();
                velk_ir::ir::visit::collect_reads(value, &mut read);
                read.contains(&sp)
            }
            _ => false,
        });
    let word_temporaries: &[u16] = if matches!(
        ir.isa,
        velk_base::target::Isa::I386
            | velk_base::target::Isa::Arm32
            | velk_base::target::Isa::Mips32
    ) {
        &crate::lift::pairs32::TEMPORARIES
    } else {
        &[]
    };
    let general: Vec<u16> = match ir.isa {
        velk_base::target::Isa::AArch64 | velk_base::target::Isa::RiscV64 => {
            (0..=30).collect::<Vec<u16>>()
        }
        // The general registers, then HI and LO, and the condition flags.
        velk_base::target::Isa::Mips32 => (0..=32)
            .chain(velk_arch::arch::mips32::FLAG0..velk_arch::arch::mips32::FLAG0 + 8)
            .collect(),
        _ => (0..16).collect(),
    }
    .into_iter()
    .filter(|register| *register != sp && (*register != fp || !addresses_frame))
    .chain(
        velk_arch::arch::machine_registers()
            .filter(|register| velk_arch::arch::vector_half(ir.isa, *register).is_some()),
    )
    .chain(velk_ir::ir::FLAG_OPERANDS)
    .chain(velk_ir::ir::FLAG_CARRIED)
    .chain([velk_ir::ir::EXCHANGE, velk_ir::ir::SWITCH_INDEX])
    .chain(word_temporaries.iter().copied())
    .collect();
    // Bits no read looks at go first, so the variables they tied split apart;
    // a narrow return reads fewer of them.
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::checked(
        "analysis::typing::apply_partial_return",
        &mut ir,
        typing::apply_partial_return,
    );
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    crate::ssa::narrow_partial_writes(&mut ir);
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    let called = callees(&ir, program);
    passes::checked_assuming(
        "analysis::drop_unread_indirect_result",
        &mut ir,
        &called,
        |ir| drop_unread_indirect_result(ir, program),
    );
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    let called = callees(&ir, program);
    passes::checked_assuming("ssa::split_variables", &mut ir, &called, |ir| {
        crate::ssa::split_variables(ir, &general)
    });
    let frame_slot_promotion = if promote_slots {
        FrameSlotPromotion::Allowed
    } else {
        FrameSlotPromotion::Blocked
    };
    if let Err(error) =
        cleanup_after_split(&mut ir, has_jump_tables, frame_slot_promotion, deadline)
    {
        return Err(error);
    }
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    if velk_arch::arch::extends_words(ir.isa) {
        passes::checked("passes::widths::narrow_extended_words", &mut ir, |ir| {
            passes::widths::narrow_extended_words(ir);
        });
    }
    passes::checked("analysis::typing::apply_width_types", &mut ir, |ir| {
        typing::apply_width_types(ir, &uniform_32)
    });
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::checked("analysis::typing::apply_void_return", &mut ir, |ir| {
        typing::apply_void_return(ir)
    });
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::checked(
        "analysis::typing::apply_partial_return",
        &mut ir,
        typing::apply_partial_return,
    );
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::checked("analysis::apply_call_return", &mut ir, |ir| {
        apply_call_return(ir, program)
    });
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    let inferred = if types.is_none() {
        crate::lift::pairs32::definition_types(program, ir.addr)
    } else {
        None
    };
    let inferred_parameters = if types.is_none() && inferred.is_none() {
        crate::lift::pairs32::inference::parameters(program, ir.addr)
    } else {
        None
    };
    passes::checked("analysis::typing::apply_dwarf_types", &mut ir, |ir| {
        typing::apply_dwarf_types(types, ir)
    });
    passes::checked(
        "analysis::go_types::apply_runtime_signature",
        &mut ir,
        |ir| go_types::apply_runtime_signature(ir, image),
    );
    if let Some((params, ret)) = inferred {
        passes::checked("analysis::pairs32::place_inferred", &mut ir, |ir| {
            super::pairs32::place_inferred(params, ret, ir)
        });
    } else if let Some(params) = inferred_parameters {
        passes::checked(
            "analysis::pairs32::place_inferred_parameters",
            &mut ir,
            |ir| super::pairs32::place_inferred_parameters(params, ir),
        );
    }
    if let Err(error) = cleanup_after_types(&mut ir, deadline) {
        return Err(error);
    }
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::checked("analysis::name_indirect_result", &mut ir, |ir| {
        name_indirect_result(ir)
    });
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::checked("analysis::structures::recover", &mut ir, |ir| {
        structures::recover(ir)
    });
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    if !declared_return {
        passes::checked(
            "analysis::typing::apply_pointer_return_with",
            &mut ir,
            |ir| typing::apply_pointer_return_with(ir, &|stmt| prototypes::called(image, stmt)),
        );
    }
    // It returns the pointer it wrote the result through.
    if !declared_return
        && ir.declared_signature.is_none()
        && let Some(result) = ir.params.iter().find(|param| param.name == "result")
    {
        ir.ret_type = result.ty.clone();
    }
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::checked("lift::fold_literals", &mut ir, |ir| {
        crate::lift::fold_literals(ir, image)
    });
    if ir.isa == velk_base::target::Isa::Mips32 {
        passes::checked("lift::mips32::fold_fixed_entries", &mut ir, |ir| {
            crate::lift::mips32::fold_fixed_entries(ir, image)
        });
    }
    let mut references = refs::collect(&ir, program);
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::frame_slots::settle(&mut ir);
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::checked("analysis::drop_stack_protector", &mut ir, |ir| {
        drop_stack_protector(ir, image)
    });
    // Settling simplifies again, which can leave a table read unused.
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::checked("analysis::drop_dead_constant_reads", &mut ir, |ir| {
        drop_dead_constant_reads(ir, image)
    });
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    crate::ssa::take_results_directly(&mut ir);
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::read_once::fold_values_read_once(&mut ir);
    // Folding the last frame loads can leave their stores unused.
    let plain_frame_stores = ir.blocks.iter().flat_map(|block| &block.stmts).all(|stmt| {
        let Stmt::Store {
            addr, value, width, ..
        } = stmt
        else {
            return true;
        };
        matches!(
            value,
            velk_ir::ir::Expr::Reg { .. } | velk_ir::ir::Expr::Const(_)
        ) && matches!(width, 1 | 2 | 4 | 8)
            && passes::memory::private_address(addr, *width, sp)
            && passes::frame_slots::frame_slot(addr, 0, sp)
                .is_some_and(|slot| slot >= ir.frame_bottom)
    });
    if passes::memory::fixed_private_frame(&ir, sp)
        && !ir.blocks.iter().any(velk_ir::ir::cfg::opaque)
        && plain_frame_stores
    {
        passes::frame::drop_dead_frame_stores(&mut ir);
    }
    // A variable passed where a callee takes a pointer holds one.
    let mut pointer_values = Vec::new();
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        if stmt.has_declared_call() {
            continue;
        }
        if let Stmt::Call {
            target: Some(target),
            args: Some(args),
            ..
        } = stmt
        {
            let pointers = summary::summary(program, *target).pointers;
            let first_arguments = args.iter().enumerate().take(32);
            for (position, arg) in first_arguments {
                if pointers & 1 << position != 0
                    && let velk_ir::ir::Expr::Reg { index, width: 64 } = arg
                    && *index >= velk_ir::ir::VARIABLE_BASE
                {
                    pointer_values.push(*index);
                }
            }
        }
    }
    ir.pointer_values = pointer_values;
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::checked("analysis::typing::apply_prototypes", &mut ir, |ir| {
        typing::apply_prototypes(ir, image)
    });
    passes::checked("analysis::pairs32::type_temporaries", &mut ir, |ir| {
        super::pairs32::type_temporaries(ir)
    });
    passes::checked("prototypes::apply_records", &mut ir, |ir| {
        prototypes::apply_records(ir, image)
    });
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::checked("analysis::variadic::mark_variadic", &mut ir, |ir| {
        variadic::mark_variadic(ir)
    });
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::checked("passes::coalesce::reuse_pointers", &mut ir, |ir| {
        passes::coalesce::reuse_pointers(ir)
    });
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::checked("analysis::go_types::apply", &mut ir, |ir| {
        go_types::apply(ir, image)
    });
    let changes = passes::deobfuscation::simplify(&mut ir);
    if changes.simplified {
        references = refs::collect(&ir, program);
    }
    simplification.add(changes);
    ir.callee_signatures = crate::analysis::calls::printable_signatures(program, &ir);
    ir.callee_results = crate::analysis::results::callee_results(program, &ir);
    ir.callee_float_returns = crate::analysis::results::callee_float_returns(program, &ir);
    if image.go {
        ir.listed_callees = ir
            .blocks
            .iter()
            .flat_map(|block| &block.stmts)
            .filter_map(|stmt| match stmt {
                velk_ir::ir::Stmt::Call {
                    target: Some(target),
                    through: None,
                    ..
                } => Some(*target),
                _ => None,
            })
            .filter(|target| velk_loader::loader::go::argument_registers(image, *target).is_some())
            .collect();
        ir.callee_floats = ir
            .blocks
            .iter()
            .flat_map(|block| &block.stmts)
            .filter_map(|stmt| match stmt {
                velk_ir::ir::Stmt::Call {
                    target: Some(target),
                    through: None,
                    floats_named: true,
                    convention,
                    ..
                } if convention.go_registers() => Some(*target),
                _ => None,
            })
            .filter_map(|target| {
                crate::analysis::summary::summary(program, target)
                    .floats
                    .filter(|floats| *floats > 0)
                    .map(|floats| (target, floats))
            })
            .collect();
    }
    Ok(Analysis {
        callee_parameters: Default::default(),
        callee_orders: Default::default(),
        unused_parameters: Default::default(),
        import_parameters: Default::default(),
        ir,
        references,
        simplification,
    })
}

fn cleanup_before_split(
    ir: &mut FunctionIr,
    program: &Program,
    has_jump_tables: bool,
    reached: &HashSet<u64>,
    deadline: Option<Instant>,
) -> Result<passes::deobfuscation::Simplification, Error> {
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    let changes = passes::optimize(ir, has_jump_tables);
    passes::checked("analysis::constant_spills::forward", ir, |ir| {
        constant_spills::forward(ir, program)
    });
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::checked("analysis::drop_folded_away", ir, |ir| {
        drop_folded_away(ir, reached)
    });
    Ok(changes)
}

enum FrameSlotPromotion {
    Allowed,
    Blocked,
}

fn cleanup_after_split(
    ir: &mut FunctionIr,
    has_jump_tables: bool,
    frame_slot_promotion: FrameSlotPromotion,
    deadline: Option<Instant>,
) -> Result<(), Error> {
    // The new variables leave copies between them to fold away, and values
    // spilled across calls that now survive them in their variables.
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::copies::copy_propagate_guarded(ir);
    if !has_jump_tables {
        if let Err(error) = passed(deadline) {
            return Err(error);
        }
        passes::memory::forward_stored_values(ir);
        if let Err(error) = passed(deadline) {
            return Err(error);
        }
        passes::memory::forward_spilled_variables(ir);
        if matches!(frame_slot_promotion, FrameSlotPromotion::Allowed) {
            passes::memory::promote_frame_slots(ir);
        }
    }
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::dce::dce(ir);
    Ok(())
}

fn cleanup_after_types(ir: &mut FunctionIr, deadline: Option<Instant>) -> Result<(), Error> {
    // A narrower return reads fewer bits, which may leave more of a
    // partial write unread.
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    crate::ssa::narrow_partial_writes(ir);
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::copies::copy_propagate_guarded(ir);
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::simplify::simplify(ir);
    // With the variables split, what they hold narrows again.
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    crate::ssa::ranges::simplify(ir);
    // Simplifying can fold a variable's value into its readers.
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::dce::dce(ir);
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    passes::coalesce::coalesce_copies(ir);
    Ok(())
}

/// What the summaries say of the callees `ir` calls directly, for the
/// rewrite validation of a pass that relies on them.
fn callees(ir: &FunctionIr, program: &Program) -> passes::Callees {
    let mut callees = passes::Callees::default();
    if !cfg!(feature = "validate") {
        return callees;
    }
    for stmt in ir.blocks.iter().flat_map(|block| &block.stmts) {
        if let Stmt::Call {
            target: Some(target),
            ..
        } = stmt
        {
            let summary = summary::summary(program, *target);
            if summary.narrow_return {
                callees.narrow_results.push(*target);
            }
            if !summary.indirect_result {
                callees.without_result_address.push(*target);
            }
        }
    }
    callees
}
