//! A call printed as an expression: its callee and its arguments.

use super::{Ctx, Expr, FunctionIr, Stmt, identity_output, precision, results, return_type};

/// The expression that names the function a call reaches; `named_syscall`
/// is the system call a wrapper function stands for.
fn callee_expression(call: &Stmt, named_syscall: Option<&str>, ctx: &Ctx<'_>) -> String {
    if let Some(callee) = ctx.virtual_tables.callee(call, ctx) {
        return callee;
    }
    let Stmt::Call {
        target,
        through,
        convention,
        ..
    } = call
    else {
        unreachable!("a call expression requires a call");
    };
    let word_type = if velk_arch::arch::pointer_bytes(ctx.isa) == 4 {
        "uint32_t"
    } else {
        "uint64_t"
    };
    match (through, target) {
        _ if matches!(
            convention,
            velk_types::types::Convention::SyscallI386
                | velk_types::types::Convention::SyscallX86
                | velk_types::types::Convention::SyscallArm
                | velk_types::types::Convention::SyscallRiscv
                | velk_types::types::Convention::SyscallMips
        ) =>
        {
            named_syscall.map_or_else(|| "syscall".to_owned(), |name| format!("linux_{name}"))
        }
        (Some(Expr::Load { addr, width, .. }), _)
            if *width == velk_arch::arch::pointer_bytes(ctx.isa)
                && let Expr::Const(slot) = addr.as_ref()
                && let Some(name) = ctx.symbols.import_name(slot) =>
        {
            velk_types::types::sanitize(name)
        }
        (Some(through), _) => {
            let text = super::super::render_value(through, ctx);
            let returned = results(call, ctx)
                .map_or_else(|| word_type.to_owned(), super::super::results::type_name);
            if text.contains(char::is_whitespace) {
                format!("(({returned} (*)())({text}))")
            } else {
                format!("(({returned} (*)()){text})")
            }
        }
        (None, Some(target)) => ctx.symbols.function_name(*target),
        (None, None) => format!(
            "(({} (*)())(uintptr_t){}())",
            results(call, ctx)
                .map_or_else(|| word_type.to_owned(), super::super::results::type_name),
            ctx.call_outputs.dynamic_target
        ),
    }
}

/// The types of the function's own parameters in the order it declares
/// them, stack parameters at their positions and registers in between.
fn own_parameters(ir: &FunctionIr) -> Vec<&velk_types::types::CType> {
    let mut parameters = Vec::new();
    let mut registers = ir.params.iter();
    for position in 0..ir.params.len().saturating_add(ir.stack_params.len()) {
        if let Some(param) = ir
            .stack_params
            .iter()
            .find(|param| param.position == position)
        {
            parameters.push(&param.ty);
        } else if let Some(param) = registers.next() {
            parameters.push(&param.ty);
        }
    }
    parameters
}

/// Where an argument stands: the callee's name, the argument's position,
/// and whether the parameter types were recovered rather than declared.
struct ArgumentSite<'a> {
    callee: &'a str,
    position: usize,
    recovered: bool,
}

/// How `value` prints as the argument of a parameter of type `ty`; `None`
/// keeps the text it has without the parameter's type.
fn declared_argument(
    value: &Expr,
    ty: &velk_types::types::CType,
    site: &ArgumentSite<'_>,
    ctx: &Ctx<'_>,
) -> Option<String> {
    if site.recovered
        && let Some(precision) = precision(Some(ty))
    {
        return Some(super::super::expr::float_operand(
            value, precision, ctx, 0, false,
        ));
    }
    if site.recovered
        && ty.integer().is_some()
        && !matches!(value, Expr::Reg { index, .. } if ctx.go_word_types.contains_key(index))
        && (matches!(ty, velk_types::types::CType::Named(name) if matches!(name.as_str(), "_Bool" | "bool"))
            || !super::super::expr::print_value_at(value, ctx, 64, false).is_pointer())
    {
        return None;
    }
    if let Some((bits, signed)) = ty.integer()
        && !ty.is_pointer()
    {
        let declared = super::super::expr::Declared {
            bits,
            signed,
            param: false,
            integer: true,
        };
        return Some(super::super::expr::print_declared_value(value, ctx, Some(declared)).text);
    }
    let recovered_structure = ty.pointee_struct().is_some_and(|name| {
        ctx.ir
            .structures
            .iter()
            .any(|structure| structure.name == name)
    });
    let printed = super::super::expr::print_value_at(value, ctx, 64, false);
    // These buffers carry a separate byte count.
    if ty.to_string() == "const void *"
        && printed.is_pointer()
        && printed.text.starts_with('"')
        && matches!(
            (site.callee, site.position),
            (
                "runtime_printstring" | "runtime_throw" | "runtime_convTstring",
                0
            ) | ("runtime_mapaccess1_faststr", 2)
        )
    {
        return Some(printed.text);
    }
    let pointer = if recovered_structure && !printed.is_pointer() {
        "void *".to_owned()
    } else {
        ty.to_string()
    };
    Some(super::super::conformed(value, printed, Some(&pointer), ctx))
}

/// How `value` prints as the argument of a library function's parameter
/// of type `ty`; `retyped` says the type is not the one the function's
/// standard prototype gives the parameter.
fn prototype_argument(
    value: &Expr,
    ty: &velk_types::types::CType,
    retyped: bool,
    ctx: &Ctx<'_>,
) -> String {
    if let Some(precision) = precision(Some(ty)) {
        return super::super::expr::float_operand(value, precision, ctx, 0, false);
    }
    let pointer = ty.is_pointer().then(|| ty.to_string());
    // A newly typed pointer need not refer to a null-terminated byte string.
    let preserve_address = pointer.is_some()
        && retyped
        && matches!(value, Expr::Const(address) if ctx.strings.contains_key(address));
    let printed = if preserve_address {
        super::super::expr::print_address(value, ctx)
    } else {
        super::super::expr::print_value_at(value, ctx, 64, false)
    };
    super::super::conformed(value, printed, pointer.as_deref(), ctx)
}

/// The selector a message send passes as `argument`, read from its slot
/// directly or through the register that holds it.
fn selector<'a>(argument: Option<&Expr>, ctx: &'a Ctx<'_>) -> Option<&'a String> {
    let slot = match argument {
        Some(Expr::Load { addr, width: 8, .. }) => match addr.as_ref() {
            Expr::Const(slot) => Some(*slot),
            _ => None,
        },
        Some(Expr::Reg { index, width: 64 }) => ctx.call_outputs.selector_slots.get(index).copied(),
        _ => None,
    };
    slot.and_then(|slot| ctx.symbols.objc_selectors.get(&slot))
}

/// How many leading arguments remain when the trailing ones the caller
/// left unset are dropped.
fn set_arguments(values: &[Expr]) -> usize {
    let unset = |value: &Expr| {
        matches!(
            value,
            Expr::Apply {
                op: velk_ir::ir::Operation::Undefined,
                ..
            }
        )
    };
    values
        .iter()
        .rposition(|value| !unset(value))
        .map_or(0, |last| last + 1)
}

pub(in crate::render) fn expression(call: &Stmt, ctx: &Ctx<'_>) -> String {
    if let Some(expression) = super::super::com_calls::expression(call, ctx) {
        return expression;
    }
    let Stmt::Call {
        target,
        through,
        args,
        convention,
        ..
    } = call
    else {
        unreachable!("a call expression requires a call");
    };
    let unknown_arguments = args.is_none() && ctx.isa == velk_base::target::Isa::I386;
    let number = match args.as_ref().and_then(|values| values.first()) {
        Some(Expr::Const(number)) => {
            velk_prototypes::prototypes::syscalls::name(*convention, *number)
        }
        _ => None,
    };
    let values = args;
    let mut args: Vec<String> = args
        .iter()
        .flatten()
        .map(|arg| super::super::argument(arg, ctx))
        .collect();
    // The last arguments of a Go function that takes some in
    // floating-point registers are numbers, not their bits.
    if through.is_none()
        && let Some(floats) = target.and_then(|target| ctx.ir.callee_floats.get(&target))
        && let Some(values) = values
        && let Some(first) = values.len().checked_sub(*floats)
    {
        for (text, value) in args.iter_mut().zip(values).skip(first) {
            if let Some(precision) = super::super::stmt::value_precision(value, ctx) {
                *text = super::super::expr::float_operand(value, precision, ctx, 0, false);
            }
        }
    }
    let named_syscall = number.and_then(|name| match name {
        "read" | "write" => Some((name, 3)),
        "exit" | "exit_group" => Some((name, 1)),
        _ => None,
    });
    if let Some((_, count)) = named_syscall {
        args.remove(0);
        args.truncate(count);
    } else if let (Some(name), Some(first)) = (number, args.first_mut()) {
        *first = format!("{first} /* SYS_{name} */");
    }
    let callee = callee_expression(call, named_syscall.map(|(name, _)| name), ctx);
    let returns_used = call
        .call_outputs()
        .iter()
        .any(|output| ctx.call_outputs.used(call, output) && !identity_output(call, output, ctx));
    if !callee.contains(['(', ')', ' ', '*']) && !callee.starts_with("__builtin_") {
        ctx.taken.borrow_mut().insert(callee.clone());
        ctx.call_returns_used
            .borrow_mut()
            .entry(callee.clone())
            .and_modify(|seen| *seen |= returns_used)
            .or_insert(returns_used);
    }
    let semantic_name = if through.is_none() {
        target
            .and_then(|target| ctx.symbols.original_functions.get(&target))
            .map(|name| velk_types::types::sanitize(name))
    } else {
        None
    };
    let own = through.is_none() && *target == Some(ctx.ir.addr);
    if !unknown_arguments
        && through.is_none()
        && !target.is_some_and(|address| ctx.callee_signatures.contains_key(&address))
        && let Some(types) = target.and_then(|address| ctx.symbols.unused_parameters.get(&address))
    {
        while args.len() < types.params.len() {
            args.push("0".into());
        }
        if !types
            .params
            .iter()
            .any(velk_types::types::promoted_parameter)
        {
            return format!("{callee}({})", args.join(", "));
        }
    }
    let recovered_parameters = target
        .and_then(|address| ctx.symbols.unused_parameters.get(&address))
        .filter(|types| {
            types
                .params
                .iter()
                .any(velk_types::types::promoted_parameter)
        });
    let promoted_parameters =
        target.and_then(|address| ctx.symbols.function_parameters.get(&address));
    let virtual_signature = ctx.virtual_tables.signature(call, ctx);
    let parameters: Option<Vec<&velk_types::types::CType>> =
        if let Some(signature) = virtual_signature {
            Some(signature.params.iter().map(|(_, ty)| ty).collect())
        } else if own {
            if let Some(plan) = ctx.abi {
                Some(plan.params.iter().map(|(_, ty)| ty).collect())
            } else {
                Some(own_parameters(ctx.ir))
            }
        } else {
            target
                .and_then(|target| ctx.callee_signatures.get(&target))
                .map(|signature| signature.params.iter().map(|(_, ty)| ty).collect())
                .or_else(|| recovered_parameters.map(|types| types.params.iter().collect()))
                .or_else(|| promoted_parameters.map(|types| types.iter().collect()))
        };
    let recovered = virtual_signature.is_none()
        && !own
        && !target.is_some_and(|address| ctx.callee_signatures.contains_key(&address))
        && (recovered_parameters.is_some() || promoted_parameters.is_some());
    // A callee whose declaration is known takes each argument as the type
    // it declares: an integer converts to its parameter's width as C
    // converts it, and a pointer is passed as one.
    if (through.is_none() || virtual_signature.is_some())
        && let Some(parameters) = &parameters
        && parameters.len() == args.len()
    {
        let arguments = args.iter_mut().zip(values.iter().flatten()).zip(parameters);
        for (position, ((text, value), ty)) in arguments.enumerate() {
            let site = ArgumentSite {
                callee: semantic_name.as_deref().unwrap_or(&callee),
                position,
                recovered,
            };
            if let Some(argument) = declared_argument(value, ty, &site, ctx) {
                *text = argument;
            }
        }
    } else if let Some(prototype) = ctx.symbols.library_prototypes.get(&callee).or_else(|| {
        velk_prototypes::prototypes::of(
            semantic_name.as_deref().unwrap_or(&callee),
            ctx.symbols.target_format == Some(velk_base::target::Format::MachO),
        )
    }) {
        let fallback = velk_prototypes::prototypes::of(
            semantic_name.as_deref().unwrap_or(&callee),
            ctx.symbols.target_format == Some(velk_base::target::Format::MachO),
        );
        for (index, ((text, value), ty)) in args
            .iter_mut()
            .zip(values.iter().flatten())
            .zip(&prototype.params)
            .enumerate()
        {
            let retyped = ctx.symbols.library_prototypes.contains_key(&callee)
                && fallback.and_then(|prototype| prototype.params.get(index)) != Some(ty);
            *text = prototype_argument(value, ty, retyped, ctx);
        }
    }
    // Recovered va_list storage has a different C type from the header's
    // compiler-internal array element. The object address is unchanged.
    if callee == "vprintf"
        && ctx
            .symbols
            .library_prototypes
            .get(&callee)
            .is_some_and(|prototype| {
                matches!(prototype.params.get(1), Some(velk_types::types::CType::Pointer(target))
                if target.as_ref() == &velk_types::types::CType::Void)
            })
        && let Some((text, value)) = args
            .get_mut(1)
            .zip(values.as_ref().and_then(|values| values.get(1)))
        && super::super::naming::pointer_target(value, ctx) != Some(velk_types::types::CType::Void)
        && !text.starts_with("(void *)")
    {
        *text = format!("(void *)({text})");
    }
    if callee == "objc_msgSend"
        && let Some(selector) = selector(values.as_ref().and_then(|args| args.get(1)), ctx)
        && let Some(text) = args.get_mut(1)
    {
        *text = format!("{text} /* @selector({selector}) */");
    }
    let prototype = ctx.symbols.library_prototypes.get(&callee).or_else(|| {
        velk_prototypes::prototypes::of(
            semantic_name.as_deref().unwrap_or(&callee),
            ctx.symbols.target_format == Some(velk_base::target::Format::MachO),
        )
        .filter(|prototype| {
            return_type(call, ctx) == Some(&prototype.ret)
                || (return_type(call, ctx).is_none() && !returns_used)
        })
    });
    let unmatched = if unknown_arguments {
        Some(return_type(call, ctx).unwrap_or(&velk_types::types::CType::U64))
    } else if own
        && parameters
            .as_ref()
            .is_some_and(|params| params.len() != args.len())
    {
        Some(&ctx.ir.ret_type)
    } else if let Some(prototype) = prototype
        && (args.len() < prototype.params.len()
            || (!prototype.variadic && args.len() != prototype.params.len()))
    {
        Some(&prototype.ret)
    } else {
        None
    };
    let callee = if let Some(ret) = unmatched {
        let pointer = super::super::declaration(ret, "(*)()");
        format!("/* unresolved call signature */ (({pointer}){callee})")
    } else {
        callee
    };
    if unknown_arguments {
        return format!("/* unknown call arguments */ {callee}()");
    }
    // Where nothing declares how many arguments the callee takes, the
    // last registers the caller left unset pass none.
    if parameters.is_none()
        && !own
        && through.is_none()
        && let Some(values) = values
        && values.len() == args.len()
    {
        args.truncate(set_arguments(values));
    }
    // The arguments in the order the callee declares its parameters.
    if recovered
        && let Some(order) = target.and_then(|address| ctx.symbols.function_orders.get(&address))
        && order.len() == args.len()
        && order.iter().all(|argument| *argument < args.len())
    {
        args = order
            .iter()
            .map(|argument| args[*argument].clone())
            .collect();
    }
    format!("{callee}({})", args.join(", "))
}
