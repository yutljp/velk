//! The arguments of a variadic call, counted from its format string.

use velk_ir::ir::{Expr, Stmt};
use velk_types::types::Convention;

use crate::lift::{Summaries, arguments};

/// Gives a call to a function that names `named` arguments and takes
/// further ones as many as the format at `address` asks for.
pub(super) fn count_from_format(
    image: &velk_loader::loader::Image,
    made: &mut Stmt,
    named: usize,
    address: Option<u32>,
) {
    if let Some(address) = address
        && let Some(format) = crate::ssa::c_string(image, u64::from(address))
        && let Stmt::Call { kind, args, .. } = made
    {
        let (words, skipped) = crate::analysis::variadic::o32_argument_words(&format, named);
        *args = arguments(
            *kind,
            Convention::O32,
            image.isa,
            Some(words.min(4)),
            words.saturating_sub(4),
        );
        if let Some(args) = args {
            for word in skipped.into_iter().rev() {
                args.remove(word);
            }
        }
    }
}

/// Gives a direct call, made after the block was lifted, the arguments its
/// format asks for, where the statements before it in the block set the
/// format's address whole.
pub(crate) fn count_from_block_format(
    image: &velk_loader::loader::Image,
    summaries: Summaries<'_>,
    before: &[Stmt],
    made: &mut Stmt,
) {
    let Stmt::Call {
        target: Some(target),
        convention: Convention::O32,
        ..
    } = made
    else {
        return;
    };
    let named = usize::from(summaries(*target).further_from);
    if !(1..=4).contains(&named) {
        return;
    }
    let register = Convention::O32.arguments()[named - 1];
    let format = before.iter().fold(None, |held, stmt| match stmt {
        Stmt::Assign {
            dest,
            value: Expr::Const(value),
            ..
        } if dest.index == register => u32::try_from(*value).ok(),
        other
            if velk_ir::ir::visit::statement_registers(other)
                .0
                .contains(&register) =>
        {
            None
        }
        _ => held,
    });
    count_from_format(image, made, named, format);
}

/// Gives a direct call the arguments its format asks for, where `held`
/// gives the address the format's register holds at the call.
pub(in crate::lift) fn count_format(
    image: &velk_loader::loader::Image,
    summaries: Summaries<'_>,
    made: &mut Stmt,
    held: impl Fn(u16) -> Option<u64>,
) {
    let Stmt::Call {
        target: Some(target),
        convention: Convention::O32,
        ..
    } = made
    else {
        return;
    };
    let named = usize::from(summaries(*target).further_from);
    if !(1..=4).contains(&named) {
        return;
    }
    let format = held(Convention::O32.arguments()[named - 1])
        .and_then(|address| u32::try_from(address).ok());
    count_from_format(image, made, named, format);
}
