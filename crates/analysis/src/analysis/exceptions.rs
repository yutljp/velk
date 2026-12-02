//! Landing pads of a function and the values they receive.

use std::collections::HashSet;

/// The addresses inside `extent` where an exception may resume: each landing
/// pad, and the end of each call range that leads to one.
pub(super) fn exception_starts(
    landing_pads: &[(u64, Vec<(u64, u64)>)],
    extent: std::ops::Range<u64>,
) -> HashSet<u64> {
    landing_pads
        .iter()
        .flat_map(|(_, sites)| sites.iter().map(|(_, end)| *end))
        .chain(landing_pads.iter().map(|(pad, _)| *pad))
        .filter(|address| extent.contains(address))
        .collect()
}

/// A landing pad receives the exception in the return register and the
/// handler selector in the next: its reads of them before writing them read
/// those.
pub(super) fn receive_exceptions(
    blocks: &mut [velk_ir::ir::Block],
    pads: &HashSet<u64>,
    isa: velk_base::target::Isa,
) {
    let (exception, selector) = match isa {
        velk_base::target::Isa::I386 | velk_base::target::Isa::X86_64 => (0, 2),
        velk_base::target::Isa::AArch64 | velk_base::target::Isa::RiscV64 => (0, 1),
        velk_base::target::Isa::Mips32 => (2, 3),
        velk_base::target::Isa::Arm32 | velk_base::target::Isa::Unsupported => return,
    };
    for block in blocks
        .iter_mut()
        .filter(|block| pads.contains(&block.start))
    {
        let mut received = vec![
            (
                exception,
                velk_ir::ir::Expr::reg(velk_ir::ir::EXCEPTION, 64),
            ),
            (selector, velk_ir::ir::Expr::reg(velk_ir::ir::SELECTOR, 64)),
        ];
        for stmt in &mut block.stmts {
            velk_ir::ir::visit::replace_reads(stmt, &received);
            let written = velk_ir::ir::visit::statement_registers(stmt).0;
            received.retain(|(register, _)| !written.contains(register));
            if received.is_empty() {
                break;
            }
        }
    }
}
