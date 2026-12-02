#![cfg_attr(not(test), deny(clippy::missing_assert_message))]
#[cfg(test)]
extern crate self as velk;

pub use velk_analysis::analysis;
pub use velk_base::addr;
pub mod api_hashes;
pub use velk_arch::arch;
pub mod card;
pub mod compare;
pub(crate) use velk_base::deadline;
pub mod disasm;
pub use velk_base::error;
pub use velk_eval::emulation;
pub use velk_eval::eval;
pub mod iocs;
pub use velk_analysis::lift;
pub use velk_ir::ir;
pub use velk_loader::loader;
pub use velk_loader::memory;

pub mod mcp;
pub use velk_analysis::passes;
pub(crate) use velk_base::parallel;
pub use velk_program::program;
pub mod project;
pub use velk_prototypes::prototypes;
pub use velk_render::render;
pub mod script;
pub mod serve;
pub mod service;
pub use velk_sigs::sigs;
pub mod similar;
pub use velk_analysis::ssa;
pub mod string_decoding;
pub use velk_base::target;
pub(crate) use velk_base::timing;
pub use velk_eval::symbolic;
pub use velk_eval::unpack;
pub(crate) use velk_loader::tables;
#[cfg(feature = "validate")]
pub use velk_smt::smt::validate;
pub use velk_types::types;
pub mod xrefs;
