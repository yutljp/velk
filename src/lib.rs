#![cfg_attr(not(test), deny(clippy::missing_assert_message))]
#[cfg(test)]
extern crate self as vlk;

pub use vlk_analysis::analysis;
pub use vlk_base::addr;
pub mod api_hashes;
pub use vlk_arch::arch;
pub mod card;
pub mod compare;
pub(crate) use vlk_base::deadline;
pub mod disasm;
pub use vlk_base::error;
pub use vlk_eval::emulation;
pub use vlk_eval::eval;
pub mod iocs;
pub use vlk_analysis::lift;
pub use vlk_ir::ir;
pub use vlk_loader::loader;
pub use vlk_loader::memory;

pub mod mcp;
pub use vlk_analysis::passes;
pub(crate) use vlk_base::parallel;
pub use vlk_program::program;
pub mod project;
pub use vlk_prototypes::prototypes;
pub use vlk_render::render;
pub mod script;
pub mod serve;
pub mod service;
pub use vlk_sigs::sigs;
pub mod similar;
pub use vlk_analysis::ssa;
pub mod string_decoding;
pub use vlk_base::target;
pub(crate) use vlk_base::timing;
pub use vlk_eval::symbolic;
pub use vlk_eval::unpack;
pub(crate) use vlk_loader::tables;
#[cfg(feature = "validate")]
pub use vlk_smt::smt::validate;
pub use vlk_types::types;
pub mod xrefs;
