//! What is inferred of the 64-bit values that 32-bit code passes in two
//! words.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, OnceLock};

use velk_types::types::CType;

/// The parameter and result types inferred for a function.
#[derive(Clone)]
pub struct Declaration {
    pub params: Vec<CType>,
    pub ret: Option<CType>,
}

impl fmt::Debug for Declaration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Preserve the tuple formatting exposed by Image's debug output.
        fmt::Debug::fmt(&(&self.params, &self.ret), f)
    }
}

/// What the calls of a function show of its argument words.
#[derive(Debug, Default)]
pub struct CallEvidence {
    pub pairs: u64,
    pub high_result: bool,
    pub sources: [Vec<u64>; 16],
}

#[derive(Debug, Default)]
pub struct Cache {
    /// By function start, size and depth of inference.
    pub types: Mutex<HashMap<(u64, u64, u8), Option<Declaration>>>,
    /// By callee.
    pub callers: OnceLock<HashMap<u64, CallEvidence>>,
}
