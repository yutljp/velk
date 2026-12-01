//! What is inferred of the 64-bit values that 32-bit code passes in two
//! words.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, OnceLock};

use crate::types::CType;

/// The parameter and result types inferred for a function.
#[derive(Clone)]
pub(crate) struct Declaration {
    pub(crate) params: Vec<CType>,
    pub(crate) ret: Option<CType>,
}

impl fmt::Debug for Declaration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Preserve the tuple formatting exposed by Image's debug output.
        fmt::Debug::fmt(&(&self.params, &self.ret), f)
    }
}

/// What the calls of a function show of its argument words.
#[derive(Debug, Default)]
pub(crate) struct CallEvidence {
    pub(crate) pairs: u64,
    pub(crate) high_result: bool,
    pub(crate) sources: [Vec<u64>; 16],
}

#[derive(Debug, Default)]
pub(crate) struct Cache {
    /// By function start, size and depth of inference.
    pub(crate) types: Mutex<HashMap<(u64, u64, u8), Option<Declaration>>>,
    /// By callee.
    pub(crate) callers: OnceLock<HashMap<u64, CallEvidence>>,
}
