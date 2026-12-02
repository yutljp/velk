//! What matching a function against library signatures found.

use serde::{Deserialize, Serialize};

/// One name and the set supplying its full-body signature.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Candidate {
    /// Name recorded in the library's symbol table.
    pub name: String,
    /// Built-in set identifier, or the user database's source files.
    pub set: String,
}

/// Strength of the evidence within the available signature sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Certainty {
    /// A unique name, exact normalized body, and confirmed direct destinations.
    Exact,
    /// More than one name has the same confirmed normalized body.
    Ambiguous,
    /// Body bytes agree, but destinations or uniqueness could not be confirmed.
    Unconfirmed,
}

/// Library candidates; only exact matches may supply a recovered name.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    /// Names with identical normalized instruction bodies.
    pub candidates: Vec<Candidate>,
    /// Whether all required checks succeeded.
    pub certainty: Certainty,
}
