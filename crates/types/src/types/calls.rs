//! What a callee's debug-information declaration says of a call: the
//! types it names and where the call passes each parameter and result.
// Calls are not yet given these records outside tests.
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Debug call records are currently consumed only by tests."
    )
)]

use std::collections::BTreeMap;
use std::sync::Arc;

use super::abi::TypeLayout;
use super::{AbiIssue, CType, Convention, DeclaredSignature, Definition};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TypeSource {
    pub unit: u64,
    pub die: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionSource {
    pub function: TypeSource,
    pub parameters: Vec<Option<TypeSource>>,
    pub result: Option<TypeSource>,
}

#[derive(Debug)]
pub struct CallType {
    pub tag: u16,
    pub name: Option<String>,
    pub spelling: Option<CType>,
    pub size: Option<u64>,
    pub encoding: Option<u16>,
    pub layout: Result<TypeLayout, AbiIssue>,
    pub dimensions: Vec<u64>,
    pub enumerators: Vec<(String, i128)>,
    pub references: Vec<TypeSource>,
    pub members: Vec<(Option<String>, TypeSource)>,
    pub complete: bool,
    pub pointer: bool,
    pub aggregate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallMember {
    Field {
        name: String,
        ty: TypeSource,
        offset: u64,
        bytes: u64,
    },
    Bytes {
        offset: u64,
        bytes: u64,
    },
}

#[derive(Debug, Default)]
pub struct TypeGraph {
    pub types: BTreeMap<TypeSource, CallType>,
    pub definitions: BTreeMap<TypeSource, Definition>,
    pub generated_members: BTreeMap<TypeSource, Vec<CallMember>>,
}

#[derive(Debug)]
pub struct CallDeclaration {
    pub signature: DeclaredSignature,
    pub sources: Vec<CallSource>,
}

#[derive(Debug)]
pub struct CallSource {
    pub source: FunctionSource,
    pub graph: Arc<TypeGraph>,
    pub required_types: Vec<TypeSource>,
    pub required_definitions: Vec<TypeSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallTransport {
    Register { register: u16, bytes: u8 },
    Stack { offset: i64, bytes: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CallInputPiece {
    pub object_offset: u64,
    pub source: CallTransport,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CallInput {
    Direct(Vec<CallInputPiece>),
    Indirect { pointer: CallTransport },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallFallback {
    Named { count: usize, floats_named: bool },
    Implicit { floats_named: bool },
}

#[derive(Debug)]
pub struct CallAbi {
    pub kind: super::CallKind,
    pub declaration: Arc<CallDeclaration>,
    pub target: u64,
    pub convention: Convention,
    pub arguments: Vec<CallInput>,
    pub hidden_result: Option<CallTransport>,
    pub dependencies: Vec<u16>,
    pub deferred_memory: bool,
    pub fallback: CallFallback,
}

/// Two calls made through one declaration in the same way. Declarations
/// are compared by identity: the copies of a call share theirs.
impl PartialEq for CallAbi {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.declaration, &other.declaration)
            && self.kind == other.kind
            && self.target == other.target
            && self.convention == other.convention
            && self.arguments == other.arguments
            && self.hidden_result == other.hidden_result
            && self.dependencies == other.dependencies
            && self.deferred_memory == other.deferred_memory
            && self.fallback == other.fallback
    }
}

impl std::hash::Hash for CallAbi {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        Arc::as_ptr(&self.declaration).hash(state);
        self.kind.hash(state);
        self.target.hash(state);
        self.convention.hash(state);
        self.arguments.hash(state);
        self.hidden_result.hash(state);
        self.dependencies.hash(state);
        self.deferred_memory.hash(state);
        self.fallback.hash(state);
    }
}
