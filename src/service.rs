mod batch;
pub(crate) mod cache;
mod declarations;
mod decompile;
mod indicators;
mod open;
mod signatures;

pub use cache::Location as CacheLocation;
#[cfg(test)]
use indicators::ioc_api_kind;

use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Instant, SystemTime};

use crate::analysis::{self, Analysis};
use crate::card::{self, Card};
use crate::deadline::passed;
use crate::error::{Error, LiftError, Result};
use crate::loader::{self, Function, Image};
use crate::program::Program;
use crate::sigs::{self, Database};
use crate::{disasm, render};

pub(crate) fn function_signature(ir: &crate::ir::FunctionIr) -> serde_json::Value {
    let params: Vec<_> = if let Ok(scalar) = crate::project::scalar_parameters(ir) {
        scalar
            .iter()
            .map(|(name, ty)| serde_json::json!({"name": name, "type": ty.to_string()}))
            .collect()
    } else {
        let mut params: Vec<_> = ir
            .params
            .iter()
            .map(|param| serde_json::json!({"name": param.name, "type": param.ty.to_string()}))
            .collect();
        let mut stack: Vec<_> = ir.stack_params.iter().collect();
        stack.sort_by_key(|param| param.position);
        for param in stack {
            params.insert(
                param.position.min(params.len()),
                serde_json::json!({
                    "name": param.name, "type": param.ty.to_string(),
                }),
            );
        }
        params
    };
    serde_json::json!({
        "return": ir.ret_type.to_string(),
        "parameterCount": params.len(),
        "params": params,
        "callingConvention": format!("{:?}", ir.convention),
        "variadic": ir.variadic,
    })
}

const SHOWN_CANDIDATES: usize = 10;

/// Signature databases to apply when a binary is opened.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SignatureOptions {
    /// Apply the embedded library sets.
    pub defaults: bool,
    /// Additional JSON databases, matched together with the enabled sets.
    pub files: Vec<PathBuf>,
}

impl Default for SignatureOptions {
    fn default() -> Self {
        Self {
            defaults: true,
            files: Vec::new(),
        }
    }
}

/// Loaded binaries, kept across calls so repeated queries reuse the analysis.
#[derive(Default)]
pub struct Session {
    binaries: HashMap<(PathBuf, OpenOptions, SignatureOptions), Binary>,
}

/// Selection options for a normal file or a headerless image.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenOptions {
    /// Architecture selection for a normal file.
    pub arch: Option<loader::Architecture>,
    /// Explicit description of headerless bytes.
    pub raw: Option<loader::RawOptions>,
    /// Emulation bounds and stop address for ELF unpacking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unpack: Option<crate::unpack::Options>,
    /// Persistent cache path or false to disable it; omission uses `VELK_CACHE`.
    #[serde(default)]
    pub cache: Option<CacheLocation>,
}

pub struct Binary {
    cache: Option<cache::Cache>,
    source_digest: Option<String>,
    /// What the files behind `source_digest` looked like when it was made.
    stamp: std::sync::Mutex<cache::Stamp>,
    string_decoding: bool,
    instruction_addresses: bool,
    decoded_strings: HashMap<u64, Vec<crate::eval::emulation::DecodedString>>,
    navigation: Option<crate::xrefs::Index>,
    similarity: Option<crate::similar::Index>,
    path: PathBuf,
    modified: SystemTime,
    project: Option<crate::project::Project>,
    project_path: PathBuf,
    pub(crate) project_digest: Option<String>,
    program: Program,
    /// What unpacking by emulation reported, when it was asked for.
    unpacking: Option<crate::unpack::Report>,
    options: OpenOptions,
    signature_options: SignatureOptions,
    signature_database: Cow<'static, Database>,
    symbolic_identifications: OnceLock<BTreeMap<u64, crate::loader::library::Evidence>>,
    symbols: render::Symbols,
    data_ranges: Vec<(u64, u64)>,
    analyses: HashMap<u64, Result<Analysis, LiftError>>,
    shared_analyses: HashMap<u64, Result<Analysis, LiftError>>,
}

pub struct Failure {
    pub addr: u64,
    pub error: LiftError,
}

pub struct SignatureBuild {
    pub database: Database,
    pub failures: Vec<Failure>,
}

pub struct Identification {
    pub matches: Vec<Match>,
    pub failures: Vec<Failure>,
    pub candidates: Vec<(u64, crate::loader::library::Evidence)>,
}

pub struct Match {
    pub addr: u64,
    pub size: Option<u64>,
    pub current: Option<String>,
    pub matched: String,
    pub evidence: crate::loader::library::Evidence,
}

impl Binary {
    pub(crate) fn input_options(&self) -> &OpenOptions {
        &self.options
    }

    pub(crate) fn project_path(&self) -> &Path {
        &self.project_path
    }

    /// Lists discovered functions with project names applied.
    pub fn functions(&self) -> Vec<Function> {
        self.program
            .image
            .functions
            .values()
            .map(|function| {
                let mut function = function.clone();
                function.name = self.function_name(function.addr).map(str::to_owned);
                function
            })
            .collect()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn image(&self) -> &Image {
        &self.program.image
    }

    pub fn program(&self) -> &Program {
        &self.program
    }

    pub fn unpacking(&self) -> Option<&crate::unpack::Report> {
        self.unpacking.as_ref()
    }

    /// Enables or disables automatic string comments during decompilation.
    pub fn set_string_decoding(&mut self, enabled: bool) {
        self.string_decoding = enabled;
    }

    /// Includes known instruction origins in subsequent pseudo-C output.
    pub fn set_instruction_addresses(&mut self, enabled: bool) {
        self.instruction_addresses = enabled;
    }

    /// Recovers strings in one function using only known execution inputs.
    pub fn decoded_strings_at(
        &mut self,
        function_address: u64,
        deadline: Option<Instant>,
    ) -> &[crate::eval::emulation::DecodedString] {
        let function_address = self.program.image.code_address(function_address);
        if let Entry::Vacant(entry) = self.decoded_strings.entry(function_address) {
            let Some(strings) =
                crate::string_decoding::recover(&self.program, function_address, deadline)
            else {
                return &[];
            };
            entry.insert(strings);
        }
        match self.decoded_strings.get(&function_address) {
            Some(strings) => strings,
            None => &[],
        }
    }

    /// Lists recovered strings from every function.
    pub fn decoded_strings(
        &mut self,
        deadline: Option<Instant>,
    ) -> Vec<crate::eval::emulation::DecodedString> {
        let mut functions: Vec<_> = self.program.image.functions.keys().copied().collect();
        functions.sort_unstable();
        let pending: Vec<_> = functions
            .iter()
            .copied()
            .filter(|function| !self.decoded_strings.contains_key(function))
            .collect();
        let recovered = crate::parallel::map(&pending, |&function| {
            crate::string_decoding::recover(&self.program, function, deadline)
        });
        for (function, strings) in pending.into_iter().zip(recovered) {
            if let Some(strings) = strings {
                self.decoded_strings.insert(function, strings);
            }
        }
        let mut result = Vec::new();
        for function in functions {
            if let Some(strings) = self.decoded_strings.get(&function) {
                result.extend_from_slice(strings);
            }
        }
        result.sort_by(|a, b| {
            (a.function, a.site, a.addr, &a.text).cmp(&(b.function, b.site, b.addr, &b.text))
        });
        result.dedup();
        result
    }

    fn function_name(&self, address: u64) -> Option<&str> {
        if let Some(project) = &self.project
            && let Some(annotation) = project.get(&crate::project::Target::Function { address })
        {
            return annotation.name.as_deref();
        }
        self.program
            .image
            .functions
            .get(&address)
            .and_then(|function| function.name.as_deref())
    }

    /// Builds the navigation index once; interrupted builds are never cached.
    ///
    /// # Panics
    ///
    /// Panics if a successful index build leaves the navigation cache empty.
    pub fn navigation(&mut self, deadline: Option<Instant>) -> Result<&crate::xrefs::Index> {
        if let Err(error) = passed(deadline) {
            return Err(error);
        }
        if self.navigation.is_none() {
            self.navigation = self.cache.as_mut().and_then(cache::Cache::read_navigation);
        }
        if self.navigation.is_none() {
            match crate::xrefs::Index::build(&self.program, deadline) {
                Ok(mut index) => {
                    if let Some(project) = &self.project {
                        for annotation in &project.annotations {
                            let (crate::project::Target::Function { address }
                            | crate::project::Target::Global { address }) = annotation.target
                            else {
                                continue;
                            };
                            if let Some(name) = &annotation.name {
                                index.rename(address, name);
                            }
                        }
                    }
                    self.navigation = Some(index);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(self.navigation.as_ref().expect("index was inserted"))
    }

    /// Resolves a function, import slot, data symbol, or arbitrary address.
    pub fn find_address(&self, target: &str) -> Result<u64> {
        if let Some(addr) = crate::addr::parse(target) {
            return Ok(addr);
        }
        let matches: std::collections::BTreeSet<_> = self
            .program
            .image
            .imports
            .iter()
            .chain(self.program.image.data_symbols.iter())
            .filter(|(_, name)| name.as_str() == target)
            .map(|(addr, _)| *addr)
            .collect();
        if matches.len() == 1
            && let Some(&addr) = matches.first()
        {
            return Ok(addr);
        }
        if matches.len() > 1 {
            return Err(Error::AmbiguousName {
                name: target.to_owned(),
                shown: matches
                    .iter()
                    .take(SHOWN_CANDIDATES)
                    .map(|addr| crate::addr::format(*addr))
                    .collect(),
                total: matches.len(),
            });
        }
        self.find(target).map(|function| function.addr)
    }

    /// Returns recovered parameter types, count, calling convention and variadic status.
    pub fn signature(&mut self, addr: u64, deadline: Option<Instant>) -> Result<serde_json::Value> {
        let ir = match self.annotated_ir(addr, deadline) {
            Ok(ir) => ir,
            Err(error) => return Err(error),
        };
        let mut signature = function_signature(&ir);
        if self.symbols.variadic_functions.get(&ir.addr).copied()
            == Some(ir.params.len().saturating_add(ir.stack_params.len()))
        {
            signature["variadic"] = serde_json::Value::Bool(true);
        }
        Ok(signature)
    }

    pub fn summary(&mut self, addr: u64, deadline: Option<Instant>) -> Result<serde_json::Value> {
        let mut function = match self.function(addr) {
            Ok(function) => function.clone(),
            Err(error) => return Err(error),
        };
        function.name = self.function_name(function.addr).map(str::to_owned);
        let signature = match self.signature(addr, deadline) {
            Ok(signature) => signature,
            Err(error) => return Err(error),
        };
        let (ir, simplification) = match self.analysis(addr, deadline) {
            Ok(analysis) => (&analysis.ir, analysis.simplification),
            Err(error) => return Err(error),
        };
        let (mut calls, targets) = call_records(ir);
        for (position, target) in targets {
            if !calls[position]["signature"].is_null()
                || !self.program.image.functions.contains_key(&target)
            {
                continue;
            }
            let recovered = if target == addr {
                signature.clone()
            } else {
                match self.signature(target, deadline) {
                    Ok(signature) => signature,
                    Err(Error::TimedOut) => return Err(Error::TimedOut),
                    Err(_) => continue,
                }
            };
            calls[position]["signature"] = recovered;
        }
        let api_hashes = match self.shared_analyses.get(&addr) {
            Some(Ok(analysis)) => crate::api_hashes::recover(&self.program, &analysis.ir, deadline),
            _ => Vec::new(),
        };
        let imports: std::collections::BTreeMap<_, _> = self
            .program
            .image
            .imports
            .iter()
            .map(|(addr, name)| (*addr, name.clone()))
            .chain(
                self.program
                    .image
                    .functions
                    .values()
                    .filter(|function| function.sources.contains(&loader::NameSource::Plt))
                    .filter_map(|function| function.name.clone().map(|name| (function.addr, name))),
            )
            .collect();
        let inline_functions = match self.decompile_with_dependencies(addr, None, deadline) {
            Ok(rendered) => rendered.inline_functions,
            Err(error) => return Err(error),
        };
        let index = match self.navigation(deadline) {
            Ok(index) => index,
            Err(error) => return Err(error),
        };
        let outgoing = index.from(addr);
        Ok(serde_json::json!({
            "addr": crate::addr::format(addr), "name": function.name, "size": function.size,
            "signature": signature, "calls": calls, "simplification": simplification,
            "inlineFunctions": inline_functions,
            "apiHashes": api_hashes,
            "callees": index.graph(addr, false, 1).into_iter().map(crate::addr::format).collect::<Vec<_>>(),
            "imports": outgoing.iter().filter_map(|xref| imports.get(&xref.target))
                .collect::<std::collections::BTreeSet<_>>(),
            "strings": index.strings().iter().filter(|string| string.xrefs.iter().any(|xref| xref.function == addr)).collect::<Vec<_>>(),
            "incomingXrefs": index.to(addr).len(), "outgoingXrefs": outgoing.len(),
            "failures": index.failures,
        }))
    }

    /// Resolves an address (`0x1e0` or decimal), an exact name, or a
    /// case-insensitive substring that matches exactly one name.
    pub fn find(&self, target: &str) -> Result<&Function> {
        if let Some(addr) = crate::addr::parse(target) {
            return self.function(addr);
        }
        if let Some(project) = &self.project {
            for annotation in &project.annotations {
                if let crate::project::Target::Function { address } = annotation.target
                    && annotation.name.as_deref() == Some(target)
                {
                    return self.function(address);
                }
            }
        }
        let functions = self.program.image.functions.values();
        if let Some(found) = functions
            .clone()
            .filter(|f| names(f).any(|name| name == target))
            .min_by_key(|f| f.sources.contains(&loader::NameSource::Plt))
        {
            return Ok(found);
        }
        if self.program.image.format == crate::target::Format::MachO
            && let Some(found) = functions
                .clone()
                .find(|f| names(f).any(|name| name.strip_prefix('_') == Some(target)))
        {
            return Ok(found);
        }
        let needle = target.to_lowercase();
        let partial: Vec<&Function> = functions
            .filter(|f| {
                names(f).any(|name| name.to_lowercase().contains(&needle))
                    || self
                        .project
                        .as_ref()
                        .and_then(|project| {
                            project.get(&crate::project::Target::Function { address: f.addr })
                        })
                        .and_then(|entry| entry.name.as_ref())
                        .is_some_and(|name| name.to_lowercase().contains(&needle))
            })
            .collect();
        match partial.as_slice() {
            [] if self.program.image.stripped => Err(Error::StrippedFunctionName {
                name: target.to_owned(),
                entry: self.program.image.entry,
            }),
            [] => Err(Error::NoFunctionNamed(target.to_owned())),
            [only] => Ok(only),
            many => Err(Error::AmbiguousName {
                name: target.to_owned(),
                shown: many
                    .iter()
                    .take(SHOWN_CANDIDATES)
                    .map(|f| {
                        format!(
                            "{} ({})",
                            names(f).collect::<Vec<_>>().join(" / "),
                            crate::addr::format(f.addr)
                        )
                    })
                    .collect(),
                total: many.len(),
            }),
        }
    }

    pub fn function(&self, addr: u64) -> Result<&Function> {
        let addr = self.program.image.code_address(addr);
        self.program
            .image
            .functions
            .get(&addr)
            .ok_or(Error::NoFunctionAt(addr))
    }

    pub fn analysis(&mut self, addr: u64, deadline: Option<Instant>) -> Result<&Analysis> {
        let addr = self.program.image.code_address(addr);
        if !self.program.image.functions.contains_key(&addr) {
            return Err(Error::NoFunctionAt(addr));
        }
        if let Err(error) = self.prepare_structures(addr, deadline) {
            return Err(error);
        }
        let Some(function) = self.program.image.functions.get(&addr) else {
            return Err(Error::NoFunctionAt(addr));
        };
        let analyzed = match cached(&mut self.shared_analyses, &self.program, function, deadline) {
            Ok(analyzed) => analyzed,
            Err(error) => return Err(error),
        };
        analyzed.as_ref().map_err(|source| Error::Lift {
            addr,
            source: source.clone(),
        })
    }

    pub(crate) fn annotated_ir(
        &mut self,
        addr: u64,
        deadline: Option<Instant>,
    ) -> Result<crate::ir::FunctionIr> {
        let mut ir = match self.analysis(addr, deadline) {
            Ok(analysis) => analysis.ir.clone(),
            Err(error) => return Err(error),
        };
        if let Some(project) = &self.project
            && let Err(error) = project.apply(&mut ir, &mut self.symbols.clone())
        {
            return Err(error);
        }
        Ok(ir)
    }

    pub fn card(
        &mut self,
        addr: u64,
        budget: usize,
        signatures: Option<&Database>,
        deadline: Option<Instant>,
    ) -> Result<Card> {
        let addr = self.program.image.code_address(addr);
        if !self.program.image.functions.contains_key(&addr) {
            return Err(Error::NoFunctionAt(addr));
        }
        let identified = match self.identify_selected(addr, signatures, deadline) {
            Ok(identified) => identified,
            Err(error) => return Err(error),
        };
        if let Err(error) = self.prepare_structures(addr, deadline) {
            return Err(error);
        }
        let Some(function) = self.program.image.functions.get(&addr) else {
            return Err(Error::NoFunctionAt(addr));
        };
        let analysis = match cached(&mut self.shared_analyses, &self.program, function, deadline) {
            Ok(analyzed) => analyzed.as_ref(),
            Err(error) => return Err(error),
        };
        if let Err(error) = passed(deadline) {
            return Err(error);
        }
        Ok(card::build(
            &self.program.image,
            function,
            analysis,
            identified,
            budget,
        ))
    }

    fn prepare_structures(&mut self, addr: u64, deadline: Option<Instant>) -> Result<()> {
        crate::timing::scope!("service::prepare_structures");
        if let Err(error) = passed(deadline) {
            return Err(error);
        }
        if self.shared_analyses.contains_key(&addr) {
            return Ok(());
        }
        let Some(function) = self.program.image.functions.get(&addr) else {
            return Err(Error::NoFunctionAt(addr));
        };
        let root = match cached(&mut self.analyses, &self.program, function, deadline) {
            Ok(result) => result,
            Err(error) => return Err(error),
        };
        let Ok(root_analysis) = root else {
            self.shared_analyses.insert(addr, root.clone());
            return Ok(());
        };
        let root_analysis = root_analysis.clone();
        let program = &self.program;
        let image = &program.image;
        let analyses = &mut self.analyses;
        let analysis = match batch::shared(program, &self.data_ranges, root_analysis, |address| {
            let Some(function) = image.functions.get(&address) else {
                return Ok(None);
            };
            cached(analyses, program, function, deadline)
                .map(|analysis| analysis.as_ref().ok().cloned())
        }) {
            Ok(analysis) => analysis,
            Err(error) => return Err(error),
        };
        if let Err(error) = passed(deadline) {
            return Err(error);
        }
        self.shared_analyses.insert(addr, Ok(analysis));
        Ok(())
    }

    pub fn disasm(
        &self,
        addr: u64,
        max_lines: usize,
    ) -> Result<Vec<crate::disasm::DisassemblyLine>> {
        let addr = self.program.image.code_address(addr);
        let function = match self.function(addr) {
            Ok(function) => function,
            Err(error) => return Err(error),
        };
        let len = function.size.unwrap_or(analysis::UNKNOWN_SIZE);
        let decoded_strings = self
            .decoded_strings
            .get(&addr)
            .map_or(&[][..], Vec::as_slice);
        disasm::listing(&self.program.image, addr, len, max_lines, decoded_strings)
            .map_err(|source| Error::Lift { addr, source })
    }

    /// Builds a similarity index once, reusing cached function analyses.
    /// Interrupted builds are discarded. Project and signature changes invalidate it.
    ///
    /// # Panics
    ///
    /// Panics if a successful index build leaves the similarity cache empty.
    pub fn similarity_index(
        &mut self,
        deadline: Option<Instant>,
    ) -> Result<&crate::similar::Index> {
        if let Err(error) = self.refresh_project() {
            return Err(error);
        }
        if let Err(error) = passed(deadline) {
            return Err(error);
        }
        if self.similarity.is_none() {
            let index = match crate::similar::Index::build(self, deadline) {
                Ok(index) => index,
                Err(error) => return Err(error),
            };
            self.similarity = Some(index);
        }
        Ok(self
            .similarity
            .as_ref()
            .expect("successful build inserted the index"))
    }

    /// Returns similar functions in this binary, excluding the query itself.
    pub fn similar(
        &mut self,
        addr: u64,
        limit: usize,
        deadline: Option<Instant>,
    ) -> Result<crate::similar::Report> {
        let addr = self.program.image.code_address(addr);
        if let Err(error) = self.analysis(addr, deadline) {
            return Err(error);
        }
        let index = match self.similarity_index(deadline) {
            Ok(index) => index,
            Err(error) => return Err(error),
        };
        let Some(features) = index.features(addr) else {
            return Err(Error::NoFunctionAt(addr));
        };
        index.search(&features, Some(addr), limit, deadline)
    }

    pub fn shape_hash(&mut self, addr: u64, deadline: Option<Instant>) -> Result<String> {
        let analysis = match self.analysis(addr, deadline) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        Ok(sigs::shape_hash(&analysis.ir))
    }
}

/// Describes each call of a function for its summary, in statement order,
/// with the position and address of those that have a direct target.
fn call_records(ir: &crate::ir::FunctionIr) -> (Vec<serde_json::Value>, Vec<(usize, u64)>) {
    let mut calls = Vec::new();
    let mut targets = Vec::new();
    for block in &ir.blocks {
        for (position, stmt) in block.stmts.iter().enumerate() {
            let crate::ir::Stmt::Call {
                target,
                through,
                convention,
                args,
                via,
                ..
            } = stmt
            else {
                continue;
            };
            calls.push(serde_json::json!({
                "block": crate::addr::format(block.start),
                "statement": position,
                "target": target.map(crate::addr::format),
                "indirect": through.is_some(),
                "callingConvention": format!("{convention:?}"),
                "argumentCount": args.as_ref().map(Vec::len),
                "candidates": via.iter().flat_map(|via| &via.candidates)
                    .copied().map(crate::addr::format).collect::<Vec<_>>(),
                "signature": target.and_then(|target| ir.callee_signatures.get(&target))
                    .map(|signature| serde_json::json!({
                        "return": signature.ret.to_string(),
                        "params": signature.params.iter().map(|(name, ty)|
                            serde_json::json!({"name": name, "type": ty.to_string()})
                        ).collect::<Vec<_>>(),
                        "parameterCount": signature.params.len(),
                        "callingConvention": format!("{convention:?}"),
                        "variadic": signature.variadic,
                    })),
            }));
            if let Some(target) = target {
                targets.push((calls.len() - 1, *target));
            }
        }
    }
    (calls, targets)
}

fn cached<'a>(
    analyses: &'a mut HashMap<u64, Result<Analysis, LiftError>>,
    program: &Program,
    function: &Function,
    deadline: Option<Instant>,
) -> Result<&'a Result<Analysis, LiftError>> {
    if let Err(error) = passed(deadline) {
        return Err(error);
    }
    if let Entry::Vacant(entry) = analyses.entry(function.addr) {
        let analyzed = match analysis::analyze(program, function, deadline) {
            Ok(analysis) => Ok(analysis),
            Err(Error::Lift { source, .. }) => Err(source),
            Err(error) => return Err(error),
        };
        if let Err(error) = passed(deadline) {
            return Err(error);
        }
        entry.insert(analyzed);
    }
    Ok(analyses.get(&function.addr).expect("analysis was inserted"))
}

fn names(function: &Function) -> impl Iterator<Item = &str> {
    function
        .name
        .iter()
        .chain(&function.aliases)
        .map(String::as_str)
}

impl crate::emulation::Executable for Binary {
    fn program(&self) -> &Program {
        &self.program
    }

    fn function_address(&self, name: &str) -> Result<u64> {
        self.find(name).map(|function| function.addr)
    }

    fn find_address(&self, name: &str) -> Result<u64> {
        Binary::find_address(self, name)
    }

    fn symbolic_identifications(&self) -> Result<&BTreeMap<u64, crate::loader::library::Evidence>> {
        Binary::symbolic_identifications(self)
    }
}

impl Drop for Binary {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        if let Some(cache) = &mut self.cache {
            cache.write(&self.program, self.navigation.as_ref());
        }
    }
}

#[cfg(test)]
mod tests;
