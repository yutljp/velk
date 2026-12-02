mod batch;
pub(crate) mod cache;
mod declarations;

pub use cache::Location as CacheLocation;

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
use crate::loader::library::Certainty;
use crate::loader::{self, Architecture, Function, Image};
use crate::program::Program;
use crate::sigs::{self, Database, MatchScope};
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

fn canonicalize(path: &Path) -> Result<PathBuf> {
    match std::fs::canonicalize(path) {
        Ok(path) => Ok(path),
        Err(source) => Err(Error::Io {
            path: path.to_owned(),
            source,
        }),
    }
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

impl Session {
    pub(crate) fn open_with_options(
        &mut self,
        path: &Path,
        project: Option<&Path>,
        arch: Option<Architecture>,
        signatures: &SignatureOptions,
    ) -> Result<&mut Binary> {
        self.open_input_with_signatures(
            path,
            project,
            &OpenOptions {
                arch,
                raw: None,
                unpack: None,
                cache: None,
            },
            signatures,
        )
    }

    /// Loads the file, or returns cached analysis when the file is unchanged.
    pub fn open(&mut self, path: &Path) -> Result<&mut Binary> {
        self.open_arch(path, None)
    }

    /// Opens and caches a particular architecture independently.
    pub fn open_arch(&mut self, path: &Path, arch: Option<Architecture>) -> Result<&mut Binary> {
        self.open_with_options(path, None, arch, &SignatureOptions::default())
    }

    /// Opens a normal or raw image, caching each mapping independently.
    pub fn open_input(
        &mut self,
        path: &Path,
        project: Option<&Path>,
        options: &OpenOptions,
    ) -> Result<&mut Binary> {
        self.open_input_with_signatures(path, project, options, &SignatureOptions::default())
    }

    pub(crate) fn open_input_with_signatures(
        &mut self,
        path: &Path,
        project: Option<&Path>,
        options: &OpenOptions,
        signatures: &SignatureOptions,
    ) -> Result<&mut Binary> {
        let path = match canonicalize(path) {
            Ok(path) => path,
            Err(error) => return Err(error),
        };
        let modified = match modified(&path) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        match self
            .binaries
            .entry((path, options.clone(), signatures.clone()))
        {
            Entry::Occupied(entry)
                if entry.get().source_digest.is_some()
                    && entry.get().modified == modified
                    && project.is_none_or(|project| entry.get().project_path == project)
                    && entry.get().unchanged(signatures) =>
            {
                let binary = entry.into_mut();
                match binary.refresh_project() {
                    Ok(()) => Ok(binary),
                    Err(error) => Err(error),
                }
            }
            Entry::Occupied(mut entry) => {
                let project = project.unwrap_or(&entry.get().project_path);
                let binary = match Binary::load_project(
                    &entry.key().0,
                    modified,
                    Some(project),
                    None,
                    options,
                    signatures,
                ) {
                    Ok(binary) => binary,
                    Err(error) => return Err(error),
                };
                entry.get_mut().cache = None;
                entry.insert(binary);
                Ok(entry.into_mut())
            }
            Entry::Vacant(entry) => {
                let binary = match Binary::load_project(
                    &entry.key().0,
                    modified,
                    project,
                    None,
                    options,
                    signatures,
                ) {
                    Ok(binary) => binary,
                    Err(error) => return Err(error),
                };
                Ok(entry.insert(binary))
            }
        }
    }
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

fn ioc_api_kind(name: &str) -> Option<&'static str> {
    match name {
        "CreateMutexA" | "CreateMutexW" | "OpenMutexA" | "OpenMutexW" | "CreateEventA"
        | "CreateEventW" => Some("mutexEventName"),
        "InternetOpenA" | "InternetOpenW" | "WinHttpOpen" => Some("userAgent"),
        _ => None,
    }
}

impl Binary {
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_project(path, None)
    }

    /// Opens a binary with an optional annotation file location.
    pub fn open_with_project(path: &Path, project: Option<&Path>) -> Result<Self> {
        Self::open_with_options(path, project, None)
    }

    /// Opens a binary with optional annotations and architecture selection.
    pub fn open_with_options(
        path: &Path,
        project: Option<&Path>,
        arch: Option<Architecture>,
    ) -> Result<Self> {
        Self::open_input(
            path,
            project,
            &OpenOptions {
                arch,
                raw: None,
                unpack: None,
                cache: None,
            },
        )
    }

    /// Opens a normal or raw image with explicit mapping options.
    pub fn open_input(path: &Path, project: Option<&Path>, options: &OpenOptions) -> Result<Self> {
        let modified = match modified(path) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        Self::load_project(
            path,
            modified,
            project,
            None,
            options,
            &SignatureOptions::default(),
        )
    }

    /// Opens a binary with selected signature databases.
    pub fn open_with_signatures(
        path: &Path,
        project: Option<&Path>,
        arch: Option<Architecture>,
        signatures: &SignatureOptions,
    ) -> Result<Self> {
        Self::open_input_with_signatures(
            path,
            project,
            &OpenOptions {
                arch,
                raw: None,
                unpack: None,
                cache: None,
            },
            signatures,
        )
    }

    /// Opens an image with mapping and signature options.
    pub fn open_input_with_signatures(
        path: &Path,
        project: Option<&Path>,
        options: &OpenOptions,
        signatures: &SignatureOptions,
    ) -> Result<Self> {
        let modified = match modified(path) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        Self::load_project(path, modified, project, None, options, signatures)
    }

    fn load_project(
        path: &Path,
        modified: SystemTime,
        project_path: Option<&Path>,
        mut project_digest: Option<String>,
        options: &OpenOptions,
        signatures: &SignatureOptions,
    ) -> Result<Self> {
        let path = match canonicalize(path) {
            Ok(path) => path,
            Err(error) => return Err(error),
        };
        let project_path = project_path
            .map(Path::to_owned)
            .unwrap_or_else(|| crate::project::path(&path));
        let project = match crate::project::load_at(&path, &project_path, &mut project_digest) {
            Ok(project) => project,
            Err(error) => return Err(error),
        };
        let mut options = options.clone();
        if let Some(raw) = project.as_ref().and_then(|project| project.raw.as_ref()) {
            if options
                .raw
                .as_ref()
                .is_some_and(|requested| requested != raw)
            {
                return Err(Error::Raw(
                    "mapping differs from the project file; select a different project".to_owned(),
                ));
            }
            options.raw = Some(raw.clone());
        }
        if options.raw.is_some() && options.unpack.is_some() {
            return Err(Error::Emulation(
                "emulation based unpacking requires an ELF image".to_owned(),
            ));
        }
        let read_at = SystemTime::now();
        let mut source_digest = None;
        let mut cache = None;
        let mut saved = None;
        let mut program = match loader::load(
            &path,
            options.arch,
            options.raw.as_ref(),
            &crate::lift::scan,
            |image| {
                if options.unpack.is_some() {
                    return false;
                }
                source_digest = cache::image_source_digest(image, signatures);
                cache = cache::Cache::new(
                    &path,
                    &project_path,
                    image.debug_path.as_deref(),
                    source_digest.as_deref(),
                    &options,
                    signatures,
                    project.as_ref(),
                );
                saved = cache.as_mut().and_then(cache::Cache::read);
                match &mut saved {
                    Some(saved) => {
                        saved.restore_image(image);
                        true
                    }
                    None => false,
                }
            },
        ) {
            Ok(image) => Program::new(image),
            Err(error) => return Err(error),
        };
        let reused = saved.is_some();
        if let Some(saved) = saved {
            saved.restore_analysis(&program);
        }
        let mut unpacking = None;
        if let Some(unpack) = &options.unpack {
            let output = match crate::unpack::run_image(&program, unpack) {
                Ok(output) => output,
                Err(error) => return Err(error),
            };
            unpacking = Some(output.report);
            if let Some(recovered) = output.image {
                program = match loader::load_unpacked(&program.image, recovered, &crate::lift::scan)
                {
                    Ok(image) => Program::new(image),
                    Err(error) => return Err(error),
                };
            }
        }
        if !reused {
            crate::analysis::absorb_jump_table_cases(&mut program);
        }
        if !reused
            && let Some(project) = &project
            && let Err(error) = project.classify(&mut program.image)
        {
            return Err(error);
        }
        let needs_defaults = signatures.defaults
            && (!signatures.files.is_empty()
                || if reused {
                    cache.as_ref().is_some_and(|cache| cache.needs_defaults)
                } else {
                    sigs::has_unnamed_candidates(&program.image)
                });
        if let Some(cache) = &mut cache {
            cache.needs_defaults = needs_defaults;
        }
        let mut database = if needs_defaults {
            Cow::Borrowed(sigs::bundled_for_isa(program.image.isa))
        } else {
            Cow::Owned(Database::new(Vec::new()))
        };
        for path in &signatures.files {
            let mut extra = match Database::load(path) {
                Ok(database) => database,
                Err(error) => return Err(error),
            };
            let source = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            for entry in &mut extra.entries {
                if entry.set.is_none() {
                    entry.set = Some(source.clone());
                }
            }
            database.to_mut().entries.extend(extra.entries);
            database.to_mut().sources.extend(extra.sources);
        }
        let mut binary = Self {
            cache: None,
            source_digest,
            stamp: std::sync::Mutex::new(cache::Stamp::take(
                read_at,
                &path,
                program.image.debug_path.as_deref(),
                signatures,
            )),
            navigation: None,
            similarity: None,
            path: path.to_owned(),
            modified,
            project,
            project_path,
            project_digest,
            string_decoding: true,
            instruction_addresses: false,
            decoded_strings: HashMap::new(),
            symbols: render::callee_names(&program),
            data_ranges: render::data_ranges(&program.image),
            program,
            unpacking,
            options,
            signature_options: signatures.clone(),
            signature_database: Cow::Owned(Database::new(Vec::new())),
            symbolic_identifications: OnceLock::new(),
            analyses: HashMap::new(),
            shared_analyses: HashMap::new(),
        };
        if !reused
            && (!signatures.files.is_empty() || needs_defaults)
            && let Err(error) = binary.apply_signatures(
                &database,
                None,
                if signatures.files.is_empty() {
                    MatchScope::Unnamed
                } else {
                    MatchScope::All
                },
            )
        {
            return Err(error);
        }
        binary.signature_database = database;
        if let Some(cache) = &mut cache
            && !reused
        {
            cache.write(&binary.program, binary.navigation.as_ref());
        }
        binary.cache = cache;
        Ok(binary)
    }

    /// Whether the input and the files analysed with it are what the
    /// analysis was made from. Their sizes and times say so without reading
    /// them; where those cannot be trusted the contents are digested again.
    fn unchanged(&self, signatures: &SignatureOptions) -> bool {
        let mut stamp = self.stamp.lock().expect("stamp lock");
        if stamp.holds() {
            return true;
        }
        let read_at = SystemTime::now();
        if self.source_digest != cache::source_digest(&self.path, signatures) {
            return false;
        }
        *stamp = cache::Stamp::take(
            read_at,
            &self.path,
            self.program.image.debug_path.as_deref(),
            signatures,
        );
        true
    }

    pub(crate) fn refresh_project(&mut self) -> Result<()> {
        if self.project.is_none()
            && matches!(std::fs::symlink_metadata(&self.project_path), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        {
            return Ok(());
        }
        let current =
            match crate::project::load_at(&self.path, &self.project_path, &mut self.project_digest)
            {
                Ok(project) => project,
                Err(error) => return Err(error),
            };
        if current != self.project {
            match Self::load_project(
                &self.path,
                self.modified,
                Some(&self.project_path),
                self.project_digest.clone(),
                &self.options,
                &self.signature_options,
            ) {
                Ok(mut binary) => {
                    binary.string_decoding = self.string_decoding;
                    self.cache = None;
                    *self = binary;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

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

    /// Classifies indicators in static strings and text recovered by bounded emulation.
    pub fn iocs(&mut self, deadline: Option<Instant>) -> Result<Vec<crate::iocs::Indicator>> {
        let mut indicators =
            std::collections::BTreeMap::<(String, String), crate::iocs::Indicator>::new();
        {
            let index = match self.navigation(deadline) {
                Ok(index) => index,
                Err(error) => return Err(error),
            };
            for literal in index.strings() {
                for (kind, value) in crate::iocs::classify(&literal.text) {
                    let entry = indicators
                        .entry((kind.clone(), value.clone()))
                        .or_insert_with(|| crate::iocs::Indicator {
                            kind,
                            value,
                            sources: Vec::new(),
                            references: Vec::new(),
                        });
                    entry.sources.push("staticString".to_owned());
                    for xref in &literal.xrefs {
                        entry.references.push(crate::iocs::Reference {
                            function: xref.function,
                            address: xref.block,
                        });
                    }
                }
            }
        }
        let decoded = self.decoded_strings(deadline);
        for string in decoded {
            let target_name = string
                .target
                .and_then(|target| self.program.image.imports.get(&target))
                .map(String::as_str);
            let call_kind = target_name.and_then(ioc_api_kind);
            let mut classified = crate::iocs::classify(&string.text);
            if let Some(kind) = call_kind {
                classified.push((kind.to_owned(), string.text.clone()));
            }
            for (kind, value) in classified {
                let entry = indicators
                    .entry((kind.clone(), value.clone()))
                    .or_insert_with(|| crate::iocs::Indicator {
                        kind,
                        value,
                        sources: Vec::new(),
                        references: Vec::new(),
                    });
                entry.sources.push("decodedString".to_owned());
                entry.references.push(crate::iocs::Reference {
                    function: string.function,
                    address: string.site,
                });
            }
        }
        let detected = match crate::xrefs::tables::detect(self, deadline) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        if let Some(matches) = detected
            .get("matches")
            .and_then(serde_json::Value::as_array)
        {
            for matched in matches {
                let Some(name) = matched.get("name").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                let lower = name.to_ascii_lowercase();
                if !["aes", "md5", "sha1", "sha256", "sha512", "chacha", "salsa"]
                    .iter()
                    .any(|part| lower.contains(part))
                {
                    continue;
                }
                let Some(address) = matched
                    .get("addr")
                    .and_then(serde_json::Value::as_str)
                    .and_then(crate::addr::parse)
                else {
                    continue;
                };
                let entry = indicators
                    .entry(("cryptoConstant".to_owned(), name.to_owned()))
                    .or_insert_with(|| crate::iocs::Indicator {
                        kind: "cryptoConstant".to_owned(),
                        value: name.to_owned(),
                        sources: Vec::new(),
                        references: Vec::new(),
                    });
                entry.sources.push("staticConstant".to_owned());
                if let Some(functions) = matched
                    .get("functions")
                    .and_then(serde_json::Value::as_array)
                {
                    for function in functions
                        .iter()
                        .filter_map(serde_json::Value::as_str)
                        .filter_map(crate::addr::parse)
                    {
                        entry
                            .references
                            .push(crate::iocs::Reference { function, address });
                    }
                }
            }
        }
        let mut result: Vec<_> = indicators.into_values().collect();
        for indicator in &mut result {
            indicator.sources.sort();
            indicator.sources.dedup();
            indicator.references.sort();
            indicator.references.dedup();
        }
        result.sort();
        Ok(result)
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

    fn identify_selected(
        &mut self,
        addr: u64,
        signatures: Option<&Database>,
        deadline: Option<Instant>,
    ) -> Result<Option<String>> {
        match signatures {
            Some(database) => match self.identify(database, deadline) {
                Ok(result) => Ok(result
                    .matches
                    .into_iter()
                    .find(|matched| matched.addr == addr)
                    .map(|matched| matched.matched)),
                Err(error) => Err(error),
            },
            None => Ok(self
                .program
                .image
                .functions
                .get(&addr)
                .and_then(|function| {
                    let Some(evidence) = function.library.as_ref() else {
                        return None;
                    };
                    (evidence.certainty == Certainty::Exact)
                        .then(|| evidence.candidates[0].name.clone())
                })),
        }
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

    pub fn decompile(
        &mut self,
        addr: u64,
        signatures: Option<&Database>,
        deadline: Option<Instant>,
    ) -> Result<String> {
        self.decompile_with_dependencies(addr, signatures, deadline)
            .map(|rendered| rendered.code)
    }

    /// Renders pseudo-C and the external segment-base reads its caller must bind.
    pub fn decompile_with_dependencies(
        &mut self,
        addr: u64,
        signatures: Option<&Database>,
        deadline: Option<Instant>,
    ) -> Result<render::Rendered> {
        if let Err(error) = self.refresh_project() {
            return Err(error);
        }
        let decoded_strings = if self.string_decoding {
            self.decoded_strings_at(addr, deadline).to_vec()
        } else {
            Vec::new()
        };
        let overrides = match self.project_signatures(deadline) {
            Ok(overrides) => overrides,
            Err(error) => return Err(error),
        };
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
        match cached(&mut self.shared_analyses, &self.program, function, deadline) {
            Ok(Ok(_)) => {}
            Ok(Err(source)) => {
                return Err(Error::Lift {
                    addr,
                    source: source.clone(),
                });
            }
            Err(error) => return Err(error),
        };
        let Some(Ok(analysis)) = self.shared_analyses.get(&addr) else {
            unreachable!("successful analysis is cached");
        };
        self.render_analysis(
            analysis,
            &overrides,
            identified.as_deref(),
            &decoded_strings,
            deadline,
        )
    }

    fn render_analysis(
        &self,
        analysis: &Analysis,
        overrides: &std::collections::BTreeMap<u64, crate::types::DeclaredSignature>,
        identified: Option<&str>,
        decoded_strings: &[crate::eval::emulation::DecodedString],
        deadline: Option<Instant>,
    ) -> Result<render::Rendered> {
        if let Err(error) = passed(deadline) {
            return Err(error);
        }
        let addr = analysis.ir.addr;
        let mut ir = std::borrow::Cow::Borrowed(&analysis.ir);
        let mut symbols = std::borrow::Cow::Borrowed(&self.symbols);
        if let Some(project) = &self.project {
            if let Err(error) = project.apply(ir.to_mut(), symbols.to_mut()) {
                return Err(error);
            }
            for (&target, signature) in overrides {
                let statements = ir.blocks.iter().flat_map(|block| &block.stmts);
                for stmt in statements {
                    if let crate::ir::Stmt::Call {
                        target: Some(callee),
                        through: None,
                        args,
                        ..
                    } = stmt
                        && *callee == target
                        && args
                            .as_ref()
                            .is_none_or(|args| args.len() != signature.params.len())
                    {
                        return Err(crate::project::error(
                            "unsupported_signature",
                            format!("call to 0x{target:x} has an incompatible argument count"),
                        ));
                    }
                }
                ir.to_mut()
                    .callee_signatures
                    .insert(target, signature.clone());
            }
        }
        let api_hashes = crate::api_hashes::recover(&self.program, &ir, deadline);
        if api_hashes.iter().any(|hash| !hash.candidates.is_empty()) {
            crate::api_hashes::add_comments(&api_hashes, &ir, symbols.to_mut());
        }
        let mut function_symbols = render::FunctionSymbols::new_with_analysis(&symbols, analysis);
        function_symbols.addresses = self.instruction_addresses;
        let mut rendered = render::render_with_symbols(
            &ir,
            &analysis.references,
            &function_symbols,
            &self.data_ranges,
        );
        crate::string_decoding::annotate(&mut rendered.code, decoded_strings, &ir, &symbols);
        crate::api_hashes::annotate(&mut rendered.code, &api_hashes);
        if let Some(project) = &self.project
            && let Err(error) = project.validate_rendered_names(&ir, &rendered.code)
        {
            return Err(error);
        }
        rendered.code.insert_str(
            0,
            &render::seh::comments(&self.program.image.exception_handlers, addr),
        );
        rendered.code.insert_str(
            0,
            &render::seh::cpp_comments(&self.program.image.exception_regions, addr),
        );
        rendered
            .code
            .insert_str(0, &render::classes::comments(&ir, &self.program.image));
        if let Some(name) = identified {
            rendered.code.insert_str(
                0,
                &format!(
                    "/* identified: {}{} */\n",
                    name.replace("*/", "* /"),
                    self.program
                        .image
                        .functions
                        .get(&addr)
                        .and_then(|function| function.library.as_ref())
                        .map(|evidence| format!(
                            "; {}; exact",
                            evidence
                                .candidates
                                .iter()
                                .map(|candidate| candidate.set.replace("*/", "* /"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ))
                        .unwrap_or_default()
                ),
            );
        }
        if let Some(project) = &self.project {
            let declarations = match project.declarations() {
                Ok(text) => text,
                Err(error) => return Err(error),
            };
            rendered.code.insert_str(0, &project.comments(&ir));
            rendered.code.insert_str(0, &declarations);
        }
        Ok(rendered)
    }

    fn project_signatures(
        &mut self,
        deadline: Option<Instant>,
    ) -> Result<std::collections::BTreeMap<u64, crate::types::DeclaredSignature>> {
        let Some(project) = self.project.clone() else {
            return Ok(Default::default());
        };
        let targets: std::collections::BTreeSet<_> = project
            .annotations
            .iter()
            .filter_map(|annotation| match annotation.target {
                crate::project::Target::Parameter { function, .. }
                    if annotation.c_type.is_some() =>
                {
                    Some(function)
                }
                crate::project::Target::Signature { function } => Some(function),
                _ => None,
            })
            .collect();
        let mut signatures = std::collections::BTreeMap::new();
        for target in targets {
            let mut ir = match self.analysis(target, deadline) {
                Ok(analysis) => analysis.ir.clone(),
                Err(error) => return Err(error),
            };
            if let Err(error) = project.apply(&mut ir, &mut self.symbols.clone()) {
                return Err(error);
            }
            let parameters = match crate::project::scalar_parameters(&ir) {
                Ok(parameters) => parameters,
                Err(error) => return Err(error),
            };
            signatures.insert(
                target,
                crate::types::DeclaredSignature {
                    params: parameters,
                    ret: ir.ret_type.clone(),
                    variadic: false,
                    abi: Err(crate::types::AbiIssue::UnsupportedType),
                },
            );
        }
        Ok(signatures)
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

    /// Signatures of the named functions; Err once `deadline` passes.
    pub fn build_signatures(&mut self, deadline: Option<Instant>) -> Result<SignatureBuild> {
        if let Err(error) = passed(deadline) {
            return Err(error);
        }
        let database = if self.options.arch.is_some() || self.options.raw.is_some() {
            let entries = match sigs::image_entries(&self.program.image, deadline) {
                Ok(entries) => entries,
                Err(error) => return Err(error),
            };
            let mut database = Database::new(entries);
            database.sources.push(
                self.path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
            );
            database
        } else {
            match sigs::build(&self.path, deadline) {
                Ok(database) => database,
                Err(error) => return Err(error),
            }
        };
        Ok(SignatureBuild {
            database,
            failures: Vec::new(),
        })
    }

    pub(crate) fn symbolic_identifications(
        &self,
    ) -> Result<&BTreeMap<u64, crate::loader::library::Evidence>> {
        if let Some(matches) = self.symbolic_identifications.get() {
            return Ok(matches);
        }
        let database =
            if self.signature_options.defaults && self.signature_database.entries.is_empty() {
                sigs::bundled_for_isa(self.program.image.isa)
            } else {
                self.signature_database.as_ref()
            };
        let matches: BTreeMap<u64, crate::loader::library::Evidence> =
            match sigs::identify(&self.program.image, database, None, MatchScope::All) {
                Ok(matches) => matches.into_iter().collect(),
                Err(error) => return Err(error),
            };
        let _ = self.symbolic_identifications.set(matches);
        Ok(self
            .symbolic_identifications
            .get()
            .expect("identifications were initialized"))
    }

    /// Matches instruction signatures and names unnamed functions; Err once `deadline` passes.
    pub fn identify(
        &mut self,
        database: &Database,
        deadline: Option<Instant>,
    ) -> Result<Identification> {
        self.cache = None;
        self.similarity = None;
        let mut combined =
            if self.signature_options.defaults && self.signature_database.entries.is_empty() {
                sigs::bundled_for_isa(self.program.image.isa).clone()
            } else {
                self.signature_database.as_ref().clone()
            };
        let source = if database.sources.is_empty() {
            "user database".to_owned()
        } else {
            database.sources.join(", ")
        };
        for entry in &database.entries {
            let mut entry = entry.clone();
            if entry.set.is_none() {
                entry.set = Some(source.clone());
            }
            combined.entries.push(entry);
        }
        combined.sources.extend(database.sources.clone());
        let result = match self.apply_signatures(&combined, deadline, MatchScope::All) {
            Ok(result) => result,
            Err(error) => return Err(error),
        };
        self.signature_database = Cow::Owned(combined);
        Ok(result)
    }

    fn apply_signatures(
        &mut self,
        database: &Database,
        deadline: Option<Instant>,
        scope: MatchScope,
    ) -> Result<Identification> {
        let _ = self.symbolic_identifications.take();
        crate::timing::scope!("service::apply_signatures");
        let arm_modes = self.program.image.arm_modes.clone();
        let discovered = match sigs::discover_arm32(&mut self.program.image, database, deadline) {
            Ok(discovered) => discovered,
            Err(error) => return Err(error),
        };
        let identified = match sigs::identify(&self.program.image, database, deadline, scope) {
            Ok(identified) => identified,
            Err(error) => {
                for address in discovered {
                    self.program.image.functions.remove(&address);
                }
                self.program.image.arm_modes = arm_modes;
                return Err(error);
            }
        };
        let mut matches = Vec::new();
        let mut changed = !discovered.is_empty();
        let mut candidates = Vec::new();
        for function in self.program.image.functions.values_mut() {
            if function.sources.contains(&loader::NameSource::Signature)
                && function
                    .library
                    .as_ref()
                    .is_some_and(|evidence| evidence.certainty == Certainty::Exact)
            {
                function.name = None;
                changed = true;
            }
            function.library = None;
        }
        for (addr, evidence) in identified {
            let Some(function) = self.program.image.functions.get_mut(&addr) else {
                continue;
            };
            function.library = Some(Box::new(evidence.clone()));
            if evidence.certainty != Certainty::Exact {
                candidates.push((addr, evidence));
                continue;
            }
            let matched = evidence.candidates[0].name.clone();
            let current = function.name.clone();
            matches.push(Match {
                addr,
                size: function.size,
                current: current.clone(),
                matched: matched.clone(),
                evidence,
            });
            if current.is_none() {
                function.name = Some(matched);
                if !function.sources.contains(&loader::NameSource::Signature) {
                    function.sources.push(loader::NameSource::Signature);
                }
                changed = true;
            }
        }
        if changed {
            self.program.summaries = Default::default();
            self.program.returned_types = Default::default();
            self.program.further_results = Default::default();
            self.navigation = None;
            self.similarity = None;
            self.symbols = render::callee_names(&self.program);
            self.analyses.clear();
            self.shared_analyses.clear();
        }
        Ok(Identification {
            matches,
            candidates,
            failures: Vec::new(),
        })
    }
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

fn modified(path: &Path) -> Result<SystemTime> {
    std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .map_err(|source| Error::Io {
            path: path.to_owned(),
            source,
        })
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
mod tests {
    use super::*;
    use crate::ir::{Expr, FunctionIr, Stmt};
    use crate::target::Isa;
    use crate::types::CType;

    fn fixture(name: &str) -> Binary {
        Binary::open_input(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(name),
            None,
            &OpenOptions {
                cache: Some(CacheLocation::Enabled(false)),
                ..OpenOptions::default()
            },
        )
        .expect("fixture loads")
    }

    #[test]
    fn ioc_api_kinds_match_supported_imports() {
        for name in [
            "CreateMutexA",
            "CreateMutexW",
            "OpenMutexA",
            "OpenMutexW",
            "CreateEventA",
            "CreateEventW",
        ] {
            assert_eq!(ioc_api_kind(name), Some("mutexEventName"), "{name}");
        }
        for name in ["InternetOpenA", "InternetOpenW", "WinHttpOpen"] {
            assert_eq!(ioc_api_kind(name), Some("userAgent"), "{name}");
        }
        assert_eq!(ioc_api_kind("CreateFileA"), None);
    }

    #[test]
    fn similarity_index_reuses_analyses_and_discards_interrupted_builds() {
        let mut binary = fixture("arm64.o");
        assert!(matches!(
            binary.similarity_index(Some(Instant::now())),
            Err(Error::TimedOut)
        ));
        assert!(binary.similarity.is_none());
        let addr = binary.find("pair_sum").unwrap().addr;
        let first = serde_json::to_value(binary.similar(addr, 3, None).unwrap()).unwrap();
        let count = binary.analyses.len();
        let shared_count = binary.shared_analyses.len();
        let original = binary.similarity.as_ref().unwrap() as *const _;
        let second = serde_json::to_value(binary.similar(addr, 3, None).unwrap()).unwrap();
        assert_eq!(original, binary.similarity.as_ref().unwrap() as *const _);
        assert_eq!(first, second);
        assert_eq!(count, binary.analyses.len());
        assert_eq!(shared_count, binary.shared_analyses.len());
        binary.identify(&Database::new(Vec::new()), None).unwrap();
        assert!(binary.similarity.is_none());
    }

    #[test]
    fn similarity_index_keeps_candidates_after_one_analysis_fails() {
        let mut binary = fixture("arm64.o");
        let failed = binary.find("pair_sum").unwrap().addr;
        binary
            .shared_analyses
            .insert(failed, Err(LiftError::Unreadable));
        let index = binary.similarity_index(None).unwrap();
        assert!(index.features(failed).is_none());
        let addr = binary.find("sum3").unwrap().addr;
        let report = binary.similar(addr, usize::MAX, None).unwrap();
        assert!(!report.matches.is_empty());
        assert!(
            report
                .matches
                .iter()
                .all(|candidate| candidate.function.addr != failed)
        );
        assert!(
            report
                .failures
                .iter()
                .any(|failure| failure.function == failed)
        );
        assert!(matches!(
            binary.similar(failed, 1, None),
            Err(Error::Lift { .. })
        ));
    }

    #[test]
    fn exact_names_prefer_definitions_over_linkage_stubs() {
        let mut binary = fixture("arm64.o");
        let definition = binary.find("pair_sum").unwrap().clone();
        let mut stub = definition.clone();
        stub.addr = definition.addr.saturating_sub(1);
        stub.sources = vec![loader::NameSource::Plt];
        binary
            .program
            .image
            .functions
            .insert(stub.addr, stub.clone());
        assert_eq!(binary.find("pair_sum").unwrap().addr, definition.addr);
        binary.program.image.functions.remove(&definition.addr);
        assert_eq!(binary.find("pair_sum").unwrap().addr, stub.addr);
    }

    #[test]
    fn shared_layouts_do_not_depend_on_request_order() {
        let mut forward = fixture("cpp_virtual_x64.elf");
        let addresses: Vec<_> = forward.program.image.functions.keys().copied().collect();
        let mut expected = HashMap::new();
        for addr in &addresses {
            expected.insert(*addr, forward.decompile(*addr, None, None).unwrap());
        }
        let mut reverse = fixture("cpp_virtual_x64.elf");
        for addr in addresses.iter().rev() {
            assert_eq!(
                reverse.decompile(*addr, None, None).unwrap(),
                expected[addr]
            );
        }
        for addr in addresses {
            assert_eq!(
                forward.decompile(addr, None, None).unwrap(),
                expected[&addr]
            );
        }
    }

    #[test]
    fn default_signature_databases_are_shared_between_binaries() {
        let first = fixture("cpp_virtual_x64_stripped.elf");
        let second = fixture("cpp_virtual_x64_stripped.elf");
        assert!(matches!(first.signature_database, Cow::Borrowed(_)));
        assert!(std::ptr::eq(
            first.signature_database.as_ref(),
            second.signature_database.as_ref(),
        ));
    }

    #[test]
    fn symbolic_identification_checks_named_functions_with_default_signatures() {
        use std::io::Read as _;

        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/library_signatures/xxhash.x86_64.O2.elf.gz");
        let compressed = std::fs::read(path).expect("read library fixture");
        let mut decoder = flate2::read::GzDecoder::new(compressed.as_slice());
        let mut bytes = Vec::new();
        decoder
            .read_to_end(&mut bytes)
            .expect("decode library fixture");
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("symbolic-signatures-{}.elf", std::process::id()));
        std::fs::write(&path, bytes).expect("write library fixture");
        let mut binary = Binary::open_with_signatures(
            &path,
            None,
            None,
            &SignatureOptions {
                defaults: false,
                files: Vec::new(),
            },
        )
        .expect("open named library fixture");
        binary.signature_options.defaults = true;
        assert!(binary.signature_database.entries.is_empty());
        let address = binary.find_address("XXH32").expect("named function");
        let matches = binary
            .symbolic_identifications()
            .expect("identify functions");
        let evidence = matches
            .get(&address)
            .expect("named function identification");
        assert_eq!(evidence.certainty, Certainty::Exact);
        assert!(
            evidence
                .candidates
                .iter()
                .any(|candidate| candidate.name == "XXH32")
        );
        std::fs::remove_file(path).expect("remove library fixture");
    }

    #[test]
    fn short_unnamed_functions_do_not_load_default_signatures() {
        let mut binary = fixture("pe64.exe");
        assert!(binary.signature_database.entries.is_empty());
        let mut eager = fixture("pe64.exe");
        let result = eager
            .apply_signatures(
                sigs::bundled_for_isa(eager.program.image.isa),
                None,
                MatchScope::Unnamed,
            )
            .unwrap();
        assert!(result.matches.is_empty());
        assert!(result.candidates.is_empty());
        for function in binary.functions() {
            assert_eq!(
                binary.decompile(function.addr, None, None).unwrap(),
                eager.decompile(function.addr, None, None).unwrap(),
            );
        }
    }

    #[test]
    fn single_function_analysis_is_bounded_and_reused() {
        let mut binary = fixture("go_probe");
        assert!(
            binary
                .program
                .image
                .functions
                .values()
                .all(|function| function.name.is_some()
                    || function.sources == [loader::NameSource::Call])
        );
        assert!(binary.signature_database.entries.is_empty());
        assert!(
            binary
                .program
                .image
                .functions
                .values()
                .all(|function| function.library.is_none())
        );
        let addr = binary.find("main.main").unwrap().addr;
        let code = binary.decompile(addr, None, None).unwrap();
        assert!(binary.analyses.len() <= 9);
        let count = binary.analyses.len();
        assert_eq!(binary.decompile(addr, None, None).unwrap(), code);
        assert_eq!(binary.analyses.len(), count);
        assert_eq!(binary.shared_analyses.len(), 1);
    }

    #[test]
    fn rust_single_function_skips_unprinted_callee_optimization() {
        for name in ["rust_probe", "rust_probe_arm64"] {
            let mut binary = fixture(name);
            let addr = binary.find("rust_probe::main").unwrap().addr;
            let code = binary.decompile(addr, None, None).unwrap();
            assert!(code.contains("stdio___print("), "{code}");
            assert_eq!(binary.analyses.len(), 1, "{name}");
            assert_eq!(binary.decompile(addr, None, None).unwrap(), code);
        }
    }

    #[test]
    fn timed_out_analysis_is_not_cached() {
        let mut binary = fixture("arm64.o");
        let addr = binary.find("pair_sum").expect("fixture function").addr;
        assert!(matches!(
            binary.analysis(addr, Some(Instant::now())),
            Err(Error::TimedOut)
        ));
        assert!(!binary.analyses.contains_key(&addr));
        let code = binary
            .decompile(addr, None, None)
            .expect("unlimited analysis");
        assert!(code.contains("pair_sum"));
        assert!(matches!(binary.analyses.get(&addr), Some(Ok(_))));
        assert_eq!(binary.decompile(addr, None, None).unwrap(), code);
    }

    #[test]
    fn decompile_string_wrapper_preserves_dependency_free_output() {
        let mut binary = fixture("arm64.o");
        let addr = binary.find("pair_sum").expect("fixture function").addr;
        let rendered = binary
            .decompile_with_dependencies(addr, None, None)
            .expect("typed decompilation");
        assert!(rendered.segment_bases.is_empty());
        assert_eq!(binary.decompile(addr, None, None).unwrap(), rendered.code);
        assert!(matches!(
            binary.decompile_with_dependencies(u64::MAX, None, None),
            Err(Error::NoFunctionAt(u64::MAX))
        ));
    }

    #[test]
    fn decompile_keeps_dependencies_from_cached_analysis() {
        let mut binary = fixture("x64_div.o");
        let addr = binary.find("smod3x").expect("fixture function").addr;
        let mut ir = FunctionIr::single_block(
            Isa::X86_64,
            vec![Stmt::Ret {
                value: Expr::Reg {
                    index: crate::arch::x86::FS_BASE,
                    width: 64,
                },
                at: None,
            }],
        );
        ir.addr = addr;
        ir.ret_type = CType::U64;
        binary.analyses.insert(
            addr,
            Ok(Analysis {
                callee_parameters: Default::default(),
                callee_orders: Default::default(),
                unused_parameters: Default::default(),
                import_parameters: Default::default(),
                ir,
                references: Vec::new(),
                simplification: Default::default(),
            }),
        );
        let rendered = binary
            .decompile_with_dependencies(addr, None, None)
            .expect("typed decompilation");
        assert_eq!(rendered.segment_bases.len(), 1);
        let dependency = &rendered.segment_bases[0];
        assert_eq!(dependency.segment, render::SegmentBase::Fs);
        assert!(
            rendered
                .code
                .contains(&format!("uint64_t {}(void);", dependency.provider))
        );
        assert_eq!(binary.decompile(addr, None, None).unwrap(), rendered.code);
    }
}
