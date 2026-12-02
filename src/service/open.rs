//! Opening a binary: loading it with its annotations, signatures and cache.

use std::borrow::Cow;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::SystemTime;

use super::{Binary, OpenOptions, Session, SignatureOptions, cache};
use crate::error::{Error, Result};
use crate::loader::{self, Architecture};
use crate::program::Program;
use crate::render;
use crate::sigs::{self, Database, MatchScope};

fn canonicalize(path: &Path) -> Result<PathBuf> {
    match std::fs::canonicalize(path) {
        Ok(path) => Ok(path),
        Err(source) => Err(Error::Io {
            path: path.to_owned(),
            source,
        }),
    }
}

fn modified(path: &Path) -> Result<SystemTime> {
    std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .map_err(|source| Error::Io {
            path: path.to_owned(),
            source,
        })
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
                ..OpenOptions::default()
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
                ..OpenOptions::default()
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
                ..OpenOptions::default()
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

    /// Loads the input with its annotations: reads the project file, loads
    /// or restores the image, unpacks it when asked, applies the signature
    /// databases and writes the cache.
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
        let options = match options_with_project(options, project.as_ref()) {
            Ok(options) => options,
            Err(error) => return Err(error),
        };
        let read_at = SystemTime::now();
        let files = InputFiles {
            path: &path,
            project_path: &project_path,
            project: project.as_ref(),
        };
        let Loaded {
            mut program,
            source_digest,
            mut cache,
            reused,
        } = match load_program(&files, &options, signatures) {
            Ok(loaded) => loaded,
            Err(error) => return Err(error),
        };
        let unpacking = match unpack(&mut program, &options) {
            Ok(report) => report,
            Err(error) => return Err(error),
        };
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
        let database = match selected_database(signatures, needs_defaults, program.image.isa) {
            Ok(database) => database,
            Err(error) => return Err(error),
        };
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
}

/// The options to load with: those asked for, with the raw mapping the
/// project file records. A different mapping asked for is an error, and so
/// is unpacking a raw image.
fn options_with_project(
    options: &OpenOptions,
    project: Option<&crate::project::Project>,
) -> Result<OpenOptions> {
    let mut options = options.clone();
    if let Some(raw) = project.and_then(|project| project.raw.as_ref()) {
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
    Ok(options)
}

/// The input file and the annotations that go with it.
struct InputFiles<'a> {
    path: &'a Path,
    project_path: &'a Path,
    project: Option<&'a crate::project::Project>,
}

/// What `load_program` returns: the program, the digest of what it was made
/// from, the cache that holds it, and whether it was restored from that cache.
struct Loaded {
    program: Program,
    source_digest: Option<String>,
    cache: Option<cache::Cache>,
    reused: bool,
}

/// Loads the image, restoring what an earlier load saved in the cache when
/// the input is unchanged. The cache is not consulted when unpacking by
/// emulation is asked for.
fn load_program(
    files: &InputFiles,
    options: &OpenOptions,
    signatures: &SignatureOptions,
) -> Result<Loaded> {
    let mut source_digest = None;
    let mut cache = None;
    let mut saved = None;
    let program = match loader::load(
        files.path,
        options.arch,
        options.raw.as_ref(),
        &crate::lift::scan,
        |image| {
            if options.unpack.is_some() {
                return false;
            }
            source_digest = cache::image_source_digest(image, signatures);
            cache = cache::Cache::new(
                files.path,
                files.project_path,
                image.debug_path.as_deref(),
                source_digest.as_deref(),
                options,
                signatures,
                files.project,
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
    Ok(Loaded {
        program,
        source_digest,
        cache,
        reused,
    })
}

/// Unpacks `program` by emulation when the options ask for it, and returns
/// the report. A recovered image replaces `program`.
fn unpack(program: &mut Program, options: &OpenOptions) -> Result<Option<crate::unpack::Report>> {
    let Some(unpack) = &options.unpack else {
        return Ok(None);
    };
    let output = match crate::unpack::run_image(program, unpack) {
        Ok(output) => output,
        Err(error) => return Err(error),
    };
    if let Some(recovered) = output.image {
        *program = match loader::load_unpacked(&program.image, recovered, &crate::lift::scan) {
            Ok(image) => Program::new(image),
            Err(error) => return Err(error),
        };
    }
    Ok(Some(output.report))
}

/// The signatures to match: the bundled ones for the instruction set when
/// `needs_defaults`, with those of the files the options name. An entry of a
/// file that names no set takes the file's name as its set.
fn selected_database(
    signatures: &SignatureOptions,
    needs_defaults: bool,
    isa: crate::target::Isa,
) -> Result<Cow<'static, Database>> {
    let mut database = if needs_defaults {
        Cow::Borrowed(sigs::bundled_for_isa(isa))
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
    Ok(database)
}
