//! Library signatures: building them, matching them and naming functions by them.

use std::collections::BTreeMap;
use std::time::Instant;

use super::{Binary, Identification, Match, SignatureBuild};
use crate::deadline::passed;
use crate::error::Result;
use crate::loader;
use crate::loader::library::Certainty;
use crate::render;
use crate::sigs::{self, Database, MatchScope};
use std::borrow::Cow;

impl Binary {
    pub(super) fn identify_selected(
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

    pub(super) fn apply_signatures(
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
