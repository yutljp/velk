//! Indicators of compromise gathered from one binary.

use std::collections::BTreeMap;
use std::time::Instant;

use super::Binary;
use crate::error::Result;
use crate::iocs::{Indicator, Reference};

/// Indicators by kind and value.
type Indicators = BTreeMap<(String, String), Indicator>;

/// The kind of indicator the string argument of a call to the import `name` is.
pub(super) fn ioc_api_kind(name: &str) -> Option<&'static str> {
    match name {
        "CreateMutexA" | "CreateMutexW" | "OpenMutexA" | "OpenMutexW" | "CreateEventA"
        | "CreateEventW" => Some("mutexEventName"),
        "InternetOpenA" | "InternetOpenW" | "WinHttpOpen" => Some("userAgent"),
        _ => None,
    }
}

/// The indicator of that kind and value, made when new, with `source` added
/// to where it was found.
fn found<'a>(
    indicators: &'a mut Indicators,
    kind: String,
    value: String,
    source: &str,
) -> &'a mut Indicator {
    let indicator = indicators
        .entry((kind.clone(), value.clone()))
        .or_insert_with(|| Indicator {
            kind,
            value,
            sources: Vec::new(),
            references: Vec::new(),
        });
    indicator.sources.push(source.to_owned());
    indicator
}

impl Binary {
    /// Classifies indicators in static strings and text recovered by bounded emulation.
    pub fn iocs(&mut self, deadline: Option<Instant>) -> Result<Vec<Indicator>> {
        let mut indicators = Indicators::new();
        if let Err(error) = self.static_string_indicators(&mut indicators, deadline) {
            return Err(error);
        }
        self.decoded_string_indicators(&mut indicators, deadline);
        if let Err(error) = self.crypto_constant_indicators(&mut indicators, deadline) {
            return Err(error);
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

    /// Adds the indicators in the string literals of the image, each with
    /// the places that refer to its string.
    fn static_string_indicators(
        &mut self,
        indicators: &mut Indicators,
        deadline: Option<Instant>,
    ) -> Result<()> {
        let index = match self.navigation(deadline) {
            Ok(index) => index,
            Err(error) => return Err(error),
        };
        for literal in index.strings() {
            for (kind, value) in crate::iocs::classify(&literal.text) {
                let indicator = found(indicators, kind, value, "staticString");
                for xref in &literal.xrefs {
                    indicator.references.push(Reference {
                        function: xref.function,
                        address: xref.block,
                    });
                }
            }
        }
        Ok(())
    }

    /// Adds the indicators in the strings emulation recovered. A string
    /// passed to a call that names a mutex, an event or a user agent is an
    /// indicator of that kind whatever its text.
    fn decoded_string_indicators(
        &mut self,
        indicators: &mut Indicators,
        deadline: Option<Instant>,
    ) {
        for string in self.decoded_strings(deadline) {
            let target_name = string
                .target
                .and_then(|target| self.program.image.imports.get(&target))
                .map(String::as_str);
            let mut classified = crate::iocs::classify(&string.text);
            if let Some(kind) = target_name.and_then(ioc_api_kind) {
                classified.push((kind.to_owned(), string.text.clone()));
            }
            for (kind, value) in classified {
                found(indicators, kind, value, "decodedString")
                    .references
                    .push(Reference {
                        function: string.function,
                        address: string.site,
                    });
            }
        }
    }

    /// Adds an indicator for each table of constants of a cipher or digest
    /// found in the image, with the functions that use it.
    fn crypto_constant_indicators(
        &mut self,
        indicators: &mut Indicators,
        deadline: Option<Instant>,
    ) -> Result<()> {
        let detected = match crate::xrefs::tables::detect(self, deadline) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        let Some(matches) = detected
            .get("matches")
            .and_then(serde_json::Value::as_array)
        else {
            return Ok(());
        };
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
            let indicator = found(
                indicators,
                "cryptoConstant".to_owned(),
                name.to_owned(),
                "staticConstant",
            );
            if let Some(functions) = matched
                .get("functions")
                .and_then(serde_json::Value::as_array)
            {
                for function in functions
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .filter_map(crate::addr::parse)
                {
                    indicator.references.push(Reference { function, address });
                }
            }
        }
        Ok(())
    }
}
