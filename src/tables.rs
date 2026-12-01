//! Exact signatures for standard constant tables and decoded immediate groups.
use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::Instant;

use memchr::memmem::Finder;
use serde::Deserialize;

use crate::deadline::passed;
use crate::error::Result;
use crate::loader::Image;

#[derive(Deserialize)]
struct Signature {
    name: String,
    width: usize,
    values: Vec<String>,
    immediates: bool,
}

pub(crate) struct Pattern {
    pub(crate) name: String,
    pub(crate) immediates: bool,
    pub(crate) words: Vec<u64>,
    pub(crate) bytes: Vec<u8>,
    pub(crate) order: &'static str,
}

pub(crate) fn patterns() -> &'static [Pattern] {
    static PATTERNS: OnceLock<Vec<Pattern>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let signatures: Vec<Signature> =
            serde_json::from_str(include_str!("tables/signatures.json"))
                .expect("built-in signatures are valid JSON");
        let mut patterns = Vec::new();
        for signature in signatures {
            assert!(
                matches!(signature.width, 1 | 2 | 4 | 8),
                "built-in word widths are valid"
            );
            let words: Vec<u64> = signature
                .values
                .iter()
                .map(|word| u64::from_str_radix(word, 16).expect("built-in words are hexadecimal"))
                .collect();
            assert!(!words.is_empty(), "built-in signatures are nonempty");
            for little in [true, false] {
                if !little && signature.width == 1 {
                    continue;
                }
                let mut bytes = Vec::new();
                for word in &words {
                    if little {
                        bytes.extend_from_slice(&word.to_le_bytes()[..signature.width]);
                    } else {
                        bytes.extend_from_slice(&word.to_be_bytes()[8 - signature.width..]);
                    }
                }
                patterns.push(Pattern {
                    name: signature.name.clone(),
                    immediates: signature.immediates,
                    words: words.clone(),
                    bytes,
                    order: if signature.width == 1 {
                        "bytes"
                    } else if little {
                        "little"
                    } else {
                        "big"
                    },
                });
            }
        }
        patterns
    })
}

pub(crate) struct DataMatch {
    pub name: &'static str,
    pub address: u64,
    pub size: u64,
    pub(crate) section: String,
    pub(crate) order: &'static str,
}

pub(crate) fn data(image: &Image, deadline: Option<Instant>) -> Result<Vec<DataMatch>> {
    let mut searches = Vec::new();
    for section in &image.sections {
        // Instruction encodings are searched as decoded immediates instead.
        if section.executable {
            continue;
        }
        let Some(bytes) = crate::memory::section_bytes(image, section) else {
            continue;
        };
        for pattern in patterns() {
            if bytes.len() >= pattern.bytes.len() {
                searches.push((section, bytes, pattern));
            }
        }
    }
    let found = crate::parallel::map(&searches, |&(section, bytes, pattern)| {
        let mut matches = Vec::new();
        let finder = Finder::new(&pattern.bytes);
        let mut start = 0usize;
        while start < bytes.len() {
            if let Err(error) = passed(deadline) {
                return Err(error);
            }
            let Some(found) = finder.find(&bytes[start..]) else {
                break;
            };
            let Some(offset) = start.checked_add(found) else {
                break;
            };
            start = match offset.checked_add(1) {
                Some(start) => start,
                None => break,
            };
            let Some(address) = section.vaddr.checked_add(offset as u64) else {
                continue;
            };
            matches.push(DataMatch {
                name: &pattern.name,
                address,
                size: pattern.bytes.len() as u64,
                section: section.name.clone(),
                order: pattern.order,
            });
        }
        Ok(matches)
    });
    let mut result = Vec::new();
    for matches in found {
        match matches {
            Ok(matches) => result.extend(matches),
            Err(error) => return Err(error),
        }
    }
    // A longer exact match supplies the unambiguous name for shared prefixes.
    result.sort_by_key(|matched| {
        (
            matched.address,
            std::cmp::Reverse(matched.size),
            matched.name,
        )
    });
    Ok(result)
}

pub(crate) fn names(image: &Image) -> BTreeMap<u64, String> {
    let mut names = BTreeMap::new();
    let Ok(matches) = data(image, None) else {
        return names;
    };
    for matched in matches {
        names
            .entry(matched.address)
            .or_insert_with(|| matched.name.to_owned());
    }
    names
}

#[cfg(test)]
mod tests;
