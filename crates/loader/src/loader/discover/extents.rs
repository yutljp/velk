//! Estimated extents must include code reached across another call entry.

use std::collections::HashSet;

use super::{Decode, Transfer};
use crate::loader::{Image, NameSource};

/// Extends each estimated size over the code its function reaches.
pub fn refine(image: &mut Image, decode: &dyn Decode) {
    let mut sizes = Vec::new();
    for function in image.functions.values() {
        if !function.size_estimated {
            continue;
        }
        let Some(section) = image.section_at(function.addr) else {
            continue;
        };
        let section_end = section.vaddr.saturating_add(section.file_size);
        let mut limit = section_end;
        for next in image.functions.range(function.addr.saturating_add(1)..) {
            if !next.1.sources.contains(&NameSource::Call) {
                limit = limit.min(*next.0);
                break;
            }
        }
        limit = limit.max(function.addr.saturating_add(function.size.unwrap_or(0)));
        if function.sources.contains(&NameSource::Call) {
            for (_, enclosing) in image.functions.range(..function.addr).rev() {
                if enclosing.size_estimated {
                    continue;
                }
                let end = enclosing.addr.saturating_add(enclosing.size.unwrap_or(0));
                if function.addr < end {
                    limit = limit.min(end);
                    break;
                }
            }
        }
        if let Some((&start, _)) = image
            .fragments
            .range(function.addr.saturating_add(1)..)
            .next()
        {
            limit = limit.min(start);
        }
        limit = limit.min(section_end);
        if limit <= function.addr {
            continue;
        }
        let reached = reachable_end(image, decode, function.addr, limit);
        let mut end = limit;
        for (&start, _) in image
            .functions
            .range(function.addr.saturating_add(1)..limit)
        {
            if start >= reached {
                end = start;
                break;
            }
        }
        sizes.push((function.addr, end - function.addr));
    }
    for (address, size) in sizes {
        image
            .functions
            .get_mut(&address)
            .expect("function exists")
            .size = Some(size);
    }
}

fn reachable_end(image: &Image, decode: &dyn Decode, start: u64, limit: u64) -> u64 {
    let mut pending = vec![start];
    let mut seen = HashSet::new();
    let mut end = start;
    while let Some(mut address) = pending.pop() {
        while (start..limit).contains(&address) && seen.insert(address) {
            let Some(bytes) = image.read_vaddr(address, (limit - address).min(15)) else {
                return limit;
            };
            let Some(step) = decode.step(bytes, address) else {
                return limit;
            };
            end = end.max(step.next);
            match step.transfer {
                Transfer::Branch(target) => pending.push(super::relocated(image, address, target)),
                Transfer::Jump(target) => {
                    pending.push(super::relocated(image, address, target));
                    break;
                }
                // An unresolved dispatch can reach cases beyond any candidate boundary.
                Transfer::IndirectJump => return limit,
                Transfer::Return | Transfer::Fault | Transfer::Stop => break,
                Transfer::Next | Transfer::Call(_) => {}
            }
            address = step.next;
        }
    }
    end
}
