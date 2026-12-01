//! What is found out about a whole program as its functions are analysed,
//! kept so that it is found out once.

pub(crate) mod pairs32;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use crate::error::LiftError;
use crate::ir::Block;
use crate::loader::Summary;

type Lifted = Result<Arc<Vec<Block>>, LiftError>;

/// The lifts made so far, by function start, size and extra block starts,
/// each with what it asked of its callees. Lifting reads nothing else that
/// changes, so a lift whose callees all still answer the same is the lift
/// made again.
#[derive(Debug, Default)]
pub struct Lifts(Mutex<HashMap<LiftKey, Vec<Arc<CachedLift>>>>);

type LiftKey = (u64, u64, Vec<u64>);

#[derive(Debug)]
struct CachedLift {
    answers: Vec<(u64, Summary)>,
    without_summaries: bool,
    blocks: Lifted,
}

/// A lift without callee summaries is kept alongside the recent ones made
/// with them.
pub(crate) const KEPT_LIFTS: usize = 3;

fn key(addr: u64, size: u64, targets: &HashSet<u64>) -> LiftKey {
    let mut targets: Vec<_> = targets.iter().copied().collect();
    targets.sort_unstable();
    (addr, size, targets)
}

impl Lifts {
    /// A lift of the function whose every recorded answer `same` accepts.
    /// `same` is called without the lock held: answering may lift other
    /// functions.
    pub(crate) fn find(
        &self,
        addr: u64,
        size: u64,
        targets: &HashSet<u64>,
        same: impl Fn(u64, Summary) -> bool,
    ) -> Option<Lifted> {
        let kept = self
            .0
            .lock()
            .expect("lifts lock")
            .get(&key(addr, size, targets))
            .cloned()
            .unwrap_or_default();
        kept.iter()
            .find(|lift| {
                lift.answers
                    .iter()
                    .all(|(target, summary)| same(*target, *summary))
            })
            .map(|lift| lift.blocks.clone())
    }

    /// Keeps a lift made with `answers` from its callees and returns it, or
    /// the one already kept for the same answers.
    pub(crate) fn record(
        &self,
        addr: u64,
        size: u64,
        targets: &HashSet<u64>,
        answers: Vec<(u64, Summary)>,
        without_summaries: bool,
        blocks: Lifted,
    ) -> Lifted {
        let mut lifts = self.0.lock().expect("lifts lock");
        let kept = lifts.entry(key(addr, size, targets)).or_default();
        if let Some(lift) = kept.iter().find(|lift| lift.answers == answers) {
            return lift.blocks.clone();
        }
        if kept.len() == KEPT_LIFTS {
            let oldest = kept
                .iter()
                .position(|lift| lift.without_summaries == without_summaries)
                .unwrap_or(0);
            kept.remove(oldest);
        }
        kept.push(Arc::new(CachedLift {
            answers,
            without_summaries,
            blocks: blocks.clone(),
        }));
        blocks
    }

    /// Drops the lifts of one function made with callee summaries. What
    /// asks for one again lifts again.
    pub(crate) fn forget_summarized(&self, addr: u64, size: u64, targets: &HashSet<u64>) {
        let mut lifts = self.0.lock().expect("lifts lock");
        if let Some(kept) = lifts.get_mut(&key(addr, size, targets)) {
            kept.retain(|lift| lift.without_summaries);
        }
    }

    /// Drops every lift of one function.
    pub(crate) fn forget(&self, addr: u64, size: u64, targets: &HashSet<u64>) {
        self.0
            .lock()
            .expect("lifts lock")
            .remove(&key(addr, size, targets));
    }

    /// Drops every lift.
    pub(crate) fn clear(&self) {
        self.0.lock().expect("lifts lock").clear();
    }

    #[cfg(test)]
    pub(crate) fn locked(&self) -> bool {
        self.0.try_lock().is_err()
    }

    /// The most lifts kept of any one function.
    #[cfg(test)]
    pub(crate) fn most_kept(&self) -> usize {
        let lifts = self.0.lock().expect("lifts lock");
        lifts.values().map(Vec::len).max().unwrap_or(0)
    }
}
