//! Parallel-work measurement over a 24-hour window of `lands.jsonl` records.

use std::collections::BTreeSet;

use jiff::{SignedDuration, Timestamp};

use crate::state::{Record, ResultKind};

/// The 24-hour window counted by [`parallel_work`], in seconds.
pub const MEASURE_WINDOW_SECS: i64 = 24 * 60 * 60;

/// Longest lock wait that is not counted as a fault, in milliseconds.
pub const MAX_LOCK_WAIT_MS: i64 = 60 * 1000;

/// Development-loop parallel-work measure over one day of records.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Parallel {
    /// Distinct worktrees that landed at least one commit (at least 1).
    pub agents: usize,
    /// Records showing lost or blocked work.
    pub faults: usize,
    /// Landed records that carried at least one commit.
    pub lands: usize,
}

/// Measures records in the 24 hours strictly after `end - 24h` and at or before `end`.
pub fn parallel_work(records: &[Record], end: Timestamp) -> Parallel {
    let start = end
        .checked_sub(SignedDuration::from_secs(MEASURE_WINDOW_SECS))
        .unwrap_or(Timestamp::MIN);
    let mut worktrees = BTreeSet::new();
    let mut m = Parallel::default();
    for r in records {
        if r.at <= start || r.at > end {
            continue;
        }
        if r.result == ResultKind::Landed && !r.commits.is_empty() {
            m.lands += 1;
            worktrees.insert(r.worktree.as_str());
        }
        if r.lock_wait_ms > MAX_LOCK_WAIT_MS
            || (r.result == ResultKind::Recovered && r.unrestored)
            || r.result == ResultKind::ChangedDuringCheck
        {
            m.faults += 1;
        }
    }
    m.agents = worktrees.len().max(1);
    m
}
