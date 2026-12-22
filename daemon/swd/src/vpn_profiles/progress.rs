//! What `swd` itself is doing for a connection attempt, which the VPN engine cannot see, and which
//! one-time codes were already sent.

use std::collections::BTreeMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::{Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use sw_family_vpn::StoredProfileRow;

/// A one-time code is refused on a second use for as long as servers accept it: its own 30 seconds
/// and the neighbouring windows most of them tolerate.
const USED_CODE_MEMORY: SignedDuration = SignedDuration::from_secs(90);

#[derive(Debug, Default)]
pub(crate) struct AttemptProgress {
    notes: Mutex<BTreeMap<String, (&'static str, Timestamp)>>,
    /// Keyed hashes of the last code sent per profile, never the codes.
    used: Mutex<BTreeMap<String, (u64, Timestamp)>>,
    hasher: RandomState,
}

impl AttemptProgress {
    pub(crate) fn note(&self, id: &str, phase: Option<&'static str>, now: Timestamp) {
        let mut notes = self.notes.lock().unwrap_or_else(PoisonError::into_inner);
        match phase {
            Some(phase) if notes.get(id).is_some_and(|(held, _)| *held == phase) => {}
            Some(phase) => {
                notes.insert(id.to_owned(), (phase, now));
            }
            None => {
                notes.remove(id);
            }
        }
    }

    pub(crate) fn mark_used(&self, id: &str, code: &str, now: Timestamp) {
        self.used
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.to_owned(), (self.hasher.hash_one(code.trim()), now));
    }

    pub(crate) fn was_used(&self, id: &str, code: &str, now: Timestamp) -> bool {
        self.used
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .is_some_and(|(hash, at)| {
                *hash == self.hasher.hash_one(code.trim())
                    && now.duration_since(*at) < USED_CODE_MEMORY
            })
    }

    /// Shows a noted step on `row` in place of what the engine last reported, which describes the
    /// attempt before this one.
    pub(crate) fn project(&self, row: &mut StoredProfileRow) {
        if row.state == "connected" {
            return;
        }
        let notes = self.notes.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((phase, since)) = notes.get(&row.id) {
            row.state = "connecting".into();
            row.phase = Some((*phase).to_owned());
            row.phase_since = Some(since.to_string());
            row.problem = None;
            row.problem_code = None;
            row.next_action = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_counts_as_used_until_its_window_has_passed() {
        let progress = AttemptProgress::default();
        let sent: Timestamp = "2026-12-22T12:00:00Z".parse().unwrap();
        progress.mark_used("work", "123456", sent);
        let later = |s| sent + SignedDuration::from_secs(s);
        assert!(progress.was_used("work", " 123456 ", later(20)));
        assert!(!progress.was_used("work", "654321", later(20)));
        assert!(!progress.was_used("other", "123456", later(20)));
        assert!(!progress.was_used("work", "123456", later(90)));
        assert!(!format!("{progress:?}").contains("123456"));
    }
}
