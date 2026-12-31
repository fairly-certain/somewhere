//! The life of a connection attempt inside `swd`: who owns it, what `swd` is doing for it that the
//! VPN engine cannot see, and which one-time codes were already sent.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, RandomState};
use std::sync::{Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use sw_vpn_types::{StoredProfileRow, VpnProfileStore as _};

use super::HostVpnProfileStore;

/// A one-time code is refused on a second use for as long as servers accept it: its own 30 seconds
/// and the neighbouring windows most of them tolerate.
const USED_CODE_MEMORY: SignedDuration = SignedDuration::from_secs(90);

#[derive(Debug, Default)]
pub(crate) struct AttemptProgress {
    notes: Mutex<BTreeMap<String, (&'static str, Timestamp)>>,
    /// Keyed hashes of the last code sent per profile, never the codes.
    used: Mutex<BTreeMap<String, (u64, Timestamp)>>,
    hasher: RandomState,
    /// Profiles a person turned off since they last asked for them.
    turned_off: Mutex<BTreeSet<String>>,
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

    pub(crate) fn note_turned_off(&self, id: &str, off: bool) {
        let mut turned_off = self
            .turned_off
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if off {
            turned_off.insert(id.to_owned());
        } else {
            turned_off.remove(id);
        }
    }

    pub(crate) fn was_turned_off(&self, id: &str) -> bool {
        self.turned_off
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(id)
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

impl HostVpnProfileStore {
    // The store owns starts and cleanup even after an individual connect future is dropped.
    pub(super) fn track_connection_task(
        &self,
        runtime: &tokio::runtime::Handle,
        task: impl Future<Output = ()> + Send + 'static,
    ) {
        let mut tasks = self
            .connect_tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while let Some(done) = tasks.try_join_next() {
            if let Err(error) = done {
                tracing::warn!(%error, "VPN helper task stopped");
            }
        }
        tasks.spawn_on(task, runtime);
    }

    pub(crate) async fn finish_connection(
        &self,
        operation: sw_kernel_types::OperationId,
        state: sw_kernel_types::TerminalKind,
    ) {
        let mut owners = self.connect_owners.lock().await;
        let Some(id) = owners
            .iter()
            .find_map(|(id, owner)| (*owner == operation).then(|| id.clone()))
        else {
            return;
        };
        owners.remove(&id);
        self.note_phase(&id, None);
        if state != sw_kernel_types::TerminalKind::Succeeded
            && self
                .live_profile(&id)
                .await
                .is_some_and(|p| matches!(p.state.as_str(), "connecting" | "needs_code"))
            && let Err(error) = self.disconnect_via_backend(&id).await
        {
            tracing::warn!(%operation, profile = %id, %error, "could not stop pending VPN connection");
        }
    }

    /// Whether a connect request for `id` is still being worked on.
    pub(crate) async fn is_connecting(&self, id: &str) -> bool {
        self.connect_owners.lock().await.contains_key(id)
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
