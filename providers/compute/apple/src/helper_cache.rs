//! Generation-guarded TTL cache for Apple `container` runtime helper IDs.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use sw_compute::MachineState;

use super::Machine;

/// How long a resolved runtime helper identity stays cached before re-checking `ls` + `ps`.
pub(crate) const HELPER_CACHE_TTL: SignedDuration = SignedDuration::from_secs(10);

#[derive(Debug, Clone)]
struct CachedHelper {
    helper: String,
    cached_at: Timestamp,
}

#[derive(Debug, Default)]
struct State {
    entries: HashMap<String, CachedHelper>,
    generations: HashMap<String, u64>,
    global_gen: u64,
    reset_gen: u64,
}

impl State {
    fn current_gen(&self, name: &str) -> (u64, u64) {
        (
            self.global_gen,
            self.generations.get(name).copied().unwrap_or(0),
        )
    }

    fn target_gen(&self, name: &str) -> (u64, u64) {
        (
            self.reset_gen,
            self.generations.get(name).copied().unwrap_or(0),
        )
    }

    fn bump(&mut self, name: &str) {
        self.entries.remove(name);
        let entry = self.generations.entry(name.to_owned()).or_insert(0);
        *entry = entry.wrapping_add(1);
    }

    fn bump_all(&mut self) {
        self.entries.clear();
        self.global_gen = self.global_gen.wrapping_add(1);
        self.reset_gen = self.reset_gen.wrapping_add(1);
    }
}

#[derive(Debug, Default)]
pub(super) struct HelperCache(Mutex<State>);

impl HelperCache {
    pub(super) fn lifecycle_gen(&self, name: &str) -> (u64, u64) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .current_gen(name)
    }

    pub(super) fn target_gen(&self, name: &str) -> (u64, u64) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .target_gen(name)
    }

    pub(super) fn get(&self, name: &str, now: Timestamp) -> Option<String> {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = state.entries.get(name)?;
        if now.duration_since(entry.cached_at) < HELPER_CACHE_TTL {
            Some(entry.helper.clone())
        } else {
            state.entries.remove(name);
            None
        }
    }

    pub(super) fn insert_if_gen(
        &self,
        name: &str,
        helper: String,
        expected_gen: (u64, u64),
        now: Timestamp,
    ) -> bool {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.current_gen(name) != expected_gen {
            return false;
        }
        state.entries.insert(
            name.to_owned(),
            CachedHelper {
                helper,
                cached_at: now,
            },
        );
        true
    }

    pub(super) fn invalidate(&self, name: &str) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .bump(name);
    }

    pub(super) fn invalidate_all(&self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .bump_all();
    }

    pub(super) fn reconcile_listing(&self, listed: &[Machine]) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let stale: Vec<String> = state
            .entries
            .keys()
            .filter(|name| {
                !listed
                    .iter()
                    .any(|m| m.id == **name && m.state() == MachineState::Running)
            })
            .cloned()
            .collect();
        for name in stale {
            state.bump(&name);
        }
        for m in listed {
            if m.state() != MachineState::Running {
                state.bump(&m.id);
            }
        }
        // Advance global_gen so any in-flight discovery for an uncached machine omitted from this
        // listing cannot insert a stale helper, while already-cached running entries remain valid.
        state.global_gen = state.global_gen.wrapping_add(1);
    }
}
