//! Dirty-subset extraction for [`Replica`] persistence without cloning unchanged folds (F37).

use sw_kernel::{Entry, OperationId};

use crate::replica::{Replica, Stored};

/// The dirty subset of a [`Replica`] to persist to the replicas' store, without cloning
/// unchanged folds.
#[derive(Debug, Clone)]
pub struct SaveDelta {
    pub origin: String,
    pub stored: Stored,
    pub reset: bool,
    pub views: Option<Vec<sw_kernel::replica::ViewState>>,
    pub journals: Vec<(OperationId, Vec<Entry>)>,
    pub proxied: Vec<(OperationId, Option<Vec<Entry>>)>,
}

impl Replica {
    /// Whether durable state (Views, open journals, proxied Operations, or metadata beyond
    /// routine heartbeat/cursor advances) changed and must be persisted to the store.
    pub fn needs_store_write(&self) -> bool {
        self.dirty.reset
            || self.dirty.views
            || !self.dirty.journals.is_empty()
            || !self.dirty.proxied.is_empty()
            || self.durable_meta_dirty
    }

    /// Extracts only the dirty subset of this replica for persistence and marks it saved.
    /// Returns `None` when only routine heartbeat/cursor state moved so idle exchanges
    /// perform zero `ReplicaFold` clones and zero SQLite writes.
    pub fn take_save_delta(&mut self) -> Option<SaveDelta> {
        if !self.needs_store_write() {
            self.moved = false;
            return None;
        }
        let reset = self.dirty.reset;
        let views = (reset || self.dirty.views).then(|| self.fold.states());
        let journals = if reset {
            self.fold
                .journals()
                .map(|(id, j)| (*id, j.to_vec()))
                .collect()
        } else {
            self.dirty
                .journals
                .iter()
                .map(|id| (*id, self.fold.journal(*id).to_vec()))
                .collect()
        };
        let proxied = if reset {
            self.proxied
                .all()
                .map(|(id, j)| (*id, Some(j.to_vec())))
                .collect()
        } else {
            self.dirty
                .proxied
                .iter()
                .map(|id| (*id, self.proxied.journal(*id).map(<[Entry]>::to_vec)))
                .collect()
        };
        let delta = SaveDelta {
            origin: self.origin.clone(),
            stored: self.stored(),
            reset,
            views,
            journals,
            proxied,
        };
        self.saved();
        Some(delta)
    }
}
