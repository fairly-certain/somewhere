//! Dirty-subset extraction for [`Replica`] persistence without cloning unchanged folds (F37).

use serde_json::Value;
use sw_kernel::{Entry, OperationId, Seq};

use crate::replica::{Replica, Stored};
use crate::wire::Tombstone;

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
    pub artifact_blobs: Vec<(String, Value)>,
    pub artifact_refs: Vec<(OperationId, Seq, String, String)>,
    pub artifact_tombstones: Vec<(OperationId, Tombstone)>,
    pub dropped_artifact_ops: Vec<OperationId>,
}

impl Replica {
    /// Whether durable state (Views, open journals, proxied Operations, content-addressed
    /// artifacts, or metadata beyond routine heartbeat/cursor advances) changed and must be
    /// persisted to the store.
    pub fn needs_store_write(&self) -> bool {
        self.dirty.reset
            || !self.dirty.views.is_empty()
            || !self.dirty.journals.is_empty()
            || !self.dirty.proxied.is_empty()
            || !self.dirty.artifact_blobs.is_empty()
            || !self.dirty.artifact_refs.is_empty()
            || !self.dirty.artifact_tombstones.is_empty()
            || !self.dirty.dropped_artifact_ops.is_empty()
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
        let views = if reset {
            Some(self.fold.states())
        } else if !self.dirty.views.is_empty() {
            Some(
                self.dirty
                    .views
                    .iter()
                    .filter_map(|name| self.fold.state(name))
                    .collect(),
            )
        } else {
            None
        };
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
        let artifact_blobs = if reset {
            self.artifacts
                .blobs()
                .map(|(digest, body)| (digest.to_owned(), body.clone()))
                .collect()
        } else {
            self.dirty
                .artifact_blobs
                .iter()
                .filter_map(|digest| {
                    self.artifacts
                        .blob(digest)
                        .map(|body| (digest.clone(), body.clone()))
                })
                .collect()
        };
        let artifact_refs = if reset {
            self.artifacts
                .refs()
                .map(|(op, seq, reference, digest)| {
                    (op, seq, reference.to_owned(), digest.to_owned())
                })
                .collect()
        } else {
            self.dirty.artifact_refs.clone()
        };
        let artifact_tombstones = if reset {
            Vec::new()
        } else {
            self.dirty.artifact_tombstones.clone()
        };
        let dropped_artifact_ops = if reset {
            Vec::new()
        } else {
            self.dirty.dropped_artifact_ops.iter().copied().collect()
        };
        let delta = SaveDelta {
            origin: self.origin.clone(),
            stored: self.stored(),
            reset,
            views,
            journals,
            proxied,
            artifact_blobs,
            artifact_refs,
            artifact_tombstones,
            dropped_artifact_ops,
        };
        self.saved();
        Some(delta)
    }

    /// Marks the replica for a full durable rewrite after a SQLite save fails so the next
    /// commit cannot advance the persisted cursor past an unpersisted fold or journal delta.
    pub fn mark_save_failed(&mut self) {
        self.dirty.reset = true;
        self.moved = true;
        self.durable_meta_dirty = true;
    }
}
