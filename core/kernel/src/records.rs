//! Single owner for resident Operation records and every derived in-memory index.
//!
//! `Records` keeps `records`, `journals`, `keys`, `live_ops` (grant-first), `by_last_seq`,
//! `live_by_bundle`, `settled_count`, and both directions of the borrowed-Lease relation in
//! sync through its mutators so no caller can update one index and forget another.

use std::collections::btree_map::{Keys, Values};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use sw_digest::{Bundle, Digest};

use crate::context::ContextId;
use crate::cursor::Seq;
use crate::entry::Entry;
use crate::id::{DecisionId, LeaseId, OperationId};
use crate::intent::Scope;
use crate::kernel::scope;
use crate::operation::Operation;
use crate::principal::IntentKey;

/// Sort key for live Operations in `live_ops`: grants (`false`) precede all other
/// Operations (`true`) so an expiring grant ends its run before the same step starts them.
pub(crate) type LiveKey = (bool, OperationId);

/// Bundle-scoped lookup key for live Operations in `live_by_bundle`.
pub(crate) type BundleKey = (Digest<Bundle>, ContextId);

/// Resident Operation records together with their journals, key index, and derived indices.
#[derive(Default)]
pub(crate) struct Records {
    records: BTreeMap<OperationId, Operation>,
    journals: BTreeMap<OperationId, Vec<Entry>>,
    keys: BTreeMap<(Scope, IntentKey), OperationId>,
    live_ops: BTreeSet<LiveKey>,
    by_last_seq: BTreeSet<(Seq, OperationId)>,
    live_by_bundle: BTreeMap<BundleKey, BTreeSet<OperationId>>,
    settled_count: usize,
    borrowed_by: BTreeMap<LeaseId, BTreeSet<OperationId>>,
    borrowed_leases_by_op: BTreeMap<OperationId, BTreeSet<LeaseId>>,
}

fn live_key(id: OperationId, record: &Operation) -> LiveKey {
    (record.capability.as_str() != crate::delegation::GRANT, id)
}

fn bundle_key(record: &Operation) -> Option<BundleKey> {
    (!record.settled())
        .then(|| record.pinned.bundle.map(|d| (d, record.context.clone())))
        .flatten()
}

impl Records {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    // ---- Record reads ----

    pub(crate) fn get(&self, id: &OperationId) -> Option<&Operation> {
        self.records.get(id)
    }

    pub(crate) fn contains_key(&self, id: &OperationId) -> bool {
        self.records.contains_key(id)
    }

    pub(crate) fn values(&self) -> Values<'_, OperationId, Operation> {
        self.records.values()
    }

    pub(crate) fn keys(&self) -> Keys<'_, OperationId, Operation> {
        self.records.keys()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.records.len()
    }

    // ---- Record mutators (single writer for every derived index) ----

    /// Inserts or replaces `record` for `id`, updating `by_last_seq`, `live_by_bundle`,
    /// `live_ops`, and `settled_count` atomically.
    pub(crate) fn upsert(&mut self, id: OperationId, record: Operation) -> Option<Operation> {
        let new_seq = record.last_seq;
        let new_settled = record.settled();
        let new_live = (!new_settled).then(|| live_key(id, &record));
        let new_bundle = bundle_key(&record);

        let prior = self.records.insert(id, record);
        if let Some(ref old) = prior {
            self.untrack_indices(id, old);
        }
        self.by_last_seq.insert((new_seq, id));
        if new_settled {
            self.settled_count = self.settled_count.saturating_add(1);
        }
        if let Some(key) = new_live {
            self.live_ops.insert(key);
        }
        if let Some(bkey) = new_bundle {
            self.live_by_bundle.entry(bkey).or_default().insert(id);
        }
        prior
    }

    /// Removes `id` from `records` and every derived record index.
    pub(crate) fn remove(&mut self, id: OperationId) -> Option<Operation> {
        let removed = self.records.remove(&id)?;
        self.untrack_indices(id, &removed);
        Some(removed)
    }

    fn untrack_indices(&mut self, id: OperationId, old: &Operation) {
        self.by_last_seq.remove(&(old.last_seq, id));
        if old.settled() {
            self.settled_count = self.settled_count.saturating_sub(1);
        } else {
            self.live_ops.remove(&live_key(id, old));
        }
        if let Some(d) = old.pinned.bundle
            && let Some(set) = self.live_by_bundle.get_mut(&(d, old.context.clone()))
        {
            set.remove(&id);
            if set.is_empty() {
                self.live_by_bundle.remove(&(d, old.context.clone()));
            }
        }
    }

    /// Drops the in-memory journal for a newly settled resident Operation.
    /// Returns `true` if `id` is resident and settled.
    pub(crate) fn settle(&mut self, id: OperationId) -> bool {
        if self.records.get(&id).is_some_and(Operation::settled) {
            self.journals.remove(&id);
            true
        } else {
            false
        }
    }

    /// Evicts `id` from `records`, `keys`, `journals`, `borrowed_by`, and all derived
    /// indices, returning the evicted record when it was resident.
    pub(crate) fn evict(&mut self, id: OperationId) -> Option<Operation> {
        let evicted = self.remove(id);
        if let Some(ref record) = evicted {
            let key = (scope(record), record.key.clone());
            if self.keys.get(&key) == Some(&id) {
                self.keys.remove(&key);
            }
        }
        self.prune_borrowed_by(id);
        self.journals.remove(&id);
        evicted
    }

    /// Temporarily overlays an uncommitted record into `records` without touching any
    /// derived index. Callers MUST restore the prior slot via [`Self::overlay_restore`]
    /// before returning (preserving rollback isolation on savepoint/transaction aborts).
    pub(crate) fn overlay_insert(
        &mut self,
        id: OperationId,
        record: Operation,
    ) -> Option<Operation> {
        self.records.insert(id, record)
    }

    /// Restores a slot saved by [`Self::overlay_insert`].
    pub(crate) fn overlay_restore(&mut self, id: OperationId, prior: Option<Operation>) {
        match prior {
            Some(prev) => {
                self.records.insert(id, prev);
            }
            None => {
                self.records.remove(&id);
            }
        }
    }

    /// Appends a Decision ID to `id`'s record if not already present. Decision lists do
    /// not participate in any derived index. Returns `true` when `id` is resident.
    pub(crate) fn push_decision(&mut self, id: OperationId, decision: DecisionId) -> bool {
        if let Some(record) = self.records.get_mut(&id) {
            if !record.decisions.contains(&decision) {
                record.decisions.push(decision);
            }
            true
        } else {
            false
        }
    }

    // ---- Derived index accessors ----

    /// O(1) count of settled Operation records currently resident in memory.
    pub(crate) fn settled_count(&self) -> usize {
        self.settled_count
    }

    /// Zero-allocation iterator over live Operation IDs, grants first.
    pub(crate) fn live_ops(&self) -> impl Iterator<Item = OperationId> + '_ {
        self.live_ops.iter().map(|&(_, id)| id)
    }

    /// Returns the next live Operation key strictly after `after` (or the first when
    /// `None`), allowing a loop to release its borrow on `Core` before mutating it.
    pub(crate) fn next_live_after(&self, after: Option<LiveKey>) -> Option<LiveKey> {
        match after {
            None => self.live_ops.iter().next().copied(),
            Some(prev) => self
                .live_ops
                .range((Bound::Excluded(prev), Bound::Unbounded))
                .next()
                .copied(),
        }
    }

    pub(crate) fn by_last_seq(&self) -> &BTreeSet<(Seq, OperationId)> {
        &self.by_last_seq
    }

    pub(crate) fn live_by_bundle(&self) -> &BTreeMap<BundleKey, BTreeSet<OperationId>> {
        &self.live_by_bundle
    }

    // ---- Journal accessors ----

    pub(crate) fn journal(&self, id: &OperationId) -> Option<&[Entry]> {
        self.journals.get(id).map(Vec::as_slice)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn journals_map(&self) -> &BTreeMap<OperationId, Vec<Entry>> {
        &self.journals
    }

    pub(crate) fn journal_mut(&mut self, id: &OperationId) -> Option<&mut Vec<Entry>> {
        self.journals.get_mut(id)
    }

    pub(crate) fn journal_entry_mut(&mut self, id: OperationId) -> &mut Vec<Entry> {
        self.journals.entry(id).or_default()
    }

    pub(crate) fn has_journal(&self, id: &OperationId) -> bool {
        self.journals.contains_key(id)
    }

    pub(crate) fn insert_journal(&mut self, id: OperationId, journal: Vec<Entry>) {
        self.journals.insert(id, journal);
    }

    pub(crate) fn remove_journal(&mut self, id: &OperationId) -> Option<Vec<Entry>> {
        self.journals.remove(id)
    }

    #[cfg(test)]
    pub(crate) fn journals_len(&self) -> usize {
        self.journals.len()
    }

    // ---- Key index accessors ----

    pub(crate) fn key(&self, scope: &Scope, key: &IntentKey) -> Option<OperationId> {
        self.keys.get(&(scope.clone(), key.clone())).copied()
    }

    pub(crate) fn insert_key(&mut self, scope: Scope, key: IntentKey, id: OperationId) {
        self.keys.insert((scope, key), id);
    }

    /// Removes the in-memory key owned by resident Operation `id`, if it still maps to `id`.
    pub(crate) fn remove_key_for(&mut self, id: OperationId) {
        if let Some(record) = self.records.get(&id) {
            let key = (scope(record), record.key.clone());
            if self.keys.get(&key) == Some(&id) {
                self.keys.remove(&key);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn keys_len(&self) -> usize {
        self.keys.len()
    }

    // ---- Borrowed-Lease bidirectional index ----

    pub(crate) fn borrowed_by(&self, lease_id: &LeaseId) -> Option<&BTreeSet<OperationId>> {
        self.borrowed_by.get(lease_id)
    }

    pub(crate) fn is_borrowed_by(&self, lease_id: &LeaseId, op: OperationId) -> bool {
        self.borrowed_by
            .get(lease_id)
            .is_some_and(|set| set.contains(&op))
    }

    pub(crate) fn record_borrowed_by(&mut self, lease_id: LeaseId, op: OperationId) {
        self.borrowed_by.entry(lease_id).or_default().insert(op);
        self.borrowed_leases_by_op
            .entry(op)
            .or_default()
            .insert(lease_id);
    }

    pub(crate) fn prune_borrowed_by(&mut self, op: OperationId) {
        if let Some(leases) = self.borrowed_leases_by_op.remove(&op) {
            for lease_id in leases {
                if let Some(borrowers) = self.borrowed_by.get_mut(&lease_id) {
                    borrowers.remove(&op);
                    if borrowers.is_empty() {
                        self.borrowed_by.remove(&lease_id);
                    }
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn borrowed_by_len(&self) -> usize {
        self.borrowed_by.len()
    }

    #[cfg(test)]
    pub(crate) fn borrowed_leases_by_op_len(&self) -> usize {
        self.borrowed_leases_by_op.len()
    }

    #[cfg(test)]
    pub(crate) fn get_mut_for_test(&mut self, id: &OperationId) -> Option<&mut Operation> {
        self.records.get_mut(id)
    }
}

/// Moves elements at `indices` out of `values` in the order listed, with zero element
/// clones and zero indexing panics.
pub(crate) fn take_by_index<T>(values: Vec<T>, indices: &[usize]) -> Vec<T> {
    let mut slots: Vec<Option<T>> = values.into_iter().map(Some).collect();
    indices
        .iter()
        .filter_map(|&i| slots.get_mut(i).and_then(Option::take))
        .collect()
}
