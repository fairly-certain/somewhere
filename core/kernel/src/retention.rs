//! Settled Operation memory retention and SQLite fallback (F202).
//!
//! Once an Operation settles, its in-memory journal (`Vec<Entry>`) is dropped immediately and
//! reads fall back to SQLite. Settled Operation records and their in-memory Intent keys stay
//! within a bounded window (`DEFAULT_SETTLED_WINDOW`, 256); evicted Operations remain
//! readable from SQLite, and Stage 1 `Admit` checks the SQLite `intent_keys` index on cache
//! misses so late retries stay idempotent and detect payload conflicts.

mod keys;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;

use sw_store::{Full, StoreError, Txn};

use crate::cursor::{Cursor, Seq};
use crate::entry::{Admitted, Body, Entry, EntryKind};
use crate::error::KernelError;
use crate::id::OperationId;
use crate::intent::Scope;
use crate::kernel::{Abort, Artifacts, Core, began, fold_notifications, fold_views, scope};
use crate::log::LogReader;
use crate::operation::{EffectStart, Operation, fold_step, fold_with_state};
use crate::pipeline;
use crate::principal::IntentKey;
use crate::state::TerminalKind;

#[cfg(test)]
pub(crate) use keys::INTENT_KEYS_TABLE;
pub(crate) use keys::{
    DURABLE_ENTRY_WINDOW, DecisionPolicy, ReadCache, ReaderCell, ResourceDisposition,
    check_existing_intent, ensure_decisions_index, ensure_intent_keys, entry_window_after_seq_conn,
    entry_window_before_seq_conn, load_decision_policies_for_conn, operation_last_seq_conn,
    record_intent_keys,
};

/// Default maximum number of unpinned settled Operation records kept in memory.
pub(crate) const DEFAULT_SETTLED_WINDOW: usize = 256;

/// Entries decoded per batch during startup log replay so peak startup memory stays bounded.
const REPLAY_BATCH: usize = 4_096;

/// Retention tracking and transient SQLite fallback caches held on [`Core`].
pub(crate) struct RetentionState {
    pub(crate) store_path: PathBuf,
    reader: ReaderCell,
    pub(crate) settled_limit: usize,
    pub(crate) settled_order: VecDeque<OperationId>,
    pub(crate) pinned_settled: Vec<OperationId>,
    pub(crate) settled_queued: BTreeSet<OperationId>,
    pub(crate) just_settled: Vec<OperationId>,
    pub(crate) fold_starts: BTreeMap<OperationId, EffectStart>,
    pub(crate) last_begun: BTreeMap<OperationId, Seq>,
    pub(crate) latest_confirmed: BTreeMap<OperationId, OperationId>,
    /// Reverse index of `Core::borrowed_by` so `evict_settled` drops evicted borrowers
    /// without scanning every lease.
    pub(crate) borrowed_leases_by_op: BTreeMap<OperationId, Vec<crate::id::LeaseId>>,
    record_cache: ReadCache<OperationId, Operation>,
    journal_cache: ReadCache<OperationId, Vec<Entry>>,
    pub(crate) last_seq: Seq,
    /// Highest `last_seq` among settled Operations evicted from `Core::records` by F202.
    /// Any `operations` View query with `after_seq >= evicted_max_seq` (or when `Seq::ZERO`)
    /// is guaranteed to be served completely from in-memory `Core::records`.
    pub(crate) evicted_max_seq: Seq,
    /// Resident `Core::records` ordered by `(record.last_seq, op_id)` for O(log N + k) tail
    /// range scans in the `operations` View without iterating all 1,024 resident records.
    pub(crate) by_last_seq: BTreeSet<(Seq, OperationId)>,
    /// Live (unsettled) Operations indexed by `(pinned_bundle_digest, context)` so the
    /// `modules` View reads Context-scoped `in_flight` ops in O(log N) without scanning
    /// retained settled history (P3).
    pub(crate) live_by_bundle: BTreeMap<
        (
            sw_digest::Digest<sw_digest::Bundle>,
            crate::context::ContextId,
        ),
        BTreeSet<OperationId>,
    >,
}

impl RetentionState {
    pub(crate) fn new(store_path: PathBuf) -> Self {
        Self {
            store_path,
            reader: ReaderCell::new(),
            settled_limit: DEFAULT_SETTLED_WINDOW,
            settled_order: VecDeque::new(),
            pinned_settled: Vec::new(),
            settled_queued: BTreeSet::new(),
            just_settled: Vec::new(),
            fold_starts: BTreeMap::new(),
            last_begun: BTreeMap::new(),
            latest_confirmed: BTreeMap::new(),
            borrowed_leases_by_op: BTreeMap::new(),
            record_cache: ReadCache::default(),
            journal_cache: ReadCache::default(),
            last_seq: Seq::ZERO,
            evicted_max_seq: Seq::ZERO,
            by_last_seq: BTreeSet::new(),
            live_by_bundle: BTreeMap::new(),
        }
    }

    pub(crate) fn clear_read_cache(&mut self) {
        self.record_cache.clear();
        self.journal_cache.clear();
    }

    #[cfg(test)]
    pub(crate) fn close_reader(&mut self) {
        self.clear_read_cache();
        self.reader.close();
    }

    #[cfg(test)]
    pub(crate) fn has_open_reader(&self) -> bool {
        self.reader.is_open()
    }

    pub(crate) fn with_reader<T>(
        &self,
        f: impl FnOnce(&rusqlite::Connection) -> T,
    ) -> Result<T, StoreError> {
        self.reader.with(&self.store_path, f)
    }
}

impl Core {
    /// Inserts `record` for `id` into `Core::records`, keeping `by_last_seq` and `live_by_bundle` in sync.
    pub(crate) fn insert_record(
        &mut self,
        id: OperationId,
        record: Operation,
    ) -> Option<Operation> {
        let new_seq = record.last_seq;
        let new_live = (!record.settled())
            .then(|| record.pinned.bundle.map(|d| (d, record.context.clone())))
            .flatten();
        let prior = self.records.insert(id, record);
        if let Some(ref old) = prior {
            self.retention.by_last_seq.remove(&(old.last_seq, id));
            crate::bundle_view::untrack_live_bundle(&mut self.retention, id, old);
        }
        self.retention.by_last_seq.insert((new_seq, id));
        if let Some(key) = new_live {
            self.retention
                .live_by_bundle
                .entry(key)
                .or_default()
                .insert(id);
        }
        prior
    }

    /// Removes `id` from `Core::records`, keeping `by_last_seq` and `live_by_bundle` in sync.
    pub(crate) fn remove_record(&mut self, id: OperationId) -> Option<Operation> {
        let removed = self.records.remove(&id);
        if let Some(ref old) = removed {
            self.retention.by_last_seq.remove(&(old.last_seq, id));
            crate::bundle_view::untrack_live_bundle(&mut self.retention, id, old);
        }
        removed
    }

    /// One Operation's journal, serving settled Operations transparently from SQLite.
    pub(crate) fn journal_of(&self, id: OperationId) -> &[Entry] {
        if let Some(journal) = self.journals.get(&id) {
            return journal.as_slice();
        }
        self.retention
            .journal_cache
            .get_or_load(id, || {
                self.retention
                    .with_reader(|conn| keys::load_journal_conn(conn, id))
                    .ok()
                    .flatten()
            })
            .map_or(&[], Vec::as_slice)
    }

    /// One Operation's record, reconstructing evicted settled Operations from SQLite.
    pub(crate) fn operation_of(&self, id: OperationId) -> Option<&Operation> {
        if let Some(record) = self.records.get(&id) {
            return Some(record);
        }
        if self.unreadable.contains_key(&id) {
            return None;
        }
        self.retention.record_cache.get_or_load(id, || {
            self.retention
                .with_reader(|conn| keys::load_operation_conn(conn, id))
                .ok()
                .flatten()
        })
    }

    /// One Operation's record inside an active SQLite connection/transaction, reconstructing
    /// settled Operations evicted by F202 directly from `conn`.
    pub(crate) fn operation_of_conn<'a>(
        &'a self,
        conn: &rusqlite::Connection,
        id: OperationId,
    ) -> Option<std::borrow::Cow<'a, Operation>> {
        if let Some(record) = self.records.get(&id) {
            return Some(std::borrow::Cow::Borrowed(record));
        }
        if self.unreadable.contains_key(&id) {
            return None;
        }
        keys::load_operation_conn(conn, id).map(std::borrow::Cow::Owned)
    }

    /// Whether the store holds any entry for `id` (in memory or on disk).
    pub(crate) fn has_operation(&self, id: OperationId) -> bool {
        if self.records.contains_key(&id) {
            return true;
        }
        if self.unreadable.contains_key(&id) {
            return false;
        }
        self.retention
            .with_reader(|conn| keys::operation_exists_conn(conn, id).ok())
            .ok()
            .flatten()
            .unwrap_or(false)
    }

    /// Whether `id` exists in memory or inside `tx`.
    pub(crate) fn has_operation_in_tx(
        &self,
        tx: &Txn<'_, Full>,
        id: OperationId,
    ) -> Result<bool, Abort> {
        if self.records.contains_key(&id) {
            return Ok(true);
        }
        Ok(keys::operation_exists_conn(tx, id)?)
    }

    /// Looks up `(scope, key)` in memory first, falling back to SQLite `intent_keys`.
    pub(crate) fn lookup_key(&self, scope: &Scope, key: &IntentKey) -> Option<OperationId> {
        if let Some(id) = self.keys.get(&(scope.clone(), key.clone())).copied() {
            return Some(id);
        }
        self.retention
            .with_reader(|conn| keys::lookup_intent_key(conn, scope, key).ok().flatten())
            .ok()
            .flatten()
            .map(|s| s.operation)
    }

    /// Looks up `(scope, key)` in memory first, falling back to `tx` on SQLite `intent_keys`.
    pub(crate) fn lookup_key_in_tx(
        &self,
        tx: &Txn<'_, Full>,
        scope: &Scope,
        key: &IntentKey,
    ) -> Result<Option<OperationId>, Abort> {
        if let Some(id) = self.keys.get(&(scope.clone(), key.clone())).copied() {
            return Ok(Some(id));
        }
        Ok(keys::lookup_intent_key(tx, scope, key)?.map(|s| s.operation))
    }

    /// Whether `(scope, key)` already exists in memory or inside `tx`.
    pub(crate) fn has_key_in_tx(
        &self,
        tx: &Txn<'_, Full>,
        scope: &Scope,
        key: &IntentKey,
    ) -> Result<bool, Abort> {
        Ok(self.lookup_key_in_tx(tx, scope, key)?.is_some())
    }

    /// Replays the stored log in bounded batches at startup, refusing any Operation with an
    /// unreadable entry whole (S10) and dropping settled journals/evicting past the settled
    /// window as Operations settle so startup memory stays bounded.
    pub(crate) fn replay_log(&mut self, log: &LogReader) -> Result<(), KernelError> {
        let mut refused: BTreeSet<OperationId> = BTreeSet::new();
        let mut after = Seq::ZERO;
        loop {
            let batch = log.after(after, REPLAY_BATCH)?;
            if batch.is_empty() {
                break;
            }
            for logged in &batch {
                after = logged.cursor.seq;
                if let Err(unreadable) = &logged.entry
                    && let Some(op) = unreadable.operation
                {
                    refused.insert(op);
                }
            }
            if batch.len() < REPLAY_BATCH {
                break;
            }
        }
        let mut after = Seq::ZERO;
        let artifact = |r| log.artifact(r).ok().flatten();
        loop {
            let batch = log.after(after, REPLAY_BATCH)?;
            if batch.is_empty() {
                break;
            }
            let count = batch.len();
            for logged in batch {
                after = logged.cursor.seq;
                match logged.entry {
                    Ok(entry) if refused.contains(&entry.operation) => {
                        for folded in self.views.values_mut() {
                            folded.skip(logged.cursor.seq);
                        }
                    }
                    Ok(entry) => {
                        self.absorb_entry(logged.cursor, entry, &artifact);
                        if !self.retention.just_settled.is_empty() {
                            self.retire_settled();
                        }
                    }
                    Err(unreadable) => {
                        if let Some(op) = unreadable.operation {
                            self.unreadable.insert(op, unreadable);
                            let removed_parent = if let Some(removed) = self.remove_record(op) {
                                for dec_id in &removed.decisions {
                                    self.decision_policy.remove(dec_id);
                                }
                                removed.parent
                            } else {
                                None
                            };
                            self.prune_spawned_children_for(op, removed_parent);
                            self.journals.remove(&op);
                            self.retention.fold_starts.remove(&op);
                            self.retention.last_begun.remove(&op);
                            self.retention.latest_confirmed.remove(&op);
                            self.prune_borrowed_by(op);
                        }
                        for folded in self.views.values_mut() {
                            folded.skip(logged.cursor.seq);
                        }
                    }
                }
            }
            if count < REPLAY_BATCH {
                break;
            }
        }
        self.retire_settled();
        Ok(())
    }

    /// Takes one committed entry into memory using incremental folding when possible.
    pub(crate) fn absorb_entry(&mut self, cursor: Cursor, entry: Entry, artifact: &Artifacts<'_>) {
        let op = entry.operation;
        self.retention.last_seq = self.retention.last_seq.max(cursor.seq);
        let is_reopen = matches!(entry.body, Body::Admitted(Admitted::Reopen { .. }));
        let is_resnapshot = matches!(entry.body, Body::Resnapshot(_));

        let (prior_decisions, prior_parent) = match self.records.get(&op) {
            Some(r) => (Some(r.decisions.clone()), r.parent),
            None => (None, None),
        };
        let mut hydrated_decisions: Option<Vec<DecisionPolicy>> = None;
        if is_reopen {
            self.unqueue_settled(op);
            if !self.records.contains_key(&op) {
                hydrated_decisions = self
                    .retention
                    .with_reader(|conn| load_decision_policies_for_conn(conn, op).ok())
                    .ok()
                    .flatten();
            }
            if !self.journals.contains_key(&op) {
                let mut loaded = self
                    .retention
                    .with_reader(|conn| keys::load_journal_through_conn(conn, op, entry.seq))
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                if loaded.last().is_none_or(|e| e.seq < entry.seq) {
                    loaded.push(entry.clone());
                }
                if let Some(seq) = began(&loaded) {
                    self.retention.last_begun.insert(op, seq);
                }
                self.journals.insert(op, loaded);
            } else if let Some(journal) = self.journals.get_mut(&op) {
                journal.push(entry.clone());
            }
        }

        let folded = if !is_reopen
            && !is_resnapshot
            && self.records.contains_key(&op)
            && self.retention.fold_starts.contains_key(&op)
        {
            if let Some(journal) = self.journals.get_mut(&op) {
                journal.push(entry.clone());
            }
            match (
                self.remove_record(op),
                self.retention.fold_starts.remove(&op),
            ) {
                (Some(mut record), Some(mut start)) => {
                    match fold_step(&mut record, &entry, &mut start) {
                        Ok(()) => Ok((record, start)),
                        Err(unreadable) => Err(unreadable),
                    }
                }
                _ => {
                    let journal = self.journals.entry(op).or_default();
                    fold_with_state(journal)
                }
            }
        } else if is_reopen
            || matches!(entry.body, Body::Accepted(_) | Body::Intent(_))
            || self.journals.contains_key(&op)
        {
            if !is_reopen {
                let journal = self.journals.entry(op).or_default();
                journal.push(entry.clone());
            }
            let journal = self.journals.entry(op).or_default();
            fold_with_state(journal)
        } else {
            let (mut loaded, decisions) = self
                .retention
                .with_reader(|conn| {
                    (
                        keys::load_journal_through_conn(conn, op, entry.seq).unwrap_or_default(),
                        load_decision_policies_for_conn(conn, op).ok(),
                    )
                })
                .unwrap_or_default();
            if loaded.last().is_none_or(|e| e.seq < entry.seq) {
                loaded.push(entry.clone());
            }
            hydrated_decisions = decisions;
            fold_with_state(&loaded)
        };

        if matches!(entry.body, Body::EffectBegun(_)) {
            self.retention.last_begun.insert(op, entry.seq);
        }

        match folded {
            Ok((mut record, start)) => {
                if let Some(prior) = prior_decisions {
                    for id in prior {
                        if !record.decisions.contains(&id) {
                            record.decisions.push(id);
                        }
                    }
                } else if let Some(hydrated) = hydrated_decisions {
                    for (id, generation) in hydrated {
                        self.decision_policy.insert(id, generation);
                        if !record.decisions.contains(&id) {
                            record.decisions.push(id);
                        }
                    }
                }
                if entry.kind() == EntryKind::Intent {
                    self.keys.insert((scope(&record), record.key.clone()), op);
                    if let Some(parent) = record.parent
                        && !record.background
                    {
                        let children = self.spawned_children.entry(parent).or_default();
                        if !children.contains(&op) {
                            children.push(op);
                        }
                    }
                    for &lease_id in &record.borrowed_leases {
                        self.record_borrowed_by(lease_id, op);
                    }
                }
                if let Body::Admitted(
                    Admitted::Acquire {
                        borrowed_leases, ..
                    }
                    | Admitted::Answer {
                        borrowed_leases, ..
                    },
                ) = &entry.body
                {
                    for &lease_id in borrowed_leases {
                        self.record_borrowed_by(lease_id, op);
                    }
                }
                if let Body::Settled(settled) = &entry.body {
                    if let Some(generation) = settled.resource_generation
                        && let Some(decl) = self.registry.get(&record.capability).cloned()
                    {
                        let machines = pipeline::machine_names(&self.views);
                        for resource in pipeline::resources_in(
                            &machines,
                            &decl,
                            &record.arguments,
                            &record.context,
                        ) {
                            self.resources.written(resource, generation);
                        }
                    }
                    if crate::owner::is_owner(&record) {
                        self.retention.latest_confirmed.remove(&op);
                    } else if let Some(owner) = record.owner
                        && self.records.get(&owner).is_some_and(|o| !o.settled())
                        && record
                            .result
                            .as_ref()
                            .is_some_and(|r| r.state == TerminalKind::Succeeded)
                    {
                        self.retention.latest_confirmed.insert(owner, op);
                    }
                }
                if let Body::Result(result) = &entry.body
                    && record.capability.as_str().starts_with("kernel.module.")
                {
                    self.modules
                        .apply(&record, result, &self.registry, entry.at);
                }
                self.checkpoints.absorb(&record, &entry);
                if let Body::Result(result) = &entry.body {
                    let begun_seq = self
                        .retention
                        .last_begun
                        .get(&op)
                        .copied()
                        .or_else(|| self.journals.get(&op).and_then(|j| began(j)));
                    fold_views(
                        &mut self.views,
                        Some(&mut self.resources),
                        &self.registry,
                        &record,
                        result,
                        (entry.at, cursor.seq, begun_seq, &self.views_through),
                        artifact,
                    );
                }
                let journal_slice = self.journals.get(&op).map_or(&[][..], Vec::as_slice);
                fold_notifications(
                    self.router.as_mut(),
                    &self.views_through,
                    &record,
                    journal_slice,
                    &entry,
                    cursor.seq,
                    artifact,
                );
                let settled = record.settled();
                self.unreadable.remove(&op);
                self.insert_record(op, record);
                self.retention.fold_starts.insert(op, start);
                if settled {
                    self.ephemeral_arguments.remove(&op);
                    if !self.retention.settled_queued.contains(&op) {
                        self.retention.just_settled.push(op);
                    }
                }
            }
            Err(unreadable) => {
                if let Some(prior) = &prior_decisions {
                    for dec_id in prior {
                        self.decision_policy.remove(dec_id);
                    }
                }
                let removed_parent = if let Some(removed) = self.remove_record(op) {
                    for dec_id in &removed.decisions {
                        self.decision_policy.remove(dec_id);
                    }
                    removed.parent.or(prior_parent)
                } else {
                    prior_parent
                };
                self.prune_spawned_children_for(op, removed_parent);
                self.retention.fold_starts.remove(&op);
                self.retention.last_begun.remove(&op);
                self.retention.latest_confirmed.remove(&op);
                self.prune_borrowed_by(op);
                self.unreadable.insert(op, unreadable);
            }
        }
        if let Some(record) = self.records.get(&op).cloned()
            && record.capability.as_str() == crate::delegation::GRANT
        {
            crate::delegation::absorb(self, &record, &entry.body);
        }
        self.workspaces.apply(&entry);
        self.wake.apply(&entry);
        if let Body::Admitted(Admitted::Wait { subjects, .. }) = &entry.body {
            self.hydrate_evicted_wait_subjects(subjects, entry.seq);
        }
        self.tail.push(cursor, entry);
    }

    /// Removes `op` from `parent`'s `spawned_children` entry (dropping empty keys) and cleans
    /// `spawned_children[op]` of any children that are no longer live unsettled records.
    fn prune_spawned_children_for(&mut self, op: OperationId, parent: Option<OperationId>) {
        if let Some(parent) = parent
            && self.records.get(&parent).is_none_or(Operation::settled)
            && let Some(children) = self.spawned_children.get_mut(&parent)
        {
            children.retain(|&c| c != op);
            if children.is_empty() {
                self.spawned_children.remove(&parent);
            }
        }
        if let Some(mut children) = self.spawned_children.remove(&op) {
            children.retain(|c| self.records.get(c).is_some_and(|r| !r.settled()));
            if !children.is_empty() {
                self.spawned_children.insert(op, children);
            }
        }
    }

    /// Restores evicted `OperationSettled` / `LeaseReleased` subjects from durable SQLite
    /// state (through `wait_seq`) when a late waiter registers after the settled Operation
    /// has already been evicted from `WakeIndex::happened`.
    fn hydrate_evicted_wait_subjects(
        &mut self,
        subjects: &[crate::state::WaitSubject],
        wait_seq: Seq,
    ) {
        use crate::state::WaitSubject;

        for subject in subjects {
            if self.wake.happened(subject).is_some() {
                continue;
            }
            match subject {
                WaitSubject::OperationSettled(target_op) => {
                    let settled_failed = if let Some(record) = self.records.get(target_op) {
                        record.settled().then(|| {
                            record
                                .result
                                .as_ref()
                                .is_some_and(|r| r.state != TerminalKind::Succeeded)
                        })
                    } else {
                        self.retention
                            .with_reader(|conn| {
                                keys::load_operation_through_conn(conn, *target_op, wait_seq)
                            })
                            .ok()
                            .flatten()
                            .and_then(|record| {
                                record.settled().then(|| {
                                    record
                                        .result
                                        .as_ref()
                                        .is_some_and(|r| r.state != TerminalKind::Succeeded)
                                })
                            })
                    };
                    if let Some(failed) = settled_failed {
                        self.wake.hydrate_evicted_happened(subject.clone(), failed);
                    }
                }
                WaitSubject::LeaseReleased(lease_id)
                    if self.wake.has_pruned_leases()
                        && self.leases.find(*lease_id).is_none()
                        && !self
                            .records
                            .values()
                            .any(|r| !r.settled() && r.leases.contains(lease_id))
                        && self
                            .retention
                            .with_reader(|conn| {
                                let max_seq = wait_seq.min(self.retention.evicted_max_seq);
                                keys::lease_released_through_conn(conn, *lease_id, max_seq)
                            })
                            .ok()
                            .unwrap_or(false) =>
                {
                    self.wake.hydrate_evicted_happened(subject.clone(), false);
                }
                WaitSubject::LeaseReleased(_)
                | WaitSubject::OperationRead(_)
                | WaitSubject::OperationTrigger(_)
                | WaitSubject::LeaseFenced(_)
                | WaitSubject::Attempt(..)
                | WaitSubject::Time(_)
                | WaitSubject::DaemonReachable(_)
                | WaitSubject::ResourceReleased(_)
                | WaitSubject::External(_) => {}
            }
        }
    }

    /// Drops settled Operations' in-memory journals immediately, enforces the bounded settled
    /// record window (evicting oldest unpinned settled records and their in-memory keys), and
    /// clears transient read caches.
    pub(crate) fn retire_settled(&mut self) {
        let newly_settled = std::mem::take(&mut self.retention.just_settled);
        for op in newly_settled {
            if self.records.get(&op).is_some_and(Operation::settled) {
                self.journals.remove(&op);
                self.retention.last_begun.remove(&op);
                if self.retention.settled_queued.insert(op) {
                    self.retention.settled_order.push_back(op);
                }
            }
        }
        self.evict_settled();
        self.retention.clear_read_cache();
    }

    fn unqueue_settled(&mut self, op: OperationId) {
        if self.retention.settled_queued.remove(&op) {
            self.retention.settled_order.retain(|id| *id != op);
            self.retention.pinned_settled.retain(|id| *id != op);
        }
        self.retention.just_settled.retain(|id| *id != op);
    }

    fn is_pinned_settled(&self, record: &Operation) -> bool {
        if self.leases.all().any(|l| l.holder == record.id) {
            return true;
        }
        if record
            .parent
            .is_some_and(|p| self.records.get(&p).is_some_and(|parent| !parent.settled()))
        {
            return true;
        }
        if let Some(owner) = record.owner
            && self.records.get(&owner).is_some_and(|o| !o.settled())
        {
            if record.outcome_unknown() {
                return true;
            }
            if self.retention.latest_confirmed.get(&owner) == Some(&record.id) {
                return true;
            }
        }
        record.outcome_unknown()
            && self.leases.all().any(|l| {
                self.borrowed_by
                    .get(&l.id)
                    .is_some_and(|b| b.contains(&record.id))
            })
    }

    /// Number of settled Operation records currently retained in memory.
    pub(crate) fn settled_in_memory(&self) -> usize {
        self.records.values().filter(|r| r.settled()).count()
    }

    /// Evicts unpinned settled Operation records and transient SQLite read caches down to at
    /// most `keep` settled records without disturbing any live or pinned Operation (Tier 0
    /// soft-RSS shedding). Returns the number of settled records evicted.
    pub(crate) fn shed_settled_caches(&mut self, keep: usize) -> usize {
        let before = self.settled_in_memory();
        let saved_limit = self.retention.settled_limit;
        self.retention.settled_limit = saved_limit.min(keep);
        self.retire_settled();
        self.retention.settled_limit = saved_limit;
        before.saturating_sub(self.settled_in_memory())
    }

    fn record_borrowed_by(&mut self, lease_id: crate::id::LeaseId, op: OperationId) {
        let borrowers = self.borrowed_by.entry(lease_id).or_default();
        if !borrowers.contains(&op) {
            borrowers.push(op);
        }
        let tracked = self.retention.borrowed_leases_by_op.entry(op).or_default();
        if !tracked.contains(&lease_id) {
            tracked.push(lease_id);
        }
    }

    fn prune_borrowed_by(&mut self, op: OperationId) {
        if let Some(leases) = self.retention.borrowed_leases_by_op.remove(&op) {
            for lease_id in leases {
                if let Some(borrowers) = self.borrowed_by.get_mut(&lease_id) {
                    borrowers.retain(|&b| b != op);
                    if borrowers.is_empty() {
                        self.borrowed_by.remove(&lease_id);
                    }
                }
            }
        }
    }

    fn evict_settled(&mut self) {
        if !self.retention.pinned_settled.is_empty() {
            let pinned = std::mem::take(&mut self.retention.pinned_settled);
            let mut still_pinned = Vec::new();
            let mut unpinned = Vec::new();
            for id in pinned {
                match self.records.get(&id) {
                    Some(record) if record.settled() => {
                        if self.is_pinned_settled(record) {
                            still_pinned.push(id);
                        } else {
                            unpinned.push(id);
                        }
                    }
                    Some(_) | None => {
                        self.retention.settled_queued.remove(&id);
                    }
                }
            }
            self.retention.pinned_settled = still_pinned;
            for id in unpinned.into_iter().rev() {
                self.retention.settled_order.push_front(id);
            }
        }
        while self.retention.settled_order.len() > self.retention.settled_limit {
            let Some(id) = self.retention.settled_order.pop_front() else {
                break;
            };
            let Some(record) = self.records.get(&id) else {
                self.retention.settled_queued.remove(&id);
                continue;
            };
            if !record.settled() {
                self.retention.settled_queued.remove(&id);
                continue;
            }
            if self.is_pinned_settled(record) {
                self.retention.pinned_settled.push(id);
                continue;
            }
            if let Some(evicted) = self.remove_record(id) {
                self.retention.evicted_max_seq =
                    self.retention.evicted_max_seq.max(evicted.last_seq);
                for dec_id in &evicted.decisions {
                    self.decision_policy.remove(dec_id);
                }
                if let Some(owner) = evicted.owner
                    && self.records.get(&owner).is_none_or(Operation::settled)
                {
                    self.retention.latest_confirmed.remove(&owner);
                }
                if let Some(parent) = evicted.parent
                    && self.records.get(&parent).is_none_or(Operation::settled)
                    && let Some(children) = self.spawned_children.get_mut(&parent)
                {
                    children.retain(|&c| c != id);
                    if children.is_empty() {
                        self.spawned_children.remove(&parent);
                    }
                }
                let key = (scope(&evicted), evicted.key);
                if self.keys.get(&key) == Some(&id) {
                    self.keys.remove(&key);
                }
            }
            if let Some(mut children) = self.spawned_children.remove(&id) {
                children.retain(|c| self.records.get(c).is_some_and(|r| !r.settled()));
                if !children.is_empty() {
                    self.spawned_children.insert(id, children);
                }
            }
            self.prune_borrowed_by(id);
            self.wake.prune_settled(id);
            self.journals.remove(&id);
            self.retention.fold_starts.remove(&id);
            self.retention.last_begun.remove(&id);
            self.retention.latest_confirmed.remove(&id);
            self.retention.settled_queued.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod wave2a_soak_tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::Arc;

    use jiff::{SignedDuration, Timestamp};
    use serde_json::json;

    use super::DEFAULT_SETTLED_WINDOW;
    use crate::EffectError;
    use crate::effect::{
        Effect, EffectCall, EffectDone, EffectFuture, EffectOutcome, Execute, Receipt,
    };
    use crate::id::{LeaseId, OperationId, RngIds};
    use crate::intent::Intent;
    use crate::kernel::{Kernel, KernelConfig};
    use crate::log::Tail;
    use crate::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
    use crate::principal::{CapabilityName, IntentKey, Principal};
    use crate::registry::{CapabilityDecl, RegistryBuilder};
    use crate::schema::SchemaDoc;

    const TEST_CAP: &str = "test.soak.v1";

    struct NoopExecute;

    impl Execute for NoopExecute {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async {
                Ok(Receipt {
                    provider: "fake".into(),
                    native: json!({}),
                    output: Default::default(),
                    summary: "ok".into(),
                    resource_generation: None,
                })
            })
        }
    }

    fn test_policy() -> Policy {
        let allow = Layer::parse(
            "user",
            "layer: user\nversion: 1\nstatements:\n  - {id: allow-test, when: {action: 'test.*'}, effect: allow}\n",
        )
        .unwrap();
        Policy {
            layers: vec![Layer::shipped("test").unwrap(), allow],
            ceilings: BTreeMap::new(),
            saved: Saved::new(
                "saved",
                vec![SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                }],
            )
            .unwrap(),
            evaluator: sw_digest::digest("{}").unwrap(),
        }
    }

    fn open(path: &Path, seed: u64, now: Timestamp) -> Kernel {
        let mut builder = RegistryBuilder::new(1);
        let schema = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();
        builder
            .register(CapabilityDecl::new(
                CapabilityName::new(TEST_CAP).unwrap(),
                schema.clone(),
                schema,
                Effect::IdempotentWrite(Arc::new(NoopExecute)),
                "fake",
            ))
            .unwrap();
        let (kernel, _) = Kernel::open(
            path,
            builder.build().unwrap(),
            test_policy(),
            KernelConfig::default(),
            Box::new(RngIds::seeded(seed)),
            now,
        )
        .unwrap();
        kernel
    }

    fn assert_bounded(kernel: &Kernel, label: &str) {
        let max_settled = DEFAULT_SETTLED_WINDOW;
        let max_with_kernel = max_settled + 16;
        assert_eq!(DEFAULT_SETTLED_WINDOW, 256);
        assert!(
            kernel.settled_in_memory() <= max_settled,
            "{label}: settled_in_memory {} > {max_settled}",
            kernel.settled_in_memory()
        );
        assert!(
            kernel.core.records.len() <= max_with_kernel,
            "{label}: records.len() {} > {max_with_kernel}",
            kernel.core.records.len()
        );
        assert!(
            kernel.core.decision_policy.len() <= max_with_kernel,
            "{label}: decision_policy.len() {} > {max_with_kernel}",
            kernel.core.decision_policy.len()
        );
        assert!(
            kernel.core.wake.happened_len() <= max_with_kernel,
            "{label}: wake.happened_len() {} > {max_with_kernel}",
            kernel.core.wake.happened_len()
        );
        assert!(
            kernel.core.wake.released_by_len() <= max_with_kernel,
            "{label}: wake.released_by_len() {} > {max_with_kernel}",
            kernel.core.wake.released_by_len()
        );
        assert_eq!(
            kernel.core.spawned_children.len(),
            0,
            "{label}: spawned_children leaked"
        );
        assert_eq!(
            kernel.core.borrowed_by.len(),
            0,
            "{label}: borrowed_by leaked"
        );
        assert_eq!(
            kernel.core.retention.borrowed_leases_by_op.len(),
            0,
            "{label}: borrowed_leases_by_op leaked"
        );
        assert_eq!(
            kernel.core.retention.latest_confirmed.len(),
            0,
            "{label}: latest_confirmed leaked"
        );
        assert!(
            kernel.core.tail.len() <= 512,
            "{label}: tail.len() {} > 512",
            kernel.core.tail.len()
        );
        assert!(
            kernel.core.tail.estimated_bytes() <= Tail::DEFAULT_MAX_BYTES,
            "{label}: tail.estimated_bytes() {} > {}",
            kernel.core.tail.estimated_bytes(),
            Tail::DEFAULT_MAX_BYTES
        );
    }

    #[test]
    fn soak_2048_settled_operations_keep_all_kernel_maps_and_tail_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swd.db");
        let now: Timestamp = "2026-12-26T10:00:00Z".parse().unwrap();
        let total = 2_048usize;
        let mut kernel = open(&path, 42, now);
        assert_eq!(kernel.core.retention.settled_limit, DEFAULT_SETTLED_WINDOW);

        let mut ops: Vec<OperationId> = Vec::with_capacity(total);
        let wave_size = 64usize;
        let mut idx = 0usize;
        while idx < total {
            let end = (idx + wave_size).min(total);
            for i in idx..end {
                let op = kernel
                    .submit(
                        Intent {
                            principal: Principal::Person("alice@workstation".into()),
                            delegation: None,
                            key: IntentKey::new(format!("soak-{i}")).unwrap(),
                            capability: CapabilityName::new(TEST_CAP).unwrap(),
                            arguments: json!({"value": i}),
                            parent: None,
                            expires: None,
                            preconditions: Vec::new(),
                            context: Default::default(),
                        },
                        now,
                    )
                    .unwrap()
                    .operation();
                ops.push(op);
            }
            let step = kernel.step(now).unwrap();
            for req in step.effects {
                let op = req.attempt.operation;
                kernel
                    .effect_done(
                        EffectDone {
                            attempt: req.attempt,
                            outcome: EffectOutcome::Ran(Ok(Receipt {
                                provider: "fake".into(),
                                native: json!({"op": op.to_string()}),
                                output: Default::default(),
                                summary: "ok".into(),
                                resource_generation: None,
                            })),
                        },
                        now,
                    )
                    .unwrap();
            }
            idx = end;
        }

        // Attach synthetic parent/child, borrowed lease, and owner links onto the oldest
        // evicted-eligible settled op so we verify evict_settled prunes all three maps.
        let oldest_resident = kernel.core.retention.settled_order[0];
        let fake_lease = LeaseId::from_parts(now, 9_999);
        let dead_owner = OperationId::from_parts(now, 8_888);
        let dead_parent = OperationId::from_parts(now, 7_777);
        kernel.core.spawned_children.insert(oldest_resident, vec![]);
        kernel
            .core
            .spawned_children
            .entry(dead_parent)
            .or_default()
            .push(oldest_resident);
        if let Some(rec) = kernel.core.records.get_mut(&oldest_resident) {
            rec.parent = Some(dead_parent);
            rec.owner = Some(dead_owner);
        }
        kernel.core.record_borrowed_by(fake_lease, oldest_resident);
        kernel
            .core
            .retention
            .latest_confirmed
            .insert(dead_owner, oldest_resident);
        kernel
            .core
            .retention
            .latest_confirmed
            .insert(oldest_resident, dead_owner);
        // Submit + settle one more op to force oldest_resident out.
        let extra = kernel
            .submit(
                Intent {
                    principal: Principal::Person("alice@workstation".into()),
                    delegation: None,
                    key: IntentKey::new("soak-extra").unwrap(),
                    capability: CapabilityName::new(TEST_CAP).unwrap(),
                    arguments: json!({"value": 9999}),
                    parent: None,
                    expires: None,
                    preconditions: Vec::new(),
                    context: Default::default(),
                },
                now,
            )
            .unwrap()
            .operation();
        let step = kernel.step(now).unwrap();
        for req in step.effects {
            kernel
                .effect_done(
                    EffectDone {
                        attempt: req.attempt,
                        outcome: EffectOutcome::Ran(Ok(Receipt {
                            provider: "fake".into(),
                            native: json!({"op": extra.to_string()}),
                            output: Default::default(),
                            summary: "ok".into(),
                            resource_generation: None,
                        })),
                    },
                    now,
                )
                .unwrap();
        }

        assert_bounded(&kernel, "live after 2049 ops");
        let first = ops[0];
        assert!(!kernel.core.records.contains_key(&first));
        assert!(
            !kernel.decisions(first).unwrap().is_empty(),
            "evicted op's decisions remain readable from SQLite"
        );
        assert_eq!(kernel.operation(first).unwrap().id, first);

        // Reopen: startup replay + indexed resident decision loading stay strictly bounded.
        drop(kernel);
        let later = now + SignedDuration::from_mins(2);
        let reopened = open(&path, 43, later);
        assert_bounded(&reopened, "after restart");
        assert!(!reopened.core.records.contains_key(&first));
        assert!(
            !reopened.decisions(first).unwrap().is_empty(),
            "evicted op's decisions remain readable from SQLite after restart"
        );
        assert_eq!(reopened.operation(first).unwrap().id, first);
    }

    #[test]
    fn late_wait_on_evicted_failed_operation_hydrates_live_and_across_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("late-wait.db");
        let now: Timestamp = "2026-06-01T00:00:00Z".parse().unwrap();
        let mut kernel = open(&path, 55, now);

        // 1. Submit and settle a failing operation.
        let failed_op = kernel
            .submit(
                Intent {
                    principal: Principal::Person("alice@workstation".into()),
                    delegation: None,
                    key: IntentKey::new("failed-child").unwrap(),
                    capability: CapabilityName::new(TEST_CAP).unwrap(),
                    arguments: json!({"value": 0}),
                    parent: None,
                    expires: None,
                    preconditions: Vec::new(),
                    context: Default::default(),
                },
                now,
            )
            .unwrap()
            .operation();
        let step = kernel.step(now).unwrap();
        for req in step.effects {
            kernel
                .effect_done(
                    EffectDone {
                        attempt: req.attempt,
                        outcome: EffectOutcome::Ran(Err(crate::EffectError::new(
                            crate::error::Code::Failed,
                            crate::reason::SW_EFFECT_FAILED,
                            "boom",
                        ))),
                    },
                    now,
                )
                .unwrap();
        }
        assert!(kernel.operation(failed_op).unwrap().settled());

        // 2. Settle enough subsequent operations to evict `failed_op` past DEFAULT_SETTLED_WINDOW.
        for i in 0..(DEFAULT_SETTLED_WINDOW + 8) {
            let op = kernel
                .submit(
                    Intent {
                        principal: Principal::Person("alice@workstation".into()),
                        delegation: None,
                        key: IntentKey::new(format!("filler-{i}")).unwrap(),
                        capability: CapabilityName::new(TEST_CAP).unwrap(),
                        arguments: json!({"value": i}),
                        parent: None,
                        expires: None,
                        preconditions: Vec::new(),
                        context: Default::default(),
                    },
                    now,
                )
                .unwrap()
                .operation();
            let step = kernel.step(now).unwrap();
            for req in step.effects {
                kernel
                    .effect_done(
                        EffectDone {
                            attempt: req.attempt,
                            outcome: EffectOutcome::Ran(Ok(Receipt {
                                provider: "fake".into(),
                                native: json!({"op": op.to_string()}),
                                output: Default::default(),
                                summary: "ok".into(),
                                resource_generation: None,
                            })),
                        },
                        now,
                    )
                    .unwrap();
            }
        }
        assert!(
            !kernel.core.records.contains_key(&failed_op),
            "failed_op must have been evicted from memory"
        );
        let subject = crate::state::WaitSubject::OperationSettled(failed_op);
        assert_eq!(
            kernel.core.wake.happened(&subject),
            None,
            "eviction must prune settled op from WakeIndex::happened when no waiter exists"
        );

        // 3. A late waiter registers a wait on the evicted failed_op via the durable log.
        let waiter = kernel
            .submit(
                Intent {
                    principal: Principal::Person("alice@workstation".into()),
                    delegation: None,
                    key: IntentKey::new("late-waiter").unwrap(),
                    capability: CapabilityName::new(TEST_CAP).unwrap(),
                    arguments: json!({"value": 999}),
                    parent: None,
                    expires: None,
                    preconditions: Vec::new(),
                    context: Default::default(),
                },
                now,
            )
            .unwrap()
            .operation();
        let wait_entry = crate::entry::NewEntry::new(
            waiter,
            now,
            crate::entry::Body::Admitted(crate::entry::Admitted::Wait {
                subjects: vec![subject.clone()],
                policy: crate::state::WaitPolicy::Any,
                until: None,
                ask: None,
                interaction: None,
                deadline: None,
                purpose: None,
            }),
        )
        .unwrap();
        let committed = kernel
            .store
            .full(|tx| kernel.core.writer.append(tx, &[wait_entry]))
            .unwrap();
        for (cursor, entry) in committed {
            kernel.core.absorb_entry(cursor, entry, &|_| None);
        }

        // Live late wait immediately surfaces the failed wake from SQLite hydration.
        let pending = kernel.core.wake.pending();
        assert!(
            pending
                .iter()
                .any(|w| w.operation == waiter && w.subject == subject && w.failed),
            "late waiter must receive failed wake after eviction, got {pending:?}"
        );

        // 4. Restart before the wake event is emitted: replay_log must hydrate the exact same wake.
        drop(kernel);
        let reopened = open(&path, 56, now + SignedDuration::from_mins(1));
        let reopened_pending = reopened.core.wake.pending();
        assert!(
            reopened_pending
                .iter()
                .any(|w| w.operation == waiter && w.subject == subject && w.failed),
            "reopened late waiter must still receive failed wake, got {reopened_pending:?}"
        );
    }
}
