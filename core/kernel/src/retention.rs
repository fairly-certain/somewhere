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
    /// Latest committed log entry timestamp observed during replay/absorb, used for
    /// deterministic `Kernel::open` pruning without depending on wall-clock `now`.
    pub(crate) last_entry_at: Option<jiff::Timestamp>,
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
            last_entry_at: None,
            evicted_max_seq: Seq::ZERO,
            by_last_seq: BTreeSet::new(),
            live_by_bundle: BTreeMap::new(),
        }
    }

    pub(crate) fn clear_read_cache(&mut self) {
        self.record_cache.clear();
        self.journal_cache.clear();
    }

    pub(crate) fn trim_read_caches(&mut self) {
        self.record_cache
            .clear_if_over(keys::MAX_READ_CACHE_ENTRIES);
        self.journal_cache
            .clear_if_over(keys::MAX_READ_CACHE_ENTRIES);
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

    /// One Operation's journal, serving settled Operations transparently from SQLite and
    /// returning `Cow::Owned` once `journal_cache` reaches `MAX_READ_CACHE_ENTRIES`.
    pub(crate) fn journal_of_cow(&self, id: OperationId) -> std::borrow::Cow<'_, [Entry]> {
        if let Some(journal) = self.journals.get(&id) {
            return std::borrow::Cow::Borrowed(journal.as_slice());
        }
        match self.retention.journal_cache.get_or_load_capped(
            id,
            keys::MAX_READ_CACHE_ENTRIES,
            || {
                self.retention
                    .with_reader(|conn| keys::load_journal_conn(conn, id))
                    .ok()
                    .flatten()
            },
        ) {
            Some(std::borrow::Cow::Borrowed(v)) => std::borrow::Cow::Borrowed(v.as_slice()),
            Some(std::borrow::Cow::Owned(v)) => std::borrow::Cow::Owned(v),
            None => std::borrow::Cow::Borrowed(&[]),
        }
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

    /// One Operation's record, returning `Cow::Owned` once `record_cache` reaches
    /// `MAX_READ_CACHE_ENTRIES` so bulk read traversals never grow the cache unboundedly.
    pub(crate) fn operation_of_cow(
        &self,
        id: OperationId,
    ) -> Option<std::borrow::Cow<'_, Operation>> {
        if let Some(record) = self.records.get(&id) {
            return Some(std::borrow::Cow::Borrowed(record));
        }
        if self.unreadable.contains_key(&id) {
            return None;
        }
        self.retention
            .record_cache
            .get_or_load_capped(id, keys::MAX_READ_CACHE_ENTRIES, || {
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
                        self.retention.last_seq = self.retention.last_seq.max(logged.cursor.seq);
                        self.retention.last_entry_at = Some(
                            self.retention
                                .last_entry_at
                                .map_or(entry.at, |prev| prev.max(entry.at)),
                        );
                        for (name, folded) in &mut self.views {
                            if self
                                .views_through
                                .get(name)
                                .is_none_or(|&through| logged.cursor.seq > through)
                            {
                                folded.skip(logged.cursor.seq);
                            }
                        }
                    }
                    Ok(entry) => {
                        self.absorb_entry(logged.cursor, entry, &artifact);
                        if !self.retention.just_settled.is_empty() {
                            self.retire_settled();
                        }
                    }
                    Err(unreadable) => {
                        self.retention.last_seq = self.retention.last_seq.max(logged.cursor.seq);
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
                        for (name, folded) in &mut self.views {
                            if self
                                .views_through
                                .get(name)
                                .is_none_or(|&through| logged.cursor.seq > through)
                            {
                                folded.skip(logged.cursor.seq);
                            }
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
        self.retention.last_entry_at = Some(
            self.retention
                .last_entry_at
                .map_or(entry.at, |prev| prev.max(entry.at)),
        );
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
                        None,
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

    pub(crate) fn is_pinned_settled(&self, record: &Operation) -> bool {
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

#[cfg(test)]
mod wave5_review_tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::Arc;

    use jiff::{SignedDuration, Timestamp};
    use serde_json::json;

    use crate::cursor::{Epoch, Seq};
    use crate::effect::{Effect, EffectCall, EffectFuture, Execute, Receipt};
    use crate::entry::{Body, EffectBegun, NewEntry, ResultRecorded};
    use crate::id::{OperationId, RngIds};
    use crate::intent::Intent;
    use crate::kernel::{Kernel, KernelConfig};
    use crate::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
    use crate::principal::{CapabilityName, IntentKey, Principal};
    use crate::registry::{CapabilityDecl, RegistryBuilder};
    use crate::schema::SchemaDoc;
    use crate::state::TerminalKind;
    use crate::{DynamicFeed, FoldSpec, ViewDecl};
    use sw_kernel_types::{
        LeaseDecl, LeaseOn, LeaseScope, Mode, ResourceAt, ResourceKind, RestartCount,
    };

    const OBS_CAP: &str = "git.observe.v1";
    const DEL_CAP: &str = "machine.delete.v1";

    struct NoopExecute;
    impl Execute for NoopExecute {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, crate::EffectError>> {
            Box::pin(async { unreachable!() })
        }
    }

    fn policy() -> Policy {
        let allow = Layer::parse(
            "user",
            "layer: user\nversion: 1\nstatements:\n  - {id: allow-git, when: {action: 'git.*'}, effect: allow}\n  - {id: allow-machine, when: {action: 'machine.*'}, effect: allow}\n",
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

    fn claims_view() -> ViewDecl {
        ViewDecl {
            fold: FoldSpec {
                view: "claims".into(),
                key: "/key".into(),
                replace: true,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            capability: CapabilityName::new("claims.assert.v1").unwrap(),
            rows: "/claims".into(),
            source: None,
            updates: Vec::new(),
            completeness: None,
            resources: None,
            dynamic: Some(DynamicFeed {
                rows: "/claims".into(),
                subjects: Some("/claim_subjects".into()),
                principal_capabilities: vec![CapabilityName::new("claims.assert.v1").unwrap()],
            }),
            index: Some("/object_key".into()),
            partition: sw_kernel_types::ViewPartition::Context,
        }
    }

    fn open_claims(path: &Path, seed: u64, now: Timestamp) -> Kernel {
        let mut builder = RegistryBuilder::new(1);
        let schema = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();
        builder
            .register(CapabilityDecl::new(
                CapabilityName::new(OBS_CAP).unwrap(),
                schema.clone(),
                schema.clone(),
                Effect::RepeatableRead(Arc::new(NoopExecute)),
                "fake",
            ))
            .unwrap();
        builder
            .register(CapabilityDecl::new(
                CapabilityName::new("claims.assert.v1").unwrap(),
                schema.clone(),
                schema.clone(),
                Effect::IdempotentWrite(Arc::new(NoopExecute)),
                "fake",
            ))
            .unwrap();
        let mut delete_decl = CapabilityDecl::new(
            CapabilityName::new(DEL_CAP).unwrap(),
            schema.clone(),
            schema,
            Effect::IdempotentWrite(Arc::new(NoopExecute)),
            "fake",
        );
        delete_decl.leases.push(LeaseDecl {
            kind: ResourceKind::Resource,
            mode: Mode::ExclusiveWrite,
            on: LeaseOn::Member("/machine".into()),
            ttl: SignedDuration::from_mins(5),
            names: "machine".into(),
            waits: false,
            owned: true,
            scope: LeaseScope::Host,
        });
        delete_decl.releases = true;
        delete_decl.resource = Some(ResourceAt::Member("/machine".into()));
        builder.register(delete_decl).unwrap();
        let config = KernelConfig {
            views: vec![claims_view()],
            ..KernelConfig::default()
        };
        let (kernel, _) = Kernel::open(
            path,
            builder.build().unwrap(),
            policy(),
            config,
            Box::new(RngIds::seeded(seed)),
            now,
        )
        .unwrap();
        kernel
    }

    fn submit_only(
        kernel: &mut Kernel,
        cap: &str,
        key: &str,
        arguments: serde_json::Value,
        at: Timestamp,
    ) -> OperationId {
        kernel
            .submit(
                Intent {
                    principal: Principal::Person("alice@workstation".into()),
                    delegation: None,
                    key: IntentKey::new(key).unwrap(),
                    capability: CapabilityName::new(cap).unwrap(),
                    arguments,
                    parent: None,
                    expires: None,
                    preconditions: Vec::new(),
                    context: Default::default(),
                },
                at,
            )
            .unwrap()
            .operation()
    }

    fn append_entry(kernel: &mut Kernel, entry: NewEntry) {
        let committed = kernel
            .store
            .full(|tx| kernel.core.writer.append(tx, &[entry]))
            .unwrap();
        for (cursor, entry) in committed {
            kernel.core.absorb_entry(cursor, entry, &|_| None);
        }
    }

    fn emit_result(kernel: &mut Kernel, op: OperationId, output: serde_json::Value, at: Timestamp) {
        let output = output.as_object().unwrap().clone();
        let res = NewEntry::new(
            op,
            at,
            Body::Result(ResultRecorded {
                state: TerminalKind::Succeeded,
                summary: String::new(),
                artifacts: Vec::new(),
                error: None,
                last_entry: None,
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output,
            }),
        )
        .unwrap();
        append_entry(kernel, res);
    }

    fn emit_claim(
        kernel: &mut Kernel,
        key: &str,
        value: &str,
        at: Timestamp,
        stale_at: Timestamp,
    ) -> OperationId {
        let op = submit_only(kernel, OBS_CAP, key, json!({}), at);
        emit_result(
            kernel,
            op,
            json!({
                "claims": [{
                    "subject": "m1",
                    "resource": "m1",
                    "type": "branch",
                    "cardinality": "one",
                    "object": {"kind": "value", "value": value},
                    "stale_at": stale_at,
                }]
            }),
            at,
        );
        op
    }

    fn claim_rows_summary(kernel: &Kernel) -> Vec<(String, u64, u64, serde_json::Value)> {
        kernel
            .core
            .views
            .get("claims")
            .unwrap()
            .default
            .values()
            .map(|(k, row)| (k.clone(), row.runs, row.changes, row.current.clone()))
            .collect()
    }

    /// P1 #3: Refreshing an expired observer claim (>24h past `stale_at`) resets it to
    /// `runs = 1, changes = 0` identically in an uninterrupted authority, a reopened authority
    /// (pruned deterministically using `last_entry_at`), and a raw-log refold.
    #[test]
    fn expired_claim_refresh_is_deterministic_across_live_reopen_and_refold() {
        let dir = tempfile::tempdir().unwrap();
        let live_path = dir.path().join("live.db");
        let t0: Timestamp = "2026-12-26T00:00:00Z".parse().unwrap();
        let t_refresh = t0 + SignedDuration::from_hours(26);

        // Uninterrupted authority: emit claim at t0 (stale at t0 + 1h), refresh at t0 + 26h.
        let mut live = open_claims(&live_path, 10, t0);
        emit_claim(
            &mut live,
            "obs-1",
            "v1",
            t0,
            t0 + SignedDuration::from_hours(1),
        );
        emit_claim(
            &mut live,
            "obs-2",
            "v2",
            t_refresh,
            t_refresh + SignedDuration::from_hours(1),
        );
        let live_rows = claim_rows_summary(&live);
        assert_eq!(live_rows.len(), 1);
        assert_eq!(live_rows[0].1, 1, "expired key refresh must reset runs=1");
        assert_eq!(
            live_rows[0].2, 0,
            "expired key refresh must reset changes=0"
        );
        assert!(
            live.views_differing_from_the_log().unwrap().is_empty(),
            "live fold must match raw-log refold"
        );
        // Save a snapshot from the original live kernel (before any reopen) so the oracle
        // catches any divergence introduced by the very first reopen.
        let through = live.core.retention.last_seq;
        live.transact_for_test(|core, tx| crate::snapshot::save_view(core, tx, "claims", through))
            .unwrap();
        // Reopen with a rolled-back wall clock (t0 - 10h): `Kernel::open` must still prune
        // deterministically using `last_entry_at` (t_refresh), matching uninterrupted live fold!
        let reopened = crate::wave7a_migration_tests::assert_views_match_snapshot_and_raw_log(
            &live_path,
            live,
            |p| open_claims(p, 11, t0 - SignedDuration::from_hours(10)),
        );
        let reopened_rows = claim_rows_summary(&reopened);
        assert_eq!(reopened_rows, live_rows);
        assert!(
            reopened.views_differing_from_the_log().unwrap().is_empty(),
            "reopened fold must match raw-log refold"
        );
        drop(reopened);

        // Now verify the split case: emit at t0, reopen at t0 + 30h (with log only at t0, so
        // `last_entry_at == t0` and open does NOT prune prematurely), then emit refresh at
        // t_refresh -> STILL produces identical runs=1, changes=0!
        let split_path = dir.path().join("split.db");
        let mut k1 = open_claims(&split_path, 10, t0);
        emit_claim(
            &mut k1,
            "obs-1",
            "v1",
            t0,
            t0 + SignedDuration::from_hours(1),
        );
        drop(k1);
        let mut k2 = open_claims(&split_path, 12, t0 + SignedDuration::from_hours(30));
        // Still present before refresh because last_entry_at is t0 (no wall-clock drift!).
        assert_eq!(claim_rows_summary(&k2).len(), 1);
        emit_claim(
            &mut k2,
            "obs-2",
            "v2",
            t_refresh,
            t_refresh + SignedDuration::from_hours(1),
        );
        let split_rows = claim_rows_summary(&k2);
        assert_eq!(split_rows, live_rows);
        assert!(k2.views_differing_from_the_log().unwrap().is_empty());
    }

    /// P2 #4: An unreadable entry before the snapshot boundary must not be double-counted in
    /// `skipped` during `replay_log` or `views_differing_from_the_log` when `Kernel::open`
    /// prunes expired claims and saves a snapshot.
    #[test]
    fn unreadable_entry_before_snapshot_boundary_is_not_double_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("skip.db");
        let t0: Timestamp = "2026-12-26T00:00:00Z".parse().unwrap();
        let t_fresh = t0 + SignedDuration::from_hours(10);
        let t_later = t0 + SignedDuration::from_hours(26);

        let mut kernel = open_claims(&path, 20, t0);
        // Emit a claim that expires at t0 + 1h (still within 24h retention at t_fresh, expired at t_later).
        let old_op = submit_only(&mut kernel, OBS_CAP, "obs-old", json!({}), t0);
        emit_result(
            &mut kernel,
            old_op,
            json!({
                "claims": [{
                    "subject": "m-old",
                    "resource": "m-old",
                    "type": "branch",
                    "cardinality": "one",
                    "object": {"kind": "value", "value": "old"},
                    "stale_at": t0 + SignedDuration::from_hours(1),
                }]
            }),
            t0,
        );
        // Inject an unreadable log entry directly into SQLite under its own OperationId so
        // `old_op` is actually folded and later pruned on first reopen.
        let bogus_seq = kernel.core.retention.last_seq.get() + 1;
        let bogus_op = OperationId::from_parts(t0, 9_999);
        kernel
            .store
            .full(|tx| {
                tx.execute(
                    "INSERT INTO entries (seq, epoch, operation, kind, at, body) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    (
                        i64::try_from(bogus_seq).unwrap(),
                        i64::try_from(Epoch::new(1).get()).unwrap(),
                        bogus_op.to_string(),
                        "future_unknown_kind",
                        t0.to_string(),
                        "{}",
                    ),
                )?;
                Ok(())
            })
            .unwrap();
        // Emit a fresh claim at t_fresh (before `obs-old` exceeds 24h past stale_at, so folding
        // `obs-fresh` does not prune `obs-old` prematurely; `Kernel::open` will do the pruning).
        let fresh_op = submit_only(&mut kernel, OBS_CAP, "obs-fresh", json!({}), t_fresh);
        emit_result(
            &mut kernel,
            fresh_op,
            json!({
                "claims": [{
                    "subject": "m-fresh",
                    "resource": "m-fresh",
                    "type": "branch",
                    "cardinality": "one",
                    "object": {"kind": "value", "value": "fresh"},
                    "stale_at": t0 + SignedDuration::from_hours(20),
                }]
            }),
            t_fresh,
        );
        // Advance `last_entry_at` to `t_later` without folding dynamic claims so `reopened1`
        // performs the expiry prune and writes the `claims` view snapshot.
        let _ = submit_only(&mut kernel, OBS_CAP, "obs-tick", json!({}), t_later);
        drop(kernel);

        // First reopen replays from scratch, skips the unreadable entry once, prunes `obs-old`
        // using `last_entry_at == t_later`, and saves the snapshot at `last_seq`.
        let reopened1 = open_claims(&path, 21, t_later);
        let rows1 = claim_rows_summary(&reopened1);
        assert_eq!(rows1.len(), 1, "only obs-fresh should remain after prune");
        assert_eq!(rows1[0].3.get("subject"), Some(&json!("m-fresh")));
        assert_eq!(rows1[0].3.pointer("/object/value"), Some(&json!("fresh")));
        let has_snapshot: i64 = reopened1
            .store
            .reader()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM views WHERE name = 'claims'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            has_snapshot > 0,
            "first reopen must write a claims view snapshot"
        );
        assert!(
            reopened1.views_differing_from_the_log().unwrap().is_empty(),
            "first reopen with unreadable entry + expired claims must agree with log"
        );
        let skips_after_first: Vec<Seq> = reopened1
            .core
            .views
            .get("claims")
            .unwrap()
            .default
            .skipped()
            .to_vec();
        assert_eq!(skips_after_first, vec![Seq::new(bogus_seq)]);
        // Second reopen loads the snapshot containing `skipped` and MUST NOT double-count any
        // unreadable entry with `seq <= views_through`.
        let reopened2 = crate::wave7a_migration_tests::assert_views_match_snapshot_and_raw_log(
            &path,
            reopened1,
            |p| open_claims(p, 22, t_later),
        );
        assert_eq!(
            reopened2
                .core
                .views
                .get("claims")
                .unwrap()
                .default
                .skipped(),
            skips_after_first.as_slice(),
            "reopen across snapshot boundary must not duplicate skipped entries"
        );
        assert!(
            reopened2.views_differing_from_the_log().unwrap().is_empty(),
            "second reopen must agree with log"
        );
    }

    /// P1 regression: When an expired observer claim for a resource is pruned before a
    /// `releases: true` operation deletes that resource at `seq_del`, an overlapping older
    /// observer read with `began < seq_del` must NOT resurrect the claim (nor wipe unrelated
    /// claims on the same subject), and live, reopened, and raw-log-refolded views agree.
    #[test]
    fn p1_delete_fence_blocks_overlapping_read_after_expired_claim_pruned() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p1-fence.db");
        let t0: Timestamp = "2026-12-26T00:00:00Z".parse().unwrap();
        let t_del = t0 + SignedDuration::from_hours(26);

        let mut kernel = open_claims(&path, 30, t0);
        // Emit expired claim on resource `m1` plus an unrelated fresh claim on subject `m1`.
        let seed_op = submit_only(&mut kernel, OBS_CAP, "obs-seed", json!({}), t0);
        emit_result(
            &mut kernel,
            seed_op,
            json!({
                "claims": [
                    {
                        "subject": "m1",
                        "resource": "m1",
                        "type": "branch",
                        "cardinality": "one",
                        "object": {"kind": "value", "value": "stale-main"},
                        "stale_at": t0 + SignedDuration::from_hours(1),
                    },
                    {
                        "subject": "m1",
                        "resource": "other",
                        "type": "note",
                        "cardinality": "one",
                        "object": {"kind": "value", "value": "keep-me"},
                        "stale_at": t0 + SignedDuration::from_hours(48),
                    }
                ]
            }),
            t0,
        );

        // Start an overlapping observer read BEFORE delete (`began_seq < del_seq`).
        let stale_read_op = submit_only(
            &mut kernel,
            OBS_CAP,
            "obs-overlapping",
            json!({}),
            t0 + SignedDuration::from_hours(2),
        );
        let begun = NewEntry::new(
            stale_read_op,
            t0 + SignedDuration::from_hours(2),
            Body::EffectBegun(EffectBegun {
                provider: "fake".into(),
                worker: "w1".into(),
                restart: RestartCount::new(0),
            }),
        )
        .unwrap();
        append_entry(&mut kernel, begun);

        // Delete resource `m1` at `t_del`: prunes expired `m1` claim and records resource fence.
        let del_op = submit_only(
            &mut kernel,
            DEL_CAP,
            "del-m1",
            json!({"machine": "m1"}),
            t_del,
        );
        emit_result(&mut kernel, del_op, json!({"machine": "m1"}), t_del);

        // Overlapping read finishes after delete returning the deleted resource's claim AND
        // advertising `claim_subjects: ["m1"]` (production DynamicFeed configuration): the
        // fenced read must NOT resurrect `m1` and must NOT wipe unrelated `keep-me`.
        emit_result(
            &mut kernel,
            stale_read_op,
            json!({
                "claim_subjects": ["m1"],
                "claims": [{
                    "subject": "m1",
                    "resource": "m1",
                    "type": "branch",
                    "cardinality": "one",
                    "object": {"kind": "value", "value": "resurrected"},
                    "stale_at": t_del + SignedDuration::from_hours(1),
                }]
            }),
            t_del + SignedDuration::from_secs(1),
        );

        let live_rows = claim_rows_summary(&kernel);
        assert_eq!(live_rows.len(), 1, "only unrelated claim should remain");
        assert_eq!(live_rows[0].3.get("resource"), Some(&json!("other")));
        assert_eq!(
            live_rows[0].3.pointer("/object/value"),
            Some(&json!("keep-me"))
        );
        let live_fences = kernel
            .core
            .views
            .get("claims")
            .unwrap()
            .default
            .resource_fences()
            .clone();
        assert!(live_fences.contains_key("m1"));
        assert!(
            kernel.views_differing_from_the_log().unwrap().is_empty(),
            "live fold must match raw-log refold"
        );
        drop(kernel);

        // Reopen with rolled-back wall clock: rows, fences, and refold must match exactly.
        let reopened = open_claims(&path, 31, t0 - SignedDuration::from_hours(10));
        assert_eq!(claim_rows_summary(&reopened), live_rows);
        assert_eq!(
            reopened
                .core
                .views
                .get("claims")
                .unwrap()
                .default
                .resource_fences(),
            &live_fences
        );
        assert!(
            reopened.views_differing_from_the_log().unwrap().is_empty(),
            "reopened fold must match raw-log refold"
        );
    }

    /// P2 regression: When an observer parent link `parent -> parent/child` expires while
    /// `parent/child` is still fresh, reopening/pruning preserves the link, and refreshing
    /// `parent` without `parent/child` retires `parent/child` and prunes the old link.
    #[test]
    fn p2_expired_parent_link_preserved_until_dropped_then_retires_descendant() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p2-link.db");
        let t0: Timestamp = "2026-12-26T00:00:00Z".parse().unwrap();
        let t_child = t0 + SignedDuration::from_hours(20);
        let t_prune = t0 + SignedDuration::from_hours(26);
        let t_refresh = t0 + SignedDuration::from_hours(27);

        let mut kernel = open_claims(&path, 40, t0);
        // Emit parent -> parent/child link at t0 (expires >24h after t0 + 1h).
        let parent_op = submit_only(&mut kernel, OBS_CAP, "obs-parent", json!({}), t0);
        emit_result(
            &mut kernel,
            parent_op,
            json!({
                "claims": [{
                    "subject": "parent",
                    "resource": "parent",
                    "type": "child",
                    "cardinality": "many",
                    "object": {"kind": "subject", "subject": "parent/child"},
                    "stale_at": t0 + SignedDuration::from_hours(1),
                }]
            }),
            t0,
        );
        // Emit fresh descendant claim on parent/child at t_child (still within 24h at t_prune).
        let child_op = submit_only(&mut kernel, OBS_CAP, "obs-child", json!({}), t_child);
        emit_result(
            &mut kernel,
            child_op,
            json!({
                "claims": [{
                    "subject": "parent/child",
                    "resource": "parent",
                    "type": "status",
                    "cardinality": "one",
                    "object": {"kind": "value", "value": "running"},
                    "stale_at": t0 + SignedDuration::from_hours(30),
                }]
            }),
            t_child,
        );
        // Advance `last_entry_at` to `t_prune` without folding claims so reopen prunes.
        let _ = submit_only(&mut kernel, OBS_CAP, "obs-tick", json!({}), t_prune);
        drop(kernel);

        // Reopen at `t_prune`: parent link is expired (>24h past stale_at), child is fresh.
        // Pruning MUST preserve the parent link to guard future subtree reconciliation.
        let mut reopened = open_claims(&path, 41, t_prune);
        let before_drop = claim_rows_summary(&reopened);
        assert_eq!(
            before_drop.len(),
            2,
            "expired parent link and live child must both stay"
        );
        assert!(
            reopened.views_differing_from_the_log().unwrap().is_empty(),
            "reopened view with protected expired link must match log"
        );

        // Refresh `parent` WITHOUT the `parent/child` link: subtree reconciliation runs first
        // and retires `parent/child`, then expiry pruning removes the old link before insert.
        let refresh_op = submit_only(&mut reopened, OBS_CAP, "obs-refresh", json!({}), t_refresh);
        emit_result(
            &mut reopened,
            refresh_op,
            json!({
                "claims": [{
                    "subject": "parent",
                    "resource": "parent",
                    "type": "status",
                    "cardinality": "one",
                    "object": {"kind": "value", "value": "updated"},
                    "stale_at": t_refresh + SignedDuration::from_hours(1),
                }]
            }),
            t_refresh,
        );

        let after_drop = claim_rows_summary(&reopened);
        assert_eq!(
            after_drop.len(),
            1,
            "child and old parent link must both be gone"
        );
        assert_eq!(after_drop[0].3.get("subject"), Some(&json!("parent")));
        assert_eq!(after_drop[0].3.get("type"), Some(&json!("status")));
        assert_eq!(
            after_drop[0].3.pointer("/object/value"),
            Some(&json!("updated"))
        );
        assert!(
            reopened.views_differing_from_the_log().unwrap().is_empty(),
            "after dropping link, live fold must match raw-log refold"
        );
    }

    /// Multi-level P2 regression (`A -> B -> C`): when `A -> B` and `B -> C` are expired while
    /// `C` is live, refreshing `B` with a fresh status (omitting `C`) retires `C` and prunes
    /// `B -> C` while preserving `A -> B` because `B` is incoming-live, so a subsequent refresh
    /// dropping `A -> B` still retires `B`. Also checks release-only observer `previous` cleanup.
    #[test]
    fn p2_multilevel_parent_link_and_release_only_previous_match_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p2-multilevel.db");
        let t0: Timestamp = "2026-12-26T00:00:00Z".parse().unwrap();
        let t_c = t0 + SignedDuration::from_hours(20);
        let t_refresh_b = t0 + SignedDuration::from_hours(26);
        let t_drop_a = t0 + SignedDuration::from_hours(27);
        let t_del = t0 + SignedDuration::from_hours(28);

        let mut kernel = open_claims(&path, 50, t0);
        let ab_op = submit_only(&mut kernel, OBS_CAP, "obs-ab", json!({}), t0);
        emit_result(
            &mut kernel,
            ab_op,
            json!({
                "claims": [
                    {
                        "subject": "a",
                        "resource": "a",
                        "type": "child",
                        "cardinality": "many",
                        "object": {"kind": "subject", "subject": "a/b"},
                        "stale_at": t0 + SignedDuration::from_hours(1),
                    },
                    {
                        "subject": "a/b",
                        "resource": "a",
                        "type": "child",
                        "cardinality": "many",
                        "object": {"kind": "subject", "subject": "a/b/c"},
                        "stale_at": t0 + SignedDuration::from_hours(1),
                    }
                ]
            }),
            t0,
        );
        let c_op = submit_only(&mut kernel, OBS_CAP, "obs-c", json!({}), t_c);
        emit_result(
            &mut kernel,
            c_op,
            json!({
                "claims": [{
                    "subject": "a/b/c",
                    "resource": "a",
                    "type": "status",
                    "cardinality": "one",
                    "object": {"kind": "value", "value": "live-c"},
                    "stale_at": t0 + SignedDuration::from_hours(30),
                }]
            }),
            t_c,
        );

        // Refresh `a/b` with fresh status and drop `a/b/c`: `a/b/c` retires, `a/b -> a/b/c`
        // prunes, and `a -> a/b` MUST stay protected by incoming live `a/b`.
        let b_op = submit_only(&mut kernel, OBS_CAP, "obs-b", json!({}), t_refresh_b);
        emit_result(
            &mut kernel,
            b_op,
            json!({
                "claims": [{
                    "subject": "a/b",
                    "resource": "a",
                    "type": "status",
                    "cardinality": "one",
                    "object": {"kind": "value", "value": "fresh-b"},
                    "stale_at": t_refresh_b + SignedDuration::from_hours(10),
                }]
            }),
            t_refresh_b,
        );
        let after_b = claim_rows_summary(&kernel);
        assert_eq!(after_b.len(), 2, "a->a/b link and fresh a/b must both stay");

        // Now refresh `a` dropping `a/b`: `a/b` MUST be retired!
        let a_drop_op = submit_only(&mut kernel, OBS_CAP, "obs-a-drop", json!({}), t_drop_a);
        emit_result(
            &mut kernel,
            a_drop_op,
            json!({
                "claims": [{
                    "subject": "a",
                    "resource": "a",
                    "type": "status",
                    "cardinality": "one",
                    "object": {"kind": "value", "value": "alone"},
                    "stale_at": t_drop_a + SignedDuration::from_hours(10),
                }]
            }),
            t_drop_a,
        );
        let after_a_drop = claim_rows_summary(&kernel);
        assert_eq!(after_a_drop.len(), 1, "a/b must be retired when a drops it");
        assert_eq!(after_a_drop[0].3.get("subject"), Some(&json!("a")));

        // Release-only delete on live observer claim `a` must clear `row.previous` immediately
        // so live and reopened folds match with zero diff.
        let del_op = submit_only(
            &mut kernel,
            DEL_CAP,
            "del-a",
            json!({"machine": "a"}),
            t_del,
        );
        emit_result(&mut kernel, del_op, json!({"machine": "a"}), t_del);
        let live_default = kernel.core.views.get("claims").unwrap().default.clone();
        assert!(
            live_default.values().all(|(_, r)| r.previous.is_none()),
            "release-only delete must clear observer row.previous"
        );
        drop(kernel);

        let reopened = open_claims(&path, 51, t_del);
        assert_eq!(
            reopened.core.views.get("claims").unwrap().default,
            live_default,
            "live fold after release-only delete must match reopened fold byte-for-byte"
        );
    }
}

#[cfg(test)]
mod wave7a_soak_tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use jiff::{SignedDuration, Timestamp};
    use serde_json::{Map, json};

    use super::DEFAULT_SETTLED_WINDOW;
    use super::keys::MAX_READ_CACHE_ENTRIES;
    use crate::EffectError;
    use crate::context::ContextId;
    use crate::effect::{
        Effect, EffectCall, EffectDone, EffectFuture, EffectOutcome, Execute, Receipt,
    };
    use crate::fold::FoldSpec;
    use crate::id::{LeaseId, OperationId, RngIds};
    use crate::intent::Intent;
    use crate::kernel::{Kernel, KernelConfig, ViewDecl};
    use crate::lease::{Mode, ResourceRef};
    use crate::log::Tail;
    use crate::notify::{
        Clause, MAX_NOTIFICATION_ROWS, NotificationRule, Predicate, RuleSource, Side,
    };
    use crate::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
    use crate::principal::{CapabilityName, IntentKey};
    use crate::registry::{CapabilityDecl, RegistryBuilder, SchemaDoc};
    use crate::schedule::{Recurrence, SourceBudget, UNCHANGED_KEY};

    const WRITE_CAP: &str = "test.soak.v1";
    const POLL_CAP: &str = "test.poll.v1";
    const CLAIMS_CAP: &str = "test.claims.observe.v1";
    const NOTIFY_CAP: &str = "test.notify.v1";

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
                    output: Map::new(),
                    summary: "ok".into(),
                    resource_generation: None,
                })
            })
        }
    }

    fn policy() -> Policy {
        let allow = Layer::parse(
            "user",
            "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: 'test.*'}, effect: allow}\n",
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

    fn open_soak(path: &std::path::Path, now: Timestamp) -> Kernel {
        let schema = SchemaDoc::parse(r#"{"type":"object","additionalProperties":true}"#).unwrap();
        let mut builder = RegistryBuilder::new(1);
        builder
            .register(CapabilityDecl::new(
                CapabilityName::new(WRITE_CAP).unwrap(),
                schema.clone(),
                schema.clone(),
                Effect::IdempotentWrite(Arc::new(NoopExecute)),
                "fake",
            ))
            .unwrap();
        let mut poll = CapabilityDecl::new(
            CapabilityName::new(POLL_CAP).unwrap(),
            schema.clone(),
            schema.clone(),
            Effect::RepeatableRead(Arc::new(NoopExecute)),
            "fake",
        );
        poll.retention = crate::state::Retention::LatestOnly;
        poll.schedule = Some(Recurrence {
            interval: SignedDuration::from_secs(60),
            jitter: SignedDuration::ZERO,
            while_failing: None,
            source: Arc::new(|_| Ok("inv".to_owned())),
            budget: SourceBudget {
                capacity: 1000,
                refill: crate::bucket::Rate {
                    tokens_per_hour: 100_000.0,
                },
            },
        });
        builder.register(poll).unwrap();
        builder
            .register(CapabilityDecl::new(
                CapabilityName::new(CLAIMS_CAP).unwrap(),
                schema.clone(),
                schema.clone(),
                Effect::RepeatableRead(Arc::new(NoopExecute)),
                "fake",
            ))
            .unwrap();
        builder
            .register(CapabilityDecl::new(
                CapabilityName::new(NOTIFY_CAP).unwrap(),
                schema.clone(),
                schema,
                Effect::RepeatableRead(Arc::new(NoopExecute)),
                "fake",
            ))
            .unwrap();

        let claims_view = ViewDecl {
            fold: FoldSpec {
                view: "claims".into(),
                key: "/key".into(),
                replace: true,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            capability: CapabilityName::new(CLAIMS_CAP).unwrap(),
            rows: "/claims".into(),
            source: None,
            updates: Vec::new(),
            completeness: None,
            resources: None,
            dynamic: Some(crate::DynamicFeed {
                rows: "/claims".into(),
                subjects: None,
                principal_capabilities: Vec::new(),
            }),
            index: Some("/object_key".into()),
            partition: sw_kernel_types::ViewPartition::Context,
        };
        let notify_rule = NotificationRule {
            id: "soak-alert".into(),
            source: RuleSource::Capability(CapabilityName::new(NOTIFY_CAP).unwrap()),
            key: "item:{id}".into(),
            rows: "/items".into(),
            alert_when: Predicate(vec![
                Clause::Exists(Side::Previous),
                Clause::is_in(Side::Previous, "status", &["running"]),
                Clause::is_in(Side::Current, "status", &["done"]),
            ]),
            keep: Vec::new(),
            show: Vec::new(),
            refetch: None,
            message: None,
            retain: Some(SignedDuration::from_hours(24)),
        };
        let config = KernelConfig {
            views: vec![claims_view],
            notifications: vec![notify_rule],
            own: crate::own::OwnSchedules {
                heartbeat: false,
                compaction: true,
            },
            ..KernelConfig::default()
        };
        Kernel::open(
            path,
            builder.build().unwrap(),
            policy(),
            config,
            Box::new(RngIds::seeded(777)),
            now,
        )
        .unwrap()
        .0
    }

    fn finish_with_output(
        kernel: &mut Kernel,
        op: OperationId,
        output: Map<String, serde_json::Value>,
        poll_op: Option<OperationId>,
        poll_output: &Map<String, serde_json::Value>,
        now: Timestamp,
    ) {
        let reqs = kernel.step(now).unwrap().effects;
        for req in reqs {
            let out = if req.attempt.operation == op {
                output.clone()
            } else if Some(req.attempt.operation) == poll_op {
                poll_output.clone()
            } else {
                Map::new()
            };
            kernel
                .effect_done(
                    EffectDone {
                        attempt: req.attempt,
                        outcome: EffectOutcome::Ran(Ok(Receipt {
                            provider: "fake".into(),
                            native: json!({}),
                            output: out,
                            summary: "ok".into(),
                            resource_generation: None,
                        })),
                    },
                    now,
                )
                .unwrap();
        }
    }

    fn run_compact(
        kernel: &mut Kernel,
        compact_op: OperationId,
        poll_op: OperationId,
        poll_output: &Map<String, serde_json::Value>,
        now: Timestamp,
    ) {
        // Trigger compaction and let step() execute `own::compact`, completing any effects
        // dispatched alongside it so no operation is left open.
        let trigger = crate::entry::NewEntry::new(
            compact_op,
            now,
            crate::entry::Body::Admitted(crate::entry::Admitted::Trigger {
                key: None,
                subject: crate::state::WaitSubject::OperationTrigger(compact_op),
            }),
        )
        .unwrap();
        kernel.append_for_test(vec![trigger]).unwrap();
        let reqs = kernel.step(now).unwrap().effects;
        for req in reqs {
            let out = if req.attempt.operation == poll_op {
                poll_output.clone()
            } else {
                Map::new()
            };
            kernel
                .effect_done(
                    EffectDone {
                        attempt: req.attempt,
                        outcome: EffectOutcome::Ran(Ok(Receipt {
                            provider: "fake".into(),
                            native: json!({}),
                            output: out,
                            summary: "ok".into(),
                            resource_generation: None,
                        })),
                    },
                    now,
                )
                .unwrap();
        }
    }

    #[test]
    fn soak_10k_mixed_operations_stay_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("soak10k.db");
        let mut now: Timestamp = "2026-12-26T00:00:00Z".parse().unwrap();
        let mut kernel = open_soak(&path, now);

        // Find the daemon's built-in compaction operation.
        let compact_op = kernel
            .core
            .records
            .values()
            .find(|r| r.capability.as_str() == crate::compact::CAPABILITY)
            .map(|r| r.id)
            .expect("kernel.log.compact.v1 must exist");

        // Start one recurring latest_only read (produces 1 Result, then 250+ unchanged polls).
        let poll_op = kernel
            .submit(
                Intent {
                    principal: "person@test".parse().unwrap(),
                    delegation: None,
                    parent: None,
                    key: IntentKey::new("poll-main").unwrap(),
                    capability: CapabilityName::new(POLL_CAP).unwrap(),
                    arguments: json!({}),
                    expires: None,
                    preconditions: Vec::new(),
                    context: ContextId::default(),
                },
                now,
            )
            .unwrap()
            .operation();
        let unchanged_out: Map<String, serde_json::Value> =
            Map::from_iter([(UNCHANGED_KEY.into(), json!(true))]);
        finish_with_output(
            &mut kernel,
            poll_op,
            json!({"items": [{"id": "inv-1", "status": "ok"}]})
                .as_object()
                .cloned()
                .unwrap(),
            None,
            &unchanged_out,
            now,
        );

        let total_writes = 9_600usize;
        let wave_size = 64usize;
        let mut written = 0usize;
        let mut poll_cycles = 0usize;
        let mut lease_counter = 0usize;
        let mut claim_counter = 0usize;
        let mut notify_counter = 0usize;

        while written < total_writes {
            let batch = wave_size.min(total_writes - written);
            for j in 0..batch {
                let idx = written + j;
                kernel
                    .submit(
                        Intent {
                            principal: "person@test".parse().unwrap(),
                            delegation: None,
                            parent: None,
                            key: IntentKey::new(format!("w-{idx}")).unwrap(),
                            capability: CapabilityName::new(WRITE_CAP).unwrap(),
                            arguments: json!({}),
                            expires: None,
                            preconditions: Vec::new(),
                            context: ContextId::default(),
                        },
                        now,
                    )
                    .unwrap();
            }
            written += batch;
            let reqs = kernel.step(now).unwrap().effects;
            for req in reqs {
                let out = if req.attempt.operation == poll_op {
                    unchanged_out.clone()
                } else {
                    Map::new()
                };
                kernel
                    .effect_done(
                        EffectDone {
                            attempt: req.attempt,
                            outcome: EffectOutcome::Ran(Ok(Receipt {
                                provider: "fake".into(),
                                native: json!({}),
                                output: out,
                                summary: "ok".into(),
                                resource_generation: None,
                            })),
                        },
                        now,
                    )
                    .unwrap();
            }

            // Every wave, exercise 8 distinct acquire+release lease cycles (1,200 distinct resources).
            kernel
                .store
                .full(|tx| {
                    for _ in 0..8 {
                        let res = ResourceRef {
                            kind: crate::lease::ResourceKind::Resource,
                            id: format!("soak-res-{lease_counter}"),
                            generation: 1,
                        };
                        lease_counter += 1;
                        let lid: LeaseId = kernel.core.new_id(now);
                        let req = crate::lease::LeaseRequest {
                            resource: res,
                            holder: poll_op,
                            mode: Mode::ExclusiveWrite,
                            ttl: SignedDuration::from_secs(60),
                            under: None,
                        };
                        let held = kernel
                            .core
                            .leases
                            .acquire(tx, lid, req, now)?
                            .expect("acquire");
                        kernel
                            .core
                            .leases
                            .release(tx, held.lease, poll_op)?
                            .expect("release");
                    }
                    Ok(())
                })
                .unwrap();

            // Periodically inject dynamic claims and notifications so expiry pruning runs under load.
            if poll_cycles.is_multiple_of(3) {
                let c_op = kernel
                    .submit(
                        Intent {
                            principal: "person@test".parse().unwrap(),
                            delegation: None,
                            parent: None,
                            key: IntentKey::new(format!("claim-{claim_counter}")).unwrap(),
                            capability: CapabilityName::new(CLAIMS_CAP).unwrap(),
                            arguments: json!({}),
                            expires: None,
                            preconditions: Vec::new(),
                            context: ContextId::default(),
                        },
                        now,
                    )
                    .unwrap()
                    .operation();
                let c_out = json!({
                    "claims": [{
                        "subject": format!("m-{claim_counter}"),
                        "resource": format!("m-{claim_counter}"),
                        "type": "status",
                        "cardinality": "one",
                        "object": {"kind": "value", "value": "up"},
                        "stale_at": now + SignedDuration::from_hours(1),
                    }]
                })
                .as_object()
                .cloned()
                .unwrap();
                claim_counter += 1;
                finish_with_output(&mut kernel, c_op, c_out, Some(poll_op), &unchanged_out, now);

                let n_op = kernel
                    .submit(
                        Intent {
                            principal: "person@test".parse().unwrap(),
                            delegation: None,
                            parent: None,
                            key: IntentKey::new(format!("notif-{notify_counter}")).unwrap(),
                            capability: CapabilityName::new(NOTIFY_CAP).unwrap(),
                            arguments: json!({}),
                            expires: None,
                            preconditions: Vec::new(),
                            context: ContextId::default(),
                        },
                        now,
                    )
                    .unwrap()
                    .operation();
                let n_out = json!({
                    "items": [{
                        "id": notify_counter,
                        "status": "running",
                    }]
                })
                .as_object()
                .cloned()
                .unwrap();
                notify_counter += 1;
                finish_with_output(&mut kernel, n_op, n_out, Some(poll_op), &unchanged_out, now);
            }

            // Periodically append a Repin to the recurring poll and run compaction while
            // `poll_op` is idle (before advancing `now` past its next scheduled read).
            if poll_cycles > 0 && poll_cycles.is_multiple_of(10) {
                let pinned = crate::generation::Generations {
                    registry: Some(u64::try_from(poll_cycles).unwrap()),
                    ..Default::default()
                };
                let repin = crate::entry::NewEntry::new(
                    poll_op,
                    now,
                    crate::entry::Body::Admitted(crate::entry::Admitted::Repin {
                        epoch: kernel.core.epoch,
                        pinned: Box::new(pinned),
                    }),
                )
                .unwrap();
                kernel.append_for_test(vec![repin]).unwrap();
                run_compact(&mut kernel, compact_op, poll_op, &unchanged_out, now);
            }

            // Advance 120s so the recurring poll runs an unchanged cycle each wave (~150 waves).
            now += SignedDuration::from_secs(120);
            poll_cycles += 1;
        }

        // One final overdue poll + compaction + expiry pass at `now + 26h`.
        now += SignedDuration::from_hours(26);
        finish_with_output(
            &mut kernel,
            poll_op,
            unchanged_out.clone(),
            Some(poll_op),
            &unchanged_out,
            now,
        );
        // Trigger production claims pruning through normal `claims_fold` folding of a fresh
        // observation at `now` (no manual `prune_expired_dynamic_claims` shortcut) before
        // the final compaction trims `outbox`.
        let final_c_op = kernel
            .submit(
                Intent {
                    principal: "person@test".parse().unwrap(),
                    delegation: None,
                    parent: None,
                    key: IntentKey::new(format!("claim-{claim_counter}")).unwrap(),
                    capability: CapabilityName::new(CLAIMS_CAP).unwrap(),
                    arguments: json!({}),
                    expires: None,
                    preconditions: Vec::new(),
                    context: ContextId::default(),
                },
                now,
            )
            .unwrap()
            .operation();
        let final_c_out = json!({
            "claims": [{
                "subject": format!("m-{claim_counter}"),
                "resource": format!("m-{claim_counter}"),
                "type": "status",
                "cardinality": "one",
                "object": {"kind": "value", "value": "up"},
                "stale_at": now + SignedDuration::from_hours(1),
            }]
        })
        .as_object()
        .cloned()
        .unwrap();
        claim_counter += 1;
        finish_with_output(
            &mut kernel,
            final_c_op,
            final_c_out,
            None,
            &unchanged_out,
            now,
        );
        // Advance 600s after `poll_op` settles? No: `poll_op` is due in 60s, so check
        // `outbox` after triggering `compact_op` while `poll_op` is idle.
        run_compact(&mut kernel, compact_op, poll_op, &unchanged_out, now);

        let total_ops = written + poll_cycles + claim_counter + notify_counter;
        assert!(
            total_ops >= 9_800,
            "expected ~10k mixed ops, got {total_ops}"
        );
        assert!(
            lease_counter >= 1_000,
            "expected >= 1000 distinct leases, got {lease_counter}"
        );

        // 1. Settled window & records.
        assert!(
            kernel.settled_in_memory() <= DEFAULT_SETTLED_WINDOW,
            "settled_in_memory {} > {DEFAULT_SETTLED_WINDOW}",
            kernel.settled_in_memory()
        );
        assert!(
            kernel.core.records.len() <= DEFAULT_SETTLED_WINDOW + 16,
            "records.len() {} > {}",
            kernel.core.records.len(),
            DEFAULT_SETTLED_WINDOW + 16
        );

        // 2. Journals: only active open ops, and recurring latest_only op compacted small!
        let open_count = kernel
            .core
            .records
            .values()
            .filter(|r| !r.settled())
            .count();
        assert!(
            kernel.core.journals.len() <= open_count + 16,
            "journals.len() {} > open {} + 16",
            kernel.core.journals.len(),
            open_count
        );
        let poll_journal_len = kernel.core.journal_of(poll_op).len();
        let kinds: Vec<String> = kernel
            .core
            .journal_of(poll_op)
            .iter()
            .map(|e| format!("{}:{}", e.seq.get(), e.kind().as_str()))
            .collect();
        let rec = kernel.core.records.get(&poll_op).unwrap();
        let p = crate::compact::plan(rec, kernel.core.journal_of(poll_op));
        assert!(
            poll_journal_len <= 32,
            "recurring latest_only poll journal grew to {poll_journal_len} (> 32), effect_open={}, result_seq={:?}, plan={:?}, kinds={kinds:?}",
            rec.effect_open,
            rec.result_seq,
            p.as_ref().map(|x| x.delete.len())
        );

        // 3. Log tail.
        assert!(
            kernel.core.tail.len() <= 512,
            "tail.len() {}",
            kernel.core.tail.len()
        );
        assert!(
            kernel.core.tail.estimated_bytes() <= Tail::DEFAULT_MAX_BYTES,
            "tail bytes {}",
            kernel.core.tail.estimated_bytes()
        );

        // 4. Keys & decision_policy.
        assert!(
            kernel.core.keys.len() <= DEFAULT_SETTLED_WINDOW + 64,
            "keys.len() {}",
            kernel.core.keys.len()
        );
        assert!(
            kernel.core.decision_policy.len() <= DEFAULT_SETTLED_WINDOW + 16,
            "decision_policy.len() {}",
            kernel.core.decision_policy.len()
        );

        // 5. WakeIndex maps.
        assert!(
            kernel.core.wake.happened_len() <= DEFAULT_SETTLED_WINDOW + 16,
            "wake.happened_len() {}",
            kernel.core.wake.happened_len()
        );
        assert!(
            kernel.core.wake.released_by_len() <= DEFAULT_SETTLED_WINDOW + 16,
            "wake.released_by_len() {}",
            kernel.core.wake.released_by_len()
        );
        assert!(
            kernel.core.wake.waits_len() <= open_count + 16,
            "wake.waits_len() {}",
            kernel.core.wake.waits_len()
        );
        assert!(
            kernel.core.wake.by_subject_len() <= (open_count + 16) * 4,
            "wake.by_subject_len() {}",
            kernel.core.wake.by_subject_len()
        );
        assert!(
            kernel.core.wake.by_time_len() <= open_count + 16,
            "wake.by_time_len() {}",
            kernel.core.wake.by_time_len()
        );
        assert_eq!(kernel.core.wake.by_ask_deadline_len(), 0);

        // 6. On-demand lease fences: bounded strictly to currently active leases
        // (all 1,200 released soak resources occupy 0 entries; only the daemon's own active
        // lease(s) remain cached).
        let active_leases = kernel.core.leases.all().count();
        assert_eq!(
            kernel.core.leases.fences_len(),
            active_leases,
            "RAM fences must match active leases ({active_leases}), not all {lease_counter} historical resources"
        );
        assert!(
            active_leases <= 2,
            "expected only daemon active lease(s), got {active_leases}"
        );

        // 7. Dynamic claims view bounded after expiry pruning.
        let claims = &kernel.core.views.get("claims").unwrap().default;
        assert!(claims.len() <= 2, "claims rows {} not pruned", claims.len());
        assert!(
            claims.resource_fences().len() <= 2,
            "claims resource_fences {}",
            claims.resource_fences().len()
        );

        // 8. Notification router bounded.
        let router = kernel.core.router.as_ref().unwrap();
        assert!(
            router.fold.len() <= MAX_NOTIFICATION_ROWS,
            "router.fold.len() {} > {MAX_NOTIFICATION_ROWS}",
            router.fold.len()
        );
        assert!(
            router.fold.is_empty(),
            "all notifications expired at +26h, expected 0 rows, got {}",
            router.fold.len()
        );

        // 9. Read caches bounded.
        assert!(kernel.core.retention.record_cache.len() <= MAX_READ_CACHE_ENTRIES);
        assert!(kernel.core.retention.journal_cache.len() <= MAX_READ_CACHE_ENTRIES);

        // 10. SQLite outbox bounded by OUTBOX_RETAIN_ROWS (4,096); allow a small margin for
        // the `NextRead` written when `run_compact` finishes a concurrent `poll_op` right after
        // `own::compact` commits `prune_outbox`.
        let outbox_rows: i64 = kernel
            .store
            .reader()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM outbox", [], |r| r.get(0))
            .unwrap();
        let max_outbox = (crate::compact::OUTBOX_RETAIN_ROWS + 4) as i64;
        assert!(
            outbox_rows <= max_outbox,
            "outbox rows {outbox_rows} > {max_outbox}"
        );
    }
}
