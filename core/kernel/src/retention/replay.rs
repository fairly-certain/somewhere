//! Startup log replay, incremental entry absorption, and evicted wait-subject hydration
//! on [`Core`].

use std::collections::BTreeSet;

use super::{DecisionPolicy, keys, load_decision_policies_for_conn};
use crate::cursor::{Cursor, Seq};
use crate::entry::{Admitted, Body, Entry, EntryKind};
use crate::error::KernelError;
use crate::id::OperationId;
use crate::kernel::{Artifacts, Core, began, fold_notifications, fold_views, scope};
use crate::log::LogReader;
use crate::operation::{Operation, fold_step, fold_with_state};
use crate::pipeline;
use crate::state::TerminalKind;

/// Entries decoded per batch during startup log replay so peak startup memory stays bounded.
const REPLAY_BATCH: usize = 4_096;

impl Core {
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
                            self.records.remove_journal(&op);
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
        self.drop_pruned_intent_keys()?;
        Ok(())
    }

    /// Drops in-memory key mappings for resident settled Operations whose `(scope, key, op)`
    /// row is no longer present in SQLite `intent_keys` (for example, pruned by compaction
    /// before a restart).
    fn drop_pruned_intent_keys(&mut self) -> Result<(), KernelError> {
        let candidates: Vec<(
            OperationId,
            crate::intent::Scope,
            crate::principal::IntentKey,
        )> = self
            .records
            .values()
            .filter(|record| record.settled())
            .filter_map(|record| {
                let s = scope(record);
                (self.records.key(&s, &record.key) == Some(record.id))
                    .then(|| (record.id, s, record.key.clone()))
            })
            .collect();
        if candidates.is_empty() {
            return Ok(());
        }
        let stale: Vec<OperationId> = self.retention.with_reader(|conn| {
            let mut out = Vec::new();
            for (op, s, key) in &candidates {
                let alive = keys::lookup_intent_key(conn, s, key)?
                    .is_some_and(|stored| stored.operation == *op);
                if !alive {
                    out.push(*op);
                }
            }
            Ok::<_, sw_store::StoreError>(out)
        })??;
        for op in stale {
            self.records.remove_key_for(op);
        }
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
            if !self.records.has_journal(&op) {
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
                self.records.insert_journal(op, loaded);
            } else if let Some(journal) = self.records.journal_mut(&op) {
                journal.push(entry.clone());
            }
        }

        let folded = if !is_reopen
            && !is_resnapshot
            && self.records.contains_key(&op)
            && self.retention.fold_starts.contains_key(&op)
        {
            if let Some(journal) = self.records.journal_mut(&op) {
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
                    let journal = self.records.journal_entry_mut(op);
                    fold_with_state(journal)
                }
            }
        } else if is_reopen
            || matches!(entry.body, Body::Accepted(_) | Body::Intent(_))
            || self.records.has_journal(&op)
        {
            if !is_reopen {
                let journal = self.records.journal_entry_mut(op);
                journal.push(entry.clone());
            }
            let journal = self.records.journal_entry_mut(op);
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
                    self.records
                        .insert_key(scope(&record), record.key.clone(), op);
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
                        .or_else(|| self.records.journal(&op).and_then(began));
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
                let journal_slice = self.records.journal(&op).unwrap_or(&[]);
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
}
