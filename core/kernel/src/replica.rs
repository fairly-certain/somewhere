//! Replication's two halves in the kernel (core-and-federation.md, "Replication"; kernel.md,
//! "One cursor": "replicas run the same folds"). Both are pure: the federation carries them
//! over the tailnet and keeps the replica's store.
//!
//! - [`Kernel::replication_snapshot`] is the authority's bounded snapshot at its newest
//!   position: the state of each View named, as its fold holds it, and the journals of the
//!   Operations still open there whose capability the replica may see, so the entries after
//!   that position fold onto it exactly as they fold here.
//! - [`ReplicaFold`] is one origin's catalogue Views on the replica: restored from a
//!   snapshot's View states, then each replicated entry folded by the same function the
//!   kernel folds its own results with. It holds the journals of the origin's open
//!   Operations, because a result folds with its Operation's record, and drops a journal once
//!   its Operation settles and does not recur. A tombstone removes the entries a compaction
//!   deleted at the authority from the journal held; the Views keep what they counted, as a
//!   View restored from a compaction's snapshot does here.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cursor::{Cursor, Seq};
use crate::entry::{Body, Entry, Unreadable};
use crate::fold::{FoldSpec, KeyedLatest};
use crate::id::{EvidenceId, OperationId};
use crate::kernel::{FoldedView, Kernel, ViewDecl, Views, began, fold_views};
use crate::operation::{fold, fold_for_replica};
use crate::principal::CapabilityName;
use crate::registry::Registry;

/// One keyed-latest View's state as its fold holds it, named with the digest of the fold
/// that made it, so a replica restores it only into the same fold.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewState {
    pub view: String,
    pub fold: String,
    pub state: KeyedLatest<String, Value>,
}

/// The authority's bounded snapshot at `cursor`: the Views named, the journals of its open
/// Operations a replica may see, in log order, and the newest Generation of each resource.
#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    pub cursor: Cursor,
    pub views: Vec<ViewState>,
    pub journals: Vec<Entry>,
    pub generations: BTreeMap<String, u64>,
}

impl Kernel {
    /// The bounded snapshot of `views` at the newest position: each View this kernel folds,
    /// and the entries of every Operation of a capability in `permit` that has not settled or
    /// still recurs.
    pub fn replication_snapshot(
        &self,
        views: &[String],
        permit: &BTreeSet<CapabilityName>,
        carried_for: Option<crate::id::DaemonId>,
    ) -> Snapshot {
        let core = &self.core;
        let states = views
            .iter()
            .filter_map(|name| {
                let folded = core.views.get(name)?;
                Some(ViewState {
                    view: name.clone(),
                    fold: folded.decl.fold.digest().ok()?.to_string(),
                    state: folded.default.clone(),
                })
            })
            .collect();
        // An Operation another daemon carried here under a proxy is that daemon's to follow
        // whether it is open or settled: it serves its record from them.
        let carried = |record: &crate::operation::Operation| {
            carried_for.is_some_and(|via| {
                record
                    .delegation
                    .as_ref()
                    .and_then(|d| d.proxy.as_ref())
                    .is_some_and(|p| p.via == via)
            })
        };
        // Dynamic-feed pointers declared by any requested View: an open or recurring Operation
        // whose result writes rows/subjects there replicates its entries after the snapshot,
        // so its open journal (including opening Accepted/Intent) must travel in the snapshot.
        let dynamic_pointers: Vec<&str> = views
            .iter()
            .filter_map(|name| core.views.get(name))
            .filter_map(|folded| folded.decl.dynamic.as_ref())
            .flat_map(|feed| std::iter::once(feed.rows.as_str()).chain(feed.subjects.as_deref()))
            .collect();
        let emits_dynamic = |record: &crate::operation::Operation| {
            if dynamic_pointers.is_empty() {
                return false;
            }
            let matches_output = |output: &serde_json::Map<String, Value>| {
                let root = Value::Object(output.clone());
                dynamic_pointers.iter().any(|p| root.pointer(p).is_some())
            };
            if record
                .result
                .as_ref()
                .is_some_and(|r| matches_output(&r.output))
            {
                return true;
            }
            core.journal_of(record.id).iter().any(|e| match &e.body {
                Body::Result(r) => matches_output(&r.output),
                Body::Accepted(_)
                | Body::Intent(_)
                | Body::Admitted(_)
                | Body::EffectBegun(_)
                | Body::Receipt(_)
                | Body::Published(_)
                | Body::Settled(_)
                | Body::Note(_)
                | Body::Resnapshot(_) => false,
            })
        };
        let mut journals: Vec<Entry> = core
            .records
            .values()
            .filter(|record| {
                carried(record)
                    || ((permit.contains(&record.capability) || emits_dynamic(record))
                        && (!record.settled() || crate::schedule::recurs(record)))
            })
            .flat_map(|record| core.journal_of(record.id).to_vec())
            .collect();
        journals.sort_by_key(|e| e.seq);
        Snapshot {
            cursor: crate::kernel::cursor(core),
            views: states,
            journals,
            generations: core.resources.generations(),
        }
    }
}

/// What restoring one View's state into a replica did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Restored {
    /// The state is the View's fold.
    Restored,
    /// This build folds the View with another fold: the View folds from the entries after
    /// the snapshot only, and says it skipped the state.
    Unfolded,
    /// This build folds no View of that name.
    Unknown,
}

/// One origin's catalogue Views on a replica, and the journals of its open Operations.
#[derive(Debug, Clone)]
pub struct ReplicaFold {
    views: Views,
    journals: BTreeMap<OperationId, Vec<Entry>>,
    unfolded: BTreeSet<String>,
}

impl ReplicaFold {
    /// Empty folds of `decls`, the Views this replica serves.
    pub fn new(decls: impl IntoIterator<Item = ViewDecl>) -> Self {
        let views = decls
            .into_iter()
            .map(|decl| (decl.fold.view.clone(), FoldedView::new(decl)))
            .collect();
        Self {
            views,
            journals: BTreeMap::new(),
            unfolded: BTreeSet::new(),
        }
    }

    /// The same Views, empty, as a snapshot starts them.
    pub fn emptied(&self) -> Self {
        Self::new(self.views.values().map(|folded| folded.decl.clone()))
    }

    /// Restores one View's state, when this build folds the View with the fold that made it.
    pub fn restore(&mut self, state: ViewState) -> Restored {
        let Some(folded) = self.views.get_mut(&state.view) else {
            return Restored::Unknown;
        };
        if folded
            .decl
            .fold
            .digest()
            .is_ok_and(|d| d.to_string() == state.fold)
        {
            folded.default = state.state;
            crate::claims_fold::migrate_legacy_observer_stamps(&folded.decl, &mut folded.default);
            crate::claims_fold::rebuild_view_index(&folded.decl, &mut folded.default);
            self.unfolded.remove(&state.view);
            Restored::Restored
        } else {
            self.unfolded.insert(state.view);
            Restored::Unfolded
        }
    }

    /// Holds an entry the Views already counted: a snapshot's journal of an Operation still
    /// open at its position.
    pub fn hold(&mut self, entry: Entry) {
        self.journals
            .entry(entry.operation)
            .or_default()
            .push(entry);
    }

    /// Folds one replicated entry: a result into every View that reads or updates from its
    /// capability, with its Operation's record from the journal held. `artifact` reads an
    /// artifact the page shipped, which a result retained whole. Any other entry is held
    /// until its Operation's result or settlement reads it. A journal that does not fold is
    /// kept, as the kernel keeps an unreadable Operation, and its result folds nothing.
    pub fn apply(
        &mut self,
        registry: &Registry,
        entry: Entry,
        artifact: &dyn Fn(EvidenceId) -> Option<Value>,
    ) -> Result<(), Unreadable> {
        self.apply_tracking(registry, entry, artifact).map(|_| ())
    }

    /// Same as [`Self::apply`], returning the names of Views whose folded state changed.
    pub fn apply_tracking(
        &mut self,
        registry: &Registry,
        entry: Entry,
        artifact: &dyn Fn(EvidenceId) -> Option<Value>,
    ) -> Result<Vec<String>, Unreadable> {
        let operation = entry.operation;
        let (seq, at) = (entry.seq, entry.at);
        let is_result = matches!(entry.body, Body::Result(_));
        let folds = is_result || matches!(entry.body, Body::Settled(_));
        let (is_resnapshot, resnapshot_range, retained_previous) = match &entry.body {
            Body::Resnapshot(resnapshot) => (
                true,
                resnapshot.replaced.as_ref().map(|r| (r.from, r.through)),
                resnapshot.retained.as_ref().and_then(|r| r.previous),
            ),
            Body::Accepted(_)
            | Body::Intent(_)
            | Body::Admitted(_)
            | Body::EffectBegun(_)
            | Body::Receipt(_)
            | Body::Result(_)
            | Body::Published(_)
            | Body::Settled(_)
            | Body::Note(_) => (false, None, None),
        };
        let journal = self.journals.entry(operation).or_default();
        if journal.iter().any(|e| e.seq == entry.seq) {
            return Ok(Vec::new());
        }
        let out_of_order = journal.last().is_some_and(|last| entry.seq < last.seq);
        journal.push(entry);
        if out_of_order {
            journal.sort_by_key(|e| e.seq);
        }
        if is_resnapshot {
            if let Some((from, through)) = resnapshot_range {
                match fold(journal) {
                    Ok(record) => {
                        if let Some(plan) = crate::compact::plan(&record, journal) {
                            let prune: BTreeSet<Seq> = plan
                                .delete
                                .into_iter()
                                .filter(|s| *s >= from && *s <= through)
                                .collect();
                            if !prune.is_empty() {
                                journal.retain(|e| !prune.contains(&e.seq));
                                crate::compact::shrink_journal(journal);
                            }
                        }
                    }
                    Err(_) => {
                        crate::compact::prune_replaced_range(
                            journal,
                            from,
                            through,
                            retained_previous,
                        );
                    }
                }
            }
            return Ok(Vec::new());
        }
        if !folds {
            return Ok(Vec::new());
        }
        let record = fold_for_replica(journal)?;
        let mut changed = Vec::new();
        if let Some(Body::Result(result)) = journal.last().map(|e| &e.body) {
            let began = began(journal);
            fold_views(
                &mut self.views,
                None,
                registry,
                &record,
                result,
                (at, seq, began, &BTreeMap::new()),
                artifact,
                Some(&mut changed),
            );
        }
        if record.settled() && !crate::schedule::recurs(&record) {
            self.journals.remove(&operation);
        }
        Ok(changed)
    }

    /// Prunes expired observer claims, old ended claims, orphaned sources, and observer
    /// `previous` trees across dynamic Views (both default and per-context partitions),
    /// returning the names of Views that changed.
    pub fn prune_expired(&mut self, now: jiff::Timestamp) -> Vec<String> {
        let mut changed = Vec::new();
        for (name, folded) in &mut self.views {
            if folded.decl.dynamic.is_none() {
                continue;
            }
            let mut pruned = crate::claims_fold::prune_expired_dynamic_claims(
                &folded.decl,
                &mut folded.default,
                now,
            );
            for ctx_latest in folded.contexts.values_mut() {
                pruned +=
                    crate::claims_fold::prune_expired_dynamic_claims(&folded.decl, ctx_latest, now);
            }
            if pruned > 0 {
                changed.push(name.clone());
            }
        }
        changed
    }

    /// Applies a compaction's tombstone: the entries of `operation` it deleted leave the
    /// journal held. The Views keep the reads they counted.
    pub fn tombstone(&mut self, operation: OperationId, deleted: impl Fn(Seq) -> bool) {
        if let Some(journal) = self.journals.get_mut(&operation) {
            journal.retain(|e| !deleted(e.seq));
            if journal.is_empty() {
                self.journals.remove(&operation);
            } else {
                crate::compact::shrink_journal(journal);
            }
        }
    }

    /// Each View's state, as a snapshot or the replica's store keeps it.
    pub fn states(&self) -> Vec<ViewState> {
        self.views
            .iter()
            .filter_map(|(name, folded)| {
                Some(ViewState {
                    view: name.clone(),
                    fold: folded.decl.fold.digest().ok()?.to_string(),
                    state: folded.default.clone(),
                })
            })
            .collect()
    }

    /// One View's state, cloned without touching sibling Views.
    pub fn state(&self, name: &str) -> Option<ViewState> {
        let folded = self.views.get(name)?;
        Some(ViewState {
            view: name.to_owned(),
            fold: folded.decl.fold.digest().ok()?.to_string(),
            state: folded.default.clone(),
        })
    }

    /// One View's fold and state.
    pub fn view(&self, name: &str) -> Option<(&FoldSpec, &KeyedLatest<String, Value>)> {
        self.views
            .get(name)
            .map(|folded| (&folded.decl.fold, &folded.default))
    }

    /// The Views whose snapshot state this build could not restore.
    pub fn unfolded(&self) -> impl Iterator<Item = &str> {
        self.unfolded.iter().map(String::as_str)
    }

    /// The journal held of each open Operation.
    pub fn journals(&self) -> impl Iterator<Item = (&OperationId, &[Entry])> {
        self.journals.iter().map(|(id, j)| (id, j.as_slice()))
    }

    /// The journal held of one Operation.
    pub fn journal(&self, operation: OperationId) -> &[Entry] {
        self.journals.get(&operation).map_or(&[], Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use jiff::{SignedDuration, Timestamp};
    use serde_json::json;

    use super::*;
    use crate::fold::{CoverageStatus, SourceRead};

    #[test]
    fn prune_expired_prunes_non_default_context_partitions() {
        let decl = ViewDecl {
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
            dynamic: Some(crate::DynamicFeed {
                rows: "/claims".into(),
                subjects: None,
                principal_capabilities: vec![CapabilityName::new("claims.assert.v1").unwrap()],
            }),
            index: Some("/object_key".into()),
            partition: sw_kernel_types::ViewPartition::Context,
        };
        let mut replica_fold = ReplicaFold::new([decl]);
        let now: Timestamp = "2026-12-26T12:00:00Z".parse().unwrap();
        let expired = now - SignedDuration::from_hours(25);
        let fresh = now - SignedDuration::from_hours(2);

        let ctx = crate::context::ContextId::new("project-a").unwrap();
        let ctx_latest = replica_fold
            .views
            .get_mut("claims")
            .unwrap()
            .for_context_mut(&ctx);
        ctx_latest.apply(SourceRead {
            source: "observer:git.observe.v1|m_old".into(),
            observed_at: expired,
            received_at: expired,
            status: CoverageStatus::Checked,
            complete: true,
            rows: vec![(
                "old_ctx_key".into(),
                json!({"object_key": "value:old", "stale_at": expired}),
            )],
            detail: None,
            evidence: None,
        });
        ctx_latest.apply(SourceRead {
            source: "observer:git.observe.v1|m_fresh".into(),
            observed_at: fresh,
            received_at: fresh,
            status: CoverageStatus::Checked,
            complete: true,
            rows: vec![(
                "fresh_ctx_key".into(),
                json!({"object_key": "value:fresh", "stale_at": fresh}),
            )],
            detail: None,
            evidence: None,
        });

        let changed = replica_fold.prune_expired(now);
        assert_eq!(changed, vec!["claims".to_owned()]);
        let ctx_after = replica_fold
            .views
            .get("claims")
            .unwrap()
            .contexts
            .get(&ctx)
            .unwrap();
        assert!(ctx_after.get(&"old_ctx_key".to_owned()).is_none());
        assert!(ctx_after.get(&"fresh_ctx_key".to_owned()).is_some());
        assert!(ctx_after.index_lookup("value:old").is_none());
        assert!(ctx_after.index_lookup("value:fresh").is_some());
    }

    #[test]
    fn resnapshot_compacts_unchanged_runs_and_keeps_result_next_read_and_latest_repin() {
        use crate::cursor::Epoch;
        use crate::entry::{
            Accepted, Admitted, EffectBegun, IntentRecorded, Published, Replaced, Resnapshot,
            ResultRecorded,
        };
        use crate::generation::Generations;
        use crate::id::DaemonId;
        use crate::principal::{IntentKey, Principal};
        use crate::schedule::{ReadCause, Schedule};
        use crate::state::{EffectClass, Retention, TerminalKind, WaitSubject};

        let mut replica = ReplicaFold::new([]);
        let registry = crate::registry::RegistryBuilder::new(1).build().unwrap();
        let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S9".parse().unwrap();
        let daemon: DaemonId = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
        let t0: Timestamp = "2026-12-26T12:00:00Z".parse().unwrap();
        let at = |m: i64| t0 + SignedDuration::from_mins(m);
        let schedule = Schedule {
            interval_seconds: 300,
            jitter_seconds: 0,
            while_failing_seconds: None,
            budget: crate::bucket::BucketKey::new("source:inv"),
        };
        let mut seq = 0u64;
        let mut push = |replica: &mut ReplicaFold, m: i64, body: Body| -> Seq {
            seq += 1;
            let s = Seq::new(seq);
            let entry = Entry {
                seq: s,
                operation: op,
                at: at(m),
                body,
            };
            replica.apply(&registry, entry, &|_| None).unwrap();
            s
        };
        push(
            &mut replica,
            0,
            Body::Accepted(Box::new(Accepted {
                decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                pinned: Generations::default(),
                principal: Principal::Daemon(daemon),
                delegation: None,
                key: IntentKey::new("inv").unwrap(),
                capability: CapabilityName::new("inventory.poll.v1").unwrap(),
                payload_digest: sw_digest::digest::<sw_digest::Payload>("{}").unwrap(),
                context: Default::default(),
                cause_cursor: None,
                hops: None,
                borrowed_leases: Vec::new(),
            })),
        );
        push(
            &mut replica,
            0,
            Body::Intent(IntentRecorded {
                effect: EffectClass::RepeatableRead,
                arguments: json!({}),
                parent: None,
                expires: None,
                leases: vec![],
                restart_limit: None,
                retention: Retention::LatestOnly,
                background: false,
                schedule: Some(schedule),
                owner: None,
            }),
        );
        push(
            &mut replica,
            0,
            Body::EffectBegun(EffectBegun {
                provider: "inv".into(),
                worker: "w".into(),
                restart: crate::RestartCount::ZERO,
            }),
        );
        let result_seq = push(
            &mut replica,
            0,
            Body::Result(ResultRecorded {
                state: TerminalKind::Succeeded,
                summary: "ok".into(),
                artifacts: vec![],
                error: None,
                last_entry: None,
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output: serde_json::Map::new(),
            }),
        );
        push(
            &mut replica,
            0,
            Body::Published(Published {
                views: vec!["inventory".into()],
            }),
        );
        let mut latest_pinned = Generations::default();
        let mut last_seq = result_seq;
        for cycle in 1..=50i64 {
            let m = cycle * 5;
            push(
                &mut replica,
                m,
                Body::Admitted(Admitted::Event {
                    subject: WaitSubject::Time(at(m)),
                    failed: false,
                }),
            );
            push(
                &mut replica,
                m,
                Body::EffectBegun(EffectBegun {
                    provider: "inv".into(),
                    worker: "w".into(),
                    restart: crate::RestartCount::ZERO,
                }),
            );
            last_seq = push(
                &mut replica,
                m,
                Body::Admitted(Admitted::NextRead {
                    at: at(m + 5),
                    cause: ReadCause::Scheduled,
                    delayed_seconds: 0,
                }),
            );
            if cycle % 10 == 0 {
                let pinned = Generations {
                    registry: Some(u64::try_from(cycle).unwrap()),
                    ..Default::default()
                };
                latest_pinned = pinned.clone();
                last_seq = push(
                    &mut replica,
                    m,
                    Body::Admitted(Admitted::Repin {
                        epoch: Epoch::FIRST,
                        pinned: Box::new(pinned),
                    }),
                );
            }
        }
        let through_before_resnapshot = last_seq;
        assert!(replica.journal(op).len() > 150);

        let before = fold(replica.journal(op)).unwrap();
        // Range intentionally spans across `result_seq` (from seq 3 through the last seq).
        push(
            &mut replica,
            300,
            Body::Resnapshot(Resnapshot {
                replaced: Some(Replaced {
                    from: Seq::new(3),
                    through: through_before_resnapshot,
                    entries: 140,
                }),
                retained: Some(crate::entry::RetainedBase {
                    runs: before.runs,
                    changes: before.changes,
                    previous: before.previous,
                }),
                restarts: before.restarts,
            }),
        );

        let surviving = replica.journal(op);
        assert!(
            surviving.len() < 15,
            "expected < 15 entries after Resnapshot, got {}",
            surviving.len()
        );
        assert!(
            replica.journals.get(&op).unwrap().capacity() <= 64,
            "expected shrunk replica journal capacity <= 64, got {}",
            replica.journals.get(&op).unwrap().capacity()
        );
        assert!(
            surviving
                .iter()
                .any(|e| e.seq == result_seq && matches!(e.body, Body::Result(_))),
            "Result inside replaced range must survive"
        );
        let after = fold(surviving).unwrap();
        assert_eq!(after.result, before.result);
        assert_eq!(after.pinned, latest_pinned);
        assert_eq!(after.schedule, before.schedule);
        assert_eq!(after.waiting, before.waiting);
    }

    #[test]
    fn disconnected_replica_missing_two_compactions_prunes_both_replaced_ranges() {
        use crate::cursor::Epoch;
        use crate::entry::{Accepted, Admitted, EffectBegun, IntentRecorded, Note, ResultRecorded};
        use crate::generation::Generations;
        use crate::id::DaemonId;
        use crate::principal::{IntentKey, Principal};
        use crate::schedule::{ReadCause, Schedule};
        use crate::state::{EffectClass, Retention, TerminalKind, WaitSubject};

        let registry = crate::registry::RegistryBuilder::new(1).build().unwrap();
        let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8SA".parse().unwrap();
        let daemon: DaemonId = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
        let t0: Timestamp = "2026-12-26T12:00:00Z".parse().unwrap();
        let at = |m: i64| t0 + SignedDuration::from_mins(m);
        let schedule = Schedule {
            interval_seconds: 300,
            jitter_seconds: 0,
            while_failing_seconds: None,
            budget: crate::bucket::BucketKey::new("source:inv"),
        };
        let mut seq = 0u64;
        let mut authority_log: Vec<Entry> = Vec::new();
        let mut next = |m: i64, body: Body| -> Entry {
            seq += 1;
            Entry {
                seq: Seq::new(seq),
                operation: op,
                at: at(m),
                body,
            }
        };
        // seq 1..=4: Accepted, Intent, EffectBegun, Result (with Note kept inside)
        authority_log.push(next(
            0,
            Body::Accepted(Box::new(Accepted {
                decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                pinned: Generations::default(),
                principal: Principal::Daemon(daemon),
                delegation: None,
                key: IntentKey::new("inv-2c").unwrap(),
                capability: CapabilityName::new("inventory.poll.v1").unwrap(),
                payload_digest: sw_digest::digest::<sw_digest::Payload>("{}").unwrap(),
                context: Default::default(),
                cause_cursor: None,
                hops: None,
                borrowed_leases: Vec::new(),
            })),
        ));
        authority_log.push(next(
            0,
            Body::Intent(IntentRecorded {
                effect: EffectClass::RepeatableRead,
                arguments: json!({}),
                parent: None,
                expires: None,
                leases: vec![],
                restart_limit: None,
                retention: Retention::LatestOnly,
                background: false,
                schedule: Some(schedule),
                owner: None,
            }),
        ));
        authority_log.push(next(
            0,
            Body::EffectBegun(EffectBegun {
                provider: "inv".into(),
                worker: "w".into(),
                restart: crate::RestartCount::ZERO,
            }),
        ));
        let result_entry = next(
            0,
            Body::Result(ResultRecorded {
                state: TerminalKind::Succeeded,
                summary: "ok".into(),
                artifacts: vec![],
                error: None,
                last_entry: None,
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output: serde_json::Map::new(),
            }),
        );
        let result_seq = result_entry.seq;
        authority_log.push(result_entry);
        // seq 5..=7: cycle 1 (deleted by compaction 1)
        let cycle1_event = next(
            5,
            Body::Admitted(Admitted::Event {
                subject: WaitSubject::Time(at(5)),
                failed: false,
            }),
        );
        let cycle1_begun = next(
            5,
            Body::EffectBegun(EffectBegun {
                provider: "inv".into(),
                worker: "w".into(),
                restart: crate::RestartCount::ZERO,
            }),
        );
        let cycle1_next = next(
            5,
            Body::Admitted(Admitted::NextRead {
                at: at(10),
                cause: ReadCause::Scheduled,
                delayed_seconds: 0,
            }),
        );
        // seq 8: Note (survives)
        let note = next(
            6,
            Body::Note(Note {
                by: "agent:test/1".parse().unwrap(),
                text: "keep-across-2-compactions".into(),
                key: None,
                revision: None,
            }),
        );
        // seq 9..=11: cycle 2 (deleted by compaction 1 or 2)
        let cycle2_event = next(
            10,
            Body::Admitted(Admitted::Event {
                subject: WaitSubject::Time(at(10)),
                failed: false,
            }),
        );
        let cycle2_begun = next(
            10,
            Body::EffectBegun(EffectBegun {
                provider: "inv".into(),
                worker: "w".into(),
                restart: crate::RestartCount::ZERO,
            }),
        );
        let cycle2_next = next(
            10,
            Body::Admitted(Admitted::NextRead {
                at: at(15),
                cause: ReadCause::Scheduled,
                delayed_seconds: 0,
            }),
        );
        let pre_disconnect = vec![
            authority_log[0].clone(),
            authority_log[1].clone(),
            authority_log[2].clone(),
            authority_log[3].clone(),
            cycle1_event.clone(),
            cycle1_begun.clone(),
            cycle1_next.clone(),
            note.clone(),
            cycle2_event.clone(),
            cycle2_begun.clone(),
            cycle2_next.clone(),
        ];
        authority_log = pre_disconnect.clone();

        // Compaction 1 runs after cycle 2 (deletes seq 5..=7, appends Resnapshot #1).
        let rec1 = fold(&authority_log).unwrap();
        let p1 = crate::compact::plan(&rec1, &authority_log).expect("plan 1");
        assert!(p1.delete.contains(&cycle1_event.seq));
        assert!(p1.delete.contains(&cycle1_begun.seq));
        assert!(p1.delete.contains(&cycle1_next.seq));
        let resnap1 = next(12, Body::Resnapshot(p1.resnapshot.clone()));
        authority_log.retain(|e| !p1.delete.contains(&e.seq));
        authority_log.push(resnap1);

        // Cycle 3 + Repin arrives, then compaction 2 deletes cycle 2 (9..=11) + Resnapshot #1.
        let cycle3_event = next(
            15,
            Body::Admitted(Admitted::Event {
                subject: WaitSubject::Time(at(15)),
                failed: false,
            }),
        );
        let cycle3_begun = next(
            15,
            Body::EffectBegun(EffectBegun {
                provider: "inv".into(),
                worker: "w".into(),
                restart: crate::RestartCount::ZERO,
            }),
        );
        let cycle3_next = next(
            15,
            Body::Admitted(Admitted::NextRead {
                at: at(20),
                cause: ReadCause::Scheduled,
                delayed_seconds: 0,
            }),
        );
        let repin = next(
            15,
            Body::Admitted(Admitted::Repin {
                epoch: Epoch::FIRST,
                pinned: Box::new(Generations {
                    registry: Some(9),
                    ..Default::default()
                }),
            }),
        );
        let tail_after_disconnect = vec![
            cycle3_event,
            cycle3_begun,
            cycle3_next.clone(),
            repin.clone(),
        ];
        authority_log.extend(tail_after_disconnect.clone());

        let rec2 = fold(&authority_log).unwrap();
        let p2 = crate::compact::plan(&rec2, &authority_log).expect("plan 2");
        let replaced2 = p2.resnapshot.replaced.expect("replaced range");
        assert!(
            replaced2.from <= cycle1_event.seq && replaced2.through >= cycle2_next.seq,
            "second resnapshot must span both compactions ({}..={}), got {}..={}",
            cycle1_event.seq,
            cycle2_next.seq,
            replaced2.from,
            replaced2.through
        );
        let resnap2 = next(20, Body::Resnapshot(p2.resnapshot.clone()));

        // Disconnected replica saw everything before compaction 1, missed BOTH compactions,
        // then only receives the post-compaction-2 tail + Resnapshot #2.
        let mut replica = ReplicaFold::new([]);
        for e in pre_disconnect {
            replica.apply(&registry, e, &|_| None).unwrap();
        }
        for e in tail_after_disconnect {
            replica.apply(&registry, e, &|_| None).unwrap();
        }
        replica.apply(&registry, resnap2, &|_| None).unwrap();

        let surviving = replica.journal(op);
        let seqs: Vec<Seq> = surviving.iter().map(|e| e.seq).collect();
        for gone in [
            cycle1_event.seq,
            cycle1_begun.seq,
            cycle1_next.seq,
            cycle2_event.seq,
            cycle2_begun.seq,
            cycle2_next.seq,
        ] {
            assert!(
                !seqs.contains(&gone),
                "deleted seq {gone} must be pruned on disconnected replica; surviving={seqs:?}"
            );
        }
        for kept in [result_seq, note.seq, cycle3_next.seq, repin.seq] {
            assert!(
                seqs.contains(&kept),
                "surviving seq {kept} must be kept; surviving={seqs:?}"
            );
        }
        assert!(
            replica.journals.get(&op).unwrap().capacity() <= 64,
            "expected shrunk capacity <= 64, got {}",
            replica.journals.get(&op).unwrap().capacity()
        );
        let after = fold(surviving).unwrap();
        assert_eq!(after.notes, 1);
        assert_eq!(after.pinned.registry, Some(9));
    }

    #[test]
    fn disconnected_replica_folds_deferred_changed_result_on_resnapshot() {
        use crate::entry::{
            Accepted, Admitted, EffectBegun, IntentRecorded, Replaced, Resnapshot, ResultRecorded,
            RetainedBase,
        };
        use crate::generation::Generations;
        use crate::id::DaemonId;
        use crate::principal::{IntentKey, Principal};
        use crate::schedule::{ReadCause, Schedule};
        use crate::state::{EffectClass, Retention, TerminalKind, WaitSubject};

        let decl = ViewDecl::new(
            FoldSpec {
                view: "machines".into(),
                key: "/name".into(),
                replace: true,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            CapabilityName::new("inventory.poll.v1").unwrap(),
            "/machines",
        );
        let registry = crate::registry::RegistryBuilder::new(1).build().unwrap();
        let daemon: DaemonId = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
        let t0: Timestamp = "2026-12-26T12:00:00Z".parse().unwrap();
        let at = |m: i64| t0 + SignedDuration::from_mins(m);
        let schedule = Schedule {
            interval_seconds: 300,
            jitter_seconds: 0,
            while_failing_seconds: None,
            budget: crate::bucket::BucketKey::new("source:inv"),
        };

        let result_entry = |seq: u64, op: OperationId, m: i64, name: &str| Entry {
            seq: Seq::new(seq),
            operation: op,
            at: at(m),
            body: Body::Result(ResultRecorded {
                state: TerminalKind::Succeeded,
                summary: name.into(),
                artifacts: vec![],
                error: None,
                last_entry: None,
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output: serde_json::Map::from_iter([("machines".into(), json!([{"name": name}]))]),
            }),
        };

        let make_stream = |op: OperationId| {
            let e = |seq: u64, m: i64, body: Body| Entry {
                seq: Seq::new(seq),
                operation: op,
                at: at(m),
                body,
            };
            let pre = vec![
                e(
                    1,
                    0,
                    Body::Accepted(Box::new(Accepted {
                        decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                        pinned: Generations::default(),
                        principal: Principal::Daemon(daemon),
                        delegation: None,
                        key: IntentKey::new("inv-defer").unwrap(),
                        capability: CapabilityName::new("inventory.poll.v1").unwrap(),
                        payload_digest: sw_digest::digest::<sw_digest::Payload>("{}").unwrap(),
                        context: Default::default(),
                        cause_cursor: None,
                        hops: None,
                        borrowed_leases: Vec::new(),
                    })),
                ),
                e(
                    2,
                    0,
                    Body::Intent(IntentRecorded {
                        effect: EffectClass::RepeatableRead,
                        arguments: json!({}),
                        parent: None,
                        expires: None,
                        leases: vec![],
                        restart_limit: None,
                        retention: Retention::LatestOnly,
                        background: false,
                        schedule: Some(schedule.clone()),
                        owner: None,
                    }),
                ),
                e(
                    3,
                    0,
                    Body::EffectBegun(EffectBegun {
                        provider: "inv".into(),
                        worker: "w".into(),
                        restart: crate::RestartCount::ZERO,
                    }),
                ),
                result_entry(4, op, 0, "v1"),
                e(
                    5,
                    0,
                    Body::Admitted(Admitted::NextRead {
                        at: at(5),
                        cause: ReadCause::Scheduled,
                        delayed_seconds: 0,
                    }),
                ),
            ];
            let post_before_snap = vec![
                e(
                    6,
                    5,
                    Body::Admitted(Admitted::Event {
                        subject: WaitSubject::Time(at(5)),
                        failed: false,
                    }),
                ),
                e(
                    7,
                    5,
                    Body::EffectBegun(EffectBegun {
                        provider: "inv".into(),
                        worker: "w".into(),
                        restart: crate::RestartCount::new(2),
                    }),
                ),
                result_entry(8, op, 5, "v2"),
                e(
                    9,
                    5,
                    Body::Admitted(Admitted::NextRead {
                        at: at(10),
                        cause: ReadCause::Scheduled,
                        delayed_seconds: 0,
                    }),
                ),
            ];
            let resnap = e(
                10,
                6,
                Body::Resnapshot(Resnapshot {
                    replaced: Some(Replaced {
                        from: Seq::new(3),
                        through: Seq::new(6),
                        entries: 4,
                    }),
                    retained: Some(RetainedBase {
                        runs: 2,
                        changes: 1,
                        previous: Some(Seq::new(4)),
                    }),
                    restarts: crate::RestartCount::new(2),
                }),
            );
            (pre, post_before_snap, resnap)
        };

        let view_keys = |replica: &ReplicaFold| -> Vec<String> {
            replica
                .view("machines")
                .unwrap()
                .1
                .values()
                .map(|(k, _)| k.clone())
                .collect()
        };

        // Case (a): direct apply without tombstone — Result(v2) folds immediately in log
        // order, an intervening Operation B publishes v3 before A's Resnapshot arrives, and
        // A's Resnapshot prunes the stale prefix WITHOUT overwriting v3!
        let op_a: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8SB".parse().unwrap();
        let op_other: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8SF".parse().unwrap();
        let (pre, post, resnap) = make_stream(op_a);
        let mut r_a = ReplicaFold::new([decl.clone()]);
        for entry in pre {
            r_a.apply(&registry, entry, &|_| None).unwrap();
        }
        assert_eq!(view_keys(&r_a), ["v1"]);
        for entry in post {
            let is_res = matches!(entry.body, Body::Result(_));
            let changed = r_a.apply_tracking(&registry, entry, &|_| None).unwrap();
            if is_res {
                assert_eq!(changed, vec!["machines".to_owned()]);
            } else {
                assert!(changed.is_empty());
            }
        }
        assert_eq!(view_keys(&r_a), ["v2"]);
        // Intervening Operation B publishes v3 for the same view/source BEFORE A's Resnapshot.
        let other_entries = [
            Entry {
                seq: Seq::new(90),
                operation: op_other,
                at: at(5),
                body: Body::Accepted(Box::new(Accepted {
                    decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                    pinned: Generations::default(),
                    principal: Principal::Daemon(daemon),
                    delegation: None,
                    key: IntentKey::new("inv-other").unwrap(),
                    capability: CapabilityName::new("inventory.poll.v1").unwrap(),
                    payload_digest: sw_digest::digest::<sw_digest::Payload>("{}").unwrap(),
                    context: Default::default(),
                    cause_cursor: None,
                    hops: None,
                    borrowed_leases: Vec::new(),
                })),
            },
            Entry {
                seq: Seq::new(91),
                operation: op_other,
                at: at(5),
                body: Body::Intent(IntentRecorded {
                    effect: EffectClass::RepeatableRead,
                    arguments: json!({}),
                    parent: None,
                    expires: None,
                    leases: vec![],
                    restart_limit: None,
                    retention: Retention::LatestOnly,
                    background: false,
                    schedule: Some(schedule.clone()),
                    owner: None,
                }),
            },
            Entry {
                seq: Seq::new(92),
                operation: op_other,
                at: at(5),
                body: Body::EffectBegun(EffectBegun {
                    provider: "inv".into(),
                    worker: "w".into(),
                    restart: crate::RestartCount::ZERO,
                }),
            },
            result_entry(93, op_other, 5, "v3"),
        ];
        for entry in other_entries {
            r_a.apply(&registry, entry, &|_| None).unwrap();
        }
        assert_eq!(view_keys(&r_a), ["v3"]);
        // Op A's Resnapshot arrives after Op B: prunes Op A cleanly and NEVER overwrites v3!
        let changed = r_a.apply_tracking(&registry, resnap, &|_| None).unwrap();
        assert!(changed.is_empty());
        assert_eq!(view_keys(&r_a), ["v3"]);
        assert!(
            fold(r_a.journal(op_a)).is_ok(),
            "pruned Op A journal must pass strict operation::fold after Resnapshot"
        );

        // Case (b): tombstone applied BEFORE apply_tracking(Resnapshot).
        let op_b: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8SC".parse().unwrap();
        let (pre, post, resnap) = make_stream(op_b);
        let mut r_b = ReplicaFold::new([decl.clone()]);
        for entry in pre {
            r_b.apply(&registry, entry, &|_| None).unwrap();
        }
        for entry in post {
            r_b.apply(&registry, entry, &|_| None).unwrap();
        }
        assert_eq!(view_keys(&r_b), ["v2"]);
        r_b.tombstone(op_b, |s| matches!(s.get(), 3 | 5 | 6));
        let changed = r_b.apply_tracking(&registry, resnap, &|_| None).unwrap();
        assert!(changed.is_empty());
        assert_eq!(view_keys(&r_b), ["v2"]);
        assert!(fold(r_b.journal(op_b)).is_ok());

        // Case (c): decreasing restart on LatestOnly AND forward restart jump on Retention::Full
        // are still rejected by replica folding.
        let op_dec: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8SG".parse().unwrap();
        let mut r_dec = ReplicaFold::new([decl.clone()]);
        for entry in [
            Entry {
                seq: Seq::new(1),
                operation: op_dec,
                at: at(0),
                body: Body::Accepted(Box::new(Accepted {
                    decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                    pinned: Generations::default(),
                    principal: Principal::Daemon(daemon),
                    delegation: None,
                    key: IntentKey::new("inv-dec").unwrap(),
                    capability: CapabilityName::new("inventory.poll.v1").unwrap(),
                    payload_digest: sw_digest::digest::<sw_digest::Payload>("{}").unwrap(),
                    context: Default::default(),
                    cause_cursor: None,
                    hops: None,
                    borrowed_leases: Vec::new(),
                })),
            },
            Entry {
                seq: Seq::new(2),
                operation: op_dec,
                at: at(0),
                body: Body::Intent(IntentRecorded {
                    effect: EffectClass::RepeatableRead,
                    arguments: json!({}),
                    parent: None,
                    expires: None,
                    leases: vec![],
                    restart_limit: None,
                    retention: Retention::LatestOnly,
                    background: false,
                    schedule: Some(schedule),
                    owner: None,
                }),
            },
            Entry {
                seq: Seq::new(3),
                operation: op_dec,
                at: at(0),
                body: Body::EffectBegun(EffectBegun {
                    provider: "inv".into(),
                    worker: "w".into(),
                    restart: crate::RestartCount::new(1),
                }),
            },
            Entry {
                seq: Seq::new(4),
                operation: op_dec,
                at: at(1),
                body: Body::EffectBegun(EffectBegun {
                    provider: "inv".into(),
                    worker: "w".into(),
                    restart: crate::RestartCount::ZERO,
                }),
            },
        ] {
            r_dec.apply(&registry, entry, &|_| None).unwrap();
        }
        assert!(
            r_dec
                .apply(&registry, result_entry(5, op_dec, 1, "bad"), &|_| None)
                .is_err(),
            "decreasing restart count must still be rejected on replica"
        );
        let op_full: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8SH".parse().unwrap();
        let mut r_full = ReplicaFold::new([decl]);
        for entry in [
            Entry {
                seq: Seq::new(1),
                operation: op_full,
                at: at(0),
                body: Body::Accepted(Box::new(Accepted {
                    decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                    pinned: Generations::default(),
                    principal: Principal::Daemon(daemon),
                    delegation: None,
                    key: IntentKey::new("inv-full").unwrap(),
                    capability: CapabilityName::new("inventory.poll.v1").unwrap(),
                    payload_digest: sw_digest::digest::<sw_digest::Payload>("{}").unwrap(),
                    context: Default::default(),
                    cause_cursor: None,
                    hops: None,
                    borrowed_leases: Vec::new(),
                })),
            },
            Entry {
                seq: Seq::new(2),
                operation: op_full,
                at: at(0),
                body: Body::Intent(IntentRecorded {
                    effect: EffectClass::RepeatableRead,
                    arguments: json!({}),
                    parent: None,
                    expires: None,
                    leases: vec![],
                    restart_limit: None,
                    retention: Retention::Full,
                    background: false,
                    schedule: None,
                    owner: None,
                }),
            },
            Entry {
                seq: Seq::new(3),
                operation: op_full,
                at: at(0),
                body: Body::EffectBegun(EffectBegun {
                    provider: "inv".into(),
                    worker: "w".into(),
                    restart: crate::RestartCount::ZERO,
                }),
            },
            Entry {
                seq: Seq::new(4),
                operation: op_full,
                at: at(1),
                body: Body::EffectBegun(EffectBegun {
                    provider: "inv".into(),
                    worker: "w".into(),
                    restart: crate::RestartCount::new(2),
                }),
            },
        ] {
            r_full.apply(&registry, entry, &|_| None).unwrap();
        }
        assert!(
            r_full
                .apply(&registry, result_entry(5, op_full, 1, "bad"), &|_| None)
                .is_err(),
            "Retention::Full restart jump must still be rejected on replica"
        );
    }

    #[test]
    fn disconnected_replica_does_not_double_fold_prior_result_on_unchanged_restart() {
        use crate::entry::{
            Accepted, Admitted, EffectBegun, IntentRecorded, Replaced, Resnapshot, ResultRecorded,
            RetainedBase,
        };
        use crate::generation::Generations;
        use crate::id::DaemonId;
        use crate::principal::{IntentKey, Principal};
        use crate::schedule::{ReadCause, Schedule};
        use crate::state::{EffectClass, Retention, TerminalKind, WaitSubject};

        let decl = ViewDecl::new(
            FoldSpec {
                view: "machines".into(),
                key: "/name".into(),
                replace: true,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            CapabilityName::new("inventory.poll.v1").unwrap(),
            "/machines",
        );
        let registry = crate::registry::RegistryBuilder::new(1).build().unwrap();
        let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8SE".parse().unwrap();
        let daemon: DaemonId = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
        let t0: Timestamp = "2026-12-26T12:00:00Z".parse().unwrap();
        let at = |m: i64| t0 + SignedDuration::from_mins(m);
        let schedule = Schedule {
            interval_seconds: 300,
            jitter_seconds: 0,
            while_failing_seconds: None,
            budget: crate::bucket::BucketKey::new("source:inv"),
        };
        let e = |seq: u64, m: i64, body: Body| Entry {
            seq: Seq::new(seq),
            operation: op,
            at: at(m),
            body,
        };

        let mut replica = ReplicaFold::new([decl]);
        replica
            .apply(
                &registry,
                e(
                    1,
                    0,
                    Body::Accepted(Box::new(Accepted {
                        decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                        pinned: Generations::default(),
                        principal: Principal::Daemon(daemon),
                        delegation: None,
                        key: IntentKey::new("inv-unchanged").unwrap(),
                        capability: CapabilityName::new("inventory.poll.v1").unwrap(),
                        payload_digest: sw_digest::digest::<sw_digest::Payload>("{}").unwrap(),
                        context: Default::default(),
                        cause_cursor: None,
                        hops: None,
                        borrowed_leases: Vec::new(),
                    })),
                ),
                &|_| None,
            )
            .unwrap();
        replica
            .apply(
                &registry,
                e(
                    2,
                    0,
                    Body::Intent(IntentRecorded {
                        effect: EffectClass::RepeatableRead,
                        arguments: json!({}),
                        parent: None,
                        expires: None,
                        leases: vec![],
                        restart_limit: None,
                        retention: Retention::LatestOnly,
                        background: false,
                        schedule: Some(schedule),
                        owner: None,
                    }),
                ),
                &|_| None,
            )
            .unwrap();
        replica
            .apply(
                &registry,
                e(
                    3,
                    0,
                    Body::EffectBegun(EffectBegun {
                        provider: "inv".into(),
                        worker: "w".into(),
                        restart: crate::RestartCount::ZERO,
                    }),
                ),
                &|_| None,
            )
            .unwrap();
        let initial_changed = replica
            .apply_tracking(
                &registry,
                e(
                    4,
                    0,
                    Body::Result(ResultRecorded {
                        state: TerminalKind::Succeeded,
                        summary: "v1".into(),
                        artifacts: vec![],
                        error: None,
                        last_entry: None,
                        sealed: None,
                        output_artifact: None,
                        diagnostic_artifact: None,
                        output: serde_json::Map::from_iter([(
                            "machines".into(),
                            json!([{"name": "v1"}]),
                        )]),
                    }),
                ),
                &|_| None,
            )
            .unwrap();
        assert_eq!(initial_changed, vec!["machines".to_owned()]);
        let state_before = replica.view("machines").unwrap().1.clone();

        // Unchanged poll restarts to restart 2 (no new Result).
        replica
            .apply(
                &registry,
                e(
                    5,
                    5,
                    Body::Admitted(Admitted::NextRead {
                        at: at(5),
                        cause: ReadCause::Scheduled,
                        delayed_seconds: 0,
                    }),
                ),
                &|_| None,
            )
            .unwrap();
        replica
            .apply(
                &registry,
                e(
                    6,
                    5,
                    Body::Admitted(Admitted::Event {
                        subject: WaitSubject::Time(at(5)),
                        failed: false,
                    }),
                ),
                &|_| None,
            )
            .unwrap();
        replica
            .apply(
                &registry,
                e(
                    7,
                    5,
                    Body::EffectBegun(EffectBegun {
                        provider: "inv".into(),
                        worker: "w".into(),
                        restart: crate::RestartCount::new(2),
                    }),
                ),
                &|_| None,
            )
            .unwrap();
        replica
            .apply(
                &registry,
                e(
                    8,
                    5,
                    Body::Admitted(Admitted::NextRead {
                        at: at(10),
                        cause: ReadCause::Scheduled,
                        delayed_seconds: 0,
                    }),
                ),
                &|_| None,
            )
            .unwrap();
        // Tombstone deletes superseded restart-0 begin + old NextRead/Event, keeping Result(v1)
        // which was ALREADY folded before the restart jump.
        replica.tombstone(op, |s| matches!(s.get(), 3 | 5 | 6));
        let changed = replica
            .apply_tracking(
                &registry,
                e(
                    9,
                    6,
                    Body::Resnapshot(Resnapshot {
                        replaced: Some(Replaced {
                            from: Seq::new(3),
                            through: Seq::new(6),
                            entries: 3,
                        }),
                        retained: Some(RetainedBase {
                            runs: 1,
                            changes: 0,
                            previous: None,
                        }),
                        restarts: crate::RestartCount::new(2),
                    }),
                ),
                &|_| None,
            )
            .unwrap();
        assert!(changed.is_empty(), "prior Result(v1) must not be re-folded");
        assert_eq!(replica.view("machines").unwrap().1, &state_before);
    }
}
