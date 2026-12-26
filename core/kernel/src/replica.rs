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
use crate::operation::fold;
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
        let folds = matches!(entry.body, Body::Result(_) | Body::Settled(_));
        let journal = self.journals.entry(operation).or_default();
        if journal.iter().any(|e| e.seq == entry.seq) {
            return Ok(Vec::new());
        }
        let out_of_order = journal.last().is_some_and(|last| entry.seq < last.seq);
        journal.push(entry);
        if out_of_order {
            journal.sort_by_key(|e| e.seq);
        }
        if !folds {
            return Ok(Vec::new());
        }
        let record = fold(journal)?;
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
}
