//! One authority as this daemon replicates it (core-and-federation.md, "Replication"): its
//! catalogue Views folded from the entries it ships, where this daemon stands in its log,
//! the newest Generations and heartbeat it shipped. Everything here is synchronous and
//! pure; the sync task carries the pages and the store keeps what changed.
//!
//! Where the replica stands is explicit, [`Position`]:
//!
//! - `Unplaced`: no cursor, at first or once the authority said the cursor fell outside its
//!   retained range (410). The next exchange starts a bounded snapshot. Any rows held stay
//!   shown, with their age, until a whole snapshot replaces them.
//! - `Snapshotting`: a bounded snapshot at one position, taken page by page. Each page is
//!   folded into a staged fold as it arrives, so the snapshot is never held as text; a page
//!   out of order goes back to `Unplaced`, and only the last page replaces the replica.
//! - `Following`: the replica holds the authority's Views through a position and folds the
//!   entries after it.
//!
//! Beside the catalogue Views, a replica keeps the proxied index (commit 19): the whole
//! journal of every Operation this daemon carried to the authority under a proxy, open or
//! settled, so this daemon serves the Operation's record and its entries to the client that
//! asked here, lists its asks in the person's `decisions` queue and finds a remote child by
//! its key. A compaction's tombstone removes the entries it deleted from that journal too,
//! and once the accepted entry is gone the index forgets the Operation.
//!
//! What a page may not do, and is refused whole for, with nothing kept: come from another
//! origin than the session reached, or from this daemon itself (a reflected entry is never
//! an authority's fact); carry an epoch below the highest received (the authority's epoch is
//! the fencing token, so a store restored from a backup is refused); or carry a resource
//! Generation below the one held. Delivery is at least once: an entry at or below the
//! cursor, or seen twice in a page, is counted and passed over.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_kernel::replica::{ReplicaFold, Restored};
use sw_kernel::{Body, Code, ContextId, EffectError, OperationId, Reason, Registry, Seq};

use crate::wire::{Frame, Page, SnapshotPage, Tombstone};

pub mod reason {
    use sw_kernel::Reason;

    pub const SW_REPLICA_RESNAPSHOT: Reason = Reason::new("SW_REPLICA_RESNAPSHOT");
    pub const SW_REPLICA_GENERATION: Reason = Reason::new("SW_REPLICA_GENERATION");
    pub const SW_REPLICA_ORIGIN: Reason = Reason::new("SW_REPLICA_ORIGIN");
    pub const SW_REPLICA_REFLECTED: Reason = Reason::new("SW_REPLICA_REFLECTED");
    pub const SW_REPLICA_SNAPSHOT: Reason = Reason::new("SW_REPLICA_SNAPSHOT");
    pub const SW_REPLICA_ENTRY: Reason = Reason::new("SW_REPLICA_ENTRY");
}

/// Where the replica stands in its authority's log.
#[derive(Debug, Clone)]
pub enum Position {
    Unplaced,
    Snapshotting(Box<Staged>),
    Following { seq: u64 },
}

/// A bounded snapshot in progress: its position, the next part to ask for, and the parts
/// received so far, folded.
#[derive(Debug, Clone)]
pub struct Staged {
    pub seq: u64,
    pub epoch: u64,
    pub next: u64,
    fold: ReplicaFold,
    generations: BTreeMap<String, u64>,
    heartbeat_at: Option<Timestamp>,
    proxied: Proxied,
    artifacts: ReplicaArtifacts,
    contexts: BTreeSet<ContextId>,
}

mod artifacts;
pub use artifacts::{ArtifactStats, ReplicaArtifacts};
mod proxied;
pub use proxied::Proxied;

/// What to ask the authority for next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ask {
    /// The entries after `after`.
    Page { after: u64 },
    /// The snapshot page at `offset` of the snapshot at `seq`, a new snapshot when `seq` is
    /// none.
    Snapshot { seq: Option<u64>, offset: u64 },
}

/// What one page did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Receipt {
    pub added: usize,
    pub duplicates: usize,
    /// The page read up to the log's newest position.
    pub caught_up: bool,
}

/// What changed since the store last wrote the replica.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dirty {
    /// The whole replica: a snapshot replaced it.
    pub reset: bool,
    pub views: bool,
    pub journals: BTreeSet<OperationId>,
    /// The proxied journals that changed.
    pub proxied: BTreeSet<OperationId>,
    /// Content digests newly inserted into `artifacts` since the last save.
    pub artifact_blobs: BTreeSet<String>,
    /// `(operation, seq, ref, digest)` ownership links newly recorded since the last save.
    pub artifact_refs: Vec<(OperationId, Seq, String, String)>,
    /// Compaction tombstones applied to `artifacts` since the last save.
    pub artifact_tombstones: Vec<(OperationId, Tombstone)>,
    /// Settled non-recurring Operations whose artifact links were dropped since the last save.
    pub dropped_artifact_ops: BTreeSet<OperationId>,
}

impl Dirty {
    pub fn any(&self, position: bool) -> bool {
        position
            || self.reset
            || self.views
            || !self.journals.is_empty()
            || !self.proxied.is_empty()
            || !self.artifact_blobs.is_empty()
            || !self.artifact_refs.is_empty()
            || !self.artifact_tombstones.is_empty()
            || !self.dropped_artifact_ops.is_empty()
    }
}

/// The replica's position and identity as its store row keeps it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Stored {
    pub epoch: u64,
    /// The cursor; none for an unplaced replica.
    pub seq: Option<u64>,
    pub build: Option<String>,
    pub generations: BTreeMap<String, u64>,
    pub heartbeat_at: Option<Timestamp>,
    /// When the authority last answered an exchange.
    pub contact: Option<Timestamp>,
}

mod delta;
pub use delta::SaveDelta;

/// One authority as this daemon replicates it.
#[derive(Debug, Clone)]
pub struct Replica {
    pub origin: String,
    position: Position,
    epoch: u64,
    build: Option<String>,
    pub(super) fold: ReplicaFold,
    /// Monotonic counter incremented whenever `fold` changes (snapshot completion or folded
    /// View result), used to invalidate per-replica View caches cleanly.
    fold_revision: u64,
    generations: BTreeMap<String, u64>,
    heartbeat_at: Option<Timestamp>,
    pub contact: Option<Timestamp>,
    pub dirty: Dirty,
    /// The position or heartbeat moved since the store last wrote it.
    pub(super) moved: bool,
    /// Durable metadata (epoch, build, resource generations, or resnapshot) changed and
    /// needs a store write; idle heartbeat-only advances leave this false.
    pub(super) durable_meta_dirty: bool,
    pub(super) proxied: Proxied,
    pub(super) artifacts: ReplicaArtifacts,
    /// Distinct [`ContextId`]s observed from replicated `Accepted` entries for `(origin, context_id)`.
    contexts: BTreeSet<ContextId>,
    /// `(origin, operation)` pairs already logged at `WARN` for unreadable entries so repeated
    /// sync polls emit at `DEBUG` instead of spamming `WARN`.
    unreadable_warned: BTreeSet<(String, OperationId)>,
}

fn refused(code: Code, reason: Reason, message: String) -> EffectError {
    EffectError {
        code,
        reason,
        message,
        chain: Vec::new(),
        retryable: false,
    }
}

impl Replica {
    /// An unplaced replica of `origin` with empty folds of the catalogue Views.
    pub fn new(origin: &str, fold: ReplicaFold) -> Self {
        Self {
            origin: origin.to_owned(),
            position: Position::Unplaced,
            epoch: 0,
            build: None,
            fold,
            fold_revision: 0,
            generations: BTreeMap::new(),
            heartbeat_at: None,
            contact: None,
            dirty: Dirty::default(),
            moved: false,
            durable_meta_dirty: false,
            proxied: Proxied::default(),
            artifacts: ReplicaArtifacts::default(),
            contexts: BTreeSet::new(),
            unreadable_warned: BTreeSet::new(),
        }
    }

    /// The replica as its store kept it.
    pub fn restored(origin: &str, stored: Stored, fold: ReplicaFold, proxied: Proxied) -> Self {
        Self::restored_with_artifacts(origin, stored, fold, proxied, ReplicaArtifacts::default())
    }

    /// The replica as its store kept it, including its content-addressed artifact cache (F28).
    pub fn restored_with_artifacts(
        origin: &str,
        stored: Stored,
        fold: ReplicaFold,
        proxied: Proxied,
        artifacts: ReplicaArtifacts,
    ) -> Self {
        let mut contexts = BTreeSet::new();
        for (_, journal) in proxied.all() {
            for entry in journal {
                if let Body::Accepted(a) = &entry.body {
                    contexts.insert(a.context.clone());
                }
            }
        }
        Self {
            origin: origin.to_owned(),
            position: stored
                .seq
                .map_or(Position::Unplaced, |seq| Position::Following { seq }),
            epoch: stored.epoch,
            build: stored.build,
            fold,
            fold_revision: 1,
            generations: stored.generations,
            heartbeat_at: stored.heartbeat_at,
            contact: stored.contact,
            dirty: Dirty::default(),
            moved: false,
            durable_meta_dirty: false,
            proxied,
            artifacts,
            contexts,
            unreadable_warned: BTreeSet::new(),
        }
    }

    /// Content-addressed replica artifact cache held for this authority (F28).
    pub fn artifacts(&self) -> &ReplicaArtifacts {
        &self.artifacts
    }

    /// Distinct [`ContextId`]s observed from replicated entries on this `(origin, context_id)` replica.
    pub fn contexts(&self) -> &BTreeSet<ContextId> {
        &self.contexts
    }

    /// Monotonic revision of this replica's folded Views; advances only when `fold` changes.
    pub fn fold_revision(&self) -> u64 {
        self.fold_revision
    }

    /// The Operations this daemon carried to the authority, as replicated.
    pub fn proxied(&self) -> &Proxied {
        &self.proxied
    }

    /// The row its store keeps.
    pub fn stored(&self) -> Stored {
        Stored {
            epoch: self.epoch,
            seq: match self.position {
                Position::Following { seq } => Some(seq),
                Position::Unplaced | Position::Snapshotting(_) => None,
            },
            build: self.build.clone(),
            generations: self.generations.clone(),
            heartbeat_at: self.heartbeat_at,
            contact: self.contact,
        }
    }

    pub fn position(&self) -> &Position {
        &self.position
    }

    pub fn fold(&self) -> &ReplicaFold {
        &self.fold
    }

    pub fn heartbeat_at(&self) -> Option<Timestamp> {
        self.heartbeat_at
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn build(&self) -> Option<&str> {
        self.build.as_deref()
    }

    /// Whether anything changed since the store last wrote the replica.
    pub fn changed(&self) -> bool {
        self.dirty.any(self.moved)
    }

    /// The store wrote the replica.
    pub fn saved(&mut self) {
        self.dirty = Dirty::default();
        self.moved = false;
        self.durable_meta_dirty = false;
    }

    /// What to ask for next.
    pub fn ask(&self) -> Ask {
        match &self.position {
            Position::Unplaced => Ask::Snapshot {
                seq: None,
                offset: 0,
            },
            Position::Snapshotting(staged) => Ask::Snapshot {
                seq: Some(staged.seq),
                offset: staged.next,
            },
            Position::Following { seq } => Ask::Page { after: *seq },
        }
    }

    /// The authority said the cursor or the snapshot is outside what it holds: start a new
    /// snapshot, keeping the rows held until it replaces them.
    pub fn resnapshot(&mut self) {
        self.position = Position::Unplaced;
        self.moved = true;
        self.durable_meta_dirty = true;
    }

    /// Checks that a page or a snapshot page is the origin's own.
    fn check(&self, origin: &str, me: &str) -> Result<(), EffectError> {
        if origin == me {
            return Err(refused(
                Code::Failed,
                reason::SW_REPLICA_REFLECTED,
                format!(
                    "a page of {me}, this daemon, came back from a peer; its entries are its own log's alone"
                ),
            ));
        }
        if origin != self.origin {
            return Err(refused(
                Code::Failed,
                reason::SW_REPLICA_ORIGIN,
                format!(
                    "the session reached {} and it sent a page of {origin}",
                    self.origin
                ),
            ));
        }
        Ok(())
    }

    fn stale(&self, what: &str, expected: u64, current: u64) -> EffectError {
        refused(
            Code::StaleGeneration,
            reason::SW_REPLICA_GENERATION,
            format!(
                "{} sent {what} at {current}, below the {expected} already received, as a store restored from a backup does; nothing was kept",
                self.origin
            ),
        )
    }

    /// Checks every frame before any is folded, so a refused page keeps nothing, and answers
    /// the frames to fold.
    fn admit<'a>(
        &self,
        frames: &'a [Frame],
        after: u64,
        me: &str,
    ) -> Result<(Vec<&'a Frame>, usize), EffectError> {
        let forward_ops: BTreeSet<OperationId> = frames
            .iter()
            .filter(|f| f.seq > after)
            .map(|f| f.operation)
            .collect();
        let mut seen = BTreeSet::new();
        let mut generations: BTreeMap<&str, u64> = BTreeMap::new();
        let mut admitted = Vec::new();
        let mut duplicates = 0;
        for frame in frames {
            self.check(&frame.origin, me)?;
            if frame.entry.seq.get() != frame.seq || frame.entry.operation != frame.operation {
                return Err(refused(
                    Code::Failed,
                    reason::SW_REPLICA_ENTRY,
                    format!(
                        "{} sent a frame at {} whose entry is {} of {}",
                        self.origin, frame.seq, frame.entry.seq, frame.entry.operation
                    ),
                ));
            }
            if !seen.insert(frame.seq) {
                duplicates += 1;
                continue;
            }
            if frame.seq <= after {
                // Accept backfilled opening Accepted/Intent entries for a dynamic-feed
                // Operation whose forward entries appear in this same page when the replica
                // does not already hold them.
                let needed_opening =
                    matches!(frame.entry.body, Body::Accepted(_) | Body::Intent(_))
                        && forward_ops.contains(&frame.operation)
                        && !self
                            .fold
                            .journal(frame.operation)
                            .iter()
                            .any(|e| e.seq == frame.entry.seq);
                if !needed_opening {
                    duplicates += 1;
                    continue;
                }
            }
            if frame.epoch < self.epoch {
                return Err(self.stale(&format!("entry {}", frame.seq), self.epoch, frame.epoch));
            }
            if let Some(resource) = &frame.resource {
                let held = generations
                    .get(resource.id.as_str())
                    .copied()
                    .or_else(|| self.generations.get(&resource.id).copied())
                    .unwrap_or(0);
                if resource.generation < held {
                    return Err(self.stale(
                        &format!("resource {}", resource.id),
                        held,
                        resource.generation,
                    ));
                }
                generations.insert(&resource.id, resource.generation);
            }
            admitted.push(frame);
        }
        Ok((admitted, duplicates))
    }

    /// Folds one page of the entries after the cursor.
    pub fn receive(
        &mut self,
        page: &Page,
        registry: &Registry,
        me: &str,
        heartbeat: &str,
    ) -> Result<Receipt, EffectError> {
        self.check(&page.origin, me)?;
        let Position::Following { seq } = self.position else {
            return Err(refused(
                Code::Failed,
                reason::SW_REPLICA_RESNAPSHOT,
                format!("the replica of {} holds no cursor to follow", self.origin),
            ));
        };
        if page.after > seq {
            self.resnapshot();
            return Err(refused(
                Code::Failed,
                reason::SW_REPLICA_RESNAPSHOT,
                format!(
                    "{} sent the entries after {}, past this replica's {seq}",
                    self.origin, page.after
                ),
            ));
        }
        if page.epoch < self.epoch {
            return Err(self.stale("a page", self.epoch, page.epoch));
        }
        let (frames, duplicates) = self.admit(&page.frames, seq, me)?;
        let page_artifacts = artifacts::PageArtifactIndex::build(&frames, &page.artifacts);
        for frame in &frames {
            self.fold_frame(frame, registry, heartbeat, &page_artifacts, me)?;
        }
        if page.epoch > self.epoch {
            self.epoch = page.epoch;
            self.durable_meta_dirty = true;
        }
        if self.build.as_deref() != Some(page.build.as_str()) {
            self.build = Some(page.build.clone());
            self.durable_meta_dirty = true;
        }
        let through = page.through.max(seq);
        if through != seq {
            self.position = Position::Following { seq: through };
            self.moved = true;
        }
        Ok(Receipt {
            added: frames.len(),
            duplicates,
            caught_up: page.through >= page.last,
        })
    }

    /// Folds one admitted frame: a heartbeat's result is the authority's newest heartbeat,
    /// and anything else goes to the fold, then its tombstone.
    fn fold_frame(
        &mut self,
        frame: &Frame,
        registry: &Registry,
        heartbeat: &str,
        page_artifacts: &artifacts::PageArtifactIndex<'_>,
        me: &str,
    ) -> Result<(), EffectError> {
        if let Body::Accepted(accepted) = &frame.entry.body {
            self.contexts.insert(accepted.context.clone());
        }
        if self.proxied.take(&frame.entry, me) {
            self.dirty.proxied.insert(frame.operation);
        }
        if let Some(tombstone) = &frame.tombstone
            && self
                .proxied
                .tombstone(frame.operation, |seq: Seq| tombstone.deleted(seq))
        {
            self.dirty.proxied.insert(frame.operation);
        }
        if let Some(resource) = &frame.resource {
            let held = self.generations.entry(resource.id.clone()).or_default();
            if resource.generation > *held {
                *held = resource.generation;
                self.moved = true;
                self.durable_meta_dirty = true;
            }
        }
        if frame.capability.as_str() == heartbeat {
            if matches!(frame.entry.body, Body::Result(_))
                && self.heartbeat_at.is_none_or(|at| at < frame.entry.at)
            {
                self.heartbeat_at = Some(frame.entry.at);
                self.moved = true;
            }
            return Ok(());
        }
        let operation = frame.operation;
        let result = matches!(frame.entry.body, Body::Result(_));
        let ingested =
            artifacts::ingest_frame_artifacts(&mut self.artifacts, frame, page_artifacts);
        if let Some(missing) = ingested.missing_required {
            self.resnapshot();
            return Err(refused(
                Code::Failed,
                reason::SW_REPLICA_RESNAPSHOT,
                format!(
                    "{} omitted required artifact {missing} at seq {} not in replica cache; resnapshotting",
                    self.origin, frame.seq
                ),
            ));
        }
        self.dirty.artifact_blobs.extend(ingested.new_blobs);
        self.dirty.artifact_refs.extend(ingested.new_refs);
        let artifacts_ref = &self.artifacts;
        let lookup = |reference| {
            artifacts::resolve_artifact(artifacts_ref, frame, page_artifacts, reference)
        };
        if let Err(unreadable) = self.fold.apply(registry, frame.entry.clone(), &lookup) {
            if self.unreadable_warned.len() >= 4096 {
                self.unreadable_warned.clear();
            }
            if self
                .unreadable_warned
                .insert((self.origin.clone(), operation))
            {
                tracing::warn!(origin = %self.origin, %unreadable, "federation.replica: an Operation this build cannot fold");
            } else {
                tracing::debug!(origin = %self.origin, %unreadable, "federation.replica: an Operation this build cannot fold");
            }
        }
        if result {
            self.dirty.views = true;
            self.fold_revision = self.fold_revision.wrapping_add(1);
        }
        self.dirty.journals.insert(operation);
        if matches!(frame.entry.body, Body::Settled(_)) && self.fold.journal(operation).is_empty() {
            self.artifacts.drop_operation(operation);
            self.dirty.dropped_artifact_ops.insert(operation);
        }
        if let Some(tombstone) = &frame.tombstone {
            self.fold
                .tombstone(operation, |seq: Seq| tombstone.deleted(seq));
            self.artifacts
                .tombstone(operation, |seq: Seq| tombstone.deleted(seq));
            self.dirty
                .artifact_tombstones
                .push((operation, tombstone.clone()));
        }
        Ok(())
    }

    /// Folds one page of a bounded snapshot, and answers whether the snapshot is whole and
    /// replaced the replica.
    pub fn snapshot(
        &mut self,
        page: SnapshotPage,
        empty: &ReplicaFold,
        me: &str,
        heartbeat: &str,
    ) -> Result<bool, EffectError> {
        self.check(&page.origin, me)?;
        if page.epoch < self.epoch {
            self.position = Position::Unplaced;
            return Err(self.stale("a snapshot", self.epoch, page.epoch));
        }
        let mut staged = match std::mem::replace(&mut self.position, Position::Unplaced) {
            _ if page.offset == 0 => Box::new(Staged {
                seq: page.seq,
                epoch: page.epoch,
                next: 0,
                fold: empty.emptied(),
                generations: BTreeMap::new(),
                heartbeat_at: None,
                proxied: Proxied::default(),
                artifacts: ReplicaArtifacts::default(),
                contexts: BTreeSet::new(),
            }),
            Position::Snapshotting(staged)
                if staged.seq == page.seq && staged.next == page.offset =>
            {
                staged
            }
            _ => {
                self.moved = true;
                self.durable_meta_dirty = true;
                return Err(refused(
                    Code::Failed,
                    reason::SW_REPLICA_SNAPSHOT,
                    format!(
                        "a snapshot page of {} at {} from {} does not follow the pages received; the next exchange starts again",
                        self.origin, page.seq, page.offset
                    ),
                ));
            }
        };
        for generation in &page.generations {
            staged
                .generations
                .insert(generation.id.clone(), generation.generation);
        }
        for state in page.views {
            if staged.fold.restore(state.clone()) == Restored::Unfolded {
                tracing::warn!(origin = %self.origin, view = %state.view, "federation.replica: a View this build folds with another fold starts from the entries after the snapshot");
            }
        }
        let page_artifacts =
            artifacts::PageArtifactIndex::build_owned(&page.frames, &page.artifacts);
        for frame in page.frames {
            self.check(&frame.origin, me)?;
            if frame.capability.as_str() == heartbeat {
                if matches!(frame.entry.body, Body::Result(_)) {
                    staged.heartbeat_at = staged.heartbeat_at.max(Some(frame.entry.at));
                }
                continue;
            }
            if let Body::Accepted(accepted) = &frame.entry.body {
                staged.contexts.insert(accepted.context.clone());
            }
            let _ =
                artifacts::ingest_frame_artifacts(&mut staged.artifacts, &frame, &page_artifacts);
            staged.proxied.take(&frame.entry, me);
            staged.fold.hold(frame.entry);
        }
        if page.next != 0 {
            staged.next = page.next;
            self.position = Position::Snapshotting(staged);
            return Ok(false);
        }
        let Staged {
            seq,
            epoch,
            fold,
            generations,
            heartbeat_at,
            proxied,
            artifacts,
            contexts,
            ..
        } = *staged;
        self.fold = fold;
        self.fold_revision = self.fold_revision.wrapping_add(1);
        self.proxied = proxied;
        self.artifacts = artifacts;
        self.contexts = contexts;
        self.generations = generations;
        self.heartbeat_at = heartbeat_at.or(self.heartbeat_at);
        self.epoch = self.epoch.max(epoch);
        self.build = Some(page.build);
        self.position = Position::Following { seq };
        self.dirty.reset = true;
        self.moved = true;
        self.durable_meta_dirty = true;
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod warn_dedup_tests;
