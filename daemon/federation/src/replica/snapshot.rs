//! Bounded snapshot folding and heartbeat ownership extraction for [`Replica`].

use std::collections::{BTreeMap, BTreeSet};

use sw_contract::ReplicationSnapshot;
use sw_kernel::replica::{ReplicaFold, Restored};
use sw_kernel::{Body, Code, EffectError};

use super::{
    AuthorityEpoch, DecodedFrame, EntryEpoch, Position, Proxied, Replica, ReplicaArtifacts, Staged,
    artifacts, reason, refused,
};
use crate::wire;

impl Replica {
    /// Folds one page of a bounded snapshot, and answers whether the snapshot is whole and
    /// replaced the replica.
    pub fn snapshot(
        &mut self,
        page: ReplicationSnapshot,
        empty: &ReplicaFold,
        me: &str,
        heartbeat: &str,
    ) -> Result<bool, EffectError> {
        self.check(&page.origin, me)?;
        let page_seq = u64::try_from(page.seq).map_err(|_| {
            self.position = Position::Unplaced;
            refused(
                Code::Failed,
                reason::SW_REPLICA_SNAPSHOT,
                format!("{} sent negative snapshot seq {}", self.origin, page.seq),
            )
        })?;
        let page_epoch = AuthorityEpoch(page.epoch.get());
        if page_epoch < self.authority_epoch {
            self.position = Position::Unplaced;
            return Err(self.stale("a snapshot", self.authority_epoch.get(), page_epoch.get()));
        }
        if page_seq < self.high_water_seq {
            self.position = Position::Unplaced;
            return Err(self.stale("a snapshot sequence", self.high_water_seq, page_seq));
        }
        if page.next != 0 && (page.next <= page.offset || page.next > page.total) {
            self.position = Position::Unplaced;
            self.moved = true;
            self.durable_meta_dirty = true;
            return Err(refused(
                Code::Failed,
                reason::SW_REPLICA_SNAPSHOT,
                format!(
                    "a snapshot page of {} at {page_seq} named invalid next offset {} (offset {}, total {}); the next exchange starts again",
                    self.origin, page.next, page.offset, page.total
                ),
            ));
        }
        let mut staged = match std::mem::replace(&mut self.position, Position::Unplaced) {
            _ if page.offset == 0 => Box::new(Staged {
                seq: page_seq,
                epoch: page_epoch,
                total: page.total,
                next: 0,
                fold: empty.emptied(),
                generations: BTreeMap::new(),
                heartbeat_at: None,
                owned_resources: Vec::new(),
                proxied: Proxied::default(),
                artifacts: ReplicaArtifacts::default(),
                contexts: BTreeSet::new(),
            }),
            Position::Snapshotting(staged)
                if staged.seq == page_seq
                    && staged.epoch == page_epoch
                    && staged.total == page.total
                    && staged.next == page.offset =>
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
                        "a snapshot page of {} at {page_seq} from {} does not follow the pages received; the next exchange starts again",
                        self.origin, page.offset
                    ),
                ));
            }
        };
        for generation in &page.generations {
            let gen_u64 = u64::try_from(generation.generation).map_err(|_| {
                self.position = Position::Unplaced;
                refused(
                    Code::Failed,
                    reason::SW_REPLICA_SNAPSHOT,
                    format!("{} sent negative generation for {}", self.origin, generation.id),
                )
            })?;
            let floor = staged
                .generations
                .get(&generation.id)
                .copied()
                .or_else(|| self.generations.get(&generation.id).copied())
                .unwrap_or(0);
            if gen_u64 < floor {
                self.position = Position::Unplaced;
                return Err(self.stale(
                    &format!("resource {}", generation.id),
                    floor,
                    gen_u64,
                ));
            }
            staged.generations.insert(generation.id.clone(), gen_u64);
        }
        for wire_state in page.views {
            let state = wire::view_state_from_wire(&wire_state).inspect_err(|_| {
                self.position = Position::Unplaced;
            })?;
            if staged.fold.restore(state.clone()) == Restored::Unfolded {
                tracing::warn!(origin = %self.origin, view = %state.view, "federation.replica: a View this build folds with another fold starts from the entries after the snapshot");
            }
        }
        let decoded_frames: Vec<DecodedFrame> = page
            .frames
            .iter()
            .map(DecodedFrame::from_wire)
            .collect::<Result<_, _>>()
            .inspect_err(|_| {
                self.position = Position::Unplaced;
            })?;
        let page_artifacts =
            artifacts::PageArtifactIndex::build_owned(&decoded_frames, &page.artifacts);
        for frame in decoded_frames {
            self.check(&frame.origin, me)?;
            if frame.entry.seq.get() != frame.seq || frame.entry.operation != frame.operation {
                self.position = Position::Unplaced;
                return Err(refused(
                    Code::Failed,
                    reason::SW_REPLICA_ENTRY,
                    format!(
                        "{} sent a snapshot frame at {} whose entry is {} of {}",
                        self.origin, frame.seq, frame.entry.seq, frame.entry.operation
                    ),
                ));
            }
            if EntryEpoch(frame.epoch).is_after_live_page(page_epoch) {
                self.position = Position::Unplaced;
                return Err(refused(
                    Code::StaleGeneration,
                    reason::SW_REPLICA_GENERATION,
                    format!(
                        "{} sent snapshot entry {} at epoch {}, above snapshot epoch {}; nothing was kept",
                        self.origin,
                        frame.seq,
                        frame.epoch,
                        page_epoch.get()
                    ),
                ));
            }
            if frame.capability.as_str() == heartbeat {
                if let Body::Result(res) = &frame.entry.body
                    && staged.heartbeat_at.is_none_or(|at| at < frame.entry.at)
                {
                    staged.heartbeat_at = Some(frame.entry.at);
                    if let Some(owned) = heartbeat_owned_resources(res) {
                        staged.owned_resources = owned;
                    }
                }
                continue;
            }
            if let Body::Accepted(accepted) = &frame.entry.body {
                staged.contexts.insert(accepted.context.clone());
            }
            let ingested =
                artifacts::ingest_frame_artifacts(&mut staged.artifacts, &frame, &page_artifacts);
            if let Some(missing) = ingested.missing_required {
                self.position = Position::Unplaced;
                self.moved = true;
                self.durable_meta_dirty = true;
                return Err(refused(
                    Code::Failed,
                    reason::SW_REPLICA_SNAPSHOT,
                    format!(
                        "{} omitted required snapshot artifact {missing} at seq {}; restarting snapshot",
                        self.origin, frame.seq
                    ),
                ));
            }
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
            owned_resources,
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
        for (id, generation) in generations {
            let entry = self.generations.entry(id).or_default();
            if generation > *entry {
                *entry = generation;
            }
        }
        if heartbeat_at.is_some() {
            self.owned_resources = owned_resources;
        }
        self.heartbeat_at = heartbeat_at.or(self.heartbeat_at);
        self.authority_epoch = self.authority_epoch.max(epoch);
        let snap_cursor_epoch = epoch.as_snapshot_cursor_epoch();
        self.cursor_epoch = Some(
            self.cursor_epoch
                .map_or(snap_cursor_epoch, |prev| prev.max(snap_cursor_epoch)),
        );
        self.high_water_seq = self.high_water_seq.max(seq);
        self.build = Some(page.build);
        self.position = Position::Following { seq };
        self.dirty.reset = true;
        self.moved = true;
        self.durable_meta_dirty = true;
        Ok(true)
    }
}

pub(super) fn heartbeat_owned_resources(res: &sw_kernel::ResultRecorded) -> Option<Vec<String>> {
    res.output.get("owned_resources")?.as_array().map(|items| {
        items
            .iter()
            .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
            .map(str::to_owned)
            .collect()
    })
}
