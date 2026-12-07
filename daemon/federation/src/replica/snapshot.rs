//! Bounded snapshot folding and heartbeat ownership extraction for [`Replica`].

use std::collections::{BTreeMap, BTreeSet};

use sw_kernel::replica::{ReplicaFold, Restored};
use sw_kernel::{Body, Code, EffectError};

use super::{Position, Proxied, Replica, ReplicaArtifacts, Staged, artifacts, reason, refused};
use crate::wire::SnapshotPage;

impl Replica {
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
                owned_resources: Vec::new(),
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
        self.generations = generations;
        if heartbeat_at.is_some() {
            self.owned_resources = owned_resources;
        }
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

pub(super) fn heartbeat_owned_resources(res: &sw_kernel::ResultRecorded) -> Option<Vec<String>> {
    res.output.get("owned_resources")?.as_array().map(|items| {
        items
            .iter()
            .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
            .map(str::to_owned)
            .collect()
    })
}
