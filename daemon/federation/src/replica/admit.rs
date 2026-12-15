//! Page admission and frame-ordering validation for [`Replica`].

use std::collections::{BTreeMap, BTreeSet};

use sw_kernel::{Body, Code, EffectError, OperationId};

use super::{AuthorityEpoch, EntryEpoch, Replica, reason, refused};
use crate::wire::Frame;

pub(super) struct AdmittedPage<'a> {
    pub(super) backfill: Vec<&'a Frame>,
    pub(super) forward: Vec<&'a Frame>,
    pub(super) next_cursor_epoch: Option<EntryEpoch>,
    pub(super) duplicates: usize,
}

impl Replica {
    /// Checks every frame before any is folded, so a refused page keeps nothing, and answers
    /// the backfill frames, sequence-ordered forward frames, new `cursor_epoch` floor, and
    /// duplicate count.
    pub(super) fn admit<'a>(
        &self,
        frames: &'a [Frame],
        after: u64,
        page_epoch: AuthorityEpoch,
        me: &str,
    ) -> Result<AdmittedPage<'a>, EffectError> {
        let forward_ops: BTreeSet<OperationId> = frames
            .iter()
            .filter(|f| f.seq > after)
            .map(|f| f.operation)
            .collect();
        let mut seen = BTreeSet::new();
        let mut backfill = Vec::new();
        let mut forward = Vec::new();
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
                // Accept backfilled opening Accepted/Intent/Repin entries for a dynamic-feed
                // Operation whose forward entries appear in this same page when the replica
                // does not already hold them. Backfill is historical context: it must not claim
                // a future epoch above `page_epoch`, and it neither advances nor lowers
                // `cursor_epoch`.
                let needed_opening = matches!(
                    frame.entry.body,
                    Body::Accepted(_)
                        | Body::Intent(_)
                        | Body::Admitted(sw_kernel::Admitted::Repin { .. })
                ) && forward_ops.contains(&frame.operation)
                    && !self
                        .fold
                        .journal(frame.operation)
                        .iter()
                        .any(|e| e.seq == frame.entry.seq);
                if !needed_opening {
                    duplicates += 1;
                    continue;
                }
                let frame_epoch = EntryEpoch(frame.epoch);
                if frame_epoch.is_after_live_page(page_epoch) {
                    return Err(refused(
                        Code::StaleGeneration,
                        reason::SW_REPLICA_GENERATION,
                        format!(
                            "{} sent backfilled entry {} at epoch {}, above page epoch {}; nothing was kept",
                            self.origin,
                            frame.seq,
                            frame_epoch.get(),
                            page_epoch.get()
                        ),
                    ));
                }
                backfill.push(frame);
                continue;
            }
            forward.push(frame);
        }
        // Sort backfill and forward frames by sequence so validating against older authorities
        // (whose in-place heartbeat coalescing could emit frames out of sequence order) still
        // enforces strict monotonic epoch and resource-generation checks in log order.
        backfill.sort_by_key(|f| f.seq);
        forward.sort_by_key(|f| f.seq);

        let mut running_cursor_epoch: Option<EntryEpoch> = self.cursor_epoch;
        let mut generations: BTreeMap<&str, u64> = BTreeMap::new();
        for frame in &forward {
            let frame_epoch = EntryEpoch(frame.epoch);
            if frame_epoch.is_after_live_page(page_epoch) {
                return Err(refused(
                    Code::StaleGeneration,
                    reason::SW_REPLICA_GENERATION,
                    format!(
                        "{} sent entry {} at epoch {}, above page epoch {}; nothing was kept",
                        self.origin,
                        frame.seq,
                        frame_epoch.get(),
                        page_epoch.get()
                    ),
                ));
            }
            if let Some(floor) = running_cursor_epoch
                && frame_epoch < floor
            {
                return Err(self.stale(
                    &format!("entry {}", frame.seq),
                    floor.get(),
                    frame_epoch.get(),
                ));
            }
            running_cursor_epoch =
                Some(running_cursor_epoch.map_or(frame_epoch, |e| e.max(frame_epoch)));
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
        }
        Ok(AdmittedPage {
            backfill,
            forward,
            next_cursor_epoch: running_cursor_epoch,
            duplicates,
        })
    }
}
