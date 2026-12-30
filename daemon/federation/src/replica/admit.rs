//! Page admission and frame-ordering validation for [`Replica`].

use std::collections::{BTreeMap, BTreeSet};

use sw_contract::{ReplicationFrame, ReplicationPage, Tombstone};
use sw_kernel::{Body, CapabilityName, Code, EffectError, Entry, OperationId};

use super::{AuthorityEpoch, EntryEpoch, Replica, reason, refused};
use crate::wire;

/// Decoded kernel-native representation of a contract [`ReplicationFrame`].
#[derive(Debug, Clone)]
pub(super) struct DecodedFrame {
    pub(super) origin: String,
    pub(super) epoch: u64,
    pub(super) seq: u64,
    pub(super) operation: OperationId,
    pub(super) capability: CapabilityName,
    pub(super) resource: Option<(String, u64)>,
    pub(super) tombstone: Option<Tombstone>,
    pub(super) entry: Entry,
}

impl DecodedFrame {
    pub(super) fn from_wire(frame: &ReplicationFrame) -> Result<Self, EffectError> {
        let operation: OperationId = frame.operation.parse().map_err(|e| {
            refused(
                Code::Failed,
                reason::SW_REPLICA_ENTRY,
                format!(
                    "invalid frame operation {:?}: {e}",
                    frame.operation.as_str()
                ),
            )
        })?;
        let capability = CapabilityName::new(frame.capability.as_str()).map_err(|e| {
            refused(
                Code::Failed,
                reason::SW_REPLICA_ENTRY,
                format!(
                    "invalid frame capability {:?}: {e}",
                    frame.capability.as_str()
                ),
            )
        })?;
        let resource = match &frame.resource {
            Some(r) => {
                let gen_u64 = u64::try_from(r.generation).map_err(|_| {
                    refused(
                        Code::Failed,
                        reason::SW_REPLICA_ENTRY,
                        format!("negative resource generation for {}", r.id),
                    )
                })?;
                Some((r.id.clone(), gen_u64))
            }
            None => None,
        };
        let entry = wire::entry_from_wire(&frame.entry)?;
        Ok(Self {
            origin: frame.origin.to_string(),
            epoch: frame.epoch.get(),
            seq: frame.seq.get(),
            operation,
            capability,
            resource,
            tombstone: frame.tombstone.clone(),
            entry,
        })
    }
}

/// Validates and extracts `(after, through, last)` from a contract [`ReplicationPage`].
pub(super) fn parse_page_bounds(
    origin: &str,
    page: &ReplicationPage,
) -> Result<(u64, u64, u64), EffectError> {
    let neg = |field: &str, val: i64| {
        refused(
            Code::Failed,
            reason::SW_REPLICA_ENTRY,
            format!("{origin} sent negative page.{field} {val}"),
        )
    };
    let after = u64::try_from(page.after).map_err(|_| neg("after", page.after))?;
    let through = u64::try_from(page.through).map_err(|_| neg("through", page.through))?;
    let last = u64::try_from(page.last).map_err(|_| neg("last", page.last))?;
    Ok((after, through, last))
}

pub(super) struct AdmittedPage<'a> {
    pub(super) backfill: Vec<&'a DecodedFrame>,
    pub(super) forward: Vec<&'a DecodedFrame>,
    pub(super) next_cursor_epoch: Option<EntryEpoch>,
    pub(super) duplicates: usize,
}

impl Replica {
    /// Checks every frame before any is folded, so a refused page keeps nothing, and answers
    /// the backfill frames, sequence-ordered forward frames, new `cursor_epoch` floor, and
    /// duplicate count.
    pub(super) fn admit<'a>(
        &self,
        frames: &'a [DecodedFrame],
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
            if let Some((resource_id, resource_gen)) = &frame.resource {
                let held = generations
                    .get(resource_id.as_str())
                    .copied()
                    .or_else(|| self.generations.get(resource_id).copied())
                    .unwrap_or(0);
                if *resource_gen < held {
                    return Err(self.stale(
                        &format!("resource {resource_id}"),
                        held,
                        *resource_gen,
                    ));
                }
                generations.insert(resource_id.as_str(), *resource_gen);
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
