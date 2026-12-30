//! Per-catalogue confirmed artifact content-digest tracking on the authority (F28).
//!
//! When an authority serves replication pages to an F28-capable enrolled catalogue, it tracks
//! which artifact content digests each active Operation holds on that catalogue. Once the
//! catalogue advances its `after` cursor past a page's `through`, those digests are promoted
//! to `confirmed` and subsequent inventory reads with identical content skip re-shipping the
//! full body.
//!
//! Safety invariants:
//! - Mixed-version safety: dedupe activates only for peers advertising
//!   `PROTOCOL_REVISION >= ARTIFACT_DEDUPE_PROTOCOL_REVISION`. Legacy peers receive full
//!   per-reference artifact bodies.
//! - Log-order invalidation: inside a single page, `Result`, `Tombstone`, and `Settled`
//!   frames update live digest ownership in strict log order so `Result(A, D) + Settled(A)`
//!   never confirms a GC'd digest, and `Settled(A) + Result(B, D)` ships `D` fresh.
//! - Snapshot race fencing: each catalogue carries a monotonic `generation` bumped on
//!   `reset()`; in-flight pages from an earlier generation cannot poison post-reset state.
//! - Bounded memory: `pending` collapses by `through` and caps at `MAX_PENDING_PER_CATALOGUE`,
//!   `confirmed` caps at `MAX_CONFIRMED_PER_CATALOGUE`, and `catalogues` caps at
//!   `MAX_TRACKED_CATALOGUES`.

use std::collections::{BTreeMap, BTreeSet};

use sw_contract::{ReplicatedArtifact, ReplicationSnapshot, Tombstone};
use sw_kernel::{Body, Code, EffectError, Entry, LogReader, OperationId};

use crate::authority::{Held, Part, size};
use crate::peers::failed;
use crate::wire;

const MAX_CONFIRMED_PER_CATALOGUE: usize = 4096;
const MAX_PENDING_PER_CATALOGUE: usize = 32;
const MAX_TRACKED_CATALOGUES: usize = 1024;

/// Whether a peer advertising `protocol_revision` supports F28 content-addressed artifact dedupe.
pub(crate) fn supports_artifact_dedupe(protocol_revision: &str) -> bool {
    protocol_revision >= crate::ARTIFACT_DEDUPE_PROTOCOL_REVISION
}

#[derive(Debug, Default)]
struct CatalogueDigests {
    generation: u64,
    confirmed: BTreeMap<OperationId, BTreeSet<String>>,
    pending: BTreeMap<u64, BTreeMap<OperationId, BTreeSet<String>>>,
    last_after: u64,
}

/// Tracks confirmed artifact content digests per enrolled catalogue on one authority.
#[derive(Debug, Default)]
pub(crate) struct DedupeTracker {
    catalogues: BTreeMap<String, CatalogueDigests>,
}

impl DedupeTracker {
    /// Advances `catalogue`'s cursor to `after`, promoting any previously shipped digests with
    /// `through <= after` to `confirmed`, and returns `(generation, confirmed_by_op)`.
    pub(crate) fn advance(
        &mut self,
        catalogue: &str,
        after: u64,
    ) -> (u64, BTreeMap<OperationId, BTreeSet<String>>) {
        if self.catalogues.len() >= MAX_TRACKED_CATALOGUES
            && !self.catalogues.contains_key(catalogue)
        {
            self.catalogues.clear();
        }
        let entry = self.catalogues.entry(catalogue.to_owned()).or_default();
        if after == 0 || after < entry.last_after {
            entry.confirmed.clear();
            entry.pending.clear();
        }
        entry.last_after = after;

        let promoted_keys: Vec<u64> = entry
            .pending
            .keys()
            .copied()
            .take_while(|&through| through <= after)
            .collect();
        for through in promoted_keys {
            if let Some(ops) = entry.pending.remove(&through) {
                for (op, digests) in ops {
                    entry.confirmed.entry(op).or_default().extend(digests);
                }
            }
        }

        let total: usize = entry.confirmed.values().map(BTreeSet::len).sum();
        if total > MAX_CONFIRMED_PER_CATALOGUE {
            entry.confirmed.clear();
        }

        (entry.generation, entry.confirmed.clone())
    }

    /// Records net surviving digests shipped in a page ending at `through`, and applies
    /// invalidations for Operations that emitted compaction tombstones or settled in this page.
    /// Results from a stale `generation` (e.g. racing with a snapshot reset) are ignored.
    pub(crate) fn record_page(
        &mut self,
        catalogue: &str,
        generation: u64,
        through: u64,
        net_shipped: BTreeMap<OperationId, BTreeSet<String>>,
        invalidated: &[(OperationId, BTreeSet<String>)],
    ) {
        let Some(entry) = self.catalogues.get_mut(catalogue) else {
            return;
        };
        if entry.generation != generation {
            return;
        }
        for (op, surviving) in invalidated {
            if surviving.is_empty() {
                entry.confirmed.remove(op);
                for ops in entry.pending.values_mut() {
                    ops.remove(op);
                }
            } else {
                if let Some(digests) = entry.confirmed.get_mut(op) {
                    digests.retain(|d| surviving.contains(d));
                    if digests.is_empty() {
                        entry.confirmed.remove(op);
                    }
                }
                for ops in entry.pending.values_mut() {
                    if let Some(digests) = ops.get_mut(op) {
                        digests.retain(|d| surviving.contains(d));
                        if digests.is_empty() {
                            ops.remove(op);
                        }
                    }
                }
            }
        }
        entry.pending.retain(|_, ops| !ops.is_empty());

        if !net_shipped.is_empty() {
            if entry.pending.len() >= MAX_PENDING_PER_CATALOGUE
                && !entry.pending.contains_key(&through)
            {
                entry.pending.clear();
            }
            // Replace any prior retry entry for the same `through` so retries stay bounded.
            entry.pending.insert(through, net_shipped);
        }
    }

    /// Resets tracked digests for `catalogue` and bumps its generation so any in-flight page
    /// read from before the snapshot cannot re-populate pre-reset state.
    pub(crate) fn reset(&mut self, catalogue: &str) {
        let entry = self.catalogues.entry(catalogue.to_owned()).or_default();
        entry.generation = entry.generation.wrapping_add(1);
        entry.confirmed.clear();
        entry.pending.clear();
        entry.last_after = 0;
    }

    /// Removes tracked state for a revoked or pruned catalogue.
    #[allow(dead_code)]
    pub(crate) fn prune(&mut self, catalogue: &str) {
        self.catalogues.remove(catalogue);
    }
}

fn store_err(e: impl std::fmt::Display) -> EffectError {
    failed(
        Code::Failed,
        sw_kernel::Reason::new("SW_STORE"),
        e.to_string(),
    )
}

/// Returns whether `digest` is currently held by at least one live Operation on the replica
/// according to the authority's log-order working view.
pub(crate) fn is_digest_live(
    live_confirmed: &BTreeMap<OperationId, BTreeSet<String>>,
    page_live_ops: &BTreeMap<OperationId, BTreeSet<String>>,
    digest: &str,
) -> bool {
    live_confirmed.values().any(|s| s.contains(digest))
        || page_live_ops.values().any(|s| s.contains(digest))
}

/// Legacy artifact collection: ships every artifact referenced by `entry` whose `ref` is not
/// already present in `page_refs`, guaranteeing 100% compatibility with pre-F28 catalogues.
pub(crate) fn artifacts_by_ref(
    reader: &LogReader,
    entry: &Entry,
    page_refs: &BTreeSet<String>,
) -> Result<Vec<ReplicatedArtifact>, EffectError> {
    let Body::Result(result) = &entry.body else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    let mut local_refs = BTreeSet::new();
    for reference in &result.artifacts {
        let ref_str = reference.reference.to_string();
        if page_refs.contains(&ref_str) || !local_refs.insert(ref_str.clone()) {
            continue;
        }
        if let Some(body) = reader.artifact(reference.reference).map_err(store_err)? {
            out.push(ReplicatedArtifact {
                ref_: ref_str,
                body,
            });
        }
    }
    Ok(out)
}

/// Content-addressed artifact collection (F28): skips shipping bodies whose digest is already
/// live in `live_confirmed` or `page_live_ops`, returning `(artifacts_to_ship, all_digests_referenced)`.
pub(crate) fn artifacts_by_digest(
    reader: &LogReader,
    entry: &Entry,
    live_confirmed: &BTreeMap<OperationId, BTreeSet<String>>,
    page_live_ops: &BTreeMap<OperationId, BTreeSet<String>>,
) -> Result<(Vec<ReplicatedArtifact>, Vec<String>), EffectError> {
    let Body::Result(result) = &entry.body else {
        return Ok((Vec::new(), Vec::new()));
    };
    let mut shipped = Vec::new();
    let mut referenced = Vec::new();
    let mut local_shipped = BTreeSet::new();
    for reference in &result.artifacts {
        let digest = reference.content.to_string();
        if is_digest_live(live_confirmed, page_live_ops, &digest) || local_shipped.contains(&digest)
        {
            referenced.push(digest);
            continue;
        }
        if let Some(body) = reader.artifact(reference.reference).map_err(store_err)? {
            local_shipped.insert(digest.clone());
            referenced.push(digest);
            shipped.push(ReplicatedArtifact {
                ref_: reference.reference.to_string(),
                body,
            });
        }
    }
    Ok((shipped, referenced))
}

/// Updates in-page live confirmed/page digest maps in strict log order when a `Resnapshot`
/// tombstone or `Settled` entry is emitted inside `read_page`.
pub(crate) fn apply_invalidation(
    live_confirmed: &mut BTreeMap<OperationId, BTreeSet<String>>,
    page_live_ops: &mut BTreeMap<OperationId, BTreeSet<String>>,
    inv_op: OperationId,
    surviving: &BTreeSet<String>,
) {
    if surviving.is_empty() {
        live_confirmed.remove(&inv_op);
        page_live_ops.remove(&inv_op);
        return;
    }
    for map in [live_confirmed, page_live_ops] {
        if let Some(set) = map.get_mut(&inv_op) {
            set.retain(|d| surviving.contains(d));
            if set.is_empty() {
                map.remove(&inv_op);
            }
        }
    }
}

/// Per-operation surviving artifact digests after a compaction tombstone or settlement.
pub(crate) type OpInvalidation = (OperationId, BTreeSet<String>);

/// Tombstone frame metadata and optional per-operation digest invalidation for one entry.
pub(crate) type EntryTombstone = (Option<Tombstone>, Option<OpInvalidation>);

/// Derives any compaction tombstone and per-operation digest invalidation set for `entry`,
/// strictly scoped to entries at or before `entry.seq` so future Results after `page.through`
/// are never prematurely treated as surviving on the replica.
pub(crate) fn tombstone_and_invalidation(
    reader: &LogReader,
    operation: OperationId,
    entry: &Entry,
) -> Result<EntryTombstone, EffectError> {
    match &entry.body {
        Body::Resnapshot(r) => match &r.replaced {
            Some(replaced) => {
                let (from, through) = (replaced.from.get(), replaced.through.get());
                let op_entries = reader.operation(operation).map_err(store_err)?;
                let kept = op_entries
                    .iter()
                    .map(|l| l.cursor.seq.get())
                    .filter(|s| *s >= from && *s <= through)
                    .map(wire::i64_of)
                    .collect();
                let surviving: BTreeSet<String> = op_entries
                    .iter()
                    .filter(|l| l.cursor.seq <= entry.seq)
                    .filter_map(|l| l.entry.as_ref().ok())
                    .flat_map(|e| match &e.body {
                        Body::Result(res) => res
                            .artifacts
                            .iter()
                            .map(|a| a.content.to_string())
                            .collect::<Vec<_>>(),
                        _ => Vec::new(),
                    })
                    .collect();
                Ok((
                    Some(Tombstone {
                        from: wire::nonzero_u64(from, "tombstone from")?,
                        through: wire::nonzero_u64(through, "tombstone through")?,
                        kept,
                    }),
                    Some((operation, surviving)),
                ))
            }
            None => Ok((None, None)),
        },
        Body::Settled(_) => Ok((None, Some((operation, BTreeSet::new())))),
        _ => Ok((None, None)),
    }
}

/// Slices one page of a held replication snapshot, shipping open-journal artifacts deduplicated
/// by reference for backward compatibility with pre-F28 peers.
pub(crate) fn snapshot_page(
    reader: &LogReader,
    held: &Held,
    origin: String,
    build: String,
    offset: u64,
    budget: usize,
) -> Result<ReplicationSnapshot, EffectError> {
    let mut page = ReplicationSnapshot {
        origin: wire::parse_contract_id(&origin, "origin")?,
        epoch: wire::nonzero_u64(held.epoch, "snapshot epoch")?,
        build,
        seq: wire::i64_of(held.seq),
        offset,
        next: 0,
        total: held.parts.len() as u64,
        generations: if offset == 0 {
            held.generations.clone()
        } else {
            Vec::new()
        },
        views: Vec::new(),
        frames: Vec::new(),
        artifacts: Vec::new(),
    };
    let mut page_refs = BTreeSet::new();
    let mut used = 0;
    for (index, part) in held.parts.iter().enumerate().skip(offset as usize) {
        let (n, shipped) = match part {
            Part::View(state) => (size(state), Vec::new()),
            Part::Frame(frame) => {
                let entry = wire::entry_from_wire(&frame.entry)?;
                let shipped = artifacts_by_ref(reader, &entry, &page_refs)?;
                (
                    size(frame) + shipped.iter().map(size).sum::<usize>(),
                    shipped,
                )
            }
        };
        if index as u64 > offset && used + n > budget {
            page.next = index as u64;
            break;
        }
        used += n;
        match part {
            Part::View(state) => page.views.push(wire::view_state_to_wire(state)?),
            Part::Frame(frame) => page.frames.push((**frame).clone()),
        }
        for artifact in shipped {
            if page_refs.insert(artifact.ref_.clone()) {
                page.artifacts.push(artifact);
            }
        }
    }
    Ok(page)
}
