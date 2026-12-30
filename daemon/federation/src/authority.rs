//! The authority's half of replication: what this daemon serves the catalogues that
//! replicate it (core-and-federation.md, "Replication").
//!
//! - A page is read from the log through a read-only connection, off the driver's thread:
//!   the entries after the cursor of the Operations whose capability a catalogue View folds,
//!   and the heartbeat's, each a frame with its epoch, its capability, the resource
//!   Generation a settled entry left and the tombstone of a compaction's resnapshot entry,
//!   with the artifacts its results retained their output in. Every other Operation is
//!   passed over, and `through` says how far the page read.
//! - A snapshot is taken from the kernel in one step, at its newest position, and served page
//!   by page from that one capture, so every page of it is the same position. It is held for
//!   the catalogue that asked until its last page is served or for two minutes; a page of a
//!   snapshot no longer held is refused with 410, and the catalogue starts again.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, OnceLock};

use jiff::{SignedDuration, Timestamp};
use sw_contract::{
    ReplicationFrame, ReplicationPage, ReplicationSnapshot, ResourceGeneration,
};
use sw_core::Daemon;
use sw_kernel::replica::ViewState;
use sw_kernel::{Body, CapabilityName, Code, EffectError, Entry, LogReader, OperationId, Seq};
use tokio::task::JoinSet;

use crate::authority_dedupe::{
    apply_invalidation, artifacts_by_digest, artifacts_by_ref, snapshot_page,
    supports_artifact_dedupe, tombstone_and_invalidation,
};
use crate::catalogue;
use crate::peers::failed;
use crate::replica::reason;
use crate::wire;

/// A page's byte budget when the catalogue names none.
pub const DEFAULT_BYTES: usize = 256 << 10;
/// The most log rows one page reads, so a page of entries no catalogue sees still ends.
const MAX_ROWS: usize = 4096;
const CHUNK: usize = 128;
/// How long a snapshot is held for the catalogue taking it.
const HELD_FOR: SignedDuration = SignedDuration::from_secs(120);

/// One part of a snapshot: a View's state, or an entry of an Operation open at its position.
#[derive(Debug, Clone)]
pub(crate) enum Part {
    View(Box<ViewState>),
    Frame(Box<ReplicationFrame>),
}

/// A snapshot held for one catalogue while it takes its pages.
#[derive(Debug, Clone)]
pub(crate) struct Held {
    pub(crate) seq: u64,
    pub(crate) epoch: u64,
    pub(crate) generations: Vec<ResourceGeneration>,
    pub(crate) parts: Vec<Part>,
    pub(crate) taken: Timestamp,
}

/// What this daemon serves its catalogues: a reader of its log, and the snapshot each is
/// taking.
#[derive(Debug, Default)]
pub struct Served {
    reader: tokio::sync::Mutex<Option<Arc<Mutex<LogReader>>>>,
    held: Mutex<BTreeMap<String, Arc<Held>>>,
    /// Base replication permit derived once from the immutable registry and View folds.
    permit_base: OnceLock<Permit>,
    /// Per-catalogue confirmed artifact content digests to avoid re-shipping identical bodies
    /// across repeated inventory reads (F28).
    dedupe: Mutex<crate::authority_dedupe::DedupeTracker>,
}

/// The capabilities whose Operations a catalogue replicates, and the pointer in each one's
/// arguments to the resource it targets.
#[derive(Debug, Clone, Default)]
pub struct Permit {
    pub capabilities: BTreeSet<CapabilityName>,
    pub targets: BTreeMap<CapabilityName, String>,
    /// Dynamic row/subject pointers from catalogue Views declaring `DynamicFeed`: any
    /// Operation whose result carries rows at one of these pointers replicates too.
    pub dynamic_pointers: Vec<String>,
    /// The catalogue asking: every Operation it carried here under a proxy is its to
    /// follow, whatever its capability.
    pub carried_for: Option<sw_kernel::DaemonId>,
}

impl Permit {
    /// The capabilities the catalogue Views fold from and the heartbeat's.
    pub fn of(daemon: &Daemon) -> Self {
        let registry = daemon.registry();
        let mut capabilities: BTreeSet<CapabilityName> = catalogue::VIEWS
            .iter()
            .filter_map(|view| daemon.fold_decl(view))
            .flat_map(|decl| {
                std::iter::once(decl.capability.clone())
                    .chain(decl.updates.iter().map(|u| u.capability.clone()))
                    .chain(
                        decl.dynamic
                            .iter()
                            .flat_map(|f| f.principal_capabilities.iter().cloned()),
                    )
            })
            .collect();
        let mut dynamic_pointers: Vec<String> = Vec::new();
        for view in catalogue::VIEWS {
            if let Some(decl) = daemon.fold_decl(view)
                && let Some(feed) = &decl.dynamic
            {
                dynamic_pointers.push(feed.rows.clone());
                if let Some(subjects) = &feed.subjects {
                    dynamic_pointers.push(subjects.clone());
                }
            }
        }
        if let Ok(heartbeat) = CapabilityName::new(sw_kernel::HEARTBEAT) {
            capabilities.insert(heartbeat);
        }
        let targets = capabilities
            .iter()
            .filter_map(|c| {
                let pointer = registry.get(c)?.resource.as_ref()?.pointer()?.to_owned();
                Some((c.clone(), pointer))
            })
            .collect();
        Self {
            capabilities,
            targets,
            dynamic_pointers,
            carried_for: None,
        }
    }

    /// The permit of `catalogue`, which also follows what it carried here.
    pub fn for_catalogue(daemon: &Daemon, catalogue: &str) -> Self {
        Self {
            carried_for: catalogue.parse().ok(),
            ..Self::of(daemon)
        }
    }
}

fn store(e: impl std::fmt::Display) -> EffectError {
    failed(
        Code::Failed,
        sw_kernel::Reason::new("SW_STORE"),
        e.to_string(),
    )
}

/// The refusal of a cursor or a snapshot outside what the log holds: 410.
pub fn expired(message: String) -> EffectError {
    failed(Code::Failed, reason::SW_REPLICA_RESNAPSHOT, message)
}

impl Served {
    /// Cached replication permit for `catalogue`, deriving the base permit once per daemon.
    pub fn permit_for(&self, daemon: &Daemon, catalogue: &str) -> Permit {
        let base = self.permit_base.get_or_init(|| Permit::of(daemon));
        Permit {
            carried_for: catalogue.parse().ok(),
            ..base.clone()
        }
    }

    async fn reader(&self, daemon: &Daemon) -> Result<Arc<Mutex<LogReader>>, EffectError> {
        let mut held = self.reader.lock().await;
        if let Some(reader) = held.as_ref() {
            return Ok(reader.clone());
        }
        let reader = Arc::new(Mutex::new(daemon.log_reader().await.map_err(store)?));
        *held = Some(reader.clone());
        Ok(reader)
    }

    /// The page of the entries after `after` within `bytes`.
    pub async fn page(
        &self,
        daemon: &Daemon,
        permit: &Permit,
        after: u64,
        bytes: usize,
    ) -> Result<ReplicationPage, EffectError> {
        self.page_inner(daemon, None, permit, after, bytes).await
    }

    /// The page of the entries after `after` within `bytes` for `catalogue`, skipping artifact
    /// bodies whose content digest `catalogue` has already durably confirmed (F28).
    pub async fn page_for_catalogue(
        &self,
        daemon: &Daemon,
        catalogue: &str,
        permit: &Permit,
        after: u64,
        bytes: usize,
    ) -> Result<ReplicationPage, EffectError> {
        self.page_inner(daemon, Some(catalogue), permit, after, bytes)
            .await
    }

    /// Serves a replication page for an enrolled `peer`, enabling F28 content-digest dedupe
    /// only when the peer's advertised protocol revision supports it.
    pub async fn page_for_peer(
        &self,
        daemon: &Daemon,
        peer: &crate::peers::Peer,
        permit: &Permit,
        after: u64,
        bytes: usize,
    ) -> Result<ReplicationPage, EffectError> {
        let dedupe = peer
            .protocols
            .as_ref()
            .and_then(|p| p.peers.as_deref())
            .is_some_and(supports_artifact_dedupe);
        let cat = dedupe.then_some(peer.daemon.as_str());
        self.page_inner(daemon, cat, permit, after, bytes).await
    }

    async fn page_inner(
        &self,
        daemon: &Daemon,
        catalogue: Option<&str>,
        permit: &Permit,
        after: u64,
        bytes: usize,
    ) -> Result<ReplicationPage, EffectError> {
        if let Ok(mut all) = self.held.lock()
            && !all.is_empty()
        {
            let now = daemon.now();
            all.retain(|_, h| now.duration_since(h.taken) < HELD_FOR);
        }
        let reader = self.reader(daemon).await?;
        let dedupe_state = match catalogue {
            Some(cat) => Some(self.dedupe.lock().map_err(store)?.advance(cat, after)),
            None => None,
        };
        let info = daemon.info();
        let origin = info.id.to_string();
        let epoch = info.epoch.get();
        let build = info.build.clone();
        let permit = permit.clone();
        let (generation, confirmed) = match dedupe_state {
            Some((generation, confirmed)) => (Some(generation), Some(confirmed)),
            None => (None, None),
        };
        let mut work = JoinSet::new();
        work.spawn_blocking(move || {
            let reader = reader.lock().map_err(store)?;
            read_page(
                &reader, &permit, origin, epoch, build, after, bytes, confirmed,
            )
        });
        let (page, net_shipped, invalidated) = work
            .join_next()
            .await
            .ok_or_else(|| store("the page read ended without an answer"))?
            .map_err(store)??;
        if let (Some(cat), Some(generation)) = (catalogue, generation) {
            self.dedupe.lock().map_err(store)?.record_page(
                cat,
                generation,
                wire::u64_of(page.through),
                net_shipped,
                &invalidated,
            );
        }
        Ok(page)
    }

    /// One page of the snapshot `catalogue` is taking: a new one at offset 0, else the page
    /// from `offset` of the snapshot at `seq` held for it.
    pub async fn snapshot(
        &self,
        daemon: &Daemon,
        permit: &Permit,
        catalogue: &str,
        seq: Option<u64>,
        offset: u64,
        bytes: usize,
    ) -> Result<ReplicationSnapshot, EffectError> {
        if offset == 0 {
            if let Ok(mut all) = self.held.lock() {
                let now = daemon.now();
                all.remove(catalogue);
                all.retain(|_, h| now.duration_since(h.taken) < HELD_FOR);
            }
            self.dedupe.lock().map_err(store)?.reset(catalogue);
            let snapshot = daemon
                .replication_snapshot(
                    catalogue::VIEWS.iter().map(|v| (*v).to_owned()).collect(),
                    permit.capabilities.clone(),
                    permit.carried_for,
                )
                .await
                .map_err(store)?;
            let origin = daemon.info().id.to_string();
            let mut capabilities: BTreeMap<OperationId, CapabilityName> = BTreeMap::new();
            for entry in &snapshot.journals {
                if let Body::Accepted(accepted) = &entry.body {
                    capabilities.insert(entry.operation, accepted.capability.clone());
                }
            }
            let epoch = snapshot.cursor.epoch.get();
            let mut parts: Vec<Part> = snapshot
                .views
                .into_iter()
                .map(|v| Part::View(Box::new(v)))
                .collect();
            for entry in snapshot.journals {
                let Some(capability) = capabilities.get(&entry.operation).cloned() else {
                    continue;
                };
                parts.push(Part::Frame(Box::new(wire::frame_from_entry(
                    &origin,
                    epoch,
                    &capability,
                    None,
                    None,
                    &entry,
                )?)));
            }
            let held = Arc::new(Held {
                seq: snapshot.cursor.seq.get(),
                epoch,
                generations: snapshot
                    .generations
                    .into_iter()
                    .map(|(id, generation)| wire::resource_generation(id, generation))
                    .collect(),
                parts,
                taken: daemon.now(),
            });
            self.held
                .lock()
                .map_err(store)?
                .insert(catalogue.to_owned(), held);
        }
        let now = daemon.now();
        let held = {
            let mut all = self.held.lock().map_err(store)?;
            all.retain(|_, h| now.duration_since(h.taken) < HELD_FOR);
            all.get(catalogue).cloned()
        };
        let held = match held {
            Some(held)
                if seq.is_none_or(|s| s == held.seq) && offset as usize <= held.parts.len() =>
            {
                held
            }
            _ => {
                return Err(expired(format!(
                    "no snapshot at {} is held for {catalogue} from part {offset}; take a new one from offset 0",
                    seq.map_or_else(|| "the newest position".to_owned(), |s| s.to_string())
                )));
            }
        };
        let reader = self.reader(daemon).await?;
        let info = daemon.info();
        let (origin, build) = (info.id.to_string(), info.build.clone());
        let mut work = JoinSet::new();
        let held_for_page = Arc::clone(&held);
        work.spawn_blocking(move || {
            let reader = reader.lock().map_err(store)?;
            snapshot_page(&reader, &held_for_page, origin, build, offset, bytes)
        });
        let page = work
            .join_next()
            .await
            .ok_or_else(|| store("the snapshot read ended without an answer"))?
            .map_err(store)??;
        if page.next == 0
            && let Ok(mut all) = self.held.lock()
            && all
                .get(catalogue)
                .is_some_and(|cur| Arc::ptr_eq(cur, &held))
        {
            all.remove(catalogue);
        }
        Ok(page)
    }
}

pub(crate) fn size<T: serde::Serialize>(value: &T) -> usize {
    serde_json::to_string(value).map_or(usize::MAX / 2, |t| t.len())
}

/// One Operation as a page reads it: its capability, the resource its arguments target,
/// whether the catalogue follows it (either carried under a proxy or emitting dynamic claim
/// rows), and its opening `Accepted`/`Intent` entries when admitted only via dynamic pointers.
#[derive(Debug, Clone)]
struct KnownOp {
    capability: CapabilityName,
    target: Option<String>,
    carried: bool,
    dynamic_only: bool,
    opening: Vec<(u64, Entry)>,
}

type Known = Option<KnownOp>;

fn known(
    reader: &LogReader,
    operation: OperationId,
    permit: &Permit,
) -> Result<Known, EffectError> {
    let head = reader.operation_head(operation, 2).map_err(store)?;
    let mut capability = None;
    let mut target = None;
    let mut carried = false;
    let mut opening = Vec::new();
    for logged in &head {
        if let Ok(entry) = &logged.entry {
            let open_epoch = logged.cursor.epoch.get();
            match &entry.body {
                Body::Accepted(accepted) => {
                    capability = Some(accepted.capability.clone());
                    carried = permit.carried_for.is_some_and(|catalogue| {
                        accepted
                            .delegation
                            .as_ref()
                            .and_then(|d| d.proxy.as_ref())
                            .is_some_and(|p| p.via == catalogue)
                    });
                    opening.push((open_epoch, entry.clone()));
                }
                Body::Intent(intent) => {
                    target = capability
                        .as_ref()
                        .and_then(|c| permit.targets.get(c))
                        .and_then(|pointer| intent.arguments.pointer(pointer))
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned);
                    opening.push((open_epoch, entry.clone()));
                }
                _ => {}
            }
        }
    }
    let mut dynamic_only = false;
    if !carried
        && !permit.dynamic_pointers.is_empty()
        && capability
            .as_ref()
            .is_some_and(|c| !permit.capabilities.contains(c))
    {
        let journal = reader.operation(operation).map_err(store)?;
        for logged in &journal {
            if let Ok(entry) = &logged.entry
                && let Body::Result(result) = &entry.body
            {
                let root = serde_json::Value::Object(result.output.clone());
                if permit
                    .dynamic_pointers
                    .iter()
                    .any(|p| root.pointer(p).is_some())
                {
                    carried = true;
                    dynamic_only = true;
                    break;
                }
            }
        }
        if dynamic_only {
            for logged in journal.iter().skip(2) {
                if let Ok(entry) = &logged.entry
                    && matches!(
                        entry.body,
                        Body::Admitted(sw_kernel::Admitted::Repin { .. })
                    )
                {
                    opening.push((logged.cursor.epoch.get(), entry.clone()));
                }
            }
        }
    }
    Ok(capability.map(|capability| KnownOp {
        capability,
        target,
        carried,
        dynamic_only,
        opening: if dynamic_only { opening } else { Vec::new() },
    }))
}

type PageResult = (
    ReplicationPage,
    BTreeMap<OperationId, BTreeSet<String>>,
    Vec<(OperationId, BTreeSet<String>)>,
);

#[allow(clippy::too_many_arguments)]
fn read_page(
    reader: &LogReader,
    permit: &Permit,
    origin: String,
    epoch: u64,
    build: String,
    after: u64,
    budget: usize,
    confirmed: Option<BTreeMap<OperationId, BTreeSet<String>>>,
) -> Result<PageResult, EffectError> {
    let first = reader.first().map_err(store)?.map_or(0, Seq::get);
    let last = reader.last().map_err(store)?.map_or(0, |c| c.seq.get());
    if after > last {
        return Err(expired(format!(
            "the cursor {after} is past the end of the log, {last}: the log is older than the one this replica followed"
        )));
    }
    if first > 0 && after + 1 < first {
        return Err(expired(format!(
            "the cursor {after} is older than the retained range, which starts at {first}"
        )));
    }
    let mut page = ReplicationPage {
        origin: wire::parse_contract_id(&origin, "origin")?,
        epoch: wire::nonzero_u64(epoch, "page epoch")?,
        build,
        after: wire::i64_of(after),
        through: wire::i64_of(after),
        last: wire::i64_of(last),
        frames: Vec::new(),
        artifacts: Vec::new(),
    };
    if after == last {
        return Ok((page, BTreeMap::new(), Vec::new()));
    }
    let mut seen: BTreeMap<OperationId, Known> = BTreeMap::new();
    let mut backfilled: BTreeSet<OperationId> = BTreeSet::new();
    let dedupe_enabled = confirmed.is_some();
    let mut live_confirmed = confirmed.unwrap_or_default();
    let mut page_live_ops: BTreeMap<OperationId, BTreeSet<String>> = BTreeMap::new();
    let mut page_refs: BTreeSet<String> = BTreeSet::new();
    let mut invalidated: Vec<(OperationId, BTreeSet<String>)> = Vec::new();
    let mut heartbeat_frame_index: Option<(usize, usize)> = None;
    let (mut read, mut used) = (0usize, 0usize);
    let mut through = after;
    while read < MAX_ROWS {
        let rows = reader
            .after(Seq::new(through), CHUNK.min(MAX_ROWS - read))
            .map_err(store)?;
        if rows.is_empty() {
            break;
        }
        read += rows.len();
        for logged in rows {
            let seq = logged.cursor.seq.get();
            let Ok(entry) = logged.entry else {
                through = seq;
                page.through = wire::i64_of(seq);
                continue;
            };
            let operation = entry.operation;
            let found = match seen.entry(operation) {
                std::collections::btree_map::Entry::Occupied(found) => found.get().clone(),
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(known(reader, operation, permit)?).clone()
                }
            };
            let Some(op) = found else {
                through = seq;
                page.through = wire::i64_of(seq);
                continue;
            };
            if !op.carried && !permit.capabilities.contains(&op.capability) {
                through = seq;
                page.through = wire::i64_of(seq);
                continue;
            }
            // For non-carried heartbeats the replica only reads `Body::Result` timestamps;
            // skip intermediate lifecycle entries and coalesce multiple heartbeats in one page
            // down to the newest result frame to cut idle replication churn (F37).
            let is_plain_heartbeat = !op.carried && op.capability.as_str() == sw_kernel::HEARTBEAT;
            if is_plain_heartbeat && !matches!(entry.body, Body::Result(_)) {
                through = seq;
                page.through = wire::i64_of(seq);
                continue;
            }
            let resource = match (&entry.body, op.target) {
                (Body::Settled(settled), Some(id)) => settled
                    .resource_generation
                    .map(|generation| wire::resource_generation(id, generation)),
                _ => None,
            };
            let (tombstone, op_invalidation) =
                tombstone_and_invalidation(reader, operation, &entry)?;
            // A dynamic-feed Operation may have had its opening Accepted/Intent skipped on an
            // earlier page (before its first matching Result existed) or omitted from an older
            // snapshot; ship them ahead of its first forward frame in this page so the replica
            // can always fold the Operation cleanly.
            let mut prefix_frames = Vec::new();
            if op.dynamic_only && !backfilled.contains(&operation) {
                for (open_epoch, open) in &op.opening {
                    if open.seq.get() <= after {
                        prefix_frames.push(wire::frame_from_entry(
                            &origin,
                            *open_epoch,
                            &op.capability,
                            None,
                            None,
                            open,
                        )?);
                    }
                }
            }
            let (shipped, referenced_digests) = if dedupe_enabled {
                artifacts_by_digest(reader, &entry, &live_confirmed, &page_live_ops)?
            } else {
                (artifacts_by_ref(reader, &entry, &page_refs)?, Vec::new())
            };
            let frame = wire::frame_from_entry(
                &origin,
                logged.cursor.epoch.get(),
                &op.capability,
                resource,
                tombstone,
                &entry,
            )?;
            let frame_bytes = size(&frame);
            let n = prefix_frames.iter().map(size).sum::<usize>()
                + frame_bytes
                + shipped.iter().map(size).sum::<usize>();
            if is_plain_heartbeat && let Some((prev_idx, prev_bytes)) = heartbeat_frame_index {
                let next_used = used.saturating_sub(prev_bytes) + n;
                if page.frames.len() > 1 && next_used > budget {
                    return Ok((page, page_live_ops, invalidated));
                }
                page.frames.remove(prev_idx);
                used = next_used;
                heartbeat_frame_index = Some((page.frames.len(), frame_bytes));
                page.frames.push(frame);
                through = seq;
                page.through = wire::i64_of(seq);
                continue;
            }
            if !page.frames.is_empty() && used + n > budget {
                return Ok((page, page_live_ops, invalidated));
            }
            used += n;
            if !prefix_frames.is_empty() {
                backfilled.insert(operation);
                page.frames.extend(prefix_frames);
            }
            if is_plain_heartbeat {
                heartbeat_frame_index = Some((page.frames.len(), frame_bytes));
            }
            page.frames.push(frame);
            for artifact in shipped {
                if page_refs.insert(artifact.ref_.clone()) {
                    page.artifacts.push(artifact);
                }
            }
            if dedupe_enabled {
                if !referenced_digests.is_empty() {
                    page_live_ops
                        .entry(operation)
                        .or_default()
                        .extend(referenced_digests);
                }
                if let Some((inv_op, surviving)) = op_invalidation {
                    apply_invalidation(&mut live_confirmed, &mut page_live_ops, inv_op, &surviving);
                    invalidated.push((inv_op, surviving));
                }
            }
            through = seq;
            page.through = wire::i64_of(seq);
        }
    }
    Ok((page, page_live_ops, invalidated))
}
