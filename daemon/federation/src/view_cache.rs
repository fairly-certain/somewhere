//! Per-replica and merged catalogue View caching for fast paged reads (F36).
//!
//! Each replicated authority's rows are projected, labelled with their owner metadata, and
//! measured for canonical JSON byte length once per replica fold / link-state revision.
//! The catalogue-level merged cache holds the ordered rows (pinned/unknown rows first, then
//! unpinned, matching [`sw_kernel::cut`]) and a prefix-sum array of byte sizes so every
//! continuation page slices directly in O(page_size) with O(1) omission accounting.
//!
//! Entries untouched for longer than [`IDLE_TTL`] are evicted so an idle catalogue holds no
//! extra resident memory.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_core::Part;
use sw_kernel::{
    Budget, Continuation, Coverage, Cursor, FoldSpec, Freshness, Health, KeyedLatest, Omissions,
    ViewPage,
};

use crate::catalogue::{Heard, owner_labels};
use crate::links::{Link, Links};
use crate::replica::Replica;
use crate::sync::Replicas;

/// How long an unread View cache entry stays resident before idle eviction drops it.
const IDLE_TTL: SignedDuration = SignedDuration::from_secs(60);

/// One projected, owner-labelled row with its precomputed canonical JSON byte length and
/// pinned (`unknown`) status.
#[derive(Debug, Clone)]
pub(crate) struct SizedRow {
    pub(crate) value: Value,
    pub(crate) bytes: usize,
    pub(crate) unknown: bool,
}

/// A writer that counts the bytes written to it without allocating a buffer.
struct Counted(usize);

impl std::io::Write for Counted {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Canonical JSON byte length of `row`, matching `core/driver/src/catalogue.rs`.
pub(crate) fn row_bytes(row: &Value) -> usize {
    let mut counted = Counted(0);
    serde_json::to_writer(&mut counted, row).map_or(usize::MAX / 2, |()| counted.0)
}

/// Whether `row` is pinned first by [`sw_kernel::cut`].
pub(crate) fn row_unknown(row: &Value) -> bool {
    row.get("current").is_none_or(Value::is_null)
        || row.get("freshness").and_then(Value::as_str) == Some("unknown")
}

/// Inputs that uniquely determine one replica's projected, labelled rows and source coverage.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ReplicaKey {
    fold_revision: u64,
    heartbeat_at: Option<Timestamp>,
    owner_freshness: &'static str,
    reachable: bool,
    revoked: bool,
}

#[derive(Debug, Clone)]
struct CachedReplica {
    key: ReplicaKey,
    valid_from: Timestamp,
    valid_until: Option<Timestamp>,
    rows: Arc<Vec<SizedRow>>,
    source_coverage: Arc<Vec<Coverage>>,
}

impl CachedReplica {
    fn valid_at(&self, key: &ReplicaKey, now: Timestamp) -> bool {
        self.key == *key
            && now >= self.valid_from
            && self.valid_until.is_none_or(|until| now < until)
    }
}

/// A merged catalogue View snapshot referencing per-replica row chunks without duplicating
/// `serde_json::Value` allocations. `order` holds `(chunk_index, row_index)` pairs in
/// [`sw_kernel::cut`] order (pinned first, then unpinned) alongside `prefix_bytes`.
#[derive(Debug, Clone)]
pub(crate) struct CachedMerged {
    replicas_revision: u64,
    links_version: u64,
    valid_from: Timestamp,
    valid_until: Option<Timestamp>,
    chunks: Vec<Arc<Vec<SizedRow>>>,
    order: Vec<(u32, u32)>,
    pub(crate) pinned_count: usize,
    pub(crate) prefix_bytes: Vec<usize>,
    pub(crate) coverage: Vec<Coverage>,
    last_read: Timestamp,
}

impl CachedMerged {
    fn valid_at(&self, replicas_revision: u64, links_version: u64, now: Timestamp) -> bool {
        self.replicas_revision == replicas_revision
            && self.links_version == links_version
            && now >= self.valid_from
            && self.valid_until.is_none_or(|until| now < until)
    }

    pub(crate) fn row_at(&self, pos: usize) -> Option<&SizedRow> {
        let &(chunk, idx) = self.order.get(pos)?;
        self.chunks.get(chunk as usize)?.get(idx as usize)
    }

    pub(crate) fn iter_rows(&self) -> impl Iterator<Item = &SizedRow> + '_ {
        self.order
            .iter()
            .filter_map(|&(chunk, idx)| self.chunks.get(chunk as usize)?.get(idx as usize))
    }

    /// Cuts one page from `offset` under `budget` in O(page_size) with O(1) omission math,
    /// matching [`sw_kernel::cut`] identically.
    pub(crate) fn slice_replicated(
        &self,
        cursor: Cursor,
        budget: Budget,
        offset: usize,
    ) -> (Vec<Value>, Omissions) {
        let total = self.order.len();
        if offset >= total {
            return (Vec::new(), Omissions::default());
        }
        let end = cut_end(total, self.pinned_count, &self.prefix_bytes, budget, offset);
        let mut kept = Vec::with_capacity(end.saturating_sub(offset));
        for pos in offset..end {
            if let Some(row) = self.row_at(pos) {
                kept.push(row.value.clone());
            }
        }
        let omissions = omissions_after(total, &self.prefix_bytes, cursor, end);
        (kept, omissions)
    }
}

/// Computes the exclusive end index of a page starting at `offset`, matching
/// [`sw_kernel::cut`] (pinned rows never cut, always at least one row).
fn cut_end(
    total: usize,
    pinned_count: usize,
    prefix_bytes: &[usize],
    budget: Budget,
    offset: usize,
) -> usize {
    let base_bytes = prefix_bytes.get(offset).copied().unwrap_or(0);
    let mut end = offset;
    while end < total {
        let count = end - offset;
        let is_pinned = end < pinned_count;
        if is_pinned || count == 0 {
            end += 1;
            continue;
        }
        if budget.rows.is_some_and(|max| count >= max) {
            break;
        }
        if let Some(max_bytes) = budget.bytes {
            let next_bytes = prefix_bytes
                .get(end + 1)
                .copied()
                .unwrap_or(usize::MAX)
                .saturating_sub(base_bytes);
            if next_bytes > max_bytes {
                break;
            }
        }
        end += 1;
    }
    end
}

/// Computes O(1) omissions from `end` through `total` using `prefix_bytes`.
fn omissions_after(total: usize, prefix_bytes: &[usize], cursor: Cursor, end: usize) -> Omissions {
    if end >= total {
        return Omissions::default();
    }
    let total_bytes = prefix_bytes.get(total).copied().unwrap_or(0);
    let end_bytes = prefix_bytes.get(end).copied().unwrap_or(0);
    Omissions {
        rows: total - end,
        bytes: total_bytes.saturating_sub(end_bytes),
        continuation: Some(Continuation {
            at: cursor,
            offset: end,
        }),
        detail: None,
    }
}

/// Earliest future timestamp at which a `KeyedLatest` row or source changes freshness, or
/// `None` when the fold has no freshness thresholds.
fn fold_valid_until(
    spec: &FoldSpec,
    latest: &KeyedLatest<String, Value>,
    now: Timestamp,
) -> Option<Timestamp> {
    let stale = spec
        .stale_seconds
        .and_then(|s| i64::try_from(s).ok())
        .map(SignedDuration::from_secs);
    let unavailable = spec
        .unavailable_seconds
        .and_then(|s| i64::try_from(s).ok())
        .map(SignedDuration::from_secs);
    if stale.is_none() && unavailable.is_none() {
        return None;
    }
    let mut earliest: Option<Timestamp> = None;
    let mut consider = |boundary: Timestamp| {
        if boundary > now {
            earliest = Some(earliest.map_or(boundary, |e| e.min(boundary)));
        }
    };
    for (_, row, _) in latest.rows(now) {
        if let Some(d) = stale
            && let Ok(t) = row.observed_at.checked_add(d)
        {
            consider(t);
        }
    }
    for cov in latest.coverage(now) {
        if let Some(at) = cov.observed_at {
            if let Some(d) = stale
                && let Ok(t) = at.checked_add(d)
            {
                consider(t);
            }
            if let Some(d) = unavailable
                && let Ok(t) = at.checked_add(d)
            {
                consider(t);
            }
        }
    }
    earliest
}

/// Earliest future timestamp at which `origin`'s owner freshness or `Heard` coverage text
/// changes.
fn health_valid_until(
    heard: Heard,
    heartbeat: Option<Timestamp>,
    now: Timestamp,
) -> Option<Timestamp> {
    match heard {
        Heard::Current => heartbeat.and_then(|at| at.checked_add(Health::STALE).ok()),
        // Late and Silent(Some(_)) include `{seconds}` in their coverage detail string,
        // which advances once per second.
        Heard::Late { .. } | Heard::Silent { seconds: Some(_) } => {
            now.checked_add(SignedDuration::from_secs(1)).ok()
        }
        Heard::Silent { seconds: None } | Heard::Revoked => None,
    }
}

fn min_time(a: Option<Timestamp>, b: Option<Timestamp>) -> Option<Timestamp> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn freshness_str(freshness: Freshness) -> &'static str {
    match freshness {
        Freshness::Current => "current",
        Freshness::Stale => "stale",
        Freshness::Unknown => "unknown",
    }
}

/// Projects and labels one replica's rows for `view` at `now` directly from its
/// [`KeyedLatest`] fold, avoiding `FoldSpec::digest` and intermediate `LatestRow` serde
/// round-trips.
fn build_replica_view(
    replica: &Replica,
    view: &str,
    labelled: &Map<String, Value>,
    now: Timestamp,
) -> (Vec<SizedRow>, Vec<Coverage>, Option<Timestamp>) {
    let origin = &replica.origin;
    let mut rows = Vec::new();
    let mut coverage = Vec::new();
    let mut valid_until = None;
    if let Some((spec, latest)) = replica.fold().view(view)
        && origin.parse::<sw_kernel::DaemonId>().is_ok()
    {
        valid_until = fold_valid_until(spec, latest, now);
        let projected = latest.rows(now);
        rows.reserve(projected.len());
        for (key, latest_row, freshness) in projected {
            let unknown = freshness == Freshness::Unknown || latest_row.current.is_null();
            let mut members = Map::new();
            members.insert("key".into(), Value::String(key.clone()));
            members.insert(
                "source".into(),
                Value::String(format!("{origin}/{}", latest_row.source)),
            );
            members.insert("current".into(), latest_row.current.clone());
            members.insert(
                "previous".into(),
                latest_row.previous.clone().unwrap_or(Value::Null),
            );
            members.insert("changes".into(), json!(latest_row.changes));
            members.insert("runs".into(), json!(latest_row.runs));
            members.insert("observed_at".into(), json!(latest_row.observed_at));
            members.insert("received_at".into(), json!(latest_row.received_at));
            members.insert(
                "freshness".into(),
                Value::String(freshness_str(freshness).into()),
            );
            if let Some(evidence) = &latest_row.evidence
                && let Ok(ev) = serde_json::to_value(evidence)
            {
                members.insert("evidence".into(), ev);
            }
            for (k, v) in labelled {
                members.insert(k.clone(), v.clone());
            }
            let value = Value::Object(members);
            let bytes = row_bytes(&value);
            rows.push(SizedRow {
                value,
                bytes,
                unknown,
            });
        }
        let covs = latest.coverage(now);
        coverage.reserve(covs.len());
        for mut entry in covs {
            entry.source = format!("{origin}/{}", entry.source);
            coverage.push(entry);
        }
    }
    (rows, coverage, valid_until)
}

/// Per-replica and merged View cache for a catalogue daemon.
#[derive(Debug, Default)]
pub(crate) struct CatalogueCache {
    per_replica: Mutex<BTreeMap<(String, String), CachedReplica>>,
    merged: Mutex<BTreeMap<String, Arc<CachedMerged>>>,
    replica_builds: AtomicU64,
    merge_builds: AtomicU64,
}

impl CatalogueCache {
    /// Returns the merged & pre-sized snapshot for `view` at `now`, rebuilding only on
    /// cache miss and reusing unchanged per-replica caches.
    pub(crate) fn merged(
        &self,
        replicas: &Replicas,
        links: &Links,
        view: &str,
        now: Timestamp,
    ) -> Arc<CachedMerged> {
        let replicas_rev = replicas.revision();
        let links_ver = links.status_version();
        if let Ok(mut merged) = self.merged.lock()
            && let Some(cached) = merged.get_mut(view)
            && cached.valid_at(replicas_rev, links_ver, now)
        {
            if let Some(entry) = Arc::get_mut(cached) {
                entry.last_read = now;
            }
            return Arc::clone(cached);
        }

        // Read links before replicas, never holding the links lock while locking replicas.
        let links_map = links.all();
        let mut active_origins = BTreeSet::new();
        let mut chunks: Vec<Arc<Vec<SizedRow>>> = Vec::new();
        let mut pinned_idx: Vec<(u32, u32)> = Vec::new();
        let mut unpinned_idx: Vec<(u32, u32)> = Vec::new();
        let mut coverage: Vec<Coverage> = Vec::new();
        let mut valid_until: Option<Timestamp> = None;

        let pieces = replicas.each(|replica| {
            let origin = replica.origin.clone();
            let link = links_map.get(&origin);
            let reachable = link.is_some_and(|l| l.is_reachable(now));
            let revoked = matches!(link, Some(Link::Revoked { .. }));
            let heartbeat = replica.heartbeat_at();
            let health = Health::of(heartbeat, now);
            let owner_freshness = match (revoked, health) {
                (true, Health::Current) => "stale",
                (_, health) => health.freshness(),
            };
            let heard = Heard::of(health, reachable, revoked, heartbeat, now);
            let key = ReplicaKey {
                fold_revision: replica.fold_revision(),
                heartbeat_at: heartbeat,
                owner_freshness,
                reachable,
                revoked,
            };
            let cache_key = (view.to_owned(), origin.clone());
            let cached_replica = self
                .per_replica
                .lock()
                .ok()
                .and_then(|map| map.get(&cache_key).cloned())
                .filter(|c| c.valid_at(&key, now));

            let (rows, source_cov, rep_until) = match cached_replica {
                Some(hit) => (hit.rows, hit.source_coverage, hit.valid_until),
                None => {
                    let labelled =
                        owner_labels(&origin, heartbeat, owner_freshness, reachable, revoked);
                    let (built_rows, built_cov, rep_until) =
                        build_replica_view(replica, view, &labelled, now);
                    let rows = Arc::new(built_rows);
                    let source_cov = Arc::new(built_cov);
                    self.replica_builds.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut map) = self.per_replica.lock() {
                        map.insert(
                            cache_key,
                            CachedReplica {
                                key,
                                valid_from: now,
                                valid_until: rep_until,
                                rows: Arc::clone(&rows),
                                source_coverage: Arc::clone(&source_cov),
                            },
                        );
                    }
                    (rows, source_cov, rep_until)
                }
            };
            let h_until = health_valid_until(heard, heartbeat, now);
            let grace_until = link.and_then(|l| l.grace_until(now));
            let entry_until = min_time(min_time(rep_until, h_until), grace_until);
            (
                origin.clone(),
                rows,
                source_cov,
                heard.coverage(&origin, heartbeat),
                entry_until,
            )
        });

        let total_rows: usize = pieces.iter().map(|(_, r, _, _, _)| r.len()).sum();
        chunks.reserve(pieces.len());
        unpinned_idx.reserve(total_rows);
        for (origin, rows, source_cov, heard_cov, entry_until) in pieces {
            active_origins.insert(origin);
            valid_until = min_time(valid_until, entry_until);
            let chunk_id = chunks.len() as u32;
            for (row_idx, row) in rows.iter().enumerate() {
                if row.unknown {
                    pinned_idx.push((chunk_id, row_idx as u32));
                } else {
                    unpinned_idx.push((chunk_id, row_idx as u32));
                }
            }
            chunks.push(rows);
            coverage.extend(source_cov.iter().cloned());
            coverage.push(heard_cov);
        }

        // Drop per-replica entries for origins that were pruned or forgotten.
        if let Ok(mut map) = self.per_replica.lock() {
            map.retain(|(v, origin), _| v != view || active_origins.contains(origin));
        }

        let pinned_count = pinned_idx.len();
        pinned_idx.extend(unpinned_idx);
        let order = pinned_idx;
        let mut prefix_bytes = Vec::with_capacity(order.len() + 1);
        prefix_bytes.push(0);
        let mut acc = 0usize;
        for &(chunk, idx) in &order {
            let bytes = chunks
                .get(chunk as usize)
                .and_then(|c| c.get(idx as usize))
                .map_or(0, |r| r.bytes);
            acc = acc.saturating_add(bytes);
            prefix_bytes.push(acc);
        }

        self.merge_builds.fetch_add(1, Ordering::Relaxed);
        let snapshot = Arc::new(CachedMerged {
            replicas_revision: replicas_rev,
            links_version: links_ver,
            valid_from: now,
            valid_until,
            chunks,
            order,
            pinned_count,
            prefix_bytes,
            coverage,
            last_read: now,
        });
        if let Ok(mut merged) = self.merged.lock() {
            merged.insert(view.to_owned(), Arc::clone(&snapshot));
        }
        snapshot
    }

    /// Builds a [`Part`] for `view` from the cached merged view.
    pub(crate) fn part(
        &self,
        replicas: &Replicas,
        links: &Links,
        view: &str,
        own: Map<String, Value>,
        now: Timestamp,
    ) -> Part {
        let merged = self.merged(replicas, links, view, now);
        Part {
            own,
            rows: merged.iter_rows().map(|r| r.value.clone()).collect(),
            coverage: merged.coverage.clone(),
            fold: replicas.fold_spec(view),
        }
    }

    /// Slices a single paged [`ViewPage`] from `own` + the cached replicated view in
    /// O(page_size) when `own.rows` is empty, avoiding re-merging or re-sizing all replicas.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn slice_page(
        &self,
        replicas: &Replicas,
        links: &Links,
        view: &str,
        mut own: ViewPage,
        own_labels: Map<String, Value>,
        budget: Budget,
        offset: usize,
        now: Timestamp,
    ) -> ViewPage {
        let merged = self.merged(replicas, links, view, now);
        own.coverage.extend(merged.coverage.iter().cloned());
        if own.rows.is_empty() {
            let (rows, omissions) = merged.slice_replicated(own.cursor, budget, offset);
            own.rows = rows;
            own.omissions = omissions;
            own.budget = budget;
            return own;
        }
        let mut own_pinned = Vec::new();
        let mut own_unpinned = Vec::new();
        for mut row in std::mem::take(&mut own.rows) {
            if let Some(members) = row.as_object_mut() {
                for (name, value) in &own_labels {
                    members.entry(name.clone()).or_insert_with(|| value.clone());
                }
            }
            let bytes = row_bytes(&row);
            let unknown = row_unknown(&row);
            let sized = SizedRow {
                value: row,
                bytes,
                unknown,
            };
            if unknown {
                own_pinned.push(sized);
            } else {
                own_unpinned.push(sized);
            }
        }
        let rep_total = merged.order.len();
        let total_pinned = own_pinned.len() + merged.pinned_count;
        let total = own_pinned.len() + own_unpinned.len() + rep_total;
        if offset >= total {
            own.rows = Vec::new();
            own.omissions = Omissions::default();
            own.budget = budget;
            return own;
        }
        let mut prefix_bytes = Vec::with_capacity(total + 1);
        prefix_bytes.push(0);
        let mut acc = 0usize;
        for r in &own_pinned {
            acc = acc.saturating_add(r.bytes);
            prefix_bytes.push(acc);
        }
        for pos in 0..merged.pinned_count {
            let b = merged.row_at(pos).map_or(0, |r| r.bytes);
            acc = acc.saturating_add(b);
            prefix_bytes.push(acc);
        }
        for r in &own_unpinned {
            acc = acc.saturating_add(r.bytes);
            prefix_bytes.push(acc);
        }
        for pos in merged.pinned_count..rep_total {
            let b = merged.row_at(pos).map_or(0, |r| r.bytes);
            acc = acc.saturating_add(b);
            prefix_bytes.push(acc);
        }
        let end = cut_end(total, total_pinned, &prefix_bytes, budget, offset);
        let own_p_end = own_pinned.len();
        let rep_p_end = own_p_end + merged.pinned_count;
        let own_u_end = rep_p_end + own_unpinned.len();
        let mut rows = Vec::with_capacity(end.saturating_sub(offset));
        for pos in offset..end {
            let value = if pos < own_p_end {
                own_pinned.get(pos).map(|r| r.value.clone())
            } else if pos < rep_p_end {
                merged.row_at(pos - own_p_end).map(|r| r.value.clone())
            } else if pos < own_u_end {
                own_unpinned.get(pos - rep_p_end).map(|r| r.value.clone())
            } else {
                merged
                    .row_at(merged.pinned_count + (pos - own_u_end))
                    .map(|r| r.value.clone())
            };
            if let Some(v) = value {
                rows.push(v);
            }
        }
        own.rows = rows;
        own.omissions = omissions_after(total, &prefix_bytes, own.cursor, end);
        own.budget = budget;
        own
    }

    /// Evicts cached Views untouched for longer than [`IDLE_TTL`] so an idle catalogue
    /// releases heap memory back to the allocator.
    pub(crate) fn evict_idle(&self, now: Timestamp) {
        let mut evicted_views = BTreeSet::new();
        if let Ok(mut merged) = self.merged.lock() {
            merged.retain(|view, entry| {
                let keep = now >= entry.last_read && now.duration_since(entry.last_read) < IDLE_TTL;
                if !keep {
                    evicted_views.insert(view.clone());
                }
                keep
            });
        }
        if !evicted_views.is_empty()
            && let Ok(mut per_replica) = self.per_replica.lock()
        {
            per_replica.retain(|(view, _), _| !evicted_views.contains(view));
        }
    }

    /// Diagnostic counters `(replica_builds, merge_builds)` for deterministic tests.
    #[cfg(test)]
    pub(crate) fn stats(&self) -> (u64, u64) {
        (
            self.replica_builds.load(Ordering::Relaxed),
            self.merge_builds.load(Ordering::Relaxed),
        )
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod f37_tests;
