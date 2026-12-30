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
use sw_core::{Part, SizedPart};
use sw_kernel::{
    Budget, Coverage, Cursor, FoldSpec, Freshness, Health, KeyedLatest, Omissions, RowPin,
    SizedRow, ViewPage, cut_prefix,
};

use crate::catalogue::{Heard, owner_labels};
use crate::links::{Link, Links};
use crate::replica::Replica;
use crate::sync::Replicas;

/// How long an unread View cache entry stays resident before idle eviction drops it.
const IDLE_TTL: SignedDuration = SignedDuration::from_secs(60);

/// Inputs that uniquely determine one replica's projected, labelled rows and source coverage.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ReplicaKey {
    fold_revision: u64,
    heartbeat_at: Option<Timestamp>,
    owner_freshness: &'static str,
    reachable: bool,
    revoked: bool,
    draining: bool,
}

#[derive(Debug, Clone)]
struct CachedReplica {
    key: ReplicaKey,
    valid_from: Timestamp,
    valid_until: Option<Timestamp>,
    last_read: Timestamp,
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
    pub(crate) prefix_bytes: Vec<u128>,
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
        let (range, omissions) = cut_prefix(
            self.order.len(),
            self.pinned_count,
            &self.prefix_bytes,
            budget,
            cursor,
            offset,
        );
        let mut kept = Vec::with_capacity(range.len());
        for pos in range {
            if let Some(row) = self.row_at(pos) {
                kept.push(row.value.clone());
            }
        }
        (kept, omissions)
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
    heard: &Heard,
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
        Heard::Syncing { .. }
        | Heard::Blocked { .. }
        | Heard::Silent { seconds: None }
        | Heard::Revoked => None,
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
            rows.push(SizedRow::from_value_with_pin(
                value,
                RowPin::from_unknown(unknown),
            ));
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

mod local;

/// Per-replica and merged View cache for a catalogue daemon.
#[derive(Debug, Default)]
pub(crate) struct CatalogueCache {
    per_replica: Mutex<BTreeMap<(String, String), CachedReplica>>,
    merged: Mutex<BTreeMap<String, Arc<CachedMerged>>>,
    local: local::LocalCache,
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
        let sync_map = links.sync_states();
        let drains = links.draining_peers();
        let mut active_origins = BTreeSet::new();
        let mut chunks: Vec<Arc<Vec<SizedRow>>> = Vec::new();
        let mut pinned_idx: Vec<(u32, u32)> = Vec::new();
        let mut unpinned_idx: Vec<(u32, u32)> = Vec::new();
        let mut coverage: Vec<Coverage> = Vec::new();
        let mut valid_until: Option<Timestamp> = None;

        let pieces = replicas.each(|replica| {
            let origin = replica.origin.clone();
            let link = links_map.get(&origin);
            let sync = sync_map.get(&origin).cloned().unwrap_or_default();
            let reachable = link.is_some_and(|l| l.is_reachable(now));
            let revoked = matches!(link, Some(Link::Revoked { .. }));
            let heartbeat = replica.heartbeat_at();
            let health = Health::of(heartbeat, now);
            let owner_freshness = match (revoked, health) {
                (true, Health::Current) => "stale",
                (_, health) => health.freshness(),
            };
            let heard = Heard::of_with_link(
                health,
                reachable,
                revoked,
                heartbeat,
                link.and_then(Link::failure),
                &sync,
                now,
            );
            // A draining owner's providers leave placement offers at once (presleep.rs).
            let draining = drains.contains_key(&origin);
            let reachable = reachable && !crate::presleep::withholds_offers(draining, view);
            let key = ReplicaKey {
                fold_revision: replica.fold_revision(),
                heartbeat_at: heartbeat,
                owner_freshness,
                reachable,
                revoked,
                draining,
            };
            let cache_key = (view.to_owned(), origin.clone());
            let cached_replica = self.per_replica.lock().ok().and_then(|mut map| {
                let hit = map.get_mut(&cache_key)?;
                if hit.valid_at(&key, now) {
                    hit.last_read = now;
                    Some(hit.clone())
                } else {
                    None
                }
            });

            let (rows, source_cov, rep_until) = match cached_replica {
                Some(hit) => (hit.rows, hit.source_coverage, hit.valid_until),
                None => {
                    let labelled = owner_labels(
                        &origin,
                        heartbeat,
                        owner_freshness,
                        reachable,
                        revoked,
                        draining,
                    );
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
                                last_read: now,
                                rows: Arc::clone(&rows),
                                source_coverage: Arc::clone(&source_cov),
                            },
                        );
                    }
                    (rows, source_cov, rep_until)
                }
            };
            let h_until = health_valid_until(&heard, heartbeat, now);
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
                if row.is_pinned() {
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
        let mut acc = 0u128;
        for &(chunk, idx) in &order {
            let bytes = chunks
                .get(chunk as usize)
                .and_then(|c| c.get(idx as usize))
                .map_or(0, |r| r.bytes);
            acc = acc.saturating_add(bytes as u128);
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

    /// Builds a pre-sized [`SizedPart`] for `view` from the cached merged view so
    /// `sw-core` never re-measures federated rows.
    pub(crate) fn sized_part(
        &self,
        replicas: &Replicas,
        links: &Links,
        view: &str,
        own: Map<String, Value>,
        now: Timestamp,
    ) -> SizedPart {
        let merged = self.merged(replicas, links, view, now);
        SizedPart {
            own,
            rows: merged.iter_rows().cloned().collect(),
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
            let sized = SizedRow::from_value(row);
            if sized.is_pinned() {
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
        let mut acc = 0u128;
        for r in &own_pinned {
            acc = acc.saturating_add(r.bytes as u128);
            prefix_bytes.push(acc);
        }
        for pos in 0..merged.pinned_count {
            let b = merged.row_at(pos).map_or(0, |r| r.bytes);
            acc = acc.saturating_add(b as u128);
            prefix_bytes.push(acc);
        }
        for r in &own_unpinned {
            acc = acc.saturating_add(r.bytes as u128);
            prefix_bytes.push(acc);
        }
        for pos in merged.pinned_count..rep_total {
            let b = merged.row_at(pos).map_or(0, |r| r.bytes);
            acc = acc.saturating_add(b as u128);
            prefix_bytes.push(acc);
        }
        let (range, omissions) = cut_prefix(
            total,
            total_pinned,
            &prefix_bytes,
            budget,
            own.cursor,
            offset,
        );
        let own_p_end = own_pinned.len();
        let rep_p_end = own_p_end + merged.pinned_count;
        let own_u_end = rep_p_end + own_unpinned.len();
        let mut rows = Vec::with_capacity(range.len());
        for pos in range {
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
        own.omissions = omissions;
        own.budget = budget;
        own
    }

    /// Evicts cached Views and per-replica snapshots untouched for longer than [`IDLE_TTL`]
    /// so an idle catalogue releases heap memory back to the allocator.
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
        if let Ok(mut per_replica) = self.per_replica.lock() {
            per_replica.retain(|(view, _), entry| {
                !evicted_views.contains(view)
                    && now >= entry.last_read
                    && now.duration_since(entry.last_read) < IDLE_TTL
            });
        }
    }

    pub(crate) fn cached_heartbeat(&self, newest: Option<Cursor>) -> Option<Option<Timestamp>> {
        self.local.cached_heartbeat(newest)
    }

    pub(crate) fn store_heartbeat(&self, newest: Option<Cursor>, hb: Option<Timestamp>) {
        self.local.store_heartbeat(newest, hb);
    }

    pub(crate) fn cached_peers(
        &self,
        newest: Option<Cursor>,
    ) -> Option<(u64, Arc<Vec<crate::peers::Peer>>)> {
        self.local.cached_peers(newest)
    }

    pub(crate) fn store_peers(
        &self,
        newest: Option<Cursor>,
        peers: Vec<crate::peers::Peer>,
    ) -> (u64, Arc<Vec<crate::peers::Peer>>) {
        self.local.store_peers(newest, peers)
    }

    pub(crate) fn invalidate_peers(&self) {
        self.local.invalidate_peers();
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

impl crate::Federation {
    /// Evicts idle cached catalogue Views and per-replica snapshots older than `IDLE_TTL`.
    pub fn evict_idle_views(&self, now: Timestamp) {
        self.view_cache.evict_idle(now);
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod f37_tests;

#[cfg(test)]
mod idle_tests {
    use super::*;

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_second(secs).unwrap()
    }

    fn dummy_replica(last_read: Timestamp) -> CachedReplica {
        CachedReplica {
            key: ReplicaKey {
                fold_revision: 1,
                heartbeat_at: None,
                owner_freshness: "current",
                reachable: true,
                revoked: false,
                draining: false,
            },
            valid_from: last_read,
            valid_until: None,
            last_read,
            rows: Arc::new(Vec::new()),
            source_coverage: Arc::new(Vec::new()),
        }
    }

    #[test]
    fn evict_idle_drops_orphaned_and_expired_per_replica_entries_independently() {
        let cache = CatalogueCache::default();
        // View "hot" has a fresh merged entry, one expired per_replica entry, and one fresh one.
        cache.merged.lock().unwrap().insert(
            "hot".to_owned(),
            Arc::new(CachedMerged {
                replicas_revision: 1,
                links_version: 1,
                valid_from: ts(100),
                valid_until: None,
                chunks: Vec::new(),
                order: Vec::new(),
                pinned_count: 0,
                prefix_bytes: vec![0],
                coverage: Vec::new(),
                last_read: ts(150),
            }),
        );
        {
            let mut pr = cache.per_replica.lock().unwrap();
            pr.insert(
                ("orphan".to_owned(), "dmn_old".to_owned()),
                dummy_replica(ts(100)),
            );
            pr.insert(
                ("orphan".to_owned(), "dmn_new".to_owned()),
                dummy_replica(ts(150)),
            );
            pr.insert(
                ("hot".to_owned(), "dmn_stale".to_owned()),
                dummy_replica(ts(99)),
            );
            pr.insert(
                ("hot".to_owned(), "dmn_fresh".to_owned()),
                dummy_replica(ts(120)),
            );
        }

        // At t = 160: IDLE_TTL is 60s, so entries with last_read <= 100 are expired.
        cache.evict_idle(ts(160));

        assert!(cache.merged.lock().unwrap().contains_key("hot"));
        let pr = cache.per_replica.lock().unwrap();
        assert!(!pr.contains_key(&("orphan".to_owned(), "dmn_old".to_owned())));
        assert!(pr.contains_key(&("orphan".to_owned(), "dmn_new".to_owned())));
        assert!(!pr.contains_key(&("hot".to_owned(), "dmn_stale".to_owned())));
        assert!(pr.contains_key(&("hot".to_owned(), "dmn_fresh".to_owned())));
    }
}
