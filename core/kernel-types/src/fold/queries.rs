//! Queries, coverage evaluation, secondary indexing, resource write fences, and in-place
//! maintenance on [`KeyedLatest`].

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;

use super::{Coverage, CoverageStatus, Freshness, KeyedLatest, Latest, Spec};
use crate::cursor::Seq;

impl<K: Ord + Clone, V: Clone + PartialEq> KeyedLatest<K, V> {
    /// Updates every matching row in place (e.g. setting `ended_at` when an owning resource
    /// ends), recording `written` and counting a change when the value moves.
    pub fn update_where(
        &mut self,
        mut predicate: impl FnMut(&K, &Latest<V>) -> bool,
        mut mutate: impl FnMut(&mut V),
        at: Timestamp,
        written: Seq,
    ) -> usize {
        let mut changed = 0usize;
        for (key, row) in &mut self.rows {
            if !predicate(key, row) {
                continue;
            }
            let mut next = row.current.clone();
            mutate(&mut next);
            if next != row.current {
                row.previous = Some(std::mem::replace(&mut row.current, next));
                row.changes += 1;
                row.changed_at = at;
                row.observed_at = at;
                row.received_at = at;
                row.written = Some(written);
                row.cached_size.clear();
                changed += 1;
            }
        }
        if changed > 0 {
            self.subject_index.clear();
        }
        changed
    }

    /// Rebuilds the secondary index from every row using `extract`.
    pub fn rebuild_index(&mut self, extract: impl Fn(&V) -> Option<String>) {
        self.index.clear();
        for (key, row) in &self.rows {
            if let Some(val) = extract(&row.current) {
                self.index.entry(val).or_default().insert(key.clone());
            }
        }
    }

    /// Looks up row keys indexed under `value` in O(log N).
    pub fn index_lookup(&self, value: &str) -> Option<&BTreeSet<K>> {
        self.index.get(value)
    }

    /// The maintained secondary index map.
    pub fn index_all(&self) -> &BTreeMap<String, BTreeSet<K>> {
        &self.index
    }

    /// Records resource-level write fences `(at, written)` for each target resource.
    /// Updates an entry whenever it is absent, `written > existing.1`, or
    /// `(written == existing.1 && at > existing.0)`. Returns whether any entry changed.
    pub fn record_resource_fences(
        &mut self,
        targets: impl IntoIterator<Item = String>,
        at: Timestamp,
        written: Seq,
    ) -> bool {
        let mut changed = false;
        for target in targets {
            match self.resource_fences.get_mut(&target) {
                Some(existing)
                    if written > existing.1 || (written == existing.1 && at > existing.0) =>
                {
                    *existing = (at, written);
                    changed = true;
                }
                Some(_) => {}
                None => {
                    self.resource_fences.insert(target, (at, written));
                    changed = true;
                }
            }
        }
        changed
    }

    /// Recorded resource-level write fences mapping target resource to `(released_at, written_seq)`.
    pub fn resource_fences(&self) -> &BTreeMap<String, (Timestamp, Seq)> {
        &self.resource_fences
    }

    /// Retains only resource-level write fences whose `released_at >= cutoff`, returning the
    /// number of fences removed.
    pub fn prune_resource_fences(&mut self, cutoff: Timestamp) -> usize {
        let before = self.resource_fences.len();
        self.resource_fences
            .retain(|_, &mut (released_at, _)| released_at >= cutoff);
        before.saturating_sub(self.resource_fences.len())
    }

    /// Records an entry this build could not read, which every View of the fold names in
    /// its coverage rather than folding silently.
    pub fn skip(&mut self, seq: Seq) {
        self.skipped.push(seq);
    }

    /// The entries skipped as unreadable.
    pub fn skipped(&self) -> &[Seq] {
        &self.skipped
    }

    /// The fold's specification.
    pub fn spec(&self) -> Spec {
        self.spec
    }

    /// One key's row.
    pub fn get(&self, key: &K) -> Option<&Latest<V>> {
        self.rows.get(key)
    }

    /// Every row by key, with no freshness read.
    pub fn values(&self) -> impl Iterator<Item = (&K, &Latest<V>)> {
        self.rows.iter()
    }

    /// Number of rows currently held in the fold.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether the fold currently holds no rows.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Evicts the oldest rows by `(changed_at, seen)` until at most `max_rows` remain,
    /// returning the number of evicted rows.
    pub fn retain_newest(&mut self, max_rows: usize) -> usize {
        if self.rows.len() <= max_rows {
            return 0;
        }
        let mut order: Vec<(Timestamp, u64, K)> = self
            .rows
            .iter()
            .map(|(k, v)| (v.changed_at, v.seen, k.clone()))
            .collect();
        order.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let drop_count = self.rows.len().saturating_sub(max_rows);
        for (_, _, key) in order.into_iter().take(drop_count) {
            self.rows.remove(&key);
        }
        if drop_count > 0 {
            self.subject_index.clear();
        }
        drop_count
    }

    /// Advances the in-memory verification timestamp for `source` without mutating durable
    /// rows or sources. Keeps coverage and row freshness current across unchanged recurring
    /// reads while preserving exact log-rebuild equality.
    pub fn verify_source(&mut self, source: &str, at: Timestamp) {
        let entry = self.verified_at.entry(source.to_owned()).or_insert(at);
        if at > *entry {
            *entry = at;
        }
    }

    /// The newest in-memory verification timestamp recorded for `source`, if any.
    pub fn last_verified_at(&self, source: &str) -> Option<Timestamp> {
        self.verified_at.get(source).copied()
    }

    /// Every row first seen first, with its freshness at `now`.
    pub fn rows(&self, now: Timestamp) -> Vec<(&K, &Latest<V>, Freshness)> {
        let mut rows: Vec<_> = self
            .rows
            .iter()
            .map(|(k, row)| {
                let effective_observed = self
                    .verified_at
                    .get(&row.source)
                    .copied()
                    .map_or(row.observed_at, |ver| row.observed_at.max(ver));
                (k, row, self.freshness(Some(effective_observed), now))
            })
            .collect();
        rows.sort_by_key(|(_, row, _)| row.seen);
        rows
    }

    /// Each source in the order first seen. A checked source whose last read is older than
    /// the unavailable threshold is unavailable and incomplete, with its rows kept.
    pub fn coverage(&self, now: Timestamp) -> Vec<Coverage> {
        self.sources
            .iter()
            .map(|s| {
                let verified = (s.status == CoverageStatus::Checked)
                    .then(|| self.verified_at.get(&s.source).copied())
                    .flatten();
                let observed_at = match (s.observed_at, verified) {
                    (Some(obs), Some(ver)) => Some(obs.max(ver)),
                    (Some(obs), None) => Some(obs),
                    (None, ver) => ver,
                };
                let received_at = match (s.received_at, verified) {
                    (Some(rec), Some(ver)) => Some(rec.max(ver)),
                    (Some(rec), None) => Some(rec),
                    (None, ver) => ver,
                };
                let mut entry = Coverage {
                    source: s.source.clone(),
                    status: s.status,
                    freshness: self.freshness(observed_at, now),
                    complete: s.complete,
                    observed_at,
                    received_at,
                    detail: s.detail.clone(),
                };
                if let (CoverageStatus::Checked, Some(observed), Some(limit)) =
                    (s.status, observed_at, self.spec.unavailable)
                    && now.duration_since(observed) > limit
                {
                    let kept = if self.rows.values().any(|r| r.source == s.source) {
                        "; showing last known rows"
                    } else {
                        ""
                    };
                    entry.status = CoverageStatus::Unavailable;
                    entry.complete = false;
                    entry.detail = Some(format!(
                        "No observation for {} s{kept}.",
                        now.duration_since(observed).as_secs()
                    ));
                }
                entry
            })
            .collect()
    }

    pub(super) fn freshness(&self, observed: Option<Timestamp>, now: Timestamp) -> Freshness {
        match (observed, self.spec.stale) {
            (None, _) => Freshness::Unknown,
            (Some(at), Some(stale)) if now.duration_since(at) > stale => Freshness::Stale,
            (Some(_), _) => Freshness::Current,
        }
    }
}
