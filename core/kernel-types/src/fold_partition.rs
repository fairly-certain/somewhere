//! Partitioning a legacy unpartitioned [`KeyedLatest`] fold into per-partition folds during
//! compacted-snapshot upgrades without losing row counters or source coverage.

use std::collections::{BTreeMap, BTreeSet};

use crate::fold::{KeyedLatest, Latest, SourceState};

struct PartitionBucket<K, V> {
    rows: BTreeMap<K, Latest<V>>,
    sources: BTreeSet<String>,
}

impl<K, V> Default for PartitionBucket<K, V> {
    fn default() -> Self {
        Self {
            rows: BTreeMap::new(),
            sources: BTreeSet::new(),
        }
    }
}

impl<K: Ord + Clone, V: Clone + PartialEq> KeyedLatest<K, V> {
    /// Partitions a legacy unpartitioned fold into per-partition folds by `classify`,
    /// preserving each row's `runs`, `changes`, `previous`, `written`, `evidence`, and
    /// matching source coverage order. For any key in `clear_previous` (written by more
    /// than one context before partitioning), `row.previous` is cleared to `None` so moving
    /// the row to the latest writer's context never leaks another context's prior value.
    /// Sources with no rows stay in `default_partition`.
    pub fn into_partitioned<P: Ord + Clone>(
        self,
        default_partition: P,
        clear_previous: &BTreeSet<K>,
        classify: impl Fn(&K, &Latest<V>) -> P,
    ) -> BTreeMap<P, Self> {
        let mut by_part: BTreeMap<P, PartitionBucket<K, V>> = BTreeMap::new();
        let mut used_sources: BTreeSet<String> = BTreeSet::new();
        for (key, mut row) in self.rows {
            let part = classify(&key, &row);
            if clear_previous.contains(&key) {
                row.previous = None;
            }
            used_sources.insert(row.source.clone());
            let entry = by_part.entry(part).or_default();
            entry.sources.insert(row.source.clone());
            entry.rows.insert(key, row);
        }
        let default_entry = by_part.entry(default_partition).or_default();
        for src in &self.sources {
            if !used_sources.contains(&src.source) {
                default_entry.sources.insert(src.source.clone());
            }
        }
        let mut out = BTreeMap::new();
        for (part, bucket) in by_part {
            let sources: Vec<SourceState> = self
                .sources
                .iter()
                .filter(|s| bucket.sources.contains(&s.source))
                .cloned()
                .collect();
            out.insert(
                part,
                Self {
                    spec: self.spec,
                    rows: bucket.rows,
                    sources,
                    next: self.next,
                    skipped: self.skipped.clone(),
                    index: BTreeMap::new(),
                    subject_index: Default::default(),
                    verified_at: BTreeMap::new(),
                    resource_fences: self.resource_fences.clone(),
                },
            );
        }
        out
    }

    /// Removes every row matching `drop_row`, then removes any source matching
    /// `drop_empty_source` that holds no remaining rows in `self.rows` (finding F206).
    pub fn retire_where(
        &mut self,
        mut drop_row: impl FnMut(&K, &Latest<V>) -> bool,
        mut drop_empty_source: impl FnMut(&str) -> bool,
    ) -> usize {
        let rows_before = self.rows.len();
        self.rows.retain(|k, r| !drop_row(k, r));
        let removed_rows = rows_before.saturating_sub(self.rows.len());

        let mut active_sources: BTreeSet<&str> = BTreeSet::new();
        for row in self.rows.values() {
            active_sources.insert(row.source.as_str());
        }
        let sources_before = self.sources.len();
        self.sources.retain(|s| {
            active_sources.contains(s.source.as_str()) || !drop_empty_source(s.source.as_str())
        });
        let removed_sources = sources_before.saturating_sub(self.sources.len());
        if removed_sources > 0 {
            let kept: BTreeSet<&str> = self.sources.iter().map(|s| s.source.as_str()).collect();
            self.verified_at.retain(|src, _| {
                kept.contains(src.as_str()) || active_sources.contains(src.as_str())
            });
        }
        let total = removed_rows + removed_sources;
        if total > 0 {
            self.subject_index.clear();
        }
        total
    }

    /// Clears `row.previous` on every row matching `predicate`, freeing duplicate value trees
    /// without altering `current`, `changes`, or `runs`. Returns the number of rows cleared.
    pub fn clear_previous_where(
        &mut self,
        mut predicate: impl FnMut(&K, &Latest<V>) -> bool,
    ) -> usize {
        let mut cleared = 0usize;
        for (key, row) in &mut self.rows {
            if row.previous.is_some() && predicate(key, row) {
                row.previous = None;
                row.cached_size.clear();
                cleared += 1;
            }
        }
        cleared
    }

    /// Normalizes legacy source identifiers (such as `observer:<cap>@<digest>|<subject>` ->
    /// `observer:<cap>|<subject>`) in place during snapshot load, keeping only the newest
    /// read per canonical source and rekeying migrated rows (finding F206).
    pub fn normalize_sources(
        &mut self,
        mut map_source: impl FnMut(&str) -> Option<String>,
        mut rekey_row: impl FnMut(&K, &mut V, &str) -> Option<K>,
    ) -> bool {
        let has_legacy = self.sources.iter().any(|s| map_source(&s.source).is_some())
            || self.rows.values().any(|r| map_source(&r.source).is_some());
        if !has_legacy {
            return false;
        }
        let mut affected: BTreeSet<String> = BTreeSet::new();
        for s in &self.sources {
            if let Some(canon) = map_source(&s.source) {
                affected.insert(canon);
            }
        }
        for r in self.rows.values() {
            if let Some(canon) = map_source(&r.source) {
                affected.insert(canon);
            }
        }
        let mut winners: BTreeMap<String, (String, SourceState)> = BTreeMap::new();
        let mut kept_unaffected: Vec<SourceState> = Vec::with_capacity(self.sources.len());
        for s in std::mem::take(&mut self.sources) {
            let canon = map_source(&s.source).unwrap_or_else(|| s.source.clone());
            if !affected.contains(&canon) {
                kept_unaffected.push(s);
                continue;
            }
            let rank = (s.observed_at, s.received_at);
            let replace = winners
                .get(&canon)
                .is_none_or(|(_, prev)| rank >= (prev.observed_at, prev.received_at));
            if replace {
                let mut migrated = s.clone();
                migrated.source.clone_from(&canon);
                winners.insert(canon, (s.source, migrated));
            }
        }
        kept_unaffected.extend(winners.values().map(|(_, state)| state.clone()));
        self.sources = kept_unaffected;

        let old_rows = std::mem::take(&mut self.rows);
        for (old_key, mut row) in old_rows {
            let mapped = map_source(&row.source);
            let canon = mapped.clone().unwrap_or_else(|| row.source.clone());
            if let Some((winning_raw, _)) = winners.get(&canon)
                && &row.source != winning_raw
            {
                continue;
            }
            let new_key = if mapped.is_some() {
                row.source.clone_from(&canon);
                row.cached_size.clear();
                rekey_row(&old_key, &mut row.current, &canon).unwrap_or(old_key)
            } else {
                old_key
            };
            let replace = self.rows.get(&new_key).is_none_or(|prev| {
                (row.observed_at, row.received_at, row.seen)
                    >= (prev.observed_at, prev.received_at, prev.seen)
            });
            if replace {
                self.rows.insert(new_key, row);
            }
        }
        self.verified_at.clear();
        self.subject_index.clear();
        true
    }
}
