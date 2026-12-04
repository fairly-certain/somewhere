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
                },
            );
        }
        out
    }
}
