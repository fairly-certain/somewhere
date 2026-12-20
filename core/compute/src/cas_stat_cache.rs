//! Bounded in-memory `(dev, ino, size, mtime_ns, ctime_ns, chunk_size)` stat cache for
//! [`super::LocalTreeSource::scan`] so repeated incremental syncs skip re-reading and re-hashing
//! unchanged files.

use std::collections::{HashMap, VecDeque};
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::sync::{Mutex, OnceLock, PoisonError};

pub(super) const MAX_ENTRIES: usize = 65_536;
/// Git's racy-clean window: entries modified/changed within 2 seconds of `now` are never
/// cached or trusted so equal-size edits within filesystem timestamp granularity cannot alias.
pub(super) const RACY_CLEAN_WINDOW_NS: i128 = 2_000_000_000;

#[expect(
    clippy::disallowed_methods,
    reason = "local CAS stat cache racy-clean guard has no injected Clock"
)]
pub(super) fn now_ns() -> i128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as i128)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct StatKey {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
    chunk_size: usize,
}

impl StatKey {
    pub(super) fn from_metadata(meta: &Metadata, chunk_size: usize) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            mtime_ns: i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
            ctime_ns: i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec()),
            chunk_size,
        }
    }

    pub(super) fn is_racy_clean(&self, now_ns: i128) -> bool {
        self.mtime_ns.max(self.ctime_ns) >= now_ns.saturating_sub(RACY_CLEAN_WINDOW_NS)
    }

    #[cfg(test)]
    pub(super) fn latest_ts_ns(&self) -> i128 {
        self.mtime_ns.max(self.ctime_ns)
    }
}

#[derive(Debug, Clone)]
pub(super) struct CachedHash {
    pub(super) sha256: String,
    pub(super) chunks: Vec<String>,
}

#[derive(Default)]
struct BoundedCache {
    map: HashMap<StatKey, CachedHash>,
    order: VecDeque<StatKey>,
    #[cfg(test)]
    hits: u64,
    #[cfg(test)]
    misses: u64,
}

impl BoundedCache {
    fn get(&mut self, key: &StatKey, now_ns: i128) -> Option<CachedHash> {
        let found = if key.is_racy_clean(now_ns) {
            None
        } else {
            self.map.get(key).cloned()
        };
        #[cfg(test)]
        if found.is_some() {
            self.hits = self.hits.saturating_add(1);
        } else {
            self.misses = self.misses.saturating_add(1);
        }
        found
    }

    fn insert(&mut self, key: StatKey, value: CachedHash, now_ns: i128) {
        if key.is_racy_clean(now_ns) {
            return;
        }
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.map.entry(key) {
            e.insert(value);
            return;
        }
        while self.map.len() >= MAX_ENTRIES {
            let Some(oldest) = self.order.pop_front() else {
                self.map.clear();
                break;
            };
            self.map.remove(&oldest);
        }
        self.map.insert(key, value);
        self.order.push_back(key);
    }
}

#[derive(Default)]
pub(super) struct CasStatCache(Mutex<BoundedCache>);

impl CasStatCache {
    #[cfg(test)]
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn lookup_at(&self, key: &StatKey, now_ns: i128) -> Option<CachedHash> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key, now_ns)
    }

    pub(super) fn store_at(&self, key: StatKey, value: CachedHash, now_ns: i128) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, value, now_ns);
    }

    #[cfg(test)]
    pub(super) fn stats(&self) -> (u64, u64) {
        let guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        (guard.hits, guard.misses)
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .map
            .len()
    }
}

pub(super) fn global() -> &'static CasStatCache {
    static CACHE: OnceLock<CasStatCache> = OnceLock::new();
    CACHE.get_or_init(CasStatCache::default)
}
