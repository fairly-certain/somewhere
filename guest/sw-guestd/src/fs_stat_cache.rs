//! Bounded in-memory `(dev, ino, size, mtime_ns, ctime_ns)` stat caches shared across
//! `cas.manifest`, `cas.apply`, and `fs.read` inside `sw-guestd`.

use crate::fsys::Stat;
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock, PoisonError};

pub(crate) const MAX_ENTRIES: usize = 65_536;
pub(crate) const MAX_READ_META_ENTRIES: usize = 1024;
/// Git's racy-clean window: entries modified/changed within 2 seconds of `now` are never
/// cached or trusted, so equal-size edits inside filesystem timestamp granularity cannot alias.
pub(crate) const RACY_CLEAN_WINDOW_NS: i128 = 2_000_000_000;

#[expect(
    clippy::disallowed_methods,
    reason = "guest-side racy-clean stat cache guard has no daemon Clock"
)]
pub(crate) fn now_ns() -> i128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as i128)
}

pub(crate) fn is_racy_clean(st: Stat, now_ns: i128) -> bool {
    st.mtime_ns.max(st.ctime_ns) >= now_ns.saturating_sub(RACY_CLEAN_WINDOW_NS)
}

pub(crate) fn same_identity(a: Stat, b: Stat) -> bool {
    a.id == b.id && a.size == b.size && a.mtime_ns == b.mtime_ns && a.ctime_ns == b.ctime_ns
}

#[derive(Debug, Clone)]
pub(crate) struct ReadMeta {
    pub(crate) sha256_tagged: String,
    pub(crate) is_text: bool,
    pub(crate) total_lines: u64,
    /// Sorted `(byte_offset, line_num)` checkpoints spaced ~64 KiB apart (1-based line of byte at
    /// `byte_offset`). Always starts with `(0, 1)` for non-empty files.
    pub(crate) checkpoints: Vec<(u64, u64)>,
}

fn read_meta_cache() -> &'static Mutex<BoundedMap<FileKey, ReadMeta>> {
    static CACHE: OnceLock<Mutex<BoundedMap<FileKey, ReadMeta>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BoundedMap::new(MAX_READ_META_ENTRIES)))
}

pub(crate) fn lookup_read_meta(st: Stat) -> Option<ReadMeta> {
    lookup_read_meta_at(st, now_ns())
}

pub(crate) fn lookup_read_meta_at(st: Stat, now_ns: i128) -> Option<ReadMeta> {
    if is_racy_clean(st, now_ns) {
        return None;
    }
    let key = FileKey::from_stat(st);
    read_meta_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
}

pub(crate) fn store_read_meta(st: Stat, meta: ReadMeta) {
    store_read_meta_at(st, meta, now_ns());
}

pub(crate) fn store_read_meta_at(st: Stat, meta: ReadMeta, now_ns: i128) {
    if is_racy_clean(st, now_ns) {
        return;
    }
    let key = FileKey::from_stat(st);
    if let Some(raw_hex) = meta.sha256_tagged.strip_prefix("sha256:") {
        whole_cache()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, raw_hex.to_owned());
    }
    read_meta_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key, meta);
}

pub(crate) fn invalidate_read_meta(st: Stat) {
    let key = FileKey::from_stat(st);
    read_meta_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&key);
    whole_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&key);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct FileKey {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
}

impl FileKey {
    pub(crate) fn from_stat(st: Stat) -> Self {
        Self {
            dev: st.id.0,
            ino: st.id.1,
            size: st.size,
            mtime_ns: st.mtime_ns,
            ctime_ns: st.ctime_ns,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct ChunkKey {
    file: FileKey,
    chunk_size: usize,
}

impl ChunkKey {
    pub(crate) fn from_stat(st: Stat, chunk_size: usize) -> Self {
        Self {
            file: FileKey::from_stat(st),
            chunk_size,
        }
    }
}

struct BoundedMap<K, V> {
    map: HashMap<K, V>,
    order: VecDeque<K>,
    max_entries: usize,
}

impl<K: Eq + std::hash::Hash + Copy, V: Clone> BoundedMap<K, V> {
    fn new(max_entries: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            max_entries,
        }
    }

    fn get(&self, key: &K) -> Option<V> {
        self.map.get(key).cloned()
    }

    fn remove(&mut self, key: &K) {
        self.map.remove(key);
    }

    fn insert(&mut self, key: K, value: V) {
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.map.entry(key) {
            e.insert(value);
            return;
        }
        while self.map.len() >= self.max_entries {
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

type ChunkValue = (String, Vec<String>);
type ChunkCache = Mutex<BoundedMap<ChunkKey, ChunkValue>>;

fn chunk_cache() -> &'static ChunkCache {
    static CACHE: OnceLock<ChunkCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BoundedMap::new(MAX_ENTRIES)))
}

fn whole_cache() -> &'static Mutex<BoundedMap<FileKey, String>> {
    static CACHE: OnceLock<Mutex<BoundedMap<FileKey, String>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BoundedMap::new(MAX_ENTRIES)))
}

pub(crate) fn lookup_chunks(st: Stat, chunk_size: usize) -> Option<(String, Vec<String>)> {
    lookup_chunks_at(st, chunk_size, now_ns())
}

pub(crate) fn lookup_chunks_at(
    st: Stat,
    chunk_size: usize,
    now_ns: i128,
) -> Option<(String, Vec<String>)> {
    if is_racy_clean(st, now_ns) {
        return None;
    }
    let key = ChunkKey::from_stat(st, chunk_size);
    chunk_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
}

pub(crate) fn store_chunks(st: Stat, chunk_size: usize, sha256: String, chunks: Vec<String>) {
    store_chunks_at(st, chunk_size, sha256, chunks, now_ns());
}

pub(crate) fn store_chunks_at(
    st: Stat,
    chunk_size: usize,
    sha256: String,
    chunks: Vec<String>,
    now_ns: i128,
) {
    if is_racy_clean(st, now_ns) {
        return;
    }
    let file_key = FileKey::from_stat(st);
    let key = ChunkKey {
        file: file_key,
        chunk_size,
    };
    whole_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(file_key, sha256.clone());
    chunk_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key, (sha256, chunks));
}

pub(crate) fn lookup_whole(st: Stat) -> Option<String> {
    lookup_whole_at(st, now_ns())
}

pub(crate) fn lookup_whole_at(st: Stat, now_ns: i128) -> Option<String> {
    if is_racy_clean(st, now_ns) {
        return None;
    }
    let key = FileKey::from_stat(st);
    whole_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
}

pub(crate) fn store_whole(st: Stat, sha256: String) {
    store_whole_at(st, sha256, now_ns());
}

pub(crate) fn store_whole_at(st: Stat, sha256: String, now_ns: i128) {
    if is_racy_clean(st, now_ns) {
        return;
    }
    let key = FileKey::from_stat(st);
    whole_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key, sha256);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_stat(ino: u64, mtime_ns: i128, ctime_ns: i128) -> Stat {
        Stat {
            mode: libc::S_IFREG | 0o644,
            size: 12,
            mtime_ms: (mtime_ns / 1_000_000) as i64,
            mtime_ns,
            ctime_ns,
            uid: 1000,
            gid: 1000,
            id: (1, ino),
        }
    }

    #[test]
    fn racy_clean_entries_bypass_lookup_and_store() {
        let now = 1_700_000_010_000_000_000i128;
        let racy_mtime = fake_stat(900_001, now - 500_000_000, now - 10_000_000_000);
        let racy_ctime = fake_stat(900_002, now - 10_000_000_000, now - 1_999_999_999);
        let future = fake_stat(900_003, now + 5_000_000_000, now - 10_000_000_000);
        let settled = fake_stat(900_004, now - 2_000_000_001, now - 2_000_000_001);

        for st in [racy_mtime, racy_ctime, future] {
            assert!(is_racy_clean(st, now));
            store_whole_at(st, "abc".into(), now);
            assert_eq!(lookup_whole_at(st, now), None);
            store_chunks_at(st, 4096, "abc".into(), vec!["abc".into()], now);
            assert_eq!(lookup_chunks_at(st, 4096, now), None);
            store_read_meta_at(
                st,
                ReadMeta {
                    sha256_tagged: "sha256:abc".into(),
                    is_text: true,
                    total_lines: 1,
                    checkpoints: vec![(0, 1)],
                },
                now,
            );
            assert!(lookup_read_meta_at(st, now).is_none());
        }

        // Even if previously stored when settled, lookup returns None if now within racy window.
        store_whole_at(settled, "settled".into(), now);
        assert_eq!(lookup_whole_at(settled, now).as_deref(), Some("settled"));
        assert_eq!(
            lookup_whole_at(settled, settled.mtime_ns + 1_000_000_000),
            None
        );
        invalidate_read_meta(settled);
        assert_eq!(lookup_whole_at(settled, now), None);
    }
}
