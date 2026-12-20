//! Protocol v2 content-addressed incremental tree sync (`cas.*`) in the workspace worker.
//!
//! Stores verified content-addressed chunks in a private `0700` cache under `<home>/.cache/sw-cas`
//! using descriptor-relative `O_NOFOLLOW` operations. Supports batched manifest hashing, missing
//! chunk probing, verified chunk insertion, and atomic 3-way conflict-checked tree application.

pub(crate) use crate::fs_cas_apply::apply;
use crate::fs_stat_cache;
use crate::fs_transfer::{hash_file, hex_digest, is_hex64};
use crate::fsys;
use crate::path_guard::{self, io_problem, problem};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use sw_guest_protocol::b64;
use sw_guest_protocol::sha256::{self, Sha256};
use sw_guest_protocol::wire::{
    CAS_CHUNK_BYTES, CasManifestEntry, CasManifestReq, CasManifestResp, CasMissingReq,
    CasMissingResp, CasPutReq, CasPutResp, MAX_CAS_PUT_BYTES, Problem,
};

const MAX_MANIFEST_ENTRIES: usize = 100_000;
const MIN_CHUNK_BYTES: usize = 4096;
const MAX_CAS_CACHE_BYTES: u64 = 512 << 20;
const CAS_RECONCILE_EVERY: u64 = 128;
const MAX_RECENT_DIGESTS: usize = 32_768;
const CHUNK_MTIME_REFRESH_MS: i64 = 60_000;
static CAS_TEMP_SERIAL: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
struct StoreState {
    tracked_bytes: Option<u64>,
    puts_since_scan: u64,
    recent_seq: u64,
    recent_digests: HashMap<String, u64>,
    recent_order: VecDeque<(u64, String)>,
    #[cfg(test)]
    scan_count: u64,
}

impl StoreState {
    fn mark_recent(&mut self, digest: &str) {
        self.recent_seq = self.recent_seq.saturating_add(1);
        let seq = self.recent_seq;
        self.recent_digests.insert(digest.to_owned(), seq);
        self.recent_order.push_back((seq, digest.to_owned()));
        while self.recent_digests.len() > MAX_RECENT_DIGESTS {
            let Some((old_seq, old_digest)) = self.recent_order.pop_front() else {
                self.recent_digests.clear();
                break;
            };
            if self.recent_digests.get(&old_digest) == Some(&old_seq) {
                self.recent_digests.remove(&old_digest);
            }
        }
        if self.recent_order.len() > MAX_RECENT_DIGESTS * 2 {
            let digests = &self.recent_digests;
            self.recent_order.retain(|(s, d)| digests.get(d) == Some(s));
        }
    }
}

type StoreId = (u64, u64);
/// Per-store lock and byte tracker keyed by `(st_dev, st_ino)` from `fstat` on the store dir fd.
static CAS_STORES: Mutex<Option<HashMap<StoreId, Arc<Mutex<StoreState>>>>> = Mutex::new(None);

fn store_id(store: &OwnedFd) -> Result<StoreId, Problem> {
    fsys::fstat(store)
        .map(|st| st.id)
        .map_err(|e| io_problem(&e, "sw-cas"))
}

fn store_lock(id: StoreId) -> Arc<Mutex<StoreState>> {
    let mut map = CAS_STORES.lock().unwrap_or_else(PoisonError::into_inner);
    Arc::clone(
        map.get_or_insert_with(HashMap::new)
            .entry(id)
            .or_insert_with(|| Arc::new(Mutex::new(StoreState::default()))),
    )
}

#[cfg(test)]
fn get_tracked_for_test(id: StoreId) -> Option<u64> {
    let lock = store_lock(id);
    let state = lock.lock().unwrap_or_else(PoisonError::into_inner);
    state.tracked_bytes
}

#[cfg(test)]
fn scan_count_for_test(id: StoreId) -> u64 {
    let lock = store_lock(id);
    let state = lock.lock().unwrap_or_else(PoisonError::into_inner);
    state.scan_count
}

pub(crate) fn next_temp_name() -> String {
    let n = CAS_TEMP_SERIAL.fetch_add(1, Ordering::Relaxed);
    format!(".sw-cas-{}-{n}.tmp", std::process::id())
}

fn open_or_create_dir_nofollow(
    parent: &OwnedFd,
    name: &str,
    mode: u32,
) -> Result<OwnedFd, Problem> {
    match fsys::mkdirat(parent, name, mode) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
        Err(e) => return Err(io_problem(&e, name)),
    }
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
    fsys::openat(parent, name, flags, 0).map_err(|e| io_problem(&e, name))
}

pub(crate) fn open_cas_store(home: &str) -> Result<OwnedFd, Problem> {
    let home_fd = fsys::open_dir_path(home).map_err(|e| io_problem(&e, home))?;
    let cache_fd = open_or_create_dir_nofollow(&home_fd, ".cache", 0o700)?;
    open_or_create_dir_nofollow(&cache_fd, "sw-cas", 0o700)
}

pub(crate) fn open_shard(
    store: &OwnedFd,
    digest: &str,
    create: bool,
) -> Result<Option<OwnedFd>, Problem> {
    if !is_hex64(digest) {
        return Err(problem(
            "invalid_params",
            "chunk digest must be 64 lowercase hex characters",
        ));
    }
    let shard = &digest[..2];
    if create {
        return Ok(Some(open_or_create_dir_nofollow(store, shard, 0o700)?));
    }
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
    match fsys::openat(store, shard, flags, 0) {
        Ok(fd) => Ok(Some(fd)),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(e) => Err(io_problem(&e, shard)),
    }
}

fn account_and_evict_cas_locked(
    state: &mut StoreState,
    store: &OwnedFd,
    keep: &str,
    added: u64,
    replaced: u64,
    budget: u64,
) {
    state.puts_since_scan = state.puts_since_scan.saturating_add(1);
    let should_reconcile = state.puts_since_scan >= CAS_RECONCILE_EVERY;
    if !should_reconcile && let Some(prev) = state.tracked_bytes {
        let next = prev.saturating_sub(replaced).saturating_add(added);
        state.tracked_bytes = Some(next);
        if next <= budget {
            return;
        }
    }
    #[cfg(test)]
    {
        state.scan_count = state.scan_count.saturating_add(1);
    }
    match evict_cas_over_budget(store, keep, budget, &mut state.recent_digests) {
        Some(total) => {
            state.tracked_bytes = Some(total);
            state.puts_since_scan = 0;
        }
        // Leave tracked state uninitialised on read_dir failure so the next put retries scanning
        // instead of poisoning the budget tracker with 0.
        None => {
            state.tracked_bytes = None;
        }
    }
}

fn evict_cas_over_budget(
    store: &OwnedFd,
    keep: &str,
    budget: u64,
    recent: &mut HashMap<String, u64>,
) -> Option<u64> {
    let listing = std::fs::read_dir(format!("/proc/self/fd/{}", store.as_raw_fd())).ok()?;
    let mut entries: Vec<(bool, u64, i64, u64, String, String)> = Vec::new();
    let mut total = 0u64;
    let mut scan_complete = true;
    for shard_res in listing {
        let Ok(shard_entry) = shard_res else {
            scan_complete = false;
            continue;
        };
        let Ok(shard_name) = shard_entry.file_name().into_string() else {
            continue;
        };
        if shard_name.len() != 2 || !shard_name.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
        let shard_fd = match fsys::openat(store, &shard_name, flags, 0) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(_) => {
                scan_complete = false;
                continue;
            }
        };
        let Ok(objs) = std::fs::read_dir(format!("/proc/self/fd/{}", shard_fd.as_raw_fd())) else {
            scan_complete = false;
            continue;
        };
        for obj_res in objs {
            let Ok(obj) = obj_res else {
                scan_complete = false;
                continue;
            };
            let Ok(name) = obj.file_name().into_string() else {
                continue;
            };
            if !is_hex64(&name) {
                continue;
            }
            match fsys::lstat_at(&shard_fd, &name) {
                Ok(st) if st.is_file() => {
                    total = total.saturating_add(st.size);
                    let seq = recent.get(&name).copied();
                    entries.push((
                        seq.is_some(),
                        seq.unwrap_or(0),
                        st.mtime_ms,
                        st.size,
                        shard_name.clone(),
                        name,
                    ));
                }
                Ok(_) => {}
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
                Err(_) => {
                    scan_complete = false;
                }
            }
        }
    }
    if total <= budget {
        return scan_complete.then_some(total);
    }
    // Evict unreferenced chunks first (oldest mtime first); only if still over budget evict
    // recently confirmed chunks in least-recently-seen order.
    entries.sort_by_key(|(is_recent, seq, mtime, _, _, _)| (*is_recent, *seq, *mtime));
    for (_, _, _, size, shard_name, name) in entries {
        if total <= budget {
            break;
        }
        if name == keep {
            continue;
        }
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
        if let Ok(shard_fd) = fsys::openat(store, &shard_name, flags, 0)
            && fsys::unlinkat(&shard_fd, &name).is_ok()
        {
            recent.remove(&name);
            total = total.saturating_sub(size);
        }
    }
    scan_complete.then_some(total)
}

pub(crate) fn check_case_collisions<'a>(
    paths: impl Iterator<Item = &'a str>,
) -> Result<(), Problem> {
    let mut seen: HashMap<String, &str> = HashMap::new();
    for path in paths {
        let folded = path.to_lowercase();
        if let Some(prev) = seen.insert(folded, path)
            && prev != path
        {
            return Err(problem(
                "case_collision",
                format!("paths {prev:?} and {path:?} collide under case folding"),
            ));
        }
    }
    Ok(())
}

fn hash_file_chunks(
    file: &mut File,
    path: &str,
    chunk_size: usize,
    buf: &mut [u8],
) -> Result<(u64, String, Vec<String>), Problem> {
    let mut whole: Option<Sha256> = None;
    let mut chunks = Vec::new();
    let mut total = 0u64;
    let mut pending_single: Option<(Vec<u8>, String)> = None;
    loop {
        let mut filled = 0usize;
        while filled < chunk_size {
            let n = file
                .read(&mut buf[filled..chunk_size])
                .map_err(|e| io_problem(&e, path))?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        let slice = &buf[..filled];
        total = total.saturating_add(filled as u64);
        let chunk_digest = hex_digest(&sha256::digest(slice));
        if chunks.is_empty() && filled < chunk_size {
            // Single-chunk file reached EOF on the first read: chunk digest == whole-file digest.
            return Ok((total, chunk_digest.clone(), vec![chunk_digest]));
        }
        if let Some((first_bytes, _)) = pending_single.take() {
            let mut h = Sha256::new();
            h.update(&first_bytes);
            h.update(slice);
            whole = Some(h);
        } else if let Some(h) = whole.as_mut() {
            h.update(slice);
        } else {
            pending_single = Some((slice.to_vec(), chunk_digest.clone()));
        }
        chunks.push(chunk_digest);
    }
    let whole_hex = if let Some((_, single_digest)) = pending_single {
        single_digest
    } else if let Some(h) = whole {
        hex_digest(&h.finish())
    } else {
        hex_digest(&Sha256::new().finish())
    };
    Ok((total, whole_hex, chunks))
}

struct ManifestWalk {
    chunk_size: usize,
    buf: Vec<u8>,
    limit: usize,
    entries: Vec<CasManifestEntry>,
    total_bytes: u64,
    truncated: bool,
}

impl ManifestWalk {
    fn visit(&mut self, dir: &OwnedFd, prefix: &str) -> Result<(), Problem> {
        let listing = std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))
            .map_err(|e| io_problem(&e, prefix))?;
        let mut names: Vec<String> = listing
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .collect();
        names.sort_unstable();
        for name in names {
            if name.starts_with(".sw-gt-") || name.starts_with(".sw-cas-") {
                continue;
            }
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if path == ".cache/sw-cas" {
                continue;
            }
            let stat = match fsys::lstat_at(dir, &name) {
                Ok(st) => st,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                Err(e) => return Err(io_problem(&e, &path)),
            };
            if stat.is_dir() {
                let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
                let child =
                    fsys::openat(dir, &name, flags, 0).map_err(|e| io_problem(&e, &path))?;
                self.visit(&child, &path)?;
                if self.truncated {
                    return Ok(());
                }
                continue;
            }
            if !stat.is_file() {
                return Err(problem(
                    "unsupported_entry",
                    format!("{path}: {} entries are refused in CAS sync", stat.kind()),
                ));
            }
            if stat.permissions() & 0o6000 != 0 {
                return Err(problem(
                    "unsafe_mode",
                    format!("{path}: set-id bits are refused in CAS sync"),
                ));
            }
            if self.entries.len() >= self.limit {
                self.truncated = true;
                return Ok(());
            }
            if let Some((sha256, chunks)) = fs_stat_cache::lookup_chunks(stat, self.chunk_size) {
                self.total_bytes = self.total_bytes.saturating_add(stat.size);
                self.entries.push(CasManifestEntry {
                    path,
                    size: stat.size,
                    mode: stat.permissions() & 0o777,
                    sha256,
                    chunks,
                });
                continue;
            }
            let (fd, opened_stat) =
                match fsys::open_regular(dir, &name).map_err(|e| io_problem(&e, &path))? {
                    Ok(pair) => pair,
                    Err(other) => {
                        return Err(problem(
                            "unsupported_entry",
                            format!("{path}: changed into {}", other.kind()),
                        ));
                    }
                };
            let mut file = File::from(fd);
            let (size, sha256, chunks) =
                hash_file_chunks(&mut file, &path, self.chunk_size, &mut self.buf)?;
            if size == opened_stat.size
                && let Ok(post_stat) = fsys::fstat(&file)
                && fs_stat_cache::same_identity(opened_stat, post_stat)
            {
                fs_stat_cache::store_chunks(
                    post_stat,
                    self.chunk_size,
                    sha256.clone(),
                    chunks.clone(),
                );
            }
            self.total_bytes = self.total_bytes.saturating_add(size);
            self.entries.push(CasManifestEntry {
                path,
                size,
                mode: opened_stat.permissions() & 0o777,
                sha256,
                chunks,
            });
        }
        Ok(())
    }
}

pub(crate) fn manifest(home: &str, req: &CasManifestReq) -> Result<CasManifestResp, Problem> {
    let root = path_guard::open_root(home, &req.root)?;
    let chunk_size = if req.chunk_size == 0 {
        CAS_CHUNK_BYTES
    } else {
        (req.chunk_size as usize).clamp(MIN_CHUNK_BYTES, MAX_CAS_PUT_BYTES)
    };
    let limit = if req.max_entries == 0 {
        MAX_MANIFEST_ENTRIES
    } else {
        (req.max_entries as usize).min(MAX_MANIFEST_ENTRIES)
    };
    let mut walk = ManifestWalk {
        chunk_size,
        buf: vec![0u8; chunk_size],
        limit,
        entries: Vec::new(),
        total_bytes: 0,
        truncated: false,
    };
    walk.visit(root.fd(), "")?;
    check_case_collisions(walk.entries.iter().map(|e| e.path.as_str()))?;
    Ok(CasManifestResp {
        entries: walk.entries,
        total_bytes: walk.total_bytes,
        truncated: walk.truncated,
    })
}

pub(crate) fn missing(home: &str, req: &CasMissingReq) -> Result<CasMissingResp, Problem> {
    let _root = path_guard::open_root(home, &req.root)?;
    let store = open_cas_store(home)?;
    let mut seen = HashSet::new();
    let mut missing = Vec::new();
    let lock = store_lock(store_id(&store)?);
    let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
    for digest in &req.digests {
        if !is_hex64(digest) {
            return Err(problem(
                "invalid_params",
                format!("invalid chunk digest {digest:?}"),
            ));
        }
        if !seen.insert(digest.as_str()) {
            continue;
        }
        let present = match open_shard(&store, digest, false)? {
            Some(shard_fd) => match fsys::lstat_at(&shard_fd, digest) {
                Ok(st) => st.is_file() && st.size <= MAX_CAS_PUT_BYTES as u64,
                Err(_) => false,
            },
            None => false,
        };
        if present {
            state.mark_recent(digest);
        } else {
            missing.push(digest.clone());
        }
    }
    Ok(CasMissingResp { missing })
}

#[expect(
    clippy::disallowed_methods,
    reason = "guest-side LRU mtime refresh for reused CAS chunks has no daemon Clock"
)]
fn touch_chunk_mtime_if_stale(file: &File, mtime_ms: i64) {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64);
    if now_ms.saturating_sub(mtime_ms) >= CHUNK_MTIME_REFRESH_MS {
        let _ = file.set_modified(std::time::SystemTime::now());
    }
}

pub(crate) fn put(home: &str, req: &CasPutReq) -> Result<CasPutResp, Problem> {
    put_with_budget(home, req, MAX_CAS_CACHE_BYTES)
}

pub(crate) fn put_bytes(
    home: &str,
    root: &str,
    digest: &str,
    data: &[u8],
) -> Result<CasPutResp, Problem> {
    put_bytes_with_budget(home, root, digest, data, MAX_CAS_CACHE_BYTES)
}

fn put_with_budget(home: &str, req: &CasPutReq, budget: u64) -> Result<CasPutResp, Problem> {
    let data = b64::decode(&req.data_b64)
        .ok_or_else(|| problem("invalid_params", "data_b64 is not valid base64"))?;
    put_bytes_with_budget(home, &req.root, &req.digest, &data, budget)
}

fn put_bytes_with_budget(
    home: &str,
    root: &str,
    digest: &str,
    data: &[u8],
    budget: u64,
) -> Result<CasPutResp, Problem> {
    let _root = path_guard::open_root(home, root)?;
    if !is_hex64(digest) {
        return Err(problem(
            "invalid_params",
            "digest must be 64 lowercase hex characters",
        ));
    }
    if data.len() > MAX_CAS_PUT_BYTES {
        return Err(problem(
            "chunk_too_large",
            format!("chunk size {} exceeds {MAX_CAS_PUT_BYTES}", data.len()),
        ));
    }
    let actual = hex_digest(&sha256::digest(data));
    if actual != digest {
        return Err(problem(
            "digest_mismatch",
            "chunk bytes do not match declared digest",
        ));
    }
    let store = open_cas_store(home)?;
    let id = store_id(&store)?;
    let Some(shard_fd) = open_shard(&store, digest, true)? else {
        return Err(problem("io", "could not open CAS shard"));
    };
    if let Ok(Ok((fd, st))) = fsys::open_regular(&shard_fd, digest) {
        let mut existing = File::from(fd);
        if st.size == data.len() as u64
            && hash_file(&mut existing, digest)
                .map(|(_, h)| h == digest)
                .unwrap_or(false)
        {
            touch_chunk_mtime_if_stale(&existing, st.mtime_ms);
            let lock = store_lock(id);
            let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
            state.mark_recent(digest);
            return Ok(CasPutResp {
                stored: false,
                size: data.len() as u64,
            });
        }
    }
    // Decode, SHA-256 verify, write, and sync_data outside the per-store mutex so concurrent
    // uploads run in parallel. Only publication, replacement accounting, and eviction serialise.
    let temp = next_temp_name();
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
    let fd = fsys::openat(&shard_fd, &temp, flags, 0o600).map_err(|e| io_problem(&e, &temp))?;
    let mut file = File::from(fd);
    // `.cache/sw-cas` is a rebuildable, content-addressed cache re-verified by SHA-256 during
    // `cas.apply`: `sync_data()` flushes chunk bytes/size before atomic rename (avoiding
    // zero-byte corrupt entries under delayed allocation), while skipping per-chunk `sync_dir`
    // avoids an extra metadata fsync on every uploaded chunk (a lost entry simply re-uploads).
    if let Err(e) = file.write_all(data).and_then(|()| file.sync_data()) {
        drop(file);
        let _ = fsys::unlinkat(&shard_fd, &temp);
        return Err(io_problem(&e, digest));
    }
    drop(file);
    let lock = store_lock(id);
    let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
    let replaced_bytes = fsys::lstat_at(&shard_fd, digest)
        .ok()
        .filter(fsys::Stat::is_file)
        .map_or(0, |st| st.size);
    if let Err(e) = fsys::renameat(&shard_fd, &temp, digest) {
        let _ = fsys::unlinkat(&shard_fd, &temp);
        return Err(io_problem(&e, digest));
    }
    state.mark_recent(digest);
    account_and_evict_cas_locked(
        &mut state,
        &store,
        digest,
        data.len() as u64,
        replaced_bytes,
        budget,
    );
    Ok(CasPutResp {
        stored: true,
        size: data.len() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use sw_guest_protocol::wire::{CasApplyFile, CasApplyReq, CasDeleteEntry};

    fn temp_home(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("sw-guestd-cas-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("work")).unwrap();
        dir
    }

    fn sha(data: &[u8]) -> String {
        hex_digest(&sha256::digest(data))
    }

    #[test]
    fn incremental_sync_zero_writes_on_repeat_and_single_chunk_on_edit() {
        let base = temp_home("incremental");
        let home = base.to_str().unwrap();

        let a_bytes = b"alpha content".to_vec();
        let b_bytes = b"beta content".to_vec();
        let a_sha = sha(&a_bytes);
        let b_sha = sha(&b_bytes);

        let miss = missing(
            home,
            &CasMissingReq {
                root: "work".into(),
                digests: vec![a_sha.clone(), b_sha.clone()],
            },
        )
        .unwrap();
        assert_eq!(miss.missing, vec![a_sha.clone(), b_sha.clone()]);

        for (digest, bytes) in [(&a_sha, &a_bytes), (&b_sha, &b_bytes)] {
            let p = put(
                home,
                &CasPutReq {
                    root: "work".into(),
                    digest: digest.clone(),
                    data_b64: b64::encode(bytes),
                },
            )
            .unwrap();
            assert!(p.stored);
        }

        // First apply writes both files
        let first = apply(
            home,
            &CasApplyReq {
                root: "work".into(),
                files: vec![
                    CasApplyFile {
                        path: "a.txt".into(),
                        size: a_bytes.len() as u64,
                        mode: 0o644,
                        sha256: a_sha.clone(),
                        chunks: vec![a_sha.clone()],
                        base_sha256: None,
                    },
                    CasApplyFile {
                        path: "sub/b.txt".into(),
                        size: b_bytes.len() as u64,
                        mode: 0o640,
                        sha256: b_sha.clone(),
                        chunks: vec![b_sha.clone()],
                        base_sha256: None,
                    },
                ],
                deletes: vec![],
                conflict_policy: "fail".into(),
            },
        )
        .unwrap();
        assert!(first.applied);
        assert_eq!((first.written, first.unchanged), (2, 0));

        // Repeat unchanged sync: 0 missing chunks, 0 files written!
        let miss2 = missing(
            home,
            &CasMissingReq {
                root: "work".into(),
                digests: vec![a_sha.clone(), b_sha.clone()],
            },
        )
        .unwrap();
        assert!(miss2.missing.is_empty());

        let repeat = apply(
            home,
            &CasApplyReq {
                root: "work".into(),
                files: vec![
                    CasApplyFile {
                        path: "a.txt".into(),
                        size: a_bytes.len() as u64,
                        mode: 0o644,
                        sha256: a_sha.clone(),
                        chunks: vec![a_sha.clone()],
                        base_sha256: Some(a_sha.clone()),
                    },
                    CasApplyFile {
                        path: "sub/b.txt".into(),
                        size: b_bytes.len() as u64,
                        mode: 0o640,
                        sha256: b_sha.clone(),
                        chunks: vec![b_sha.clone()],
                        base_sha256: Some(b_sha.clone()),
                    },
                ],
                deletes: vec![],
                conflict_policy: "fail".into(),
            },
        )
        .unwrap();
        assert!(repeat.applied);
        assert_eq!((repeat.written, repeat.unchanged), (0, 2));

        // Edit only b.txt: only 1 missing chunk, 1 written, 1 unchanged
        let b2_bytes = b"beta updated!".to_vec();
        let b2_sha = sha(&b2_bytes);
        let miss3 = missing(
            home,
            &CasMissingReq {
                root: "work".into(),
                digests: vec![a_sha.clone(), b2_sha.clone()],
            },
        )
        .unwrap();
        assert_eq!(miss3.missing, vec![b2_sha.clone()]);
        put(
            home,
            &CasPutReq {
                root: "work".into(),
                digest: b2_sha.clone(),
                data_b64: b64::encode(&b2_bytes),
            },
        )
        .unwrap();

        let edited = apply(
            home,
            &CasApplyReq {
                root: "work".into(),
                files: vec![
                    CasApplyFile {
                        path: "a.txt".into(),
                        size: a_bytes.len() as u64,
                        mode: 0o644,
                        sha256: a_sha.clone(),
                        chunks: vec![a_sha.clone()],
                        base_sha256: Some(a_sha.clone()),
                    },
                    CasApplyFile {
                        path: "sub/b.txt".into(),
                        size: b2_bytes.len() as u64,
                        mode: 0o640,
                        sha256: b2_sha.clone(),
                        chunks: vec![b2_sha.clone()],
                        base_sha256: Some(b_sha.clone()),
                    },
                ],
                deletes: vec![],
                conflict_policy: "fail".into(),
            },
        )
        .unwrap();
        assert!(edited.applied);
        assert_eq!((edited.written, edited.unchanged), (1, 1));
        assert_eq!(
            std::fs::read(base.join("work/sub/b.txt")).unwrap(),
            b2_bytes
        );

        let m = manifest(
            home,
            &CasManifestReq {
                root: "work".into(),
                max_entries: 100,
                chunk_size: CAS_CHUNK_BYTES as u32,
            },
        )
        .unwrap();
        assert_eq!(m.entries.len(), 2);
        assert_eq!(m.entries[0].path, "a.txt");
        assert_eq!(m.entries[1].path, "sub/b.txt");
        assert_eq!(m.entries[1].sha256, b2_sha);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn detects_three_way_conflicts_safe_deletes_and_case_collisions() {
        let base = temp_home("conflicts");
        let home = base.to_str().unwrap();

        std::fs::write(base.join("work/doc.txt"), b"target-edit").unwrap();
        std::fs::write(base.join("work/keep.txt"), b"changed-on-target").unwrap();
        std::fs::write(base.join("work/gone.txt"), b"base-gone").unwrap();

        let incoming = b"source-edit".to_vec();
        let incoming_sha = sha(&incoming);
        put(
            home,
            &CasPutReq {
                root: "work".into(),
                digest: incoming_sha.clone(),
                data_b64: b64::encode(&incoming),
            },
        )
        .unwrap();

        // Fail policy refuses both modified target and modified delete without touching disk
        let failed = apply(
            home,
            &CasApplyReq {
                root: "work".into(),
                files: vec![CasApplyFile {
                    path: "doc.txt".into(),
                    size: incoming.len() as u64,
                    mode: 0o644,
                    sha256: incoming_sha.clone(),
                    chunks: vec![incoming_sha.clone()],
                    base_sha256: Some(sha(b"original")),
                }],
                deletes: vec![
                    CasDeleteEntry {
                        path: "keep.txt".into(),
                        base_sha256: sha(b"original-keep"),
                    },
                    CasDeleteEntry {
                        path: "gone.txt".into(),
                        base_sha256: sha(b"base-gone"),
                    },
                ],
                conflict_policy: "fail".into(),
            },
        )
        .unwrap();
        assert!(!failed.applied);
        assert_eq!(failed.written, 0);
        assert_eq!(failed.deleted, 0);
        assert_eq!(failed.conflicts.len(), 2);
        assert_eq!(
            std::fs::read(base.join("work/doc.txt")).unwrap(),
            b"target-edit"
        );
        assert!(base.join("work/gone.txt").exists());

        // keep_both preserves target doc.txt, writes conflict copy, deletes verified gone.txt, skips modified keep.txt
        let kept = apply(
            home,
            &CasApplyReq {
                root: "work".into(),
                files: vec![CasApplyFile {
                    path: "doc.txt".into(),
                    size: incoming.len() as u64,
                    mode: 0o644,
                    sha256: incoming_sha.clone(),
                    chunks: vec![incoming_sha.clone()],
                    base_sha256: Some(sha(b"original")),
                }],
                deletes: vec![
                    CasDeleteEntry {
                        path: "keep.txt".into(),
                        base_sha256: sha(b"original-keep"),
                    },
                    CasDeleteEntry {
                        path: "gone.txt".into(),
                        base_sha256: sha(b"base-gone"),
                    },
                ],
                conflict_policy: "keep_both".into(),
            },
        )
        .unwrap();
        assert!(kept.applied);
        assert_eq!(kept.written, 1);
        assert_eq!(kept.deleted, 1);
        assert_eq!(
            std::fs::read(base.join("work/doc.txt")).unwrap(),
            b"target-edit"
        );
        let conflict_file = format!("work/doc.txt.sw-conflict-{}", &incoming_sha[..8]);
        assert_eq!(std::fs::read(base.join(&conflict_file)).unwrap(), incoming);
        assert!(base.join("work/keep.txt").exists());
        assert!(!base.join("work/gone.txt").exists());

        // H9: User edits the conflict copy; repeating keep_both sync must NOT overwrite the edit
        std::fs::write(base.join(&conflict_file), b"user-edited-conflict-copy").unwrap();
        let kept_again = apply(
            home,
            &CasApplyReq {
                root: "work".into(),
                files: vec![CasApplyFile {
                    path: "doc.txt".into(),
                    size: incoming.len() as u64,
                    mode: 0o644,
                    sha256: incoming_sha.clone(),
                    chunks: vec![incoming_sha.clone()],
                    base_sha256: Some(sha(b"original")),
                }],
                deletes: vec![],
                conflict_policy: "keep_both".into(),
            },
        )
        .unwrap();
        assert!(kept_again.applied);
        assert_eq!(kept_again.written, 1);
        assert_eq!(
            std::fs::read(base.join(&conflict_file)).unwrap(),
            b"user-edited-conflict-copy"
        );
        assert_eq!(
            std::fs::read(base.join(format!("{conflict_file}-1"))).unwrap(),
            incoming
        );

        // M1: Case-folded directory prefix collision (FOO vs foo/bar) is refused
        let dir_collision = apply(
            home,
            &CasApplyReq {
                root: "work".into(),
                files: vec![
                    CasApplyFile {
                        path: "FOO".into(),
                        size: 0,
                        mode: 0o644,
                        sha256: sha(b""),
                        chunks: vec![],
                        base_sha256: None,
                    },
                    CasApplyFile {
                        path: "foo/bar".into(),
                        size: 0,
                        mode: 0o644,
                        sha256: sha(b""),
                        chunks: vec![],
                        base_sha256: None,
                    },
                ],
                deletes: vec![],
                conflict_policy: "overwrite".into(),
            },
        )
        .unwrap_err();
        assert_eq!(dir_collision.code, "invalid_params");

        // Case collision in cas.apply is refused before any mutation
        let collision = apply(
            home,
            &CasApplyReq {
                root: "work".into(),
                files: vec![
                    CasApplyFile {
                        path: "Readme.md".into(),
                        size: 0,
                        mode: 0o644,
                        sha256: sha(b""),
                        chunks: vec![],
                        base_sha256: None,
                    },
                    CasApplyFile {
                        path: "readme.md".into(),
                        size: 0,
                        mode: 0o644,
                        sha256: sha(b""),
                        chunks: vec![],
                        base_sha256: None,
                    },
                ],
                deletes: vec![],
                conflict_policy: "overwrite".into(),
            },
        )
        .unwrap_err();
        assert_eq!(collision.code, "case_collision");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn eviction_skips_shard_rescans_when_under_budget_and_evicts_when_over() {
        let base = temp_home("evict-tracked");
        let home = base.to_str().unwrap();
        let store = open_cas_store(home).unwrap();
        let id = store_id(&store).unwrap();

        // First put performs one initial shard scan to seed the tracked total.
        // Subsequent puts under the budget must NOT walk all shard directories.
        let c1 = vec![b'1'; 100];
        let c2 = vec![b'2'; 100];
        let c3 = vec![b'3'; 100];
        let c4 = vec![b'4'; 150];
        let budget = 350u64;

        for chunk in [&c1, &c2, &c3] {
            let d = sha(chunk);
            put_with_budget(
                home,
                &CasPutReq {
                    root: "work".into(),
                    digest: d,
                    data_b64: b64::encode(chunk),
                },
                budget,
            )
            .unwrap();
        }
        assert_eq!(
            scan_count_for_test(id),
            1,
            "only the first put should scan shards while cumulative size <= budget"
        );

        // Exceeding budget (300 + 150 = 450 > 350) triggers eviction and resets tracked total.
        let d4 = sha(&c4);
        put_with_budget(
            home,
            &CasPutReq {
                root: "work".into(),
                digest: d4.clone(),
                data_b64: b64::encode(&c4),
            },
            budget,
        )
        .unwrap();
        assert_eq!(
            scan_count_for_test(id),
            2,
            "exceeding budget should trigger exactly one eviction scan"
        );
        let tracked = get_tracked_for_test(id).expect("tracked total must be recorded");
        assert!(tracked <= budget, "tracked {tracked} > budget {budget}");
        // Newly written chunk is always kept.
        let shard = open_shard(&store, &d4, false).unwrap().unwrap();
        assert!(fsys::lstat_at(&shard, &d4).is_ok());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn concurrent_puts_serialise_accounting_and_respect_budget() {
        let base = temp_home("evict-concurrent");
        let home = base.to_str().unwrap();
        let store = open_cas_store(home).unwrap();
        let id = store_id(&store).unwrap();
        let budget = 500u64;

        let handles: Vec<_> = (0u8..12)
            .map(|i| {
                let home = home.to_owned();
                std::thread::spawn(move || {
                    let chunk = vec![i; 100];
                    let d = sha(&chunk);
                    put_with_budget(
                        &home,
                        &CasPutReq {
                            root: "work".into(),
                            digest: d,
                            data_b64: b64::encode(&chunk),
                        },
                        budget,
                    )
                    .unwrap();
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let tracked = get_tracked_for_test(id).expect("tracked total must be recorded");
        assert!(tracked <= budget, "tracked {tracked} > budget {budget}");
        let on_disk = evict_cas_over_budget(&store, "", u64::MAX, &mut HashMap::new()).unwrap();
        assert_eq!(
            on_disk, tracked,
            "tracked bytes must match actual bytes on disk after concurrent puts"
        );
        assert!(on_disk <= budget, "on_disk {on_disk} > budget {budget}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn manifest_single_chunk_exact_boundary_matches_whole_file_digest() {
        let base = temp_home("single-chunk");
        let home = base.to_str().unwrap();
        let small = b"short".to_vec();
        let exact = vec![b'x'; 4096];
        let multi = vec![b'y'; 4097];
        std::fs::write(base.join("work/small.bin"), &small).unwrap();
        std::fs::write(base.join("work/exact.bin"), &exact).unwrap();
        std::fs::write(base.join("work/multi.bin"), &multi).unwrap();

        let resp = manifest(
            home,
            &CasManifestReq {
                root: "work".into(),
                max_entries: 100,
                chunk_size: 4096,
            },
        )
        .unwrap();
        assert_eq!(resp.entries.len(), 3);
        let by_path: HashMap<_, _> = resp.entries.iter().map(|e| (e.path.as_str(), e)).collect();
        assert_eq!(by_path["small.bin"].sha256, sha(&small));
        assert_eq!(by_path["small.bin"].chunks, vec![sha(&small)]);
        assert_eq!(by_path["exact.bin"].sha256, sha(&exact));
        assert_eq!(by_path["exact.bin"].chunks, vec![sha(&exact)]);
        assert_eq!(by_path["multi.bin"].sha256, sha(&multi));
        assert_eq!(by_path["multi.bin"].chunks.len(), 2);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn missing_protects_hot_older_chunk_from_eviction() {
        let base = temp_home("evict-hot");
        let home = base.to_str().unwrap();
        let store = open_cas_store(home).unwrap();
        let budget = 260u64;

        let a = vec![b'a'; 100];
        let b = vec![b'b'; 100];
        let c = vec![b'c'; 150];
        let da = sha(&a);
        let db = sha(&b);
        let dc = sha(&c);

        for (d, bytes) in [(&da, &a), (&db, &b)] {
            put_with_budget(
                home,
                &CasPutReq {
                    root: "work".into(),
                    digest: d.clone(),
                    data_b64: b64::encode(bytes),
                },
                budget,
            )
            .unwrap();
        }
        // Make chunk A appear much older on disk than chunk B.
        let shard_a = open_shard(&store, &da, false).unwrap().unwrap();
        let file_a = File::from(fsys::open_regular(&shard_a, &da).unwrap().unwrap().0);
        file_a
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(100))
            .unwrap();
        let shard_b = open_shard(&store, &db, false).unwrap().unwrap();
        let file_b = File::from(fsys::open_regular(&shard_b, &db).unwrap().unwrap().0);
        file_b
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(2000))
            .unwrap();

        // Confirm chunk A exists via `missing`: this must protect A over unreferenced B.
        let miss = missing(
            home,
            &CasMissingReq {
                root: "work".into(),
                digests: vec![da.clone()],
            },
        )
        .unwrap();
        assert!(miss.missing.is_empty());

        // Put C (150 bytes): total 350 > budget 260, so one old chunk must be evicted.
        // B must be evicted while hot chunk A and new chunk C remain present.
        put_with_budget(
            home,
            &CasPutReq {
                root: "work".into(),
                digest: dc.clone(),
                data_b64: b64::encode(&c),
            },
            budget,
        )
        .unwrap();

        assert!(
            fsys::lstat_at(&shard_a, &da).is_ok(),
            "older chunk confirmed by missing must NOT be evicted"
        );
        let shard_c = open_shard(&store, &dc, false).unwrap().unwrap();
        assert!(fsys::lstat_at(&shard_c, &dc).is_ok());
        assert!(
            fsys::lstat_at(&shard_b, &db).is_err(),
            "unreferenced chunk B should have been evicted to fit budget"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn pre_rename_conflict_check_bypasses_poisoned_stat_cache() {
        let base = temp_home("poisoned-cache");
        let home = base.to_str().unwrap();
        let target = base.join("work/file.txt");
        let original = b"live-content".to_vec();
        std::fs::write(&target, &original).unwrap();
        let root = path_guard::open_root(home, "work").unwrap();
        let (_, st) = fsys::open_regular(root.fd(), "file.txt").unwrap().unwrap();
        let future_now = st.mtime_ns.max(st.ctime_ns) + 10_000_000_000;
        let poisoned = sha(b"stale-cached");
        fs_stat_cache::store_whole_at(st, poisoned.clone(), future_now);

        // Even with a poisoned cache entry present, uncached check must rehash live bytes.
        let entry = crate::fs_cas_apply::inspect_live_regular(&root, "file.txt", false).unwrap();
        match entry {
            crate::fs_cas_apply::LiveEntry::Regular { sha256, .. } => {
                assert_eq!(sha256, sha(&original));
                assert_ne!(sha256, poisoned);
            }
            _ => panic!("expected regular entry"),
        }
        fs_stat_cache::invalidate_read_meta(st);
        let _ = std::fs::remove_dir_all(&base);
    }
}
