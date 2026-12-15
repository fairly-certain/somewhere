//! Protocol v2 content-addressed incremental tree sync (`cas.*`) in the workspace worker.
//!
//! Stores verified content-addressed chunks in a private `0700` cache under `<home>/.cache/sw-cas`
//! using descriptor-relative `O_NOFOLLOW` operations. Supports batched manifest hashing, missing
//! chunk probing, verified chunk insertion, and atomic 3-way conflict-checked tree application.

pub(crate) use crate::fs_cas_apply::apply;
use crate::fs_transfer::{hash_file, hex_digest, is_hex64, sync_dir};
use crate::fsys;
use crate::path_guard::{self, io_problem, problem};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use sw_guest_protocol::b64;
use sw_guest_protocol::sha256::{self, Sha256};
use sw_guest_protocol::wire::{
    CAS_CHUNK_BYTES, CasManifestEntry, CasManifestReq, CasManifestResp, CasMissingReq,
    CasMissingResp, CasPutReq, CasPutResp, MAX_CAS_PUT_BYTES, Problem,
};

const MAX_MANIFEST_ENTRIES: usize = 100_000;
const MIN_CHUNK_BYTES: usize = 4096;
const MAX_CAS_CACHE_BYTES: u64 = 512 << 20;
static CAS_TEMP_SERIAL: AtomicU64 = AtomicU64::new(0);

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

fn evict_cas_over_budget(store: &OwnedFd, keep: &str, budget: u64) -> Result<(), Problem> {
    let listing = match std::fs::read_dir(format!("/proc/self/fd/{}", store.as_raw_fd())) {
        Ok(l) => l,
        Err(_) => return Ok(()),
    };
    let mut entries: Vec<(i64, u64, String, String)> = Vec::new();
    let mut total = 0u64;
    for shard_entry in listing.flatten() {
        let Ok(shard_name) = shard_entry.file_name().into_string() else {
            continue;
        };
        if shard_name.len() != 2 || !shard_name.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
        let Ok(shard_fd) = fsys::openat(store, &shard_name, flags, 0) else {
            continue;
        };
        let Ok(objs) = std::fs::read_dir(format!("/proc/self/fd/{}", shard_fd.as_raw_fd())) else {
            continue;
        };
        for obj in objs.flatten() {
            let Ok(name) = obj.file_name().into_string() else {
                continue;
            };
            if !is_hex64(&name) {
                continue;
            }
            if let Ok(st) = fsys::lstat_at(&shard_fd, &name)
                && st.is_file()
            {
                total = total.saturating_add(st.size);
                entries.push((st.mtime_ms, st.size, shard_name.clone(), name));
            }
        }
    }
    if total <= budget {
        return Ok(());
    }
    entries.sort_by_key(|(mtime, _, _, _)| *mtime);
    for (_, size, shard_name, name) in entries {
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
            total = total.saturating_sub(size);
        }
    }
    Ok(())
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
) -> Result<(u64, String, Vec<String>), Problem> {
    let mut whole = Sha256::new();
    let mut chunks = Vec::new();
    let mut buf = vec![0u8; chunk_size];
    let mut total = 0u64;
    loop {
        let mut filled = 0usize;
        while filled < chunk_size {
            let n = file
                .read(&mut buf[filled..])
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
        whole.update(slice);
        chunks.push(hex_digest(&sha256::digest(slice)));
        total = total.saturating_add(filled as u64);
    }
    Ok((total, hex_digest(&whole.finish()), chunks))
}

struct ManifestWalk {
    chunk_size: usize,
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
            let (size, sha256, chunks) = hash_file_chunks(&mut file, &path, self.chunk_size)?;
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
            Some(shard_fd) => match fsys::open_regular(&shard_fd, digest) {
                Ok(Ok((fd, st))) if st.size <= MAX_CAS_PUT_BYTES as u64 => {
                    // Refresh mtime so chunks reused by the active wave stay at the newest end
                    // of LRU eviction while remaining missing chunks upload.
                    touch_chunk_mtime(&File::from(fd));
                    true
                }
                _ => false,
            },
            None => false,
        };
        if !present {
            missing.push(digest.clone());
        }
    }
    Ok(CasMissingResp { missing })
}

#[expect(
    clippy::disallowed_methods,
    reason = "guest-side LRU mtime refresh for reused CAS chunks has no daemon Clock"
)]
fn touch_chunk_mtime(file: &File) {
    let _ = file.set_modified(std::time::SystemTime::now());
}

pub(crate) fn put(home: &str, req: &CasPutReq) -> Result<CasPutResp, Problem> {
    put_with_budget(home, req, MAX_CAS_CACHE_BYTES)
}

fn put_with_budget(home: &str, req: &CasPutReq, budget: u64) -> Result<CasPutResp, Problem> {
    let _root = path_guard::open_root(home, &req.root)?;
    if !is_hex64(&req.digest) {
        return Err(problem(
            "invalid_params",
            "digest must be 64 lowercase hex characters",
        ));
    }
    let data = b64::decode(&req.data_b64)
        .ok_or_else(|| problem("invalid_params", "data_b64 is not valid base64"))?;
    if data.len() > MAX_CAS_PUT_BYTES {
        return Err(problem(
            "chunk_too_large",
            format!("chunk size {} exceeds {MAX_CAS_PUT_BYTES}", data.len()),
        ));
    }
    let actual = hex_digest(&sha256::digest(&data));
    if actual != req.digest {
        return Err(problem(
            "digest_mismatch",
            "chunk bytes do not match declared digest",
        ));
    }
    let store = open_cas_store(home)?;
    let Some(shard_fd) = open_shard(&store, &req.digest, true)? else {
        return Err(problem("io", "could not open CAS shard"));
    };
    if let Ok(Ok((fd, st))) = fsys::open_regular(&shard_fd, &req.digest) {
        let mut existing = File::from(fd);
        if st.size == data.len() as u64
            && hash_file(&mut existing, &req.digest)
                .map(|(_, h)| h == req.digest)
                .unwrap_or(false)
        {
            touch_chunk_mtime(&existing);
            return Ok(CasPutResp {
                stored: false,
                size: data.len() as u64,
            });
        }
    }
    let temp = next_temp_name();
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
    let fd = fsys::openat(&shard_fd, &temp, flags, 0o600).map_err(|e| io_problem(&e, &temp))?;
    let mut file = File::from(fd);
    if let Err(e) = file.write_all(&data).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fsys::unlinkat(&shard_fd, &temp);
        return Err(io_problem(&e, &req.digest));
    }
    drop(file);
    if let Err(e) = fsys::renameat(&shard_fd, &temp, &req.digest) {
        let _ = fsys::unlinkat(&shard_fd, &temp);
        return Err(io_problem(&e, &req.digest));
    }
    sync_dir(&shard_fd, &req.digest)?;
    evict_cas_over_budget(&store, &req.digest, budget)?;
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
}
