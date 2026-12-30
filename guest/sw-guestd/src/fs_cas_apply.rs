//! Atomic 3-way conflict-checked tree application for `cas.apply` in the workspace worker.

use crate::fs_cas::{check_case_collisions, next_temp_name, open_cas_store, open_shard};
use crate::fs_stat_cache;
use crate::fs_transfer::{
    hash_file, hex_digest, is_hex64, open_parent_nofollow, open_parent_nofollow_track,
    split_transfer_path, sync_dir,
};
use crate::fsys;
use crate::path_guard::{self, Root, io_problem, problem};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use sw_guest_protocol::sha256::Sha256;
use sw_guest_protocol::wire::{
    CasApplyFile, CasApplyReq, CasApplyResp, CasConflict, CasDeleteEntry, Problem,
};

enum FileAction {
    Unchanged,
    Write { conflict_copy: bool },
}

fn validate_apply_inputs(req: &CasApplyReq) -> Result<(), Problem> {
    if !matches!(
        req.conflict_policy.as_str(),
        "fail" | "overwrite" | "keep_both"
    ) {
        return Err(problem(
            "invalid_params",
            "conflict_policy must be `fail`, `overwrite`, or `keep_both`",
        ));
    }
    let mut all_paths: BTreeMap<String, ()> = BTreeMap::new();
    let mut dirs: HashSet<String> = HashSet::new();
    for file in &req.files {
        let parts = split_transfer_path(&file.path)?;
        let canonical = parts.join("/");
        if !is_hex64(&file.sha256) {
            return Err(problem("invalid_params", "file sha256 must be 64 hex"));
        }
        if let Some(base) = &file.base_sha256
            && !is_hex64(base)
        {
            return Err(problem("invalid_params", "base_sha256 must be 64 hex"));
        }
        if file.mode & 0o6000 != 0 {
            return Err(problem("unsafe_mode", "set-id bits are refused"));
        }
        for digest in &file.chunks {
            if !is_hex64(digest) {
                return Err(problem("invalid_params", "chunk digest must be 64 hex"));
            }
        }
        if all_paths.insert(canonical.clone(), ()).is_some() {
            return Err(problem(
                "invalid_params",
                format!("duplicate path {canonical:?} in cas.apply"),
            ));
        }
        for i in 1..parts.len() {
            dirs.insert(parts[..i].join("/").to_lowercase());
        }
    }
    for del in &req.deletes {
        let parts = split_transfer_path(&del.path)?;
        let canonical = parts.join("/");
        if !is_hex64(&del.base_sha256) {
            return Err(problem(
                "invalid_params",
                "delete base_sha256 must be 64 hex",
            ));
        }
        if all_paths.insert(canonical.clone(), ()).is_some() {
            return Err(problem(
                "invalid_params",
                format!("duplicate or conflicting path {canonical:?} in cas.apply"),
            ));
        }
        for i in 1..parts.len() {
            dirs.insert(parts[..i].join("/").to_lowercase());
        }
    }
    for path in all_paths.keys() {
        if dirs.contains(&path.to_lowercase()) {
            return Err(problem(
                "invalid_params",
                format!("path {path:?} collides with a parent directory"),
            ));
        }
    }
    check_case_collisions(all_paths.keys().map(String::as_str))
}

pub(crate) enum LiveEntry {
    Missing,
    Regular { sha256: String, mode: u32 },
    Other(&'static str),
}

pub(crate) fn inspect_live_regular(
    root: &Root,
    path: &str,
    use_cache: bool,
) -> Result<LiveEntry, Problem> {
    let parts = split_transfer_path(path)?;
    let (parent, name) = match open_parent_nofollow(root, &parts, path, false) {
        Ok(pair) => pair,
        Err(err) if err.code == "not_found" => return Ok(LiveEntry::Missing),
        Err(err) => return Err(err),
    };
    let stat = match fsys::lstat_at(&parent, &name) {
        Ok(st) => st,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(LiveEntry::Missing),
        Err(e) => return Err(io_problem(&e, path)),
    };
    if !stat.is_file() {
        return Ok(LiveEntry::Other(stat.kind()));
    }
    if use_cache && let Some(sha256) = fs_stat_cache::lookup_whole(stat) {
        return Ok(LiveEntry::Regular {
            sha256,
            mode: stat.permissions() & 0o777,
        });
    }
    let (fd, opened_stat) =
        match fsys::open_regular(&parent, &name).map_err(|e| io_problem(&e, path))? {
            Ok(pair) => pair,
            Err(other) => return Ok(LiveEntry::Other(other.kind())),
        };
    let mut file = File::from(fd);
    let (size, sha256) = hash_file(&mut file, path)?;
    if size == opened_stat.size
        && let Ok(post_stat) = fsys::fstat(&file)
        && fs_stat_cache::same_identity(opened_stat, post_stat)
    {
        fs_stat_cache::store_whole(post_stat, sha256.clone());
    }
    Ok(LiveEntry::Regular {
        sha256,
        mode: opened_stat.permissions() & 0o777,
    })
}

fn ensure_chunks_present(store: &OwnedFd, file: &CasApplyFile) -> Result<(), Problem> {
    for digest in &file.chunks {
        let present = match open_shard(store, digest, false)? {
            Some(shard_fd) => fsys::lstat_at(&shard_fd, digest)
                .map(|st| st.is_file())
                .unwrap_or(false),
            None => false,
        };
        if !present {
            return Err(problem(
                "missing_chunk",
                format!("chunk {digest} is not in the guest CAS cache"),
            ));
        }
    }
    Ok(())
}

fn select_conflict_copy_name(
    parent: &OwnedFd,
    raw_name: &str,
    expected_sha256: &str,
    path: &str,
) -> Result<Option<String>, Problem> {
    let base = format!("{raw_name}.sw-conflict-{}", &expected_sha256[..8]);
    for attempt in 0u32..100 {
        let candidate = if attempt == 0 {
            base.clone()
        } else {
            format!("{base}-{attempt}")
        };
        match fsys::lstat_at(parent, &candidate) {
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(Some(candidate)),
            Err(e) => return Err(io_problem(&e, path)),
            Ok(existing) if existing.is_file() => {
                if let Ok(Ok((fd, _))) = fsys::open_regular(parent, &candidate) {
                    let mut file = File::from(fd);
                    if hash_file(&mut file, path)
                        .map(|(_, sha)| sha == expected_sha256)
                        .unwrap_or(false)
                    {
                        // Existing conflict copy already holds the exact payload; reuse it.
                        return Ok(None);
                    }
                }
            }
            Ok(_) => {}
        }
    }
    Err(problem(
        "conflict",
        format!("{path}: no free conflict copy filename available"),
    ))
}

fn parent_key(parts: &[String]) -> String {
    if parts.len() <= 1 {
        String::new()
    } else {
        parts[..parts.len() - 1].join("/")
    }
}

const MAX_OPEN_DIRTY_DIRS: usize = 64;

#[derive(Default)]
struct DirtyDirs {
    dirs: HashMap<(u64, u64), (String, OwnedFd)>,
}

impl DirtyDirs {
    fn mark(&mut self, label: String, fd: OwnedFd) -> Result<(), Problem> {
        let dir_id = fsys::fstat(&fd)
            .map(|st| st.id)
            .map_err(|e| io_problem(&e, &label))?;
        if self.dirs.contains_key(&dir_id) {
            return Ok(());
        }
        if self.dirs.len() >= MAX_OPEN_DIRTY_DIRS {
            self.flush()?;
        }
        self.dirs.insert(dir_id, (label, fd));
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Problem> {
        let mut first_err: Option<Problem> = None;
        for (_, (dir_label, fd)) in self.dirs.drain() {
            let label = if dir_label.is_empty() {
                "."
            } else {
                dir_label.as_str()
            };
            if let Err(err) = sync_dir(&fd, label)
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

fn assemble_file(
    root: &Root,
    store: &OwnedFd,
    spec: &CasApplyFile,
    conflict_copy: bool,
    overwrite: bool,
    dirty_dirs: &mut DirtyDirs,
) -> Result<bool, Problem> {
    let parts = split_transfer_path(&spec.path)?;
    let mut mark_ancestor = |label: String, fd: OwnedFd| dirty_dirs.mark(label, fd);
    let (parent, raw_name) =
        open_parent_nofollow_track(root, &parts, &spec.path, true, Some(&mut mark_ancestor))?;
    let parent_dup = parent.try_clone().map_err(|e| io_problem(&e, &spec.path))?;
    dirty_dirs.mark(parent_key(&parts), parent_dup)?;
    let target_name = if conflict_copy {
        match select_conflict_copy_name(&parent, &raw_name, &spec.sha256, &spec.path)? {
            Some(name) => name,
            None => return Ok(false),
        }
    } else {
        raw_name
    };
    if let Ok(existing) = fsys::lstat_at(&parent, &target_name)
        && !existing.is_file()
    {
        return Err(problem(
            "not_regular",
            format!("target {target_name:?} is a {}", existing.kind()),
        ));
    }
    let temp = next_temp_name();
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
    let fd = fsys::openat(&parent, &temp, flags, 0o600).map_err(|e| io_problem(&e, &spec.path))?;
    let mut out = File::from(fd);
    let single_chunk = spec.chunks.len() == 1;
    let mut whole = (!single_chunk).then(Sha256::new);
    let mut total_size = 0u64;
    let mut buf = vec![0u8; 64 * 1024];

    for digest in &spec.chunks {
        let Some(shard_fd) = open_shard(store, digest, false)? else {
            drop(out);
            let _ = fsys::unlinkat(&parent, &temp);
            return Err(problem("missing_chunk", format!("chunk {digest} missing")));
        };
        let (chunk_fd, _) =
            match fsys::open_regular(&shard_fd, digest).map_err(|e| io_problem(&e, digest))? {
                Ok(pair) => pair,
                Err(_) => {
                    drop(out);
                    let _ = fsys::unlinkat(&parent, &temp);
                    return Err(problem("missing_chunk", format!("chunk {digest} invalid")));
                }
            };
        let mut chunk_file = File::from(chunk_fd);
        // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
        let mut chunk_hasher = Sha256::new();
        loop {
            let n = chunk_file.read(&mut buf).map_err(|e| {
                let _ = fsys::unlinkat(&parent, &temp);
                io_problem(&e, digest)
            })?;
            if n == 0 {
                break;
            }
            chunk_hasher.update(&buf[..n]);
            if let Some(h) = whole.as_mut() {
                h.update(&buf[..n]);
            }
            total_size = total_size.saturating_add(n as u64);
            if let Err(e) = out.write_all(&buf[..n]) {
                drop(out);
                let _ = fsys::unlinkat(&parent, &temp);
                return Err(io_problem(&e, &spec.path));
            }
        }
        if hex_digest(&chunk_hasher.finish()) != *digest {
            drop(out);
            let _ = fsys::unlinkat(&parent, &temp);
            return Err(problem(
                "digest_mismatch",
                format!("corrupted CAS chunk {digest}"),
            ));
        }
    }

    let whole_hex = match whole {
        Some(h) => hex_digest(&h.finish()),
        None => spec.chunks[0].clone(),
    };
    if total_size != spec.size || whole_hex != spec.sha256 {
        drop(out);
        let _ = fsys::unlinkat(&parent, &temp);
        return Err(problem(
            "digest_mismatch",
            format!("{}: assembled file digest or size mismatch", spec.path),
        ));
    }
    let final_mode = match spec.mode & 0o777 {
        0 => 0o644,
        m => m,
    };
    if let Err(e) = out
        .set_permissions(std::fs::Permissions::from_mode(final_mode))
        .and_then(|()| out.sync_all())
    {
        drop(out);
        let _ = fsys::unlinkat(&parent, &temp);
        return Err(io_problem(&e, &spec.path));
    }
    drop(out);
    // Re-check destination right before atomic rename WITHOUT consulting the stat cache so an
    // external edit racing during chunk assembly is never silently overwritten.
    if !overwrite && !conflict_copy {
        let changed = match inspect_live_regular(root, &spec.path, false)? {
            LiveEntry::Missing => false,
            LiveEntry::Other(_) => true,
            LiveEntry::Regular { sha256, .. } => match &spec.base_sha256 {
                None => sha256 != spec.sha256,
                Some(base) => sha256 != *base && sha256 != spec.sha256,
            },
        };
        if changed {
            let _ = fsys::unlinkat(&parent, &temp);
            return Err(problem(
                "conflict",
                format!("{}: target changed before publication", spec.path),
            ));
        }
    }
    if let Err(e) = fsys::renameat(&parent, &temp, &target_name) {
        let _ = fsys::unlinkat(&parent, &temp);
        return Err(io_problem(&e, &spec.path));
    }
    dirty_dirs.mark(parent_key(&parts), parent)?;
    Ok(true)
}

fn delete_verified(
    root: &Root,
    del: &CasDeleteEntry,
    overwrite: bool,
    dirty_dirs: &mut DirtyDirs,
) -> Result<bool, Problem> {
    let parts = split_transfer_path(&del.path)?;
    let (parent, name) = match open_parent_nofollow(root, &parts, &del.path, false) {
        Ok(pair) => pair,
        Err(err) if err.code == "not_found" => return Ok(false),
        Err(err) => return Err(err),
    };
    let stat = match fsys::lstat_at(&parent, &name) {
        Ok(st) => st,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(false),
        Err(e) => return Err(io_problem(&e, &del.path)),
    };
    if !stat.is_file() {
        return Err(problem(
            "not_regular",
            format!("{}: refusing to delete {}", del.path, stat.kind()),
        ));
    }
    if !overwrite {
        let (fd, _) =
            match fsys::open_regular(&parent, &name).map_err(|e| io_problem(&e, &del.path))? {
                Ok(pair) => pair,
                Err(other) => {
                    return Err(problem(
                        "not_regular",
                        format!("{}: changed into {}", del.path, other.kind()),
                    ));
                }
            };
        let mut file = File::from(fd);
        let (_, live_sha) = hash_file(&mut file, &del.path)?;
        if live_sha != del.base_sha256 {
            return Err(problem(
                "conflict",
                format!("{}: target changed before deletion", del.path),
            ));
        }
    }
    fsys::unlinkat(&parent, &name).map_err(|e| io_problem(&e, &del.path))?;
    dirty_dirs.mark(parent_key(&parts), parent)?;
    Ok(true)
}

fn lock_apply_root(store: &OwnedFd, root: &Root) -> Result<File, Problem> {
    let canonical = std::fs::canonicalize(root.path())
        .ok()
        .and_then(|p| p.to_str().map(str::to_owned))
        .unwrap_or_else(|| root.path().to_owned());
    let lock_hash = hex_digest(&sw_guest_protocol::sha256::digest(canonical.as_bytes()));
    let lock_name = format!(".apply-lock-{}", &lock_hash[..16]);
    let flags = libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW;
    let fd =
        fsys::openat(store, &lock_name, flags, 0o600).map_err(|e| io_problem(&e, &lock_name))?;
    let file = File::from(fd);
    file.lock().map_err(|e| io_problem(&e, &lock_name))?;
    Ok(file)
}

pub(crate) fn apply(home: &str, req: &CasApplyReq) -> Result<CasApplyResp, Problem> {
    validate_apply_inputs(req)?;
    let root = path_guard::open_root(home, &req.root)?;
    let store = open_cas_store(home)?;
    let _apply_lock = lock_apply_root(&store, &root)?;
    let overwrite = req.conflict_policy == "overwrite";
    let keep_both = req.conflict_policy == "keep_both";

    let mut actions = Vec::with_capacity(req.files.len());
    let mut conflicts = Vec::new();
    let mut unchanged = 0u32;

    for file in &req.files {
        let desired_mode = match file.mode & 0o777 {
            0 => 0o644,
            m => m,
        };
        match inspect_live_regular(&root, &file.path, true)? {
            LiveEntry::Missing => {
                ensure_chunks_present(&store, file)?;
                actions.push(FileAction::Write {
                    conflict_copy: false,
                });
            }
            LiveEntry::Other(kind) => {
                conflicts.push(CasConflict {
                    path: file.path.clone(),
                    reason: format!("not_regular:{kind}"),
                    target_sha256: None,
                });
                actions.push(FileAction::Unchanged);
            }
            LiveEntry::Regular {
                sha256: live_sha,
                mode: live_mode,
            } => {
                if live_sha == file.sha256 && live_mode == desired_mode {
                    unchanged = unchanged.saturating_add(1);
                    actions.push(FileAction::Unchanged);
                    continue;
                }
                let is_conflict = if overwrite {
                    false
                } else {
                    match &file.base_sha256 {
                        None => true,
                        Some(base) => *base != live_sha,
                    }
                };
                if is_conflict {
                    let reason = if file.base_sha256.is_none() {
                        "target_exists"
                    } else {
                        "target_modified"
                    };
                    conflicts.push(CasConflict {
                        path: file.path.clone(),
                        reason: reason.to_owned(),
                        target_sha256: Some(live_sha),
                    });
                    if keep_both {
                        ensure_chunks_present(&store, file)?;
                        actions.push(FileAction::Write {
                            conflict_copy: true,
                        });
                    } else {
                        actions.push(FileAction::Unchanged);
                    }
                } else {
                    ensure_chunks_present(&store, file)?;
                    actions.push(FileAction::Write {
                        conflict_copy: false,
                    });
                }
            }
        }
    }

    let mut runnable_deletes = Vec::new();
    for del in &req.deletes {
        match inspect_live_regular(&root, &del.path, true)? {
            LiveEntry::Missing => {}
            LiveEntry::Other(kind) => {
                conflicts.push(CasConflict {
                    path: del.path.clone(),
                    reason: format!("delete_not_regular:{kind}"),
                    target_sha256: None,
                });
            }
            LiveEntry::Regular {
                sha256: live_sha, ..
            } => {
                if !overwrite && live_sha != del.base_sha256 {
                    conflicts.push(CasConflict {
                        path: del.path.clone(),
                        reason: "delete_modified".to_owned(),
                        target_sha256: Some(live_sha),
                    });
                } else {
                    runnable_deletes.push(del);
                }
            }
        }
    }

    if !conflicts.is_empty() && req.conflict_policy == "fail" {
        return Ok(CasApplyResp {
            applied: false,
            written: 0,
            unchanged,
            deleted: 0,
            conflicts,
        });
    }

    let mut dirty_dirs = DirtyDirs::default();
    let mut written = 0u32;
    let mut deleted = 0u32;
    let apply_res: Result<(), Problem> = (|| {
        for (file, action) in req.files.iter().zip(actions) {
            if let FileAction::Write { conflict_copy } = action
                && assemble_file(
                    &root,
                    &store,
                    file,
                    conflict_copy,
                    overwrite,
                    &mut dirty_dirs,
                )?
            {
                written = written.saturating_add(1);
            }
        }
        for del in runnable_deletes {
            if delete_verified(&root, del, overwrite, &mut dirty_dirs)? {
                deleted = deleted.saturating_add(1);
            }
        }
        Ok(())
    })();
    // Sync each touched parent directory (bounded to MAX_OPEN_DIRTY_DIRS open FDs at once),
    // even on partial error so completed atomic renames/deletes remain durable.
    let sync_res = dirty_dirs.flush();
    apply_res?;
    sync_res?;

    Ok(CasApplyResp {
        applied: true,
        written,
        unchanged,
        deleted,
        conflicts,
    })
}
