//! Conflict validation, tracked directory creation, atomic file writes, and rollback
//! for `fs_patch`.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use sw_compute::workspace_fs::{BeforeSnapshot, PatchProblem};

use crate::fs::sha256_tagged;

pub(crate) struct Original {
    pub(crate) data: Option<Vec<u8>>,
    pub(crate) mode: Option<u32>,
}

pub(crate) fn problem(
    code: &str,
    path: &str,
    index: usize,
    message: impl Into<String>,
) -> Box<PatchProblem> {
    Box::new(PatchProblem {
        code: code.to_owned(),
        message: message.into(),
        edit_index: Some(index as u64),
        path: Some(path.to_owned()),
        ..PatchProblem::default()
    })
}

pub(crate) fn check_path_conflicts(
    resolved_order: &[(String, PathBuf)],
) -> Result<(), Box<PatchProblem>> {
    for (i, (rel_a, abs_a)) in resolved_order.iter().enumerate() {
        for (j, (rel_b, abs_b)) in resolved_order.iter().enumerate() {
            if i != j && abs_b.starts_with(abs_a) {
                return Err(problem(
                    "invalid_edit",
                    rel_b,
                    j,
                    format!(
                        "path conflict: {rel_a} cannot be both a file target and parent directory of {rel_b}"
                    ),
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn check_no_symlink_chain(
    canonical_root: &Path,
    target: &Path,
    display_path: &str,
    index: usize,
) -> Result<(), Box<PatchProblem>> {
    let rel = target.strip_prefix(canonical_root).map_err(|_| {
        problem(
            "escape_refused",
            display_path,
            index,
            "path escapes enrolled root",
        )
    })?;
    let mut cur = canonical_root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(problem(
                    "escape_refused",
                    display_path,
                    index,
                    format!("{display_path} traverses or names a symbolic link"),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(problem("io", display_path, index, e.to_string())),
        }
    }
    Ok(())
}

pub(crate) fn check_existing_parents(
    canonical_root: &Path,
    target: &Path,
    display_path: &str,
    index: usize,
) -> Result<(), Box<PatchProblem>> {
    let Some(parent) = target.parent() else {
        return Ok(());
    };
    let rel = parent.strip_prefix(canonical_root).map_err(|_| {
        problem(
            "escape_refused",
            display_path,
            index,
            "parent escapes enrolled root",
        )
    })?;
    let mut cur = canonical_root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(problem(
                    "escape_refused",
                    display_path,
                    index,
                    format!("parent component of {display_path} is a symbolic link"),
                ));
            }
            Ok(_) => {
                return Err(problem(
                    "not_regular",
                    display_path,
                    index,
                    format!(
                        "parent component of {display_path} already exists and is not a directory"
                    ),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(problem("io", display_path, index, e.to_string())),
        }
    }
    Ok(())
}

pub(crate) fn create_dirs_tracked(
    canonical_root: &Path,
    dir: &Path,
    created: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let rel = dir
        .strip_prefix(canonical_root)
        .map_err(|_| format!("{} escapes enrolled root", dir.display()))?;
    let mut cur = canonical_root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(_) => {
                return Err(format!("{} exists and is not a directory", cur.display()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&cur).map_err(|ce| format!("{}: {ce}", cur.display()))?;
                created.push(cur.clone());
            }
            Err(e) => return Err(format!("{}: {e}", cur.display())),
        }
    }
    Ok(())
}

pub(crate) fn rollback_changes(
    committed: &[(&PathBuf, &Original)],
    created_dirs: &[PathBuf],
    fsync: bool,
) -> Vec<String> {
    let mut errors = Vec::new();
    for (abs, orig) in committed.iter().rev() {
        match &orig.data {
            Some(bytes) => {
                if let Err(e) = write_atomic(abs, bytes, orig.mode, fsync) {
                    errors.push(format!("restore {}: {e}", abs.display()));
                }
            }
            None => match std::fs::remove_file(abs) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => errors.push(format!("remove {}: {e}", abs.display())),
            },
        }
    }
    for dir in created_dirs.iter().rev() {
        match std::fs::remove_dir(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => errors.push(format!("remove dir {}: {e}", dir.display())),
        }
    }
    errors
}

pub(crate) fn format_with_rollback(message: String, rollback_errors: &[String]) -> String {
    if rollback_errors.is_empty() {
        message
    } else {
        format!("{message}; rollback errors: {}", rollback_errors.join(", "))
    }
}

pub(crate) fn build_before_snapshots(
    resolved_order: &[(String, PathBuf)],
    originals: &BTreeMap<PathBuf, Original>,
    snap_limit: u64,
) -> Vec<BeforeSnapshot> {
    let mut snap_used = 0u64;
    let mut snapshots = Vec::with_capacity(resolved_order.len());
    for (rel, abs) in resolved_order {
        let orig = &originals[abs];
        let sha256 = orig.data.as_deref().map(sha256_tagged);
        let (content, omitted) = match &orig.data {
            None => (None, false),
            Some(bytes) => {
                let len = bytes.len() as u64;
                if snap_used.saturating_add(len) <= snap_limit {
                    snap_used = snap_used.saturating_add(len);
                    (Some(bytes.clone()), false)
                } else {
                    (None, true)
                }
            }
        };
        snapshots.push(BeforeSnapshot {
            path: rel.clone(),
            existed: orig.data.is_some(),
            sha256,
            mode: orig.mode,
            content,
            omitted,
        });
    }
    snapshots
}

pub(crate) fn write_atomic(
    path: &Path,
    bytes: &[u8],
    mode: Option<u32>,
    fsync: bool,
) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    let mut tmp = None;
    for attempt in 0u32..16 {
        let candidate = parent.join(format!(".sw-hostdir-patch-{attempt}.tmp"));
        #[expect(
            clippy::disallowed_methods,
            reason = "home(files): atomic patch stages a sibling temp file with create_new before rename"
        )]
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut file) => {
                if let Err(e) = file.write_all(bytes) {
                    drop(file);
                    let _ = std::fs::remove_file(&candidate);
                    return Err(format!("write temp file: {e}"));
                }
                if let Some(m) = mode
                    && let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(m))
                {
                    drop(file);
                    let _ = std::fs::remove_file(&candidate);
                    return Err(format!("set permissions: {e}"));
                }
                if fsync && let Err(e) = file.sync_all() {
                    drop(file);
                    let _ = std::fs::remove_file(&candidate);
                    return Err(format!("sync temp file: {e}"));
                }
                tmp = Some(candidate);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create temp file: {e}")),
        }
    }
    let tmp = tmp.ok_or_else(|| "could not allocate unique temp file".to_owned())?;
    #[expect(
        clippy::disallowed_methods,
        reason = "home(files): atomic patch renames synced sibling temp file into place"
    )]
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("rename temp file: {e}"));
    }
    if fsync {
        let _ = sw_store::durable::sync_folder(parent);
    }
    Ok(())
}
