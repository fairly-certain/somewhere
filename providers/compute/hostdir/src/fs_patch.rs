//! Two-phase atomic `patch` implementation confined to an enrolled `hostdir` root.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use sw_compute::workspace_fs::{
    AfterDigest, ContextLine, EditOp, PatchEdit, PatchProblem, PatchReply, PatchRequest,
    SNAPSHOT_LIMIT,
};

use crate::fs::{is_binary, line_starts, resolve_path_confined, sha256_tagged};
use crate::fs_patch_tx::{
    Original, build_before_snapshots, check_existing_parents, check_no_symlink_chain,
    check_path_conflicts, create_dirs_tracked, format_with_rollback, problem, rollback_changes,
    write_atomic,
};

const NEAREST: usize = 3;
const MAX_REPORTED_LINES: usize = 50;

fn refuse(err: PatchProblem) -> PatchReply {
    PatchReply {
        error: Some(err),
        ..PatchReply::default()
    }
}

fn same_digest(expected: &str, actual: &str) -> bool {
    let bare = |s: &str| {
        let s = s.trim();
        s.strip_prefix("sha256:").unwrap_or(s).to_ascii_lowercase()
    };
    bare(expected) == bare(actual)
}

/// Applies a validated patch batch atomically inside `base_root`, confined to `canonical_root`.
pub(crate) fn apply_patch(
    canonical_root: &Path,
    base_root: &Path,
    request: &PatchRequest,
) -> PatchReply {
    apply_patch_inner(canonical_root, base_root, request, None)
}

#[cfg(test)]
pub(crate) fn apply_patch_failing_on(
    canonical_root: &Path,
    base_root: &Path,
    request: &PatchRequest,
    fail_on_path: &Path,
) -> PatchReply {
    apply_patch_inner(canonical_root, base_root, request, Some(fail_on_path))
}

fn apply_patch_inner(
    canonical_root: &Path,
    base_root: &Path,
    request: &PatchRequest,
    fail_on_path: Option<&Path>,
) -> PatchReply {
    let mut originals: BTreeMap<PathBuf, Original> = BTreeMap::new();
    let mut staged: BTreeMap<PathBuf, Option<Vec<u8>>> = BTreeMap::new();
    let mut resolved_order: Vec<(String, PathBuf)> = Vec::new();
    let mut create_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen_paths: BTreeSet<PathBuf> = BTreeSet::new();

    for (index, edit) in request.edits.iter().enumerate() {
        let resolved = match resolve_path_confined(canonical_root, base_root, &edit.path, false) {
            Ok(p) => p,
            Err(p) => return refuse(*problem(&p.code, &edit.path, index, p.message)),
        };
        if let Err(err) = check_no_symlink_chain(canonical_root, &resolved, &edit.path, index) {
            return refuse(*err);
        }
        if let Err(err) = check_existing_parents(canonical_root, &resolved, &edit.path, index) {
            return refuse(*err);
        }
        if !seen_paths.insert(resolved.clone()) {
            return refuse(*problem(
                "invalid_edit",
                &edit.path,
                index,
                format!("duplicate target path {}", edit.path),
            ));
        }
        resolved_order.push((edit.path.clone(), resolved));
    }

    if let Err(err) = check_path_conflicts(&resolved_order) {
        return refuse(*err);
    }

    for (index, edit) in request.edits.iter().enumerate() {
        let resolved = &resolved_order[index].1;
        let orig = match load_original(resolved, &edit.path, index) {
            Ok(o) => o,
            Err(err) => return refuse(*err),
        };
        let current = orig.data.clone();
        if let Some(expected) = &edit.expected_sha256 {
            let actual = current.as_deref().map(sha256_tagged);
            match actual {
                Some(ref act) if same_digest(expected, act) => {}
                Some(act) => {
                    return refuse(*problem(
                        "stale_digest",
                        &edit.path,
                        index,
                        format!("expected {expected}, found {act}"),
                    ));
                }
                None => {
                    return refuse(*problem(
                        "stale_digest",
                        &edit.path,
                        index,
                        format!("expected {expected}, but file does not exist"),
                    ));
                }
            }
        }
        let next = match apply_edit(edit, current, resolved, index, &mut create_dirs) {
            Ok(n) => n,
            Err(err) => return refuse(*err),
        };
        originals.insert(resolved.clone(), orig);
        staged.insert(resolved.clone(), next);
    }

    let snap_limit = request.return_before_bytes_limit.unwrap_or(SNAPSHOT_LIMIT);
    let before_snapshots = build_before_snapshots(&resolved_order, &originals, snap_limit);

    let mut created_dirs: Vec<PathBuf> = Vec::new();
    for dir in &create_dirs {
        if let Err(e) = create_dirs_tracked(canonical_root, dir, &mut created_dirs) {
            let rb_errors = rollback_changes(&[], &created_dirs, request.fsync);
            let msg = format_with_rollback(format!("create parent directory: {e}"), &rb_errors);
            return PatchReply {
                applied: false,
                touched: Vec::new(),
                before_snapshots,
                after_digests: Vec::new(),
                error: Some(*problem("io", &dir.display().to_string(), 0, msg)),
            };
        }
    }

    let mut committed: Vec<&PathBuf> = Vec::new();
    let mut touched = Vec::with_capacity(resolved_order.len());
    let mut after_digests = Vec::with_capacity(resolved_order.len());
    for (index, (rel, abs)) in resolved_order.iter().enumerate() {
        let orig = &originals[abs];
        let next = &staged[abs];
        let step_err: Option<PatchProblem> = if fail_on_path.is_some_and(|p| p == abs.as_path()) {
            Some(*problem("io", rel, index, "injected failure"))
        } else if let Err(e) = check_no_symlink_chain(canonical_root, abs, rel, index) {
            Some(*e)
        } else {
            match next {
                Some(bytes) => match write_atomic(abs, bytes, orig.mode, request.fsync) {
                    Ok(()) => {
                        committed.push(abs);
                        touched.push(rel.clone());
                        after_digests.push(AfterDigest {
                            path: rel.clone(),
                            exists: true,
                            sha256: Some(sha256_tagged(bytes)),
                        });
                        None
                    }
                    Err(e) => Some(*problem("io", rel, index, e)),
                },
                None if orig.data.is_some() => match std::fs::remove_file(abs) {
                    Ok(()) => {
                        committed.push(abs);
                        if request.fsync
                            && let Some(parent) = abs.parent()
                        {
                            // ast-grep-ignore: no-silent-persistence-drop -- debt(durable): best-effort parent directory sync after file removal
                            let _ = sw_store::durable::sync_folder(parent);
                        }
                        touched.push(rel.clone());
                        after_digests.push(AfterDigest {
                            path: rel.clone(),
                            exists: false,
                            sha256: None,
                        });
                        None
                    }
                    Err(e) => Some(*problem("io", rel, index, format!("delete file: {e}"))),
                },
                None => {
                    after_digests.push(AfterDigest {
                        path: rel.clone(),
                        exists: false,
                        sha256: None,
                    });
                    None
                }
            }
        };

        if let Some(mut err) = step_err {
            let restore_list: Vec<(&PathBuf, &Original)> =
                committed.iter().map(|p| (*p, &originals[*p])).collect();
            let rb_errors = rollback_changes(&restore_list, &created_dirs, request.fsync);
            err.message = format_with_rollback(err.message, &rb_errors);
            return PatchReply {
                applied: false,
                touched: Vec::new(),
                before_snapshots,
                after_digests: Vec::new(),
                error: Some(err),
            };
        }
    }

    PatchReply {
        applied: true,
        touched,
        before_snapshots,
        after_digests,
        error: None,
    }
}

fn load_original(abs: &Path, display: &str, index: usize) -> Result<Original, Box<PatchProblem>> {
    let meta = match std::fs::symlink_metadata(abs) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Original {
                data: None,
                mode: None,
            });
        }
        Err(e) => return Err(problem("io", display, index, e.to_string())),
    };
    if meta.file_type().is_symlink() {
        return Err(problem(
            "escape_refused",
            display,
            index,
            format!("{display} is a symbolic link"),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(problem(
            "not_regular",
            display,
            index,
            format!("{display} is not a regular file"),
        ));
    }
    let data = std::fs::read(abs).map_err(|e| problem("io", display, index, e.to_string()))?;
    Ok(Original {
        data: Some(data),
        mode: Some(meta.permissions().mode() & 0o7777),
    })
}

fn apply_edit(
    edit: &PatchEdit,
    current: Option<Vec<u8>>,
    resolved: &Path,
    index: usize,
    create_dirs: &mut BTreeSet<PathBuf>,
) -> Result<Option<Vec<u8>>, Box<PatchProblem>> {
    match &edit.op {
        EditOp::WriteFile {
            content,
            create_parents,
            overwrite,
        } => {
            if current.is_some() && !overwrite {
                return Err(problem(
                    "exists",
                    &edit.path,
                    index,
                    format!("{} already exists", edit.path),
                ));
            }
            if let Some(parent) = resolved.parent()
                && !parent.is_dir()
            {
                if *create_parents {
                    create_dirs.insert(parent.to_path_buf());
                } else {
                    return Err(problem(
                        "parent_not_found",
                        &edit.path,
                        index,
                        format!("parent directory of {} does not exist", edit.path),
                    ));
                }
            }
            Ok(Some(content.clone()))
        }
        EditOp::DeleteFile => {
            if current.is_none() {
                return Err(problem(
                    "not_found",
                    &edit.path,
                    index,
                    format!("{} does not exist", edit.path),
                ));
            }
            Ok(None)
        }
        EditOp::ReplaceExact {
            target,
            replacement,
            expected_matches,
            replace_all,
        } => {
            if target.is_empty() {
                return Err(problem(
                    "invalid_edit",
                    &edit.path,
                    index,
                    "replace_exact target must not be empty",
                ));
            }
            let text = as_utf8_text(&edit.path, index, current)?;
            let starts = line_starts(text.as_bytes());
            let positions: Vec<usize> = text.match_indices(target).map(|(pos, _)| pos).collect();
            let count = positions.len() as u64;
            let lines: Vec<u64> = positions
                .iter()
                .take(MAX_REPORTED_LINES)
                .map(|pos| starts.partition_point(|s| *s <= *pos).max(1) as u64)
                .collect();
            if count == 0 {
                let mut err = problem(
                    "target_not_found",
                    &edit.path,
                    index,
                    format!("target text not found in {}", edit.path),
                );
                err.count = Some(0);
                err.context = nearby_context(&text, target);
                return Err(err);
            }
            let expected = if *replace_all && expected_matches.is_none() {
                count
            } else {
                expected_matches.unwrap_or(1)
            };
            if count != expected {
                let mut err = problem(
                    "ambiguous_match",
                    &edit.path,
                    index,
                    format!(
                        "expected {expected} matches in {}, found {count}",
                        edit.path
                    ),
                );
                err.count = Some(count);
                err.lines = lines;
                return Err(err);
            }
            Ok(Some(text.replace(target, replacement).into_bytes()))
        }
        EditOp::ReplaceRange {
            start_line,
            end_line,
            replacement,
        } => {
            let text = as_utf8_text(&edit.path, index, current)?;
            let starts = line_starts(text.as_bytes());
            let total = starts.len() as u64;
            let inserting = *end_line == start_line.saturating_sub(1);
            let appending = *start_line == total + 1 && inserting;
            if !appending
                && (*start_line == 0
                    || *start_line > total
                    || (!inserting && (*end_line < *start_line || *end_line > total)))
            {
                return Err(problem(
                    "range_out_of_bounds",
                    &edit.path,
                    index,
                    format!("lines {start_line}..={end_line} are outside 1..={total}"),
                ));
            }
            let (from, to) = if appending {
                (text.len(), text.len())
            } else if inserting {
                let at = starts.get((*start_line - 1) as usize).copied().unwrap_or(0);
                (at, at)
            } else {
                let from = starts.get((*start_line - 1) as usize).copied().unwrap_or(0);
                let to = starts
                    .get(*end_line as usize)
                    .copied()
                    .unwrap_or(text.len());
                (from, to)
            };
            let mut out = String::with_capacity(text.len() + replacement.len());
            out.push_str(&text[..from]);
            out.push_str(replacement);
            out.push_str(&text[to..]);
            Ok(Some(out.into_bytes()))
        }
    }
}

fn as_utf8_text(
    path: &str,
    index: usize,
    current: Option<Vec<u8>>,
) -> Result<String, Box<PatchProblem>> {
    let bytes = current
        .ok_or_else(|| problem("not_found", path, index, format!("{path} does not exist")))?;
    if is_binary(&bytes) {
        return Err(problem(
            "binary_file",
            path,
            index,
            format!("{path} is binary"),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        problem(
            "binary_file",
            path,
            index,
            format!("{path} is not valid UTF-8"),
        )
    })
}

fn nearby_context(text: &str, target: &str) -> Vec<ContextLine> {
    let needle = target.lines().next().unwrap_or("").trim();
    if needle.is_empty() {
        return Vec::new();
    }
    text.lines()
        .enumerate()
        .filter(|(_, line)| line.contains(needle))
        .take(NEAREST)
        .map(|(i, line)| ContextLine {
            line: (i + 1) as u64,
            text: line.to_owned(),
        })
        .collect()
}
