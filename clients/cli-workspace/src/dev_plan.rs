//! Git delta planning, manifest transitions, and default provider selection for `sw dev`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::process::CommandSpec;

use crate::dev_state::{
    DEV_HASH_MANIFEST_VERSION, DEV_SYNCED_KIND_DELETED, DEV_SYNCED_KIND_UNKNOWN, DevHashManifest,
    DevSyncedFile, has_real_dir_ancestors, hash_dev_sync_entry, is_path_missing_err,
};
use crate::helpers::is_safe_rel_path;

/// Git candidate files and tracked deletions relative to an optional base SHA.
#[derive(Debug, Default)]
pub(crate) struct DevSyncCandidates {
    pub files: Vec<String>,
    pub deleted: Vec<String>,
    pub base_invalid: bool,
}

/// Planned delta operations for a `sw dev sync`.
#[derive(Debug, Default)]
pub(crate) struct DevSyncPlan {
    pub to_upload: Vec<String>,
    pub to_delete: Vec<String>,
    pub to_remove_dirs: Vec<String>,
    pub skipped: usize,
    pub hashed_entries: BTreeMap<String, DevSyncedFile>,
    pub manifest_valid: bool,
}

fn run_git(
    ctx: &CliCtx<'_>,
    repo_root: &Path,
    args: &[&str],
) -> CliResult<(bool, Vec<u8>, Vec<u8>)> {
    let spec = CommandSpec::new("git").cwd(repo_root).args(args);
    let out = ctx
        .runner
        .run(&spec)
        .map_err(|e| CliError::new("SW_DEV_SYNC_FAILED", format!("git {}: {e}", args.join(" "))))?;
    Ok((out.success, out.stdout, out.stderr))
}

fn split_nul_paths(raw: &[u8]) -> impl Iterator<Item = String> + '_ {
    raw.split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| String::from_utf8_lossy(slice).into_owned())
}

fn collect_all_tracked_and_others(ctx: &CliCtx<'_>, repo_root: &Path) -> CliResult<Vec<String>> {
    let (ok, stdout, stderr) = run_git(
        ctx,
        repo_root,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ],
    )?;
    if !ok {
        return Err(CliError::new(
            "SW_DEV_SYNC_FAILED",
            format!(
                "git ls-files failed: {}",
                String::from_utf8_lossy(&stderr).trim()
            ),
        ));
    }
    Ok(split_nul_paths(&stdout).collect())
}

/// Collects tracked + untracked non-ignored files (or changed since `base_sha`) and deletions.
pub(crate) fn collect_sync_candidates(
    ctx: &CliCtx<'_>,
    repo_root: &Path,
    base_sha: &str,
) -> CliResult<DevSyncCandidates> {
    let mut files = BTreeSet::new();
    let mut deleted = BTreeSet::new();
    let mut base_invalid = false;

    let add_existing = |raw: &str, out: &mut BTreeSet<String>| {
        if !is_safe_rel_path(raw) || !matches!(has_real_dir_ancestors(repo_root, raw), Ok(true)) {
            return;
        }
        if let Ok(meta) = fs::symlink_metadata(repo_root.join(raw))
            && !meta.is_dir()
        {
            out.insert(raw.to_owned());
        }
    };

    let trimmed_base = base_sha.trim();
    if !trimmed_base.is_empty() {
        let (ok, stdout, _) = run_git(
            ctx,
            repo_root,
            &[
                "diff",
                "--name-status",
                "--no-renames",
                "-z",
                trimmed_base,
                "--",
            ],
        )?;
        if ok {
            let tokens: Vec<String> = split_nul_paths(&stdout).collect();
            let mut i = 0;
            while i + 1 < tokens.len() {
                let status = &tokens[i];
                let rel = &tokens[i + 1];
                i += 2;
                if !is_safe_rel_path(rel) {
                    continue;
                }
                if status == "D" || !matches!(has_real_dir_ancestors(repo_root, rel), Ok(true)) {
                    deleted.insert(rel.clone());
                    continue;
                }
                match fs::symlink_metadata(repo_root.join(rel)) {
                    Ok(meta) if !meta.is_dir() => {
                        files.insert(rel.clone());
                    }
                    Err(e) if is_path_missing_err(&e) => {
                        deleted.insert(rel.clone());
                    }
                    _ => {}
                }
            }
            let (ok_o, out_o, err_o) = run_git(
                ctx,
                repo_root,
                &["ls-files", "-z", "--others", "--exclude-standard"],
            )?;
            if !ok_o {
                return Err(CliError::new(
                    "SW_DEV_SYNC_FAILED",
                    format!(
                        "git ls-files --others failed: {}",
                        String::from_utf8_lossy(&err_o).trim()
                    ),
                ));
            }
            for p in split_nul_paths(&out_o) {
                add_existing(&p, &mut files);
            }
        } else {
            base_invalid = true;
            for p in collect_all_tracked_and_others(ctx, repo_root)? {
                add_existing(&p, &mut files);
            }
        }
    } else {
        for p in collect_all_tracked_and_others(ctx, repo_root)? {
            add_existing(&p, &mut files);
        }
    }

    Ok(DevSyncCandidates {
        files: files.into_iter().collect(),
        deleted: deleted.into_iter().collect(),
        base_invalid,
    })
}

fn collect_active_paths(ctx: &CliCtx<'_>, repo_root: &Path) -> CliResult<BTreeSet<String>> {
    Ok(collect_all_tracked_and_others(ctx, repo_root)?
        .into_iter()
        .filter(|p| is_safe_rel_path(p))
        .collect())
}

fn collect_dirty_paths_rel_head(
    ctx: &CliCtx<'_>,
    repo_root: &Path,
    head_sha: &str,
) -> CliResult<(Vec<String>, BTreeSet<String>)> {
    let cands = collect_sync_candidates(ctx, repo_root, head_sha)?;
    let deleted_set: BTreeSet<String> = cands.deleted.into_iter().collect();
    let mut dirty: BTreeSet<String> = cands.files.into_iter().collect();
    dirty.extend(deleted_set.iter().cloned());
    Ok((dirty.into_iter().collect(), deleted_set))
}

fn collect_conflicting_remote_dirs(
    to_upload: &[String],
    deleted_paths: &[String],
    prior_files: Option<&BTreeMap<String, DevSyncedFile>>,
) -> (Vec<String>, Vec<String>) {
    if to_upload.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let upload_set: BTreeSet<&str> = to_upload.iter().map(String::as_str).collect();
    let mut remove_dirs = BTreeSet::new();
    let mut extra_deleted = BTreeSet::new();
    let mut check = |rel: &str, record_extra: bool| {
        let mut cur = rel;
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if upload_set.contains(parent) {
                remove_dirs.insert(parent.to_owned());
                if record_extra {
                    extra_deleted.insert(rel.to_owned());
                }
            }
            cur = parent;
        }
    };
    for p in deleted_paths {
        check(p, false);
    }
    if let Some(prior) = prior_files {
        for (rel, entry) in prior {
            if entry.kind != DEV_SYNCED_KIND_DELETED {
                check(rel, true);
            }
        }
    }
    (
        remove_dirs.into_iter().collect(),
        extra_deleted.into_iter().collect(),
    )
}

/// Builds the initial hash manifest immediately after `sw dev up` syncs all files.
pub(crate) fn build_initial_manifest(
    ctx: &CliCtx<'_>,
    repo_root: &Path,
    target: &str,
    repo_dir: &str,
    head_sha: &str,
    files: &[String],
) -> CliResult<DevHashManifest> {
    let mut hashed = BTreeMap::new();
    for rel in files {
        if let Some(entry) = hash_dev_sync_entry(repo_root, rel)? {
            hashed.insert(rel.clone(), entry);
        }
    }
    let (dirty, deleted_head) = collect_dirty_paths_rel_head(ctx, repo_root, head_sha)?;
    for rel in deleted_head {
        hashed.entry(rel).or_insert_with(|| DevSyncedFile {
            kind: DEV_SYNCED_KIND_DELETED.to_owned(),
            ..DevSyncedFile::default()
        });
    }
    Ok(DevHashManifest {
        version: DEV_HASH_MANIFEST_VERSION,
        target: target.to_owned(),
        repo_dir: repo_dir.to_owned(),
        base_sha: head_sha.to_owned(),
        force_full: false,
        files: hashed,
        tracked_dirty: dirty,
    })
}

/// Computes uploads, deletions, and directory conflict removals for a sync.
#[expect(clippy::too_many_arguments, reason = "direct mirror of Go planDevSync")]
pub(crate) fn plan_dev_sync(
    ctx: &CliCtx<'_>,
    repo_root: &Path,
    base_sha: &str,
    head_sha: &str,
    target: &str,
    repo_dir: &str,
    full: bool,
    persist_manifest: bool,
    same_bound_dest: bool,
    prev: Option<&DevHashManifest>,
) -> CliResult<DevSyncPlan> {
    let manifest_same_dest =
        persist_manifest && prev.is_some_and(|m| m.target == target && m.repo_dir == repo_dir);
    let mut manifest_valid = !full
        && manifest_same_dest
        && prev.is_some_and(|m| !m.force_full && (!same_bound_dest || m.base_sha == base_sha));

    let mut candidates = if manifest_valid {
        let eff_base = if !same_bound_dest {
            prev.map(|m| m.base_sha.as_str()).unwrap_or(base_sha)
        } else {
            base_sha
        };
        let c = collect_sync_candidates(ctx, repo_root, eff_base)?;
        if c.base_invalid {
            manifest_valid = false;
        }
        c
    } else {
        DevSyncCandidates::default()
    };

    if !manifest_valid {
        candidates = collect_sync_candidates(ctx, repo_root, "")?;
        let mut del_set: BTreeSet<String> = candidates.deleted.into_iter().collect();
        let alt_base = if same_bound_dest && base_sha != head_sha {
            base_sha
        } else {
            ""
        };
        for git_ref in [head_sha, alt_base] {
            if !git_ref.trim().is_empty()
                && let Ok(ref_cands) = collect_sync_candidates(ctx, repo_root, git_ref)
                && !ref_cands.base_invalid
            {
                del_set.extend(ref_cands.deleted);
            }
        }
        candidates.deleted = del_set.into_iter().collect();
    }

    let active_paths = collect_active_paths(ctx, repo_root)?;
    let mut plan = DevSyncPlan {
        manifest_valid,
        ..DevSyncPlan::default()
    };
    let mut inspected = BTreeSet::new();
    let mut upload_set = BTreeSet::new();
    let mut delete_set = BTreeSet::new();

    for rel in &candidates.files {
        if !inspected.insert(rel.clone()) {
            continue;
        }
        if let Some(entry) = hash_dev_sync_entry(repo_root, rel)? {
            let unchanged = manifest_valid
                && prev
                    .and_then(|m| m.files.get(rel))
                    .is_some_and(|p| p == &entry);
            plan.hashed_entries.insert(rel.clone(), entry);
            if unchanged {
                plan.skipped += 1;
            } else {
                upload_set.insert(rel.clone());
            }
        } else if manifest_same_dest
            && prev
                .and_then(|m| m.files.get(rel))
                .is_some_and(|p| p.kind != DEV_SYNCED_KIND_DELETED)
        {
            delete_set.insert(rel.clone());
        }
    }

    for rel in &candidates.deleted {
        if !inspected.insert(rel.clone()) {
            continue;
        }
        let prev_deleted = manifest_valid
            && prev
                .and_then(|m| m.files.get(rel))
                .is_some_and(|p| p.kind == DEV_SYNCED_KIND_DELETED);
        let entry = if active_paths.contains(rel) {
            hash_dev_sync_entry(repo_root, rel)?
        } else {
            None
        };
        if let Some(entry) = entry {
            let unchanged = manifest_valid
                && prev
                    .and_then(|m| m.files.get(rel))
                    .is_some_and(|p| p == &entry);
            plan.hashed_entries.insert(rel.clone(), entry);
            if unchanged {
                plan.skipped += 1;
            } else {
                upload_set.insert(rel.clone());
            }
        } else if !prev_deleted {
            delete_set.insert(rel.clone());
        }
    }

    if manifest_same_dest && let Some(prev_m) = prev {
        let mut extras = BTreeSet::new();
        for rel in &prev_m.tracked_dirty {
            if !inspected.contains(rel) {
                extras.insert(rel.clone());
            }
        }
        if !manifest_valid {
            for (rel, entry) in &prev_m.files {
                if entry.kind != DEV_SYNCED_KIND_DELETED && !inspected.contains(rel) {
                    extras.insert(rel.clone());
                }
            }
        }
        for rel in extras {
            inspected.insert(rel.clone());
            let prev_live = prev_m
                .files
                .get(&rel)
                .is_some_and(|p| p.kind != DEV_SYNCED_KIND_DELETED);
            if !active_paths.contains(&rel) {
                if prev_live {
                    delete_set.insert(rel);
                }
                continue;
            }
            if let Some(entry) = hash_dev_sync_entry(repo_root, &rel)? {
                if manifest_valid {
                    let unchanged = prev_m.files.get(&rel).is_some_and(|p| p == &entry);
                    plan.hashed_entries.insert(rel.clone(), entry);
                    if !unchanged {
                        upload_set.insert(rel);
                    }
                }
            } else if prev_live {
                delete_set.insert(rel);
            }
        }
    }

    let to_upload: Vec<String> = upload_set.into_iter().collect();
    let initial_del: Vec<String> = delete_set.iter().cloned().collect();
    let prior_files = if manifest_same_dest {
        prev.map(|m| &m.files)
    } else {
        None
    };
    let (remove_dirs, extra_del) =
        collect_conflicting_remote_dirs(&to_upload, &initial_del, prior_files);
    delete_set.extend(extra_del);

    plan.to_upload = to_upload;
    plan.to_delete = delete_set.into_iter().collect();
    plan.to_remove_dirs = remove_dirs;
    Ok(plan)
}

/// Produces a pre-mutation manifest marking pending changes `"unknown"` for safe retry.
pub(crate) fn build_pre_mutation_manifest(
    target: &str,
    repo_dir: &str,
    base_sha: &str,
    prev: Option<&DevHashManifest>,
    force_full: bool,
    plan: &DevSyncPlan,
) -> DevHashManifest {
    let mut files = prev.map(|m| m.files.clone()).unwrap_or_default();
    let mut dirty = prev.map(|m| m.tracked_dirty.clone()).unwrap_or_default();
    let unknown = DevSyncedFile {
        kind: DEV_SYNCED_KIND_UNKNOWN.to_owned(),
        ..DevSyncedFile::default()
    };
    for rel in plan.to_delete.iter().chain(plan.to_upload.iter()) {
        files.insert(rel.clone(), unknown.clone());
        dirty.push(rel.clone());
    }
    DevHashManifest {
        version: DEV_HASH_MANIFEST_VERSION,
        target: target.to_owned(),
        repo_dir: repo_dir.to_owned(),
        base_sha: base_sha.to_owned(),
        force_full,
        files,
        tracked_dirty: dirty,
    }
}

/// Produces the post-sync manifest capturing new hashes and current dirty state vs HEAD.
pub(crate) fn build_next_manifest(
    ctx: &CliCtx<'_>,
    repo_root: &Path,
    target: &str,
    repo_dir: &str,
    head_sha: &str,
    prev: Option<&DevHashManifest>,
    plan: &DevSyncPlan,
) -> CliResult<DevHashManifest> {
    let (dirty, deleted_head) = collect_dirty_paths_rel_head(ctx, repo_root, head_sha)?;
    let mut files = if plan.manifest_valid {
        prev.map(|m| m.files.clone()).unwrap_or_default()
    } else {
        BTreeMap::new()
    };
    for (rel, entry) in &plan.hashed_entries {
        files.insert(rel.clone(), entry.clone());
    }
    for rel in &plan.to_delete {
        if deleted_head.contains(rel) {
            files.insert(
                rel.clone(),
                DevSyncedFile {
                    kind: DEV_SYNCED_KIND_DELETED.to_owned(),
                    ..DevSyncedFile::default()
                },
            );
        } else {
            files.remove(rel);
        }
    }
    for rel in &deleted_head {
        files.entry(rel.clone()).or_insert_with(|| DevSyncedFile {
            kind: DEV_SYNCED_KIND_DELETED.to_owned(),
            ..DevSyncedFile::default()
        });
    }
    files.retain(|k, v| v.kind != DEV_SYNCED_KIND_DELETED || deleted_head.contains(k));
    Ok(DevHashManifest {
        version: DEV_HASH_MANIFEST_VERSION,
        target: target.to_owned(),
        repo_dir: repo_dir.to_owned(),
        base_sha: head_sha.to_owned(),
        force_full: false,
        files,
        tracked_dirty: dirty,
    })
}
