//! Transactional commit & rollback for `kernel.module.upgrade.v1`: validates claims, swaps
//! kernel Views/notification rules, rotates `.previous`, writes `<digest>/` + `.current`, and
//! restores `.current`, flat root, kernel declarations, and candidate process if any step fails.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use sw_core::Daemon;
use sw_kernel::EffectError;

use crate::class::{self, CLASS, CONFORMANCE};
use crate::host::Process;
use crate::installed::{self, INSTALL, Installed, MANIFEST, SCHEMAS};
use crate::modules::Modules;
use crate::signature::{CONFORMANCE_SIGNATURE, SIGNATURE};
use crate::upgrade::{ROLLED_BACK, UpgradeAction, UpgradeSettings};
use crate::upgrade_stage::{
    clean_flat_root, copy_dir_filtered, failed, recover_interrupted_previous, remove_entry_any,
    rename_dir, rolled_back_error, sha256_hex, write_atomic,
};

pub(crate) use crate::upgrade_journal::{
    Journal, current_ptr_references_dir, restore_current_pointer, snapshot_current_pointer,
    write_current_pointer,
};

static CLAIM_ATTEMPT_SEQ: AtomicU64 = AtomicU64::new(1);

const TRACKED_METADATA_FILES: [&str; 7] = [
    MANIFEST,
    SCHEMAS,
    INSTALL,
    CLASS,
    SIGNATURE,
    CONFORMANCE,
    CONFORMANCE_SIGNATURE,
];

pub(crate) struct CommitContext<'a> {
    pub(crate) settings: &'a UpgradeSettings,
    pub(crate) modules: &'a Arc<Modules>,
    pub(crate) bundle: &'a str,
    pub(crate) action: UpgradeAction,
    pub(crate) bundle_dir: &'a Path,
    pub(crate) previous_dir: &'a Path,
    pub(crate) current_dir: Option<&'a Path>,
    pub(crate) current_installed: Option<&'a Installed>,
    pub(crate) staging: &'a Path,
    pub(crate) staged_installed: &'a Installed,
    pub(crate) from_generation: Option<&'a str>,
    pub(crate) to_generation: &'a str,
    pub(crate) candidate_proc: &'a Arc<Process>,
    pub(crate) principal: Option<&'a str>,
}

pub(crate) struct CommittedGeneration {
    pub(crate) previous_preserved: bool,
    pub(crate) final_installed: Installed,
    pub(crate) final_class: String,
    pub(crate) claim_attempt_owner: Option<String>,
}

async fn stop_candidate(
    settings: &UpgradeSettings,
    modules: &Arc<Modules>,
    candidate_proc: &Arc<Process>,
    principal: Option<&str>,
) {
    candidate_proc.stop(&settings.kill_group).await;
    if let Some(principal) = principal {
        modules.close_broker_if_unused(principal);
    }
}

pub(crate) enum TargetDisposition {
    Unchanged,
    CreatedNew,
    ReplacedStashed(PathBuf),
}

pub(crate) fn verified_unchanged_target(
    target_dir: &Path,
    staging: &Path,
    staged_installed: &Installed,
) -> bool {
    if !std::fs::symlink_metadata(target_dir)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
    {
        return false;
    }
    let Ok(inst) = installed::read(target_dir) else {
        return false;
    };
    if inst.generation != staged_installed.generation {
        return false;
    }
    let Some(exe_name) = inst.executable.file_name() else {
        return false;
    };
    if Some(exe_name) != staged_installed.executable.file_name() {
        return false;
    }
    if !std::fs::symlink_metadata(&inst.executable)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
        || !std::fs::read(&inst.executable).is_ok_and(|b| sha256_hex(&b) == inst.executable_sha256)
    {
        return false;
    }
    let mut expected_entries = BTreeSet::new();
    expected_entries.insert(exe_name.to_os_string());
    let mut present_metadata = Vec::new();
    for name in TRACKED_METADATA_FILES {
        let src = staging.join(name);
        let dst = target_dir.join(name);
        match (
            std::fs::symlink_metadata(&src),
            std::fs::symlink_metadata(&dst),
        ) {
            (Err(se), Err(de))
                if se.kind() == std::io::ErrorKind::NotFound
                    && de.kind() == std::io::ErrorKind::NotFound => {}
            (Ok(sm), Ok(dm))
                if !sm.file_type().is_symlink()
                    && sm.is_file()
                    && !dm.file_type().is_symlink()
                    && dm.is_file() =>
            {
                match (std::fs::read(&src), std::fs::read(&dst)) {
                    (Ok(a), Ok(b)) if a == b => {
                        expected_entries.insert(OsString::from(name));
                        present_metadata.push(dst);
                    }
                    _ => return false,
                }
            }
            _ => return false,
        }
    }
    let Ok(staging_entries) = std::fs::read_dir(staging) else {
        return false;
    };
    for entry in staging_entries {
        let Ok(entry) = entry else {
            return false;
        };
        let name = entry.file_name();
        if Some(name.as_os_str()) != Some(exe_name)
            && name.to_str().is_some_and(installed::is_host_control_entry)
        {
            continue;
        }
        if !expected_entries.contains(&name) {
            return false;
        }
    }
    let Ok(target_entries) = std::fs::read_dir(target_dir) else {
        return false;
    };
    for entry in target_entries {
        let Ok(entry) = entry else {
            return false;
        };
        if !expected_entries.contains(&entry.file_name()) {
            return false;
        }
    }
    crate::bundle_lock::enforce_target_readonly(&inst.executable, &present_metadata)
}

fn verified_existing_executable(target_dir: &Path, expected_sha256: &str) -> Option<PathBuf> {
    if !std::fs::symlink_metadata(target_dir)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
    {
        return None;
    }
    installed::read(target_dir)
        .ok()
        .map(|i| i.executable)
        .filter(|exe| {
            std::fs::symlink_metadata(exe).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                && std::fs::read(exe).is_ok_and(|b| sha256_hex(&b) == expected_sha256)
        })
}

/// Builds `.<digest_hex>.tmp` from `staging` without touching `target_dir`.
/// When `target_dir` already holds a verified regular-file executable matching
/// `staged_installed.executable_sha256`, hard-links it to `tmp_dir/<staged_exe_name>` so the
/// executable inode is preserved across atomic directory replacement (falling back to atomic copy).
pub(crate) fn prepare_target_tmp_dir(
    staging: &Path,
    target_dir: &Path,
    tmp_dir: &Path,
    staged_installed: &Installed,
) -> Result<(), EffectError> {
    remove_entry_any(tmp_dir);
    let src_meta = std::fs::symlink_metadata(staging)
        .map_err(|e| failed(ROLLED_BACK, format!("stat {}: {e}", staging.display())))?;
    if src_meta.file_type().is_symlink() {
        return Err(failed(
            ROLLED_BACK,
            format!("refusing symlink bundle directory: {}", staging.display()),
        ));
    }
    std::fs::create_dir_all(tmp_dir)
        .map_err(|e| failed(ROLLED_BACK, format!("mkdir {}: {e}", tmp_dir.display())))?;
    let staged_exe_name: Option<&OsStr> = staged_installed.executable.file_name();
    let reusable_exe =
        verified_existing_executable(target_dir, &staged_installed.executable_sha256);
    let entries = std::fs::read_dir(staging)
        .map_err(|e| failed(ROLLED_BACK, format!("readdir {}: {e}", staging.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| failed(ROLLED_BACK, e.to_string()))?;
        let name = entry.file_name();
        if Some(name.as_os_str()) != staged_exe_name
            && name.to_str().is_some_and(installed::is_host_control_entry)
        {
            continue;
        }
        let from = entry.path();
        let meta = std::fs::symlink_metadata(&from)
            .map_err(|e| failed(ROLLED_BACK, format!("stat {}: {e}", from.display())))?;
        if meta.file_type().is_symlink() {
            return Err(failed(
                ROLLED_BACK,
                format!("refusing symlink in bundle directory: {}", from.display()),
            ));
        }
        let to = tmp_dir.join(&name);
        if meta.is_dir() {
            copy_dir_filtered(&from, &to, false, false, None)?;
            continue;
        }
        if Some(name.as_os_str()) == staged_exe_name
            && let Some(existing_exe) = reusable_exe.as_deref()
            && std::fs::hard_link(existing_exe, &to).is_ok()
        {
            crate::bundle_lock::set_payload_readonly(&to, true)
                .map_err(|e| failed(ROLLED_BACK, format!("chmod {}: {e}", to.display())))?;
            continue;
        }
        let bytes = std::fs::read(&from)
            .map_err(|e| failed(ROLLED_BACK, format!("read {}: {e}", from.display())))?;
        write_atomic(&to, &bytes)?;
        let is_exe = Some(name.as_os_str()) == staged_exe_name
            || (std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o111) != 0;
        crate::bundle_lock::set_payload_readonly(&to, is_exe)
            .map_err(|e| failed(ROLLED_BACK, format!("chmod {}: {e}", to.display())))?;
    }
    Ok(())
}

/// Atomically installs `tmp_dir` into `target_dir`, stashing any existing `target_dir` at
/// `.<digest_hex>.old` so rollback or crash recovery restores it intact.
pub(crate) fn commit_target_tmp_dir(
    bundle_root: &Path,
    digest_hex: &str,
    tmp_dir: &Path,
    target_dir: &Path,
) -> Result<TargetDisposition, EffectError> {
    let target_existed = std::fs::symlink_metadata(target_dir).is_ok();
    if target_existed {
        let target_old = bundle_root.join(format!(".{digest_hex}.old"));
        remove_entry_any(&target_old);
        rename_dir(target_dir, &target_old, "stash existing target")?;
        if let Err(err) = rename_dir(
            tmp_dir,
            target_dir,
            &format!("install {}", target_dir.display()),
        ) {
            let _ = rename_dir(&target_old, target_dir, "restore existing target");
            remove_entry_any(tmp_dir);
            return Err(err);
        }
        Ok(TargetDisposition::ReplacedStashed(target_old))
    } else {
        if let Err(err) = rename_dir(
            tmp_dir,
            target_dir,
            &format!("install {}", target_dir.display()),
        ) {
            remove_entry_any(tmp_dir);
            return Err(err);
        }
        Ok(TargetDisposition::CreatedNew)
    }
}

pub(crate) fn unregister_attempt_claims(modules: &Arc<Modules>, owner: &str) {
    crate::manifest::Manifest::unregister_claims_by_owner(
        modules.settings.claim_types.as_ref(),
        owner,
    );
}

pub(crate) fn rollback_target_dir(
    target_dir: &Path,
    disposition: &TargetDisposition,
    current_dir: Option<&Path>,
    current_ptr: Option<&Path>,
    current_restore_failed: bool,
) -> Result<(), String> {
    let is_current_dir = current_dir.is_some_and(|cur| {
        cur == target_dir
            || matches!(
                (std::fs::canonicalize(cur), std::fs::canonicalize(target_dir)),
                (Ok(a), Ok(b)) if a == b
            )
    });
    let unexpected_ref = current_restore_failed
        || (!is_current_dir
            && current_ptr.is_some_and(|ptr| current_ptr_references_dir(ptr, target_dir)));
    match disposition {
        TargetDisposition::Unchanged => Ok(()),
        TargetDisposition::ReplacedStashed(target_old) => {
            if unexpected_ref {
                return Err(format!(
                    "preserved {} and {} because .current restoration failed or still references it",
                    target_dir.display(),
                    target_old.display()
                ));
            }
            if std::fs::symlink_metadata(target_old).is_err() {
                return Err(format!(
                    "preserved {} because stashed backup {} is missing",
                    target_dir.display(),
                    target_old.display()
                ));
            }
            remove_entry_any(target_dir);
            rename_dir(target_old, target_dir, "restore existing target").map_err(|e| e.message)
        }
        TargetDisposition::CreatedNew => {
            if is_current_dir {
                return Ok(());
            }
            if unexpected_ref {
                return Err(format!(
                    "preserved {} because .current restoration failed or still references it",
                    target_dir.display()
                ));
            }
            remove_entry_any(target_dir);
            Ok(())
        }
    }
}

/// Shared transactional generation installer used by both `commit_generation_transactional`
/// and `upgrade_health::auto_rollback_unhealthy_generation`:
/// snapshots `.current`, prepares and verifies `.<hex>.tmp`, invokes `before_swap` (claims &
/// `.previous` rotation for upgrades), swaps `<hex>`, verifies `installed::read(&target_dir)`,
/// and publishes `.current` — registering every undo step on `journal` so any error unwinds
/// cleanly in reverse order, including restoring `.current`.
pub(crate) fn install_generation(
    bundle_root: &Path,
    staging: &Path,
    staged_installed: &Installed,
    current_dir: Option<&Path>,
    journal: &mut Journal,
    before_swap: impl FnOnce(&mut Journal) -> Result<(), EffectError>,
) -> Result<(TargetDisposition, Installed), EffectError> {
    let current_ptr = bundle_root.join(installed::CURRENT);
    let old_current = snapshot_current_pointer(&current_ptr)?;
    let target_hex = installed::digest_dir_name(&staged_installed.generation);
    let target_dir = bundle_root.join(&target_hex);
    let target_tmp = bundle_root.join(format!(".{target_hex}.tmp"));

    std::fs::create_dir_all(bundle_root)
        .map_err(|e| failed(ROLLED_BACK, format!("mkdir {}: {e}", bundle_root.display())))?;
    let unchanged_target = verified_unchanged_target(&target_dir, staging, staged_installed);
    if !unchanged_target {
        let tmp_undo = target_tmp.clone();
        journal.push(move || remove_entry_any(&tmp_undo));
        prepare_target_tmp_dir(staging, &target_dir, &target_tmp, staged_installed)?;
        let staged_check = installed::read(&target_tmp)
            .map_err(|e| failed(ROLLED_BACK, format!("staged install read: {e}")))?;
        let actual_sha = std::fs::read(&staged_check.executable)
            .map(|b| sha256_hex(&b))
            .map_err(|e| failed(ROLLED_BACK, format!("read target executable: {e}")))?;
        let actual_gen = installed::generation(&staged_check.manifest.digest, &actual_sha)
            .map_err(|e| failed(ROLLED_BACK, format!("target generation: {e}")))?;
        if actual_gen != staged_installed.generation
            || actual_sha != staged_installed.executable_sha256
        {
            return Err(failed(
                ROLLED_BACK,
                format!(
                    "target integrity mismatch: expected {}, got {actual_gen}",
                    staged_installed.generation
                ),
            ));
        }
    }

    before_swap(journal)?;

    let current_restore_failed = Arc::new(AtomicBool::new(false));
    let disposition = if unchanged_target {
        TargetDisposition::Unchanged
    } else {
        let disp = commit_target_tmp_dir(bundle_root, &target_hex, &target_tmp, &target_dir)?;
        let undo_target = target_dir.clone();
        let undo_current = current_dir.map(Path::to_path_buf);
        let undo_ptr = current_ptr.clone();
        let undo_restore_failed = Arc::clone(&current_restore_failed);
        let undo_disp = match &disp {
            TargetDisposition::Unchanged => TargetDisposition::Unchanged,
            TargetDisposition::CreatedNew => TargetDisposition::CreatedNew,
            TargetDisposition::ReplacedStashed(old) => {
                TargetDisposition::ReplacedStashed(old.clone())
            }
        };
        journal.push_fallible(move || {
            rollback_target_dir(
                &undo_target,
                &undo_disp,
                undo_current.as_deref(),
                Some(&undo_ptr),
                undo_restore_failed.load(Ordering::SeqCst),
            )
        });
        disp
    };

    let final_installed = installed::read(&target_dir)
        .map_err(|e| failed(ROLLED_BACK, format!("final install read: {e}")))?;
    let flag = Arc::clone(&current_restore_failed);
    journal.push_fallible(move || {
        let res = restore_current_pointer(&current_ptr, &old_current);
        if res.is_err() {
            flag.store(true, Ordering::SeqCst);
        }
        res
    });
    write_current_pointer(bundle_root, &target_hex)?;
    Ok((disposition, final_installed))
}

/// Atomically commits declarations, `.previous` backup, `<digest>/` + `.current`, and claim types.
/// On any failure before completion, unwinds every step via [`Journal`], restores kernel
/// declarations, and stops `candidate_proc` so the previous generation stays live and serving.
pub(crate) async fn commit_generation_transactional(
    ctx: CommitContext<'_>,
) -> Result<CommittedGeneration, EffectError> {
    if let Err(err) = ctx.staged_installed.manifest.validate_claims(
        ctx.modules.settings.claim_types.as_ref(),
        &ctx.staged_installed.generation,
    ) {
        stop_candidate(ctx.settings, ctx.modules, ctx.candidate_proc, ctx.principal).await;
        return Err(rolled_back_error(
            ctx.bundle,
            ctx.from_generation,
            ctx.to_generation,
            "claims",
            &err.to_string(),
        ));
    }

    let old_views = ctx
        .current_installed
        .map(|i| i.manifest.view_decls())
        .unwrap_or_default();
    let old_rules = ctx
        .current_installed
        .map(|i| i.manifest.notification_rules().to_vec())
        .unwrap_or_default();

    let daemon: Option<&Daemon> = ctx.settings.daemon.get().or_else(|| ctx.modules.slot.get());
    if let Some(daemon) = daemon
        && let Err(err) = daemon
            .replace_bundle_declarations(
                ctx.bundle.to_owned(),
                ctx.staged_installed.manifest.view_decls(),
                ctx.staged_installed.manifest.notification_rules().to_vec(),
            )
            .await
    {
        stop_candidate(ctx.settings, ctx.modules, ctx.candidate_proc, ctx.principal).await;
        return Err(rolled_back_error(
            ctx.bundle,
            ctx.from_generation,
            ctx.to_generation,
            "declarations",
            &format!("failed to replace views and notification rules: {err}"),
        ));
    }

    let prev_next = ctx.bundle_dir.join(".previous.next");
    let prev_old = ctx.bundle_dir.join(".previous.old");
    let target_hex = installed::digest_dir_name(&ctx.staged_installed.generation);
    let target_tmp = ctx.bundle_dir.join(format!(".{target_hex}.tmp"));
    let mut journal = Journal::new();
    let disk_and_claims = (|| -> Result<(TargetDisposition, CommittedGeneration), EffectError> {
        let prev_next_undo = prev_next.clone();
        journal.push(move || remove_entry_any(&prev_next_undo));

        installed::recover_interrupted_generations(ctx.bundle_dir);
        recover_interrupted_previous(ctx.bundle_dir, ctx.previous_dir);

        let (staged_backup, previous_preserved) = match ctx.action {
            UpgradeAction::Upgrade => crate::bundle_lock::stage_upgrade_backup(
                ctx.bundle_dir,
                ctx.previous_dir,
                &prev_next,
                ctx.current_dir,
                ctx.current_installed,
                ctx.staged_installed,
                &target_hex,
                &ctx.settings.config_dir,
            )?,
            UpgradeAction::Rollback => (false, false),
        };

        let claim_attempt_owner = format!(
            "attempt:{}:{}",
            CLAIM_ATTEMPT_SEQ.fetch_add(1, Ordering::Relaxed),
            ctx.staged_installed.generation
        );
        let (disposition, final_installed) = install_generation(
            ctx.bundle_dir,
            ctx.staging,
            ctx.staged_installed,
            ctx.current_dir,
            &mut journal,
            |j| {
                ctx.staged_installed
                    .manifest
                    .register_claims_with_owner(
                        ctx.modules.settings.claim_types.as_ref(),
                        &claim_attempt_owner,
                    )
                    .map_err(|e| failed(ROLLED_BACK, e.to_string()))?;
                let undo_modules = Arc::clone(ctx.modules);
                let undo_owner = claim_attempt_owner.clone();
                j.push(move || unregister_attempt_claims(&undo_modules, &undo_owner));

                if staged_backup {
                    remove_entry_any(&prev_old);
                    let had_prev_old = if std::fs::symlink_metadata(ctx.previous_dir).is_ok() {
                        rename_dir(ctx.previous_dir, &prev_old, "stash .previous.old")?;
                        true
                    } else {
                        false
                    };
                    let undo_prev = ctx.previous_dir.to_path_buf();
                    let undo_prev_old = prev_old.clone();
                    if let Err(err) = rename_dir(&prev_next, ctx.previous_dir, "backup .previous") {
                        if had_prev_old {
                            let _ = rename_dir(&prev_old, ctx.previous_dir, "restore .previous");
                        }
                        return Err(err);
                    }
                    j.push_fallible(move || {
                        remove_entry_any(&undo_prev);
                        if had_prev_old {
                            rename_dir(&undo_prev_old, &undo_prev, "restore .previous")
                                .map_err(|e| e.message)?;
                        }
                        Ok(())
                    });
                }
                Ok(())
            },
        )?;

        let final_class = class::class_of(&final_installed.dir, ctx.to_generation)
            .0
            .name()
            .to_owned();
        Ok((
            disposition,
            CommittedGeneration {
                previous_preserved,
                final_installed,
                final_class,
                claim_attempt_owner: Some(claim_attempt_owner),
            },
        ))
        // Note: cleanup runs below after journal.commit().
    })();

    let (disposition, committed) = match disk_and_claims {
        Ok(ok) => {
            journal.commit();
            ok
        }
        Err(mut err) => {
            let rollback_errors = journal.rollback();
            if !rollback_errors.is_empty() {
                err.message = format!(
                    "{}; rollback_errors={}",
                    err.message,
                    rollback_errors.join("; ")
                );
            }
            if let Some(daemon) = daemon
                && let Err(restore_err) = daemon
                    .replace_bundle_declarations(ctx.bundle.to_owned(), old_views, old_rules)
                    .await
            {
                err.message = format!(
                    "{}; kernel_restore_errors=replace_bundle_declarations: {restore_err}",
                    err.message
                );
            }
            stop_candidate(ctx.settings, ctx.modules, ctx.candidate_proc, ctx.principal).await;
            return Err(err);
        }
    };

    remove_entry_any(&prev_old);
    remove_entry_any(&target_tmp);
    if let TargetDisposition::ReplacedStashed(target_old) = &disposition {
        remove_entry_any(target_old);
    }
    match ctx.action {
        UpgradeAction::Upgrade => {
            if ctx.current_dir == Some(ctx.bundle_dir) {
                clean_flat_root(ctx.bundle_dir);
            }
        }
        UpgradeAction::Rollback => {
            remove_entry_any(ctx.previous_dir);
            remove_entry_any(&prev_next);
            remove_entry_any(&prev_old);
            if ctx.bundle_dir.join(MANIFEST).is_file() {
                clean_flat_root(ctx.bundle_dir);
            }
        }
    }
    Ok(committed)
}
