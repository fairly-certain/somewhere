//! Transactional commit & rollback for `kernel.module.upgrade.v1`: validates claims, swaps
//! kernel Views/notification rules, rotates `.previous`, writes `<digest>/` + `.current`, and
//! restores `.current`, flat root, kernel declarations, and candidate process if any step fails.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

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

#[derive(Debug, Clone)]
enum OldCurrentPointer {
    Symlink(PathBuf),
    File(Vec<u8>),
    Absent,
}

fn snapshot_current_pointer(current_ptr: &Path) -> Result<OldCurrentPointer, EffectError> {
    match std::fs::symlink_metadata(current_ptr) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(OldCurrentPointer::Absent),
        Err(err) => Err(failed(
            ROLLED_BACK,
            format!("stat {}: {err}", current_ptr.display()),
        )),
        Ok(meta) if meta.file_type().is_symlink() => std::fs::read_link(current_ptr)
            .map(OldCurrentPointer::Symlink)
            .map_err(|err| {
                failed(
                    ROLLED_BACK,
                    format!("readlink {}: {err}", current_ptr.display()),
                )
            }),
        Ok(meta) if meta.is_file() => std::fs::read(current_ptr)
            .map(OldCurrentPointer::File)
            .map_err(|err| {
                failed(
                    ROLLED_BACK,
                    format!("read {}: {err}", current_ptr.display()),
                )
            }),
        Ok(_) => Err(failed(
            ROLLED_BACK,
            format!("unexpected file type at {}", current_ptr.display()),
        )),
    }
}

fn restore_current_pointer(current_ptr: &Path, old: &OldCurrentPointer) {
    match old {
        OldCurrentPointer::Symlink(target) => {
            let tmp =
                current_ptr.with_file_name(format!(".current.restore.{}", std::process::id()));
            let _ = std::fs::remove_file(&tmp);
            if std::os::unix::fs::symlink(target, &tmp).is_ok() {
                let _ = rename_dir(&tmp, current_ptr, "restore .current symlink");
            }
        }
        OldCurrentPointer::File(bytes) => {
            let _ = write_atomic(current_ptr, bytes);
        }
        OldCurrentPointer::Absent => {
            let _ = std::fs::remove_file(current_ptr);
        }
    }
}

pub(crate) struct CommitContext<'a> {
    pub(crate) settings: &'a UpgradeSettings,
    pub(crate) modules: Option<&'a Arc<Modules>>,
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
}

async fn stop_candidate(
    settings: &UpgradeSettings,
    modules: Option<&Arc<Modules>>,
    candidate_proc: &Arc<Process>,
    principal: Option<&str>,
) {
    candidate_proc.stop(&settings.kill_group).await;
    if let (Some(modules), Some(principal)) = (modules, principal) {
        modules.close_broker_if_unused(principal);
    }
}

enum TargetDisposition {
    Unchanged,
    CreatedNew,
    ReplacedStashed(PathBuf),
}

fn verified_unchanged_target(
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
fn prepare_target_tmp_dir(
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
fn commit_target_tmp_dir(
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

/// Atomically updates `<bundle_root>/.current` to point to `digest_hex`.
fn write_current_pointer(bundle_root: &Path, digest_hex: &str) -> Result<(), EffectError> {
    write_atomic(&bundle_root.join(installed::CURRENT), digest_hex.as_bytes())
}

fn unregister_attempt_claims(modules: Option<&Arc<Modules>>, owner: &str) {
    if let Some(modules) = modules {
        crate::manifest::Manifest::unregister_claims_by_owner(
            modules.settings.claim_types.as_ref(),
            owner,
        );
    }
}

fn rollback_target_dir(
    target_dir: &Path,
    disposition: &TargetDisposition,
    current_dir: Option<&Path>,
) {
    match disposition {
        TargetDisposition::Unchanged => {}
        TargetDisposition::ReplacedStashed(target_old) => {
            remove_entry_any(target_dir);
            let _ = rename_dir(target_old, target_dir, "restore existing target");
        }
        TargetDisposition::CreatedNew => {
            if current_dir != Some(target_dir) {
                remove_entry_any(target_dir);
            }
        }
    }
}

fn rollback_previous_swap(
    staged_backup: bool,
    had_prev_old: bool,
    previous_dir: &Path,
    prev_old: &Path,
) {
    if staged_backup {
        remove_entry_any(previous_dir);
        if had_prev_old {
            let _ = rename_dir(prev_old, previous_dir, "restore .previous");
        }
    }
}

/// Atomically commits declarations, `.previous` backup, `<digest>/` + `.current`, and claim types.
/// On any failure before completion, restores `.current`, flat manifest, and kernel declarations
/// and stops `candidate_proc` so the previous generation stays live and serving.
pub(crate) async fn commit_generation_transactional(
    ctx: CommitContext<'_>,
) -> Result<CommittedGeneration, EffectError> {
    if let Some(modules) = ctx.modules
        && let Err(err) = ctx.staged_installed.manifest.validate_claims(
            modules.settings.claim_types.as_ref(),
            &ctx.staged_installed.generation,
        )
    {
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
    let current_ptr = ctx.bundle_dir.join(installed::CURRENT);
    let old_current = match snapshot_current_pointer(&current_ptr) {
        Ok(old) => old,
        Err(err) => {
            stop_candidate(ctx.settings, ctx.modules, ctx.candidate_proc, ctx.principal).await;
            return Err(err);
        }
    };

    let daemon: Option<&Daemon> = ctx
        .modules
        .and_then(|m| ctx.settings.daemon.get().or_else(|| m.slot.get()));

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
    let disk_and_claims = (|| -> Result<CommittedGeneration, EffectError> {
        // Acquire the same `<bundle_dir>/.lock` cross-process advisory flock used by the
        // offline Go publisher before mutating generations or `.current`.
        let _bundle_lock = crate::bundle_lock::lock_bundle_dir(ctx.bundle_dir).map_err(|e| {
            failed(
                ROLLED_BACK,
                format!("lock {}: {e}", ctx.bundle_dir.display()),
            )
        })?;
        // Step 1: Recover interrupted generations/previous and stage `.previous.next` backup
        // (for Upgrade), UNLESS reapplying the same active generation (preserving `.previous`).
        installed::recover_interrupted_generations(ctx.bundle_dir);
        recover_interrupted_previous(ctx.bundle_dir, ctx.previous_dir);

        let mut staged_backup = false;
        let same_generation_reapply = ctx
            .current_installed
            .is_some_and(|cur| cur.generation == ctx.staged_installed.generation);
        let previous_preserved = match ctx.action {
            UpgradeAction::Upgrade => {
                if let Some(prev_src) = ctx.current_dir
                    && !same_generation_reapply
                {
                    remove_entry_any(&prev_next);
                    let skip_digest_dirs = prev_src == ctx.bundle_dir;
                    let preserve_exe = ctx.current_installed.and_then(|i| i.executable.file_name());
                    copy_dir_filtered(prev_src, &prev_next, true, skip_digest_dirs, preserve_exe)?;
                    staged_backup = true;
                    true
                } else {
                    std::fs::symlink_metadata(ctx.previous_dir)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                        && installed::read(ctx.previous_dir)
                            .is_ok_and(|prev| prev.generation != ctx.staged_installed.generation)
                }
            }
            UpgradeAction::Rollback => false,
        };

        // Step 2: Prepare and verify `.<target_hex>.tmp` (unless `<target_hex>` is already
        // byte-for-byte identical to `staging`) WITHOUT touching `<target_hex>`, `.previous`, or
        // claims yet.
        std::fs::create_dir_all(ctx.bundle_dir).map_err(|e| {
            failed(
                ROLLED_BACK,
                format!("mkdir {}: {e}", ctx.bundle_dir.display()),
            )
        })?;
        let target_dir = ctx.bundle_dir.join(&target_hex);
        let unchanged_target =
            verified_unchanged_target(&target_dir, ctx.staging, ctx.staged_installed);
        if !unchanged_target {
            if let Err(err) =
                prepare_target_tmp_dir(ctx.staging, &target_dir, &target_tmp, ctx.staged_installed)
            {
                remove_entry_any(&target_tmp);
                return Err(err);
            }
            match installed::read(&target_tmp) {
                Ok(inst) if inst.generation == ctx.staged_installed.generation => {}
                Ok(inst) => {
                    remove_entry_any(&target_tmp);
                    return Err(failed(
                        ROLLED_BACK,
                        format!(
                            "staged install generation {} != expected {}",
                            inst.generation, ctx.staged_installed.generation
                        ),
                    ));
                }
                Err(e) => {
                    remove_entry_any(&target_tmp);
                    return Err(failed(ROLLED_BACK, format!("staged install read: {e}")));
                }
            }
        }

        // Step 3: Register candidate claim types under a per-attempt owner while `<target_hex>`,
        // `.previous`, and `.current` are all still untouched.
        let claim_attempt_owner = format!(
            "attempt:{}:{}",
            CLAIM_ATTEMPT_SEQ.fetch_add(1, Ordering::Relaxed),
            ctx.staged_installed.generation
        );
        if let Some(modules) = ctx.modules
            && let Err(e) = ctx.staged_installed.manifest.register_claims_with_owner(
                modules.settings.claim_types.as_ref(),
                &claim_attempt_owner,
            )
        {
            remove_entry_any(&target_tmp);
            return Err(failed(ROLLED_BACK, e.to_string()));
        }

        // Step 4: Rotate `.previous` -> `.previous.old` and `.previous.next` -> `.previous`
        // before committing `<target_hex>` and `.current`.
        let mut had_prev_old = false;
        if staged_backup {
            remove_entry_any(&prev_old);
            had_prev_old = if std::fs::symlink_metadata(ctx.previous_dir).is_ok() {
                if let Err(err) = rename_dir(ctx.previous_dir, &prev_old, "stash .previous.old") {
                    unregister_attempt_claims(ctx.modules, &claim_attempt_owner);
                    remove_entry_any(&target_tmp);
                    return Err(err);
                }
                true
            } else {
                false
            };
            if let Err(err) = rename_dir(&prev_next, ctx.previous_dir, "backup .previous") {
                if had_prev_old {
                    let _ = rename_dir(&prev_old, ctx.previous_dir, "restore .previous");
                }
                unregister_attempt_claims(ctx.modules, &claim_attempt_owner);
                remove_entry_any(&target_tmp);
                return Err(err);
            }
        }

        // Step 5: Atomically commit `.<target_hex>.tmp` -> `<target_hex>` (or keep `Unchanged`)
        // and publish `.current`. Any error rolls back claims, `.previous`, and `<target_hex>`.
        let disposition = if unchanged_target {
            TargetDisposition::Unchanged
        } else {
            match commit_target_tmp_dir(ctx.bundle_dir, &target_hex, &target_tmp, &target_dir) {
                Ok(disposition) => disposition,
                Err(err) => {
                    unregister_attempt_claims(ctx.modules, &claim_attempt_owner);
                    rollback_previous_swap(
                        staged_backup,
                        had_prev_old,
                        ctx.previous_dir,
                        &prev_old,
                    );
                    remove_entry_any(&target_tmp);
                    return Err(err);
                }
            }
        };
        let final_installed = match installed::read(&target_dir) {
            Ok(installed) => installed,
            Err(e) => {
                unregister_attempt_claims(ctx.modules, &claim_attempt_owner);
                rollback_previous_swap(staged_backup, had_prev_old, ctx.previous_dir, &prev_old);
                rollback_target_dir(&target_dir, &disposition, ctx.current_dir);
                return Err(failed(ROLLED_BACK, format!("final install read: {e}")));
            }
        };
        let final_class = class::class_of(&target_dir, ctx.to_generation)
            .0
            .name()
            .to_owned();

        if let Err(err) = write_current_pointer(ctx.bundle_dir, &target_hex) {
            unregister_attempt_claims(ctx.modules, &claim_attempt_owner);
            rollback_previous_swap(staged_backup, had_prev_old, ctx.previous_dir, &prev_old);
            rollback_target_dir(&target_dir, &disposition, ctx.current_dir);
            return Err(err);
        }

        // Step 6: Remove stashed old backups, temporary staging, and legacy flat-root files
        // (or Rollback `.previous`) only AFTER `.current` has been published.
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
        Ok(CommittedGeneration {
            previous_preserved,
            final_installed,
            final_class,
        })
    })();

    match disk_and_claims {
        Ok(committed) => Ok(committed),
        Err(err) => {
            remove_entry_any(&prev_next);
            remove_entry_any(&target_tmp);
            restore_current_pointer(&current_ptr, &old_current);
            if let Some(daemon) = daemon {
                let _ = daemon
                    .replace_bundle_declarations(ctx.bundle.to_owned(), old_views, old_rules)
                    .await;
            }
            stop_candidate(ctx.settings, ctx.modules, ctx.candidate_proc, ctx.principal).await;
            Err(err)
        }
    }
}
