//! Rollback and privileged helper finalization.

use std::fs;
use std::io;
use std::path::Path;

use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;
use sw_client_cli_core::process::CommandSpec;
use sw_client_cli_core::version;

use crate::anti_rollback::{
    RollbackOptions, check_anti_rollback_floor, check_legacy_rollback_floor,
    clear_staged_and_update_floor,
};
use crate::components::{
    ComponentReceipt, remove_component_receipt, write_component_receipt,
    write_host_component_receipts,
};
use crate::layout::{
    DevOverride, PENDING_PRIVILEGED_FILENAME, PRIVILEGED_FINALIZE_HINT, PendingPrivileged,
    STATE_SCHEMA_VERSION, bin_path, clear_dev_override, current_link, install_root,
    is_valid_return_channel, normalize_return_channel, now_rfc3339, previous_link,
    read_bounded_regular_file, read_dev_override, write_dev_override,
};
use crate::links::{atomic_symlink, optional_trusted_link, trusted_link, version_from_target};
use crate::manifest::{
    CHANNEL_LOCAL, MANIFEST_FILENAME, MAX_MANIFEST_BYTES, parse_release_manifest,
};
use crate::manifest_binary::{file_sha256_and_size, sha256_bytes_hex};
use crate::transaction::{UpdateResult, UpdaterOptions};

/// Swaps `current` and `previous` back without downloading, enforcing anti-rollback floor
/// unless `roll_opts.allow_downgrade` is true.
pub fn rollback(opts: &UpdaterOptions<'_>, roll_opts: RollbackOptions) -> CliResult<UpdateResult> {
    opts.validate_host()?;
    let root = install_root(opts.home_dir);
    let platform = opts.platform();
    let active = bin_path(opts.home_dir, "somewhere");
    let cur_link = current_link(&root);
    let prev_link = previous_link(&root);
    let clock = opts.clock();

    let active_target = trusted_link(&active, &root, &platform)?;
    let previous_target = trusted_link(&prev_link, &root, &platform).map_err(|e| {
        CliError::new(
            "SW_ROLLBACK_UNAVAILABLE",
            "no previous Somewhere version is recorded",
        )
        .with_cause(e)
    })?;
    let cur_target = optional_trusted_link(&cur_link, &root, &platform)?;

    let prev_rel = previous_target
        .strip_prefix(&root)
        .unwrap_or(&previous_target);
    let prev_is_release_dir = prev_rel.starts_with("releases")
        && !previous_target.ends_with("somewhere")
        && !previous_target.ends_with("forge");
    let target_manifest = if prev_is_release_dir {
        let raw = read_bounded_regular_file(
            opts.home_dir,
            &previous_target.join(MANIFEST_FILENAME),
            MAX_MANIFEST_BYTES,
        )?
        .ok_or_else(|| {
            CliError::new(
                "SW_UPDATE_MANIFEST_MISSING",
                "rollback release-manifest.json missing",
            )
        })?;
        let (parsed, _, _, digest12) = parse_release_manifest(&raw)?;
        let want_dir = format!("{}-{digest12}", parsed.version);
        if previous_target.file_name().and_then(|s| s.to_str()) != Some(want_dir.as_str()) {
            return Err(CliError::new(
                "SW_UPDATE_INSTALLED_MISMATCH",
                format!("rollback release directory does not match manifest ({want_dir})"),
            ));
        }
        check_anti_rollback_floor(opts.home_dir, &parsed, roll_opts.allow_downgrade)?;
        Some(parsed)
    } else {
        let ver = version_from_target(&previous_target.display().to_string());
        check_legacy_rollback_floor(opts.home_dir, &ver, roll_opts.allow_downgrade)?;
        None
    };

    let mut result = UpdateResult {
        version: version_from_target(&previous_target.display().to_string()),
        active_path: active.display().to_string(),
        previous_target: cur_target
            .as_ref()
            .unwrap_or(&active_target)
            .display()
            .to_string(),
        release_dir: if prev_is_release_dir {
            previous_target.display().to_string()
        } else {
            String::new()
        },
        ..UpdateResult::default()
    };
    let from_channel = cur_target
        .as_ref()
        .and_then(|c| fs::read(c.join(MANIFEST_FILENAME)).ok())
        .and_then(|raw| {
            parse_release_manifest(&raw)
                .ok()
                .map(|(m, _, _, _)| m.channel)
        })
        .unwrap_or_default();

    // Snapshot all managed links before switching so any failure restores the complete prior state.
    let prev_current = cur_target.clone();
    let restore_all = || -> Vec<CliError> {
        let mut errs = Vec::new();
        if let Err(e) = atomic_symlink(&previous_target, &prev_link) {
            errs.push(e);
        }
        match &prev_current {
            Some(c) => {
                if let Err(e) = atomic_symlink(c, &cur_link) {
                    errs.push(e);
                }
            }
            None if fs::symlink_metadata(&cur_link).is_ok() => {
                if let Err(e) = fs::remove_file(&cur_link) {
                    errs.push(
                        CliError::new(
                            "SW_UPDATE_ACTIVATE_FAILED",
                            "cannot restore absent current link",
                        )
                        .with_cause(e),
                    );
                }
            }
            None => {}
        }
        if let Err(e) = atomic_symlink(&active_target, &active) {
            errs.push(e);
        }
        errs
    };
    let fail_with_restore = |err: CliError| -> CliError {
        let restore_errs = restore_all();
        if restore_errs.is_empty() {
            err
        } else {
            let joined = restore_errs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ");
            CliError::new(
                err.code.clone(),
                format!("{}; rollback restore errors: {joined}", err.message),
            )
        }
    };

    let swap_res: CliResult<()> = (|| {
        if let Some(cur) = &cur_target {
            if prev_is_release_dir {
                atomic_symlink(cur, &prev_link)?;
                atomic_symlink(&previous_target, &cur_link)?;
                let want_active = cur_link.join(&platform).join("somewhere");
                if active_target != want_active {
                    atomic_symlink(&want_active, &active)?;
                }
            } else {
                atomic_symlink(cur, &prev_link)?;
                atomic_symlink(&previous_target, &active)?;
                fs::remove_file(&cur_link).map_err(|e| {
                    CliError::new(
                        "SW_UPDATE_ACTIVATE_FAILED",
                        "cannot remove current link during legacy rollback",
                    )
                    .with_cause(e)
                })?;
            }
        } else if prev_is_release_dir {
            atomic_symlink(&active_target, &prev_link)?;
            atomic_symlink(&previous_target, &cur_link)?;
            atomic_symlink(&cur_link.join(&platform).join("somewhere"), &active)?;
        } else {
            atomic_symlink(&active_target, &prev_link)?;
            atomic_symlink(&previous_target, &active)?;
        }
        Ok(())
    })();
    if let Err(e) = swap_res {
        return Err(fail_with_restore(e));
    }

    if let Some(manifest) = target_manifest {
        if manifest.channel == CHANNEL_LOCAL {
            let return_ch = read_dev_override(opts.home_dir)
                .ok()
                .flatten()
                .map(|d| d.return_channel)
                .filter(|c| is_valid_return_channel(c))
                .unwrap_or_else(|| normalize_return_channel(&from_channel).to_owned());
            let lease = DevOverride {
                schema_version: STATE_SCHEMA_VERSION,
                active: true,
                version: manifest.version.clone(),
                commit: manifest.commit.clone(),
                dirty: manifest.dirty,
                manifest_digest: String::new(),
                installed_at: now_rfc3339(clock.as_ref()),
                return_channel: return_ch,
            };
            write_dev_override(opts.home_dir, &lease)?;
            result.dev_override = Some(lease);
        } else {
            result.cleared_dev_override = clear_dev_override(opts.home_dir)?;
        }
        write_host_component_receipts(
            opts.home_dir,
            &opts.host_os,
            &opts.host_arch,
            &manifest,
            &previous_target,
            clock.as_ref(),
        )?;
        clear_staged_and_update_floor(
            opts.home_dir,
            &manifest,
            roll_opts.allow_downgrade,
            clock.as_ref(),
        )?;
    } else {
        result.cleared_dev_override = clear_dev_override(opts.home_dir)?;
        let ver = result.version.clone();
        let sha = file_sha256_and_size(&previous_target)
            .map(|(s, _)| format!("sha256:{s}"))
            .unwrap_or_default();
        write_component_receipt(
            opts.home_dir,
            ComponentReceipt {
                schema_version: 1,
                component: "somewhere".to_owned(),
                version: ver.clone(),
                commit: String::new(),
                channel: version::channel_of(&ver).to_owned(),
                dev_override: false,
                installed_path: active.display().to_string(),
                binary_sha256: sha,
                service_unit: String::new(),
                installed_at: now_rfc3339(clock.as_ref()),
            },
        )?;
        let _ = remove_component_receipt(opts.home_dir, "swd");
        let _ = remove_component_receipt(opts.home_dir, "sw-artifact-cache");
    }
    Ok(result)
}

/// Installs pending root-owned helpers recorded in `pending-privileged.json` from `current/`.
pub fn finalize_privileged(opts: &UpdaterOptions<'_>) -> CliResult<UpdateResult> {
    opts.validate_host()?;
    let pending_path = install_root(opts.home_dir).join(PENDING_PRIVILEGED_FILENAME);
    let raw = fs::read(&pending_path).map_err(|e| {
        let code = if e.kind() == io::ErrorKind::NotFound {
            "SW_UPDATE_PRIVILEGED_NONE"
        } else {
            "SW_UPDATE_PRIVILEGED_FAILED"
        };
        CliError::new(code, "cannot read pending privileged update").with_cause(e)
    })?;
    let pending: PendingPrivileged = serde_json::from_slice(&raw).map_err(|e| {
        CliError::new(
            "SW_UPDATE_PRIVILEGED_FAILED",
            "invalid pending-privileged.json",
        )
        .with_cause(e)
    })?;
    let cur_dir = fs::canonicalize(current_link(&install_root(opts.home_dir))).map_err(|e| {
        CliError::new("SW_UPDATE_PRIVILEGED_FAILED", "no release is current").with_cause(e)
    })?;
    let pend_dir = fs::canonicalize(&pending.release_dir).map_err(|_| {
        CliError::new(
            "SW_UPDATE_PRIVILEGED_STALE",
            "pending helpers are not for current release",
        )
    })?;
    if pend_dir != cur_dir {
        return Err(CliError::new(
            "SW_UPDATE_PRIVILEGED_STALE",
            format!(
                "pending helpers belong to {}, not current release",
                pending.version
            ),
        )
        .with_hint(format!(
            "Apply the staged release, then run {PRIVILEGED_FINALIZE_HINT}."
        )));
    }
    let manifest_raw = fs::read(cur_dir.join(MANIFEST_FILENAME)).map_err(|e| {
        CliError::new(
            "SW_UPDATE_PRIVILEGED_FAILED",
            "cannot read current manifest",
        )
        .with_cause(e)
    })?;
    let (manifest, _, _, _) = parse_release_manifest(&manifest_raw)?;
    let platform = opts.platform();
    let plat = manifest.platforms.get(&platform).ok_or_else(|| {
        CliError::new(
            "SW_UPDATE_PRIVILEGED_FAILED",
            format!("current release lacks {platform}"),
        )
    })?;
    let mut installs = Vec::new();
    for item in &pending.components {
        let comp = plat.components.get(&item.name).ok_or_else(|| {
            CliError::new(
                "SW_UPDATE_PRIVILEGED_FAILED",
                format!("{} missing in release", item.name),
            )
        })?;
        let want_target = opts.privileged_target(&item.name).ok_or_else(|| {
            CliError::new(
                "SW_UPDATE_PRIVILEGED_FAILED",
                format!("no target for {}", item.name),
            )
        })?;
        if !comp.privileged || Path::new(&item.target) != want_target.as_path() {
            return Err(CliError::new(
                "SW_UPDATE_PRIVILEGED_FAILED",
                "invalid privileged target",
            ));
        }
        let data = fs::read(cur_dir.join(&platform).join(&item.name)).map_err(|e| {
            CliError::new("SW_UPDATE_PRIVILEGED_FAILED", format!("read {}", item.name))
                .with_cause(e)
        })?;
        if sha256_bytes_hex(&data) != comp.binary_sha256
            || i64::try_from(data.len()).unwrap_or(i64::MAX) != comp.size
            || item.staged_sha256 != comp.binary_sha256
        {
            return Err(CliError::new(
                "SW_UPDATE_CHECKSUM_MISMATCH",
                format!("staged {} failed digest check", item.name),
            ));
        }
        installs.push((want_target, item.name.clone(), data));
    }
    let runner = opts.runner();
    for (target, name, data) in installs {
        write_atomic(&target, &data, 0o755, 0o755)?;
        if opts.host_os == "linux" && name == "sw-machined" && opts.privileged_targets.is_none() {
            let out = runner
                .run(&CommandSpec::new("systemctl").args(["try-restart", "sw-machined.service"]))?;
            if !out.success {
                return Err(CliError::new(
                    "SW_UPDATE_PRIVILEGED_FAILED",
                    "service reload failed",
                ));
            }
        }
    }
    let _ = fs::remove_file(&pending_path);
    Ok(UpdateResult {
        version: manifest.version,
        active_path: bin_path(opts.home_dir, "somewhere").display().to_string(),
        release_dir: cur_dir.display().to_string(),
        manifest_digest: pending.manifest_digest,
        ..UpdateResult::default()
    })
}
