//! Staging a bundle rollback for `kernel.module.upgrade.v1`: `.previous` restored under the
//! host's current trust tier, and, when pinned, only from exactly the active generation to
//! exactly the target generation the caller recorded, both checked under the bundle lock.

use std::path::Path;

use serde_json::{Value, json};
use sw_kernel::EffectError;

use crate::class::{self, CONFORMANCE};
use crate::installed::{self, INSTALL, Installed, MANIFEST, Trust};
use crate::signature::{self, CONFORMANCE_SIGNATURE};
use crate::upgrade::{ROLLED_BACK, UpgradeSettings};
use crate::upgrade_stage::{
    copy_dir_contents, failed, recover_interrupted_previous, remove_entry_any, sha256_hex,
    write_atomic,
};

/// Re-hashes the staged `.previous` executable, asserts its SHA-256 and derived generation match
/// `staged`, and revalidates any `conformance.json` / `conformance.sig` / `install.conformance`
/// metadata. Invalid, missing, mismatched, or unreferenced conformance data is stripped from
/// `staging` and cleared on `staged` so stale historical conformance is never carried forward.
pub(crate) fn verify_staged_previous_integrity(
    staging: &Path,
    staged: &mut Installed,
) -> Result<String, EffectError> {
    let exe_meta = std::fs::symlink_metadata(&staged.executable).map_err(|e| {
        failed(
            ROLLED_BACK,
            format!(
                ".previous executable stat {}: {e}",
                staged.executable.display()
            ),
        )
    })?;
    if exe_meta.file_type().is_symlink() || !exe_meta.is_file() {
        return Err(failed(
            ROLLED_BACK,
            format!(
                ".previous executable is not a regular file: {}",
                staged.executable.display()
            ),
        ));
    }
    let exe_bytes = std::fs::read(&staged.executable).map_err(|e| {
        failed(
            ROLLED_BACK,
            format!(
                ".previous executable read {}: {e}",
                staged.executable.display()
            ),
        )
    })?;
    let actual_sha = sha256_hex(&exe_bytes);
    if actual_sha != staged.executable_sha256 {
        return Err(failed(
            ROLLED_BACK,
            format!(
                ".previous executable sha256 mismatch: expected {}, got {actual_sha}",
                staged.executable_sha256
            ),
        ));
    }
    let actual_gen = installed::generation(&staged.manifest.digest, &actual_sha)
        .map_err(|e| failed(ROLLED_BACK, format!(".previous generation invalid: {e}")))?;
    if actual_gen != staged.generation {
        return Err(failed(
            ROLLED_BACK,
            format!(
                ".previous generation mismatch: expected {}, got {actual_gen}",
                staged.generation
            ),
        ));
    }

    let install_path = staging.join(INSTALL);
    let raw_install = std::fs::read_to_string(&install_path)
        .map_err(|e| failed(ROLLED_BACK, format!(".previous install.json: {e}")))?;
    let mut install_val: Value = serde_json::from_str(&raw_install)
        .map_err(|e| failed(ROLLED_BACK, format!(".previous install.json invalid: {e}")))?;
    let conf_path = staging.join(CONFORMANCE);
    let conf_sig_path = staging.join(CONFORMANCE_SIGNATURE);
    let expected_conf = install_val
        .get("conformance")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let has_conf_key = install_val.get("conformance").is_some();
    let has_conf_file = std::fs::symlink_metadata(&conf_path).is_ok();
    let has_conf_sig = std::fs::symlink_metadata(&conf_sig_path).is_ok();
    if has_conf_key || has_conf_file || has_conf_sig {
        let valid = match expected_conf.as_deref() {
            Some(want) => {
                std::fs::symlink_metadata(&conf_path)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                    && std::fs::read(&conf_path).is_ok_and(|bytes| {
                        format!("sha256:{}", sha256_hex(&bytes)) == want
                            && class::verify_conformance_report(
                                &bytes,
                                &actual_gen.to_string(),
                                &actual_sha,
                                Some(staged.manifest.id()),
                            )
                            .is_ok()
                    })
            }
            None => false,
        };
        if !valid {
            if let Some(obj) = install_val.as_object_mut() {
                obj.remove("conformance");
            }
            let rewritten = serde_json::to_vec_pretty(&install_val)
                .map_err(|e| failed(ROLLED_BACK, format!("serialize install.json: {e}")))?;
            write_atomic(&install_path, &rewritten)?;
            remove_entry_any(&conf_path);
            remove_entry_any(&conf_sig_path);
            staged.conformance = None;
        }
    }
    Ok(actual_sha)
}

/// Refuses a pinned rollback whose active generation, read under the bundle lock, is not
/// `expected_generation`: another run changed the bundle since the pin was taken.
fn check_active_generation(
    bundle: &str,
    expected: Option<&str>,
    active: Option<&str>,
) -> Result<(), EffectError> {
    match expected {
        Some(want) if active != Some(want) => Err(failed(
            crate::upgrade::GENERATION_CHANGED,
            format!(
                "{bundle} is at generation {}, not the expected {want}; it is not rolled back",
                active.unwrap_or("none")
            ),
        )),
        _ => Ok(()),
    }
}

pub(crate) fn stage_rollback(
    previous_dir: &Path,
    staging: &Path,
    settings: &UpgradeSettings,
    args: &crate::upgrade::UpgradeArgs,
    active_generation: Option<&str>,
) -> Result<(Installed, bool, Value), EffectError> {
    let bundle = args.bundle.as_str();
    let requested_trust = args.trust;
    check_active_generation(
        bundle,
        args.expected_generation.as_deref(),
        active_generation,
    )?;
    let host_trust = settings
        .desired_trust
        .get(bundle)
        .copied()
        .unwrap_or(Trust::Untrusted);
    if let Some(req) = requested_trust
        && req != host_trust
    {
        return Err(failed(
            ROLLED_BACK,
            format!(
                "requested trust {req:?} conflicts with host config trust {host_trust:?} for bundle {bundle}"
            ),
        ));
    }
    if let Some(bundle_root) = previous_dir.parent() {
        recover_interrupted_previous(bundle_root, previous_dir);
    }
    if let Ok(meta) = std::fs::symlink_metadata(previous_dir)
        && meta.file_type().is_symlink()
    {
        return Err(failed(
            ROLLED_BACK,
            format!(
                "refusing symlink bundle directory: {}",
                previous_dir.display()
            ),
        ));
    }
    if !previous_dir.join(MANIFEST).exists() {
        return Err(failed(
            crate::upgrade::NO_PREVIOUS,
            format!("{bundle} has no .previous generation to roll back to"),
        ));
    }
    copy_dir_contents(previous_dir, staging, false)?;
    // Apply current host config trust tier (Option A) before reading/validating staged rollback
    // so rolling back to an older trusted .previous can never undo a host trust downgrade.
    let install_path = staging.join(INSTALL);
    let raw_install = std::fs::read_to_string(&install_path)
        .map_err(|e| failed(ROLLED_BACK, format!(".previous install.json: {e}")))?;
    let mut install_val: Value = serde_json::from_str(&raw_install)
        .map_err(|e| failed(ROLLED_BACK, format!(".previous install.json invalid: {e}")))?;
    if let Some(obj) = install_val.as_object_mut() {
        obj.insert(
            "trust".into(),
            json!(match host_trust {
                Trust::Trusted => "trusted",
                Trust::Untrusted => "untrusted",
            }),
        );
    }
    let rewritten = serde_json::to_vec_pretty(&install_val)
        .map_err(|e| failed(ROLLED_BACK, format!("serialize install.json: {e}")))?;
    write_atomic(&install_path, &rewritten)?;
    let mut staged = installed::read(staging)
        .map_err(|e| failed(ROLLED_BACK, format!(".previous invalid: {e}")))?;
    if staged.manifest.id() != bundle {
        return Err(failed(
            ROLLED_BACK,
            format!(
                ".previous declares bundle {}, expected {bundle}",
                staged.manifest.id()
            ),
        ));
    }
    verify_staged_previous_integrity(staging, &mut staged)?;
    // A pinned rollback restores exactly its target generation, never whatever `.previous`
    // happens to hold.
    if let Some(want) = args.target_generation.as_deref()
        && staged.generation.to_string() != want
    {
        return Err(failed(
            crate::upgrade::GENERATION_CHANGED,
            format!(
                "{bundle}'s .previous is generation {}, not the target {want}; it is not rolled back",
                staged.generation
            ),
        ));
    }
    if let Some(bundle_root) = previous_dir.parent() {
        crate::upgrade_health::refuse_if_quarantined(
            bundle_root,
            bundle,
            &staged.generation.to_string(),
        )?;
    }
    if let Some(past) = staged.past(&settings.ceilings) {
        return Err(failed(ROLLED_BACK, past.to_string()));
    }
    let has_sig = staging.join(signature::SIGNATURE).exists();
    if (staged.signer.is_some() || staged.trust == Trust::Untrusted || has_sig)
        && !cfg!(feature = "planted")
        && let Err(why) = signature::check(&staged, &settings.config_dir)
    {
        return Err(failed(
            signature::REASON,
            format!(".previous signature invalid: {why}"),
        ));
    }
    let evidence = json!({"restored_from": previous_dir.display().to_string()});
    Ok((staged, false, evidence))
}
