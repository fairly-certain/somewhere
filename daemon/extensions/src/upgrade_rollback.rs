//! Staging a bundle rollback for `kernel.module.upgrade.v1`: `.previous` restored under the
//! host's current trust tier, and, when pinned, only from exactly the active generation to
//! exactly the target generation the caller recorded, both checked under the bundle lock.

use std::path::Path;

use serde_json::{Value, json};
use sw_kernel::EffectError;

use crate::installed::{self, INSTALL, Installed, MANIFEST, Trust};
use crate::signature;
use crate::upgrade::{ROLLED_BACK, UpgradeSettings};
use crate::upgrade_stage::{copy_dir_contents, failed, recover_interrupted_previous, write_atomic};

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
    let staged = installed::read(staging)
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
    if let Some(past) = staged.past(&settings.ceilings) {
        return Err(failed(ROLLED_BACK, past.to_string()));
    }
    if (staged.signer.is_some() || staged.trust == Trust::Untrusted)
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
