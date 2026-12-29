//! Monotonic per-channel anti-rollback floor enforcement.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use jiff::Timestamp;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::version;

use crate::layout::{
    STAGED_FILENAME, STATE_CURRENT, UPDATE_STATE_FILENAME, UpdateState, UpdaterClock, install_root,
    now_rfc3339, read_update_state, write_update_state,
};
use crate::manifest::{CHANNEL_BETA, CHANNEL_CANARY, CHANNEL_STABLE, ReleaseManifest};

/// Reason code emitted when an upgrade or rollback is blocked by the anti-rollback floor.
pub const REASON_ROLLBACK_BLOCKED: &str = "SW_UPDATE_ROLLBACK_BLOCKED";

/// Options configuring rollback execution.
#[derive(Debug, Clone, Copy, Default)]
pub struct RollbackOptions {
    /// Permits rolling back below the recorded per-channel anti-rollback floor.
    pub allow_downgrade: bool,
}

/// Returns true for signed remote channels subject to anti-rollback floors.
pub fn is_signed_remote_channel(channel: &str) -> bool {
    matches!(
        channel.trim(),
        CHANNEL_STABLE | CHANNEL_BETA | CHANNEL_CANARY
    )
}

/// Derives a release's monotonic epoch in Unix seconds from `manifest.build_date`.
pub fn manifest_release_epoch(manifest: &ReleaseManifest) -> CliResult<i64> {
    let raw = manifest.build_date.trim();
    if raw.is_empty() {
        return Ok(0);
    }
    let ts = raw.parse::<Timestamp>().map_err(|e| {
        CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!("release manifest build_date {raw:?} is not valid RFC3339"),
        )
        .with_cause(e)
    })?;
    Ok(ts.as_second().max(0))
}

/// Enforces the monotonic per-channel release epoch floor (and same-epoch semver ordering)
/// before staging or activating a signed non-local release.
pub fn check_anti_rollback(
    home: &Path,
    manifest: &ReleaseManifest,
    current_version: &str,
    allow_downgrade: bool,
) -> CliResult<()> {
    check_policy(home, manifest, current_version, allow_downgrade, true)
}

/// Enforces the monotonic per-channel release epoch floor for explicit rollbacks without
/// rejecting an adjacent release sharing the exact same `build_date` epoch.
pub fn check_anti_rollback_floor(
    home: &Path,
    manifest: &ReleaseManifest,
    allow_downgrade: bool,
) -> CliResult<()> {
    check_policy(home, manifest, "", allow_downgrade, false)
}

/// Blocks rolling back to a legacy manifest-less target while a floor is active unless
/// `allow_downgrade` is true.
pub fn check_legacy_rollback_floor(home: &Path, ver: &str, allow_downgrade: bool) -> CliResult<()> {
    let channel = version::channel_of(ver);
    if !is_signed_remote_channel(channel) {
        return Ok(());
    }
    let Some(state) = read_update_state(home)? else {
        return Ok(());
    };
    let floor = state.min_release_epoch.get(channel).copied().unwrap_or(0);
    if floor <= 0 || allow_downgrade {
        return Ok(());
    }
    Err(CliError::new(
        REASON_ROLLBACK_BLOCKED,
        format!(
            "refusing rollback to legacy target {ver} on channel {channel} without a signed manifest while floor {floor} is active"
        ),
    )
    .with_hint(
        "Re-run with --allow-downgrade to intentionally downgrade below the recorded floor",
    ))
}

fn check_policy(
    home: &Path,
    manifest: &ReleaseManifest,
    current_version: &str,
    allow_downgrade: bool,
    check_same_epoch_semver: bool,
) -> CliResult<()> {
    if !is_signed_remote_channel(&manifest.channel) {
        return Ok(());
    }
    let epoch = manifest_release_epoch(manifest)?;
    let Some(state) = read_update_state(home)? else {
        return Ok(());
    };
    let floor = state
        .min_release_epoch
        .get(&manifest.channel)
        .copied()
        .unwrap_or(0);
    if floor <= 0 || allow_downgrade {
        return Ok(());
    }
    if epoch < floor {
        return Err(CliError::new(
            REASON_ROLLBACK_BLOCKED,
            format!(
                "refusing downgrade to {} on channel {} (epoch {epoch} < recorded floor {floor})",
                manifest.version, manifest.channel
            ),
        )
        .with_hint(
            "Re-run with --allow-downgrade to intentionally downgrade below the recorded floor",
        ));
    }
    if check_same_epoch_semver
        && epoch == floor
        && state.state == STATE_CURRENT
        && !current_version.is_empty()
        && version::channel_of(current_version) == manifest.channel
        && version::compare_versions(&manifest.version, current_version) == Some(Ordering::Less)
    {
        return Err(CliError::new(
            REASON_ROLLBACK_BLOCKED,
            format!(
                "refusing downgrade from {current_version} to {} on channel {} (same epoch {floor})",
                manifest.version, manifest.channel
            ),
        )
        .with_hint(
            "Re-run with --allow-downgrade to intentionally downgrade below the recorded floor",
        ));
    }
    Ok(())
}

/// Computes the updated `min_release_epoch` map after activating `manifest`.
pub fn compute_updated_floors(
    home: &Path,
    manifest: &ReleaseManifest,
    allow_downgrade: bool,
) -> CliResult<BTreeMap<String, i64>> {
    let mut floors = read_update_state(home)?
        .map(|s| s.min_release_epoch)
        .unwrap_or_default();
    if is_signed_remote_channel(&manifest.channel) {
        let epoch = manifest_release_epoch(manifest)?;
        if epoch > 0 {
            let cur = floors.get(&manifest.channel).copied().unwrap_or(0);
            if allow_downgrade || epoch > cur {
                floors.insert(manifest.channel.clone(), epoch);
            }
        }
    }
    Ok(floors)
}

/// Advances and persists `min_release_epoch[channel]` without clearing `staged.json`.
pub fn advance_and_persist_floor(
    home: &Path,
    manifest: &ReleaseManifest,
    allow_downgrade: bool,
    clock: &dyn UpdaterClock,
) -> CliResult<()> {
    let floors = compute_updated_floors(home, manifest, allow_downgrade)?;
    if floors.is_empty() {
        return Ok(());
    }
    write_update_state(
        home,
        &UpdateState {
            schema_version: 1,
            state: STATE_CURRENT.to_owned(),
            available_version: manifest.version.clone(),
            manifest_digest: String::new(),
            pinned_operations: Vec::new(),
            min_release_epoch: floors,
            error: None,
            updated_at: now_rfc3339(clock),
        },
    )
}

/// Persists updated floors (or removes `update-state.json` when empty) and removes `staged.json`.
pub fn clear_staged_and_update_floor(
    home: &Path,
    manifest: &ReleaseManifest,
    allow_downgrade: bool,
    clock: &dyn UpdaterClock,
) -> CliResult<()> {
    let floors = compute_updated_floors(home, manifest, allow_downgrade)?;
    let root = install_root(home);
    if floors.is_empty() {
        remove_if_exists(&root.join(UPDATE_STATE_FILENAME))?;
    } else {
        write_update_state(
            home,
            &UpdateState {
                schema_version: 1,
                state: STATE_CURRENT.to_owned(),
                available_version: manifest.version.clone(),
                manifest_digest: String::new(),
                pinned_operations: Vec::new(),
                min_release_epoch: floors,
                error: None,
                updated_at: now_rfc3339(clock),
            },
        )?;
    }
    remove_if_exists(&root.join(STAGED_FILENAME))
}

fn remove_if_exists(path: &Path) -> CliResult<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CliError::new(
            "SW_UPDATE_INSTALL_FAILED",
            format!("cannot remove {}", path.display()),
        )
        .with_cause(e)),
    }
}
