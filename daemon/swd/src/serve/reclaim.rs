//! Artifact retention policy parsing and offline `--reclaim-store` execution for `swd`.

use std::path::Path;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_kernel::{ArtifactRetention, NotificationRule, Registry, ViewDecl};

use crate::SwdError;
use crate::flags::Flags;

pub(super) const ENV_MAX_AGE_DAYS: &str = "SWD_ARTIFACT_MAX_AGE_DAYS";
pub(super) const ENV_MAX_MB: &str = "SWD_ARTIFACT_MAX_MB";
pub(super) const DEFAULT_MAX_AGE_DAYS: u64 = 7;
pub(super) const DEFAULT_MAX_MB: u64 = 256;
pub(super) const DEFAULT_BATCH_LIMIT: usize = 2_048;

const MIB: u64 = 1024 * 1024;

/// Resolves artifact retention from optional CLI overrides and environment variables.
/// - `0` disables that dimension (`None`).
/// - If both dimensions resolve to `None`, returns `Ok(None)`.
/// - Malformed env values log a warning and fall back to the default so a typo never crashes
///   daemon startup.
pub(super) fn artifact_retention_from_env(
    max_age_days_override: Option<u64>,
    max_mb_override: Option<u64>,
) -> Result<Option<ArtifactRetention>, SwdError> {
    let age_env = std::env::var(ENV_MAX_AGE_DAYS).ok();
    let mb_env = std::env::var(ENV_MAX_MB).ok();
    artifact_retention_from_vars(
        max_age_days_override,
        max_mb_override,
        age_env.as_deref(),
        mb_env.as_deref(),
    )
}

fn parse_env_u64(name: &str, raw: Option<&str>, default: u64) -> u64 {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return default;
    };
    match val.parse::<u64>() {
        Ok(parsed) => parsed,
        Err(error) => {
            tracing::warn!(env = name, value = val, %error, default, "ignoring malformed artifact retention env value; falling back to default");
            default
        }
    }
}

pub(super) fn artifact_retention_from_vars(
    max_age_days_override: Option<u64>,
    max_mb_override: Option<u64>,
    age_env: Option<&str>,
    mb_env: Option<&str>,
) -> Result<Option<ArtifactRetention>, SwdError> {
    let days = max_age_days_override
        .unwrap_or_else(|| parse_env_u64(ENV_MAX_AGE_DAYS, age_env, DEFAULT_MAX_AGE_DAYS));
    let mb = max_mb_override.unwrap_or_else(|| parse_env_u64(ENV_MAX_MB, mb_env, DEFAULT_MAX_MB));

    let max_age = if days == 0 {
        None
    } else {
        let hours = i64::try_from(days.saturating_mul(24)).unwrap_or(i64::MAX);
        // Clamp against SignedDuration overflow so absurd values behave as "no expiry" cleanly.
        let secs = hours.checked_mul(3600).unwrap_or(i64::MAX);
        Some(SignedDuration::from_secs(secs))
    };
    let max_bytes = if mb == 0 {
        None
    } else {
        Some(mb.saturating_mul(MIB))
    };

    if max_age.is_none() && max_bytes.is_none() {
        return Ok(None);
    }
    Ok(Some(ArtifactRetention {
        max_age,
        max_bytes,
        batch_limit: DEFAULT_BATCH_LIMIT,
    }))
}

/// Dispatches `--print-registry`, `--reclaim-store`, or `--check-store` without starting the
/// socket, tailnet, or daemon lifetime. Returns `Ok(true)` if an offline command ran.
pub(super) fn try_run_offline_mode(
    flags: &Flags,
    extras: &dyn super::Extras,
    clock: &std::sync::Arc<dyn sw_compute::Clock>,
    config: &crate::config::Config,
    paths: &super::Paths,
    running: crate::readiness::Running,
) -> Result<bool, SwdError> {
    if !(flags.print_registry || flags.check_store || flags.reclaim_store) {
        return Ok(false);
    }
    // `--print-registry` emits the daemon's complete built-in capability catalog for
    // generated client names and agent skills regardless of whether the host has a
    // VPN configured in its local forge.yaml.
    let mut effective = config.clone();
    if flags.print_registry && effective.vpn.mode.is_none() && effective.vpn.placement.is_none() {
        effective.vpn.mode = Some("managed".into());
    }
    let super::Composed { composition, .. } = super::compose(
        extras,
        clock,
        &effective,
        paths,
        running,
        super::Tailnet::off(),
    )?;
    if flags.print_registry {
        super::out(&super::bootstrap::registry_rows(&composition)?)?;
    } else if flags.reclaim_store {
        super::out(&run_offline(
            &paths.store,
            &composition.registry,
            &composition.views,
            &composition.notifications,
            clock.now(),
            flags,
        )?)?;
    } else {
        super::out(&super::bootstrap::check_store_row(
            &paths.store,
            &composition.registry,
        )?)?;
    }
    Ok(true)
}

/// Startup retention policy wired into `KernelConfig`.
pub(super) fn startup_retention(
    max_age_days_override: Option<u64>,
    max_mb_override: Option<u64>,
) -> Option<ArtifactRetention> {
    artifact_retention_from_env(max_age_days_override, max_mb_override)
        .unwrap_or(Some(ArtifactRetention::default()))
}

fn disabled_retention() -> ArtifactRetention {
    ArtifactRetention {
        max_age: None,
        max_bytes: None,
        batch_limit: 0,
    }
}

fn resolve_offline_policy(
    max_age_days_override: Option<u64>,
    max_mb_override: Option<u64>,
    age_env: Option<&str>,
    mb_env: Option<&str>,
) -> Result<ArtifactRetention, SwdError> {
    Ok(
        artifact_retention_from_vars(max_age_days_override, max_mb_override, age_env, mb_env)?
            .unwrap_or_else(disabled_retention),
    )
}

/// Executes `swd --reclaim-store` without starting the socket, tailnet, or allocating an epoch.
pub(super) fn run_offline(
    store: &Path,
    registry: &Registry,
    views: &[ViewDecl],
    notifications: &[NotificationRule],
    now: Timestamp,
    flags: &Flags,
) -> Result<Value, SwdError> {
    let age_env = std::env::var(ENV_MAX_AGE_DAYS).ok();
    let mb_env = std::env::var(ENV_MAX_MB).ok();
    let policy = resolve_offline_policy(
        flags.artifact_max_age_days,
        flags.artifact_max_mb,
        age_env.as_deref(),
        mb_env.as_deref(),
    )?;
    let report =
        sw_kernel::reclaim_store_offline(store, registry, views, notifications, now, policy)?;
    Ok(json!({
        "store": store,
        "artifacts_deleted": report.artifacts_deleted,
        "artifact_bytes_deleted": report.artifact_bytes_deleted,
        "outbox_pruned": report.outbox_pruned,
        "auto_vacuum_before": report.reclaim.auto_vacuum_before,
        "auto_vacuum_after": report.reclaim.auto_vacuum_after,
        "bytes_before": report.reclaim.bytes_before,
        "bytes_after": report.reclaim.bytes_after,
        "reclaimed_bytes": report.reclaim.bytes_before.saturating_sub(report.reclaim.bytes_after),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_time() -> Timestamp {
        "2026-12-01T00:00:00Z".parse().unwrap()
    }

    #[test]
    fn defaults_and_overrides_and_disabling() {
        let def = artifact_retention_from_vars(None, None, None, None)
            .unwrap()
            .unwrap();
        assert_eq!(def.max_age, Some(SignedDuration::from_hours(7 * 24)));
        assert_eq!(def.max_bytes, Some(256 * MIB));
        assert_eq!(def.batch_limit, 2_048);

        let from_env = artifact_retention_from_vars(None, None, Some("14"), Some("64"))
            .unwrap()
            .unwrap();
        assert_eq!(from_env.max_age, Some(SignedDuration::from_hours(14 * 24)));
        assert_eq!(from_env.max_bytes, Some(64 * MIB));

        // CLI overrides env.
        let cli = artifact_retention_from_vars(Some(3), Some(0), Some("14"), Some("64"))
            .unwrap()
            .unwrap();
        assert_eq!(cli.max_age, Some(SignedDuration::from_hours(3 * 24)));
        assert_eq!(cli.max_bytes, None);

        // Both zero disables automatic pruning.
        assert_eq!(
            artifact_retention_from_vars(Some(0), Some(0), None, None).unwrap(),
            None
        );
        assert_eq!(
            artifact_retention_from_vars(None, None, Some("0"), Some("0")).unwrap(),
            None
        );
    }

    #[test]
    fn malformed_env_values_fall_back_to_defaults() {
        let policy = artifact_retention_from_vars(None, None, Some("not-a-num"), Some("-5"))
            .unwrap()
            .unwrap();
        assert_eq!(
            policy.max_age,
            Some(SignedDuration::from_hours(DEFAULT_MAX_AGE_DAYS as i64 * 24))
        );
        assert_eq!(policy.max_bytes, Some(DEFAULT_MAX_MB * MIB));
    }

    #[test]
    fn resolve_offline_policy_keeps_disabled_instead_of_restoring_defaults() {
        // Both env vars 0 -> disabled (NOT 7d / 256 MiB defaults).
        let env_disabled = resolve_offline_policy(None, None, Some("0"), Some("0")).unwrap();
        assert_eq!(env_disabled.max_age, None);
        assert_eq!(env_disabled.max_bytes, None);
        assert_eq!(env_disabled.batch_limit, 0);

        // Mixed CLI 0 + env 0 -> disabled.
        let mixed_disabled = resolve_offline_policy(Some(0), None, Some("14"), Some("0")).unwrap();
        assert_eq!(mixed_disabled.max_age, None);
        assert_eq!(mixed_disabled.max_bytes, None);
        assert_eq!(mixed_disabled.batch_limit, 0);

        let mixed_disabled_rev =
            resolve_offline_policy(None, Some(0), Some("0"), Some("64")).unwrap();
        assert_eq!(mixed_disabled_rev.max_age, None);
        assert_eq!(mixed_disabled_rev.max_bytes, None);
        assert_eq!(mixed_disabled_rev.batch_limit, 0);

        // Startup retention respects CLI flags (including disabling both).
        assert_eq!(startup_retention(Some(0), Some(0)), None);
        let cli_startup = startup_retention(Some(3), Some(32)).unwrap();
        assert_eq!(
            cli_startup.max_age,
            Some(SignedDuration::from_hours(3 * 24))
        );
        assert_eq!(cli_startup.max_bytes, Some(32 * MIB));
    }

    #[test]
    fn run_offline_reports_json_and_fails_on_missing_store() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope.db");
        let empty_registry = sw_kernel::RegistryBuilder::new(1).build().unwrap();
        let flags = Flags {
            reclaim_store: true,
            ..Flags::default()
        };
        assert!(run_offline(&missing, &empty_registry, &[], &[], base_time(), &flags).is_err());

        // Create a real store via Kernel::open (no epoch added by run_offline).
        let db = dir.path().join("swd.db");
        {
            let _ = sw_kernel::Kernel::open(
                &db,
                sw_kernel::RegistryBuilder::new(1).build().unwrap(),
                sw_kernel::policy::Policy {
                    layers: vec![],
                    ceilings: std::collections::BTreeMap::new(),
                    saved: sw_kernel::policy::Saved::new("empty", vec![]).unwrap(),
                    evaluator: sw_digest::digest("{}").unwrap(),
                },
                sw_kernel::KernelConfig::default(),
                Box::new(sw_kernel::RngIds::seeded(1)),
                base_time(),
            )
            .unwrap();
        }
        let disabled = Flags {
            reclaim_store: true,
            artifact_max_age_days: Some(0),
            artifact_max_mb: Some(0),
            ..Flags::default()
        };
        let row = run_offline(&db, &empty_registry, &[], &[], base_time(), &disabled).unwrap();
        assert_eq!(row["store"], json!(db));
        assert_eq!(row["artifacts_deleted"], json!(0));
        assert_eq!(row["artifact_bytes_deleted"], json!(0));
        assert_eq!(row["auto_vacuum_after"], json!(2));
        assert!(row.get("reclaimed_bytes").is_some());
    }
}
