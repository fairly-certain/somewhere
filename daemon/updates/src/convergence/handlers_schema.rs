//! Input/output JSON schemas and argument structs for convergence capability handlers.

use serde::Deserialize;

pub(super) const HOST_UPGRADE_INPUT: &str = r#"{"type":"object","additionalProperties":false,"required":["target_version"],"properties":{"target_version":{"type":"string","minLength":1,"maxLength":128},"host":{"type":"string","maxLength":128},"channel":{"type":"string","enum":["stable","beta","canary","local"]},"manifest_digest":{"type":"string","maxLength":128},"allow_quarantined":{"type":"boolean"},"dry_run":{"type":"boolean"}}}"#;
pub(super) const HOST_UPGRADE_OUTPUT: &str = r#"{"type":"object","properties":{"host":{"type":"string"},"target_version":{"type":"string"},"upgraded":{"type":"boolean"},"dry_run":{"type":"boolean"},"executor":{"type":"string","enum":["live","simulated"]},"manifest_digest":{"type":"string"},"activation":{"type":"string"},"pending_privileged":{"type":"boolean"},"rows":{"type":"array"}}}"#;

pub(super) const BUNDLE_SYNC_INPUT: &str = r#"{"type":"object","additionalProperties":false,"required":["bundle"],"properties":{"bundle":{"type":"string","minLength":1,"maxLength":128},"version":{"type":"string","maxLength":128},"digest":{"type":"string","maxLength":128},"target_host":{"type":"string","maxLength":128},"trust":{"type":"string","enum":["trusted","untrusted"]},"dry_run":{"type":"boolean"}}}"#;
pub(super) const BUNDLE_SYNC_OUTPUT: &str = r#"{"type":"object","properties":{"bundle":{"type":"string"},"synced":{"type":"boolean"},"dry_run":{"type":"boolean"},"trust":{"type":"string","enum":["trusted","untrusted"]},"rows":{"type":"array"}}}"#;

/// Maximum `canary_soak_secs` admitted by `fleet.converge.v1`, leaving room inside the 870s
/// fleet deadline for canary settle, waves, and halt cleanup.
pub(super) const MAX_CANARY_SOAK_SECS: u64 = 600;

pub(super) const FLEET_CONVERGE_INPUT: &str = r#"{"type":"object","additionalProperties":false,"required":["target_version"],"properties":{"target_version":{"type":"string","minLength":1,"maxLength":128},"channel":{"type":"string","enum":["stable","beta","canary","local"]},"manifest_digest":{"type":"string","maxLength":128},"canary_host":{"type":"string","maxLength":128},"canary_soak_secs":{"type":"integer","minimum":0,"maximum":600},"gateways":{"type":"array","items":{"type":"string"}},"hosts":{"type":"array","items":{"type":"string"}},"bundles":{"type":"array","items":{"type":"string"}},"sandboxes":{"type":"array","items":{"type":"string"}},"batch_size":{"type":"integer","minimum":1,"maximum":100},"include_sleeping":{"type":"boolean"},"max_concurrent":{"type":"integer","minimum":1},"security_mandatory":{"type":"boolean"},"defer_offline":{"type":"boolean"},"allow_quarantined":{"type":"boolean"},"max_retries":{"type":"integer","minimum":0,"maximum":10}}}"#;
pub(super) const FLEET_CONVERGE_OUTPUT: &str = r#"{"type":"object","properties":{"target_version":{"type":"string"},"waves_completed":{"type":"array"},"converged_targets":{"type":"array"},"deferred_targets":{"type":"array"},"clients_reloaded":{"type":"integer"},"retries_performed":{"type":"integer"},"skipped_sleeping":{"type":"integer"},"deferred_due_to_pressure":{"type":"boolean"},"deferred_sandboxes":{"type":"array"},"pressure_reading":{"type":"object"},"sleeping_sweep":{"type":"object"},"activation":{"type":"object"},"rows":{"type":"array"}}}"#;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HostUpgradeArgs {
    pub(super) target_version: String,
    #[serde(default)]
    pub(super) host: Option<String>,
    #[serde(default)]
    pub(super) channel: Option<String>,
    #[serde(default)]
    pub(super) manifest_digest: Option<String>,
    #[serde(default)]
    pub(super) allow_quarantined: Option<bool>,
    #[serde(default)]
    pub(super) dry_run: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BundleSyncArgs {
    pub(super) bundle: String,
    #[serde(default)]
    pub(super) version: Option<String>,
    #[serde(default)]
    pub(super) digest: Option<String>,
    #[serde(default)]
    pub(super) target_host: Option<String>,
    #[serde(default)]
    pub(super) trust: Option<String>,
    #[serde(default)]
    pub(super) dry_run: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FleetConvergeArgs {
    pub(super) target_version: String,
    #[serde(default)]
    pub(super) channel: Option<String>,
    #[serde(default)]
    pub(super) manifest_digest: Option<String>,
    #[serde(default)]
    pub(super) canary_host: Option<String>,
    #[serde(default)]
    pub(super) canary_soak_secs: Option<u64>,
    #[serde(default)]
    pub(super) gateways: Vec<String>,
    #[serde(default)]
    pub(super) hosts: Vec<String>,
    #[serde(default)]
    pub(super) bundles: Vec<String>,
    #[serde(default)]
    pub(super) sandboxes: Vec<String>,
    #[serde(default)]
    pub(super) batch_size: Option<usize>,
    #[serde(default)]
    pub(super) include_sleeping: Option<bool>,
    #[serde(default)]
    pub(super) max_concurrent: Option<usize>,
    #[serde(default)]
    pub(super) security_mandatory: Option<bool>,
    #[serde(default)]
    pub(super) defer_offline: Option<bool>,
    #[serde(default)]
    pub(super) allow_quarantined: Option<bool>,
    #[serde(default)]
    pub(super) max_retries: Option<u32>,
}
