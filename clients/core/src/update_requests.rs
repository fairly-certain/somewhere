//! Typed requests for the host-update and fleet-convergence capabilities a thin client such
//! as `somewhere-desktop` submits: `host.upgrade.v1`, `fleet.converge.v1`,
//! `release.quarantine.v1` and `updates.decision.snooze.v1`.
//!
//! Each request writes only the members it sets, inside the bounds the daemon's input schema
//! admits (the daemon refuses unknown members), so a request built here is never refused for
//! its shape. [`Core`] submits them as root Intents and answers the [`Submission`] to follow.

use serde_json::{Map, Value, json};

use crate::Core;
use crate::core::Submission;
use crate::error::{CoreError, Result};
use crate::fleet_convergence::{UpdatesConvergenceSnapshot, snooze_intent_body};
use crate::updates::UPDATES_VIEW;

/// The channels `host.upgrade.v1` and `fleet.converge.v1` accept.
const CHANNELS: &[&str] = &["stable", "beta", "canary", "local"];

fn put_text(args: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(v) = value.map(str::trim).filter(|v| !v.is_empty()) {
        args.insert(key.into(), json!(v));
    }
}

fn put_channel(args: &mut Map<String, Value>, channel: Option<&str>) {
    if let Some(c) = channel.map(str::trim).filter(|c| CHANNELS.contains(c)) {
        args.insert("channel".into(), json!(c));
    }
}

fn put_list(args: &mut Map<String, Value>, key: &str, items: &[String]) {
    let items: Vec<&str> = items
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if !items.is_empty() {
        args.insert(key.into(), json!(items));
    }
}

fn required(what: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() {
        return Err(CoreError::Invalid {
            detail: format!("{what} is required"),
        });
    }
    Ok(())
}

/// `host.upgrade.v1`: stage, verify and apply a host release (this host when `host` is unset).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostUpgradeRequest {
    pub target_version: String,
    pub host: Option<String>,
    pub channel: Option<String>,
    pub manifest_digest: Option<String>,
    pub allow_quarantined: bool,
    pub dry_run: bool,
}

impl HostUpgradeRequest {
    pub const CAPABILITY: &'static str = sw_names::HOST_UPGRADE_V1;

    pub fn new(target_version: impl Into<String>) -> Self {
        Self {
            target_version: target_version.into(),
            ..Self::default()
        }
    }

    /// The Intent's arguments.
    pub fn arguments(&self) -> Value {
        let mut args = Map::new();
        args.insert("target_version".into(), json!(self.target_version.trim()));
        put_text(&mut args, "host", self.host.as_deref());
        put_channel(&mut args, self.channel.as_deref());
        put_text(
            &mut args,
            "manifest_digest",
            self.manifest_digest.as_deref(),
        );
        if self.allow_quarantined {
            args.insert("allow_quarantined".into(), json!(true));
        }
        if self.dry_run {
            args.insert("dry_run".into(), json!(true));
        }
        Value::Object(args)
    }

    /// `{capability, arguments}`, as the other intent-body builders answer.
    pub fn intent_body(&self) -> Value {
        json!({"capability": Self::CAPABILITY, "arguments": self.arguments()})
    }
}

/// `fleet.converge.v1`: converge the fleet across its five waves.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FleetConvergeRequest {
    pub target_version: String,
    pub channel: Option<String>,
    pub manifest_digest: Option<String>,
    pub canary_host: Option<String>,
    pub gateways: Vec<String>,
    pub hosts: Vec<String>,
    pub bundles: Vec<String>,
    pub sandboxes: Vec<String>,
    /// Sandboxes per Wave 3 batch, clamped to 1-100.
    pub batch_size: Option<u32>,
    /// Defer unreachable targets for wake-on-reconnect instead of halting.
    pub defer_offline: Option<bool>,
    pub allow_quarantined: bool,
    /// Retries of a transient target error, clamped to 0-10.
    pub max_retries: Option<u32>,
}

impl FleetConvergeRequest {
    pub const CAPABILITY: &'static str = sw_names::FLEET_CONVERGE_V1;

    pub fn new(target_version: impl Into<String>) -> Self {
        Self {
            target_version: target_version.into(),
            ..Self::default()
        }
    }

    pub fn arguments(&self) -> Value {
        let mut args = Map::new();
        args.insert("target_version".into(), json!(self.target_version.trim()));
        put_channel(&mut args, self.channel.as_deref());
        put_text(
            &mut args,
            "manifest_digest",
            self.manifest_digest.as_deref(),
        );
        put_text(&mut args, "canary_host", self.canary_host.as_deref());
        put_list(&mut args, "gateways", &self.gateways);
        put_list(&mut args, "hosts", &self.hosts);
        put_list(&mut args, "bundles", &self.bundles);
        put_list(&mut args, "sandboxes", &self.sandboxes);
        if let Some(n) = self.batch_size {
            args.insert("batch_size".into(), json!(n.clamp(1, 100)));
        }
        if let Some(defer) = self.defer_offline {
            args.insert("defer_offline".into(), json!(defer));
        }
        if self.allow_quarantined {
            args.insert("allow_quarantined".into(), json!(true));
        }
        if let Some(n) = self.max_retries {
            args.insert("max_retries".into(), json!(n.min(10)));
        }
        Value::Object(args)
    }

    pub fn intent_body(&self) -> Value {
        json!({"capability": Self::CAPABILITY, "arguments": self.arguments()})
    }
}

/// `release.quarantine.v1`: block (or with `clear`, unblock) a release from convergence.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReleaseQuarantineRequest {
    pub version: String,
    pub reason: String,
    pub manifest_digest: Option<String>,
    pub clear: bool,
}

impl ReleaseQuarantineRequest {
    pub const CAPABILITY: &'static str = sw_names::RELEASE_QUARANTINE_V1;

    pub fn new(version: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            version: version.into(),
            reason: reason.into(),
            ..Self::default()
        }
    }

    pub fn arguments(&self) -> Value {
        let mut args = Map::new();
        args.insert("version".into(), json!(self.version.trim()));
        args.insert("reason".into(), json!(self.reason.trim()));
        put_text(
            &mut args,
            "manifest_digest",
            self.manifest_digest.as_deref(),
        );
        if self.clear {
            args.insert("clear".into(), json!(true));
        }
        Value::Object(args)
    }

    pub fn intent_body(&self) -> Value {
        json!({"capability": Self::CAPABILITY, "arguments": self.arguments()})
    }
}

/// `updates.decision.snooze.v1`: snooze a pending convergence decision.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnoozeDecisionRequest {
    pub operation: String,
    /// Clamped to 1 second - 7 days.
    pub duration_seconds: Option<u64>,
    pub reason: Option<String>,
}

impl SnoozeDecisionRequest {
    pub const CAPABILITY: &'static str = sw_names::UPDATES_DECISION_SNOOZE_V1;

    pub fn arguments(&self) -> Value {
        self.intent_body()
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}))
    }

    pub fn intent_body(&self) -> Value {
        snooze_intent_body(
            &self.operation,
            self.duration_seconds,
            self.reason.as_deref(),
        )
    }
}

impl Core {
    fn submit_arguments(
        &self,
        capability: &str,
        arguments: &Value,
        key: Option<String>,
    ) -> Result<Submission> {
        self.submit(capability.to_owned(), arguments.to_string(), key)
    }

    /// Submits `host.upgrade.v1`. A `key` the store holds retries that Intent.
    pub fn submit_host_upgrade(
        &self,
        request: &HostUpgradeRequest,
        key: Option<String>,
    ) -> Result<Submission> {
        required("target_version", &request.target_version)?;
        self.submit_arguments(HostUpgradeRequest::CAPABILITY, &request.arguments(), key)
    }

    /// Submits `fleet.converge.v1`.
    pub fn submit_fleet_converge(
        &self,
        request: &FleetConvergeRequest,
        key: Option<String>,
    ) -> Result<Submission> {
        required("target_version", &request.target_version)?;
        self.submit_arguments(FleetConvergeRequest::CAPABILITY, &request.arguments(), key)
    }

    /// Submits `release.quarantine.v1`.
    pub fn quarantine_release(
        &self,
        request: &ReleaseQuarantineRequest,
        key: Option<String>,
    ) -> Result<Submission> {
        required("version", &request.version)?;
        required("reason", &request.reason)?;
        self.submit_arguments(
            ReleaseQuarantineRequest::CAPABILITY,
            &request.arguments(),
            key,
        )
    }

    /// Submits `updates.decision.snooze.v1`.
    pub fn snooze_decision(
        &self,
        request: &SnoozeDecisionRequest,
        key: Option<String>,
    ) -> Result<Submission> {
        required("operation", &request.operation)?;
        self.submit_arguments(SnoozeDecisionRequest::CAPABILITY, &request.arguments(), key)
    }

    /// Reads the `updates` View as host, client, quarantine and snooze rows.
    pub fn updates_convergence_snapshot(&self) -> Result<UpdatesConvergenceSnapshot> {
        let page = self.inner.view(UPDATES_VIEW, None, None, None)?;
        UpdatesConvergenceSnapshot::from_view_page(&page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_upgrade_writes_only_what_it_sets() {
        assert_eq!(
            HostUpgradeRequest::new("v0.47.0").arguments(),
            json!({"target_version": "v0.47.0"})
        );
        let full = HostUpgradeRequest {
            target_version: " v0.47.0 ".into(),
            host: Some("studio".into()),
            channel: Some("beta".into()),
            manifest_digest: Some("sha256:11".into()),
            allow_quarantined: true,
            dry_run: true,
        };
        assert_eq!(
            full.intent_body(),
            json!({
                "capability": "host.upgrade.v1",
                "arguments": {
                    "target_version": "v0.47.0",
                    "host": "studio",
                    "channel": "beta",
                    "manifest_digest": "sha256:11",
                    "allow_quarantined": true,
                    "dry_run": true
                }
            })
        );
        let odd = HostUpgradeRequest {
            channel: Some("nightly".into()),
            host: Some("  ".into()),
            ..HostUpgradeRequest::new("v1")
        };
        assert_eq!(
            odd.arguments(),
            json!({"target_version": "v1"}),
            "an unknown channel and a blank host are left out, never refused"
        );
    }

    #[test]
    fn fleet_converge_clamps_to_the_schema_bounds() {
        let request = FleetConvergeRequest {
            canary_host: Some("canary-1".into()),
            gateways: vec!["gw-1".into(), String::new()],
            sandboxes: vec!["fc/sb-1".into()],
            batch_size: Some(0),
            max_retries: Some(99),
            defer_offline: Some(true),
            ..FleetConvergeRequest::new("v0.47.0")
        };
        assert_eq!(
            request.arguments(),
            json!({
                "target_version": "v0.47.0",
                "canary_host": "canary-1",
                "gateways": ["gw-1"],
                "sandboxes": ["fc/sb-1"],
                "batch_size": 1,
                "defer_offline": true,
                "max_retries": 10
            })
        );
        assert_eq!(
            FleetConvergeRequest {
                batch_size: Some(500),
                ..FleetConvergeRequest::new("v1")
            }
            .arguments()["batch_size"],
            100
        );
    }

    #[test]
    fn quarantine_and_snooze_bodies_name_their_capabilities() {
        let q = ReleaseQuarantineRequest {
            clear: true,
            ..ReleaseQuarantineRequest::new("v0.47.0", "health gate failed")
        };
        assert_eq!(
            q.intent_body(),
            json!({
                "capability": "release.quarantine.v1",
                "arguments": {"version": "v0.47.0", "reason": "health gate failed", "clear": true}
            })
        );
        let s = SnoozeDecisionRequest {
            operation: "op_1".into(),
            duration_seconds: Some(9_999_999),
            reason: Some("after standup".into()),
        };
        assert_eq!(
            s.arguments(),
            json!({"operation": "op_1", "duration_seconds": 604_800, "reason": "after standup"})
        );
        assert_eq!(
            s.intent_body()["capability"],
            sw_names::UPDATES_DECISION_SNOOZE_V1
        );
    }
}
