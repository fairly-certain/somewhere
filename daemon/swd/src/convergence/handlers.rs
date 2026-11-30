//! Capability handlers and descriptors for `host.upgrade.v1`, `bundle.sync.v1`, and
//! `fleet.converge.v1`.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Value, json};
use sw_compute::Clock;
use sw_core::{Composer, DaemonSlot};
use sw_kernel::describe::{Describe, Prerequisite};
use sw_kernel::{
    Budget, CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute,
    Receipt, SchemaDoc, ViewRequest,
};

use super::waves::{WavePlan, execute_waves};
use super::{ConvergenceExecutor, ConvergenceState, TargetOutcome, Verb, failed_err, reason};
use crate::SwdError;
use crate::updates::{ClientPresenceStore, QuarantineStore};

const HOST_UPGRADE_INPUT: &str = r#"{"type":"object","additionalProperties":false,"required":["target_version"],"properties":{"target_version":{"type":"string","minLength":1,"maxLength":128},"host":{"type":"string","maxLength":128},"channel":{"type":"string","enum":["stable","beta","canary","local"]},"manifest_digest":{"type":"string","maxLength":128},"allow_quarantined":{"type":"boolean"},"dry_run":{"type":"boolean"}}}"#;
const HOST_UPGRADE_OUTPUT: &str = r#"{"type":"object","properties":{"host":{"type":"string"},"target_version":{"type":"string"},"upgraded":{"type":"boolean"},"dry_run":{"type":"boolean"},"rows":{"type":"array"}}}"#;

const BUNDLE_SYNC_INPUT: &str = r#"{"type":"object","additionalProperties":false,"required":["bundle"],"properties":{"bundle":{"type":"string","minLength":1,"maxLength":128},"version":{"type":"string","maxLength":128},"digest":{"type":"string","maxLength":128},"target_host":{"type":"string","maxLength":128},"trust":{"type":"string","enum":["trusted","untrusted"]},"dry_run":{"type":"boolean"}}}"#;
const BUNDLE_SYNC_OUTPUT: &str = r#"{"type":"object","properties":{"bundle":{"type":"string"},"synced":{"type":"boolean"},"dry_run":{"type":"boolean"},"rows":{"type":"array"}}}"#;

const FLEET_CONVERGE_INPUT: &str = r#"{"type":"object","additionalProperties":false,"required":["target_version"],"properties":{"target_version":{"type":"string","minLength":1,"maxLength":128},"channel":{"type":"string","enum":["stable","beta","canary","local"]},"manifest_digest":{"type":"string","maxLength":128},"canary_host":{"type":"string","maxLength":128},"gateways":{"type":"array","items":{"type":"string"}},"hosts":{"type":"array","items":{"type":"string"}},"bundles":{"type":"array","items":{"type":"string"}},"sandboxes":{"type":"array","items":{"type":"string"}},"batch_size":{"type":"integer","minimum":1,"maximum":100},"defer_offline":{"type":"boolean"},"allow_quarantined":{"type":"boolean"},"max_retries":{"type":"integer","minimum":0,"maximum":10}}}"#;
const FLEET_CONVERGE_OUTPUT: &str = r#"{"type":"object","properties":{"target_version":{"type":"string"},"waves_completed":{"type":"array"},"converged_targets":{"type":"array"},"deferred_targets":{"type":"array"},"clients_reloaded":{"type":"integer"},"retries_performed":{"type":"integer"},"rows":{"type":"array"}}}"#;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostUpgradeArgs {
    target_version: String,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    channel: Option<String>,
    #[serde(default)]
    manifest_digest: Option<String>,
    #[serde(default)]
    allow_quarantined: Option<bool>,
    #[serde(default)]
    dry_run: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleSyncArgs {
    bundle: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    target_host: Option<String>,
    #[serde(default)]
    trust: Option<String>,
    #[serde(default)]
    dry_run: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct FleetConvergeArgs {
    target_version: String,
    #[serde(default)]
    channel: Option<String>,
    #[serde(default)]
    manifest_digest: Option<String>,
    #[serde(default)]
    canary_host: Option<String>,
    #[serde(default)]
    gateways: Vec<String>,
    #[serde(default)]
    hosts: Vec<String>,
    #[serde(default)]
    bundles: Vec<String>,
    #[serde(default)]
    sandboxes: Vec<String>,
    #[serde(default)]
    batch_size: Option<usize>,
    #[serde(default)]
    defer_offline: Option<bool>,
    #[serde(default)]
    allow_quarantined: Option<bool>,
    #[serde(default)]
    max_retries: Option<u32>,
}

fn ensure_enabled(executor: &dyn ConvergenceExecutor, capability: &str) -> Result<(), EffectError> {
    if executor.is_enabled() {
        return Ok(());
    }
    Err(failed_err(
        reason::SW_CONVERGE_DISABLED,
        format!(
            "{capability} is disabled: no live convergence executor is configured and updates.experimental_convergence is false"
        ),
    ))
}

async fn ensure_not_quarantined(
    quarantines: &QuarantineStore,
    daemon: &DaemonSlot,
    version: &str,
    allow_quarantined: bool,
) -> Result<(), EffectError> {
    if allow_quarantined {
        return Ok(());
    }
    if let Some(entry) = quarantines.active(version) {
        return Err(failed_err(
            reason::SW_RELEASE_QUARANTINED,
            format!(
                "release {version} is quarantined ({}) — pass allow_quarantined=true or clear the quarantine first",
                entry.reason
            ),
        ));
    }
    if let Some(handle) = daemon.get()
        && let Ok(page) = handle
            .view(ViewRequest {
                view: crate::updates::VIEW.into(),
                operation: None,
                budget: Budget {
                    rows: None,
                    bytes: None,
                },
                offset: 0,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            })
            .await
    {
        for row in page.rows {
            let Some(cur) = row.get("current") else {
                continue;
            };
            if cur.get("kind").and_then(Value::as_str) == Some("quarantine")
                && cur.get("version").and_then(Value::as_str) == Some(version)
                && cur.get("quarantined").and_then(Value::as_bool) == Some(true)
            {
                let why = cur
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("quarantined in updates View");
                return Err(failed_err(
                    reason::SW_RELEASE_QUARANTINED,
                    format!(
                        "release {version} is quarantined in the updates View ({why}) — pass allow_quarantined=true or clear the quarantine first"
                    ),
                ));
            }
        }
    }
    Ok(())
}

pub(crate) struct HostUpgrade {
    daemon: DaemonSlot,
    quarantines: Arc<QuarantineStore>,
    clock: Arc<dyn Clock>,
    executor: Arc<dyn ConvergenceExecutor>,
}

impl Verb for HostUpgrade {
    const NAME: &'static str = "host.upgrade.v1";
}

impl Execute for HostUpgrade {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let args: HostUpgradeArgs =
                serde_json::from_value(call.arguments.clone()).map_err(|e| {
                    failed_err(
                        reason::SW_CONVERGE_ARGUMENTS,
                        format!("invalid {} arguments: {e}", Self::NAME),
                    )
                })?;
            ensure_enabled(self.executor.as_ref(), Self::NAME)?;
            ensure_not_quarantined(
                &self.quarantines,
                &self.daemon,
                &args.target_version,
                args.allow_quarantined.unwrap_or(false),
            )
            .await?;
            let host = args.host.unwrap_or_else(crate::config::short_host_name);
            let dry_run = args.dry_run.unwrap_or(false);
            match self
                .executor
                .upgrade_host(
                    &host,
                    &args.target_version,
                    args.manifest_digest.as_deref(),
                    dry_run,
                )
                .await
            {
                TargetOutcome::Succeeded { detail } => {
                    let now = self.clock.now();
                    let row = json!({
                        "key": format!("host:{host}"),
                        "kind": "host_upgrade",
                        "host": host,
                        "target_version": args.target_version,
                        "channel": args.channel,
                        "dry_run": dry_run,
                        "state": if dry_run { "verified" } else { "upgraded" },
                        "updated_at": now,
                    });
                    let mut output = serde_json::Map::new();
                    output.insert("host".into(), json!(host));
                    output.insert("target_version".into(), json!(args.target_version));
                    output.insert("upgraded".into(), json!(!dry_run));
                    output.insert("dry_run".into(), json!(dry_run));
                    output.insert("rows".into(), json!([row]));
                    Ok(Receipt {
                        provider: sw_core::DAEMON_PROVIDER.into(),
                        native: detail,
                        output,
                        summary: format!(
                            "Host {host} {} target {}.",
                            if dry_run { "verified" } else { "upgraded to" },
                            args.target_version
                        ),
                        resource_generation: None,
                    })
                }
                TargetOutcome::DeferredOffline { reason: why } => Err(failed_err(
                    reason::SW_HOST_UPGRADE_FAILED,
                    format!("host {host} offline: {why}"),
                )),
                TargetOutcome::RetryableError { message, .. }
                | TargetOutcome::Failed { message, .. } => Err(failed_err(
                    reason::SW_HOST_UPGRADE_FAILED,
                    format!("host {host} upgrade failed: {message}"),
                )),
            }
        })
    }
}

pub(crate) struct BundleSync {
    clock: Arc<dyn Clock>,
    executor: Arc<dyn ConvergenceExecutor>,
}

impl Verb for BundleSync {
    const NAME: &'static str = "bundle.sync.v1";
}

impl Execute for BundleSync {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let args: BundleSyncArgs =
                serde_json::from_value(call.arguments.clone()).map_err(|e| {
                    failed_err(
                        reason::SW_CONVERGE_ARGUMENTS,
                        format!("invalid {} arguments: {e}", Self::NAME),
                    )
                })?;
            ensure_enabled(self.executor.as_ref(), Self::NAME)?;
            let dry_run = args.dry_run.unwrap_or(false);
            match self
                .executor
                .sync_bundle(
                    &args.bundle,
                    args.version.as_deref(),
                    args.digest.as_deref(),
                    args.target_host.as_deref(),
                    dry_run,
                )
                .await
            {
                TargetOutcome::Succeeded { detail } => {
                    let now = self.clock.now();
                    let row = json!({
                        "key": format!("bundle:{}", args.bundle),
                        "kind": "bundle_sync",
                        "bundle": args.bundle,
                        "version": args.version,
                        "digest": args.digest,
                        "trust": args.trust,
                        "dry_run": dry_run,
                        "updated_at": now,
                    });
                    let mut output = serde_json::Map::new();
                    output.insert("bundle".into(), json!(args.bundle));
                    output.insert("synced".into(), json!(!dry_run));
                    output.insert("dry_run".into(), json!(dry_run));
                    output.insert("rows".into(), json!([row]));
                    Ok(Receipt {
                        provider: sw_core::DAEMON_PROVIDER.into(),
                        native: detail,
                        output,
                        summary: format!("Synced bundle {}.", args.bundle),
                        resource_generation: None,
                    })
                }
                TargetOutcome::DeferredOffline { reason: why }
                | TargetOutcome::RetryableError { message: why, .. }
                | TargetOutcome::Failed { message: why, .. } => Err(failed_err(
                    reason::SW_BUNDLE_SYNC_FAILED,
                    format!("bundle {} sync failed: {why}", args.bundle),
                )),
            }
        })
    }
}

pub(crate) struct FleetConverge {
    daemon: DaemonSlot,
    quarantines: Arc<QuarantineStore>,
    clients: Arc<ClientPresenceStore>,
    clock: Arc<dyn Clock>,
    executor: Arc<dyn ConvergenceExecutor>,
    state: Arc<ConvergenceState>,
}

impl Verb for FleetConverge {
    const NAME: &'static str = "fleet.converge.v1";
}

impl Execute for FleetConverge {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let args: FleetConvergeArgs =
                serde_json::from_value(call.arguments.clone()).map_err(|e| {
                    failed_err(
                        reason::SW_CONVERGE_ARGUMENTS,
                        format!("invalid {} arguments: {e}", Self::NAME),
                    )
                })?;
            ensure_enabled(self.executor.as_ref(), Self::NAME)?;
            ensure_not_quarantined(
                &self.quarantines,
                &self.daemon,
                &args.target_version,
                args.allow_quarantined.unwrap_or(false),
            )
            .await?;

            let plan = WavePlan {
                target_version: args.target_version.clone(),
                manifest_digest: args.manifest_digest.clone(),
                canary_host: args.canary_host.clone(),
                gateways: args.gateways.clone(),
                hosts: args.hosts.clone(),
                bundles: args.bundles.clone(),
                sandboxes: args.sandboxes.clone(),
                batch_size: args.batch_size.unwrap_or(2).max(1),
                defer_offline: args.defer_offline.unwrap_or(false),
                max_retries: args.max_retries.unwrap_or(1),
            };
            let report = execute_waves(
                self.executor.as_ref(),
                &self.state,
                &self.clients,
                self.clock.as_ref(),
                &plan,
            )
            .await?;

            let now = self.clock.now();
            let row = json!({
                "key": "converge:last",
                "kind": "convergence",
                "target_version": report.target_version,
                "channel": args.channel,
                "waves_completed": report.waves_completed,
                "converged_count": report.converged_targets.len(),
                "deferred_count": report.deferred_targets.len(),
                "clients_reloaded": report.clients_reloaded,
                "updated_at": now,
            });
            let mut all_rows = vec![row];
            all_rows.extend(report.reload_rows.iter().cloned());
            let mut output = match serde_json::to_value(&report) {
                Ok(Value::Object(map)) => map,
                _ => serde_json::Map::new(),
            };
            output.insert("rows".into(), Value::Array(all_rows));
            let summary = format!(
                "Fleet converged to {} across {} waves ({} target(s) updated, {} deferred, {} client(s) reloaded).",
                report.target_version,
                report.waves_completed.len(),
                report.converged_targets.len(),
                report.deferred_targets.len(),
                report.clients_reloaded,
            );
            Ok(Receipt {
                provider: sw_core::DAEMON_PROVIDER.into(),
                native: json!({"target_version": report.target_version, "waves": report.waves_completed}),
                output,
                summary,
                resource_generation: None,
            })
        })
    }
}

fn describe_host_upgrade() -> Describe {
    Describe {
        summary: "Stage, verify, and apply a host release upgrade onto the target host.".into(),
        use_when: Some(
            "Never directly: invoked by fleet.converge.v1 or sw update; read sw://views/updates."
                .into(),
        ),
        avoid_when: Some("The release is quarantined in the updates View.".into()),
        prerequisites: vec![Prerequisite {
            name: "the updates View shows no quarantine for target_version".into(),
            detail: Some("Read sw://views/updates for release and quarantine status.".into()),
        }],
        example: Some(
            json!({"target_version": "v0.44.0", "host": "workstation-1", "dry_run": true}),
        ),
        arguments: sw_kernel::describe::arguments(&[
            ("target_version", "Target release version string."),
            ("host", "Target host name; defaults to the local host."),
            ("channel", "Release channel (stable, beta, canary, local)."),
            (
                "manifest_digest",
                "Optional sha256:<64-hex> manifest digest.",
            ),
            (
                "allow_quarantined",
                "Bypass quarantine refusal when explicitly confirmed.",
            ),
            ("dry_run", "Verify eligibility without mutating the host."),
        ]),
        cli: None,
    }
}

fn describe_bundle_sync() -> Describe {
    Describe {
        summary: "Synchronize a capability bundle to the target version/digest across the host or peer.".into(),
        use_when: Some(
            "Never directly: invoked by fleet.converge.v1 Wave 2 for Plane-2 bundles; read sw://views/updates.".into(),
        ),
        avoid_when: Some("The target bundle is draining active operations.".into()),
        prerequisites: vec![Prerequisite {
            name: "the modules View or updates View names the bundle".into(),
            detail: Some("Read sw://views/updates or sw://views/modules first.".into()),
        }],
        example: Some(json!({"bundle": "forge-provider-hetzner", "version": "1.2.0", "dry_run": true})),
        arguments: sw_kernel::describe::arguments(&[
            ("bundle", "Bundle identifier to synchronize."),
            ("version", "Target bundle version."),
            ("digest", "Optional sha256:<64-hex> artifact digest."),
            ("target_host", "Target host or peer name."),
            ("trust", "Operator trust stance (trusted or untrusted)."),
            ("dry_run", "Verify without installing."),
        ]),
        cli: None,
    }
}

fn describe_fleet_converge() -> Describe {
    Describe {
        summary: "Converge hosts, gateways, bundles, running sandboxes, and clients across 5 circuit-broken waves.".into(),
        use_when: Some(
            "Never directly: experimental fleet convergence is disabled in v0.1.0.".into(),
        ),
        avoid_when: Some("The target release is quarantined in sw://views/updates.".into()),
        prerequisites: vec![Prerequisite {
            name: "the peers and updates Views reflect enrolled fleet state".into(),
            detail: Some("Read sw://views/peers and sw://views/updates before converging.".into()),
        }],
        example: Some(json!({
            "target_version": "v0.44.0",
            "canary_host": "canary-1",
            "gateways": ["gw-1"],
            "hosts": ["host-1"],
            "sandboxes": ["sb-1", "sb-2"],
            "batch_size": 2,
            "defer_offline": true
        })),
        arguments: sw_kernel::describe::arguments(&[
            ("target_version", "Target release version for the fleet."),
            ("channel", "Release channel (stable, beta, canary, local)."),
            ("manifest_digest", "Optional sha256:<64-hex> manifest digest."),
            ("canary_host", "Wave 0 canary host."),
            ("gateways", "Wave 1 cloud VPN gateways."),
            ("hosts", "Wave 2 remaining hosts."),
            ("bundles", "Wave 2 OCI bundles to sync."),
            ("sandboxes", "Wave 3 running sandboxes upgraded in batches."),
            ("batch_size", "Sandboxes per Wave 3 batch (default 2)."),
            ("defer_offline", "Defer unreachable targets for wake-on-reconnect instead of halting."),
            ("allow_quarantined", "Bypass quarantine refusal when explicitly confirmed."),
            ("max_retries", "Max full-jitter retries for transient target errors (default 1)."),
        ]),
        cli: None,
    }
}

pub(super) fn register_all(
    composer: &mut Composer,
    daemon: DaemonSlot,
    quarantines: Arc<QuarantineStore>,
    clients: Arc<ClientPresenceStore>,
    clock: Arc<dyn Clock>,
    executor: Arc<dyn ConvergenceExecutor>,
    state: Arc<ConvergenceState>,
) -> Result<(), SwdError> {
    let bad = |e: &dyn std::fmt::Display| SwdError::Failed(format!("convergence: {e}"));

    let mut host_decl = CapabilityDecl::new(
        CapabilityName::new(HostUpgrade::NAME).map_err(|e| bad(&e))?,
        SchemaDoc::parse(HOST_UPGRADE_INPUT).map_err(|e| bad(&e))?,
        SchemaDoc::parse(HOST_UPGRADE_OUTPUT).map_err(|e| bad(&e))?,
        Effect::IdempotentWrite(Arc::new(HostUpgrade {
            daemon: daemon.clone(),
            quarantines: quarantines.clone(),
            clock: clock.clone(),
            executor: executor.clone(),
        })),
        sw_core::DAEMON_PROVIDER,
    );
    host_decl.timeout = SignedDuration::from_mins(5);
    host_decl.describe = describe_host_upgrade();
    host_decl.publishes = vec![crate::updates::VIEW.into(), "operation".into()];
    composer.daemon_capability(host_decl);

    let mut bundle_decl = CapabilityDecl::new(
        CapabilityName::new(BundleSync::NAME).map_err(|e| bad(&e))?,
        SchemaDoc::parse(BUNDLE_SYNC_INPUT).map_err(|e| bad(&e))?,
        SchemaDoc::parse(BUNDLE_SYNC_OUTPUT).map_err(|e| bad(&e))?,
        Effect::IdempotentWrite(Arc::new(BundleSync {
            clock: clock.clone(),
            executor: executor.clone(),
        })),
        sw_core::DAEMON_PROVIDER,
    );
    bundle_decl.timeout = SignedDuration::from_mins(5);
    bundle_decl.describe = describe_bundle_sync();
    bundle_decl.publishes = vec![crate::updates::VIEW.into(), "operation".into()];
    composer.daemon_capability(bundle_decl);

    let mut fleet_decl = CapabilityDecl::new(
        CapabilityName::new(FleetConverge::NAME).map_err(|e| bad(&e))?,
        SchemaDoc::parse(FLEET_CONVERGE_INPUT).map_err(|e| bad(&e))?,
        SchemaDoc::parse(FLEET_CONVERGE_OUTPUT).map_err(|e| bad(&e))?,
        Effect::IdempotentWrite(Arc::new(FleetConverge {
            daemon,
            quarantines,
            clients,
            clock,
            executor,
            state,
        })),
        sw_core::DAEMON_PROVIDER,
    );
    fleet_decl.timeout = SignedDuration::from_mins(15);
    fleet_decl.describe = describe_fleet_converge();
    fleet_decl.publishes = vec![
        crate::updates::VIEW.into(),
        "notifications".into(),
        "operation".into(),
    ];
    composer.daemon_capability(fleet_decl);

    Ok(())
}
