//! Capability handlers and descriptors for `host.upgrade.v1`, `bundle.sync.v1`, and
//! `fleet.converge.v1`.

use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::Clock;
use sw_core::{Composer, DaemonSlot};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute,
    Receipt, SchemaDoc,
};

use super::checks::{applied_trust, ensure_enabled, ensure_not_quarantined, evidence};
use super::describe::{describe_bundle_sync, describe_fleet_converge, describe_host_upgrade};
use super::guard::{HaltOnDrop, within};
use super::waves::{WavePlan, execute_waves};
use super::{
    ConvergenceExecutor, ConvergenceState, StepContext, TargetOutcome, Verb, failed_err, reason,
};
use crate::UpdatesError;
use crate::updates::{ClientPresenceStore, QuarantineStore};

#[path = "handlers_schema.rs"]
mod schema;
use self::schema::{
    BUNDLE_SYNC_INPUT, BUNDLE_SYNC_OUTPUT, BundleSyncArgs, FLEET_CONVERGE_INPUT,
    FLEET_CONVERGE_OUTPUT, FleetConvergeArgs, HOST_UPGRADE_INPUT, HOST_UPGRADE_OUTPUT,
    HostUpgradeArgs,
};

/// How long `host.upgrade.v1` and `bundle.sync.v1` run before they halt and answer why:
/// inside their 5-minute bound, so the driver never aborts them first.
const HOST_BOUND: SignedDuration = SignedDuration::from_secs(270);
/// How long `fleet.converge.v1` runs before it halts and answers why: inside its 15 minutes.
const FLEET_BOUND: SignedDuration = SignedDuration::from_secs(870);
/// Fresh bounded cleanup window for reconciling wake obligations after timeout/cancel drop.
const CLEANUP_BOUND: SignedDuration = SignedDuration::from_secs(60);

#[cfg(test)]
pub(super) const FLEET_CONVERGE_INPUT_FOR_TEST: &str = FLEET_CONVERGE_INPUT;

pub(super) fn validate_canary_soak_secs(secs: Option<u64>) -> Result<(), EffectError> {
    if let Some(secs) = secs
        && secs > schema::MAX_CANARY_SOAK_SECS
    {
        return Err(failed_err(
            reason::SW_CONVERGE_ARGUMENTS,
            format!(
                "canary_soak_secs {secs} exceeds maximum {} (fleet deadline is {}s)",
                schema::MAX_CANARY_SOAK_SECS,
                FLEET_BOUND.as_secs()
            ),
        ));
    }
    Ok(())
}

pub(crate) struct HostUpgrade {
    daemon: DaemonSlot,
    quarantines: Arc<QuarantineStore>,
    clock: Arc<dyn Clock>,
    executor: Arc<dyn ConvergenceExecutor>,
    state: Arc<ConvergenceState>,
    local_host: String,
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
                self.executor.as_ref(),
                &args.target_version,
                args.manifest_digest.as_deref(),
                args.allow_quarantined.unwrap_or(false),
            )
            .await?;
            let host = args.host.unwrap_or_else(|| self.local_host.clone());
            let dry_run = args.dry_run.unwrap_or(false);
            let ctx = StepContext::of_call(&self.daemon, &call)
                .await
                .with_channel(args.channel.clone())
                .with_allow_quarantined(args.allow_quarantined.unwrap_or(false))
                .step(Self::NAME, 0);
            let guard = HaltOnDrop::new(self.executor.clone(), ctx.clone(), self.state.clone());
            let answer = within(self.clock.as_ref(), HOST_BOUND, async {
            let outcome = self
                .executor
                .upgrade_host(
                    &ctx,
                    &host,
                    &args.target_version,
                    args.manifest_digest.as_deref(),
                    dry_run,
                )
                .await;
            let mut detail = match outcome {
                TargetOutcome::Succeeded { detail } => detail,
                TargetOutcome::DeferredOffline { reason: why } => {
                    self.executor.halt(&ctx).await;
                    return Err(failed_err(
                        reason::SW_HOST_UPGRADE_FAILED,
                        format!("host {host} offline: {why}"),
                    ));
                }
                TargetOutcome::RetryableError { message, .. }
                | TargetOutcome::Failed { message, .. } => {
                    self.executor.halt(&ctx).await;
                    return Err(failed_err(
                        reason::SW_HOST_UPGRADE_FAILED,
                        format!("host {host} upgrade failed: {message}"),
                    ));
                }
            };
            // This host's staged release is activated detached, after this Operation returns.
            let finished = self.executor.finish(&ctx).await;
            if finished.get("activation_failed").and_then(Value::as_bool) == Some(true) {
                return Err(failed_err(
                    reason::SW_HOST_UPGRADE_FAILED,
                    format!(
                        "host {host}'s release {} is staged, but its activation could not be scheduled: {finished}",
                        args.target_version
                    ),
                ));
            }
            let activation = finished
                .get("activation")
                .and_then(Value::as_str)
                .filter(|a| *a != "none")
                .map(str::to_owned)
                .or_else(|| {
                    evidence(&detail, "activation")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                });
            if let Some(map) = detail.as_object_mut() {
                map.insert("finish".into(), finished);
            }
            let manifest_digest = evidence(&detail, "manifest_digest").cloned();
            let pending_privileged =
                evidence(&detail, "pending_privileged").and_then(Value::as_bool) == Some(true);
            // `upgraded` is true only once the release is verified current. A live step that
            // staged it and scheduled its activation says so through `activation` with
            // `upgraded: false`; an executor that names no activation (a simulated one, or a
            // pack's gateway verb) answers as before.
            let upgraded = !dry_run
                && activation
                    .as_deref()
                    .is_none_or(|a| a == super::live::activation::ACTIVATED);
            let state = match (dry_run, upgraded) {
                (true, _) => "verified",
                (false, true) => "upgraded",
                (false, false) => "activation_pending",
            };
            let now = self.clock.now();
            let row = json!({
                "key": format!("host:{host}"),
                "kind": "host_upgrade",
                "host": host,
                "target_version": args.target_version,
                "channel": args.channel,
                "dry_run": dry_run,
                "state": state,
                "activation": activation,
                "manifest_digest": manifest_digest,
                "updated_at": now,
            });
            let mut output = serde_json::Map::new();
            output.insert("host".into(), json!(host));
            output.insert("target_version".into(), json!(args.target_version));
            output.insert("upgraded".into(), json!(upgraded));
            output.insert("dry_run".into(), json!(dry_run));
            output.insert("executor".into(), json!(self.executor.executor_kind()));
            if let Some(d) = manifest_digest {
                output.insert("manifest_digest".into(), d);
            }
            if let Some(a) = &activation {
                output.insert("activation".into(), json!(a));
            }
            output.insert("pending_privileged".into(), json!(pending_privileged));
            output.insert("rows".into(), json!([row]));
            Ok(Receipt {
                provider: sw_core::DAEMON_PROVIDER.into(),
                native: detail,
                output,
                summary: format!(
                    "Host {host} {} target {}{}.",
                    match state {
                        "verified" => "verified",
                        "upgraded" => "upgraded to",
                        _ => "staged",
                    },
                    args.target_version,
                    activation
                        .as_deref()
                        .map(|a| format!(" (activation {a})"))
                        .unwrap_or_default()
                ),
                resource_generation: None,
            })
            })
            .await;
            match answer {
                Some(answer) => {
                    guard.disarm();
                    answer
                }
                None => {
                    let halted = guard.halt().await;
                    Err(failed_err(
                        reason::SW_CONVERGE_DISPATCH_TIMEOUT,
                        format!(
                            "host.upgrade.v1 did not finish within {:#} and was halted: {halted}",
                            HOST_BOUND
                        ),
                    ))
                }
            }
        })
    }
}

pub(crate) struct BundleSync {
    daemon: DaemonSlot,
    clock: Arc<dyn Clock>,
    executor: Arc<dyn ConvergenceExecutor>,
    state: Arc<ConvergenceState>,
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
            let ctx = StepContext::of_call(&self.daemon, &call)
                .await
                .step(Self::NAME, 0);
            let guard = HaltOnDrop::new(self.executor.clone(), ctx.clone(), self.state.clone());
            let answer = within(self.clock.as_ref(), HOST_BOUND, async {
                match self
                    .executor
                    .sync_bundle(
                        &ctx,
                        &args.bundle,
                        args.version.as_deref(),
                        args.digest.as_deref(),
                        args.trust.as_deref(),
                        args.target_host.as_deref(),
                        dry_run,
                    )
                    .await
                {
                    TargetOutcome::Succeeded { detail } => {
                        // The tier the applying capability reports it verified and applied, which
                        // must be the requested one, named explicitly; a dry run applies none.
                        let applied =
                            applied_trust(&args.bundle, args.trust.as_deref(), &detail, dry_run)?;
                        let now = self.clock.now();
                        let row = json!({
                            "key": format!("bundle:{}", args.bundle),
                            "kind": "bundle_sync",
                            "bundle": args.bundle,
                            "version": args.version,
                            "digest": args.digest,
                            "trust": applied,
                            "trust_requested": args.trust,
                            "dry_run": dry_run,
                            "updated_at": now,
                        });
                        let mut output = serde_json::Map::new();
                        output.insert("bundle".into(), json!(args.bundle));
                        output.insert("synced".into(), json!(!dry_run));
                        output.insert("dry_run".into(), json!(dry_run));
                        if let Some(t) = &applied {
                            output.insert("trust".into(), json!(t));
                        }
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
                    | TargetOutcome::Failed { message: why, .. } => {
                        // A child waiting on a person, or past its bound, is withdrawn.
                        let halted = self.executor.halt(&ctx).await;
                        Err(failed_err(
                            reason::SW_BUNDLE_SYNC_FAILED,
                            format!(
                                "bundle {} sync failed: {why} (halted: {halted})",
                                args.bundle
                            ),
                        ))
                    }
                }
            })
            .await;
            match answer {
                Some(answer) => {
                    guard.disarm();
                    answer
                }
                None => {
                    let halted = guard.halt().await;
                    Err(failed_err(
                        reason::SW_CONVERGE_DISPATCH_TIMEOUT,
                        format!(
                            "bundle.sync.v1 did not finish within {:#} and was halted: {halted}",
                            HOST_BOUND
                        ),
                    ))
                }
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
                self.executor.as_ref(),
                &args.target_version,
                args.manifest_digest.as_deref(),
                args.allow_quarantined.unwrap_or(false),
            )
            .await?;

            let max_concurrent =
                super::sleeping_sweep::validate_max_concurrent(args.max_concurrent)?;
            validate_canary_soak_secs(args.canary_soak_secs)?;
            let canary_soak = args
                .canary_soak_secs
                .map(|s| SignedDuration::from_secs(i64::try_from(s).unwrap_or(i64::MAX)));
            let plan = WavePlan {
                target_version: args.target_version.clone(),
                manifest_digest: args.manifest_digest.clone(),
                canary_host: args.canary_host.clone(),
                canary_soak,
                gateways: args.gateways.clone(),
                hosts: args.hosts.clone(),
                bundles: args.bundles.clone(),
                sandboxes: args.sandboxes.clone(),
                batch_size: args.batch_size.unwrap_or(2).max(1),
                include_sleeping: args.include_sleeping.unwrap_or(false),
                max_concurrent,
                security_mandatory: args.security_mandatory.unwrap_or(false),
                defer_offline: args.defer_offline.unwrap_or(false),
                max_retries: args.max_retries.unwrap_or(1),
            };
            let ctx = StepContext::of_call(&self.daemon, &call)
                .await
                .with_channel(args.channel.clone())
                .with_allow_quarantined(args.allow_quarantined.unwrap_or(false));
            // Checked before any wave: a sandbox-only run would otherwise never check it.
            if let Some(why) = self.executor.refuse_channel(&ctx) {
                return Err(failed_err(reason::SW_CONVERGE_TARGET_UNSUPPORTED, why));
            }
            let guard = HaltOnDrop::new(self.executor.clone(), ctx.clone(), self.state.clone());
            let answer = within(self.clock.as_ref(), FLEET_BOUND, async {
            let report = execute_waves(
                self.executor.as_ref(),
                &self.state,
                &self.clients,
                self.clock.as_ref(),
                &ctx,
                &plan,
            )
            .await?;

            let now = self.clock.now();
            let mut row = json!({
                "key": "converge:last",
                "kind": "convergence",
                "target_version": report.target_version,
                "channel": args.channel,
                "waves_completed": report.waves_completed,
                "converged_count": report.converged_targets.len(),
                "deferred_count": report.deferred_targets.len(),
                "clients_reloaded": report.clients_reloaded,
                "activation": report.activation.get("activation"),
                "updated_at": now,
            });
            if let Some(obj) = row.as_object_mut() {
                if report.skipped_sleeping > 0 {
                    obj.insert("skipped_sleeping".into(), json!(report.skipped_sleeping));
                }
                if report.deferred_due_to_pressure {
                    obj.insert("deferred_due_to_pressure".into(), json!(true));
                }
            }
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
            .await;
            match answer {
                Some(Ok(receipt)) => {
                    guard.disarm();
                    Ok(receipt)
                }
                Some(Err(err)) => {
                    let _ = within(
                        self.clock.as_ref(),
                        CLEANUP_BOUND,
                        self.executor.reconcile_wake_obligations(&ctx.run),
                    )
                    .await;
                    guard.disarm();
                    Err(err)
                }
                None => {
                    let halted = guard.halt().await;
                    let woke = within(
                        self.clock.as_ref(),
                        CLEANUP_BOUND,
                        self.executor.reconcile_wake_obligations(&ctx.run),
                    )
                    .await;
                    Err(failed_err(
                        reason::SW_CONVERGE_DISPATCH_TIMEOUT,
                        format!(
                            "fleet.converge.v1 did not finish within {:#} and was halted: {halted} (wake_cleanup: {woke:?})",
                            FLEET_BOUND
                        ),
                    ))
                }
            }
        })
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn register_all(
    composer: &mut Composer,
    daemon: DaemonSlot,
    quarantines: Arc<QuarantineStore>,
    clients: Arc<ClientPresenceStore>,
    clock: Arc<dyn Clock>,
    executor: Arc<dyn ConvergenceExecutor>,
    state: Arc<ConvergenceState>,
    local_host: String,
) -> Result<(), UpdatesError> {
    let bad = |e: &dyn std::fmt::Display| UpdatesError::Failed(format!("convergence: {e}"));

    let mut host_decl = CapabilityDecl::new(
        CapabilityName::new(HostUpgrade::NAME).map_err(|e| bad(&e))?,
        SchemaDoc::parse(HOST_UPGRADE_INPUT).map_err(|e| bad(&e))?,
        SchemaDoc::parse(HOST_UPGRADE_OUTPUT).map_err(|e| bad(&e))?,
        Effect::IdempotentWrite(Arc::new(HostUpgrade {
            daemon: daemon.clone(),
            quarantines: quarantines.clone(),
            clock: clock.clone(),
            executor: executor.clone(),
            state: state.clone(),
            local_host,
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
            daemon: daemon.clone(),
            clock: clock.clone(),
            executor: executor.clone(),
            state: state.clone(),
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
