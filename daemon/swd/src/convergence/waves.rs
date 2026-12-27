//! Progressive 5-wave execution engine, full-jitter backoff over injectable `Clock`,
//! `defer_offline` deferral, and circuit-breaker rollback for `fleet.converge.v1`.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::Serialize;
use serde_json::json;
use sw_compute::Clock;
use sw_kernel::{Code, EffectError};

use super::sleeping_sweep::SleepingSweepReport;
use super::waves_sandboxes::execute_wave_3;
use super::{
    CONVERGE_EVIDENCE_KIND, ConvergenceExecutor, ConvergenceState, DeferredTarget, StepContext,
    TargetOutcome, failed_err, reason,
};
use crate::updates::ClientPresenceStore;

/// Ordered waves executed by `fleet.converge.v1`.
pub const WAVES: [&str; 5] = [
    "canary",
    "gateways",
    "hosts_bundles",
    "sandboxes",
    "clients",
];

const DEFAULT_BASE_BACKOFF_MS: u64 = 25;
const DEFAULT_CAP_BACKOFF_MS: u64 = 500;

/// Full-jitter exponential backoff in milliseconds (`[0, min(cap_ms, base_ms * 2^attempt)]`),
/// deterministic over `(seed, attempt)` for reproducible tests.
pub fn full_jitter_delay_ms(attempt: u32, base_ms: u64, cap_ms: u64, seed: u64) -> u64 {
    let exp = 1u64.checked_shl(attempt.min(16)).unwrap_or(u64::MAX);
    let ceiling = base_ms.saturating_mul(exp).min(cap_ms).max(1);
    let mut x = seed ^ u64::from(attempt).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    x % (ceiling + 1)
}

#[derive(Debug, Clone)]
pub(crate) struct WavePlan {
    pub target_version: String,
    pub manifest_digest: Option<String>,
    pub canary_host: Option<String>,
    pub canary_soak: Option<SignedDuration>,
    pub gateways: Vec<String>,
    pub hosts: Vec<String>,
    pub bundles: Vec<String>,
    pub sandboxes: Vec<String>,
    pub batch_size: usize,
    pub include_sleeping: bool,
    pub max_concurrent: usize,
    pub security_mandatory: bool,
    pub defer_offline: bool,
    pub max_retries: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct TargetProgress {
    pub wave: String,
    pub target: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WaveExecutionReport {
    pub target_version: String,
    pub waves_completed: Vec<String>,
    pub converged_targets: Vec<TargetProgress>,
    pub deferred_targets: Vec<DeferredTarget>,
    pub clients_reloaded: usize,
    pub retries_performed: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub skipped_sleeping: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub deferred_due_to_pressure: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deferred_sandboxes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pressure_reading: Option<super::sleeping_sweep::PressureReading>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sleeping_sweep: Option<SleepingSweepReport>,
    /// What the run's finish scheduled: the detached activation of a local host it staged.
    pub activation: serde_json::Value,
    #[serde(skip_serializing)]
    pub reload_rows: Vec<serde_json::Value>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

fn is_false(b: &bool) -> bool {
    !*b
}

pub(super) enum StepKind<'a> {
    Host(&'a str),
    Gateway(&'a str),
    Bundle(&'a str),
    Sandbox(&'a str),
}

/// Runs one step with full-jitter retries. Each attempt is its own step context, so its
/// Intent key is deterministic per attempt: a lost answer for an attempt reconciles with that
/// attempt's Operation, and the next attempt names a new one. A bundle is never sent the host
/// release's manifest digest, which is not its generation.
async fn dispatch_with_backoff(
    run: &Run<'_>,
    wave: &str,
    step: &StepKind<'_>,
    retries_total: &mut u32,
) -> TargetOutcome {
    let (executor, clock) = (run.executor, run.clock);
    let version = run.plan.target_version.as_str();
    let digest = run.plan.manifest_digest.as_deref();
    let max_retries = run.plan.max_retries;
    let mut attempt = 0u32;
    loop {
        let step_ctx = run.ctx.step(wave, attempt);
        let ctx = &step_ctx;
        let outcome = match *step {
            StepKind::Host(h) => executor.upgrade_host(ctx, h, version, digest, false).await,
            StepKind::Gateway(g) => executor.upgrade_gateway(ctx, g, version, digest).await,
            StepKind::Bundle(b) => {
                executor
                    .sync_bundle(ctx, b, Some(version), None, None, None, false)
                    .await
            }
            StepKind::Sandbox(s) => executor.upgrade_sandbox(ctx, s, version, digest).await,
        };
        match outcome {
            TargetOutcome::RetryableError { .. } if attempt < max_retries => {
                let delay = full_jitter_delay_ms(
                    attempt,
                    DEFAULT_BASE_BACKOFF_MS,
                    DEFAULT_CAP_BACKOFF_MS,
                    u64::try_from(clock.now().as_second()).unwrap_or(1),
                );
                *retries_total = retries_total.saturating_add(1);
                if delay > 0 {
                    clock
                        .sleep(SignedDuration::from_millis(
                            i64::try_from(delay).unwrap_or(i64::MAX),
                        ))
                        .await;
                }
                attempt += 1;
            }
            TargetOutcome::RetryableError { reason: r, message } => {
                return TargetOutcome::Failed { reason: r, message };
            }
            other => return other,
        }
    }
}

/// The run's shared inputs, read by every step.
pub(super) struct Run<'r> {
    pub(super) executor: &'r dyn ConvergenceExecutor,
    pub(super) state: &'r ConvergenceState,
    pub(super) clock: &'r dyn Clock,
    pub(super) ctx: &'r StepContext,
    pub(super) plan: &'r WavePlan,
}

/// The run's progress so far.
#[derive(Default)]
pub(super) struct Progress {
    pub(super) waves_completed: Vec<String>,
    pub(super) converged: Vec<TargetProgress>,
    pub(super) deferred: Vec<DeferredTarget>,
    pub(super) retries_total: u32,
}

pub(super) async fn run_step(
    run: &Run<'_>,
    progress: &mut Progress,
    wave_idx: usize,
    target: &str,
    step: StepKind<'_>,
) -> Result<Option<serde_json::Value>, EffectError> {
    let wave = WAVES[wave_idx];
    let plan = run.plan;
    let outcome = dispatch_with_backoff(run, wave, &step, &mut progress.retries_total).await;
    let why = match outcome {
        TargetOutcome::Succeeded { detail } => {
            progress.converged.push(TargetProgress {
                wave: wave.to_owned(),
                target: target.to_owned(),
                status: "succeeded".into(),
                detail: Some(detail.to_string()),
            });
            return Ok(Some(detail));
        }
        TargetOutcome::DeferredOffline { reason: why } if plan.defer_offline => {
            // Held until the run settles: no reconnect may replay it (or finish the run)
            // while the run still executes.
            let item = DeferredTarget {
                key: DeferredTarget::key_of(&run.ctx.run, wave, target),
                wave: wave.to_owned(),
                target: target.to_owned(),
                target_version: plan.target_version.clone(),
                manifest_digest: plan.manifest_digest.clone(),
                wake_on_reconnect: true,
                reason: why,
                deferred_at: run.clock.now(),
                step: Some(run.ctx.persisted()),
                run: run.ctx.run.clone(),
                held: true,
                executor: run.executor.executor_kind().to_owned(),
            };
            match run.state.defer(item.clone()) {
                Ok(()) => {
                    progress.deferred.push(item);
                    return Ok(None);
                }
                Err(e) => format!(
                    "target {target} is offline and its deferral was not written durably ({e}), so it would not be woken after a restart"
                ),
            }
        }
        TargetOutcome::DeferredOffline { reason: why } => format!("target {target} offline: {why}"),
        TargetOutcome::Failed { message, .. } | TargetOutcome::RetryableError { message, .. } => {
            message
        }
    };
    trip_circuit_breaker(run, progress, wave_idx, target, &why)
        .await
        .map(|()| None)
}

/// Releases the later waves only past a canary whose release is verified active and passes
/// the configured soak window; a canary deferred offline, unverified, or failing soak halts
/// the run at Wave 0 and durably quarantines the candidate version and manifest digest.
async fn verify_canary(
    run: &Run<'_>,
    progress: &mut Progress,
    canary: &str,
    detail: Option<serde_json::Value>,
    soak: SignedDuration,
) -> Result<(), EffectError> {
    let candidate_digest = run.plan.manifest_digest.clone().or_else(|| {
        detail
            .as_ref()
            .and_then(|d| {
                d.get("manifest_digest")
                    .or_else(|| d.pointer("/output/manifest_digest"))
                    .and_then(serde_json::Value::as_str)
            })
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .map(str::to_owned)
    });
    let (halt_reason, why) = match detail {
        None => (
            reason::SW_CONVERGE_HALTED,
            format!(
                "canary {canary} is offline and its step was deferred, so it cannot prove the release healthy before the later waves"
            ),
        ),
        Some(detail) => match run
            .executor
            .verify_canary_with_soak(canary, detail, soak)
            .await
        {
            TargetOutcome::Succeeded { detail } => {
                if let Some(last) = progress
                    .converged
                    .iter_mut()
                    .rev()
                    .find(|t| t.wave == WAVES[0] && t.target == canary)
                {
                    last.detail = Some(detail.to_string());
                }
                return Ok(());
            }
            TargetOutcome::DeferredOffline { reason: why } => (
                reason::SW_CONVERGE_HALTED,
                format!("canary {canary} could not be verified: {why}"),
            ),
            TargetOutcome::Failed { reason: r, message }
                if r == reason::SW_CONVERGE_CANARY_SOAK_FAILED =>
            {
                (reason::SW_CONVERGE_CANARY_SOAK_FAILED, message)
            }
            TargetOutcome::Failed { message, .. }
            | TargetOutcome::RetryableError { message, .. } => {
                (reason::SW_CONVERGE_HALTED, message)
            }
        },
    };
    trip_circuit_breaker_with_digest(
        run,
        progress,
        0,
        canary,
        halt_reason,
        &why,
        candidate_digest.as_deref(),
    )
    .await
}

/// Whether any wave after the canary's would act: they must not advance past a canary whose
/// release is not verified active. Wave 5 asks every registered client to reload onto the
/// release, so a registered client is a later wave too.
fn later_waves(
    plan: &WavePlan,
    canary: &str,
    clients: &ClientPresenceStore,
    effective_sandboxes: &[String],
) -> bool {
    !plan.gateways.is_empty()
        || plan.hosts.iter().any(|h| h != canary)
        || !plan.bundles.is_empty()
        || !effective_sandboxes.is_empty()
        || clients.has_clients()
}

pub(super) async fn trip_circuit_breaker(
    run: &Run<'_>,
    progress: &Progress,
    wave_idx: usize,
    target: &str,
    error_message: &str,
) -> Result<(), EffectError> {
    trip_circuit_breaker_with_reason(
        run,
        progress,
        wave_idx,
        target,
        reason::SW_CONVERGE_HALTED,
        error_message,
    )
    .await
}

pub(super) async fn trip_circuit_breaker_with_reason(
    run: &Run<'_>,
    progress: &Progress,
    wave_idx: usize,
    target: &str,
    err_reason: sw_kernel::Reason,
    error_message: &str,
) -> Result<(), EffectError> {
    trip_circuit_breaker_with_digest(
        run,
        progress,
        wave_idx,
        target,
        err_reason,
        error_message,
        run.plan.manifest_digest.as_deref(),
    )
    .await
}

async fn trip_circuit_breaker_with_digest(
    run: &Run<'_>,
    progress: &Progress,
    wave_idx: usize,
    target: &str,
    err_reason: sw_kernel::Reason,
    error_message: &str,
    manifest_digest: Option<&str>,
) -> Result<(), EffectError> {
    let wave = WAVES[wave_idx];
    let target_version = run.plan.target_version.as_str();
    let step_ctx = run.ctx.step(wave, 0);
    let rollback = run
        .executor
        .rollback_target_with_digest(&step_ctx, wave, target, target_version, manifest_digest)
        .await;
    // Children still running (a step past its bound, an ask) are withdrawn, an activation
    // staged for the run is discarded, and the run's held deferrals are dropped.
    let halted = run.executor.halt(run.ctx).await;
    if let Err(e) = run.state.discard_run(&run.ctx.run) {
        tracing::warn!(%e, "fleet.converge: a halted run's deferrals were not discarded");
    }
    let (rollback_ok, rollback_detail) = match rollback {
        Ok(()) => (true, "rolled back cleanly".to_owned()),
        Err(detail) => (false, detail),
    };
    let repair = crate::updates::convergence_halted_metadata(
        wave_idx,
        target,
        target_version,
        manifest_digest,
        error_message,
    );
    let evidence = json!({
        "schema_version": 1,
        "kind": CONVERGE_EVIDENCE_KIND,
        "wave": wave,
        "wave_index": wave_idx,
        "failed_target": target,
        "target_version": target_version,
        "manifest_digest": manifest_digest,
        "error": error_message,
        "rollback_ok": rollback_ok,
        "rollback_detail": rollback_detail,
        "halt": halted,
        "waves_completed": progress.waves_completed,
        "root_condition": repair.root_condition,
        "generation": repair.generation,
        "remaining_repair_budget": repair.remaining_repair_budget,
        "permitted_next_actions": repair.permitted_next_actions,
        "at": run.clock.now(),
    });
    run.state.record_halted(evidence);
    Err(EffectError {
        code: Code::Failed,
        reason: err_reason,
        message: format!(
            "fleet.converge.halted at wave {wave_idx} ({wave}) on {target} (version {target_version}, rollback_ok={rollback_ok}): {error_message}"
        ),
        chain: Vec::new(),
        retryable: false,
    })
}

/// Drops the held deferrals of a run that fails after its waves, so none is left behind
/// for a replay the run never released.
fn abandon(state: &ConvergenceState, ctx: &StepContext, err: EffectError) -> EffectError {
    if let Err(e) = state.discard_run(&ctx.run) {
        tracing::warn!(%e, run = %ctx.run, "fleet.converge: a failed run's deferrals were not discarded");
    }
    err
}

/// Runs the five waves for `ctx`'s caller. This host is only staged during its wave; its
/// detached activation is scheduled by the executor's finish once every other wave
/// succeeded, so `swd` never restarts in the middle of the run.
pub(crate) async fn execute_waves(
    executor: &dyn ConvergenceExecutor,
    state: &ConvergenceState,
    clients: &Arc<ClientPresenceStore>,
    clock: &dyn Clock,
    ctx: &StepContext,
    plan: &WavePlan,
) -> Result<WaveExecutionReport, EffectError> {
    let run = Run {
        executor,
        state,
        clock,
        ctx,
        plan,
    };
    let mut p = Progress::default();

    // Resolve sandboxes before checking Wave 0 canary so auto-discovered VMs never bypass
    // canary verification and unreadable `machines` Views fail closed immediately.
    let explicit_sandboxes = !plan.sandboxes.is_empty();
    let effective_sandboxes = if explicit_sandboxes {
        plan.sandboxes.clone()
    } else {
        executor.discover_sandboxes(ctx).await.map_err(|why| {
            failed_err(
                reason::SW_CONVERGE_VIEW_UNREADABLE,
                format!("failed to read machines View for sandbox discovery: {why}"),
            )
        })?
    };

    let canary_soak = plan.canary_host.as_deref().and_then(|canary| {
        let has_later = later_waves(plan, canary, clients, &effective_sandboxes);
        match plan.canary_soak {
            Some(soak) if has_later || soak > SignedDuration::ZERO => Some(soak),
            Some(_) => None,
            None if has_later => Some(executor.default_canary_soak()),
            None => None,
        }
    });

    // A canary that is only staged here gives no health signal before later waves or an
    // explicitly requested soak window: nothing has run the release yet.
    if let Some(canary) = &plan.canary_host
        && canary_soak.is_some()
        && executor.activates_after_run(canary).await
    {
        return Err(failed_err(
            reason::SW_CONVERGE_LOCAL_CANARY_UNVERIFIED,
            format!(
                "canary {canary} is this host, whose release activates only after the run returns, so it cannot complete canary verification or soak before later waves; name an enrolled peer as canary_host, or converge this host alone without a positive canary_soak_secs"
            ),
        ));
    }

    // Wave 0: Canary host, verified active before later waves or when soak was requested.
    if let Some(canary) = &plan.canary_host {
        let detail = run_step(&run, &mut p, 0, canary, StepKind::Host(canary)).await?;
        if let Some(soak) = canary_soak {
            verify_canary(&run, &mut p, canary, detail, soak).await?;
        }
    }
    p.waves_completed.push(WAVES[0].to_owned());

    // Wave 1: Cloud VPN gateways
    for gw in &plan.gateways {
        run_step(&run, &mut p, 1, gw, StepKind::Gateway(gw)).await?;
    }
    p.waves_completed.push(WAVES[1].to_owned());

    // Wave 2: Remaining hosts and OCI bundles
    for host in &plan.hosts {
        if plan.canary_host.as_deref() == Some(host.as_str()) {
            continue;
        }
        run_step(&run, &mut p, 2, host, StepKind::Host(host)).await?;
    }
    for bundle in &plan.bundles {
        run_step(&run, &mut p, 2, bundle, StepKind::Bundle(bundle)).await?;
    }
    p.waves_completed.push(WAVES[2].to_owned());

    let wave3 = execute_wave_3(&run, &mut p, &effective_sandboxes, explicit_sandboxes).await?;
    p.waves_completed.push(WAVES[3].to_owned());

    // Wave 4: Connected thin clients reload
    let reload_rows = clients
        .reload_all(
            &format!("fleet converged to {}", plan.target_version),
            Some(&plan.target_version),
        )
        .map_err(|e| {
            abandon(
                state,
                ctx,
                failed_err(reason::SW_CONVERGE_HALTED, e.to_string()),
            )
        })?;
    let reload_count = reload_rows.len();
    let reload_values = reload_rows
        .into_iter()
        .map(serde_json::Value::Object)
        .collect();
    p.waves_completed.push(WAVES[4].to_owned());

    let activation = executor.finish(ctx).await;
    if activation
        .get("activation_failed")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        return Err(abandon(
            state,
            ctx,
            failed_err(
                reason::SW_HOST_UPGRADE_FAILED,
                format!(
                    "every wave converged, but this host's staged release could not be scheduled for activation: {activation}"
                ),
            ),
        ));
    }
    // Every wave settled without error: only now may its deferrals be replayed on reconnect.
    state.publish_run(&ctx.run).map_err(|e| {
        abandon(
            state,
            ctx,
            failed_err(
                reason::SW_CONVERGE_STATE_UNWRITTEN,
                format!(
                    "every wave converged, but its deferred targets were not published for wake on reconnect ({e}); converge them again"
                ),
            ),
        )
    })?;

    Ok(WaveExecutionReport {
        target_version: plan.target_version.clone(),
        waves_completed: p.waves_completed,
        converged_targets: p.converged,
        deferred_targets: p.deferred,
        clients_reloaded: reload_count,
        retries_performed: p.retries_total,
        skipped_sleeping: wave3.skipped_sleeping,
        deferred_due_to_pressure: wave3.deferred_due_to_pressure,
        deferred_sandboxes: wave3.deferred_sandboxes,
        pressure_reading: wave3.pressure_reading,
        sleeping_sweep: wave3.sleeping_sweep,
        activation,
        reload_rows: reload_values,
    })
}

#[cfg(test)]
#[path = "waves_tests.rs"]
mod tests;
