//! Progressive 5-wave execution engine, full-jitter backoff over injectable `Clock`,
//! `defer_offline` deferral, and circuit-breaker rollback for `fleet.converge.v1`.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::Serialize;
use serde_json::json;
use sw_compute::Clock;
use sw_kernel::{Code, EffectError};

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
    pub gateways: Vec<String>,
    pub hosts: Vec<String>,
    pub bundles: Vec<String>,
    pub sandboxes: Vec<String>,
    pub batch_size: usize,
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
    /// What the run's finish scheduled: the detached activation of a local host it staged.
    pub activation: serde_json::Value,
    #[serde(skip_serializing)]
    pub reload_rows: Vec<serde_json::Value>,
}

enum StepKind<'a> {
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
struct Run<'r> {
    executor: &'r dyn ConvergenceExecutor,
    state: &'r ConvergenceState,
    clock: &'r dyn Clock,
    ctx: &'r StepContext,
    plan: &'r WavePlan,
}

/// The run's progress so far.
#[derive(Default)]
struct Progress {
    waves_completed: Vec<String>,
    converged: Vec<TargetProgress>,
    deferred: Vec<DeferredTarget>,
    retries_total: u32,
}

async fn run_step(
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

/// Releases the later waves only past a canary whose release is verified active
/// ([`ConvergenceExecutor::verify_canary`]); a canary deferred offline, or one that only
/// scheduled its activation and never showed it running, halts the run at Wave 0.
async fn verify_canary(
    run: &Run<'_>,
    progress: &Progress,
    canary: &str,
    detail: Option<serde_json::Value>,
) -> Result<(), EffectError> {
    let why = match detail {
        None => format!(
            "canary {canary} is offline and its step was deferred, so it cannot prove the release healthy before the later waves"
        ),
        Some(detail) => match run.executor.verify_canary(canary, detail).await {
            TargetOutcome::Succeeded { .. } => return Ok(()),
            TargetOutcome::DeferredOffline { reason: why } => {
                format!("canary {canary} could not be verified: {why}")
            }
            TargetOutcome::Failed { message, .. }
            | TargetOutcome::RetryableError { message, .. } => message,
        },
    };
    trip_circuit_breaker(run, progress, 0, canary, &why).await
}

/// Whether any wave after the canary's would act: they must not advance past a canary whose
/// release is not verified active. Wave 5 asks every registered client to reload onto the
/// release, so a registered client is a later wave too.
fn later_waves(plan: &WavePlan, canary: &str, clients: &ClientPresenceStore) -> bool {
    !plan.gateways.is_empty()
        || plan.hosts.iter().any(|h| h != canary)
        || !plan.bundles.is_empty()
        || !plan.sandboxes.is_empty()
        || clients.has_clients()
}

async fn trip_circuit_breaker(
    run: &Run<'_>,
    progress: &Progress,
    wave_idx: usize,
    target: &str,
    error_message: &str,
) -> Result<(), EffectError> {
    let wave = WAVES[wave_idx];
    let target_version = run.plan.target_version.as_str();
    let manifest_digest = run.plan.manifest_digest.as_deref();
    let step_ctx = run.ctx.step(wave, 0);
    let rollback = run
        .executor
        .rollback_target(&step_ctx, wave, target, target_version)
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
        reason: reason::SW_CONVERGE_HALTED,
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

    // A canary that is only staged here gives no health signal before the later waves run:
    // they would advance past a release nothing has run yet.
    if let Some(canary) = &plan.canary_host
        && later_waves(plan, canary, clients)
        && executor.activates_after_run(canary).await
    {
        return Err(failed_err(
            reason::SW_CONVERGE_LOCAL_CANARY_UNVERIFIED,
            format!(
                "canary {canary} is this host, whose release activates only after the run returns, so it cannot prove the release healthy before the later waves; name an enrolled peer as canary_host, or converge this host alone first"
            ),
        ));
    }

    // Wave 0: Canary host, verified active before any later wave runs.
    if let Some(canary) = &plan.canary_host {
        let detail = run_step(&run, &mut p, 0, canary, StepKind::Host(canary)).await?;
        if later_waves(plan, canary, clients) {
            verify_canary(&run, &p, canary, detail).await?;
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

    // Wave 3: Running sandboxes in bounded batches of `batch_size`
    let batch_size = plan.batch_size.max(1);
    for chunk in plan.sandboxes.chunks(batch_size) {
        for sandbox in chunk {
            run_step(&run, &mut p, 3, sandbox, StepKind::Sandbox(sandbox)).await?;
        }
    }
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
        activation,
        reload_rows: reload_values,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::convergence::live::fakes::{FakeDispatch, world};
    use crate::convergence::live::{Dispatched, Route};

    #[tokio::test]
    async fn waves_defer_an_offline_peer_and_converge_it_on_reconnect() {
        let w = world(
            FakeDispatch::default()
                .with_peer("host-2", "dmn_peer2")
                .with_peer("host-3", "dmn_peer3"),
        );
        w.dispatch.script(
            sw_names::HOST_UPGRADE_V1,
            "dmn_peer3",
            vec![Dispatched::Unreachable {
                message: "asleep".into(),
            }],
        );
        let state = ConvergenceState::new();
        let clients = Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION));
        let plan = WavePlan {
            target_version: "v0.47.0".into(),
            manifest_digest: None,
            canary_host: None,
            gateways: Vec::new(),
            hosts: vec!["local".into(), "host-2".into(), "host-3".into()],
            bundles: Vec::new(),
            sandboxes: Vec::new(),
            batch_size: 2,
            defer_offline: true,
            max_retries: 0,
        };
        let clock: &dyn Clock = w.clock.as_ref();
        let ctx = crate::convergence::context::test_context();
        let report = execute_waves(&w.executor, &state, &clients, clock, &ctx, &plan)
            .await
            .expect("converges");
        assert_eq!(report.waves_completed.len(), 5);
        assert_eq!(report.converged_targets.len(), 2, "this host and host-2");
        assert_eq!(report.deferred_targets.len(), 1);
        assert_eq!(report.deferred_targets[0].target, "host-3");
        assert!(report.deferred_targets[0].wake_on_reconnect);

        let woke = state
            .wake_reconnected(&w.executor, &w.quarantines, "host-3")
            .await;
        assert_eq!(
            woke,
            vec![(
                DeferredTarget::key_of(&ctx.run, "hosts_bundles", "host-3"),
                crate::convergence::Woke::Converged
            )]
        );
        assert!(state.deferred_list().is_empty());
    }

    #[tokio::test]
    async fn this_host_as_canary_is_refused_before_later_waves_it_cannot_vouch_for() {
        let w = world(FakeDispatch::default().with_peer("host-2", "dmn_peer2"));
        let state = ConvergenceState::new();
        let clients = Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION));
        let plan = |canary: &str, hosts: Vec<String>| WavePlan {
            target_version: "v0.47.0".into(),
            manifest_digest: None,
            canary_host: Some(canary.into()),
            gateways: Vec::new(),
            hosts,
            bundles: Vec::new(),
            sandboxes: Vec::new(),
            batch_size: 2,
            defer_offline: false,
            max_retries: 0,
        };
        let clock: &dyn Clock = w.clock.as_ref();
        let ctx = crate::convergence::context::test_context();
        let err = execute_waves(
            &w.executor,
            &state,
            &clients,
            clock,
            &ctx,
            &plan("ws-1", vec!["ws-1".into(), "host-2".into()]),
        )
        .await
        .expect_err("a staged-only canary proves nothing before wave 2");
        assert_eq!(err.reason, reason::SW_CONVERGE_LOCAL_CANARY_UNVERIFIED);
        assert!(w.updater.requests.lock().unwrap().is_empty());
        assert!(w.dispatch.calls().is_empty(), "no wave ran");
        assert!(state.halted_evidence().is_empty(), "refused, not halted");

        // Alone, this host may be its own canary: no later wave depends on it.
        let report = execute_waves(
            &w.executor,
            &state,
            &clients,
            clock,
            &ctx,
            &plan("local", vec!["local".into()]),
        )
        .await
        .expect("this host alone converges");
        assert_eq!(report.activation["activation"], "scheduled_detached");
        // Alone but with a connected client: Wave 5 would reload it before this host's
        // release is verified active.
        clients.register_test_client("desk-1", w.clock.now());
        let mut client_ctx = ctx.clone();
        client_ctx.run = "op_client_canary".into();
        let launched = w.launcher.launched.lock().unwrap().len();
        let err = execute_waves(
            &w.executor,
            &state,
            &clients,
            clock,
            &client_ctx,
            &plan("local", vec!["local".into()]),
        )
        .await
        .expect_err("a connected client is a later wave");
        assert_eq!(err.reason, reason::SW_CONVERGE_LOCAL_CANARY_UNVERIFIED);
        assert_eq!(
            w.launcher.launched.lock().unwrap().len(),
            launched,
            "refused before any wave: no activation was scheduled and no client reloaded"
        );
        let clients = Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION));
        // A peer canary whose row advertises the staged release as running releases the
        // later waves.
        w.dispatch.views.lock().unwrap().insert(
            "peers".into(),
            vec![serde_json::json!({"daemon": "dmn_peer2", "release": {"version": "v0.47.0", "manifest_digest": crate::convergence::live::fakes::DIGEST}})],
        );
        let mut peer_ctx = ctx.clone();
        peer_ctx.run = "op_peer_canary".into();
        execute_waves(
            &w.executor,
            &state,
            &clients,
            clock,
            &peer_ctx,
            &plan("host-2", vec!["local".into(), "host-2".into()]),
        )
        .await
        .expect("a peer canary is allowed");
    }

    #[tokio::test]
    async fn a_peer_canary_only_scheduled_never_releases_the_later_waves() {
        let w = world(
            FakeDispatch::default()
                .with_peer("host-2", "dmn_peer2")
                .with_peer("host-3", "dmn_peer3"),
        );
        // The peer advertises its old release: its activation never showed it running.
        w.dispatch.views.lock().unwrap().insert(
            "peers".into(),
            vec![serde_json::json!({"daemon": "dmn_peer2", "release": {"version": "v0.46.0", "manifest_digest": crate::convergence::live::fakes::OTHER}})],
        );
        let state = ConvergenceState::new();
        let clients = Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION));
        let plan = WavePlan {
            target_version: "v0.47.0".into(),
            manifest_digest: None,
            canary_host: Some("host-2".into()),
            gateways: Vec::new(),
            hosts: vec!["host-2".into(), "host-3".into()],
            bundles: Vec::new(),
            sandboxes: Vec::new(),
            batch_size: 2,
            defer_offline: false,
            max_retries: 0,
        };
        let clock: &dyn Clock = w.clock.as_ref();
        let ctx = crate::convergence::context::test_context();
        let run = execute_waves(&w.executor, &state, &clients, clock, &ctx, &plan);
        let advance = async {
            loop {
                tokio::task::yield_now().await;
                w.clock.advance(SignedDuration::from_secs(5));
            }
        };
        let err = tokio::select! {
            r = run => r.expect_err("an unverified canary halts the run"),
            () = advance => unreachable!(),
        };
        assert_eq!(err.reason, reason::SW_CONVERGE_HALTED);
        assert!(
            err.message.contains("scheduled_detached"),
            "{}",
            err.message
        );
        let evidence = state.halted_evidence();
        assert_eq!(evidence[0]["wave"], "canary");
        assert_eq!(evidence[0]["failed_target"], "host-2");
        let upgraded: Vec<_> = w
            .dispatch
            .calls_to(sw_names::HOST_UPGRADE_V1)
            .into_iter()
            .map(|c| c.route)
            .collect();
        assert_eq!(
            upgraded,
            vec![Route::Peer {
                daemon: "dmn_peer2".into()
            }],
            "host-3 in Wave 2 never ran"
        );
    }

    #[tokio::test]
    async fn a_halted_runs_deferrals_are_dropped_and_never_replayed() {
        let w = world(
            FakeDispatch::default()
                .with_peer("host-2", "dmn_peer2")
                .with_peer("host-3", "dmn_peer3"),
        );
        w.dispatch.script(
            sw_names::HOST_UPGRADE_V1,
            "dmn_peer2",
            vec![Dispatched::Unreachable {
                message: "asleep".into(),
            }],
        );
        w.dispatch.script(
            sw_names::HOST_UPGRADE_V1,
            "dmn_peer3",
            vec![Dispatched::Failed {
                reason: "SW_UPDATE_HEALTH_GATE_FAILED".into(),
                message: "unhealthy".into(),
            }],
        );
        let state = ConvergenceState::new();
        let clients = Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION));
        let plan = WavePlan {
            target_version: "v0.47.0".into(),
            manifest_digest: None,
            canary_host: None,
            gateways: Vec::new(),
            hosts: vec!["host-2".into(), "host-3".into()],
            bundles: Vec::new(),
            sandboxes: Vec::new(),
            batch_size: 2,
            defer_offline: true,
            max_retries: 0,
        };
        let clock: &dyn Clock = w.clock.as_ref();
        let ctx = crate::convergence::context::test_context();
        execute_waves(&w.executor, &state, &clients, clock, &ctx, &plan)
            .await
            .expect_err("host-3 halts the run");
        assert!(
            state.deferred_list().is_empty(),
            "host-2's deferral was held and is dropped with the halt"
        );
        assert!(state.waiting_targets().is_empty());
    }

    #[tokio::test]
    async fn a_pinned_run_never_sends_the_host_manifest_digest_to_a_bundle() {
        use crate::convergence::live::fakes::{DIGEST, staged_digest};
        let w = world(
            FakeDispatch::default()
                .with_peer("host-2", "dmn_peer2")
                .with_capability(sw_names::KERNEL_MODULE_UPGRADE_V1),
        );
        let state = ConvergenceState::new();
        let clients = Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION));
        let pinned = staged_digest("v0.47.0", "beta");
        let plan = WavePlan {
            target_version: "v0.47.0".into(),
            manifest_digest: Some(pinned.clone()),
            canary_host: None,
            gateways: Vec::new(),
            hosts: vec!["local".into()],
            bundles: vec!["acme-core".into()],
            sandboxes: Vec::new(),
            batch_size: 2,
            defer_offline: false,
            max_retries: 0,
        };
        let clock: &dyn Clock = w.clock.as_ref();
        let ctx = crate::convergence::context::test_context();
        let report = execute_waves(&w.executor, &state, &clients, clock, &ctx, &plan)
            .await
            .expect("converges");
        let bundle = w.dispatch.calls_to(sw_names::KERNEL_MODULE_UPGRADE_V1);
        assert_eq!(bundle.len(), 1);
        assert!(
            bundle[0].arguments.get("digest").is_none(),
            "the host release digest is not a bundle generation: {}",
            bundle[0].arguments
        );
        assert_ne!(pinned, DIGEST);
        // This host was only staged, and its activation scheduled at the end.
        assert_eq!(report.activation["activation"], "scheduled_detached");
        assert_eq!(w.launcher.launched.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_failed_peer_wave_halts_quarantines_and_reports_why_it_cannot_roll_back() {
        let w = world(
            FakeDispatch::default()
                .with_peer("host-2", "dmn_peer2")
                .with_capability(sw_names::RELEASE_QUARANTINE_V1),
        );
        w.dispatch.script(
            sw_names::HOST_UPGRADE_V1,
            "dmn_peer2",
            vec![Dispatched::Failed {
                reason: "SW_UPDATE_HEALTH_GATE_FAILED".into(),
                message: "swd did not answer /v1/health".into(),
            }],
        );
        let state = ConvergenceState::new();
        let clients = Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION));
        let plan = WavePlan {
            target_version: "v0.47.0".into(),
            manifest_digest: None,
            canary_host: None,
            gateways: Vec::new(),
            hosts: vec!["local".into(), "host-2".into()],
            bundles: Vec::new(),
            sandboxes: Vec::new(),
            batch_size: 2,
            defer_offline: false,
            max_retries: 0,
        };
        let clock: &dyn Clock = w.clock.as_ref();
        let ctx = crate::convergence::context::test_context();
        let err = execute_waves(&w.executor, &state, &clients, clock, &ctx, &plan)
            .await
            .expect_err("halts");
        assert_eq!(err.reason, reason::SW_CONVERGE_HALTED);
        let evidence = state.halted_evidence();
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0]["failed_target"], "host-2");
        assert_eq!(
            evidence[0]["rollback_ok"], false,
            "a peer cannot roll back remotely"
        );
        assert!(
            evidence[0]["rollback_detail"]
                .as_str()
                .unwrap()
                .contains("SW_CONVERGE_ROLLBACK_UNSUPPORTED")
        );
        assert!(w.quarantines.active("v0.47.0").is_some());
    }
}
