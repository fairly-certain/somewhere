//! Progressive 5-wave execution engine, full-jitter backoff over injectable `Clock`,
//! `defer_offline` deferral, and circuit-breaker rollback for `fleet.converge.v1`.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::Serialize;
use serde_json::json;
use sw_compute::Clock;
use sw_kernel::{Code, EffectError};

use super::{
    CONVERGE_EVIDENCE_KIND, ConvergenceExecutor, ConvergenceState, DeferredTarget, TargetOutcome,
    failed_err, reason,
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
    #[serde(skip_serializing)]
    pub reload_rows: Vec<serde_json::Value>,
}

enum StepKind<'a> {
    Host(&'a str),
    Gateway(&'a str),
    Bundle(&'a str),
    Sandbox(&'a str),
}

async fn dispatch_with_backoff(
    executor: &dyn ConvergenceExecutor,
    clock: &dyn Clock,
    step: &StepKind<'_>,
    version: &str,
    digest: Option<&str>,
    max_retries: u32,
    retries_total: &mut u32,
) -> TargetOutcome {
    let mut attempt = 0u32;
    loop {
        let outcome = match *step {
            StepKind::Host(h) => executor.upgrade_host(h, version, digest, false).await,
            StepKind::Gateway(g) => executor.upgrade_gateway(g, version, digest).await,
            StepKind::Bundle(b) => {
                executor
                    .sync_bundle(b, Some(version), digest, None, false)
                    .await
            }
            StepKind::Sandbox(s) => executor.upgrade_sandbox(s, version, digest).await,
        };
        match outcome {
            TargetOutcome::RetryableError {
                reason: r,
                message: msg,
            } if attempt < max_retries => {
                let delay = full_jitter_delay_ms(
                    attempt,
                    DEFAULT_BASE_BACKOFF_MS,
                    DEFAULT_CAP_BACKOFF_MS,
                    u64::try_from(clock.now().as_second()).unwrap_or(1),
                );
                *retries_total = retries_total.saturating_add(1);
                if delay > 0 {
                    clock.sleep(SignedDuration::from_millis(delay as i64)).await;
                }
                attempt += 1;
                let _ = (r, msg);
            }
            TargetOutcome::RetryableError { reason: r, message } => {
                return TargetOutcome::Failed { reason: r, message };
            }
            other => return other,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_step(
    executor: &dyn ConvergenceExecutor,
    state: &ConvergenceState,
    clock: &dyn Clock,
    wave_idx: usize,
    wave: &str,
    target: &str,
    step: StepKind<'_>,
    plan: &WavePlan,
    waves_completed: &[String],
    converged: &mut Vec<TargetProgress>,
    deferred: &mut Vec<DeferredTarget>,
    retries_total: &mut u32,
) -> Result<(), EffectError> {
    let outcome = dispatch_with_backoff(
        executor,
        clock,
        &step,
        &plan.target_version,
        plan.manifest_digest.as_deref(),
        plan.max_retries,
        retries_total,
    )
    .await;
    match outcome {
        TargetOutcome::Succeeded { detail } => {
            converged.push(TargetProgress {
                wave: wave.to_owned(),
                target: target.to_owned(),
                status: "succeeded".into(),
                detail: Some(detail.to_string()),
            });
            Ok(())
        }
        TargetOutcome::DeferredOffline { reason: why } if plan.defer_offline => {
            let item = DeferredTarget {
                key: format!("{wave}:{target}"),
                wave: wave.to_owned(),
                target: target.to_owned(),
                target_version: plan.target_version.clone(),
                manifest_digest: plan.manifest_digest.clone(),
                wake_on_reconnect: true,
                reason: why,
                deferred_at: clock.now(),
            };
            state.defer(item.clone());
            deferred.push(item);
            Ok(())
        }
        TargetOutcome::DeferredOffline { reason: why } => {
            trip_circuit_breaker(
                executor,
                state,
                clock,
                wave_idx,
                wave,
                target,
                &plan.target_version,
                plan.manifest_digest.as_deref(),
                reason::SW_CONVERGE_HALTED,
                &format!("target {target} offline: {why}"),
                waves_completed,
            )
            .await
        }
        TargetOutcome::Failed {
            reason: _err_reason,
            message,
        } => {
            trip_circuit_breaker(
                executor,
                state,
                clock,
                wave_idx,
                wave,
                target,
                &plan.target_version,
                plan.manifest_digest.as_deref(),
                reason::SW_CONVERGE_HALTED,
                &message,
                waves_completed,
            )
            .await
        }
        TargetOutcome::RetryableError { message, .. } => {
            trip_circuit_breaker(
                executor,
                state,
                clock,
                wave_idx,
                wave,
                target,
                &plan.target_version,
                plan.manifest_digest.as_deref(),
                reason::SW_CONVERGE_HALTED,
                &message,
                waves_completed,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn trip_circuit_breaker(
    executor: &dyn ConvergenceExecutor,
    state: &ConvergenceState,
    clock: &dyn Clock,
    wave_idx: usize,
    wave: &str,
    target: &str,
    target_version: &str,
    manifest_digest: Option<&str>,
    _err_reason: sw_kernel::Reason,
    error_message: &str,
    waves_completed: &[String],
) -> Result<(), EffectError> {
    let rollback = executor.rollback_target(wave, target, target_version).await;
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
        "waves_completed": waves_completed,
        "root_condition": repair.root_condition,
        "generation": repair.generation,
        "remaining_repair_budget": repair.remaining_repair_budget,
        "permitted_next_actions": repair.permitted_next_actions,
        "at": clock.now(),
    });
    state.record_halted(evidence);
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

pub(crate) async fn execute_waves(
    executor: &dyn ConvergenceExecutor,
    state: &ConvergenceState,
    clients: &Arc<ClientPresenceStore>,
    clock: &dyn Clock,
    plan: &WavePlan,
) -> Result<WaveExecutionReport, EffectError> {
    let mut waves_completed = Vec::new();
    let mut converged = Vec::new();
    let mut deferred = Vec::new();
    let mut retries_total = 0u32;

    // Wave 0: Canary host
    if let Some(canary) = &plan.canary_host {
        run_step(
            executor,
            state,
            clock,
            0,
            WAVES[0],
            canary,
            StepKind::Host(canary),
            plan,
            &waves_completed,
            &mut converged,
            &mut deferred,
            &mut retries_total,
        )
        .await?;
    }
    waves_completed.push(WAVES[0].to_owned());

    // Wave 1: Cloud VPN gateways
    for gw in &plan.gateways {
        run_step(
            executor,
            state,
            clock,
            1,
            WAVES[1],
            gw,
            StepKind::Gateway(gw),
            plan,
            &waves_completed,
            &mut converged,
            &mut deferred,
            &mut retries_total,
        )
        .await?;
    }
    waves_completed.push(WAVES[1].to_owned());

    // Wave 2: Remaining hosts and OCI bundles
    for host in &plan.hosts {
        if plan.canary_host.as_deref() == Some(host.as_str()) {
            continue;
        }
        run_step(
            executor,
            state,
            clock,
            2,
            WAVES[2],
            host,
            StepKind::Host(host),
            plan,
            &waves_completed,
            &mut converged,
            &mut deferred,
            &mut retries_total,
        )
        .await?;
    }
    for bundle in &plan.bundles {
        run_step(
            executor,
            state,
            clock,
            2,
            WAVES[2],
            bundle,
            StepKind::Bundle(bundle),
            plan,
            &waves_completed,
            &mut converged,
            &mut deferred,
            &mut retries_total,
        )
        .await?;
    }
    waves_completed.push(WAVES[2].to_owned());

    // Wave 3: Running sandboxes in bounded batches of `batch_size`
    let batch_size = plan.batch_size.max(1);
    for chunk in plan.sandboxes.chunks(batch_size) {
        for sandbox in chunk {
            run_step(
                executor,
                state,
                clock,
                3,
                WAVES[3],
                sandbox,
                StepKind::Sandbox(sandbox),
                plan,
                &waves_completed,
                &mut converged,
                &mut deferred,
                &mut retries_total,
            )
            .await?;
        }
    }
    waves_completed.push(WAVES[3].to_owned());

    // Wave 4: Connected thin clients reload
    let reload_rows = clients
        .reload_all(
            &format!("fleet converged to {}", plan.target_version),
            Some(&plan.target_version),
        )
        .map_err(|e| failed_err(reason::SW_CONVERGE_HALTED, e.to_string()))?;
    let reload_count = reload_rows.len();
    let reload_values = reload_rows
        .into_iter()
        .map(serde_json::Value::Object)
        .collect();
    waves_completed.push(WAVES[4].to_owned());

    Ok(WaveExecutionReport {
        target_version: plan.target_version.clone(),
        waves_completed,
        converged_targets: converged,
        deferred_targets: deferred,
        clients_reloaded: reload_count,
        retries_performed: retries_total,
        reload_rows: reload_values,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::convergence::live::Dispatched;
    use crate::convergence::live::fakes::{FakeDispatch, world};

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
            canary_host: Some("local".into()),
            gateways: Vec::new(),
            hosts: vec!["host-2".into(), "host-3".into()],
            bundles: Vec::new(),
            sandboxes: Vec::new(),
            batch_size: 2,
            defer_offline: true,
            max_retries: 0,
        };
        let clock: &dyn Clock = w.clock.as_ref();
        let report = execute_waves(&w.executor, &state, &clients, clock, &plan)
            .await
            .expect("converges");
        assert_eq!(report.waves_completed.len(), 5);
        assert_eq!(report.converged_targets.len(), 2, "local canary and host-2");
        assert_eq!(report.deferred_targets.len(), 1);
        assert_eq!(report.deferred_targets[0].target, "host-3");
        assert!(report.deferred_targets[0].wake_on_reconnect);

        let woke = state.wake_reconnected(&w.executor, "host-3").await;
        assert_eq!(woke, vec![("hosts_bundles:host-3".to_owned(), true)]);
        assert!(state.deferred_list().is_empty());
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
            canary_host: Some("local".into()),
            gateways: Vec::new(),
            hosts: vec!["host-2".into()],
            bundles: Vec::new(),
            sandboxes: Vec::new(),
            batch_size: 2,
            defer_offline: false,
            max_retries: 0,
        };
        let clock: &dyn Clock = w.clock.as_ref();
        let err = execute_waves(&w.executor, &state, &clients, clock, &plan)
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
