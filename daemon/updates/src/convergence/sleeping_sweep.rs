//! Memory-bounded sleeping VM sweep for `fleet.converge.v1` Wave 3 (`sandboxes`).
//!
//! By default (`include_sleeping = false` and `security_mandatory = false`), Wave 3 upgrades
//! only running (or state-unknown) sandboxes and calmly skips sleeping ones so they wait for
//! lazy wake-time convergence. When `include_sleeping` is requested, or the release requires
//! it (`security_mandatory: true` or a `protocols.guest_control.min` bump above a sleeping
//! VM's protocol), this module wakes sleeping VMs under a bounded concurrency semaphore
//! (default `1`), checks host pressure before each wake, verifies the upgrade receipt
//! affirmatively, and always attempts to put back to sleep every VM that *this sweep*
//! actually woke (`changed == true`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_kernel::{EffectError, EffectFuture};

#[path = "sleeping_sweep_meta.rs"]
mod meta;
#[path = "sleeping_sweep_pressure.rs"]
mod pressure;
pub use self::meta::{
    AFFIRMATIVE_UPGRADE_STATUSES, ReleaseSweepMeta, is_affirmative_upgrade_status,
    is_failed_upgrade_status, parse_wake_identity, row_launch_identity, verify_upgraded_receipt,
};
pub use self::pressure::{
    AllowAllPressureGate, FailClosedPressureGate, HostPressureGate, PressureGate, PressureReading,
    evaluate_pressure, unknown_peer_pressure,
};

use super::{StepContext, TargetOutcome, failed_err, reason};

/// Default concurrency limit for sleeping VM sweeps (sequential wake -> upgrade -> sleep).
pub const DEFAULT_SLEEPING_MAX_CONCURRENT: usize = 1;

/// Safety ceiling for `max_concurrent` on sleeping VM sweeps.
pub const MAX_SLEEPING_MAX_CONCURRENT: usize = 16;

/// Default minimum available host RAM (MiB) required before waking another sleeping VM.
pub const DEFAULT_MIN_AVAILABLE_MIB: u64 = 4096;

/// Baseline `sw-guestd` control protocol version when a machine row does not report one.
pub const DEFAULT_GUEST_CONTROL_PROTOCOL: u64 = 1;

/// Validates `max_concurrent` for a sleeping VM sweep: rejects `0` with
/// `SW_CONVERGE_ARGUMENTS` and caps values above [`MAX_SLEEPING_MAX_CONCURRENT`].
pub fn validate_max_concurrent(max_concurrent: Option<usize>) -> Result<usize, EffectError> {
    match max_concurrent {
        None => Ok(DEFAULT_SLEEPING_MAX_CONCURRENT),
        Some(0) => Err(failed_err(
            reason::SW_CONVERGE_ARGUMENTS,
            "max_concurrent must be >= 1",
        )),
        Some(n) => Ok(n.min(MAX_SLEEPING_MAX_CONCURRENT)),
    }
}

/// Coarse power state of a sandbox read from the `machines` View.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxPowerState {
    Running,
    Sleeping,
    Unknown,
}

/// Power state and optional guest-control protocol version read from one `machines` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxState {
    pub power: SandboxPowerState,
    pub guest_control_protocol: Option<u64>,
}

impl Default for SandboxState {
    fn default() -> Self {
        Self {
            power: SandboxPowerState::Unknown,
            guest_control_protocol: None,
        }
    }
}

/// Exact resolved identity of a sandbox captured at wake time so concurrent name rebinding
/// can never redirect `upgrade` or `sleep` to a different machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSandbox {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// `None` for local daemon, `Some(daemon_id)` for a peer route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_daemon: Option<String>,
}

/// Structured outcome of attempting to wake a sleeping sandbox (`machine.start.v1`).
#[derive(Debug, Clone, PartialEq)]
pub struct WakeOutcome {
    /// `true` iff `machine.start.v1` affirmatively reported `changed: true`.
    pub woke_by_sweep: bool,
    /// Exact `(machine, instance, owner, peer_daemon)` resolved at wake time.
    pub resolved: Option<ResolvedSandbox>,
    /// Raw receipt detail from `machine.start.v1`.
    pub detail: Value,
}

/// Result returned by [`SleepingSweepExecutor::wake_sandbox`].
#[derive(Debug, Clone, PartialEq)]
pub enum WakeResult {
    Succeeded(WakeOutcome),
    Failed(TargetOutcome),
}

/// Returns `true` iff `detail` affirmatively reports `changed: true` from `machine.start.v1`.
pub fn parse_wake_changed(detail: &Value) -> bool {
    detail
        .pointer("/output/machine/changed")
        .or_else(|| detail.pointer("/output/changed"))
        .or_else(|| detail.pointer("/machine/changed"))
        .or_else(|| detail.get("changed"))
        .and_then(Value::as_bool)
        == Some(true)
}

/// Converts a [`TargetOutcome`] from `machine.start.v1` into a [`WakeResult`].
pub fn wake_result_from_outcome(
    outcome: TargetOutcome,
    resolved: Option<ResolvedSandbox>,
) -> WakeResult {
    match outcome {
        TargetOutcome::Succeeded { detail } => WakeResult::Succeeded(WakeOutcome {
            woke_by_sweep: parse_wake_changed(&detail),
            resolved,
            detail,
        }),
        other => WakeResult::Failed(other),
    }
}

/// Classifies a `machines` View row into [`SandboxPowerState`].
pub fn classify_sandbox_power(row: &Value) -> SandboxPowerState {
    let state = row
        .get("observed")
        .or_else(|| row.get("state"))
        .and_then(Value::as_str)
        .map(str::trim);
    match state {
        Some("running") => SandboxPowerState::Running,
        Some("stopped" | "sleeping" | "suspended" | "paused" | "hibernated" | "defined") => {
            SandboxPowerState::Sleeping
        }
        _ => SandboxPowerState::Unknown,
    }
}

/// Reads a sandbox's reported `guest_control` protocol version from a `machines` View row.
pub fn sandbox_guest_protocol(row: &Value) -> Option<u64> {
    row.get("guest_control_protocol")
        .and_then(Value::as_u64)
        .or_else(|| row.pointer("/guest/protocol").and_then(Value::as_u64))
        .or_else(|| {
            row.pointer("/guest_control/protocol")
                .and_then(Value::as_u64)
        })
        .or_else(|| {
            row.pointer("/metadata/guest_control_protocol")
                .and_then(Value::as_str)
                .and_then(|s| s.trim().parse::<u64>().ok())
        })
}

/// Backend operations needed to run a sleeping VM sweep.
pub trait SleepingSweepExecutor: Send + Sync {
    /// Returns the owning peer daemon ID of `sandbox`, or `None` when owned locally.
    fn sandbox_owner<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> EffectFuture<'a, Option<String>> {
        let _ = (ctx, sandbox);
        Box::pin(async { None })
    }

    fn wake_sandbox<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> EffectFuture<'a, WakeResult>;

    fn upgrade_sandbox<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
    ) -> EffectFuture<'a, TargetOutcome>;

    fn upgrade_sandbox_resolved<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
        resolved: Option<&'a ResolvedSandbox>,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
        wake_detail: Option<&'a Value>,
    ) -> EffectFuture<'a, TargetOutcome> {
        let _ = (resolved, wake_detail);
        self.upgrade_sandbox(ctx, sandbox, target_version, manifest_digest)
    }

    fn sleep_sandbox<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> EffectFuture<'a, TargetOutcome>;

    fn sleep_sandbox_resolved<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
        resolved: Option<&'a ResolvedSandbox>,
    ) -> EffectFuture<'a, TargetOutcome> {
        let _ = resolved;
        self.sleep_sandbox(ctx, sandbox)
    }

    /// Evaluates fresh host pressure for `owner` immediately before waking a sleeping VM.
    fn check_owner_pressure<'a>(
        &'a self,
        _ctx: &'a StepContext,
        owner: Option<&'a str>,
        fallback_gate: &'a dyn PressureGate,
    ) -> EffectFuture<'a, Result<PressureReading, PressureReading>> {
        let res = fallback_gate.check_owner(owner);
        Box::pin(async move { res })
    }
}

/// Per-VM outcome inside a [`SleepingSweepReport`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SleepingSweepTargetResult {
    pub sandbox: String,
    pub status: String,
    pub woke: bool,
    pub upgraded: bool,
    pub slept: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgrade_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sleep_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Summary report returned by [`sweep_sleeping_sandboxes`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SleepingSweepReport {
    pub max_concurrent: usize,
    pub activated_by_security_mandatory: bool,
    pub peak_concurrent: usize,
    pub results: Vec<SleepingSweepTargetResult>,
    pub deferred_due_to_pressure: bool,
    pub deferred_sandboxes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pressure_reading: Option<PressureReading>,
    pub skipped_sleeping: usize,
}

impl SleepingSweepReport {
    /// Returns a report for a skipped sleeping sweep (default mode).
    pub fn skipped(count: usize, max_concurrent: usize) -> Self {
        Self {
            max_concurrent,
            activated_by_security_mandatory: false,
            peak_concurrent: 0,
            results: Vec::new(),
            deferred_due_to_pressure: false,
            deferred_sandboxes: Vec::new(),
            pressure_reading: None,
            skipped_sleeping: count,
        }
    }

    /// Returns a combined error message if any woken VM failed to wake, upgrade, verify, or sleep.
    pub fn failure_message(&self) -> Option<String> {
        let errs: Vec<String> = self
            .results
            .iter()
            .filter(|r| r.status == "failed")
            .map(|r| {
                let mut parts = Vec::new();
                if let Some(e) = &r.upgrade_error {
                    parts.push(format!("upgrade={e}"));
                }
                if let Some(e) = &r.sleep_error {
                    parts.push(format!("re_sleep={e}"));
                }
                format!("{} ({})", r.sandbox, parts.join("; "))
            })
            .collect();
        (!errs.is_empty()).then(|| errs.join(", "))
    }
}

fn outcome_error(outcome: &TargetOutcome) -> String {
    match outcome {
        TargetOutcome::Succeeded { .. } => String::new(),
        TargetOutcome::DeferredOffline { reason } => reason.clone(),
        TargetOutcome::Failed { message, .. } | TargetOutcome::RetryableError { message, .. } => {
            message.clone()
        }
    }
}

async fn run_one_sleeping_vm(
    executor: &dyn SleepingSweepExecutor,
    ctx: &StepContext,
    sandbox: &str,
    target_version: &str,
    manifest_digest: Option<&str>,
) -> SleepingSweepTargetResult {
    // 1. Wake the sleeping VM (`machine.start.v1`), capturing exact identity and `changed`.
    let wake = match executor.wake_sandbox(ctx, sandbox).await {
        WakeResult::Succeeded(wake) => wake,
        WakeResult::Failed(other) => {
            return SleepingSweepTargetResult {
                sandbox: sandbox.to_owned(),
                status: "failed".into(),
                woke: false,
                upgraded: false,
                slept: false,
                upgrade_error: Some(format!("wake failed: {}", outcome_error(&other))),
                sleep_error: None,
                detail: None,
            };
        }
    };

    // 2. Upgrade (`guest.upgrade.v1` or peer wake receipt) and verify affirmatively.
    let (upgraded, upgrade_error, detail) = match executor
        .upgrade_sandbox_resolved(
            ctx,
            sandbox,
            wake.resolved.as_ref(),
            target_version,
            manifest_digest,
            Some(&wake.detail),
        )
        .await
    {
        TargetOutcome::Succeeded { detail } => {
            match verify_upgraded_receipt(sandbox, target_version, &detail) {
                Ok(()) => (true, None, Some(detail.to_string())),
                Err(why) => (false, Some(why), Some(detail.to_string())),
            }
        }
        other => (false, Some(outcome_error(&other)), None),
    };

    // 3. Sleep back down ONLY if this sweep actually woke the VM (`changed == true`).
    let (slept, sleep_error, final_detail) = if wake.woke_by_sweep {
        match executor
            .sleep_sandbox_resolved(ctx, sandbox, wake.resolved.as_ref())
            .await
        {
            TargetOutcome::Succeeded { .. } => (true, None, detail),
            other => (
                false,
                Some(format!("re-sleep failed: {}", outcome_error(&other))),
                detail,
            ),
        }
    } else {
        let note = match detail {
            Some(d) => format!("already_running_before_sweep; {d}"),
            None => "already_running_before_sweep".into(),
        };
        (false, None, Some(note))
    };

    let status = if upgraded
        && (!wake.woke_by_sweep || slept)
        && upgrade_error.is_none()
        && sleep_error.is_none()
    {
        "succeeded"
    } else {
        "failed"
    };
    SleepingSweepTargetResult {
        sandbox: sandbox.to_owned(),
        status: status.into(),
        woke: wake.woke_by_sweep,
        upgraded,
        slept,
        upgrade_error,
        sleep_error,
        detail: final_detail,
    }
}

/// Runs a memory-bounded sweep across `sandboxes`.
#[allow(clippy::too_many_arguments)]
pub async fn sweep_sleeping_sandboxes(
    executor: &dyn SleepingSweepExecutor,
    pressure_gate: &dyn PressureGate,
    ctx: &StepContext,
    sandboxes: &[String],
    target_version: &str,
    manifest_digest: Option<&str>,
    max_concurrent: usize,
    activated_by_security_mandatory: bool,
) -> Result<SleepingSweepReport, EffectError> {
    enum SlotOutcome {
        Deferred(String, PressureReading),
        Ran(SleepingSweepTargetResult),
    }

    let limit = validate_max_concurrent(Some(max_concurrent))?;
    let in_flight = AtomicUsize::new(0);
    let peak = AtomicUsize::new(0);
    let mut queue: VecDeque<String> = sandboxes.iter().cloned().collect();
    let mut active = FuturesUnordered::new();
    let mut results = Vec::with_capacity(sandboxes.len());
    let mut deferred_due_to_pressure = false;
    let mut deferred_sandboxes = Vec::new();
    let mut pressure_reading = None;
    let mut halted = false;

    loop {
        while !halted && active.len() < limit && !queue.is_empty() {
            let sandbox = queue.pop_front().expect("queue checked non-empty");
            let in_flight_ref = &in_flight;
            let peak_ref = &peak;
            active.push(async move {
                // Re-check owner & fresh host pressure inside the slot future immediately
                // before waking so concurrent queuing can never wake on expired telemetry.
                let owner = executor.sandbox_owner(ctx, &sandbox).await;
                if let Err(reading) = executor
                    .check_owner_pressure(ctx, owner.as_deref(), pressure_gate)
                    .await
                {
                    return SlotOutcome::Deferred(sandbox, reading);
                }
                let current = in_flight_ref.fetch_add(1, Ordering::AcqRel) + 1;
                peak_ref.fetch_max(current, Ordering::AcqRel);
                let res =
                    run_one_sleeping_vm(executor, ctx, &sandbox, target_version, manifest_digest)
                        .await;
                in_flight_ref.fetch_sub(1, Ordering::AcqRel);
                SlotOutcome::Ran(res)
            });
        }
        let Some(outcome) = active.next().await else {
            break;
        };
        match outcome {
            SlotOutcome::Deferred(sandbox, reading) => {
                deferred_due_to_pressure = true;
                pressure_reading.get_or_insert(reading);
                deferred_sandboxes.push(sandbox);
            }
            SlotOutcome::Ran(res) => {
                if res.status == "failed" {
                    halted = true;
                }
                results.push(res);
            }
        }
    }

    Ok(SleepingSweepReport {
        max_concurrent: limit,
        activated_by_security_mandatory,
        peak_concurrent: peak.load(Ordering::Acquire),
        results,
        deferred_due_to_pressure,
        deferred_sandboxes,
        pressure_reading,
        skipped_sleeping: 0,
    })
}

#[cfg(test)]
#[path = "sleeping_sweep_tests.rs"]
mod tests;
