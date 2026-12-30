//! Unit tests for sleeping VM sweeps (`sleeping_sweep.rs`).

use std::sync::Mutex;

use serde_json::json;
use sw_compute::{HostPressure, PressureBand};

use super::*;

#[derive(Debug)]
struct ScriptedPressureGate {
    checks: AtomicUsize,
    fail_after: Option<usize>,
    reading_ok: PressureReading,
    reading_high: PressureReading,
}

impl ScriptedPressureGate {
    fn always_quiet() -> Self {
        Self::fail_after(None)
    }

    fn fail_after(fail_after: Option<usize>) -> Self {
        Self {
            checks: AtomicUsize::new(0),
            fail_after,
            reading_ok: PressureReading {
                band: PressureBand::Quiet,
                mem_available_mib: 16384,
                mem_total_mib: 32768,
                cpu_load_ratio: 0.2,
                active_heavy_jobs: 0,
                min_available_mib: DEFAULT_MIN_AVAILABLE_MIB,
            },
            reading_high: PressureReading {
                band: PressureBand::Saturated,
                mem_available_mib: 2048,
                mem_total_mib: 32768,
                cpu_load_ratio: 0.92,
                active_heavy_jobs: 2,
                min_available_mib: DEFAULT_MIN_AVAILABLE_MIB,
            },
        }
    }
}

impl PressureGate for ScriptedPressureGate {
    fn check(&self) -> Result<PressureReading, PressureReading> {
        let idx = self.checks.fetch_add(1, Ordering::AcqRel);
        if self.fail_after.is_some_and(|n| idx >= n) {
            Err(self.reading_high.clone())
        } else {
            Ok(self.reading_ok.clone())
        }
    }
}

#[derive(Debug, Default)]
struct TrackingSweepExecutor {
    in_flight: AtomicUsize,
    peak_concurrent: AtomicUsize,
    events: Mutex<Vec<String>>,
    fail_upgrade: Mutex<Option<String>>,
    fail_sleep: Mutex<Option<String>>,
    wrong_version: Mutex<Option<String>>,
    already_running: Mutex<Option<String>>,
    override_receipt: Mutex<Option<Value>>,
}

impl TrackingSweepExecutor {
    fn events(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }
}

impl SleepingSweepExecutor for TrackingSweepExecutor {
    fn wake_sandbox<'a>(
        &'a self,
        _ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> EffectFuture<'a, WakeResult> {
        let name = sandbox.to_owned();
        Box::pin(async move {
            let now = self.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
            self.peak_concurrent.fetch_max(now, Ordering::AcqRel);
            self.events.lock().unwrap().push(format!("wake:{name}"));
            tokio::task::yield_now().await;
            let changed = self.already_running.lock().unwrap().as_deref() != Some(name.as_str());
            if !changed {
                self.in_flight.fetch_sub(1, Ordering::AcqRel);
            }
            WakeResult::Succeeded(WakeOutcome {
                woke_by_sweep: changed,
                resolved: Some(ResolvedSandbox {
                    machine: name.clone(),
                    instance: Some("fc".into()),
                    owner: None,
                    peer_daemon: None,
                }),
                detail: json!({"machine": {"name": name, "state": "running", "changed": changed}}),
            })
        })
    }

    fn upgrade_sandbox<'a>(
        &'a self,
        _ctx: &'a StepContext,
        sandbox: &'a str,
        target_version: &'a str,
        _manifest_digest: Option<&'a str>,
    ) -> EffectFuture<'a, TargetOutcome> {
        let name = sandbox.to_owned();
        let ver = target_version.to_owned();
        Box::pin(async move {
            self.events.lock().unwrap().push(format!("upgrade:{name}"));
            tokio::task::yield_now().await;
            if self.fail_upgrade.lock().unwrap().as_deref() == Some(name.as_str()) {
                return TargetOutcome::Failed {
                    reason: reason::SW_CONVERGE_HALTED,
                    message: format!("injected guest.upgrade.v1 failure on {name}"),
                };
            }
            if let Some(receipt) = self.override_receipt.lock().unwrap().clone() {
                return TargetOutcome::Succeeded { detail: receipt };
            }
            let reported = self
                .wrong_version
                .lock()
                .unwrap()
                .clone()
                .unwrap_or(ver.clone());
            TargetOutcome::Succeeded {
                detail: json!({"output": {"upgraded": true, "to_version": reported}}),
            }
        })
    }

    fn sleep_sandbox<'a>(
        &'a self,
        _ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> EffectFuture<'a, TargetOutcome> {
        let name = sandbox.to_owned();
        Box::pin(async move {
            self.events.lock().unwrap().push(format!("sleep:{name}"));
            tokio::task::yield_now().await;
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
            if self.fail_sleep.lock().unwrap().as_deref() == Some(name.as_str()) {
                return TargetOutcome::Failed {
                    reason: reason::SW_CONVERGE_HALTED,
                    message: format!("injected machine.stop.v1 failure on {name}"),
                };
            }
            TargetOutcome::Succeeded {
                detail: json!({"machine": name, "state": "stopped"}),
            }
        })
    }
}

fn sandboxes() -> Vec<String> {
    vec!["sb-1".into(), "sb-2".into(), "sb-3".into()]
}

#[tokio::test]
async fn sleeping_sweep_enforces_max_concurrent_1_across_three_vms() {
    let exec = TrackingSweepExecutor::default();
    let gate = ScriptedPressureGate::always_quiet();
    let ctx = crate::convergence::context::test_context().step("sandboxes", 0);

    let report =
        sweep_sleeping_sandboxes(&exec, &gate, &ctx, &sandboxes(), "v0.48.0", None, 1, false)
            .await
            .expect("sweep succeeds");

    assert_eq!(report.max_concurrent, 1);
    assert_eq!(report.peak_concurrent, 1);
    assert_eq!(exec.peak_concurrent.load(Ordering::Acquire), 1);
    assert!(!report.deferred_due_to_pressure);
    assert!(report.deferred_sandboxes.is_empty());
    assert_eq!(report.results.len(), 3);
    assert!(
        report
            .results
            .iter()
            .all(|r| r.status == "succeeded" && r.woke && r.upgraded && r.slept)
    );
    assert_eq!(
        exec.events(),
        vec![
            "wake:sb-1",
            "upgrade:sb-1",
            "sleep:sb-1",
            "wake:sb-2",
            "upgrade:sb-2",
            "sleep:sb-2",
            "wake:sb-3",
            "upgrade:sb-3",
            "sleep:sb-3",
        ]
    );
}

#[tokio::test]
async fn sleeping_sweep_never_stops_vm_already_running_before_sweep() {
    let exec = TrackingSweepExecutor::default();
    *exec.already_running.lock().unwrap() = Some("sb-1".into());
    let gate = ScriptedPressureGate::always_quiet();
    let ctx = crate::convergence::context::test_context().step("sandboxes", 0);

    let report = sweep_sleeping_sandboxes(
        &exec,
        &gate,
        &ctx,
        &["sb-1".into()],
        "v0.48.0",
        None,
        1,
        false,
    )
    .await
    .expect("sweep succeeds");

    assert_eq!(report.results.len(), 1);
    let r = &report.results[0];
    assert_eq!(r.status, "succeeded");
    assert!(!r.woke, "VM was already running before sweep");
    assert!(r.upgraded);
    assert!(!r.slept, "must never stop a VM this sweep did not wake");
    assert!(
        r.detail
            .as_deref()
            .is_some_and(|d| d.contains("already_running_before_sweep"))
    );
    assert_eq!(exec.events(), vec!["wake:sb-1", "upgrade:sb-1"]);
}

#[tokio::test]
async fn sleeping_sweep_pauses_cleanly_on_pressure_high_water_mark() {
    let exec = TrackingSweepExecutor::default();
    let gate = ScriptedPressureGate::fail_after(Some(1));
    let ctx = crate::convergence::context::test_context().step("sandboxes", 0);

    let report =
        sweep_sleeping_sandboxes(&exec, &gate, &ctx, &sandboxes(), "v0.48.0", None, 1, false)
            .await
            .expect("pressure deferral returns cleanly");

    assert!(report.deferred_due_to_pressure);
    assert_eq!(report.deferred_sandboxes, vec!["sb-2", "sb-3"]);
    assert_eq!(
        report.pressure_reading.as_ref().map(|r| r.band),
        Some(PressureBand::Saturated)
    );
    assert_eq!(report.results.len(), 1);
    assert_eq!(report.results[0].sandbox, "sb-1");
    assert!(report.results[0].slept);
    assert_eq!(
        exec.events(),
        vec!["wake:sb-1", "upgrade:sb-1", "sleep:sb-1"],
        "sb-2 and sb-3 must never be woken"
    );
}

#[tokio::test]
async fn sleeping_sweep_always_resleeps_on_upgrade_failure_and_records_errors() {
    let exec = TrackingSweepExecutor::default();
    *exec.fail_upgrade.lock().unwrap() = Some("sb-1".into());
    let gate = ScriptedPressureGate::always_quiet();
    let ctx = crate::convergence::context::test_context().step("sandboxes", 0);

    let report =
        sweep_sleeping_sandboxes(&exec, &gate, &ctx, &sandboxes(), "v0.48.0", None, 1, false)
            .await
            .expect("returns report with failure recorded");

    assert_eq!(report.results.len(), 1);
    let first = &report.results[0];
    assert_eq!(first.sandbox, "sb-1");
    assert_eq!(first.status, "failed");
    assert!(first.woke);
    assert!(!first.upgraded);
    assert!(first.slept);
    assert!(
        first
            .upgrade_error
            .as_deref()
            .is_some_and(|e| e.contains("injected guest.upgrade.v1 failure"))
    );
    assert!(first.sleep_error.is_none());
    let msg = report.failure_message().expect("failure message present");
    assert!(msg.contains("sb-1") && msg.contains("injected guest.upgrade.v1 failure"));
    assert_eq!(
        exec.events(),
        vec!["wake:sb-1", "upgrade:sb-1", "sleep:sb-1"]
    );

    let exec_both = TrackingSweepExecutor::default();
    *exec_both.fail_upgrade.lock().unwrap() = Some("sb-1".into());
    *exec_both.fail_sleep.lock().unwrap() = Some("sb-1".into());
    let report_both = sweep_sleeping_sandboxes(
        &exec_both,
        &gate,
        &ctx,
        &sandboxes(),
        "v0.48.0",
        None,
        1,
        false,
    )
    .await
    .expect("returns report with both errors");
    let msg_both = report_both.failure_message().expect("failure message");
    assert!(msg_both.contains("upgrade=") && msg_both.contains("re_sleep="));
}

#[tokio::test]
async fn sleeping_sweep_rejects_empty_and_null_upgrade_receipts_and_still_resleeps() {
    let gate = ScriptedPressureGate::always_quiet();
    let ctx = crate::convergence::context::test_context().step("sandboxes", 0);

    for bad in [
        json!({}),
        Value::Null,
        json!({"output": {}}),
        json!({"target_version": "0.48.0"}),
        json!({"target_version": "0.48.0", "upgraded": true}),
        json!({"guestd_version": "0.48.0"}),
        json!({"guestd_version": "0.48.0", "status": "degraded"}),
        json!({"guestd_version": "0.48.0", "status": "partial"}),
        json!({"guestd_version": "0.48.0", "status": "unknown"}),
        json!({"guestd_version": "0.48.0", "status": "rolled_back"}),
        json!({"guestd_version": "0.48.0", "guest_upgrade_status": "refused"}),
    ] {
        let exec = TrackingSweepExecutor::default();
        *exec.override_receipt.lock().unwrap() = Some(bad.clone());
        let report = sweep_sleeping_sandboxes(
            &exec,
            &gate,
            &ctx,
            &["sb-1".into()],
            "v0.48.0",
            None,
            1,
            false,
        )
        .await
        .expect("report returned");
        let r = &report.results[0];
        assert_eq!(r.status, "failed", "receipt {bad} must fail");
        assert!(!r.upgraded, "receipt {bad} must not count as upgraded");
        assert!(r.slept, "VM must still be re-slept on bad receipt {bad}");
    }
}

#[tokio::test]
async fn sleeping_sweep_rejects_zero_and_caps_high_concurrency() {
    let exec = TrackingSweepExecutor::default();
    let gate = ScriptedPressureGate::always_quiet();
    let ctx = crate::convergence::context::test_context().step("sandboxes", 0);

    let err = sweep_sleeping_sandboxes(&exec, &gate, &ctx, &sandboxes(), "v0.48.0", None, 0, false)
        .await
        .expect_err("max_concurrent=0 must be refused");
    assert_eq!(err.reason, reason::SW_CONVERGE_ARGUMENTS);
    assert_eq!(
        validate_max_concurrent(Some(999)).unwrap(),
        MAX_SLEEPING_MAX_CONCURRENT
    );
    assert_eq!(validate_max_concurrent(None).unwrap(), 1);
}

#[tokio::test]
async fn sleeping_sweep_detects_security_mandatory_and_guest_control_bump() {
    let normal = ReleaseSweepMeta::from_manifest_json(
        r#"{"version":"v0.48.0","protocols":{"guest_control":{"min":1,"max":1}}}"#,
    );
    assert!(!normal.requires_sleeping_sweep(&[None, Some(1)]));

    let mandatory =
        ReleaseSweepMeta::from_manifest_json(r#"{"version":"v0.48.0","security_mandatory":true}"#);
    assert!(mandatory.requires_sleeping_sweep(&[Some(2)]));

    let bumped = ReleaseSweepMeta::from_manifest_json(
        r#"{"version":"v0.48.0","protocols":{"guest_control":{"min":2,"max":2}}}"#,
    );
    assert!(bumped.requires_sleeping_sweep(&[Some(1)]));
    assert!(bumped.requires_sleeping_sweep(&[None]));
    assert!(!bumped.requires_sleeping_sweep(&[Some(2)]));
    assert!(ReleaseSweepMeta::try_from_manifest_json("{bad").is_err());

    // P1 #10: strict manifest field type validation fails closed.
    for bad_manifest in [
        r#"{"version":"v0.48.0","security_mandatory":"true"}"#,
        r#"{"version":"v0.48.0","security_mandatory":1}"#,
        r#"{"version":"v0.48.0","security_mandatory":null}"#,
        r#"{"version":"v0.48.0","protocols":[]}"#,
        r#"{"version":"v0.48.0","protocols":{"guest_control":"v2"}}"#,
        r#"{"version":"v0.48.0","protocols":{"guest_control":{"min":"2"}}}"#,
        r#"{"version":"v0.48.0","protocols":{"guest_control":{"min":-1}}}"#,
        r#"{"version":"v0.48.0","protocols":{"guest_control":{"min":null}}}"#,
        r#"{"version":"v0.48.0","protocols":{"guest_control":{"min":true}}}"#,
    ] {
        assert!(
            ReleaseSweepMeta::try_from_manifest_json(bad_manifest).is_err(),
            "manifest {bad_manifest} must fail closed"
        );
    }
    assert!(
        verify_upgraded_receipt(
            "sb-1",
            "v0.48.0",
            &json!({"upgraded": true, "to_version": "0.48.0"})
        )
        .is_ok()
    );
    assert!(
        verify_upgraded_receipt(
            "sb-1",
            "v0.48.0",
            &json!({"guestd_version": "0.48.0", "status": "upgraded"})
        )
        .is_ok()
    );
    assert!(
        verify_upgraded_receipt(
            "sb-1",
            "v0.48.0",
            &json!({"post_version": "v0.48.0", "guest_upgrade_status": "up_to_date"})
        )
        .is_ok()
    );
}

#[test]
fn evaluate_pressure_defers_on_saturated_or_low_memory() {
    let now = "2026-12-27T14:00:00Z".parse().unwrap();
    let quiet = HostPressure {
        cpu_load_ratio: 0.2,
        mem_available_mib: 8192,
        mem_total_mib: 16384,
        active_heavy_jobs: 0,
        band: PressureBand::Quiet,
        observed_at: now,
    };
    assert!(evaluate_pressure(&quiet, 4096).is_ok());

    let low_mem = HostPressure {
        mem_available_mib: 2048,
        ..quiet.clone()
    };
    assert!(evaluate_pressure(&low_mem, 4096).is_err());

    let saturated = HostPressure {
        band: PressureBand::Saturated,
        ..quiet
    };
    assert!(evaluate_pressure(&saturated, 4096).is_err());
}

#[tokio::test]
async fn sleeping_sweep_fails_on_mismatched_reported_version_and_resleeps() {
    let exec = TrackingSweepExecutor::default();
    *exec.wrong_version.lock().unwrap() = Some("v0.47.0".into());
    let gate = ScriptedPressureGate::always_quiet();
    let ctx = crate::convergence::context::test_context().step("sandboxes", 0);

    let report = sweep_sleeping_sandboxes(
        &exec,
        &gate,
        &ctx,
        &["sb-1".into()],
        "v0.48.0",
        None,
        1,
        false,
    )
    .await
    .expect("returns report");
    assert_eq!(report.results[0].status, "failed");
    assert!(report.results[0].slept);
    assert!(
        report.results[0]
            .upgrade_error
            .as_deref()
            .is_some_and(|e| e.contains("expected v0.48.0"))
    );
}

#[tokio::test]
async fn sleeping_sweep_bounded_concurrency_2_caps_peak_at_2() {
    let exec = TrackingSweepExecutor::default();
    let gate = ScriptedPressureGate::always_quiet();
    let ctx = crate::convergence::context::test_context().step("sandboxes", 0);

    let report =
        sweep_sleeping_sandboxes(&exec, &gate, &ctx, &sandboxes(), "v0.48.0", None, 2, false)
            .await
            .expect("sweep succeeds");
    assert_eq!(report.results.len(), 3);
    assert!(report.peak_concurrent <= 2);
    assert!(exec.peak_concurrent.load(Ordering::Acquire) <= 2);
    assert!(report.results.iter().all(|r| r.slept && r.upgraded));
}

#[test]
fn parse_wake_identity_reads_production_machine_row_resource_generation() {
    let prod_receipt = json!({
        "changed": true,
        "machine": {
            "state": "running",
            "row": {
                "machine": "firecracker/sb-1",
                "resource": {"id": "res_1", "generation": 11}
            }
        }
    });
    assert_eq!(parse_wake_identity(&prod_receipt), (Some(11), None));

    let wrapped = json!({"output": prod_receipt});
    assert_eq!(parse_wake_identity(&wrapped), (Some(11), None));
}

#[test]
fn verify_upgraded_receipt_rejects_contradictory_status_fields() {
    let contradictory = json!({
        "guest_upgrade_status": "upgraded",
        "status": "failed",
        "guestd_version": "0.48.0"
    });
    let err = verify_upgraded_receipt("firecracker/sb-1", "v0.48.0", &contradictory)
        .expect_err("contradictory status must fail closed");
    assert!(err.contains("non-affirmative status failed"), "{err}");

    let reversed = json!({
        "guest_upgrade_status": "rolled_back",
        "status": "upgraded",
        "guestd_version": "0.48.0"
    });
    assert!(verify_upgraded_receipt("firecracker/sb-1", "v0.48.0", &reversed).is_err());
}
