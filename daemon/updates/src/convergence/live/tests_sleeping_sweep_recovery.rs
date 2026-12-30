//! Regression tests for Phase 4B Astra findings on `LiveConvergenceExecutor`:
//! - P0 #3: launch-generation / boot_id identity check before recovery stop
//! - P0 #4: dispatch timeouts keep tentative wake obligations persisted
//! - P1 #2: multi-instance `<instance>::<machine>` discovery & fail-closed machines View error
//! - P1 #11: strict peer wake receipt verification & running peer VM exclusion from discovery
//! - New P1: peer memory pressure gating before remote VM wakes

use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::json;
use sw_compute::{HostPressure, PressureBand};

use super::super::fakes::*;
use super::super::sandbox_discovery::verify_peer_wake_convergence;
use super::super::wake_obligations::WakeObligation;
use super::super::*;
use crate::convergence::context::test_context;
use crate::convergence::sleeping_sweep::{
    AllowAllPressureGate, DEFAULT_MIN_AVAILABLE_MIB, SleepingSweepExecutor, WakeResult,
    sweep_sleeping_sandboxes,
};
use crate::convergence::{StepContext, TargetOutcome};

fn ctx() -> StepContext {
    test_context().step("sandboxes", 0)
}

#[tokio::test]
async fn recovery_refuses_to_stop_vm_restarted_by_user_or_without_identity() {
    let dir = tempfile::tempdir().expect("tempdir");
    let c = ctx();
    let make_ob = |generation: Option<u64>, boot: Option<&str>| WakeObligation {
        run: c.run.clone(),
        sandbox: "firecracker/sb-1".into(),
        machine: "firecracker/sb-1".into(),
        instance: Some("fc".into()),
        owner: None,
        route_peer: None,
        parent_operation: None,
        start_op_key: "wake-gen-test".into(),
        confirmed_woke: true,
        woken_generation: generation,
        woken_boot_id: boot.map(str::to_owned),
        caller: c.persisted(),
        recorded_at: t0(),
    };

    // Case 1: generation 5 -> user stopped & restarted VM (generation 7) -> DO NOT stop, clear!
    let w1 = world_in(
        FakeDispatch::default().with_rows(
            "machines",
            vec![json!({"machine": "firecracker/sb-1", "provider_instance": "fc", "observed": "running", "generation": 7})],
        ),
        Some(dir.path().to_path_buf()),
    );
    w1.executor
        .wake_obligations
        .record(make_ob(Some(5), Some("boot-a")))
        .expect("record");
    let out1 = w1.executor.reconcile_wake_obligations(&c.run).await;
    assert_eq!(out1[0]["action"], "cleared_generation_changed");
    assert!(w1.dispatch.calls_to(sw_names::MACHINE_STOP_V1).is_empty());
    assert!(w1.executor.wake_obligations_list(None).is_empty());

    // Case 2: generation 5 == live generation 5 -> DOES stop and clears!
    let w2 = world_in(
        FakeDispatch::default().with_rows(
            "machines",
            vec![json!({"machine": "firecracker/sb-1", "provider_instance": "fc", "observed": "running", "generation": 5, "boot_id": "boot-a"})],
        ),
        Some(dir.path().to_path_buf()),
    );
    w2.executor
        .wake_obligations
        .record(make_ob(Some(5), Some("boot-a")))
        .expect("record");
    let out2 = w2.executor.reconcile_wake_obligations(&c.run).await;
    assert_eq!(out2[0]["action"], "stopped");
    assert_eq!(w2.dispatch.calls_to(sw_names::MACHINE_STOP_V1).len(), 1);
    assert!(w2.executor.wake_obligations_list(None).is_empty());

    // Case 3: matching generation but boot_id changed -> DO NOT stop, clear!
    let w3 = world_in(
        FakeDispatch::default().with_rows(
            "machines",
            vec![json!({"machine": "firecracker/sb-1", "provider_instance": "fc", "observed": "running", "generation": 5, "boot_id": "boot-b"})],
        ),
        Some(dir.path().to_path_buf()),
    );
    w3.executor
        .wake_obligations
        .record(make_ob(Some(5), Some("boot-a")))
        .expect("record");
    let out3 = w3.executor.reconcile_wake_obligations(&c.run).await;
    assert_eq!(out3[0]["action"], "cleared_boot_id_changed");
    assert!(w3.dispatch.calls_to(sw_names::MACHINE_STOP_V1).is_empty());
    assert!(w3.executor.wake_obligations_list(None).is_empty());

    // Case 4: missing woken_generation -> refuse blind stop, keep obligation!
    let w4 = world_in(
        FakeDispatch::default().with_rows(
            "machines",
            vec![json!({"machine": "firecracker/sb-1", "provider_instance": "fc", "observed": "running", "generation": 5})],
        ),
        Some(dir.path().to_path_buf()),
    );
    w4.executor
        .wake_obligations
        .record(make_ob(None, None))
        .expect("record");
    let out4 = w4.executor.reconcile_wake_obligations(&c.run).await;
    assert_eq!(out4[0]["action"], "kept_missing_woken_generation");
    assert!(w4.dispatch.calls_to(sw_names::MACHINE_STOP_V1).is_empty());
    assert_eq!(w4.executor.wake_obligations_list(None).len(), 1);

    // Case 5: already stopped / absent -> clear without stopping!
    let w5 = world_in(
        FakeDispatch::default().with_rows(
            "machines",
            vec![json!({"machine": "firecracker/sb-1", "provider_instance": "fc", "observed": "stopped", "generation": 5})],
        ),
        Some(dir.path().to_path_buf()),
    );
    w5.executor
        .wake_obligations
        .record(make_ob(Some(5), None))
        .expect("record");
    let out5 = w5.executor.reconcile_wake_obligations(&c.run).await;
    assert_eq!(out5[0]["action"], "cleared_already_stopped");
    assert!(w5.dispatch.calls_to(sw_names::MACHINE_STOP_V1).is_empty());
    assert!(w5.executor.wake_obligations_list(None).is_empty());
}

#[tokio::test]
async fn dispatch_timeouts_keep_tentative_obligation_while_pre_transition_refusal_clears() {
    let dir = tempfile::tempdir().expect("tempdir");
    let c = ctx();
    for outcome in [
        Dispatched::Failed {
            reason: "SW_CONVERGE_DISPATCH_TIMEOUT".into(),
            message: "timed out".into(),
        },
        Dispatched::Failed {
            reason: "SW_CONVERGE_TIMEOUT".into(),
            message: "timed out".into(),
        },
        Dispatched::Failed {
            reason: "SW_OPERATION_TIMEOUT".into(),
            message: "timed out".into(),
        },
        Dispatched::Failed {
            reason: "SW_EFFECT_INTERRUPTED".into(),
            message: "interrupted".into(),
        },
        Dispatched::Failed {
            reason: "SW_PROVIDER_TIMEOUT".into(),
            message: "provider timeout".into(),
        },
        Dispatched::Transient {
            reason: "SW_DAEMON_BUSY".into(),
            message: "busy".into(),
        },
        Dispatched::Unreachable {
            message: "peer offline".into(),
        },
    ] {
        let w = world_in(
            FakeDispatch::default().with_rows(
                "machines",
                vec![json!({"machine": "firecracker/sb-1", "provider_instance": "fc", "platform": "linux-amd64", "observed": "stopped"})],
            ),
            Some(dir.path().to_path_buf()),
        );
        w.dispatch.script(
            sw_names::MACHINE_START_V1,
            "firecracker/sb-1",
            vec![outcome.clone()],
        );
        let res = w
            .executor
            .wake_sandbox_resolved(&c, "firecracker/sb-1")
            .await;
        assert!(matches!(res, WakeResult::Failed(_)), "{outcome:?}");
        let obs = w.executor.wake_obligations_list(Some(&c.run));
        assert_eq!(obs.len(), 1, "{outcome:?} must KEEP tentative obligation");
        assert!(!obs[0].confirmed_woke);
    }

    // Definite pre-transition refusal clears the tentative obligation.
    let w_refused = world_in(
        FakeDispatch::default().with_rows(
            "machines",
            vec![json!({"machine": "firecracker/sb-1", "provider_instance": "fc", "platform": "linux-amd64", "observed": "stopped"})],
        ),
        Some(dir.path().to_path_buf()),
    );
    w_refused.dispatch.script(
        sw_names::MACHINE_START_V1,
        "firecracker/sb-1",
        vec![Dispatched::Failed {
            reason: "SW_MACHINE_NOT_FOUND".into(),
            message: "not found".into(),
        }],
    );
    let _ = w_refused
        .executor
        .wake_sandbox_resolved(&c, "firecracker/sb-1")
        .await;
    assert!(w_refused.executor.wake_obligations_list(None).is_empty());
}

#[tokio::test]
async fn multi_instance_discovery_disambiguates_and_view_error_fails_closed() {
    let w = world(
        FakeDispatch::default()
            .with_rows(
                "providers",
                vec![
                    json!({"instance": "fc-a", "kind": "firecracker", "capabilities": ["guest.upgrade.v1"], "constraints": {"isolation": "vm"}}),
                    json!({"instance": "fc-b", "kind": "firecracker", "capabilities": ["guest.upgrade.v1"], "constraints": {"isolation": "vm"}}),
                ],
            )
            .with_rows(
                "machines",
                vec![
                    json!({"machine": "firecracker/box", "provider_instance": "fc-a", "platform": "linux-amd64", "observed": "stopped"}),
                    json!({"machine": "firecracker/box", "provider_instance": "fc-b", "platform": "linux-amd64", "observed": "stopped"}),
                ],
            ),
    );
    let discovered = w
        .executor
        .discover_sandboxes(&ctx())
        .await
        .expect("discover");
    assert_eq!(
        discovered,
        vec!["fc-a::firecracker/box", "fc-b::firecracker/box"]
    );
    let row_a = w
        .executor
        .resolve_sandbox(&ctx(), "fc-a::firecracker/box", true)
        .await
        .expect("resolve fc-a");
    let row_b = w
        .executor
        .resolve_sandbox(&ctx(), "fc-b::firecracker/box", true)
        .await
        .expect("resolve fc-b");
    assert_eq!(row_a.instance.as_deref(), Some("fc-a"));
    assert_eq!(row_b.instance.as_deref(), Some("fc-b"));

    // Unreadable machines View must fail closed.
    w.dispatch
        .unreadable
        .lock()
        .expect("lock")
        .insert("machines".into());
    assert!(w.executor.discover_sandboxes(&ctx()).await.is_err());
}

#[tokio::test]
async fn peer_wake_verification_is_strict_and_discovery_skips_running_peer_vms() {
    // Missing guest_upgrade_status must fail even if cached row version matches.
    let no_status = verify_peer_wake_convergence(
        "firecracker/r1",
        "v0.48.0",
        None,
        Some(&json!({"machine": {"changed": true, "row": {"guestd_version": "0.48.0"}}})),
    );
    assert!(matches!(no_status, TargetOutcome::Failed { .. }));

    // Pinned digest missing or mismatched must fail closed.
    let no_digest = verify_peer_wake_convergence(
        "firecracker/r1",
        "v0.48.0",
        Some(DIGEST),
        Some(
            &json!({"machine": {"changed": true, "guest_upgrade_status": "upgraded", "guestd_version": "0.48.0"}}),
        ),
    );
    assert!(matches!(no_digest, TargetOutcome::Failed { .. }));

    let bad_digest = verify_peer_wake_convergence(
        "firecracker/r1",
        "v0.48.0",
        Some(DIGEST),
        Some(
            &json!({"machine": {"changed": true, "guest_upgrade_status": "upgraded", "guestd_version": "0.48.0", "guest_manifest_digest": OTHER}}),
        ),
    );
    assert!(matches!(bad_digest, TargetOutcome::Failed { .. }));

    let good = verify_peer_wake_convergence(
        "firecracker/r1",
        "v0.48.0",
        Some(DIGEST),
        Some(
            &json!({"machine": {"changed": true, "guest_upgrade_status": "upgraded", "guestd_version": "0.48.0", "guest_manifest_digest": DIGEST}}),
        ),
    );
    assert!(matches!(good, TargetOutcome::Succeeded { .. }));

    // Auto-discovery excludes running peer VMs while keeping sleeping peer & local VMs.
    let w = world(FakeDispatch::default().with_rows(
        "machines",
        vec![
            json!({"machine": "firecracker/peer-running", "owner": "dmn_peer2", "observed": "running"}),
            json!({"machine": "firecracker/peer-sleeping", "owner": "dmn_peer2", "observed": "stopped"}),
            json!({"machine": "firecracker/local-running", "owner": "dmn_me", "observed": "running"}),
            json!({"machine": "firecracker/local-sleeping", "owner": "dmn_me", "observed": "stopped"}),
        ],
    ));
    let discovered = w
        .executor
        .discover_sandboxes(&ctx())
        .await
        .expect("discover");
    assert_eq!(
        discovered,
        vec![
            "firecracker/local-running",
            "firecracker/local-sleeping",
            "firecracker/peer-sleeping",
        ]
    );
}

#[tokio::test]
async fn peer_memory_pressure_defers_saturated_or_unobserved_peer_while_local_sweeps() {
    let sat_pressure = HostPressure {
        cpu_load_ratio: 0.95,
        mem_available_mib: 1024,
        mem_total_mib: 16384,
        active_heavy_jobs: 4,
        band: PressureBand::Saturated,
        observed_at: t0(),
    };
    let stale_pressure = HostPressure {
        cpu_load_ratio: 0.1,
        mem_available_mib: 32768,
        mem_total_mib: 65536,
        active_heavy_jobs: 0,
        band: PressureBand::Quiet,
        observed_at: t0() - SignedDuration::from_mins(10),
    };
    let w = world(
        FakeDispatch::default()
            .with_peer("peer-sat", "dmn_sat")
            .with_peer("peer-missing", "dmn_missing")
            .with_peer("peer-stale", "dmn_stale")
            .with_rows(
                "providers",
                vec![
                    json!({"instance": "fc-sat", "owner": "dmn_sat", "host_pressure": sat_pressure}),
                    json!({"instance": "fc-stale", "owner": "dmn_stale", "host_pressure": stale_pressure}),
                ],
            )
            .with_rows(
                "machines",
                vec![
                    json!({"machine": "firecracker/sat-vm", "provider_instance": "fc-sat", "owner": "dmn_sat", "platform": "linux-amd64", "observed": "stopped"}),
                    json!({"machine": "firecracker/missing-vm", "provider_instance": "fc-m", "owner": "dmn_missing", "platform": "linux-amd64", "observed": "stopped"}),
                    json!({"machine": "firecracker/stale-vm", "provider_instance": "fc-stale", "owner": "dmn_stale", "platform": "linux-amd64", "observed": "stopped"}),
                    json!({"machine": "firecracker/local-vm", "provider_instance": "fc", "owner": "dmn_me", "platform": "linux-amd64", "observed": "stopped"}),
                ],
            ),
    );
    *w.releases.staged.lock().expect("lock") = Some(ReleaseArtifacts {
        manifest_json: r#"{"version":"v0.48.0","channel":"beta"}"#.into(),
        manifest_sig: "SIG".into(),
        guest_binary: std::path::PathBuf::from("/staged/linux-amd64/sw-guestd"),
        manifest_digest: DIGEST.into(),
        platform: "linux-amd64".into(),
        channel: Some("beta".into()),
    });
    w.executor
        .attach_pressure_gate(Arc::new(AllowAllPressureGate));

    struct Adapter<'a>(&'a LiveConvergenceExecutor);
    impl SleepingSweepExecutor for Adapter<'_> {
        fn sandbox_owner<'a>(
            &'a self,
            c: &'a StepContext,
            s: &'a str,
        ) -> EffectFuture<'a, Option<String>> {
            self.0.sandbox_owner(c, s)
        }
        fn wake_sandbox<'a>(
            &'a self,
            c: &'a StepContext,
            s: &'a str,
        ) -> EffectFuture<'a, WakeResult> {
            self.0.wake_sandbox_resolved(c, s)
        }
        fn upgrade_sandbox<'a>(
            &'a self,
            c: &'a StepContext,
            s: &'a str,
            v: &'a str,
            d: Option<&'a str>,
        ) -> EffectFuture<'a, TargetOutcome> {
            self.0.upgrade_sandbox(c, s, v, d)
        }
        fn upgrade_sandbox_resolved<'a>(
            &'a self,
            c: &'a StepContext,
            s: &'a str,
            r: Option<&'a crate::convergence::sleeping_sweep::ResolvedSandbox>,
            v: &'a str,
            d: Option<&'a str>,
            wd: Option<&'a serde_json::Value>,
        ) -> EffectFuture<'a, TargetOutcome> {
            self.0.upgrade_sandbox_resolved(c, s, r, v, d, wd)
        }
        fn sleep_sandbox<'a>(
            &'a self,
            c: &'a StepContext,
            s: &'a str,
        ) -> EffectFuture<'a, TargetOutcome> {
            self.0.sleep_sandbox(c, s)
        }
        fn sleep_sandbox_resolved<'a>(
            &'a self,
            c: &'a StepContext,
            s: &'a str,
            r: Option<&'a crate::convergence::sleeping_sweep::ResolvedSandbox>,
        ) -> EffectFuture<'a, TargetOutcome> {
            self.0.sleep_sandbox_resolved(c, s, r)
        }
    }

    let gate = w.executor.pressure_gate_for(&ctx()).await;
    assert_eq!(
        gate.check_owner(None)
            .expect("local quiet")
            .min_available_mib,
        0
    );
    assert!(gate.check_owner(Some("dmn_sat")).is_err());
    assert!(gate.check_owner(Some("dmn_missing")).is_err());
    assert!(gate.check_owner(Some("dmn_stale")).is_err());
    assert_eq!(
        gate.check_owner(Some("dmn_missing"))
            .expect_err("missing peer")
            .min_available_mib,
        DEFAULT_MIN_AVAILABLE_MIB
    );

    let report = sweep_sleeping_sandboxes(
        &Adapter(&w.executor),
        gate.as_ref(),
        &ctx(),
        &[
            "firecracker/sat-vm".into(),
            "firecracker/missing-vm".into(),
            "firecracker/stale-vm".into(),
            "firecracker/local-vm".into(),
        ],
        "v0.48.0",
        None,
        1,
        false,
    )
    .await
    .expect("sweep completes");
    assert!(report.deferred_due_to_pressure);
    assert_eq!(
        report.deferred_sandboxes,
        vec![
            "firecracker/sat-vm",
            "firecracker/missing-vm",
            "firecracker/stale-vm",
        ]
    );
    assert_eq!(report.results.len(), 1);
    assert_eq!(report.results[0].sandbox, "firecracker/local-vm");
    assert_eq!(report.results[0].status, "succeeded");
    assert!(report.results[0].slept);
}

#[tokio::test]
async fn peer_pressure_gate_rechecks_freshness_as_clock_advances_and_instance_keys_stay_distinct() {
    let fresh = HostPressure {
        cpu_load_ratio: 0.1,
        mem_available_mib: 32768,
        mem_total_mib: 65536,
        active_heavy_jobs: 0,
        band: PressureBand::Quiet,
        observed_at: t0(),
    };
    let w = world(
        FakeDispatch::default()
            .with_peer("peer-1", "dmn_peer1")
            .with_rows(
                "providers",
                vec![
                    json!({"instance": "fc-p", "kind": "firecracker", "owner": "dmn_peer1", "capabilities": [sw_names::GUEST_UPGRADE_V1], "host_pressure": fresh}),
                    json!({"instance": "fc-a", "kind": "firecracker", "owner": "dmn_me", "capabilities": [sw_names::GUEST_UPGRADE_V1]}),
                    json!({"instance": "fc-b", "kind": "firecracker", "owner": "dmn_me", "capabilities": [sw_names::GUEST_UPGRADE_V1]}),
                ],
            )
            .with_rows(
                "machines",
                vec![
                    json!({"machine": "firecracker/box", "provider_instance": "fc-a", "owner": "dmn_me", "platform": "linux-amd64", "observed": "stopped"}),
                    json!({"machine": "firecracker/box", "provider_instance": "fc-b", "owner": "dmn_me", "platform": "linux-amd64", "observed": "stopped"}),
                    json!({"machine": "firecracker/p1", "provider_instance": "fc-p", "owner": "dmn_peer1", "platform": "linux-amd64", "observed": "stopped"}),
                    json!({"machine": "firecracker/p2", "provider_instance": "fc-p", "owner": "dmn_peer1", "platform": "linux-amd64", "observed": "stopped"}),
                ],
            ),
    );
    w.executor
        .attach_pressure_gate(Arc::new(AllowAllPressureGate));

    let gate = w.executor.pressure_gate_for(&ctx()).await;
    assert!(gate.check_owner(Some("dmn_peer1")).is_ok());

    // Concurrent sweep (max_concurrent=2): `p1`'s `sandbox_owner` yields so `p2`'s
    // `sandbox_owner` advances the clock past the 5-minute TTL before either wakes. If
    // pressure checks ran outside the queued futures, `p1` would pass at t0 before `p2`
    // advanced the clock and would then wake on expired telemetry.
    struct AdvancingAdapter<'a> {
        exec: &'a LiveConvergenceExecutor,
        clock: &'a sw_compute::ManualClock,
    }
    impl SleepingSweepExecutor for AdvancingAdapter<'_> {
        fn sandbox_owner<'a>(
            &'a self,
            c: &'a StepContext,
            s: &'a str,
        ) -> EffectFuture<'a, Option<String>> {
            Box::pin(async move {
                if s == "firecracker/p1" {
                    tokio::task::yield_now().await;
                } else {
                    self.clock.advance(SignedDuration::from_mins(6));
                }
                self.exec.sandbox_owner(c, s).await
            })
        }
        fn wake_sandbox<'a>(
            &'a self,
            c: &'a StepContext,
            s: &'a str,
        ) -> EffectFuture<'a, WakeResult> {
            self.exec.wake_sandbox_resolved(c, s)
        }
        fn upgrade_sandbox<'a>(
            &'a self,
            c: &'a StepContext,
            s: &'a str,
            v: &'a str,
            d: Option<&'a str>,
        ) -> EffectFuture<'a, TargetOutcome> {
            self.exec.upgrade_sandbox(c, s, v, d)
        }
        fn sleep_sandbox<'a>(
            &'a self,
            c: &'a StepContext,
            s: &'a str,
        ) -> EffectFuture<'a, TargetOutcome> {
            self.exec.sleep_sandbox(c, s)
        }
        fn check_owner_pressure<'a>(
            &'a self,
            c: &'a StepContext,
            owner: Option<&'a str>,
            _fallback: &'a dyn PressureGate,
        ) -> EffectFuture<
            'a,
            Result<
                crate::convergence::sleeping_sweep::PressureReading,
                crate::convergence::sleeping_sweep::PressureReading,
            >,
        > {
            Box::pin(async move { self.exec.pressure_gate_for(c).await.check_owner(owner) })
        }
    }
    let report = sweep_sleeping_sandboxes(
        &AdvancingAdapter {
            exec: &w.executor,
            clock: &w.clock,
        },
        gate.as_ref(),
        &ctx(),
        &["firecracker/p1".into(), "firecracker/p2".into()],
        "v0.48.0",
        None,
        2,
        false,
    )
    .await
    .expect("concurrent sweep");
    assert!(report.deferred_due_to_pressure);
    assert_eq!(report.deferred_sandboxes.len(), 2);
    assert!(w.dispatch.calls_to(sw_names::MACHINE_START_V1).is_empty());

    // Two instances sharing `firecracker/box` must derive distinct wake & sleep Intent keys.
    let wa = w
        .executor
        .wake_sandbox_resolved(&ctx(), "fc-a::firecracker/box")
        .await;
    let wb = w
        .executor
        .wake_sandbox_resolved(&ctx(), "fc-b::firecracker/box")
        .await;
    assert!(matches!(wa, WakeResult::Succeeded(_)));
    assert!(matches!(wb, WakeResult::Succeeded(_)));
    let starts = w.dispatch.calls_to(sw_names::MACHINE_START_V1);
    assert_eq!(starts.len(), 2);
    assert_ne!(starts[0].key, starts[1].key);
    assert!(starts[0].key.contains("fc-a") && starts[1].key.contains("fc-b"));
}
