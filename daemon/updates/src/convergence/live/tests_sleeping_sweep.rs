//! Regression tests for sleeping VM sweeps on `LiveConvergenceExecutor`:
//! - #3: never stop a VM that this sweep did not actually wake (`changed: false`); exact identity
//! - #4: durable wake obligations surviving cancellation, `halt_run`, ambiguous start & restart
//! - #10: fail-closed `release_sweep_meta`
//! - #11: VM-only eligibility (rejecting docker/hostdir/container/process) & peer routing

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde_json::json;
use sw_kernel::EffectFuture;

use super::fakes::*;
use super::wake_obligations::{StartOpOutcome, WakeObligation, WakeOperationLookup};
use super::*;
use crate::convergence::context::test_context;
use crate::convergence::sleeping_sweep::{
    AllowAllPressureGate, WakeResult, sweep_sleeping_sandboxes,
};
use crate::convergence::{StepContext, TargetOutcome, reason};

#[path = "tests_sleeping_sweep_recovery.rs"]
mod recovery;
#[path = "tests_wake_lookup.rs"]
mod wake_lookup;

fn ctx() -> StepContext {
    test_context().step("sandboxes", 0)
}

fn staged(version: &str, manifest_json: &str) -> ReleaseArtifacts {
    ReleaseArtifacts {
        manifest_json: manifest_json.to_owned(),
        manifest_sig: "SIG".into(),
        guest_binary: PathBuf::from(format!("/staged/{version}/linux-amd64/sw-guestd")),
        manifest_digest: DIGEST.into(),
        platform: "linux-amd64".into(),
        channel: Some("beta".into()),
    }
}

#[derive(Debug)]
struct ScriptedWakeLookup(Mutex<StartOpOutcome>);

impl WakeOperationLookup for ScriptedWakeLookup {
    fn lookup_start<'a>(
        &'a self,
        _ctx: &'a StepContext,
        _route: &'a Route,
        _start_op_key: &'a str,
    ) -> EffectFuture<'a, StartOpOutcome> {
        let out = self.0.lock().unwrap().clone();
        Box::pin(async move { out })
    }
}

#[tokio::test]
async fn wake_returning_changed_false_never_stops_vm_and_clears_obligation() {
    let dir = tempfile::tempdir().unwrap();
    let w = world_in(
        FakeDispatch::default().with_rows(
            "machines",
            vec![json!({"machine": "firecracker/sb-1", "provider_instance": "fc", "platform": "linux-amd64", "observed": "stopped"})],
        ),
        Some(dir.path().to_path_buf()),
    );
    *w.releases.staged.lock().unwrap() = Some(staged(
        "v0.48.0",
        r#"{"version":"v0.48.0","channel":"beta"}"#,
    ));
    w.dispatch.script(
        sw_names::MACHINE_START_V1,
        "firecracker/sb-1",
        vec![Dispatched::Succeeded {
            output: json!({"machine": {"name": "firecracker/sb-1", "state": "running", "changed": false}}),
        }],
    );

    let report = {
        struct ExecAdapter<'a>(&'a LiveConvergenceExecutor);
        impl crate::convergence::sleeping_sweep::SleepingSweepExecutor for ExecAdapter<'_> {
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
        sweep_sleeping_sandboxes(
            &ExecAdapter(&w.executor),
            &AllowAllPressureGate,
            &ctx(),
            &["firecracker/sb-1".into()],
            "v0.48.0",
            None,
            1,
            false,
        )
        .await
        .expect("sweep completes")
    };

    assert_eq!(report.results.len(), 1);
    assert_eq!(report.results[0].status, "succeeded");
    assert!(!report.results[0].woke);
    assert!(!report.results[0].slept);
    assert!(w.dispatch.calls_to(sw_names::MACHINE_STOP_V1).is_empty());
    assert!(w.executor.wake_obligations_list(None).is_empty());
}

#[tokio::test]
async fn cancelled_mid_upgrade_reconciles_obligation_and_stops_vm() {
    let dir = tempfile::tempdir().unwrap();
    let w = world_in(
        FakeDispatch::default().with_rows(
            "machines",
            vec![json!({"machine": "firecracker/sb-1", "provider_instance": "fc", "platform": "linux-amd64", "observed": "stopped"})],
        ),
        Some(dir.path().to_path_buf()),
    );
    let c = ctx();
    let wake = w
        .executor
        .wake_sandbox_resolved(&c, "firecracker/sb-1")
        .await;
    assert!(matches!(wake, WakeResult::Succeeded(ref o) if o.woke_by_sweep));
    assert_eq!(w.executor.wake_obligations_list(Some(&c.run)).len(), 1);
    assert!(w.executor.wake_obligations_list(Some(&c.run))[0].confirmed_woke);

    // Update fake machines row to reflect post-wake running state at generation 5.
    w.dispatch.views.lock().unwrap().insert(
        "machines".into(),
        vec![json!({"machine": "firecracker/sb-1", "provider_instance": "fc", "platform": "linux-amd64", "observed": "running", "generation": 5})],
    );
    // Simulate parent sweep future cancelled/timed out before sleep_sandbox ran:
    let reconciled = w.executor.reconcile_wake_obligations(&c.run).await;
    assert_eq!(reconciled[0]["action"], "stopped");
    assert!(w.executor.wake_obligations_list(None).is_empty());
    let stops = w.dispatch.calls_to(sw_names::MACHINE_STOP_V1);
    assert_eq!(stops.len(), 1);
    assert_eq!(stops[0].arguments["machine"], "firecracker/sb-1");
    assert_eq!(stops[0].arguments["instance"], "fc");
}

#[tokio::test]
async fn ambiguous_interrupted_start_checks_start_outcome_before_stopping() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx();
    let make_ob = || WakeObligation {
        run: c.run.clone(),
        sandbox: "firecracker/sb-1".into(),
        machine: "firecracker/sb-1".into(),
        instance: Some("fc".into()),
        owner: None,
        route_peer: None,
        parent_operation: None,
        start_op_key: "wake-key-1".into(),
        confirmed_woke: false,
        woken_generation: None,
        woken_boot_id: None,
        caller: c.persisted(),
        recorded_at: t0(),
    };

    // Case 1: start settled with changed=true and matching live generation -> stops VM!
    let w1 = world_in(
        FakeDispatch::default().with_rows(
            "machines",
            vec![json!({"machine": "firecracker/sb-1", "provider_instance": "fc", "platform": "linux-amd64", "observed": "running", "generation": 5})],
        ),
        Some(dir.path().to_path_buf()),
    );
    w1.executor.wake_obligations.record(make_ob()).unwrap();
    w1.executor
        .attach_wake_lookup(Arc::new(ScriptedWakeLookup(Mutex::new(
            StartOpOutcome::Changed {
                woken_generation: Some(5),
                woken_boot_id: None,
            },
        ))));
    let out1 = w1.executor.reconcile_wake_obligations(&c.run).await;
    assert_eq!(out1[0]["action"], "stopped");
    assert_eq!(w1.dispatch.calls_to(sw_names::MACHINE_STOP_V1).len(), 1);
    assert!(w1.executor.wake_obligations_list(None).is_empty());

    // Case 2: start settled with changed=false -> does NOT stop VM!
    let w2 = world_in(FakeDispatch::default(), Some(dir.path().to_path_buf()));
    w2.executor.wake_obligations.record(make_ob()).unwrap();
    w2.executor
        .attach_wake_lookup(Arc::new(ScriptedWakeLookup(Mutex::new(
            StartOpOutcome::DidNotChange,
        ))));
    let out2 = w2.executor.reconcile_wake_obligations(&c.run).await;
    assert_eq!(out2[0]["action"], "cleared_did_not_change");
    assert!(w2.dispatch.calls_to(sw_names::MACHINE_STOP_V1).is_empty());
    assert!(w2.executor.wake_obligations_list(None).is_empty());
}

#[tokio::test]
async fn halt_run_and_restart_recover_drain_persisted_wake_obligations() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx();
    {
        let w = world_in(
            FakeDispatch::default().with_rows(
                "machines",
                vec![json!({"machine": "firecracker/sb-1", "provider_instance": "fc", "platform": "linux-amd64", "observed": "stopped"})],
            ),
            Some(dir.path().to_path_buf()),
        );
        let wake = w
            .executor
            .wake_sandbox_resolved(&c, "firecracker/sb-1")
            .await;
        assert!(matches!(wake, WakeResult::Succeeded(ref o) if o.woke_by_sweep));
        w.dispatch.views.lock().unwrap().insert(
            "machines".into(),
            vec![json!({"machine": "firecracker/sb-1", "provider_instance": "fc", "platform": "linux-amd64", "observed": "running", "generation": 5})],
        );
        let halted = w.executor.halt(&c).await;
        assert_eq!(halted["wake_obligations"][0]["action"], "stopped");
        assert_eq!(w.dispatch.calls_to(sw_names::MACHINE_STOP_V1).len(), 1);
        assert!(w.executor.wake_obligations_list(None).is_empty());

        // Wake again and drop executor without halting (simulates crash/restart).
        let wake2 = w
            .executor
            .wake_sandbox_resolved(&c, "firecracker/sb-1")
            .await;
        assert!(matches!(wake2, WakeResult::Succeeded(ref o) if o.woke_by_sweep));
    }

    // Restart reloads wake-obligations.json and recover() stops the orphaned VM.
    let w_restarted = world_in(
        FakeDispatch::default().with_rows(
            "machines",
            vec![json!({"machine": "firecracker/sb-1", "provider_instance": "fc", "platform": "linux-amd64", "observed": "running", "generation": 5})],
        ),
        Some(dir.path().to_path_buf()),
    );
    assert_eq!(w_restarted.executor.wake_obligations_list(None).len(), 1);
    let rec = w_restarted.executor.recover().await;
    assert_eq!(rec["wake_obligations"][0]["action"], "stopped");
    assert_eq!(
        w_restarted
            .dispatch
            .calls_to(sw_names::MACHINE_STOP_V1)
            .len(),
        1
    );
    assert!(w_restarted.executor.wake_obligations_list(None).is_empty());
}

#[tokio::test]
async fn release_sweep_meta_fails_closed_when_missing_or_malformed() {
    let w = world(FakeDispatch::default());
    let err = w
        .executor
        .release_sweep_meta(&ctx(), "v0.48.0", None)
        .await
        .expect_err("missing manifest must fail closed");
    assert!(err.contains("missing or unverified"), "{err}");

    *w.releases.staged.lock().unwrap() = Some(staged("v0.48.0", "{not-json"));
    let err2 = w
        .executor
        .release_sweep_meta(&ctx(), "v0.48.0", None)
        .await
        .expect_err("malformed manifest must fail closed");
    assert!(err2.contains("invalid release-manifest.json"), "{err2}");
}

#[tokio::test]
async fn docker_container_excluded_from_discovery_and_refused_on_wake() {
    let w = world(
        FakeDispatch::default()
            .with_rows(
                "providers",
                vec![
                    json!({"instance": "docker", "kind": "docker", "capabilities": ["machine.start.v1"], "constraints": {"isolation": "container"}}),
                    json!({"instance": "fc", "kind": "firecracker", "capabilities": ["machine.start.v1", "guest.upgrade.v1"], "constraints": {"isolation": "vm"}}),
                ],
            )
            .with_rows(
                "machines",
                vec![
                    json!({"machine": "docker/web", "provider_instance": "docker", "platform": "linux-amd64", "observed": "stopped"}),
                    json!({"machine": "hostdir/app", "provider_instance": "hostdir", "platform": "linux-amd64", "observed": "stopped"}),
                    json!({"machine": "firecracker/vm-1", "provider_instance": "fc", "platform": "linux-amd64", "observed": "stopped"}),
                ],
            ),
    );
    let discovered = w
        .executor
        .discover_sandboxes(&ctx())
        .await
        .expect("discover");
    assert_eq!(discovered, vec!["firecracker/vm-1"]);

    for non_vm in ["docker/web", "hostdir/app"] {
        let res = w.executor.wake_sandbox_resolved(&ctx(), non_vm).await;
        match res {
            WakeResult::Failed(TargetOutcome::Failed { reason: r, message }) => {
                assert_eq!(r, reason::SW_CONVERGE_TARGET_UNSUPPORTED);
                assert!(message.contains("non-VM"), "{message}");
            }
            other => panic!("{non_vm} must be refused, got {other:?}"),
        }
    }
    assert!(w.dispatch.calls().is_empty());
}

#[tokio::test]
async fn peer_owned_sleeping_vm_routes_start_and_stop_via_peer_and_verifies_wake_receipt() {
    let w = world(
        FakeDispatch::default()
            .with_peer("peer-host", "dmn_peer2")
            .with_rows(
                "machines",
                vec![json!({"machine": "firecracker/remote-vm", "provider_instance": "fc", "platform": "linux-amd64", "owner": "dmn_peer2", "observed": "stopped"})],
            ),
    );
    w.dispatch.script(
        sw_names::MACHINE_START_V1,
        "firecracker/remote-vm",
        vec![Dispatched::Succeeded {
            output: json!({
                "machine": {
                    "name": "firecracker/remote-vm",
                    "state": "running",
                    "changed": true,
                    "guest_converged": true,
                    "guest_upgrade_status": "upgraded",
                    "row": {"guestd_version": "0.48.0"}
                }
            }),
        }],
    );

    let wake = w
        .executor
        .wake_sandbox_resolved(&ctx(), "firecracker/remote-vm")
        .await;
    let WakeResult::Succeeded(wake_out) = wake else {
        panic!("expected peer wake success, got {wake:?}");
    };
    assert!(wake_out.woke_by_sweep);
    let resolved = wake_out.resolved.as_ref().expect("resolved identity");
    assert_eq!(resolved.peer_daemon.as_deref(), Some("dmn_peer2"));

    let up = w
        .executor
        .upgrade_sandbox_resolved(
            &ctx(),
            "firecracker/remote-vm",
            Some(resolved),
            "v0.48.0",
            None,
            Some(&wake_out.detail),
        )
        .await;
    assert!(matches!(up, TargetOutcome::Succeeded { .. }), "{up:?}");
    assert!(
        w.dispatch.calls_to(sw_names::GUEST_UPGRADE_V1).is_empty(),
        "never send coordinator's local binary path to a peer"
    );

    let sleep = w
        .executor
        .sleep_sandbox_resolved(&ctx(), "firecracker/remote-vm", Some(resolved))
        .await;
    assert!(
        matches!(sleep, TargetOutcome::Succeeded { .. }),
        "{sleep:?}"
    );

    let starts = w.dispatch.calls_to(sw_names::MACHINE_START_V1);
    let stops = w.dispatch.calls_to(sw_names::MACHINE_STOP_V1);
    assert_eq!(
        starts[0].route,
        Route::Peer {
            daemon: "dmn_peer2".into()
        }
    );
    assert_eq!(
        stops[0].route,
        Route::Peer {
            daemon: "dmn_peer2".into()
        }
    );

    // Negative check: peer wake convergence missing guestd_version fails closed.
    let bad = w
        .executor
        .upgrade_sandbox_resolved(
            &ctx(),
            "firecracker/remote-vm",
            Some(resolved),
            "v0.48.0",
            None,
            Some(&json!({"output": {"machine": {"changed": true, "guest_upgrade_status": "probe_failed"}}})),
        )
        .await;
    assert!(matches!(bad, TargetOutcome::Failed { .. }), "{bad:?}");
}
