//! Unit tests for the 5-wave convergence engine (`waves.rs` + `waves_sandboxes.rs`).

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
        defer_offline: true,
        ..base_plan(
            vec!["local".into(), "host-2".into(), "host-3".into()],
            Vec::new(),
        )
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
        canary_host: Some(canary.into()),
        ..base_plan(hosts, Vec::new())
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
    assert_eq!(w.launcher.launched.lock().unwrap().len(), launched);
    let clients = Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION));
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
    w.dispatch.views.lock().unwrap().insert(
        "peers".into(),
        vec![serde_json::json!({"daemon": "dmn_peer2", "release": {"version": "v0.46.0", "manifest_digest": crate::convergence::live::fakes::OTHER}})],
    );
    let state = ConvergenceState::new();
    let clients = Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION));
    let plan = WavePlan {
        canary_host: Some("host-2".into()),
        ..base_plan(vec!["host-2".into(), "host-3".into()], Vec::new())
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
    let host_calls = w.dispatch.calls_to(sw_names::HOST_UPGRADE_V1);
    assert_eq!(
        host_calls.len(),
        2,
        "unpinned peer probes dry-run then pins"
    );
    assert_eq!(host_calls[0].arguments["dry_run"], serde_json::json!(true));
    assert!(host_calls[1].arguments.get("dry_run").is_none());
    assert!(
        host_calls.iter().all(|c| {
            c.route
                == Route::Peer {
                    daemon: "dmn_peer2".into(),
                }
        }),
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
        defer_offline: true,
        ..base_plan(vec!["host-2".into(), "host-3".into()], Vec::new())
    };
    let clock: &dyn Clock = w.clock.as_ref();
    let ctx = crate::convergence::context::test_context();
    execute_waves(&w.executor, &state, &clients, clock, &ctx, &plan)
        .await
        .expect_err("host-3 halts the run");
    assert!(state.deferred_list().is_empty());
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
        manifest_digest: Some(pinned.clone()),
        bundles: vec!["acme-core".into()],
        ..base_plan(vec!["local".into()], Vec::new())
    };
    let clock: &dyn Clock = w.clock.as_ref();
    let ctx = crate::convergence::context::test_context();
    let report = execute_waves(&w.executor, &state, &clients, clock, &ctx, &plan)
        .await
        .expect("converges");
    let bundle = w.dispatch.calls_to(sw_names::KERNEL_MODULE_UPGRADE_V1);
    assert_eq!(bundle.len(), 1);
    assert!(bundle[0].arguments.get("digest").is_none());
    assert_ne!(pinned, DIGEST);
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
    let plan = base_plan(vec!["local".into(), "host-2".into()], Vec::new());
    let clock: &dyn Clock = w.clock.as_ref();
    let ctx = crate::convergence::context::test_context();
    let err = execute_waves(&w.executor, &state, &clients, clock, &ctx, &plan)
        .await
        .expect_err("halts");
    assert_eq!(err.reason, reason::SW_CONVERGE_HALTED);
    let evidence = state.halted_evidence();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0]["failed_target"], "host-2");
    assert_eq!(evidence[0]["rollback_ok"], false);
    assert!(
        evidence[0]["rollback_detail"]
            .as_str()
            .unwrap()
            .contains("SW_CONVERGE_ROLLBACK_UNSUPPORTED")
    );
    assert!(w.quarantines.active("v0.47.0").is_some());
}

fn sleeping_world(manifest_json: &str) -> crate::convergence::live::fakes::World {
    use std::path::PathBuf;

    use crate::convergence::live::ReleaseArtifacts;
    use crate::convergence::live::fakes::DIGEST;

    let w = world(FakeDispatch::default().with_rows(
        "machines",
        vec![
            serde_json::json!({"machine": "fc/run-1", "provider_instance": "fc", "platform": "linux-amd64", "observed": "running"}),
            serde_json::json!({"machine": "fc/sleep-1", "provider_instance": "fc", "platform": "linux-amd64", "observed": "stopped", "guest_control_protocol": 1}),
            serde_json::json!({"machine": "fc/sleep-2", "provider_instance": "fc", "platform": "linux-amd64", "observed": "sleeping", "guest_control_protocol": 1}),
        ],
    ));
    *w.releases.staged.lock().unwrap() = Some(ReleaseArtifacts {
        manifest_json: manifest_json.to_owned(),
        manifest_sig: "SIG".into(),
        guest_binary: PathBuf::from("/staged/linux-amd64/sw-guestd"),
        manifest_digest: DIGEST.into(),
        platform: "linux-amd64".into(),
        channel: Some("beta".into()),
    });
    w.executor.attach_pressure_gate(Arc::new(
        crate::convergence::sleeping_sweep::AllowAllPressureGate,
    ));
    w
}

fn base_plan(hosts: Vec<String>, sandboxes: Vec<String>) -> WavePlan {
    WavePlan {
        target_version: "v0.47.0".into(),
        manifest_digest: None,
        canary_host: None,
        canary_soak: Some(SignedDuration::ZERO),
        gateways: Vec::new(),
        hosts,
        bundles: Vec::new(),
        sandboxes,
        batch_size: 2,
        include_sleeping: false,
        max_concurrent: 1,
        security_mandatory: false,
        defer_offline: false,
        max_retries: 0,
    }
}

fn sandbox_plan(
    include_sleeping: bool,
    max_concurrent: usize,
    security_mandatory: bool,
) -> WavePlan {
    WavePlan {
        include_sleeping,
        max_concurrent,
        security_mandatory,
        ..base_plan(
            Vec::new(),
            vec!["fc/run-1".into(), "fc/sleep-1".into(), "fc/sleep-2".into()],
        )
    }
}

#[tokio::test]
async fn default_skips_sleeping_vms_calmly_while_running_vms_upgrade() {
    let w = sleeping_world(
        r#"{"version":"v0.47.0","channel":"beta","protocols":{"guest_control":{"min":1,"max":1}}}"#,
    );
    let state = ConvergenceState::new();
    let clients = Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION));
    let ctx = crate::convergence::context::test_context();

    let report = execute_waves(
        &w.executor,
        &state,
        &clients,
        w.clock.as_ref(),
        &ctx,
        &sandbox_plan(false, 1, false),
    )
    .await
    .expect("default skips sleeping cleanly");

    assert_eq!(report.skipped_sleeping, 2);
    assert!(!report.deferred_due_to_pressure);
    assert!(w.dispatch.calls_to(sw_names::MACHINE_START_V1).is_empty());
    assert!(w.dispatch.calls_to(sw_names::MACHINE_STOP_V1).is_empty());
    let upgraded: Vec<_> = w
        .dispatch
        .calls_to(sw_names::GUEST_UPGRADE_V1)
        .into_iter()
        .map(|c| c.arguments["machine"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(upgraded, vec!["fc/run-1"]);
}

#[tokio::test]
async fn security_mandatory_and_guest_control_bump_activate_sleeping_sweep() {
    let w = sleeping_world(
        r#"{"version":"v0.47.0","channel":"beta","protocols":{"guest_control":{"min":1,"max":1}}}"#,
    );
    let clients = Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION));
    let ctx = crate::convergence::context::test_context();

    let report = execute_waves(
        &w.executor,
        &ConvergenceState::new(),
        &clients,
        w.clock.as_ref(),
        &ctx,
        &sandbox_plan(false, 1, true),
    )
    .await
    .expect("security_mandatory runs sleeping sweep");
    assert_eq!(report.skipped_sleeping, 0);
    let sweep = report.sleeping_sweep.expect("sleeping sweep ran");
    assert!(sweep.activated_by_security_mandatory);
    assert_eq!(sweep.peak_concurrent, 1);
    assert_eq!(w.dispatch.calls_to(sw_names::MACHINE_START_V1).len(), 2);
    assert_eq!(w.dispatch.calls_to(sw_names::MACHINE_STOP_V1).len(), 2);
    assert_eq!(w.dispatch.calls_to(sw_names::GUEST_UPGRADE_V1).len(), 3);

    // Manifest security_mandatory: true
    let w3 = sleeping_world(r#"{"version":"v0.47.0","channel":"beta","security_mandatory":true}"#);
    let report3 = execute_waves(
        &w3.executor,
        &ConvergenceState::new(),
        &clients,
        w3.clock.as_ref(),
        &ctx,
        &sandbox_plan(false, 1, false),
    )
    .await
    .expect("manifest security_mandatory triggers sleeping sweep");
    assert!(
        report3
            .sleeping_sweep
            .unwrap()
            .activated_by_security_mandatory
    );
    assert_eq!(w3.dispatch.calls_to(sw_names::MACHINE_START_V1).len(), 2);
}

#[tokio::test]
async fn selective_protocol_bump_wakes_only_older_sleeping_vms() {
    use std::path::PathBuf;

    use crate::convergence::live::ReleaseArtifacts;
    use crate::convergence::live::fakes::DIGEST;

    let w = world(FakeDispatch::default().with_rows(
        "machines",
        vec![
            serde_json::json!({"machine": "fc/proto1", "provider_instance": "fc", "platform": "linux-amd64", "observed": "stopped", "guest_control_protocol": 1}),
            serde_json::json!({"machine": "fc/proto2", "provider_instance": "fc", "platform": "linux-amd64", "observed": "sleeping", "guest_control_protocol": 2}),
        ],
    ));
    *w.releases.staged.lock().unwrap() = Some(ReleaseArtifacts {
        manifest_json: r#"{"version":"v0.47.0","channel":"beta","protocols":{"guest_control":{"min":2,"max":2}}}"#.into(),
        manifest_sig: "SIG".into(),
        guest_binary: PathBuf::from("/staged/linux-amd64/sw-guestd"),
        manifest_digest: DIGEST.into(),
        platform: "linux-amd64".into(),
        channel: Some("beta".into()),
    });
    w.executor.attach_pressure_gate(Arc::new(
        crate::convergence::sleeping_sweep::AllowAllPressureGate,
    ));

    let plan = base_plan(Vec::new(), vec!["fc/proto1".into(), "fc/proto2".into()]);
    let report = execute_waves(
        &w.executor,
        &ConvergenceState::new(),
        &Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION)),
        w.clock.as_ref(),
        &crate::convergence::context::test_context(),
        &plan,
    )
    .await
    .expect("selective sweep succeeds");

    assert_eq!(report.skipped_sleeping, 1, "proto2 stays asleep");
    let woken: Vec<_> = w
        .dispatch
        .calls_to(sw_names::MACHINE_START_V1)
        .into_iter()
        .map(|c| c.arguments["machine"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(woken, vec!["fc/proto1"]);
    let stopped: Vec<_> = w
        .dispatch
        .calls_to(sw_names::MACHINE_STOP_V1)
        .into_iter()
        .map(|c| c.arguments["machine"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(stopped, vec!["fc/proto1"]);
}

#[tokio::test]
async fn omitted_sandboxes_discovers_and_sweeps_eligible_vms() {
    let w = sleeping_world(
        r#"{"version":"v0.47.0","channel":"beta","protocols":{"guest_control":{"min":1,"max":1}}}"#,
    );
    let plan = WavePlan {
        include_sleeping: true,
        ..base_plan(Vec::new(), Vec::new())
    };
    let report = execute_waves(
        &w.executor,
        &ConvergenceState::new(),
        &Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION)),
        w.clock.as_ref(),
        &crate::convergence::context::test_context(),
        &plan,
    )
    .await
    .expect("omitted sandboxes discovers and sweeps VMs");
    assert_eq!(w.dispatch.calls_to(sw_names::MACHINE_START_V1).len(), 2);
    assert_eq!(w.dispatch.calls_to(sw_names::MACHINE_STOP_V1).len(), 2);
    assert_eq!(w.dispatch.calls_to(sw_names::GUEST_UPGRADE_V1).len(), 3);
    assert_eq!(report.converged_targets.len(), 3);
}

#[tokio::test]
async fn missing_release_manifest_with_sleeping_vms_fails_closed() {
    let w = sleeping_world(r#"{"version":"v0.47.0","channel":"beta"}"#);
    *w.releases.staged.lock().unwrap() = None;
    let plan = base_plan(Vec::new(), vec!["fc/sleep-1".into(), "fc/sleep-2".into()]);
    let err = execute_waves(
        &w.executor,
        &ConvergenceState::new(),
        &Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION)),
        w.clock.as_ref(),
        &crate::convergence::context::test_context(),
        &plan,
    )
    .await
    .expect_err("missing manifest must fail closed when sleeping VMs exist");
    assert_eq!(err.reason, reason::SW_CONVERGE_RELEASE_MISSING);
    assert!(
        err.message.contains("missing or unverified"),
        "{}",
        err.message
    );
    assert!(w.dispatch.calls_to(sw_names::MACHINE_START_V1).is_empty());
}

#[tokio::test]
async fn execute_waves_rejects_max_concurrent_zero_fail_closed() {
    let w = sleeping_world(r#"{"version":"v0.47.0","channel":"beta"}"#);
    let err = execute_waves(
        &w.executor,
        &ConvergenceState::new(),
        &Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION)),
        w.clock.as_ref(),
        &crate::convergence::context::test_context(),
        &sandbox_plan(true, 0, false),
    )
    .await
    .expect_err("max_concurrent=0 refused");
    assert_eq!(err.reason, reason::SW_CONVERGE_ARGUMENTS);
    assert!(w.dispatch.calls().is_empty());
}

#[tokio::test]
async fn auto_discovered_vms_cannot_bypass_wave_0_local_canary_verification() {
    let w = sleeping_world(r#"{"version":"v0.47.0","channel":"beta"}"#);
    let plan = WavePlan {
        canary_host: Some("local".into()),
        include_sleeping: true,
        ..base_plan(vec!["local".into()], Vec::new())
    };
    let err = execute_waves(
        &w.executor,
        &ConvergenceState::new(),
        &Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION)),
        w.clock.as_ref(),
        &crate::convergence::context::test_context(),
        &plan,
    )
    .await
    .expect_err("local canary must be refused when auto-discovery finds VMs");
    assert_eq!(err.reason, reason::SW_CONVERGE_LOCAL_CANARY_UNVERIFIED);
    assert!(w.dispatch.calls().is_empty(), "no wave ran");
    assert!(w.updater.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unreadable_machines_view_fails_closed_before_waves_run() {
    let w = sleeping_world(r#"{"version":"v0.47.0","channel":"beta"}"#);
    w.dispatch
        .unreadable
        .lock()
        .unwrap()
        .insert("machines".into());
    let plan = WavePlan {
        include_sleeping: true,
        ..base_plan(Vec::new(), Vec::new())
    };
    let err = execute_waves(
        &w.executor,
        &ConvergenceState::new(),
        &Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION)),
        w.clock.as_ref(),
        &crate::convergence::context::test_context(),
        &plan,
    )
    .await
    .expect_err("unreadable machines View must fail closed");
    assert_eq!(err.reason, reason::SW_CONVERGE_VIEW_UNREADABLE);
    assert!(w.dispatch.calls().is_empty());
}
