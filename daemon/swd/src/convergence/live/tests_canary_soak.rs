//! Tests for Wave 0 canary soak observation, automatic halt on epoch restart / health drop,
//! durable version + manifest_digest quarantine, and alias rejection in `host.upgrade.v1` and
//! `fleet.converge.v1`.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: fixture files are written straight to a temporary directory"
)]

use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::ManualClock;
use sw_core::Composer;
use sw_kernel::{Budget, CapabilityName, ContextId, Intent, IntentKey, Principal, ViewRequest};

use super::fakes::{DIGEST, FakeDispatch, world, world_in};
use super::*;
use crate::convergence::checks::ensure_not_quarantined;
use crate::convergence::context::test_context;
use crate::convergence::waves::{WavePlan, execute_waves};
use crate::convergence::{ConvergenceState, reason};
use crate::updates::{ClientPresenceStore, QuarantineStore};

fn peer_row(daemon: &str, digest: &str, epoch: i64) -> Value {
    json!({
        "daemon": daemon,
        "epoch": epoch,
        "release": {
            "version": "v0.47.0",
            "manifest_digest": digest,
        },
    })
}

fn canary_plan(canary: &str, hosts: Vec<String>, digest: Option<&str>, soak_secs: i64) -> WavePlan {
    WavePlan {
        target_version: "v0.47.0".into(),
        manifest_digest: digest.map(str::to_owned),
        canary_host: Some(canary.into()),
        canary_soak: Some(SignedDuration::from_secs(soak_secs)),
        gateways: Vec::new(),
        hosts,
        bundles: Vec::new(),
        sandboxes: Vec::new(),
        batch_size: 2,
        include_sleeping: false,
        max_concurrent: 1,
        security_mandatory: false,
        defer_offline: false,
        max_retries: 0,
    }
}

async fn drive_with_clock<F, T>(
    clock: &ManualClock,
    step: SignedDuration,
    mut on_tick: impl FnMut(i64),
    fut: F,
) -> T
where
    F: std::future::Future<Output = T>,
{
    let mut elapsed_secs = 0i64;
    let step_secs = step.as_secs();
    let advance = async {
        loop {
            tokio::task::yield_now().await;
            tokio::task::yield_now().await;
            elapsed_secs += step_secs;
            on_tick(elapsed_secs);
            clock.advance(step);
        }
    };
    tokio::select! {
        out = fut => out,
        () = advance => unreachable!(),
    }
}

#[tokio::test]
async fn canary_passes_settle_and_full_30s_soak_then_later_waves_execute() {
    let w = world(
        FakeDispatch::default()
            .with_peer("host-2", "dmn_peer2")
            .with_peer("host-3", "dmn_peer3")
            .with_rows("peers", vec![peer_row("dmn_peer2", DIGEST, 2)]),
    );
    let state = ConvergenceState::new();
    let clients = Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION));
    let ctx = test_context();
    let plan = canary_plan(
        "host-2",
        vec!["host-2".into(), "host-3".into()],
        Some(DIGEST),
        30,
    );

    let report = drive_with_clock(
        w.clock.as_ref(),
        SignedDuration::from_secs(5),
        |_| {},
        execute_waves(&w.executor, &state, &clients, w.clock.as_ref(), &ctx, &plan),
    )
    .await
    .expect("healthy 30s canary soak completes all waves");

    assert_eq!(report.waves_completed.len(), 5);
    let canary_detail: Value = serde_json::from_str(
        report.converged_targets[0]
            .detail
            .as_deref()
            .expect("canary detail"),
    )
    .expect("json detail");
    assert!(
        canary_detail["canary_soak_ms"]
            .as_i64()
            .is_some_and(|ms| ms >= 30_000),
        "expected canary_soak_ms >= 30000, got {canary_detail}"
    );
    let routes: Vec<_> = w
        .dispatch
        .calls_to(sw_names::HOST_UPGRADE_V1)
        .into_iter()
        .map(|c| c.route)
        .collect();
    assert_eq!(
        routes,
        vec![
            Route::Peer {
                daemon: "dmn_peer2".into()
            },
            Route::Peer {
                daemon: "dmn_peer3".into()
            },
        ]
    );
}

#[tokio::test]
async fn canary_epoch_restart_mid_soak_halts_wave_0_and_quarantines_digest() {
    let dir = tempfile::tempdir().unwrap();
    let q_path = dir.path().join("quarantine.json");
    let dispatch = FakeDispatch::default()
        .with_peer("host-2", "dmn_peer2")
        .with_peer("host-3", "dmn_peer3")
        .with_capability(sw_names::RELEASE_QUARANTINE_V1)
        .with_rows("peers", vec![peer_row("dmn_peer2", DIGEST, 2)]);
    let w = world_in(dispatch, Some(dir.path().to_path_buf()));
    let durable_q = Arc::new(QuarantineStore::durable(q_path.clone()).unwrap());
    let executor = LiveConvergenceExecutor::new(
        LiveSettings {
            local_names: vec!["local".into(), "ws-1".into()],
            channel: Some("beta".into()),
            apply_daemon: true,
        },
        LivePorts {
            dispatch: w.dispatch.clone(),
            updater: w.updater.clone(),
            releases: w.releases.clone(),
            quarantines: durable_q.clone(),
            clock: w.clock.clone(),
            activation: w.launcher.clone(),
            program: std::path::PathBuf::from("/home/u/.local/bin/sw"),
            state_dir: Some(dir.path().to_path_buf()),
        },
    )
    .expect("executor");

    let state = ConvergenceState::new();
    let clients = Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION));
    let ctx = test_context();
    // Leave manifest_digest unpinned (None) to prove canary step's reported digest is quarantined.
    let plan = canary_plan("host-2", vec!["host-2".into(), "host-3".into()], None, 30);

    let dispatch_ref = w.dispatch.clone();
    let err = drive_with_clock(
        w.clock.as_ref(),
        SignedDuration::from_secs(5),
        |elapsed| {
            if elapsed >= 15 {
                dispatch_ref
                    .views
                    .lock()
                    .unwrap()
                    .insert("peers".into(), vec![peer_row("dmn_peer2", DIGEST, 3)]);
            }
        },
        execute_waves(&executor, &state, &clients, w.clock.as_ref(), &ctx, &plan),
    )
    .await
    .expect_err("epoch jump mid-soak must halt");

    assert_eq!(err.reason, reason::SW_CONVERGE_CANARY_SOAK_FAILED);
    assert!(err.message.contains("epoch 2 -> 3"), "{}", err.message);

    // Waves 1-4 MUST NEVER run. Unpinned Wave 0 runs dry-run probe then pinned apply on peer2.
    let host_calls = w.dispatch.calls_to(sw_names::HOST_UPGRADE_V1);
    assert_eq!(host_calls.len(), 2);
    assert_eq!(host_calls[0].arguments["dry_run"], json!(true));
    assert_eq!(host_calls[1].arguments["manifest_digest"], DIGEST);
    assert!(host_calls[1].arguments.get("dry_run").is_none());
    assert!(host_calls.iter().all(|c| {
        c.route
            == Route::Peer {
                daemon: "dmn_peer2".into(),
            }
    }));

    // Durable QuarantineStore on disk records both version and manifest_digest.
    let reloaded = QuarantineStore::durable(q_path).unwrap();
    let entry = reloaded
        .active_for("v0.47.0-renamed", Some(DIGEST))
        .expect("digest must be quarantined on disk");
    assert_eq!(entry.version, "v0.47.0");
    assert_eq!(entry.manifest_digest.as_deref(), Some(DIGEST));

    // release.quarantine.v1 was called with the candidate manifest_digest for updates View fold.
    let q_calls = w.dispatch.calls_to(sw_names::RELEASE_QUARANTINE_V1);
    assert_eq!(q_calls.len(), 1);
    assert_eq!(q_calls[0].arguments["version"], "v0.47.0");
    assert_eq!(q_calls[0].arguments["manifest_digest"], DIGEST);

    // Halted evidence carries manifest_digest.
    let evidence = state.halted_evidence();
    assert_eq!(evidence[0]["wave"], "canary");
    assert_eq!(evidence[0]["manifest_digest"], DIGEST);
}

#[tokio::test]
async fn canary_health_drop_mid_soak_halts_wave_0_and_quarantines_digest() {
    let w = world(
        FakeDispatch::default()
            .with_peer("host-2", "dmn_peer2")
            .with_peer("host-3", "dmn_peer3")
            .with_capability(sw_names::RELEASE_QUARANTINE_V1)
            .with_rows("peers", vec![peer_row("dmn_peer2", DIGEST, 2)]),
    );
    let state = ConvergenceState::new();
    let clients = Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION));
    let ctx = test_context();
    let plan = canary_plan(
        "host-2",
        vec!["host-2".into(), "host-3".into()],
        Some(DIGEST),
        30,
    );

    let dispatch_ref = w.dispatch.clone();
    let err = drive_with_clock(
        w.clock.as_ref(),
        SignedDuration::from_secs(5),
        |elapsed| {
            if elapsed >= 10 {
                dispatch_ref
                    .views
                    .lock()
                    .unwrap()
                    .insert("peers".into(), Vec::new());
            }
        },
        execute_waves(&w.executor, &state, &clients, w.clock.as_ref(), &ctx, &plan),
    )
    .await
    .expect_err("health drop mid-soak must halt");

    assert_eq!(err.reason, reason::SW_CONVERGE_CANARY_SOAK_FAILED);
    assert!(
        err.message.contains("failed health check"),
        "{}",
        err.message
    );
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
        }]
    );
    let entry = w
        .quarantines
        .active_for("v0.47.0-retagged", Some(DIGEST))
        .expect("candidate digest quarantined");
    assert_eq!(entry.manifest_digest.as_deref(), Some(DIGEST));
}

#[tokio::test]
async fn quarantined_manifest_digest_rejects_aliased_host_upgrade_and_fleet_converge() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(ManualClock::new(fakes::t0()));
    let quarantines = Arc::new(QuarantineStore::new());
    let mut composer = Composer::new();
    let slot = composer.daemon();
    crate::updates::register_with_convergence(
        &mut composer,
        crate::updates::Settings {
            channel: crate::updates::version::Channel::Beta,
            current_version: "v0.46.0".into(),
            daemon_api: sw_contract::CONTRACT_VERSION,
            interval: None,
            follow: false,
        },
        Arc::new(crate::updates::LocalSource::under(
            dir.path(),
            None,
            Arc::new(crate::updates::HttpFetch),
        )),
        dir.path(),
        clock.clone(),
        quarantines.clone(),
        Arc::new(crate::convergence::DefaultConvergenceExecutor {
            experimental_enabled: true,
        }),
        Arc::new(ConvergenceState::new()),
    )
    .expect("register");
    let composition = composer.compose(1).expect("compose");
    let yaml = "version: 1\nlayer: user\nstatements:\n  - id: allow-test\n    when:\n      principal: [\"*@*\", \"dmn_*\"]\n      action: \"*\"\n    effect: allow\n    reason: \"allow test\"\n";
    let policy = sw_kernel::policy::Policy {
        layers: vec![
            sw_kernel::policy::Layer::shipped("test").unwrap(),
            sw_kernel::policy::Layer::parse("user", yaml).unwrap(),
        ],
        ceilings: std::collections::BTreeMap::new(),
        saved: sw_kernel::policy::Saved::new(
            "approvals",
            vec![sw_kernel::policy::SavedPattern {
                scope: sw_kernel::policy::LayerName::User,
                principal: "*@*".into(),
                action: "*".into(),
                resources: vec!["*".into()],
                context: Default::default(),
            }],
        )
        .unwrap(),
        evaluator: sw_kernel::FoldSpec {
            view: "evaluator".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .unwrap(),
    };
    let started = sw_core::driver::open(
        &composition,
        sw_core::Open {
            path: &dir.path().join("swd.db"),
            policy,
            kernel: sw_kernel::KernelConfig::default(),
            ids: Box::new(sw_kernel::RngIds::seeded(9)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: sw_core::DriverConfig::default(),
        },
    )
    .expect("open daemon");
    let daemon = started.daemon.clone();
    let principal = Principal::Person("operator@example.test".into());

    // Quarantine v0.47.0 with DIGEST via release.quarantine.v1 so updates View holds the row.
    daemon
        .submit(Intent {
            principal: principal.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("q-bad-digest").unwrap(),
            capability: CapabilityName::new(sw_names::RELEASE_QUARANTINE_V1).unwrap(),
            arguments: json!({
                "version": "v0.47.0",
                "manifest_digest": DIGEST,
                "reason": "canary soak failed",
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("quarantine submit");

    // Wait until updates View shows quarantine:v0.47.0 with manifest_digest.
    let mut changes = daemon.feed().changes();
    let mut visible = false;
    for _ in 0..100 {
        changes.borrow_and_update();
        let page = daemon
            .view(ViewRequest {
                view: crate::updates::VIEW.into(),
                operation: None,
                budget: Budget {
                    rows: None,
                    bytes: None,
                },
                offset: 0,
                principal: Some(principal.clone()),
                delegation: None,
                arguments: Default::default(),
                context: ContextId::default(),
            })
            .await
            .expect("view");
        if page.rows.iter().any(|r| {
            r.get("key").and_then(Value::as_str) == Some("quarantine:v0.47.0")
                && r.pointer("/current/manifest_digest")
                    .and_then(Value::as_str)
                    == Some(DIGEST)
        }) {
            visible = true;
            break;
        }
        if changes.changed().await.is_err() {
            break;
        }
    }
    assert!(
        visible,
        "quarantine row with digest folded into updates View"
    );

    // Empty QuarantineStore proves the updates View alone also blocks the digest alias.
    let empty_store = QuarantineStore::new();
    let noop_exec = crate::convergence::DefaultConvergenceExecutor::default();
    let err = ensure_not_quarantined(
        &empty_store,
        &slot,
        &noop_exec,
        "v0.47.1-alias",
        Some(DIGEST),
        false,
    )
    .await
    .expect_err("view digest quarantine must block alias");
    assert_eq!(err.reason, reason::SW_RELEASE_QUARANTINED);
    assert!(err.message.contains("v0.47.0"), "{}", err.message);

    // Real host.upgrade.v1 and fleet.converge.v1 reject the aliased version targeting DIGEST.
    for (cap, key) in [
        (sw_names::HOST_UPGRADE_V1, "host-alias-blocked"),
        (sw_names::FLEET_CONVERGE_V1, "fleet-alias-blocked"),
    ] {
        let op = daemon
            .submit(Intent {
                principal: principal.clone(),
                delegation: None,
                parent: None,
                key: IntentKey::new(key).unwrap(),
                capability: CapabilityName::new(cap).unwrap(),
                arguments: json!({
                    "target_version": "v0.47.1-alias",
                    "manifest_digest": DIGEST,
                }),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            })
            .await
            .expect("submit")
            .operation();
        let mut op_changes = daemon.feed().changes();
        let mut rejected = false;
        for _ in 0..100 {
            op_changes.borrow_and_update();
            if let Ok(Some(read)) = daemon.operation(op).await
                && let sw_kernel::OperationState::Settled(sw_kernel::Terminal::Failed(r)) =
                    read.record.state
            {
                assert_eq!(r, reason::SW_RELEASE_QUARANTINED, "{cap}");
                rejected = true;
                break;
            }
            if op_changes.changed().await.is_err() {
                break;
            }
        }
        assert!(rejected, "{cap} must reject quarantined digest alias");
    }

    // LiveConvergenceExecutor::quarantined_in_view matches by digest too.
    let w = world(FakeDispatch::default().with_rows(
        crate::updates::VIEW,
        vec![json!({
            "kind": "quarantine",
            "version": "v0.47.0",
            "manifest_digest": DIGEST,
            "quarantined": true,
            "reason": "toxic digest",
        })],
    ));
    let hit = w
        .executor
        .quarantined_in_view("v0.47.9-other", Some(DIGEST))
        .await
        .expect("view read");
    assert_eq!(hit.as_deref(), Some("toxic digest"));
}

#[tokio::test]
async fn unpinned_alias_resolving_to_quarantined_manifest_digest_is_refused_before_activation() {
    let dir = tempfile::tempdir().unwrap();
    let actual_digest = fakes::staged_digest("v0.47.1-alias", "beta");

    // Quarantine under a different version name, matching only by canonical manifest_digest.
    let w = world_in(FakeDispatch::default(), Some(dir.path().to_path_buf()));
    w.quarantines
        .try_set(crate::updates::QuarantineEntry {
            version: "v0.47.0".into(),
            manifest_digest: Some(actual_digest.clone()),
            reason: "toxic manifest bytes".into(),
            quarantined: true,
            updated_at: fakes::t0(),
        })
        .unwrap();
    *w.updater.reported_digest.lock().unwrap() = Some(actual_digest);

    let ctx = test_context().with_channel(Some("beta".into()));
    let outcome = w
        .executor
        .upgrade_host(&ctx, "local", "v0.47.1-alias", None, false)
        .await;
    match outcome {
        TargetOutcome::Failed { reason: r, message } => {
            assert_eq!(r, reason::SW_RELEASE_QUARANTINED);
            assert!(message.contains("nothing was activated"), "{message}");
        }
        other => panic!("expected SW_RELEASE_QUARANTINED, got {other:?}"),
    }
    assert!(
        w.executor.pending_activation(&ctx.run, "local").is_none(),
        "no activation checkpoint may be recorded for a quarantined unpinned alias"
    );

    // Coordinator-only quarantine blocks an unpinned peer alias on the dry-run probe BEFORE
    // authorising any live activation on the peer.
    let peer_dispatch = FakeDispatch::default()
        .with_peer("host-2", "dmn_peer2")
        .with_rows(
            crate::updates::VIEW,
            vec![json!({
                "kind": "quarantine",
                "version": "v0.47.0",
                "manifest_digest": fakes::OTHER,
                "quarantined": true,
                "reason": "peer returned toxic digest",
            })],
        );
    peer_dispatch.script(
        sw_names::HOST_UPGRADE_V1,
        "dmn_peer2",
        vec![Dispatched::Succeeded {
            output: json!({
                "executor": "live",
                "manifest_digest": fakes::OTHER,
                "dry_run": true,
                "upgraded": false,
            }),
        }],
    );
    let w_peer = world(peer_dispatch);
    let peer_outcome = w_peer
        .executor
        .upgrade_host(&ctx, "host-2", "v0.47.1-alias", None, false)
        .await;
    match peer_outcome {
        TargetOutcome::Failed { reason: r, message } => {
            assert_eq!(r, reason::SW_RELEASE_QUARANTINED);
            assert!(message.contains("peer returned toxic digest"), "{message}");
        }
        other => panic!("expected SW_RELEASE_QUARANTINED, got {other:?}"),
    }
    let peer_calls = w_peer.dispatch.calls_to(sw_names::HOST_UPGRADE_V1);
    assert_eq!(
        peer_calls.len(),
        1,
        "must stop after dry-run probe without dispatching live activation: {peer_calls:?}"
    );
    assert_eq!(peer_calls[0].arguments["dry_run"], json!(true));
    assert!(peer_calls[0].arguments.get("manifest_digest").is_none());
}
