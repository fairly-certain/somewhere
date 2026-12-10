//! Unit tests for the live executor's bundle, sandbox, rollback and lifecycle steps over
//! fake dispatch, updater, releases and activation launcher.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: fixture files are written straight to a temporary directory"
)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde_json::json;
use sw_kernel::Reason;

use super::activation::{
    ACTIVATED, ACTIVATION_FAILED, DISCARDED, LAUNCH_FAILED, LAUNCHING, SCHEDULED, STAGED,
};
use super::fakes::*;
use super::*;
use crate::convergence::context::test_context;
use crate::convergence::{StepContext, TargetOutcome, reason};

fn ctx() -> StepContext {
    test_context().step("canary", 0)
}

fn failed_with(out: &TargetOutcome, want: Reason) -> bool {
    matches!(out, TargetOutcome::Failed { reason, .. } if *reason == want)
}

#[tokio::test]
async fn bundles_upgrade_here_or_sync_on_the_target_peer() {
    let w = world(
        FakeDispatch::default()
            .with_peer("host-2", "dmn_peer2")
            .with_capability(sw_names::KERNEL_MODULE_UPGRADE_V1),
    );
    let out = w
        .executor
        .sync_bundle(
            &ctx(),
            "acme-core",
            Some("1.2.0"),
            Some(DIGEST),
            Some("trusted"),
            None,
            false,
        )
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
    let local = w.dispatch.calls_to(sw_names::KERNEL_MODULE_UPGRADE_V1);
    assert_eq!(
        local[0].arguments,
        json!({"bundle": "acme-core", "action": "upgrade", "version": "1.2.0", "digest": DIGEST, "trust": "trusted"}),
        "a standalone bundle.sync.v1 passes the bundle's own digest and the caller's trust tier"
    );

    let out = w
        .executor
        .sync_bundle(
            &ctx(),
            "acme-core",
            Some("1.2.0"),
            None,
            Some("untrusted"),
            Some("host-2"),
            true,
        )
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
    let remote = w.dispatch.calls_to(sw_names::BUNDLE_SYNC_V1);
    assert_eq!(
        remote[0].arguments,
        json!({"bundle": "acme-core", "version": "1.2.0", "trust": "untrusted", "dry_run": true}),
        "the peer syncs for itself under the caller's trust tier: no target_host"
    );

    let before = w.dispatch.calls().len();
    let out = w
        .executor
        .sync_bundle(
            &ctx(),
            "acme-core",
            Some("1.2.0"),
            None,
            None,
            Some("local"),
            true,
        )
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
    assert_eq!(w.dispatch.calls().len(), before);

    let out = w
        .executor
        .sync_bundle(&ctx(), "acme-core", None, None, None, Some("ghost"), false)
        .await;
    assert!(
        failed_with(&out, reason::SW_CONVERGE_TARGET_UNKNOWN),
        "{out:?}"
    );

    let w = world(FakeDispatch::default());
    let out = w
        .executor
        .sync_bundle(&ctx(), "acme-core", Some("1.2.0"), None, None, None, false)
        .await;
    assert!(
        failed_with(&out, reason::SW_CONVERGE_UNSUPPORTED),
        "{out:?}"
    );
}

fn artifacts(digest: &str, platform: &str) -> ReleaseArtifacts {
    ReleaseArtifacts {
        manifest_json: r#"{"version":"v0.47.0"}"#.into(),
        manifest_sig: "-----BEGIN SSH SIGNATURE-----".into(),
        guest_binary: PathBuf::from(format!("/h/releases/v0.47.0/{platform}/sw-guestd")),
        manifest_digest: digest.to_owned(),
        platform: platform.to_owned(),
        channel: Some("beta".into()),
    }
}

fn sandboxes() -> FakeDispatch {
    FakeDispatch::default().with_rows(
        "machines",
        vec![
            json!({"machine": "fc/arm-sb", "platform": "linux-arm64"}),
            json!({"machine": "fc/odd-sb", "platform": "linux-riscv64"}),
            json!({"machine": "fc/remote-sb", "platform": "linux-amd64", "owner": "dmn_peer2"}),
            json!({"machine": "fc/mine-sb", "platform": "linux-amd64", "owner": "dmn_me"}),
            json!({"machine": "fc/noplat-sb", "platform": "unknown"}),
            json!({"machine": "fc/dup", "platform": "linux-amd64"}),
            json!({"machine": "docker/dup", "platform": "linux-amd64"}),
            json!({"machine": "fc/work-sb", "platform": "linux-amd64", "context": "work"}),
        ],
    )
}

/// A sandbox resolves through exactly one `machines` row in the caller's Context, which
/// gives both its owner and its platform; every refusal comes before any release or binary
/// is read, and a missing platform is never taken to be this host's.
#[tokio::test]
async fn a_sandbox_resolves_through_one_row_in_the_callers_context_before_any_binary() {
    let w = world(sandboxes());
    *w.releases.staged.lock().unwrap() = Some(artifacts(DIGEST, "linux-amd64"));
    for (sandbox, why) in [
        ("fc/sb-1", "no machine named"),
        ("fc/remote-sb", "dmn_peer2"),
        ("fc/odd-sb", "linux-riscv64"),
        ("fc/noplat-sb", "names no platform"),
        ("dup", "names 2 machines"),
        ("fc/work-sb", "no machine named"),
    ] {
        let out = w
            .executor
            .upgrade_sandbox(&ctx(), sandbox, "v0.47.0", None)
            .await;
        let TargetOutcome::Failed { reason: r, message } = &out else {
            panic!("{sandbox}: {out:?}");
        };
        assert_eq!(*r, reason::SW_CONVERGE_TARGET_UNSUPPORTED, "{sandbox}");
        assert!(message.contains(why), "{sandbox}: {message}");
    }
    assert!(
        w.releases.asked_platform.lock().unwrap().is_empty(),
        "no release was read for a refused sandbox"
    );
    assert!(w.dispatch.calls().is_empty());

    // In its own Context, the work sandbox resolves.
    let mut work = ctx();
    work.context = sw_kernel::ContextId::new("work").unwrap();
    let out = w
        .executor
        .upgrade_sandbox(&work, "fc/work-sb", "v0.47.0", None)
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
    // A row this daemon labels as its own is local.
    let out = w
        .executor
        .upgrade_sandbox(&ctx(), "fc/mine-sb", "v0.47.0", None)
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
}

#[tokio::test]
async fn sandboxes_upgrade_from_this_hosts_release_for_their_own_platform_and_channel() {
    let w = world(sandboxes());
    let out = w
        .executor
        .upgrade_sandbox(&ctx(), "fc/arm-sb", "v0.47.0", None)
        .await;
    assert!(
        failed_with(&out, reason::SW_CONVERGE_RELEASE_MISSING),
        "{out:?}"
    );

    *w.releases.staged.lock().unwrap() = Some(artifacts(OTHER, "linux-arm64"));
    let out = w
        .executor
        .upgrade_sandbox(&ctx(), "fc/arm-sb", "v0.47.0", Some(DIGEST))
        .await;
    assert!(
        failed_with(&out, reason::SW_HOST_UPGRADE_DIGEST_MISMATCH),
        "{out:?}"
    );

    // A release signed for another channel than the run's is never sent.
    let mut stable = artifacts(DIGEST, "linux-arm64");
    stable.channel = Some("stable".into());
    *w.releases.staged.lock().unwrap() = Some(stable);
    let out = w
        .executor
        .upgrade_sandbox(&ctx(), "fc/arm-sb", "v0.47.0", Some(DIGEST))
        .await;
    assert!(
        failed_with(&out, reason::SW_HOST_UPGRADE_CHANNEL_MISMATCH),
        "{out:?}"
    );
    // A `local` channel is refused before any release is read.
    let asked = w.releases.asked_platform.lock().unwrap().len();
    let local = ctx().with_channel(Some("local".into()));
    let out = w
        .executor
        .upgrade_sandbox(&local, "fc/arm-sb", "v0.47.0", None)
        .await;
    assert!(
        failed_with(&out, reason::SW_CONVERGE_TARGET_UNSUPPORTED),
        "{out:?}"
    );
    assert_eq!(w.releases.asked_platform.lock().unwrap().len(), asked);
    assert!(w.dispatch.calls().is_empty());

    *w.releases.staged.lock().unwrap() = Some(artifacts(DIGEST, "linux-arm64"));
    let out = w
        .executor
        .upgrade_sandbox(&ctx(), "arm-sb", "v0.47.0", Some(DIGEST))
        .await;
    let TargetOutcome::Succeeded { detail } = out else {
        panic!("{out:?}");
    };
    assert_eq!(detail["manifest_digest"], DIGEST);
    assert_eq!(detail["channel"], "beta");
    assert_eq!(
        w.releases.asked_platform.lock().unwrap().last().unwrap(),
        "linux-arm64",
        "the target's architecture, not this host's"
    );
    let calls = w.dispatch.calls_to(sw_names::GUEST_UPGRADE_V1);
    assert_eq!(calls[0].route, Route::Local);
    assert_eq!(
        calls[0].arguments["machine"], "fc/arm-sb",
        "the bare name is sent as the one row names it"
    );
    assert_eq!(
        calls[0].arguments["binary"],
        "/h/releases/v0.47.0/linux-arm64/sw-guestd"
    );
}

#[tokio::test]
async fn rollback_discards_only_this_runs_staged_release_and_reports_failures() {
    let w = world(
        FakeDispatch::default()
            .with_peer("host-2", "dmn_peer2")
            .with_capability(sw_names::RELEASE_QUARANTINE_V1),
    );
    let run_a = ctx();
    let run_b = StepContext {
        run: "op_other_run".into(),
        ..ctx()
    };
    // Nothing applied in run B: quarantined, nothing undone.
    assert_eq!(
        w.executor
            .rollback_target(&run_b, "canary", "local", "v0.47.0")
            .await,
        Ok(())
    );
    assert!(w.quarantines.active("v0.47.0").is_some());
    assert_eq!(
        w.dispatch.calls_to(sw_names::RELEASE_QUARANTINE_V1)[0]
            .ctx
            .principal,
        run_b.principal,
        "the quarantine fold runs as the caller"
    );

    // Run A staged: its rollback discards the pending activation; run B's never touched it.
    let out = w
        .executor
        .upgrade_host(&run_a, "local", "v0.47.0", None, false)
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }));
    w.executor
        .rollback_target(&run_b, "canary", "local", "v0.47.0")
        .await
        .unwrap();
    assert_eq!(
        w.executor
            .pending_activation(&run_a.run, "local")
            .unwrap()
            .state,
        STAGED
    );
    w.executor
        .rollback_target(&run_a, "canary", "local", "v0.47.0")
        .await
        .unwrap();
    assert_eq!(
        w.executor
            .pending_activation(&run_a.run, "local")
            .unwrap()
            .state,
        DISCARDED
    );
    assert_eq!(
        *w.updater.rollbacks.lock().unwrap(),
        0,
        "nothing was current"
    );
    assert_eq!(w.executor.finish(&run_a).await["activation"], "none");

    // A peer cannot be rolled back from here.
    let err = w
        .executor
        .rollback_target(&run_a, "hosts_bundles", "host-2", "v0.47.0")
        .await
        .expect_err("a peer cannot roll back remotely");
    assert!(
        err.contains(reason::SW_CONVERGE_ROLLBACK_UNSUPPORTED.as_str()),
        "{err}"
    );
    assert!(err.contains("dmn_peer2"), "{err}");

    // A quarantine that does not reach the updates View is reported, not swallowed.
    w.dispatch.script(
        sw_names::RELEASE_QUARANTINE_V1,
        "v0.48.0",
        vec![Dispatched::Failed {
            reason: reason::SW_CONVERGE_ARGUMENTS.as_str().into(),
            message: "no".into(),
        }],
    );
    let err = w
        .executor
        .rollback_target(&run_a, "sandboxes", "fc/sb-1", "v0.48.0")
        .await
        .expect_err("the fold failed");
    assert!(
        err.contains(reason::SW_CONVERGE_STATE_UNWRITTEN.as_str()),
        "{err}"
    );
    assert_eq!(
        w.executor
            .rollback_target(&run_a, "sandboxes", "fc/sb-1", "v0.47.0")
            .await,
        Ok(())
    );
}

#[tokio::test]
async fn a_quarantine_that_cannot_be_written_durably_fails_the_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("quarantine.json");
    let w = world(FakeDispatch::default());
    let store = crate::updates::QuarantineStore::durable(path.clone()).unwrap();
    // Its file became a directory, so the store cannot be written.
    std::fs::create_dir_all(&path).unwrap();
    let durable = std::sync::Arc::new(store);
    let executor = LiveConvergenceExecutor::new(
        LiveSettings {
            local_names: vec!["local".into()],
            channel: None,
            apply_daemon: true,
        },
        LivePorts {
            dispatch: w.dispatch.clone(),
            updater: w.updater.clone(),
            releases: w.releases.clone(),
            quarantines: durable,
            clock: w.clock.clone(),
            activation: w.launcher.clone(),
            program: PathBuf::from("sw"),
            state_dir: None,
        },
    )
    .unwrap();
    let err = executor
        .rollback_target(&ctx(), "sandboxes", "fc/sb-1", "v0.47.0")
        .await
        .expect_err("the quarantine was not written");
    assert!(
        err.contains(reason::SW_CONVERGE_STATE_UNWRITTEN.as_str()),
        "{err}"
    );
}

#[tokio::test]
async fn bundle_rollback_verifies_the_active_version_and_keeps_a_failed_record() {
    let dir = tempfile::tempdir().unwrap();
    let w = world_in(
        FakeDispatch::default().with_capability(sw_names::KERNEL_MODULE_UPGRADE_V1),
        Some(dir.path().to_path_buf()),
    );
    let run = test_context().step("hosts_bundles", 0);
    assert_eq!(
        w.executor
            .rollback_target(&run, "hosts_bundles", "acme-core", "v0.47.0")
            .await,
        Ok(()),
        "nothing upgraded in this run"
    );
    let g1 = format!("sha256:{}", "1".repeat(64));
    let g2 = format!("sha256:{}", "2".repeat(64));
    w.dispatch.script(
        sw_names::KERNEL_MODULE_UPGRADE_V1,
        "acme-core",
        vec![Dispatched::Succeeded {
            output: json!({"bundle": "acme-core", "version": "1.2.0", "from_generation": g1, "to_generation": g2}),
        }],
    );
    let out = w
        .executor
        .sync_bundle(&run, "acme-core", Some("v0.47.0"), None, None, None, false)
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");

    // Another release is active now: not reverted, and the record is kept for a retry.
    w.dispatch.views.lock().unwrap().insert(
        "modules".into(),
        vec![json!({"bundle": "acme-core", "version": "1.3.0", "digest": format!("sha256:{}", "3".repeat(64))})],
    );
    let err = w
        .executor
        .rollback_target(&run, "hosts_bundles", "acme-core", "v0.47.0")
        .await
        .expect_err("not the version this run applied");
    assert!(err.contains("1.3.0"), "{err}");
    // The same version string under another generation is not this run's either.
    w.dispatch.views.lock().unwrap().insert(
        "modules".into(),
        vec![json!({"bundle": "acme-core", "version": "1.2.0", "digest": format!("sha256:{}", "4".repeat(64))})],
    );
    let err = w
        .executor
        .rollback_target(&run, "hosts_bundles", "acme-core", "v0.47.0")
        .await
        .expect_err("the exact generation decides, not the version");
    assert!(err.contains("SW_CONVERGE_ROLLBACK_UNSUPPORTED"), "{err}");
    let kept = journal::RollbackJournal::durable(dir.path()).unwrap();
    let record = kept
        .get(&run.run, "hosts_bundles", "bundle:acme-core")
        .expect("kept after a failed compensation");
    assert!(record.failed_compensation.is_some());

    w.dispatch.views.lock().unwrap().insert(
        "modules".into(),
        vec![json!({"bundle": "acme-core", "version": "1.2.0", "digest": g2})],
    );
    assert_eq!(
        w.executor
            .rollback_target(&run, "hosts_bundles", "acme-core", "v0.47.0")
            .await,
        Ok(())
    );
    let calls = w.dispatch.calls_to(sw_names::KERNEL_MODULE_UPGRADE_V1);
    assert_eq!(
        calls.last().unwrap().arguments,
        json!({"bundle": "acme-core", "action": "rollback", "expected_generation": g2, "target_generation": g1}),
        "the module rollback is pinned to both generations the run recorded"
    );
    let after = journal::RollbackJournal::durable(dir.path()).unwrap();
    assert!(
        after
            .get(&run.run, "hosts_bundles", "bundle:acme-core")
            .is_none()
    );
}

#[tokio::test]
async fn halt_cancels_children_and_discards_staged_activations() {
    let w = world(FakeDispatch::default());
    let ctx = ctx();
    w.executor
        .upgrade_host(&ctx, "local", "v0.47.0", None, false)
        .await;
    let halted = w.executor.halt(&ctx).await;
    assert_eq!(halted["discarded"], json!(["local"]));
    assert_eq!(*w.dispatch.cancelled.lock().unwrap(), vec![ctx.run.clone()]);
    assert_eq!(w.executor.finish(&ctx).await["activation"], "none");
    assert!(w.launcher.launched.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_launch_records_its_intent_first_and_a_failed_one_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let w = world_in(FakeDispatch::default(), Some(dir.path().to_path_buf()));
    let ctx = ctx();
    w.executor
        .upgrade_host(&ctx, "local", "v0.47.0", None, false)
        .await;
    *w.launcher.observe.lock().unwrap() = Some(dir.path().to_path_buf());
    *w.launcher.fail.lock().unwrap() = true;
    let finished = w.executor.finish(&ctx).await;
    assert!(
        w.launcher.observed.lock().unwrap()[0].contains(LAUNCHING),
        "the intent is on disk before the launch starts"
    );
    assert_eq!(finished["activation_failed"], true, "{finished}");
    assert_eq!(finished["activation"], LAUNCH_FAILED, "{finished}");
    let pending = w.executor.pending_activation(&ctx.run, "local").unwrap();
    assert_eq!(pending.state, LAUNCH_FAILED);
    assert!(pending.detail.unwrap().contains("scripted"));
    let keys: BTreeSet<String> = finished["activations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["error"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert!(keys.iter().any(|e| e.contains("scripted")), "{keys:?}");
    assert!(
        w.executor
            .journal
            .get(&ctx.run, "canary", "local")
            .is_some(),
        "an activation that never started keeps its rollback record"
    );
}

/// Stages this host in `run` under `dir` and launches its activation, as a run that
/// returned leaves it: `scheduled_detached`, its rollback record kept.
async fn launched_in(dir: &std::path::Path, run: &StepContext) -> String {
    let w = world_in(FakeDispatch::default(), Some(dir.to_path_buf()));
    w.executor
        .upgrade_host(run, "local", "v0.47.0", None, false)
        .await;
    assert_eq!(w.executor.finish(run).await["activation"], SCHEDULED);
    assert!(
        w.executor
            .journal
            .get(&run.run, "canary", "local")
            .is_some(),
        "a scheduled activation is not yet verified: its rollback record is kept"
    );
    w.executor
        .pending_activation(&run.run, "local")
        .unwrap()
        .manifest_digest
}

#[tokio::test]
async fn a_restart_finds_an_activation_verified_current_and_retires_its_records() {
    let dir = tempfile::tempdir().unwrap();
    let run = ctx();
    let digest = launched_in(dir.path(), &run).await;
    let w = world_at(
        FakeDispatch::default(),
        Some(dir.path().to_path_buf()),
        Some(digest),
    );
    let pending = w.executor.pending_activation(&run.run, "local").unwrap();
    assert_eq!(pending.state, ACTIVATED, "{pending:?}");
    assert!(
        w.executor
            .journal
            .get(&run.run, "canary", "local")
            .is_none()
    );
}

#[tokio::test]
async fn a_restart_finds_a_failed_or_interrupted_activation_and_keeps_its_records() {
    let dir = tempfile::tempdir().unwrap();
    let run = ctx();
    launched_in(dir.path(), &run).await;
    // Still running: no exit line yet, so it is left for the next start.
    let log = dir.path().join("activation-op-test-run.log");
    std::fs::write(&log, "draining\n").unwrap();
    let w = world_at(
        FakeDispatch::default(),
        Some(dir.path().to_path_buf()),
        Some(OTHER.into()),
    );
    assert_eq!(
        w.executor
            .pending_activation(&run.run, "local")
            .unwrap()
            .state,
        SCHEDULED
    );
    drop(w);
    // It exited without making its release current: failed, records kept.
    std::fs::write(&log, "draining\nhealth gate failed\nsw-activate-exit 1\n").unwrap();
    let w = world_at(
        FakeDispatch::default(),
        Some(dir.path().to_path_buf()),
        Some(OTHER.into()),
    );
    let pending = w.executor.pending_activation(&run.run, "local").unwrap();
    assert_eq!(pending.state, ACTIVATION_FAILED);
    assert!(pending.detail.unwrap().contains("exited 1"));
    assert!(
        w.executor
            .journal
            .get(&run.run, "canary", "local")
            .is_some()
    );

    // A launch a crash interrupted before it started: failed, records kept.
    let dir = tempfile::tempdir().unwrap();
    {
        let w = world_in(FakeDispatch::default(), Some(dir.path().to_path_buf()));
        w.executor
            .upgrade_host(&run, "local", "v0.47.0", None, false)
            .await;
        w.executor
            .activations
            .set_state(&run.run, "local", LAUNCHING, None)
            .unwrap();
    }
    let w = world_at(
        FakeDispatch::default(),
        Some(dir.path().to_path_buf()),
        None,
    );
    let pending = w.executor.pending_activation(&run.run, "local").unwrap();
    assert_eq!(pending.state, ACTIVATION_FAILED);
    assert!(pending.detail.unwrap().contains("interrupted"));
    assert!(
        w.executor
            .journal
            .get(&run.run, "canary", "local")
            .is_some()
    );
}

#[tokio::test]
async fn checkpoints_and_rollback_records_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx();
    {
        let w = world_in(FakeDispatch::default(), Some(dir.path().to_path_buf()));
        w.executor
            .upgrade_host(&ctx, "local", "v0.47.0", None, false)
            .await;
    }
    let w = world_in(FakeDispatch::default(), Some(dir.path().to_path_buf()));
    assert_eq!(
        w.executor
            .pending_activation(&ctx.run, "local")
            .unwrap()
            .state,
        STAGED
    );
    let finished = w.executor.finish(&ctx).await;
    assert_eq!(finished["activation"], SCHEDULED, "{finished}");
}
