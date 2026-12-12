//! Unit tests for the live executor's detached activations: the launch's intent recorded
//! first, and each start's reconciliation of what a launched activation really did.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: activation logs are written straight to a temporary directory"
)]

use std::collections::BTreeSet;

use super::activation::{ACTIVATED, ACTIVATION_FAILED, LAUNCH_FAILED, LAUNCHING, SCHEDULED};
use super::fakes::*;
use crate::convergence::context::test_context;
use crate::convergence::{ConvergenceExecutor, StepContext};

fn ctx() -> StepContext {
    test_context().step("canary", 0)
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
    // Current, but the updater has not exited: its health gate may yet roll it back.
    let log = dir.path().join("activation-op-test-run.log");
    std::fs::write(&log, "switched current\nwaiting for daemon health\n").unwrap();
    let w = world_at(
        FakeDispatch::default(),
        Some(dir.path().to_path_buf()),
        Some(digest.clone()),
    );
    let pending = w.executor.pending_activation(&run.run, "local").unwrap();
    assert_eq!(pending.state, SCHEDULED, "{pending:?}");
    assert!(
        w.executor
            .journal
            .get(&run.run, "canary", "local")
            .is_some(),
        "an unfinished activation keeps its rollback record"
    );
    drop(w);
    // Current and the updater exited 0: activated, records retired.
    std::fs::write(&log, "switched current\nhealthy\nsw-activate-exit 0\n").unwrap();
    let w = world_at(
        FakeDispatch::default(),
        Some(dir.path().to_path_buf()),
        Some(digest.clone()),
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
