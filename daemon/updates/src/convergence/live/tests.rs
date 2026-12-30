//! Unit tests for the live convergence executor over fake dispatch, updater, releases and
//! activation launcher.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: fixture files are written straight to a temporary directory"
)]

use std::path::PathBuf;

use serde_json::json;
use sw_kernel::Reason;

use super::activation::{SCHEDULED, STAGED};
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
async fn a_local_host_is_only_staged_in_its_step_and_activated_detached_after() {
    let w = world(FakeDispatch::default());
    let ctx = ctx();
    let out = w
        .executor
        .upgrade_host(&ctx, "WS-1", "v0.47.0", None, false)
        .await;
    let TargetOutcome::Succeeded { detail } = out else {
        panic!("expected success, got {out:?}");
    };
    assert_eq!(detail["route"]["kind"], "local");
    assert_eq!(detail["activation"], STAGED);
    assert_eq!(detail["executor"], "live");
    assert_eq!(detail["manifest_digest"], staged_digest("v0.47.0", "beta"));
    let requests = w.updater.requests.lock().unwrap().clone();
    assert_eq!(
        requests,
        vec![HostUpdateRequest {
            version: "v0.47.0".into(),
            channel: Some("beta".into()),
            stage_only: true,
            apply_daemon: false,
            expect_manifest_digest: None,
        }],
        "the step never applies, drains or restarts swd itself"
    );
    assert!(w.launcher.launched.lock().unwrap().is_empty());
    let pending = w
        .executor
        .pending_activation(&ctx.run, "WS-1")
        .expect("checkpointed");
    assert_eq!(pending.state, STAGED);

    let finished = w.executor.finish(&ctx).await;
    assert_eq!(finished["activation"], SCHEDULED, "{finished}");
    let launched = w.launcher.launched.lock().unwrap().clone();
    assert_eq!(launched.len(), 1);
    let (program, args, unit) = &launched[0];
    assert_eq!(program, &PathBuf::from("/home/u/.local/bin/sw"));
    let digest = staged_digest("v0.47.0", "beta");
    assert_eq!(
        args,
        &[
            "update",
            "--staged",
            "/rel/v0.47.0",
            "--expect-manifest-digest",
            digest.as_str(),
            "--version",
            "v0.47.0",
            "--wait-for-drain",
            "--output",
            "json",
            "--apply-daemon",
            "--channel",
            "beta"
        ]
    );
    assert!(unit.starts_with("sw-activate-"), "{unit}");
    assert!(!args.iter().any(|a| a.contains("sudo")));
    assert_eq!(
        w.executor
            .pending_activation(&ctx.run, "ws-1")
            .unwrap()
            .state,
        SCHEDULED
    );
    // A second finish launches nothing more.
    assert_eq!(w.executor.finish(&ctx).await["activation"], "none");
    assert_eq!(w.launcher.launched.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_dry_run_stages_and_checks_only() {
    let w = world(FakeDispatch::default());
    let ctx = ctx();
    let out = w
        .executor
        .upgrade_host(&ctx, "local", "v0.47.0", None, true)
        .await;
    let TargetOutcome::Succeeded { detail } = out else {
        panic!("{out:?}");
    };
    assert_eq!(detail["activation"], "none");
    assert!(w.executor.pending_activation(&ctx.run, "local").is_none());
    assert_eq!(w.executor.finish(&ctx).await["activation"], "none");
    assert!(w.launcher.launched.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_pinned_digest_is_checked_on_the_staged_manifest_bytes_before_any_checkpoint() {
    let w = world(FakeDispatch::default());
    let ctx = ctx();
    let real = staged_digest("v0.47.0", "beta");

    let out = w
        .executor
        .upgrade_host(&ctx, "local", "v0.47.0", Some(OTHER), false)
        .await;
    assert!(
        failed_with(&out, reason::SW_HOST_UPGRADE_DIGEST_MISMATCH),
        "{out:?}"
    );
    let TargetOutcome::Failed { message, .. } = &out else {
        unreachable!()
    };
    assert!(message.contains("nothing was applied"), "{message}");
    assert_eq!(
        w.updater.requests.lock().unwrap()[0]
            .expect_manifest_digest
            .as_deref(),
        Some(OTHER),
        "the updater is pinned too"
    );
    assert!(w.executor.pending_activation(&ctx.run, "local").is_none());

    // The updater's own claim must agree with the bytes.
    *w.updater.reported_digest.lock().unwrap() = Some(OTHER.into());
    let out = w
        .executor
        .upgrade_host(&ctx, "local", "v0.47.0", Some(&real), false)
        .await;
    assert!(
        failed_with(&out, reason::SW_HOST_UPGRADE_DIGEST_MISMATCH),
        "{out:?}"
    );
    *w.updater.reported_digest.lock().unwrap() = None;

    // A release that cannot be read back fails closed.
    *w.updater.no_release_dir.lock().unwrap() = true;
    let out = w
        .executor
        .upgrade_host(&ctx, "local", "v0.47.0", Some(&real), false)
        .await;
    assert!(
        failed_with(&out, reason::SW_HOST_UPGRADE_DIGEST_MISMATCH),
        "{out:?}"
    );
    *w.updater.no_release_dir.lock().unwrap() = false;
    assert!(w.executor.pending_activation(&ctx.run, "local").is_none());

    let out = w
        .executor
        .upgrade_host(&ctx, "local", "v0.47.0", Some(&real), false)
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
    assert_eq!(
        w.executor
            .pending_activation(&ctx.run, "local")
            .unwrap()
            .manifest_digest,
        real
    );
}

#[tokio::test]
async fn the_requested_channel_is_followed_checked_and_carried() {
    let w = world(FakeDispatch::default().with_peer("host-2", "dmn_peer2"));
    let canary = ctx().with_channel(Some("canary".into()));
    // The staged manifest says beta: a canary request refuses it.
    let out = w
        .executor
        .upgrade_host(&canary, "local", "v0.47.0", None, false)
        .await;
    assert!(
        failed_with(&out, reason::SW_HOST_UPGRADE_CHANNEL_MISMATCH),
        "{out:?}"
    );
    assert_eq!(
        w.updater.requests.lock().unwrap()[0].channel.as_deref(),
        Some("canary"),
        "the request overrides the configured beta"
    );
    *w.releases.channel.lock().unwrap() = Some("canary".into());
    let out = w
        .executor
        .upgrade_host(&canary, "local", "v0.47.0", None, false)
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");

    let local = ctx().with_channel(Some("local".into()));
    let before = w.updater.requests.lock().unwrap().len();
    let out = w
        .executor
        .upgrade_host(&local, "local", "v0.47.0", None, false)
        .await;
    assert!(
        failed_with(&out, reason::SW_CONVERGE_TARGET_UNSUPPORTED),
        "{out:?}"
    );
    assert_eq!(
        w.updater.requests.lock().unwrap().len(),
        before,
        "never staged"
    );

    let out = w
        .executor
        .upgrade_host(&canary, "host-2", "v0.47.0", None, false)
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
    assert_eq!(
        w.dispatch.calls_to(sw_names::HOST_UPGRADE_V1)[0].arguments["channel"],
        "canary"
    );
}

#[tokio::test]
async fn pending_privileged_succeeds_with_the_hint_and_never_escalates() {
    let w = world(FakeDispatch::default());
    *w.updater.pending_privileged.lock().unwrap() = true;
    let TargetOutcome::Succeeded { detail } = w
        .executor
        .upgrade_host(&ctx(), "local", "v0.47.0", None, false)
        .await
    else {
        panic!("expected success");
    };
    assert_eq!(detail["pending_privileged"], true);
    assert_eq!(
        detail["privileged_hint"],
        "sudo somewhere update finalize-privileged"
    );
}

#[tokio::test]
async fn updater_failures_keep_their_reason_and_retryability() {
    let w = world(FakeDispatch::default());
    *w.updater.fail_with.lock().unwrap() = Some(("SW_UPDATE_DOWNLOAD_FAILED".into(), true));
    let out = w
        .executor
        .upgrade_host(&ctx(), "local", "v0.47.0", None, false)
        .await;
    assert_eq!(
        out,
        TargetOutcome::RetryableError {
            reason: Reason::read("SW_UPDATE_DOWNLOAD_FAILED".into()),
            message: "scripted".into(),
        }
    );
    *w.updater.fail_with.lock().unwrap() = Some(("SW_UPDATE_SIGNER_REVOKED".into(), false));
    let out = w
        .executor
        .upgrade_host(&ctx(), "local", "v0.47.0", None, false)
        .await;
    assert!(
        matches!(&out, TargetOutcome::Failed { reason, .. } if reason.as_str() == "SW_UPDATE_SIGNER_REVOKED"),
        "{out:?}"
    );
}

#[tokio::test]
async fn a_peer_host_is_sent_host_upgrade_as_the_caller_with_a_deterministic_key() {
    let w = world(FakeDispatch::default().with_peer("host-2", "dmn_peer2"));
    let ctx = ctx();
    let out = w
        .executor
        .upgrade_host(&ctx, "host-2", "v0.47.0", Some(DIGEST), false)
        .await;
    let TargetOutcome::Succeeded { detail } = out else {
        panic!("expected success, got {out:?}");
    };
    assert_eq!(
        detail["route"],
        json!({"kind": "peer", "daemon": "dmn_peer2"})
    );
    let calls = w.dispatch.calls_to(sw_names::HOST_UPGRADE_V1);
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].arguments,
        json!({"target_version": "v0.47.0", "manifest_digest": DIGEST})
    );
    assert_eq!(calls[0].ctx.principal, ctx.principal, "as the caller");
    assert_eq!(calls[0].ctx.run, ctx.run);
    assert!(calls[0].key.len() <= sw_kernel::IntentKey::MAX);
    assert!(w.updater.requests.lock().unwrap().is_empty());

    // The same attempt names the same Intent again; the next attempt a new one.
    w.executor
        .upgrade_host(&ctx, "host-2", "v0.47.0", Some(DIGEST), false)
        .await;
    w.executor
        .upgrade_host(
            &ctx.step("canary", 1),
            "host-2",
            "v0.47.0",
            Some(DIGEST),
            false,
        )
        .await;
    let keys: Vec<String> = w
        .dispatch
        .calls_to(sw_names::HOST_UPGRADE_V1)
        .into_iter()
        .map(|c| c.key)
        .collect();
    assert_eq!(keys[0], keys[1], "a retry of the same attempt reconciles");
    assert_ne!(keys[1], keys[2]);
}

#[tokio::test]
async fn a_peer_success_without_live_evidence_is_refused() {
    let w = world(FakeDispatch::default().with_peer("host-2", "dmn_peer2"));
    let simulated = Dispatched::Succeeded {
        output: json!({"host": "host-2", "upgraded": true}),
    };
    let declared_simulated = Dispatched::Succeeded {
        output: json!({"executor": "simulated", "manifest_digest": DIGEST}),
    };
    let wrong_digest = Dispatched::Succeeded {
        output: json!({"executor": "live", "manifest_digest": OTHER}),
    };
    let no_digest = Dispatched::Succeeded {
        output: json!({"executor": "live"}),
    };
    w.dispatch.script(
        sw_names::HOST_UPGRADE_V1,
        "dmn_peer2",
        vec![simulated, declared_simulated, wrong_digest, no_digest],
    );
    for want in [
        reason::SW_CONVERGE_PEER_NOT_LIVE,
        reason::SW_CONVERGE_PEER_NOT_LIVE,
        reason::SW_HOST_UPGRADE_DIGEST_MISMATCH,
        reason::SW_CONVERGE_PEER_NOT_LIVE,
    ] {
        let out = w
            .executor
            .upgrade_host(&ctx(), "host-2", "v0.47.0", Some(DIGEST), false)
            .await;
        assert!(failed_with(&out, want), "{out:?}");
    }
}

#[tokio::test]
async fn an_unreachable_peer_defers_a_transient_one_retries_and_an_ask_fails() {
    let w = world(FakeDispatch::default().with_peer("host-2", "dmn_peer2"));
    w.dispatch.script(
        sw_names::HOST_UPGRADE_V1,
        "dmn_peer2",
        vec![
            Dispatched::Unreachable {
                message: "it did not answer the last exchange".into(),
            },
            Dispatched::Transient {
                reason: "SW_DAEMON_BUSY".into(),
                message: "busy".into(),
            },
            Dispatched::AwaitingDecision {
                operation: "op_1".into(),
            },
        ],
    );
    let out = w
        .executor
        .upgrade_host(&ctx(), "host-2", "v0.47.0", None, false)
        .await;
    assert!(
        matches!(&out, TargetOutcome::DeferredOffline { reason } if reason.contains("unreachable")),
        "{out:?}"
    );
    let out = w
        .executor
        .upgrade_host(&ctx(), "host-2", "v0.47.0", None, false)
        .await;
    assert!(
        matches!(&out, TargetOutcome::RetryableError { reason, .. } if reason.as_str() == "SW_DAEMON_BUSY"),
        "{out:?}"
    );
    let out = w
        .executor
        .upgrade_host(&ctx(), "host-2", "v0.47.0", None, false)
        .await;
    assert!(
        failed_with(&out, reason::SW_CONVERGE_APPROVAL_REQUIRED),
        "{out:?}"
    );
}

#[tokio::test]
async fn an_unknown_host_fails_naming_the_peers_view() {
    let w = world(FakeDispatch::default());
    let out = w
        .executor
        .upgrade_host(&ctx(), "ghost", "v0.47.0", None, false)
        .await;
    assert!(
        matches!(&out, TargetOutcome::Failed { reason: r, message } if *r == reason::SW_CONVERGE_TARGET_UNKNOWN && message.contains("peers")),
        "{out:?}"
    );
}

#[tokio::test]
async fn gateways_use_a_pack_gateway_upgrade_or_converge_through_their_host() {
    let w = world(
        FakeDispatch::default()
            .with_peer("gw-1", "dmn_gw1")
            .with_capability(GATEWAY_UPGRADE),
    );
    let out = w
        .executor
        .upgrade_gateway(&ctx(), "gw-1", "v0.47.0", Some(DIGEST))
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
    let calls = w.dispatch.calls_to(GATEWAY_UPGRADE);
    assert_eq!(
        calls[0].route,
        Route::Peer {
            daemon: "dmn_gw1".into()
        }
    );
    assert_eq!(calls[0].arguments["manifest_digest"], DIGEST);

    let w = world(FakeDispatch::default().with_peer("gw-1", "dmn_gw1"));
    let out = w
        .executor
        .upgrade_gateway(&ctx(), "gw-1", "v0.47.0", None)
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
    let gw_calls = w.dispatch.calls_to(sw_names::HOST_UPGRADE_V1);
    assert_eq!(gw_calls.len(), 2, "unpinned peer probes dry-run then pins");
    assert_eq!(gw_calls[0].arguments["dry_run"], json!(true));
    assert_eq!(gw_calls[1].arguments["manifest_digest"], DIGEST);
    assert!(gw_calls[1].arguments.get("dry_run").is_none());
    let out = w
        .executor
        .upgrade_gateway(&ctx(), "ws-1", "v0.47.0", None)
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
    assert!(w.updater.requests.lock().unwrap()[0].stage_only);
    let out = w
        .executor
        .upgrade_gateway(&ctx(), "gw-unknown", "v0.47.0", None)
        .await;
    assert!(
        failed_with(&out, reason::SW_CONVERGE_UNSUPPORTED),
        "{out:?}"
    );
}
