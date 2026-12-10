//! Unit tests for the live convergence executor over fake dispatch, updater and releases.

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde_json::json;
use sw_kernel::Reason;

use super::fakes::*;
use super::*;
use crate::convergence::{TargetOutcome, reason};

#[tokio::test]
async fn local_host_runs_the_host_updater_with_drain_and_daemon_apply() {
    let w = world(FakeDispatch::default());
    let out = w
        .executor
        .upgrade_host("WS-1", "v0.47.0", None, false)
        .await;
    let TargetOutcome::Succeeded { detail } = out else {
        panic!("expected success, got {out:?}");
    };
    assert_eq!(detail["route"]["kind"], "local");
    assert_eq!(detail["dry_run"], false);
    let requests = w.updater.requests.lock().unwrap().clone();
    assert_eq!(
        requests,
        vec![HostUpdateRequest {
            version: "v0.47.0".into(),
            channel: Some("beta".into()),
            stage_only: false,
            apply_daemon: true,
        }]
    );
    assert!(
        w.dispatch.calls().is_empty(),
        "a local host is never carried"
    );
}

#[tokio::test]
async fn local_dry_run_only_stages_and_never_applies() {
    let w = world(FakeDispatch::default());
    let out = w
        .executor
        .upgrade_host("local", "v0.47.0", None, true)
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
    let requests = w.updater.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].stage_only);
    assert!(!requests[0].apply_daemon, "--stage-only never applies swd");
}

#[tokio::test]
async fn a_pinned_digest_is_checked_on_the_staged_copy_before_applying() {
    let w = world(FakeDispatch::default());
    *w.updater.digest.lock().unwrap() = Some(OTHER.into());
    let out = w
        .executor
        .upgrade_host("local", "v0.47.0", Some(DIGEST), false)
        .await;
    match out {
        TargetOutcome::Failed { reason: r, message } => {
            assert_eq!(r, reason::SW_HOST_UPGRADE_DIGEST_MISMATCH);
            assert!(message.contains("nothing was applied"), "{message}");
        }
        other => panic!("expected digest mismatch, got {other:?}"),
    }
    let requests = w.updater.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 1, "only the stage ran");
    assert!(requests[0].stage_only);

    *w.updater.digest.lock().unwrap() = Some(DIGEST.into());
    let out = w
        .executor
        .upgrade_host("local", "v0.47.0", Some(DIGEST), false)
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
    let requests = w.updater.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 3, "stage, then apply");
    assert!(!requests[2].stage_only);
}

#[tokio::test]
async fn pending_privileged_succeeds_with_the_hint_and_never_escalates() {
    let w = world(FakeDispatch::default());
    *w.updater.pending_privileged.lock().unwrap() = true;
    let TargetOutcome::Succeeded { detail } = w
        .executor
        .upgrade_host("local", "v0.47.0", None, false)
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
        .upgrade_host("local", "v0.47.0", None, false)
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
        .upgrade_host("local", "v0.47.0", None, false)
        .await;
    assert!(
        matches!(&out, TargetOutcome::Failed { reason, .. } if reason.as_str() == "SW_UPDATE_SIGNER_REVOKED"),
        "{out:?}"
    );
}

#[tokio::test]
async fn a_remote_peer_host_is_sent_host_upgrade_without_a_host_name() {
    let w = world(FakeDispatch::default().with_peer("host-2", "dmn_peer2"));
    let out = w
        .executor
        .upgrade_host("host-2", "v0.47.0", Some(DIGEST), false)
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
        calls[0].route,
        Route::Peer {
            daemon: "dmn_peer2".into()
        }
    );
    assert_eq!(
        calls[0].arguments,
        json!({"target_version": "v0.47.0", "manifest_digest": DIGEST})
    );
    assert!(calls[0].key.len() <= sw_kernel::IntentKey::MAX);
    assert!(w.updater.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_unreachable_peer_defers_and_a_transient_one_retries() {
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
        .upgrade_host("host-2", "v0.47.0", None, false)
        .await;
    assert!(
        matches!(&out, TargetOutcome::DeferredOffline { reason } if reason.contains("unreachable")),
        "{out:?}"
    );
    let out = w
        .executor
        .upgrade_host("host-2", "v0.47.0", None, false)
        .await;
    assert!(
        matches!(&out, TargetOutcome::RetryableError { reason, .. } if reason.as_str() == "SW_DAEMON_BUSY"),
        "{out:?}"
    );
    let out = w
        .executor
        .upgrade_host("host-2", "v0.47.0", None, false)
        .await;
    assert!(
        matches!(&out, TargetOutcome::Failed { reason: r, .. } if *r == reason::SW_CONVERGE_APPROVAL_REQUIRED),
        "{out:?}"
    );
    let keys: BTreeSet<String> = w.dispatch.calls().into_iter().map(|c| c.key).collect();
    assert_eq!(keys.len(), 3, "each attempt gets its own Intent key");
}

#[tokio::test]
async fn an_unknown_host_fails_naming_the_peers_view() {
    let w = world(FakeDispatch::default());
    let out = w
        .executor
        .upgrade_host("ghost", "v0.47.0", None, false)
        .await;
    assert!(
        matches!(&out, TargetOutcome::Failed { reason: r, message } if *r == reason::SW_CONVERGE_TARGET_UNKNOWN && message.contains("peers")),
        "{out:?}"
    );
}

#[tokio::test]
async fn gateways_use_a_pack_gateway_upgrade_when_registered() {
    let w = world(
        FakeDispatch::default()
            .with_peer("gw-1", "dmn_gw1")
            .with_capability(GATEWAY_UPGRADE),
    );
    let out = w
        .executor
        .upgrade_gateway("gw-1", "v0.47.0", Some(DIGEST))
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
    let calls = w.dispatch.calls_to(GATEWAY_UPGRADE);
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].route,
        Route::Peer {
            daemon: "dmn_gw1".into()
        }
    );
    assert_eq!(calls[0].arguments["gateway"], "gw-1");
    assert_eq!(calls[0].arguments["manifest_digest"], DIGEST);

    // Unknown to the peers View, the pack's capability still runs here.
    let out = w
        .executor
        .upgrade_gateway("gw-cloud", "v0.47.0", None)
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
    assert_eq!(w.dispatch.calls_to(GATEWAY_UPGRADE)[1].route, Route::Local);
}

#[tokio::test]
async fn without_a_gateway_capability_a_gateway_converges_through_its_host() {
    let w = world(FakeDispatch::default().with_peer("gw-1", "dmn_gw1"));
    let out = w.executor.upgrade_gateway("gw-1", "v0.47.0", None).await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
    assert_eq!(w.dispatch.calls_to(sw_names::HOST_UPGRADE_V1).len(), 1);

    let out = w.executor.upgrade_gateway("ws-1", "v0.47.0", None).await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
    assert_eq!(w.updater.requests.lock().unwrap().len(), 1);

    let out = w
        .executor
        .upgrade_gateway("gw-unknown", "v0.47.0", None)
        .await;
    assert!(
        matches!(&out, TargetOutcome::Failed { reason: r, .. } if *r == reason::SW_CONVERGE_UNSUPPORTED),
        "{out:?}"
    );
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
        .sync_bundle("acme-core", Some("1.2.0"), Some(DIGEST), None, false)
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
    let local = w.dispatch.calls_to(sw_names::KERNEL_MODULE_UPGRADE_V1);
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].route, Route::Local);
    assert_eq!(
        local[0].arguments,
        json!({"bundle": "acme-core", "action": "upgrade", "version": "1.2.0", "digest": DIGEST})
    );

    let out = w
        .executor
        .sync_bundle("acme-core", Some("1.2.0"), None, Some("host-2"), true)
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
    let remote = w.dispatch.calls_to(sw_names::BUNDLE_SYNC_V1);
    assert_eq!(remote.len(), 1);
    assert_eq!(
        remote[0].route,
        Route::Peer {
            daemon: "dmn_peer2".into()
        }
    );
    assert_eq!(
        remote[0].arguments,
        json!({"bundle": "acme-core", "version": "1.2.0", "dry_run": true}),
        "the peer syncs for itself: no target_host"
    );

    // A local dry run checks the capability is there and changes nothing.
    let before = w.dispatch.calls().len();
    let out = w
        .executor
        .sync_bundle("acme-core", Some("1.2.0"), None, Some("local"), true)
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
    assert_eq!(w.dispatch.calls().len(), before);

    let out = w
        .executor
        .sync_bundle("acme-core", None, None, Some("ghost"), false)
        .await;
    assert!(
        matches!(&out, TargetOutcome::Failed { reason: r, .. } if *r == reason::SW_CONVERGE_TARGET_UNKNOWN),
        "{out:?}"
    );
}

#[tokio::test]
async fn bundle_sync_without_kernel_module_upgrade_fails_unsupported() {
    let w = world(FakeDispatch::default());
    let out = w
        .executor
        .sync_bundle("acme-core", Some("1.2.0"), None, None, false)
        .await;
    assert!(
        matches!(&out, TargetOutcome::Failed { reason: r, .. } if *r == reason::SW_CONVERGE_UNSUPPORTED),
        "{out:?}"
    );
}

fn artifacts(digest: Option<&str>) -> ReleaseArtifacts {
    ReleaseArtifacts {
        manifest_json: r#"{"version":"v0.47.0"}"#.into(),
        manifest_sig: "-----BEGIN SSH SIGNATURE-----".into(),
        guest_binary: PathBuf::from("/h/releases/v0.47.0/linux-amd64/sw-guestd"),
        manifest_digest: digest.map(str::to_owned),
    }
}

#[tokio::test]
async fn sandboxes_upgrade_guestd_from_the_staged_release() {
    let w = world(FakeDispatch::default());
    let out = w.executor.upgrade_sandbox("fc/sb-1", "v0.47.0", None).await;
    assert!(
        matches!(&out, TargetOutcome::Failed { reason: r, .. } if *r == reason::SW_CONVERGE_RELEASE_MISSING),
        "{out:?}"
    );

    *w.releases.staged.lock().unwrap() = Some(artifacts(Some(OTHER)));
    let out = w
        .executor
        .upgrade_sandbox("fc/sb-1", "v0.47.0", Some(DIGEST))
        .await;
    assert!(
        matches!(&out, TargetOutcome::Failed { reason: r, .. } if *r == reason::SW_HOST_UPGRADE_DIGEST_MISMATCH),
        "{out:?}"
    );
    assert!(w.dispatch.calls().is_empty());

    *w.releases.staged.lock().unwrap() = Some(artifacts(Some(DIGEST)));
    let out = w
        .executor
        .upgrade_sandbox("fc/sb-1", "v0.47.0", Some(DIGEST))
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }), "{out:?}");
    let calls = w.dispatch.calls_to(sw_names::GUEST_UPGRADE_V1);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].route, Route::Local);
    assert_eq!(calls[0].arguments["machine"], "fc/sb-1");
    assert_eq!(calls[0].arguments["target_version"], "v0.47.0");
    assert_eq!(
        calls[0].arguments["binary"],
        "/h/releases/v0.47.0/linux-amd64/sw-guestd"
    );
    assert!(calls[0].arguments["manifest_sig"].is_string());
}

#[tokio::test]
async fn rollback_quarantines_and_undoes_only_what_it_applied_here() {
    let w = world(
        FakeDispatch::default()
            .with_peer("host-2", "dmn_peer2")
            .with_capability(sw_names::RELEASE_QUARANTINE_V1),
    );
    // Nothing applied yet: quarantined, but no host is swapped back.
    let r = w
        .executor
        .rollback_target("canary", "local", "v0.47.0")
        .await;
    assert_eq!(r, Ok(()));
    assert_eq!(*w.updater.rollbacks.lock().unwrap(), 0);
    let q = w.quarantines.active("v0.47.0").expect("quarantined");
    assert!(q.reason.contains("canary"), "{}", q.reason);
    let folded = w.dispatch.calls_to(sw_names::RELEASE_QUARANTINE_V1);
    assert_eq!(folded.len(), 1);
    assert_eq!(folded[0].arguments["version"], "v0.47.0");

    // Applied here: rolled back once, and not again.
    let out = w
        .executor
        .upgrade_host("local", "v0.47.0", None, false)
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }));
    assert_eq!(
        w.executor
            .rollback_target("canary", "local", "v0.47.0")
            .await,
        Ok(())
    );
    assert_eq!(*w.updater.rollbacks.lock().unwrap(), 1);
    assert_eq!(
        w.executor
            .rollback_target("canary", "local", "v0.47.0")
            .await,
        Ok(())
    );
    assert_eq!(*w.updater.rollbacks.lock().unwrap(), 1);

    // A peer cannot be rolled back from here: structured detail, release still quarantined.
    let err = w
        .executor
        .rollback_target("hosts_bundles", "host-2", "v0.47.0")
        .await
        .expect_err("a peer cannot roll back remotely");
    assert!(
        err.starts_with(reason::SW_CONVERGE_ROLLBACK_UNSUPPORTED.as_str()),
        "{err}"
    );
    assert!(err.contains("dmn_peer2"), "{err}");

    // Sandboxes roll back inside guest.upgrade.v1 itself.
    assert_eq!(
        w.executor
            .rollback_target("sandboxes", "fc/sb-1", "v0.47.0")
            .await,
        Ok(())
    );
}

#[tokio::test]
async fn bundle_rollback_runs_only_for_a_bundle_upgraded_here() {
    let w = world(FakeDispatch::default().with_capability(sw_names::KERNEL_MODULE_UPGRADE_V1));
    assert_eq!(
        w.executor
            .rollback_target("hosts_bundles", "acme-core", "v0.47.0")
            .await,
        Ok(())
    );
    assert!(
        w.dispatch
            .calls_to(sw_names::KERNEL_MODULE_UPGRADE_V1)
            .is_empty()
    );
    let out = w
        .executor
        .sync_bundle("acme-core", Some("v0.47.0"), None, None, false)
        .await;
    assert!(matches!(out, TargetOutcome::Succeeded { .. }));
    assert_eq!(
        w.executor
            .rollback_target("hosts_bundles", "acme-core", "v0.47.0")
            .await,
        Ok(())
    );
    let calls = w.dispatch.calls_to(sw_names::KERNEL_MODULE_UPGRADE_V1);
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[1].arguments,
        json!({"bundle": "acme-core", "action": "rollback"})
    );
}
