//! Track F End-to-End Verification (`W4-04`):
//! `sw-client-core` -> `sw-client-remote` -> `iroh 1.6.0` (`sw-client/1`, `Builder::empty()`,
//! zero Tailscale) -> `sw-federation-iroh` (`IrohCarrier`) -> `ClientDeviceStore` ->
//! `sw_transport::remote_client_app` -> real `sw-core` Kernel.
//!
//! Verifies both Track F Exit Gate criteria:
//! 1. Uncertain-outcome crash/restart & SSE cursor recovery without Tailscale:
//!    an enrolled scoped mobile client subscribes to `/v1/events`, submits a permitted Operation,
//!    loses the HTTP response mid-flight after request submission, simulates hard app termination
//!    ("app kill"), relaunches a brand-new `Core` + `IrohClientBridge` against the same SQLite
//!    file, reconciles the exact same `OperationId` without duplicating execution, resumes the
//!    exact SSE cursor without missing events (including concurrent daemon-side mutations), and
//!    agrees 100% with the daemon's local View and Operation state.
//! 2. Immediate mobile device revocation:
//!    revoking the mobile device in `ClientDeviceStore` while an active `sw-client/1` SSE stream
//!    and API connection are open terminates both immediately (`< 100 ms`) and rejects all
//!    subsequent reconnect attempts through both the existing and a newly created bridge.
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "tests: Track F e2e tests run real sw-core and iroh endpoints on the real clock"
)]

mod common;
#[path = "common/track_f.rs"]
mod track_f;

use std::collections::BTreeSet;
use std::io;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use serde_json::Value;
use sw_client_core::{Core, CoreError, IntentState, Outcome, StreamConnector as _, StreamState};
use sw_client_remote::{APP_ERR_REVOKED, IrohClientBridge, RemoteClientConfig, SecretKey};
use sw_kernel::{OperationState, Terminal, ViewRequest};
use track_f::{
    DropNextPostResponseConnector, MOBILE_NOTE_CAP, MOBILE_NOTES_VIEW, RecordingListener,
    TrackFDaemon, extract_notes, mobile_core_config,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn track_f_uncertain_outcome_app_kill_relaunch_and_sse_cursor_resume_without_tailscale() {
    let daemon = TrackFDaemon::start(401).await;
    let mobile_key = SecretKey::generate();
    let _enrolled = daemon.enroll_mobile(mobile_key.public(), &["default", "work"]);

    let client_dir = tempfile::tempdir().expect("client tempdir");
    let client_db = client_dir.path().join("mobile-client.db");

    // Phase 1: Initial mobile app launch over iroh (zero Tailscale).
    let mut cfg_1 = RemoteClientConfig::loopback(daemon.carrier().addr());
    cfg_1.secret_key = Some(mobile_key.clone());
    let bridge_1 = IrohClientBridge::start_on_current(cfg_1)
        .await
        .expect("start mobile bridge #1");
    let (fault_connector, arm_drop, did_drop) =
        DropNextPostResponseConnector::new(bridge_1.connector());

    let core_1 = Core::with_transport(mobile_core_config(&client_db), None, fault_connector)
        .expect("open mobile Core #1");

    // Verify scoped Context enforcement: unenrolled "personal" context must be refused (403).
    core_1
        .set_context(Some("personal".into()))
        .expect("set personal context");
    let forbidden = core_1
        .view(MOBILE_NOTES_VIEW.into(), None, None, None)
        .expect_err("mobile device must be refused in unenrolled context 'personal'");
    assert!(
        matches!(forbidden, CoreError::Refused { status: 403, .. }),
        "expected 403 Refused for unenrolled context, got {forbidden:?}"
    );

    // Switch to enrolled "work" context and subscribe to /v1/events for the "notes" View.
    core_1
        .set_context(Some("work".into()))
        .expect("set work context");
    let listener_1 = RecordingListener::new();
    let sub_1 = core_1.subscribe(MOBILE_NOTES_VIEW.into(), None, listener_1.clone());
    assert!(
        listener_1.wait_until(Duration::from_secs(5), |s| {
            !s.snapshots.is_empty()
                && s.states
                    .iter()
                    .any(|(_, st)| matches!(st, StreamState::Connected { .. }))
        }),
        "mobile SSE subscription must snapshot and connect over sw-client/1"
    );

    // Submit baseline note-1 normally and confirm SSE delivers its event & advances the cursor.
    let sub_baseline = core_1
        .submit(
            MOBILE_NOTE_CAP.into(),
            r#"{"id":"note-1","text":"baseline-before-drop"}"#.into(),
            Some("mobile-note-1".into()),
        )
        .expect("submit baseline note-1");
    assert_eq!(sub_baseline.outcome, Outcome::Accepted);
    assert!(
        listener_1.wait_until(Duration::from_secs(5), |s| {
            s.frames.iter().any(|f| f.id.is_some())
        }),
        "SSE must deliver note-1 journal frame over sw-client/1"
    );
    let saved_cursor = sub_1
        .cursor()
        .expect("SSE subscription must record live cursor before drop");
    sub_1.cancel();
    drop(sub_1);

    // Arm the mid-flight response drop and submit permitted Operation note-2!
    arm_drop.store(true, Ordering::SeqCst);
    let uncertain = core_1
        .submit(
            MOBILE_NOTE_CAP.into(),
            r#"{"id":"note-2","text":"uncertain-in-flight"}"#.into(),
            Some("mobile-note-2".into()),
        )
        .expect("submit note-2");
    assert!(
        did_drop.load(Ordering::SeqCst),
        "fault injector must have dropped the real POST /v1/intents response"
    );
    assert_eq!(uncertain.outcome, Outcome::UnknownAcceptance);
    assert_eq!(uncertain.intent.state, IntentState::Sent);
    assert!(uncertain.operation.is_none());

    // ast-grep-ignore: no-real-time-in-test-files -- ok(time): bounds driver thread settlement after real QUIC submission
    let settled_deadline = Instant::now() + Duration::from_secs(5);
    // ast-grep-ignore: no-real-time-in-test-files -- ok(time): checks driver settlement deadline
    while daemon.exec_count.load(Ordering::SeqCst) < 2 && Instant::now() < settled_deadline {
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): yields 10 ms while background driver thread commits
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(daemon.exec_count.load(Ordering::SeqCst), 2);

    // Phase 2: Hard mobile app kill + concurrent Desktop/CLI mutation while mobile is offline.
    drop(core_1);
    bridge_1.shutdown().await;

    let note_3_op_id = daemon
        .submit_local_note(
            "desktop-note-3",
            "note-3",
            "from-desktop-while-killed",
            "work",
        )
        .await;
    assert_eq!(daemon.exec_count.load(Ordering::SeqCst), 3);

    // Phase 3: Relaunch brand-new mobile Core + IrohClientBridge against same SQLite DB.
    let mut cfg_2 = RemoteClientConfig::loopback(daemon.carrier().addr());
    cfg_2.secret_key = Some(mobile_key);
    let bridge_2 = IrohClientBridge::start_on_current(cfg_2)
        .await
        .expect("start relaunched mobile bridge #2");
    let core_2 = Core::with_transport(mobile_core_config(&client_db), None, bridge_2.connector())
        .expect("reopen mobile Core #2 against persisted SQLite DB");
    core_2
        .set_context(Some("work".into()))
        .expect("set work context on relaunched Core");

    let before_reconcile = core_2
        .intents()
        .expect("read persisted intents")
        .into_iter()
        .find(|r| r.key == "mobile-note-2")
        .expect("mobile-note-2 persisted across app kill");
    assert_eq!(before_reconcile.state, IntentState::Sent);
    assert!(before_reconcile.operation.is_none());

    // Reconcile recovers exact OperationId/outcome without duplicating execution.
    let reconciled = core_2.reconcile().expect("reconcile after relaunch");
    let rec = reconciled
        .into_iter()
        .find(|r| r.intent.key == "mobile-note-2")
        .expect("reconcile must resolve mobile-note-2");
    assert_eq!(rec.outcome, Outcome::Accepted);
    assert_eq!(rec.intent.state, IntentState::Settled);
    let recovered_op_id = rec
        .intent
        .operation
        .clone()
        .expect("recovered OperationId must be populated");

    // Re-submitting the same Intent key returns the exact same OperationId without re-running.
    let idempotent_retry = core_2
        .submit(
            MOBILE_NOTE_CAP.into(),
            r#"{"id":"note-2","text":"uncertain-in-flight"}"#.into(),
            Some("mobile-note-2".into()),
        )
        .expect("idempotent retry of mobile-note-2");
    assert_eq!(idempotent_retry.outcome, Outcome::Accepted);
    assert!(!idempotent_retry.new_operation);
    assert_eq!(
        idempotent_retry.operation.as_ref().map(|o| o.id.as_str()),
        Some(recovered_op_id.as_str())
    );
    assert_eq!(
        daemon.exec_count.load(Ordering::SeqCst),
        3,
        "reconcile + retry MUST NOT duplicate Operation execution"
    );

    // Resume SSE subscription from `saved_cursor` without missing any events!
    let listener_2 = RecordingListener::new();
    let sub_2 = core_2.subscribe(
        MOBILE_NOTES_VIEW.into(),
        Some(saved_cursor.clone()),
        listener_2.clone(),
    );
    assert!(
        listener_2.wait_until(Duration::from_secs(5), |s| {
            let connected_at_cursor = s.states.iter().any(|(_, st)| {
                matches!(st, StreamState::Connected { after: Some(c) } if c == &saved_cursor)
            });
            let saw_note_2 = s.frames.iter().any(|f| f.data.contains(&recovered_op_id));
            let saw_note_3 = s.frames.iter().any(|f| f.data.contains(&note_3_op_id));
            connected_at_cursor && saw_note_2 && saw_note_3
        }),
        "resumed SSE subscription must connect at saved_cursor and replay both note-2 and note-3"
    );
    assert_ne!(sub_2.cursor().as_deref(), Some(saved_cursor.as_str()));
    sub_2.cancel();
    drop(sub_2);

    // Verify 100% agreement between mobile View/Operation state and daemon-local state.
    let mobile_view = core_2
        .view(MOBILE_NOTES_VIEW.into(), None, None, None)
        .expect("mobile notes View");
    let mobile_view_json: Value =
        serde_json::from_str(&mobile_view.body).expect("valid mobile View JSON");
    let mobile_notes = extract_notes(mobile_view_json["rows"].as_array().expect("mobile rows"));
    let expected_notes: BTreeSet<(String, String)> = BTreeSet::from([
        ("note-1".into(), "baseline-before-drop".into()),
        ("note-2".into(), "uncertain-in-flight".into()),
        ("note-3".into(), "from-desktop-while-killed".into()),
    ]);
    assert_eq!(mobile_notes, expected_notes);

    let local_view = daemon
        .daemon
        .view(ViewRequest {
            view: MOBILE_NOTES_VIEW.into(),
            operation: None,
            budget: sw_kernel::Budget {
                rows: None,
                bytes: None,
            },
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: "work".parse().expect("valid context"),
        })
        .await
        .expect("local daemon notes View");
    assert_eq!(
        mobile_notes,
        extract_notes(&local_view.rows),
        "mobile View rows must agree 100% with local daemon View rows"
    );

    let mobile_op = core_2
        .operation(recovered_op_id.clone())
        .expect("mobile Operation read");
    let local_op = daemon
        .daemon
        .operation(recovered_op_id.parse().expect("valid op id"))
        .await
        .expect("local daemon Operation read")
        .expect("operation exists locally");
    assert_eq!(mobile_op.id, local_op.record.id.to_string());
    assert!(mobile_op.terminal);
    assert_eq!(
        local_op.record.state,
        OperationState::Settled(Terminal::Succeeded)
    );

    drop(core_2);
    bridge_2.shutdown().await;
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn track_f_immediate_mobile_device_revocation_kills_active_sse_and_blocks_reconnect() {
    let daemon = TrackFDaemon::start(402).await;
    let mobile_key = SecretKey::generate();
    let device = daemon.enroll_mobile(mobile_key.public(), &["default", "work"]);

    let client_dir = tempfile::tempdir().expect("client tempdir");
    let client_db = client_dir.path().join("mobile-revoke.db");

    let mut cfg = RemoteClientConfig::loopback(daemon.carrier().addr());
    cfg.secret_key = Some(mobile_key.clone());
    let bridge = IrohClientBridge::start_on_current(cfg)
        .await
        .expect("start mobile bridge");

    let core = Core::with_transport(mobile_core_config(&client_db), None, bridge.connector())
        .expect("open mobile Core");
    core.set_context(Some("work".into()))
        .expect("set work context");

    let listener = RecordingListener::new();
    let sub = core.subscribe(MOBILE_NOTES_VIEW.into(), None, listener.clone());
    assert!(
        listener.wait_until(Duration::from_secs(5), |s| {
            s.states
                .iter()
                .any(|(_, st)| matches!(st, StreamState::Connected { .. }))
        }),
        "SSE stream must connect before revocation"
    );
    let view_before = core
        .view(MOBILE_NOTES_VIEW.into(), None, None, None)
        .expect("unary View read must succeed before revocation");
    assert!(!view_before.cached);

    let live_conn = bridge
        .connection(Duration::from_secs(5))
        .await
        .expect("live sw-client/1 connection");

    // Revoke the mobile device in ClientDeviceStore while active SSE & API streams are open.
    // ast-grep-ignore: no-real-time-in-test-files -- ok(time): asserts real QUIC revocation latency < 100 ms
    let revoked_at = Instant::now();
    let revoked = daemon
        .client_devices
        .revoke(&device.device_id)
        .expect("revoke mobile device");
    assert!(revoked.revoked_at.is_some());

    // 1. Underlying sw-client/1 QUIC connection closes with APP_ERR_REVOKED in < 100ms.
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): active QUIC close frame within 100 ms
    let close_reason = tokio::time::timeout(Duration::from_millis(100), live_conn.closed())
        .await
        .expect("sw-client/1 connection must close within < 100ms on revocation");
    let conn_elapsed = revoked_at.elapsed();
    assert!(
        conn_elapsed < Duration::from_millis(100),
        "QUIC connection close took {conn_elapsed:?}, must be < 100ms"
    );
    assert!(
        matches!(
            close_reason,
            iroh::endpoint::ConnectionError::ApplicationClosed(ref app)
                if app.error_code == APP_ERR_REVOKED
        ),
        "expected ApplicationClosed(APP_ERR_REVOKED), got {close_reason:?}"
    );

    // 2. Active sw-client-core SSE stream terminates out of Connected within < 100ms.
    let saw_drop = listener.wait_until(Duration::from_millis(100), |s| {
        s.states.iter().any(|(ts, st)| {
            *ts >= revoked_at
                && matches!(
                    st,
                    StreamState::Reconnecting { .. } | StreamState::Ended { .. }
                )
        })
    });
    assert!(
        saw_drop,
        "active SSE stream through sw-client-remote must terminate within < 100ms of revocation"
    );
    sub.cancel();
    drop(sub);

    // 3. Subsequent unary API calls & connector dials on the existing bridge are rejected.
    let probe_err = core
        .probe()
        .expect_err("API probe after revocation must fail");
    assert!(
        matches!(
            probe_err,
            CoreError::Unreachable { .. } | CoreError::Refused { .. }
        ),
        "expected Unreachable or Refused after revocation, got {probe_err:?}"
    );
    assert!(bridge.is_revoked());
    let dial_err = match bridge.connector().connect(Duration::from_secs(2)) {
        Ok(_) => panic!("revoked bridge must reject new stream dials"),
        Err(err) => err,
    };
    assert_eq!(dial_err.kind(), io::ErrorKind::PermissionDenied);

    // 4. Even a brand-new bridge/Core using the same revoked mobile SecretKey is rejected.
    let mut fresh_cfg = RemoteClientConfig::loopback(daemon.carrier().addr());
    fresh_cfg.secret_key = Some(mobile_key);
    let fresh_bridge = IrohClientBridge::start_on_current(fresh_cfg)
        .await
        .expect("start fresh bridge with revoked key");
    let fresh_db = client_dir.path().join("mobile-revoke-fresh.db");
    let fresh_core = Core::with_transport(
        mobile_core_config(&fresh_db),
        None,
        fresh_bridge.connector(),
    )
    .expect("open fresh Core");
    let reconnect_err = fresh_core
        .probe()
        .expect_err("reconnecting with a revoked mobile key must be rejected by swd");
    assert!(
        matches!(
            reconnect_err,
            CoreError::Unreachable { .. } | CoreError::Refused { status: 403, .. }
        ),
        "revoked reconnect must fail with Unreachable or 403 Refused, got {reconnect_err:?}"
    );

    drop(fresh_core);
    fresh_bridge.shutdown().await;
    drop(core);
    bridge.shutdown().await;
    daemon.shutdown().await;
}
