//! Integration and regression tests for the local HTTP router, human takeover enforcement,
//! per-command mutation checks, cancellation-safe shutdown, bounded `on_revoke` timeouts,
//! cross-manager durable fencing/pending cleanups, and read-tool parameter fidelity.

use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_kernel::Principal;
use sw_kernel_types::EffectFuture;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Notify;
use tokio::task::JoinSet;

use super::http;
use super::tests::{
    FakeBackend, MockGuestRunner, TEST_TIMEOUT, base_clock, base_grant, send_json, temp_sock_dir,
};
use super::{
    DispatchTracker, GuestMobileBackend, MobileSessionGrant, MobileSessionManager,
    MobileToolBackend, ToolBackendError,
};

struct HangingRevokeBackend {
    started: Notify,
    revoke_started: Notify,
    mark_dispatched: AtomicBool,
}

impl HangingRevokeBackend {
    fn new(mark_dispatched: bool) -> Self {
        Self {
            started: Notify::new(),
            revoke_started: Notify::new(),
            mark_dispatched: AtomicBool::new(mark_dispatched),
        }
    }
}

impl MobileToolBackend for HangingRevokeBackend {
    fn execute<'a>(
        &'a self,
        _grant: &'a MobileSessionGrant,
        _tool: &'a str,
        _request: &'a Value,
        tracker: Arc<DispatchTracker>,
    ) -> EffectFuture<'a, Result<Value, ToolBackendError>> {
        Box::pin(async move {
            if self.mark_dispatched.load(Ordering::SeqCst) {
                tracker.mark_dispatched();
            }
            self.started.notify_waiters();
            std::future::pending::<()>().await;
            unreachable!()
        })
    }

    fn on_revoke<'a>(
        &'a self,
        _grant: &'a MobileSessionGrant,
        _reason: &'a str,
    ) -> EffectFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.revoke_started.notify_waiters();
            std::future::pending::<()>().await;
            unreachable!()
        })
    }
}

async fn http_unix_call(
    sock: &Path,
    method: Method,
    uri: &str,
    body: Option<Value>,
    include_api_header: bool,
) -> (StatusCode, Value) {
    let stream = UnixStream::connect(sock).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    let mut conn_set = JoinSet::new();
    conn_set.spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder().method(method).uri(uri);
    if include_api_header {
        builder = builder.header(sw_transport::guard::API_HEADER, "1");
    }
    let payload = match body {
        Some(v) => {
            builder = builder.header("content-type", "application/json");
            serde_json::to_vec(&v).unwrap()
        }
        None => Vec::new(),
    };
    let req = builder.body(Full::new(Bytes::from(payload))).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    drop(sender);
    conn_set.abort_all();
    while conn_set.join_next().await.is_some() {}
    (status, json)
}

#[tokio::test]
async fn http_router_end_to_end_session_lifecycle_and_shutdown_all() {
    let dir = temp_sock_dir();
    let state_dir = dir.path().join("state");
    let sock_dir = dir.path().join("mob");
    let api_sock = dir.path().join("api.sock");
    let mgr = Arc::new(MobileSessionManager::with_state_dir(base_clock(), state_dir).unwrap());
    let runner = Arc::new(MockGuestRunner::new("boot-1"));
    let owner = sw_transport::Owner {
        uid: std::fs::metadata(dir.path()).unwrap().uid(),
        principal: Principal::Person("dev@local".into()),
    };
    let router = http::router(Arc::clone(&mgr), Some(runner), sock_dir, owner);
    let listener = UnixListener::bind(&api_sock).unwrap();
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let mut server_set = JoinSet::new();
    server_set.spawn(async move {
        let _ = sw_transport::serve(listener, router, async move {
            let _ = stop_rx.wait_for(|&s| s).await;
        })
        .await;
    });

    // Missing X-Sw-API header must fail closed.
    let (unauth, _) =
        http_unix_call(&api_sock, Method::GET, "/v1/mobile/sessions", None, false).await;
    assert_eq!(unauth, StatusCode::FORBIDDEN);

    // Invalid grant -> 400.
    let (bad, _) = http_unix_call(
        &api_sock,
        Method::POST,
        "/v1/mobile/sessions",
        Some(json!({
            "device_id": "-bad",
            "serial": "emulator-5554",
            "boot_id": "boot-1",
            "guest": "mob-vm-1",
            "ttl_seconds": 60
        })),
        true,
    )
    .await;
    assert_eq!(bad, StatusCode::BAD_REQUEST);

    // Open -> 201 and live session_info on returned Unix socket.
    let open_body = json!({
        "device_id": "emu-1",
        "serial": "emulator-5554",
        "boot_id": "boot-1",
        "guest": "mob-vm-1",
        "capabilities": ["observe", "control"],
        "ttl_seconds": 60
    });
    let (created, opened) = http_unix_call(
        &api_sock,
        Method::POST,
        "/v1/mobile/sessions",
        Some(open_body.clone()),
        true,
    )
    .await;
    assert_eq!(created, StatusCode::CREATED);
    let sid = opened["session_id"].as_str().unwrap().to_owned();
    let mob_sock = Path::new(opened["socket_path"].as_str().unwrap()).to_path_buf();
    assert_eq!(opened["fence"], 1);
    let info = send_json(&mob_sock, &json!({ "op": "session_info" })).await;
    assert_eq!(info["ok"], true);
    assert_eq!(info["device_id"], "emu-1");

    // Overlapping device -> 409 Conflict.
    let (conflict, _) = http_unix_call(
        &api_sock,
        Method::POST,
        "/v1/mobile/sessions",
        Some(open_body.clone()),
        true,
    )
    .await;
    assert_eq!(conflict, StatusCode::CONFLICT);

    // List sessions reports active session and durable fence count.
    let (ok, list) =
        http_unix_call(&api_sock, Method::GET, "/v1/mobile/sessions", None, true).await;
    assert_eq!(ok, StatusCode::OK);
    assert_eq!(list["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(list["total_fences"], 1);

    // Revoke -> releases lease and removes owned socket.
    let (rev_status, rev) = http_unix_call(
        &api_sock,
        Method::POST,
        &format!("/v1/mobile/sessions/{sid}/revoke"),
        Some(json!({ "reason": "done" })),
        true,
    )
    .await;
    assert_eq!(rev_status, StatusCode::OK);
    assert_eq!(rev["revoked"], true);
    assert_eq!(rev["cleanup_ok"], true);
    assert_eq!(rev["lease_released"], true);
    assert!(!mob_sock.exists());

    // Open a second session and verify shutdown_all drains and removes its socket.
    let (created2, opened2) = http_unix_call(
        &api_sock,
        Method::POST,
        "/v1/mobile/sessions",
        Some(open_body),
        true,
    )
    .await;
    assert_eq!(created2, StatusCode::CREATED);
    assert_eq!(opened2["fence"], 2);
    let mob_sock2 = Path::new(opened2["socket_path"].as_str().unwrap()).to_path_buf();
    mgr.shutdown_all().await;
    assert!(!mob_sock2.exists());

    let _ = stop_tx.send(true);
    while server_set.join_next().await.is_some() {}
}

#[tokio::test]
async fn http_router_returns_503_without_guest_runner() {
    let dir = temp_sock_dir();
    let api_sock = dir.path().join("api-norunner.sock");
    let mgr = Arc::new(MobileSessionManager::new(base_clock()));
    let owner = sw_transport::Owner {
        uid: std::fs::metadata(dir.path()).unwrap().uid(),
        principal: Principal::Person("dev@local".into()),
    };
    let router = http::router(mgr, None, dir.path().join("mob"), owner);
    let listener = UnixListener::bind(&api_sock).unwrap();
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let mut server_set = JoinSet::new();
    server_set.spawn(async move {
        let _ = sw_transport::serve(listener, router, async move {
            let _ = stop_rx.wait_for(|&s| s).await;
        })
        .await;
    });
    let (status, _) = http_unix_call(
        &api_sock,
        Method::POST,
        "/v1/mobile/sessions",
        Some(json!({
            "device_id": "emu-1",
            "serial": "emulator-5554",
            "boot_id": "boot-1",
            "guest": "mob-vm-1"
        })),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let _ = stop_tx.send(true);
    while server_set.join_next().await.is_some() {}
}

#[tokio::test]
async fn human_takeover_blocks_mutations_but_allows_device_info() {
    let dir = temp_sock_dir();
    let mgr = MobileSessionManager::new(base_clock());
    let runner = Arc::new(MockGuestRunner::new("boot-1"));
    runner.set_controller(Some("human"));
    let h = mgr
        .open_session(
            dir.path(),
            base_grant(),
            Arc::new(GuestMobileBackend::new(runner.clone())),
        )
        .unwrap();

    for (tool, req) in [
        ("tap", json!({ "x": 10, "y": 20 })),
        ("launch_app", json!({ "package": "com.example.app" })),
        ("open_url", json!({ "url": "https://example.com/a" })),
    ] {
        let reply = send_json(
            h.socket_path(),
            &json!({
                "op": "tool_call",
                "tool": tool,
                "device_id": "emu-1",
                "serial": "emulator-5554",
                "boot_id": "boot-1",
                "fence": 1,
                "request": req
            }),
        )
        .await;
        assert_eq!(reply["error_kind"], "SessionRevoked");
        assert_eq!(reply["dispatched"], false);
    }
    assert!(
        runner
            .recorded()
            .iter()
            .all(|(_, argv)| argv.get(1).map(String::as_str) == Some("liveness")),
        "human takeover must prevent any mutating ADB command"
    );

    let info = send_json(
        h.socket_path(),
        &json!({
            "op": "tool_call",
            "tool": "device_info",
            "device_id": "emu-1",
            "serial": "emulator-5554",
            "boot_id": "boot-1",
            "fence": 1,
            "request": {}
        }),
    )
    .await;
    assert_eq!(info["ok"], true);
    assert_eq!(info["controller"], "human");
    assert_eq!(info["liveness"]["controller"], "human");
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn launch_app_rechecks_expiry_between_force_stop_and_monkey() {
    let dir = temp_sock_dir();
    let clock = base_clock();
    let mgr = MobileSessionManager::new(clock.clone());
    let runner = Arc::new(MockGuestRunner::new("boot-1"));
    runner.cmd_hook.lock().unwrap().replace(Box::new({
        let c = clock.clone();
        move |argv| {
            if argv.iter().any(|a| a == "force-stop") {
                c.advance(SignedDuration::from_secs(61));
            }
        }
    }));
    let h = mgr
        .open_session(
            dir.path(),
            base_grant(),
            Arc::new(GuestMobileBackend::new(runner.clone())),
        )
        .unwrap();
    let reply = send_json(
        h.socket_path(),
        &json!({
            "op": "tool_call",
            "tool": "launch_app",
            "device_id": "emu-1",
            "serial": "emulator-5554",
            "boot_id": "boot-1",
            "fence": 1,
            "request": { "package": "com.example.app", "force_stop": true }
        }),
    )
    .await;
    assert_eq!(reply["error_kind"], "AmbiguousDispatch");
    assert_eq!(reply["dispatched"], true);
    let recorded = runner.recorded();
    assert!(
        recorded
            .iter()
            .any(|(_, a)| a.iter().any(|s| s == "force-stop"))
    );
    assert!(
        !recorded
            .iter()
            .any(|(_, a)| a.iter().any(|s| s == "monkey")),
        "monkey must never be submitted after lease expiry"
    );
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn cancelled_shutdown_and_hanging_on_revoke_are_safe() {
    // (a) Cancelled shutdown() future still triggers Drop fallback fencing/cleanup.
    let dir = temp_sock_dir();
    let state_dir = dir.path().join("state-a");
    let sock_dir = dir.path().join("sock-a");
    let mgr = MobileSessionManager::with_state_dir(base_clock(), state_dir.clone()).unwrap();
    mgr.set_revoke_timeout(Duration::from_millis(50));
    let backend = Arc::new(HangingRevokeBackend::new(false));
    let h = mgr
        .open_session(&sock_dir, base_grant(), backend.clone())
        .unwrap();
    let sock = h.socket_path().to_path_buf();
    {
        let fut = h.shutdown();
        tokio::pin!(fut);
        tokio::select! {
            _ = &mut fut => panic!("hanging on_revoke should not complete immediately"),
            _ = backend.revoke_started.notified() => {}
        }
    }
    // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): drain drop cleanup
    tokio::time::timeout(TEST_TIMEOUT, mgr.drain_cleanup_tasks())
        .await
        .unwrap();
    assert!(
        !sock.exists(),
        "Drop fallback must still unlink owned socket"
    );
    let err = mgr
        .open_session(&sock_dir, base_grant(), Arc::new(FakeBackend::default()))
        .expect_err("CleanupPending must block reopen");
    assert!(err.contains("already holds") || err.contains("pending cleanup"));

    // (b) Hanging on_revoke times out cleanly, drains listener, emits AmbiguousDispatch,
    // removes owned socket, and retains fenced lease in CleanupPending.
    let mgr2 = MobileSessionManager::new(base_clock());
    mgr2.set_revoke_timeout(Duration::from_millis(50));
    let backend2 = Arc::new(HangingRevokeBackend::new(true));
    let h2 = mgr2
        .open_session(&sock_dir, base_grant(), backend2.clone())
        .unwrap();
    let sock2 = h2.socket_path().to_path_buf();
    let mut call_set = JoinSet::new();
    let call_sock = sock2.clone();
    call_set.spawn(async move {
        send_json(
            &call_sock,
            &json!({
                "op": "tool_call",
                "tool": "tap",
                "device_id": "emu-1",
                "serial": "emulator-5554",
                "boot_id": "boot-1",
                "fence": 1,
                "request": { "x": 1, "y": 2 }
            }),
        )
        .await
    });
    // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): wait for dispatch
    tokio::time::timeout(TEST_TIMEOUT, backend2.started.notified())
        .await
        .unwrap();
    // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): shutdown must not hang
    let summary = tokio::time::timeout(TEST_TIMEOUT, h2.shutdown())
        .await
        .unwrap()
        .unwrap();
    assert!(
        summary
            .backend_error
            .as_deref()
            .is_some_and(|e| e.contains("timed out"))
    );
    assert!(
        !sock2.exists(),
        "socket must be removed even on revoke timeout"
    );
    // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): await AmbiguousDispatch
    let reply = tokio::time::timeout(TEST_TIMEOUT, call_set.join_next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(reply["error_kind"], "AmbiguousDispatch");
    assert_eq!(reply["dispatched"], true);
    assert!(
        mgr2.open_session(&sock_dir, base_grant(), Arc::new(FakeBackend::default()))
            .is_err()
    );
}

#[tokio::test]
async fn shared_state_dir_allocates_unique_fences_and_persists_pending_cleanup() {
    let dir = temp_sock_dir();
    let state_dir = dir.path().join("shared-state");
    let sock_dir = dir.path().join("socks");
    let clock = base_clock();

    let mgr_a = MobileSessionManager::with_state_dir(clock.clone(), state_dir.clone()).unwrap();
    let mgr_b = MobileSessionManager::with_state_dir(clock.clone(), state_dir.clone()).unwrap();
    let ha = mgr_a
        .open_session(&sock_dir, base_grant(), Arc::new(FakeBackend::default()))
        .unwrap();
    assert_eq!(ha.fence(), 1);
    let overlap_err = mgr_b
        .open_session(&sock_dir, base_grant(), Arc::new(FakeBackend::default()))
        .expect_err("second manager must refuse overlapping active holder");
    assert!(
        overlap_err.contains("already holds"),
        "unexpected: {overlap_err}"
    );
    ha.shutdown().await.unwrap();

    let hb = mgr_b
        .open_session(&sock_dir, base_grant(), Arc::new(FakeBackend::default()))
        .unwrap();
    assert_eq!(
        hb.fence(),
        2,
        "second manager must reload fence under flock"
    );
    hb.shutdown().await.unwrap();

    // Simulate failed revoke leaving device in durable pending_cleanups across restart.
    let mgr_c = MobileSessionManager::with_state_dir(clock.clone(), state_dir.clone()).unwrap();
    mgr_c.set_revoke_timeout(Duration::from_millis(30));
    let hc = mgr_c
        .open_session(
            &sock_dir,
            base_grant(),
            Arc::new(HangingRevokeBackend::new(false)),
        )
        .unwrap();
    let res = hc.shutdown().await.unwrap();
    assert!(res.backend_error.is_some());
    drop(mgr_c);

    let mgr_restarted = MobileSessionManager::with_state_dir(clock, state_dir).unwrap();
    let err = mgr_restarted
        .open_session(&sock_dir, base_grant(), Arc::new(FakeBackend::default()))
        .expect_err("restarted manager must refuse device with pending cleanup");
    assert!(err.contains("pending cleanup"), "unexpected: {err}");

    let reconcile_runner = Arc::new(MockGuestRunner::new("boot-1"));
    let reconciled = mgr_restarted
        .reconcile_pending_device(
            "emu-1",
            Arc::new(GuestMobileBackend::new(reconcile_runner.clone())),
        )
        .await
        .unwrap();
    assert!(reconciled);
    let rcalls = reconcile_runner.recorded();
    assert_eq!(rcalls.len(), 1);
    assert_eq!(rcalls[0].0, "mob-vm-1");
    assert_eq!(rcalls[0].1[1], "revoke");
    assert_eq!(rcalls[0].1[2], "boot-1");

    let h_after = mgr_restarted
        .open_session(&sock_dir, base_grant(), Arc::new(FakeBackend::default()))
        .unwrap();
    assert_eq!(h_after.fence(), 4);
    h_after.shutdown().await.unwrap();
}

#[tokio::test]
async fn app_state_filters_notifications_and_honours_timeout_ms() {
    let runner = Arc::new(MockGuestRunner::new("boot-1"));
    runner.set_notifications(concat!(
        "Current Notification Manager state:\n",
        "  NotificationRecord(0x1: pkg=com.other.app user=UserHandle{0} key=0|com.other.app|1)\n",
        "    ticker=other secret mentions com.example.app\n",
        "  NotificationRecord(0x2: pkg=com.example.app.evil user=UserHandle{0} key=0|com.example.app.evil|1)\n",
        "    ticker=prefix spoof\n",
        "  NotificationRecord(0x3: pkg=com.example.app user=UserHandle{0} key=0|com.example.app|9)\n",
        "    ticker=target alert\n",
    ));
    let backend = GuestMobileBackend::new(runner.clone());
    let state = backend
        .execute(
            &base_grant(),
            "app_state",
            &json!({ "package": "com.example.app", "include_gfxinfo": false, "include_notifications": true }),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap();
    let notifs = state["notifications"].as_str().unwrap();
    assert!(notifs.contains("target alert"), "missing target: {notifs}");
    assert!(
        !notifs.contains("other secret"),
        "leaked other app: {notifs}"
    );
    assert!(
        !notifs.contains("prefix spoof"),
        "leaked prefix match: {notifs}"
    );

    runner.set_hang_adb(true);
    let log_err = backend
        .execute(
            &base_grant(),
            "get_logs",
            &json!({ "timeout_ms": 500 }),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap_err();
    assert!(
        log_err.message().contains("timed out"),
        "unexpected: {log_err:?}"
    );

    let state_err = backend
        .execute(
            &base_grant(),
            "app_state",
            &json!({ "timeout_ms": 500, "include_gfxinfo": false, "include_notifications": false }),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap_err();
    assert!(
        state_err.message().contains("timed out"),
        "unexpected: {state_err:?}"
    );
}
