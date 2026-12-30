//! Deterministic lifecycle, revocation, persistence, expiry, and backend-fidelity regression
//! tests for the managed mobile session broker.

use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_kernel_types::EffectFuture;
use tokio::sync::Notify;
use tokio::task::JoinSet;

use super::socket::{SocketIdentity, remove_owned_socket};
use super::tests::{
    FakeBackend, MockGuestRunner, TEST_TIMEOUT, base_clock, base_grant, send_json, temp_sock_dir,
};
use super::{
    DispatchTracker, GuestMobileBackend, MobileSessionGrant, MobileSessionManager,
    MobileToolBackend, ToolBackendError,
};

struct FlakyRevokeBackend {
    fail_revoke: AtomicBool,
    revoke_calls: AtomicUsize,
    revoke_started: Notify,
    revoke_gate: Notify,
    hold_revoke: AtomicBool,
}

impl FlakyRevokeBackend {
    fn new(fail_revoke: bool, hold_revoke: bool) -> Self {
        Self {
            fail_revoke: AtomicBool::new(fail_revoke),
            revoke_calls: AtomicUsize::new(0),
            revoke_started: Notify::new(),
            revoke_gate: Notify::new(),
            hold_revoke: AtomicBool::new(hold_revoke),
        }
    }
}

impl MobileToolBackend for FlakyRevokeBackend {
    fn execute<'a>(
        &'a self,
        _grant: &'a MobileSessionGrant,
        tool: &'a str,
        _request: &'a Value,
        _tracker: Arc<DispatchTracker>,
    ) -> EffectFuture<'a, Result<Value, ToolBackendError>> {
        let tool = tool.to_owned();
        Box::pin(async move { Ok(json!({ "ok": true, "tool": tool })) })
    }

    fn on_revoke<'a>(
        &'a self,
        _grant: &'a MobileSessionGrant,
        _reason: &'a str,
    ) -> EffectFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.revoke_calls.fetch_add(1, Ordering::SeqCst);
            if self.hold_revoke.load(Ordering::SeqCst) {
                self.revoke_started.notify_waiters();
                self.revoke_gate.notified().await;
            }
            if self.fail_revoke.load(Ordering::SeqCst) {
                Err("transient guest revoke failure".into())
            } else {
                Ok(())
            }
        })
    }
}

#[tokio::test]
async fn concurrent_revoke_coalesces_and_failed_revoke_retains_fenced_lease() {
    let dir = temp_sock_dir();
    let mgr = Arc::new(MobileSessionManager::new(base_clock()));
    let backend = Arc::new(FlakyRevokeBackend::new(true, true));
    let h = mgr
        .open_session(dir.path(), base_grant(), backend.clone())
        .unwrap();
    let sid = h.session_id().to_owned();

    let mut revokers = JoinSet::new();
    let m1 = Arc::clone(&mgr);
    let s1 = sid.clone();
    revokers.spawn(async move { m1.revoke_session(&s1, "first").await });
    // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): wait for on_revoke entry
    tokio::time::timeout(TEST_TIMEOUT, backend.revoke_started.notified())
        .await
        .unwrap();

    let m2 = Arc::clone(&mgr);
    let s2 = sid.clone();
    revokers.spawn(async move { m2.revoke_session(&s2, "second").await });
    tokio::task::yield_now().await;
    assert_eq!(
        backend.revoke_calls.load(Ordering::SeqCst),
        1,
        "concurrent revoker must coalesce instead of invoking on_revoke twice"
    );

    backend.revoke_gate.notify_waiters();
    // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): join revokers
    let results = tokio::time::timeout(TEST_TIMEOUT, async {
        let mut out = Vec::new();
        while let Some(res) = revokers.join_next().await {
            out.push(res.unwrap().unwrap());
        }
        out
    })
    .await
    .unwrap();
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|r| r.backend_error.is_some()));
    assert!(results.iter().any(|r| r.already_revoked));

    // Fenced lease must still block reopening the device while in CleanupPending.
    let blocked = mgr
        .open_session(dir.path(), base_grant(), Arc::new(FakeBackend::default()))
        .expect_err("CleanupPending must retain fenced exclusive lease");
    assert!(
        blocked.contains("pending cleanup") || blocked.contains("already holds"),
        "unexpected: {blocked}"
    );

    // Retry succeeds -> releases lease and removes entry.
    backend.hold_revoke.store(false, Ordering::SeqCst);
    backend.fail_revoke.store(false, Ordering::SeqCst);
    let retry = mgr.revoke_session(&sid, "retry").await.unwrap();
    assert!(retry.backend_error.is_none());
    assert_eq!(backend.revoke_calls.load(Ordering::SeqCst), 2);

    let h2 = mgr
        .open_session(dir.path(), base_grant(), Arc::new(FakeBackend::default()))
        .unwrap();
    assert_eq!(h2.fence(), 2);
    h2.shutdown().await.unwrap();
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn drop_without_shutdown_fences_and_cleans_up() {
    let dir = temp_sock_dir();
    let mgr = MobileSessionManager::new(base_clock());
    let backend = Arc::new(FakeBackend::default());
    let h = mgr
        .open_session(dir.path(), base_grant(), backend.clone())
        .unwrap();
    let sock = h.socket_path().to_path_buf();
    assert!(sock.exists());

    drop(h);
    // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): drain drop cleanup
    tokio::time::timeout(TEST_TIMEOUT, mgr.drain_cleanup_tasks())
        .await
        .unwrap();
    assert!(backend.revoke_called.load(Ordering::SeqCst));
    assert!(!sock.exists(), "socket should be removed on drop cleanup");

    let h2 = mgr
        .open_session(dir.path(), base_grant(), Arc::new(FakeBackend::default()))
        .unwrap();
    assert_eq!(h2.fence(), 2);
    h2.shutdown().await.unwrap();
}

#[tokio::test]
async fn durable_fences_persist_and_socket_cleanup_checks_identity() {
    let dir = temp_sock_dir();
    let state_dir = dir.path().join("state");
    let sock_dir = dir.path().join("socks");
    let clock = base_clock();

    let mgr1 = MobileSessionManager::with_state_dir(clock.clone(), state_dir.clone()).unwrap();
    let h1 = mgr1
        .open_session(&sock_dir, base_grant(), Arc::new(FakeBackend::default()))
        .unwrap();
    assert_eq!(h1.fence(), 1);
    h1.shutdown().await.unwrap();
    drop(mgr1);

    let mgr2 = MobileSessionManager::with_state_dir(clock, state_dir).unwrap();
    let h2 = mgr2
        .open_session(&sock_dir, base_grant(), Arc::new(FakeBackend::default()))
        .unwrap();
    assert_eq!(h2.fence(), 2, "fence must survive manager recreation");
    h2.shutdown().await.unwrap();

    // Verify (dev, ino) guard refuses to remove a replaced file at the same path.
    let sentinel = dir.path().join("replaced.sock");
    std::fs::write(&sentinel, b"keep").unwrap();
    let meta = std::fs::symlink_metadata(&sentinel).unwrap();
    let wrong = SocketIdentity {
        dev: meta.dev(),
        ino: meta.ino().wrapping_add(1),
    };
    remove_owned_socket(&sentinel, wrong);
    assert!(sentinel.exists(), "mismatched inode must not be unlinked");
    remove_owned_socket(
        &sentinel,
        SocketIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        },
    );
    assert!(!sentinel.exists(), "matching inode should be removed");
}

#[tokio::test]
async fn mid_execution_expiry_and_post_liveness_expiry_prevent_mutation() {
    let dir = temp_sock_dir();
    let clock = base_clock();
    let mgr = MobileSessionManager::new(clock.clone());
    let backend = Arc::new(FakeBackend::default());
    backend.hold.store(true, Ordering::SeqCst);
    backend.mark_before_hold.store(false, Ordering::SeqCst);
    let h = mgr
        .open_session(dir.path(), base_grant(), backend.clone())
        .unwrap();
    let sock = h.socket_path().to_path_buf();
    let req = json!({
        "op": "tool_call",
        "tool": "tap",
        "device_id": "emu-1",
        "serial": "emulator-5554",
        "boot_id": "boot-1",
        "fence": 1,
        "request": { "x": 10, "y": 20 }
    });
    let mut calls = JoinSet::new();
    calls.spawn(async move { send_json(&sock, &req).await });
    // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): wait for execute
    tokio::time::timeout(TEST_TIMEOUT, backend.started.notified())
        .await
        .unwrap();

    clock.advance(SignedDuration::from_secs(61));
    // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): await expiry reply
    let reply = tokio::time::timeout(TEST_TIMEOUT, calls.join_next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(reply["error_kind"], "SessionRevoked");
    assert_eq!(reply["dispatched"], false);
    h.shutdown().await.unwrap();

    // Post-liveness expiry inside GuestMobileBackend aborts before mutating.
    let clock2 = base_clock();
    let mgr2 = MobileSessionManager::new(clock2.clone());
    let runner = Arc::new(MockGuestRunner::new("boot-1"));
    runner.liveness_hook.lock().unwrap().replace(Box::new({
        let c = clock2.clone();
        move || {
            c.advance(SignedDuration::from_secs(61));
        }
    }));
    let guest_backend = Arc::new(GuestMobileBackend::new(runner.clone()));
    let h2 = mgr2
        .open_session(dir.path(), base_grant(), guest_backend)
        .unwrap();
    let tap_reply = send_json(
        h2.socket_path(),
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
    .await;
    assert_eq!(tap_reply["error_kind"], "SessionRevoked");
    assert_eq!(tap_reply["dispatched"], false);
    assert_eq!(
        runner.recorded().len(),
        1,
        "expired post-liveness must execute zero mutations"
    );
    h2.shutdown().await.unwrap();
}

#[tokio::test]
async fn graceful_shutdown_delivers_ambiguous_dispatch_reply() {
    let dir = temp_sock_dir();
    let mgr = MobileSessionManager::new(base_clock());
    let backend = Arc::new(FakeBackend::default());
    backend.hold.store(true, Ordering::SeqCst);
    backend.mark_before_hold.store(true, Ordering::SeqCst);

    let h = mgr
        .open_session(dir.path(), base_grant(), backend.clone())
        .unwrap();
    let sock = h.socket_path().to_path_buf();
    let req = json!({
        "op": "tool_call",
        "tool": "tap",
        "device_id": "emu-1",
        "serial": "emulator-5554",
        "boot_id": "boot-1",
        "fence": 1,
        "request": { "x": 10, "y": 20 }
    });
    let mut calls = JoinSet::new();
    calls.spawn(async move { send_json(&sock, &req).await });
    // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): wait for dispatch
    tokio::time::timeout(TEST_TIMEOUT, backend.started.notified())
        .await
        .unwrap();

    let summary = h.shutdown().await.unwrap();
    assert_eq!(summary.aborted_in_flight, 1);
    assert!(backend.revoke_called.load(Ordering::SeqCst));

    // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): await reply
    let reply = tokio::time::timeout(TEST_TIMEOUT, calls.join_next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(reply["ok"], false);
    assert_eq!(reply["error_kind"], "AmbiguousDispatch");
    assert_eq!(reply["dispatched"], true);
}

#[tokio::test]
async fn guest_on_revoke_passes_boot_id_and_tolerates_boot_mismatch() {
    let runner = Arc::new(MockGuestRunner::new("boot-1"));
    let backend = GuestMobileBackend::new(runner.clone());
    let grant = base_grant();

    runner.set_boot_id("boot-2");
    let mismatch = backend
        .execute(
            &grant,
            "device_info",
            &json!({}),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap_err();
    assert_eq!(mismatch.error_kind(), "SessionRevoked");
    runner.set_boot_id("boot-1");

    backend.on_revoke(&grant, "done").await.unwrap();
    assert_eq!(
        runner.recorded().last().unwrap().1,
        vec!["/usr/local/bin/sw-android-emu.sh", "revoke", "boot-1"]
    );

    runner.set_revoke_failure(1, "boot changed");
    backend
        .on_revoke(&grant, "boot changed")
        .await
        .expect("boot mismatch on revoke must reconcile cleanly");

    runner.set_revoke_failure(1, "permission denied");
    assert!(backend.on_revoke(&grant, "err").await.is_err());
}

#[tokio::test]
async fn get_logs_app_state_options_and_relative_socket_dir_rejected() {
    let mgr = MobileSessionManager::new(base_clock());
    let rel = Path::new("relative-sock-dir");
    let err = mgr
        .open_session(rel, base_grant(), Arc::new(FakeBackend::default()))
        .expect_err("relative socket_dir must be rejected");
    assert!(err.contains("absolute"), "unexpected: {err}");

    let runner = Arc::new(MockGuestRunner::new("boot-1"));
    let backend = GuestMobileBackend::new(runner.clone());
    let grant = base_grant();

    let unsupported = backend
        .execute(
            &grant,
            "get_logs",
            &json!({ "package": "com.example.app" }),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap_err();
    assert_eq!(unsupported.error_kind(), "ToolUnsupported");

    let unsupported_since = backend
        .execute(
            &grant,
            "get_logs",
            &json!({ "since_ms": 1234 }),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap_err();
    assert_eq!(unsupported_since.error_kind(), "ToolUnsupported");

    backend
        .execute(
            &grant,
            "get_logs",
            &json!({ "buffer": "crash", "lines": 50, "pid": 4242, "tag": "MyApp", "level": "w", "max_bytes": 4096 }),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap();
    let log_argv = runner.recorded().pop().unwrap().1;
    assert_eq!(
        log_argv,
        vec![
            "adb",
            "-s",
            "emulator-5554",
            "logcat",
            "-b",
            "crash",
            "-d",
            "-t",
            "50",
            "--pid=4242",
            "MyApp:W",
            "*:S",
        ]
    );

    let state = backend
        .execute(
            &grant,
            "app_state",
            &json!({ "package": "com.example.app", "include_gfxinfo": false, "include_notifications": false }),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap();
    assert_eq!(state["package"], "com.example.app");
    assert!(state.get("gfxinfo").is_none());
    assert!(state.get("notifications").is_none());
    let calls = runner.recorded();
    assert!(calls.iter().any(|(_, a)| a
        == &vec![
            "adb",
            "-s",
            "emulator-5554",
            "shell",
            "dumpsys",
            "package",
            "com.example.app"
        ]));
    assert!(!calls.iter().any(|(_, a)| a.iter().any(|s| s == "gfxinfo")));
}
