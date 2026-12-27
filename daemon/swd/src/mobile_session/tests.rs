//! Real Tokio Unix-socket tests for managed mobile session policy, framing, and backend calls.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_bundle::network_role::GuestRunner;
use sw_compute::{ManualClock, ProviderError, RunOutput};
use sw_family_network::ConfiguredNetwork;
use sw_kernel_types::EffectFuture;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::Notify;

use super::{
    DispatchTracker, GuestMobileBackend, MobileSessionGrant, MobileSessionManager,
    MobileToolBackend, ToolBackendError,
};

pub(super) const TEST_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) fn base_clock() -> Arc<ManualClock> {
    let ts: Timestamp = "2026-12-27T12:00:00Z".parse().unwrap();
    Arc::new(ManualClock::new(ts))
}

pub(super) fn base_grant() -> MobileSessionGrant {
    MobileSessionGrant {
        device_id: "emu-1".into(),
        serial: "emulator-5554".into(),
        name: "Pixel Test".into(),
        platform: "android".into(),
        boot_id: "boot-1".into(),
        guest: "mob-vm-1".into(),
        target_kind: super::MobileTargetKind::Guest,
        capabilities: vec![
            "observe".into(),
            "control".into(),
            "app_lifecycle".into(),
            "open_action".into(),
        ],
        allowed_packages: vec!["com.example.app".into()],
        allowed_open_prefixes: vec!["https://example.com/".into()],
        ttl: SignedDuration::from_secs(60),
    }
}

pub(super) fn temp_sock_dir() -> tempfile::TempDir {
    tempfile::tempdir_in("/tmp")
        .or_else(|_| tempfile::tempdir())
        .unwrap()
}

pub(super) async fn send_raw(path: &Path, payload: &[u8]) -> Value {
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): Unix socket round-trip
    tokio::time::timeout(TEST_TIMEOUT, async {
        let mut stream = UnixStream::connect(path).await.unwrap();
        stream.write_all(payload).await.unwrap();
        stream.flush().await.unwrap();
        stream.shutdown().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.unwrap();
        assert!(n > 0, "expected non-empty reply");
        serde_json::from_str(&line).unwrap()
    })
    .await
    .expect("socket round-trip timed out")
}

pub(super) async fn send_json(path: &Path, req: &Value) -> Value {
    let mut buf = serde_json::to_vec(req).unwrap();
    buf.push(b'\n');
    send_raw(path, &buf).await
}

#[derive(Default)]
pub(super) struct FakeBackend {
    pub(super) revoke_called: AtomicBool,
    pub(super) started: Notify,
    pub(super) hold: AtomicBool,
    pub(super) mark_before_hold: AtomicBool,
    pub(super) gate: Notify,
}

impl MobileToolBackend for FakeBackend {
    fn execute<'a>(
        &'a self,
        grant: &'a MobileSessionGrant,
        tool: &'a str,
        request: &'a Value,
        tracker: Arc<DispatchTracker>,
    ) -> EffectFuture<'a, Result<Value, ToolBackendError>> {
        let device_id = grant.device_id.clone();
        let tool = tool.to_owned();
        let req = request.clone();
        Box::pin(async move {
            if self.hold.load(Ordering::SeqCst) {
                if self.mark_before_hold.load(Ordering::SeqCst) {
                    tracker.mark_dispatched();
                }
                self.started.notify_waiters();
                self.gate.notified().await;
            }
            Ok(json!({
                "ok": true,
                "device_id": device_id,
                "tool": tool,
                "echo": req,
            }))
        })
    }

    fn on_revoke<'a>(
        &'a self,
        _grant: &'a MobileSessionGrant,
        _reason: &'a str,
    ) -> EffectFuture<'a, Result<(), String>> {
        self.revoke_called.store(true, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }
}

pub(super) type CmdHook = Box<dyn Fn(&[String]) + Send>;

pub(super) struct MockGuestRunner {
    boot_id: Mutex<String>,
    controller: Mutex<Option<String>>,
    calls: Mutex<Vec<(String, Vec<String>)>>,
    revoke_stderr: Mutex<Option<(i32, String)>>,
    notifications: Mutex<String>,
    hang_adb: AtomicBool,
    pub(super) liveness_hook: Mutex<Option<Box<dyn Fn() + Send>>>,
    pub(super) cmd_hook: Mutex<Option<CmdHook>>,
}

impl std::fmt::Debug for MockGuestRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockGuestRunner")
            .field("boot_id", &self.boot_id)
            .field("controller", &self.controller)
            .finish_non_exhaustive()
    }
}

impl MockGuestRunner {
    pub(super) fn new(boot_id: &str) -> Self {
        Self {
            boot_id: Mutex::new(boot_id.to_owned()),
            controller: Mutex::new(Some("agent".to_owned())),
            calls: Mutex::new(Vec::new()),
            revoke_stderr: Mutex::new(None),
            notifications: Mutex::new(String::new()),
            hang_adb: AtomicBool::new(false),
            liveness_hook: Mutex::new(None),
            cmd_hook: Mutex::new(None),
        }
    }

    pub(super) fn set_boot_id(&self, next: &str) {
        *self.boot_id.lock().unwrap() = next.to_owned();
    }

    pub(super) fn set_controller(&self, next: Option<&str>) {
        *self.controller.lock().unwrap() = next.map(str::to_owned);
    }

    pub(super) fn set_revoke_failure(&self, status: i32, stderr: &str) {
        *self.revoke_stderr.lock().unwrap() = Some((status, stderr.to_owned()));
    }

    pub(super) fn set_notifications(&self, body: &str) {
        *self.notifications.lock().unwrap() = body.to_owned();
    }

    pub(super) fn set_hang_adb(&self, hang: bool) {
        self.hang_adb.store(hang, Ordering::SeqCst);
    }

    pub(super) fn recorded(&self) -> Vec<(String, Vec<String>)> {
        self.calls.lock().unwrap().clone()
    }
}

impl GuestRunner for MockGuestRunner {
    fn run_in_guest<'a>(
        &'a self,
        guest: &'a str,
        argv: &'a [String],
    ) -> EffectFuture<'a, Result<RunOutput, ProviderError>> {
        self.calls
            .lock()
            .unwrap()
            .push((guest.to_owned(), argv.to_vec()));
        let boot_id = self.boot_id.lock().unwrap().clone();
        let controller = self.controller.lock().unwrap().clone();
        let notifications = self.notifications.lock().unwrap().clone();
        let hang_adb = self.hang_adb.load(Ordering::SeqCst);
        let cmd = argv.get(1).map(String::as_str).unwrap_or("");
        let is_notif = argv.iter().any(|a| a == "notification");
        let is_adb = argv.first().map(String::as_str) == Some("adb");
        let out = match cmd {
            "liveness" => {
                if let Some(hook) = self.liveness_hook.lock().unwrap().take() {
                    hook();
                }
                let mut body = json!({
                    "serial": "emulator-5554",
                    "boot_id": boot_id,
                    "transport_ok": true,
                    "boot_ok": true,
                    "routes": []
                });
                if let Some(ctrl) = controller {
                    body["controller"] = Value::String(ctrl);
                }
                RunOutput {
                    status: 0,
                    stdout: serde_json::to_vec(&body).unwrap(),
                    stderr: Vec::new(),
                    truncated: false,
                }
            }
            "revoke" => {
                if let Some((status, stderr)) = self.revoke_stderr.lock().unwrap().clone() {
                    RunOutput {
                        status,
                        stdout: Vec::new(),
                        stderr: stderr.into_bytes(),
                        truncated: false,
                    }
                } else {
                    RunOutput {
                        status: 0,
                        stdout: b"{\"routes\":[]}".to_vec(),
                        stderr: Vec::new(),
                        truncated: false,
                    }
                }
            }
            _ => {
                if let Some(hook) = self.cmd_hook.lock().unwrap().as_ref() {
                    hook(argv);
                }
                let stdout = if is_notif && !notifications.is_empty() {
                    notifications.into_bytes()
                } else {
                    b"Events injected: 1\n".to_vec()
                };
                RunOutput {
                    status: 0,
                    stdout,
                    stderr: Vec::new(),
                    truncated: false,
                }
            }
        };
        Box::pin(async move {
            if is_adb && hang_adb {
                std::future::pending::<()>().await;
            }
            Ok(out)
        })
    }
}

#[tokio::test]
async fn exclusive_device_lease_and_monotonic_fence() {
    let dir = temp_sock_dir();
    let mgr = MobileSessionManager::new(base_clock());
    let backend = Arc::new(FakeBackend::default());

    let h1 = mgr
        .open_session(dir.path(), base_grant(), backend.clone())
        .unwrap();
    assert_eq!(h1.fence(), 1);
    let mode = std::fs::metadata(h1.socket_path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    let err = mgr
        .open_session(dir.path(), base_grant(), backend.clone())
        .expect_err("overlapping exclusive lease must fail closed");
    assert!(err.contains("already holds"), "unexpected error: {err}");

    let summary = h1.shutdown().await.unwrap();
    assert_eq!(summary.fence, 1);
    assert!(backend.revoke_called.load(Ordering::SeqCst));

    let h2 = mgr.open_session(dir.path(), base_grant(), backend).unwrap();
    assert_eq!(h2.fence(), 2);
    h2.shutdown().await.unwrap();
}

#[tokio::test]
async fn session_info_and_authorized_tool_call_round_trip() {
    let dir = temp_sock_dir();
    let mgr = MobileSessionManager::new(base_clock());
    let backend = Arc::new(FakeBackend::default());
    let h = mgr.open_session(dir.path(), base_grant(), backend).unwrap();

    let info = send_json(h.socket_path(), &json!({ "op": "session_info" })).await;
    assert_eq!(info["ok"], true);
    assert_eq!(info["device_id"], "emu-1");
    assert_eq!(info["fence"], 1);

    let ok_call = send_json(
        h.socket_path(),
        &json!({
            "op": "tool_call",
            "tool": "launch_app",
            "device_id": "emu-1",
            "serial": "emulator-5554",
            "boot_id": "boot-1",
            "fence": 1,
            "request": { "target": "emu-1", "package": "com.example.app" }
        }),
    )
    .await;
    assert_eq!(ok_call["ok"], true);
    assert_eq!(ok_call["tool"], "launch_app");

    // EOF without trailing newline must be rejected as malformed framing.
    let no_nl = send_raw(h.socket_path(), br#"{"op":"session_info"}"#).await;
    assert_eq!(no_nl["error_kind"], "SessionProtocol");

    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn server_enforces_identity_allowlists_and_nested_steps() {
    let dir = temp_sock_dir();
    let mgr = MobileSessionManager::new(base_clock());
    let backend = Arc::new(FakeBackend::default());
    let mut grant = base_grant();
    grant.capabilities = vec!["app_lifecycle".into(), "open_action".into()];
    let h = mgr.open_session(dir.path(), grant, backend).unwrap();

    let call = |tool: &str, device_id: &str, boot_id: &str, fence: u64, request: Value| {
        json!({
            "op": "tool_call",
            "tool": tool,
            "device_id": device_id,
            "serial": "emulator-5554",
            "boot_id": boot_id,
            "fence": fence,
            "request": request
        })
    };

    assert_eq!(
        send_json(
            h.socket_path(),
            &call(
                "launch_app",
                "emu-1",
                "boot-1",
                99,
                json!({"package": "com.example.app"})
            )
        )
        .await["error_kind"],
        "SessionRevoked"
    );
    assert_eq!(
        send_json(
            h.socket_path(),
            &call(
                "launch_app",
                "emu-1",
                "boot-old",
                1,
                json!({"package": "com.example.app"})
            )
        )
        .await["error_kind"],
        "SessionRevoked"
    );
    assert_eq!(
        send_json(
            h.socket_path(),
            &call(
                "launch_app",
                "emu-2",
                "boot-1",
                1,
                json!({"package": "com.example.app"})
            )
        )
        .await["error_kind"],
        "TargetNotAuthorized"
    );
    assert_eq!(
        send_json(
            h.socket_path(),
            &call("fleet_run", "emu-1", "boot-1", 1, json!({}))
        )
        .await["error_kind"],
        "PolicyBlocked"
    );
    assert_eq!(
        send_json(
            h.socket_path(),
            &call(
                "replay_flow",
                "emu-1",
                "boot-1",
                1,
                json!({"flow_file": "/etc/passwd"})
            )
        )
        .await["error_kind"],
        "PolicyBlocked"
    );
    assert_eq!(
        send_json(
            h.socket_path(),
            &call("device_info", "emu-1", "boot-1", 1, json!({}))
        )
        .await["error_kind"],
        "PolicyBlocked"
    );
    assert_eq!(
        send_json(
            h.socket_path(),
            &call(
                "launch_app",
                "emu-1",
                "boot-1",
                1,
                json!({"package": "com.evil.app"})
            )
        )
        .await["error_kind"],
        "PolicyBlocked"
    );
    assert_eq!(
        send_json(
            h.socket_path(),
            &call(
                "open_url",
                "emu-1",
                "boot-1",
                1,
                json!({"url": "https://evil.example/"})
            )
        )
        .await["error_kind"],
        "PolicyBlocked"
    );
    assert_eq!(
        send_json(
            h.socket_path(),
            &call(
                "run_batch",
                "emu-1",
                "boot-1",
                1,
                json!({"steps_json": "[{\"op\":\"launch\",\"package\":\"com.evil.app\"}]"})
            )
        )
        .await["error_kind"],
        "PolicyBlocked"
    );
    assert_eq!(
        send_json(
            h.socket_path(),
            &call("replay_flow", "emu-1", "boot-1", 1, json!({"flow_json": "{\"version\":1,\"steps\":[{\"op\":\"open\",\"url\":\"https://evil.example/\"}]}"}))
        )
        .await["error_kind"],
        "PolicyBlocked"
    );

    h.shutdown().await.unwrap();

    // Empty allowlists deny all packages and URLs (fail-closed).
    let mut empty_grant = base_grant();
    empty_grant.allowed_packages.clear();
    empty_grant.allowed_open_prefixes.clear();
    let h2 = mgr
        .open_session(dir.path(), empty_grant, Arc::new(FakeBackend::default()))
        .unwrap();
    assert_eq!(
        send_json(
            h2.socket_path(),
            &call(
                "launch_app",
                "emu-1",
                "boot-1",
                2,
                json!({"package": "com.example.app"})
            )
        )
        .await["error_kind"],
        "PolicyBlocked"
    );
    assert_eq!(
        send_json(
            h2.socket_path(),
            &call(
                "open_url",
                "emu-1",
                "boot-1",
                2,
                json!({"url": "https://example.com/"})
            )
        )
        .await["error_kind"],
        "PolicyBlocked"
    );
    h2.shutdown().await.unwrap();
}

#[tokio::test]
async fn dry_run_executes_zero_mutating_guest_commands() {
    let runner = Arc::new(MockGuestRunner::new("boot-1"));
    let backend = GuestMobileBackend::new(runner.clone());
    let grant = base_grant();

    for (tool, req) in [
        (
            "launch_app",
            json!({ "package": "com.example.app", "force_stop": true, "dry_run": true }),
        ),
        (
            "open_url",
            json!({ "url": "https://example.com/path", "dry_run": true }),
        ),
        ("tap", json!({ "x": 42, "y": 99, "dry_run": true })),
    ] {
        let tracker = Arc::new(DispatchTracker::new());
        let reply = backend
            .execute(&grant, tool, &req, tracker.clone())
            .await
            .unwrap();
        assert!(!tracker.is_dispatched());
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["dry_run"], true);
        assert_eq!(reply["dispatched"], false);
        assert_eq!(reply["tool"], tool);
        assert_eq!(reply["serial"], "emulator-5554");
        assert_eq!(reply["boot_id"], "boot-1");
        assert!(
            reply["planned_argv"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
        );
    }

    let recorded = runner.recorded();
    assert_eq!(recorded.len(), 3, "only read-only liveness may run");
    for (_guest, argv) in recorded {
        assert_eq!(argv, vec!["/usr/local/bin/sw-android-emu.sh", "liveness"]);
    }
}

#[tokio::test]
async fn handle_mobile_binding_matches_session_boot_id() {
    let dir = temp_sock_dir();
    let mgr = MobileSessionManager::new(base_clock());
    let h = mgr
        .open_session(dir.path(), base_grant(), Arc::new(FakeBackend::default()))
        .unwrap();

    match h.mobile_binding("mob-inst-1") {
        ConfiguredNetwork::MobileAdbReverse(kind) => {
            assert_eq!(kind.instance, "mob-inst-1");
            assert_eq!(kind.boot_id, "boot-1");
        }
        other => panic!("expected MobileAdbReverse, got {other:?}"),
    }

    h.shutdown().await.unwrap();
}
