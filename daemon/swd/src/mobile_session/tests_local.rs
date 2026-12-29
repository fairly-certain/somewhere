//! Unit and HTTP integration tests for `MobileTargetKind::Local` (`LocalAdbBackend`,
//! serial validation, Section 4.1 physical-device isolation policy, and local revoke semantics).

use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::RunOutput;
use sw_kernel::Principal;
use sw_kernel_types::EffectFuture;
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinSet;

use super::http;
use super::local_backend::{
    LocalAdbBackend, LocalAdbRunner, check_local_isolation, is_local_emulator_serial,
    validate_local_serial,
};
use super::tests::{base_clock, send_json, temp_sock_dir};
use super::{
    DispatchTracker, MobileSessionGrant, MobileSessionManager, MobileTargetKind, MobileToolBackend,
    ToolBackendError,
};

type AdbHook = Box<dyn Fn(&[String]) + Send>;

#[derive(Default)]
struct MockLocalAdbRunner {
    device_state: Mutex<String>,
    boot_id: Mutex<String>,
    proc_boot_id: Mutex<String>,
    state_status: Mutex<i32>,
    fail_spawn: Mutex<bool>,
    calls: Mutex<Vec<Vec<String>>>,
    notifications: Mutex<String>,
    hang_reads: Mutex<bool>,
    cmd_hook: Mutex<Option<AdbHook>>,
}

impl MockLocalAdbRunner {
    fn new(boot_id: &str) -> Self {
        Self {
            device_state: Mutex::new("device".into()),
            boot_id: Mutex::new(boot_id.into()),
            state_status: Mutex::new(0),
            ..Self::default()
        }
    }

    fn set_state(&self, state: &str, status: i32) {
        *self.device_state.lock().unwrap() = state.to_owned();
        *self.state_status.lock().unwrap() = status;
    }

    fn set_boot_id(&self, boot_id: &str) {
        *self.boot_id.lock().unwrap() = boot_id.to_owned();
    }

    fn recorded(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }
}

impl LocalAdbRunner for MockLocalAdbRunner {
    fn run_adb<'a>(
        &'a self,
        args: &'a [String],
        _timeout: Duration,
    ) -> EffectFuture<'a, Result<RunOutput, String>> {
        self.calls.lock().unwrap().push(args.to_vec());
        let state = self.device_state.lock().unwrap().clone();
        let state_status = *self.state_status.lock().unwrap();
        let boot_id = self.boot_id.lock().unwrap().clone();
        let proc_boot_id = self.proc_boot_id.lock().unwrap().clone();
        let fail_spawn = *self.fail_spawn.lock().unwrap();
        let notifications = self.notifications.lock().unwrap().clone();
        let hang = *self.hang_reads.lock().unwrap();
        let is_get_state = args.iter().any(|a| a == "get-state");
        let is_boot_id = args.iter().any(|a| a == "sys.boot_id");
        let is_proc_boot_id = args.iter().any(|a| a == "/proc/sys/kernel/random/boot_id");
        let is_read = args.iter().any(|a| a == "logcat" || a == "dumpsys");
        let is_notif = args.iter().any(|a| a == "notification");
        let args_owned = args.to_vec();

        Box::pin(async move {
            if fail_spawn {
                return Err("adb binary unavailable".into());
            }
            if is_get_state {
                let (stdout, stderr) = if state_status == 0 {
                    (format!("{state}\n").into_bytes(), Vec::new())
                } else {
                    (Vec::new(), b"error: device not found".to_vec())
                };
                return Ok(RunOutput {
                    status: state_status,
                    stdout,
                    stderr,
                    truncated: false,
                });
            }
            if is_boot_id || is_proc_boot_id {
                let val = if is_boot_id { boot_id } else { proc_boot_id };
                return Ok(RunOutput {
                    status: 0,
                    stdout: format!("{val}\n").into_bytes(),
                    stderr: Vec::new(),
                    truncated: false,
                });
            }
            if hang && is_read {
                std::future::pending::<()>().await;
                unreachable!()
            }
            if let Some(hook) = self.cmd_hook.lock().unwrap().as_ref() {
                hook(&args_owned);
            }
            let stdout = if is_notif && !notifications.is_empty() {
                notifications.into_bytes()
            } else {
                format!("ok: {}", args_owned.join(" ")).into_bytes()
            };
            Ok(RunOutput {
                status: 0,
                stdout,
                stderr: Vec::new(),
                truncated: false,
            })
        })
    }
}

fn local_grant(serial: &str) -> MobileSessionGrant {
    MobileSessionGrant {
        device_id: format!("local:{serial}"),
        serial: serial.into(),
        name: format!("Managed Local Android ({serial})"),
        platform: "android".into(),
        boot_id: "boot-local-1".into(),
        guest: "local".into(),
        target_kind: MobileTargetKind::Local,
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

fn launch_call(serial: &str) -> Value {
    json!({
        "op": "tool_call",
        "tool": "launch_app",
        "device_id": format!("local:{serial}"),
        "serial": serial,
        "boot_id": "boot-local-1",
        "fence": 1,
        "request": { "package": "com.example.app", "force_stop": true }
    })
}

async fn http_unix_call(
    sock: &Path,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let io = TokioIo::new(UnixStream::connect(sock).await.unwrap());
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    let mut conn_set = JoinSet::new();
    conn_set.spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(sw_transport::guard::API_HEADER, "1");
    let payload = match body {
        Some(v) => {
            builder = builder.header("content-type", "application/json");
            serde_json::to_vec(&v).unwrap()
        }
        None => Vec::new(),
    };
    let resp = sender
        .send_request(builder.body(Full::new(Bytes::from(payload))).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    drop(sender);
    conn_set.abort_all();
    while conn_set.join_next().await.is_some() {}
    (status, json)
}

#[test]
fn local_serial_and_isolation_policy() {
    for good in ["emulator-5554", "ZY22GN7GPB", "192.168.1.10:5555"] {
        assert!(validate_local_serial(good).is_ok(), "good serial {good}");
    }
    let too_long = "a".repeat(129);
    for bad in [
        "",
        "-bad",
        "has space",
        "bad\nline",
        "bad\x7fchar",
        "café",
        too_long.as_str(),
    ] {
        assert!(validate_local_serial(bad).is_err(), "bad serial {bad:?}");
    }
    for emu in ["emulator-5554", "emulator-1", "emulator-123456"] {
        assert!(is_local_emulator_serial(emu));
    }
    for non_emu in [
        "emulator-",
        "emulator-1234567",
        "emulator-555a",
        "ZY22GN7GPB",
        "my-emulator-5554",
    ] {
        assert!(!is_local_emulator_serial(non_emu));
    }
    assert!(check_local_isolation("emulator-5554", &["control".into()], false).is_ok());
    assert!(check_local_isolation("ZY22GN7GPB", &["observe".into()], false).is_ok());
    for cap in ["control", "app_lifecycle", "open_action"] {
        assert!(
            check_local_isolation("ZY22GN7GPB", &["observe".into(), cap.into()], false).is_err()
        );
        assert!(check_local_isolation("ZY22GN7GPB", &["observe".into(), cap.into()], true).is_ok());
    }
}

#[tokio::test]
async fn local_backend_tools_dry_run_and_safe_revoke() {
    let runner = Arc::new(MockLocalAdbRunner::new("boot-local-1"));
    *runner.notifications.lock().unwrap() = concat!(
        "  NotificationRecord(0x1: pkg=com.other.app user=UserHandle{0})\n",
        "    ticker=other mentions com.example.app\n",
        "  NotificationRecord(0x2: pkg=com.example.app user=UserHandle{0})\n",
        "    ticker=target local alert\n",
    )
    .to_owned();
    let backend = LocalAdbBackend::with_runner(runner.clone()).with_holds_path(None);
    let grant = local_grant("emulator-5554");

    let info = backend
        .execute(
            &grant,
            "device_info",
            &json!({}),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap();
    assert_eq!(info["ok"], true);
    assert_eq!(info["target_kind"], "local");

    let logs = backend
        .execute(
            &grant,
            "get_logs",
            &json!({ "buffer": "main", "lines": 50, "tag": "ReactNative", "level": "W" }),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap();
    assert_eq!(logs["ok"], true);
    let recorded = runner.recorded();
    assert!(
        recorded
            .iter()
            .all(|a| a.first().map(String::as_str) != Some("adb"))
    );
    assert!(recorded.iter().any(|a| a.starts_with(&[
        "-s".into(),
        "emulator-5554".into(),
        "logcat".into()
    ])));

    let state = backend
        .execute(
            &grant,
            "app_state",
            &json!({ "package": "com.example.app", "include_gfxinfo": false }),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap();
    let notifs = state["notifications"].as_str().unwrap();
    assert!(notifs.contains("target local alert") && !notifs.contains("other mentions"));

    // Dry run performs zero mutations and leaves dispatched=false.
    let before_dry = runner.recorded().len();
    let dry_tracker = Arc::new(DispatchTracker::new());
    let dry = backend
        .execute(
            &grant,
            "launch_app",
            &json!({ "package": "com.example.app", "force_stop": true, "dry_run": true }),
            dry_tracker.clone(),
        )
        .await
        .unwrap();
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["dispatched"], false);
    assert!(!dry_tracker.is_dispatched());
    assert_eq!(dry["planned_argv"].as_array().unwrap().len(), 2);
    assert!(
        runner.recorded()[before_dry..]
            .iter()
            .all(|a| a.iter().any(|s| s == "get-state" || s == "sys.boot_id"))
    );

    // Live launch_app executes force-stop then monkey; tap dispatches input tap.
    let live_tracker = Arc::new(DispatchTracker::new());
    let live = backend
        .execute(
            &grant,
            "launch_app",
            &json!({ "package": "com.example.app", "force_stop": true }),
            live_tracker.clone(),
        )
        .await
        .unwrap();
    assert_eq!(live["ok"], true);
    assert!(live_tracker.is_dispatched());
    backend
        .execute(
            &grant,
            "tap",
            &json!({ "x": 120, "y": 340 }),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap();
    let all = runner.recorded();
    assert!(all.iter().any(|a| a.iter().any(|s| s == "force-stop")));
    assert!(all.iter().any(|a| a.iter().any(|s| s == "monkey")));
    assert!(
        all.iter()
            .any(|a| a == &vec!["-s", "emulator-5554", "shell", "input", "tap", "120", "340"])
    );

    // on_revoke must never invoke adb (preserves developer forwards & works if adb is down).
    let revoke_before = runner.recorded().len();
    *runner.fail_spawn.lock().unwrap() = true;
    backend.on_revoke(&grant, "adb down").await.unwrap();
    assert_eq!(runner.recorded().len(), revoke_before);
    *runner.fail_spawn.lock().unwrap() = false;

    // Fallback to /proc/sys/kernel/random/boot_id when sys.boot_id is empty, and reject invalid.
    runner.set_boot_id("");
    *runner.proc_boot_id.lock().unwrap() = "boot-local-1".into();
    let fb = backend
        .execute(
            &grant,
            "device_info",
            &json!({}),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap();
    assert_eq!(fb["boot_id"], "boot-local-1");
    *runner.proc_boot_id.lock().unwrap() = "bad boot!".into();
    let bad = backend
        .execute(
            &grant,
            "device_info",
            &json!({}),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap_err();
    assert!(matches!(bad, ToolBackendError::SessionRevoked(_)));

    // boot_id mismatch returns SessionRevoked without dispatching.
    runner.set_state("device", 0);
    runner.set_boot_id("boot-local-2");
    let rev_tracker = Arc::new(DispatchTracker::new());
    let err = backend
        .execute(
            &grant,
            "tap",
            &json!({ "x": 1, "y": 2 }),
            rev_tracker.clone(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ToolBackendError::SessionRevoked(_)));
    assert!(!rev_tracker.is_dispatched());

    // timeout_ms bounds hanging reads.
    runner.set_boot_id("boot-local-1");
    *runner.hang_reads.lock().unwrap() = true;
    let read_err = backend
        .execute(
            &grant,
            "get_logs",
            &json!({ "timeout_ms": 500 }),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap_err();
    assert!(read_err.message().contains("timed out"));
}

#[tokio::test]
async fn local_multi_command_rechecks_expiry_and_boot_id() {
    let dir = temp_sock_dir();

    // (a) Lease expiry between force-stop and monkey.
    let clock = base_clock();
    let mgr = MobileSessionManager::new(clock.clone());
    let runner = Arc::new(MockLocalAdbRunner::new("boot-local-1"));
    runner.cmd_hook.lock().unwrap().replace(Box::new({
        let c = clock.clone();
        move |args| {
            if args.iter().any(|a| a == "force-stop") {
                c.advance(SignedDuration::from_secs(61));
            }
        }
    }));
    let h = mgr
        .open_session(
            dir.path(),
            local_grant("emulator-5554"),
            Arc::new(LocalAdbBackend::with_runner(runner.clone()).with_holds_path(None)),
        )
        .unwrap();
    let reply = send_json(h.socket_path(), &launch_call("emulator-5554")).await;
    assert_eq!(reply["error_kind"], "AmbiguousDispatch");
    assert_eq!(reply["dispatched"], true);
    let calls = runner.recorded();
    assert!(calls.iter().any(|a| a.iter().any(|s| s == "force-stop")));
    assert!(!calls.iter().any(|a| a.iter().any(|s| s == "monkey")));
    h.shutdown().await.unwrap();

    // (b) boot_id change between force-stop and monkey.
    let mgr2 = MobileSessionManager::new(base_clock());
    let runner2 = Arc::new(MockLocalAdbRunner::new("boot-local-1"));
    runner2.cmd_hook.lock().unwrap().replace(Box::new({
        let r = runner2.clone();
        move |args| {
            if args.iter().any(|a| a == "force-stop") {
                r.set_boot_id("boot-local-99");
            }
        }
    }));
    let h2 = mgr2
        .open_session(
            dir.path(),
            local_grant("emulator-5554"),
            Arc::new(LocalAdbBackend::with_runner(runner2.clone()).with_holds_path(None)),
        )
        .unwrap();
    let reply2 = send_json(h2.socket_path(), &launch_call("emulator-5554")).await;
    assert_eq!(reply2["error_kind"], "SessionRevoked");
    assert_eq!(reply2["dispatched"], true);
    let calls2 = runner2.recorded();
    assert!(calls2.iter().any(|a| a.iter().any(|s| s == "force-stop")));
    assert!(!calls2.iter().any(|a| a.iter().any(|s| s == "monkey")));
    h2.shutdown().await.unwrap();
}

#[tokio::test]
async fn http_local_sessions_work_without_guest_runner_and_enforce_isolation() {
    let dir = temp_sock_dir();
    let api_sock = dir.path().join("api-local.sock");
    let mgr = Arc::new(
        MobileSessionManager::with_state_dir(base_clock(), dir.path().join("state")).unwrap(),
    );
    let owner = sw_transport::Owner {
        uid: std::fs::metadata(dir.path()).unwrap().uid(),
        principal: Principal::Person("dev@local".into()),
    };
    let router = http::router(Arc::clone(&mgr), None, dir.path().join("mob"), owner);
    let listener = UnixListener::bind(&api_sock).unwrap();
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let mut server_set = JoinSet::new();
    server_set.spawn(async move {
        let _ = sw_transport::serve(listener, router, async move {
            let _ = stop_rx.wait_for(|&s| s).await;
        })
        .await;
    });

    let post_open =
        |body: Value| http_unix_call(&api_sock, Method::POST, "/v1/mobile/sessions", Some(body));
    let revoke = |sid: &str| {
        let u = format!("/v1/mobile/sessions/{sid}/revoke");
        let sock = &api_sock;
        async move { http_unix_call(sock, Method::POST, &u, Some(json!({ "reason": "done" }))).await }
    };

    // Invalid serial, non-canonical device_id, and bogus guest -> 400 with structured ErrorResponse.
    let (s, b) = post_open(json!({ "serial": "-bad", "boot_id": "b1", "target_kind": "local", "capabilities": ["observe"] })).await;
    assert_eq!(
        (
            s,
            b["error"]["code"].as_str(),
            b["error"]["reason"].as_str()
        ),
        (
            StatusCode::BAD_REQUEST,
            Some("failed"),
            Some("SW_MOBILE_SESSION_INVALID")
        )
    );
    let (s, b) = post_open(json!({ "device_id": "dev-alias", "serial": "emulator-5554", "boot_id": "b1", "target_kind": "local", "capabilities": ["observe"] })).await;
    assert_eq!(
        (s, b["reason"].as_str()),
        (StatusCode::BAD_REQUEST, Some("SW_MOBILE_SESSION_INVALID"))
    );
    let (s, b) = post_open(json!({ "serial": "emulator-5554", "guest": "other-vm", "boot_id": "b1", "target_kind": "local", "capabilities": ["observe"] })).await;
    assert_eq!(
        (s, b["reason"].as_str()),
        (StatusCode::BAD_REQUEST, Some("SW_MOBILE_SESSION_INVALID"))
    );

    // Local emulator opens without guest_runner/guest/device_id, enforces exclusive lease, and increments fence.
    let emu_body = json!({ "serial": "emulator-5554", "boot_id": "boot-emu-1", "target_kind": "local", "capabilities": ["observe", "control"], "ttl_seconds": 60 });
    let (s, emu_open) = post_open(emu_body.clone()).await;
    assert_eq!((s, emu_open["fence"].as_u64()), (StatusCode::OK, Some(1)));
    let (s, b) = post_open(emu_body.clone()).await;
    assert_eq!(
        (
            s,
            b["error"]["code"].as_str(),
            b["error"]["reason"].as_str()
        ),
        (
            StatusCode::CONFLICT,
            Some("lease-held"),
            Some("SW_MOBILE_LEASE_BUSY")
        )
    );
    let (s, list) = http_unix_call(&api_sock, Method::GET, "/v1/mobile/sessions", None).await;
    assert_eq!(
        (s, list["sessions"][0]["target_kind"].as_str()),
        (StatusCode::OK, Some("local"))
    );
    let _ = revoke(emu_open["session_id"].as_str().unwrap()).await;
    let (s, emu_reopen) = post_open(emu_body).await;
    assert_eq!((s, emu_reopen["fence"].as_u64()), (StatusCode::OK, Some(2)));
    let _ = revoke(emu_reopen["session_id"].as_str().unwrap()).await;

    // Physical device: observe-only OK; alias -> 400; busy -> 409; mutating denied without allow_physical -> 403; allowed with it -> fence 2.
    let (s, obs) = post_open(json!({ "serial": "ZY22GN7GPB", "boot_id": "bp1", "target_kind": "local", "capabilities": ["observe"] })).await;
    assert_eq!((s, obs["fence"].as_u64()), (StatusCode::OK, Some(1)));
    let (s, b) = post_open(json!({ "device_id": "dev-b", "serial": "ZY22GN7GPB", "boot_id": "bp1", "target_kind": "local", "capabilities": ["observe"] })).await;
    assert_eq!(
        (s, b["reason"].as_str()),
        (StatusCode::BAD_REQUEST, Some("SW_MOBILE_SESSION_INVALID"))
    );
    let (s, b) = post_open(json!({ "serial": "ZY22GN7GPB", "boot_id": "bp1", "target_kind": "local", "capabilities": ["observe"] })).await;
    assert_eq!(
        (s, b["reason"].as_str()),
        (StatusCode::CONFLICT, Some("SW_MOBILE_LEASE_BUSY"))
    );
    let _ = revoke(obs["session_id"].as_str().unwrap()).await;
    let (s, b) = post_open(json!({ "serial": "ZY22GN7GPB", "boot_id": "bp1", "target_kind": "local", "capabilities": ["observe", "control"] })).await;
    assert_eq!(
        (
            s,
            b["error"]["code"].as_str(),
            b["error"]["reason"].as_str()
        ),
        (
            StatusCode::FORBIDDEN,
            Some("decision-denied"),
            Some("SW_MOBILE_ISOLATION_DENIED")
        )
    );
    let (s, allow) = post_open(json!({ "serial": "ZY22GN7GPB", "boot_id": "bp1", "target_kind": "local", "allow_physical": true, "capabilities": ["observe", "control"] })).await;
    assert_eq!((s, allow["fence"].as_u64()), (StatusCode::OK, Some(2)));
    let _ = revoke(allow["session_id"].as_str().unwrap()).await;
    let _ = stop_tx.send(true);
    while server_set.join_next().await.is_some() {}
}

#[tokio::test]
async fn persisted_legacy_fence_file_and_local_pending_reconcile() {
    let dir = temp_sock_dir();
    let state_dir = dir.path().join("legacy-state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let legacy_json = json!({
        "fences": { "device": { "emu-old": 3 } },
        "active_holders": {},
        "pending_cleanups": {
            "local:emulator-5554": {
                "reason": "crash",
                "guest": "",
                "boot_id": "boot-local-1",
                "serial": "emulator-5554",
                "target_kind": "local",
                "fence": 5
            },
            "emu-legacy": {
                "reason": "crash",
                "guest": "mob-vm-1",
                "boot_id": "boot-1",
                "serial": "emulator-5554",
                "fence": 4
            }
        }
    });
    sw_store::durable::replace(
        &state_dir.join("mobile-fences.json"),
        &serde_json::to_vec(&legacy_json).unwrap(),
    )
    .unwrap();

    let mgr = MobileSessionManager::with_state_dir(base_clock(), state_dir).unwrap();
    let runner = Arc::new(MockLocalAdbRunner::new("boot-local-1"));
    assert!(
        mgr.reconcile_pending_device(
            "local:emulator-5554",
            Arc::new(LocalAdbBackend::with_runner(runner.clone()).with_holds_path(None)),
        )
        .await
        .unwrap()
    );
    assert!(
        !runner
            .recorded()
            .iter()
            .any(|a| a.iter().any(|s| s == "reverse" || s == "--remove-all"))
    );
}
