//! Tests for Phase 2 unified human hold fencing (`holds_fence.rs`, `GuestMobileBackend`
//! `HumanHoldActive`) and the optional Hydraulics v5 bridge (`hydraulics_bridge.rs`,
//! `LocalAdbBackend`, `policy.rs`, `session_info` `v5_tools`).

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::RunOutput;
use sw_kernel_types::EffectFuture;

use super::holds_fence::check_active_hold_at;
use super::hydraulics_bridge::HydraulicsRunner;
use super::local_backend::LocalAdbRunner;
use super::tests::{MockGuestRunner, base_grant, temp_sock_dir};
use super::{
    DispatchTracker, GuestMobileBackend, MobileSessionGrant, MobileTargetKind, MobileToolBackend,
};

pub(super) const NOW_MS: u64 = 1_700_000_000_000;
pub(super) const VALID_TAG: &str = "0123456789abcdef";
pub(super) const VALID_TAG_2: &str = "fedcba9876543210";

pub(super) fn local_grant(serial: &str) -> MobileSessionGrant {
    MobileSessionGrant {
        device_id: format!("local:{serial}"),
        serial: serial.into(),
        name: format!("Local ({serial})"),
        platform: "android".into(),
        boot_id: "boot-v5-1".into(),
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

type AdbHook = Box<dyn Fn(&[String]) + Send>;

pub(super) struct StubAdbRunner {
    boot_id: Mutex<String>,
    calls: Mutex<Vec<Vec<String>>>,
    pub(super) cmd_hook: Mutex<Option<AdbHook>>,
}

impl StubAdbRunner {
    pub(super) fn new(boot_id: &str) -> Self {
        Self {
            boot_id: Mutex::new(boot_id.into()),
            calls: Mutex::new(Vec::new()),
            cmd_hook: Mutex::new(None),
        }
    }

    pub(super) fn recorded(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }
}

impl LocalAdbRunner for StubAdbRunner {
    fn run_adb<'a>(
        &'a self,
        args: &'a [String],
        _timeout: Duration,
    ) -> EffectFuture<'a, Result<RunOutput, String>> {
        self.calls.lock().unwrap().push(args.to_vec());
        let boot_id = self.boot_id.lock().unwrap().clone();
        let is_state = args.iter().any(|a| a == "get-state");
        let is_boot = args.iter().any(|a| a == "sys.boot_id");
        let args_owned = args.to_vec();
        if let Some(hook) = self.cmd_hook.lock().unwrap().as_ref() {
            hook(&args_owned);
        }
        Box::pin(async move {
            let stdout = if is_state {
                b"device\n".to_vec()
            } else if is_boot {
                format!("{boot_id}\n").into_bytes()
            } else {
                b"ok\n".to_vec()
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

pub(super) struct MockHydraulicsRunner {
    available: AtomicBool,
    calls: Mutex<Vec<Vec<String>>>,
    responses: Mutex<VecDeque<Result<RunOutput, String>>>,
    default_stdout: Mutex<String>,
}

impl MockHydraulicsRunner {
    pub(super) fn new(available: bool) -> Self {
        Self {
            available: AtomicBool::new(available),
            calls: Mutex::new(Vec::new()),
            responses: Mutex::new(VecDeque::new()),
            default_stdout: Mutex::new(json!({ "ok": true }).to_string()),
        }
    }

    pub(super) fn push_json(&self, status: i32, body: Value) {
        self.responses.lock().unwrap().push_back(Ok(RunOutput {
            status,
            stdout: body.to_string().into_bytes(),
            stderr: Vec::new(),
            truncated: false,
        }));
    }

    pub(super) fn push_err(&self, msg: &str) {
        self.responses.lock().unwrap().push_back(Err(msg.into()));
    }

    pub(super) fn recorded(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }
}

impl HydraulicsRunner for MockHydraulicsRunner {
    fn is_available(&self) -> bool {
        self.available.load(Ordering::SeqCst)
    }

    fn run_hydraulics<'a>(
        &'a self,
        args: &'a [String],
        _timeout: Duration,
    ) -> EffectFuture<'a, Result<RunOutput, String>> {
        self.calls.lock().unwrap().push(args.to_vec());
        let next = self.responses.lock().unwrap().pop_front();
        let default = self.default_stdout.lock().unwrap().clone();
        Box::pin(async move {
            next.unwrap_or(Ok(RunOutput {
                status: 0,
                stdout: default.into_bytes(),
                stderr: Vec::new(),
                truncated: false,
            }))
        })
    }
}

pub(super) fn write_holds(path: &PathBuf, content: &str) {
    std::fs::write(path, content).unwrap();
}

pub(super) fn hold_json(
    target_id: &str,
    serial: &str,
    pid: u32,
    expires_ms: u64,
    owner: &str,
) -> String {
    json!({
        "version": 1,
        "holds": [{
            "target_id": target_id,
            "serial": serial,
            "owner": owner,
            "pid": pid,
            "created_ms": NOW_MS.saturating_sub(1000),
            "expires_ms": expires_ms,
            "reason": "manual debugging",
            "generation": 2
        }],
        "release_gens": []
    })
    .to_string()
}

pub(super) fn tool_call_msg(tool: &str, serial: &str, fence: u64, request: Value) -> Value {
    json!({
        "op": "tool_call",
        "tool": tool,
        "device_id": format!("local:{serial}"),
        "serial": serial,
        "boot_id": "boot-v5-1",
        "fence": fence,
        "request": request
    })
}

#[test]
fn holds_fence_handles_absent_match_expiry_pid_detached_and_corrupt() {
    let dir = temp_sock_dir();
    let path = dir.path().join("holds.json");

    // Absent file -> Ok(None).
    assert_eq!(
        check_active_hold_at(&path, "local:emulator-5554", "emulator-5554", NOW_MS).unwrap(),
        None
    );

    // Active hold matched by device_id (current live PID).
    let my_pid = std::process::id();
    write_holds(
        &path,
        &hold_json(
            "local:emulator-5554",
            "other-serial",
            my_pid,
            NOW_MS + 5_000,
            "cli",
        ),
    );
    let h = check_active_hold_at(&path, "local:emulator-5554", "emulator-5554", NOW_MS)
        .unwrap()
        .expect("hold must match device_id");
    assert_eq!(h.owner, "cli");
    assert_eq!(h.generation, 2);

    // Active hold matched by serial (different target_id prefix).
    write_holds(
        &path,
        &hold_json("usb:hw-123", "emulator-5554", my_pid, NOW_MS + 5_000, "gui"),
    );
    assert!(
        check_active_hold_at(&path, "local:emulator-5554", "emulator-5554", NOW_MS)
            .unwrap()
            .is_some()
    );

    // Non-matching device and serial -> Ok(None).
    assert!(
        check_active_hold_at(&path, "local:emulator-5556", "emulator-5556", NOW_MS)
            .unwrap()
            .is_none()
    );

    // Non-expiring hold: explicit expires_ms == 0 -> active.
    write_holds(
        &path,
        &hold_json("local:emulator-5554", "emulator-5554", 0, 0, "gui"),
    );
    assert!(
        check_active_hold_at(&path, "local:emulator-5554", "emulator-5554", NOW_MS)
            .unwrap()
            .is_some()
    );

    // Non-expiring hold: omitted expires_ms (defaults to 0) -> active.
    write_holds(
        &path,
        &json!({
            "version": 1,
            "holds": [{
                "target_id": "local:emulator-5554",
                "serial": "emulator-5554",
                "owner": "gui",
                "pid": 0,
                "reason": "indefinite hold"
            }]
        })
        .to_string(),
    );
    assert!(
        check_active_hold_at(&path, "local:emulator-5554", "emulator-5554", NOW_MS)
            .unwrap()
            .is_some()
    );

    // Expired hold (expires_ms > 0 && expires_ms <= now_ms) -> Ok(None).
    write_holds(
        &path,
        &hold_json("local:emulator-5554", "emulator-5554", 0, NOW_MS, "gui"),
    );
    assert!(
        check_active_hold_at(&path, "local:emulator-5554", "emulator-5554", NOW_MS)
            .unwrap()
            .is_none()
    );

    // Detached GUI hold (pid: 0, unexpired) -> active.
    write_holds(
        &path,
        &hold_json(
            "local:emulator-5554",
            "emulator-5554",
            0,
            NOW_MS + 10_000,
            "gui",
        ),
    );
    assert!(
        check_active_hold_at(&path, "local:emulator-5554", "emulator-5554", NOW_MS)
            .unwrap()
            .is_some()
    );

    // Dead PID hold -> Ok(None) on Linux.
    #[cfg(target_os = "linux")]
    {
        write_holds(
            &path,
            &hold_json(
                "local:emulator-5554",
                "emulator-5554",
                u32::MAX,
                NOW_MS + 10_000,
                "cli",
            ),
        );
        assert!(
            check_active_hold_at(&path, "local:emulator-5554", "emulator-5554", NOW_MS)
                .unwrap()
                .is_none()
        );
    }

    // Empty, whitespace-only, invalid JSON, duplicate keys -> fail closed (Err).
    for bad in ["", "   \n\t ", "{not json", r#"{"holds":[],"holds":[]}"#] {
        write_holds(&path, bad);
        assert!(
            check_active_hold_at(&path, "local:emulator-5554", "emulator-5554", NOW_MS).is_err(),
            "corrupt payload {bad:?} must fail closed"
        );
    }

    // Symlink -> fail closed.
    let real_target = dir.path().join("real.json");
    write_holds(
        &real_target,
        &json!({ "version": 1, "holds": [] }).to_string(),
    );
    let link_path = dir.path().join("link-holds.json");
    std::os::unix::fs::symlink(&real_target, &link_path).unwrap();
    assert!(
        check_active_hold_at(&link_path, "local:emulator-5554", "emulator-5554", NOW_MS).is_err()
    );
}

#[tokio::test]
async fn guest_backend_maps_controller_human_to_human_hold_active() {
    let runner = Arc::new(MockGuestRunner::new("boot-1"));
    runner.set_controller(Some("human"));
    let backend = GuestMobileBackend::new(runner.clone());
    let grant = base_grant();
    let tracker = Arc::new(DispatchTracker::new());

    let err = backend
        .execute(&grant, "tap", &json!({ "x": 10, "y": 20 }), tracker.clone())
        .await
        .unwrap_err();
    assert_eq!(err.error_kind(), "HumanHoldActive");
    assert!(!tracker.is_dispatched());
    assert!(runner.recorded().iter().all(|(_, a)| a[1] == "liveness"));
}
