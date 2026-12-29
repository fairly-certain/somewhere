//! Tests for Phase 2 unified human hold fencing (`holds_fence.rs`, `GuestMobileBackend`
//! `HumanHoldActive`) and the optional Hydraulics v5 bridge (`hydraulics_bridge.rs`,
//! `LocalAdbBackend`, `policy.rs`, `session_info` `v5_tools`).

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::RunOutput;
use sw_kernel_types::EffectFuture;

use super::holds_fence::check_active_hold_at;
use super::hydraulics_bridge::{
    HydraulicsRunner, call_timeout, is_lease_absent_code, plan_act, plan_batch, plan_ui_tree,
    plan_wait, session_display_owner, ui_matches_expect,
};
use super::local_backend::{LocalAdbBackend, LocalAdbRunner};
use super::policy::{authorize_tool_call, is_mutating_tool_call, session_info_reply_with_v5};
use super::tests::{MockGuestRunner, base_clock, base_grant, send_json, temp_sock_dir};
use super::{
    DispatchTracker, GuestMobileBackend, MobileSessionGrant, MobileSessionManager,
    MobileTargetKind, MobileToolBackend,
};

const NOW_MS: u64 = 1_700_000_000_000;
const VALID_TAG: &str = "0123456789abcdef";
const VALID_TAG_2: &str = "fedcba9876543210";

fn local_grant(serial: &str) -> MobileSessionGrant {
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

struct StubAdbRunner {
    boot_id: Mutex<String>,
    calls: Mutex<Vec<Vec<String>>>,
    cmd_hook: Mutex<Option<AdbHook>>,
}

impl StubAdbRunner {
    fn new(boot_id: &str) -> Self {
        Self {
            boot_id: Mutex::new(boot_id.into()),
            calls: Mutex::new(Vec::new()),
            cmd_hook: Mutex::new(None),
        }
    }

    fn recorded(&self) -> Vec<Vec<String>> {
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

struct MockHydraulicsRunner {
    available: AtomicBool,
    calls: Mutex<Vec<Vec<String>>>,
    responses: Mutex<VecDeque<Result<RunOutput, String>>>,
    default_stdout: Mutex<String>,
}

impl MockHydraulicsRunner {
    fn new(available: bool) -> Self {
        Self {
            available: AtomicBool::new(available),
            calls: Mutex::new(Vec::new()),
            responses: Mutex::new(VecDeque::new()),
            default_stdout: Mutex::new(json!({ "ok": true }).to_string()),
        }
    }

    fn push_json(&self, status: i32, body: Value) {
        self.responses.lock().unwrap().push_back(Ok(RunOutput {
            status,
            stdout: body.to_string().into_bytes(),
            stderr: Vec::new(),
            truncated: false,
        }));
    }

    fn push_err(&self, msg: &str) {
        self.responses.lock().unwrap().push_back(Err(msg.into()));
    }

    fn recorded(&self) -> Vec<Vec<String>> {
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

fn write_holds(path: &PathBuf, content: &str) {
    std::fs::write(path, content).unwrap();
}

fn hold_json(target_id: &str, serial: &str, pid: u32, expires_ms: u64, owner: &str) -> String {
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

fn tool_call_msg(tool: &str, serial: &str, fence: u64, request: Value) -> Value {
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

#[test]
fn policy_and_mutation_classification_for_v5_tools() {
    let mut obs_only = local_grant("emulator-5554");
    obs_only.capabilities = vec!["observe".into()];
    let mut ctrl_only = local_grant("emulator-5554");
    ctrl_only.capabilities = vec!["control".into()];
    let both = local_grant("emulator-5554");

    let auth = |g: &MobileSessionGrant, tool: &str, req: Value| {
        authorize_tool_call(g, 1, tool, &g.device_id, &g.serial, &g.boot_id, 1, &req)
    };

    // act_and_observe requires both control and observe.
    assert!(auth(&obs_only, "act_and_observe", json!({ "text": "OK" })).is_err());
    assert!(auth(&ctrl_only, "act_and_observe", json!({ "text": "OK" })).is_err());
    assert!(auth(&both, "act_and_observe", json!({ "text": "OK" })).is_ok());

    // act with observe=true, non-empty expect, or include_screenshot=true requires observe too.
    assert!(auth(&ctrl_only, "act", json!({ "text": "OK" })).is_ok());
    assert!(auth(&ctrl_only, "act", json!({ "text": "OK", "expect": {} })).is_ok());
    assert!(auth(&ctrl_only, "act", json!({ "text": "OK", "observe": true })).is_err());
    assert!(
        auth(
            &ctrl_only,
            "act",
            json!({ "text": "OK", "expect": { "text": "Done" } }),
        )
        .is_err()
    );
    assert!(
        auth(
            &ctrl_only,
            "act",
            json!({ "text": "OK", "observe": false, "expect": { "absent_text": "Loading" } }),
        )
        .is_err()
    );
    assert!(
        auth(
            &ctrl_only,
            "act",
            json!({ "text": "OK", "include_screenshot": true }),
        )
        .is_err()
    );
    assert!(auth(&both, "act", json!({ "text": "OK", "observe": true })).is_ok());
    assert!(
        auth(
            &both,
            "act",
            json!({ "text": "OK", "expect": { "text": "Done" } }),
        )
        .is_ok()
    );

    // Non-display-aware tools reject display_id > 0 before dispatch.
    for tool in [
        "tap",
        "swipe",
        "type_text",
        "press_key",
        "launch_app",
        "open_url",
        "device_info",
        "get_logs",
        "app_state",
        "device_control",
    ] {
        let mut req = json!({ "display_id": 2 });
        if tool == "launch_app" {
            req["package"] = json!("com.example.app");
        } else if tool == "open_url" {
            req["url"] = json!("https://example.com/");
        } else if tool == "device_control" {
            req["action"] = json!("theme");
        }
        assert_eq!(
            auth(&both, tool, req).unwrap_err().0,
            "ToolUnsupported",
            "tool {tool} must reject display_id > 0"
        );
    }
    assert!(auth(&both, "ui_tree", json!({ "display_id": 2 })).is_ok());
    assert!(auth(&both, "act", json!({ "display_id": 2, "text": "OK" })).is_ok());
    assert!(
        auth(
            &both,
            "act_and_observe",
            json!({ "display_id": 2, "text": "OK" })
        )
        .is_ok()
    );
    assert!(auth(&both, "wait_for", json!({ "display_id": 2, "text": "OK" })).is_ok());
    assert!(
        auth(
            &both,
            "virtual_display",
            json!({ "action": "list", "display_id": 2 })
        )
        .is_ok()
    );

    // device_control gating.
    assert!(auth(&obs_only, "device_control", json!({ "action": "list" })).is_ok());
    assert!(auth(&ctrl_only, "device_control", json!({ "action": "list" })).is_err());
    for act in [
        "theme",
        "font_scale",
        "permission",
        "clipboard_get",
        "clipboard_set",
        "locale",
        "stay_awake",
        "battery",
        "gps",
        "network",
    ] {
        assert!(auth(&obs_only, "device_control", json!({ "action": act })).is_err());
        assert!(auth(&ctrl_only, "device_control", json!({ "action": act })).is_ok());
    }
    assert!(auth(&both, "device_control", json!({ "action": "reboot" })).is_err());

    // virtual_display gating.
    assert!(auth(&obs_only, "virtual_display", json!({ "action": "list" })).is_ok());
    assert!(auth(&ctrl_only, "virtual_display", json!({ "action": "list" })).is_err());
    assert!(auth(&obs_only, "virtual_display", json!({ "action": "create" })).is_err());
    assert!(auth(&ctrl_only, "virtual_display", json!({ "action": "create" })).is_ok());
    assert!(
        auth(
            &ctrl_only,
            "virtual_display",
            json!({ "action": "destroy" })
        )
        .is_ok()
    );
    assert!(auth(&both, "virtual_display", json!({ "action": "wipe" })).is_err());

    // capture_trace explicitly blocked in managed mode.
    assert_eq!(
        auth(&both, "capture_trace", json!({ "preset": "ui" }))
            .unwrap_err()
            .0,
        "PolicyBlocked"
    );

    // is_mutating_tool_call respects read-only actions and dry_run.
    assert!(is_mutating_tool_call("act_and_observe", &json!({})));
    assert!(!is_mutating_tool_call(
        "act_and_observe",
        &json!({ "dry_run": true })
    ));
    assert!(!is_mutating_tool_call(
        "device_control",
        &json!({ "action": "list" })
    ));
    assert!(is_mutating_tool_call(
        "device_control",
        &json!({ "action": "theme", "mode": "dark" })
    ));
    assert!(!is_mutating_tool_call(
        "device_control",
        &json!({ "action": "theme", "mode": "dark", "dry_run": true })
    ));
    assert!(!is_mutating_tool_call(
        "virtual_display",
        &json!({ "action": "list" })
    ));
    assert!(is_mutating_tool_call(
        "virtual_display",
        &json!({ "action": "create" })
    ));
    assert!(!is_mutating_tool_call(
        "virtual_display",
        &json!({ "action": "create", "dry_run": true })
    ));

    // session_info omits v5_tools when empty and includes it when non-empty.
    let without = session_info_reply_with_v5(&both, 1, &[]);
    assert!(without.get("v5_tools").is_none());
    let with = session_info_reply_with_v5(&both, 1, &["ui_tree".into(), "act".into()]);
    assert_eq!(with["v5_tools"], json!(["ui_tree", "act"]));
}

#[tokio::test]
async fn local_backend_v5_tools_owner_stamping_revoke_and_fallback() {
    let dir = temp_sock_dir();
    let holds_path = dir.path().join("holds.json");
    let now = Arc::new(AtomicU64::new(NOW_MS));
    let adb = Arc::new(StubAdbRunner::new("boot-v5-1"));
    let hyd = Arc::new(MockHydraulicsRunner::new(true));

    let clock_fn = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let backend = Arc::new(
        LocalAdbBackend::with_runner(adb.clone())
            .with_hydraulics(hyd.clone())
            .with_holds_path(Some(holds_path.clone()))
            .with_wall_ms(clock_fn),
    );
    let mgr = MobileSessionManager::new(base_clock());
    let h = mgr
        .open_session(dir.path(), local_grant("emulator-5554"), backend.clone())
        .unwrap();

    // session_info advertises v5_tools when hydraulics is available.
    let info = send_json(h.socket_path(), &json!({ "op": "session_info" })).await;
    assert!(
        info["v5_tools"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == "act_and_observe"))
    );

    // device_info reports controller=agent when holds file absent.
    let dev = send_json(
        h.socket_path(),
        &tool_call_msg("device_info", "emulator-5554", 1, json!({})),
    )
    .await;
    assert_eq!(dev["ok"], true);
    assert_eq!(dev["controller"], "agent");

    // ui_tree forwards --compact and --previous-tag.
    hyd.push_json(0, json!({ "ok": true, "tag": VALID_TAG_2, "nodes": [] }));
    let ui = send_json(
        h.socket_path(),
        &tool_call_msg(
            "ui_tree",
            "emulator-5554",
            1,
            json!({ "compact": true, "previous_tag": VALID_TAG }),
        ),
    )
    .await;
    assert_eq!(ui["ok"], true);
    assert_eq!(
        hyd.recorded().pop().unwrap(),
        vec![
            "ui",
            "--serial",
            "emulator-5554",
            "--compact",
            "--previous-tag",
            VALID_TAG,
            "--json"
        ]
    );

    // act dry_run returns planned_argv without invoking hydraulics.
    let calls_before = hyd.recorded().len();
    let dry = send_json(
        h.socket_path(),
        &tool_call_msg(
            "act",
            "emulator-5554",
            1,
            json!({ "action": "tap", "ref": "@e4", "snapshot_id": "snap-1", "if_tag": VALID_TAG, "dry_run": true }),
        ),
    )
    .await;
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["dispatched"], false);
    assert_eq!(hyd.recorded().len(), calls_before);

    // act preserves structured SnapshotChanged error with dispatched: false.
    hyd.push_json(
        1,
        json!({ "ok": false, "code": "SnapshotChanged", "dispatched": false, "error": "stale tag" }),
    );
    let stale = send_json(
        h.socket_path(),
        &tool_call_msg(
            "act",
            "emulator-5554",
            1,
            json!({ "action": "tap", "text": "Continue", "if_tag": VALID_TAG }),
        ),
    )
    .await;
    assert_eq!(stale["error_kind"], "SnapshotChanged");
    assert_eq!(stale["dispatched"], false);

    // act_and_observe runs act, wait for expect, and ui --compact.
    hyd.push_json(0, json!({ "ok": true, "action": "tap" }));
    hyd.push_json(0, json!({ "ok": true, "matched": true }));
    hyd.push_json(
        0,
        json!({
            "ok": true,
            "tag": VALID_TAG_2,
            "snapshot_id": "s2",
            "elements": [{ "text": "Saved", "resource_id": "com.example:id/status", "content_desc": "" }]
        }),
    );
    let aao = send_json(
        h.socket_path(),
        &tool_call_msg(
            "act_and_observe",
            "emulator-5554",
            1,
            json!({ "action": "tap", "text": "Save", "expect": { "absent_text": "Saving..." }, "timeout_ms": 2000 }),
        ),
    )
    .await;
    assert_eq!(aao["ok"], true);
    assert_eq!(aao["dispatched"], true);
    assert_eq!(aao["matched"], true);
    assert_eq!(aao["tag"], VALID_TAG_2);
    let last_three: Vec<Vec<String>> = hyd.recorded().into_iter().rev().take(3).collect();
    assert!(last_three[1].iter().any(|a| a == "--gone"));
    assert!(last_three[2].iter().any(|a| a == "tap"));

    // act_and_observe unmet expect (genuine structured Hydraulics wait timeout with matched=false)
    // returns ok=true, matched=false, dispatched=true.
    hyd.push_json(0, json!({ "ok": true, "action": "tap" }));
    hyd.push_json(
        1,
        json!({ "ok": false, "code": "timeout", "dispatched": false, "mode": "for", "matched": false, "error": "timed out waiting" }),
    );
    hyd.push_json(
        0,
        json!({ "ok": true, "tag": VALID_TAG, "elements": [{ "text": "Saving..." }] }),
    );
    let unmet = send_json(
        h.socket_path(),
        &tool_call_msg(
            "act_and_observe",
            "emulator-5554",
            1,
            json!({ "action": "tap", "text": "Save", "expect": { "text": "Saved" }, "timeout_ms": 1000 }),
        ),
    )
    .await;
    assert_eq!(unmet["ok"], true);
    assert_eq!(unmet["dispatched"], true);
    assert_eq!(unmet["matched"], false);
    assert_eq!(unmet["ui"]["tag"], VALID_TAG);

    // act_and_observe wait subprocess timeout (NOT structured matched=false) returns
    // ObservationFailed with dispatched=true.
    hyd.push_json(0, json!({ "ok": true, "action": "tap" }));
    hyd.push_err("hydraulics command timed out after 6000ms");
    let wait_subproc_to = send_json(
        h.socket_path(),
        &tool_call_msg(
            "act_and_observe",
            "emulator-5554",
            1,
            json!({ "action": "tap", "text": "Save", "expect": { "text": "Saved" }, "timeout_ms": 1000 }),
        ),
    )
    .await;
    assert_eq!(wait_subproc_to["ok"], false);
    assert_eq!(wait_subproc_to["error_kind"], "ObservationFailed");
    assert_eq!(wait_subproc_to["dispatched"], true);

    // act_and_observe mux transport timeout (code=timeout WITHOUT matched=false) returns
    // ObservationFailed with dispatched=true.
    hyd.push_json(0, json!({ "ok": true, "action": "tap" }));
    hyd.push_json(
        1,
        json!({ "ok": false, "code": "timeout", "dispatched": false, "error": "deadline expired before daemon connect" }),
    );
    let wait_mux_to = send_json(
        h.socket_path(),
        &tool_call_msg(
            "act_and_observe",
            "emulator-5554",
            1,
            json!({ "action": "tap", "text": "Save", "expect": { "text": "Saved" }, "timeout_ms": 1000 }),
        ),
    )
    .await;
    assert_eq!(wait_mux_to["ok"], false);
    assert_eq!(wait_mux_to["error_kind"], "ObservationFailed");
    assert_eq!(wait_mux_to["dispatched"], true);

    // act_and_observe activity expectation succeeds against compact UI (no activity field) using
    // activity returned by hydraulics wait.
    hyd.push_json(0, json!({ "ok": true, "action": "tap" }));
    hyd.push_json(
        0,
        json!({ "ok": true, "mode": "for", "matched": true, "activity": "com.example/.MainActivity" }),
    );
    hyd.push_json(
        0,
        json!({ "ok": true, "tag": VALID_TAG_2, "elements": [{ "text": "Home" }] }),
    );
    let act_expect = send_json(
        h.socket_path(),
        &tool_call_msg(
            "act_and_observe",
            "emulator-5554",
            1,
            json!({ "action": "tap", "text": "Home", "expect": { "activity": ".MainActivity" }, "timeout_ms": 1000 }),
        ),
    )
    .await;
    assert_eq!(act_expect["ok"], true);
    assert_eq!(act_expect["dispatched"], true);
    assert_eq!(act_expect["matched"], true);
    assert_eq!(act_expect["activity"], "com.example/.MainActivity");

    // act_and_observe observation RPC failure returns ObservationFailed with dispatched=true.
    hyd.push_json(0, json!({ "ok": true, "action": "tap" }));
    hyd.push_json(
        1,
        json!({ "ok": false, "code": "daemon_unavailable", "dispatched": false, "error": "mux died" }),
    );
    let obs_err = send_json(
        h.socket_path(),
        &tool_call_msg(
            "act_and_observe",
            "emulator-5554",
            1,
            json!({ "action": "tap", "text": "Save" }),
        ),
    )
    .await;
    assert_eq!(obs_err["ok"], false);
    assert_eq!(obs_err["error_kind"], "ObservationFailed");
    assert_eq!(obs_err["dispatched"], true);

    // Arbitrary Hydraulics error code preserves dispatched=false on pre-dispatch rejection.
    hyd.push_json(
        1,
        json!({ "ok": false, "code": "stale_ref", "dispatched": false, "error": "ref expired" }),
    );
    let stale_ref = send_json(
        h.socket_path(),
        &tool_call_msg(
            "act",
            "emulator-5554",
            1,
            json!({ "action": "tap", "ref": "@e9" }),
        ),
    )
    .await;
    assert_eq!(stale_ref["error_kind"], "stale_ref");
    assert_eq!(stale_ref["dispatched"], false);

    // wait_for, device_control, run_batch.
    hyd.push_json(0, json!({ "ok": true }));
    assert_eq!(
        send_json(
            h.socket_path(),
            &tool_call_msg(
                "wait_for",
                "emulator-5554",
                1,
                json!({ "text": "Ready", "condition": "present", "timeout_ms": 1500 }),
            ),
        )
        .await["ok"],
        true
    );
    hyd.push_json(0, json!({ "ok": true, "action": "theme" }));
    assert_eq!(
        send_json(
            h.socket_path(),
            &tool_call_msg(
                "device_control",
                "emulator-5554",
                1,
                json!({ "action": "theme", "mode": "dark" }),
            ),
        )
        .await["ok"],
        true
    );
    assert_eq!(
        hyd.recorded().pop().unwrap(),
        vec![
            "control",
            "theme",
            "--mode",
            "dark",
            "--serial",
            "emulator-5554",
            "--json"
        ]
    );
    hyd.push_json(0, json!({ "ok": true, "action": "clipboard" }));
    assert_eq!(
        send_json(
            h.socket_path(),
            &tool_call_msg(
                "device_control",
                "emulator-5554",
                1,
                json!({ "action": "clipboard_set", "text": "hello" }),
            ),
        )
        .await["ok"],
        true
    );
    assert!(hyd.recorded().pop().unwrap().starts_with(&[
        "control".into(),
        "clipboard".into(),
        "--op".into(),
        "set".into(),
        "--text".into(),
        "hello".into()
    ]));
    hyd.push_json(0, json!({ "ok": true, "steps": 1 }));
    assert_eq!(
        send_json(
            h.socket_path(),
            &tool_call_msg(
                "run_batch",
                "emulator-5554",
                1,
                json!({
                    "steps_json": r#"[{"op":"tap","x":10,"y":20}]"#,
                    "if_tag": VALID_TAG,
                    "capture_on_error": true,
                    "timeout_ms": 3000
                }),
            ),
        )
        .await["ok"],
        true
    );
    let batch_argv = hyd.recorded().pop().unwrap();
    assert!(batch_argv.iter().any(|a| a == "--if-tag"));
    assert!(batch_argv.iter().any(|a| a == "--capture-on-error"));

    // virtual_display create ignores untrusted caller owner and stamps deterministic session owner.
    hyd.push_json(
        0,
        json!({ "ok": true, "lease_id": "lease-abc", "display_id": 7 }),
    );
    let vd = send_json(
        h.socket_path(),
        &tool_call_msg(
            "virtual_display",
            "emulator-5554",
            1,
            json!({ "action": "create", "owner": "evil-caller", "width": 1080, "height": 1920, "dpi": 420 }),
        ),
    )
    .await;
    assert_eq!(vd["ok"], true);
    let create_argv = hyd.recorded().pop().unwrap();
    let owner_idx = create_argv.iter().position(|a| a == "--owner").unwrap();
    let stamped_owner = create_argv[owner_idx + 1].clone();
    assert_ne!(stamped_owner, "evil-caller");
    assert!(stamped_owner.starts_with("swd_"));
    assert!(
        stamped_owner.len() <= 64
            && stamped_owner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    );

    // Activate a human hold -> device_info reports controller=human and all mutations fail pre-dispatch.
    write_holds(
        &holds_path,
        &hold_json(
            "local:emulator-5554",
            "emulator-5554",
            0,
            NOW_MS + 30_000,
            "gui",
        ),
    );
    let held_info = send_json(
        h.socket_path(),
        &tool_call_msg("device_info", "emulator-5554", 1, json!({})),
    )
    .await;
    assert_eq!(held_info["controller"], "human");

    // Read-only run_batch succeeds even while human hold is active.
    hyd.push_json(0, json!({ "ok": true, "steps": 1 }));
    let ro_batch = send_json(
        h.socket_path(),
        &tool_call_msg(
            "run_batch",
            "emulator-5554",
            1,
            json!({ "steps_json": r#"[{"op":"wait","ms":100},{"op":"ui"}]"# }),
        ),
    )
    .await;
    assert_eq!(ro_batch["ok"], true);

    let hyd_before = hyd.recorded().len();
    let adb_before = adb.recorded().len();
    for (tool, req) in [
        ("act", json!({ "action": "tap", "text": "Go" })),
        ("act_and_observe", json!({ "action": "tap", "text": "Go" })),
        (
            "device_control",
            json!({ "action": "theme", "mode": "light" }),
        ),
        ("virtual_display", json!({ "action": "create" })),
        (
            "run_batch",
            json!({ "steps_json": r#"[{"op":"tap","x":1,"y":2}]"# }),
        ),
        ("launch_app", json!({ "package": "com.example.app" })),
    ] {
        let resp = send_json(
            h.socket_path(),
            &tool_call_msg(tool, "emulator-5554", 1, req),
        )
        .await;
        assert_eq!(
            resp["error_kind"], "HumanHoldActive",
            "tool {tool} must fail with HumanHoldActive"
        );
        assert_eq!(resp["dispatched"], false);
    }
    assert_eq!(
        hyd.recorded().len(),
        hyd_before,
        "hold must block hydraulics dispatch"
    );
    assert!(
        adb.recorded()[adb_before..]
            .iter()
            .all(|a| a.iter().any(|s| s == "get-state" || s == "sys.boot_id"))
    );

    // Corrupt holds file fails closed on mutations.
    write_holds(&holds_path, "{broken");
    let corrupt_resp = send_json(
        h.socket_path(),
        &tool_call_msg(
            "act",
            "emulator-5554",
            1,
            json!({ "action": "tap", "text": "Go" }),
        ),
    )
    .await;
    assert_eq!(corrupt_resp["error_kind"], "HumanHoldActive");
    assert_eq!(corrupt_resp["dispatched"], false);

    // Multi-step adb mutation re-checks holds between force-stop and monkey.
    std::fs::remove_file(&holds_path).unwrap();
    let holds_for_hook = holds_path.clone();
    adb.cmd_hook.lock().unwrap().replace(Box::new(move |args| {
        if args.iter().any(|a| a == "force-stop") {
            write_holds(
                &holds_for_hook,
                &hold_json(
                    "local:emulator-5554",
                    "emulator-5554",
                    0,
                    NOW_MS + 30_000,
                    "gui",
                ),
            );
        }
    }));
    let mid_hold = send_json(
        h.socket_path(),
        &tool_call_msg(
            "launch_app",
            "emulator-5554",
            1,
            json!({ "package": "com.example.app", "force_stop": true }),
        ),
    )
    .await;
    assert_eq!(mid_hold["error_kind"], "HumanHoldActive");
    assert_eq!(mid_hold["dispatched"], true);
    assert!(
        !adb.recorded()
            .iter()
            .any(|a| a.iter().any(|s| s == "monkey"))
    );

    // on_revoke reconciles display list (discovering surviving owned lease) and destroys both.
    hyd.push_json(
        0,
        json!({
            "ok": true,
            "displays": [
                { "lease_id": "lease-abc", "owner": stamped_owner },
                { "lease_id": "lease-orphan", "owner": stamped_owner },
                { "lease_id": "lease-other", "owner": "someone-else" }
            ]
        }),
    );
    hyd.push_json(0, json!({ "ok": true, "destroyed": true }));
    hyd.push_json(0, json!({ "ok": true, "destroyed": true }));
    h.shutdown().await.unwrap();
    let tail: Vec<Vec<String>> = hyd.recorded().into_iter().rev().take(3).collect();
    assert!(tail[2].starts_with(&["display".into(), "list".into()]));
    let destroyed_ids: Vec<&str> = tail[..2]
        .iter()
        .filter_map(|argv| {
            let idx = argv.iter().position(|a| a == "--lease-id")?;
            argv.get(idx + 1).map(String::as_str)
        })
        .collect();
    assert!(destroyed_ids.contains(&"lease-abc"));
    assert!(destroyed_ids.contains(&"lease-orphan"));
    assert!(!destroyed_ids.contains(&"lease-other"));
}

#[test]
fn v5_validation_owner_propagation_timeout_budget_and_expect_matching() {
    let g = local_grant("emulator-5554");
    let owner_a = session_display_owner(&g, "123-1");
    let owner_b = session_display_owner(&g, "123-2");
    assert_ne!(
        owner_a, owner_b,
        "sequential sessions must get distinct owners"
    );

    // --owner propagated on ui and act when display_id > 0, never on wait.
    let ui_args = plan_ui_tree("emulator-5554", &json!({ "display_id": 5 }), &owner_a).unwrap();
    assert!(
        ui_args
            .windows(2)
            .any(|w| w == ["--owner", owner_a.as_str()])
    );
    let act_args = plan_act(
        "emulator-5554",
        &json!({ "action": "tap", "text": "OK", "display_id": 5 }),
        &owner_a,
    )
    .unwrap();
    assert!(
        act_args
            .windows(2)
            .any(|w| w == ["--owner", owner_a.as_str()])
    );
    let wait_args = plan_wait(
        "emulator-5554",
        "wait_for",
        &json!({ "text": "OK", "display_id": 5 }),
    )
    .unwrap();
    assert!(!wait_args.iter().any(|a| a == "--owner"));

    // run_batch rejects display_id > 0 at top level or inside any step.
    assert_eq!(
        plan_batch(
            "emulator-5554",
            &json!({ "display_id": 5, "steps_json": r#"[{"op":"tap","x":1,"y":2}]"# }),
        )
        .unwrap_err()
        .error_kind(),
        "ToolUnsupported"
    );
    assert_eq!(
        plan_batch(
            "emulator-5554",
            &json!({ "steps_json": r#"[{"op":"tap","x":1,"y":2,"display_id":3}]"# }),
        )
        .unwrap_err()
        .error_kind(),
        "ToolUnsupported"
    );

    // long-press duration_ms <= 5000, wait timeout_ms <= 30000, snapshot_id requires ref.
    assert!(
        plan_act(
            "emulator-5554",
            &json!({ "action": "long_press", "text": "Hold", "duration_ms": 5001 }),
            &owner_a,
        )
        .is_err()
    );
    assert!(
        plan_act(
            "emulator-5554",
            &json!({ "action": "tap", "text": "OK", "snapshot_id": "s1" }),
            &owner_a,
        )
        .is_err()
    );
    assert!(
        plan_wait(
            "emulator-5554",
            "wait_for",
            &json!({ "text": "OK", "snapshot_id": "s1" }),
        )
        .is_err()
    );
    assert!(
        plan_wait(
            "emulator-5554",
            "wait_for",
            &json!({ "text": "OK", "timeout_ms": 30_001 }),
        )
        .is_err()
    );

    // Subprocess timeout includes 5s overhead above requested timeout_ms.
    assert_eq!(
        call_timeout(&json!({ "timeout_ms": 2_000 })),
        Duration::from_secs(7)
    );

    // ui_matches_expect requires combined positive predicates on one element plus absent_text.
    let ui = json!({
        "activity": "com.example.MainActivity",
        "elements": [
            { "text": "Save", "resource_id": "com.example:id/other", "content_desc": "" },
            { "text": "Cancel", "resource_id": "com.example:id/save_btn", "content_desc": "Cancel button" }
        ]
    });
    assert!(
        !ui_matches_expect(&ui, &json!({ "text": "Save", "id": "save_btn" }), None),
        "split predicates across two elements must not match"
    );
    assert!(ui_matches_expect(
        &ui,
        &json!({ "text": "Cancel", "id": "save_btn", "desc": "Cancel button", "activity": "MainActivity", "absent_text": "Loading" }),
        None,
    ));
    assert!(!ui_matches_expect(
        &ui,
        &json!({ "absent_text": "Save" }),
        None,
    ));
    let compact_ui = json!({ "elements": [{ "text": "Home" }] });
    assert!(!ui_matches_expect(
        &compact_ui,
        &json!({ "activity": ".MainActivity" }),
        None,
    ));
    assert!(ui_matches_expect(
        &compact_ui,
        &json!({ "activity": ".MainActivity" }),
        Some("com.example/.MainActivity"),
    ));

    // Exact structured lease-absence codes only (never message substring matching).
    assert!(is_lease_absent_code("lease_not_found"));
    assert!(is_lease_absent_code("display_expired"));
    assert!(is_lease_absent_code("not_found"));
    assert!(!is_lease_absent_code("timeout"));
    assert!(!is_lease_absent_code("rpc_failed"));
    assert!(!is_lease_absent_code("daemon_unavailable"));
}

#[tokio::test]
async fn revoke_retains_failed_display_lease_and_retries_cleanly() {
    let adb = Arc::new(StubAdbRunner::new("boot-v5-1"));
    let hyd = Arc::new(MockHydraulicsRunner::new(true));
    let backend = LocalAdbBackend::with_runner(adb)
        .with_hydraulics(hyd.clone())
        .with_holds_path(None);
    let grant = local_grant("emulator-5554");

    // Create a lease.
    hyd.push_json(
        0,
        json!({ "ok": true, "lease_id": "lease-sticky", "display_id": 9 }),
    );
    backend
        .execute(
            &grant,
            "virtual_display",
            &json!({ "action": "create" }),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap();

    // First revoke: list ok, destroy returns timeout with "deadline expired" message -> MUST
    // NOT be misclassified as lease-expired; lease is retained and Err returned.
    hyd.push_json(0, json!({ "ok": true, "displays": [] }));
    hyd.push_json(
        1,
        json!({ "ok": false, "code": "timeout", "dispatched": false, "error": "deadline expired before daemon connect" }),
    );
    assert!(backend.on_revoke(&grant, "first").await.is_err());

    // Subsequent create while revoking must fail closed without invoking hydraulics.
    let before = hyd.recorded().len();
    let err = backend
        .execute(
            &grant,
            "virtual_display",
            &json!({ "action": "create" }),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.error_kind(), "SessionRevoked");
    assert_eq!(hyd.recorded().len(), before);

    // Retry revoke: destroys retained lease-sticky cleanly.
    hyd.push_json(0, json!({ "ok": true, "displays": [] }));
    hyd.push_json(0, json!({ "ok": true, "destroyed": true }));
    backend.on_revoke(&grant, "retry").await.unwrap();
    let last_destroy = hyd.recorded().pop().unwrap();
    assert!(
        last_destroy
            .windows(2)
            .any(|w| w == ["--lease-id", "lease-sticky"])
    );
}

#[tokio::test]
async fn concurrent_display_create_during_revoke_destroys_late_lease() {
    use tokio::sync::Notify;

    struct GatedCreateHydraulics {
        started: Notify,
        release: Notify,
        calls: Mutex<Vec<Vec<String>>>,
    }

    impl HydraulicsRunner for GatedCreateHydraulics {
        fn is_available(&self) -> bool {
            true
        }

        fn run_hydraulics<'a>(
            &'a self,
            args: &'a [String],
            _timeout: Duration,
        ) -> EffectFuture<'a, Result<RunOutput, String>> {
            self.calls.lock().unwrap().push(args.to_vec());
            let action = args.get(1).map(String::as_str).unwrap_or("");
            let is_create = action == "create";
            let is_list = action == "list";
            Box::pin(async move {
                if is_create {
                    self.started.notify_waiters();
                    self.release.notified().await;
                    return Ok(RunOutput {
                        status: 0,
                        stdout: json!({ "ok": true, "lease_id": "lease-late", "display_id": 11 })
                            .to_string()
                            .into_bytes(),
                        stderr: Vec::new(),
                        truncated: false,
                    });
                }
                let body = if is_list {
                    json!({ "ok": true, "displays": [] })
                } else {
                    json!({ "ok": true, "destroyed": true })
                };
                Ok(RunOutput {
                    status: 0,
                    stdout: body.to_string().into_bytes(),
                    stderr: Vec::new(),
                    truncated: false,
                })
            })
        }
    }

    let adb = Arc::new(StubAdbRunner::new("boot-v5-1"));
    let hyd = Arc::new(GatedCreateHydraulics {
        started: Notify::new(),
        release: Notify::new(),
        calls: Mutex::new(Vec::new()),
    });
    let backend = Arc::new(
        LocalAdbBackend::with_runner(adb)
            .with_hydraulics(hyd.clone())
            .with_holds_path(None),
    );
    let grant = local_grant("emulator-5554");

    let b1 = Arc::clone(&backend);
    let g1 = grant.clone();
    let create_task = tokio::spawn(async move {
        b1.execute(
            &g1,
            "virtual_display",
            &json!({ "action": "create" }),
            Arc::new(DispatchTracker::new()),
        )
        .await
    });

    // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): wait for gated display create
    tokio::time::timeout(Duration::from_secs(2), hyd.started.notified())
        .await
        .unwrap();

    // Start revoke while create is in flight, then release create so revoke waits cleanly for
    // the spawned create task to compensate `lease-late`.
    let b2 = Arc::clone(&backend);
    let g2 = grant.clone();
    let revoke_task = tokio::spawn(async move { b2.on_revoke(&g2, "concurrent").await });
    tokio::task::yield_now().await;
    hyd.release.notify_waiters();

    let res = create_task.await.unwrap();
    revoke_task.await.unwrap().unwrap();
    assert_eq!(res.unwrap_err().error_kind(), "SessionRevoked");
    let calls = hyd.calls.lock().unwrap().clone();
    assert!(
        calls.iter().any(|c| {
            c.first().map(String::as_str) == Some("display")
                && c.get(1).map(String::as_str) == Some("destroy")
                && c.windows(2).any(|w| w == ["--lease-id", "lease-late"])
        }),
        "late-created lease must be destroyed immediately when revoking"
    );
}

#[tokio::test]
async fn dropped_display_create_future_still_destroys_lease_on_revoke() {
    use tokio::sync::Notify;

    struct GatedDropHydraulics {
        started: Notify,
        release: Notify,
        calls: Mutex<Vec<Vec<String>>>,
    }

    impl HydraulicsRunner for GatedDropHydraulics {
        fn is_available(&self) -> bool {
            true
        }

        fn run_hydraulics<'a>(
            &'a self,
            args: &'a [String],
            _timeout: Duration,
        ) -> EffectFuture<'a, Result<RunOutput, String>> {
            self.calls.lock().unwrap().push(args.to_vec());
            let action = args.get(1).map(String::as_str).unwrap_or("");
            let is_create = action == "create";
            let is_list = action == "list";
            Box::pin(async move {
                if is_create {
                    self.started.notify_waiters();
                    self.release.notified().await;
                    return Ok(RunOutput {
                        status: 0,
                        stdout:
                            json!({ "ok": true, "lease_id": "lease-dropped", "display_id": 12 })
                                .to_string()
                                .into_bytes(),
                        stderr: Vec::new(),
                        truncated: false,
                    });
                }
                let body = if is_list {
                    json!({ "ok": true, "displays": [] })
                } else {
                    json!({ "ok": true, "destroyed": true })
                };
                Ok(RunOutput {
                    status: 0,
                    stdout: body.to_string().into_bytes(),
                    stderr: Vec::new(),
                    truncated: false,
                })
            })
        }
    }

    let adb = Arc::new(StubAdbRunner::new("boot-v5-1"));
    let hyd = Arc::new(GatedDropHydraulics {
        started: Notify::new(),
        release: Notify::new(),
        calls: Mutex::new(Vec::new()),
    });
    let backend = Arc::new(
        LocalAdbBackend::with_runner(adb)
            .with_hydraulics(hyd.clone())
            .with_holds_path(None),
    );
    let grant = local_grant("emulator-5554");

    // Simulate server.rs cancelling backend.execute mid-display-create via tokio::select!.
    let cancel = Arc::new(Notify::new());
    let cancel_rx = Arc::clone(&cancel);
    let b1 = Arc::clone(&backend);
    let g1 = grant.clone();
    let select_handle = tokio::spawn(async move {
        let req = json!({ "action": "create" });
        let exec_fut = b1.execute(
            &g1,
            "virtual_display",
            &req,
            Arc::new(DispatchTracker::new()),
        );
        tokio::select! {
            biased;
            _ = cancel_rx.notified() => "cancelled",
            _ = exec_fut => "finished",
        }
    });

    // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): wait for gated display create
    tokio::time::timeout(Duration::from_secs(2), hyd.started.notified())
        .await
        .unwrap();

    // Cancel (dropping the execute future) while create is still running inside hydraulics.
    cancel.notify_waiters();
    assert_eq!(select_handle.await.unwrap(), "cancelled");

    // Trigger revoke, then release the underlying create RPC.
    let b2 = Arc::clone(&backend);
    let g2 = grant.clone();
    let revoke_task = tokio::spawn(async move { b2.on_revoke(&g2, "cancelled").await });
    tokio::task::yield_now().await;
    hyd.release.notify_waiters();
    revoke_task.await.unwrap().unwrap();

    let calls = hyd.calls.lock().unwrap().clone();
    assert!(
        calls.iter().any(|c| {
            c.first().map(String::as_str) == Some("display")
                && c.get(1).map(String::as_str) == Some("destroy")
                && c.windows(2).any(|w| w == ["--lease-id", "lease-dropped"])
        }),
        "lease created after caller dropped execute future must still be destroyed"
    );
}

#[tokio::test]
async fn local_backend_omits_v5_tools_and_returns_unsupported_when_hydraulics_absent() {
    let dir = temp_sock_dir();
    let adb = Arc::new(StubAdbRunner::new("boot-v5-1"));
    let hyd = Arc::new(MockHydraulicsRunner::new(false));
    let backend = Arc::new(
        LocalAdbBackend::with_runner(adb)
            .with_hydraulics(hyd)
            .with_holds_path(None),
    );
    let mgr = MobileSessionManager::new(base_clock());
    let h = mgr
        .open_session(dir.path(), local_grant("emulator-5554"), backend)
        .unwrap();

    let info = send_json(h.socket_path(), &json!({ "op": "session_info" })).await;
    assert!(info.get("v5_tools").is_none());

    let ui = send_json(
        h.socket_path(),
        &tool_call_msg("ui_tree", "emulator-5554", 1, json!({ "compact": true })),
    )
    .await;
    assert_eq!(ui["error_kind"], "ToolUnsupported");
    assert_eq!(ui["dispatched"], false);

    let dev = send_json(
        h.socket_path(),
        &tool_call_msg("device_info", "emulator-5554", 1, json!({})),
    )
    .await;
    assert_eq!(dev["ok"], true);
    assert_eq!(dev["controller"], "agent");
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn session_reply_too_large_preserves_dispatched_flag() {
    struct OversizedBackend {
        mark_dispatched: bool,
    }

    impl MobileToolBackend for OversizedBackend {
        fn execute<'a>(
            &'a self,
            _grant: &'a MobileSessionGrant,
            _tool: &'a str,
            _request: &'a Value,
            tracker: Arc<DispatchTracker>,
        ) -> EffectFuture<'a, Result<Value, super::ToolBackendError>> {
            let mark = self.mark_dispatched;
            Box::pin(async move {
                if mark {
                    tracker.mark_dispatched();
                }
                let huge = "x".repeat(super::MANAGED_SESSION_MAX_REPLY_BYTES + 1024);
                Ok(json!({ "ok": true, "payload": huge }))
            })
        }

        fn on_revoke<'a>(
            &'a self,
            _grant: &'a MobileSessionGrant,
            _reason: &'a str,
        ) -> EffectFuture<'a, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
    }

    let dir = temp_sock_dir();
    let mgr = MobileSessionManager::new(base_clock());

    let h1 = mgr
        .open_session(
            dir.path(),
            local_grant("emulator-5554"),
            Arc::new(OversizedBackend {
                mark_dispatched: true,
            }),
        )
        .unwrap();
    let r1 = send_json(
        h1.socket_path(),
        &tool_call_msg("tap", "emulator-5554", 1, json!({ "x": 1, "y": 2 })),
    )
    .await;
    assert_eq!(r1["ok"], false);
    assert_eq!(r1["error_kind"], "SessionReplyTooLarge");
    assert_eq!(r1["dispatched"], true);
    h1.shutdown().await.unwrap();

    let h2 = mgr
        .open_session(
            dir.path(),
            local_grant("emulator-5556"),
            Arc::new(OversizedBackend {
                mark_dispatched: false,
            }),
        )
        .unwrap();
    let r2 = send_json(
        h2.socket_path(),
        &tool_call_msg("device_info", "emulator-5556", 1, json!({})),
    )
    .await;
    assert_eq!(r2["ok"], false);
    assert_eq!(r2["error_kind"], "SessionReplyTooLarge");
    assert_eq!(r2["dispatched"], false);
    h2.shutdown().await.unwrap();
}

#[tokio::test]
async fn act_with_empty_expect_and_observe_false_skips_ui_capture() {
    let adb = Arc::new(StubAdbRunner::new("boot-v5-1"));
    let hyd = Arc::new(MockHydraulicsRunner::new(true));
    hyd.push_json(0, json!({ "ok": true, "dispatched": true }));

    let backend = LocalAdbBackend::with_runner(adb)
        .with_hydraulics(hyd.clone())
        .with_holds_path(None);
    let grant = local_grant("emulator-5554");
    let reply = backend
        .execute(
            &grant,
            "act",
            &json!({
                "action": "tap",
                "ref": "@e1",
                "observe": false,
                "expect": {},
            }),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap();
    assert_eq!(reply["ok"], true);
    assert_eq!(hyd.recorded().len(), 1);
    assert_eq!(hyd.recorded()[0][0], "act");
}

#[tokio::test]
async fn revoke_returns_error_when_display_create_still_in_flight() {
    use tokio::sync::Notify;

    struct StuckCreateHydraulics {
        started: Notify,
        release: Notify,
    }

    impl HydraulicsRunner for StuckCreateHydraulics {
        fn is_available(&self) -> bool {
            true
        }

        fn run_hydraulics<'a>(
            &'a self,
            args: &'a [String],
            _timeout: Duration,
        ) -> EffectFuture<'a, Result<RunOutput, String>> {
            let is_create = args.get(1).map(String::as_str) == Some("create");
            Box::pin(async move {
                if is_create {
                    self.started.notify_waiters();
                    self.release.notified().await;
                    return Ok(RunOutput {
                        status: 0,
                        stdout: json!({ "ok": true, "lease_id": "lease-slow", "display_id": 15 })
                            .to_string()
                            .into_bytes(),
                        stderr: Vec::new(),
                        truncated: false,
                    });
                }
                Ok(RunOutput {
                    status: 0,
                    stdout: json!({ "ok": true, "displays": [], "destroyed": true })
                        .to_string()
                        .into_bytes(),
                    stderr: Vec::new(),
                    truncated: false,
                })
            })
        }
    }

    let adb = Arc::new(StubAdbRunner::new("boot-v5-1"));
    let hyd = Arc::new(StuckCreateHydraulics {
        started: Notify::new(),
        release: Notify::new(),
    });
    let backend = Arc::new(
        LocalAdbBackend::with_runner(adb)
            .with_hydraulics(hyd.clone())
            .with_holds_path(None),
    );
    let grant = local_grant("emulator-5554");

    let b1 = Arc::clone(&backend);
    let g1 = grant.clone();
    let create_fut = tokio::spawn(async move {
        b1.execute(
            &g1,
            "virtual_display",
            &json!({ "action": "create" }),
            Arc::new(DispatchTracker::new()),
        )
        .await
    });
    // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): wait for gated display create
    tokio::time::timeout(Duration::from_secs(2), hyd.started.notified())
        .await
        .unwrap();

    // Create stays blocked past REVOKE_IN_FLIGHT_WAIT (2s), so on_revoke must return Err
    // (leaving CleanupPending scheduled) rather than silently returning Ok(()).
    let err = backend.on_revoke(&grant, "timeout").await.unwrap_err();
    assert!(
        err.contains("still in flight"),
        "expected in-flight revoke error, got: {err}"
    );

    // Once the slow create finally finishes, its task compensates and retry revoke succeeds.
    hyd.release.notify_waiters();
    let _ = create_fut.await;
    backend.on_revoke(&grant, "retry").await.unwrap();
}
