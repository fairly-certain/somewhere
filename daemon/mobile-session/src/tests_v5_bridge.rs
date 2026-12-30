//! End-to-end `LocalAdbBackend` + mock `HydraulicsRunner` tests for Phase 2 v5 tools.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::json;

use super::MobileSessionManager;
use super::local_backend::LocalAdbBackend;
use super::tests::{base_clock, send_json, temp_sock_dir};
use super::tests_v5_holds::{
    MockHydraulicsRunner, NOW_MS, StubAdbRunner, VALID_TAG, VALID_TAG_2, hold_json, local_grant,
    tool_call_msg, write_holds,
};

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
