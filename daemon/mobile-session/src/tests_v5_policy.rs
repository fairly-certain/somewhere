//! Policy gating, validation, and reply-size tests for Phase 2 Hydraulics v5 support.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use sw_kernel_types::EffectFuture;

use super::hydraulics_bridge::{
    call_timeout, is_lease_absent_code, plan_act, plan_batch, plan_ui_tree, plan_wait,
    session_display_owner, ui_matches_expect,
};
use super::local_backend::LocalAdbBackend;
use super::policy::{authorize_tool_call, is_mutating_tool_call, session_info_reply_with_v5};
use super::tests::{base_clock, send_json, temp_sock_dir};
use super::tests_v5_holds::{MockHydraulicsRunner, StubAdbRunner, local_grant, tool_call_msg};
use super::{DispatchTracker, MobileSessionGrant, MobileSessionManager, MobileToolBackend};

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
