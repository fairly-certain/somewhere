//! Golden wire-contract parity tests between `swd::mobile_session`, `cradle`'s managed session
//! protocol, and the CLI's `contract.ErrorResponse` envelope (including actionable `error.hint`).

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::{Value, json};

use super::backend::ToolBackendError;
use super::http::{MOBILE_HTTP_ERROR_REASONS, mobile_error_hint, mobile_http_error};
use super::policy::{
    MANAGED_SESSION_SOCKET_MAX_BYTES, WireRequest, error_reply, parse_wire_request,
    session_info_reply,
};
use super::tests::{FakeBackend, base_clock, base_grant, send_json, temp_sock_dir};
use super::{MobileSessionManager, MobileTargetKind};

#[test]
fn socket_path_limit_matches_cradle_sun_path_contract() {
    assert_eq!(MANAGED_SESSION_SOCKET_MAX_BYTES, 103);
}

#[test]
fn session_info_reply_matches_cradle_managed_session_info_fields() {
    let mut grant = base_grant();
    grant.target_kind = MobileTargetKind::Local;
    let info = session_info_reply(&grant, 7);
    let obj = info
        .as_object()
        .expect("session_info reply must be a JSON object");

    let expected: BTreeSet<&str> = [
        "ok",
        "device_id",
        "serial",
        "name",
        "platform",
        "boot_id",
        "fence",
        "capabilities",
        "allowed_packages",
        "allowed_open_prefixes",
    ]
    .into_iter()
    .collect();
    let actual: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    assert_eq!(
        actual, expected,
        "session_info schema drifted from cradle ManagedSessionInfo"
    );

    assert_eq!(info["ok"], true);
    assert_eq!(info["device_id"], "emu-1");
    assert_eq!(info["serial"], "emulator-5554");
    assert_eq!(info["platform"], "android");
    assert_eq!(info["boot_id"], "boot-1");
    assert_eq!(info["fence"], 7);
    assert!(info["name"].is_string());
    assert!(info["capabilities"].is_array());
    assert!(info["allowed_packages"].is_array());
    assert!(info["allowed_open_prefixes"].is_array());
}

#[test]
fn tool_call_request_and_error_reply_wire_envelopes() {
    let line = json!({
        "op": "tool_call",
        "tool": "launch_app",
        "device_id": "emu-1",
        "serial": "emulator-5554",
        "boot_id": "boot-1",
        "fence": 3,
        "request": { "package": "com.example.app" }
    })
    .to_string();
    let parsed = parse_wire_request(&line).expect("valid tool_call must parse");
    match parsed {
        WireRequest::ToolCall(tc) => {
            assert_eq!(tc.tool, "launch_app");
            assert_eq!(tc.device_id, "emu-1");
            assert_eq!(tc.serial, "emulator-5554");
            assert_eq!(tc.boot_id, "boot-1");
            assert_eq!(tc.fence, 3);
            assert_eq!(tc.request["package"], "com.example.app");
        }
        WireRequest::SessionInfo => panic!("expected ToolCall"),
    }

    // Legacy "args" key instead of "request" must fail closed as SessionProtocol.
    let wrong_key = json!({
        "op": "tool_call",
        "tool": "launch_app",
        "device_id": "emu-1",
        "serial": "emulator-5554",
        "boot_id": "boot-1",
        "fence": 3,
        "args": { "package": "com.example.app" }
    })
    .to_string();
    let err = parse_wire_request(&wrong_key).expect_err("missing 'request' must fail");
    assert_eq!(err.error_kind, "SessionProtocol");

    // Verify all 5 canonical error_kind wire strings.
    let ambiguous = error_reply("AmbiguousDispatch", "unknown", Some(true));
    let e_blocked = ToolBackendError::PolicyBlocked("blocked".into());
    let e_revoked = ToolBackendError::SessionRevoked("revoked".into());
    let e_unsup = ToolBackendError::ToolUnsupported("nope".into());
    let e_failed = ToolBackendError::ExecutionFailed("boom".into());
    let kinds = [
        e_blocked.error_kind(),
        e_revoked.error_kind(),
        ambiguous["error_kind"].as_str().unwrap(),
        e_unsup.error_kind(),
        e_failed.error_kind(),
    ];
    assert_eq!(
        kinds,
        [
            "PolicyBlocked",
            "SessionRevoked",
            "AmbiguousDispatch",
            "ToolUnsupported",
            "ToolFailed",
        ]
    );

    let err_obj = error_reply("PolicyBlocked", "denied", Some(false));
    assert_eq!(err_obj["ok"], false);
    assert_eq!(err_obj["dispatched"], false);
    assert_eq!(err_obj["error_kind"], "PolicyBlocked");
    assert_eq!(err_obj["message"], "denied");
}

#[tokio::test]
async fn live_tool_call_success_and_error_envelopes() {
    let dir = temp_sock_dir();
    let mgr = MobileSessionManager::new(base_clock());
    let h = mgr
        .open_session(dir.path(), base_grant(), Arc::new(FakeBackend::default()))
        .unwrap();

    let ok_reply = send_json(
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
    assert_eq!(ok_reply["ok"], true);

    let blocked = send_json(
        h.socket_path(),
        &json!({
            "op": "tool_call",
            "tool": "fleet_run",
            "device_id": "emu-1",
            "serial": "emulator-5554",
            "boot_id": "boot-1",
            "fence": 1,
            "request": {}
        }),
    )
    .await;
    assert_eq!(blocked["ok"], false);
    assert_eq!(blocked["dispatched"], false);
    assert_eq!(blocked["error_kind"], "PolicyBlocked");
    assert!(blocked["message"].as_str().is_some_and(|m| !m.is_empty()));

    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn every_mobile_http_error_reason_emits_valid_error_response_with_hint() {
    let cases = [
        ("SW_MOBILE_LEASE_BUSY", StatusCode::CONFLICT, "lease-held"),
        (
            "SW_MOBILE_ISOLATION_DENIED",
            StatusCode::FORBIDDEN,
            "decision-denied",
        ),
        (
            "SW_MOBILE_NO_RUNNER",
            StatusCode::SERVICE_UNAVAILABLE,
            "authority-unavailable",
        ),
        (
            "SW_MOBILE_SESSION_NOT_FOUND",
            StatusCode::NOT_FOUND,
            "failed",
        ),
        (
            "SW_MOBILE_SESSION_INVALID",
            StatusCode::BAD_REQUEST,
            "failed",
        ),
        (
            "SW_MOBILE_REVOKE_FAILED",
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed",
        ),
    ];

    let listed: BTreeSet<&str> = MOBILE_HTTP_ERROR_REASONS.iter().copied().collect();
    let tested: BTreeSet<&str> = cases.iter().map(|(r, _, _)| *r).collect();
    assert_eq!(
        listed, tested,
        "every reason in MOBILE_HTTP_ERROR_REASONS must be covered"
    );

    let mut seen_hints = BTreeSet::new();
    for (reason, status, expected_code) in cases {
        let resp = mobile_http_error(status, reason, format!("synthetic error for {reason}"));
        assert_eq!(resp.status(), status);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).expect("error body must be JSON");

        assert_eq!(body["ok"], false);
        assert_eq!(body["reason"], reason);
        assert!(body["message"].as_str().is_some_and(|s| !s.is_empty()));

        let err = body["error"]
            .as_object()
            .expect("error object must be present");
        let code = err["code"].as_str().expect("error.code must be a string");
        let err_reason = err["reason"]
            .as_str()
            .expect("error.reason must be a string");
        let message = err["message"]
            .as_str()
            .expect("error.message must be a string");
        let hint = err["hint"].as_str().expect("error.hint must be a string");

        assert_eq!(code, expected_code);
        assert_eq!(err_reason, reason);
        assert!(!message.is_empty());
        assert!(!hint.is_empty());
        assert_eq!(hint, mobile_error_hint(reason));
        assert!(
            seen_hints.insert(hint.to_owned()),
            "duplicate error.hint across reasons: {hint}"
        );
    }

    assert!(mobile_error_hint("SW_MOBILE_LEASE_BUSY").contains("sw mobile session list"));
    assert!(mobile_error_hint("SW_MOBILE_ISOLATION_DENIED").contains("--allow-physical"));
    assert!(mobile_error_hint("SW_MOBILE_NO_RUNNER").contains("--local <serial>"));
    assert!(mobile_error_hint("SW_MOBILE_SESSION_NOT_FOUND").contains("sw mobile session list"));
    assert!(
        mobile_error_hint("SW_MOBILE_SESSION_INVALID").contains("sw mobile session open --help")
    );
    assert!(mobile_error_hint("SW_MOBILE_REVOKE_FAILED").contains("sw mobile session list"));
}
