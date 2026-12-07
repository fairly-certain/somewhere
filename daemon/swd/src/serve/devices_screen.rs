//! Federated screen-sharing control-plane helpers for [`super::devices::Coordinator`].
//!
//! Keeps `swd` strictly a signaling control plane: validates offers/answers, enforces
//! caller authorization and session ownership, sanitizes remote QUIC candidates, and
//! coordinates start/stop with local `plugged-in-agent` and `sw-federation`. Zero video
//! or QUIC packets ever pass through `swd`.

use serde_json::{Value, json};
use sw_federation::PeerSeatCaller;
use sw_kernel::{Code, EffectError};

use super::devices::{ActivePeerLink, Coordinator};
use super::devices_agent::{
    call_local_agent, fail, generate_session_id, peer_display_name, sanitize_answer_candidates,
    select_enrolled_peer,
};

const SCREEN_OFFER_TTL_SECS: u64 = 30;
const SCREEN_PROTOCOL_VERSION: u32 = 1;

pub(super) fn normalize_screen_source_mode(raw: &str) -> Result<&'static str, EffectError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "display" => Ok("display"),
        "virtual" => Ok("virtual"),
        "synthetic" => Ok("synthetic"),
        other => Err(fail(
            Code::Failed,
            "SW_INTENT_ARGUMENTS",
            format!("invalid screen source_mode {other:?} (expected display|virtual|synthetic)"),
        )),
    }
}

pub(super) fn normalize_viewer_node_id(raw: &str) -> Result<String, EffectError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(fail(
            Code::Failed,
            "SW_INTENT_ARGUMENTS",
            "viewer_node_id must be exactly 64 ASCII hexadecimal characters",
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

pub(super) fn build_direct_screen_offer(
    session_id: &str,
    viewer_node_id: &str,
    viewer_label: &str,
    source_mode: &str,
    allow_input: bool,
    now_unix_s: u64,
) -> Value {
    json!({
        "protocol_version": SCREEN_PROTOCOL_VERSION,
        "session_id": session_id,
        "viewer_node_id": viewer_node_id,
        "viewer_label": viewer_label,
        "source_mode": source_mode,
        "allow_input": allow_input,
        "candidates": [],
        "expires_at_unix_s": now_unix_s.saturating_add(SCREEN_OFFER_TTL_SECS),
        "ttl_secs": SCREEN_OFFER_TTL_SECS,
    })
}

pub(super) fn check_screen_answer_ready(
    answer: &Value,
    peer_label: &str,
    peer_daemon: &str,
) -> Result<(), EffectError> {
    if answer.get("readiness").and_then(Value::as_str) == Some("needs_consent") {
        return Err(fail(
            Code::Failed,
            "SW_DEVICE_PERMISSION_REQUIRED",
            format!(
                "peer {peer_label} ({peer_daemon}) needs Screen Recording permission before sharing its screen"
            ),
        ));
    }
    Ok(())
}

pub(super) fn screen_answer_has_candidates(answer: &Value) -> bool {
    answer
        .get("candidates")
        .and_then(Value::as_array)
        .is_some_and(|c| !c.is_empty())
}

impl Coordinator {
    pub(super) async fn accept_screen_offer_impl(
        &self,
        caller: PeerSeatCaller,
        offer: Value,
    ) -> Result<Value, EffectError> {
        if !self.is_authorized_caller(&caller) {
            let label = peer_display_name(&caller.peer);
            return Err(fail(
                Code::DecisionDenied,
                "SW_DEVICE_GRANT_REQUIRED",
                format!(
                    "peer {label} ({}) is not under the same Tailscale login and has no explicit screen-sharing grant in {}",
                    caller.peer.daemon,
                    self.grants_path.display()
                ),
            ));
        }
        let session_id = offer
            .get("session_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                fail(
                    Code::Failed,
                    "SW_INTENT_ARGUMENTS",
                    "screen offer is missing non-empty session_id",
                )
            })?
            .to_owned();
        let resp = call_local_agent(&json!({
            "op": "accept_screen_offer",
            "offer": offer,
            "peer_daemon_id": caller.peer.daemon,
        }))
        .await?;
        let answer = resp.get("answer").cloned().unwrap_or(resp);
        if answer.get("readiness").and_then(Value::as_str) == Some("ready") {
            let mut active = self
                .active_remote_screen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *active = Some(ActivePeerLink {
                daemon: caller.peer.daemon,
                node: caller.peer.node,
                session_id,
            });
        }
        Ok(answer)
    }

    pub(super) async fn stop_screen_session_impl(
        &self,
        caller: PeerSeatCaller,
        session_id: String,
    ) -> Result<Value, EffectError> {
        if !self.is_authorized_caller(&caller) {
            return Err(fail(
                Code::DecisionDenied,
                "SW_DEVICE_GRANT_REQUIRED",
                format!(
                    "peer {} is not authorized to stop this screen-sharing session",
                    caller.peer.daemon
                ),
            ));
        }
        let matches_owner = {
            let guard = self
                .active_remote_screen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.as_ref().is_some_and(|link| {
                link.daemon == caller.peer.daemon
                    && link.node == caller.peer.node
                    && link.session_id == session_id
            })
        };
        if !matches_owner {
            return Err(fail(
                Code::DecisionDenied,
                "SW_DEVICE_STOP_FORBIDDEN",
                format!(
                    "peer {} does not own active screen-sharing session {session_id}",
                    caller.peer.daemon
                ),
            ));
        }
        let resp = call_local_agent(&json!({
            "op": "stop_screen_session",
            "session_id": session_id,
        }))
        .await?;
        {
            let mut guard = self
                .active_remote_screen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard
                .as_ref()
                .is_some_and(|link| link.session_id == session_id)
            {
                *guard = None;
            }
        }
        Ok(resp)
    }

    pub(super) async fn screen_start_impl(
        &self,
        peer_query: String,
        source_mode: String,
        allow_input: bool,
        viewer_node_id: Option<String>,
    ) -> Result<Value, EffectError> {
        let _screen_guard = self.screen_op_lock.lock().await;
        let source_mode = normalize_screen_source_mode(&source_mode)?;
        let viewer_node_id = viewer_node_id
            .as_deref()
            .map(normalize_viewer_node_id)
            .transpose()?;

        let remote_peers = self.federation.enrolled_remote_peers().await?;
        let target = select_enrolled_peer(remote_peers, &peer_query)?;

        // Cleanly stop any prior active screen-sharing session so we never orphan a remote capture.
        let prior = {
            self.active_remote_screen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        };
        if let Some(prev) = prior {
            let _ = call_local_agent(&json!({
                "op": "stop_screen_session",
                "session_id": prev.session_id,
            }))
            .await;
            let _ = self
                .federation
                .peer_seat_screen_stop(&prev.daemon, Some(&prev.session_id))
                .await;
            let mut guard = self
                .active_remote_screen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard
                .as_ref()
                .is_some_and(|l| l.session_id == prev.session_id)
            {
                *guard = None;
            }
        }

        let peer_label = peer_display_name(&target);
        let session_id = generate_session_id("screen-");

        let offer = self
            .prepare_screen_offer(
                &session_id,
                &target.daemon,
                &peer_label,
                source_mode,
                allow_input,
                viewer_node_id.as_deref(),
            )
            .await?;

        let mut answer = self
            .federation
            .peer_seat_screen_offer(&target.daemon, offer)
            .await?;
        check_screen_answer_ready(&answer, &peer_label, &target.daemon)?;

        sanitize_answer_candidates(&mut answer, &target);
        if !screen_answer_has_candidates(&answer) {
            let _ = self
                .federation
                .peer_seat_screen_stop(&target.daemon, Some(&session_id))
                .await;
            let _ = call_local_agent(&json!({
                "op": "stop_screen_session",
                "session_id": session_id,
            }))
            .await;
            return Err(fail(
                Code::AuthorityUnavailable,
                "SW_DEVICE_SEAT_NO_CANDIDATES",
                format!(
                    "peer {peer_label} ({}) returned no reachable Tailscale or private LAN candidates for screen sharing",
                    target.daemon
                ),
            ));
        }

        self.invalidate_peer_cache(&target.daemon);
        {
            let mut active = self
                .active_remote_screen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *active = Some(ActivePeerLink {
                daemon: target.daemon.clone(),
                node: target.node.clone(),
                session_id: session_id.clone(),
            });
        }

        Ok(json!({
            "session_id": session_id,
            "peer": target.daemon,
            "peer_label": peer_label,
            "answer": answer,
            "message": format!("Screen sharing ready with {peer_label}"),
        }))
    }

    async fn prepare_screen_offer(
        &self,
        session_id: &str,
        peer_daemon_id: &str,
        peer_label: &str,
        source_mode: &str,
        allow_input: bool,
        viewer_node_id: Option<&str>,
    ) -> Result<Value, EffectError> {
        let mut req = json!({
            "op": "prepare_screen_viewer",
            "session_id": session_id,
            "peer_daemon_id": peer_daemon_id,
            "peer_label": peer_label,
            "source_mode": source_mode,
            "allow_input": allow_input,
        });
        if let Some(hex) = viewer_node_id
            && let Some(obj) = req.as_object_mut()
        {
            let _ = obj.insert("viewer_node_id".to_owned(), json!(hex));
        }

        match call_local_agent(&req).await {
            Ok(prep) => {
                let mut offer = prep.get("offer").cloned().ok_or_else(|| {
                    fail(
                        Code::Failed,
                        "SW_DEVICE_SEAT_PROTOCOL",
                        "local plugged-in-agent did not return a screen offer",
                    )
                })?;
                if let Some(hex) = viewer_node_id
                    && let Some(obj) = offer.as_object_mut()
                {
                    let _ = obj.insert("viewer_node_id".to_owned(), json!(hex));
                }
                Ok(offer)
            }
            Err(err)
                if viewer_node_id.is_some()
                    && err.reason.as_str() == "SW_DEVICE_AGENT_UNAVAILABLE" =>
            {
                let hex = viewer_node_id.expect("checked is_some");
                let now_unix_s = u64::try_from(self.clock.now().as_second()).unwrap_or(0);
                Ok(build_direct_screen_offer(
                    session_id,
                    hex,
                    &crate::config::short_host_name(),
                    source_mode,
                    allow_input,
                    now_unix_s,
                ))
            }
            Err(err) => Err(err),
        }
    }

    pub(super) async fn screen_stop_impl(
        &self,
        peer: Option<String>,
        session_id: Option<String>,
    ) -> Result<Value, EffectError> {
        let _screen_guard = self.screen_op_lock.lock().await;
        let peer = peer.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        let session_id = session_id
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let local_res = call_local_agent(&json!({
            "op": "stop_screen_session",
            "session_id": session_id,
        }))
        .await;

        let remembered = {
            self.active_remote_screen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        };
        let (target_peer, target_sess) = match (&peer, &session_id, &remembered) {
            (Some(p), Some(s), _) => (Some(p.clone()), Some(s.clone())),
            (Some(p), None, Some(rem)) if rem.daemon == *p => {
                (Some(p.clone()), Some(rem.session_id.clone()))
            }
            (None, Some(s), Some(rem)) if rem.session_id == *s => {
                (Some(rem.daemon.clone()), Some(s.clone()))
            }
            (None, None, Some(rem)) => (Some(rem.daemon.clone()), Some(rem.session_id.clone())),
            _ => (None, None),
        };

        let mut remote_err: Option<String> = None;
        if let (Some(remote_id), Some(sid)) = (&target_peer, &target_sess) {
            self.invalidate_peer_cache(remote_id);
            match self
                .federation
                .peer_seat_screen_stop(remote_id, Some(sid.as_str()))
                .await
            {
                Ok(_) => {
                    let mut guard = self
                        .active_remote_screen
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if guard
                        .as_ref()
                        .is_some_and(|l| l.daemon == *remote_id || l.session_id == *sid)
                    {
                        *guard = None;
                    }
                }
                Err(e) => {
                    remote_err = Some(e.message);
                }
            }
        } else if peer.is_none() && session_id.is_none() {
            let mut guard = self
                .active_remote_screen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = None;
        }

        let local_msg = match local_res {
            Ok(resp) => resp
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Screen sharing stopped")
                .to_owned(),
            Err(e) if e.reason.as_str() == "SW_DEVICE_AGENT_UNAVAILABLE" => {
                if target_peer.is_some() {
                    "Stopped remote screen-sharing session".to_owned()
                } else {
                    "No active screen-sharing session".to_owned()
                }
            }
            Err(e) if remote_err.is_none() && target_peer.is_some() => {
                format!(
                    "Stopped remote screen-sharing session (local agent unavailable: {})",
                    e.message
                )
            }
            Err(e) => return Err(e),
        };
        let message = match remote_err {
            Some(re) => format!("{local_msg} (remote cleanup pending: {re})"),
            None => local_msg,
        };
        Ok(json!({ "message": message }))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;
    use sw_compute::ManualClock;
    use sw_federation::{Federation, Listener, Peer, PeerSeatCaller};
    use sw_kernel::Code;

    use super::*;
    use crate::serve::devices::ActivePeerLink;
    use crate::serve::devices_agent::{peer_status_row, sanitize_answer_candidates};

    fn test_peer(daemon: &str, node: &str, address: Option<&str>) -> Peer {
        serde_json::from_value(json!({
            "daemon": daemon,
            "epoch": 1,
            "node": node,
            "display_name": "Remote Mac",
            "address": address,
            "roles": [],
            "enrolled_at": "2026-11-20T12:00:00Z"
        }))
        .expect("peer json")
    }

    fn test_coordinator(home: &std::path::Path) -> Coordinator {
        let composer = sw_core::Composer::new();
        let fed = Arc::new(Federation::new(
            composer.daemon(),
            None,
            Listener::off(),
            None,
            Vec::new(),
        ));
        let clock = Arc::new(ManualClock::new(
            "2026-11-20T12:00:00Z".parse().expect("ts"),
        ));
        Coordinator::new(fed, home, clock)
    }

    #[test]
    fn source_mode_validation() {
        assert_eq!(normalize_screen_source_mode("display").unwrap(), "display");
        assert_eq!(
            normalize_screen_source_mode(" VIRTUAL ").unwrap(),
            "virtual"
        );
        assert_eq!(
            normalize_screen_source_mode("Synthetic").unwrap(),
            "synthetic"
        );
        let err = normalize_screen_source_mode("webcam").expect_err("invalid mode");
        assert_eq!(err.code, Code::Failed);
        assert_eq!(err.reason.as_str(), "SW_INTENT_ARGUMENTS");
    }

    #[test]
    fn viewer_node_id_validation() {
        let upper = "A".repeat(64);
        assert_eq!(
            normalize_viewer_node_id(&format!("  {upper}  ")).unwrap(),
            "a".repeat(64)
        );
        let mixed = "0123456789abcdefABCDEF0123456789abcdefABCDEF0123456789abcdefABCD";
        assert_eq!(
            normalize_viewer_node_id(mixed).unwrap(),
            mixed.to_ascii_lowercase()
        );
        for bad in [
            "",
            "   ",
            &"a".repeat(63),
            &"a".repeat(65),
            &format!("{}g", "a".repeat(63)),
        ] {
            let err = normalize_viewer_node_id(bad).expect_err("invalid hex must fail");
            assert_eq!(err.code, Code::Failed);
            assert_eq!(err.reason.as_str(), "SW_INTENT_ARGUMENTS");
        }
    }

    #[test]
    fn direct_screen_offer_has_expected_schema() {
        let node_id = "ab".repeat(32);
        let offer = build_direct_screen_offer(
            "screen-1234",
            &node_id,
            "studio-mac",
            "virtual",
            true,
            1_700_000_000,
        );
        assert_eq!(offer["protocol_version"], 1);
        assert_eq!(offer["session_id"], "screen-1234");
        assert_eq!(offer["viewer_node_id"], node_id);
        assert_eq!(offer["viewer_label"], "studio-mac");
        assert_eq!(offer["source_mode"], "virtual");
        assert_eq!(offer["allow_input"], true);
        assert_eq!(offer["candidates"], json!([]));
        assert_eq!(offer["ttl_secs"], 30);
        assert_eq!(offer["expires_at_unix_s"], 1_700_000_030);
    }

    #[test]
    fn check_screen_answer_ready_rejects_needs_consent() {
        let needs = json!({ "readiness": "needs_consent" });
        let err = check_screen_answer_ready(&needs, "Remote Mac", "dmn_remote")
            .expect_err("needs_consent must fail");
        assert_eq!(err.reason.as_str(), "SW_DEVICE_PERMISSION_REQUIRED");
        assert!(err.message.contains("Remote Mac"));

        let ready = json!({ "readiness": "ready" });
        assert!(check_screen_answer_ready(&ready, "Remote Mac", "dmn_remote").is_ok());
    }

    #[test]
    fn candidate_sanitization_filters_untrusted_screen_candidates() {
        let peer = test_peer("dmn_remote", "node-1", Some("https://100.64.1.9:7443"));
        let mut answer = json!({
            "readiness": "ready",
            "candidates": [
                { "addr": "100.64.1.9:51234", "kind": "tailscale" },
                { "addr": "100.64.99.99:51234", "kind": "tailscale" },
                { "addr": "192.168.1.42:51234", "kind": "direct_lan" },
                { "addr": "8.8.8.8:51234", "kind": "direct_lan" },
                { "addr": "100.64.1.9:0", "kind": "tailscale" }
            ]
        });
        sanitize_answer_candidates(&mut answer, &peer);
        assert!(screen_answer_has_candidates(&answer));
        let kept = answer["candidates"].as_array().expect("array");
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0]["addr"], "100.64.1.9:51234");
        assert_eq!(kept[1]["addr"], "192.168.1.42:51234");

        let mut spoofed_only = json!({
            "readiness": "ready",
            "candidates": [
                { "addr": "1.2.3.4:9999", "kind": "direct_lan" },
                { "addr": "100.64.2.2:9999", "kind": "tailscale" }
            ]
        });
        sanitize_answer_candidates(&mut spoofed_only, &peer);
        assert!(!screen_answer_has_candidates(&spoofed_only));
    }

    #[tokio::test]
    async fn accept_screen_offer_refuses_unauthorized_caller_and_empty_session() {
        let dir = tempfile::tempdir().expect("tempdir");
        let coord = test_coordinator(dir.path());
        let peer = test_peer("dmn_other", "node-other", Some("100.64.1.2:7443"));

        let unauthorized = PeerSeatCaller {
            peer: peer.clone(),
            caller_login: Some("mallory@example.com".to_owned()),
            local_login: Some("alice@example.com".to_owned()),
        };
        let err = coord
            .accept_screen_offer_impl(unauthorized, json!({ "session_id": "screen-1" }))
            .await
            .expect_err("unauthorized caller must be refused");
        assert_eq!(err.code, Code::DecisionDenied);
        assert_eq!(err.reason.as_str(), "SW_DEVICE_GRANT_REQUIRED");

        let authorized = PeerSeatCaller {
            peer,
            caller_login: Some("alice@example.com".to_owned()),
            local_login: Some("ALICE@example.com".to_owned()),
        };
        let err = coord
            .accept_screen_offer_impl(authorized, json!({ "session_id": "   " }))
            .await
            .expect_err("blank session_id must fail");
        assert_eq!(err.code, Code::Failed);
        assert_eq!(err.reason.as_str(), "SW_INTENT_ARGUMENTS");
    }

    #[tokio::test]
    async fn stop_screen_session_enforces_authorization_and_exact_ownership() {
        let dir = tempfile::tempdir().expect("tempdir");
        let coord = test_coordinator(dir.path());
        let peer_a = test_peer("dmn_a", "node-a", Some("100.64.1.2:7443"));
        let peer_b = test_peer("dmn_b", "node-b", Some("100.64.1.3:7443"));

        {
            let mut active = coord.active_remote_screen.lock().unwrap();
            *active = Some(ActivePeerLink {
                daemon: "dmn_a".to_owned(),
                node: "node-a".to_owned(),
                session_id: "screen-owner".to_owned(),
            });
        }

        // Unauthorized caller fails closed with SW_DEVICE_GRANT_REQUIRED.
        let unauth = PeerSeatCaller {
            peer: peer_a.clone(),
            caller_login: Some("mallory@example.com".to_owned()),
            local_login: Some("alice@example.com".to_owned()),
        };
        let err = coord
            .stop_screen_session_impl(unauth, "screen-owner".to_owned())
            .await
            .expect_err("unauthorized stop must fail");
        assert_eq!(err.code, Code::DecisionDenied);
        assert_eq!(err.reason.as_str(), "SW_DEVICE_GRANT_REQUIRED");

        // Different daemon fails closed with SW_DEVICE_STOP_FORBIDDEN.
        let wrong_daemon = PeerSeatCaller {
            peer: peer_b,
            caller_login: Some("alice@example.com".to_owned()),
            local_login: Some("alice@example.com".to_owned()),
        };
        let err = coord
            .stop_screen_session_impl(wrong_daemon, "screen-owner".to_owned())
            .await
            .expect_err("non-owner daemon must be forbidden");
        assert_eq!(err.code, Code::DecisionDenied);
        assert_eq!(err.reason.as_str(), "SW_DEVICE_STOP_FORBIDDEN");

        // Same daemon + node but wrong session_id fails closed with SW_DEVICE_STOP_FORBIDDEN.
        let wrong_session = PeerSeatCaller {
            peer: peer_a.clone(),
            caller_login: Some("alice@example.com".to_owned()),
            local_login: Some("alice@example.com".to_owned()),
        };
        let err = coord
            .stop_screen_session_impl(wrong_session, "screen-other".to_owned())
            .await
            .expect_err("wrong session_id must be forbidden");
        assert_eq!(err.code, Code::DecisionDenied);
        assert_eq!(err.reason.as_str(), "SW_DEVICE_STOP_FORBIDDEN");

        // Same daemon + session_id but mismatched Tailscale node fails closed.
        let mut spoofed_node_peer = peer_a;
        spoofed_node_peer.node = "node-spoofed".to_owned();
        let wrong_node = PeerSeatCaller {
            peer: spoofed_node_peer,
            caller_login: Some("alice@example.com".to_owned()),
            local_login: Some("alice@example.com".to_owned()),
        };
        let err = coord
            .stop_screen_session_impl(wrong_node, "screen-owner".to_owned())
            .await
            .expect_err("wrong node must be forbidden");
        assert_eq!(err.code, Code::DecisionDenied);
        assert_eq!(err.reason.as_str(), "SW_DEVICE_STOP_FORBIDDEN");
    }

    #[test]
    fn peer_status_row_includes_roles_on_reachable_and_empty_on_unreachable() {
        let reachable = peer_status_row(
            "dmn_remote",
            "Remote Mac",
            "right",
            Ok(Ok(json!({
                "readiness": "ready",
                "os": "macos",
                "form_factor": "desktop",
                "roles": ["input_sink", "screen_source"]
            }))),
        );
        assert_eq!(reachable["reachable"], true);
        assert_eq!(reachable["roles"], json!(["input_sink", "screen_source"]));

        let unreachable = peer_status_row(
            "dmn_remote",
            "Remote Mac",
            "right",
            Ok(Err(fail(
                Code::AuthorityUnavailable,
                "SW_PEER_OFFLINE",
                "offline",
            ))),
        );
        assert_eq!(unreachable["reachable"], false);
        assert_eq!(unreachable["roles"], json!([]));
    }
}
