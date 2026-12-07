//! Federated screen-sharing control-plane helpers for [`super::devices::Coordinator`].
//!
//! Keeps `swd` strictly a signaling control plane: validates offers/answers, enforces
//! caller authorization and separate hosted vs viewed session ownership, sanitizes remote
//! QUIC candidates against WhoIs-verified Tailscale IPs, and coordinates start/stop with
//! local `plugged-in-agent` and `sw-federation`. Zero video or QUIC packets pass through `swd`.

use std::net::IpAddr;

use serde_json::{Value, json};
use sw_federation::PeerSeatCaller;
use sw_kernel::{Code, EffectError};

use super::devices::Coordinator;
use super::devices_agent::{
    HostedScreenLink, ViewedScreenLink, build_direct_screen_offer, call_local_agent, fail,
    generate_session_id, normalize_node_id_hex, normalize_screen_source_mode, peer_display_name,
    sanitize_answer_candidates, screen_answer_has_candidates, select_enrolled_peer,
    validate_screen_answer,
};

async fn stop_agent_screen_best_effort(session_id: &str) {
    let _ = call_local_agent(&json!({
        "op": "stop_screen_session",
        "session_id": session_id,
    }))
    .await;
}

impl Coordinator {
    async fn agent_hosted_screen_session(&self) -> Option<(String, Option<String>)> {
        let resp = call_local_agent(&json!({ "op": "status" })).await.ok()?;
        let desc = resp.get("descriptor").unwrap_or(&resp);
        let active = desc.get("active_screen_session")?;
        if active.get("role").and_then(Value::as_str) != Some("host") {
            return None;
        }
        let sid = active.get("session_id").and_then(Value::as_str)?.to_owned();
        let peer_id = active
            .get("peer_daemon_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        Some((sid, peer_id))
    }

    async fn drain_pending_screen_cleanups(&self) {
        let batch = {
            let mut q = self
                .pending_screen_cleanups
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *q)
        };
        let mut still_pending = Vec::new();
        for link in batch {
            if link.agent_owned {
                stop_agent_screen_best_effort(&link.session_id).await;
            }
            if self
                .federation
                .peer_seat_screen_stop(&link.daemon, Some(&link.session_id))
                .await
                .is_err()
            {
                still_pending.push(link);
            }
        }
        if !still_pending.is_empty() {
            let mut q = self
                .pending_screen_cleanups
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            q.extend(still_pending);
        }
    }

    fn enqueue_cleanup(&self, link: ViewedScreenLink) {
        let mut q = self
            .pending_screen_cleanups
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !q
            .iter()
            .any(|l| l.daemon == link.daemon && l.session_id == link.session_id)
        {
            q.push(link);
        }
    }

    fn clear_hosted_if_gen(&self, generation: u64) {
        let mut guard = self
            .active_hosted_screen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.as_ref().is_some_and(|l| l.generation == generation) {
            *guard = None;
        }
    }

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
        let viewer_pin = offer
            .get("viewer_node_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                fail(
                    Code::Failed,
                    "SW_INTENT_ARGUMENTS",
                    "screen offer is missing viewer_node_id",
                )
            })?;
        let viewer_pin = normalize_node_id_hex(viewer_pin, "viewer_node_id")?;

        let _host_guard = self.screen_host_lock.lock().await;

        // Reconcile existing hosted slot atomically before talking to plugged-in-agent.
        let existing = {
            self.active_hosted_screen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        };
        if let Some(prev) = existing {
            let same_owner = prev.daemon == caller.peer.daemon
                && prev.node == caller.peer.node
                && prev.session_id == session_id
                && prev.viewer_node_id == viewer_pin;
            if !same_owner {
                // Check if the previous hosted session already disconnected in the agent.
                let still_live = self
                    .agent_hosted_screen_session()
                    .await
                    .is_some_and(|(sid, _)| sid == prev.session_id);
                if still_live || prev.pending {
                    return Err(fail(
                        Code::Failed,
                        "SW_DEVICE_SEAT_BUSY",
                        format!(
                            "screen sharing session ({}) is already active for another peer",
                            prev.session_id
                        ),
                    ));
                }
                self.clear_hosted_if_gen(prev.generation);
            }
        }

        let generation = self.next_screen_generation();
        {
            let mut active = self
                .active_hosted_screen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *active = Some(HostedScreenLink {
                daemon: caller.peer.daemon.clone(),
                node: caller.peer.node.clone(),
                session_id: session_id.clone(),
                viewer_node_id: viewer_pin,
                generation,
                pending: true,
            });
        }

        let resp = match call_local_agent(&json!({
            "op": "accept_screen_offer",
            "offer": offer,
            "peer_daemon_id": caller.peer.daemon,
        }))
        .await
        {
            Ok(r) => r,
            Err(err) => {
                self.clear_hosted_if_gen(generation);
                return Err(err);
            }
        };
        let answer = resp.get("answer").cloned().unwrap_or(resp);
        if answer.get("readiness").and_then(Value::as_str) == Some("ready") {
            let mut active = self
                .active_hosted_screen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(ref mut link) = *active
                && link.generation == generation
            {
                link.pending = false;
            }
        } else {
            self.clear_hosted_if_gen(generation);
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
        let _host_guard = self.screen_host_lock.lock().await;

        let matched_gen = {
            let guard = self
                .active_hosted_screen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.as_ref().and_then(|link| {
                (link.daemon == caller.peer.daemon
                    && link.node == caller.peer.node
                    && link.session_id == session_id)
                    .then_some(link.generation)
            })
        };

        // If swd restarted while plugged-in-agent kept hosting, reconcile against agent descriptor.
        let reconciled = if matched_gen.is_none() {
            self.agent_hosted_screen_session()
                .await
                .is_some_and(|(sid, peer_id)| {
                    sid == session_id && peer_id.as_deref() == Some(caller.peer.daemon.as_str())
                })
        } else {
            false
        };

        if matched_gen.is_none() && !reconciled {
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
        if let Some(generation) = matched_gen {
            self.clear_hosted_if_gen(generation);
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
        let _view_guard = self.screen_view_lock.lock().await;
        let source_mode = normalize_screen_source_mode(&source_mode)?;
        let viewer_node_id = viewer_node_id
            .as_deref()
            .map(|s| normalize_node_id_hex(s, "viewer_node_id"))
            .transpose()?;
        let agent_owned = viewer_node_id.is_none();

        self.drain_pending_screen_cleanups().await;

        let remote_peers = self.federation.enrolled_remote_peers().await?;
        let target = select_enrolled_peer(remote_peers, &peer_query)?;

        // Cleanly stop only a prior *viewed* session (never clobbering an incoming hosted session!).
        let prior_viewed = {
            self.active_viewed_screen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        };
        if let Some(prev) = prior_viewed {
            if prev.agent_owned {
                stop_agent_screen_best_effort(&prev.session_id).await;
            }
            if self
                .federation
                .peer_seat_screen_stop(&prev.daemon, Some(&prev.session_id))
                .await
                .is_err()
            {
                self.enqueue_cleanup(prev.clone());
            }
            let mut guard = self
                .active_viewed_screen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard
                .as_ref()
                .is_some_and(|l| l.generation == prev.generation)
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

        let peer_answer = match self
            .federation
            .peer_seat_screen_offer(&target.daemon, offer)
            .await
        {
            Ok(ans) => ans,
            Err(err) => {
                if agent_owned {
                    stop_agent_screen_best_effort(&session_id).await;
                }
                return Err(err);
            }
        };

        let mut verified_ts_ips: Vec<IpAddr> = vec![peer_answer.remote_ip];
        for ip in self.federation.peer_tailscale_ips(&target).await {
            if !verified_ts_ips.contains(&ip) {
                verified_ts_ips.push(ip);
            }
        }
        let mut answer = peer_answer.answer;

        if let Err(err) = validate_screen_answer(&answer, &session_id, &peer_label, &target.daemon)
        {
            if agent_owned {
                stop_agent_screen_best_effort(&session_id).await;
            }
            return Err(err);
        }

        sanitize_answer_candidates(&mut answer, &target, &verified_ts_ips);
        if !screen_answer_has_candidates(&answer) {
            self.rollback_started_view(&target.daemon, &target.node, &session_id, agent_owned)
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

        // If the local agent owns the viewer identity, complete commit_screen_viewer now.
        if agent_owned
            && let Err(err) = call_local_agent(&json!({
                "op": "commit_screen_viewer",
                "session_id": session_id,
                "answer": answer,
            }))
            .await
        {
            self.rollback_started_view(&target.daemon, &target.node, &session_id, true)
                .await;
            return Err(err);
        }

        self.invalidate_peer_cache(&target.daemon);
        let generation = self.next_screen_generation();
        {
            let mut active = self
                .active_viewed_screen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *active = Some(ViewedScreenLink {
                daemon: target.daemon.clone(),
                node: target.node.clone(),
                session_id: session_id.clone(),
                agent_owned,
                generation,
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

    async fn rollback_started_view(
        &self,
        daemon: &str,
        node: &str,
        session_id: &str,
        agent_owned: bool,
    ) {
        if agent_owned {
            stop_agent_screen_best_effort(session_id).await;
        }
        if self
            .federation
            .peer_seat_screen_stop(daemon, Some(session_id))
            .await
            .is_err()
        {
            self.enqueue_cleanup(ViewedScreenLink {
                daemon: daemon.to_owned(),
                node: node.to_owned(),
                session_id: session_id.to_owned(),
                agent_owned,
                generation: 0,
            });
        }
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
        let _view_guard = self.screen_view_lock.lock().await;
        let _host_guard = self.screen_host_lock.lock().await;
        let peer = peer.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        let session_id = session_id
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        self.drain_pending_screen_cleanups().await;

        let viewed = {
            self.active_viewed_screen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        };
        let hosted = {
            self.active_hosted_screen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        };

        // Determine matching viewed session and matching hosted session BEFORE touching local agent!
        let stop_viewed = match (&peer, &session_id, &viewed) {
            (Some(p), Some(s), Some(v)) if v.daemon == *p && v.session_id == *s => Some(v.clone()),
            (Some(p), None, Some(v)) if v.daemon == *p => Some(v.clone()),
            (None, Some(s), Some(v)) if v.session_id == *s => Some(v.clone()),
            (None, None, Some(v)) => Some(v.clone()),
            (Some(p), Some(s), _) => Some(ViewedScreenLink {
                daemon: p.clone(),
                node: String::new(),
                session_id: s.clone(),
                agent_owned: false,
                generation: 0,
            }),
            _ => None,
        };
        let stop_hosted = match (&peer, &session_id, &hosted) {
            (Some(p), Some(s), Some(h)) if h.daemon == *p && h.session_id == *s => Some(h.clone()),
            (Some(p), None, Some(h)) if h.daemon == *p => Some(h.clone()),
            (None, Some(s), Some(h)) if h.session_id == *s => Some(h.clone()),
            (None, None, Some(h)) => Some(h.clone()),
            _ => None,
        };

        // Peer-scoped stop matching neither active viewed nor hosted session is side-effect free!
        if peer.is_some() && stop_viewed.is_none() && stop_hosted.is_none() {
            return Ok(json!({
                "message": "No matching active screen-sharing session for peer",
            }));
        }

        let mut stopped_any = false;
        // 1. Stop matching hosted (or wildcard/session_id-scoped local) session on plugged-in-agent.
        if let Some(ref h) = stop_hosted {
            let _ = call_local_agent(&json!({
                "op": "stop_screen_session",
                "session_id": h.session_id,
            }))
            .await?;
            self.clear_hosted_if_gen(h.generation);
            stopped_any = true;
        } else if peer.is_none() {
            // Wildcard stop or session_id-only stop (e.g. host stopped after swd restart).
            match call_local_agent(&json!({
                "op": "stop_screen_session",
                "session_id": session_id,
            }))
            .await
            {
                Ok(_) => stopped_any = true,
                Err(e) if e.reason.as_str() == "SW_DEVICE_AGENT_UNAVAILABLE" => {}
                Err(_e) if stop_viewed.is_some() => {}
                Err(e) => return Err(e),
            }
        }

        // 2. Stop matching outgoing viewed session (remote host + agent-owned local viewer).
        if let Some(ref v) = stop_viewed {
            if v.agent_owned {
                stop_agent_screen_best_effort(&v.session_id).await;
            }
            self.invalidate_peer_cache(&v.daemon);
            match self
                .federation
                .peer_seat_screen_stop(&v.daemon, Some(&v.session_id))
                .await
            {
                Ok(_) => {
                    let mut guard = self
                        .active_viewed_screen
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if guard.as_ref().is_some_and(|l| {
                        l.generation == v.generation
                            || (l.daemon == v.daemon
                                && l.session_id == v.session_id
                                && (v.node.is_empty() || l.node == v.node))
                    }) {
                        *guard = None;
                    }
                    stopped_any = true;
                }
                Err(err) => {
                    return Err(fail(
                        err.code,
                        "SW_DEVICE_SCREEN_STOP_PARTIAL",
                        format!(
                            "remote screen-sharing stop failed for {} ({}): {}",
                            v.daemon, v.session_id, err.message
                        ),
                    ));
                }
            }
        }

        let message = if stopped_any {
            "Screen sharing stopped cleanly"
        } else {
            "No active screen-sharing session"
        };
        Ok(json!({ "message": message }))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    use serde_json::json;
    use sw_compute::ManualClock;
    use sw_federation::{Federation, Listener, Peer, PeerSeatCaller};
    use sw_kernel::Code;

    use super::*;
    use crate::serve::devices_agent::{peer_status_row, sanitize_answer_candidates};

    fn test_peer(daemon: &str, node: &str, address: Option<&str>) -> Peer {
        serde_json::from_value(json!({
            "daemon": daemon,
            "epoch": 1,
            "node": node,
            "display_name": "Remote Mac",
            "address": address,
            "roles": ["authority"],
            "this": false,
            "enrolled_at": "2026-01-01T00:00:00Z"
        }))
        .expect("peer fixture")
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
    fn screen_source_mode_and_node_id_validation() {
        assert_eq!(normalize_screen_source_mode("Display").unwrap(), "display");
        assert_eq!(normalize_screen_source_mode("virtual").unwrap(), "virtual");
        assert_eq!(
            normalize_screen_source_mode("synthetic").unwrap(),
            "synthetic"
        );
        assert!(normalize_screen_source_mode("camera").is_err());

        let valid = "A".repeat(64);
        assert_eq!(
            normalize_node_id_hex(&valid, "viewer_node_id").unwrap(),
            "a".repeat(64)
        );
        assert!(normalize_node_id_hex(&"a".repeat(63), "viewer_node_id").is_err());
        assert!(normalize_node_id_hex(&"z".repeat(64), "viewer_node_id").is_err());
    }

    #[test]
    fn direct_screen_offer_matches_plugged_in_schema() {
        let pin = "b".repeat(64);
        let offer =
            build_direct_screen_offer("screen-01", &pin, "macbook", "virtual", false, 1_700_000);
        assert_eq!(offer["protocol_version"], 1);
        assert_eq!(offer["session_id"], "screen-01");
        assert_eq!(offer["viewer_node_id"], pin);
        assert_eq!(offer["viewer_label"], "macbook");
        assert_eq!(offer["source_mode"], "virtual");
        assert_eq!(offer["allow_input"], false);
        assert_eq!(offer["candidates"], json!([]));
        assert_eq!(offer["expires_at_unix_s"], 1_700_030);
        assert_eq!(offer["ttl_secs"], 30);
    }

    #[test]
    fn validate_screen_answer_rejects_malformed_and_non_ready() {
        let pin = "c".repeat(64);
        let good = json!({
            "protocol_version": 1,
            "session_id": "screen-1",
            "host_node_id": pin,
            "readiness": "ready",
        });
        assert!(validate_screen_answer(&good, "screen-1", "Mac", "dmn_1").is_ok());

        let needs_consent = json!({ "readiness": "needs_consent" });
        let err = validate_screen_answer(&needs_consent, "screen-1", "Mac", "dmn_1").unwrap_err();
        assert_eq!(err.reason.as_str(), "SW_DEVICE_PERMISSION_REQUIRED");

        let locked = json!({
            "protocol_version": 1,
            "session_id": "screen-1",
            "host_node_id": pin,
            "readiness": "locked",
        });
        assert!(validate_screen_answer(&locked, "screen-1", "Mac", "dmn_1").is_err());

        let wrong_sid = json!({
            "protocol_version": 1,
            "session_id": "screen-other",
            "host_node_id": pin,
            "readiness": "ready",
        });
        assert!(validate_screen_answer(&wrong_sid, "screen-1", "Mac", "dmn_1").is_err());

        let bad_pin = json!({
            "protocol_version": 1,
            "session_id": "screen-1",
            "host_node_id": "not-a-pin",
            "readiness": "ready",
        });
        assert!(validate_screen_answer(&bad_pin, "screen-1", "Mac", "dmn_1").is_err());
    }

    #[test]
    fn magicdns_enrolled_peer_retains_verified_tailscale_candidate_and_drops_link_local() {
        // Real enrolment stores MagicDNS name, NOT numeric IP!
        let peer = test_peer(
            "dmn_linux",
            "node-linux",
            Some("actuallymaybe-linux.tail1234.ts.net"),
        );
        let verified_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 1, 9));
        let mut answer = json!({
            "candidates": [
                { "addr": "169.254.10.20:51000", "kind": "direct_lan" },
                { "addr": "100.64.99.99:51000", "kind": "tailscale" },
                { "addr": "100.64.1.9:51000", "kind": "tailscale" },
                { "addr": "8.8.8.8:51000", "kind": "direct_lan" }
            ]
        });
        sanitize_answer_candidates(&mut answer, &peer, &[verified_ip]);
        let kept = answer["candidates"].as_array().expect("candidates array");
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0]["addr"], "100.64.1.9:51000");
        assert_eq!(kept[0]["kind"], "tailscale");
    }

    #[test]
    fn hosted_and_viewed_slots_do_not_overwrite_each_other() {
        let dir = tempfile::tempdir().expect("tempdir");
        let coord = test_coordinator(dir.path());
        *coord.active_viewed_screen.lock().unwrap() = Some(ViewedScreenLink {
            daemon: "dmn_a".into(),
            node: "node-a".into(),
            session_id: "screen-view-a".into(),
            agent_owned: false,
            generation: 1,
        });
        *coord.active_hosted_screen.lock().unwrap() = Some(HostedScreenLink {
            daemon: "dmn_b".into(),
            node: "node-b".into(),
            session_id: "screen-host-b".into(),
            viewer_node_id: "d".repeat(64),
            generation: 2,
            pending: false,
        });
        assert_eq!(
            coord
                .active_viewed_screen
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .session_id,
            "screen-view-a"
        );
        assert_eq!(
            coord
                .active_hosted_screen
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .session_id,
            "screen-host-b"
        );
    }

    #[tokio::test]
    async fn peer_scoped_stop_for_unrelated_peer_is_side_effect_free() {
        let dir = tempfile::tempdir().expect("tempdir");
        let coord = test_coordinator(dir.path());
        *coord.active_hosted_screen.lock().unwrap() = Some(HostedScreenLink {
            daemon: "dmn_a".into(),
            node: "node-a".into(),
            session_id: "screen-host-a".into(),
            viewer_node_id: "e".repeat(64),
            generation: 1,
            pending: false,
        });
        let res = coord
            .screen_stop_impl(Some("dmn_other".into()), None)
            .await
            .expect("mismatch stop succeeds with no side effects");
        assert!(
            res["message"]
                .as_str()
                .unwrap()
                .contains("No matching active")
        );
        assert!(coord.active_hosted_screen.lock().unwrap().is_some());
    }

    #[tokio::test]
    async fn accept_screen_offer_refuses_unauthorized_caller() {
        let dir = tempfile::tempdir().expect("tempdir");
        let coord = test_coordinator(dir.path());
        let caller = PeerSeatCaller {
            peer: test_peer("dmn_stranger", "node-stranger", None),
            caller_login: Some("stranger@example.com".into()),
            local_login: Some("owner@example.com".into()),
        };
        let err = coord
            .accept_screen_offer_impl(
                caller,
                json!({ "session_id": "screen-unauth", "viewer_node_id": "a".repeat(64) }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, Code::DecisionDenied);
        assert_eq!(err.reason.as_str(), "SW_DEVICE_GRANT_REQUIRED");
    }

    #[tokio::test]
    async fn stop_screen_session_enforces_exact_ownership() {
        let dir = tempfile::tempdir().expect("tempdir");
        let coord = test_coordinator(dir.path());
        *coord.active_hosted_screen.lock().unwrap() = Some(HostedScreenLink {
            daemon: "dmn_owner".into(),
            node: "node-owner".into(),
            session_id: "screen-live".into(),
            viewer_node_id: "a".repeat(64),
            generation: 1,
            pending: false,
        });
        let other = PeerSeatCaller {
            peer: test_peer("dmn_other", "node-other", None),
            caller_login: Some("owner@example.com".into()),
            local_login: Some("owner@example.com".into()),
        };
        let err = coord
            .stop_screen_session_impl(other, "screen-live".into())
            .await
            .unwrap_err();
        assert_eq!(err.code, Code::DecisionDenied);
        assert_eq!(err.reason.as_str(), "SW_DEVICE_STOP_FORBIDDEN");
    }

    #[test]
    fn peer_status_row_includes_roles_when_reachable_and_empty_when_offline() {
        let summary = json!({
            "readiness": "ready",
            "os": "linux",
            "form_factor": "desktop",
            "roles": ["input_source", "input_sink", "screen_source", "screen_sink"],
        });
        let online = peer_status_row("dmn_linux", "maybe", "left", Ok(Ok(summary)));
        assert_eq!(
            online["roles"],
            json!(["input_source", "input_sink", "screen_source", "screen_sink"])
        );
        let offline = peer_status_row(
            "dmn_linux",
            "maybe",
            "left",
            Ok(Err(fail(
                Code::AuthorityUnavailable,
                "SW_PEER_OFFLINE",
                "timeout",
            ))),
        );
        assert_eq!(offline["roles"], json!([]));
    }
}
