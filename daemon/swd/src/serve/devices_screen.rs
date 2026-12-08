//! Federated screen-sharing control-plane helpers for [`super::devices::Coordinator`].
//!
//! Keeps `swd` strictly a signaling control plane: validates offers/answers, enforces
//! caller authorization and separate hosted vs viewed session ownership, sanitizes remote
//! QUIC candidates against WhoIs-verified Tailscale IPs, and coordinates start/stop with
//! local `plugged-in-agent` and `sw-federation`. Zero video or QUIC packets pass through `swd`.
//! Offers and answers alike pass the Seat v2 fail-closed sanitizer in `devices/sanitize.rs`.

use serde_json::{Value, json};
use sw_federation::PeerSeatCaller;
use sw_kernel::{Code, EffectError};
use sw_transport::ScreenStartParams;

use super::devices::Coordinator;
use super::devices::sanitize::{self, DirectScreenOfferParams, HOST_DIALS_VIEWER};
use super::devices_agent::{
    HostedScreenLink, ScreenSpec, ViewedScreenLink, agent_screen_offer, call_local_agent, fail,
    generate_session_id, locked, peer_display_name, select_enrolled_peer,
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
            let mut q = locked(&self.pending_screen_cleanups);
            std::mem::take(&mut *q)
        };
        let mut still_pending = Vec::new();
        for link in batch {
            if link.agent_owned {
                stop_agent_screen_best_effort(&link.session_id).await;
            }
            if let Err(err) = self
                .federation
                .peer_seat_screen_stop(&link.daemon, Some(&link.session_id))
                .await
                && err.reason.as_str() != "SW_DEVICE_STOP_FORBIDDEN"
            {
                still_pending.push(link);
            }
        }
        if !still_pending.is_empty() {
            let mut q = locked(&self.pending_screen_cleanups);
            q.extend(still_pending);
        }
    }

    fn enqueue_cleanup(&self, link: ViewedScreenLink) {
        let mut q = locked(&self.pending_screen_cleanups);
        if !q
            .iter()
            .any(|l| l.daemon == link.daemon && l.session_id == link.session_id)
        {
            q.push(link);
        }
    }

    fn clear_hosted_if_gen(&self, generation: u64) {
        let mut guard = locked(&self.active_hosted_screen);
        if guard.as_ref().is_some_and(|l| l.generation == generation) {
            *guard = None;
        }
    }

    pub(super) async fn accept_screen_offer_impl(
        &self,
        caller: PeerSeatCaller,
        mut offer: Value,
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
        // Fail closed before plugged-in-agent sees the offer: under `host_dials_viewer` the
        // host dials these candidates, so loopback or metadata addresses must never survive.
        let more = self.federation.peer_tailscale_ips(&caller.peer).await;
        let verified_ts_ips = sanitize::merge_ips(caller.caller_ip, more);
        let validated =
            sanitize::validate_screen_offer(&mut offer, &caller.peer, &verified_ts_ips)?;
        let session_id = validated.session_id;
        let viewer_pin = validated.viewer_node_id;

        let _host_guard = self.screen_host_lock.lock().await;

        // Reconcile existing hosted slot atomically before talking to plugged-in-agent.
        let existing = { locked(&self.active_hosted_screen).clone() };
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
            let mut active = locked(&self.active_hosted_screen);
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
        let mut answer = resp.get("answer").cloned().unwrap_or(resp);
        // ADR-004 §1: the binding token is never echoed inside a `ScreenShareAnswer`.
        if let Some(obj) = answer.as_object_mut() {
            let _ = obj.remove("session_binding_token");
        }
        if answer.get("readiness").and_then(Value::as_str) == Some("ready") {
            let mut active = locked(&self.active_hosted_screen);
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

        let (has_hosted_slot, matched_gen) = {
            let guard = locked(&self.active_hosted_screen);
            let has_slot = guard.is_some();
            let matched = guard.as_ref().and_then(|link| {
                (link.daemon == caller.peer.daemon
                    && link.node == caller.peer.node
                    && link.session_id == session_id)
                    .then_some(link.generation)
            });
            (has_slot, matched)
        };

        // If swd restarted while plugged-in-agent kept hosting, reconcile against agent descriptor.
        if matched_gen.is_none() {
            if has_hosted_slot {
                return Err(fail(
                    Code::DecisionDenied,
                    "SW_DEVICE_STOP_FORBIDDEN",
                    format!(
                        "peer {} does not own active screen-sharing session {session_id}",
                        caller.peer.daemon
                    ),
                ));
            }
            match self.agent_hosted_screen_session().await {
                Some((sid, peer_id))
                    if sid == session_id
                        && peer_id.as_deref() == Some(caller.peer.daemon.as_str()) => {}
                Some(_) => {
                    return Err(fail(
                        Code::DecisionDenied,
                        "SW_DEVICE_STOP_FORBIDDEN",
                        format!(
                            "peer {} does not own active screen-sharing session {session_id}",
                            caller.peer.daemon
                        ),
                    ));
                }
                None => {
                    return Ok(json!({
                        "kind": "ok",
                        "message": "Screen session already inactive",
                    }));
                }
            }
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
        params: ScreenStartParams,
    ) -> Result<Value, EffectError> {
        let _view_guard = self.screen_view_lock.lock().await;
        let spec = ScreenSpec::parse(&params)?;
        let agent_owned = spec.viewer_node_id.is_none();

        self.drain_pending_screen_cleanups().await;

        let remote_peers = self.federation.enrolled_remote_peers().await?;
        let target = select_enrolled_peer(remote_peers, &params.peer)?;

        // Cleanly stop only a prior *viewed* session (never clobbering an incoming hosted session!).
        let prior_viewed = { locked(&self.active_viewed_screen).clone() };
        if let Some(prev) = prior_viewed {
            if prev.agent_owned {
                stop_agent_screen_best_effort(&prev.session_id).await;
            }
            if let Err(err) = self
                .federation
                .peer_seat_screen_stop(&prev.daemon, Some(&prev.session_id))
                .await
                && err.reason.as_str() != "SW_DEVICE_STOP_FORBIDDEN"
            {
                self.enqueue_cleanup(prev.clone());
            }
            let mut guard = locked(&self.active_viewed_screen);
            if guard
                .as_ref()
                .is_some_and(|l| l.generation == prev.generation)
            {
                *guard = None;
            }
        }

        let peer_label = peer_display_name(&target);
        let session_id = generate_session_id("screen-");
        let (offer, binding_token, expires_at_unix_s) = self
            .prepare_screen_offer(&session_id, &target.daemon, &peer_label, &spec, &params)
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
        let more = self.federation.peer_tailscale_ips(&target).await;
        let verified_ts_ips = sanitize::merge_ips(Some(peer_answer.remote_ip), more);
        let mut answer = peer_answer.answer;
        let ready = answer.get("readiness").and_then(Value::as_str) == Some("ready");
        let checked = sanitize::validate_screen_answer(
            &mut answer,
            &session_id,
            spec.direction,
            &target,
            &peer_label,
            &verified_ts_ips,
        );
        let grant = match checked {
            Err(err) => Err(err),
            Ok(()) if agent_owned => call_local_agent(&json!({
                "op": "commit_screen_viewer",
                "session_id": session_id,
                "answer": answer,
            }))
            .await
            .and_then(|commit| match commit.get("viewer_grant") {
                Some(grant) => Ok(grant.clone()),
                None => sanitize::build_viewer_session_grant(
                    &answer,
                    &peer_label,
                    &binding_token,
                    expires_at_unix_s,
                ),
            }),
            Ok(()) => sanitize::build_viewer_session_grant(
                &answer,
                &peer_label,
                &binding_token,
                expires_at_unix_s,
            ),
        };
        let viewer_grant = match grant {
            Ok(grant) => grant,
            Err(err) => {
                // A host that never got ready holds nothing to stop.
                if ready {
                    self.rollback_started_view(
                        &target.daemon,
                        &target.node,
                        &session_id,
                        agent_owned,
                    )
                    .await;
                } else if agent_owned {
                    stop_agent_screen_best_effort(&session_id).await;
                }
                return Err(err);
            }
        };

        self.invalidate_peer_cache(&target.daemon);
        let generation = self.next_screen_generation();
        {
            let mut active = locked(&self.active_viewed_screen);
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
            "viewer_grant": viewer_grant,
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

    /// The v2 offer, its `session_binding_token` and expiry: built here for a client-owned
    /// viewer, or prepared by the local agent when it owns the viewer identity.
    async fn prepare_screen_offer(
        &self,
        session_id: &str,
        peer_daemon_id: &str,
        peer_label: &str,
        spec: &ScreenSpec,
        params: &ScreenStartParams,
    ) -> Result<(Value, String, u64), EffectError> {
        let now_unix_s = u64::try_from(self.clock.now().as_second()).unwrap_or(0);
        if let Some(viewer_node_id) = spec.viewer_node_id.as_deref() {
            let (control, media) = if spec.direction == HOST_DIALS_VIEWER {
                let own = self.federation.tailscale_status(false).await;
                let own = own.map(|s| s.addresses()).unwrap_or_default();
                let (c, m) = (&params.control_candidates, &params.media_candidates);
                sanitize::sanitize_local_candidates(c, m, &own)?
            } else {
                (Vec::new(), Vec::new())
            };
            let (offer, token) = sanitize::build_direct_screen_offer(&DirectScreenOfferParams {
                session_id,
                viewer_node_id,
                viewer_media_node_id: spec.viewer_media_node_id.as_deref(),
                viewer_label: &crate::config::short_host_name(),
                source_mode: spec.source_mode,
                pin_scheme: spec.pin_scheme,
                direction: spec.direction,
                permissions: spec.permissions,
                allow_input: spec.allow_input,
                control_candidates: &control,
                media_candidates: &media,
                now_unix_s,
            });
            let expires = now_unix_s.saturating_add(sanitize::SCREEN_OFFER_TTL_SECS);
            return Ok((offer, token, expires));
        }
        let prep = call_local_agent(&json!({
            "op": "prepare_screen_viewer",
            "session_id": session_id,
            "peer_daemon_id": peer_daemon_id,
            "peer_label": peer_label,
            "source_mode": spec.source_mode,
            "allow_input": spec.allow_input,
            "direction": spec.direction,
            "pin_scheme": spec.pin_scheme,
            "permissions": spec.permissions,
        }))
        .await?;
        let parsed = agent_screen_offer(&prep);
        if parsed.is_err() {
            stop_agent_screen_best_effort(session_id).await;
        }
        parsed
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

        let viewed = { locked(&self.active_viewed_screen).clone() };
        let hosted = { locked(&self.active_hosted_screen).clone() };

        // Determine matching hosted session and matching viewed session BEFORE touching local agent!
        let stop_hosted = match (&peer, &session_id, &hosted) {
            (Some(p), Some(s), Some(h)) if h.daemon == *p && h.session_id == *s => Some(h.clone()),
            (Some(p), None, Some(h)) if h.daemon == *p => Some(h.clone()),
            (None, Some(s), Some(h)) if h.session_id == *s => Some(h.clone()),
            (None, None, Some(h)) => Some(h.clone()),
            _ => None,
        };
        let stop_viewed = match (&peer, &session_id, &viewed) {
            (Some(p), Some(s), Some(v)) if v.daemon == *p && v.session_id == *s => Some(v.clone()),
            (Some(p), None, Some(v)) if v.daemon == *p => Some(v.clone()),
            (None, Some(s), Some(v)) if v.session_id == *s => Some(v.clone()),
            (None, None, Some(v)) => Some(v.clone()),
            (Some(p), Some(s), _) if stop_hosted.is_none() => Some(ViewedScreenLink {
                daemon: p.clone(),
                node: String::new(),
                session_id: s.clone(),
                agent_owned: false,
                generation: 0,
            }),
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
                    let mut guard = locked(&self.active_viewed_screen);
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
                    if err.reason.as_str() == "SW_DEVICE_STOP_FORBIDDEN" {
                        let mut guard = locked(&self.active_viewed_screen);
                        if guard.as_ref().is_some_and(|l| {
                            l.generation == v.generation
                                || (l.daemon == v.daemon
                                    && l.session_id == v.session_id
                                    && (v.node.is_empty() || l.node == v.node))
                        }) {
                            *guard = None;
                        }
                    }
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
    use crate::serve::devices_agent::{
        normalize_node_id_hex, normalize_screen_source_mode, peer_status_row,
    };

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

    fn owner_caller(daemon: &str) -> PeerSeatCaller {
        PeerSeatCaller {
            peer: test_peer(daemon, "node-viewer", None),
            caller_login: Some("owner@example.com".into()),
            local_login: Some("owner@example.com".into()),
            caller_ip: None,
        }
    }

    fn v2_offer(direction: &str, token: &str) -> serde_json::Value {
        json!({
            "protocol_version": 2,
            "session_id": "screen-v2",
            "viewer_node_id": "a".repeat(64),
            "direction": direction,
            "session_binding_token": token,
            "expires_at_unix_s": 1_700_030,
            "control_candidates": [],
            "media_candidates": [],
        })
    }

    #[tokio::test]
    async fn accept_screen_offer_rejects_v1_offers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let coord = test_coordinator(dir.path());
        let v1 = json!({
            "protocol_version": 1,
            "session_id": "screen-v1",
            "viewer_node_id": "a".repeat(64),
            "candidates": [],
            "expires_at_unix_s": 1_700_030,
        });
        let err = coord
            .accept_screen_offer_impl(owner_caller("dmn_viewer"), v1)
            .await
            .unwrap_err();
        assert_eq!(err.reason.as_str(), "SW_DEVICE_SEAT_PROTOCOL");
        assert!(coord.active_hosted_screen.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn host_dials_viewer_offer_cannot_steer_host_at_metadata_or_loopback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let coord = test_coordinator(dir.path());
        let mut offer = v2_offer("host_dials_viewer", &"f".repeat(32));
        offer["control_candidates"] =
            json!([{ "addr": "169.254.169.254:80", "kind": "direct_lan" }]);
        offer["media_candidates"] = json!([{ "addr": "127.0.0.1:5001", "kind": "direct_lan" }]);
        let err = coord
            .accept_screen_offer_impl(owner_caller("dmn_viewer"), offer)
            .await
            .unwrap_err();
        assert_eq!(err.reason.as_str(), "SW_DEVICE_SEAT_NO_CANDIDATES");
        assert!(coord.active_hosted_screen.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn accept_screen_offer_requires_a_well_formed_binding_token() {
        let dir = tempfile::tempdir().expect("tempdir");
        let coord = test_coordinator(dir.path());
        for token in [
            json!("not-hex"),
            json!("ab".repeat(17)),
            json!(7),
            Value::Null,
        ] {
            let mut offer = v2_offer("viewer_dials_host", "");
            offer["session_binding_token"] = token.clone();
            let err = coord
                .accept_screen_offer_impl(owner_caller("dmn_viewer"), offer)
                .await
                .unwrap_err();
            assert_eq!(err.reason.as_str(), "SW_DEVICE_SEAT_PROTOCOL", "{token}");
        }
    }

    #[tokio::test]
    async fn screen_start_rejects_bad_v2_arguments_before_any_io() {
        let dir = tempfile::tempdir().expect("tempdir");
        let coord = test_coordinator(dir.path());
        let base = ScreenStartParams {
            peer: "dmn_host".into(),
            source_mode: "display".into(),
            ..ScreenStartParams::default()
        };
        let cases = [
            ScreenStartParams {
                permissions: Some("interactive".into()),
                ..base.clone()
            },
            ScreenStartParams {
                pin_scheme: Some("md5".into()),
                ..base.clone()
            },
            ScreenStartParams {
                direction: Some("sideways".into()),
                ..base.clone()
            },
            ScreenStartParams {
                viewer_media_node_id: Some("xyz".into()),
                ..base.clone()
            },
        ];
        for params in cases {
            let err = coord.screen_start_impl(params).await.unwrap_err();
            assert_eq!(err.reason.as_str(), "SW_INTENT_ARGUMENTS");
        }
        let spec = ScreenSpec::parse(&ScreenStartParams {
            allow_input: true,
            ..base
        })
        .unwrap();
        assert_eq!((spec.permissions, spec.allow_input), ("interactive", true));
        assert_eq!(spec.direction, "viewer_dials_host");
    }

    #[test]
    fn agent_screen_offer_fails_closed_unless_v2_with_token() {
        let token = "c".repeat(32);
        let good = json!({ "offer": {
            "protocol_version": 2, "session_binding_token": token, "expires_at_unix_s": 9 } });
        let (_, got, expires) = agent_screen_offer(&good).unwrap();
        assert_eq!((got.as_str(), expires), (token.as_str(), 9));
        let v1 = json!({ "offer": { "protocol_version": 1, "expires_at_unix_s": 9 } });
        assert_eq!(
            agent_screen_offer(&v1).unwrap_err().reason.as_str(),
            "SW_DEVICE_SEAT_PROTOCOL"
        );
        let no_token = json!({ "offer": { "protocol_version": 2, "expires_at_unix_s": 9 } });
        assert!(agent_screen_offer(&no_token).is_err());
    }

    #[test]
    fn magicdns_enrolled_peer_retains_verified_tailscale_candidate_and_ranks_link_local_last() {
        // Real enrolment stores MagicDNS name, NOT numeric IP!
        let peer = test_peer(
            "dmn_linux",
            "node-linux",
            Some("actuallymaybe-linux.tail1234.ts.net"),
        );
        let verified_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 1, 9));
        let mut answer = json!({
            "protocol_version": 1,
            "candidates": [
                { "addr": "169.254.10.20:51000", "kind": "direct_lan" },
                { "addr": "100.64.99.99:51000", "kind": "tailscale" },
                { "addr": "100.64.1.9:51000", "kind": "tailscale" },
                { "addr": "8.8.8.8:51000", "kind": "direct_lan" }
            ]
        });
        sanitize::sanitize_kvm_candidates(&mut answer, &peer, &[verified_ip]).unwrap();
        let kept = answer["candidates"].as_array().expect("candidates array");
        // The unverified Tailscale IP and the public address are stripped; link-local ranks last.
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0]["addr"], "100.64.1.9:51000");
        assert_eq!(kept[0]["kind"], "tailscale");
        assert_eq!(kept[1]["addr"], "169.254.10.20:51000");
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
            caller_ip: None,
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
            caller_ip: None,
        };
        let err = coord
            .stop_screen_session_impl(other, "screen-live".into())
            .await
            .unwrap_err();
        assert_eq!(err.code, Code::DecisionDenied);
        assert_eq!(err.reason.as_str(), "SW_DEVICE_STOP_FORBIDDEN");

        // Once the hosted slot is cleared (no active hosted session), a trailing/duplicate stop
        // from an authorized peer succeeds idempotently rather than raising DecisionDenied.
        *coord.active_hosted_screen.lock().unwrap() = None;
        let owner = PeerSeatCaller {
            peer: test_peer("dmn_owner", "node-owner", None),
            caller_login: Some("owner@example.com".into()),
            local_login: Some("owner@example.com".into()),
            caller_ip: None,
        };
        if coord.agent_hosted_screen_session().await.is_none() {
            let ok = coord
                .stop_screen_session_impl(owner, "screen-live".into())
                .await
                .expect("trailing stop when already inactive must succeed idempotently");
            assert_eq!(ok["kind"], json!("ok"));
        }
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
