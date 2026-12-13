//! Federated and self-targeted screen-sharing control-plane helpers for
//! [`super::devices::Coordinator`].
//!
//! Keeps `swd` strictly a signaling control plane: validates offers/answers, enforces
//! caller authorization, per-client-device session ownership, and separate hosted vs viewed
//! session slots, sanitizes QUIC candidates against WhoIs-verified Tailscale IPs, and
//! coordinates start/stop/revocation with local `plugged-in-agent` and `sw-federation`.
//! Zero video or QUIC packets pass through `swd`.

mod start;
mod stop;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_self;

use serde_json::{Value, json};
use sw_federation::PeerSeatCaller;
use sw_kernel::{Code, EffectError};

use super::devices::Coordinator;
use super::devices::sanitize;
use super::devices_agent::{HostedScreenLink, ViewedScreenLink, fail, locked};

fn same_cleanup(left: &ViewedScreenLink, right: &ViewedScreenLink) -> bool {
    left.daemon == right.daemon && left.session_id == right.session_id
}

/// Whether `offer` carries any `control_candidates` or `media_candidates` (or non-array
/// malformed values) that need Tailscale peer-IP allowlist resolution before validation.
/// Standard `viewer_dials_host` offers carry empty arrays, so skipping the local `tailscaled`
/// full-status lookup avoids a serial LocalAPI round-trip on the receiving host.
pub(super) fn offer_has_candidates(offer: &Value) -> bool {
    ["control_candidates", "media_candidates"]
        .into_iter()
        .any(|key| match offer.get(key) {
            None | Some(Value::Null) => false,
            Some(Value::Array(items)) => !items.is_empty(),
            Some(_) => true,
        })
}

impl Coordinator {
    pub(super) async fn stop_agent_screen_best_effort(&self, session_id: &str) {
        let _ = self
            .call_agent(&json!({
                "op": "stop_screen_session",
                "session_id": session_id,
            }))
            .await;
    }

    pub(super) async fn agent_hosted_screen_session(&self) -> Option<(String, Option<String>)> {
        let resp = self.call_agent(&json!({ "op": "status" })).await.ok()?;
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

    // The view lock serializes offers, explicit stops and retries. Rotate before
    // awaiting so a timeout neither loses the stop nor starves the next peer.
    pub(super) async fn retry_one_screen_cleanup(&self) {
        let link = {
            let mut queue = locked(&self.pending_screen_cleanups);
            let Some(link) = queue.first().cloned() else {
                return;
            };
            queue.rotate_left(1);
            link
        };
        if link.daemon.trim().is_empty() || link.session_id.trim().is_empty() {
            return;
        }
        let _ = self.send_screen_stop(&link).await;
    }

    pub(super) fn enqueue_cleanup(&self, link: ViewedScreenLink) {
        let mut queue = locked(&self.pending_screen_cleanups);
        if !queue.iter().any(|entry| same_cleanup(entry, &link)) {
            queue.push(link);
        }
    }

    fn acknowledge_screen_cleanup(&self, link: &ViewedScreenLink) {
        if let Err(error) = self.seat.store.clear_screen_cleanup(link) {
            tracing::warn!(error = %error.message, "seat.screen: could not acknowledge pending stop");
        } else {
            locked(&self.pending_screen_cleanups).retain(|entry| !same_cleanup(entry, link));
        }
        let mut viewed = locked(&self.active_viewed_screen);
        if viewed.as_ref().is_some_and(|entry| entry == link) {
            *viewed = None;
        }
    }

    pub(super) fn clear_hosted_if_gen(&self, generation: u64) {
        let mut guard = locked(&self.active_hosted_screen);
        if guard.as_ref().is_some_and(|l| l.generation == generation) {
            *guard = None;
        }
    }

    /// Immediately tears down any active hosted or viewed screen session owned by a revoked
    /// enrolled client device so media ceases and any held input keys release at once.
    pub(super) async fn revoke_client_device_screens(&self, device_id: &str) {
        let _view_guard = self.screen_view_lock.lock().await;
        let host_guard = self.screen_host_lock.lock().await;

        let hosted = {
            let guard = locked(&self.active_hosted_screen);
            guard
                .as_ref()
                .filter(|l| l.owner_client_device_id.as_deref() == Some(device_id))
                .cloned()
        };
        if let Some(link) = hosted {
            self.stop_agent_screen_best_effort(&link.session_id).await;
            self.clear_hosted_if_gen(link.generation);
        }

        drop(host_guard);
        let viewed = {
            let guard = locked(&self.active_viewed_screen);
            guard
                .as_ref()
                .filter(|l| l.owner_client_device_id.as_deref() == Some(device_id))
                .cloned()
        };
        if let Some(link) = viewed {
            let _ = self.stop_viewed_link(&link).await;
            let mut guard = locked(&self.active_viewed_screen);
            if guard
                .as_ref()
                .is_some_and(|l| l.generation == link.generation)
            {
                *guard = None;
            }
        }
    }

    pub(super) async fn accept_screen_offer_impl(
        &self,
        caller: PeerSeatCaller,
        mut offer: Value,
    ) -> Result<Value, EffectError> {
        // G1 + G2: a target-local grant (the controller's own, when it signed a request, or
        // the relaying daemon's) admits the offer; the same login no longer does.
        let admission = self.admit_screen_offer(&caller, &mut offer)?;
        tracing::info!(
            peer = %caller.peer.daemon,
            grant = %admission.grant.grant_id,
            controller = ?admission.controller_key_id,
            input = admission.effective.input,
            "seat.screen: offer admitted by a target-local grant"
        );
        // Fail closed before plugged-in-agent sees the offer: under `host_dials_viewer` the
        // host dials these candidates, so loopback or metadata addresses must never survive.
        let more = if offer_has_candidates(&offer) {
            self.federation.peer_tailscale_ips(&caller.peer).await
        } else {
            Vec::new()
        };
        let verified_ts_ips = sanitize::merge_ips(caller.caller_ip, more);
        let validated =
            sanitize::validate_screen_offer(&mut offer, &caller.peer, &verified_ts_ips)?;
        let session_id = validated.session_id;
        let viewer_pin = validated.viewer_node_id;

        let _host_guard = self.screen_host_lock.lock().await;

        // Reconcile existing hosted slot atomically before talking to plugged-in-agent.
        let existing = { locked(&self.active_hosted_screen).clone() };
        if let Some(prev) = existing {
            let same_owner = prev.owner_client_device_id.is_none()
                && prev.daemon == caller.peer.daemon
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
                owner_client_device_id: None,
                controller_key_id: admission.controller_key_id.clone(),
                generation,
                pending: true,
            });
        }

        let resp = match self
            .call_agent(&json!({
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
        // Exact ownership of the live session is proof enough to stop it: a relaying daemon
        // that carried a controller's signed request (G2) holds no daemon grant of its own
        // here. A caller that owns nothing still needs an explicit daemon grant.
        let _host_guard = self.screen_host_lock.lock().await;

        let (has_hosted_slot, matched_gen) = {
            let guard = locked(&self.active_hosted_screen);
            let has_slot = guard.is_some();
            let matched = guard.as_ref().and_then(|link| {
                (link.owner_client_device_id.is_none()
                    && link.daemon == caller.peer.daemon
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
                    if !self.is_authorized_caller(&caller) {
                        return Err(super::devices::seat_model::grant_required(
                            &format!("peer daemon {}", caller.peer.daemon),
                            super::devices::seat_model::HOST_SEAT,
                        ));
                    }
                    return Ok(json!({
                        "kind": "ok",
                        "message": "Screen session already inactive",
                    }));
                }
            }
        }

        let resp = self
            .call_agent(&json!({
                "op": "stop_screen_session",
                "session_id": session_id,
            }))
            .await?;
        if let Some(generation) = matched_gen {
            self.clear_hosted_if_gen(generation);
        }
        Ok(resp)
    }
}
