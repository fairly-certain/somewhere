//! Federated and self-targeted screen-sharing control-plane helpers for
//! [`super::devices::Coordinator`].
//!
//! Keeps `swd` strictly a signaling control plane: validates offers/answers, enforces
//! caller authorization, per-client-device session ownership, and separate hosted vs viewed
//! session slots, sanitizes QUIC candidates against WhoIs-verified Tailscale IPs, and
//! coordinates start/stop/replace/revocation with local `plugged-in-agent` and
//! `sw-federation`.
//! Zero video or QUIC packets pass through `swd`.

mod replace;
mod replace_host;
mod start;
mod start_view;
mod stop;
mod usb_forwarder;
mod usb_forwarder_leg;
mod usb_forwarder_net;
mod usb_forwarder_sys;
pub(super) use usb_forwarder::UsbBridgeRegistry;
pub(super) use usb_forwarder_net::VerifiedClientNet;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(super) mod tests_self;

use serde_json::{Value, json};
use sw_federation::PeerSeatCaller;
use sw_kernel::{Code, EffectError, EffectFuture};
use tokio::sync::OwnedMutexGuard;

use super::devices::Coordinator;
use super::devices::sanitize;
use super::devices_agent::{
    HostedScreenLink, ScreenCapabilities, ViewedScreenLink, call_local_agent_at, fail, locked,
};

#[derive(Debug, serde::Deserialize)]
struct ActiveAgentScreenSession {
    session_id: String,
    #[serde(default)]
    peer_daemon_id: String,
    role: String,
}

#[derive(Debug)]
enum AgentSessionObservation {
    /// The sessions the agent hosts, at least one.
    Active(Vec<ActiveAgentScreenSession>),
    None,
    Unavailable(EffectError),
    Timeout(EffectError),
}

impl AgentSessionObservation {
    fn from_status(response: Value) -> Self {
        #[derive(serde::Deserialize)]
        struct Descriptor {
            protocol_version: u32,
            readiness: String,
            active_screen_session: Option<ActiveAgentScreenSession>,
            /// Absent from an agent that hosts one session at a time.
            #[serde(default)]
            more_screen_sessions: Vec<ActiveAgentScreenSession>,
        }

        let invalid = || {
            Self::Unavailable(fail(
                Code::Failed,
                "SW_DEVICE_SEAT_PROTOCOL",
                "invalid agent screen status or unverified host identity",
            ))
        };
        if response
            .get("kind")
            .is_some_and(|kind| kind != "status" && kind != "ok")
        {
            return invalid();
        }
        let desc = response.get("descriptor").cloned().unwrap_or(response);
        let Ok(desc) = serde_json::from_value::<Descriptor>(desc) else {
            return invalid();
        };
        if desc.protocol_version == 0 || desc.readiness.trim().is_empty() {
            return invalid();
        }
        let mut hosted = Vec::new();
        for active in desc
            .active_screen_session
            .into_iter()
            .chain(desc.more_screen_sessions)
        {
            match active.role.as_str() {
                _ if active.session_id.trim().is_empty() => return invalid(),
                // This machine viewing elsewhere through its agent. Not a hosted session.
                "viewer" => {}
                "host" if !active.peer_daemon_id.trim().is_empty() => hosted.push(active),
                _ => return invalid(),
            }
        }
        if hosted.is_empty() {
            Self::None
        } else {
            Self::Active(hosted)
        }
    }
}

impl ActiveAgentScreenSession {
    fn is(&self, link: &HostedScreenLink) -> bool {
        self.session_id == link.session_id && self.peer_daemon_id == link.daemon
    }
}

/// The host lock transfers to rollback on cancellation. Keep polling an in-flight
/// accept before stopping: an older agent may publish its host *after* a premature
/// stop has already answered "inactive".
struct PendingHostGuard<'a> {
    coordinator: &'a Coordinator,
    host: Option<OwnedMutexGuard<()>>,
    generation: u64,
    session_id: String,
    replaced: Option<HostedScreenLink>,
    accepting: Option<EffectFuture<'static, Result<Value, EffectError>>>,
}

impl<'a> PendingHostGuard<'a> {
    fn new(
        coordinator: &'a Coordinator,
        host: OwnedMutexGuard<()>,
        link: HostedScreenLink,
    ) -> Result<Self, EffectError> {
        coordinator.seat.store.save_hosted(&link)?;
        Ok(Self {
            coordinator,
            host: Some(host),
            generation: link.generation,
            session_id: link.session_id.clone(),
            replaced: put_hosted(&coordinator.hosted_screens, link),
            accepting: None,
        })
    }

    async fn accept(&mut self, offer: Value, daemon: &str) -> Result<Value, EffectError> {
        let socket = self.coordinator.seat_socket_override.clone();
        let request = json!({"op":"accept_screen_offer", "offer":offer, "peer_daemon_id":daemon});
        let accepting = self.accepting.insert(Box::pin(async move {
            call_local_agent_at(socket.as_deref(), &request).await
        }));
        let response = accepting.await;
        self.accepting = None;
        let resp = match response {
            Ok(resp) => resp,
            Err(err)
                if matches!(
                    err.reason.as_str(),
                    "SW_DEVICE_AGENT_UNAVAILABLE"
                        | "SW_DEVICE_AGENT_UNSAFE_SOCKET"
                        | "SW_DEVICE_AGENT_UID_MISMATCH"
                        | "SW_DEVICE_PERMISSION_REQUIRED"
                        | "SW_DEVICE_SEAT_ERROR"
                ) =>
            {
                // A rejected re-offer leaves the previous session running.
                if let Some(previous) = &self.replaced {
                    self.coordinator.seat.store.save_hosted(previous)?;
                } else {
                    self.coordinator.seat.store.clear_hosted(self.generation)?;
                }
                let mut hosted = locked(&self.coordinator.hosted_screens);
                if let Some(at) = hosted.iter().position(|l| l.generation == self.generation) {
                    hosted.remove(at);
                    hosted.extend(self.replaced.take());
                }
                drop(hosted);
                drop(self.host.take());
                return Err(err);
            }
            Err(err) => {
                self.rollback().await;
                return Err(err);
            }
        };
        let mut answer = resp.get("answer").cloned().unwrap_or(resp);
        // ADR-004 §1: the binding token is never echoed inside a ScreenShareAnswer.
        if let Some(obj) = answer.as_object_mut() {
            let _ = obj.remove("session_binding_token");
        }
        ScreenCapabilities::advertise(&mut answer);
        Ok(answer)
    }

    fn commit(mut self) -> Result<(), EffectError> {
        let mut hosted = locked(&self.coordinator.hosted_screens);
        if let Some(link) = hosted.iter_mut().find(|l| l.generation == self.generation) {
            link.pending = false;
            self.coordinator.seat.store.save_hosted(link)?;
        }
        drop(self.host.take());
        Ok(())
    }

    async fn rollback(&mut self) {
        let (done, wait) = tokio::sync::oneshot::channel();
        self.schedule_stop(Some(done));
        let _ = wait.await;
    }

    fn schedule_stop(&mut self, mut done: Option<tokio::sync::oneshot::Sender<()>>) {
        let Some(mut host) = self.host.take() else {
            return;
        };
        let c = self.coordinator;
        let hosted = c.hosted_screens.clone();
        let store = c.seat.store.clone();
        let generation = self.generation;
        let sid = self.session_id.clone();
        let socket = c.seat_socket_override.clone();
        let accepting = self.accepting.take();
        let clock = c.clock.clone();
        let host_lock = c.screen_host_lock.clone();
        // Keep the reservation pending until the agent confirms this exact stop.
        let mut tasks = locked(&c.host_rollbacks);
        while tasks.try_join_next().is_some() {}
        tasks.spawn(async move {
            if let Some(accept) = accepting {
                let _ = accept.await;
            }
            loop {
                // Teardown can remove the record before a late accept publishes. Only
                // reuse of this ID by a newer offer makes the exact stop unsafe.
                if locked(&hosted)
                    .iter()
                    .any(|l| l.generation > generation && l.session_id == sid)
                {
                    return;
                }
                let req = json!({"op":"stop_screen_session", "session_id":sid});
                let result = call_local_agent_at(socket.as_deref(), &req).await;
                let stopped = matches!(result, Ok(ref reply) if reply["kind"] == "ok");
                if stopped {
                    if let Err(error)=store.clear_hosted(generation) {
                        tracing::warn!(error=%error.message,"seat.screen: rollback record retained");
                    }
                    locked(&hosted).retain(|l| l.generation != generation);
                }
                drop(host);
                if let Some(sender) = done.take() {
                    let _ = sender.send(());
                }
                if stopped {
                    return;
                }
                tracing::warn!(session_id = %sid, "seat.screen: unconfirmed host rollback, retrying");
                clock.sleep(jiff::SignedDuration::from_secs(10)).await;
                host = host_lock.clone().lock_owned().await;
            }
        });
    }
}

/// Record `link`, in place of an earlier record of the same session, which is returned.
fn put_hosted(
    hosted: &std::sync::Mutex<Vec<HostedScreenLink>>,
    link: HostedScreenLink,
) -> Option<HostedScreenLink> {
    let mut hosted = locked(hosted);
    let earlier = hosted
        .iter()
        .position(|l| l.session_id == link.session_id)
        .map(|at| hosted.remove(at));
    hosted.push(link);
    earlier
}

impl Drop for PendingHostGuard<'_> {
    fn drop(&mut self) {
        self.schedule_stop(None);
    }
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

    async fn agent_hosted_screen_session(&self) -> AgentSessionObservation {
        match self.call_agent(&json!({ "op": "status" })).await {
            Ok(response) => AgentSessionObservation::from_status(response),
            Err(err) if err.code == Code::Timeout => AgentSessionObservation::Timeout(err),
            Err(err) => AgentSessionObservation::Unavailable(err),
        }
    }

    /// Forget the sessions the agent no longer hosts, before admitting another. While the stop
    /// of an earlier one is unconfirmed the agent's state is unknown, and nobody else may start.
    async fn forget_ended_hosts(&self) -> Result<(), EffectError> {
        let known = locked(&self.hosted_screens).clone();
        if known.is_empty() {
            return Ok(());
        }
        let active = match self.agent_hosted_screen_session().await {
            AgentSessionObservation::Unavailable(err) | AgentSessionObservation::Timeout(err) => {
                return Err(err);
            }
            AgentSessionObservation::None => Vec::new(),
            AgentSessionObservation::Active(active) => active,
        };
        for link in known {
            if link.pending {
                return Err(fail(
                    Code::Failed,
                    "SW_DEVICE_SEAT_BUSY",
                    format!(
                        "screen sharing session ({}) has not been confirmed stopped yet",
                        link.session_id
                    ),
                ));
            }
            if !active.iter().any(|a| a.is(&link)) {
                self.forget_host(link.generation)?;
            }
        }
        Ok(())
    }

    fn hosted_screen(&self, session_id: &str) -> Option<HostedScreenLink> {
        locked(&self.hosted_screens)
            .iter()
            .find(|l| l.session_id == session_id)
            .cloned()
    }

    /// The remote screen `owner` views through this daemon: a client device, or the local owner.
    pub(super) fn viewed_by(&self, owner: Option<&str>) -> Option<ViewedScreenLink> {
        locked(&self.viewed_screens)
            .iter()
            .find(|l| l.owner_client_device_id.as_deref() == owner)
            .cloned()
    }

    pub(super) fn forget_viewed(&self, link: &ViewedScreenLink) {
        self.usb_bridges
            .remove_matching(&link.session_id, &link.daemon, link.generation);
        locked(&self.viewed_screens).retain(|l| l.generation != link.generation);
    }

    pub(super) fn clear_hosted_if_gen(&self, generation: u64) {
        locked(&self.hosted_screens).retain(|l| l.generation != generation);
    }

    /// Immediately tears down any active hosted or viewed screen session owned by a revoked
    /// enrolled client device so media ceases and any held input keys release at once.
    pub(super) async fn revoke_client_device_screens(
        &self,
        device_id: &str,
    ) -> Result<(), EffectError> {
        let _view_guard = self.screen_view_lock.lock().await;
        let viewed = self.viewed_by(Some(device_id));
        let (remote, local) = tokio::join!(
            async {
                if let Some(link) = viewed {
                    let result = self.stop_viewed_link(&link).await;
                    self.forget_viewed(&link);
                    result?;
                }
                Ok(())
            },
            self.teardown_host(false, |l| l.owner_client_device_id.as_deref()
                == Some(device_id)),
        );
        local?;
        remote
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

        let host_guard = self.screen_host_lock.clone().lock_owned().await;

        self.recheck_screen_admission(Some(&admission), None)
            .await?;
        self.restore_host_for_offer().await?;
        // Reconcile the hosted sessions atomically before talking to plugged-in-agent, which
        // decides how many devices may view at once.
        self.forget_ended_hosts().await?;
        if let Some(prev) = self.hosted_screen(&session_id) {
            let same_owner = prev.owner_client_device_id.is_none()
                && !prev.pending
                && prev.controller_key_id == admission.controller_key_id
                && prev.daemon == caller.peer.daemon
                && prev.node == caller.peer.node
                && prev.viewer_node_id == viewer_pin;
            if !same_owner {
                return Err(fail(
                    Code::Failed,
                    "SW_DEVICE_SEAT_BUSY",
                    format!(
                        "screen sharing session ({session_id}) is already active for another peer"
                    ),
                ));
            }
        }

        self.recheck_screen_admission(Some(&admission), None)
            .await?;
        let mut pending = PendingHostGuard::new(
            self,
            host_guard,
            HostedScreenLink {
                daemon: caller.peer.daemon.clone(),
                node: caller.peer.node,
                session_id,
                viewer_node_id: viewer_pin,
                owner_client_device_id: None,
                controller_key_id: admission.controller_key_id,
                generation: self.next_screen_generation(),
                pending: true,
                seat: Some(admission.grant.target_seat),
                allow_input: Some(admission.effective.input),
            },
        )?;
        let answer = pending.accept(offer, &caller.peer.daemon).await?;
        if answer["readiness"] == "ready" && answer["session_id"] == pending.session_id {
            pending.commit()?;
        } else {
            pending.rollback().await;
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

        self.restore_known_host().await?;
        let forbidden = || {
            fail(
                Code::DecisionDenied,
                "SW_DEVICE_STOP_FORBIDDEN",
                format!(
                    "peer {} does not own active screen-sharing session {session_id}",
                    caller.peer.daemon
                ),
            )
        };
        let matched_gen = match self.hosted_screen(&session_id) {
            Some(link)
                if link.owner_client_device_id.is_none()
                    && link.daemon == caller.peer.daemon
                    && link.node == caller.peer.node =>
            {
                Some(link.generation)
            }
            Some(_) => return Err(forbidden()),
            None => None,
        };

        // If swd restarted while plugged-in-agent kept hosting, reconcile against agent descriptor.
        // Settled records are complete, so there is nothing to ask: two hosts stopping each
        // other's sessions at once must not wait for each other's agent.
        if matched_gen.is_none() {
            let complete = {
                let hosted = locked(&self.hosted_screens);
                !hosted.is_empty() && hosted.iter().all(|l| !l.pending)
            };
            let active = if !complete {
                match self.agent_hosted_screen_session().await {
                    AgentSessionObservation::Unavailable(err)
                    | AgentSessionObservation::Timeout(err) => return Err(err),
                    AgentSessionObservation::Active(active) => active,
                    AgentSessionObservation::None => Vec::new(),
                }
            } else {
                Vec::new()
            };
            match active.iter().find(|a| a.session_id == session_id) {
                Some(active) if active.peer_daemon_id == caller.peer.daemon => {}
                Some(_) => return Err(forbidden()),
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

        let resp = self.confirm_host_stop(&session_id).await?;
        if let Some(generation) = matched_gen {
            self.forget_host(generation)?;
        }
        Ok(resp)
    }
}
