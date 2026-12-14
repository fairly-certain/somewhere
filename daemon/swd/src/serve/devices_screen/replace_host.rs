//! Host side of screen transport replacement (D-022), `POST /v1/peers/seat/screen/replace`.
//!
//! Under `screen_host_lock` the caller must own the accepted hosted session exactly (memory
//! and durable record). Only a session a peer daemon's own grant admitted, or the local
//! owner's self-view, can be replaced. A session a signed controller or an enrolled client
//! device admitted needs a fresh signed start: a relaying daemon holds no proof from the
//! controller, so it must not swap that session's pins. A record from before D-022, which
//! lacks the admitting seat, fails closed the same way.
//!
//! The exact grant that admitted the session (same principal, same seat, `view`, and
//! `input` when the session took input) must still be active, and lockdown off, both before
//! the agent is asked and after it answers. If not, the session stops here. A stop the agent
//! does not confirm keeps the ownership record and is retried, and the refusal says so.
//! Every federation `.await` (address lookups) runs before the lock is taken.

use std::net::IpAddr;

use serde_json::{Value, json};
use sw_federation::PeerSeatCaller;
use sw_kernel::{Code, EffectError};

use super::super::devices::Coordinator;
use super::super::devices::sanitize;
use super::super::devices::seat_model::{self, PrincipalKind};
use super::super::devices_agent::{HostedScreenLink, call_local_agent_at, fail, locked};
use super::replace::{
    REPLACE_OP, ReplaceRequest, SW_DEVICE_STOP_FORBIDDEN, SW_SEAT_GRANT_REVOKED, not_found,
    verify_agent_reply,
};

const SW_UNSUPPORTED: &str = sw_federation::seat::SW_UNSUPPORTED;
const STOP_RETRY_SECS: i64 = 10;

fn unsupported(message: String) -> EffectError {
    fail(Code::Failed, SW_UNSUPPORTED, message)
}

/// Redacts `req.session_binding_token` from an error's message and chain.
pub(super) fn redact_err(err: EffectError, req: &ReplaceRequest) -> EffectError {
    EffectError {
        message: req.redact(&err.message),
        chain: err.chain.iter().map(|c| req.redact(c)).collect(),
        ..err
    }
}

/// An agent error with the request's binding token redacted. A legacy `plugged-in-agent`
/// that does not know the operation answers `SW_UNSUPPORTED`, so the viewer restarts.
fn agent_error(err: EffectError, req: &ReplaceRequest) -> EffectError {
    let err = redact_err(err, req);
    let lower = err.message.to_ascii_lowercase();
    let unknown_op = err.message.trim() == REPLACE_OP
        || (lower.contains("unknown") && lower.contains(REPLACE_OP))
        || lower.contains("unknown op")
        || lower.contains("unknown_op");
    if unknown_op
        && matches!(
            err.reason.as_str(),
            "SW_DEVICE_SEAT_ERROR" | "SW_DEVICE_SEAT_PROTOCOL"
        )
    {
        return unsupported(format!(
            "the local plugged-in-agent predates screen transport replacement ({REPLACE_OP}); \
             restart the session instead"
        ));
    }
    err
}

impl Coordinator {
    /// Host side of `POST /v1/peers/seat/screen/replace`.
    pub(in super::super) async fn accept_screen_replace_impl(
        &self,
        caller: PeerSeatCaller,
        request: Value,
    ) -> Result<Value, EffectError> {
        let mut req = ReplaceRequest::from_wire(request)?;
        if self.seat.store.is_locked_down() {
            return Err(seat_model::lockdown_active());
        }
        // Federation lookups finish before the host lock is taken.
        let more = if req.has_candidates() {
            self.federation.peer_tailscale_ips(&caller.peer).await
        } else {
            Vec::new()
        };
        let ips = sanitize::merge_ips(caller.caller_ip, more);
        req.sanitize_peer_candidates(&caller.peer, &ips)?;
        let own_ips = self.own_tailscale_ips().await;
        let answer = self
            .replace_hosted(
                &caller.peer.daemon,
                &caller.peer.node,
                &req,
                &own_ips,
                false,
            )
            .await?;
        tracing::info!(
            peer = %caller.peer.daemon,
            session_id = %req.session_id,
            pair_generation = req.pair_generation,
            "seat.screen: hosted transport pair replaced"
        );
        Ok(answer)
    }

    pub(super) async fn own_tailscale_ips(&self) -> Vec<IpAddr> {
        self.federation
            .tailscale_status(false)
            .await
            .map(|s| s.addresses())
            .unwrap_or_default()
    }

    /// Replaces the pair of the hosted session `daemon`/`node` owns. Only local IPC runs
    /// under `screen_host_lock`.
    pub(super) async fn replace_hosted(
        &self,
        daemon: &str,
        node: &str,
        req: &ReplaceRequest,
        own_ips: &[IpAddr],
        self_view: bool,
    ) -> Result<Value, EffectError> {
        self.replace_hosted_inner(daemon, node, req, own_ips, self_view)
            .await
            .map_err(|e| redact_err(e, req))
    }

    async fn replace_hosted_inner(
        &self,
        daemon: &str,
        node: &str,
        req: &ReplaceRequest,
        own_ips: &[IpAddr],
        self_view: bool,
    ) -> Result<Value, EffectError> {
        let _host = self.screen_host_lock.lock().await;
        if self.seat.store.is_locked_down() {
            return Err(seat_model::lockdown_active());
        }
        self.restore_known_host().await?;
        let link = self.owned_hosted(daemon, node, &req.session_id)?;
        self.check_hosted_authority(&link, req).await?;
        let reply = self
            .call_agent(&req.agent_request(&link.daemon))
            .await
            .map_err(|e| agent_error(e, req));
        // Lockdown or a revocation can land while the agent works: neither may let the
        // answer through.
        self.check_hosted_authority(&link, req).await?;
        let answer = verify_agent_reply(&reply?, req, own_ips, self_view)?;
        // The new viewer pin replaces the old for status and a later re-offer; the owner
        // tuple, admitting seat and epoch stay as they were.
        let mut slot = locked(&self.active_hosted_screen);
        if let Some(live) = slot.as_mut().filter(|l| l.generation == link.generation) {
            live.viewer_node_id.clone_from(&req.viewer_node_id);
            self.seat.store.save_hosted(live)?;
        }
        Ok(answer)
    }

    /// The accepted hosted session `session_id`, when `daemon`/`node` owns it in memory and
    /// in the durable record a restart recovers, and a replacement may change its pins.
    fn owned_hosted(
        &self,
        daemon: &str,
        node: &str,
        session_id: &str,
    ) -> Result<HostedScreenLink, EffectError> {
        let memory = locked(&self.active_hosted_screen).clone();
        let durable = self.seat.store.hosted()?;
        let Some(link) = memory.filter(|l| l.session_id == session_id) else {
            return Err(not_found(session_id, "this host is not hosting it"));
        };
        if link.daemon != daemon || link.node != node {
            return Err(fail(
                Code::DecisionDenied,
                SW_DEVICE_STOP_FORBIDDEN,
                format!("peer {daemon} does not own active screen-sharing session {session_id}"),
            ));
        }
        if link.pending {
            return Err(not_found(session_id, "it has not been accepted yet"));
        }
        let recorded = durable.is_some_and(|d| {
            d.generation == link.generation
                && d.session_id == link.session_id
                && d.daemon == link.daemon
                && d.node == link.node
                && !d.pending
        });
        if !recorded {
            return Err(not_found(session_id, "its durable owner record is missing"));
        }
        if link.controller_key_id.is_some() || link.owner_client_device_id.is_some() {
            return Err(unsupported(format!(
                "screen session {session_id} was admitted by a signed controller or client \
                 device request; replacing its transport needs a fresh signed start"
            )));
        }
        let peer_owned = link.daemon != self.own_daemon_id_str();
        if peer_owned && (link.seat.is_none() || link.allow_input.is_none()) {
            return Err(unsupported(format!(
                "screen session {session_id} was admitted before its seat was recorded; \
                 restart it to replace its transport"
            )));
        }
        Ok(link)
    }

    /// Lockdown must be off, and a peer-owned session's exact admitting grant must still
    /// be active for the same seat with `view`, and `input` when the session took input.
    /// If not, the session stops here.
    async fn check_hosted_authority(
        &self,
        link: &HostedScreenLink,
        req: &ReplaceRequest,
    ) -> Result<(), EffectError> {
        if self.seat.store.is_locked_down() {
            return Err(self
                .protective_stop(link, seat_model::lockdown_active(), req)
                .await);
        }
        if link.daemon == self.own_daemon_id_str() {
            return Ok(());
        }
        let now = self.now_s();
        let needs_input = link.allow_input.unwrap_or(true);
        let granted = self.seat.store.list()?.iter().any(|g| {
            g.principal_kind == PrincipalKind::Daemon
                && g.principal_id == link.daemon
                && link.seat.as_deref() == Some(g.target_seat.as_str())
                && g.is_active(now)
                && g.capabilities.view
                && (!needs_input || g.capabilities.input)
        });
        if granted {
            return Ok(());
        }
        let revoked = fail(
            Code::DecisionDenied,
            SW_SEAT_GRANT_REVOKED,
            format!(
                "the grant that admitted screen session {} was revoked, expired or narrowed",
                link.session_id
            ),
        );
        Err(self.protective_stop(link, revoked, req).await)
    }

    /// Stops `link` because its authority ended, and answers `base` saying whether the
    /// stop was confirmed. An unconfirmed stop keeps the ownership record and is retried.
    async fn protective_stop(
        &self,
        link: &HostedScreenLink,
        base: EffectError,
        req: &ReplaceRequest,
    ) -> EffectError {
        let stopped = match self.confirm_host_stop(&link.session_id).await {
            Ok(_) => self.forget_host(link.generation),
            Err(error) => Err(redact_err(error, req)),
        };
        let sid = &link.session_id;
        let message = match stopped {
            Ok(()) => format!("{}; screen session {sid} was stopped", base.message),
            Err(error) => {
                tracing::warn!(
                    session_id = %sid,
                    error = %error.message,
                    "seat.screen: protective stop unconfirmed; retrying"
                );
                self.queue_host_stop_retry(link);
                format!(
                    "{}; teardown of screen session {sid} could not be confirmed ({}), so it may \
                     still be running: its ownership record is kept and the stop remains \
                     queued for retry",
                    base.message, error.message
                )
            }
        };
        EffectError { message, ..base }
    }

    /// Retries the exact stop of `link` until the agent confirms it, while `link` still
    /// holds the host slot, then forgets it. Deduplicated per hosted generation so repeated
    /// replacement requests during an agent outage never accumulate retry workers.
    fn queue_host_stop_retry(&self, link: &HostedScreenLink) {
        struct RetryGuard(
            std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<u64>>>,
            u64,
        );
        impl Drop for RetryGuard {
            fn drop(&mut self) {
                locked(&self.0).remove(&self.1);
            }
        }
        let slot = self.active_hosted_screen.clone();
        let store = self.seat.store.clone();
        let socket = self.seat_socket_override.clone();
        let clock = self.clock.clone();
        let host_lock = self.screen_host_lock.clone();
        let (sid, generation) = (link.session_id.clone(), link.generation);
        let mut tasks = locked(&self.host_rollbacks);
        while tasks.try_join_next().is_some() {}
        if !locked(&self.host_stop_retries).insert(generation) {
            return;
        }
        let guard = RetryGuard(self.host_stop_retries.clone(), generation);
        tasks.spawn(async move {
            let _guard = guard;
            loop {
                clock
                    .sleep(jiff::SignedDuration::from_secs(STOP_RETRY_SECS))
                    .await;
                let _host = host_lock.lock().await;
                if !locked(&slot)
                    .as_ref()
                    .is_some_and(|l| l.generation == generation)
                {
                    return;
                }
                let req = json!({"op": "stop_screen_session", "session_id": sid});
                let reply = call_local_agent_at(socket.as_deref(), &req).await;
                if matches!(reply, Ok(ref r) if r["kind"] == "ok") {
                    if let Err(error) = store.clear_hosted(generation) {
                        tracing::warn!(error = %error.message, "seat.screen: host record retained");
                    }
                    let mut active = locked(&slot);
                    if active.as_ref().is_some_and(|l| l.generation == generation) {
                        *active = None;
                    }
                    return;
                }
            }
        });
    }
}
