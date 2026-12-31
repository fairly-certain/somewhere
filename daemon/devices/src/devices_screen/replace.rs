//! Screen transport replacement (D-022): an active screen session swaps its transport pair
//! (fresh viewer pins, binding token and candidates on both sides) without a new offer.
//!
//! - Viewer side, `POST /v1/devices/screen/replace`: the local viewer names the session it
//!   views. swd checks that it still views that exact session on that host, then relays the
//!   request over `POST /v1/peers/seat/screen/replace` and sanitizes the host's answer.
//!   No mutex is held across the federation call: a stop that lands meanwhile wins, and the
//!   answer is refused as `SW_DEVICE_SESSION_NOT_FOUND`.
//!   A Stop recorded for the session (a cleanup obligation) refuses it before and after
//!   the host answers, even while the remote Stop is still unacknowledged.
//! - Host side (`replace_host.rs`): under `screen_host_lock`, the caller must own the
//!   accepted hosted session exactly, and the exact grant that admitted it must still hold.
//!
//! A replacement is generation 2 or more: the initial pair is generation 1, as in
//! `plugged-in-seat`. The `session_binding_token` goes only to the local
//! `plugged-in-agent`: it is never logged, written to SQLite or echoed in an answer, and an
//! agent error that repeats it is redacted.

use std::net::IpAddr;

use serde::Deserialize;
use serde_json::{Value, json};
use sw_federation::{Peer, PeerSeatAnswer};
use sw_kernel_types::{Code, EffectError};
use sw_transport::ScreenReplaceParams;

use super::super::devices::Coordinator;
use super::super::devices::sanitize::{
    self, HOST_DIALS_VIEWER, SCREEN_PROTOCOL_VERSION, VIEWER_DIALS_HOST,
};
use super::super::devices::sanitize_self;
use super::super::devices::seat_model;
use super::super::devices_agent::{fail, locked, peer_display_name, select_enrolled_peer};

pub(super) const SW_DEVICE_SESSION_NOT_FOUND: &str = "SW_DEVICE_SESSION_NOT_FOUND";
pub(super) const SW_SEAT_GRANT_REVOKED: &str = "SW_SEAT_GRANT_REVOKED";
pub(super) const SW_DEVICE_STOP_FORBIDDEN: &str = "SW_DEVICE_STOP_FORBIDDEN";
const PROTOCOL: &str = "SW_DEVICE_SEAT_PROTOCOL";
pub(super) const REPLACE_OP: &str = "replace_screen_session";
/// The initial pair is generation 1; the first replacement is generation 2.
pub(super) const MIN_PAIR_GENERATION: u64 = 2;
const REPLACE_ANSWER: &str = "screen_replace_answer";
const MAX_SESSION_ID_LEN: usize = 128;

/// The request as it travels between daemons. Unknown fields are ignored for later versions.
#[derive(Deserialize)]
struct ReplaceWire {
    session_id: String,
    pair_generation: u64,
    viewer_node_id: String,
    viewer_media_node_id: String,
    session_binding_token: String,
    #[serde(default)]
    pin_scheme: Option<String>,
    #[serde(default)]
    direction: Option<String>,
    #[serde(default)]
    control_candidates: Vec<Value>,
    #[serde(default)]
    media_candidates: Vec<Value>,
}

/// A validated replacement request. Its `Debug` form never shows the binding token.
#[derive(Clone)]
pub(super) struct ReplaceRequest {
    pub(super) session_id: String,
    pub(super) pair_generation: u64,
    pub(super) viewer_node_id: String,
    pub(super) viewer_media_node_id: String,
    session_binding_token: String,
    pub(super) pin_scheme: &'static str,
    pub(super) direction: &'static str,
    pub(super) control_candidates: Vec<Value>,
    pub(super) media_candidates: Vec<Value>,
}

impl std::fmt::Debug for ReplaceRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplaceRequest")
            .field("session_id", &self.session_id)
            .field("pair_generation", &self.pair_generation)
            .field("direction", &self.direction)
            .finish_non_exhaustive()
    }
}

fn args(err: EffectError) -> EffectError {
    seat_model::args(err.message)
}

pub(super) fn not_found(session_id: &str, why: &str) -> EffectError {
    fail(
        Code::Failed,
        SW_DEVICE_SESSION_NOT_FOUND,
        format!("no active screen session {session_id} to replace: {why}"),
    )
}

fn protocol(message: impl Into<String>) -> EffectError {
    fail(Code::Failed, PROTOCOL, message)
}

fn valid_session_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_SESSION_ID_LEN
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl ReplaceRequest {
    fn validate(wire: ReplaceWire) -> Result<Self, EffectError> {
        let session_id = wire.session_id.trim().to_owned();
        if !valid_session_id(&session_id) {
            return Err(seat_model::args(
                "session_id must be 1..=128 ASCII alphanumeric, '-' or '_'",
            ));
        }
        if wire.pair_generation < MIN_PAIR_GENERATION {
            return Err(seat_model::args(
                "pair_generation must be 2 or more: the initial pair is generation 1",
            ));
        }
        let node = |raw: &str, field| sanitize::normalize_node_id_hex(raw, field).map_err(args);
        Ok(Self {
            session_id,
            pair_generation: wire.pair_generation,
            viewer_node_id: node(&wire.viewer_node_id, "viewer_node_id")?,
            viewer_media_node_id: node(&wire.viewer_media_node_id, "viewer_media_node_id")?,
            session_binding_token: sanitize::normalize_binding_token(&wire.session_binding_token)
                .map_err(args)?,
            pin_scheme: sanitize::normalize_pin_scheme(wire.pin_scheme.as_deref()).map_err(args)?,
            direction: sanitize::normalize_screen_direction(wire.direction.as_deref())
                .map_err(args)?,
            control_candidates: wire.control_candidates,
            media_candidates: wire.media_candidates,
        })
    }

    /// A peer's request body. serde names a field at fault, never a string's value.
    pub(super) fn from_wire(request: Value) -> Result<Self, EffectError> {
        let wire = serde_json::from_value(request)
            .map_err(|e| seat_model::args(format!("invalid screen replace request: {e}")))?;
        Self::validate(wire)
    }

    pub(super) fn from_params(params: ScreenReplaceParams) -> Result<Self, EffectError> {
        Self::validate(ReplaceWire {
            session_id: params.session_id,
            pair_generation: params.pair_generation,
            viewer_node_id: params.viewer_node_id,
            viewer_media_node_id: params.viewer_media_node_id,
            session_binding_token: params.session_binding_token,
            pin_scheme: params.pin_scheme,
            direction: params.direction,
            control_candidates: params.control_candidates,
            media_candidates: params.media_candidates,
        })
    }

    pub(super) fn has_candidates(&self) -> bool {
        !self.control_candidates.is_empty() || !self.media_candidates.is_empty()
    }

    /// The body the viewer daemon sends the host daemon.
    pub(super) fn wire(&self) -> Value {
        json!({
            "protocol_version": SCREEN_PROTOCOL_VERSION,
            "session_id": self.session_id,
            "pair_generation": self.pair_generation,
            "viewer_node_id": self.viewer_node_id,
            "viewer_media_node_id": self.viewer_media_node_id,
            "session_binding_token": self.session_binding_token,
            "pin_scheme": self.pin_scheme,
            "direction": self.direction,
            "control_candidates": self.control_candidates,
            "media_candidates": self.media_candidates,
        })
    }

    /// The `seat.sock` request for the local `plugged-in-agent`.
    pub(super) fn agent_request(&self, peer_daemon_id: &str) -> Value {
        let mut req = self.wire();
        if let Some(obj) = req.as_object_mut() {
            drop(obj.remove("protocol_version"));
            drop(obj.insert("op".into(), json!(REPLACE_OP)));
            drop(obj.insert("peer_daemon_id".into(), json!(peer_daemon_id)));
        }
        req
    }

    /// The caller's candidates, kept only where they are allowed LAN addresses or the
    /// caller's verified Tailscale addresses; required when the host dials them.
    pub(super) fn sanitize_peer_candidates(
        &mut self,
        peer: &Peer,
        ips: &[IpAddr],
    ) -> Result<(), EffectError> {
        let mut msg = self.candidate_msg();
        let dials = self.direction == HOST_DIALS_VIEWER;
        sanitize::sanitize_seat_candidates(&mut msg, peer, ips, dials)?;
        self.take_candidates(&mut msg);
        Ok(())
    }

    /// `text` with every occurrence of this request's binding token replaced.
    pub(super) fn redact(&self, text: &str) -> String {
        text.replace(self.session_binding_token.as_str(), "<redacted>")
    }

    fn candidate_msg(&self) -> Value {
        json!({
            "protocol_version": SCREEN_PROTOCOL_VERSION,
            "control_candidates": self.control_candidates,
            "media_candidates": self.media_candidates,
        })
    }

    fn take_candidates(&mut self, msg: &mut Value) {
        let mut list = |key: &str| match msg.get_mut(key).map(Value::take) {
            Some(Value::Array(items)) => items,
            _ => Vec::new(),
        };
        self.control_candidates = list("control_candidates");
        self.media_candidates = list("media_candidates");
    }
}

/// The answer's identity fields checked against the request, normalized, without its
/// candidates. A binding token in the answer fails closed.
fn answer_fields(answer: &Value, req: &ReplaceRequest) -> Result<Value, EffectError> {
    if !answer.is_object() {
        return Err(protocol("screen replace answer must be a JSON object"));
    }
    if answer.get("session_id").and_then(Value::as_str) != Some(req.session_id.as_str()) {
        return Err(protocol(
            "screen replace answer names a different session_id",
        ));
    }
    if answer.get("pair_generation").and_then(Value::as_u64) != Some(req.pair_generation) {
        return Err(protocol(
            "screen replace answer names a different pair_generation",
        ));
    }
    if answer
        .get("session_binding_token")
        .is_some_and(|v| !v.is_null())
    {
        return Err(protocol(
            "screen replace answer echoed session_binding_token",
        ));
    }
    let text = |key: &str| answer.get(key).and_then(Value::as_str);
    let node = |key: &str| {
        sanitize::normalize_node_id_hex(
            text(key).ok_or_else(|| protocol(format!("screen replace answer has no {key}")))?,
            key,
        )
    };
    let direction = sanitize::normalize_screen_direction(text("direction"))?;
    if direction != req.direction {
        return Err(protocol(format!(
            "screen replace answer has direction {direction} for a {} request",
            req.direction
        )));
    }
    Ok(json!({
        "session_id": req.session_id,
        "pair_generation": req.pair_generation,
        "host_node_id": node("host_node_id")?,
        "host_media_node_id": node("host_media_node_id")?,
        "pin_scheme": sanitize::normalize_pin_scheme(text("pin_scheme"))?,
        "direction": direction,
    }))
}

fn candidate_lists(answer: &Value) -> (Vec<Value>, Vec<Value>) {
    let list = |key: &str| {
        answer
            .get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    (list("control_candidates"), list("media_candidates"))
}

/// The local agent's reply, checked and with its candidates held to this host's own
/// addresses. `self_view` keeps loopback for the local owner's own screen.
pub(super) fn verify_agent_reply(
    reply: &Value,
    req: &ReplaceRequest,
    own_ips: &[IpAddr],
    self_view: bool,
) -> Result<Value, EffectError> {
    if reply.get("kind").and_then(Value::as_str) != Some(REPLACE_ANSWER) {
        return Err(protocol(
            "local plugged-in-agent did not answer the screen replacement",
        ));
    }
    let raw = reply.get("answer").cloned().unwrap_or(Value::Null);
    let mut answer = answer_fields(&raw, req)?;
    let (control, media) = candidate_lists(&raw);
    let required = req.direction == VIEWER_DIALS_HOST;
    let (control, media) = if self_view {
        let mut msg = json!({
            "protocol_version": SCREEN_PROTOCOL_VERSION,
            "control_candidates": control,
            "media_candidates": media,
        });
        sanitize_self::sanitize_self_candidates(&mut msg, own_ips, true, false)?;
        candidate_lists(&msg)
    } else if required || !(control.is_empty() && media.is_empty()) {
        sanitize::sanitize_local_candidates(&control, &media, own_ips)?
    } else {
        (control, media)
    };
    answer["control_candidates"] = json!(control);
    answer["media_candidates"] = json!(media);
    Ok(answer)
}

/// The host's answer on the viewer: checked against the request and its candidates held
/// to allowed LAN addresses and the host's verified Tailscale addresses.
pub(super) fn verify_host_answer(
    raw: &Value,
    req: &ReplaceRequest,
    host: &Peer,
    verified_ts_ips: &[IpAddr],
) -> Result<Value, EffectError> {
    let mut answer = answer_fields(raw, req)?;
    let (control, media) = candidate_lists(raw);
    let mut msg = json!({
        "protocol_version": SCREEN_PROTOCOL_VERSION,
        "control_candidates": control,
        "media_candidates": media,
    });
    let dials = req.direction == VIEWER_DIALS_HOST;
    sanitize::sanitize_seat_candidates(&mut msg, host, verified_ts_ips, dials)?;
    let (control, media) = candidate_lists(&msg);
    answer["control_candidates"] = json!(control);
    answer["media_candidates"] = json!(media);
    Ok(answer)
}

impl Coordinator {
    /// Viewer side of `POST /v1/devices/screen/replace`.
    pub(in super::super) async fn screen_replace_impl(
        &self,
        params: ScreenReplaceParams,
    ) -> Result<Value, EffectError> {
        seat_model::normalize_seat(params.seat.as_deref())?;
        let peer = params.peer.trim().to_owned();
        let mut req = ReplaceRequest::from_params(params)?;
        if self.seat.store.is_locked_down() {
            return Err(seat_model::lockdown_active());
        }
        if self.is_self_target(&peer) {
            return self.replace_self_view(req).await;
        }
        // A snapshot: no lock is held across the call to the host.
        let viewed = self.viewed_by(None);
        let Some(link) = viewed.filter(|v| v.session_id == req.session_id) else {
            return Err(not_found(&req.session_id, "this daemon does not view it"));
        };
        self.refuse_if_stop_recorded(&req.session_id)?;
        let target = select_enrolled_peer(self.federation.enrolled_remote_peers().await?, &peer)?;
        if target.daemon != link.daemon {
            return Err(not_found(&req.session_id, "it is viewed on another host"));
        }
        if req.direction == HOST_DIALS_VIEWER {
            let own = self.own_tailscale_ips().await;
            let (c, m) = (&req.control_candidates, &req.media_candidates);
            let sanitized = sanitize::sanitize_local_candidates(c, m, &own)?;
            (req.control_candidates, req.media_candidates) = sanitized;
        } else {
            req.control_candidates.clear();
            req.media_candidates.clear();
        }
        let reply = {
            self.verify_viewer_ready_to_dispatch(&req.session_id, link.generation)
                .map_err(|e| super::replace_host::redact_err(e, &req))?;
            self.federation
                .peer_seat_screen_replace(&target.daemon, req.wire())
        };
        self.finish_remote_replace(&target, link.generation, &req, reply)
            .await
            .map_err(|e| super::replace_host::redact_err(e, &req))
    }

    /// Re-checks lockdown, recorded Stop cleanup, and active viewed generation immediately
    /// before dispatching a replacement to the remote host.
    pub(super) fn verify_viewer_ready_to_dispatch(
        &self,
        session_id: &str,
        generation: u64,
    ) -> Result<(), EffectError> {
        if self.seat.store.is_locked_down() {
            return Err(seat_model::lockdown_active());
        }
        self.refuse_if_stop_recorded(session_id)?;
        let still_viewed = locked(&self.viewed_screens).iter().any(|v| {
            v.generation == generation
                && v.session_id == session_id
                && v.owner_client_device_id.is_none()
        });
        if !still_viewed {
            return Err(not_found(
                session_id,
                "it stopped before replacement dispatch",
            ));
        }
        Ok(())
    }

    /// Checks the host's reply and that this daemon still views the session it named.
    pub(super) async fn finish_remote_replace(
        &self,
        target: &Peer,
        generation: u64,
        req: &ReplaceRequest,
        reply: impl Future<Output = Result<PeerSeatAnswer, EffectError>>,
    ) -> Result<Value, EffectError> {
        let peer_ips = self.federation.peer_tailscale_ips(target);
        let (peer_answer, more) =
            tokio::try_join!(reply, async move { Ok::<_, EffectError>(peer_ips.await) })
                .map_err(|e| super::replace_host::redact_err(e, req))?;
        let verified_ts_ips = sanitize::merge_ips(Some(peer_answer.remote_ip), more);
        let answer = verify_host_answer(&peer_answer.answer, req, target, &verified_ts_ips)
            .map_err(|e| super::replace_host::redact_err(e, req))?;
        // A Stop recorded meanwhile wins even before its remote ack (or after it failed).
        self.refuse_if_stop_recorded(&req.session_id)?;
        let still_viewed = locked(&self.viewed_screens)
            .iter()
            .any(|v| v.generation == generation && v.session_id == req.session_id);
        if !still_viewed {
            return Err(not_found(
                &req.session_id,
                "it stopped while the replacement was in flight",
            ));
        }
        self.invalidate_peer_cache(&target.daemon);
        let _ = self
            .usb_bridges
            .remove_matching_and_wait(&req.session_id, &target.daemon, generation)
            .await;
        let peer_label = peer_display_name(target);
        Ok(json!({
            "session_id": req.session_id,
            "peer": target.daemon,
            "peer_label": peer_label,
            "pair_generation": req.pair_generation,
            "answer": answer,
            "message": format!("Screen transport replaced with {peer_label}"),
        }))
    }

    /// `SW_DEVICE_SESSION_NOT_FOUND` once a viewer Stop recorded cleanup for `session_id`.
    fn refuse_if_stop_recorded(&self, session_id: &str) -> Result<(), EffectError> {
        if self.seat.store.has_screen_cleanup(session_id)? {
            return Err(not_found(session_id, "a stop was requested for it"));
        }
        Ok(())
    }

    /// The local owner's own self-view: the same host checks, without federation.
    async fn replace_self_view(&self, mut req: ReplaceRequest) -> Result<Value, EffectError> {
        if req.direction != VIEWER_DIALS_HOST {
            return Err(seat_model::args(format!(
                "self-targeted screen replacement requires direction {VIEWER_DIALS_HOST:?}"
            )));
        }
        req.control_candidates.clear();
        req.media_candidates.clear();
        let own_ips = self.own_tailscale_ips().await;
        let own_daemon = self.own_daemon_id_str();
        let answer = self
            .replace_hosted(&own_daemon, "local", &req, &own_ips, true)
            .await?;
        Ok(json!({
            "session_id": req.session_id,
            "peer": own_daemon,
            "self_target": true,
            "pair_generation": req.pair_generation,
            "answer": answer,
            "message": "Screen transport replaced",
        }))
    }
}
