//! Zero-trust seat authorization for [`Coordinator`] (Wave 6).
//!
//! - G1: the same Tailscale login no longer admits a peer daemon. A peer reaches this host's
//!   KVM or screen only through an active `daemon` grant in `swd.seat-grants.db`, and never
//!   while the host is locked down.
//! - G2: a session a controller device asked for carries its signed `SeatSessionRequest`,
//!   and this host verifies it against its own grants, whoever relayed it.
//! - The grant's capabilities clamp what the session may do.

use std::sync::{Arc, OnceLock};

use serde_json::{Value, json};
use sw_federation::PeerSeatCaller;
use sw_kernel::{Code, EffectError, Principal};
use sw_transport::ClientDevices;
use sw_transport::seat_crypto::NonceCache;
use sw_transport::seat_wire::{
    RelayDescriptor, SeatCapabilities, SeatRequestExpectations, SeatSessionRequestWire,
};

use super::Coordinator;
use super::seat_model::{
    self, HOST_SEAT, PrincipalKind, SeatAccessGrant, clamp_capabilities, grant_required,
    lockdown_active,
};
use super::seat_store::SeatGrantStore;
use crate::serve::devices_agent::fail;

/// How many unexpired seat request nonces the replay cache holds.
const NONCE_CAPACITY: usize = 4096;

/// The seat access state the coordinator holds beside its sessions.
pub(crate) struct SeatGate {
    pub(crate) store: Arc<SeatGrantStore>,
    pub(crate) nonces: NonceCache,
    pub(crate) relay: RelayDescriptor,
    pub(crate) client_devices: OnceLock<(Arc<dyn ClientDevices>, Principal)>,
    pub(crate) iroh_endpoint: OnceLock<String>,
    /// Serializes device enrolment + grant persistence against startup/retry reconciliation.
    pub(crate) enrolment_lock: Arc<tokio::sync::Mutex<()>>,
    /// Owns startup pending-enrolment reconciliation tasks so they abort cleanly on drop.
    pub(crate) enrolment_reconciles: std::sync::Mutex<tokio::task::JoinSet<()>>,
}

impl std::fmt::Debug for SeatGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeatGate")
            .field("store", &self.store)
            .field("relay", &self.relay)
            .finish_non_exhaustive()
    }
}

impl SeatGate {
    pub(crate) fn new(store: SeatGrantStore, relay: RelayDescriptor) -> Self {
        Self {
            store: Arc::new(store),
            nonces: NonceCache::new(NONCE_CAPACITY),
            relay,
            client_devices: OnceLock::new(),
            iroh_endpoint: OnceLock::new(),
            enrolment_lock: Arc::new(tokio::sync::Mutex::new(())),
            enrolment_reconciles: std::sync::Mutex::default(),
        }
    }
}

/// What an inbound session may do once authorized.
#[derive(Debug, Clone)]
pub(crate) struct SeatAdmission {
    pub(crate) grant: SeatAccessGrant,
    pub(crate) effective: SeatCapabilities,
    /// The verified controller key, when a device's signed request admitted it.
    pub(crate) controller_key_id: Option<String>,
}

fn denied(reason: &'static str, message: String) -> EffectError {
    fail(Code::DecisionDenied, reason, message)
}

/// Whether a session explicitly asked for interactive control.
fn demands_input(permissions: Option<&str>) -> bool {
    permissions.is_some_and(|p| p.trim().eq_ignore_ascii_case("interactive"))
}

/// Rewrites a screen offer's input, microphone and camera fields to the effective capabilities.
pub(crate) fn clamp_offer_capabilities(offer: &mut Value, effective: &SeatCapabilities) {
    if let Some(obj) = offer.as_object_mut() {
        if !effective.input {
            drop(obj.insert("allow_input".into(), json!(false)));
            drop(obj.insert("permissions".into(), json!("view_only")));
        }
        drop(obj.insert("allow_mic".into(), json!(effective.input && effective.mic)));
        drop(obj.insert(
            "allow_camera".into(),
            json!(effective.input && effective.camera),
        ));
    }
}

impl Coordinator {
    pub(crate) fn now_s(&self) -> i64 {
        self.clock.now().as_second()
    }

    /// The names a signed request may give this host as its target. `local` and the short
    /// host name only when the controller is this host's own client: a relayed request must
    /// name this daemon's exact ID, or a relay could replay a request meant for its own seat
    /// (or a same-named host) here.
    pub(crate) fn own_target_names(&self, self_target: bool) -> Vec<String> {
        let mut names = vec![self.own_daemon_id_str()];
        if self_target {
            names.push("local".to_owned());
            let host = crate::config::short_host_name();
            if !host.is_empty() {
                names.push(host);
            }
        }
        names
    }

    /// A peer daemon's active grant for `seat`, renewing its lease; lockdown and a missing
    /// grant refuse with remediation (G1: the same login no longer suffices).
    pub(crate) fn authorize_peer_daemon(
        &self,
        caller: &PeerSeatCaller,
        seat: &str,
    ) -> Result<SeatAccessGrant, EffectError> {
        if self.seat.store.is_locked_down() {
            return Err(lockdown_active());
        }
        let now = self.now_s();
        self.seat
            .store
            .authorize(PrincipalKind::Daemon, &caller.peer.daemon, seat, now, true)?
            .ok_or_else(|| {
                let label = crate::serve::devices_agent::peer_display_name(&caller.peer);
                grant_required(
                    &format!("peer daemon {label} ({})", caller.peer.daemon),
                    seat,
                )
            })
    }

    /// Whether the peer holds any active grant for this host's seat: enough to stop a
    /// session it owns, lockdown or not, without renewing its lease.
    pub(crate) fn is_authorized_caller(&self, caller: &PeerSeatCaller) -> bool {
        let now = self.now_s();
        self.seat
            .store
            .authorize(
                PrincipalKind::Daemon,
                &caller.peer.daemon,
                HOST_SEAT,
                now,
                false,
            )
            .ok()
            .flatten()
            .is_some()
    }

    /// Verifies a controller's signed request against this host (signature, window, skew,
    /// target, viewer pins, single-use nonce) and answers the verified key ID.
    pub(crate) fn verify_seat_request(
        &self,
        request: &SeatSessionRequestWire,
        seat: &str,
        viewer_node_id: Option<&str>,
        viewer_media_node_id: Option<&str>,
        self_target: bool,
    ) -> Result<String, EffectError> {
        let names = self.own_target_names(self_target);
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let now = self.now_s();
        let expect = SeatRequestExpectations {
            now_unix_s: now,
            target_daemons: &names,
            target_seat: seat,
            viewer_node_id,
            viewer_media_node_id,
        };
        let key_id = request
            .verify(&expect)
            .map_err(|e| denied(e.reason(), e.to_string()))?;
        if !self
            .seat
            .nonces
            .admit(&request.nonce, request.expires_at_unix_s, now)
        {
            let replay = sw_transport::seat_wire::SeatRequestError::Replay;
            return Err(denied(replay.reason(), replay.to_string()));
        }
        Ok(key_id)
    }

    /// A verified controller device's active grant for `seat`, renewing its lease.
    pub(crate) fn authorize_device(
        &self,
        key_id: &str,
        seat: &str,
    ) -> Result<SeatAccessGrant, EffectError> {
        if self.seat.store.is_locked_down() {
            return Err(lockdown_active());
        }
        let now = self.now_s();
        self.seat
            .store
            .authorize(PrincipalKind::Device, key_id, seat, now, true)?
            .ok_or_else(|| grant_required(&format!("controller {key_id}"), seat))
    }

    /// A controller device's signed request, verified, its grant found and its capabilities
    /// clamped. `allow_input` and `permissions` are what the session asked for.
    pub(crate) fn admit_device_request(
        &self,
        request: &SeatSessionRequestWire,
        seat: &str,
        viewer_node_id: Option<&str>,
        viewer_media_node_id: Option<&str>,
        permissions: Option<&str>,
        self_target: bool,
    ) -> Result<SeatAdmission, EffectError> {
        let key_id = self.verify_seat_request(
            request,
            seat,
            viewer_node_id,
            viewer_media_node_id,
            self_target,
        )?;
        let grant = self.authorize_device(&key_id, seat)?;
        let mut effective = clamp_capabilities(
            &grant.capabilities,
            &request.requested_caps,
            demands_input(permissions),
        )?;
        // New clients omit mic/camera on SeatSessionRequest for upgrade-order compatibility
        // with older swd; enforce the grant's mic/camera flags gated by effective.input.
        effective.mic = effective.input && grant.capabilities.mic;
        effective.camera = effective.input && grant.capabilities.camera;
        Ok(SeatAdmission {
            grant,
            effective,
            controller_key_id: Some(key_id),
        })
    }

    /// Authorizes a federated screen offer on this target (G2). An embedded `seat_request`
    /// is verified against this host's own device grants; without one, the relaying daemon
    /// must hold its own `daemon` grant. The request is stripped and the offer's input
    /// clamped before the local agent sees it.
    pub(crate) fn admit_screen_offer(
        &self,
        caller: &PeerSeatCaller,
        offer: &mut Value,
    ) -> Result<SeatAdmission, EffectError> {
        if self.seat.store.is_locked_down() {
            return Err(lockdown_active());
        }
        let seat = seat_model::normalize_seat(offer.get("seat").and_then(Value::as_str))?;
        let request = offer
            .as_object_mut()
            .and_then(|obj| obj.remove("seat_request"));
        let field = |key: &str| offer.get(key).and_then(Value::as_str).map(str::to_owned);
        let permissions = field("permissions");
        let admission = match request {
            Some(raw) => {
                let request: SeatSessionRequestWire = serde_json::from_value(raw).map_err(|e| {
                    denied(
                        "SW_SEAT_REQUEST_INVALID",
                        format!("invalid seat_request: {e}"),
                    )
                })?;
                self.admit_device_request(
                    &request,
                    &seat,
                    field("viewer_node_id").as_deref(),
                    field("viewer_media_node_id").as_deref(),
                    permissions.as_deref(),
                    false,
                )?
            }
            None => {
                let grant = self.authorize_peer_daemon(caller, &seat)?;
                let asked = SeatCapabilities {
                    input: offer.get("allow_input").and_then(Value::as_bool) == Some(true),
                    mic: offer
                        .get("allow_mic")
                        .and_then(Value::as_bool)
                        .unwrap_or(grant.capabilities.mic),
                    camera: offer
                        .get("allow_camera")
                        .and_then(Value::as_bool)
                        .unwrap_or(grant.capabilities.camera),
                    ..SeatCapabilities::VIEW_AND_INPUT
                };
                let mut effective = clamp_capabilities(
                    &grant.capabilities,
                    &asked,
                    demands_input(permissions.as_deref()),
                )?;
                effective.mic = effective.input && effective.mic;
                effective.camera = effective.input && effective.camera;
                SeatAdmission {
                    grant,
                    effective,
                    controller_key_id: None,
                }
            }
        };
        clamp_offer_capabilities(offer, &admission.effective);
        Ok(admission)
    }

    // Re-read the exact grant without consuming the signed nonce a second time.
    pub(in crate::serve) async fn recheck_screen_admission(
        &self,
        admission: Option<&SeatAdmission>,
        device: Option<&str>,
    ) -> Result<(), EffectError> {
        if let (Some(id), Some((devices, _))) = (device, self.seat.client_devices.get())
            && !devices
                .lookup_by_id(id)
                .await?
                .is_some_and(|d| d.is_active())
        {
            return Err(denied(
                "SW_CLIENT_DEVICE_FORBIDDEN",
                "client enrolment was revoked".into(),
            ));
        }
        if self.seat.store.is_locked_down() {
            return Err(lockdown_active());
        }
        if let Some(a) = admission {
            let g = &a.grant;
            if !self
                .seat
                .store
                .authorize(
                    g.principal_kind,
                    &g.principal_id,
                    &g.target_seat,
                    self.now_s(),
                    false,
                )?
                .is_some_and(|current| {
                    current.grant_id == g.grant_id && current.capabilities == g.capabilities
                })
            {
                return Err(grant_required(&g.principal_id, &g.target_seat));
            }
        }
        Ok(())
    }

    /// Authorizes an inbound KVM offer: the peer's daemon grant must hold `input`.
    pub(crate) fn admit_kvm_offer(
        &self,
        caller: &PeerSeatCaller,
    ) -> Result<SeatAccessGrant, EffectError> {
        let grant = self.authorize_peer_daemon(caller, HOST_SEAT)?;
        if !grant.capabilities.input {
            return Err(denied(
                seat_model::SW_SEAT_CAPABILITY_DENIED,
                format!(
                    "peer daemon {}'s seat grant {} does not hold the input capability",
                    caller.peer.daemon, grant.grant_id
                ),
            ));
        }
        Ok(grant)
    }
}
