//! Federated controller discovery, direct-route projection, and zero-trust pending
//! access-request handling (ADR-006).
//!
//! Peer daemons NEVER mint grants on another host: a federated access request only records
//! a pending entry in target-local `swd.seat-grants.db` until the target host owner approves
//! it locally via `POST /v1/devices/seat/grant`.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use sw_federation::{PeerSeatAccessRequest, PeerSeatCaller};
use sw_kernel::{Code, EffectError};
use sw_transport::seat_crypto::{self, ControllerKey, MAX_SIGNED_TIMESTAMP_AGE_S};
use sw_transport::seat_wire::{SeatAccessRequestDismiss, SeatAccessRequestSubmit};

use super::Coordinator;
use super::seat_admin::label_of;
use super::seat_model::{self, HOST_SEAT, PrincipalKind, args, grant_required, lockdown_active};
use super::seat_store::{ACCESS_REQUEST_DEFAULT_TTL_S, AccessRequestOutcome, SeatAccessRequest};
use crate::serve::devices_agent::{fail, peer_display_name, select_enrolled_peer};

const SW_CLIENT_DEVICE_FORBIDDEN: &str = "SW_CLIENT_DEVICE_FORBIDDEN";

fn normalize_caller_key(raw: &str) -> String {
    seat_crypto::normalize_key_id(raw).unwrap_or_else(|_| raw.trim().to_owned())
}

impl Coordinator {
    /// Active `device` grants with an enrolled SPKI, deduplicated by `controller_key_id`
    /// keeping the highest effective expiry (`min(sliding, hard_expires_at_unix_s)`).
    ///
    /// A brand-new key-only grant (`principal_spki_b64: None` with no prior active SPKI) still
    /// authorizes signed session requests (which carry the controller's SPKI), but is omitted
    /// from peer `known_controllers` discovery until SPKI is supplied.
    pub(super) fn known_controllers_json(&self) -> Vec<Value> {
        let now = self.now_s();
        let Ok(grants) = self.seat.store.list() else {
            return Vec::new();
        };
        let mut by_key: BTreeMap<String, (i64, String, String)> = BTreeMap::new();
        for g in grants {
            if g.principal_kind != PrincipalKind::Device || !g.is_active(now) {
                continue;
            }
            let effective_exp = g.effective_expires_at_unix_s();
            let Some(spki) = g.principal_spki_b64 else {
                continue;
            };
            let replace = by_key
                .get(&g.principal_id)
                .is_none_or(|(existing_exp, _, _)| effective_exp > *existing_exp);
            if replace {
                by_key.insert(g.principal_id, (effective_exp, spki, g.label));
            }
        }
        by_key
            .into_iter()
            .map(
                |(controller_key_id, (lease_expires_at_unix_s, controller_spki_b64, label))| {
                    let verification_code =
                        seat_crypto::controller_short_code(&controller_spki_b64)
                            .unwrap_or_default();
                    json!({
                        "controller_key_id": controller_key_id,
                        "controller_spki_b64": controller_spki_b64,
                        "label": label,
                        "lease_expires_at_unix_s": lease_expires_at_unix_s,
                        "verification_code": verification_code,
                    })
                },
            )
            .collect()
    }

    /// Direct-failover route metadata for this host (`daemon_id`, TLS pin, tailnet addrs,
    /// `iroh` endpoint ID, and sovereign relay descriptor).
    pub(super) async fn local_direct_route(&self) -> Value {
        let own_daemon = self.own_daemon_id_str();
        let tls_pin = self.federation.tailnet_tls_spki_sha256();
        let tailnet_addrs = self.tailnet_pair_addrs().await;
        let iroh = self.seat.iroh_endpoint.get().cloned();
        json!({
            "daemon_id": own_daemon,
            "swd_tls_spki_sha256": tls_pin,
            "tailnet_addrs": tailnet_addrs,
            "iroh_endpoint_id": iroh,
            "relay_descriptor": self.seat.relay,
        })
    }

    /// Attaches additive `known_controllers` and `direct_route` fields to this host's
    /// `GET /v1/peers/seat/status` summary (both running and unavailable agent paths).
    pub(super) async fn attach_seat_status_discovery(&self, summary: &mut Value) {
        let controllers = self.known_controllers_json();
        let direct_route = self.local_direct_route().await;
        if let Some(obj) = summary.as_object_mut() {
            let _ = obj.insert("known_controllers".to_owned(), Value::Array(controllers));
            let _ = obj.insert("direct_route".to_owned(), direct_route);
        }
    }

    /// Applies the local-socket vs enrolled-remote-client visibility boundary on
    /// `GET /v1/devices/seats`:
    /// - Local socket: keeps `known_controllers` and `direct_route` on peer rows and attaches
    ///   top-level `pending_access_requests`.
    /// - Remote client: removes `known_controllers` from every peer row (never exposes sibling
    ///   controllers), sets `caller_granted` on `local` and every peer row, keeps `direct_route`
    ///   ONLY on `local` and granted peers, and omits `pending_access_requests`.
    pub(super) fn project_seats_for_caller(
        &self,
        local: &mut Value,
        peers: &mut [Value],
        caller_device_key: Option<&str>,
        out: &mut Value,
    ) {
        let now = self.now_s();
        match caller_device_key {
            None => {
                let pending = self
                    .seat
                    .store
                    .list_access_requests(now)
                    .unwrap_or_default();
                if let Some(obj) = out.as_object_mut() {
                    let _ = obj.insert("pending_access_requests".to_owned(), json!(pending));
                }
            }
            Some(raw_key) => {
                let caller_key = normalize_caller_key(raw_key);
                let local_granted = self.seat.store.list().unwrap_or_default().iter().any(|g| {
                    g.principal_kind == PrincipalKind::Device
                        && g.principal_id.eq_ignore_ascii_case(&caller_key)
                        && g.is_active(now)
                });
                if let Some(obj) = local.as_object_mut() {
                    let _ = obj.insert("caller_granted".to_owned(), json!(local_granted));
                }
                for row in peers {
                    let Some(obj) = row.as_object_mut() else {
                        continue;
                    };
                    let controllers = obj.remove("known_controllers");
                    let caller_granted = controllers
                        .as_ref()
                        .and_then(Value::as_array)
                        .is_some_and(|list| {
                            list.iter().any(|entry| {
                                let key_matches = entry
                                    .get("controller_key_id")
                                    .and_then(Value::as_str)
                                    .is_some_and(|id| id.eq_ignore_ascii_case(&caller_key));
                                let unexpired = entry
                                    .get("lease_expires_at_unix_s")
                                    .and_then(Value::as_i64)
                                    .is_some_and(|exp| exp >= now);
                                key_matches && unexpired
                            })
                        });
                    let _ = obj.insert("caller_granted".to_owned(), json!(caller_granted));
                    if !caller_granted {
                        let _ = obj.remove("direct_route");
                    }
                }
            }
        }
    }

    /// Finds the active local `device` grant with stored SPKI for `key_id`, keeping the one
    /// with the highest lease expiry.
    fn active_local_device_grant_with_spki(
        &self,
        key_id: &str,
        now: i64,
    ) -> Result<Option<(String, String)>, EffectError> {
        let grants = self.seat.store.list()?;
        let found = grants
            .into_iter()
            .filter(|g| {
                g.principal_kind == PrincipalKind::Device
                    && g.principal_id == key_id
                    && g.is_active(now)
                    && g.principal_spki_b64.is_some()
            })
            .max_by_key(super::seat_model::SeatAccessGrant::effective_expires_at_unix_s)
            .and_then(|g| g.principal_spki_b64.map(|spki| (spki, g.label)));
        Ok(found)
    }

    /// Resolves and authorizes the [`PeerSeatAccessRequest`] payload for
    /// `POST /v1/devices/seat/access-request` before forwarding over federation.
    ///
    /// When called by an enrolled remote controller (`caller_device_key: Some`), requires a fresh
    /// P-256 signature over `sw-seat-access-request-v1` bound to `target_daemon`.
    pub(super) fn resolve_access_request_payload(
        &self,
        req: &SeatAccessRequestSubmit,
        caller_device_key: Option<&str>,
        target_daemon: Option<&str>,
    ) -> Result<PeerSeatAccessRequest, EffectError> {
        if req.peer.trim().is_empty() {
            return Err(args("peer must not be empty"));
        }
        let now = self.now_s();
        if let Some(caller_key) = caller_device_key {
            let caller_norm = seat_crypto::normalize_key_id(caller_key).ok();
            if let Some(claimed) = req
                .controller_key_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let claimed_norm = seat_crypto::normalize_key_id(claimed).ok();
                let matches = match (caller_norm.as_deref(), claimed_norm.as_deref()) {
                    (Some(c), Some(k)) => c == k,
                    _ => caller_key.trim() == claimed,
                };
                if !matches {
                    return Err(fail(
                        Code::DecisionDenied,
                        SW_CLIENT_DEVICE_FORBIDDEN,
                        format!(
                            "remote client may only request peer access for its own key {caller_key}"
                        ),
                    ));
                }
            }
            let Some(key_id) = caller_norm else {
                return Err(grant_required(
                    &format!("controller {caller_key}"),
                    HOST_SEAT,
                ));
            };
            let Some((spki, stored_label)) =
                self.active_local_device_grant_with_spki(&key_id, now)?
            else {
                return Err(grant_required(&format!("controller {key_id}"), HOST_SEAT));
            };
            if let Some(supplied) = req
                .label
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && supplied != stored_label
            {
                return Err(fail(
                    Code::DecisionDenied,
                    SW_CLIENT_DEVICE_FORBIDDEN,
                    format!(
                        "remote client may not spoof label {supplied:?} (expected stored label {stored_label:?})"
                    ),
                ));
            }
            let label = stored_label;
            let target_id = target_daemon.unwrap_or_else(|| req.peer.trim());
            let (Some(ts), Some(sig)) = (req.timestamp_unix_s, req.signature_b64.as_deref()) else {
                return Err(fail(
                    Code::DecisionDenied,
                    "SW_SEAT_REQUEST_SIGNATURE",
                    "remote access requests must include timestamp_unix_s and signature_b64",
                ));
            };
            if !seat_crypto::fresh(now, ts, MAX_SIGNED_TIMESTAMP_AGE_S) {
                return Err(fail(
                    Code::DecisionDenied,
                    "SW_SEAT_REQUEST_EXPIRED",
                    "the access request timestamp is stale",
                ));
            }
            let key = ControllerKey::from_spki_b64(&spki).map_err(|e| {
                fail(
                    Code::DecisionDenied,
                    "SW_SEAT_REQUEST_SIGNATURE",
                    e.to_string(),
                )
            })?;
            key.expect_key_id(&key_id).map_err(|e| {
                fail(
                    Code::DecisionDenied,
                    "SW_SEAT_REQUEST_SIGNATURE",
                    e.to_string(),
                )
            })?;
            let msg = seat_crypto::seat_access_request_message(&key.key_id, target_id, &label, ts);
            key.verify(msg.as_bytes(), sig).map_err(|e| {
                fail(
                    Code::DecisionDenied,
                    "SW_SEAT_REQUEST_SIGNATURE",
                    e.to_string(),
                )
            })?;
            return Ok(PeerSeatAccessRequest {
                controller_key_id: key_id,
                controller_spki_b64: spki,
                label,
                timestamp_unix_s: Some(ts),
                signature_b64: Some(sig.to_owned()),
            });
        }

        // Local socket caller: resolve from explicit SPKI or look up active local device grant.
        let explicit_key = req
            .controller_key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let explicit_spki = req
            .controller_spki_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        match (explicit_key, explicit_spki) {
            (_, Some(raw_spki)) => {
                let key =
                    ControllerKey::from_spki_b64(raw_spki).map_err(|e| args(e.to_string()))?;
                if let Some(claimed) = explicit_key {
                    key.expect_key_id(claimed)
                        .map_err(|e| args(e.to_string()))?;
                }
                let fallback_label = self
                    .active_local_device_grant_with_spki(&key.key_id, now)?
                    .map_or_else(|| "controller".to_owned(), |(_, l)| l);
                let label = label_of(req.label.as_deref(), &fallback_label)?;
                Ok(PeerSeatAccessRequest {
                    controller_key_id: key.key_id,
                    controller_spki_b64: raw_spki.to_owned(),
                    label,
                    timestamp_unix_s: None,
                    signature_b64: None,
                })
            }
            (Some(raw_key), None) => {
                let key_id =
                    seat_crypto::normalize_key_id(raw_key).map_err(|e| args(e.to_string()))?;
                let Some((spki, stored_label)) =
                    self.active_local_device_grant_with_spki(&key_id, now)?
                else {
                    return Err(grant_required(&format!("controller {key_id}"), HOST_SEAT));
                };
                let label = label_of(req.label.as_deref(), &stored_label)?;
                Ok(PeerSeatAccessRequest {
                    controller_key_id: key_id,
                    controller_spki_b64: spki,
                    label,
                    timestamp_unix_s: None,
                    signature_b64: None,
                })
            }
            (None, None) => Err(args("controller_key_id or controller_spki_b64 is required")),
        }
    }

    /// `POST /v1/devices/seat/access-request`: forwards a controller's access request to an
    /// enrolled remote peer over Tailscale federation.
    pub(super) async fn seat_access_request(
        &self,
        req: SeatAccessRequestSubmit,
        caller_device_key: Option<String>,
    ) -> Result<Value, EffectError> {
        if req.peer.trim().is_empty() {
            return Err(args("peer must not be empty"));
        }
        let remote_peers = self.federation.enrolled_remote_peers().await?;
        let target = select_enrolled_peer(remote_peers, &req.peer)?;
        let payload = self.resolve_access_request_payload(
            &req,
            caller_device_key.as_deref(),
            Some(&target.daemon),
        )?;
        let result = self
            .federation
            .peer_seat_access_request(&target.daemon, &payload)
            .await?;
        self.invalidate_peer_cache(&target.daemon);
        Ok(result)
    }

    /// `POST /v1/peers/seat/access-request` handler on the target host. Never mints a grant;
    /// records a pending request in target-local `seat_access_requests` unless already granted.
    pub(super) fn receive_access_request_impl(
        &self,
        caller: PeerSeatCaller,
        req: PeerSeatAccessRequest,
    ) -> Result<Value, EffectError> {
        if self.seat.store.is_locked_down() {
            return Err(lockdown_active());
        }
        let key = ControllerKey::from_spki_b64(&req.controller_spki_b64)
            .map_err(|e| args(e.to_string()))?;
        key.expect_key_id(&req.controller_key_id)
            .map_err(|e| args(e.to_string()))?;
        let label = label_of(Some(&req.label), "")?;
        let now = self.now_s();
        let controller_signed = match (req.timestamp_unix_s, req.signature_b64.as_deref()) {
            (Some(ts), Some(sig)) => {
                if !seat_crypto::fresh(now, ts, MAX_SIGNED_TIMESTAMP_AGE_S) {
                    return Err(fail(
                        Code::DecisionDenied,
                        "SW_SEAT_REQUEST_EXPIRED",
                        "the access request timestamp is stale",
                    ));
                }
                let own_daemon = self.own_daemon_id_str();
                let msg =
                    seat_crypto::seat_access_request_message(&key.key_id, &own_daemon, &label, ts);
                key.verify(msg.as_bytes(), sig).map_err(|e| {
                    fail(
                        Code::DecisionDenied,
                        "SW_SEAT_REQUEST_SIGNATURE",
                        e.to_string(),
                    )
                })?;
                true
            }
            (None, None) => false,
            _ => {
                return Err(fail(
                    Code::DecisionDenied,
                    "SW_SEAT_REQUEST_SIGNATURE",
                    "access request signature requires both timestamp_unix_s and signature_b64",
                ));
            }
        };
        let verification_code =
            seat_crypto::controller_short_code(&req.controller_spki_b64).unwrap_or_default();
        let expires_at = now.saturating_add(ACCESS_REQUEST_DEFAULT_TTL_S);
        let row = SeatAccessRequest {
            controller_key_id: key.key_id.clone(),
            controller_spki_b64: req.controller_spki_b64.trim().to_owned(),
            label,
            requested_by_daemon: caller.peer.daemon.clone(),
            requested_by_label: peer_display_name(&caller.peer),
            requested_at_unix_s: now,
            expires_at_unix_s: expires_at,
            controller_signed,
            verification_code: verification_code.clone(),
        };
        match self
            .seat
            .store
            .record_access_request_if_ungranted(row, now)?
        {
            AccessRequestOutcome::AlreadyGranted => Ok(json!({
                "status": "already_granted",
                "controller_key_id": key.key_id,
                "controller_signed": controller_signed,
                "verification_code": verification_code,
            })),
            AccessRequestOutcome::Pending {
                expires_at_unix_s,
                controller_signed: persisted_signed,
            } => {
                tracing::info!(
                    controller = %key.key_id,
                    from_daemon = %caller.peer.daemon,
                    controller_signed = persisted_signed,
                    "seat.access-request: recorded pending local access request"
                );
                Ok(json!({
                    "status": "pending",
                    "controller_key_id": key.key_id,
                    "expires_at_unix_s": expires_at_unix_s,
                    "controller_signed": persisted_signed,
                    "verification_code": verification_code,
                }))
            }
        }
    }

    /// `POST /v1/devices/seat/access-request/dismiss`: dismisses a pending local request.
    pub(super) fn seat_dismiss_access_request(
        &self,
        req: SeatAccessRequestDismiss,
    ) -> Result<Value, EffectError> {
        let key_id = seat_crypto::normalize_key_id(&req.controller_key_id)
            .map_err(|e| seat_model::args(e.to_string()))?;
        let dismissed = self.seat.store.dismiss_access_request(&key_id)?;
        Ok(json!({
            "dismissed": dismissed,
            "controller_key_id": key_id,
        }))
    }
}
