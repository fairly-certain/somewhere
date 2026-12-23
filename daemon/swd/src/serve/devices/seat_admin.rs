//! `/v1/devices/seat/*` for [`Coordinator`]: grant administration, single-use headless
//! pairing and redemption, and emergency lockdown with immediate session teardown.

use std::collections::BTreeSet;

use serde_json::{Value, json};
use sw_kernel::{Code, ContextId, EffectError};
use sw_transport::EnrollClientDeviceRequest;
use sw_transport::seat_crypto::{self, ControllerKey, MAX_SIGNED_TIMESTAMP_AGE_S};
use sw_transport::seat_wire::{
    SeatAdminOp, SeatCapabilities, SeatGrantRequest, SeatPairRequest, SeatRedeemRequest,
    SeatRevokeRequest,
};

use super::Coordinator;
use super::arb::{SeatDirection, stop_local_session};
use super::seat_model::{
    self, EPHEMERAL_DEFAULT_TTL_S, PAIR_DEFAULT_TTL_S, PAIR_MAX_TTL_S, PrincipalKind,
    SeatAccessGrant, args,
};
use super::seat_store::PairTerms;
use crate::serve::devices_agent::{fail, generate_session_id, locked};

const MAX_LABEL_LEN: usize = 128;

pub(super) fn label_of(raw: Option<&str>, fallback: &str) -> Result<String, EffectError> {
    let label = raw.map_or(fallback, str::trim);
    if label.is_empty() || label.len() > MAX_LABEL_LEN || label.chars().any(char::is_control) {
        return Err(args(format!(
            "label must be 1..={MAX_LABEL_LEN} printable characters"
        )));
    }
    Ok(label.to_owned())
}

/// A URI query value, percent-encoded but for RFC 3986 unreserved characters and `,`.
fn q(value: &str) -> String {
    use std::fmt::Write as _;
    value
        .bytes()
        .fold(String::with_capacity(value.len()), |mut out, b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b',') {
                out.push(char::from(b));
            } else {
                let _ = write!(out, "%{b:02X}");
            }
            out
        })
}

impl Coordinator {
    pub(crate) async fn seat_admin_impl(&self, op: SeatAdminOp) -> Result<Value, EffectError> {
        if self.seat.client_devices.get().is_some()
            && self.seat.store.has_pending_enrolments().unwrap_or(false)
            && let Err(error) = self.reconcile_pending_enrolments().await
        {
            tracing::warn!(error = %error.message, "seat.enrolment: pending enrolment reconciliation deferred");
        }
        if !matches!(&op, SeatAdminOp::Revoke(_) | SeatAdminOp::Lockdown { .. })
            && locked(&self.hosted_screens).is_empty()
            && !self.seat.store.hosted()?.is_empty()
            && let Err(error) = self.recover_host_at_boot().await
        {
            tracing::warn!(error=%error.message,"seat.screen: host recovery deferred");
        }
        match op {
            SeatAdminOp::List => self.seat_list(),
            SeatAdminOp::Grant(req) => self.seat_grant(req).await,
            SeatAdminOp::Revoke(req) => self.seat_revoke(req).await,
            SeatAdminOp::Pair(req) => self.seat_pair(req).await,
            SeatAdminOp::Lockdown {
                locked,
                controller_key_id,
            } => self.seat_lockdown(locked, controller_key_id).await,
            SeatAdminOp::Redeem(req) => self.seat_redeem(req).await,
            SeatAdminOp::AccessRequest {
                req,
                caller_device_key,
            } => self.seat_access_request(req, caller_device_key).await,
            SeatAdminOp::DismissAccessRequest(req) => self.seat_dismiss_access_request(req),
        }
    }

    fn seat_list(&self) -> Result<Value, EffectError> {
        let now = self.now_s();
        let grants: Vec<Value> = self
            .seat
            .store
            .list()?
            .iter()
            .map(|g| g.to_json(now))
            .collect();
        let pending_access_requests = self.seat.store.list_access_requests(now)?;
        let locked_down = self.seat.store.is_locked_down();
        Ok(json!({
            "locked": locked_down,
            "locked_down": locked_down,
            "grants": grants,
            "pending_access_requests": pending_access_requests,
            "relay_descriptor": self.seat.relay,
        }))
    }

    /// Creates or updates a seat access grant.
    ///
    /// When updating an existing active device grant without `principal_spki_b64`, the stored
    /// SPKI is preserved in `seat_grants`. A brand-new key-only device grant
    /// (`principal_spki_b64: None` with no prior active SPKI) still authorizes signed session
    /// requests (which carry the controller's SPKI), but is omitted from peer
    /// `known_controllers` discovery until SPKI is supplied.
    async fn seat_grant(&self, req: SeatGrantRequest) -> Result<Value, EffectError> {
        let kind = PrincipalKind::parse(&req.principal_kind)?;
        let principal_id = seat_model::normalize_principal(kind, &req.principal_id)?;
        let spki = match (kind, req.principal_spki_b64.as_deref()) {
            (PrincipalKind::Device, Some(spki)) => {
                let key = ControllerKey::from_spki_b64(spki).map_err(|e| args(e.to_string()))?;
                key.expect_key_id(&principal_id)
                    .map_err(|e| args(e.to_string()))?;
                Some(spki.trim().to_owned())
            }
            (PrincipalKind::Daemon, Some(_)) => {
                return Err(args("a daemon principal takes no principal_spki_b64"));
            }
            (_, None) => None,
        };
        let now = self.now_s();
        let grant = self.build_grant(
            kind,
            principal_id,
            spki,
            label_of(req.label.as_deref(), "seat grant")?,
            GrantTerms {
                target_seat: req.target_seat.as_deref(),
                capabilities: SeatCapabilities::resolve(
                    req.capabilities,
                    req.caps_preset.as_deref(),
                )
                .map_err(args)?,
                presence: req.presence.as_deref(),
                context_kind: req.context_kind.as_deref(),
                ttl_s: req.ttl_s,
            },
            now,
        )?;
        let (grant, enrolled_device_id) = self.grant_with_device_enrolment(grant, now).await?;
        self.invalidate_all_peer_cache();
        let mut out = json!({ "grant_id": grant.grant_id, "grant": grant.to_json(now) });
        if let (Some(device_id), Some(obj)) = (enrolled_device_id, out.as_object_mut()) {
            let _ = obj.insert("client_device_id".to_owned(), json!(device_id));
        }
        Ok(out)
    }

    fn build_grant(
        &self,
        kind: PrincipalKind,
        principal_id: String,
        principal_spki_b64: Option<String>,
        label: String,
        terms: GrantTerms<'_>,
        now: i64,
    ) -> Result<SeatAccessGrant, EffectError> {
        let presence = seat_model::normalize_presence(terms.presence)?;
        let (context_kind, inactivity_ttl_s) =
            seat_model::normalize_context_kind(terms.context_kind)?;
        let ttl = match (terms.ttl_s, presence) {
            (Some(ttl), _) if ttl <= 0 => return Err(args("ttl_s must be positive")),
            (Some(ttl), _) => Some(ttl),
            (None, "ephemeral") => Some(EPHEMERAL_DEFAULT_TTL_S),
            (None, _) => None,
        };
        let capabilities = terms
            .capabilities
            .unwrap_or(SeatCapabilities::VIEW_AND_INPUT);
        if !capabilities.view {
            return Err(args("a seat grant must hold the view capability"));
        }
        Ok(SeatAccessGrant {
            grant_id: seat_model::new_grant_id(),
            principal_kind: kind,
            principal_id,
            principal_spki_b64,
            label,
            target_seat: seat_model::normalize_seat(terms.target_seat)?,
            capabilities,
            presence: presence.to_owned(),
            context_kind: context_kind.to_owned(),
            created_at_unix_s: now,
            last_authenticated_unix_s: now,
            inactivity_ttl_s,
            hard_expires_at_unix_s: ttl.map(|t| now.saturating_add(t)),
            revoked_at_unix_s: None,
        })
    }

    async fn seat_revoke(&self, req: SeatRevokeRequest) -> Result<Value, EffectError> {
        let now = self.now_s();
        let principal = req
            .principal_id
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty());
        let grant_id = req
            .grant_id
            .as_deref()
            .map(str::trim)
            .filter(|g| !g.is_empty());
        let revoked = self.seat.store.revoke(grant_id, principal, now)?;
        self.invalidate_all_peer_cache();
        let mut device_keys: Vec<String> = Vec::new();
        let mut result = Ok(());
        for grant in &revoked {
            if grant.principal_kind == PrincipalKind::Device
                && !device_keys.iter().any(|k| k == &grant.principal_id)
            {
                device_keys.push(grant.principal_id.clone());
            }
            let teardown = self
                .teardown_principal(grant.principal_kind, &grant.principal_id)
                .await;
            result = result.and(teardown);
        }
        let cleanup = self
            .revoke_orphaned_seat_devices_for_keys(&device_keys, now)
            .await;
        result.and(cleanup)?;
        let rows: Vec<Value> = revoked.iter().map(|g| g.to_json(now)).collect();
        Ok(json!({ "revoked": rows }))
    }

    async fn seat_pair(&self, req: SeatPairRequest) -> Result<Value, EffectError> {
        let ttl = req.ttl_s.unwrap_or(PAIR_DEFAULT_TTL_S);
        if !(1..=PAIR_MAX_TTL_S).contains(&ttl) {
            return Err(args(format!("ttl_s must be 1..={PAIR_MAX_TTL_S} seconds")));
        }
        let capabilities = SeatCapabilities::resolve(req.capabilities, req.caps_preset.as_deref())
            .map_err(args)?
            .unwrap_or(SeatCapabilities::VIEW_AND_INPUT);
        if !capabilities.view {
            return Err(args("a pairing must grant the view capability"));
        }
        let terms = PairTerms {
            target_seat: seat_model::normalize_seat(req.target_seat.as_deref())?,
            capabilities,
            presence: seat_model::normalize_presence(req.presence.as_deref())?.to_owned(),
            context_kind: seat_model::normalize_context_kind(req.context_kind.as_deref())?
                .0
                .to_owned(),
        };
        let now = self.now_s();
        let expires_at = now.saturating_add(ttl);
        let token = generate_session_id("");
        self.seat
            .store
            .add_pair_token(&token, &terms, now, expires_at)?;
        let daemon_id = self.own_daemon_id_str();
        let tailnet_addrs = self.tailnet_pair_addrs().await;
        let tls_pin = self.federation.tailnet_tls_spki_sha256();
        let iroh = self.seat.iroh_endpoint.get().cloned();
        let relays = &self.seat.relay;
        let pair_uri = format!(
            "sw://pair?daemon={}&token={token}&tls_pin={}&addrs={}&iroh={}&relays={}",
            q(&daemon_id),
            q(tls_pin.as_deref().unwrap_or("")),
            q(&tailnet_addrs.join(",")),
            q(iroh.as_deref().unwrap_or("")),
            q(&relays.urls.join(",")),
        );
        Ok(json!({
            "pair_uri": pair_uri,
            "token": token,
            "expires_at_unix_s": expires_at,
            "daemon_id": daemon_id,
            "tailnet_addrs": tailnet_addrs,
            "swd_tls_spki_sha256": tls_pin,
            "iroh_endpoint_id": iroh,
            "relay_descriptor": relays,
        }))
    }

    /// The `host:port` routes a pairing URI names: each of the node's Tailscale addresses at
    /// the tailnet listener's bound port, so a controller dials them as they are. None while
    /// the listener is not serving.
    pub(super) async fn tailnet_pair_addrs(&self) -> Vec<String> {
        let sw_federation::ListenerState::Serving { addresses, .. } =
            self.federation.listener().state()
        else {
            return Vec::new();
        };
        let Some(port) = addresses.first().map(std::net::SocketAddr::port) else {
            return Vec::new();
        };
        let ips: Vec<std::net::IpAddr> = match self.federation.tailscale_status(false).await {
            Ok(status) => status.addresses(),
            Err(_) => addresses.iter().map(std::net::SocketAddr::ip).collect(),
        };
        pair_addrs(&ips, port)
    }

    async fn seat_lockdown(
        &self,
        locked_down: bool,
        controller_key_id: Option<String>,
    ) -> Result<Value, EffectError> {
        let now = self.now_s();
        if let Some(key_id) = &controller_key_id {
            // Transport admits only a signed engage; the controller must also hold authority
            // here: an unattended, diagnostics or interactive grant (ADR-006 section 3).
            let authority = locked_down
                && self.seat.store.list()?.iter().any(|g| {
                    g.principal_kind == PrincipalKind::Device
                        && g.principal_id == *key_id
                        && g.is_active(now)
                        && (g.capabilities.diagnostics_stress
                            || g.capabilities.input
                            || g.presence == "standing_unattended")
                });
            if !authority {
                return Err(fail(
                    Code::DecisionDenied,
                    seat_model::SW_SEAT_GRANT_REQUIRED,
                    format!("controller {key_id} holds no seat authority to engage lockdown"),
                ));
            }
        }
        let persisted = self.seat.store.set_locked_down(locked_down);
        let (sessions_closed, leases_revoked) = if locked_down {
            let revoked = persisted.and_then(|()| self.seat.store.revoke_unattended(now));
            let closed = self.teardown_all_sessions().await;
            let revoked = revoked?;
            self.revoke_all_orphaned_seat_devices(now).await?;
            tracing::warn!(by = ?controller_key_id, leases_revoked = revoked, "seat.lockdown: engaged; attempted teardown of every seat session");
            (closed?, revoked)
        } else {
            persisted?;
            tracing::info!("seat.lockdown: cleared on the local socket");
            (0, 0)
        };
        self.invalidate_all_peer_cache();
        Ok(json!({
            "locked": locked_down,
            "locked_down": locked_down,
            "sessions_closed": sessions_closed,
            "leases_revoked": leases_revoked,
        }))
    }

    #[cfg(test)]
    pub(super) async fn seat_redeem_for_test(
        &self,
        req: SeatRedeemRequest,
    ) -> Result<Value, EffectError> {
        self.seat_redeem(req).await
    }

    async fn seat_redeem(&self, req: SeatRedeemRequest) -> Result<Value, EffectError> {
        let denied = |reason: &'static str, msg: String| fail(Code::DecisionDenied, reason, msg);
        let key = ControllerKey::from_spki_b64(&req.controller_spki_b64)
            .map_err(|e| denied("SW_SEAT_REQUEST_SIGNATURE", e.to_string()))?;
        let now = self.now_s();
        if !seat_crypto::fresh(now, req.timestamp_unix_s, MAX_SIGNED_TIMESTAMP_AGE_S) {
            return Err(denied(
                "SW_SEAT_REQUEST_EXPIRED",
                "the redemption timestamp is stale".into(),
            ));
        }
        if let Some(claimed) = req.controller_key_id.as_deref() {
            key.expect_key_id(claimed)
                .map_err(|e| denied("SW_SEAT_REQUEST_SIGNATURE", e.to_string()))?;
        }
        // The signature covers the token exactly as the controller sent it; only the store's
        // lookup folds case.
        let token = req.token.trim();
        let message = seat_crypto::seat_pair_message(token, &key.key_id, req.timestamp_unix_s);
        key.verify(message.as_bytes(), &req.signature_b64)
            .map_err(|e| denied("SW_SEAT_REQUEST_SIGNATURE", e.to_string()))?;
        let token = token.to_ascii_lowercase();
        let label = label_of(Some(&req.label), "")?;
        let Some((devices, owner)) = self.seat.client_devices.get().cloned() else {
            return Err(fail(
                Code::Failed,
                "SW_DEVICE_SEAT_UNSUPPORTED",
                "this daemon has no client device store attached to enrol a controller into",
            ));
        };
        let spki = req.controller_spki_b64.trim().to_owned();
        let key_id = key.key_id.clone();
        let _enrolment_guard = self.seat.enrolment_lock.lock().await;
        self.ensure_no_pending_enrolment_for_key_locked(devices.as_ref(), &key_id)
            .await?;
        let grant = self.seat.store.redeem_pair_token(&token, now, |terms| {
            let ephemeral = terms.presence == "ephemeral";
            let inactivity_ttl_s = seat_model::normalize_context_kind(Some(&terms.context_kind))
                .map_or(seat_model::PERSONAL_INACTIVITY_TTL_S, |(_, ttl)| ttl);
            SeatAccessGrant {
                grant_id: seat_model::new_grant_id(),
                principal_kind: PrincipalKind::Device,
                principal_id: key_id.clone(),
                principal_spki_b64: Some(spki),
                label: label.clone(),
                target_seat: terms.target_seat,
                capabilities: terms.capabilities,
                presence: terms.presence,
                context_kind: terms.context_kind,
                created_at_unix_s: now,
                last_authenticated_unix_s: now,
                inactivity_ttl_s,
                hard_expires_at_unix_s: ephemeral
                    .then(|| now.saturating_add(EPHEMERAL_DEFAULT_TTL_S)),
                revoked_at_unix_s: None,
            }
        })?;
        let enrolled = match devices.lookup_by_key(&key_id).await {
            Ok(Some(existing)) if existing.is_active() => Ok(existing),
            Ok(_) => {
                let contexts: BTreeSet<ContextId> = ContextId::new("default")
                    .map(|c| BTreeSet::from([c]))
                    .map_err(|e| args(e.to_string()))?;
                devices
                    .enroll(EnrollClientDeviceRequest {
                        device_id: None,
                        device_key: key_id.clone(),
                        principal: Some(owner),
                        login_or_owner_grant: format!("owner_grant:seat-pair:{}", grant.grant_id),
                        allowed_contexts: contexts,
                        device_label: label,
                    })
                    .await
            }
            Err(err) => Err(err),
        };
        let enrolled = match enrolled {
            Ok(e) => e,
            Err(err) => {
                if let Err(revoke_err) = self.seat.store.revoke(Some(&grant.grant_id), None, now) {
                    return Err(EffectError::new(
                        err.code,
                        err.reason,
                        format!(
                            "{}; rollback revoke of grant {} also failed: {}",
                            err.message, grant.grant_id, revoke_err.message
                        ),
                    ));
                }
                return Err(err);
            }
        };
        self.invalidate_all_peer_cache();
        tracing::info!(controller = %key_id, grant = %grant.grant_id, device = %enrolled.device_id, "seat.pair: controller redeemed its pairing token");
        Ok(json!({
            "grant_id": grant.grant_id,
            "controller_key_id": key_id,
            "client_device_id": enrolled.device_id,
            "daemon_id": self.own_daemon_id_str(),
            "relay_descriptor": self.seat.relay,
        }))
    }

    /// Ends every hosted session a revoked principal holds, and an inbound KVM link from a
    /// revoked daemon, at once.
    pub(crate) async fn teardown_principal(
        &self,
        kind: PrincipalKind,
        principal_id: &str,
    ) -> Result<(), EffectError> {
        let result = self
            .teardown_host(false, |l| match kind {
                PrincipalKind::Device => l.controller_key_id.as_deref() == Some(principal_id),
                PrincipalKind::Daemon => {
                    l.daemon == principal_id
                        && l.owner_client_device_id.is_none()
                        && l.controller_key_id.is_none()
                }
            })
            .await;
        if kind == PrincipalKind::Daemon
            && let Some(link) = self.arbiter.snapshot()
            && link.direction == SeatDirection::Inbound
            && link.peer_daemon == principal_id
        {
            stop_local_session(&link.session_id).await;
            let _ = self.arbiter.clear_if_session(&link.session_id);
        }
        result.map(drop)
    }

    /// Lockdown: ends every hosted and viewed screen session and the KVM link, at once.
    /// Answers how many sessions it closed.
    pub(crate) async fn teardown_all_sessions(&self) -> Result<usize, EffectError> {
        let _view_guard = self.screen_view_lock.lock().await;
        let hosted = self.teardown_host(true, |_| true).await;
        let viewed = std::mem::take(&mut *locked(&self.viewed_screens));
        let mut closed = viewed.len();
        let mut failure = None;
        for stopped in
            futures_util::future::join_all(viewed.iter().map(|link| self.stop_viewed_link(link)))
                .await
        {
            if let Err(error) = stopped
                && error.reason.as_str() == seat_model::SW_SEAT_STORE
            {
                failure = Some(error);
            }
        }
        if let Some(link) = self.arbiter.snapshot() {
            stop_local_session(&link.session_id).await;
            if link.direction == SeatDirection::Outbound {
                let _ = self
                    .federation
                    .peer_seat_stop(&link.peer_daemon, Some(&link.session_id))
                    .await;
            }
            let _ = self.arbiter.clear_if_session(&link.session_id);
            closed += 1;
        }
        if let Some(error) = failure {
            return Err(error);
        }
        Ok(closed + hosted?)
    }
}

/// Each address at `port`, as a dialable `host:port` (`100.64.1.10:7443`, `[fd7a::1]:7443`).
fn pair_addrs(ips: &[std::net::IpAddr], port: u16) -> Vec<String> {
    ips.iter()
        .map(|ip| std::net::SocketAddr::new(*ip, port).to_string())
        .collect()
}

/// The terms a grant request or a pairing names.
struct GrantTerms<'a> {
    target_seat: Option<&'a str>,
    capabilities: Option<SeatCapabilities>,
    presence: Option<&'a str>,
    context_kind: Option<&'a str>,
    ttl_s: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pair_addrs_carry_the_listener_port() {
        let ips = ["100.64.1.10".parse().unwrap(), "fd7a::1".parse().unwrap()];
        assert_eq!(
            pair_addrs(&ips, 7443),
            ["100.64.1.10:7443", "[fd7a::1]:7443"]
        );
    }
}
