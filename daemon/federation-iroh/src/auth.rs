//! 3-ALPN coarse `EndpointHooks::after_handshake` admission and per-stream re-authorization.
//!
//! Enforces strict separation across all three carrier ALPNs:
//! - `sw-hello/1`: answers unenrolled and enrolled nodes for `GET /v1/peers/hello`, refusing
//!   only `Standing::Revoked` peers.
//! - `sw-peers/1`: daemon-to-daemon federation and bounded QUIC peer tunnels; requires
//!   `Standing::Enrolled`, non-quarantined standing, duplicate-claim `Quarantine` checks, and
//!   explicit owner-grant binding whenever `peer.login` is `None`.
//! - `sw-client/1`: enrolled remote/mobile client devices; requires an uncached, active,
//!   non-revoked [`EnrolledClientDevice`] row in [`ClientDevices`].

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use axum::http::StatusCode;
use axum::response::Response;
use iroh::EndpointId;
use iroh::endpoint::{AfterHandshakeOutcome, Connection, EndpointHooks, VarInt};
use sw_federation::peers::{self, Peer, PeerIdentity, Session, Standing};
use sw_federation::{Federation, PeerEvidence};
use sw_kernel_types::{Code, Reason, Refusal};
use sw_transport::{ClientDevices, EnrolledClientDevice, RemoteClientEvidence};

use crate::{
    ALPN_SW_CLIENT_V1, ALPN_SW_HELLO_V1, ALPN_SW_PEERS_V1, APP_ERR_PROTOCOL, APP_ERR_REVOKED,
    APP_ERR_UNAUTHORIZED, IROH_CARRIER, iroh_device_key, iroh_node_id,
};

/// Refusal reason when an `iroh` peer has `login: None` and no explicit owner-grant binding.
pub const SW_PEER_OWNER_GRANT_REQUIRED: Reason = Reason::new("SW_PEER_OWNER_GRANT_REQUIRED");

/// Tag prefix recording an explicit owner-grant binding directly on a `Peer` row.
pub const OWNER_GRANT_TAG_PREFIX: &str = "owner_grant:";

/// Explicit owner-grant bindings for `iroh` peers whose `Peer.login` is `None`.
///
/// An `iroh` Ed25519 `EndpointId` proves device-key possession, not IdP human login. When an
/// enrolled `iroh` peer row carries `login: None`, admission on `sw-peers/1` fails closed
/// unless either `peer.tags` carries `owner_grant:<grant>` or this store binds an explicit
/// owner grant for the peer's `EndpointId` or daemon ID.
#[derive(Debug, Default)]
pub struct PeerOwnerGrants {
    by_key: RwLock<HashMap<String, String>>,
}

impl PeerOwnerGrants {
    /// Creates an empty owner-grant table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Binds an explicit owner grant to `endpoint_id`.
    pub fn bind_endpoint(&self, endpoint_id: EndpointId, grant: impl Into<String>) {
        let grant = grant.into();
        if grant.trim().is_empty() {
            return;
        }
        if let Ok(mut map) = self.by_key.write() {
            map.insert(iroh_node_id(endpoint_id), grant);
        }
    }

    /// Binds an explicit owner grant to `daemon_id` (`dmn_...`).
    pub fn bind_daemon(&self, daemon_id: impl Into<String>, grant: impl Into<String>) {
        let grant = grant.into();
        if grant.trim().is_empty() {
            return;
        }
        if let Ok(mut map) = self.by_key.write() {
            map.insert(daemon_id.into(), grant);
        }
    }

    /// Removes any explicit owner grant bound to `endpoint_id`.
    pub fn remove_endpoint(&self, endpoint_id: EndpointId) {
        if let Ok(mut map) = self.by_key.write() {
            map.remove(&iroh_node_id(endpoint_id));
        }
    }

    /// Removes any explicit owner grant bound to `daemon_id`.
    pub fn remove_daemon(&self, daemon_id: &str) {
        if let Ok(mut map) = self.by_key.write() {
            map.remove(daemon_id);
        }
    }

    /// Looks up an explicit owner grant for `endpoint_id` or `daemon_id`.
    #[must_use]
    pub fn lookup(&self, endpoint_id: EndpointId, daemon_id: &str) -> Option<String> {
        let map = self.by_key.read().ok()?;
        map.get(&iroh_node_id(endpoint_id))
            .or_else(|| map.get(daemon_id))
            .cloned()
    }
}

/// Structured authorization refusal convertible to QUIC rejection codes and HTTP responses.
#[derive(Debug, Clone)]
pub struct AuthRefusal {
    pub status: StatusCode,
    pub quic_code: VarInt,
    pub code: Code,
    pub reason: Reason,
    pub message: String,
}

impl AuthRefusal {
    fn revoked(reason: Reason, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            quic_code: APP_ERR_REVOKED,
            code: Code::DecisionDenied,
            reason,
            message: message.into(),
        }
    }

    fn unauthorized(reason: Reason, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            quic_code: APP_ERR_UNAUTHORIZED,
            code: Code::DecisionDenied,
            reason,
            message: message.into(),
        }
    }

    fn duplicate(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            quic_code: APP_ERR_UNAUTHORIZED,
            code: Code::DuplicateIdentity,
            reason: peers::reason::SW_IDENTITY_DUPLICATE,
            message: message.into(),
        }
    }

    fn unavailable(reason: Reason, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            quic_code: APP_ERR_UNAUTHORIZED,
            code: Code::AuthorityUnavailable,
            reason,
            message: message.into(),
        }
    }

    /// Converts this refusal into an `iroh` [`AfterHandshakeOutcome::Reject`].
    #[must_use]
    pub fn into_handshake_reject(self) -> AfterHandshakeOutcome {
        AfterHandshakeOutcome::Reject {
            error_code: self.quic_code,
            reason: self.message.into_bytes(),
        }
    }

    /// Converts this refusal into a contract-formatted HTTP [`Response`].
    #[must_use]
    pub fn into_http_response(&self) -> Response {
        let refusal = Refusal::new(self.code, self.reason.clone(), self.message.clone());
        sw_transport::errors::raw(self.status, &refusal)
    }
}

/// Shared coarse handshake hook and per-stream re-authorizer for the sovereign `iroh` carrier.
#[derive(Clone)]
pub struct CarrierAuthorizer {
    federation: Arc<Federation>,
    client_devices: Option<Arc<dyn ClientDevices>>,
    owner_grants: Arc<PeerOwnerGrants>,
    /// Admit an unenrolled `sw-client/1` endpoint whose requests prove a P-256 controller.
    p256_clients: bool,
}

impl std::fmt::Debug for CarrierAuthorizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CarrierAuthorizer")
            .field("has_client_devices", &self.client_devices.is_some())
            .finish_non_exhaustive()
    }
}

impl CarrierAuthorizer {
    /// Creates an authorizer backed by live `federation` standing, optional uncached
    /// `client_devices`, and explicit `owner_grants`.
    #[must_use]
    pub fn new(
        federation: Arc<Federation>,
        client_devices: Option<Arc<dyn ClientDevices>>,
        owner_grants: Arc<PeerOwnerGrants>,
    ) -> Self {
        Self {
            federation,
            client_devices,
            owner_grants,
            p256_clients: false,
        }
    }

    /// Admits `sw-client/1` endpoints that are not themselves enrolled, so P-256 controllers
    /// can redeem a pairing and prove their key per request ([`crate::p256_client`]).
    #[must_use]
    pub fn with_p256_clients(mut self, enabled: bool) -> Self {
        self.p256_clients = enabled;
        self
    }

    /// Returns the underlying federation handle.
    #[must_use]
    pub fn federation(&self) -> &Arc<Federation> {
        &self.federation
    }

    /// Returns the explicit owner-grant bindings.
    #[must_use]
    pub fn owner_grants(&self) -> &Arc<PeerOwnerGrants> {
        &self.owner_grants
    }

    /// Resolves the effective login or explicit owner-grant binding for `peer`.
    fn resolve_owner_binding(&self, peer: &Peer, remote_id: EndpointId) -> Option<String> {
        if let Some(login) = peer
            .login
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(login.to_owned());
        }
        if let Some(tag_grant) = peer.tags.iter().find_map(|tag| {
            tag.strip_prefix(OWNER_GRANT_TAG_PREFIX)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        }) {
            return Some(format!("{OWNER_GRANT_TAG_PREFIX}{tag_grant}"));
        }
        self.owner_grants.lookup(remote_id, &peer.daemon)
    }

    async fn read_live_peers(&self) -> Result<Arc<Vec<Peer>>, AuthRefusal> {
        self.federation
            .peers_now_cached()
            .await
            .map(|(_, peers)| peers)
            .map_err(|err| AuthRefusal::unavailable(err.reason, err.message))
    }

    /// Authorizes a `sw-hello/1` caller: answers unenrolled and enrolled nodes, refusing only
    /// `Standing::Revoked` peers.
    pub async fn authorize_hello_stream(
        &self,
        remote_id: EndpointId,
        remote_addr: Option<SocketAddr>,
    ) -> Result<PeerEvidence, AuthRefusal> {
        let node = iroh_node_id(remote_id);
        let mut login = None;
        let mut tags = Vec::new();
        let mut host = remote_id.to_string();

        if let Ok(peers) = self.read_live_peers().await {
            for peer in peers.iter() {
                if !peers::nodes_match(&peer.node, &node) {
                    continue;
                }
                match peer.standing() {
                    Some(Standing::Revoked { at }) => {
                        return Err(AuthRefusal::revoked(
                            peers::reason::SW_PEER_REVOKED,
                            format!("{} ({node}) was revoked at {at}", peer.daemon),
                        ));
                    }
                    Some(Standing::Enrolled) => {
                        login = self.resolve_owner_binding(peer, remote_id);
                        tags.clone_from(&peer.tags);
                        if let Some(addr) = &peer.address
                            && !addr.is_empty()
                        {
                            host.clone_from(addr);
                        }
                    }
                    None | Some(Standing::Unknown) => {}
                }
            }
        }

        Ok(PeerEvidence::Carrier {
            scheme: IROH_CARRIER.into(),
            node_id: node,
            login,
            tags,
            host,
            remote_addr,
        })
    }

    /// Re-authorizes a `sw-peers/1` connection or stream against live `peers_now_cached`,
    /// checking `Standing::Enrolled`, non-quarantined status, duplicate-claim `Quarantine` (when
    /// `claimed_daemon` is supplied), and explicit owner-grant binding when `peer.login` is
    /// `None`.
    pub async fn authorize_peer_stream(
        &self,
        remote_id: EndpointId,
        claimed_daemon: Option<&str>,
        remote_addr: Option<SocketAddr>,
    ) -> Result<(Peer, PeerEvidence), AuthRefusal> {
        let node = iroh_node_id(remote_id);
        let peers = self.read_live_peers().await?;

        if let Some(claimed) = claimed_daemon {
            let presented = PeerIdentity {
                node: node.clone(),
                login: None,
                tags: Vec::new(),
                host: remote_id.to_string(),
            };
            match peers::session(
                &peers,
                &presented,
                Some(claimed),
                self.federation.clock_now(),
            ) {
                Session::Duplicate {
                    quarantine,
                    refusal,
                } => {
                    self.federation
                        .submit_quarantine(&quarantine, &presented)
                        .await;
                    return Err(AuthRefusal::duplicate(refusal.message));
                }
                Session::Revoked(refusal) => {
                    return Err(AuthRefusal::revoked(refusal.reason, refusal.message));
                }
                Session::Peer(peer) => {
                    return self.finalize_enrolled_peer(*peer, remote_id, remote_addr);
                }
                Session::Anonymous | Session::Unenrolled => {
                    return Err(AuthRefusal::unauthorized(
                        peers::reason::SW_PEER_UNKNOWN,
                        format!("{claimed} is not enrolled on this daemon"),
                    ));
                }
            }
        }

        let mut enrolled_match: Option<Peer> = None;
        let mut saw_quarantined = false;
        for peer in peers.iter() {
            if !peers::nodes_match(&peer.node, &node) {
                continue;
            }
            if peer.quarantined.is_some() {
                saw_quarantined = true;
                continue;
            }
            match peer.standing() {
                Some(Standing::Revoked { at }) => {
                    return Err(AuthRefusal::revoked(
                        peers::reason::SW_PEER_REVOKED,
                        format!("{} ({node}) was revoked at {at}", peer.daemon),
                    ));
                }
                Some(Standing::Enrolled) => {
                    enrolled_match = Some(peer.clone());
                }
                None | Some(Standing::Unknown) => {}
            }
        }

        let Some(peer) = enrolled_match else {
            let msg = if saw_quarantined {
                format!("{node} is quarantined and not enrolled as an active peer")
            } else {
                format!("{node} is not an enrolled peer on this daemon")
            };
            return Err(AuthRefusal::unauthorized(
                peers::reason::SW_PEER_UNKNOWN,
                msg,
            ));
        };

        self.finalize_enrolled_peer(peer, remote_id, remote_addr)
    }

    fn finalize_enrolled_peer(
        &self,
        peer: Peer,
        remote_id: EndpointId,
        remote_addr: Option<SocketAddr>,
    ) -> Result<(Peer, PeerEvidence), AuthRefusal> {
        let Some(owner_binding) = self.resolve_owner_binding(&peer, remote_id) else {
            return Err(AuthRefusal::unauthorized(
                SW_PEER_OWNER_GRANT_REQUIRED,
                format!(
                    "iroh peer {} has no login and no explicit owner_grant binding",
                    peer.daemon
                ),
            ));
        };
        let evidence = PeerEvidence::Carrier {
            scheme: IROH_CARRIER.into(),
            node_id: iroh_node_id(remote_id),
            login: Some(owner_binding),
            tags: peer.tags.clone(),
            host: peer
                .address
                .clone()
                .filter(|a| !a.is_empty())
                .unwrap_or_else(|| remote_id.to_string()),
            remote_addr,
        };
        Ok((peer, evidence))
    }

    /// Re-authorizes a `sw-client/1` connection or stream via uncached [`ClientDevices`] lookup.
    pub async fn authorize_client_stream(
        &self,
        remote_id: EndpointId,
        remote_addr: Option<SocketAddr>,
    ) -> Result<(EnrolledClientDevice, RemoteClientEvidence), AuthRefusal> {
        let Some(devices) = &self.client_devices else {
            return Err(AuthRefusal::unauthorized(
                sw_transport::client_devices::SW_CLIENT_DEVICE_UNKNOWN,
                "remote client device store is not attached",
            ));
        };
        let prefixed = iroh_device_key(remote_id);
        let bare = remote_id.to_string();
        let record = match devices.lookup_by_key(&prefixed).await {
            Ok(Some(rec)) => Some(rec),
            Ok(None) => devices
                .lookup_by_key(&bare)
                .await
                .map_err(|err| AuthRefusal::unavailable(err.reason, err.message))?,
            Err(err) => return Err(AuthRefusal::unavailable(err.reason, err.message)),
        };
        let Some(record) = record else {
            return Err(AuthRefusal::unauthorized(
                sw_transport::client_devices::SW_CLIENT_DEVICE_UNKNOWN,
                format!("no client device is enrolled for {prefixed}"),
            ));
        };
        if let Some(at) = record.revoked_at {
            return Err(AuthRefusal::revoked(
                sw_transport::client_devices::SW_CLIENT_DEVICE_REVOKED,
                format!("client device {} was revoked at {at}", record.device_id),
            ));
        }
        if record.allowed_contexts.is_empty() {
            return Err(AuthRefusal::unauthorized(
                sw_transport::client_devices::SW_CLIENT_DEVICE_CONTEXT_FORBIDDEN,
                format!(
                    "client device {} is enrolled for no Context",
                    record.device_id
                ),
            ));
        }
        if record.login_or_owner_grant.trim().is_empty() {
            return Err(AuthRefusal::unauthorized(
                sw_transport::client_devices::SW_CLIENT_DEVICE_INVALID,
                format!(
                    "client device {} has no login_or_owner_grant binding",
                    record.device_id
                ),
            ));
        }
        let evidence = RemoteClientEvidence {
            device_key: record.device_key.clone(),
            carrier: IROH_CARRIER.into(),
            peer_login: None,
            remote_addr,
        };
        Ok((record, evidence))
    }
}

impl EndpointHooks for CarrierAuthorizer {
    async fn after_handshake<'a>(&'a self, conn: &'a Connection) -> AfterHandshakeOutcome {
        let alpn = conn.alpn();
        let remote_id = conn.remote_id();

        if alpn == ALPN_SW_HELLO_V1 {
            match self.authorize_hello_stream(remote_id, None).await {
                Ok(_) => AfterHandshakeOutcome::Accept,
                Err(refusal) => refusal.into_handshake_reject(),
            }
        } else if alpn == ALPN_SW_PEERS_V1 {
            match self.authorize_peer_stream(remote_id, None, None).await {
                Ok(_) => AfterHandshakeOutcome::Accept,
                Err(refusal) => refusal.into_handshake_reject(),
            }
        } else if alpn == ALPN_SW_CLIENT_V1 {
            match self.authorize_client_stream(remote_id, None).await {
                Ok(_) => AfterHandshakeOutcome::Accept,
                Err(refusal)
                    if self.p256_clients
                        && refusal.reason
                            == sw_transport::client_devices::SW_CLIENT_DEVICE_UNKNOWN =>
                {
                    AfterHandshakeOutcome::Accept
                }
                Err(refusal) => refusal.into_handshake_reject(),
            }
        } else {
            AfterHandshakeOutcome::Reject {
                error_code: APP_ERR_PROTOCOL,
                reason: b"unsupported ALPN".to_vec(),
            }
        }
    }
}
