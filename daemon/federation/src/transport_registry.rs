//! Pluggable outbound [`sw_peer_transport::PeerTransport`] registry and resolver seam.
//!
//! Allows alternative carriers (such as `sw-federation-iroh`, linked only by `swd`) to supply
//! authenticated [`PeerTransport`] handles for replication, greetings, seat offers, tunnels,
//! and ordered pre-sleep lifecycle announcements without `sw-federation` depending on `iroh`.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use sw_kernel::{Code, EffectError, EffectFuture};
use sw_peer_transport::{PeerIdentity, PeerTransport};

use crate::Federation;
use crate::peers::{self, Peer, reason};
use crate::transport_tailscale::TailscaleTransport;

/// Async resolver supplying an authenticated [`PeerTransport`] for a target `daemon_id`.
pub trait PeerTransportResolver: Send + Sync + std::fmt::Debug {
    fn transport_for<'a>(
        &'a self,
        daemon_id: &'a str,
    ) -> EffectFuture<'a, Result<Arc<dyn PeerTransport>, EffectError>>;
}

/// Thread-safe registry of per-peer [`PeerTransport`] overrides plus an optional dynamic
/// [`PeerTransportResolver`].
#[derive(Debug, Default)]
pub(crate) struct TransportRegistry {
    registered: RwLock<BTreeMap<String, Arc<dyn PeerTransport>>>,
    resolver: RwLock<Option<Arc<dyn PeerTransportResolver>>>,
}

impl TransportRegistry {
    pub(crate) fn register(&self, daemon_id: String, transport: Arc<dyn PeerTransport>) {
        if let Ok(mut map) = self.registered.write() {
            map.insert(daemon_id, transport);
        }
    }

    pub(crate) fn unregister(&self, daemon_id: &str) {
        if let Ok(mut map) = self.registered.write() {
            map.remove(daemon_id);
        }
    }

    pub(crate) fn set_resolver(&self, resolver: Arc<dyn PeerTransportResolver>) {
        if let Ok(mut slot) = self.resolver.write() {
            *slot = Some(resolver);
        }
    }

    pub(crate) fn has_custom(&self) -> bool {
        let has_reg = self
            .registered
            .read()
            .is_ok_and(|map| !map.is_empty());
        let has_res = self.resolver.read().is_ok_and(|slot| slot.is_some());
        has_reg || has_res
    }

    pub(crate) fn registered_ids(&self) -> Vec<String> {
        self.registered
            .read()
            .map(|map| map.keys().cloned().collect())
            .unwrap_or_default()
    }

    pub(crate) async fn resolve(&self, daemon_id: &str) -> Option<Arc<dyn PeerTransport>> {
        if let Ok(map) = self.registered.read()
            && let Some(tx) = map.get(daemon_id)
        {
            return Some(Arc::clone(tx));
        }
        let resolver = self.resolver.read().ok().and_then(|slot| slot.clone())?;
        resolver.transport_for(daemon_id).await.ok()
    }
}

/// Formats a [`PeerIdentity`] into the namespaced node identifier stored in the `peers` View.
pub(crate) fn qualified_node_id(identity: &PeerIdentity) -> String {
    if identity.scheme.eq_ignore_ascii_case("tailscale") {
        return identity.node_id.clone();
    }
    let prefix = format!("{}:", identity.scheme);
    if identity.node_id.starts_with(&prefix) {
        identity.node_id.clone()
    } else {
        format!("{prefix}{}", identity.node_id)
    }
}

/// Verifies that a resolved transport's verified identity matches the enrolled `peer`.
pub(crate) fn verify_transport_identity(
    peer: &Peer,
    identity: &PeerIdentity,
) -> Result<(), EffectError> {
    let presented = qualified_node_id(identity);
    if !peers::nodes_match(&presented, &peer.node) {
        return Err(peers::failed(
            Code::AuthorityUnavailable,
            reason::SW_PEER_IDENTITY,
            format!(
                "{} was answered by {}, not enrolled {}",
                peer.daemon,
                peers::canonical_node_id(&presented),
                peers::canonical_node_id(&peer.node)
            ),
        ));
    }
    Ok(())
}

impl Federation {
    /// Registers an explicit outbound [`PeerTransport`] override for `daemon_id` (for example
    /// an `IrohPeerTransport` or an in-memory test transport).
    pub fn register_peer_transport(
        &self,
        daemon_id: impl Into<String>,
        transport: Arc<dyn PeerTransport>,
    ) {
        self.transports.register(daemon_id.into(), transport);
    }

    /// Removes any explicit outbound [`PeerTransport`] override registered for `daemon_id`.
    pub fn unregister_peer_transport(&self, daemon_id: &str) {
        self.transports.unregister(daemon_id);
    }

    /// Installs a dynamic [`PeerTransportResolver`] consulted when no explicit per-peer
    /// transport override is registered.
    pub fn set_transport_resolver(&self, resolver: Arc<dyn PeerTransportResolver>) {
        self.transports.set_resolver(resolver);
    }

    /// Returns `true` when this daemon can reach peers via Tailscale, an explicit registered
    /// [`PeerTransport`], or an installed [`PeerTransportResolver`].
    pub fn has_transport_seam(&self) -> bool {
        self.node().is_ok() || self.transports.has_custom()
    }

    /// Resolves a registered or resolver-supplied custom [`PeerTransport`] for `daemon_id`,
    /// returning `None` when the caller should fall back to Tailscale.
    pub async fn peer_transport_for(&self, daemon_id: &str) -> Option<Arc<dyn PeerTransport>> {
        self.transports.resolve(daemon_id).await
    }

    /// Resolves the outbound [`PeerTransport`] for `peer`, preferring registered/resolver
    /// overrides and falling back to [`TailscaleTransport`].
    pub async fn resolve_peer_transport(
        &self,
        peer: &Peer,
    ) -> Result<Arc<dyn PeerTransport>, EffectError> {
        if let Some(tx) = self.peer_transport_for(&peer.daemon).await {
            verify_transport_identity(peer, tx.identity())?;
            return Ok(tx);
        }
        let node = self.node()?;
        let address = crate::sync::address_of(peer)?;
        let claim = self.own_daemon_id().map(|id| id.to_string());
        Ok(Arc::new(
            TailscaleTransport::new(node.client.clone(), address, Some(peer.node.clone()), claim)
                .with_daemon_id(peer.daemon.as_str()),
        ))
    }

    pub(crate) fn registered_transport_ids(&self) -> Vec<String> {
        self.transports.registered_ids()
    }
}

/// Greets `peer` over any registered/resolver-supplied [`PeerTransport`], falling back to
/// Tailscale `node` when no custom transport is registered.
pub(crate) async fn greet_peer(
    federation: &Federation,
    node: Option<&crate::Node>,
    peer: &Peer,
    timeout: std::time::Duration,
) -> Result<crate::links::Answer, String> {
    let own = federation
        .daemon()
        .map_err(|e| e.message)?
        .info()
        .id
        .to_string();
    if let Some(tx) = federation.peer_transport_for(&peer.daemon).await {
        verify_transport_identity(peer, tx.identity()).map_err(|e| e.message)?;
        let hello = crate::transport_client::TransportPeerClient::new(tx)
            .with_claim(own)
            .hello(timeout)
            .await
            .map_err(|e| e.message)?;
        if hello.claim.daemon.to_string() != peer.daemon {
            return Err(format!(
                "peer transport answered as {}, not the enrolled {}",
                *hello.claim.daemon, peer.daemon
            ));
        }
        let meta = crate::wire::PeerHelloMeta {
            node_role: hello.node_role,
            account_scopes: hello.account_scopes,
            hlc: hello.hlc,
            draining: hello.draining,
        };
        let _ = meta.hlc.as_ref().map(|h| federation.receive_hlc(h));
        return Ok(crate::links::Answer {
            at: federation.now(),
            epoch: hello.claim.epoch.get(),
            build: hello.claim.build,
            api: Some((hello.claim.api.min, hello.claim.api.max)),
            heartbeat_at: hello.claim.heartbeat_at,
            meta,
        });
    }
    let node = node.ok_or_else(|| {
        "swd runs without --tailnet and no peer transport is registered".to_owned()
    })?;
    let address = crate::sync::address_of(peer).map_err(|e| e.message)?;
    let hello = node
        .client
        .hello(&address, Some(&own), timeout)
        .await
        .map_err(|e: crate::client::PeerError| e.to_string())?;
    if hello.identity.node != peer.node {
        return Err(format!(
            "{address} was answered by tailscale:{}, not the enrolled tailscale:{}",
            hello.identity.node, peer.node
        ));
    }
    if hello.claim.daemon.to_string() != peer.daemon {
        return Err(format!(
            "{address} answered as {}, not the enrolled {}",
            *hello.claim.daemon, peer.daemon
        ));
    }
    let meta = hello.meta();
    let _ = meta.hlc.as_ref().map(|h| federation.receive_hlc(h));
    Ok(crate::links::Answer {
        at: federation.now(),
        epoch: hello.claim.epoch.get(),
        build: hello.claim.build,
        api: Some((hello.claim.api.min, hello.claim.api.max)),
        heartbeat_at: hello.claim.heartbeat_at,
        meta,
    })
}
