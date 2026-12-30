//! Finding an Intent this daemon carried by its key at its owner, without carrying anything
//! ([`sw_core::Catalogue::carried_at_owner`]): a caller whose carry was cut off before the
//! owner's answer arrived (its run halted, aborted or crashed) learns whether the owner
//! admitted it, and which Operation to cancel.

use serde_json::Value;
use sw_core::Daemon;
use sw_kernel::{Intent, Refusal};

use crate::Federation;
use crate::client::Hello;
use crate::peers::Peer;
use crate::proxy::{RELAY_TIMEOUT, unanswered};

/// Live release metadata and daemon epoch returned by a single authenticated
/// `GET /v1/peers/hello` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LivePeerHealth {
    pub release: Option<crate::PeerRelease>,
    pub epoch: Option<i64>,
}

pub(crate) fn live_peer_health_from_hello(
    peer: &Peer,
    hello: &Hello,
    owner: &str,
) -> Result<LivePeerHealth, Refusal> {
    let capability = "peer hello";
    if hello.identity.node != peer.node {
        return Err(unanswered(
            owner,
            capability,
            &format!(
                "hello was answered by tailscale:{}, not the enrolled tailscale:{}",
                hello.identity.node, peer.node
            ),
        ));
    }
    if hello.claim.daemon.to_string() != peer.daemon {
        return Err(unanswered(
            owner,
            capability,
            &format!(
                "hello answered as {}, not the enrolled {}",
                *hello.claim.daemon, peer.daemon
            ),
        ));
    }
    Ok(LivePeerHealth {
        release: hello.v2.release.clone(),
        epoch: i64::try_from(hello.claim.epoch.get()).ok(),
    })
}

impl Federation {
    /// The Operation `owner` admitted for `intent`'s key under its parent, principal and
    /// Context, as the owner answers it; none when the owner answered that the key names
    /// none. A refusal when the owner could not be asked or another node answered.
    pub(crate) async fn find_carried_at_owner(
        &self,
        daemon: &Daemon,
        owner: &str,
        intent: &Intent,
    ) -> Result<Option<Value>, Refusal> {
        let capability = intent.capability.to_string();
        let (peer, address) = self.owner_peer(owner, &capability)?;
        let node = self
            .node()
            .map_err(|e| unanswered(owner, &capability, &e.message))?;
        let me = daemon.info().id.to_string();
        let parent = intent.parent.map(|p| p.to_string());
        let found = node
            .client
            .get_intent_in_context(
                &address,
                &me,
                intent.key.as_str(),
                parent.as_deref(),
                &intent.principal.to_string(),
                &intent.context,
                RELAY_TIMEOUT,
            )
            .await
            .map_err(|e| unanswered(owner, &capability, &e))?;
        if found.identity.node != peer.node {
            return Err(unanswered(
                owner,
                &capability,
                &format!(
                    "it was answered by tailscale:{}, not the enrolled tailscale:{}",
                    found.identity.node, peer.node
                ),
            ));
        }
        Ok(found.body)
    }

    /// Queries `owner`'s live `/v1/peers/hello` endpoint, verifies its Tailscale node and
    /// daemon identity, and returns both its currently advertised [`crate::PeerRelease`] and
    /// daemon `epoch` from that same authenticated response.
    pub async fn live_peer_health(
        &self,
        daemon: &Daemon,
        owner: &str,
    ) -> Result<LivePeerHealth, Refusal> {
        let capability = "peer hello";
        let (peer, address) = self.owner_peer(owner, capability)?;
        let node = self
            .node()
            .map_err(|e| unanswered(owner, capability, &e.message))?;
        let me = daemon.info().id.to_string();
        let hello = node
            .client
            .hello(&address, Some(&me), RELAY_TIMEOUT)
            .await
            .map_err(|e| unanswered(owner, capability, &e))?;
        live_peer_health_from_hello(&peer, &hello, owner)
    }

    /// Queries `owner`'s live `/v1/peers/hello` endpoint, verifies its Tailscale node
    /// identity, and returns its currently advertised [`crate::PeerRelease`] metadata.
    pub async fn live_peer_release(
        &self,
        daemon: &Daemon,
        owner: &str,
    ) -> Result<Option<crate::PeerRelease>, Refusal> {
        Ok(self.live_peer_health(daemon, owner).await?.release)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::*;
    use crate::peers::PeerIdentity;

    fn test_peer() -> Peer {
        Peer {
            daemon: "dmn_01JBQ6F1A3C5E7G9J173N5P7R9".into(),
            epoch: 1,
            node: "node-123".into(),
            login: Some("tester@example.test".into()),
            tags: Vec::new(),
            roles: Vec::new(),
            display_name: Some("peer-1".into()),
            address: Some("peer-1.ts.net".into()),
            endpoints: Vec::new(),
            build: None,
            this: false,
            enrolled_at: "2026-12-27T17:00:00Z".parse().unwrap(),
            revoked_at: None,
            quarantined: None,
            node_role: Default::default(),
            account_scopes: Vec::new(),
            release: None,
            protocols: None,
            contexts: Vec::new(),
            bundles: Vec::new(),
            update_status: None,
        }
    }

    fn test_hello(node: &str, daemon: &str, epoch: u64, digest: Option<&str>) -> Hello {
        let claim: sw_contract::PeerClaim = serde_json::from_value(serde_json::json!({
            "daemon": daemon,
            "epoch": epoch,
            "build": "v0.47.0",
            "api": {"min": 1, "max": 1},
            "protocol": {"peers": "1"},
            "endpoints": [],
            "heartbeat_at": "2026-12-27T17:00:00Z",
        }))
        .expect("claim");
        let release = digest.map(|d| crate::PeerRelease {
            version: "v0.47.0".into(),
            channel: Some("canary".into()),
            manifest_digest: Some(d.into()),
            platform: None,
        });
        Hello {
            claim,
            identity: PeerIdentity {
                node: node.into(),
                login: Some("tester@example.test".into()),
                tags: Vec::new(),
                host: "peer-1.ts.net".into(),
            },
            remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)), 7443),
            node_role: Default::default(),
            account_scopes: Vec::new(),
            v2: crate::PeerClaimV2 {
                release,
                ..Default::default()
            },
            draining: false,
            lifecycle_seq: None,
        }
    }

    #[test]
    fn live_peer_health_returns_both_release_and_epoch_from_same_hello() {
        let peer = test_peer();
        let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let hello = test_hello(&peer.node, &peer.daemon, 7, Some(digest));

        let health =
            live_peer_health_from_hello(&peer, &hello, &peer.daemon).expect("matching hello");
        assert_eq!(health.epoch, Some(7));
        assert_eq!(
            health
                .release
                .as_ref()
                .and_then(|r| r.manifest_digest.as_deref()),
            Some(digest)
        );

        let wrong_node = test_hello("node-other", &peer.daemon, 7, Some(digest));
        assert!(live_peer_health_from_hello(&peer, &wrong_node, &peer.daemon).is_err());

        let wrong_daemon = test_hello(
            &peer.node,
            "dmn_01JBQ6F1A3C5E7G9J173N5P7RA",
            7,
            Some(digest),
        );
        assert!(live_peer_health_from_hello(&peer, &wrong_daemon, &peer.daemon).is_err());
    }
}
