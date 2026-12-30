//! Candidate peer endpoint resolution and fallback for authority replication exchanges.

use sw_kernel::{Code, EffectError};

use crate::Node;
use crate::client::PeerError;
use crate::peers::{Peer, failed};
use crate::sync::BYTES;

pub(crate) fn unreachable(peer: &Peer, error: PeerError) -> EffectError {
    failed(
        Code::AuthorityUnavailable,
        crate::peers::reason::SW_PEER_UNREACHABLE,
        format!("{} did not answer: {error}", peer.daemon),
    )
}

pub(crate) fn peer_error_to_effect(peer: &Peer, error: PeerError) -> EffectError {
    match error {
        PeerError::Refused {
            code,
            reason,
            message,
            ..
        } => {
            let parsed_code =
                serde_json::from_value(serde_json::Value::String(code)).unwrap_or(Code::Failed);
            let parsed_reason = if reason.is_empty() {
                crate::peers::reason::SW_PEER_UNREACHABLE
            } else {
                sw_kernel::Reason::read(reason)
            };
            failed(
                parsed_code,
                parsed_reason,
                format!("{} refused the exchange: {message}", peer.daemon),
            )
        }
        other => unreachable(peer, other),
    }
}

fn is_address_fallback_error(error: &PeerError) -> bool {
    matches!(
        error,
        PeerError::Unreachable { .. } | PeerError::NotANode { .. } | PeerError::Timeout { .. }
    )
}

pub(crate) fn check_peer_identity(
    address: &str,
    peer: &Peer,
    answered: &crate::peers::PeerIdentity,
) -> Result<(), EffectError> {
    if answered.node != peer.node {
        return Err(failed(
            Code::DecisionDenied,
            crate::peers::reason::SW_PEER_IDENTITY,
            format!(
                "{address} was answered by tailscale:{}, not the enrolled tailscale:{}",
                answered.node, peer.node
            ),
        ));
    }
    Ok(())
}

/// The address an enrolled peer is reached at: its advertised endpoint, else its enrolled
/// name.
pub(crate) fn address_of(peer: &Peer) -> Result<String, EffectError> {
    peer.endpoints
        .iter()
        .find_map(|e| e.strip_prefix("https://"))
        .map(|e| e.trim_end_matches('/').to_owned())
        .or_else(|| peer.address.clone())
        .ok_or_else(|| {
            failed(
                Code::Failed,
                crate::peers::reason::SW_PEER_ADDRESS,
                format!("{} has no tailnet address or endpoint", peer.daemon),
            )
        })
}

/// All distinct candidate addresses for `peer`, in preference order: advertised HTTPS
/// endpoints followed by its enrolled address.
pub(crate) fn addresses_of(peer: &Peer) -> Result<Vec<String>, EffectError> {
    let mut out: Vec<String> = Vec::new();
    for ep in &peer.endpoints {
        if let Some(stripped) = ep.strip_prefix("https://") {
            let trimmed = stripped.trim_end_matches('/').to_owned();
            if !trimmed.is_empty() && !out.contains(&trimmed) {
                out.push(trimmed);
            }
        }
    }
    if let Some(addr) = peer.address.as_deref() {
        let trimmed = addr.trim_end_matches('/').to_owned();
        if !trimmed.is_empty() && !out.contains(&trimmed) {
            out.push(trimmed);
        }
    }
    if out.is_empty() {
        return Err(failed(
            Code::Failed,
            crate::peers::reason::SW_PEER_ADDRESS,
            format!("{} has no tailnet address or endpoint", peer.daemon),
        ));
    }
    Ok(out)
}

/// Resolves a peer's live MagicDNS hostname from `tailscaled` by its stable enrolled node ID,
/// allowing recovery if the host was renamed without re-enrolment.
async fn live_node_address(node: &Node, peer: &Peer) -> Option<String> {
    let status = node.api.status(true).await.ok()?;
    let found = status.find_peer(Some(&peer.node), None)?;
    let name = found.name().trim();
    (!name.is_empty()).then(|| name.to_owned())
}

/// Candidate peer addresses with lazy live-Tailscale fallback by stable node ID.
pub(crate) struct PeerEndpoints {
    candidates: Vec<String>,
    active_idx: usize,
    resolved_live: bool,
}

impl PeerEndpoints {
    pub(crate) fn new(candidates: Vec<String>) -> Self {
        Self {
            candidates,
            active_idx: 0,
            resolved_live: false,
        }
    }

    pub(crate) fn active(&self) -> &str {
        &self.candidates[self.active_idx]
    }

    async fn ensure_live(&mut self, node: &Node, peer: &Peer) {
        if !self.resolved_live {
            self.resolved_live = true;
            if let Some(live) = live_node_address(node, peer).await
                && !self.candidates.contains(&live)
            {
                self.candidates.push(live);
            }
        }
    }
}

pub(crate) async fn fetch_page_with_fallback(
    node: &Node,
    peer: &Peer,
    me: &str,
    after: u64,
    endpoints: &mut PeerEndpoints,
) -> Result<crate::client::Answer<sw_contract::ReplicationPage>, PeerError> {
    let primary = endpoints.active().to_owned();
    match node.client.page(&primary, me, after, BYTES).await {
        Ok(answer) => Ok(answer),
        Err(first_err) if is_address_fallback_error(&first_err) => {
            endpoints.ensure_live(node, peer).await;
            let skip = endpoints.active_idx;
            for (idx, candidate) in endpoints.candidates.iter().enumerate() {
                if idx == skip {
                    continue;
                }
                if let Ok(answer) = node.client.page(candidate, me, after, BYTES).await {
                    endpoints.active_idx = idx;
                    return Ok(answer);
                }
            }
            Err(first_err)
        }
        Err(err) => Err(err),
    }
}

pub(crate) async fn fetch_snapshot_with_fallback(
    node: &Node,
    peer: &Peer,
    me: &str,
    seq: Option<u64>,
    offset: u64,
    endpoints: &mut PeerEndpoints,
) -> Result<crate::client::Answer<sw_contract::ReplicationSnapshot>, PeerError> {
    let primary = endpoints.active().to_owned();
    match node.client.snapshot(&primary, me, seq, offset, BYTES).await {
        Ok(answer) => Ok(answer),
        Err(first_err) if is_address_fallback_error(&first_err) => {
            endpoints.ensure_live(node, peer).await;
            let skip = endpoints.active_idx;
            for (idx, candidate) in endpoints.candidates.iter().enumerate() {
                if idx == skip {
                    continue;
                }
                if let Ok(answer) = node
                    .client
                    .snapshot(candidate, me, seq, offset, BYTES)
                    .await
                {
                    endpoints.active_idx = idx;
                    return Ok(answer);
                }
            }
            Err(first_err)
        }
        Err(err) => Err(err),
    }
}
