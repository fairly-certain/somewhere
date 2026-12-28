//! Tailnet HTTPS client methods for federated preview URL lookup and HTTP/1.1 TCP tunneling.

use std::time::Duration;

use axum::http::HeaderMap;
use sw_contract as wire;
use sw_kernel::{Budget, Code, EffectError, Reason, Refusal, ViewRequest};

use crate::Federation;
use crate::client::{
    Answer, CLAIM_HEADER, NoNode, PeerClient, PeerError, caused_by, chain, query_value,
};
use crate::peers::{self, Peer, reason};
use crate::tunnel::{
    PeerPreviewAnswer, PeerPreviewEnvelope, PeerPreviewRequest, TUNNEL_CONNECT_TIMEOUT,
    TUNNEL_PROTOCOL, peer_error_to_effect,
};

/// Loop-prevention hop counter header sent on `GET /v1/peers/tunnel`.
pub const INGRESS_HOP_HEADER: &str = "x-somewhere-ingress-hop";

/// Maximum peer-to-peer tunnel hops permitted (`1` = direct viewer → owning authority).
pub const MAX_INGRESS_HOPS: u8 = 1;

/// Validates `X-Somewhere-Ingress-Hop`, refusing chained peer-to-peer tunnels (`> 1`) or
/// malformed header values to prevent tunnel routing loops.
pub fn validate_hop_header(headers: &HeaderMap) -> Result<u8, Refusal> {
    let Some(raw) = headers.get(INGRESS_HOP_HEADER) else {
        return Ok(0);
    };
    let text = raw.to_str().map_err(|_| {
        Refusal::new(
            Code::Failed,
            Reason::new("SW_INGRESS_HOP_LIMIT"),
            "invalid x-somewhere-ingress-hop header",
        )
    })?;
    let hops = text.trim().parse::<u8>().map_err(|_| {
        Refusal::new(
            Code::Failed,
            Reason::new("SW_INGRESS_HOP_LIMIT"),
            format!("invalid x-somewhere-ingress-hop value {text:?}"),
        )
    })?;
    if hops > MAX_INGRESS_HOPS {
        return Err(Refusal::new(
            Code::Failed,
            Reason::new("SW_INGRESS_HOP_LIMIT"),
            format!("peer ingress tunnel hop limit ({MAX_INGRESS_HOPS}) exceeded: got {hops}"),
        ));
    }
    Ok(hops)
}

/// Derives a DNS-safe lowercase short label (`[a-z0-9-]`) for an enrolled peer so browsers can
/// address it under `<machine>.<peer>.sw.localhost`.
pub fn normalize_peer_label(peer: &Peer) -> Option<String> {
    let candidates = [
        peer.display_name.as_deref(),
        peer.node.split('.').next(),
        Some(peer.daemon.as_str()),
    ];
    for candidate in candidates.into_iter().flatten() {
        let label = sanitize_dns_label(candidate);
        if !label.is_empty() {
            return Some(label);
        }
    }
    None
}

fn sanitize_dns_label(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 63 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

impl Federation {
    /// Opens one authenticated HTTP/1.1 `Upgrade: sw-tcp` stream to a remote peer's running
    /// machine guest port over Tailscale.
    pub async fn open_peer_tunnel(
        &self,
        owner: &str,
        machine: &str,
        port: u16,
        instance: Option<&str>,
    ) -> Result<reqwest::Upgraded, EffectError> {
        self.open_peer_tunnel_checked(owner, machine, port, instance, None)
            .await
    }

    /// Opens one authenticated HTTP/1.1 `Upgrade: sw-tcp` stream pinned to an optional target
    /// machine resource Generation (`&generation=...`) and guarded by `X-Somewhere-Ingress-Hop`.
    pub async fn open_peer_tunnel_checked(
        &self,
        owner: &str,
        machine: &str,
        port: u16,
        instance: Option<&str>,
        generation: Option<&str>,
    ) -> Result<reqwest::Upgraded, EffectError> {
        let (peer, address, claim) = self.enrolled_peer_target(owner).await?;
        let node = self.node()?;
        let answer = node
            .client
            .upgrade_tunnel(
                &address,
                &claim,
                machine,
                port,
                instance,
                generation,
                TUNNEL_CONNECT_TIMEOUT,
            )
            .await
            .map_err(|e| peer_error_to_effect(owner, e))?;
        if answer.identity.node != peer.node {
            return Err(peers::failed(
                Code::AuthorityUnavailable,
                reason::SW_PEER_IDENTITY,
                format!(
                    "{owner} was answered by tailscale:{}, not enrolled tailscale:{}",
                    answer.identity.node, peer.node
                ),
            ));
        }
        Ok(answer.body)
    }

    /// Resolves a DNS label (or daemon ID) against currently enrolled, non-quarantined peers,
    /// returning `(daemon_id, normalized_short_label)` when unambiguous.
    pub async fn resolve_enrolled_peer_label(&self, label: &str) -> Option<(String, String)> {
        let needle = sanitize_dns_label(label);
        if needle.is_empty() {
            return None;
        }
        let peers = crate::capabilities::peers_now(self).await.ok()?;
        let mut matched: Option<(String, String)> = None;
        for peer in &peers {
            let (peers::Standing::Enrolled, Some(_)) =
                peers::standing(&peers, peer.daemon.as_str())
            else {
                continue;
            };
            if peer.quarantined.is_some() {
                continue;
            }
            let Some(short) = normalize_peer_label(peer) else {
                continue;
            };
            let node_short = peer
                .node
                .split('.')
                .next()
                .map(sanitize_dns_label)
                .unwrap_or_default();
            let hit = short == needle
                || (!node_short.is_empty() && node_short == needle)
                || peer.daemon.as_str().eq_ignore_ascii_case(label.trim());
            if hit {
                if let Some((existing_id, _)) = &matched
                    && existing_id != peer.daemon.as_str()
                {
                    // Ambiguous peer label: fail closed rather than misdirecting traffic.
                    return None;
                }
                matched = Some((peer.daemon.to_string(), short));
            }
        }
        matched
    }

    /// Returns the DNS-safe short label for an enrolled peer daemon ID.
    pub async fn peer_short_name(&self, owner: &str) -> Option<String> {
        let peers = crate::capabilities::peers_now(self).await.ok()?;
        let (peers::Standing::Enrolled, Some(peer)) = peers::standing(&peers, owner) else {
            return None;
        };
        normalize_peer_label(peer)
    }

    /// Verifies that a locally owned machine matches the caller's `expected` resource Generation
    /// (`<resource_id>:<generation>`) in this daemon's `machines` View before opening a tunnel.
    pub(crate) async fn verify_machine_generation(
        &self,
        machine: &str,
        expected: &str,
    ) -> Result<(), EffectError> {
        self.verify_machine_generation_in_instance(machine, None, expected)
            .await
    }

    /// Scoped variant of [`Self::verify_machine_generation`] filtering `machines` View rows by
    /// `provider_instance` when `instance` is provided and refusing pinned `_observed` requests.
    pub(crate) async fn verify_machine_generation_in_instance(
        &self,
        machine: &str,
        instance: Option<&str>,
        expected: &str,
    ) -> Result<(), EffectError> {
        let want_instance = instance.map(str::trim).filter(|s| !s.is_empty());
        if want_instance == Some("_observed") && !expected.trim().is_empty() {
            return Err(peers::failed(
                Code::Failed,
                Reason::new("SW_INGRESS_PIN_STALE"),
                format!("observed endpoint {machine} does not carry a machine generation"),
            ));
        }
        let Ok(daemon) = self.daemon() else {
            return Ok(());
        };
        let Ok(page) = daemon
            .view(ViewRequest {
                view: "machines".into(),
                operation: None,
                budget: Budget {
                    rows: None,
                    bytes: None,
                },
                offset: 0,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            })
            .await
        else {
            return Ok(());
        };
        check_machine_generation_rows(&page.rows, machine, want_instance, expected)
    }
}

fn check_machine_generation_rows(
    rows: &[serde_json::Value],
    machine: &str,
    want_instance: Option<&str>,
    expected: &str,
) -> Result<(), EffectError> {
    if want_instance == Some("_observed") && !expected.trim().is_empty() {
        return Err(peers::failed(
            Code::Failed,
            Reason::new("SW_INGRESS_PIN_STALE"),
            format!("observed endpoint {machine} does not carry a machine generation"),
        ));
    }
    let bare = machine.rsplit_once('/').map_or(machine, |(_, name)| name);
    for row in rows {
        let cur = row.get("current").unwrap_or(row);
        if let Some(want) = want_instance
            && let Some(row_inst) = cur
                .get("provider_instance")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            && row_inst != want
        {
            continue;
        }
        let row_machine = cur.get("machine").and_then(|v| v.as_str()).unwrap_or("");
        let row_bare = row_machine
            .rsplit_once('/')
            .map_or(row_machine, |(_, name)| name);
        if row_machine != machine && row_bare != bare {
            continue;
        }
        if let (Some(id), Some(gen_num)) = (
            cur.pointer("/resource/id").and_then(|v| v.as_str()),
            cur.pointer("/resource/generation").and_then(|v| v.as_i64()),
        ) {
            let actual = format!("{id}:{gen_num}");
            if actual != expected {
                return Err(peers::failed(
                    Code::Failed,
                    Reason::new("SW_INGRESS_PIN_STALE"),
                    format!("{machine} is at generation {actual}, not requested {expected}"),
                ));
            }
            return Ok(());
        }
    }
    Ok(())
}

impl PeerClient {
    /// Resolves a machine's preview URL on a remote peer via `POST /v1/peers/preview`.
    pub async fn preview_url(
        &self,
        address: &str,
        claim: &str,
        request: &PeerPreviewRequest,
        limit: Duration,
    ) -> Result<Answer<PeerPreviewAnswer>, PeerError> {
        let body = serde_json::to_vec(request).map_err(|e| PeerError::Decode {
            address: address.to_owned(),
            message: e.to_string(),
        })?;
        let answer = self
            .send(
                reqwest::Method::POST,
                address,
                "/v1/peers/preview",
                Some(claim),
                &[],
                Some(body),
                limit,
            )
            .await?;
        let env: PeerPreviewEnvelope = answer.decode()?;
        Ok(Answer {
            body: env.preview,
            identity: answer.identity,
        })
    }

    /// Opens an authenticated HTTP/1.1 `Upgrade: sw-tcp` tunnel to a remote peer's running
    /// machine guest port via `GET /v1/peers/tunnel`.
    #[allow(clippy::too_many_arguments)]
    pub async fn upgrade_tunnel(
        &self,
        address: &str,
        claim: &str,
        machine: &str,
        port: u16,
        instance: Option<&str>,
        generation: Option<&str>,
        limit: Duration,
    ) -> Result<Answer<reqwest::Upgraded>, PeerError> {
        let mut path = format!(
            "/v1/peers/tunnel?machine={}&port={port}",
            query_value(machine)
        );
        if let Some(inst) = instance.filter(|s| !s.trim().is_empty()) {
            path.push_str(&format!("&instance={}", query_value(inst)));
        }
        if let Some(gen_id) = generation.filter(|s| !s.trim().is_empty()) {
            path.push_str(&format!("&generation={}", query_value(gen_id)));
        }
        let url = format!("{}{path}", self.base(address).await?);
        let response = self
            .http_upgrade
            .get(&url)
            .timeout(limit)
            .header(CLAIM_HEADER, claim)
            .header(INGRESS_HOP_HEADER, "1")
            .header(reqwest::header::CONNECTION, "upgrade")
            .header(reqwest::header::UPGRADE, TUNNEL_PROTOCOL)
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    PeerError::Timeout {
                        address: url.clone(),
                        limit,
                    }
                } else if caused_by::<NoNode>(&e) {
                    PeerError::NotANode {
                        address: url.clone(),
                    }
                } else {
                    PeerError::Unreachable {
                        address: url.clone(),
                        message: chain(&e),
                    }
                }
            })?;
        let remote = response
            .remote_addr()
            .ok_or_else(|| PeerError::Unreachable {
                address: url.clone(),
                message: "the connection gave no remote address".into(),
            })?;
        let status = response.status().as_u16();
        if status != 101 {
            let body = response.bytes().await.unwrap_or_default();
            let refused: Option<wire::ErrorResponse> = serde_json::from_slice(&body).ok();
            let (code, reason, message) = refused
                .map(|r| {
                    (
                        r.error.code.to_string(),
                        r.error.reason.unwrap_or_default(),
                        r.error.message,
                    )
                })
                .unwrap_or_else(|| {
                    (
                        String::new(),
                        String::new(),
                        String::from_utf8_lossy(&body).into_owned(),
                    )
                });
            return Err(PeerError::Refused {
                address: url,
                status,
                code,
                reason,
                message,
            });
        }
        let identity = self
            .api
            .whois(remote)
            .await
            .map_err(|source| PeerError::Identity {
                address: url.clone(),
                source,
            })?
            .identity();
        let upgraded = response
            .upgrade()
            .await
            .map_err(|e| PeerError::Unreachable {
                address: url,
                message: format!("HTTP/1.1 tunnel upgrade failed: {e}"),
            })?;
        Ok(Answer {
            body: upgraded,
            identity,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn verify_machine_generation_scopes_by_instance_and_rejects_pinned_observed() {
        let rows = vec![
            json!({
                "current": {
                    "machine": "firecracker/app",
                    "provider_instance": "local",
                    "resource": { "id": "res_local", "generation": 1 }
                }
            }),
            json!({
                "current": {
                    "machine": "hostdir/app",
                    "provider_instance": "hostdir",
                    "resource": { "id": "res_hostdir", "generation": 4 }
                }
            }),
            json!({
                "current": {
                    "machine": "legacy/only",
                    "resource": { "id": "res_legacy", "generation": 2 }
                }
            }),
        ];

        assert!(
            check_machine_generation_rows(&rows, "app", Some("hostdir"), "res_hostdir:4").is_ok()
        );
        let stale = check_machine_generation_rows(&rows, "app", Some("hostdir"), "res_local:1")
            .unwrap_err();
        assert_eq!(stale.reason.as_str(), "SW_INGRESS_PIN_STALE");

        let obs_err =
            check_machine_generation_rows(&rows, "app", Some("_observed"), "res_hostdir:4")
                .unwrap_err();
        assert_eq!(obs_err.reason.as_str(), "SW_INGRESS_PIN_STALE");
        assert!(check_machine_generation_rows(&rows, "app", Some("_observed"), "").is_ok());

        // Rows missing provider_instance still fence when matched by machine name.
        let legacy_stale =
            check_machine_generation_rows(&rows, "only", Some("hostdir"), "res_legacy:9")
                .unwrap_err();
        assert_eq!(legacy_stale.reason.as_str(), "SW_INGRESS_PIN_STALE");
    }
}
