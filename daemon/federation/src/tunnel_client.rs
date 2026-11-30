//! Tailnet HTTPS client methods for federated preview URL lookup and HTTP/1.1 TCP tunneling.

use std::time::Duration;

use sw_contract as wire;

use crate::client::{
    Answer, CLAIM_HEADER, NoNode, PeerClient, PeerError, caused_by, chain, query_value,
};
use crate::tunnel::{PeerPreviewAnswer, PeerPreviewEnvelope, PeerPreviewRequest, TUNNEL_PROTOCOL};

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
    pub async fn upgrade_tunnel(
        &self,
        address: &str,
        claim: &str,
        machine: &str,
        port: u16,
        instance: Option<&str>,
        limit: Duration,
    ) -> Result<Answer<reqwest::Upgraded>, PeerError> {
        let mut path = format!(
            "/v1/peers/tunnel?machine={}&port={port}",
            query_value(machine)
        );
        if let Some(inst) = instance.filter(|s| !s.trim().is_empty()) {
            path.push_str(&format!("&instance={}", query_value(inst)));
        }
        let url = format!("{}{path}", self.base(address).await?);
        let response = self
            .http_upgrade
            .get(&url)
            .timeout(limit)
            .header(CLAIM_HEADER, claim)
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
