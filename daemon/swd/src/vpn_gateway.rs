//! Composition-root implementation of [`sw_family_vpn::VpnGatewayController`].
//!
//! Reads live `tailscale status --json` and `tailscale dns status` through [`ProcessRunner`],
//! persists optional Split-Tunnel Gateway placement in `~/.local/state/somewhere/vpns/gateway.json`
//! (`0600`), and applies Tailscale Split DNS patches via the Tailscale v2 OAuth API.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use sw_compute::{ProcessRequest, ProcessRunner};
use sw_family_vpn::{GatewayHostSnapshot, GatewayPlacement, VpnGatewayController};
use sw_kernel::EffectFuture;

const DEFAULT_TAILSCALE_API_BASE: &str = "https://api.tailscale.com";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoredGatewayState {
    #[serde(default)]
    placement: GatewayPlacement,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active_gateway_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    advertised_prefix: Option<String>,
}

/// Host controller backing `vpn.gateway.reconcile.v1`.
#[derive(Debug)]
pub(crate) struct HostVpnGatewayController {
    state_file: PathBuf,
    runner: Arc<dyn ProcessRunner>,
    api_base: String,
    http: reqwest::Client,
}

impl HostVpnGatewayController {
    #[must_use]
    pub(crate) fn new(home: &Path, runner: Arc<dyn ProcessRunner>) -> Self {
        let state_file = crate::vpn::multi_state_dir(home).join("gateway.json");
        let api_base = std::env::var("SOMEWHERE_VPN_TAILSCALE_API_BASE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_TAILSCALE_API_BASE.to_owned());
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            state_file,
            runner,
            api_base: api_base.trim_end_matches('/').to_owned(),
            http,
        }
    }

    fn load_state(&self) -> StoredGatewayState {
        std::fs::read_to_string(&self.state_file)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }

    async fn run_tailscale(&self, args: &[&str]) -> String {
        let req = ProcessRequest {
            program: "tailscale".into(),
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            stdin: None,
            timeout: SignedDuration::from_secs(10),
            output_cap: 512 << 10,
        };
        match self.runner.run(req).await {
            Ok(out) if out.status == 0 => String::from_utf8_lossy(&out.stdout).into_owned(),
            _ => String::new(),
        }
    }

    async fn detect_full_tunnel_shadow(&self) -> bool {
        let (program, args): (&str, &[&str]) = if cfg!(target_os = "macos") {
            ("netstat", &["-rn", "-f", "inet"])
        } else {
            ("ip", &["-4", "route", "show"])
        };
        let req = ProcessRequest {
            program: program.into(),
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            stdin: None,
            timeout: SignedDuration::from_secs(5),
            output_cap: 128 << 10,
        };
        let Ok(out) = self.runner.run(req).await else {
            return false;
        };
        if out.status != 0 {
            return false;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let has_low = text.lines().any(|l| {
            let first = l.split_whitespace().next().unwrap_or("");
            first == "0/1" || first == "0.0.0.0/1"
        });
        let has_high = text.lines().any(|l| {
            let first = l.split_whitespace().next().unwrap_or("");
            first == "128.0/1" || first == "128.0.0.0/1"
        });
        has_low && has_high
    }
}

impl VpnGatewayController for HostVpnGatewayController {
    fn read_snapshot(&self) -> EffectFuture<'_, Result<GatewayHostSnapshot, String>> {
        Box::pin(async move {
            let state = self.load_state();
            let (status_json, dns_text, shadow) = tokio::join!(
                self.run_tailscale(&["status", "--json"]),
                self.run_tailscale(&["dns", "status"]),
                self.detect_full_tunnel_shadow(),
            );
            Ok(GatewayHostSnapshot {
                placement: state.placement,
                active_gateway_ip: state.active_gateway_ip,
                advertised_prefix: state
                    .advertised_prefix
                    .or_else(|| Some("198.19.0.0/16".into())),
                tailscale_status_json: status_json,
                dns_status_text: dns_text,
                has_full_tunnel_shadow: shadow,
            })
        })
    }

    fn persist_placement(
        &self,
        placement: GatewayPlacement,
        target_ip: Option<String>,
    ) -> EffectFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let mut state = self.load_state();
            state.placement = placement;
            state.active_gateway_ip = if placement == GatewayPlacement::Off {
                None
            } else {
                target_ip
            };
            let body = serde_json::to_string_pretty(&state)
                .map_err(|e| format!("serialize gateway state: {e}"))?;
            crate::approvals::replace_private(&self.state_file, format!("{body}\n").as_bytes())
                .map_err(|e| format!("write {}: {e}", self.state_file.display()))
        })
    }

    fn patch_split_dns(
        &self,
        oauth_client_id: String,
        oauth_client_secret: String,
        patch: BTreeMap<String, Vec<String>>,
    ) -> EffectFuture<'_, Result<(), String>> {
        Box::pin(async move {
            #[derive(Deserialize)]
            struct TokenResp {
                access_token: String,
            }
            let form_body = format!(
                "client_id={}&client_secret={}",
                percent_encode(&oauth_client_id),
                percent_encode(&oauth_client_secret),
            );
            let token_url = format!("{}/api/v2/oauth/token", self.api_base);
            let resp = self
                .http
                .post(&token_url)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(form_body)
                .send()
                .await
                .map_err(|e| format!("tailscale OAuth request failed: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!(
                    "tailscale OAuth token exchange returned HTTP {}",
                    resp.status().as_u16()
                ));
            }
            let raw_token = resp
                .bytes()
                .await
                .map_err(|e| format!("read tailscale OAuth response: {e}"))?;
            let token: TokenResp = serde_json::from_slice(&raw_token)
                .map_err(|e| format!("decode tailscale OAuth response: {e}"))?;
            if token.access_token.trim().is_empty() {
                return Err("tailscale OAuth returned an empty access token".into());
            }

            let patch_body =
                serde_json::to_vec(&patch).map_err(|e| format!("encode Split DNS patch: {e}"))?;
            let patch_url = format!("{}/api/v2/tailnet/-/dns/split-dns", self.api_base);
            let patch_resp = self
                .http
                .patch(&patch_url)
                .bearer_auth(token.access_token.trim())
                .header("content-type", "application/json")
                .body(patch_body)
                .send()
                .await
                .map_err(|e| format!("tailscale Split DNS patch failed: {e}"))?;
            if !patch_resp.status().is_success() {
                let code = patch_resp.status().as_u16();
                let detail = patch_resp.text().await.unwrap_or_default();
                return Err(format!(
                    "tailscale Split DNS PATCH returned HTTP {code}: {}",
                    detail.trim()
                ));
            }
            Ok(())
        })
    }
}

fn percent_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}
