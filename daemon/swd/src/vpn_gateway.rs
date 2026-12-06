//! Composition-root implementation of [`sw_family_vpn::VpnGatewayController`].
//!
//! Reads live `tailscale status --json` and `tailscale dns status` through [`ProcessRunner`],
//! persists optional Split-Tunnel Gateway placement and Split DNS ownership ledger in
//! `~/.local/state/somewhere/vpns/gateway.json` (`0600`), and delegates Tailscale v2 OAuth
//! API calls to [`crate::tailscale_client::TailscaleClient`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compute::{Clock, HttpRequest, ProcessRequest, ProcessRunner, UnixHttp};
use sw_family_vpn::gateway_ledger::{GATEWAY_STATE_SCHEMA_VERSION, allocate_local_gateway_slot};
use sw_family_vpn::{
    BridgeSyncOptions, GatewayBridgeStatus, GatewayCapabilityCheck, GatewayHostSnapshot,
    GatewayPlacement, GatewayVerifyReport, HelperVersion, MultiGateway, VpnGatewayController,
    parse_tailscale_dns_status,
};
use sw_kernel::EffectFuture;

use crate::tailscale_client::{DEFAULT_TAILSCALE_API_BASE, TailscaleClient};

fn default_gateway_schema_version() -> u32 {
    GATEWAY_STATE_SCHEMA_VERSION
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoredGatewayState {
    #[serde(default = "default_gateway_schema_version")]
    schema_version: u32,
    #[serde(default)]
    placement: GatewayPlacement,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active_gateway_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    advertised_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    owned_domains: BTreeSet<String>,
    #[serde(default)]
    ledger_seeded: bool,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct HelperGatewayResponse {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    tailnet_ip: Option<String>,
    #[serde(default)]
    auth_url: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    synthetic_prefix: Option<String>,
    #[serde(default)]
    last_error: Option<String>,
}

impl HelperGatewayResponse {
    fn into_status(self) -> GatewayBridgeStatus {
        let non_empty = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
        GatewayBridgeStatus {
            running: self.enabled,
            tailnet_ip: non_empty(self.tailnet_ip),
            auth_url: non_empty(self.auth_url),
            hostname: non_empty(self.hostname),
            synthetic_prefix: non_empty(self.synthetic_prefix),
            last_error: non_empty(self.last_error),
        }
    }
}

/// Host controller backing `vpn.gateway.reconcile.v1` and `vpn.gateway.verify.v1`.
#[derive(Debug)]
pub(crate) struct HostVpnGatewayController {
    home: PathBuf,
    state_file: PathBuf,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
    ts: TailscaleClient,
}

impl HostVpnGatewayController {
    #[must_use]
    pub(crate) fn new(home: &Path, runner: Arc<dyn ProcessRunner>, clock: Arc<dyn Clock>) -> Self {
        let state_dir = crate::vpn::multi_state_dir(home);
        let state_file = state_dir.join("gateway.json");
        let api_base = std::env::var("SOMEWHERE_VPN_TAILSCALE_API_BASE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_TAILSCALE_API_BASE.to_owned());
        Self {
            home: home.to_path_buf(),
            state_file,
            runner,
            clock,
            ts: TailscaleClient::new(api_base),
        }
    }

    fn resolve_socket(&self) -> PathBuf {
        let root = crate::vpn::root_multi_socket();
        if root.exists() {
            return root;
        }
        let legacy = crate::vpn::legacy_multi_socket(&self.home);
        if legacy.exists() {
            return legacy;
        }
        crate::vpn::multi_socket(&self.home)
    }

    async fn query_helper_version(&self) -> Result<HelperVersion, String> {
        let gw = MultiGateway {
            socket: self.resolve_socket(),
            http: Arc::new(crate::http::UnixClient),
        };
        gw.version().await
    }

    async fn query_bridge(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
        timeout_secs: i64,
    ) -> Result<GatewayBridgeStatus, String> {
        let socket = self.resolve_socket();
        if !socket.exists() {
            return Err(format!(
                "multi-VPN helper socket {} is not running",
                socket.display()
            ));
        }
        let req = HttpRequest {
            socket,
            method: method.into(),
            path: path.into(),
            headers: if body.is_some() {
                vec![("content-type".into(), "application/json".into())]
            } else {
                Vec::new()
            },
            body,
            timeout: SignedDuration::from_secs(timeout_secs),
            limit: 64 << 10,
            transfer: sw_compute::Transfer::InMemory,
        };
        let resp = crate::http::UnixClient
            .request(req)
            .await
            .map_err(|e| format!("multi-VPN helper {method} {path}: {e}"))?;
        if resp.status >= 400 {
            let text = String::from_utf8_lossy(&resp.body);
            let msg = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_owned))
                .unwrap_or_else(|| text.trim().to_owned());
            return Err(format!(
                "multi-VPN helper returned HTTP {}: {msg}",
                resp.status
            ));
        }
        let parsed: HelperGatewayResponse = serde_json::from_slice(&resp.body)
            .map_err(|e| format!("decode helper gateway response: {e}"))?;
        Ok(parsed.into_status())
    }

    fn load_state_strict(&self) -> Result<StoredGatewayState, String> {
        match std::fs::read_to_string(&self.state_file) {
            Ok(raw) => serde_json::from_str::<StoredGatewayState>(&raw).map_err(|e| {
                format!(
                    "refusing to overwrite unreadable gateway state {}: {e}",
                    self.state_file.display()
                )
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(StoredGatewayState {
                schema_version: GATEWAY_STATE_SCHEMA_VERSION,
                ..StoredGatewayState::default()
            }),
            Err(e) => Err(format!("read {}: {e}", self.state_file.display())),
        }
    }

    fn save_state(&self, state: &StoredGatewayState) -> Result<(), String> {
        let body = serde_json::to_string_pretty(state)
            .map_err(|e| format!("serialize gateway state: {e}"))?;
        crate::approvals::replace_private(&self.state_file, format!("{body}\n").as_bytes())
            .map_err(|e| format!("write {}: {e}", self.state_file.display()))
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
            let state = self.load_state_strict()?;
            let (status_json, dns_text, shadow, bridge_res) = tokio::join!(
                self.run_tailscale(&["status", "--json"]),
                self.run_tailscale(&["dns", "status"]),
                self.detect_full_tunnel_shadow(),
                self.query_bridge("GET", "/v1/gateway", None, 2),
            );
            let bridge = bridge_res.unwrap_or_default();
            let active_ip = state
                .active_gateway_ip
                .or_else(|| bridge.tailnet_ip.clone());
            // Prefer the live bridge's active synthetic_prefix (e.g. an existing /16 or slot),
            // then persisted state, and only allocate a fresh /20 slot when none is recorded yet.
            let advertised_prefix = bridge
                .synthetic_prefix
                .clone()
                .or_else(|| state.advertised_prefix.clone())
                .or_else(|| {
                    Some(allocate_local_gateway_slot(
                        &status_json,
                        active_ip.as_deref(),
                        None,
                    ))
                });
            Ok(GatewayHostSnapshot {
                placement: state.placement,
                active_gateway_ip: active_ip,
                advertised_prefix,
                tailscale_status_json: status_json,
                dns_status_text: dns_text,
                has_full_tunnel_shadow: shadow,
                bridge,
                owned_domains: state.owned_domains,
                ledger_seeded: state.ledger_seeded,
            })
        })
    }

    fn persist_placement(
        &self,
        placement: GatewayPlacement,
        target_ip: Option<String>,
    ) -> EffectFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let mut state = self.load_state_strict()?;
            state.schema_version = GATEWAY_STATE_SCHEMA_VERSION;
            state.placement = placement;
            state.active_gateway_ip = if placement == GatewayPlacement::Off {
                None
            } else {
                target_ip
            };
            self.save_state(&state)
        })
    }

    fn persist_owned_domains(
        &self,
        owned: BTreeSet<String>,
        seeded: bool,
    ) -> EffectFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let mut state = self.load_state_strict()?;
            state.schema_version = GATEWAY_STATE_SCHEMA_VERSION;
            state.owned_domains = owned;
            state.ledger_seeded = seeded;
            self.save_state(&state)
        })
    }

    fn read_split_dns_api(
        &self,
        oauth_client_id: String,
        oauth_client_secret: String,
    ) -> EffectFuture<'_, Result<BTreeMap<String, Vec<String>>, String>> {
        Box::pin(async move {
            let token = self
                .ts
                .exchange_oauth_token(&oauth_client_id, &oauth_client_secret)
                .await?;
            self.ts.get_split_dns(&token).await.map_err(|(code, msg)| {
                format!("Tailscale Split DNS read returned HTTP {code}: {msg}")
            })
        })
    }

    fn wait_split_dns_withdrawn(&self, domains: Vec<String>) -> EffectFuture<'_, ()> {
        Box::pin(async move {
            if domains.is_empty() {
                return;
            }
            for _ in 0..8 {
                let text = self.run_tailscale(&["dns", "status"]).await;
                let parsed = parse_tailscale_dns_status(&text);
                if domains
                    .iter()
                    .all(|d| parsed.get(d).is_none_or(Vec::is_empty))
                {
                    return;
                }
                self.clock.sleep(SignedDuration::from_millis(250)).await;
            }
        })
    }

    fn sync_bridge(
        &self,
        placement: GatewayPlacement,
        domains: Vec<String>,
    ) -> EffectFuture<'_, Result<GatewayBridgeStatus, String>> {
        self.sync_bridge_with_options(
            placement,
            BridgeSyncOptions {
                domains,
                ..BridgeSyncOptions::default()
            },
        )
    }

    fn sync_bridge_with_options(
        &self,
        placement: GatewayPlacement,
        opts: BridgeSyncOptions,
    ) -> EffectFuture<'_, Result<GatewayBridgeStatus, String>> {
        Box::pin(async move {
            let is_local_for_this_host = (cfg!(target_os = "macos")
                && placement == GatewayPlacement::LocalMacos)
                || (cfg!(target_os = "linux") && placement == GatewayPlacement::LocalLinux);
            if !is_local_for_this_host {
                return match self.query_bridge("POST", "/v1/gateway/stop", None, 4).await {
                    Ok(st) => Ok(st),
                    Err(_) => Ok(GatewayBridgeStatus::default()),
                };
            }
            let mut body = json!({ "domains": opts.domains });
            if let Some(key) = opts.auth_key.filter(|s| !s.trim().is_empty()) {
                body["auth_key"] = json!(key);
            }
            if opts.reauth {
                body["reauth"] = json!(true);
            }
            if let Some(pref) = opts.synthetic_prefix.filter(|s| !s.trim().is_empty()) {
                body["synthetic_prefix"] = json!(pref);
            }
            if let Some(host) = opts.hostname.filter(|s| !s.trim().is_empty()) {
                body["hostname"] = json!(host);
            }
            let payload = serde_json::to_vec(&body)
                .map_err(|e| format!("encode gateway start request: {e}"))?;
            self.query_bridge("POST", "/v1/gateway/start", Some(payload), 15)
                .await
        })
    }

    fn mint_tagged_auth_key(
        &self,
        oauth_client_id: String,
        oauth_client_secret: String,
        tag: String,
    ) -> EffectFuture<'_, Result<String, String>> {
        Box::pin(async move {
            let token = self
                .ts
                .exchange_oauth_token(&oauth_client_id, &oauth_client_secret)
                .await?;
            self.ts
                .mint_tagged_auth_key(&token, &tag, 300)
                .await
                .map_err(|(code, msg)| {
                    format!("Tailscale auth key mint returned HTTP {code}: {msg}")
                })
        })
    }

    fn try_approve_device_route(
        &self,
        oauth_client_id: String,
        oauth_client_secret: String,
        gateway_ip: String,
        prefix: String,
    ) -> EffectFuture<'_, Result<bool, String>> {
        Box::pin(async move {
            let token = self
                .ts
                .exchange_oauth_token(&oauth_client_id, &oauth_client_secret)
                .await?;
            self.ts
                .try_approve_device_route(&token, &gateway_ip, &prefix)
                .await
        })
    }

    fn patch_split_dns(
        &self,
        oauth_client_id: String,
        oauth_client_secret: String,
        patch: BTreeMap<String, Vec<String>>,
    ) -> EffectFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let token = self
                .ts
                .exchange_oauth_token(&oauth_client_id, &oauth_client_secret)
                .await?;
            self.ts
                .patch_split_dns(&token, &patch)
                .await
                .map_err(|(code, msg)| {
                    format!("tailscale Split DNS PATCH returned HTTP {code}: {msg}")
                })
        })
    }

    fn test_oauth(
        &self,
        oauth_client_id: String,
        oauth_client_secret: String,
    ) -> EffectFuture<'_, Result<usize, String>> {
        Box::pin(async move {
            let token = self
                .ts
                .exchange_oauth_token(&oauth_client_id, &oauth_client_secret)
                .await?;
            match self.ts.get_split_dns(&token).await {
                Ok(domains) => Ok(domains.len()),
                Err((code, msg)) => {
                    let scope_hint = if code == 401 || code == 403 {
                        " — ensure the Tailscale OAuth client has 'DNS: Write' scope"
                    } else {
                        ""
                    };
                    Err(format!(
                        "Tailscale Split DNS read returned HTTP {code}: {msg}{scope_hint}"
                    ))
                }
            }
        })
    }

    fn verify_gateway(
        &self,
        oauth: Option<(String, String)>,
        tag: String,
    ) -> EffectFuture<'_, Result<GatewayVerifyReport, String>> {
        Box::pin(async move {
            let state = self.load_state_strict().unwrap_or_default();
            let bridge = self
                .query_bridge("GET", "/v1/gateway", None, 2)
                .await
                .unwrap_or_default();
            let mut capabilities = Vec::new();
            let (helper_protocol, helper_warning) = match self.query_helper_version().await {
                Ok(ver) => {
                    let is_v2 = ver.protocol >= 2;
                    let warn_text = ver.warning.clone();
                    capabilities.push(GatewayCapabilityCheck {
                        capability: "helper_v2".into(),
                        state: if !is_v2 {
                            "fail"
                        } else if warn_text.is_some() {
                            "warn"
                        } else {
                            "ok"
                        }
                        .into(),
                        detail: if !is_v2 {
                            "Privileged VPN helper is running legacy protocol v1.".into()
                        } else if let Some(ref w) = warn_text {
                            format!("VPN helper v{} running with warning: {w}", ver.protocol)
                        } else {
                            format!(
                                "VPN helper v{} running (root_mode={}).",
                                ver.protocol, ver.root_mode
                            )
                        },
                        fix: (!is_v2).then(|| {
                            "Upgrade helper: sudo sw admin vpn multi-helper install".into()
                        }),
                    });
                    (ver.protocol, warn_text)
                }
                Err(_) => {
                    capabilities.push(GatewayCapabilityCheck {
                        capability: "helper_v2".into(),
                        state: "warn".into(),
                        detail: "Local VPN helper socket is not running yet.".into(),
                        fix: Some("Run `sudo sw admin vpn multi-helper install` (required for macOS/Linux OpenVPN tunnels).".into()),
                    });
                    (0, None)
                }
            };

            let gateway_ip = bridge.tailnet_ip.or(state.active_gateway_ip);
            let advertised_prefix = state.advertised_prefix.or_else(|| {
                Some(sw_family_vpn::gateway_ledger::DEFAULT_LOCAL_SYNTHETIC_PREFIX.into())
            });
            let ts_checks = self
                .ts
                .probe_capabilities(
                    oauth.as_ref(),
                    &tag,
                    gateway_ip.as_deref(),
                    advertised_prefix.as_deref(),
                )
                .await;
            capabilities.extend(ts_checks);

            let first_fail = capabilities.iter().find(|c| c.state == "fail");
            let ok = first_fail.is_none();
            let next_action =
                first_fail.and_then(|c| c.fix.clone().or_else(|| Some(c.detail.clone())));
            Ok(GatewayVerifyReport {
                ok,
                helper_protocol,
                helper_warning,
                gateway_ip,
                advertised_prefix,
                capabilities,
                next_action,
            })
        })
    }
}
