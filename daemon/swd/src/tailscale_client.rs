//! Consolidated Tailscale v2 OAuth API client used by `HostVpnGatewayController`.
//!
//! Handles OAuth token exchange, Split DNS read/patch, single-use pre-authorized tagged
//! auth-key minting (`tag:sw-vpn-gw`), device/route inspection, optional route approval
//! (when `devices:routes` write scope is granted), and live capability probing for
//! `vpn.gateway.verify.v1`. Never logs or returns secret bytes.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::json;
use sw_family_vpn::GatewayCapabilityCheck;

pub(crate) const DEFAULT_TAILSCALE_API_BASE: &str = "https://api.tailscale.com";

#[derive(Debug, Clone)]
pub(crate) struct TailscaleClient {
    api_base: String,
    http: reqwest::Client,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct TailscaleDevice {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) hostname: String,
    #[serde(default)]
    pub(crate) addresses: Vec<String>,
    #[serde(default)]
    pub(crate) tags: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct DeviceRoutes {
    #[serde(default, rename = "enabledRoutes")]
    pub(crate) enabled_routes: Vec<String>,
}

impl TailscaleClient {
    #[must_use]
    pub(crate) fn new(api_base: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            api_base: api_base.trim_end_matches('/').to_owned(),
            http,
        }
    }

    pub(crate) async fn exchange_oauth_token(
        &self,
        oauth_client_id: &str,
        oauth_client_secret: &str,
    ) -> Result<String, String> {
        #[derive(Deserialize)]
        struct TokenResp {
            access_token: String,
        }
        let form_body = format!(
            "client_id={}&client_secret={}",
            percent_encode(oauth_client_id),
            percent_encode(oauth_client_secret),
        );
        let token_url = format!("{}/api/v2/oauth/token", self.api_base);
        let resp = self
            .http
            .post(&token_url)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form_body)
            .send()
            .await
            .map_err(|e| format!("Tailscale OAuth request failed: {e}"))?;
        if !resp.status().is_success() {
            let code = resp.status().as_u16();
            let detail = resp.text().await.unwrap_or_default();
            let extra = if code == 401 || code == 400 {
                " — verify your Tailscale OAuth client secret (`tskey-client-...`)"
            } else {
                ""
            };
            let trimmed = detail.trim();
            return if trimmed.is_empty() {
                Err(format!(
                    "Tailscale OAuth token exchange returned HTTP {code}{extra}"
                ))
            } else {
                Err(format!(
                    "Tailscale OAuth token exchange returned HTTP {code}: {trimmed}{extra}"
                ))
            };
        }
        let raw = resp
            .bytes()
            .await
            .map_err(|e| format!("read Tailscale OAuth response: {e}"))?;
        let token: TokenResp = serde_json::from_slice(&raw)
            .map_err(|e| format!("decode Tailscale OAuth response: {e}"))?;
        let access = token.access_token.trim().to_owned();
        if access.is_empty() {
            return Err("Tailscale OAuth returned an empty access token".into());
        }
        Ok(access)
    }

    pub(crate) async fn get_split_dns(
        &self,
        token: &str,
    ) -> Result<BTreeMap<String, Vec<String>>, (u16, String)> {
        let url = format!("{}/api/v2/tailnet/-/dns/split-dns", self.api_base);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| (0, format!("Tailscale Split DNS read failed: {e}")))?;
        let status = resp.status().as_u16();
        if !resp.status().is_success() {
            let detail = resp.text().await.unwrap_or_default();
            return Err((status, detail.trim().to_owned()));
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| (status, format!("read Split DNS response: {e}")))?;
        serde_json::from_slice(&body)
            .map_err(|e| (status, format!("decode Split DNS response: {e}")))
    }

    pub(crate) async fn patch_split_dns(
        &self,
        token: &str,
        patch: &BTreeMap<String, Vec<String>>,
    ) -> Result<(), (u16, String)> {
        let patch_body =
            serde_json::to_vec(patch).map_err(|e| (0, format!("encode Split DNS patch: {e}")))?;
        let url = format!("{}/api/v2/tailnet/-/dns/split-dns", self.api_base);
        let resp = self
            .http
            .patch(&url)
            .bearer_auth(token)
            .header("content-type", "application/json")
            .body(patch_body)
            .send()
            .await
            .map_err(|e| (0, format!("Tailscale Split DNS patch failed: {e}")))?;
        let status = resp.status().as_u16();
        if !resp.status().is_success() {
            let detail = resp.text().await.unwrap_or_default();
            return Err((status, detail.trim().to_owned()));
        }
        Ok(())
    }

    /// Mints a short-lived (5 minute), single-use, non-ephemeral, pre-authorized auth key
    /// tagged with `tag` (e.g. `tag:sw-vpn-gw`). The returned key string is kept strictly
    /// in memory and never persisted or logged.
    pub(crate) async fn mint_tagged_auth_key(
        &self,
        token: &str,
        tag: &str,
        expiry_seconds: u64,
    ) -> Result<String, (u16, String)> {
        #[derive(Deserialize)]
        struct KeyResp {
            key: String,
        }
        let url = format!("{}/api/v2/tailnet/-/keys", self.api_base);
        let payload = json!({
            "capabilities": {
                "devices": {
                    "create": {
                        "reusable": false,
                        "ephemeral": false,
                        "preauthorized": true,
                        "tags": [tag]
                    }
                }
            },
            "expirySeconds": expiry_seconds,
            "description": "Somewhere Split-Tunnel Gateway join key"
        });
        let body_bytes = serde_json::to_vec(&payload)
            .map_err(|e| (0, format!("encode auth key payload: {e}")))?;
        let resp = self
            .http
            .post(&url)
            .bearer_auth(token)
            .header("content-type", "application/json")
            .body(body_bytes)
            .send()
            .await
            .map_err(|e| (0, format!("Tailscale auth key request failed: {e}")))?;
        let status = resp.status().as_u16();
        if !resp.status().is_success() {
            let detail = resp.text().await.unwrap_or_default();
            return Err((status, detail.trim().to_owned()));
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| (status, format!("read auth key response: {e}")))?;
        let parsed: KeyResp = serde_json::from_slice(&body)
            .map_err(|e| (status, format!("decode auth key response: {e}")))?;
        let key = parsed.key.trim().to_owned();
        if key.is_empty() {
            return Err((status, "Tailscale returned an empty auth key".into()));
        }
        Ok(key)
    }

    pub(crate) async fn list_devices(
        &self,
        token: &str,
    ) -> Result<Vec<TailscaleDevice>, (u16, String)> {
        #[derive(Deserialize)]
        struct DevicesResp {
            #[serde(default)]
            devices: Vec<TailscaleDevice>,
        }
        let url = format!("{}/api/v2/tailnet/-/devices", self.api_base);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| (0, format!("Tailscale devices read failed: {e}")))?;
        let status = resp.status().as_u16();
        if !resp.status().is_success() {
            let detail = resp.text().await.unwrap_or_default();
            return Err((status, detail.trim().to_owned()));
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| (status, format!("read devices response: {e}")))?;
        let parsed: DevicesResp = serde_json::from_slice(&body)
            .map_err(|e| (status, format!("decode devices response: {e}")))?;
        Ok(parsed.devices)
    }

    pub(crate) async fn get_device_routes(
        &self,
        token: &str,
        device_id: &str,
    ) -> Result<DeviceRoutes, (u16, String)> {
        let url = format!("{}/api/v2/device/{device_id}/routes", self.api_base);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| (0, format!("Tailscale device routes read failed: {e}")))?;
        let status = resp.status().as_u16();
        if !resp.status().is_success() {
            let detail = resp.text().await.unwrap_or_default();
            return Err((status, detail.trim().to_owned()));
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| (status, format!("read device routes response: {e}")))?;
        serde_json::from_slice(&body)
            .map_err(|e| (status, format!("decode device routes response: {e}")))
    }

    /// Attempts to approve `prefix` on the device owning `gateway_ip`.
    /// Returns `Ok(true)` if already enabled or newly approved, `Ok(false)` if missing
    /// `devices:routes` write permission (so ACL `autoApprovers` or manual approval applies).
    pub(crate) async fn try_approve_device_route(
        &self,
        token: &str,
        gateway_ip: &str,
        prefix: &str,
    ) -> Result<bool, String> {
        let devices = match self.list_devices(token).await {
            Ok(d) => d,
            Err((401 | 403, _)) => return Ok(false),
            Err((_, msg)) => return Err(msg),
        };
        let Some(dev) = devices
            .iter()
            .find(|d| d.addresses.iter().any(|a| a == gateway_ip))
        else {
            return Ok(false);
        };
        let routes = match self.get_device_routes(token, &dev.id).await {
            Ok(r) => r,
            Err((401 | 403, _)) => return Ok(false),
            Err((_, msg)) => return Err(msg),
        };
        if routes.enabled_routes.iter().any(|r| r == prefix) {
            return Ok(true);
        }
        let mut desired = routes.enabled_routes;
        desired.push(prefix.to_owned());
        desired.sort();
        desired.dedup();
        let url = format!("{}/api/v2/device/{}/routes", self.api_base, dev.id);
        let body_bytes = serde_json::to_vec(&json!({ "routes": desired }))
            .map_err(|e| format!("encode routes payload: {e}"))?;
        let resp = self
            .http
            .post(&url)
            .bearer_auth(token)
            .header("content-type", "application/json")
            .body(body_bytes)
            .send()
            .await
            .map_err(|e| format!("Tailscale route approval failed: {e}"))?;
        if resp.status().is_success() {
            return Ok(true);
        }
        let code = resp.status().as_u16();
        if code == 401 || code == 403 {
            return Ok(false);
        }
        let detail = resp.text().await.unwrap_or_default();
        Err(format!(
            "Tailscale route approval returned HTTP {code}: {}",
            detail.trim()
        ))
    }

    /// Probes OAuth token exchange, Split DNS read, Split DNS write (no-op empty PATCH `{}`),
    /// devices visibility, and route approval status.
    pub(crate) async fn probe_capabilities(
        &self,
        oauth: Option<&(String, String)>,
        tag: &str,
        gateway_ip: Option<&str>,
        expected_prefix: Option<&str>,
    ) -> Vec<GatewayCapabilityCheck> {
        let mut checks = Vec::new();
        let Some((cid, csec)) = oauth else {
            checks.push(GatewayCapabilityCheck {
                capability: "oauth_token".into(),
                state: "fail".into(),
                detail: "No Tailscale OAuth secret binding (`tailscale-dns-oauth`) is configured.".into(),
                fix: Some("Create a Tailscale OAuth client and paste its `tskey-client-...` secret in Setup or `sw secrets store tailscale-dns-oauth --format tailscale_oauth`.".into()),
            });
            return checks;
        };

        let token = match self.exchange_oauth_token(cid, csec).await {
            Ok(tok) => {
                checks.push(GatewayCapabilityCheck {
                    capability: "oauth_token".into(),
                    state: "ok".into(),
                    detail: "Tailscale OAuth token exchange succeeded.".into(),
                    fix: None,
                });
                tok
            }
            Err(err) => {
                checks.push(GatewayCapabilityCheck {
                    capability: "oauth_token".into(),
                    state: "fail".into(),
                    detail: err,
                    fix: Some("Verify your OAuth client secret (`tskey-client-...`) in Tailscale Admin → Settings → Trust credentials.".into()),
                });
                return checks;
            }
        };

        match self.get_split_dns(&token).await {
            Ok(map) => checks.push(GatewayCapabilityCheck {
                capability: "dns_read".into(),
                state: "ok".into(),
                detail: format!("Read Split DNS ({} configured domain(s)).", map.len()),
                fix: None,
            }),
            Err((code, msg)) => checks.push(GatewayCapabilityCheck {
                capability: "dns_read".into(),
                state: "fail".into(),
                detail: format!("Split DNS read failed (HTTP {code}): {msg}"),
                fix: Some(
                    "Grant `DNS: Read & Write` (`dns`) scope on the Tailscale OAuth client.".into(),
                ),
            }),
        }

        // Empty PATCH `{}` verifies `dns` write scope cleanly without mutating any domain.
        match self.patch_split_dns(&token, &BTreeMap::new()).await {
            Ok(()) => checks.push(GatewayCapabilityCheck {
                capability: "dns_write".into(),
                state: "ok".into(),
                detail: "Split DNS write scope (`dns`) verified.".into(),
                fix: None,
            }),
            Err((401 | 403, msg)) => checks.push(GatewayCapabilityCheck {
                capability: "dns_write".into(),
                state: "fail".into(),
                detail: format!("Missing Split DNS write scope: {msg}"),
                fix: Some("Grant `DNS: Write` (`dns`) scope on the Tailscale OAuth client.".into()),
            }),
            Err((code, msg)) => checks.push(GatewayCapabilityCheck {
                capability: "dns_write".into(),
                state: "warn".into(),
                detail: format!("Split DNS write probe returned HTTP {code}: {msg}"),
                fix: None,
            }),
        }

        match self.list_devices(&token).await {
            Ok(devices) => {
                checks.push(GatewayCapabilityCheck {
                    capability: "devices_read".into(),
                    state: "ok".into(),
                    detail: format!("Device list readable ({} device(s)).", devices.len()),
                    fix: None,
                });
                if let Some(ip) = gateway_ip {
                    if let Some(dev) = devices.iter().find(|d| d.addresses.iter().any(|a| a == ip)) {
                        let has_tag = dev.tags.iter().any(|t| t == tag);
                        checks.push(GatewayCapabilityCheck {
                            capability: "gateway_tag".into(),
                            state: if has_tag { "ok" } else { "warn" }.into(),
                            detail: if has_tag {
                                format!("Gateway {} ({ip}) carries {tag} (key expiry disabled).", dev.hostname)
                            } else {
                                format!("Gateway {} ({ip}) is user-owned (tags: {:?}); convert to {tag} so its key never expires.", dev.hostname, dev.tags)
                            },
                            fix: (!has_tag).then(|| "Run `sw vpn share on --reauthenticate-tagged` (or click 'Convert to tagged' in Desktop) after adding the 2-line ACL snippet.".into()),
                        });
                        if let Some(pref) = expected_prefix {
                            match self.get_device_routes(&token, &dev.id).await {
                                Ok(routes) => {
                                    let approved = routes.enabled_routes.iter().any(|r| r == pref || r == "198.18.0.0/16");
                                    checks.push(GatewayCapabilityCheck {
                                        capability: "route_approved".into(),
                                        state: if approved { "ok" } else { "fail" }.into(),
                                        detail: if approved {
                                            format!("Synthetic subnet route {pref} is approved.")
                                        } else {
                                            format!("Synthetic subnet route {pref} is NOT yet approved on {}.", dev.hostname)
                                        },
                                        fix: (!approved).then(|| format!("Add `autoApprovers.routes.\"198.18.0.0/16\": [\"{tag}\"]` in Tailscale Access Controls or approve {pref} on device {}.", dev.hostname)),
                                    });
                                }
                                Err((code, msg)) => checks.push(GatewayCapabilityCheck {
                                    capability: "route_approved".into(),
                                    state: "warn".into(),
                                    detail: format!("Could not read device routes (HTTP {code}): {msg}"),
                                    fix: Some("Grant `Devices → Routes: Read` (`devices:routes:read`) scope on the Tailscale OAuth client.".into()),
                                }),
                            }
                        }
                    } else {
                        checks.push(GatewayCapabilityCheck {
                            capability: "gateway_tag".into(),
                            state: "warn".into(),
                            detail: format!("Gateway IP {ip} was not found among visible tailnet devices."),
                            fix: None,
                        });
                    }
                }
            }
            Err((code, msg)) => checks.push(GatewayCapabilityCheck {
                capability: "devices_read".into(),
                state: "warn".into(),
                detail: format!("Devices read returned HTTP {code}: {msg}"),
                fix: Some(format!("Grant `Devices → Core` (`devices:core`) with tag `{tag}` and `Devices → Routes: Read` on the OAuth client.")),
            }),
        }

        // Check `auth_keys` endpoint read/list accessibility (non-destructive probe).
        let keys_url = format!("{}/api/v2/tailnet/-/keys", self.api_base);
        match self.http.get(&keys_url).bearer_auth(&token).send().await {
            Ok(resp) if resp.status().is_success() => {
                let _ = resp.bytes().await;
                checks.push(GatewayCapabilityCheck {
                    capability: "auth_keys".into(),
                    state: "ok".into(),
                    detail: format!("Auth Keys scope readable for `{tag}`."),
                    fix: None,
                });
            }
            Ok(resp) => {
                let code = resp.status().as_u16();
                checks.push(GatewayCapabilityCheck {
                    capability: "auth_keys".into(),
                    state: if code == 403 { "warn" } else { "fail" }.into(),
                    detail: format!("Auth Keys check returned HTTP {code} (write-only `auth_keys` scopes may return 403 on GET)."),
                    fix: Some(format!("Ensure `Auth Keys: Write` (`auth_keys`) with tag `{tag}` is checked on the Tailscale OAuth client.")),
                });
            }
            Err(e) => checks.push(GatewayCapabilityCheck {
                capability: "auth_keys".into(),
                state: "warn".into(),
                detail: format!("Auth Keys probe failed: {e}"),
                fix: None,
            }),
        }

        checks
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
