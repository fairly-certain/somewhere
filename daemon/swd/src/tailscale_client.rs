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

pub(crate) use crate::tailscale_helpers::{
    cidr_contains_prefix, cidr_equals_prefix, inspect_acl_tag_readiness, percent_encode,
    sanitize_oauth_error_body,
};

pub(crate) const DEFAULT_TAILSCALE_API_BASE: &str = "https://api.tailscale.com";

fn cap(
    capability: &str,
    state: &str,
    detail: impl Into<String>,
    fix: Option<String>,
) -> GatewayCapabilityCheck {
    GatewayCapabilityCheck {
        capability: capability.into(),
        state: state.into(),
        detail: detail.into(),
        fix,
    }
}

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
    #[serde(default, rename = "advertisedRoutes")]
    pub(crate) advertised_routes: Vec<String>,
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
        self.exchange_oauth_token_with_scope(oauth_client_id, oauth_client_secret, None, None)
            .await
            .map_err(|(_, msg)| msg)
    }

    pub(crate) async fn exchange_oauth_token_with_scope(
        &self,
        oauth_client_id: &str,
        oauth_client_secret: &str,
        scope: Option<&str>,
        tags: Option<&str>,
    ) -> Result<String, (u16, String)> {
        #[derive(Deserialize)]
        struct TokenResp {
            access_token: String,
        }
        let mut form_body = format!(
            "client_id={}&client_secret={}",
            percent_encode(oauth_client_id),
            percent_encode(oauth_client_secret),
        );
        if let Some(sc) = scope.map(str::trim).filter(|s| !s.is_empty()) {
            form_body.push_str("&scope=");
            form_body.push_str(&percent_encode(sc));
        }
        if let Some(t) = tags.map(str::trim).filter(|s| !s.is_empty()) {
            form_body.push_str("&tags=");
            form_body.push_str(&percent_encode(t));
        }
        let token_url = format!("{}/api/v2/oauth/token", self.api_base);
        let resp = self
            .http
            .post(&token_url)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form_body)
            .send()
            .await
            .map_err(|e| (0, format!("Tailscale OAuth request failed: {e}")))?;
        if !resp.status().is_success() {
            let code = resp.status().as_u16();
            let raw_body = resp.text().await.unwrap_or_default();
            let sanitized = sanitize_oauth_error_body(code, &raw_body, oauth_client_secret);
            let extra = if scope.is_none() && (code == 401 || code == 400) {
                " — verify your Tailscale OAuth client secret (`tskey-client-...`)"
            } else {
                ""
            };
            return Err((
                code,
                format!("Tailscale OAuth token exchange failed ({sanitized}){extra}"),
            ));
        }
        let raw = resp
            .bytes()
            .await
            .map_err(|e| (0, format!("read Tailscale OAuth response: {e}")))?;
        let token: TokenResp = serde_json::from_slice(&raw)
            .map_err(|e| (0, format!("decode Tailscale OAuth response: {e}")))?;
        let access = token.access_token.trim().to_owned();
        if access.is_empty() {
            return Err((0, "Tailscale OAuth returned an empty access token".into()));
        }
        Ok(access)
    }

    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        token: &str,
        label: &str,
        accept_json: bool,
    ) -> Result<T, (u16, String)> {
        let url = format!("{}{path}", self.api_base);
        let mut req = self.http.get(&url).bearer_auth(token);
        if accept_json {
            req = req.header("accept", "application/json");
        }
        let resp = req
            .send()
            .await
            .map_err(|e| (0, format!("Tailscale {label} read failed: {e}")))?;
        let status = resp.status().as_u16();
        if !resp.status().is_success() {
            let raw_body = resp.text().await.unwrap_or_default();
            return Err((status, sanitize_oauth_error_body(status, &raw_body, "")));
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| (status, format!("read {label} response: {e}")))?;
        serde_json::from_slice(&body).map_err(|e| (status, format!("decode {label} response: {e}")))
    }

    pub(crate) async fn get_acl_policy(
        &self,
        token: &str,
    ) -> Result<serde_json::Value, (u16, String)> {
        self.get_json("/api/v2/tailnet/-/acl", token, "ACL", true)
            .await
    }

    pub(crate) async fn get_split_dns(
        &self,
        token: &str,
    ) -> Result<BTreeMap<String, Vec<String>>, (u16, String)> {
        self.get_json("/api/v2/tailnet/-/dns/split-dns", token, "Split DNS", false)
            .await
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
            let raw_body = resp.text().await.unwrap_or_default();
            return Err((status, sanitize_oauth_error_body(status, &raw_body, "")));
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
            let raw_body = resp.text().await.unwrap_or_default();
            return Err((status, sanitize_oauth_error_body(status, &raw_body, "")));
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
        let parsed: DevicesResp = self
            .get_json("/api/v2/tailnet/-/devices", token, "devices", false)
            .await?;
        Ok(parsed.devices)
    }

    pub(crate) async fn get_device_routes(
        &self,
        token: &str,
        device_id: &str,
    ) -> Result<DeviceRoutes, (u16, String)> {
        self.get_json(
            &format!("/api/v2/device/{device_id}/routes"),
            token,
            "device routes",
            false,
        )
        .await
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
        if routes
            .enabled_routes
            .iter()
            .any(|r| cidr_equals_prefix(r, prefix))
        {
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
        let raw_body = resp.text().await.unwrap_or_default();
        Err(format!(
            "Tailscale route approval failed ({})",
            sanitize_oauth_error_body(code, &raw_body, "")
        ))
    }

    /// Probes OAuth token exchange, Split DNS read, Split DNS write (no-op empty PATCH `{}`),
    /// devices visibility, route approval status, tag-scoped `auth_keys`, and ACL tag readiness.
    pub(crate) async fn probe_capabilities(
        &self,
        oauth: Option<&(String, String)>,
        tag: &str,
        gateway_ip: Option<&str>,
        expected_prefix: Option<&str>,
    ) -> Vec<GatewayCapabilityCheck> {
        let mut checks = Vec::new();
        let Some((cid, csec)) = oauth else {
            checks.push(cap(
                "oauth_token",
                "fail",
                "No Tailscale OAuth secret binding (`tailscale-dns-oauth`) is configured.",
                Some("Create a Tailscale OAuth client and paste its `tskey-client-...` secret in Setup or `sw secrets store tailscale-dns-oauth --format tailscale_oauth`.".into()),
            ));
            return checks;
        };

        let token = match self.exchange_oauth_token(cid, csec).await {
            Ok(tok) => {
                checks.push(cap(
                    "oauth_token",
                    "ok",
                    "Tailscale OAuth token exchange succeeded.",
                    None,
                ));
                tok
            }
            Err(err) => {
                checks.push(cap(
                    "oauth_token",
                    "fail",
                    err,
                    Some("Verify your OAuth client secret (`tskey-client-...`) in Tailscale Admin → Settings → Trust credentials.".into()),
                ));
                return checks;
            }
        };

        match self.get_split_dns(&token).await {
            Ok(map) => checks.push(cap(
                "dns_read",
                "ok",
                format!("Read Split DNS ({} configured domain(s)).", map.len()),
                None,
            )),
            Err((code, msg)) => checks.push(cap(
                "dns_read",
                "fail",
                format!("Split DNS read failed (HTTP {code}): {msg}"),
                Some(
                    "Grant `DNS: Read & Write` (`dns`) scope on the Tailscale OAuth client.".into(),
                ),
            )),
        }

        // Empty PATCH `{}` verifies `dns` write scope cleanly without mutating any domain.
        match self.patch_split_dns(&token, &BTreeMap::new()).await {
            Ok(()) => checks.push(cap(
                "dns_write",
                "ok",
                "Split DNS write scope (`dns`) verified.",
                None,
            )),
            Err((401 | 403, msg)) => checks.push(cap(
                "dns_write",
                "fail",
                format!("Missing Split DNS write scope: {msg}"),
                Some("Grant `DNS: Write` (`dns`) scope on the Tailscale OAuth client.".into()),
            )),
            Err((code, msg)) => checks.push(cap(
                "dns_write",
                "warn",
                format!("Split DNS write probe returned HTTP {code}: {msg}"),
                None,
            )),
        }

        match self.list_devices(&token).await {
            Ok(devices) => {
                checks.push(cap(
                    "devices_read",
                    "ok",
                    format!("Device list readable ({} device(s)).", devices.len()),
                    None,
                ));
                if let Some(ip) = gateway_ip {
                    if let Some(dev) = devices.iter().find(|d| d.addresses.iter().any(|a| a == ip)) {
                        let has_tag = dev.tags.iter().any(|t| t == tag);
                        checks.push(cap(
                            "gateway_tag",
                            if has_tag { "ok" } else { "warn" },
                            if has_tag {
                                format!("Gateway {} ({ip}) carries {tag} (key expiry disabled).", dev.hostname)
                            } else {
                                format!("Gateway {} ({ip}) is user-owned (tags: {:?}); convert to {tag} so its key never expires.", dev.hostname, dev.tags)
                            },
                            (!has_tag).then(|| "Run `sw vpn share on --reauthenticate-tagged` (or click 'Convert to tagged' in Desktop) after adding the 2-line ACL snippet.".into()),
                        ));
                        if let Some(pref) = expected_prefix {
                            match self.get_device_routes(&token, &dev.id).await {
                                Ok(routes) => {
                                    let approved = routes
                                        .enabled_routes
                                        .iter()
                                        .any(|r| cidr_equals_prefix(r, pref));
                                    let has_supernet_only = !approved
                                        && routes
                                            .enabled_routes
                                            .iter()
                                            .any(|r| cidr_contains_prefix(r, pref));
                                    let detail = if approved {
                                        format!("Synthetic subnet route {pref} is approved.")
                                    } else if has_supernet_only {
                                        format!(
                                            "Synthetic subnet route {pref} is NOT approved on {} (Tailscale requires an exact prefix match; enabledRoutes={:?}).",
                                            dev.hostname, routes.enabled_routes
                                        )
                                    } else {
                                        format!(
                                            "Synthetic subnet route {pref} is NOT yet approved on {} (advertised={:?}, enabled={:?}).",
                                            dev.hostname,
                                            routes.advertised_routes,
                                            routes.enabled_routes
                                        )
                                    };
                                    checks.push(cap(
                                        "route_approved",
                                        if approved { "ok" } else { "fail" },
                                        detail,
                                        (!approved).then(|| format!("Run `sw vpn gateway reconcile` (with `devices:routes` write scope), add `autoApprovers.routes.\"198.18.0.0/16\": [\"{tag}\"]`, or approve {pref} on device {}.", dev.hostname)),
                                    ));
                                }
                                Err((code, msg)) => checks.push(cap(
                                    "route_approved",
                                    "warn",
                                    format!("Could not read device routes (HTTP {code}): {msg}"),
                                    Some("Grant `Devices → Routes: Read` (`devices:routes:read`) scope on the Tailscale OAuth client.".into()),
                                )),
                            }
                        } else {
                            checks.push(cap(
                                "route_approved",
                                "warn",
                                format!(
                                    "Cannot verify synthetic subnet route approval on {}: active gateway synthetic prefix is unknown.",
                                    dev.hostname
                                ),
                                Some("Restart or reconcile the active Split-Tunnel Gateway so its live synthetic prefix is reported.".into()),
                            ));
                        }
                    } else {
                        checks.push(cap(
                            "gateway_tag",
                            "warn",
                            format!("Gateway IP {ip} was not found among visible tailnet devices."),
                            None,
                        ));
                    }
                }
            }
            Err((code, msg)) => checks.push(cap(
                "devices_read",
                "warn",
                format!("Devices read returned HTTP {code}: {msg}"),
                Some(format!("Grant `Devices → Core` (`devices:core`) with tag `{tag}` and `Devices → Routes: Read` on the OAuth client.")),
            )),
        }

        // Verify `auth_keys` write scope with the required `tag` explicitly via OAuth token
        // exchange, then inspect ACL `tagOwners` / `autoApprovers.routes` separately.
        match self
            .exchange_oauth_token_with_scope(cid, csec, Some("auth_keys"), Some(tag))
            .await
        {
            Ok(_scoped_token) => {
                checks.push(cap(
                    "auth_keys",
                    "ok",
                    format!("OAuth `auth_keys` scope accepted for tag `{tag}`."),
                    None,
                ));
                match self.get_acl_policy(&token).await {
                    Ok(acl) => checks.push(inspect_acl_tag_readiness(&acl, tag, expected_prefix)),
                    Err((401 | 403, _)) => checks.push(cap(
                        "acl_tag_owner",
                        "unverified",
                        format!(
                            "ACL policy (`policy_file:read`) is not granted on this OAuth client; cannot verify `tagOwners[{tag}]` or `autoApprovers.routes` ahead of enrollment."
                        ),
                        None,
                    )),
                    Err((code, msg)) => checks.push(cap(
                        "acl_tag_owner",
                        "warn",
                        format!(
                            "ACL policy read returned HTTP {code} ({msg}); cannot verify `tagOwners[{tag}]` or `autoApprovers.routes` ahead of enrollment."
                        ),
                        None,
                    )),
                }
            }
            Err((code, msg)) => checks.push(cap(
                "auth_keys",
                "fail",
                format!("OAuth `auth_keys` scope for tag `{tag}` rejected (HTTP {code}): {msg}"),
                Some(format!(
                    "Grant `Auth Keys: Write` (`auth_keys`) with tag `{tag}` on the Tailscale OAuth client."
                )),
            )),
        }

        checks
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn cidr_containment_handles_198_18_slots_and_rejects_198_19() {
        assert!(cidr_contains_prefix("198.18.0.0/16", "198.18.0.0/20"));
        assert!(cidr_contains_prefix("198.18.0.0/16", "198.18.16.0/20"));
        assert!(cidr_contains_prefix("198.18.0.0/16", "198.18.0.0/16"));
        assert!(
            !cidr_contains_prefix("198.18.0.0/16", "198.19.0.0/16"),
            "198.18.0.0/16 must NOT cover 198.19.0.0/16"
        );
        assert!(!cidr_contains_prefix("198.18.0.0/16", "198.18.0.0/15"));
        assert!(cidr_contains_prefix("198.18.0.0/15", "198.19.0.0/16"));
    }

    #[test]
    fn acl_tag_readiness_fails_when_tag_owner_missing() {
        let acl = json!({
            "tagOwners": { "tag:other": ["autogroup:admin"] }
        });
        let check = inspect_acl_tag_readiness(&acl, "tag:sw-vpn-gw", Some("198.18.0.0/20"));
        assert_eq!(check.capability, "acl_tag_owner");
        assert_eq!(check.state, "fail");
        assert!(check.fix.is_some());
    }

    #[test]
    fn acl_tag_readiness_accepts_empty_tag_owners_array_as_defined() {
        let acl = json!({
            "tagOwners": { "tag:sw-vpn-gw": [] },
            "autoApprovers": {
                "routes": { "198.18.0.0/16": ["tag:sw-vpn-gw"] }
            }
        });
        let check = inspect_acl_tag_readiness(&acl, "tag:sw-vpn-gw", Some("198.18.0.0/20"));
        assert_eq!(check.capability, "acl_tag_owner");
        assert_eq!(check.state, "ok");
        assert!(check.fix.is_none());

        let no_auto = json!({ "tagOwners": { "tag:sw-vpn-gw": [] } });
        let warn = inspect_acl_tag_readiness(&no_auto, "tag:sw-vpn-gw", Some("198.18.0.0/20"));
        assert_eq!(warn.state, "warn");
    }

    #[test]
    fn acl_tag_readiness_rejects_non_covering_route_in_auto_approvers() {
        let acl = json!({
            "tagOwners": { "tag:sw-vpn-gw": ["autogroup:admin"] },
            "autoApprovers": {
                "routes": { "198.18.0.0/16": ["tag:sw-vpn-gw"] }
            }
        });
        let check = inspect_acl_tag_readiness(&acl, "tag:sw-vpn-gw", Some("198.19.0.0/16"));
        assert_eq!(
            check.state, "warn",
            "198.18.0.0/16 autoApprovers must not cover 198.19.0.0/16"
        );
    }

    #[test]
    fn acl_tag_readiness_warns_without_auto_approvers() {
        let acl = json!({
            "tagOwners": { "tag:sw-vpn-gw": ["autogroup:admin"] }
        });
        let check = inspect_acl_tag_readiness(&acl, "tag:sw-vpn-gw", Some("198.18.0.0/20"));
        assert_eq!(check.state, "warn");
    }

    #[test]
    fn acl_tag_readiness_passes_with_tag_owner_and_auto_approvers() {
        let acl = json!({
            "tagOwners": { "tag:sw-vpn-gw": ["autogroup:admin"] },
            "autoApprovers": {
                "routes": { "198.18.0.0/16": ["tag:sw-vpn-gw"] }
            }
        });
        let check = inspect_acl_tag_readiness(&acl, "tag:sw-vpn-gw", Some("198.18.0.0/20"));
        assert_eq!(check.state, "ok");
        assert!(check.fix.is_none());
    }

    async fn spawn_mock_ts_api(allowed_tag: &'static str, acl_status: u16) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let first_line = req.lines().next().unwrap_or("");
                let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
                let (status, resp_body) = if first_line.starts_with("POST /api/v2/oauth/token ") {
                    if body.contains("scope=auth_keys") {
                        let want = format!("tags={}", percent_encode(allowed_tag));
                        if body.contains(&want) {
                            (200, r#"{"access_token":"tok-scoped"}"#.to_owned())
                        } else {
                            (400, format!(r#"{{"message":"tag not allowed: {body}"}}"#))
                        }
                    } else {
                        (200, r#"{"access_token":"tok-base"}"#.to_owned())
                    }
                } else if first_line.starts_with("GET /api/v2/tailnet/-/dns/split-dns ")
                    || first_line.starts_with("PATCH /api/v2/tailnet/-/dns/split-dns ")
                {
                    (200, "{}".to_owned())
                } else if first_line.starts_with("GET /api/v2/tailnet/-/devices ") {
                    (200, r#"{"devices":[]}"#.to_owned())
                } else if first_line.starts_with("GET /api/v2/tailnet/-/acl ") {
                    (acl_status, r#"{"message":"forbidden"}"#.to_owned())
                } else {
                    (404, "{}".to_owned())
                };
                let reply = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn oauth_probe_sends_tag_and_rejects_wrong_tag_without_leaking_secret() {
        let base = spawn_mock_ts_api("tag:sw-vpn-gw", 403).await;
        let client = TailscaleClient::new(base);
        let secret = "tskey-client-k999-SUPERSECRET/val";
        let encoded_secret = percent_encode(secret);
        let creds = ("cid".to_owned(), secret.to_owned());

        // Direct token exchange error must NEVER leak secret or percent-encoded secret.
        let (_, direct_err) = client
            .exchange_oauth_token_with_scope("cid", secret, Some("auth_keys"), Some("tag:other-gw"))
            .await
            .expect_err("wrong tag must fail");
        assert!(!direct_err.contains(secret));
        assert!(!direct_err.contains(&encoded_secret));

        // Wrong tag MUST fail auth_keys and NEVER leak secret into any capability detail!
        let wrong_tag_checks = client
            .probe_capabilities(Some(&creds), "tag:other-gw", None, None)
            .await;
        for chk in &wrong_tag_checks {
            assert!(
                !chk.detail.contains(secret) && !chk.detail.contains(&encoded_secret),
                "capability `{}` leaked secret in detail: {}",
                chk.capability,
                chk.detail
            );
        }
        let auth_chk = wrong_tag_checks
            .iter()
            .find(|c| c.capability == "auth_keys")
            .expect("auth_keys check");
        assert_eq!(auth_chk.state, "fail");
        assert!(auth_chk.detail.contains("tag:other-gw"));

        // Matching tag succeeds auth_keys, and 403 on /acl emits separate acl_tag_owner=unverified.
        let ok_tag_checks = client
            .probe_capabilities(Some(&creds), "tag:sw-vpn-gw", None, None)
            .await;
        let auth_ok = ok_tag_checks
            .iter()
            .find(|c| c.capability == "auth_keys")
            .expect("auth_keys check");
        assert_eq!(auth_ok.state, "ok");
        let acl_chk = ok_tag_checks
            .iter()
            .find(|c| c.capability == "acl_tag_owner")
            .expect("separate acl_tag_owner check on 403");
        assert_eq!(acl_chk.state, "unverified");
        assert!(acl_chk.detail.contains("policy_file:read"));
    }

    #[test]
    fn sanitize_oauth_error_body_strips_raw_bodies_and_redacts_secrets() {
        let secret = "my-secret/value+1";
        let raw_form = format!(
            "client_id=cid&client_secret={}&scope=auth_keys",
            percent_encode(secret)
        );
        let plain = sanitize_oauth_error_body(400, &raw_form, secret);
        assert_eq!(plain, "HTTP 400");
        assert!(!plain.contains(secret));
        assert!(!plain.contains(&percent_encode(secret)));

        let json_echo = format!(
            r#"{{"error":"invalid_client","error_description":"bad form {raw_form} raw={secret}"}}"#
        );
        let sanitized = sanitize_oauth_error_body(400, &json_echo, secret);
        assert!(sanitized.contains("invalid_client"));
        assert!(!sanitized.contains(secret));
        assert!(!sanitized.contains(&percent_encode(secret)));
        assert!(sanitized.contains("[REDACTED]"));
    }

    #[test]
    fn acl_tag_readiness_warns_honestly_when_expected_prefix_unknown() {
        let acl = json!({
            "tagOwners": { "tag:sw-vpn-gw": ["autogroup:admin"] },
            "autoApprovers": {
                "routes": { "198.18.0.0/16": ["tag:sw-vpn-gw"] }
            }
        });
        let check = inspect_acl_tag_readiness(&acl, "tag:sw-vpn-gw", None);
        assert_eq!(check.state, "warn");
        assert!(!check.detail.contains("198.18.0.0/20"));
    }

    #[test]
    fn exact_prefix_match_rejects_broader_supernet_for_enabled_routes() {
        assert!(cidr_equals_prefix("198.18.0.0/20", "198.18.0.0/20"));
        assert!(!cidr_equals_prefix("198.18.0.0/16", "198.18.0.0/20"));
        assert!(!cidr_equals_prefix("198.18.0.0/20", "198.18.0.0/16"));
    }

    #[test]
    fn live_routing_checks_flag_missing_split_dns_and_prioritize_over_auth_keys() {
        use crate::tailscale_helpers::{evaluate_live_routing, select_next_action};
        use sw_family_vpn::GatewayPlacement;

        let status = r#"{
            "Self": {"TailscaleIPs": ["100.64.0.1"]},
            "Peer": {
                "gw": {
                    "Online": true,
                    "TailscaleIPs": ["100.64.0.31"],
                    "PrimaryRoutes": null
                }
            }
        }"#;
        let checks = evaluate_live_routing(
            GatewayPlacement::LocalMacos,
            Some("100.64.0.31"),
            Some("198.18.0.0/20"),
            status,
            "Split DNS Routes:\n  - ts.net. -> 199.247.155.53\n",
            &["corp.example".into()],
        );
        let dns = checks
            .iter()
            .find(|c| c.capability == "split_dns_routes")
            .expect("split_dns_routes");
        assert_eq!(dns.state, "fail");
        assert!(dns.detail.contains("corp.example"));
        let route = checks
            .iter()
            .find(|c| c.capability == "live_subnet_route")
            .expect("live_subnet_route");
        assert_eq!(route.state, "fail");

        let mut all = vec![cap(
            "auth_keys",
            "fail",
            "tag scope rejected",
            Some("Grant auth_keys".into()),
        )];
        all.extend(checks);
        let next = select_next_action(&all).expect("next action");
        assert!(
            next.contains("reconcile"),
            "split_dns_routes must outrank optional auth_keys: {next}"
        );
    }
}
