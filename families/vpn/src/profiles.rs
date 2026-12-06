//! Multi-VPN profiles and control-socket adapter for `sw-vpnd multi` (simultaneous
//! WireGuard, Tailscale, OpenConnect, and OpenVPN tunnels).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compute::{HttpRequest, Transfer, UnixHttp};

use crate::placement::Placement;

/// Tunnel engine backing one configured VPN profile.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    sw_verb::schemars::JsonSchema,
)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "lowercase")]
pub enum VpnDriver {
    #[default]
    OpenVpn,
    WireGuard,
    Tailscale,
    OpenConnect,
    #[serde(rename = "host-interface")]
    HostInterface,
}

impl VpnDriver {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenVpn => "openvpn",
            Self::WireGuard => "wireguard",
            Self::Tailscale => "tailscale",
            Self::OpenConnect => "openconnect",
            Self::HostInterface => "host-interface",
        }
    }
}

/// Resolved metadata for one configured VPN profile exposed in the `vpn` View and
/// multi-VPN switch operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnProfileSpec {
    pub id: String,
    pub driver: VpnDriver,
    pub placement: Placement,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synthetic_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks_listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_listen: Option<String>,
    pub priority: i32,
    pub enabled: bool,
}

/// Live status reported by `sw-vpnd multi` over its Unix control socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveProfileStatus {
    pub id: String,
    pub driver: String,
    pub state: String,
    #[serde(default)]
    pub default: bool,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub pushed_dns: Vec<String>,
    #[serde(default)]
    pub socks_addr: String,
    #[serde(default)]
    pub http_addr: String,
    #[serde(default)]
    pub mfa_mode: String,
    #[serde(default)]
    pub routing_mode: String,
    #[serde(default)]
    pub attempt_id: String,
    #[serde(default)]
    pub challenge_prompt: String,
    #[serde(default)]
    pub problem: String,
}

/// Protocol and security posture returned by `sw-vpnd multi`'s `GET /v1/version`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperVersion {
    #[serde(default)]
    pub protocol: u32,
    #[serde(default)]
    pub root_mode: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openvpn_binary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openvpn_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Client for the simultaneous multi-VPN daemon (`sw-vpnd multi`) over its Unix socket.
#[derive(Debug, Clone)]
pub struct MultiGateway {
    pub socket: PathBuf,
    pub http: Arc<dyn UnixHttp>,
}

impl MultiGateway {
    const TIMEOUT: SignedDuration = SignedDuration::from_secs(10);
    const LIMIT: usize = 1 << 20;

    /// Returns a clone targeting a different Unix control socket path.
    #[must_use]
    pub fn with_socket(&self, socket: PathBuf) -> Self {
        Self {
            socket,
            http: self.http.clone(),
        }
    }

    /// Queries `GET /v1/version` to detect protocol v1 (404) vs v2 helpers.
    pub async fn version(&self) -> Result<HelperVersion, String> {
        let resp = self
            .http
            .request(HttpRequest {
                socket: self.socket.clone(),
                method: "GET".into(),
                path: "/v1/version".into(),
                headers: Vec::new(),
                body: None,
                timeout: SignedDuration::from_secs(3),
                limit: 64 << 10,
                transfer: Transfer::InMemory,
            })
            .await
            .map_err(|e| format!("multi-vpn socket unreachable: {e}"))?;
        if resp.status == 404 {
            return Ok(HelperVersion {
                protocol: 1,
                ..HelperVersion::default()
            });
        }
        if resp.status != 200 {
            return Err(format!(
                "multi-vpn GET /v1/version returned {}",
                resp.status
            ));
        }
        let mut parsed: HelperVersion = serde_json::from_slice(&resp.body)
            .map_err(|e| format!("multi-vpn /v1/version invalid JSON: {e}"))?;
        if parsed.protocol == 0 {
            parsed.protocol = 1;
        }
        Ok(parsed)
    }

    /// Lists live statuses of all profiles managed by `sw-vpnd multi`.
    pub async fn list(&self) -> Result<BTreeMap<String, LiveProfileStatus>, String> {
        let resp = self
            .http
            .request(HttpRequest {
                socket: self.socket.clone(),
                method: "GET".into(),
                path: "/v1/vpns".into(),
                headers: Vec::new(),
                body: None,
                timeout: Self::TIMEOUT,
                limit: Self::LIMIT,
                transfer: Transfer::InMemory,
            })
            .await
            .map_err(|e| format!("multi-vpn socket unreachable: {e}"))?;
        if resp.status != 200 {
            return Err(format!("multi-vpn GET /v1/vpns returned {}", resp.status));
        }
        #[derive(Deserialize)]
        struct Payload {
            #[serde(default)]
            vpns: Vec<LiveProfileStatus>,
        }
        let parsed: Payload = serde_json::from_slice(&resp.body)
            .map_err(|e| format!("multi-vpn /v1/vpns invalid JSON: {e}"))?;
        Ok(parsed
            .vpns
            .into_iter()
            .map(|item| (item.id.clone(), item))
            .collect())
    }

    /// Sends one control action (`up`, `down`, `switch-default`, `status`, `remove`) for `vpn`.
    pub async fn control(&self, action: &str, vpn: &str) -> Result<Value, String> {
        self.post_control(json!({"action": action, "vpn": vpn}), action)
            .await
    }

    /// Starts `vpn`, optionally passing a transient in-memory password resolved from a
    /// `password_binding` (never written to disk or echoed in responses).
    pub async fn control_up(&self, vpn: &str, password: Option<&str>) -> Result<Value, String> {
        self.control_up_with_credentials(vpn, None, password, None)
            .await
    }

    /// Starts `vpn` with optional ephemeral username, password, and private-key passphrase
    /// (content-only v2 root helper never reads user `auth.json` files).
    pub async fn control_up_with_credentials(
        &self,
        vpn: &str,
        username: Option<&str>,
        password: Option<&str>,
        passphrase: Option<&str>,
    ) -> Result<Value, String> {
        let mut payload = json!({"action": "up", "vpn": vpn});
        if let Some(user) = username.filter(|s| !s.is_empty()) {
            payload["username"] = json!(user);
        }
        if let Some(pass) = password.filter(|s| !s.is_empty()) {
            payload["password"] = json!(pass);
        }
        if let Some(phrase) = passphrase.filter(|s| !s.is_empty()) {
            payload["passphrase"] = json!(phrase);
        }
        self.post_control(payload, "up").await
    }

    /// Hot-upserts one profile into a running `sw-vpnd multi` manager.
    pub async fn upsert_profile(&self, profile: Value) -> Result<Value, String> {
        self.post_control(json!({"action": "upsert", "profile": profile}), "upsert")
            .await
    }

    /// Delivers a one-shot 2FA/OTP code to an interactive connecting tunnel.
    pub async fn submit_code(
        &self,
        vpn: &str,
        attempt_id: Option<&str>,
        code: &str,
    ) -> Result<Value, String> {
        let mut payload = json!({"action": "submit-code", "vpn": vpn, "code": code});
        if let Some(att) = attempt_id.filter(|s| !s.is_empty()) {
            payload["attempt_id"] = json!(att);
        }
        self.post_control(payload, "submit-code").await
    }

    async fn post_control(&self, payload: Value, label: &str) -> Result<Value, String> {
        let body = payload.to_string().into_bytes();
        let resp = self
            .http
            .request(HttpRequest {
                socket: self.socket.clone(),
                method: "POST".into(),
                path: "/v1/control".into(),
                headers: vec![("content-type".into(), "application/json".into())],
                body: Some(body),
                timeout: Self::TIMEOUT,
                limit: Self::LIMIT,
                transfer: Transfer::InMemory,
            })
            .await
            .map_err(|e| format!("multi-vpn socket unreachable: {e}"))?;
        let text = String::from_utf8_lossy(&resp.body).into_owned();
        if resp.status != 200 {
            let raw_err = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| {
                    v.get("error")
                        .and_then(|e| {
                            e.as_str()
                                .or_else(|| e.get("message").and_then(Value::as_str))
                        })
                        .map(str::to_owned)
                })
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| text.trim().to_owned());
            let lower = raw_err.to_ascii_lowercase();
            if lower.contains("openvpn") && lower.contains("not found") {
                return Err(
                    "OpenVPN is not reachable by the VPN helper. Install OpenVPN (`brew install openvpn`) and refresh the helper (`sudo sw admin vpn multi-helper install`)."
                        .into(),
                );
            }
            if lower.contains("wg") && lower.contains("not found") {
                return Err(
                    "WireGuard CLI (`wg`) is not reachable by the VPN helper. Install WireGuard tools (`brew install wireguard-tools`) and refresh the helper."
                        .into(),
                );
            }
            if raw_err.is_empty() {
                return Err(format!(
                    "Local VPN helper failed during {label} (HTTP {}).",
                    resp.status
                ));
            }
            return Err(raw_err);
        }
        serde_json::from_str(&text).map_err(|e| format!("multi-vpn {label} invalid JSON: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use sw_compute::{HttpResponse, ProcessError};
    use sw_kernel_types::EffectFuture;

    #[derive(Debug, Default)]
    struct FakeHttp {
        calls: Mutex<Vec<(String, String)>>,
    }

    impl UnixHttp for FakeHttp {
        fn request<'a>(
            &'a self,
            request: HttpRequest,
        ) -> EffectFuture<'a, Result<HttpResponse, ProcessError>> {
            self.calls
                .lock()
                .expect("lock")
                .push((request.method.clone(), request.path.clone()));
            let body = if request.path == "/v1/vpns" {
                json!({
                    "default": "work",
                    "vpns": [
                        {"id": "work", "driver": "openvpn", "state": "connected", "default": true, "domains": ["corp-a.internal"]},
                        {"id": "client-b", "driver": "wireguard", "state": "connected", "domains": ["corp-b.internal"], "socks_addr": "127.0.0.1:1082"}
                    ]
                })
                .to_string()
                .into_bytes()
            } else {
                json!({"status": {"id": "client-b", "state": "off"}})
                    .to_string()
                    .into_bytes()
            };
            Box::pin(async move {
                Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body,
                })
            })
        }
    }

    #[tokio::test]
    async fn multi_gateway_lists_and_controls_named_vpns() {
        let http = Arc::new(FakeHttp::default());
        let mg = MultiGateway {
            socket: PathBuf::from("/tmp/multi.sock"),
            http: http.clone(),
        };
        let list = mg.list().await.expect("list");
        assert_eq!(list.len(), 2);
        assert_eq!(list["work"].state, "connected");
        assert_eq!(list["client-b"].socks_addr, "127.0.0.1:1082");
        let down = mg.control("down", "client-b").await.expect("down");
        assert_eq!(down["status"]["state"], json!("off"));
        assert_eq!(http.calls.lock().expect("lock").len(), 2);
    }
}
