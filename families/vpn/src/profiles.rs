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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
    pub socks_addr: String,
    #[serde(default)]
    pub http_addr: String,
    #[serde(default)]
    pub problem: String,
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

    /// Sends one control action (`up`, `down`, `switch-default`, `status`) for `vpn`.
    pub async fn control(&self, action: &str, vpn: &str) -> Result<Value, String> {
        let body = json!({"action": action, "vpn": vpn})
            .to_string()
            .into_bytes();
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
            return Err(format!(
                "multi-vpn {action} {vpn} failed ({}): {}",
                resp.status,
                text.trim()
            ));
        }
        serde_json::from_str(&text).map_err(|e| format!("multi-vpn {action} invalid JSON: {e}"))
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
