//! The host's `tailscaled` LocalAPI (rust-r2.md, "forge-federation"; risk 7): its status,
//! `whois` for a connection's remote address, and the certificate pair of the node's
//! MagicDNS name. There is no embedded node: the daemon's tailnet identity is the host's.
//!
//! Where the LocalAPI is depends on how Tailscale runs, which the first unit of commit 17
//! read on both hosts and recorded under `testdata/localapi`:
//!
//! - **A Unix socket**, `tailscaled`'s own on Linux, `/var/run/tailscale/tailscaled.sock`
//!   (or `/run/tailscale/...`), open to the user without a token.
//! - **A local TCP port with a same-user proof**, the macOS app's system extension: the
//!   symbolic link `/Library/Tailscale/ipnport` names the port, and the file
//!   `/Library/Tailscale/sameuserproof-<port>`, readable by the `admin` group, holds the
//!   token sent as the password of HTTP basic authentication with an empty user. Without it
//!   the LocalAPI answers 403.
//!
//! Each request is one HTTP/1 connection through `hyper`'s client connection, under a
//! timeout, with the answer's body read up to a limit. The answers are decoded leniently,
//! reading only the members the federation uses, since `tailscaled` adds members in its
//! own releases.
//!
//! The one exchange that stays open is `watch-ipn-bus`, in [`ipn_bus`]: `tailscaled`'s
//! notifications as they happen, so the listener follows the node without polling.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use http_body_util::{BodyExt as _, Empty, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use tokio::task::JoinSet;

use crate::peers::PeerIdentity;

#[path = "ipn_bus.rs"]
mod ipn_bus;
pub use ipn_bus::{IpnBusEvent, IpnBusStream};

/// The LocalAPI's sockets on Linux, in the order they are tried.
pub const LINUX_SOCKETS: [&str; 2] = [
    "/var/run/tailscale/tailscaled.sock",
    "/run/tailscale/tailscaled.sock",
];

/// Where the macOS app's system extension publishes its port and proof.
pub const MACOS_SHARED: &str = "/Library/Tailscale";

/// The host header the LocalAPI expects.
const HOST: &str = "local-tailscaled.sock";

/// How long one exchange may take, and how much of an answer is read.
const TIMEOUT: Duration = Duration::from_secs(10);
const LIMIT: usize = 4 << 20;

/// Where the LocalAPI listens.
#[derive(Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// `tailscaled`'s Unix socket.
    Socket(PathBuf),
    /// The app republishes its port and proof here whenever it restarts.
    Macos(PathBuf),
    /// A fixed local port and same-user proof, e.g. for a harness.
    Tcp { port: u16, token: String },
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Endpoint::Socket(path) => f.debug_tuple("Socket").field(path).finish(),
            Endpoint::Macos(shared) => f.debug_tuple("Macos").field(shared).finish(),
            // The token is a credential: never printed.
            Endpoint::Tcp { port, .. } => f.debug_struct("Tcp").field("port", port).finish(),
        }
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Endpoint::Socket(path) => write!(f, "{}", path.display()),
            Endpoint::Macos(shared) => {
                write!(f, "{}/ipnport (the Tailscale app)", shared.display())
            }
            Endpoint::Tcp { port, .. } => write!(f, "127.0.0.1:{port} (the Tailscale app)"),
        }
    }
}

/// Why the LocalAPI could not be read.
#[derive(Debug, thiserror::Error)]
pub enum LocalApiError {
    #[error("the host's tailscaled has no LocalAPI this daemon can find: {0}")]
    NotFound(String),
    #[error("the LocalAPI at {endpoint} does not answer: {message}")]
    Unreachable { endpoint: String, message: String },
    #[error("the LocalAPI did not answer within {0:?}")]
    Timeout(Duration),
    #[error("the LocalAPI answered {status} to {path}: {body}")]
    Status {
        status: u16,
        path: String,
        body: String,
    },
    #[error("the LocalAPI's answer to {path} does not read: {message}")]
    Decode { path: String, message: String },
}

impl LocalApiError {
    /// Whether the answer says nothing is at that address: a `whois` of a stranger.
    pub fn is_no_match(&self) -> bool {
        matches!(self, LocalApiError::Status { status: 404, .. })
    }
}

impl Endpoint {
    /// The LocalAPI of this host: the macOS app's port and proof where the app publishes
    /// them, otherwise the first Linux socket that exists.
    pub fn discover() -> Result<Endpoint, LocalApiError> {
        Self::discover_at(Path::new(MACOS_SHARED))
    }

    fn discover_at(shared: &Path) -> Result<Endpoint, LocalApiError> {
        if shared.join("ipnport").is_symlink() {
            return Ok(Self::Macos(shared.into()));
        }
        let socket = LINUX_SOCKETS.iter().map(PathBuf::from).find(|p| p.exists());
        if let Some(socket) = socket {
            return Ok(Self::Socket(socket));
        }
        // swd may start while the app is down. Keep watching its publication directory.
        if cfg!(target_os = "macos") {
            return Ok(Self::Macos(shared.into()));
        }
        Err(LocalApiError::NotFound(format!(
            "neither {} nor {}/ipnport exists; is Tailscale running?",
            LINUX_SOCKETS.join(" nor "),
            MACOS_SHARED
        )))
    }

    /// The macOS app's port and proof under `shared`, when it publishes them.
    pub fn macos(shared: &Path) -> Result<Option<Endpoint>, LocalApiError> {
        Ok(Self::read_macos(shared)?.map(|(port, token)| Self::Tcp { port, token }))
    }

    fn read_macos(shared: &Path) -> Result<Option<(u16, String)>, LocalApiError> {
        let Ok(port) = std::fs::read_link(shared.join("ipnport")) else {
            return Ok(None);
        };
        let port = port.to_string_lossy().into_owned();
        let parsed: u16 = port.parse().map_err(|_| {
            LocalApiError::NotFound(format!(
                "{}/ipnport names {port:?}, not a port",
                shared.display()
            ))
        })?;
        let proof = shared.join(format!("sameuserproof-{port}"));
        let token = std::fs::read_to_string(&proof)
            .map_err(|e| {
                LocalApiError::NotFound(format!(
                    "{} cannot be read ({e}); the user must be in the admin group",
                    proof.display()
                ))
            })?
            .trim()
            .to_owned();
        if token.is_empty() {
            return Err(LocalApiError::NotFound(format!(
                "{} is empty",
                proof.display()
            )));
        }
        Ok(Some((parsed, token)))
    }
}

/// `tailscaled`'s backend state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendState {
    NoState,
    NeedsLogin,
    NeedsMachineAuth,
    Stopped,
    Starting,
    Running,
    /// A state this build does not know, kept as the LocalAPI spelled it.
    Other(String),
}

impl<'de> Deserialize<'de> for BackendState {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Ok(match text.as_str() {
            "NoState" => BackendState::NoState,
            "NeedsLogin" => BackendState::NeedsLogin,
            "NeedsMachineAuth" => BackendState::NeedsMachineAuth,
            "Stopped" => BackendState::Stopped,
            "Starting" => BackendState::Starting,
            "Running" => BackendState::Running,
            _ => BackendState::Other(text),
        })
    }
}

impl std::fmt::Display for BackendState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BackendState::Other(text) => f.write_str(text),
            known => write!(f, "{known:?}"),
        }
    }
}

/// A node as the status lists it: this node, or a peer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Node {
    #[serde(rename = "ID", default)]
    pub id: String,
    #[serde(rename = "DNSName", default)]
    pub dns_name: String,
    #[serde(default)]
    pub host_name: String,
    #[serde(rename = "UserID", default)]
    pub user_id: u64,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(rename = "TailscaleIPs", default)]
    pub tailscale_ips: Option<Vec<IpAddr>>,
    #[serde(default)]
    pub online: bool,
    /// WireGuard session protocol reported by Tailscale v1.106+ (e.g. `"wg-v1-ts-pqh-v1"`).
    #[serde(default)]
    pub protocol: Option<String>,
    /// The direct UDP endpoint the WireGuard session uses now; empty while relayed or idle.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub cur_addr: String,
    /// The home DERP region relaying the session when it is not direct.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub relay: String,
    /// The peer relay carrying the session, when one does.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub peer_relay: String,
    /// Whether the session has moved traffic recently.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub active: bool,
    /// RFC3339 node key expiration timestamp; absent or null when key expiry is disabled.
    #[serde(rename = "KeyExpiry", default)]
    pub key_expiry: Option<String>,
}

impl Node {
    /// The MagicDNS name without its trailing dot.
    pub fn name(&self) -> &str {
        self.dns_name.trim_end_matches('.')
    }

    /// True when Tailscale reports a hybrid post-quantum WireGuard handshake (`wg-v1-ts-pqh-v1`).
    pub fn is_hybrid_pq(&self) -> bool {
        self.protocol.as_deref().is_some_and(|p| {
            let lower = p.trim().to_ascii_lowercase();
            lower == "wg-v1-ts-pqh-v1" || lower.contains("-pqh-")
        })
    }
}

/// A user profile.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct UserProfile {
    #[serde(default)]
    pub login_name: String,
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// `GET /localapi/v0/status`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Status {
    #[serde(default)]
    pub version: String,
    pub backend_state: BackendState,
    /// Interactive authentication URL populated while `tailscaled` awaits browser login.
    #[serde(
        rename = "AuthURL",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub auth_url: String,
    #[serde(rename = "TailscaleIPs", default)]
    pub tailscale_ips: Option<Vec<IpAddr>>,
    #[serde(rename = "Self", default)]
    pub this: Option<Node>,
    #[serde(default)]
    pub cert_domains: Option<Vec<String>>,
    #[serde(rename = "MagicDNSSuffix", default)]
    pub magic_dns_suffix: String,
    #[serde(
        rename = "Health",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub health: Vec<String>,
    #[serde(default)]
    pub user: Option<BTreeMap<String, UserProfile>>,
    #[serde(default)]
    pub peer: Option<BTreeMap<String, Node>>,
}

impl Status {
    /// This node's identity once it runs: its stable ID, its owner's login unless it is
    /// tagged, its tags and its MagicDNS name.
    pub fn identity(&self) -> Option<PeerIdentity> {
        let this = self.this.as_ref()?;
        if self.backend_state != BackendState::Running || this.id.is_empty() {
            return None;
        }
        let tags = this.tags.clone().unwrap_or_default();
        let login = if tags.is_empty() {
            self.user
                .as_ref()
                .and_then(|u| u.get(&this.user_id.to_string()))
                .map(|u| u.login_name.clone())
                .filter(|l| !l.is_empty())
        } else {
            None
        };
        Some(PeerIdentity {
            node: this.id.clone(),
            login,
            tags,
            host: this.name().to_owned(),
        })
    }

    /// This node's tailnet addresses.
    pub fn addresses(&self) -> Vec<IpAddr> {
        self.tailscale_ips.clone().unwrap_or_default()
    }

    /// Whether the tailnet issues certificates for this node's name.
    pub fn issues_certificates(&self) -> bool {
        let name = self.this.as_ref().map(Node::name).unwrap_or_default();
        self.cert_domains
            .as_ref()
            .is_some_and(|d| d.iter().any(|d| d.eq_ignore_ascii_case(name)))
    }

    /// Active non-empty health warnings reported by `tailscaled`, normalized to single lines.
    pub fn health_warnings(&self) -> Vec<String> {
        self.health
            .iter()
            .map(|w| w.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|w| !w.is_empty())
            .collect()
    }

    /// The tailnet addresses of the node named `name`, this one or a peer: how a peer's
    /// MagicDNS name resolves through the host's own `tailscaled`.
    pub fn resolve(&self, name: &str) -> Vec<IpAddr> {
        let name = name.trim_end_matches('.');
        self.this
            .iter()
            .chain(self.peer.iter().flat_map(BTreeMap::values))
            .find(|n| n.name().eq_ignore_ascii_case(name))
            .and_then(|n| n.tailscale_ips.clone())
            .unwrap_or_default()
    }

    /// The peer selected by its stable node ID (with or without `tailscale:`), else by its
    /// MagicDNS name or tailnet address from `address`. Never a fallback to another peer.
    pub fn find_peer(&self, node_id: Option<&str>, address: Option<&str>) -> Option<&Node> {
        let peers = || self.peer.iter().flat_map(BTreeMap::values);
        let id = node_id.map(|n| n.strip_prefix("tailscale:").unwrap_or(n).trim());
        if let Some(id) = id.filter(|id| !id.is_empty())
            && let Some(found) = peers().find(|n| n.id == id)
        {
            return Some(found);
        }
        let host = address.map(peer_host).filter(|h| !h.is_empty())?;
        if let Some(found) =
            peers().find(|n| !n.name().is_empty() && n.name().eq_ignore_ascii_case(host))
        {
            return Some(found);
        }
        let ip = host.parse::<IpAddr>().ok()?;
        peers().find(|n| n.tailscale_ips.as_deref().unwrap_or_default().contains(&ip))
    }
}

/// The host of a peer address: no scheme, path, port or trailing dot.
fn peer_host(address: &str) -> &str {
    let a = address.trim();
    let a = a
        .strip_prefix("https://")
        .or_else(|| a.strip_prefix("http://"))
        .unwrap_or(a);
    let a = a.split('/').next().unwrap_or(a);
    let a = if let Some(rest) = a.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if a.matches(':').count() == 1 {
        a.split(':').next().unwrap_or(a)
    } else {
        a
    };
    a.trim_end_matches('.')
}

/// The node of a `whois` answer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct WhoIsNode {
    #[serde(rename = "StableID")]
    pub stable_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
}

/// `GET /localapi/v0/whois?addr=<ip:port>`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct WhoIs {
    pub node: WhoIsNode,
    #[serde(default)]
    pub user_profile: Option<UserProfile>,
}

impl WhoIs {
    /// The identity of the node: a tagged node has no login.
    pub fn identity(&self) -> PeerIdentity {
        let tags = self.node.tags.clone().unwrap_or_default();
        PeerIdentity {
            node: self.node.stable_id.clone(),
            login: if tags.is_empty() {
                self.user_profile
                    .as_ref()
                    .map(|u| u.login_name.clone())
                    .filter(|l| !l.is_empty())
            } else {
                None
            },
            tags,
            host: self.node.name.trim_end_matches('.').to_owned(),
        }
    }
}

/// The LocalAPI client. It holds no connection between requests.
#[derive(Debug, Clone)]
pub struct LocalApi {
    endpoint: Endpoint,
}

impl LocalApi {
    pub fn new(endpoint: Endpoint) -> Self {
        Self { endpoint }
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// This node's status, with its peers when `peers` is set.
    pub async fn status(&self, peers: bool) -> Result<Status, LocalApiError> {
        let path = if peers {
            "/localapi/v0/status"
        } else {
            "/localapi/v0/status?peers=false"
        };
        decode(path, &self.get(path).await?)
    }

    /// The identity of the node at `remote`, a connection's far end.
    pub async fn whois(&self, remote: SocketAddr) -> Result<WhoIs, LocalApiError> {
        let path = format!("/localapi/v0/whois?addr={remote}");
        decode(&path, &self.get(&path).await?)
    }

    /// The certificate pair of `domain`, this node's MagicDNS name, as PEM: the private
    /// key, then the chain. `tailscaled` issues it on the first request and renews it.
    pub async fn cert_pair(&self, domain: &str) -> Result<Vec<u8>, LocalApiError> {
        if domain.is_empty()
            || !domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err(LocalApiError::Decode {
                path: "/localapi/v0/cert".into(),
                message: format!("{domain:?} is not a MagicDNS name"),
            });
        }
        self.get(&format!("/localapi/v0/cert/{domain}?type=pair"))
            .await
    }

    /// Triggers interactive node login / re-authentication (`POST /localapi/v0/login-interactive`).
    ///
    /// On success, `tailscaled` returns 200/204 and subsequently populates `Status::auth_url`
    /// with the browser login URL once control issues it.
    pub async fn login_interactive(&self) -> Result<(), LocalApiError> {
        self.post("/localapi/v0/login-interactive").await?;
        Ok(())
    }

    async fn get(&self, path: &str) -> Result<Vec<u8>, LocalApiError> {
        match tokio::time::timeout(TIMEOUT, self.exchange("GET", path)).await {
            Ok(answer) => answer,
            Err(_) => Err(LocalApiError::Timeout(TIMEOUT)),
        }
    }

    async fn post(&self, path: &str) -> Result<Vec<u8>, LocalApiError> {
        match tokio::time::timeout(TIMEOUT, self.exchange("POST", path)).await {
            Ok(answer) => answer,
            Err(_) => Err(LocalApiError::Timeout(TIMEOUT)),
        }
    }

    async fn exchange(&self, method: &str, path: &str) -> Result<Vec<u8>, LocalApiError> {
        let (response, _driver) = self.send_method(method, path).await?;
        let status = response.status().as_u16();
        let body = Limited::new(response.into_body(), LIMIT)
            .collect()
            .await
            .map(|b| b.to_bytes().to_vec())
            .map_err(|e| self.unreachable(&format!("the answer's body: {e}")))?;
        if (200..300).contains(&status) {
            Ok(body)
        } else {
            Err(status_error(status, path, &body))
        }
    }

    /// Connects, sends `GET path` and answers the response's head with the task that drives
    /// its connection: dropping the task set closes the connection.
    async fn send(
        &self,
        path: &str,
    ) -> Result<(hyper::Response<hyper::body::Incoming>, JoinSet<()>), LocalApiError> {
        self.send_method("GET", path).await
    }

    /// Connects, sends `<method> path` and answers the response's head with the task that drives
    /// its connection: dropping the task set closes the connection.
    async fn send_method(
        &self,
        method: &str,
        path: &str,
    ) -> Result<(hyper::Response<hyper::body::Incoming>, JoinSet<()>), LocalApiError> {
        let mut request = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header(hyper::header::HOST, HOST)
            .body(Empty::new())
            .map_err(|e| self.unreachable(&e))?;
        let mut driver = JoinSet::new();
        let mut tcp = async |port: u16, token: &str| {
            let credentials = base64::engine::general_purpose::STANDARD.encode(format!(":{token}"));
            let mut auth = hyper::header::HeaderValue::from_str(&format!("Basic {credentials}"))
                .map_err(|e| self.unreachable(&e))?;
            auth.set_sensitive(true);
            request
                .headers_mut()
                .insert(hyper::header::AUTHORIZATION, auth);
            let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .map_err(|e| self.unreachable(&e))?;
            handshake(stream, &mut driver)
                .await
                .map_err(|e| self.unreachable(&e))
        };
        let mut sender = match &self.endpoint {
            Endpoint::Socket(socket) => {
                let stream = tokio::net::UnixStream::connect(socket)
                    .await
                    .map_err(|e| self.unreachable(&e))?;
                handshake(stream, &mut driver)
                    .await
                    .map_err(|e| self.unreachable(&e))?
            }
            Endpoint::Tcp { port, token } => tcp(*port, token).await?,
            Endpoint::Macos(shared) => {
                // Resolve before every send (including bus reconnects), never replay a write.
                let shared = shared.clone();
                #[expect(
                    clippy::disallowed_methods,
                    reason = "send_method immediately joins the read-only port and proof lookup"
                )]
                let (port, token) =
                    tokio::task::spawn_blocking(move || Endpoint::read_macos(&shared))
                        .await
                        .map_err(|e| self.unreachable(&e))??
                        .ok_or_else(|| LocalApiError::NotFound(self.endpoint.to_string()))?;
                tcp(port, &token).await?
            }
        };
        let response = sender
            .send_request(request)
            .await
            .map_err(|e| self.unreachable(&e))?;
        Ok((response, driver))
    }

    fn unreachable(&self, e: &dyn std::fmt::Display) -> LocalApiError {
        LocalApiError::Unreachable {
            endpoint: self.endpoint.to_string(),
            message: e.to_string(),
        }
    }
}

/// An HTTP/1 handshake over `stream`, its connection driven on a task of `driver`.
async fn handshake<S>(
    stream: S,
    driver: &mut JoinSet<()>,
) -> Result<hyper::client::conn::http1::SendRequest<Empty<Bytes>>, hyper::Error>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (sender, connection) =
        hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(TokioIo::new(stream)).await?;
    driver.spawn(async move {
        let _ = connection.await;
    });
    Ok(sender)
}

/// A non-200 answer to `path`, with the first 200 characters of its body.
fn status_error(status: u16, path: &str, body: &[u8]) -> LocalApiError {
    LocalApiError::Status {
        status,
        path: path.split('?').next().unwrap_or(path).to_owned(),
        body: String::from_utf8_lossy(body)
            .trim()
            .chars()
            .take(200)
            .collect(),
    }
}

fn decode<T: serde::de::DeserializeOwned>(path: &str, body: &[u8]) -> Result<T, LocalApiError> {
    serde_json::from_slice(body).map_err(|e| LocalApiError::Decode {
        path: path.split('?').next().unwrap_or(path).to_owned(),
        message: e.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("testdata/localapi")
                .join(name),
        )
        .unwrap()
    }

    /// The statuses recorded from both hosts' `tailscaled` on 8 November 2026 decode, and
    /// give each node's identity, addresses and certificate domain.
    #[test]
    fn both_hosts_statuses_read() {
        let linux: Status = decode("status", &fixture("linux-status.json")).unwrap();
        assert_eq!(linux.backend_state, BackendState::Running);
        let id = linux.identity().unwrap();
        assert_eq!(id.node, "nLinuxHost01CNTRL");
        assert_eq!(id.host, "host-linux.example.ts.net");
        assert_eq!(id.login.as_deref(), Some("person@example.com"));
        assert!(id.tags.is_empty());
        assert_eq!(linux.addresses().len(), 2);
        assert!(linux.issues_certificates());
        assert_eq!(
            linux.health_warnings(),
            vec![
                "Subnet routing is enabled, but IP forwarding is disabled. Check that IP forwarding is enabled on your machine."
            ]
        );
        let mac: Status = decode("status", &fixture("macos-status.json")).unwrap();
        let id = mac.identity().unwrap();
        assert_eq!(id.node, "nMacosHost02CNTRL");
        assert_eq!(id.host, "host-mac.example.ts.net");
        assert!(mac.issues_certificates());
        assert_eq!(mac.magic_dns_suffix, "example.ts.net");
        assert!(mac.health_warnings().is_empty());
    }

    #[test]
    fn health_warnings_handle_null_missing_and_blank_entries() {
        let null_health: Status = serde_json::from_value(serde_json::json!({
            "BackendState": "Running",
            "Health": null
        }))
        .unwrap();
        assert!(null_health.health.is_empty());
        assert!(null_health.health_warnings().is_empty());

        let missing_health: Status = serde_json::from_value(serde_json::json!({
            "BackendState": "Running"
        }))
        .unwrap();
        assert!(missing_health.health_warnings().is_empty());

        let mixed: Status = serde_json::from_value(serde_json::json!({
            "BackendState": "Running",
            "Health": ["  ", "DNS unreachable", "", "Subnet routing enabled, IP forwarding disabled\n"]
        }))
        .unwrap();
        assert_eq!(
            mixed.health_warnings(),
            vec![
                "DNS unreachable",
                "Subnet routing enabled, IP forwarding disabled",
            ]
        );
    }

    #[test]
    fn a_peers_name_resolves_through_the_status() {
        let status: Status = decode("status", &fixture("linux-status-peers.json")).unwrap();
        let mac = status.resolve("host-mac.example.ts.net.");
        assert_eq!(mac[0].to_string(), "100.64.0.4");
        assert_eq!(
            status.resolve("host-linux.example.ts.net")[0].to_string(),
            "100.64.0.2"
        );
        assert!(status.resolve("nobody.example.ts.net").is_empty());
    }

    #[test]
    fn a_peers_route_truth_reads_from_the_status() {
        let status: Status = decode("status", &fixture("linux-status-peers.json")).unwrap();
        let mac = status.find_peer(Some("nMacosHost02CNTRL"), None).unwrap();
        assert!(mac.online && !mac.active);
        assert_eq!((mac.cur_addr.as_str(), mac.relay.as_str()), ("", "nyc"));
        assert_eq!(mac.peer_relay, "");
        let gw = status
            .find_peer(None, Some("forge-gateway.example.ts.net"))
            .unwrap();
        assert!(gw.online && gw.active);
        assert_eq!(gw.cur_addr, "192.0.2.3:41641");
        assert_eq!(status.this.as_ref().unwrap().relay, "nyc");
        let relayed: Node = serde_json::from_value(serde_json::json!({
            "ID": "nRelayed", "CurAddr": null, "Relay": null,
            "PeerRelay": "192.0.2.9:7777", "Active": null
        }))
        .unwrap();
        assert_eq!(relayed.peer_relay, "192.0.2.9:7777");
        assert_eq!((relayed.cur_addr.as_str(), relayed.active), ("", false));
        let bare: Node = serde_json::from_value(serde_json::json!({"ID": "nBare"})).unwrap();
        assert!(bare.cur_addr.is_empty() && bare.relay.is_empty() && !bare.active);
    }

    #[test]
    fn find_peer_matches_only_the_selected_peer() {
        let status: Status = decode("status", &fixture("linux-status-peers.json")).unwrap();
        let id = |n: Option<&Node>| n.map(|n| n.id.clone());
        let gw = Some("nGatewayNode03CNTRL".to_owned());
        let mac = Some("nMacosHost02CNTRL".to_owned());
        assert_eq!(
            id(status.find_peer(Some("tailscale:nGatewayNode03CNTRL"), None)),
            gw
        );
        assert_eq!(
            id(status.find_peer(Some("nGatewayNode03CNTRL"), Some("host-mac"))),
            gw
        );
        assert_eq!(
            id(status.find_peer(None, Some("HOST-MAC.example.ts.net."))),
            mac
        );
        assert_eq!(
            id(status.find_peer(None, Some("https://host-mac.example.ts.net:7443/"))),
            mac
        );
        assert_eq!(id(status.find_peer(None, Some("100.64.0.3"))), gw);
        assert_eq!(id(status.find_peer(None, Some("100.64.0.3:7443"))), gw);
        assert_eq!(
            id(status.find_peer(None, Some("[fd7a:115c:a1e0::1000:4]:7443"))),
            mac
        );
        assert_eq!(
            id(status.find_peer(None, Some("fd7a:115c:a1e0::1000:4"))),
            mac
        );
        // Unknown peers, and this node itself, are never answered with another peer.
        assert!(status.find_peer(Some("nUnknown"), None).is_none());
        assert!(
            status
                .find_peer(Some("nUnknown"), Some("nobody.example.ts.net"))
                .is_none()
        );
        assert!(status.find_peer(None, Some("100.64.0.99")).is_none());
        assert!(
            status
                .find_peer(None, Some("host-linux.example.ts.net"))
                .is_none()
        );
        assert!(status.find_peer(None, None).is_none());
        assert!(status.find_peer(Some(""), Some("")).is_none());
    }

    #[test]
    fn whois_answers_read_on_both_hosts() {
        // Each host asked who the other host's node is.
        let from_linux: WhoIs = decode("whois", &fixture("linux-whois.json")).unwrap();
        assert_eq!(from_linux.identity().node, "nMacosHost02CNTRL");
        assert_eq!(from_linux.identity().host, "host-mac.example.ts.net");
        let from_mac: WhoIs = decode("whois", &fixture("macos-whois.json")).unwrap();
        let id = from_mac.identity();
        assert_eq!(id.node, "nLinuxHost01CNTRL");
        assert_eq!(id.login.as_deref(), Some("person@example.com"));
        let tagged: WhoIs = serde_json::from_value(serde_json::json!({
            "Node": {"StableID": "nT", "Name": "gw.example.ts.net.", "Tags": ["tag:forge-native"]},
            "UserProfile": {"LoginName": "tagged-devices"}
        }))
        .unwrap();
        assert_eq!(tagged.identity().login, None);
        assert_eq!(tagged.identity().tags, ["tag:forge-native"]);
    }

    #[test]
    fn the_macos_proof_is_found_and_never_printed() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(Endpoint::macos(dir.path()).unwrap(), None);
        std::os::unix::fs::symlink("60122", dir.path().join("ipnport")).unwrap();
        std::fs::write(dir.path().join("sameuserproof-60122"), "proof-for-a-test\n").unwrap();
        let found = Endpoint::macos(dir.path()).unwrap().unwrap();
        assert_eq!(
            found,
            Endpoint::Tcp {
                port: 60122,
                token: "proof-for-a-test".into()
            }
        );
        assert!(!format!("{found:?} {found}").contains("proof-for"));
    }

    /// A LocalAPI on a Unix socket: one answer per connection.
    async fn serve(dir: &Path, answers: Vec<(&'static str, u16, Vec<u8>)>) -> Endpoint {
        let socket = dir.join("tailscaled.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            for (expect, status, body) in answers {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut seen = Vec::new();
                let mut buffer = [0u8; 4096];
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buffer).await.unwrap();
                    seen.extend_from_slice(&buffer[..n]);
                }
                let text = String::from_utf8_lossy(&seen);
                assert!(text.starts_with(&format!("GET {expect}")), "{text}");
                assert!(
                    text.to_ascii_lowercase()
                        .contains("host: local-tailscaled.sock")
                );
                let head = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                stream.write_all(head.as_bytes()).await.unwrap();
                stream.write_all(&body).await.unwrap();
            }
        });
        Endpoint::Socket(socket)
    }

    #[tokio::test]
    async fn the_client_reads_status_whois_and_a_stranger() {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = serve(
            dir.path(),
            vec![
                (
                    "/localapi/v0/status?peers=false",
                    200,
                    fixture("linux-status.json"),
                ),
                (
                    "/localapi/v0/whois?addr=100.64.0.4:7443",
                    200,
                    fixture("linux-whois.json"),
                ),
                (
                    "/localapi/v0/whois?addr=100.64.0.99:1",
                    404,
                    b"no match for IP:port".to_vec(),
                ),
            ],
        )
        .await;
        let api = LocalApi::new(endpoint);
        assert!(api.status(false).await.unwrap().identity().is_some());
        let who = api.whois("100.64.0.4:7443".parse().unwrap()).await.unwrap();
        assert_eq!(who.identity().node, "nMacosHost02CNTRL");
        let stranger = api
            .whois("100.64.0.99:1".parse().unwrap())
            .await
            .unwrap_err();
        assert!(stranger.is_no_match(), "{stranger}");
        let gone = LocalApi::new(Endpoint::Socket(dir.path().join("none.sock")));
        assert!(matches!(
            gone.status(false).await,
            Err(LocalApiError::Unreachable { .. })
        ));
    }

    #[test]
    fn health_warnings_normalizes_multiline_and_blank_entries() {
        let status: Status = serde_json::from_value(serde_json::json!({
            "BackendState": "Running",
            "Health": [
                "  Tailscale failed to fetch\n  the DNS configuration:\r\n\tcheck network  ",
                "   \n\t  ",
                "DERP relay unreachable"
            ]
        }))
        .unwrap();
        assert_eq!(
            status.health_warnings(),
            vec![
                "Tailscale failed to fetch the DNS configuration: check network",
                "DERP relay unreachable",
            ]
        );
    }

    #[test]
    fn peer_protocol_detects_tailscale_v106_hybrid_pq_and_defaults_false_for_legacy() {
        let status: Status = serde_json::from_value(serde_json::json!({
            "BackendState": "Running",
            "Peer": {
                "nodekey:pq": {
                    "ID": "nPq01",
                    "DNSName": "pq.example.ts.net.",
                    "HostName": "pq",
                    "Online": true,
                    "Protocol": "wg-v1-ts-pqh-v1"
                },
                "nodekey:classic": {
                    "ID": "nClassic01",
                    "DNSName": "classic.example.ts.net.",
                    "HostName": "classic",
                    "Online": true,
                    "Protocol": "wg-v1"
                },
                "nodekey:legacy": {
                    "ID": "nLegacy01",
                    "DNSName": "legacy.example.ts.net.",
                    "HostName": "legacy",
                    "Online": true
                }
            }
        }))
        .unwrap();
        let peers = status.peer.expect("peers map");
        assert!(peers["nodekey:pq"].is_hybrid_pq());
        assert_eq!(
            peers["nodekey:pq"].protocol.as_deref(),
            Some("wg-v1-ts-pqh-v1")
        );
        assert!(!peers["nodekey:classic"].is_hybrid_pq());
        assert_eq!(peers["nodekey:classic"].protocol.as_deref(), Some("wg-v1"));
        assert!(!peers["nodekey:legacy"].is_hybrid_pq());
        assert_eq!(peers["nodekey:legacy"].protocol, None);
    }
}

#[cfg(test)]
#[path = "localapi_rotation_tests.rs"]
mod rotation_tests;
