//! The peer client: one daemon reading another's `GET /v1/peers/hello` over the tailnet,
//! and learning who answered from its own host's `tailscaled`, never from the answer.
//!
//! - A name resolves through the LocalAPI's status, this node's and its peers', so a peer is
//!   only ever reached at an address the tailnet gives its node, and never on loopback by
//!   accident. A bare name, such as `host-mac`, is completed with this node's
//!   MagicDNS suffix, since the peer's certificate names only its full name, and a name
//!   with no port takes this daemon's own `fleet.port`.
//! - The connection is HTTPS through `reqwest` with `rustls`, verified against the system's
//!   roots (the tailnet's certificates are public), plus any roots the composition root
//!   adds, as the harness adds its fake tailnet's.
//! - The identity of the node that answered is `whois` of the connection's remote address.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use sw_contract as wire;

use crate::localapi::{LocalApi, LocalApiError};
use crate::peers::PeerIdentity;

/// The header a caller names the daemon ID it claims in.
pub const CLAIM_HEADER: &str = "Sw-Daemon";

/// An enrolment's hello limit: a node's first HTTPS answer waits for its certificate to be
/// issued, which took tens of seconds live for the Go daemon.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(90);
/// A heartbeat greeting's limit.
pub const GREETING_TIMEOUT: Duration = Duration::from_secs(10);
/// A replication page's or snapshot page's limit.
pub const REPLICATION_TIMEOUT: Duration = Duration::from_secs(30);
/// Warm HTTP/1.1 sockets retained per peer host so concurrent seat offers and background
/// heartbeats/status polls avoid cold TCP + TLS 1.3 handshakes.
const POOL_MAX_IDLE_PER_HOST: usize = 4;
/// Idle lifetime for pooled peer HTTP/1.1 sockets (reqwest TCP keepalive probes at 15 s).
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Why a peer could not be read.
#[derive(Debug, thiserror::Error)]
pub enum PeerError {
    #[error("{0}")]
    Address(String),
    #[error("{address} is not a node of this tailnet")]
    NotANode { address: String },
    #[error("{address} did not answer: {message}")]
    Unreachable { address: String, message: String },
    #[error("{address} did not answer within {limit:?}")]
    Timeout { address: String, limit: Duration },
    #[error("{address} refused it with {status}: {message}")]
    Refused {
        address: String,
        status: u16,
        code: String,
        reason: String,
        message: String,
    },
    #[error("{address}'s answer does not read: {message}")]
    Decode { address: String, message: String },
    /// 410: the cursor or the snapshot asked for is outside what the authority holds.
    #[error("{address} holds no longer what was asked: {message}")]
    Expired {
        address: String,
        reason: String,
        message: String,
    },
    #[error("who answered at {address} is not known: {source}")]
    Identity {
        address: String,
        #[source]
        source: LocalApiError,
    },
}

/// What a hello read: the claim, the identity of the node that answered, and where.
#[derive(Debug, Clone)]
pub struct Hello {
    pub claim: wire::PeerClaim,
    pub identity: PeerIdentity,
    pub remote: SocketAddr,
    pub node_role: crate::hrw::NodeRole,
    pub account_scopes: Vec<String>,
    pub hlc: Option<crate::hlc::Hlc>,
    pub v2: crate::peer_claim::PeerClaimV2,
    /// Whether the peer said a pre-sleep goodbye this epoch (absent from N-1 peers).
    pub draining: bool,
}

impl Hello {
    /// Additive HRW/HLC metadata carried by this hello response.
    pub fn meta(&self) -> crate::wire::PeerHelloMeta {
        crate::wire::PeerHelloMeta {
            node_role: self.node_role,
            account_scopes: self.account_scopes.clone(),
            hlc: self.hlc.clone(),
            draining: self.draining,
        }
    }
}

/// A name the tailnet has no node for, as the resolver refuses it.
#[derive(Debug, thiserror::Error)]
#[error("{0} is not a node of this tailnet")]
pub(crate) struct NoNode(String);

/// Resolves a tailnet name through the host's `tailscaled`.
#[derive(Debug, Clone)]
struct Tailnet {
    api: LocalApi,
}

impl reqwest::dns::Resolve for Tailnet {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let api = self.api.clone();
        let name = name.as_str().to_owned();
        Box::pin(async move {
            let status = api.status(true).await?;
            let found: Vec<SocketAddr> = status
                .resolve(&name)
                .into_iter()
                .map(|ip| SocketAddr::new(ip, 0))
                .collect();
            if found.is_empty() {
                return Err(Box::new(NoNode(name)) as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(found.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// The peer client.
#[derive(Debug, Clone)]
pub struct PeerClient {
    pub(crate) api: LocalApi,
    pub(crate) http: reqwest::Client,
    pub(crate) http_upgrade: reqwest::Client,
    port: u16,
}

impl PeerClient {
    /// A client over `api`, completing a name without a port with `port`, and trusting
    /// `roots` beside the system's, PEM certificates.
    pub fn new(api: LocalApi, port: u16, roots: &[u8]) -> Result<Self, PeerError> {
        let bad = |e: reqwest::Error| PeerError::Address(format!("the peer client: {e}"));
        let build = |http1_only: bool| -> Result<reqwest::Client, PeerError> {
            let mut builder = reqwest::Client::builder()
                .https_only(true)
                .min_tls_version(reqwest::tls::Version::TLS_1_3)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(10))
                .tcp_keepalive(Duration::from_secs(15))
                .pool_max_idle_per_host(if http1_only {
                    1
                } else {
                    POOL_MAX_IDLE_PER_HOST
                })
                .pool_idle_timeout(POOL_IDLE_TIMEOUT)
                .dns_resolver(Arc::new(Tailnet { api: api.clone() }));
            if http1_only {
                builder = builder.http1_only();
            }
            if !roots.is_empty() {
                builder = builder
                    .tls_certs_merge(reqwest::Certificate::from_pem_bundle(roots).map_err(bad)?);
            }
            builder.build().map_err(bad)
        };
        let http = build(false)?;
        let http_upgrade = build(true)?;
        Ok(Self {
            api,
            http,
            http_upgrade,
            port,
        })
    }

    /// The URL of `address`'s hello.
    pub async fn url(&self, address: &str) -> Result<String, PeerError> {
        Ok(format!("{}/v1/peers/hello", self.base(address).await?))
    }

    /// The base URL of `address`'s listener: a tailnet name, completed with this node's
    /// suffix when bare and with this daemon's port when it names none. An IP address,
    /// loopback and `localhost` are refused: the certificate names the node, and an endpoint
    /// never falls back to this machine.
    pub async fn base(&self, address: &str) -> Result<String, PeerError> {
        let address = address
            .trim_start_matches("https://")
            .trim_end_matches('/')
            .trim();
        let (host, port) = match address.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (
                host,
                port.parse::<u16>()
                    .map_err(|_| PeerError::Address(format!("{address:?} names no port")))?,
            ),
            _ => (address, self.port),
        };
        if host.is_empty()
            || host.eq_ignore_ascii_case("localhost")
            || host.parse::<IpAddr>().is_ok()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err(PeerError::Address(format!(
                "{address:?} is not a tailnet name: name the peer by its node's name, such as host-mac or host-mac.example.ts.net; endpoints never fall back to loopback"
            )));
        }
        let host = if host.contains('.') {
            host.to_owned()
        } else {
            let status = self
                .api
                .status(false)
                .await
                .map_err(|source| PeerError::Identity {
                    address: address.to_owned(),
                    source,
                })?;
            let suffix = status.magic_dns_suffix.trim_matches('.');
            if suffix.is_empty() {
                host.to_owned()
            } else {
                format!("{host}.{suffix}")
            }
        };
        Ok(format!("https://{host}:{port}"))
    }

    /// Reads the hello at `address` as the daemon `claim` within `limit`, and asks the
    /// host's `tailscaled` who answered.
    pub async fn hello(
        &self,
        address: &str,
        claim: Option<&str>,
        limit: Duration,
    ) -> Result<Hello, PeerError> {
        let answer = self.get(address, "/v1/peers/hello", claim, limit).await?;
        let claim: wire::PeerClaim = answer.decode()?;
        let meta: crate::wire::PeerHelloMeta = answer.decode().unwrap_or_default();
        let v2 = crate::peer_claim::from_wire_claim(&claim);
        let node_role = claim
            .node_role
            .map(crate::peer_claim::node_role_from_wire)
            .unwrap_or(meta.node_role);
        Ok(Hello {
            claim,
            identity: answer.identity,
            remote: answer.remote,
            node_role,
            account_scopes: meta.account_scopes,
            hlc: meta.hlc,
            v2,
            draining: meta.draining,
        })
    }

    /// Fetches a content-addressed blob by its canonical `sha256:<64-hex>` digest.
    pub async fn blob(
        &self,
        address: &str,
        claim: &str,
        digest: &str,
        limit: Duration,
    ) -> Result<Answer<Vec<u8>>, PeerError> {
        let path = format!("/v1/peers/blobs/{}", utf8_percent(digest));
        let answer = self.get(address, &path, Some(claim), limit).await?;
        Ok(Answer {
            body: answer.body,
            identity: answer.identity,
        })
    }

    /// Opens a content-addressed blob's 200 answer without reading its body, so the caller
    /// streams it with `chunk()` and holds no whole blob in memory. `limit` bounds the whole
    /// exchange, body included.
    pub async fn blob_stream(
        &self,
        address: &str,
        claim: &str,
        digest: &str,
        limit: Duration,
    ) -> Result<Answer<reqwest::Response>, PeerError> {
        let path = format!("/v1/peers/blobs/{}", utf8_percent(digest));
        let get = reqwest::Method::GET;
        let (_, body, _, identity) = self
            .open(get, address, &path, Some(claim), &[], None, limit, &[200])
            .await?;
        Ok(Answer { body, identity })
    }

    /// Reads the compact peer heartbeat metadata (including `node_role`, `account_scopes`,
    /// and `hlc`) from `address`.
    pub async fn heartbeat(
        &self,
        address: &str,
        claim: Option<&str>,
        limit: Duration,
    ) -> Result<Answer<crate::wire::PeerHeartbeat>, PeerError> {
        let answer = self
            .get(address, "/v1/peers/heartbeat", claim, limit)
            .await?;
        Ok(Answer {
            body: answer.decode()?,
            identity: answer.identity,
        })
    }

    /// Reads the compact `< 1 KB` CRDT [`crate::crdt::SyncDigest`] from `address`.
    pub async fn crdt_digest(
        &self,
        address: &str,
        claim: &str,
        limit: Duration,
    ) -> Result<Answer<crate::crdt::SyncDigest>, PeerError> {
        let answer = self
            .get(address, "/v1/peers/crdt/digest", Some(claim), limit)
            .await?;
        Ok(Answer {
            body: answer.decode()?,
            identity: answer.identity,
        })
    }

    /// Exchanges compact CRDT digests and delta-only payloads with `address`.
    pub async fn crdt_sync(
        &self,
        address: &str,
        claim: &str,
        request: &crate::wire::CrdtSyncRequest,
        limit: Duration,
    ) -> Result<Answer<crate::wire::CrdtSyncResponse>, PeerError> {
        let body = serde_json::to_vec(request).map_err(|e| PeerError::Decode {
            address: address.to_owned(),
            message: e.to_string(),
        })?;
        let answer = self
            .send(
                reqwest::Method::POST,
                address,
                "/v1/peers/crdt/sync",
                Some(claim),
                &[],
                Some(body),
                limit,
            )
            .await?;
        Ok(Answer {
            body: answer.decode()?,
            identity: answer.identity,
        })
    }

    /// One replication page: the entries after `after` within `bytes`. A cursor outside the
    /// authority's retained range is [`PeerError::Expired`].
    pub async fn page(
        &self,
        address: &str,
        claim: &str,
        after: u64,
        bytes: usize,
    ) -> Result<Answer<crate::wire::Page>, PeerError> {
        let path = format!("/v1/peers/replicate?after={after}&bytes={bytes}");
        let answer = self
            .get(address, &path, Some(claim), REPLICATION_TIMEOUT)
            .await?;
        Ok(Answer {
            body: answer.decode()?,
            identity: answer.identity,
        })
    }

    /// One page of a bounded snapshot: a new one at offset 0 when `seq` is none, else the
    /// page from `offset` of the snapshot at `seq`.
    pub async fn snapshot(
        &self,
        address: &str,
        claim: &str,
        seq: Option<u64>,
        offset: u64,
        bytes: usize,
    ) -> Result<Answer<crate::wire::SnapshotPage>, PeerError> {
        let mut path = format!("/v1/peers/snapshot?offset={offset}&bytes={bytes}");
        if let Some(seq) = seq {
            path.push_str(&format!("&seq={seq}"));
        }
        let answer = self
            .get(address, &path, Some(claim), REPLICATION_TIMEOUT)
            .await?;
        Ok(Answer {
            body: answer.decode()?,
            identity: answer.identity,
        })
    }

    /// One batch of `machine`'s raw output from the daemon that runs it: its frames, one
    /// JSON object per line.
    pub async fn output(
        &self,
        address: &str,
        claim: &str,
        machine: &str,
        query: &str,
        limit: Duration,
    ) -> Result<Answer<Vec<serde_json::Value>>, PeerError> {
        let path = format!("/v1/peers/output/{}?{query}", utf8_percent(machine));
        let answer = self.get(address, &path, Some(claim), limit).await?;
        let mut frames = Vec::new();
        for line in answer.body.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            frames.push(serde_json::from_slice(line).map_err(|e| PeerError::Decode {
                address: answer.url.clone(),
                message: e.to_string(),
            })?);
        }
        Ok(Answer {
            body: frames,
            identity: answer.identity,
        })
    }

    /// Tells the daemon at `address` that Operations it carried here appended entries.
    pub async fn changed(
        &self,
        address: &str,
        claim: &str,
        limit: Duration,
    ) -> Result<(), PeerError> {
        self.send(
            reqwest::Method::POST,
            address,
            "/v1/peers/changed",
            Some(claim),
            &[],
            None,
            limit,
        )
        .await
        .map(|_| ())
    }

    /// One GET of a peer route at `address` as the daemon `claim` within `limit`: the
    /// answer and who answered, which the host's `tailscaled` names. A refusal is
    /// [`PeerError::Refused`], and 410 [`PeerError::Expired`].
    async fn get(
        &self,
        address: &str,
        path: &str,
        claim: Option<&str>,
        limit: Duration,
    ) -> Result<Raw, PeerError> {
        self.send(reqwest::Method::GET, address, path, claim, &[], None, limit)
            .await
    }

    /// One request to a peer route, as [`PeerClient::get`] reads it; 200, 202 and 204 are
    /// answers.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn send(
        &self,
        method: reqwest::Method,
        address: &str,
        path: &str,
        claim: Option<&str>,
        headers: &[(&str, &str)],
        body: Option<Vec<u8>>,
        limit: Duration,
    ) -> Result<Raw, PeerError> {
        self.send_accepted(
            method,
            address,
            path,
            claim,
            headers,
            body,
            limit,
            &[200, 202, 204],
        )
        .await
    }

    /// One request to a peer route accepting `accepted` statuses, returning the verified
    /// `tailscaled` peer identity alongside the raw status and body.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn send_accepted(
        &self,
        method: reqwest::Method,
        address: &str,
        path: &str,
        claim: Option<&str>,
        headers: &[(&str, &str)],
        body: Option<Vec<u8>>,
        limit: Duration,
        accepted: &[u16],
    ) -> Result<Raw, PeerError> {
        let (url, response, remote, identity) = self
            .open(method, address, path, claim, headers, body, limit, accepted)
            .await?;
        let status = response.status().as_u16();
        let body = response.bytes().await.map_err(|e| PeerError::Unreachable {
            address: url.clone(),
            message: chain(&e),
        })?;
        Ok(Raw {
            url,
            status,
            body: body.to_vec(),
            identity,
            remote,
        })
    }

    /// Sends one request to a peer route and answers its URL, its response with the body
    /// unread, the connection's remote address and who answered, which the host's
    /// `tailscaled` names. A status outside `accepted` is refused as [`refusal`] reads it.
    #[allow(clippy::too_many_arguments)]
    async fn open(
        &self,
        method: reqwest::Method,
        address: &str,
        path: &str,
        claim: Option<&str>,
        headers: &[(&str, &str)],
        body: Option<Vec<u8>>,
        limit: Duration,
        accepted: &[u16],
    ) -> Result<(String, reqwest::Response, SocketAddr, PeerIdentity), PeerError> {
        let url = format!("{}{path}", self.base(address).await?);
        let mut request = self.http.request(method, &url).timeout(limit);
        if let Some(claim) = claim {
            request = request.header(CLAIM_HEADER, claim);
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        if let Some(body) = body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body);
        }
        let response = request.send().await.map_err(|e| {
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
        if !accepted.contains(&status) {
            let body = response.bytes().await.unwrap_or_default();
            return Err(refusal(url, status, &body));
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
        Ok((url, response, remote, identity))
    }
}

/// A refused answer's error: [`PeerError::Expired`] for 410, else [`PeerError::Refused`],
/// with the refusal's code, reason and message when its body is the wire's error.
fn refusal(address: String, status: u16, body: &[u8]) -> PeerError {
    let e = serde_json::from_slice::<wire::ErrorResponse>(body).ok();
    let code = e.as_ref().map(|e| e.error.code.to_string());
    let code = code.unwrap_or_default();
    let reason = e.as_ref().and_then(|e| e.error.reason.clone());
    let reason = reason.unwrap_or_default();
    let lossy = || String::from_utf8_lossy(body).into_owned();
    let message = e.map_or_else(lossy, |e| e.error.message);
    if status == 410 {
        return PeerError::Expired {
            address,
            reason,
            message,
        };
    }
    PeerError::Refused {
        address,
        status,
        code,
        reason,
        message,
    }
}

/// What a peer route answered, before it is read.
pub(crate) struct Raw {
    url: String,
    pub(crate) status: u16,
    body: Vec<u8>,
    pub(crate) identity: PeerIdentity,
    pub(crate) remote: SocketAddr,
}

/// What presenting an Intent answered: the authority's Operation, whether its key already
/// named it, and who answered.
#[derive(Debug, Clone)]
pub struct Submitted {
    pub operation: serde_json::Value,
    pub existing: bool,
    pub identity: PeerIdentity,
}

impl Raw {
    pub(crate) fn decode<T: serde::de::DeserializeOwned>(&self) -> Result<T, PeerError> {
        serde_json::from_slice(&self.body).map_err(|e| PeerError::Decode {
            address: self.url.clone(),
            message: e.to_string(),
        })
    }
}

/// A peer route's answer and the identity of the node that gave it.
#[derive(Debug, Clone)]
pub struct Answer<T> {
    pub body: T,
    pub identity: PeerIdentity,
}

/// A machine name as one path segment: anything but letters, digits, `-`, `.` and `_`
/// percent-encoded, so `fake/int-9313` stays one segment.
fn utf8_percent(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A query value, percent-encoded as [`utf8_percent`] does.
pub(crate) fn query_value(text: &str) -> String {
    utf8_percent(text)
}

/// Whether `T` is among `error`'s sources.
pub(crate) fn caused_by<T: std::error::Error + 'static>(
    error: &(dyn std::error::Error + 'static),
) -> bool {
    let mut next = Some(error);
    while let Some(cause) = next {
        if cause.downcast_ref::<T>().is_some() {
            return true;
        }
        next = cause.source();
    }
    false
}

/// An error and its sources as one line.
pub(crate) fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut next = error.source();
    while let Some(cause) = next {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        next = cause.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::localapi::Endpoint;

    fn client() -> PeerClient {
        PeerClient::new(
            LocalApi::new(Endpoint::Socket("/nonexistent/tailscaled.sock".into())),
            7443,
            &[],
        )
        .unwrap()
    }

    #[tokio::test]
    async fn a_peer_is_named_by_its_tailnet_name_never_loopback() {
        let c = client();
        assert_eq!(
            c.url("forge-b.example.ts.net").await.unwrap(),
            "https://forge-b.example.ts.net:7443/v1/peers/hello"
        );
        assert_eq!(
            c.url("https://forge-b.example.ts.net:9443/").await.unwrap(),
            "https://forge-b.example.ts.net:9443/v1/peers/hello"
        );
        for bad in [
            "localhost",
            "127.0.0.1",
            "127.0.0.1:7443",
            "100.64.0.4",
            "[::1]:7443",
            "a b",
            "x:y",
        ] {
            assert!(
                matches!(c.url(bad).await, Err(PeerError::Address(_))),
                "{bad}"
            );
        }
        // A bare name needs the node's suffix, which the LocalAPI gives.
        assert!(matches!(
            c.url("forge-b").await,
            Err(PeerError::Identity { .. })
        ));
    }

    #[test]
    fn peer_pool_retains_multiple_warm_sockets_across_idle_windows() {
        const { assert!(POOL_MAX_IDLE_PER_HOST >= 4) };
        const { assert!(POOL_IDLE_TIMEOUT.as_secs() >= 300) };
        let _ = client();
    }
}
