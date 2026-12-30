//! Who is at the far end of a peer request, as the carrier that delivered it proves it.
//!
//! A carrier authenticates the connection once, at its boundary, and hands the routes a
//! [`PeerEvidence`]: Tailscale through the host's `tailscaled` `whois`, or another carrier
//! (such as `iroh:<endpoint_id>`) through its own handshake. Every peer route then
//! authenticates from that evidence alone through [`PeerRoutes::enrolled_with_evidence`],
//! which holds the standing, duplicate-claim quarantine and role rules in one place. A
//! header only claims a daemon ID; it is checked against the evidence and never trusted.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Extension;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::HeaderMap;
use axum::middleware::Next;
use axum::response::Response;
use serde_json::{Map, Value, json};
use sw_contract as wire;
use sw_kernel::{Code, EffectError};

use crate::capabilities::{peers_now, submit_quarantine};
use crate::client::CLAIM_HEADER;
use crate::localapi::WhoIs;
use crate::peers::{self, Peer, PeerIdentity, Role, Session, reason};
use crate::{Federation, PeerError, PeerRoutes};

/// A refusal with the members its detail carries, as the peer routes answer it.
pub(crate) type Refused = (EffectError, Map<String, Value>);

/// The carrier-authenticated identity of a peer connection.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerEvidence {
    /// Authenticated via the host's Tailscale `LocalApi::whois` at the listener/carrier layer.
    Tailscale {
        remote_addr: SocketAddr,
        whois: WhoIs,
    },
    /// Extensible carrier-authenticated peer identity (e.g. future `iroh:<endpoint_id>`).
    Carrier {
        scheme: String,
        node_id: String,
        login: Option<String>,
        tags: Vec<String>,
        host: String,
        remote_addr: Option<SocketAddr>,
    },
}

impl PeerEvidence {
    /// The identity the evidence proves. A Tailscale node keeps its bare stable ID, as the
    /// rows enrolled before carriers were named hold it; another carrier's node is namespaced
    /// by its scheme, so it never matches a Tailscale node of the same ID.
    pub fn identity(&self) -> PeerIdentity {
        match self {
            Self::Tailscale { whois, .. } => whois.identity(),
            Self::Carrier {
                scheme,
                node_id,
                login,
                tags,
                host,
                ..
            } => {
                let prefix = format!("{scheme}:");
                PeerIdentity {
                    node: if node_id.starts_with(&prefix) {
                        node_id.clone()
                    } else {
                        format!("{prefix}{node_id}")
                    },
                    login: login.clone(),
                    tags: tags.clone(),
                    host: host.clone(),
                }
            }
        }
    }

    /// The address the connection came from, when the carrier has one.
    pub fn remote_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Tailscale { remote_addr, .. } => Some(*remote_addr),
            Self::Carrier { remote_addr, .. } => *remote_addr,
        }
    }

    /// The login of the person who owns the calling node: none for a tagged node.
    pub fn caller_login(&self) -> Option<String> {
        self.identity().login
    }

    /// The carrier's scheme: `tailscale`, or the carrier's own.
    pub fn scheme(&self) -> &str {
        match self {
            Self::Tailscale { .. } => "tailscale",
            Self::Carrier { scheme, .. } => scheme,
        }
    }

    /// The Tailscale evidence of the connection from `remote`, from the host's `tailscaled`.
    pub async fn resolve_tailscale(
        federation: &Federation,
        remote: SocketAddr,
    ) -> Result<Self, EffectError> {
        let whois = federation.node()?.api.whois(remote).await.map_err(|e| {
            peers::failed(
                Code::DecisionDenied,
                reason::SW_PEER_IDENTITY,
                format!("the connection from {remote} has no Tailscale identity: {e}"),
            )
        })?;
        Ok(Self::Tailscale {
            remote_addr: remote,
            whois,
        })
    }
}

tokio::task_local! {
    static PEER_EVIDENCE: PeerEvidence;
}

/// The evidence the carrier middleware resolved for the request being answered.
pub(crate) fn current_peer_evidence() -> Option<PeerEvidence> {
    PEER_EVIDENCE.try_with(Clone::clone).ok()
}

/// Carrier-specific hook that resolves an incoming HTTP request's authenticated
/// [`PeerEvidence`] once at the carrier boundary.
pub trait EvidenceResolver: Send + Sync + std::fmt::Debug {
    fn resolve<'a>(
        &'a self,
        request: &'a Request,
    ) -> sw_kernel::EffectFuture<'a, Option<PeerEvidence>>;
}

/// Default Tailscale carrier [`EvidenceResolver`] backed by `LocalApi::whois`.
#[derive(Debug)]
pub struct TailscaleEvidenceResolver(pub Arc<Federation>);

impl EvidenceResolver for TailscaleEvidenceResolver {
    fn resolve<'a>(
        &'a self,
        request: &'a Request,
    ) -> sw_kernel::EffectFuture<'a, Option<PeerEvidence>> {
        let remote = request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0);
        Box::pin(async move {
            let (remote, node) = (remote?, self.0.node().ok()?);
            let whois = node.api.whois(remote).await.ok()?;
            Some(PeerEvidence::Tailscale {
                remote_addr: remote,
                whois,
            })
        })
    }
}

/// Unified carrier evidence middleware: keeps any pre-injected [`PeerEvidence`] extension
/// as-is; otherwise resolves it once through `resolver` and scopes it to the request task.
pub async fn with_carrier_evidence(
    State(resolver): State<Arc<dyn EvidenceResolver>>,
    mut request: Request,
    next: Next,
) -> Response {
    if let Some(evidence) = request.extensions().get::<PeerEvidence>().cloned() {
        return PEER_EVIDENCE.scope(evidence, next.run(request)).await;
    }
    if let Some(evidence) = resolver.resolve(&request).await {
        request.extensions_mut().insert(evidence.clone());
        return PEER_EVIDENCE.scope(evidence, next.run(request)).await;
    }
    next.run(request).await
}

/// The evidence of a request: the extension a handler extracted, else the carrier
/// middleware's, else (for a caller that mounted no carrier middleware) `remote`'s `whois`.
pub(crate) async fn evidence_for_request(
    federation: &Federation,
    ext: Option<PeerEvidence>,
    remote: SocketAddr,
) -> Result<PeerEvidence, EffectError> {
    match ext.or_else(current_peer_evidence) {
        Some(evidence) => Ok(evidence),
        None => PeerEvidence::resolve_tailscale(federation, remote).await,
    }
}

/// The daemon ID a request claims in its `Sw-Daemon` header.
pub(crate) fn claimed_header(headers: &HeaderMap) -> Option<wire::DaemonId> {
    headers
        .get(CLAIM_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| serde_json::from_value(Value::String(v.to_owned())).ok())
}

pub(crate) fn missing_claim() -> EffectError {
    peers::failed(
        Code::DecisionDenied,
        reason::SW_PEER_UNKNOWN,
        "a peer route names the daemon the caller is in Sw-Daemon",
    )
}

/// The enrolled peer a hand-written route's caller is, with the evidence it was proved by.
pub(crate) async fn authenticate(
    fed: &Arc<Federation>,
    ext: Option<Extension<PeerEvidence>>,
    remote: SocketAddr,
    headers: &HeaderMap,
    role: Option<Role>,
) -> Result<(Peer, PeerEvidence), EffectError> {
    let claimed = claimed_header(headers).ok_or_else(missing_claim)?;
    let evidence = evidence_for_request(fed, ext.map(|Extension(e)| e), remote).await?;
    let peer = PeerRoutes::new(fed.clone())
        .enrolled_with_evidence(&evidence, Some(&claimed), role)
        .await
        .map_err(|(e, _)| e)?;
    Ok((peer, evidence))
}

/// The session of `identity` claiming `claimed`: a duplicate claim is quarantined, as only
/// the claimant's row, and refused with its identity block; a revoked peer is refused.
async fn checked_session(
    federation: &Federation,
    identity: &PeerIdentity,
    claimed: &str,
) -> Result<Session, Refused> {
    let plain = |e: EffectError| (e, Map::new());
    let peers = peers_now(federation).await.map_err(plain)?;
    match peers::session(&peers, identity, Some(claimed), federation.now()) {
        Session::Duplicate {
            quarantine,
            refusal,
        } => {
            submit_quarantine(federation, &quarantine, identity).await;
            let mut extra = Map::new();
            extra.insert("identity".into(), json!(quarantine));
            Err((refusal, extra))
        }
        Session::Revoked(refusal) => Err(plain(refusal)),
        other => Ok(other),
    }
}

impl PeerRoutes {
    /// The enrolled peer `evidence` proves, claiming `claimed`, with `role` when one is
    /// named. It asks no carrier anything: the evidence is the identity.
    pub async fn enrolled_with_evidence(
        &self,
        evidence: &PeerEvidence,
        claimed: Option<&wire::DaemonId>,
        role: Option<Role>,
    ) -> Result<Peer, (EffectError, Map<String, Value>)> {
        let claimed = claimed.ok_or_else(|| (missing_claim(), Map::new()))?;
        let session = checked_session(&self.federation, &evidence.identity(), claimed).await?;
        let refuse = |why, message: String| {
            (
                peers::failed(Code::DecisionDenied, why, message),
                Map::new(),
            )
        };
        match session {
            Session::Peer(peer) => match role {
                Some(r) if !peer.roles.contains(&r) => Err(refuse(
                    reason::SW_PEER_ROLE,
                    format!(
                        "{} is enrolled here without the {} role, so this daemon does not answer it there; enrol it again with --role {}",
                        peer.daemon,
                        r.as_str(),
                        r.as_str(),
                    ),
                )),
                _ => Ok(*peer),
            },
            _ => Err(refuse(
                reason::SW_PEER_UNKNOWN,
                format!(
                    "{} is not enrolled here; enrol it with sw daemon enroll --peer",
                    **claimed
                ),
            )),
        }
    }

    /// What a hello's claim stands as: a duplicate or revoked claim is refused, an enrolled
    /// peer is heard from, and any other caller is answered.
    pub(crate) async fn hello_session(
        &self,
        evidence: &PeerEvidence,
        claimed: &wire::DaemonId,
    ) -> Result<(), Refused> {
        let federation = &self.federation;
        if let Session::Peer(peer) =
            checked_session(federation, &evidence.identity(), claimed).await?
        {
            federation.links.heard_from(&peer.daemon, federation.now());
        }
        Ok(())
    }
}

/// A hello that failed, as an enrolment's refusal.
pub(crate) fn hello_failed(error: PeerError) -> EffectError {
    let message = error.to_string();
    match error {
        PeerError::Address(_) | PeerError::NotANode { .. } => {
            peers::failed(Code::Failed, reason::SW_PEER_ADDRESS, message)
        }
        PeerError::Unreachable { .. } => EffectError {
            retryable: true,
            ..peers::failed(
                Code::AuthorityUnavailable,
                reason::SW_PEER_HELLO,
                format!("{message}; check that its swd runs with --tailnet"),
            )
        },
        PeerError::Timeout { .. } => peers::failed(
            Code::Timeout,
            reason::SW_PEER_HELLO_TIMEOUT,
            format!(
                "{message}, which covers the issuance of its tailnet certificate on a first HTTPS answer; check that its swd runs with --tailnet and try again"
            ),
        ),
        PeerError::Refused {
            code, reason: why, ..
        } => peers::failed(
            serde_json::from_value(Value::String(code)).unwrap_or(Code::Failed),
            sw_kernel::Reason::read(if why.is_empty() {
                reason::SW_PEER_HELLO.as_str().to_owned()
            } else {
                why
            }),
            message,
        ),
        PeerError::Decode { .. } | PeerError::Expired { .. } => {
            peers::failed(Code::Failed, reason::SW_PEER_HELLO, message)
        }
        PeerError::Identity { .. } => {
            peers::failed(Code::Failed, reason::SW_PEER_IDENTITY, message)
        }
    }
}

#[cfg(test)]
mod tests {
    mod network_setup;

    use std::collections::BTreeMap;

    use axum::http::StatusCode;
    use jiff::Timestamp;
    use sw_core::{Clock, Composer, DriverConfig, Open, driver};
    use sw_kernel::policy::{Layer, Policy, Saved};
    use sw_kernel::{DaemonId, FoldSpec, KernelConfig, RngIds};

    use super::*;
    use crate::listener::Listener;
    use crate::peers::Standing;

    #[derive(Debug)]
    struct FixedClock(Timestamp);

    impl Clock for FixedClock {
        fn now(&self) -> Timestamp {
            self.0
        }

        fn sleep(
            &self,
            _for_duration: jiff::SignedDuration,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
            Box::pin(std::future::ready(()))
        }
    }

    fn allow_all() -> Policy {
        let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
        let evaluator = FoldSpec {
            view: "eval".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .unwrap();
        Policy {
            layers: vec![Layer::parse("test", yaml).unwrap()],
            ceilings: BTreeMap::new(),
            saved: Saved::new("test", Vec::new()).unwrap(),
            evaluator,
        }
    }

    const ADDR: &str = "100.64.0.7:41641";

    fn ts() -> Timestamp {
        "2026-12-07T09:00:00Z".parse().unwrap()
    }

    fn daemon_id(n: u128) -> String {
        DaemonId::from_parts(ts(), n).to_string()
    }

    fn claim(n: u128) -> wire::DaemonId {
        serde_json::from_value(Value::String(daemon_id(n))).unwrap()
    }

    fn row(n: u128, node: &str, roles: &[&str], revoked: bool) -> Peer {
        let mut row = json!({
            "daemon": daemon_id(n), "epoch": 1, "node": node, "roles": roles,
            "login": "person@example.com", "enrolled_at": "2026-12-07T08:00:00Z"
        });
        if revoked {
            row["revoked_at"] = json!("2026-12-07T08:30:00Z");
        }
        serde_json::from_value(row).unwrap()
    }

    fn tailscale(node: &str) -> PeerEvidence {
        PeerEvidence::Tailscale {
            remote_addr: ADDR.parse().unwrap(),
            whois: serde_json::from_value(json!({
                "Node": {"StableID": node, "Name": "b.example.ts.net."},
                "UserProfile": {"LoginName": "person@example.com"}
            }))
            .unwrap(),
        }
    }

    fn iroh(node: &str) -> PeerEvidence {
        PeerEvidence::Carrier {
            scheme: "iroh".into(),
            node_id: node.into(),
            login: Some("person@example.com".into()),
            tags: Vec::new(),
            host: "b-iroh".into(),
            remote_addr: None,
        }
    }

    /// A federation over an open daemon with no tailnet node, so no LocalAPI and no
    /// `whois`, whose `peers` View reads `peers`: B holds `nB` with the authority role, C
    /// holds `iroh:abc`, R is revoked.
    struct World {
        fed: Arc<Federation>,
        daemon: sw_core::Daemon,
        thread: Option<std::thread::JoinHandle<sw_core::Exit>>,
        _dir: tempfile::TempDir,
    }

    impl World {
        async fn open() -> Self {
            let world = Self::empty(77).await;
            world.seed();
            world
        }

        async fn empty(seed: u64) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let mut composer = Composer::new();
            composer.adapter("test");
            let fed = Arc::new(Federation::new(
                composer.daemon(),
                None,
                Listener::off(),
                None,
                Vec::new(),
            ));
            let comp = composer.compose(1).unwrap();
            let started = driver::open(
                &comp,
                Open {
                    path: &dir.path().join("fed.db"),
                    policy: allow_all(),
                    kernel: KernelConfig::default(),
                    ids: Box::new(RngIds::seeded(seed)),
                    clock: Arc::new(FixedClock(ts())),
                    runtime: tokio::runtime::Handle::current(),
                    driver: DriverConfig::default(),
                },
            )
            .unwrap();
            let world = Self {
                fed,
                daemon: started.daemon.clone(),
                thread: Some(started.thread),
                _dir: dir,
            };
            // A View read goes through the driver after its startup records, so the
            // cursor the seeded rows are cached at stays the newest.
            let _ = peers_now(&world.fed).await;
            world
                .fed
                .store_peers(world.daemon.feed().newest(), Vec::new());
            world
        }

        fn seed(&self) {
            self.fed.store_peers(
                self.daemon.feed().newest(),
                vec![
                    row(2, "nB", &["authority"], false),
                    row(3, "iroh:abc", &["catalogue"], false),
                    row(4, "nR", &["authority"], true),
                ],
            );
        }

        fn routes(&self) -> PeerRoutes {
            PeerRoutes::new(self.fed.clone())
        }
    }

    impl Drop for World {
        fn drop(&mut self) {
            self.daemon.stop();
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    #[test]
    fn evidence_names_its_carrier_and_identity() {
        let ts_evidence = tailscale("nB");
        assert_eq!(ts_evidence.scheme(), "tailscale");
        assert_eq!(ts_evidence.identity().node, "nB");
        assert_eq!(ts_evidence.identity().named(), "tailscale:nB");
        assert_eq!(ts_evidence.remote_addr(), Some(ADDR.parse().unwrap()));
        assert_eq!(
            ts_evidence.caller_login().as_deref(),
            Some("person@example.com")
        );
        let carrier = iroh("abc");
        assert_eq!(carrier.scheme(), "iroh");
        assert_eq!(carrier.identity().node, "iroh:abc");
        assert_eq!(iroh("iroh:abc").identity().node, "iroh:abc");
        assert_eq!(iroh("tailscale:nB").identity().node, "iroh:tailscale:nB");
        assert_eq!(carrier.remote_addr(), None);
        assert_eq!(carrier.identity().host, "b-iroh");
        assert_eq!(
            carrier.caller_login().as_deref(),
            Some("person@example.com")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enrolled_with_evidence_holds_standing_role_and_duplicate_rules() {
        let world = World::open().await;
        let routes = world.routes();
        let reason_of = |r: Result<Peer, Refused>| r.unwrap_err().0.reason;

        // Tailscale evidence of the holder, with and without the role the route needs.
        let ok = routes
            .enrolled_with_evidence(&tailscale("nB"), Some(&claim(2)), Some(Role::Authority))
            .await
            .unwrap();
        assert_eq!(ok.daemon, daemon_id(2));
        assert_eq!(
            reason_of(
                routes
                    .enrolled_with_evidence(
                        &tailscale("nB"),
                        Some(&claim(2)),
                        Some(Role::Catalogue)
                    )
                    .await
            ),
            reason::SW_PEER_ROLE
        );
        // A namespaced Tailscale node is the legacy bare row's node.
        let carrier_ts = PeerEvidence::Carrier {
            scheme: "tailscale".into(),
            node_id: "nB".into(),
            login: None,
            tags: Vec::new(),
            host: String::new(),
            remote_addr: None,
        };
        assert!(
            routes
                .enrolled_with_evidence(&carrier_ts, Some(&claim(2)), None)
                .await
                .is_ok()
        );

        // Carrier evidence of an iroh endpoint enrolled as such.
        let c = routes
            .enrolled_with_evidence(&iroh("abc"), Some(&claim(3)), Some(Role::Catalogue))
            .await
            .unwrap();
        assert_eq!(c.node, "iroh:abc");
        assert_eq!(
            reason_of(
                routes
                    .enrolled_with_evidence(&iroh("abc"), Some(&claim(3)), Some(Role::Authority))
                    .await
            ),
            reason::SW_PEER_ROLE
        );

        // Revoked, unenrolled and unclaimed callers are refused.
        assert_eq!(
            reason_of(
                routes
                    .enrolled_with_evidence(&tailscale("nR"), Some(&claim(4)), None)
                    .await
            ),
            reason::SW_PEER_REVOKED
        );
        assert_eq!(
            reason_of(
                routes
                    .enrolled_with_evidence(&tailscale("nZ"), Some(&claim(9)), None)
                    .await
            ),
            reason::SW_PEER_UNKNOWN
        );
        assert_eq!(
            reason_of(
                routes
                    .enrolled_with_evidence(&tailscale("nB"), None, None)
                    .await
            ),
            reason::SW_PEER_UNKNOWN
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cross_carrier_claim_is_a_duplicate_and_the_holder_is_kept() {
        let world = World::open().await;
        let routes = world.routes();
        // iroh:nB is not tailscale:nB, so its claim of B is a duplicate.
        let (refusal, extra) = routes
            .enrolled_with_evidence(&iroh("nB"), Some(&claim(2)), None)
            .await
            .unwrap_err();
        assert_eq!(refusal.reason, reason::SW_IDENTITY_DUPLICATE);
        assert_eq!(extra["identity"]["presented"], "iroh:nB");
        assert_eq!(extra["identity"]["held_by"], "tailscale:nB");
        assert_eq!(extra["identity"]["claimed"], daemon_id(2));
        // A Tailscale node claiming the iroh holder's ID is a duplicate too.
        let (refusal, extra) = routes
            .enrolled_with_evidence(&tailscale("abc"), Some(&claim(3)), None)
            .await
            .unwrap_err();
        assert_eq!(refusal.reason, reason::SW_IDENTITY_DUPLICATE);
        assert_eq!(extra["identity"]["presented"], "tailscale:abc");
        assert_eq!(extra["identity"]["held_by"], "iroh:abc");
        // The holders keep their standing and still authenticate.
        world.seed();
        let peers = peers_now(&world.fed).await.unwrap();
        let (standing, held) = peers::standing(&peers, &daemon_id(2));
        assert_eq!(standing, Standing::Enrolled);
        assert_eq!(held.map(|p| p.node.as_str()), Some("nB"));
        assert!(
            routes
                .enrolled_with_evidence(&tailscale("nB"), Some(&claim(2)), None)
                .await
                .is_ok()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn evidence_for_request_prefers_the_extension_then_the_task_local() {
        let world = World::open().await;
        let remote: SocketAddr = ADDR.parse().unwrap();
        let from_ext = evidence_for_request(&world.fed, Some(iroh("abc")), remote)
            .await
            .unwrap();
        assert_eq!(from_ext, iroh("abc"));
        let scoped = PEER_EVIDENCE
            .scope(tailscale("nB"), async {
                evidence_for_request(&world.fed, None, remote).await
            })
            .await
            .unwrap();
        assert_eq!(scoped, tailscale("nB"));
        // With no carrier evidence and no tailnet node, the request fails closed.
        assert!(
            evidence_for_request(&world.fed, None, remote)
                .await
                .is_err()
        );
        assert!(current_peer_evidence().is_none());
    }

    /// The peer routes behind the carrier middleware, with `evidence`, when given, attached
    /// by an outer carrier layer, served over plain HTTP on loopback.
    async fn serve(world: &World, evidence: Option<PeerEvidence>) -> String {
        let mut app = crate::carrier::peer_app(world.fed.clone());
        if let Some(evidence) = evidence {
            app = app.layer(axum::middleware::from_fn(
                move |mut request: Request, next: Next| {
                    request.extensions_mut().insert(evidence.clone());
                    next.run(request)
                },
            ));
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        base
    }

    async fn call(base: &str, method: reqwest::Method, path: &str, claimed: u128) -> (u16, Value) {
        let response = reqwest::Client::new()
            .request(method, format!("{base}{path}"))
            .header(CLAIM_HEADER, daemon_id(claimed))
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let bytes = response.bytes().await.unwrap_or_default();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, body)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn routes_authenticate_from_carrier_evidence_without_any_local_api() {
        let world = World::open().await;
        let get = reqwest::Method::GET;
        let post = reqwest::Method::POST;

        // Tailscale evidence of B: the generated route and the hand-written ones answer.
        let base = serve(&world, Some(tailscale("nB"))).await;
        let (status, _) = call(&base, post.clone(), "/v1/peers/changed", 2).await;
        assert_eq!(status, StatusCode::NO_CONTENT.as_u16());
        let (status, body) = call(&base, get.clone(), "/v1/peers/seat/status", 2).await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED.as_u16(), "{body}");
        assert_eq!(body["error"]["reason"], "SW_DEVICE_SEAT_UNSUPPORTED");
        // Screen replacement without a backend answers the clean `SW_UNSUPPORTED` fallback.
        let response = reqwest::Client::new()
            .post(format!("{base}/v1/peers/seat/screen/replace"))
            .header(CLAIM_HEADER, daemon_id(2))
            .header("content-type", "application/json")
            .body(r#"{"session_id":"screen-1"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 501);
        let bytes = response.bytes().await.unwrap_or_default();
        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        assert_eq!(
            body["error"]["reason"],
            crate::seat::SW_UNSUPPORTED,
            "{body}"
        );
        let lifecycle_body = serde_json::json!({
            "daemon_id": daemon_id(2),
            "epoch": 1,
            "sequence": 1,
            "status": "active",
            "at": "2026-11-08T10:00:00Z"
        })
        .to_string();
        let response = reqwest::Client::new()
            .post(format!("{base}/v1/peers/lifecycle"))
            .header(CLAIM_HEADER, daemon_id(2))
            .header("content-type", "application/json")
            .body(lifecycle_body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), StatusCode::OK.as_u16());

        // An iroh carrier's evidence of C: enrolled, but without the authority role.
        let base = serve(&world, Some(iroh("abc"))).await;
        let (status, body) = call(&base, post.clone(), "/v1/peers/changed", 3).await;
        assert_eq!(body["error"]["reason"], "SW_PEER_ROLE", "{status} {body}");
        let (status, body) = call(&base, get.clone(), "/v1/peers/seat/status", 3).await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED.as_u16(), "{body}");

        // An iroh endpoint presenting B's ID is quarantined as a duplicate.
        let base = serve(&world, Some(iroh("nB"))).await;
        let (status, body) = call(&base, post.clone(), "/v1/peers/changed", 2).await;
        assert_eq!(status, StatusCode::CONFLICT.as_u16(), "{body}");
        assert_eq!(body["error"]["reason"], "SW_IDENTITY_DUPLICATE");
        let (_, body) = call(&base, get.clone(), "/v1/peers/seat/status", 2).await;
        assert_eq!(body["error"]["reason"], "SW_IDENTITY_DUPLICATE");

        // No carrier evidence and no tailnet node: every authenticated route fails closed.
        world.seed();
        let base = serve(&world, None).await;
        let (status, body) = call(&base, post, "/v1/peers/changed", 2).await;
        assert_ne!(status, StatusCode::NO_CONTENT.as_u16());
        assert_eq!(body["error"]["reason"], "SW_TAILNET_NOT_JOINED", "{body}");
        let (status, _) = call(&base, get.clone(), "/v1/peers/seat/status", 2).await;
        assert_ne!(status, StatusCode::NOT_IMPLEMENTED.as_u16());
        let response = reqwest::Client::new()
            .post(format!("{base}/v1/peers/lifecycle"))
            .header(CLAIM_HEADER, daemon_id(2))
            .header("content-type", "application/json")
            .body(lifecycle_body)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let bytes = response.bytes().await.unwrap_or_default();
        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        assert_ne!(status, StatusCode::OK.as_u16());
        assert_eq!(body["error"]["reason"], "SW_TAILNET_NOT_JOINED", "{body}");
    }
}
