use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::extract::Request;
use axum::middleware::Next;
use serde_json::{Value, json};
use sw_core::{Clock, Composer, DriverConfig, Open, driver};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{DaemonId, FoldSpec, KernelConfig, RngIds};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::capabilities::peers_now;
use crate::listener::Listener;
use crate::peers::{Peer, reason};

fn ts() -> Timestamp {
    "2026-12-08T09:00:00Z".parse().unwrap()
}

/// A clock that advances one second on every read.
fn ticking() -> Now {
    let tick = Arc::new(AtomicI64::new(0));
    Arc::new(move || {
        let n = tick.fetch_add(1, Ordering::SeqCst);
        ts().checked_add(jiff::SignedDuration::from_secs(n))
            .unwrap()
    })
}

fn ctx(name: &str) -> ContextId {
    name.parse().unwrap()
}

fn request(key: &str, contexts: &[&str]) -> EnrollClientDeviceRequest {
    EnrollClientDeviceRequest {
        device_id: None,
        device_key: key.into(),
        principal: Some(Principal::Person("person@example.com".into())),
        login_or_owner_grant: "person@example.com".into(),
        allowed_contexts: contexts.iter().map(|c| ctx(c)).collect(),
        device_label: "Phone".into(),
    }
}

#[test]
fn the_store_sits_beside_the_daemons_and_apart_from_the_replicas() {
    let store = Path::new("/state/swd.db");
    assert_eq!(
        path_beside(store),
        Path::new("/state/swd.client-devices.db")
    );
    assert_ne!(path_beside(store), crate::store::path_beside(store));
}

#[test]
fn enrolments_and_revocations_persist_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = path_beside(&dir.path().join("swd.db"));
    let enrolled = {
        let store = ClientDeviceStore::open(&path, ticking()).unwrap();
        let device = store
            .enroll(request("tailscale:nPhone", &["work"]))
            .unwrap();
        assert!(device.device_id.starts_with("cdv_"));
        assert!(device.is_active());
        assert!(device.allows_context(&ctx("work")));
        assert!(!device.allows_context(&ctx("personal")));
        // Enrolling the same record again is a no-op.
        assert_eq!(
            store
                .enroll(request("tailscale:nPhone", &["work"]))
                .unwrap(),
            device
        );
        device
    };
    let store = ClientDeviceStore::open(&path, ticking()).unwrap();
    assert_eq!(store.list().unwrap(), vec![enrolled.clone()]);
    assert_eq!(
        store.lookup_by_key("tailscale:nPhone").unwrap(),
        Some(enrolled.clone())
    );
    assert_eq!(
        store.lookup_by_id(&enrolled.device_id).unwrap(),
        Some(enrolled.clone())
    );
    assert_eq!(store.lookup_by_key("tailscale:nOther").unwrap(), None);

    let revoked = store.revoke(&enrolled.device_id).unwrap();
    assert!(revoked.revoked_at.is_some());
    // The revocation is visible on the very next lookup, and again after a reopen.
    assert_eq!(
        store.lookup_by_key("tailscale:nPhone").unwrap(),
        Some(revoked.clone())
    );
    drop(store);
    let store = ClientDeviceStore::open(&path, ticking()).unwrap();
    assert_eq!(
        store.lookup_by_id(&enrolled.device_id).unwrap(),
        Some(revoked.clone())
    );
    // Revoking again answers the record unchanged.
    assert_eq!(store.revoke_by_key("tailscale:nPhone").unwrap(), revoked);
}

#[test]
fn enrolment_refuses_blank_fields_conflicts_and_unknown_revocations() {
    let dir = tempfile::tempdir().unwrap();
    let store = ClientDeviceStore::open(&dir.path().join("c.db"), ticking()).unwrap();
    let blank = |f: fn(&mut EnrollClientDeviceRequest)| {
        let mut r = request("tailscale:nPhone", &["work"]);
        f(&mut r);
        store.enroll(r).unwrap_err().reason
    };
    for reason in [
        blank(|r| r.device_key = " ".into()),
        blank(|r| r.login_or_owner_grant = String::new()),
        blank(|r| r.device_label = String::new()),
        blank(|r| r.allowed_contexts.clear()),
        blank(|r| r.principal = None),
    ] {
        assert_eq!(reason, model::SW_CLIENT_DEVICE_INVALID);
    }
    assert!(store.list().unwrap().is_empty());

    let first = store
        .enroll(request("tailscale:nPhone", &["work"]))
        .unwrap();
    // Another record for an active key is refused, and the first is kept.
    let err = store
        .enroll(request("tailscale:nPhone", &["work", "personal"]))
        .unwrap_err();
    assert_eq!(err.reason, model::SW_CLIENT_DEVICE_INVALID);
    // An ID another key holds is refused.
    let mut taken = request("tailscale:nTablet", &["work"]);
    taken.device_id = Some(first.device_id.clone());
    assert_eq!(
        store.enroll(taken).unwrap_err().reason,
        model::SW_CLIENT_DEVICE_INVALID
    );
    assert_eq!(store.list().unwrap(), vec![first.clone()]);
    assert_eq!(
        store.revoke("cdv_missing").unwrap_err().reason,
        model::SW_CLIENT_DEVICE_UNKNOWN
    );

    // A revoked key may be enrolled again; its new record replaces the revoked one.
    store.revoke(&first.device_id).unwrap();
    let again = store
        .enroll(request("tailscale:nPhone", &["personal"]))
        .unwrap();
    assert!(again.is_active());
    assert_ne!(again.device_id, first.device_id);
    assert_eq!(store.list().unwrap(), vec![again]);
}

#[tokio::test]
async fn the_store_serves_the_transport_trait() {
    let dir = tempfile::tempdir().unwrap();
    let store: Arc<dyn ClientDevices> =
        Arc::new(ClientDeviceStore::open(&dir.path().join("c.db"), ticking()).unwrap());
    let device = store
        .enroll(request("tailscale:nPhone", &["work"]))
        .await
        .unwrap();
    assert_eq!(store.list().await.unwrap(), vec![device.clone()]);
    assert_eq!(
        store.lookup_by_key("tailscale:nPhone").await.unwrap(),
        Some(device.clone())
    );
    let revoked = store.revoke(&device.device_id).await.unwrap();
    assert!(revoked.revoked_at.is_some());
    assert_eq!(
        store.lookup_by_id(&device.device_id).await.unwrap(),
        Some(revoked)
    );
}

fn whois(node: &str, login: Option<&str>, tags: &[&str]) -> WhoIs {
    serde_json::from_value(json!({
        "Node": {"StableID": node, "Name": "phone.example.ts.net.", "Tags": tags},
        "UserProfile": {"LoginName": login.unwrap_or("")}
    }))
    .unwrap()
}

#[test]
fn tailscale_evidence_names_the_node_and_its_owner() {
    let remote: SocketAddr = "100.64.0.9:50000".parse().unwrap();
    let ev = tailscale_client_evidence(
        &whois("nPhone", Some("person@example.com"), &[]),
        remote,
        None,
    )
    .unwrap();
    assert_eq!(ev.device_key, "tailscale:nPhone");
    assert_eq!(ev.carrier, TAILSCALE_CARRIER);
    assert_eq!(ev.peer_login.as_deref(), Some("person@example.com"));
    assert_eq!(ev.remote_addr, Some(remote));
    // The node's own key, bare or namespaced, is accepted; another node's is refused.
    let node = whois("nPhone", Some("person@example.com"), &[]);
    for presented in ["nPhone", "tailscale:nPhone"] {
        assert!(tailscale_client_evidence(&node, remote, Some(presented)).is_ok());
    }
    assert!(tailscale_client_evidence(&node, remote, Some("tailscale:nOther")).is_err());
    // A tagged node has no login.
    let tagged =
        tailscale_client_evidence(&whois("nTag", None, &["tag:ci"]), remote, None).unwrap();
    assert_eq!(tagged.peer_login, None);
}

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

fn daemon_id(n: u128) -> String {
    DaemonId::from_parts(ts(), n).to_string()
}

fn peer_row(n: u128, node: &str) -> Peer {
    serde_json::from_value(json!({
        "daemon": daemon_id(n), "epoch": 1, "node": node, "roles": ["authority", "catalogue"],
        "login": "person@example.com", "enrolled_at": "2026-12-08T08:00:00Z"
    }))
    .unwrap()
}

/// One daemon's federation with an enrolled daemon peer `nB`, and the client device store
/// beside its store holding a phone, `tailscale:nPhone`, on the same tailnet and login.
struct World {
    fed: Arc<Federation>,
    daemon: sw_core::Daemon,
    thread: Option<std::thread::JoinHandle<sw_core::Exit>>,
    devices: ClientDeviceStore,
    _dir: tempfile::TempDir,
}

impl World {
    async fn open() -> Self {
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
        let store_path = dir.path().join("swd.db");
        let started = driver::open(
            &comp,
            Open {
                path: &store_path,
                policy: allow_all(),
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(41)),
                clock: Arc::new(FixedClock(ts())),
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .unwrap();
        let devices = ClientDeviceStore::open(&path_beside(&store_path), ticking()).unwrap();
        let world = Self {
            fed,
            daemon: started.daemon.clone(),
            thread: Some(started.thread),
            devices,
            _dir: dir,
        };
        let _ = peers_now(&world.fed).await;
        world
            .fed
            .store_peers(world.daemon.feed().newest(), vec![peer_row(2, "nB")]);
        world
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

fn phone_evidence() -> PeerEvidence {
    PeerEvidence::Tailscale {
        remote_addr: "100.64.0.9:50000".parse().unwrap(),
        whois: whois("nPhone", Some("person@example.com"), &[]),
    }
}

/// Serves the daemon peer routes, as `serve_gated` composes them, on a loopback port, with
/// every request carrying `evidence` as its carrier proved it.
async fn serve_peer_routes(fed: Arc<Federation>, evidence: PeerEvidence) -> SocketAddr {
    let resolver: Arc<dyn crate::peer_evidence::EvidenceResolver> =
        Arc::new(crate::peer_evidence::TailscaleEvidenceResolver(fed.clone()));
    let app = sw_transport::peer_routes::peer_router(crate::PeerRoutes::new(fed))
        .layer(axum::middleware::from_fn_with_state(
            resolver,
            crate::peer_evidence::with_carrier_evidence,
        ))
        .layer(axum::middleware::from_fn(
            move |mut request: Request, next: Next| {
                let evidence = evidence.clone();
                async move {
                    request.extensions_mut().insert(evidence);
                    next.run(request).await
                }
            },
        ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    addr
}

async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    claim: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let payload = body.map(Value::to_string).unwrap_or_default();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: peer\r\nConnection: close\r\n");
    if let Some(claim) = claim {
        req.push_str(&format!("Sw-Daemon: {claim}\r\n"));
    }
    if body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(&payload);
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, rest) = text.split_once("\r\n\r\n").unwrap();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let json_start = rest.find('{').unwrap_or(rest.len());
    let json_end = rest.rfind('}').map_or(rest.len(), |i| i + 1);
    let value = serde_json::from_str(&rest[json_start..json_end.max(json_start)])
        .unwrap_or_else(|_| json!({"raw": rest}));
    (status, value)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_device_is_never_a_daemon_peer() {
    let world = World::open().await;
    // Enrolled with the very Tailscale node identity a peer's evidence would carry.
    let phone = world
        .devices
        .enroll(request(&tailscale_device_key("nPhone"), &["work"]))
        .unwrap();
    assert!(phone.is_active());

    // The peers View holds the daemon peer and nothing of the phone.
    let peers = peers_now(&world.fed).await.unwrap();
    assert_eq!(peers.len(), 1);
    assert!(
        peers
            .iter()
            .all(|p| !p.node.contains("nPhone") && p.node != phone.device_key)
    );
    assert!(
        world
            .fed
            .links
            .rows(ts(), |_| None)
            .iter()
            .all(|row| { !row.to_string().contains("nPhone") })
    );

    // Every authenticated peer route refuses the phone's carrier evidence.
    let addr = serve_peer_routes(world.fed.clone(), phone_evidence()).await;
    let unknown_claim = daemon_id(9);
    let intent = json!({
        "contract_version": sw_contract::CONTRACT_VERSION,
        "key": "phone-1",
        "capability": "echo.ping.v1",
        "schema": format!("sha256:{}", "0".repeat(64)),
        "authority": daemon_id(1),
        "principal": "person@example.com",
        "arguments": {"message": "hi"},
        "payload_digest": format!("sha256:{}", "0".repeat(64)),
    });
    let blob = format!("/v1/peers/blobs/sha256:{}", "0".repeat(64));
    let calls: Vec<(&str, &str, Option<&Value>)> = vec![
        ("GET", "/v1/peers/replicate", None),
        ("GET", "/v1/peers/snapshot", None),
        ("GET", &blob, None),
        ("GET", "/v1/peers/intents/phone-1", None),
        ("GET", "/v1/peers/output/m1", None),
        ("POST", "/v1/peers/intents", Some(&intent)),
    ];
    for (method, path, body) in calls {
        for claim in [Some(unknown_claim.as_str()), None] {
            let (status, refused) = http(addr, method, path, claim, body).await;
            // The peer routes answer an unauthenticated claim as a refused decision (409).
            assert!(
                (400..500).contains(&status),
                "{method} {path} claim={claim:?}: {status} {refused}"
            );
            assert_eq!(
                refused["error"]["reason"],
                reason::SW_PEER_UNKNOWN.as_str(),
                "{method} {path} claim={claim:?}: {status} {refused}"
            );
        }
    }
    // The phone is still only a client device: nothing above enrolled or quarantined it.
    assert_eq!(peers_now(&world.fed).await.unwrap().len(), 1);
    assert_eq!(world.devices.list().unwrap(), vec![phone]);
}
