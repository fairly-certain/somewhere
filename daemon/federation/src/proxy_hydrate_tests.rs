//! Tests for bounded hydration on the paths a remote/replicated Operation is read through:
//! - the owner's `carried_by_key` lookup (`GET /v1/peers/intents/{key}?hydrate_max_bytes=N`),
//! - the peer route that parses the budget and hands it to that lookup,
//!
//! The oracle is the same at every hop: without a budget an Operation whose output spilled
//! keeps its compact stub (`output_artifact` plus per-member artifact refs), exactly as the
//! wire answered before the budget existed; with a budget the owner inlines the content and
//! clears `output_artifact`; a budget outside the contract is refused rather than clamped.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::Request;
use axum::middleware::Next;
use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_core::{Clock, Composer, Daemon, DriverConfig, Open, driver};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityDecl, CapabilityName, ContextId, DaemonId, DecisionId, Delegation, Effect,
    EffectCall, EffectError, EffectFuture, Execute, FoldSpec, Intent, IntentKey, KernelConfig,
    OperationId, Principal, Proxied, ProxyScope, Receipt, RngIds, SchemaDoc, ViewDecl,
};

use crate::Federation;
use crate::listener::Listener;
use crate::peers::Peer;

const CAPABILITY: &str = "test.spill.v1";
const KEY: &str = "carried-spill-1";
const PRINCIPAL: &str = "example@mac";

fn ts() -> Timestamp {
    "2026-12-06T12:00:00Z".parse().expect("ts")
}

fn stdout_text() -> String {
    format!("OUT-{}-END", "A".repeat(3_500))
}

fn stderr_text() -> String {
    format!("ERR-{}-END", "B".repeat(3_500))
}

fn payload_text() -> String {
    "P".repeat(5_500)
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

/// A settled read that spills: its whole output object (12 KiB with `payload`) is retained as
/// `output_artifact` and both bulk members are written to their own artifacts, as
/// `double_spill` does in `daemon/transport/tests/transport/hydrate.rs`.
#[derive(Debug)]
struct Spill;

impl Execute for Spill {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let mut output = Map::new();
            output.insert("exit_code".into(), json!(0));
            output.insert("peers".into(), json!([crate::peers::recorded(&peer_row())]));
            output.insert("payload".into(), json!(payload_text()));
            output.insert("stdout".into(), json!(stdout_text()));
            output.insert("stderr".into(), json!(stderr_text()));
            Ok(Receipt {
                provider: "test".into(),
                native: json!({}),
                output,
                summary: "spilled".into(),
                resource_generation: None,
            })
        })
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
    .expect("digest");
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator,
    }
}

fn peer_daemon() -> DaemonId {
    DaemonId::from_parts(ts(), 42)
}

/// The enrolled peer this daemon carried the Operation for.
fn peer_row() -> Peer {
    serde_json::from_value(json!({
        "daemon": peer_daemon().to_string(),
        "epoch": 1,
        "node": "nPeer",
        "roles": ["authority", "catalogue"],
        "login": PRINCIPAL,
        "enrolled_at": "2026-12-06T11:00:00Z"
    }))
    .expect("peer")
}

/// The carrier evidence the peer routes are given: the node the peer row holds, claiming
/// that peer's daemon ID in `Sw-Daemon`.
fn evidence() -> crate::peer_evidence::PeerEvidence {
    crate::peer_evidence::PeerEvidence::Tailscale {
        remote_addr: "100.64.0.9:50000".parse().expect("remote"),
        whois: serde_json::from_value(json!({
            "Node": {"StableID": "nPeer", "Name": "peer.example.ts.net.", "Tags": []},
            "UserProfile": {"LoginName": PRINCIPAL}
        }))
        .expect("whois"),
    }
}

struct World {
    fed: Arc<Federation>,
    daemon: Daemon,
    thread: Option<std::thread::JoinHandle<sw_core::Exit>>,
    _dir: tempfile::TempDir,
}

impl World {
    /// One daemon that carried a settled, spilled Operation for `peer_daemon`, with that
    /// peer enrolled through the same keyed fold as a daemon enrolment.
    async fn open() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut composer = Composer::new();
        composer.adapter("test");
        let mut spill = CapabilityDecl::new(
            CapabilityName::new(CAPABILITY).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::RepeatableRead(Arc::new(Spill)),
            "test",
        );
        spill.bulk = vec!["stdout".into(), "stderr".into()];
        // The driver can publish another cursor between settlement and the HTTP read.
        // Give the peer routes a real View they can read at any cursor.
        let peers = crate::capabilities::PEERS_VIEW;
        spill.publishes.push(peers.into());
        composer.capability(spill);
        composer.fold(ViewDecl::new(
            FoldSpec {
                view: peers.into(),
                key: "/key".into(),
                replace: false,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            CapabilityName::new(CAPABILITY).expect("cap"),
            "/peers",
        ));

        let fed = Arc::new(Federation::new(
            composer.daemon(),
            None,
            Listener::off(),
            None,
            Vec::new(),
        ));
        let comp = composer.compose(1).expect("compose");
        let started = driver::open(
            &comp,
            Open {
                path: &dir.path().join("fed.db"),
                policy: allow_all(),
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(88)),
                clock: Arc::new(FixedClock(ts())),
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open");
        let world = Self {
            fed,
            daemon: started.daemon,
            thread: Some(started.thread),
            _dir: dir,
        };
        let daemon = &world.daemon;

        let cap = CapabilityName::new(CAPABILITY).expect("cap");
        let person: Principal = PRINCIPAL.parse().expect("principal");
        let digest = format!("sha256:{}", "0".repeat(64))
            .parse()
            .expect("digest");
        let delegation = Delegation {
            for_person: person.clone(),
            granted_by: DecisionId::from_parts(ts(), 1),
            ceiling: "proxy".into(),
            expires: "2026-12-06T14:00:00Z".parse().expect("expiry"),
            proxy: Some(Box::new(Proxied {
                audience: daemon.info().id,
                via: peer_daemon(),
                record: OperationId::from_parts(ts(), 900),
                login: Some(PRINCIPAL.into()),
                scope: ProxyScope {
                    action: cap.to_string(),
                    key: Some(IntentKey::new(KEY).expect("key")),
                    parent: None,
                    destination: None,
                    resources: Vec::new(),
                    payload_digest: Some(digest),
                },
            })),
            compute_allowance: None,
        };
        let op = daemon
            .submit(Intent {
                principal: person,
                delegation: Some(delegation),
                parent: None,
                key: IntentKey::new(KEY).expect("key"),
                capability: cap,
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            })
            .await
            .expect("submit carried Intent")
            .operation();
        let read = wait_settled(daemon, op).await;
        assert_eq!(
            read.record.state,
            sw_kernel::OperationState::Settled(sw_kernel::Terminal::Succeeded)
        );

        world
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.daemon.stop();
        let joined = self.thread.take().expect("driver handle").join();
        if !std::thread::panicking() {
            assert_eq!(joined.expect("driver thread"), sw_core::Exit::Stopped);
        }
    }
}

async fn wait_settled(daemon: &Daemon, id: OperationId) -> sw_core::OperationRead {
    let mut changes = daemon.feed().changes();
    loop {
        changes.borrow_and_update();
        let read = daemon
            .operation(id)
            .await
            .expect("read")
            .expect("submitted");
        if read.record.settled() {
            return read;
        }
        changes.changed().await.expect("feed stays open");
    }
}

/// Serves the peer routes as `serve_gated` composes them, with every request carrying
/// [`evidence`] as its carrier proved it.
async fn serve_peer_routes(fed: Arc<Federation>) -> (SocketAddr, tokio::task::JoinSet<()>) {
    let resolver: Arc<dyn crate::peer_evidence::EvidenceResolver> =
        Arc::new(crate::peer_evidence::TailscaleEvidenceResolver(fed.clone()));
    let app = sw_transport::peer_routes::peer_router(crate::PeerRoutes::new(fed))
        .layer(axum::middleware::from_fn_with_state(
            resolver,
            crate::peer_evidence::with_carrier_evidence,
        ))
        .layer(axum::middleware::from_fn(
            move |mut request: Request, next: Next| {
                let evidence = evidence();
                async move {
                    request.extensions_mut().insert(evidence);
                    next.run(request).await
                }
            },
        ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .expect("serve peer routes");
    });
    (addr, tasks)
}

async fn http(addr: SocketAddr, path: &str) -> (u16, Value) {
    let mut response = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
        .get(format!("http://{addr}{path}"))
        .header("Sw-Daemon", peer_daemon().to_string())
        .send()
        .await
        .expect("answer");
    let status = response.status().as_u16();
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.expect("read body") {
        assert!(bytes.len() + chunk.len() <= 1 << 20);
        bytes.extend_from_slice(&chunk);
    }
    (
        status,
        serde_json::from_slice(&bytes).expect("JSON peer answer"),
    )
}

/// The compact stub's shape: the spilled artifact is named, the content is not inline.
fn assert_compact_stub(operation: &Value) {
    assert!(
        operation["result"]["output_artifact"].is_string(),
        "a read without a budget keeps the spilled artifact: {operation}"
    );
    let result = &operation["result"];
    let artifacts = result["artifacts"].as_array().expect("retained bodies");
    assert_eq!(
        artifacts.len(),
        3,
        "both streams and their enclosing result"
    );
    assert!(
        artifacts
            .iter()
            .any(|a| a["ref"] == result["output_artifact"])
    );
    assert!(result.get("stdout").is_none() && result.get("stderr").is_none());
}

/// The hydrated shape: content inline, `output_artifact` cleared.
fn assert_hydrated(operation: &Value) {
    assert_eq!(operation["result"]["exit_code"], json!(0), "{operation}");
    assert_eq!(
        operation["result"]["payload"],
        json!(payload_text()),
        "{operation}"
    );
    assert_eq!(
        operation["result"]["stdout"],
        json!(stdout_text()),
        "{operation}"
    );
    assert_eq!(
        operation["result"]["stderr"],
        json!(stderr_text()),
        "{operation}"
    );
    assert!(
        operation["result"].get("output_artifact").is_none()
            || operation["result"]["output_artifact"].is_null(),
        "hydration must clear output_artifact: {operation}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn carried_by_key_hydrates_only_when_a_budget_is_given() {
    let world = crate::test_support::loopback(Duration::from_secs(10), World::open()).await;
    let peer = peer_row();
    let person = Some(PRINCIPAL);

    // (a) No budget: the prior wire, unchanged.
    let stub = world
        .fed
        .carried_by_key(&peer, KEY, None, person, ContextId::default(), None)
        .await
        .expect("carried lookup")
        .expect("the carried Operation");
    assert_compact_stub(&stub);

    // (b) A budget that covers both spilled members inlines them.
    let hydrated = world
        .fed
        .carried_by_key(&peer, KEY, None, person, ContextId::default(), Some(65_536))
        .await
        .expect("carried lookup with a budget")
        .expect("the carried Operation");
    assert_hydrated(&hydrated);

    // (c) A budget of zero hydrates nothing: the stub, not an error.
    let zero = world
        .fed
        .carried_by_key(&peer, KEY, None, person, ContextId::default(), Some(0))
        .await
        .expect("carried lookup at zero")
        .expect("the carried Operation");
    assert_compact_stub(&zero);

    // (d) A key this daemon carried nothing under is absent, with or without a budget.
    for budget in [None, Some(65_536)] {
        assert!(
            world
                .fed
                .carried_by_key(
                    &peer,
                    "no-such-key",
                    None,
                    person,
                    ContextId::default(),
                    budget
                )
                .await
                .expect("carried lookup of an absent key")
                .is_none(),
            "an absent key must not be invented at budget {budget:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_peer_query_route_keeps_the_prior_wire_and_applies_a_budget_at_the_owner() {
    let world = crate::test_support::loopback(Duration::from_secs(10), World::open()).await;
    let (addr, _server) = serve_peer_routes(world.fed.clone()).await;
    let base = format!("/v1/peers/intents/{KEY}?principal={PRINCIPAL}");

    // No budget: exactly the answer the route gave before the parameter existed.
    let (status, stub) = http(addr, &base).await;
    assert_eq!(status, 200, "{stub}");
    assert_compact_stub(&stub);

    // A nonzero budget reaches the owner and hydrates its own answer.
    let (status, hydrated) = http(addr, &format!("{base}&hydrate_max_bytes=65536")).await;
    assert_eq!(status, 200, "{hydrated}");
    assert_hydrated(&hydrated);

    // Outside the contract's range the query is refused, not clamped.
    let over = sw_kernel::MAX_HYDRATE_BYTES + 1;
    let (status, refused) = http(addr, &format!("{base}&hydrate_max_bytes={over}")).await;
    assert_eq!(status, 400, "{refused}");
    assert_eq!(
        refused["error"]["reason"],
        json!("SW_REQUEST_QUERY"),
        "{refused}"
    );

    // An unknown key is still the same refusal it was.
    let (status, unknown) = http(
        addr,
        &format!("/v1/peers/intents/no-such-key?principal={PRINCIPAL}"),
    )
    .await;
    assert_eq!(status, 404, "{unknown}");
    assert_eq!(
        unknown["error"]["reason"],
        json!("SW_INTENT_UNKNOWN"),
        "{unknown}"
    );
}
