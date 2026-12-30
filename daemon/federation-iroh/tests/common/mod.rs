#![allow(dead_code, unreachable_pub)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::http::{Method, Request};
use bytes::Bytes;
use iroh::EndpointId;
use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_core::{Clock, Composer, Daemon, DriverConfig, Open, driver};
use sw_federation::peers::{Peer, Role};
use sw_federation::{
    ClientDeviceStore, Federation, Listener, PeerPreviewAnswer, PeerPreviewBackend,
};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, ContextId, DaemonId, DaemonIdentity, Effect, EffectCall,
    EffectError, EffectFuture, Execute, FoldSpec, Intent, IntentKey, KernelConfig, OperationState,
    Principal, Receipt, RngIds, SchemaDoc, Terminal, ViewUpdate,
};
use sw_transport::{EnrollClientDeviceRequest, EnrolledClientDevice, Transport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use sw_federation_iroh::{
    CarrierOptions, IrohCarrier, PeerOwnerGrants, SovereignEndpointConfig, iroh_device_key,
    iroh_node_id,
};

pub const TEST_PEER_RECORD_CAP: &str = "test.peer.record.v1";

pub fn base_ts() -> Timestamp {
    "2026-12-08T09:00:00Z".parse().expect("valid timestamp")
}

#[derive(Debug)]
pub struct FixedClock(pub Timestamp);

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.0
    }

    fn sleep(
        &self,
        _for_duration: SignedDuration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(std::future::ready(()))
    }
}

pub fn allow_all_policy() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    let evaluator = FoldSpec {
        view: "eval".into(),
        key: "/k".into(),
        replace: false,
        stale_seconds: None,
        unavailable_seconds: None,
    }
    .digest()
    .expect("valid fold spec");
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("valid policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("valid saved"),
        evaluator,
    }
}

pub fn make_daemon_id(seed: u128) -> String {
    DaemonId::from_parts(base_ts(), seed).to_string()
}

pub fn make_iroh_peer(
    daemon: &str,
    endpoint_id: EndpointId,
    login: Option<&str>,
    tags: &[&str],
    roles: &[Role],
) -> Peer {
    Peer {
        daemon: daemon.to_owned(),
        epoch: 1,
        node: iroh_node_id(endpoint_id),
        login: login.map(str::to_owned),
        tags: tags.iter().map(|s| (*s).to_owned()).collect(),
        roles: roles.to_vec(),
        display_name: Some("iroh-peer".into()),
        address: Some(endpoint_id.to_string()),
        endpoints: Vec::new(),
        build: Some("test".into()),
        this: false,
        enrolled_at: base_ts(),
        revoked_at: None,
        quarantined: None,
        node_role: Default::default(),
        account_scopes: Vec::new(),
        release: None,
        protocols: None,
        contexts: Vec::new(),
        bundles: Vec::new(),
        update_status: None,
    }
}

struct RecordPeerExec;

impl Execute for RecordPeerExec {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let peer: Peer = serde_json::from_value(call.arguments.clone()).map_err(|e| {
                EffectError::new(
                    Code::Failed,
                    sw_kernel::Reason::new("SW_TEST_PEER_INVALID"),
                    e.to_string(),
                )
            })?;
            let mut output = Map::new();
            output.insert(
                "peers".into(),
                json!([sw_federation::peers::recorded(&peer)]),
            );
            Ok(Receipt {
                provider: "test".into(),
                native: json!({}),
                output,
                summary: format!("recorded peer {}", peer.daemon),
                resource_generation: None,
            })
        })
    }
}

/// Fake TCP tunnel backend routing requested ports directly to a local TCP test server.
#[derive(Debug)]
pub struct LocalTcpPreviewBackend {
    pub targets: BTreeMap<u16, SocketAddr>,
}

impl LocalTcpPreviewBackend {
    pub fn single(logical_port: u16, target: SocketAddr) -> Self {
        let mut targets = BTreeMap::new();
        targets.insert(logical_port, target);
        Self { targets }
    }
}

impl PeerPreviewBackend for LocalTcpPreviewBackend {
    fn resolve_preview(
        &self,
        machine: String,
        port: u16,
        _instance: Option<String>,
        _daemon: DaemonIdentity,
        _now: Timestamp,
    ) -> EffectFuture<'_, Result<PeerPreviewAnswer, EffectError>> {
        Box::pin(async move {
            Ok(PeerPreviewAnswer {
                machine,
                provider: "fake".into(),
                provider_instance: "fake-1".into(),
                external_id: None,
                port,
                url: format!("http://127.0.0.1:{port}"),
                launch_url: None,
                token_protected: false,
                requires_forward: false,
                access: "iroh_tunnel".into(),
                has_tcp_target: self.targets.contains_key(&port),
            })
        })
    }

    fn resolve_tcp_target(
        &self,
        machine: String,
        port: u16,
        _instance: Option<String>,
        _generation: Option<String>,
        _daemon: DaemonIdentity,
        _now: Timestamp,
    ) -> EffectFuture<'_, Result<(String, u16), EffectError>> {
        Box::pin(async move {
            let Some(addr) = self.targets.get(&port).copied() else {
                return Err(EffectError::new(
                    Code::Failed,
                    sw_kernel::Reason::new("SW_MACHINE_GUEST_UNREACHABLE"),
                    format!("no test target mapped for {machine}:{port}"),
                ));
            };
            Ok((addr.ip().to_string(), addr.port()))
        })
    }
}

pub struct TestDaemon {
    pub federation: Arc<Federation>,
    pub daemon: Daemon,
    pub client_devices: Arc<ClientDeviceStore>,
    pub owner_grants: Arc<PeerOwnerGrants>,
    pub carrier: Option<IrohCarrier>,
    thread: Option<std::thread::JoinHandle<sw_core::Exit>>,
    _dir: tempfile::TempDir,
}

impl TestDaemon {
    pub async fn start(
        seed: u64,
        max_streams_per_peer: usize,
        preview_backend: Option<Arc<dyn PeerPreviewBackend>>,
    ) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut composer = Composer::new();
        composer.adapter("test");

        let fed = Arc::new(Federation::new(
            composer.daemon(),
            None,
            Listener::off(),
            None,
            Vec::new(),
        ));
        if let Some(backend) = preview_backend {
            fed.set_preview_backend(backend);
        }
        sw_federation::register(&mut composer, &fed).expect("register federation");

        let peer_cap = CapabilityName::new(TEST_PEER_RECORD_CAP).expect("valid cap name");
        let mut decl = CapabilityDecl::new(
            peer_cap.clone(),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("valid schema"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("valid schema"),
            Effect::IdempotentWrite(Arc::new(RecordPeerExec)),
            "test",
        );
        decl.publishes = vec![
            sw_federation::capabilities::PEERS_VIEW.into(),
            "operation".into(),
        ];
        composer.capability(decl);
        composer.update(
            sw_federation::capabilities::PEERS_VIEW,
            ViewUpdate::rows(peer_cap, "/peers"),
        );

        let comp = composer.compose(1).expect("compose");
        let store_path = dir.path().join("swd.db");
        let started = driver::open(
            &comp,
            Open {
                path: &store_path,
                policy: allow_all_policy(),
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(seed)),
                clock: Arc::new(FixedClock(base_ts())),
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open driver");

        let tick = Arc::new(AtomicI64::new(0));
        let devices_path = sw_federation::client_devices::path_beside(&store_path);
        let client_devices = Arc::new(
            ClientDeviceStore::open(
                &devices_path,
                Arc::new(move || {
                    let n = tick.fetch_add(1, Ordering::SeqCst);
                    base_ts()
                        .checked_add(SignedDuration::from_secs(n))
                        .expect("timestamp add")
                }),
            )
            .expect("open client device store"),
        );

        let allowed_contexts = sw_transport::AllowedContexts::new(Some(
            ["work", "personal"]
                .into_iter()
                .map(|c| c.parse().expect("valid context"))
                .collect(),
        ));
        let transport =
            Transport::new(started.daemon.clone())
                .with_fleet(Arc::clone(&fed) as Arc<dyn sw_transport::Fleet>)
                .with_client_devices(
                    Arc::clone(&client_devices) as Arc<dyn sw_transport::ClientDevices>
                )
                .with_shared_allowed_contexts(allowed_contexts);
        let remote_client_router = sw_transport::remote_client_app(
            transport,
            Arc::clone(&client_devices) as Arc<dyn sw_transport::ClientDevices>,
        );

        let owner_grants = Arc::new(PeerOwnerGrants::new());
        let carrier = IrohCarrier::start(
            CarrierOptions {
                endpoint: SovereignEndpointConfig::loopback_server(),
                max_streams_per_peer,
                ..CarrierOptions::default()
            },
            Arc::clone(&fed),
            Some(Arc::clone(&client_devices)),
            Some(remote_client_router),
            Arc::clone(&owner_grants),
        )
        .await
        .expect("start sovereign iroh carrier");

        Self {
            federation: fed,
            daemon: started.daemon,
            client_devices,
            owner_grants,
            carrier: Some(carrier),
            thread: Some(started.thread),
            _dir: dir,
        }
    }

    pub fn carrier(&self) -> &IrohCarrier {
        self.carrier.as_ref().expect("carrier running")
    }

    pub async fn record_peer(&self, key_suffix: &str, peer: &Peer) {
        let intent = Intent {
            principal: Principal::Person("admin@example.com".into()),
            delegation: None,
            parent: None,
            key: IntentKey::new(format!("record-peer-{key_suffix}")).expect("valid key"),
            capability: CapabilityName::new(TEST_PEER_RECORD_CAP).expect("valid cap"),
            arguments: serde_json::to_value(peer).expect("serialize peer"),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        };
        let submitted = self
            .daemon
            .submit(intent)
            .await
            .expect("submit peer record");
        let op_id = submitted.operation();
        let settled = self.wait_operation_settled(op_id).await;
        assert_eq!(
            settled,
            OperationState::Settled(Terminal::Succeeded),
            "peer record op failed: {settled:?}"
        );
    }

    async fn wait_operation_settled(&self, op_id: sw_kernel::OperationId) -> OperationState {
        let mut rx = self.daemon.feed().changes();
        loop {
            if let Ok(Some(read)) = self.daemon.operation(op_id).await
                && matches!(read.record.state, OperationState::Settled(_))
            {
                return read.record.state;
            }
            let _ = rx.changed().await;
        }
    }

    pub async fn revoke_peer(&self, daemon_id: &str) {
        let intent = Intent {
            principal: Principal::Person("admin@example.com".into()),
            delegation: None,
            parent: None,
            key: IntentKey::new(format!("revoke-{daemon_id}")).expect("valid key"),
            capability: CapabilityName::new(sw_federation::capabilities::REVOKE)
                .expect("valid cap"),
            arguments: json!({ "daemon": daemon_id }),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        };
        let submitted = self.daemon.submit(intent).await.expect("submit revoke");
        let settled = self.wait_operation_settled(submitted.operation()).await;
        assert_eq!(
            settled,
            OperationState::Settled(Terminal::Succeeded),
            "revoke op failed: {settled:?}"
        );
    }

    pub fn enroll_client(
        &self,
        endpoint_id: EndpointId,
        contexts: &[&str],
    ) -> EnrolledClientDevice {
        let allowed_contexts: BTreeSet<ContextId> = contexts
            .iter()
            .map(|c| c.parse().expect("valid context"))
            .collect();
        self.client_devices
            .enroll(EnrollClientDeviceRequest {
                device_id: None,
                device_key: iroh_device_key(endpoint_id),
                principal: Some(Principal::Person("alice@example.com".into())),
                login_or_owner_grant: "owner_grant:alice@example.com".into(),
                allowed_contexts,
                device_label: "Alice Phone".into(),
            })
            .expect("enroll client device")
    }

    pub async fn shutdown(mut self) {
        if let Some(carrier) = self.carrier.take() {
            carrier.shutdown().await;
        }
        self.daemon.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Spawns a local TCP server that serves either:
/// - `ASSET <size>\n`: sends `<size>` deterministic payload bytes and closes write side, or
/// - `ECHO\n`: full-duplex echo loop (simulating interactive WebSocket ping/pong frames).
pub async fn spawn_test_guest_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test guest tcp listener");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let _ = socket.set_nodelay(true);
            tokio::spawn(async move {
                let mut cmd = Vec::new();
                let mut byte = [0u8; 1];
                while cmd.len() < 64 {
                    match socket.read_exact(&mut byte).await {
                        Ok(_) => {
                            if byte[0] == b'\n' {
                                break;
                            }
                            cmd.push(byte[0]);
                        }
                        Err(_) => return,
                    }
                }
                let line = String::from_utf8_lossy(&cmd);
                if let Some(rest) = line.strip_prefix("ASSET ") {
                    let size: usize = rest.trim().parse().unwrap_or(0);
                    let mut payload = vec![0u8; size];
                    for (i, b) in payload.iter_mut().enumerate() {
                        *b = ((i * 31 + 7) & 0xff) as u8;
                    }
                    let _ = socket.write_all(&payload).await;
                    let _ = socket.shutdown().await;
                } else if line.trim() == "ECHO" {
                    let mut buf = [0u8; 4096];
                    loop {
                        match socket.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if socket.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, handle)
}

pub fn http_get(path: &str, headers: &[(&str, &str)]) -> Request<Bytes> {
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header("host", "iroh.localhost");
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    builder.body(Bytes::new()).expect("valid request")
}

/// Builds a [`sw_peer_transport::PeerRequest`] for `GET /v1/peers/tunnel` with
/// `Upgrade: sw-tcp` and `X-Somewhere-Ingress-Hop` set to `hop_count`.
pub fn tunnel_upgrade_request(
    machine: &str,
    port: u16,
    claimed_daemon: &str,
    hop_count: u8,
) -> sw_peer_transport::PeerRequest {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        "Sw-Daemon",
        axum::http::HeaderValue::from_str(claimed_daemon).expect("valid claimed daemon"),
    );
    headers.insert(
        sw_federation::INGRESS_HOP_HEADER,
        axum::http::HeaderValue::from_str(&hop_count.to_string()).expect("valid hop header"),
    );
    sw_peer_transport::PeerRequest {
        method: Method::GET,
        path_and_query: format!(
            "/v1/peers/tunnel?machine={}&port={port}",
            percent_encode(machine)
        ),
        headers,
        body: Bytes::new(),
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

pub fn parse_json(body: &Bytes) -> Value {
    serde_json::from_slice(body).unwrap_or_else(|e| {
        panic!(
            "expected JSON body, got error {e}: {:?}",
            String::from_utf8_lossy(body)
        )
    })
}

/// Verifies that dialing `(addr, alpn)` is rejected by the server's `after_handshake` hook
/// with `expected_code` (either during `connect` or via immediate `ApplicationClosed` frame).
pub async fn assert_rejected(
    client: &iroh::Endpoint,
    addr: iroh::EndpointAddr,
    alpn: &[u8],
    expected_code: iroh::endpoint::VarInt,
    context: &str,
) {
    match client.connect(addr, alpn).await {
        Err(_) => {}
        Ok(conn) => {
            let reason = conn.closed().await;
            match reason {
                iroh::endpoint::ConnectionError::ApplicationClosed(app) => {
                    assert_eq!(
                        app.error_code,
                        expected_code,
                        "{context}: expected QUIC error code {expected_code}, got {} ({:?})",
                        app.error_code,
                        String::from_utf8_lossy(&app.reason)
                    );
                }
                other => {
                    panic!("{context}: expected ApplicationClosed({expected_code}), got {other:?}")
                }
            }
        }
    }
}
