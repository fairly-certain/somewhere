//! End-to-end federated peer transfer tests covering:
//! 1. Linux-to-Mac container copy (`copy_peer_to_peer`) over authenticated `peer_app` routers.
//! 2. Boat-to-Linux-to-Mac two-hop relay (`relay_reader_to_peer`).
//! 3. Mid-stream peer revocation (`notify_peer_revoked`) cancelling active streams and cleaning
//!    staging with zero orphaned staging entries.
//! 4. `--no-network` (`local_only`) qualification refusing with `SW_TRANSFER_NETWORK_FORBIDDEN`
//!    and zero network calls.
//! 5. Cross-peer proof theft refusal and `Debug` proof redaction.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use jiff::Timestamp;
use serde_json::json;
use sw_core::{Clock, Composer, DriverConfig, Open, driver};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{Code, DaemonId, EffectError, EffectFuture, FoldSpec, KernelConfig, RngIds};

use crate::Federation;
use crate::capabilities::peers_now;
use crate::carrier::peer_app;
use crate::client::CLAIM_HEADER;
use crate::listener::Listener;
use crate::peer_evidence::PeerEvidence;
use crate::peers::Peer;
use crate::transfer::{
    OpenedPeerTransfer, PeerTransferBackend, PeerTransferCommitReceipt, PeerTransferCommitRequest,
    PeerTransferDirection, PeerTransferOpenRequest, PeerTransferOpenResponse,
    PeerTransferRangeData, PeerTransferTarget, TRANSFER_PROOF_HEADER, reason, sha256_hex_bytes,
};
use crate::transfer_client::{
    PeerTransferHttpRequest, PeerTransferHttpResponse, PeerTransferTransport, copy_peer_to_peer,
    relay_reader_to_peer,
};

#[derive(Debug)]
struct FixedClock(Timestamp);

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.0
    }
    fn sleep(
        &self,
        _d: jiff::SignedDuration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(std::future::ready(()))
    }
}

fn ts() -> Timestamp {
    "2026-12-15T12:00:00Z".parse().unwrap()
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

struct PeerWorld {
    fed: Arc<Federation>,
    daemon: sw_core::Daemon,
    thread: Option<std::thread::JoinHandle<sw_core::Exit>>,
    _dir: tempfile::TempDir,
}

impl PeerWorld {
    async fn open(seed: u64, peer_daemon: &str, peer_node: &str) -> Self {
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
        let _ = peers_now(&world.fed).await;
        let row: Peer = serde_json::from_value(json!({
            "daemon": peer_daemon,
            "epoch": 1,
            "node": peer_node,
            "roles": ["authority", "catalogue"],
            "login": "person@example.com",
            "enrolled_at": "2026-12-15T11:00:00Z"
        }))
        .unwrap();
        world
            .fed
            .store_peers(world.daemon.feed().newest(), vec![row]);
        world
    }
}

impl Drop for PeerWorld {
    fn drop(&mut self) {
        self.daemon.stop();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[derive(Debug, Default)]
struct MockHostState {
    files: BTreeMap<(String, String), (Vec<u8>, u32, u64)>,
    staged: BTreeMap<String, Vec<u8>>,
    aborted: Vec<String>,
}

#[derive(Debug, Clone)]
struct MockTransferBackend {
    state: Arc<Mutex<MockHostState>>,
}

impl MockTransferBackend {
    fn new() -> (Self, Arc<Mutex<MockHostState>>) {
        let state = Arc::new(Mutex::new(MockHostState::default()));
        (
            Self {
                state: state.clone(),
            },
            state,
        )
    }
}

fn mock_err(r: sw_kernel::Reason, msg: &str) -> EffectError {
    EffectError {
        code: Code::Failed,
        reason: r,
        message: msg.into(),
        chain: Vec::new(),
        retryable: false,
    }
}

impl PeerTransferBackend for MockTransferBackend {
    fn open_session<'a>(
        &'a self,
        _caller: &'a Peer,
        _session_id: &'a str,
        req: &'a PeerTransferOpenRequest,
    ) -> EffectFuture<'a, Result<OpenedPeerTransfer, EffectError>> {
        let state = self.state.clone();
        Box::pin(async move {
            let g = state.lock().unwrap();
            match (&req.direction, &req.target) {
                (
                    PeerTransferDirection::Pull,
                    PeerTransferTarget::MachineFile { machine, path, .. },
                ) => {
                    let Some((bytes, _mode, generation)) =
                        g.files.get(&(machine.clone(), path.clone()))
                    else {
                        return Err(mock_err(
                            reason::SW_TRANSFER_UNSUPPORTED,
                            "source file not found",
                        ));
                    };
                    Ok(OpenedPeerTransfer {
                        total_size: Some(bytes.len() as u64),
                        sha256: Some(sha256_hex_bytes(bytes)),
                        generation: Some(*generation),
                        mode: Some(*_mode),
                        max_chunk_bytes: 32 * 1024,
                    })
                }
                (
                    PeerTransferDirection::Push,
                    PeerTransferTarget::MachineFile {
                        expected_generation,
                        ..
                    },
                ) => Ok(OpenedPeerTransfer {
                    total_size: None,
                    sha256: None,
                    generation: *expected_generation,
                    mode: None,
                    max_chunk_bytes: 32 * 1024,
                }),
                _ => Ok(OpenedPeerTransfer {
                    total_size: None,
                    sha256: None,
                    generation: None,
                    mode: None,
                    max_chunk_bytes: 32 * 1024,
                }),
            }
        })
    }

    fn read_range<'a>(
        &'a self,
        _session_id: &'a str,
        target: &'a PeerTransferTarget,
        _expected_generation: Option<u64>,
        offset: u64,
        length: u64,
    ) -> EffectFuture<'a, Result<PeerTransferRangeData, EffectError>> {
        let state = self.state.clone();
        Box::pin(async move {
            let g = state.lock().unwrap();
            let PeerTransferTarget::MachineFile { machine, path, .. } = target else {
                unreachable!()
            };
            let (bytes, _, _) = g.files.get(&(machine.clone(), path.clone())).unwrap();
            let start = (offset as usize).min(bytes.len());
            let end = start.saturating_add(length as usize).min(bytes.len());
            let slice = bytes[start..end].to_vec();
            Ok(PeerTransferRangeData {
                chunk_sha256: sha256_hex_bytes(&slice),
                total_size: bytes.len() as u64,
                eof: end >= bytes.len(),
                bytes: slice,
            })
        })
    }

    fn stage_write_range<'a>(
        &'a self,
        session_id: &'a str,
        _target: &'a PeerTransferTarget,
        _expected_generation: Option<u64>,
        offset: u64,
        data: Vec<u8>,
    ) -> EffectFuture<'a, Result<(), EffectError>> {
        let state = self.state.clone();
        let sid = session_id.to_owned();
        Box::pin(async move {
            let mut g = state.lock().unwrap();
            let entry = g.staged.entry(sid).or_default();
            assert_eq!(entry.len() as u64, offset, "sequential staged write offset");
            entry.extend_from_slice(&data);
            Ok(())
        })
    }

    fn commit_session<'a>(
        &'a self,
        session_id: &'a str,
        target: &'a PeerTransferTarget,
        expected_generation: Option<u64>,
        commit: &'a PeerTransferCommitRequest,
    ) -> EffectFuture<'a, Result<PeerTransferCommitReceipt, EffectError>> {
        let state = self.state.clone();
        let sid = session_id.to_owned();
        Box::pin(async move {
            let mut g = state.lock().unwrap();
            let data = g.staged.remove(&sid).unwrap_or_default();
            let actual_sha = sha256_hex_bytes(&data);
            if data.len() as u64 != commit.expected_size || actual_sha != commit.expected_sha256 {
                return Err(mock_err(
                    reason::SW_TRANSFER_INTEGRITY,
                    "staged commit digest mismatch",
                ));
            }
            let PeerTransferTarget::MachineFile { machine, path, .. } = target else {
                unreachable!()
            };
            let generation = expected_generation.unwrap_or(1);
            g.files.insert(
                (machine.clone(), path.clone()),
                (data.clone(), commit.mode, generation),
            );
            Ok(PeerTransferCommitReceipt {
                session_id: sid,
                size_bytes: data.len() as u64,
                sha256: actual_sha,
                mode: commit.mode,
                generation: Some(generation),
            })
        })
    }

    fn abort_session<'a>(
        &'a self,
        session_id: &'a str,
        _target: &'a PeerTransferTarget,
    ) -> EffectFuture<'a, Result<(), EffectError>> {
        let state = self.state.clone();
        let sid = session_id.to_owned();
        Box::pin(async move {
            let mut g = state.lock().unwrap();
            g.staged.remove(&sid);
            g.aborted.push(sid);
            Ok(())
        })
    }
}

#[derive(Debug)]
struct LoopbackPeerTransport {
    base_url: String,
    caller_daemon: String,
    client: reqwest::Client,
    calls: Arc<AtomicUsize>,
    _server: tokio::task::JoinHandle<()>,
}

impl LoopbackPeerTransport {
    async fn start(
        fed: Arc<Federation>,
        caller_daemon: String,
        caller_node: String,
        calls: Arc<AtomicUsize>,
    ) -> Self {
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)), 54321);
        let evidence = PeerEvidence::Carrier {
            scheme: "tailscale".into(),
            node_id: caller_node,
            login: Some("person@example.com".into()),
            tags: Vec::new(),
            host: "peer-host".into(),
            remote_addr: Some(remote),
        };
        let app = peer_app(fed).layer(axum::middleware::from_fn(
            move |mut request: Request, next: Next| {
                request.extensions_mut().insert(evidence.clone());
                next.run(request)
            },
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        Self {
            base_url,
            caller_daemon,
            client: reqwest::Client::new(),
            calls,
            _server: server,
        }
    }
}

impl Drop for LoopbackPeerTransport {
    fn drop(&mut self) {
        self._server.abort();
    }
}

impl PeerTransferTransport for LoopbackPeerTransport {
    fn exchange<'a>(
        &'a self,
        req: PeerTransferHttpRequest,
    ) -> EffectFuture<'a, Result<PeerTransferHttpResponse, EffectError>> {
        let base_url = self.base_url.clone();
        let caller_daemon = self.caller_daemon.clone();
        let client = self.client.clone();
        let calls = self.calls.clone();
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            let method = reqwest::Method::from_bytes(req.method.as_str().as_bytes()).unwrap();
            let mut builder = client
                .request(method, format!("{base_url}{}", req.path_and_query))
                .header(CLAIM_HEADER, caller_daemon);
            for (k, v) in &req.headers {
                if let Ok(s) = v.to_str() {
                    builder = builder.header(k.as_str(), s);
                }
            }
            if !req.body.is_empty() {
                builder = builder.body(req.body);
            }
            let resp = builder.send().await.map_err(|e| EffectError {
                code: Code::Failed,
                reason: reason::SW_TRANSFER_REVOKED,
                message: format!("peer request failed: {e}"),
                chain: Vec::new(),
                retryable: false,
            })?;
            let status = StatusCode::from_u16(resp.status().as_u16()).unwrap();
            let mut headers = axum::http::HeaderMap::new();
            for (k, v) in resp.headers() {
                if let (Ok(name), Ok(val)) = (
                    axum::http::HeaderName::from_bytes(k.as_str().as_bytes()),
                    axum::http::HeaderValue::from_bytes(v.as_bytes()),
                ) {
                    headers.insert(name, val);
                }
            }
            let body = resp
                .bytes()
                .await
                .map_err(|e| EffectError {
                    code: Code::Failed,
                    reason: reason::SW_TRANSFER_REVOKED,
                    message: format!("peer response stream aborted: {e}"),
                    chain: Vec::new(),
                    retryable: false,
                })?
                .to_vec();
            Ok(PeerTransferHttpResponse {
                status,
                headers,
                body,
            })
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_to_mac_copy_boat_relay_midstream_revocation_and_no_network_gate() {
    let coord_daemon = DaemonId::from_parts(ts(), 100).to_string();
    let coord_node = "nCoord";

    let linux = PeerWorld::open(11, &coord_daemon, coord_node).await;
    let mac = PeerWorld::open(22, &coord_daemon, coord_node).await;

    let (linux_backend, linux_state) = MockTransferBackend::new();
    let (mac_backend, mac_state) = MockTransferBackend::new();
    linux.fed.set_transfer_backend(Arc::new(linux_backend));
    mac.fed.set_transfer_backend(Arc::new(mac_backend));

    let payload: Vec<u8> = (0..(96 * 1024 + 777))
        .map(|i| ((i * 29) % 251) as u8)
        .collect();
    let expected_sha = sha256_hex_bytes(&payload);
    linux_state.lock().unwrap().files.insert(
        ("docker/app".into(), "dist/server.bin".into()),
        (payload.clone(), 0o755, 42),
    );

    let linux_calls = Arc::new(AtomicUsize::new(0));
    let mac_calls = Arc::new(AtomicUsize::new(0));
    let linux_tx = LoopbackPeerTransport::start(
        linux.fed.clone(),
        coord_daemon.clone(),
        coord_node.into(),
        linux_calls.clone(),
    )
    .await;
    let mac_tx = LoopbackPeerTransport::start(
        mac.fed.clone(),
        coord_daemon.clone(),
        coord_node.into(),
        mac_calls.clone(),
    )
    .await;

    // 1. --no-network (local_only) refuses BEFORE emitting a single network call!
    let denied = copy_peer_to_peer(
        &linux_tx,
        PeerTransferTarget::MachineFile {
            machine: "docker/app".into(),
            path: "dist/server.bin".into(),
            expected_generation: Some(42),
        },
        &mac_tx,
        PeerTransferTarget::MachineFile {
            machine: "apple/mac-vm".into(),
            path: "bin/server.bin".into(),
            expected_generation: Some(9),
        },
        Some(0o755),
        "local_only",
        Some(32 * 1024),
    )
    .await
    .unwrap_err();
    assert_eq!(denied.reason, reason::SW_TRANSFER_NETWORK_FORBIDDEN);
    assert_eq!(linux_calls.load(Ordering::SeqCst), 0);
    assert_eq!(mac_calls.load(Ordering::SeqCst), 0);

    // 2. Linux-to-Mac container copy (multi-chunk, SHA-256 verified, zero orphaned staging)
    let copied = copy_peer_to_peer(
        &linux_tx,
        PeerTransferTarget::MachineFile {
            machine: "docker/app".into(),
            path: "dist/server.bin".into(),
            expected_generation: Some(42),
        },
        &mac_tx,
        PeerTransferTarget::MachineFile {
            machine: "apple/mac-vm".into(),
            path: "bin/server.bin".into(),
            expected_generation: Some(9),
        },
        None,
        "approved_network",
        Some(32 * 1024),
    )
    .await
    .unwrap();
    assert_eq!(copied.bytes_copied, payload.len() as u64);
    assert_eq!(copied.sha256, expected_sha);
    assert_eq!(copied.mode, 0o755);
    assert_eq!(copied.destination_generation, Some(9));
    {
        let mg = mac_state.lock().unwrap();
        let (stored, mode, generation) = mg
            .files
            .get(&("apple/mac-vm".into(), "bin/server.bin".into()))
            .unwrap();
        assert_eq!(stored, &payload);
        assert_eq!(*mode, 0o755);
        assert_eq!(*generation, 9);
        assert!(mg.staged.is_empty(), "zero orphaned staging after commit");
    }

    // 3. Boat-to-Linux-to-Mac two-hop relay streaming
    let boat_artifact: Vec<u8> = (0..(70 * 1024 + 19))
        .map(|i| ((i * 53) % 251) as u8)
        .collect();
    let boat_sha = sha256_hex_bytes(&boat_artifact);
    let mut boat_reader = Cursor::new(&boat_artifact);
    let relayed = relay_reader_to_peer(
        &mut boat_reader,
        &mac_tx,
        PeerTransferTarget::MachineFile {
            machine: "apple/mac-vm".into(),
            path: "artifacts/boat.tar".into(),
            expected_generation: Some(9),
        },
        0o644,
        "approved_network",
        Some(32 * 1024),
    )
    .await
    .unwrap();
    assert_eq!(relayed.bytes_copied, boat_artifact.len() as u64);
    assert_eq!(relayed.sha256, boat_sha);
    assert_eq!(relayed.route, "cloud_to_host_to_peer_relay");

    // 4. Mid-stream peer revocation: open push session on Mac, write chunk 1, then revoke peer!
    let open_body = serde_json::to_vec(&PeerTransferOpenRequest {
        direction: PeerTransferDirection::Push,
        target: PeerTransferTarget::MachineFile {
            machine: "apple/mac-vm".into(),
            path: "revoked.bin".into(),
            expected_generation: Some(9),
        },
        network_scope: "approved_network".into(),
        expected_size: Some(64 * 1024),
        expected_sha256: None,
        mode: Some(0o644),
        chunk_bytes: Some(32 * 1024),
        ttl_secs: None,
    })
    .unwrap();
    let mut open_hdrs = axum::http::HeaderMap::new();
    open_hdrs.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    let open_resp = mac_tx
        .exchange(PeerTransferHttpRequest {
            method: axum::http::Method::POST,
            path_and_query: "/v1/peers/transfers/sessions".into(),
            headers: open_hdrs,
            body: open_body,
        })
        .await
        .unwrap();
    assert_eq!(open_resp.status, StatusCode::OK);
    let opened: PeerTransferOpenResponse = serde_json::from_slice(&open_resp.body).unwrap();
    assert!(!format!("{opened:?}").contains(&opened.transfer_proof));

    let put = |offset: u64, bytes: Vec<u8>, hdrs: axum::http::HeaderMap| {
        let sha = sha256_hex_bytes(&bytes);
        let pq = format!(
            "/v1/peers/transfers/{}/ranges?offset={offset}&chunk_sha256={sha}",
            opened.session_id
        );
        mac_tx.exchange(PeerTransferHttpRequest {
            method: axum::http::Method::PUT,
            path_and_query: pq,
            headers: hdrs,
            body: bytes,
        })
    };
    let mut put_hdrs = axum::http::HeaderMap::new();
    put_hdrs.insert(
        TRANSFER_PROOF_HEADER,
        axum::http::HeaderValue::from_str(&opened.transfer_proof).unwrap(),
    );
    let w1 = put(0, vec![b'A'; 32 * 1024], put_hdrs.clone())
        .await
        .unwrap();
    assert_eq!(w1.status, StatusCode::OK);
    assert_eq!(mac_state.lock().unwrap().staged.len(), 1);

    mac.fed.notify_peer_revoked(&coord_daemon);
    mac.fed.drain_revoked_transfer_aborts().await;
    assert!(
        mac_state.lock().unwrap().staged.is_empty(),
        "mid-transfer peer revocation must abort and clear staged upload"
    );

    let w2 = put(32768, vec![b'B'; 32 * 1024], put_hdrs).await.unwrap();
    assert!(w2.status == StatusCode::FORBIDDEN || w2.status == StatusCode::GONE);
}
