//! Regression tests for Astra Phase 5 review findings #5, #6, and #13.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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
};

#[derive(Debug)]
struct FixedClock(Timestamp);
impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.0
    }
    fn sleep(
        &self,
        _: jiff::SignedDuration,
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

struct World {
    fed: Arc<Federation>,
    daemon: sw_core::Daemon,
    thread: Option<std::thread::JoinHandle<sw_core::Exit>>,
    _dir: tempfile::TempDir,
}

impl World {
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

impl Drop for World {
    fn drop(&mut self) {
        self.daemon.stop();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[derive(Debug)]
struct LoopbackTx {
    base_url: String,
    caller_daemon: String,
    client: reqwest::Client,
    _server: tokio::task::JoinHandle<()>,
}

impl LoopbackTx {
    async fn start(fed: Arc<Federation>, caller_daemon: String, caller_node: String) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let ev = PeerEvidence::Carrier {
            scheme: "tailscale".into(),
            node_id: caller_node,
            login: Some("person@example.com".into()),
            tags: Vec::new(),
            host: "peer-host".into(),
            remote_addr: Some(remote),
        };
        let app = peer_app(fed).layer(axum::middleware::from_fn(
            move |mut req: Request, next: Next| {
                let ev = ev.clone();
                async move {
                    req.extensions_mut().insert(ev);
                    req.extensions_mut()
                        .insert(axum::extract::ConnectInfo(SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::LOCALHOST),
                            443,
                        )));
                    next.run(req).await
                }
            },
        ));
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            base_url: format!("http://{addr}"),
            caller_daemon,
            client: reqwest::Client::new(),
            _server: server,
        }
    }
}

impl PeerTransferTransport for LoopbackTx {
    fn exchange<'a>(
        &'a self,
        req: PeerTransferHttpRequest,
    ) -> EffectFuture<'a, Result<PeerTransferHttpResponse, EffectError>> {
        let client = self.client.clone();
        let url = format!("{}{}", self.base_url, req.path_and_query);
        let caller = self.caller_daemon.clone();
        Box::pin(async move {
            let method = reqwest::Method::from_bytes(req.method.as_str().as_bytes()).unwrap();
            let mut b = client.request(method, &url).header(CLAIM_HEADER, caller);
            for (k, v) in &req.headers {
                if let Ok(s) = v.to_str() {
                    b = b.header(k.as_str(), s);
                }
            }
            if !req.body.is_empty() {
                b = b.body(req.body);
            }
            let resp = b.send().await.unwrap();
            let status = StatusCode::from_u16(resp.status().as_u16()).unwrap();
            let mut headers = axum::http::HeaderMap::new();
            for (k, v) in resp.headers() {
                if let (Ok(n), Ok(val)) = (
                    axum::http::HeaderName::from_bytes(k.as_str().as_bytes()),
                    axum::http::HeaderValue::from_bytes(v.as_bytes()),
                ) {
                    headers.insert(n, val);
                }
            }
            let body = resp.bytes().await.unwrap().to_vec();
            Ok(PeerTransferHttpResponse {
                status,
                headers,
                body,
            })
        })
    }
}

#[derive(Debug, Default)]
struct EdgeHostState {
    src_bytes: Vec<u8>,
    src_advertised_size: Option<u64>,
    src_advertised_sha: Option<String>,
    src_max_read: Option<usize>,
    staged: BTreeMap<String, Vec<u8>>,
    committed: BTreeMap<String, Vec<u8>>,
    fail_commit: bool,
    fail_first_abort: bool,
}

#[derive(Debug, Clone)]
struct EdgeBackend(Arc<Mutex<EdgeHostState>>);

impl PeerTransferBackend for EdgeBackend {
    fn open_session<'a>(
        &'a self,
        _: &'a Peer,
        _: &'a str,
        req: &'a PeerTransferOpenRequest,
    ) -> EffectFuture<'a, Result<OpenedPeerTransfer, EffectError>> {
        let st = self.0.clone();
        Box::pin(async move {
            let g = st.lock().unwrap();
            match req.direction {
                PeerTransferDirection::Pull => Ok(OpenedPeerTransfer {
                    total_size: g.src_advertised_size,
                    sha256: g.src_advertised_sha.clone(),
                    generation: Some(1),
                    mode: Some(0o755),
                    max_chunk_bytes: 32 * 1024,
                }),
                PeerTransferDirection::Push => Ok(OpenedPeerTransfer {
                    total_size: None,
                    sha256: None,
                    generation: Some(1),
                    mode: None,
                    max_chunk_bytes: 32 * 1024,
                }),
            }
        })
    }

    fn read_range<'a>(
        &'a self,
        _: &'a str,
        _: &'a PeerTransferTarget,
        _: Option<u64>,
        offset: u64,
        length: u64,
    ) -> EffectFuture<'a, Result<PeerTransferRangeData, EffectError>> {
        let st = self.0.clone();
        Box::pin(async move {
            let g = st.lock().unwrap();
            let start = (offset as usize).min(g.src_bytes.len());
            let cap = g
                .src_max_read
                .unwrap_or(length as usize)
                .min(length as usize);
            let end = start.saturating_add(cap).min(g.src_bytes.len());
            let slice = g.src_bytes[start..end].to_vec();
            let eof = end >= g.src_bytes.len();
            Ok(PeerTransferRangeData {
                chunk_sha256: sha256_hex_bytes(&slice),
                total_size: g.src_advertised_size.unwrap_or(g.src_bytes.len() as u64),
                eof,
                bytes: slice,
            })
        })
    }

    fn stage_write_range<'a>(
        &'a self,
        sid: &'a str,
        _: &'a PeerTransferTarget,
        _: Option<u64>,
        _: u64,
        data: Vec<u8>,
    ) -> EffectFuture<'a, Result<(), EffectError>> {
        let st = self.0.clone();
        let sid = sid.to_owned();
        Box::pin(async move {
            st.lock()
                .unwrap()
                .staged
                .entry(sid)
                .or_default()
                .extend_from_slice(&data);
            Ok(())
        })
    }

    fn commit_session<'a>(
        &'a self,
        sid: &'a str,
        _: &'a PeerTransferTarget,
        _: Option<u64>,
        commit: &'a PeerTransferCommitRequest,
    ) -> EffectFuture<'a, Result<PeerTransferCommitReceipt, EffectError>> {
        let st = self.0.clone();
        let sid = sid.to_owned();
        Box::pin(async move {
            let mut g = st.lock().unwrap();
            if g.fail_commit {
                // Deliberately leave staged bytes intact to test Finding #5 cleanup!
                return Err(EffectError {
                    code: Code::Failed,
                    reason: reason::SW_TRANSFER_INTEGRITY,
                    message: "simulated commit rename failure".into(),
                    chain: Vec::new(),
                    retryable: false,
                });
            }
            let data = g.staged.remove(&sid).unwrap_or_default();
            let sha = sha256_hex_bytes(&data);
            g.committed.insert(sid.clone(), data.clone());
            Ok(PeerTransferCommitReceipt {
                session_id: sid,
                size_bytes: data.len() as u64,
                sha256: sha,
                mode: commit.mode,
                generation: Some(1),
            })
        })
    }

    fn abort_session<'a>(
        &'a self,
        sid: &'a str,
        _: &'a PeerTransferTarget,
    ) -> EffectFuture<'a, Result<(), EffectError>> {
        let st = self.0.clone();
        let sid = sid.to_owned();
        Box::pin(async move {
            let mut g = st.lock().unwrap();
            if g.fail_first_abort {
                g.fail_first_abort = false;
                return Err(EffectError {
                    code: Code::Failed,
                    reason: reason::SW_TRANSFER_UNSUPPORTED,
                    message: "transient abort failure".into(),
                    chain: Vec::new(),
                    retryable: true,
                });
            }
            g.staged.remove(&sid);
            Ok(())
        })
    }
}

/// Finding #5: Failed commit cleans up staging AND preserves session handle if abort fails once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_commit_cleans_staging_and_preserves_retryable_abort_handle() {
    let caller = DaemonId::from_parts(ts(), 200).to_string();
    let world = World::open(51, &caller, "nCaller").await;
    let st = Arc::new(Mutex::new(EdgeHostState {
        fail_commit: true,
        fail_first_abort: true,
        ..Default::default()
    }));
    world
        .fed
        .set_transfer_backend(Arc::new(EdgeBackend(st.clone())));
    let tx = LoopbackTx::start(world.fed.clone(), caller, "nCaller".into()).await;

    let mut hdrs = axum::http::HeaderMap::new();
    hdrs.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    let open_resp = tx
        .exchange(PeerTransferHttpRequest {
            method: axum::http::Method::POST,
            path_and_query: "/v1/peers/transfers/sessions".into(),
            headers: hdrs.clone(),
            body: serde_json::to_vec(&PeerTransferOpenRequest {
                direction: PeerTransferDirection::Push,
                target: PeerTransferTarget::MachineFile {
                    machine: "m/1".into(),
                    path: "a.bin".into(),
                    expected_generation: Some(1),
                },
                network_scope: "approved_network".into(),
                expected_size: Some(4),
                expected_sha256: None,
                mode: Some(0o644),
                chunk_bytes: Some(32 * 1024),
                ttl_secs: None,
            })
            .unwrap(),
        })
        .await
        .unwrap();
    let opened: PeerTransferOpenResponse = serde_json::from_slice(&open_resp.body).unwrap();
    let mut authed = axum::http::HeaderMap::new();
    authed.insert(
        TRANSFER_PROOF_HEADER,
        axum::http::HeaderValue::from_str(&opened.transfer_proof).unwrap(),
    );
    let sha = sha256_hex_bytes(b"test");
    assert_eq!(
        tx.exchange(PeerTransferHttpRequest {
            method: axum::http::Method::PUT,
            path_and_query: format!(
                "/v1/peers/transfers/{}/ranges?offset=0&chunk_sha256={sha}",
                opened.session_id
            ),
            headers: authed.clone(),
            body: b"test".to_vec(),
        })
        .await
        .unwrap()
        .status,
        StatusCode::OK
    );

    // Commit fails AND internal abort fails once -> original commit error returned, session preserved!
    let mut commit_hdrs = authed.clone();
    commit_hdrs.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    let commit_resp = tx
        .exchange(PeerTransferHttpRequest {
            method: axum::http::Method::POST,
            path_and_query: format!("/v1/peers/transfers/{}/commit", opened.session_id),
            headers: commit_hdrs,
            body: serde_json::to_vec(&PeerTransferCommitRequest {
                expected_size: 4,
                expected_sha256: sha,
                mode: 0o644,
            })
            .unwrap(),
        })
        .await
        .unwrap();
    assert!(!commit_resp.status.is_success());
    assert!(String::from_utf8_lossy(&commit_resp.body).contains("simulated commit rename failure"));
    assert_eq!(st.lock().unwrap().staged.len(), 1);

    // Client follow-up /abort still finds the preserved session and clears staging!
    let abort_resp = tx
        .exchange(PeerTransferHttpRequest {
            method: axum::http::Method::POST,
            path_and_query: format!("/v1/peers/transfers/{}/abort", opened.session_id),
            headers: authed,
            body: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(abort_resp.status, StatusCode::NO_CONTENT);
    assert!(st.lock().unwrap().staged.is_empty());
}

/// Findings #6 & #13: Truncated source without digest is rejected before destination commit, and
/// three short ranges fitting one negotiated chunk report `chunks_transferred == 3`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn truncated_source_refused_and_short_ranges_counted_accurately() {
    let caller = DaemonId::from_parts(ts(), 201).to_string();
    let src_world = World::open(52, &caller, "nCaller").await;
    let dst_world = World::open(53, &caller, "nCaller").await;

    // Finding #6: advertise 100 KiB with no digest, return EOF at 64 KiB!
    let src_st = Arc::new(Mutex::new(EdgeHostState {
        src_bytes: vec![b't'; 64 * 1024],
        src_advertised_size: Some(100 * 1024),
        src_advertised_sha: None,
        ..Default::default()
    }));
    let dst_st = Arc::new(Mutex::new(EdgeHostState::default()));
    src_world
        .fed
        .set_transfer_backend(Arc::new(EdgeBackend(src_st.clone())));
    dst_world
        .fed
        .set_transfer_backend(Arc::new(EdgeBackend(dst_st.clone())));

    let src_tx = LoopbackTx::start(src_world.fed.clone(), caller.clone(), "nCaller".into()).await;
    let dst_tx = LoopbackTx::start(dst_world.fed.clone(), caller, "nCaller".into()).await;

    let err = copy_peer_to_peer(
        &src_tx,
        PeerTransferTarget::MachineFile {
            machine: "m/src".into(),
            path: "a.bin".into(),
            expected_generation: Some(1),
        },
        &dst_tx,
        PeerTransferTarget::MachineFile {
            machine: "m/dst".into(),
            path: "b.bin".into(),
            expected_generation: Some(1),
        },
        Some(0o644),
        "approved_network",
        Some(32 * 1024),
    )
    .await
    .unwrap_err();
    assert_eq!(err.reason, reason::SW_TRANSFER_INTEGRITY);
    assert!(
        dst_st.lock().unwrap().committed.is_empty(),
        "truncated source must never commit destination"
    );
    assert!(
        dst_st.lock().unwrap().staged.is_empty(),
        "aborted truncated copy must leave zero staged bytes"
    );

    // Finding #13: 24 KiB source delivered in three 8 KiB short reads within one 32 KiB negotiated chunk!
    {
        let mut g = src_st.lock().unwrap();
        g.src_bytes = vec![b's'; 24 * 1024];
        g.src_advertised_size = Some(24 * 1024);
        g.src_advertised_sha = None;
        g.src_max_read = Some(8 * 1024);
    }
    let receipt = copy_peer_to_peer(
        &src_tx,
        PeerTransferTarget::MachineFile {
            machine: "m/src".into(),
            path: "short.bin".into(),
            expected_generation: Some(1),
        },
        &dst_tx,
        PeerTransferTarget::MachineFile {
            machine: "m/dst".into(),
            path: "short.bin".into(),
            expected_generation: Some(1),
        },
        None,
        "approved_network",
        Some(32 * 1024),
    )
    .await
    .unwrap();
    assert_eq!(receipt.bytes_copied, 24 * 1024);
    assert_eq!(receipt.chunks_transferred, 3);
}
