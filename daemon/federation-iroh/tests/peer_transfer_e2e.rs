#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

//! End-to-end Phase 5 test over real sovereign `iroh 1.6.0` QUIC connections (`Builder::empty()`,
//! `IrohRelayPolicy::Disabled`):
//! 1. Multi-chunk Linux-to-Mac peer file copy over `sw-peers/1` QUIC streams.
//! 2. Mid-transfer peer revocation via real `kernel.daemon.revoke.v1` terminating the active QUIC
//!    connection (`APP_ERR_REVOKED`), aborting staged bytes (zero orphans), and refusing further
//!    transfer exchanges with `SW_TRANSFER_REVOKED`.

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use iroh::endpoint::EndpointHooks;
use sha2::{Digest as _, Sha256};
use sw_federation::peers::{Peer, Role};
use sw_federation::transfer::{
    OpenedPeerTransfer, PeerTransferBackend, PeerTransferCommitReceipt, PeerTransferCommitRequest,
    PeerTransferDirection, PeerTransferOpenRequest, PeerTransferOpenResponse,
    PeerTransferRangeData, PeerTransferTarget, TRANSFER_PROOF_HEADER, reason as transfer_reason,
};
use sw_federation::{PeerTransferHttpRequest, PeerTransferTransport as _, copy_peer_to_peer};
use sw_federation_iroh::{
    ALPN_SW_PEERS_V1, APP_ERR_REVOKED, IrohPeerTransferTransport, SovereignEndpointConfig,
    build_sovereign_endpoint,
};
use sw_kernel::{Code, EffectError, EffectFuture};

#[derive(Debug, Default)]
struct NoopHooks;
impl EndpointHooks for NoopHooks {}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(bytes) {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[derive(Debug, Default)]
struct MemHost {
    files: BTreeMap<(String, String), (Vec<u8>, u32, u64)>,
    staged: BTreeMap<String, Vec<u8>>,
}

#[derive(Debug, Clone)]
struct MemTransferBackend(Arc<Mutex<MemHost>>);

impl PeerTransferBackend for MemTransferBackend {
    fn open_session<'a>(
        &'a self,
        _caller: &'a Peer,
        _session_id: &'a str,
        req: &'a PeerTransferOpenRequest,
    ) -> EffectFuture<'a, Result<OpenedPeerTransfer, EffectError>> {
        let state = self.0.clone();
        Box::pin(async move {
            let g = state.lock().expect("mem host lock");
            match (&req.direction, &req.target) {
                (
                    PeerTransferDirection::Pull,
                    PeerTransferTarget::MachineFile { machine, path, .. },
                ) => {
                    let (bytes, _, generation) = g
                        .files
                        .get(&(machine.clone(), path.clone()))
                        .ok_or_else(|| EffectError {
                            code: Code::Failed,
                            reason: transfer_reason::SW_TRANSFER_UNSUPPORTED,
                            message: "missing file".into(),
                            chain: Vec::new(),
                            retryable: false,
                        })?;
                    Ok(OpenedPeerTransfer {
                        total_size: Some(bytes.len() as u64),
                        sha256: Some(sha256_hex(bytes)),
                        generation: Some(*generation),
                        mode: Some(0o755),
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
                _ => unreachable!(),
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
        let state = self.0.clone();
        Box::pin(async move {
            let g = state.lock().expect("mem host lock");
            let PeerTransferTarget::MachineFile { machine, path, .. } = target else {
                unreachable!()
            };
            let (bytes, _, _) = g
                .files
                .get(&(machine.clone(), path.clone()))
                .expect("source file present");
            let start = (offset as usize).min(bytes.len());
            let end = start.saturating_add(length as usize).min(bytes.len());
            let slice = bytes[start..end].to_vec();
            Ok(PeerTransferRangeData {
                chunk_sha256: sha256_hex(&slice),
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
        let state = self.0.clone();
        let sid = session_id.to_owned();
        Box::pin(async move {
            let mut g = state.lock().expect("mem host lock");
            let buf = g.staged.entry(sid).or_default();
            assert_eq!(buf.len() as u64, offset);
            buf.extend_from_slice(&data);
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
        let state = self.0.clone();
        let sid = session_id.to_owned();
        Box::pin(async move {
            let mut g = state.lock().expect("mem host lock");
            let data = g.staged.remove(&sid).unwrap_or_default();
            let sha = sha256_hex(&data);
            assert_eq!(data.len() as u64, commit.expected_size);
            assert_eq!(sha, commit.expected_sha256);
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
                sha256: sha,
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
        let state = self.0.clone();
        let sid = session_id.to_owned();
        Box::pin(async move {
            state.lock().expect("mem host lock").staged.remove(&sid);
            Ok(())
        })
    }
}

#[tokio::test]
async fn iroh_peer_transfer_streams_linux_to_mac_and_revokes_mid_transfer() {
    let linux = common::TestDaemon::start(41, 128, None).await;
    let mac = common::TestDaemon::start(42, 128, None).await;

    let linux_store = Arc::new(Mutex::new(MemHost::default()));
    let mac_store = Arc::new(Mutex::new(MemHost::default()));
    linux
        .federation
        .set_transfer_backend(Arc::new(MemTransferBackend(linux_store.clone())));
    mac.federation
        .set_transfer_backend(Arc::new(MemTransferBackend(mac_store.clone())));

    let payload: Vec<u8> = (0..(100 * 1024 + 555))
        .map(|i| ((i * 41) % 251) as u8)
        .collect();
    let expected_sha = sha256_hex(&payload);
    linux_store.lock().expect("linux store lock").files.insert(
        ("docker/app".into(), "out/app.bin".into()),
        (payload.clone(), 0o755, 11),
    );

    let peer_ep =
        build_sovereign_endpoint::<NoopHooks>(SovereignEndpointConfig::loopback_client(), None)
            .await
            .expect("peer endpoint");
    let peer_daemon_id = common::make_daemon_id(410);
    let peer_row = common::make_iroh_peer(
        &peer_daemon_id,
        peer_ep.id(),
        Some("alice@example.com"),
        &[],
        &[Role::Authority, Role::Catalogue],
    );
    linux.record_peer("enrol-linux", &peer_row).await;
    mac.record_peer("enrol-mac", &peer_row).await;

    let linux_conn = peer_ep
        .connect(linux.carrier().addr(), ALPN_SW_PEERS_V1)
        .await
        .expect("connect linux sw-peers/1");
    let mac_conn = peer_ep
        .connect(mac.carrier().addr(), ALPN_SW_PEERS_V1)
        .await
        .expect("connect mac sw-peers/1");

    let linux_tx = IrohPeerTransferTransport::new(linux_conn.clone(), &peer_daemon_id);
    let mac_tx = IrohPeerTransferTransport::new(mac_conn.clone(), &peer_daemon_id);

    // 1. Multi-chunk Linux-to-Mac container copy over sovereign Iroh QUIC!
    let receipt = copy_peer_to_peer(
        &linux_tx,
        PeerTransferTarget::MachineFile {
            machine: "docker/app".into(),
            path: "out/app.bin".into(),
            expected_generation: Some(11),
        },
        &mac_tx,
        PeerTransferTarget::MachineFile {
            machine: "apple/mac-box".into(),
            path: "bin/app.bin".into(),
            expected_generation: Some(3),
        },
        Some(0o755),
        "approved_network",
        Some(32 * 1024),
    )
    .await
    .expect("iroh peer copy succeeds");
    assert_eq!(receipt.bytes_copied, payload.len() as u64);
    assert_eq!(receipt.sha256, expected_sha);
    assert_eq!(
        mac_store
            .lock()
            .expect("mac store lock")
            .files
            .get(&("apple/mac-box".into(), "bin/app.bin".into()))
            .expect("copied file present")
            .0,
        payload
    );
    assert!(mac_store.lock().expect("mac store lock").staged.is_empty());

    // 2. Mid-transfer revocation: open push session on Mac, send chunk 1, then revoke peer!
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
            body: serde_json::to_vec(&PeerTransferOpenRequest {
                direction: PeerTransferDirection::Push,
                target: PeerTransferTarget::MachineFile {
                    machine: "apple/mac-box".into(),
                    path: "aborted.bin".into(),
                    expected_generation: Some(3),
                },
                network_scope: "approved_network".into(),
                expected_size: Some(64 * 1024),
                expected_sha256: None,
                mode: Some(0o644),
                chunk_bytes: Some(32 * 1024),
                ttl_secs: None,
            })
            .expect("serialize open request"),
        })
        .await
        .expect("open push");
    assert_eq!(open_resp.status.as_u16(), 200);
    let opened: PeerTransferOpenResponse =
        serde_json::from_slice(&open_resp.body).expect("parse open response");

    let chunk1 = vec![b'Z'; 32 * 1024];
    let c1_sha = sha256_hex(&chunk1);
    let mut put_hdrs = axum::http::HeaderMap::new();
    put_hdrs.insert(
        TRANSFER_PROOF_HEADER,
        axum::http::HeaderValue::from_str(&opened.transfer_proof).expect("valid proof header"),
    );
    let w1 = mac_tx
        .exchange(PeerTransferHttpRequest {
            method: axum::http::Method::PUT,
            path_and_query: format!(
                "/v1/peers/transfers/{}/ranges?offset=0&chunk_sha256={c1_sha}",
                opened.session_id
            ),
            headers: put_hdrs.clone(),
            body: chunk1,
        })
        .await
        .expect("write chunk 1");
    assert_eq!(w1.status.as_u16(), 200);
    assert_eq!(mac_store.lock().expect("mac store lock").staged.len(), 1);

    // Revoke peer via real kernel.daemon.revoke.v1!
    mac.revoke_peer(&peer_daemon_id).await;
    let _ = mac_conn.closed().await;
    assert!(
        mac_store.lock().expect("mac store lock").staged.is_empty(),
        "mid-transfer QUIC revocation must clear staged bytes"
    );

    // Next transfer exchange on the closed QUIC connection maps to SW_TRANSFER_REVOKED!
    let chunk2 = vec![b'Y'; 32 * 1024];
    let c2_sha = sha256_hex(&chunk2);
    let err = mac_tx
        .exchange(PeerTransferHttpRequest {
            method: axum::http::Method::PUT,
            path_and_query: format!(
                "/v1/peers/transfers/{}/ranges?offset=32768&chunk_sha256={c2_sha}",
                opened.session_id
            ),
            headers: put_hdrs,
            body: chunk2,
        })
        .await
        .expect_err("revoked peer chunk must fail");
    assert_eq!(err.reason, transfer_reason::SW_TRANSFER_REVOKED);

    common::assert_rejected(
        &peer_ep,
        mac.carrier().addr(),
        ALPN_SW_PEERS_V1,
        APP_ERR_REVOKED,
        "revoked peer reconnect refused",
    )
    .await;

    peer_ep.close().await;
    linux.shutdown().await;
    mac.shutdown().await;
}
