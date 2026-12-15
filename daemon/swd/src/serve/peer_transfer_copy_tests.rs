//! End-to-end tests for `SwdTransferCopy` (`POST /v1/transfers/copy`) proving production route
//! selection across distinct peer hosts (`federated_peer_stream`), large cloud rendezvous above
//! crossover (`rendezvous-r2`), and local `FileTransfer` with mode preservation (Findings #2 & #10).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use sw_compute::{
    AbortStagedRequest, CommitStagedReply, CommitStagedRequest, DownloadRangeReply,
    DownloadRangeRequest, FileTransfer, FileTransferReply, MIN_RENDEZVOUS_PART_BYTES, ManualClock,
    OperationContext, ProviderError, RendezvousConfig, RendezvousCredentials, RendezvousHttp,
    RendezvousHttpRequest, RendezvousHttpResponse, RendezvousProviderKind, StageWriteReply,
    StageWriteRequest, TransferEntryKind, TransferFuture, TransferStatReply, TransferStatRequest,
    sha256_hex,
};
use sw_core::Composer;
use sw_federation::transfer::{
    PeerTransferCommitReceipt, PeerTransferCommitRequest, PeerTransferDirection,
    PeerTransferOpenRequest, PeerTransferOpenResponse, TRANSFER_CHUNK_SHA_HEADER,
    TRANSFER_EOF_HEADER, TRANSFER_TOTAL_SIZE_HEADER,
};
use sw_federation::{PeerTransferHttpRequest, PeerTransferHttpResponse, PeerTransferTransport};
use sw_kernel::{EffectError, EffectFuture};
use sw_transport::TransferCopyRequest;

use super::super::LocalInstance;
use super::*;
use crate::serve::offload_artifacts::DiskOffloadArtifactStore;

#[derive(Debug, Default)]
struct MemFtState {
    files: BTreeMap<(String, String), (Vec<u8>, u32)>,
    staged: BTreeMap<String, Vec<u8>>,
}

#[derive(Debug, Clone)]
struct MemFt(Arc<Mutex<MemFtState>>);

impl FileTransfer for MemFt {
    fn capabilities(&self) -> sw_compute::TransferCapabilities {
        sw_compute::TransferCapabilities {
            read_range: true,
            write_range: true,
            immutable_read: false,
            source_digest: true,
            staging: true,
            atomic_file_replace: true,
            atomic_tree_swap: false,
            conditional_commit: true,
            durable_resume: false,
            guest_companion: false,
            binary_stream: true,
            sparse_extents: false,
            max_request_bytes: 64 * 1024,
            max_response_bytes: 64 * 1024,
            max_parallel: 2,
            network_scope: sw_compute::NetworkScope::LocalOnly,
        }
    }

    fn stat_file<'a>(
        &'a self,
        _: &'a OperationContext,
        req: TransferStatRequest,
    ) -> TransferFuture<'a, TransferStatReply> {
        let st = self.0.clone();
        Box::pin(async move {
            let g = st.lock().expect("ft lock");
            if let Some((bytes, mode)) = g.files.get(&(req.machine, req.path)) {
                Ok(FileTransferReply::Ok(TransferStatReply {
                    exists: true,
                    kind: Some(TransferEntryKind::Regular),
                    size: bytes.len() as u64,
                    mode: Some(*mode),
                    sha256: Some(sha256_hex(bytes)),
                }))
            } else {
                Ok(FileTransferReply::Ok(TransferStatReply {
                    exists: false,
                    kind: None,
                    size: 0,
                    mode: None,
                    sha256: None,
                }))
            }
        })
    }

    fn download_range<'a>(
        &'a self,
        _: &'a OperationContext,
        req: DownloadRangeRequest,
    ) -> TransferFuture<'a, DownloadRangeReply> {
        let st = self.0.clone();
        Box::pin(async move {
            let g = st.lock().expect("ft lock");
            let (bytes, _) = g
                .files
                .get(&(req.machine, req.path))
                .expect("source exists");
            let start = (req.offset as usize).min(bytes.len());
            let end = start.saturating_add(req.length as usize).min(bytes.len());
            let data = bytes[start..end].to_vec();
            Ok(FileTransferReply::Ok(DownloadRangeReply {
                offset: req.offset,
                chunk_sha256: sha256_hex(&data),
                total_size: bytes.len() as u64,
                eof: end >= bytes.len(),
                data,
            }))
        })
    }

    fn stage_write_range<'a>(
        &'a self,
        _: &'a OperationContext,
        req: StageWriteRequest,
    ) -> TransferFuture<'a, StageWriteReply> {
        let st = self.0.clone();
        Box::pin(async move {
            let mut g = st.lock().expect("ft lock");
            let entry = g.staged.entry(req.stage_id).or_default();
            let csha = sha256_hex(&req.data);
            entry.extend_from_slice(&req.data);
            Ok(FileTransferReply::Ok(StageWriteReply {
                bytes_written: req.data.len() as u64,
                chunk_sha256: csha,
            }))
        })
    }

    fn commit_staged_file<'a>(
        &'a self,
        _: &'a OperationContext,
        req: CommitStagedRequest,
    ) -> TransferFuture<'a, CommitStagedReply> {
        let st = self.0.clone();
        Box::pin(async move {
            let mut g = st.lock().expect("ft lock");
            let data = g.staged.remove(&req.stage_id).unwrap_or_default();
            let sha = sha256_hex(&data);
            assert_eq!(data.len() as u64, req.expected_size);
            assert_eq!(sha, req.expected_sha256);
            g.files
                .insert((req.machine, req.path), (data.clone(), req.mode));
            Ok(FileTransferReply::Ok(CommitStagedReply {
                size: data.len() as u64,
                sha256: sha,
                mode: req.mode,
            }))
        })
    }

    fn abort_staged_file<'a>(
        &'a self,
        _: &'a OperationContext,
        req: AbortStagedRequest,
    ) -> TransferFuture<'a, ()> {
        let st = self.0.clone();
        Box::pin(async move {
            st.lock().expect("ft lock").staged.remove(&req.stage_id);
            Ok(FileTransferReply::Ok(()))
        })
    }
}

#[derive(Debug, Default)]
struct MockPeerStore {
    files: BTreeMap<(String, String), (Vec<u8>, u32)>,
    staged: BTreeMap<String, Vec<u8>>,
}

#[derive(Debug)]
struct MockPeerTx {
    store: Arc<Mutex<MockPeerStore>>,
    calls: Arc<AtomicUsize>,
}

impl PeerTransferTransport for MockPeerTx {
    fn exchange<'a>(
        &'a self,
        req: PeerTransferHttpRequest,
    ) -> EffectFuture<'a, Result<PeerTransferHttpResponse, EffectError>> {
        let st = self.store.clone();
        let calls = self.calls.clone();
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            let mut g = st.lock().expect("peer store lock");
            if req.path_and_query == "/v1/peers/transfers/sessions" {
                let open: PeerTransferOpenRequest =
                    serde_json::from_slice(&req.body).expect("parse open");
                let (total, sha) = match (&open.direction, &open.target) {
                    (
                        PeerTransferDirection::Pull,
                        PeerTransferTarget::MachineFile { machine, path, .. },
                    ) => {
                        let (b, _) = g
                            .files
                            .get(&(machine.clone(), path.clone()))
                            .expect("peer src exists");
                        (Some(b.len() as u64), Some(sha256_hex(b)))
                    }
                    _ => (None, None),
                };
                return Ok(PeerTransferHttpResponse {
                    status: StatusCode::OK,
                    headers: axum::http::HeaderMap::new(),
                    body: serde_json::to_vec(&PeerTransferOpenResponse {
                        session_id: "ptx_mock".into(),
                        transfer_proof: "proof_mock".into(),
                        direction: open.direction,
                        chunk_bytes: 32 * 1024,
                        expires_at: "2026-12-15T12:10:00Z".into(),
                        total_size: total,
                        sha256: sha,
                        generation: Some(1),
                    })
                    .expect("encode open"),
                });
            }
            if req.method == axum::http::Method::GET && req.path_and_query.contains("/ranges") {
                let q = req.path_and_query.split('?').nth(1).unwrap_or("");
                let mut offset = 0usize;
                let mut len = 32 * 1024usize;
                for kv in q.split('&') {
                    if let Some((k, v)) = kv.split_once('=') {
                        if k == "offset" {
                            offset = v.parse().expect("offset");
                        } else if k == "length" {
                            len = v.parse().expect("length");
                        }
                    }
                }
                let (_, (bytes, _)) = g.files.iter().next().expect("source file");
                let end = (offset + len).min(bytes.len());
                let slice = bytes[offset..end].to_vec();
                let mut hdrs = axum::http::HeaderMap::new();
                hdrs.insert(
                    TRANSFER_CHUNK_SHA_HEADER,
                    axum::http::HeaderValue::from_str(&sha256_hex(&slice)).expect("sha"),
                );
                hdrs.insert(
                    TRANSFER_TOTAL_SIZE_HEADER,
                    axum::http::HeaderValue::from_str(&bytes.len().to_string()).expect("total"),
                );
                hdrs.insert(
                    TRANSFER_EOF_HEADER,
                    axum::http::HeaderValue::from_static(if end >= bytes.len() {
                        "true"
                    } else {
                        "false"
                    }),
                );
                return Ok(PeerTransferHttpResponse {
                    status: StatusCode::OK,
                    headers: hdrs,
                    body: slice,
                });
            }
            if req.method == axum::http::Method::PUT && req.path_and_query.contains("/ranges") {
                g.staged
                    .entry("ptx_mock".into())
                    .or_default()
                    .extend_from_slice(&req.body);
                return Ok(PeerTransferHttpResponse {
                    status: StatusCode::OK,
                    headers: axum::http::HeaderMap::new(),
                    body: b"{}".to_vec(),
                });
            }
            if req.path_and_query.ends_with("/commit") {
                let commit: PeerTransferCommitRequest =
                    serde_json::from_slice(&req.body).expect("parse commit");
                let data = g.staged.remove("ptx_mock").unwrap_or_default();
                let sha = sha256_hex(&data);
                g.files
                    .insert(("dst".into(), "out".into()), (data.clone(), commit.mode));
                return Ok(PeerTransferHttpResponse {
                    status: StatusCode::OK,
                    headers: axum::http::HeaderMap::new(),
                    body: serde_json::to_vec(&PeerTransferCommitReceipt {
                        session_id: "ptx_mock".into(),
                        size_bytes: data.len() as u64,
                        sha256: sha,
                        mode: commit.mode,
                        generation: Some(1),
                    })
                    .expect("encode receipt"),
                });
            }
            Ok(PeerTransferHttpResponse {
                status: StatusCode::NO_CONTENT,
                headers: axum::http::HeaderMap::new(),
                body: Vec::new(),
            })
        })
    }
}

#[derive(Debug)]
struct MapPeerResolver(BTreeMap<String, Arc<dyn PeerTransferTransport>>);

impl PeerTransportResolver for MapPeerResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> EffectFuture<'a, Result<Arc<dyn PeerTransferTransport>, EffectError>> {
        let tx = self.0.get(host).cloned();
        let h = host.to_owned();
        Box::pin(async move {
            tx.ok_or_else(|| {
                effect_err(
                    transfer_reason::SW_TRANSFER_UNSUPPORTED,
                    format!("unknown test peer {h}"),
                )
            })
        })
    }
}

#[derive(Debug, Default)]
struct MockR2State {
    calls: usize,
    uploads: BTreeMap<String, BTreeMap<u32, Vec<u8>>>,
    objects: BTreeMap<String, Vec<u8>>,
}

#[derive(Debug)]
struct MockR2Http(Arc<Mutex<MockR2State>>);

impl RendezvousHttp for MockR2Http {
    fn send<'a>(
        &'a self,
        req: RendezvousHttpRequest,
    ) -> EffectFuture<'a, Result<RendezvousHttpResponse, ProviderError>> {
        let st = self.0.clone();
        Box::pin(async move {
            let mut g = st.lock().expect("r2 lock");
            g.calls += 1;
            if req.method == "POST" && req.url.contains("uploads=") {
                g.uploads.insert("u1".into(), BTreeMap::new());
                return Ok(RendezvousHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: b"<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>".to_vec(),
                });
            }
            if req.method == "PUT" && req.url.contains("partNumber=") {
                let pnum: u32 = req
                    .url
                    .split("partNumber=")
                    .nth(1)
                    .expect("partNumber")
                    .split('&')
                    .next()
                    .expect("val")
                    .parse()
                    .expect("u32");
                g.uploads.get_mut("u1").expect("u1").insert(pnum, req.body);
                return Ok(RendezvousHttpResponse {
                    status: 200,
                    headers: BTreeMap::from([("etag".into(), format!("\"e{pnum}\""))]),
                    body: Vec::new(),
                });
            }
            if req.method == "POST" && req.url.contains("uploadId=") {
                let parts = g.uploads.remove("u1").expect("u1");
                let mut all = Vec::new();
                for (_, b) in parts {
                    all.extend_from_slice(&b);
                }
                g.objects.insert("obj".into(), all);
                return Ok(RendezvousHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: b"<CompleteMultipartUploadResult><ETag>\"ok\"</ETag></CompleteMultipartUploadResult>".to_vec(),
                });
            }
            if req.method == "GET" {
                let obj = g.objects.get("obj").expect("obj");
                let body = if let Some(r) = req.headers.get("range") {
                    let (s, e) = r
                        .strip_prefix("bytes=")
                        .expect("bytes=")
                        .split_once('-')
                        .expect("dash");
                    let start: usize = s.parse().expect("start");
                    let end: usize = e.parse().expect("end");
                    obj[start..=end.min(obj.len() - 1)].to_vec()
                } else {
                    obj.clone()
                };
                return Ok(RendezvousHttpResponse {
                    status: 206,
                    headers: BTreeMap::new(),
                    body,
                });
            }
            if req.method == "DELETE" {
                g.objects.remove("obj");
                return Ok(RendezvousHttpResponse {
                    status: 204,
                    headers: BTreeMap::new(),
                    body: Vec::new(),
                });
            }
            panic!("unexpected R2 request: {req:?}");
        })
    }
}

#[tokio::test]
async fn production_copy_routes_distinct_hosts_via_peer_stream_and_large_cloud_via_rendezvous() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock: Arc<dyn sw_compute::Clock> = Arc::new(ManualClock::new(
        "2026-12-15T12:00:00Z".parse().expect("ts"),
    ));
    let store: Arc<dyn sw_compute::OffloadArtifactStore> =
        Arc::new(DiskOffloadArtifactStore::open(dir.path(), clock.clone()).expect("open store"));

    let local_ft_state = Arc::new(Mutex::new(MemFtState::default()));
    let big_payload: Vec<u8> = (0..(MIN_RENDEZVOUS_PART_BYTES as usize + 4096))
        .map(|i| ((i * 19) % 251) as u8)
        .collect();
    local_ft_state.lock().expect("ft lock").files.insert(
        ("vm-a".into(), "bin/tool".into()),
        (big_payload.clone(), 0o755),
    );
    let mut instances = BTreeMap::new();
    instances.insert(
        "boat".into(),
        LocalInstance {
            id: "boat".into(),
            inventory: None,
            file_transfer: Some(Arc::new(MemFt(local_ft_state.clone()))),
        },
    );

    let linux_peer_store = Arc::new(Mutex::new(MockPeerStore::default()));
    let peer_payload = b"distinct-host-payload-bytes".to_vec();
    linux_peer_store.lock().expect("linux lock").files.insert(
        ("docker/src".into(), "app.bin".into()),
        (peer_payload.clone(), 0o755),
    );
    let mac_peer_store = Arc::new(Mutex::new(MockPeerStore::default()));
    let linux_calls = Arc::new(AtomicUsize::new(0));
    let mac_calls = Arc::new(AtomicUsize::new(0));

    let mut peers: BTreeMap<String, Arc<dyn PeerTransferTransport>> = BTreeMap::new();
    peers.insert(
        "host-linux".into(),
        Arc::new(MockPeerTx {
            store: linux_peer_store.clone(),
            calls: linux_calls.clone(),
        }),
    );
    peers.insert(
        "host-mac".into(),
        Arc::new(MockPeerTx {
            store: mac_peer_store.clone(),
            calls: mac_calls.clone(),
        }),
    );

    let r2_state = Arc::new(Mutex::new(MockR2State::default()));
    let coord = SwdTransferCopy {
        backend: Arc::new(SwdPeerTransferBackend {
            instances,
            offload_artifacts: store,
            daemon: Composer::new().daemon(),
            clock,
            artifact_io_budget: Arc::new(tokio::sync::Semaphore::new(4)),
        }),
        local_host: "host-local".into(),
        peer_resolver: Arc::new(MapPeerResolver(peers)),
        rendezvous: Some(RendezvousRuntime {
            config: RendezvousConfig {
                kind: RendezvousProviderKind::R2,
                endpoint: "https://acct.r2.cloudflarestorage.com".into(),
                region: "auto".into(),
                bucket: "sw-xfer".into(),
                key_prefix: "rv".into(),
                part_size_bytes: MIN_RENDEZVOUS_PART_BYTES,
                crossover_bytes: 32 * 1024,
                allow_insecure_loopback: false,
                allow_small_test_parts: true,
            },
            credentials: RendezvousCredentials::SigV4 {
                access_key_id: "ak".into(),
                secret_access_key: "sk".into(),
                session_token: None,
            },
            http: Arc::new(MockR2Http(r2_state.clone())),
        }),
    };

    // 1. Distinct remote hosts -> exercises federated_peer_stream across BOTH peer transports!
    let peer_res = coord
        .copy_file(TransferCopyRequest {
            src_machine: "docker/src".into(),
            src_host: Some("host-linux".into()),
            src_path: "app.bin".into(),
            dst_machine: "apple/dst".into(),
            dst_host: Some("host-mac".into()),
            dst_path: "app.bin".into(),
            mode: Some(0o755),
            network_scope: "approved_network".into(),
            crossover_bytes: None,
            chunk_bytes: Some(32 * 1024),
        })
        .await
        .expect("distinct-host peer copy");
    assert_eq!(peer_res.route, "federated_peer_stream");
    assert_eq!(peer_res.bytes, peer_payload.len() as u64);
    assert!(linux_calls.load(Ordering::SeqCst) >= 3);
    assert!(mac_calls.load(Ordering::SeqCst) >= 3);
    assert_eq!(
        mac_peer_store
            .lock()
            .expect("mac lock")
            .files
            .get(&("dst".into(), "out".into()))
            .expect("copied")
            .0,
        peer_payload
    );

    // 2. Large cloud transfer above rendezvous crossover -> exercises rendezvous-r2 + preserves 0755!
    let rv_res = coord
        .copy_file(TransferCopyRequest {
            src_machine: "boat/vm-a".into(),
            src_host: Some("host-local".into()),
            src_path: "bin/tool".into(),
            dst_machine: "boat/vm-b".into(),
            dst_host: Some("host-local".into()),
            dst_path: "out/tool".into(),
            mode: None,
            network_scope: "approved_network".into(),
            crossover_bytes: Some(32 * 1024),
            chunk_bytes: Some(32 * 1024),
        })
        .await
        .expect("rendezvous copy");
    assert_eq!(rv_res.route, "rendezvous-r2");
    assert_eq!(rv_res.mode, 0o755);
    assert_eq!(rv_res.bytes, big_payload.len() as u64);
    assert!(r2_state.lock().expect("r2 lock").calls >= 5);
    assert!(
        r2_state.lock().expect("r2 lock").objects.is_empty(),
        "rendezvous copy must delete ephemeral object after download"
    );
    let (dst_bytes, dst_mode) = local_ft_state
        .lock()
        .expect("ft lock")
        .files
        .get(&("vm-b".into(), "out/tool".into()))
        .expect("destination written")
        .clone();
    assert_eq!(dst_bytes, big_payload);
    assert_eq!(dst_mode, 0o755);
}
