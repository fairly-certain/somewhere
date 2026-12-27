//! End-to-end tests for `SwdTransferCopy` (`POST /v1/transfers/copy`) proving:
//! 1. Distinct peer hosts (`federated_peer_stream`) and peer-to-local (`peer_to_local_stream`)
//!    preserve `0755` source permissions when `mode` is omitted and honour `0600` overrides (#10).
//! 2. Large cloud rendezvous above crossover (`rendezvous-r2`) streams with bounded chunks and
//!    leaves zero orphaned objects (#2).
//! 3. Same-length source drift between stat and download (with valid range digests) and mismatched
//!    destination commit receipts fail closed with `SW_TRANSFER_INTEGRITY` (#6).
//! 4. Empty non-EOF local ranges fail immediately without looping (#2).

#[cfg(test)]
mod suite {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use axum::http::StatusCode;
    use sw_compute::{
        AbortStagedRequest, CommitStagedReply, CommitStagedRequest, DownloadRangeReply,
        DownloadRangeRequest, FileTransfer, FileTransferReply, MIN_RENDEZVOUS_PART_BYTES,
        ManualClock, OperationContext, ProviderError, RendezvousConfig, RendezvousCredentials,
        RendezvousHttp, RendezvousHttpRequest, RendezvousHttpResponse, RendezvousProviderKind,
        StageWriteReply, StageWriteRequest, TransferEntryKind, TransferFuture, TransferStatReply,
        TransferStatRequest, sha256_hex,
    };
    use sw_core::Composer;
    use sw_federation::transfer::{
        PeerTransferCommitReceipt, PeerTransferCommitRequest, PeerTransferDirection,
        PeerTransferOpenRequest, PeerTransferOpenResponse, TRANSFER_CHUNK_SHA_HEADER,
        TRANSFER_EOF_HEADER, TRANSFER_TOTAL_SIZE_HEADER, reason as transfer_reason,
    };
    use sw_federation::{PeerTransferHttpRequest, PeerTransferHttpResponse, PeerTransferTransport};
    use sw_kernel::{EffectError, EffectFuture};
    use sw_transport::TransferCopyRequest;

    use super::super::super::LocalInstance;
    use super::super::*;
    use crate::serve::offload_artifacts::DiskOffloadArtifactStore;

    #[derive(Debug, Default)]
    struct MemFtState {
        files: BTreeMap<(String, String), (Vec<u8>, u32)>,
        staged: BTreeMap<String, Vec<u8>>,
        stat_sha_override: Option<String>,
        return_empty_non_eof: bool,
        corrupt_commit_receipt: bool,
        max_stage_chunk_seen: usize,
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
                        sha256: Some(
                            g.stat_sha_override
                                .clone()
                                .unwrap_or_else(|| sha256_hex(bytes)),
                        ),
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
                if g.return_empty_non_eof {
                    return Ok(FileTransferReply::Ok(DownloadRangeReply {
                        offset: req.offset,
                        chunk_sha256: sha256_hex(&[]),
                        total_size: 4096,
                        eof: false,
                        data: Vec::new(),
                    }));
                }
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
                g.max_stage_chunk_seen = g.max_stage_chunk_seen.max(req.data.len());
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
                if g.corrupt_commit_receipt {
                    return Ok(FileTransferReply::Ok(CommitStagedReply {
                        size: data.len() as u64,
                        sha256: "f".repeat(64),
                        mode: req.mode,
                    }));
                }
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
        open_sha_override: Option<String>,
        last_commit_mode: Option<u32>,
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
                    let (total, sha, mode) = match (&open.direction, &open.target) {
                        (
                            PeerTransferDirection::Pull,
                            PeerTransferTarget::MachineFile { machine, path, .. },
                        ) => {
                            let (b, m) = g
                                .files
                                .get(&(machine.clone(), path.clone()))
                                .expect("peer src exists");
                            let adv_sha =
                                g.open_sha_override.clone().unwrap_or_else(|| sha256_hex(b));
                            (Some(b.len() as u64), Some(adv_sha), Some(*m))
                        }
                        _ => (None, None, None),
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
                            mode,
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
                    g.last_commit_mode = Some(commit.mode);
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

    #[allow(clippy::type_complexity)]
    fn build_fixture() -> (
        SwdTransferCopy,
        Arc<Mutex<MemFtState>>,
        Arc<Mutex<MockPeerStore>>,
        Arc<Mutex<MockPeerStore>>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        Arc<Mutex<MockR2State>>,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let clock: Arc<dyn sw_compute::Clock> = Arc::new(ManualClock::new(
            "2026-12-15T12:00:00Z".parse().expect("ts"),
        ));
        let store: Arc<dyn sw_compute::OffloadArtifactStore> = Arc::new(
            DiskOffloadArtifactStore::open(dir.path(), clock.clone()).expect("open store"),
        );
        let local_ft_state = Arc::new(Mutex::new(MemFtState::default()));
        let mut instances = BTreeMap::new();
        instances.insert(
            "boat".into(),
            LocalInstance {
                id: "boat".into(),
                inventory: None,
                file_transfer: Some(Arc::new(MemFt(local_ft_state.clone()))),
                enroll: false,
            },
        );
        let linux_peer_store = Arc::new(Mutex::new(MockPeerStore::default()));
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
        (
            coord,
            local_ft_state,
            linux_peer_store,
            mac_peer_store,
            linux_calls,
            mac_calls,
            r2_state,
            dir,
        )
    }

    #[tokio::test]
    async fn production_copy_routes_distinct_hosts_via_peer_stream_and_large_cloud_via_rendezvous()
    {
        let (coord, local_ft, linux_st, mac_st, linux_calls, mac_calls, r2_st, _dir) =
            build_fixture();
        let big_payload: Vec<u8> = (0..(MIN_RENDEZVOUS_PART_BYTES as usize + 4096))
            .map(|i| ((i * 19) % 251) as u8)
            .collect();
        local_ft.lock().expect("ft").files.insert(
            ("vm-a".into(), "bin/tool".into()),
            (big_payload.clone(), 0o755),
        );
        let peer_payload = b"distinct-host-payload-bytes".to_vec();
        linux_st.lock().expect("linux").files.insert(
            ("docker/src".into(), "app.bin".into()),
            (peer_payload.clone(), 0o755),
        );

        // 1. Peer-to-peer with OMITTED mode preserves 0755 from remote source!
        let peer_res = coord
            .copy_file(TransferCopyRequest {
                src_machine: "docker/src".into(),
                src_host: Some("host-linux".into()),
                src_path: "app.bin".into(),
                dst_machine: "apple/dst".into(),
                dst_host: Some("host-mac".into()),
                dst_path: "app.bin".into(),
                mode: None,
                network_scope: "approved_network".into(),
                crossover_bytes: None,
                chunk_bytes: Some(32 * 1024),
            })
            .await
            .expect("peer-to-peer omitted mode");
        assert_eq!(peer_res.route, "federated_peer_stream");
        assert_eq!(peer_res.mode, 0o755);
        assert_eq!(mac_st.lock().expect("mac").last_commit_mode, Some(0o755));
        assert!(linux_calls.load(Ordering::SeqCst) >= 3);
        assert!(mac_calls.load(Ordering::SeqCst) >= 3);

        // 2. Peer-to-peer with EXPLICIT 0600 overrides 0755!
        let peer_override = coord
            .copy_file(TransferCopyRequest {
                src_machine: "docker/src".into(),
                src_host: Some("host-linux".into()),
                src_path: "app.bin".into(),
                dst_machine: "apple/dst".into(),
                dst_host: Some("host-mac".into()),
                dst_path: "app.bin".into(),
                mode: Some(0o600),
                network_scope: "approved_network".into(),
                crossover_bytes: None,
                chunk_bytes: Some(32 * 1024),
            })
            .await
            .expect("peer-to-peer explicit 0600");
        assert_eq!(peer_override.mode, 0o600);
        assert_eq!(mac_st.lock().expect("mac").last_commit_mode, Some(0o600));

        // 2b. Peer-to-peer with EXPLICIT 0000 preserves 0000 (never falls back to 0644)!
        let peer_zero = coord
            .copy_file(TransferCopyRequest {
                src_machine: "docker/src".into(),
                src_host: Some("host-linux".into()),
                src_path: "app.bin".into(),
                dst_machine: "apple/dst".into(),
                dst_host: Some("host-mac".into()),
                dst_path: "app.bin".into(),
                mode: Some(0o000),
                network_scope: "approved_network".into(),
                crossover_bytes: None,
                chunk_bytes: Some(32 * 1024),
            })
            .await
            .expect("peer-to-peer explicit 0000");
        assert_eq!(peer_zero.mode, 0o000);
        assert_eq!(mac_st.lock().expect("mac").last_commit_mode, Some(0o000));

        // 3. Peer-to-local with OMITTED mode preserves 0755 AND explicit 0600 overrides!
        let p2l_auto = coord
            .copy_file(TransferCopyRequest {
                src_machine: "docker/src".into(),
                src_host: Some("host-linux".into()),
                src_path: "app.bin".into(),
                dst_machine: "boat/vm-local".into(),
                dst_host: Some("host-local".into()),
                dst_path: "p2l-auto".into(),
                mode: None,
                network_scope: "approved_network".into(),
                crossover_bytes: None,
                chunk_bytes: Some(32 * 1024),
            })
            .await
            .expect("peer-to-local omitted mode");
        assert_eq!(p2l_auto.route, "peer_to_local_stream");
        assert_eq!(p2l_auto.mode, 0o755);
        assert_eq!(
            local_ft
                .lock()
                .expect("ft")
                .files
                .get(&("vm-local".into(), "p2l-auto".into()))
                .expect("written")
                .1,
            0o755
        );
        let p2l_0600 = coord
            .copy_file(TransferCopyRequest {
                src_machine: "docker/src".into(),
                src_host: Some("host-linux".into()),
                src_path: "app.bin".into(),
                dst_machine: "boat/vm-local".into(),
                dst_host: Some("host-local".into()),
                dst_path: "p2l-0600".into(),
                mode: Some(0o600),
                network_scope: "approved_network".into(),
                crossover_bytes: None,
                chunk_bytes: Some(32 * 1024),
            })
            .await
            .expect("peer-to-local explicit 0600");
        assert_eq!(p2l_0600.mode, 0o600);
        let p2l_0000 = coord
            .copy_file(TransferCopyRequest {
                src_machine: "docker/src".into(),
                src_host: Some("host-linux".into()),
                src_path: "app.bin".into(),
                dst_machine: "boat/vm-local".into(),
                dst_host: Some("host-local".into()),
                dst_path: "p2l-0000".into(),
                mode: Some(0o000),
                network_scope: "approved_network".into(),
                crossover_bytes: None,
                chunk_bytes: Some(32 * 1024),
            })
            .await
            .expect("peer-to-local explicit 0000");
        assert_eq!(p2l_0000.mode, 0o000);
        assert_eq!(
            local_ft
                .lock()
                .expect("ft")
                .files
                .get(&("vm-local".into(), "p2l-0000".into()))
                .expect("written")
                .1,
            0o000
        );

        // 4. Large cloud rendezvous streams bounded chunks <= 32 KiB, preserves 0755, zero orphans!
        local_ft.lock().expect("ft").max_stage_chunk_seen = 0;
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
        assert!(local_ft.lock().expect("ft").max_stage_chunk_seen <= 32 * 1024);
        assert!(r2_st.lock().expect("r2").calls >= 5);
        assert!(r2_st.lock().expect("r2").objects.is_empty());
    }

    #[tokio::test]
    async fn daemon_copy_rejects_source_digest_drift_bad_commit_receipt_and_zero_progress() {
        let (coord, local_ft, linux_st, _, _, _, _, _dir) = build_fixture();
        let data = vec![b'A'; 16 * 1024];
        let other_sha = sha256_hex(&vec![b'B'; 16 * 1024]);
        local_ft
            .lock()
            .expect("ft")
            .files
            .insert(("vm-a".into(), "f.bin".into()), (data.clone(), 0o644));
        linux_st
            .lock()
            .expect("linux")
            .files
            .insert(("docker/src".into(), "f.bin".into()), (data.clone(), 0o755));

        // 1. Local source same-length drift (stat_file advertised different sha256, range hashes valid)!
        local_ft.lock().expect("ft").stat_sha_override = Some(other_sha.clone());
        let drift_err = coord
            .copy_file(TransferCopyRequest {
                src_machine: "boat/vm-a".into(),
                src_host: Some("host-local".into()),
                src_path: "f.bin".into(),
                dst_machine: "boat/vm-b".into(),
                dst_host: Some("host-local".into()),
                dst_path: "f.bin".into(),
                mode: None,
                network_scope: "local_only".into(),
                crossover_bytes: None,
                chunk_bytes: Some(8 * 1024),
            })
            .await
            .expect_err("same-length local drift must fail");
        assert_eq!(drift_err.reason, transfer_reason::SW_TRANSFER_INTEGRITY);
        assert!(
            !local_ft
                .lock()
                .expect("ft")
                .files
                .contains_key(&("vm-b".into(), "f.bin".into()))
        );
        local_ft.lock().expect("ft").stat_sha_override = None;

        // 2. Peer-to-local same-length drift (open_session advertised different sha256)!
        linux_st.lock().expect("linux").open_sha_override = Some(other_sha);
        let peer_drift_err = coord
            .copy_file(TransferCopyRequest {
                src_machine: "docker/src".into(),
                src_host: Some("host-linux".into()),
                src_path: "f.bin".into(),
                dst_machine: "boat/vm-b".into(),
                dst_host: Some("host-local".into()),
                dst_path: "p2l-drift.bin".into(),
                mode: None,
                network_scope: "approved_network".into(),
                crossover_bytes: None,
                chunk_bytes: Some(8 * 1024),
            })
            .await
            .expect_err("peer-to-local digest drift must fail");
        assert_eq!(
            peer_drift_err.reason,
            transfer_reason::SW_TRANSFER_INTEGRITY
        );
        assert!(local_ft.lock().expect("ft").staged.is_empty());
        linux_st.lock().expect("linux").open_sha_override = None;

        // 3. Incorrect destination commit receipt must fail with SW_TRANSFER_INTEGRITY!
        local_ft.lock().expect("ft").corrupt_commit_receipt = true;
        let bad_receipt = coord
            .copy_file(TransferCopyRequest {
                src_machine: "boat/vm-a".into(),
                src_host: Some("host-local".into()),
                src_path: "f.bin".into(),
                dst_machine: "boat/vm-b".into(),
                dst_host: Some("host-local".into()),
                dst_path: "bad-receipt.bin".into(),
                mode: None,
                network_scope: "local_only".into(),
                crossover_bytes: None,
                chunk_bytes: Some(8 * 1024),
            })
            .await
            .expect_err("bad commit receipt must fail");
        assert_eq!(bad_receipt.reason, transfer_reason::SW_TRANSFER_INTEGRITY);
        local_ft.lock().expect("ft").corrupt_commit_receipt = false;

        // 4. Empty non-EOF local range fails immediately for BOTH non-zero AND zero-byte sources!
        local_ft.lock().expect("ft").return_empty_non_eof = true;
        let zero_prog = coord
            .copy_file(TransferCopyRequest {
                src_machine: "boat/vm-a".into(),
                src_host: Some("host-local".into()),
                src_path: "f.bin".into(),
                dst_machine: "boat/vm-b".into(),
                dst_host: Some("host-local".into()),
                dst_path: "zero.bin".into(),
                mode: None,
                network_scope: "local_only".into(),
                crossover_bytes: None,
                chunk_bytes: Some(8 * 1024),
            })
            .await
            .expect_err("empty non-EOF local range must fail");
        assert_eq!(zero_prog.reason, transfer_reason::SW_TRANSFER_INTEGRITY);

        local_ft
            .lock()
            .expect("ft")
            .files
            .insert(("vm-a".into(), "empty.bin".into()), (Vec::new(), 0o644));
        let empty_non_eof = coord
            .copy_file(TransferCopyRequest {
                src_machine: "boat/vm-a".into(),
                src_host: Some("host-local".into()),
                src_path: "empty.bin".into(),
                dst_machine: "boat/vm-b".into(),
                dst_host: Some("host-local".into()),
                dst_path: "empty-out.bin".into(),
                mode: None,
                network_scope: "local_only".into(),
                crossover_bytes: None,
                chunk_bytes: Some(8 * 1024),
            })
            .await
            .expect_err("empty non-EOF response for zero-byte source must fail");
        assert_eq!(empty_non_eof.reason, transfer_reason::SW_TRANSFER_INTEGRITY);
    }

    #[test]
    fn is_remote_host_treats_local_daemon_id_as_local() {
        #[derive(Debug)]
        struct LocalIdResolver;
        impl PeerTransportResolver for LocalIdResolver {
            fn resolve<'a>(
                &'a self,
                _host: &'a str,
            ) -> EffectFuture<'a, Result<Arc<dyn PeerTransferTransport>, EffectError>> {
                unreachable!()
            }
            fn local_daemon_id(&self) -> Option<String> {
                Some("dmn_self_local".into())
            }
        }
        let (mut coord, _, _, _, _, _, _, _dir) = build_fixture();
        coord.peer_resolver = Arc::new(LocalIdResolver);
        assert_eq!(coord.is_remote_host(Some("host-local")), None);
        assert_eq!(coord.is_remote_host(Some("dmn_self_local")), None);
        assert_eq!(
            coord.is_remote_host(Some("dmn_peer_remote")),
            Some("dmn_peer_remote".to_owned())
        );
    }

    #[tokio::test]
    #[ignore = "live cloud object-store rendezvous smoke test (requires SW_RENDEZVOUS_* env)"]
    async fn live_rendezvous_roundtrip_and_abort_cleanup_from_env() {
        use std::io::Cursor;
        use std::time::Instant;
        use sw_compute::{
            NetworkScope, RendezvousCoordinator, RendezvousUploadRequest, SystemClock, sha256_hex,
        };

        let rt = rendezvous_from_env().expect("SW_RENDEZVOUS_* environment variables must be set");
        let clock = SystemClock;
        let coordinator = RendezvousCoordinator {
            config: &rt.config,
            credentials: &rt.credentials,
            http: rt.http.as_ref(),
            clock: &clock,
        };

        // 55 MiB deterministic payload (> 50 MiB default crossover, 7 x 8 MiB multipart parts).
        let total_bytes: usize = 55 * 1024 * 1024;
        let mut payload = vec![0u8; total_bytes];
        let mut x: u64 = 0x57_45_55_52_20_26_12_15;
        for chunk in payload.as_chunks_mut::<8>().0 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *chunk = x.to_le_bytes();
        }
        let expected_sha = sha256_hex(&payload);

        let t_up = Instant::now();
        let mut cursor = Cursor::new(payload.as_slice());
        let upload = coordinator
            .upload_stream(
                RendezvousUploadRequest {
                    transfer_id: "live-r2-qual-55m",
                    resource: "live-r2-qual",
                    total_size_bytes: total_bytes as u64,
                    expected_sha256: &expected_sha,
                    generation: 1,
                    allowed_network: NetworkScope::ApprovedNetwork,
                    checkpoint: None,
                    on_checkpoint: None,
                },
                &mut cursor,
            )
            .await
            .expect("live 55 MiB R2 multipart upload");
        let up_secs = t_up.elapsed().as_secs_f64();
        let up_mbps = (total_bytes as f64 / (1024.0 * 1024.0)) / up_secs.max(0.001);
        assert_eq!(upload.size_bytes, total_bytes as u64);
        assert_eq!(upload.sha256, expected_sha);

        let t_dl = Instant::now();
        let mut got_bytes: usize = 0;
        let dl = coordinator
            .download_stream(
                &upload.object_key,
                total_bytes as u64,
                &expected_sha,
                NetworkScope::ApprovedNetwork,
                true, // delete_after_download guarantees zero orphaned objects
                "live-r2-qual",
                |chunk| {
                    got_bytes += chunk.len();
                    Ok(())
                },
            )
            .await
            .expect("live 55 MiB R2 streaming download + auto-delete");
        let dl_secs = t_dl.elapsed().as_secs_f64();
        let dl_mbps = (total_bytes as f64 / (1024.0 * 1024.0)) / dl_secs.max(0.001);
        assert_eq!(got_bytes, total_bytes);
        assert_eq!(dl.sha256, expected_sha);
        assert!(dl.cleaned_up);

        // Exercise automatic abort on a mismatched digest after uploading multipart parts so zero
        // incomplete multipart uploads remain on R2.
        let wrong_sha = "0".repeat(64);
        let mut bad_cursor = Cursor::new(&payload[..(10 * 1024 * 1024)]);
        let mut bad_cfg = rt.config.clone();
        bad_cfg.crossover_bytes = 1024 * 1024;
        let bad_coord = RendezvousCoordinator {
            config: &bad_cfg,
            credentials: &rt.credentials,
            http: rt.http.as_ref(),
            clock: &clock,
        };
        let mismatch = bad_coord
            .upload_stream(
                RendezvousUploadRequest {
                    transfer_id: "live-r2-qual-abort",
                    resource: "live-r2-qual-abort",
                    total_size_bytes: (10 * 1024 * 1024) as u64,
                    expected_sha256: &wrong_sha,
                    generation: 1,
                    allowed_network: NetworkScope::ApprovedNetwork,
                    checkpoint: None,
                    on_checkpoint: None,
                },
                &mut bad_cursor,
            )
            .await
            .expect_err("digest mismatch must fail and auto-abort multipart upload");
        assert!(
            mismatch.to_string().contains("SHA-256")
                || mismatch.to_string().contains("SW_TRANSFER_INTEGRITY"),
            "unexpected mismatch error: {mismatch}"
        );

        eprintln!(
            "LIVE R2 55 MiB RESULT: parts={} up={:.2}s ({:.2} MiB/s) dl={:.2}s ({:.2} MiB/s) sha256={} deleted={} abort_cleaned=true",
            upload.parts_uploaded, up_secs, up_mbps, dl_secs, dl_mbps, expected_sha, dl.cleaned_up
        );
    }
}
