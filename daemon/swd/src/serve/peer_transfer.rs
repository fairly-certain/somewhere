//! Composition-root bridge wiring `sw-federation`'s `/v1/peers/transfers/*` data plane to local
//! compute `FileTransfer` instances and durable `OffloadArtifactStore`, plus the production
//! `reqwest` implementation of [`sw_compute::RendezvousHttp`] (with redirects disabled).

use std::collections::BTreeMap;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::sync::Arc;
use std::time::Duration;

use sw_compute::{
    AbortStagedRequest, Clock, CommitStagedRequest, DownloadRangeRequest, FileTransfer,
    FileTransferReply, Inventory, InventoryQuery, MAX_TRANSFER_CHUNK_BYTES, MachineState,
    OffloadArtifactStore, OperationContext, ProviderError, RendezvousHttp, RendezvousHttpRequest,
    RendezvousHttpResponse, StageWriteRequest, TransferEntryKind, TransferStatRequest,
    normalize_sha256_hex, sha256_hex, validate_offload_artifact_id, validate_transfer_mode,
    validate_transfer_path,
};
use sw_core::{Composer, DaemonSlot};
use sw_federation::Federation;
use sw_federation::peers::Peer;
use sw_federation::transfer::{
    DEFAULT_PEER_TRANSFER_CHUNK_BYTES, OpenedPeerTransfer, PeerTransferBackend,
    PeerTransferCommitReceipt, PeerTransferCommitRequest, PeerTransferDirection,
    PeerTransferOpenRequest, PeerTransferRangeData, PeerTransferTarget, reason as transfer_reason,
};
use sw_kernel::{
    CapabilityName, Code, DaemonId, DaemonIdentity, EffectError, EffectFuture, OperationId, Reason,
};

const RENDEZVOUS_HTTP_TIMEOUT: Duration = Duration::from_secs(120);

/// Production [`RendezvousHttp`] implementation backed by `reqwest::Client` with HTTP redirects
/// disabled so SigV4 / Bearer credentials can never be forwarded to an untrusted origin.
#[derive(Debug, Clone)]
pub struct ReqwestRendezvousHttp {
    client: reqwest::Client,
}

impl ReqwestRendezvousHttp {
    /// Builds a redirect-free HTTPS client for brokered R2/S3/GCS rendezvous.
    pub fn new() -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(RENDEZVOUS_HTTP_TIMEOUT)
            .build()
            .map_err(|e| format!("build rendezvous HTTP client: {e}"))?;
        Ok(Self { client })
    }
}

impl RendezvousHttp for ReqwestRendezvousHttp {
    fn send<'a>(
        &'a self,
        request: RendezvousHttpRequest,
    ) -> EffectFuture<'a, Result<RendezvousHttpResponse, ProviderError>> {
        let client = self.client.clone();
        Box::pin(async move {
            let method = reqwest::Method::from_bytes(request.method.as_bytes()).map_err(|e| {
                ProviderError::Failed {
                    reason: sw_compute::reason::SW_PROVIDER_FAILED,
                    message: format!("invalid rendezvous HTTP method: {e}"),
                }
            })?;
            let mut builder = client.request(method, &request.url);
            for (k, v) in &request.headers {
                builder = builder.header(k.as_str(), v.as_str());
            }
            if !request.body.is_empty() {
                builder = builder.body(request.body);
            }
            let resp = builder.send().await.map_err(|e| ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: format!(
                    "rendezvous HTTP request failed (timeout={}, connect={})",
                    e.is_timeout(),
                    e.is_connect()
                ),
            })?;
            let status = resp.status().as_u16();
            let mut headers = BTreeMap::new();
            for (name, value) in resp.headers() {
                if let Ok(s) = value.to_str() {
                    headers.insert(name.as_str().to_ascii_lowercase(), s.to_owned());
                }
            }
            let body = resp
                .bytes()
                .await
                .map_err(|e| ProviderError::Failed {
                    reason: sw_compute::reason::SW_PROVIDER_FAILED,
                    message: format!("read rendezvous HTTP body failed: {e}"),
                })?
                .to_vec();
            Ok(RendezvousHttpResponse {
                status,
                headers,
                body,
            })
        })
    }
}

#[derive(Clone)]
struct LocalInstance {
    id: String,
    inventory: Option<Arc<dyn Inventory>>,
    file_transfer: Option<Arc<dyn FileTransfer>>,
}

/// Bridges `sw-federation`'s `/v1/peers/transfers/*` endpoints to local compute instances and
/// Context-scoped durable offload artefacts.
pub(crate) struct SwdPeerTransferBackend {
    instances: BTreeMap<String, LocalInstance>,
    offload_artifacts: Arc<dyn OffloadArtifactStore>,
    daemon: DaemonSlot,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for SwdPeerTransferBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SwdPeerTransferBackend")
            .field("instance_count", &self.instances.len())
            .finish_non_exhaustive()
    }
}

/// Attaches [`SwdPeerTransferBackend`] onto `federation` from the composed instance registry.
pub(crate) fn attach(
    federation: &Federation,
    composer: &Composer,
    offload_artifacts: &Arc<dyn OffloadArtifactStore>,
    clock: &Arc<dyn Clock>,
) {
    let map = composer
        .instances()
        .map(|inst| {
            (
                inst.id.as_str().to_owned(),
                LocalInstance {
                    id: inst.id.as_str().to_owned(),
                    inventory: inst.inventory.clone(),
                    file_transfer: inst.file_transfer(),
                },
            )
        })
        .collect();
    federation.set_transfer_backend(Arc::new(SwdPeerTransferBackend {
        instances: map,
        offload_artifacts: offload_artifacts.clone(),
        daemon: composer.daemon(),
        clock: clock.clone(),
    }));
}

fn effect_err(reason_code: Reason, msg: impl Into<String>) -> EffectError {
    EffectError {
        code: Code::Failed,
        reason: reason_code,
        message: msg.into(),
        chain: Vec::new(),
        retryable: false,
    }
}

fn map_provider_err(err: ProviderError) -> EffectError {
    match err {
        ProviderError::Refused(r) => effect_err(r.reason, r.message),
        ProviderError::Failed { reason, message } => effect_err(reason, message),
        other => effect_err(transfer_reason::SW_TRANSFER_UNSUPPORTED, other.to_string()),
    }
}

impl SwdPeerTransferBackend {
    fn resolve_instance(&self, qualified: &str) -> Result<(LocalInstance, String), EffectError> {
        let trimmed = qualified.trim();
        if let Some((inst_id, name)) = trimmed.split_once('/') {
            let inst = self.instances.get(inst_id).ok_or_else(|| {
                effect_err(
                    transfer_reason::SW_TRANSFER_UNSUPPORTED,
                    format!("unknown local compute instance {inst_id:?}"),
                )
            })?;
            return Ok((inst.clone(), name.to_owned()));
        }
        if self.instances.len() == 1
            && let Some(inst) = self.instances.values().next()
        {
            return Ok((inst.clone(), trimmed.to_owned()));
        }
        Err(effect_err(
            transfer_reason::SW_TRANSFER_UNSUPPORTED,
            format!("machine target {trimmed:?} must be qualified as <instance>/<machine>"),
        ))
    }

    fn op_context(&self, session_id: &str) -> OperationContext {
        let now = self.clock.now();
        let daemon_id = self
            .daemon
            .get()
            .map(|d| d.info().id)
            .unwrap_or_else(|| DaemonId::from_parts(now, 1));
        let digest = sha256_hex(session_id.as_bytes());
        let seq = u128::from_str_radix(&digest[..16], 16).unwrap_or(1);
        let cap = CapabilityName::new(sw_names::MACHINE_TRANSFER_V1)
            .unwrap_or_else(|_| unreachable!("static capability name is valid"));
        OperationContext::unleased(
            OperationId::from_parts(now, seq),
            DaemonIdentity::alone(daemon_id),
            cap,
            None,
        )
    }

    async fn check_generation(
        &self,
        inst: &LocalInstance,
        machine: &str,
        expected: Option<u64>,
    ) -> Result<u64, EffectError> {
        let Some(inventory) = inst.inventory.as_ref() else {
            return Ok(expected.unwrap_or(0));
        };
        let page = inventory
            .observe(InventoryQuery {
                names: vec![machine.to_owned()],
                ..InventoryQuery::default()
            })
            .await
            .map_err(map_provider_err)?;
        let Some(res) = page.find(machine) else {
            return Err(effect_err(
                transfer_reason::SW_TRANSFER_UNSUPPORTED,
                format!("machine {machine} not found on instance {}", inst.id),
            ));
        };
        if res.state != MachineState::Running {
            return Err(effect_err(
                transfer_reason::SW_TRANSFER_UNSUPPORTED,
                format!("machine {machine} is {}", res.state.word()),
            ));
        }
        let live_gen = res.generation.0;
        if let Some(exp) = expected
            && live_gen != exp
        {
            return Err(effect_err(
                transfer_reason::SW_TRANSFER_GENERATION_CHANGED,
                format!(
                    "machine {machine} moved from generation {exp} to {live_gen}; restart transfer"
                ),
            ));
        }
        Ok(live_gen)
    }

    fn require_ft(&self, inst: &LocalInstance) -> Result<Arc<dyn FileTransfer>, EffectError> {
        inst.file_transfer.clone().ok_or_else(|| {
            effect_err(
                transfer_reason::SW_TRANSFER_UNSUPPORTED,
                format!("instance {} does not expose FileTransfer", inst.id),
            )
        })
    }
}

impl PeerTransferBackend for SwdPeerTransferBackend {
    fn open_session<'a>(
        &'a self,
        _caller: &'a Peer,
        session_id: &'a str,
        req: &'a PeerTransferOpenRequest,
    ) -> EffectFuture<'a, Result<OpenedPeerTransfer, EffectError>> {
        Box::pin(async move {
            match &req.target {
                PeerTransferTarget::OffloadArtifact {
                    artifact_id,
                    context,
                } => {
                    if req.direction != PeerTransferDirection::Pull {
                        return Err(effect_err(
                            transfer_reason::SW_TRANSFER_UNSUPPORTED,
                            "offload artefacts are immutable and support pull only",
                        ));
                    }
                    if !validate_offload_artifact_id(artifact_id) {
                        return Err(effect_err(
                            transfer_reason::SW_TRANSFER_UNSUPPORTED,
                            "invalid offload artifact identifier",
                        ));
                    }
                    let opened = self
                        .offload_artifacts
                        .open_for_context(artifact_id, context)
                        .map_err(|e| effect_err(transfer_reason::SW_TRANSFER_INTEGRITY, e))?
                        .ok_or_else(|| {
                            effect_err(
                                transfer_reason::SW_TRANSFER_UNSUPPORTED,
                                "offload artifact not found in requested context",
                            )
                        })?;
                    Ok(OpenedPeerTransfer {
                        total_size: Some(opened.size_bytes),
                        sha256: Some(
                            opened
                                .sha256
                                .strip_prefix("sha256:")
                                .unwrap_or(&opened.sha256)
                                .to_owned(),
                        ),
                        generation: None,
                        max_chunk_bytes: DEFAULT_PEER_TRANSFER_CHUNK_BYTES,
                    })
                }
                PeerTransferTarget::MachineFile {
                    machine,
                    path,
                    expected_generation,
                } => {
                    let (inst, name) = self.resolve_instance(machine)?;
                    let clean_path =
                        validate_transfer_path(path, &name).map_err(map_provider_err)?;
                    let ft = self.require_ft(&inst)?;
                    let op = self.op_context(session_id);
                    let live_gen = self
                        .check_generation(&inst, &name, *expected_generation)
                        .await?;
                    let caps = ft.capabilities();
                    let max_chunk = caps
                        .max_request_bytes
                        .min(caps.max_response_bytes)
                        .clamp(4096, MAX_TRANSFER_CHUNK_BYTES);
                    if req.direction == PeerTransferDirection::Pull {
                        let st = match ft
                            .stat_file(
                                &op,
                                TransferStatRequest {
                                    machine: name,
                                    path: clean_path,
                                },
                            )
                            .await
                            .map_err(map_provider_err)?
                        {
                            FileTransferReply::NotRunning(s) => {
                                return Err(effect_err(
                                    transfer_reason::SW_TRANSFER_UNSUPPORTED,
                                    format!("machine is {}", s.word()),
                                ));
                            }
                            FileTransferReply::Ok(s) => s,
                        };
                        if !st.exists || st.kind != Some(TransferEntryKind::Regular) {
                            return Err(effect_err(
                                transfer_reason::SW_TRANSFER_UNSUPPORTED,
                                "remote source must be an existing regular file",
                            ));
                        }
                        Ok(OpenedPeerTransfer {
                            total_size: Some(st.size),
                            sha256: st.sha256,
                            generation: Some(live_gen),
                            max_chunk_bytes: max_chunk,
                        })
                    } else {
                        Ok(OpenedPeerTransfer {
                            total_size: None,
                            sha256: None,
                            generation: Some(live_gen),
                            max_chunk_bytes: max_chunk,
                        })
                    }
                }
            }
        })
    }

    fn read_range<'a>(
        &'a self,
        session_id: &'a str,
        target: &'a PeerTransferTarget,
        expected_generation: Option<u64>,
        offset: u64,
        length: u64,
    ) -> EffectFuture<'a, Result<PeerTransferRangeData, EffectError>> {
        Box::pin(async move {
            match target {
                PeerTransferTarget::OffloadArtifact {
                    artifact_id,
                    context,
                } => {
                    let mut opened = self
                        .offload_artifacts
                        .open_for_context(artifact_id, context)
                        .map_err(|e| effect_err(transfer_reason::SW_TRANSFER_INTEGRITY, e))?
                        .ok_or_else(|| {
                            effect_err(
                                transfer_reason::SW_TRANSFER_UNSUPPORTED,
                                "offload artifact not found in requested context",
                            )
                        })?;
                    let total = opened.size_bytes;
                    let start = offset.min(total);
                    let want = length.min(total.saturating_sub(start)) as usize;
                    opened.file.seek(SeekFrom::Start(start)).map_err(|e| {
                        effect_err(transfer_reason::SW_TRANSFER_INTEGRITY, e.to_string())
                    })?;
                    let mut buf = vec![0u8; want];
                    let mut filled = 0usize;
                    while filled < want {
                        let n = opened.file.read(&mut buf[filled..]).map_err(|e| {
                            effect_err(transfer_reason::SW_TRANSFER_INTEGRITY, e.to_string())
                        })?;
                        if n == 0 {
                            break;
                        }
                        filled += n;
                    }
                    buf.truncate(filled);
                    let eof = start.saturating_add(filled as u64) >= total;
                    Ok(PeerTransferRangeData {
                        chunk_sha256: sha256_hex(&buf),
                        total_size: total,
                        eof,
                        bytes: buf,
                    })
                }
                PeerTransferTarget::MachineFile { machine, path, .. } => {
                    let (inst, name) = self.resolve_instance(machine)?;
                    let clean_path =
                        validate_transfer_path(path, &name).map_err(map_provider_err)?;
                    let ft = self.require_ft(&inst)?;
                    let op = self.op_context(session_id);
                    let _ = self
                        .check_generation(&inst, &name, expected_generation)
                        .await?;
                    match ft
                        .download_range(
                            &op,
                            DownloadRangeRequest {
                                machine: name,
                                path: clean_path,
                                offset,
                                length,
                            },
                        )
                        .await
                        .map_err(map_provider_err)?
                    {
                        FileTransferReply::NotRunning(s) => Err(effect_err(
                            transfer_reason::SW_TRANSFER_UNSUPPORTED,
                            format!("machine is {}", s.word()),
                        )),
                        FileTransferReply::Ok(r) => Ok(PeerTransferRangeData {
                            chunk_sha256: r.chunk_sha256,
                            total_size: r.total_size,
                            eof: r.eof,
                            bytes: r.data,
                        }),
                    }
                }
            }
        })
    }

    fn stage_write_range<'a>(
        &'a self,
        session_id: &'a str,
        target: &'a PeerTransferTarget,
        expected_generation: Option<u64>,
        offset: u64,
        data: Vec<u8>,
    ) -> EffectFuture<'a, Result<(), EffectError>> {
        Box::pin(async move {
            let PeerTransferTarget::MachineFile { machine, path, .. } = target else {
                return Err(effect_err(
                    transfer_reason::SW_TRANSFER_UNSUPPORTED,
                    "push is supported only for MachineFile targets",
                ));
            };
            let (inst, name) = self.resolve_instance(machine)?;
            let clean_path = validate_transfer_path(path, &name).map_err(map_provider_err)?;
            let ft = self.require_ft(&inst)?;
            let op = self.op_context(session_id);
            let _ = self
                .check_generation(&inst, &name, expected_generation)
                .await?;
            match ft
                .stage_write_range(
                    &op,
                    StageWriteRequest {
                        machine: name,
                        stage_id: session_id.to_owned(),
                        path: clean_path,
                        offset,
                        data,
                    },
                )
                .await
                .map_err(map_provider_err)?
            {
                FileTransferReply::NotRunning(s) => Err(effect_err(
                    transfer_reason::SW_TRANSFER_UNSUPPORTED,
                    format!("machine is {}", s.word()),
                )),
                FileTransferReply::Ok(_) => Ok(()),
            }
        })
    }

    fn commit_session<'a>(
        &'a self,
        session_id: &'a str,
        target: &'a PeerTransferTarget,
        expected_generation: Option<u64>,
        commit: &'a PeerTransferCommitRequest,
    ) -> EffectFuture<'a, Result<PeerTransferCommitReceipt, EffectError>> {
        Box::pin(async move {
            let PeerTransferTarget::MachineFile { machine, path, .. } = target else {
                return Err(effect_err(
                    transfer_reason::SW_TRANSFER_UNSUPPORTED,
                    "commit is supported only for MachineFile targets",
                ));
            };
            let (inst, name) = self.resolve_instance(machine)?;
            let clean_path = validate_transfer_path(path, &name).map_err(map_provider_err)?;
            let expected_sha =
                normalize_sha256_hex(&commit.expected_sha256, &name).map_err(map_provider_err)?;
            let mode = validate_transfer_mode(commit.mode, &name).map_err(map_provider_err)?;
            let ft = self.require_ft(&inst)?;
            let op = self.op_context(session_id);
            let live_gen = self
                .check_generation(&inst, &name, expected_generation)
                .await?;
            match ft
                .commit_staged_file(
                    &op,
                    CommitStagedRequest {
                        machine: name,
                        stage_id: session_id.to_owned(),
                        path: clean_path,
                        expected_size: commit.expected_size,
                        expected_sha256: expected_sha,
                        mode,
                    },
                )
                .await
                .map_err(map_provider_err)?
            {
                FileTransferReply::NotRunning(s) => Err(effect_err(
                    transfer_reason::SW_TRANSFER_UNSUPPORTED,
                    format!("machine is {}", s.word()),
                )),
                FileTransferReply::Ok(c) => Ok(PeerTransferCommitReceipt {
                    session_id: session_id.to_owned(),
                    size_bytes: c.size,
                    sha256: c.sha256,
                    mode: c.mode,
                    generation: Some(live_gen),
                }),
            }
        })
    }

    fn abort_session<'a>(
        &'a self,
        session_id: &'a str,
        target: &'a PeerTransferTarget,
    ) -> EffectFuture<'a, Result<(), EffectError>> {
        Box::pin(async move {
            let PeerTransferTarget::MachineFile { machine, path, .. } = target else {
                return Ok(());
            };
            let Ok((inst, name)) = self.resolve_instance(machine) else {
                return Ok(());
            };
            let Ok(clean_path) = validate_transfer_path(path, &name) else {
                return Ok(());
            };
            let Some(ft) = inst.file_transfer.as_ref() else {
                return Ok(());
            };
            let op = self.op_context(session_id);
            let _ = ft
                .abort_staged_file(
                    &op,
                    AbortStagedRequest {
                        machine: name,
                        stage_id: session_id.to_owned(),
                        path: clean_path,
                    },
                )
                .await;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serve::offload_artifacts::DiskOffloadArtifactStore;
    use sw_compute::ManualClock;
    use sw_core::Composer;
    use sw_federation::peers::Role;

    #[tokio::test]
    async fn offload_artifact_transfer_enforces_context_isolation_and_streams_verified_ranges() {
        let dir = tempfile::tempdir().expect("tempdir");
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(jiff::Timestamp::UNIX_EPOCH));
        let store: Arc<dyn OffloadArtifactStore> = Arc::new(
            DiskOffloadArtifactStore::open(dir.path(), clock.clone()).expect("open store"),
        );
        let mut writer = store
            .begin_write("ctx-alpha", "out/result.bin")
            .expect("begin_write");
        writer
            .write_chunk(b"hello federated offload artifact")
            .expect("write_chunk");
        let stored = writer.commit(None).expect("commit");

        let backend = SwdPeerTransferBackend {
            daemon: Composer::new().daemon(),
            clock,
            instances: BTreeMap::new(),
            offload_artifacts: store,
        };
        let caller = Peer {
            daemon: DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1).to_string(),
            epoch: 1,
            node: "node-1".into(),
            login: Some("alice@example.com".into()),
            tags: Vec::new(),
            roles: vec![Role::Authority],
            display_name: None,
            address: None,
            endpoints: Vec::new(),
            build: None,
            this: false,
            enrolled_at: jiff::Timestamp::UNIX_EPOCH,
            revoked_at: None,
            quarantined: None,
            node_role: Default::default(),
            account_scopes: Vec::new(),
            release: None,
            protocols: None,
            contexts: Vec::new(),
            bundles: Vec::new(),
            update_status: None,
        };
        let cross_ctx = backend
            .open_session(
                &caller,
                "ptx_cross",
                &PeerTransferOpenRequest {
                    direction: PeerTransferDirection::Pull,
                    target: PeerTransferTarget::OffloadArtifact {
                        artifact_id: stored.artifact_id.clone(),
                        context: "ctx-beta".into(),
                    },
                    network_scope: "approved_network".into(),
                    expected_size: None,
                    expected_sha256: None,
                    mode: None,
                    chunk_bytes: None,
                    ttl_secs: None,
                },
            )
            .await;
        assert!(cross_ctx.is_err(), "cross-context read must be refused");

        let target = PeerTransferTarget::OffloadArtifact {
            artifact_id: stored.artifact_id.clone(),
            context: "ctx-alpha".into(),
        };
        let opened = backend
            .open_session(
                &caller,
                "ptx_ok",
                &PeerTransferOpenRequest {
                    direction: PeerTransferDirection::Pull,
                    target: target.clone(),
                    network_scope: "approved_network".into(),
                    expected_size: None,
                    expected_sha256: None,
                    mode: None,
                    chunk_bytes: None,
                    ttl_secs: None,
                },
            )
            .await
            .expect("same-context open");
        assert_eq!(opened.total_size, Some(stored.size_bytes));
        let chunk = backend
            .read_range("ptx_ok", &target, None, 0, 1024)
            .await
            .expect("read range");
        assert!(chunk.eof);
        assert_eq!(chunk.bytes, b"hello federated offload artifact");
    }

    #[tokio::test]
    async fn reqwest_rendezvous_http_never_follows_redirects() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 1024];
            let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await;
            let reply = b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/steal\r\nContent-Length: 0\r\n\r\n";
            let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, reply).await;
        });

        let client = ReqwestRendezvousHttp::new().expect("build client");
        let mut headers = BTreeMap::new();
        headers.insert("authorization".into(), "Bearer secret-token".into());
        let resp = client
            .send(RendezvousHttpRequest {
                method: "GET".into(),
                url: format!("http://{addr}/object"),
                headers,
                body: Vec::new(),
            })
            .await
            .expect("redirect response returned directly");
        assert_eq!(resp.status, 302);
        let _ = server.await;
    }
}
