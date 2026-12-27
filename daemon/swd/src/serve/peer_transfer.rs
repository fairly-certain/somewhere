//! Composition-root bridge wiring `sw-federation`'s `/v1/peers/transfers/*` data plane to local
//! compute `FileTransfer` instances and durable `OffloadArtifactStore`, plus the production
//! `reqwest` implementation of [`sw_compute::RendezvousHttp`] (with redirects disabled).

use std::collections::BTreeMap;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::sync::Arc;

use sw_compute::{
    AbortStagedRequest, Clock, CommitStagedRequest, DownloadRangeRequest, FileTransfer,
    FileTransferReply, Inventory, InventoryQuery, MAX_TRANSFER_CHUNK_BYTES, MachineState,
    OffloadArtifactStore, OperationContext, ProviderError, StageWriteRequest, TransferEntryKind,
    TransferStatRequest, normalize_sha256_hex, sha256_hex, validate_offload_artifact_id,
    validate_transfer_mode, validate_transfer_path,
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

#[path = "peer_transfer_copy.rs"]
pub(crate) mod copy;
#[path = "rendezvous_http.rs"]
mod rendezvous_http;

pub use rendezvous_http::ReqwestRendezvousHttp;

const MAX_CONCURRENT_ARTIFACT_IO: usize = 16;

#[derive(Clone)]
pub(super) struct LocalInstance {
    pub(super) id: String,
    pub(super) inventory: Option<Arc<dyn Inventory>>,
    pub(super) file_transfer: Option<Arc<dyn FileTransfer>>,
    pub(super) enroll: bool,
}

/// Bridges `sw-federation`'s `/v1/peers/transfers/*` endpoints to local compute instances and
/// Context-scoped durable offload artefacts.
pub(crate) struct SwdPeerTransferBackend {
    pub(super) instances: BTreeMap<String, LocalInstance>,
    pub(super) offload_artifacts: Arc<dyn OffloadArtifactStore>,
    pub(super) daemon: DaemonSlot,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) artifact_io_budget: Arc<tokio::sync::Semaphore>,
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
                    enroll: inst.constraints.allocation == sw_compute::Allocation::Enroll
                        && inst.constraints.isolation == sw_compute::Isolation::Process,
                },
            )
        })
        .collect();
    federation.set_transfer_backend(Arc::new(SwdPeerTransferBackend {
        instances: map,
        offload_artifacts: offload_artifacts.clone(),
        daemon: composer.daemon(),
        clock: clock.clone(),
        artifact_io_budget: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_ARTIFACT_IO)),
    }));
}

pub(super) fn effect_err(reason_code: Reason, msg: impl Into<String>) -> EffectError {
    EffectError {
        code: Code::Failed,
        reason: reason_code,
        message: msg.into(),
        chain: Vec::new(),
        retryable: false,
    }
}

pub(super) fn map_provider_err(err: ProviderError) -> EffectError {
    match err {
        ProviderError::Refused(r) => effect_err(r.reason, r.message),
        ProviderError::Failed { reason, message } => effect_err(reason, message),
        other => effect_err(transfer_reason::SW_TRANSFER_UNSUPPORTED, other.to_string()),
    }
}

impl SwdPeerTransferBackend {
    async fn inv_has(inst: &LocalInstance, name: &str) -> bool {
        let Some(inv) = inst.inventory.as_ref() else {
            return false;
        };
        let q = InventoryQuery {
            names: vec![name.to_owned()],
            ..InventoryQuery::default()
        };
        inv.observe(q).await.is_ok_and(|p| p.find(name).is_some())
    }

    pub(super) async fn resolve_target(
        &self,
        qualified: &str,
    ) -> Result<(LocalInstance, String), EffectError> {
        let trimmed = qualified.trim();
        let qualify_err = || {
            effect_err(
                transfer_reason::SW_TRANSFER_UNSUPPORTED,
                format!("machine target {trimmed:?} must be qualified as <instance>/<machine>"),
            )
        };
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
        let non_enroll: Vec<&LocalInstance> =
            self.instances.values().filter(|i| !i.enroll).collect();
        let mut enroll_match: Option<LocalInstance> = None;
        for inst in self.instances.values().filter(|i| i.enroll) {
            if Self::inv_has(inst, trimmed).await {
                if enroll_match.is_some() {
                    return Err(qualify_err());
                }
                enroll_match = Some(inst.clone());
            }
        }
        if let Some(inst) = enroll_match {
            if non_enroll.len() == 1 && Self::inv_has(non_enroll[0], trimmed).await {
                return Err(qualify_err());
            }
            return Ok((inst, trimmed.to_owned()));
        }
        if non_enroll.len() == 1 {
            return Ok((non_enroll[0].clone(), trimmed.to_owned()));
        }
        Err(qualify_err())
    }

    async fn run_artifact_io<T: Send + 'static>(
        &self,
        label: &'static str,
        work: impl FnOnce(Arc<dyn OffloadArtifactStore>) -> Result<T, EffectError> + Send + 'static,
    ) -> Result<T, EffectError> {
        let _permit = self
            .artifact_io_budget
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| {
                effect_err(
                    transfer_reason::SW_TRANSFER_UNSUPPORTED,
                    "artifact I/O budget closed",
                )
            })?;
        let store = self.offload_artifacts.clone();
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn_blocking(move || work(store));
        tasks
            .join_next()
            .await
            .ok_or_else(|| {
                effect_err(
                    transfer_reason::SW_TRANSFER_INTEGRITY,
                    format!("{label} worker exited without result"),
                )
            })?
            .map_err(|e| {
                effect_err(
                    transfer_reason::SW_TRANSFER_INTEGRITY,
                    format!("{label} worker failed: {e}"),
                )
            })?
    }

    pub(super) fn op_context(&self, session_id: &str) -> OperationContext {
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

    pub(super) async fn check_generation(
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

    pub(super) fn require_ft(
        &self,
        inst: &LocalInstance,
    ) -> Result<Arc<dyn FileTransfer>, EffectError> {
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
                    let aid = artifact_id.clone();
                    let ctx_id = context.clone();
                    let opened = self
                        .run_artifact_io("artifact open", move |store| {
                            store
                                .open_for_context(&aid, &ctx_id)
                                .map_err(|e| effect_err(transfer_reason::SW_TRANSFER_INTEGRITY, e))?
                                .ok_or_else(|| {
                                    effect_err(
                                        transfer_reason::SW_TRANSFER_UNSUPPORTED,
                                        "offload artifact not found in requested context",
                                    )
                                })
                        })
                        .await?;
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
                        mode: None,
                        max_chunk_bytes: DEFAULT_PEER_TRANSFER_CHUNK_BYTES,
                    })
                }
                PeerTransferTarget::MachineFile {
                    machine,
                    path,
                    expected_generation,
                } => {
                    let (inst, name) = self.resolve_target(machine).await?;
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
                            mode: st.mode.map(|m| m & 0o777).filter(|m| *m != 0),
                            max_chunk_bytes: max_chunk,
                        })
                    } else {
                        Ok(OpenedPeerTransfer {
                            total_size: None,
                            sha256: None,
                            generation: Some(live_gen),
                            mode: None,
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
                    let aid = artifact_id.clone();
                    let ctx_id = context.clone();
                    self.run_artifact_io("artifact read", move |store| {
                        let mut opened = store
                            .open_for_context(&aid, &ctx_id)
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
                    })
                    .await
                }
                PeerTransferTarget::MachineFile { machine, path, .. } => {
                    let (inst, name) = self.resolve_target(machine).await?;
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
            let (inst, name) = self.resolve_target(machine).await?;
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
            let (inst, name) = self.resolve_target(machine).await?;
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
            let (inst, name) = self.resolve_target(machine).await?;
            let clean_path = validate_transfer_path(path, &name).map_err(map_provider_err)?;
            let ft = self.require_ft(&inst)?;
            let op = self.op_context(session_id);
            match ft
                .abort_staged_file(
                    &op,
                    AbortStagedRequest {
                        machine: name,
                        stage_id: session_id.to_owned(),
                        path: clean_path,
                    },
                )
                .await
                .map_err(map_provider_err)?
            {
                FileTransferReply::NotRunning(s) => Err(effect_err(
                    transfer_reason::SW_TRANSFER_UNSUPPORTED,
                    format!("machine is {}", s.word()),
                )),
                FileTransferReply::Ok(()) => Ok(()),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serve::offload_artifacts::DiskOffloadArtifactStore;
    use sw_compute::{ManualClock, RendezvousHttp as _, RendezvousHttpRequest};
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
            artifact_io_budget: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_ARTIFACT_IO)),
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

    #[tokio::test(flavor = "current_thread")]
    async fn slow_artifact_read_never_blocks_single_worker_async_runtime() {
        use std::sync::Mutex;
        use sw_compute::{OffloadArtifactWriter, OpenedOffloadArtifact};

        #[derive(Debug)]
        struct BlockingStore {
            entered_tx: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
            release: Arc<std::sync::Condvar>,
            release_flag: Arc<Mutex<bool>>,
            path: std::path::PathBuf,
        }
        impl OffloadArtifactStore for BlockingStore {
            fn begin_write(
                &self,
                _: &str,
                _: &str,
            ) -> Result<Box<dyn OffloadArtifactWriter>, String> {
                unreachable!()
            }
            fn open_for_context(
                &self,
                _: &str,
                _: &str,
            ) -> Result<Option<OpenedOffloadArtifact>, String> {
                if let Some(tx) = self.entered_tx.lock().expect("entered lock").take() {
                    let _ = tx.send(());
                }
                let mut rel = self.release_flag.lock().expect("release lock");
                while !*rel {
                    rel = self.release.wait(rel).expect("wait release");
                }
                let file = std::fs::File::open(&self.path).expect("open fixture");
                Ok(Some(OpenedOffloadArtifact {
                    artifact_id: "oart_1234567890abcdef".into(),
                    file,
                    size_bytes: 5,
                    sha256: sha256_hex(b"hello"),
                    path: "out.bin".into(),
                }))
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let fixture = dir.path().join("art.bin");
        std::fs::write(&fixture, b"hello").expect("write fixture");
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let release = Arc::new(std::sync::Condvar::new());
        let release_flag = Arc::new(Mutex::new(false));

        let store = Arc::new(BlockingStore {
            entered_tx: Mutex::new(Some(entered_tx)),
            release: release.clone(),
            release_flag: release_flag.clone(),
            path: fixture,
        });
        let backend = Arc::new(SwdPeerTransferBackend {
            daemon: Composer::new().daemon(),
            clock: Arc::new(ManualClock::new(jiff::Timestamp::UNIX_EPOCH)),
            instances: BTreeMap::new(),
            offload_artifacts: store,
            artifact_io_budget: Arc::new(tokio::sync::Semaphore::new(4)),
        });

        let target = PeerTransferTarget::OffloadArtifact {
            artifact_id: "oart_1234567890abcdef".into(),
            context: "ctx".into(),
        };
        let b2 = backend.clone();
        let t2 = target.clone();
        let read_task = tokio::spawn(async move { b2.read_range("s1", &t2, None, 0, 16).await });

        // Wait until the blocking store worker has entered its blocking call!
        entered_rx.await.expect("blocking worker entered");
        // Unrelated async work MUST complete immediately on the single-worker runtime!
        let unrelated = tokio::spawn(async { 42u32 }).await.expect("unrelated task");
        assert_eq!(unrelated, 42);

        // Release the blocking read and verify completion.
        {
            let mut r = release_flag.lock().expect("release lock");
            *r = true;
            release.notify_all();
        }
        let data = read_task.await.expect("join").expect("read_range");
        assert_eq!(data.bytes, b"hello");
    }

    #[tokio::test]
    async fn abort_session_propagates_provider_error_and_succeeds_on_retry() {
        use std::sync::Mutex;
        use sw_compute::{
            CommitStagedReply, DownloadRangeReply, StageWriteReply, TransferCapabilities,
            TransferFuture, TransferStatReply,
        };

        #[derive(Debug, Default)]
        struct FailingAbortFt {
            staged: Mutex<std::collections::BTreeSet<String>>,
            fail_first_abort: Mutex<bool>,
        }
        impl FileTransfer for FailingAbortFt {
            fn capabilities(&self) -> TransferCapabilities {
                TransferCapabilities {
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
                    max_parallel: 1,
                    network_scope: sw_compute::NetworkScope::LocalOnly,
                }
            }
            fn stat_file<'a>(
                &'a self,
                _: &'a OperationContext,
                _: TransferStatRequest,
            ) -> TransferFuture<'a, TransferStatReply> {
                unreachable!()
            }
            fn download_range<'a>(
                &'a self,
                _: &'a OperationContext,
                _: DownloadRangeRequest,
            ) -> TransferFuture<'a, DownloadRangeReply> {
                unreachable!()
            }
            fn stage_write_range<'a>(
                &'a self,
                _: &'a OperationContext,
                req: StageWriteRequest,
            ) -> TransferFuture<'a, StageWriteReply> {
                self.staged.lock().expect("staged").insert(req.stage_id);
                let sha = sha256_hex(&req.data);
                let len = req.data.len() as u64;
                Box::pin(async move {
                    Ok(FileTransferReply::Ok(StageWriteReply {
                        bytes_written: len,
                        chunk_sha256: sha,
                    }))
                })
            }
            fn commit_staged_file<'a>(
                &'a self,
                _: &'a OperationContext,
                _: CommitStagedRequest,
            ) -> TransferFuture<'a, CommitStagedReply> {
                Box::pin(async {
                    Err(ProviderError::Failed {
                        reason: sw_compute::reason::SW_PROVIDER_FAILED,
                        message: "simulated commit rename failure".into(),
                    })
                })
            }
            fn abort_staged_file<'a>(
                &'a self,
                _: &'a OperationContext,
                req: AbortStagedRequest,
            ) -> TransferFuture<'a, ()> {
                let mut fail = self.fail_first_abort.lock().expect("fail flag");
                if *fail {
                    *fail = false;
                    return Box::pin(async {
                        Err(ProviderError::Failed {
                            reason: sw_compute::reason::SW_PROVIDER_FAILED,
                            message: "transient abort failure".into(),
                        })
                    });
                }
                self.staged.lock().expect("staged").remove(&req.stage_id);
                Box::pin(async { Ok(FileTransferReply::Ok(())) })
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(jiff::Timestamp::UNIX_EPOCH));
        let store: Arc<dyn OffloadArtifactStore> = Arc::new(
            DiskOffloadArtifactStore::open(dir.path(), clock.clone()).expect("open store"),
        );
        let ft = Arc::new(FailingAbortFt {
            staged: Mutex::new(std::collections::BTreeSet::new()),
            fail_first_abort: Mutex::new(true),
        });
        let mut instances = BTreeMap::new();
        instances.insert(
            "docker".into(),
            LocalInstance {
                id: "docker".into(),
                inventory: None,
                file_transfer: Some(ft.clone()),
                enroll: false,
            },
        );
        let backend = SwdPeerTransferBackend {
            daemon: Composer::new().daemon(),
            clock,
            instances,
            offload_artifacts: store,
            artifact_io_budget: Arc::new(tokio::sync::Semaphore::new(4)),
        };
        let target = PeerTransferTarget::MachineFile {
            machine: "docker/app".into(),
            path: "out.bin".into(),
            expected_generation: None,
        };
        backend
            .stage_write_range("ptx_retry", &target, None, 0, b"data".to_vec())
            .await
            .expect("stage");
        assert!(
            backend
                .commit_session(
                    "ptx_retry",
                    &target,
                    None,
                    &PeerTransferCommitRequest {
                        expected_size: 4,
                        expected_sha256: sha256_hex(b"data"),
                        mode: 0o644,
                    },
                )
                .await
                .is_err()
        );
        // First abort MUST propagate provider error (preserving retry handle in sw-federation)!
        assert!(backend.abort_session("ptx_retry", &target).await.is_err());
        assert!(ft.staged.lock().expect("staged").contains("ptx_retry"));
        // Second abort succeeds and clears staging!
        backend
            .abort_session("ptx_retry", &target)
            .await
            .expect("second abort succeeds");
        assert!(ft.staged.lock().expect("staged").is_empty());
    }

    #[tokio::test]
    async fn resolve_target_excludes_enroll_from_single_provider_fallback_and_allows_explicit_or_unique_enrolled()
     {
        use sw_compute::{
            CoverageScope, InventoryPage, PageCoverage, Platform, Resource, ResourceGeneration,
            ResourceId,
        };
        use sw_kernel::CoverageStatus;

        #[derive(Debug)]
        struct NamedInv(Vec<String>);
        impl Inventory for NamedInv {
            fn observe<'a>(
                &'a self,
                query: InventoryQuery,
            ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
                Box::pin(async move {
                    let resources = self
                        .0
                        .iter()
                        .filter(|n| query.names.is_empty() || query.names.contains(n))
                        .map(|n| Resource {
                            id: ResourceId(n.clone()),
                            name: n.clone(),
                            external_id: None,
                            state: MachineState::Running,
                            generation: ResourceGeneration(1),
                            platform: Platform {
                                os: "linux".into(),
                                arch: "amd64".into(),
                            },
                            memory_mib: None,
                            actions: Default::default(),
                            idle_since: None,
                            provenance: None,
                            channel: None,
                            address: None,
                            metadata: BTreeMap::new(),
                        })
                        .collect();
                    Ok(InventoryPage {
                        resources,
                        coverage: vec![PageCoverage {
                            scope: CoverageScope::Inventory,
                            status: CoverageStatus::Checked,
                            complete: true,
                            detail: None,
                        }],
                        etag: None,
                        not_modified: false,
                    })
                })
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(jiff::Timestamp::UNIX_EPOCH));
        let store: Arc<dyn OffloadArtifactStore> = Arc::new(
            DiskOffloadArtifactStore::open(dir.path(), clock.clone()).expect("open store"),
        );
        let mut instances = BTreeMap::new();
        instances.insert(
            "local".into(),
            LocalInstance {
                id: "local".into(),
                inventory: Some(Arc::new(NamedInv(vec!["vm-1".into(), "shared".into()]))),
                file_transfer: None,
                enroll: false,
            },
        );
        instances.insert(
            "hostdir".into(),
            LocalInstance {
                id: "hostdir".into(),
                inventory: Some(Arc::new(NamedInv(vec!["my-app".into(), "shared".into()]))),
                file_transfer: None,
                enroll: true,
            },
        );
        let backend = SwdPeerTransferBackend {
            daemon: Composer::new().daemon(),
            clock,
            instances,
            offload_artifacts: store,
            artifact_io_budget: Arc::new(tokio::sync::Semaphore::new(4)),
        };

        // Bare VM name falls back to the single non-Enroll instance ("local").
        let (inst, name) = backend.resolve_target("vm-1").await.expect("bare vm");
        assert_eq!(inst.id, "local");
        assert_eq!(name, "vm-1");

        // Explicit hostdir/<name> always works.
        let (inst, name) = backend
            .resolve_target("hostdir/my-app")
            .await
            .expect("explicit hostdir");
        assert_eq!(inst.id, "hostdir");
        assert_eq!(name, "my-app");

        // Bare name uniquely matching an enrolled machine resolves to hostdir.
        let (inst, name) = backend
            .resolve_target("my-app")
            .await
            .expect("unique enroll");
        assert_eq!(inst.id, "hostdir");
        assert_eq!(name, "my-app");

        // Name present on both local and hostdir requires explicit qualification.
        assert!(backend.resolve_target("shared").await.is_err());

        // With two non-Enroll instances, bare non-enrolled name requires qualification.
        let mut two = backend.instances.clone();
        two.insert(
            "apple".into(),
            LocalInstance {
                id: "apple".into(),
                inventory: None,
                file_transfer: None,
                enroll: false,
            },
        );
        let backend_two = SwdPeerTransferBackend {
            daemon: backend.daemon.clone(),
            clock: backend.clock.clone(),
            instances: two,
            offload_artifacts: backend.offload_artifacts.clone(),
            artifact_io_budget: backend.artifact_io_budget.clone(),
        };
        assert!(backend_two.resolve_target("vm-1").await.is_err());
    }
}
