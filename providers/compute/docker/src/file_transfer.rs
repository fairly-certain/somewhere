//! Native [`FileTransfer`] adapter for Docker containers over Docker Engine's archive API
//! (`HEAD`, `GET`, and `PUT /containers/{id}/archive`) paired with confined atomic sibling
//! publication and automatic size-aware bounded range fallback for large files (> 4 MiB).

use std::sync::Arc;

use jiff::Timestamp;
use sw_compute::{
    AbortStagedRequest, Action, CommitStagedReply, CommitStagedRequest, DownloadRangeReply,
    DownloadRangeRequest, Executor, ExecutorTransferFallback, FileTransfer, FileTransferReply,
    MAX_TRANSFER_CHUNK_BYTES, OperationContext, ProviderError, ProviderRefusal, RunReply,
    RunRequest, StageWriteReply, StageWriteRequest, TransferCapabilities, TransferEntryKind,
    TransferFuture, TransferStatReply, TransferStatRequest, normalize_sha256_hex, reason,
    sha256_hex, transfer, validate_stage_id, validate_transfer_mode, validate_transfer_path,
};

use crate::archive_api::{
    ATOMIC_COMMIT_SCRIPT, ENSURE_PARENT_SCRIPT, MAX_DIRECT_ARCHIVE_BYTES, PathStatHeader,
    classify_docker_mode, decode_base64_header, split_parent_and_leaf,
};
use crate::engine::EngineError;
use crate::exec::home as container_home;
use crate::instance::{Docker, Found, before, generation, refuse};
use crate::stage::{StageKey, StagedStore};
use crate::tar::{decode_single_entry_tar, encode_single_file_tar};
use crate::wire::{ContainerInspect, ContainerStatus};

/// Threshold above which partial-range reads delegate to `ExecutorTransferFallback` so
/// ranged downloads never re-fetch the whole container archive per chunk.
const DIRECT_PARTIAL_RANGE_LIMIT: u64 = 256 * 1024;

/// Native Docker [`FileTransfer`] implementation.
pub(crate) struct DockerFileTransfer {
    docker: Arc<Docker>,
    fallback: ExecutorTransferFallback,
    staged: StagedStore,
}

impl std::fmt::Debug for DockerFileTransfer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DockerFileTransfer")
            .field("id", &self.docker.id)
            .finish_non_exhaustive()
    }
}

struct DockerExecBridge(Arc<Docker>);

impl Executor for DockerExecBridge {
    fn run<'a>(
        &'a self,
        op: &'a OperationContext,
        request: RunRequest,
    ) -> sw_kernel_types::EffectFuture<'a, Result<RunReply, ProviderError>> {
        Box::pin(async move { self.0.run_command(op, request).await })
    }

    fn reconcile<'a>(
        &'a self,
        _lookup: &'a sw_compute::LookupContext,
        _request: &'a RunRequest,
    ) -> sw_kernel_types::EffectFuture<'a, Result<sw_kernel_types::Disposition, ProviderError>>
    {
        let id = self.0.id.to_string();
        Box::pin(async move {
            Ok(sw_kernel_types::Disposition::Unknown {
                observation: sw_kernel_types::Observation {
                    provider: id,
                    native: serde_json::Value::Null,
                },
            })
        })
    }
}

impl DockerFileTransfer {
    pub(crate) fn new(docker: Docker) -> Self {
        let shared = Arc::new(docker);
        let exec: Arc<dyn Executor> = Arc::new(DockerExecBridge(shared.clone()));
        Self {
            docker: shared,
            fallback: ExecutorTransferFallback::new(exec),
            staged: StagedStore::default(),
        }
    }

    async fn running_container(
        &self,
        op: &OperationContext,
        machine: &str,
    ) -> Result<Result<ContainerInspect, sw_compute::MachineState>, ProviderError> {
        self.docker.in_time(op, &Action::EXEC)?;
        self.docker
            .engine
            .known(op.deadline)
            .await
            .map_err(|e| before(&Action::EXEC, e))?;
        let inspected = match self
            .docker
            .find(machine, op.deadline)
            .await
            .map_err(|e| before(&Action::EXEC, e))?
        {
            Found::Ours(c) => *c,
            Found::Foreign | Found::Absent => {
                return Err(refuse(
                    &Action::EXEC,
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    machine,
                    format!("machine {machine} is not listed on {}", self.docker.id),
                ));
            }
        };
        let status = inspected.state.status;
        if status != ContainerStatus::Running {
            return Ok(Err(status.machine_state()));
        }
        Ok(Ok(inspected))
    }

    fn resolve_container_path(
        &self,
        container: &ContainerInspect,
        machine: &str,
        raw: &str,
    ) -> Result<String, ProviderError> {
        let clean = validate_transfer_path(raw, machine)?;
        if clean.starts_with('/') {
            return Ok(clean);
        }
        let home = container_home(&container.config).ok_or_else(|| {
            ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                format!("container {machine} defines no HOME directory for relative path {raw:?}"),
            )
            .action(Action::EXEC)
            .resource(machine)
        })?;
        Ok(format!("{}/{}", home.trim_end_matches('/'), clean))
    }

    async fn inspect_path_stat(
        &self,
        container_id: &str,
        full_path: &str,
        machine: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Option<PathStatHeader>, ProviderError> {
        match self
            .docker
            .engine
            .stat_archive(container_id, full_path, deadline)
            .await
        {
            Ok(Some(raw_b64)) => {
                let decoded = decode_base64_header(&raw_b64).ok_or_else(|| {
                    ProviderRefusal::new(
                        transfer::reason::SW_TRANSFER_INTEGRITY,
                        "malformed X-Docker-Container-Path-Stat header",
                    )
                    .action(Action::EXEC)
                    .resource(machine)
                })?;
                let parsed: PathStatHeader = serde_json::from_slice(&decoded).map_err(|_| {
                    ProviderRefusal::new(
                        transfer::reason::SW_TRANSFER_INTEGRITY,
                        "invalid X-Docker-Container-Path-Stat JSON",
                    )
                    .action(Action::EXEC)
                    .resource(machine)
                })?;
                Ok(Some(parsed))
            }
            Ok(None) => Ok(None),
            Err(EngineError::Refused { status: 404, .. }) => Ok(None),
            Err(err) => Err(before(&Action::EXEC, err)),
        }
    }

    async fn run_helper_exit(
        &self,
        op: &OperationContext,
        machine: &str,
        argv: Vec<String>,
    ) -> Result<Result<Option<i32>, sw_compute::MachineState>, ProviderError> {
        let req = RunRequest::home(machine, argv, jiff::SignedDuration::from_secs(30));
        let mut session = match self.docker.run_command(op, req).await? {
            RunReply::Ran(s) => s,
            RunReply::NotRunning { state } => return Ok(Err(state)),
        };
        let mut exit_code: Option<i32> = None;
        while let Some(chunk) = session.stream.next().await {
            if let sw_compute::ExecChunk::Exit(code) = chunk? {
                exit_code = Some(code);
            }
        }
        Ok(Ok(exit_code))
    }
}

impl FileTransfer for DockerFileTransfer {
    fn capabilities(&self) -> TransferCapabilities {
        TransferCapabilities {
            read_range: true,
            write_range: true,
            immutable_read: false,
            source_digest: true,
            staging: true,
            atomic_file_replace: true,
            atomic_tree_swap: false,
            conditional_commit: false,
            durable_resume: false,
            guest_companion: false,
            binary_stream: true,
            sparse_extents: false,
            max_request_bytes: MAX_TRANSFER_CHUNK_BYTES,
            max_response_bytes: MAX_DIRECT_ARCHIVE_BYTES,
            max_parallel: 4,
            network_scope: sw_compute::NetworkScope::LocalOnly,
        }
    }

    fn stat_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransferStatRequest,
    ) -> TransferFuture<'a, TransferStatReply> {
        Box::pin(async move {
            let _ = validate_transfer_path(&request.path, &request.machine)?;
            let container = match self.running_container(op, &request.machine).await? {
                Ok(c) => c,
                Err(state) => return Ok(FileTransferReply::NotRunning(state)),
            };
            let full_path =
                self.resolve_container_path(&container, &request.machine, &request.path)?;
            let (_, leaf) = split_parent_and_leaf(&full_path, &request.machine)?;
            let Some(head_stat) = self
                .inspect_path_stat(&container.id, &full_path, &request.machine, op.deadline)
                .await?
            else {
                return Ok(FileTransferReply::Ok(TransferStatReply {
                    exists: false,
                    kind: None,
                    size: 0,
                    sha256: None,
                    mode: None,
                }));
            };
            let kind = classify_docker_mode(&head_stat, &request.machine)?;
            if kind != TransferEntryKind::Regular {
                return Ok(FileTransferReply::Ok(TransferStatReply {
                    exists: true,
                    kind: Some(kind),
                    size: 0,
                    sha256: None,
                    mode: Some(head_stat.mode & 0o777),
                }));
            }
            if head_stat.size > MAX_DIRECT_ARCHIVE_BYTES {
                return self.fallback.stat_file(op, request).await;
            }
            let tar = match self
                .docker
                .engine
                .get_archive(&container.id, &full_path, op.deadline)
                .await
            {
                Ok(tar) => tar,
                Err(EngineError::Refused { status: 404, .. }) => {
                    return Ok(FileTransferReply::Ok(TransferStatReply {
                        exists: false,
                        kind: None,
                        size: 0,
                        sha256: None,
                        mode: None,
                    }));
                }
                Err(err) => return Err(before(&Action::EXEC, err)),
            };
            let entry = decode_single_entry_tar(&tar, Some(&leaf), &request.machine)?;
            let size = entry.bytes.len() as u64;
            let sha256 =
                (entry.kind == TransferEntryKind::Regular).then(|| sha256_hex(&entry.bytes));
            Ok(FileTransferReply::Ok(TransferStatReply {
                exists: true,
                kind: Some(entry.kind),
                size,
                sha256,
                mode: Some(entry.mode),
            }))
        })
    }

    fn download_range<'a>(
        &'a self,
        op: &'a OperationContext,
        request: DownloadRangeRequest,
    ) -> TransferFuture<'a, DownloadRangeReply> {
        Box::pin(async move {
            let _ = validate_transfer_path(&request.path, &request.machine)?;
            let container = match self.running_container(op, &request.machine).await? {
                Ok(c) => c,
                Err(state) => return Ok(FileTransferReply::NotRunning(state)),
            };
            let full_path =
                self.resolve_container_path(&container, &request.machine, &request.path)?;
            let (_, leaf) = split_parent_and_leaf(&full_path, &request.machine)?;
            let Some(head_stat) = self
                .inspect_path_stat(&container.id, &full_path, &request.machine, op.deadline)
                .await?
            else {
                return Err(refuse(
                    &Action::EXEC,
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    &request.machine,
                    format!("remote file {full_path:?} does not exist"),
                ));
            };
            let kind = classify_docker_mode(&head_stat, &request.machine)?;
            if kind != TransferEntryKind::Regular {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                    format!("remote path {full_path:?} is not a regular file"),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
                .into());
            }
            let partial_read = request.offset > 0 || request.length < head_stat.size;
            if head_stat.size > MAX_DIRECT_ARCHIVE_BYTES
                || (partial_read && head_stat.size > DIRECT_PARTIAL_RANGE_LIMIT)
            {
                return self.fallback.download_range(op, request).await;
            }
            let tar = match self
                .docker
                .engine
                .get_archive(&container.id, &full_path, op.deadline)
                .await
            {
                Ok(tar) => tar,
                Err(EngineError::Refused { status: 404, .. }) => {
                    return Err(refuse(
                        &Action::EXEC,
                        reason::SW_PROVIDER_TARGET_ABSENT,
                        &request.machine,
                        format!("remote file {full_path:?} does not exist"),
                    ));
                }
                Err(err) => return Err(before(&Action::EXEC, err)),
            };
            let entry = decode_single_entry_tar(&tar, Some(&leaf), &request.machine)?;
            if entry.kind != TransferEntryKind::Regular {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                    format!("remote path {full_path:?} is not a regular file"),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
                .into());
            }
            let total_size = entry.bytes.len() as u64;
            let start =
                usize::try_from(request.offset.min(total_size)).unwrap_or(entry.bytes.len());
            let want = usize::try_from(request.length.min(MAX_TRANSFER_CHUNK_BYTES)).unwrap_or(0);
            let end = start.saturating_add(want).min(entry.bytes.len());
            let data = entry.bytes[start..end].to_vec();
            let chunk_sha256 = sha256_hex(&data);
            Ok(FileTransferReply::Ok(DownloadRangeReply {
                data,
                offset: request.offset,
                total_size,
                eof: (end as u64) >= total_size,
                chunk_sha256,
            }))
        })
    }

    fn stage_write_range<'a>(
        &'a self,
        op: &'a OperationContext,
        request: StageWriteRequest,
    ) -> TransferFuture<'a, StageWriteReply> {
        Box::pin(async move {
            let clean = validate_transfer_path(&request.path, &request.machine)?;
            let stage_id = validate_stage_id(&request.stage_id, &request.machine)?;
            if request.data.len() as u64 > MAX_TRANSFER_CHUNK_BYTES {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_BROKER_BODY_LIMIT,
                    format!("staged chunk exceeds limit {MAX_TRANSFER_CHUNK_BYTES}"),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
                .into());
            }
            let container = match self.running_container(op, &request.machine).await? {
                Ok(c) => c,
                Err(state) => return Ok(FileTransferReply::NotRunning(state)),
            };
            let current_gen = generation(&container);
            let now_secs = self.docker.clock().now().as_second();
            let key = StageKey {
                machine: request.machine.clone(),
                stage_id: stage_id.to_owned(),
                path: clean,
            };
            let reply = self.staged.write_chunk(
                key,
                &request.machine,
                &container.id,
                current_gen,
                now_secs,
                request.offset,
                &request.data,
            )?;
            Ok(FileTransferReply::Ok(reply))
        })
    }

    fn commit_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CommitStagedRequest,
    ) -> TransferFuture<'a, CommitStagedReply> {
        Box::pin(async move {
            let clean = validate_transfer_path(&request.path, &request.machine)?;
            let stage_id = validate_stage_id(&request.stage_id, &request.machine)?;
            let expected_sha = normalize_sha256_hex(&request.expected_sha256, &request.machine)?;
            let mode = validate_transfer_mode(request.mode, &request.machine)?;
            let container = match self.running_container(op, &request.machine).await? {
                Ok(c) => c,
                Err(state) => return Ok(FileTransferReply::NotRunning(state)),
            };
            let current_gen = generation(&container);
            let key = StageKey {
                machine: request.machine.clone(),
                stage_id: stage_id.to_owned(),
                path: clean.clone(),
            };
            let staged =
                self.staged
                    .take_for_commit(&key, &request.machine, &container.id, current_gen)?;
            if staged.bytes.len() as u64 != request.expected_size {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_INTEGRITY,
                    format!(
                        "staged file size {} differs from expected {}",
                        staged.bytes.len(),
                        request.expected_size
                    ),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
                .into());
            }
            let got_sha = sha256_hex(&staged.bytes);
            if got_sha != expected_sha {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_INTEGRITY,
                    format!("staged file SHA-256 {got_sha} differs from expected {expected_sha}"),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
                .into());
            }
            let full_path = self.resolve_container_path(&container, &request.machine, &clean)?;
            if let Some(existing) = self
                .inspect_path_stat(&container.id, &full_path, &request.machine, op.deadline)
                .await?
            {
                let kind = classify_docker_mode(&existing, &request.machine)?;
                if kind != TransferEntryKind::Regular {
                    return Err(ProviderRefusal::new(
                        transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                        format!("refusing to overwrite non-regular destination {full_path:?}"),
                    )
                    .action(Action::EXEC)
                    .resource(&request.machine)
                    .into());
                }
            }
            let (parent_dir, _leaf) = split_parent_and_leaf(&full_path, &request.machine)?;
            if parent_dir != "/"
                && self
                    .inspect_path_stat(&container.id, &parent_dir, &request.machine, op.deadline)
                    .await?
                    .is_none()
            {
                let mk = self
                    .run_helper_exit(
                        op,
                        &request.machine,
                        vec![
                            "sh".into(),
                            "-c".into(),
                            ENSURE_PARENT_SCRIPT.into(),
                            "sw-docker-mkdir".into(),
                            parent_dir.clone(),
                        ],
                    )
                    .await?;
                match mk {
                    Err(state) => return Ok(FileTransferReply::NotRunning(state)),
                    Ok(Some(0)) => {}
                    Ok(Some(77)) => {
                        return Err(ProviderRefusal::new(
                            transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                            format!("refused symlinked parent directory ({parent_dir})"),
                        )
                        .action(Action::EXEC)
                        .resource(&request.machine)
                        .into());
                    }
                    Ok(other) => {
                        return Err(ProviderError::Failed {
                            reason: reason::SW_PROVIDER_FAILED,
                            message: format!("failed creating parent directory (exit {other:?})"),
                        });
                    }
                }
            }
            let tag = sha256_hex(format!("{stage_id}:{full_path}").as_bytes());
            let stage_leaf = format!(".sw-docker-stage-{}.tmp", &tag[..12]);
            let stage_full = if parent_dir == "/" {
                format!("/{stage_leaf}")
            } else {
                format!("{parent_dir}/{stage_leaf}")
            };
            let tar = encode_single_file_tar(&stage_leaf, &staged.bytes, 0o600).map_err(|e| {
                ProviderRefusal::new(transfer::reason::SW_TRANSFER_PATH_UNSAFE, e)
                    .action(Action::EXEC)
                    .resource(&request.machine)
            })?;
            self.docker
                .engine
                .put_archive_checked(&container.id, &parent_dir, tar, op.deadline)
                .await
                .map_err(|e| before(&Action::EXEC, e))?;

            let exit = self
                .run_helper_exit(
                    op,
                    &request.machine,
                    vec![
                        "sh".into(),
                        "-c".into(),
                        ATOMIC_COMMIT_SCRIPT.into(),
                        "sw-docker-commit".into(),
                        full_path.clone(),
                        stage_full,
                        request.expected_size.to_string(),
                        expected_sha.clone(),
                        format!("{mode:04o}"),
                    ],
                )
                .await?;
            match exit {
                Err(state) => Ok(FileTransferReply::NotRunning(state)),
                Ok(Some(0)) => Ok(FileTransferReply::Ok(CommitStagedReply {
                    size: request.expected_size,
                    sha256: got_sha,
                    mode,
                })),
                Ok(Some(77)) => Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                    format!("refused unsafe destination during Docker atomic commit ({full_path})"),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
                .into()),
                Ok(Some(76)) => Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_INTEGRITY,
                    format!("Docker atomic commit verification failed ({full_path})"),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
                .into()),
                Ok(other) => Err(ProviderError::Failed {
                    reason: reason::SW_PROVIDER_FAILED,
                    message: format!("Docker atomic commit failed (exit {other:?})"),
                }),
            }
        })
    }

    fn abort_staged_file<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: AbortStagedRequest,
    ) -> TransferFuture<'a, ()> {
        Box::pin(async move {
            let clean = validate_transfer_path(&request.path, &request.machine)?;
            let stage_id = validate_stage_id(&request.stage_id, &request.machine)?;
            self.staged.abort(&StageKey {
                machine: request.machine,
                stage_id: stage_id.to_owned(),
                path: clean,
            });
            Ok(FileTransferReply::Ok(()))
        })
    }
}
