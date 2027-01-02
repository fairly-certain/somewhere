//! Native [`FileTransfer`] adapter for Docker containers over Docker Engine's archive API
//! (`HEAD`, `GET`, and `PUT /containers/{id}/archive`) paired with confined atomic sibling
//! publication and disk-backed streaming for large files (up to 256 MiB).

#[path = "file_transfer_commit.rs"]
mod commit;
#[path = "download_cache.rs"]
mod download_cache;

use std::sync::Arc;

use jiff::Timestamp;
use sw_compute::{
    AbortStagedRequest, Action, CommitStagedReply, CommitStagedRequest, DownloadRangeReply,
    DownloadRangeRequest, Executor, ExecutorTransferFallback, FileTransfer, FileTransferReply,
    OperationContext, ProviderError, ProviderRefusal, RunReply, RunRequest, StageWriteReply,
    StageWriteRequest, TransferCapabilities, TransferEntryKind, TransferFuture, TransferStatReply,
    TransferStatRequest, normalize_sha256_hex, reason, sha256_hex, transfer, validate_stage_id,
    validate_transfer_mode, validate_transfer_path,
};

use crate::archive_api::{
    DOCKER_TRANSFER_MAX_CHUNK_BYTES, MAX_ARCHIVE_BYTES, MAX_DIRECT_IN_MEMORY_ARCHIVE_BYTES,
    PathStatHeader, classify_docker_mode, decode_base64_header, is_transfer_handle_provider_err,
    split_parent_and_leaf,
};
use crate::engine::EngineError;
use crate::exec::home as container_home;
use crate::instance::{Docker, Found, before, generation, refuse};
use crate::stage::{StageKey, StagedStore};
use crate::tar::decode_single_entry_tar;
use crate::wire::{ContainerInspect, ContainerStatus};
use commit::DockerExecBridge;
use download_cache::{
    DownloadCache, acquire_cached_archive, ensure_regular_index, fetch_archive_to_temp,
};

/// Small regular files use zero-shell `GET /archive` stat directly, avoiding `docker exec`
/// overhead and preserving compatibility with distroless/minimal/non-root containers.
const SMALL_STAT_ARCHIVE_BYTES: u64 = 64 * 1024;

fn is_fallback_stat_recoverable(err: &ProviderError) -> bool {
    match err {
        ProviderError::Refused(r) => {
            r.reason != reason::SW_PROVIDER_TIMEOUT
                && r.reason != reason::SW_PROVIDER_TARGET_ABSENT
                && r.reason != reason::SW_PROVIDER_OWNER_CONFLICT
                && r.reason != reason::SW_PROVIDER_OWNER_REVOKED
        }
        ProviderError::Failed { .. } => true,
        ProviderError::OutcomeUnknown { .. } => false,
    }
}

/// Native Docker [`FileTransfer`] implementation.
pub(crate) struct DockerFileTransfer {
    pub(super) docker: Arc<Docker>,
    pub(super) fallback: ExecutorTransferFallback,
    staged: StagedStore,
    downloads: Arc<DownloadCache>,
}

impl std::fmt::Debug for DockerFileTransfer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DockerFileTransfer")
            .field("id", &self.docker.id)
            .finish_non_exhaustive()
    }
}

impl DockerFileTransfer {
    pub(crate) fn new(docker: Docker) -> Self {
        let shared = Arc::new(docker);
        let bridge = Arc::new(DockerExecBridge(shared.clone()));
        let exec: Arc<dyn Executor> = bridge.clone();
        let inventory: Arc<dyn sw_compute::Inventory> = bridge;
        Self {
            docker: shared,
            fallback: ExecutorTransferFallback::new(exec).with_inventory(inventory),
            staged: StagedStore::default(),
            downloads: Arc::new(DownloadCache::default()),
        }
    }

    pub(super) async fn running_container(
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

    pub(super) fn resolve_container_path(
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

    pub(super) async fn inspect_path_stat(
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

    pub(super) async fn run_helper_exit(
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
            // Both python3 (O_NOFOLLOW dir_fd + os.replace) and POSIX sh (ancestor symlink/dir
            // checks + trap cleanup + chmod + sync + same-dir mv -f) publish atomically.
            atomic_file_replace: true,
            atomic_tree_swap: false,
            conditional_commit: false,
            durable_resume: false,
            guest_companion: false,
            // Docker streams archives internally via stage_write_range/commit_staged_file and
            // download_range rather than exposing FileTransfer::{upload_file, download_file}.
            binary_stream: false,
            sparse_extents: false,
            max_request_bytes: DOCKER_TRANSFER_MAX_CHUNK_BYTES,
            max_response_bytes: DOCKER_TRANSFER_MAX_CHUNK_BYTES,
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
            let head_mode = head_stat.mode & 0o777;
            if head_stat.size == 0 {
                return Ok(FileTransferReply::Ok(TransferStatReply {
                    exists: true,
                    kind: Some(TransferEntryKind::Regular),
                    size: 0,
                    sha256: Some(sha256_hex(&[])),
                    mode: Some(head_mode),
                }));
            }
            // Large regular files (> 64 KiB) hash inside the container via `fallback.stat_file`
            // instead of downloading the payload over `GET /archive`, falling back to `GET /archive`
            // (in memory <= 4 MiB, streaming temp file <= 256 MiB) on container-tooling/shell/
            // permission errors (or a spurious `exists == false` after `HEAD /archive` succeeded)
            // while always preserving `head_mode`.
            if head_stat.size > SMALL_STAT_ARCHIVE_BYTES {
                match self.fallback.stat_file(op, request.clone()).await {
                    Ok(FileTransferReply::Ok(mut reply)) if reply.exists => {
                        reply.mode = Some(head_mode);
                        return Ok(FileTransferReply::Ok(reply));
                    }
                    Ok(FileTransferReply::Ok(_)) if head_stat.size <= MAX_ARCHIVE_BYTES => {}
                    Ok(FileTransferReply::Ok(reply)) => {
                        return Ok(FileTransferReply::Ok(reply));
                    }
                    Ok(FileTransferReply::NotRunning(state)) => {
                        return Ok(FileTransferReply::NotRunning(state));
                    }
                    Err(err)
                        if head_stat.size <= MAX_ARCHIVE_BYTES
                            && is_fallback_stat_recoverable(&err) => {}
                    Err(err) => return Err(err),
                }
            }
            if head_stat.size > MAX_DIRECT_IN_MEMORY_ARCHIVE_BYTES {
                let Some(cached) = fetch_archive_to_temp(
                    &self.docker.engine,
                    &container.id,
                    &full_path,
                    &leaf,
                    head_stat.size,
                    &request.machine,
                    op.deadline,
                )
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
                if cached.index.kind != TransferEntryKind::Regular {
                    return Ok(FileTransferReply::Ok(TransferStatReply {
                        exists: true,
                        kind: Some(cached.index.kind),
                        size: 0,
                        sha256: None,
                        mode: Some(head_mode),
                    }));
                }
                let (size, sha256) = {
                    let len = cached.index.data_len;
                    let out_sha = if len == 0 {
                        Some(sha256_hex(&[]))
                    } else {
                        Some(cached.sha256_slice()?)
                    };
                    (len, out_sha)
                };
                return Ok(FileTransferReply::Ok(TransferStatReply {
                    exists: true,
                    kind: Some(cached.index.kind),
                    size,
                    sha256,
                    mode: Some(head_mode),
                }));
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
                mode: Some(head_mode),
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
            if head_stat.size > MAX_ARCHIVE_BYTES {
                return self.fallback.download_range(op, request).await;
            }
            let partial_read = request.offset > 0 || request.length < head_stat.size;
            if partial_read || head_stat.size > MAX_DIRECT_IN_MEMORY_ARCHIVE_BYTES {
                let cached = match acquire_cached_archive(
                    &self.downloads,
                    &self.docker.engine,
                    &container,
                    &full_path,
                    &leaf,
                    &head_stat,
                    request.offset,
                    &request.machine,
                    op.deadline,
                )
                .await
                {
                    Ok(Some(c)) => c,
                    Ok(None) => {
                        return Err(refuse(
                            &Action::EXEC,
                            reason::SW_PROVIDER_TARGET_ABSENT,
                            &request.machine,
                            format!("remote file {full_path:?} does not exist"),
                        ));
                    }
                    Err(e) if is_transfer_handle_provider_err(&e) => {
                        return self.fallback.download_range(op, request).await;
                    }
                    Err(e) => return Err(e),
                };
                ensure_regular_index(&cached.index, &full_path, &request.machine)?;
                let total_size = cached.index.data_len;
                let want = usize::try_from(request.length.min(DOCKER_TRANSFER_MAX_CHUNK_BYTES))
                    .unwrap_or(0);
                let data = cached.read_slice(request.offset, want)?;
                let end = request
                    .offset
                    .min(total_size)
                    .saturating_add(data.len() as u64);
                let chunk_sha256 = sha256_hex(&data);
                return Ok(FileTransferReply::Ok(DownloadRangeReply {
                    data,
                    offset: request.offset,
                    total_size,
                    eof: end >= total_size,
                    chunk_sha256,
                }));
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
            let want =
                usize::try_from(request.length.min(DOCKER_TRANSFER_MAX_CHUNK_BYTES)).unwrap_or(0);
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
            if request.data.len() as u64 > DOCKER_TRANSFER_MAX_CHUNK_BYTES {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_BROKER_BODY_LIMIT,
                    format!("staged chunk exceeds limit {DOCKER_TRANSFER_MAX_CHUNK_BYTES}"),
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
            let now_secs = self.docker.clock().now().as_second();
            let key = StageKey {
                machine: request.machine.clone(),
                stage_id: stage_id.to_owned(),
                path: clean.clone(),
            };
            let mut staged = self.staged.take_for_commit(
                &key,
                &request.machine,
                &container.id,
                current_gen,
                now_secs,
            )?;
            if staged.len != request.expected_size {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_INTEGRITY,
                    format!(
                        "staged file size {} differs from expected {}",
                        staged.len, request.expected_size
                    ),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
                .into());
            }
            let got_sha = staged.verify_and_hash()?;
            if got_sha != expected_sha {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_INTEGRITY,
                    format!("staged file SHA-256 {got_sha} differs from expected {expected_sha}"),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
                .into());
            }
            // Stream all staged uploads (up to MAX_STAGED_FILE_BYTES = 256 MiB) through a private
            // temp tar file and `PUT /containers/{id}/archive` with `Transfer::Upload`, never
            // buffering the whole archive in RAM or falling back to per-chunk `docker exec`.
            self.commit_via_archive(
                op,
                &container,
                current_gen,
                &request.machine,
                stage_id,
                &clean,
                &mut staged,
                request.expected_size,
                expected_sha,
                got_sha,
                mode,
            )
            .await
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

#[cfg(test)]
#[path = "file_transfer_tests.rs"]
mod tests;
