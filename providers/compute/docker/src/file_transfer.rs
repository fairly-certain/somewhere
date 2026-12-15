//! Native [`FileTransfer`] adapter for Docker containers over the Docker Engine archive API
//! (`GET` and `PUT /containers/{id}/archive`).
//!
//! Checks container running state without starting a stopped container, rejects symbolic links
//! and non-regular targets with `SW_TRANSFER_PATH_UNSAFE`, verifies exact byte count and
//! SHA-256 before publishing any staged file, and enforces the container home root for
//! relative paths.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use sw_compute::{
    AbortStagedRequest, Action, CommitStagedReply, CommitStagedRequest, DownloadRangeReply,
    DownloadRangeRequest, FileTransfer, FileTransferReply, MAX_TRANSFER_CHUNK_BYTES,
    OperationContext, ProviderError, ProviderRefusal, StageWriteReply, StageWriteRequest,
    TransferCapabilities, TransferEntryKind, TransferFuture, TransferStatReply,
    TransferStatRequest, normalize_sha256_hex, reason, sha256_hex, transfer, validate_stage_id,
    validate_transfer_mode, validate_transfer_path,
};

use crate::engine::{Engine, EngineError};
use crate::exec::{home as container_home, single_file_tar_with_mode};
use crate::instance::{Docker, Found, before, refuse};
use crate::wire::{ContainerInspect, ContainerStatus};

/// Maximum single-file size accepted by the native in-memory archive adapter (16 MiB).
const MAX_ARCHIVE_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Default)]
struct StagedBuffer {
    path: String,
    bytes: Vec<u8>,
}

/// Native Docker [`FileTransfer`] implementation backed by Docker Engine's `/archive` endpoints.
pub(crate) struct DockerFileTransfer {
    docker: Docker,
    staged: Mutex<BTreeMap<(String, String), StagedBuffer>>,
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
        Self {
            docker,
            staged: Mutex::new(BTreeMap::new()),
        }
    }

    fn staged(&self) -> std::sync::MutexGuard<'_, BTreeMap<(String, String), StagedBuffer>> {
        self.staged.lock().unwrap_or_else(PoisonError::into_inner)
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
}

/// Decoded first entry of a Docker Engine `/containers/{id}/archive` tar response.
struct TarEntry {
    kind: TransferEntryKind,
    mode: u32,
    bytes: Vec<u8>,
}

fn parse_octal(field: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(field)
        .ok()?
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if text.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(text, 8).ok()
}

fn parse_single_archive_entry(raw: &[u8], machine: &str) -> Result<TarEntry, ProviderError> {
    let mut pos = 0usize;
    let mut pax_size: Option<u64> = None;
    while pos + 512 <= raw.len() {
        let header = &raw[pos..pos + 512];
        if header.iter().all(|&b| b == 0) {
            break;
        }
        pos += 512;
        let typeflag = header[156];
        let mode = parse_octal(&header[100..108]).unwrap_or(0o600) as u32;
        let header_size = parse_octal(&header[124..136]).ok_or_else(|| {
            ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_INTEGRITY,
                "invalid tar entry size from Docker archive",
            )
            .action(Action::EXEC)
            .resource(machine)
        })?;
        let size = pax_size.take().unwrap_or(header_size);
        let size_usize = usize::try_from(size).map_err(|_| {
            ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_INTEGRITY,
                "tar entry size overflow from Docker archive",
            )
            .action(Action::EXEC)
            .resource(machine)
        })?;
        if pos.saturating_add(size_usize) > raw.len() {
            return Err(ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_INTEGRITY,
                "truncated Docker archive tar entry",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        let payload = &raw[pos..pos + size_usize];
        let padded = size_usize.next_multiple_of(512);
        pos = pos.saturating_add(padded);

        match typeflag {
            b'x' => {
                // Parse PAX extended header records (only `size` affects reading).
                let text = std::str::from_utf8(payload).unwrap_or("");
                for line in text.lines() {
                    if let Some((_, kv)) = line.split_once(' ')
                        && let Some(val) = kv.strip_prefix("size=")
                        && let Ok(n) = val.parse::<u64>()
                    {
                        pax_size = Some(n);
                    }
                }
            }
            b'g' => {}
            b'0' | 0 => {
                if mode & !0o777 != 0 {
                    return Err(ProviderRefusal::new(
                        transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                        "refusing special permission bits in Docker archive entry",
                    )
                    .action(Action::EXEC)
                    .resource(machine)
                    .into());
                }
                return Ok(TarEntry {
                    kind: TransferEntryKind::Regular,
                    mode: mode & 0o777,
                    bytes: payload.to_vec(),
                });
            }
            b'5' => {
                return Ok(TarEntry {
                    kind: TransferEntryKind::Directory,
                    mode: mode & 0o777,
                    bytes: Vec::new(),
                });
            }
            b'1' | b'2' => {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                    "refusing symbolic or hard link in Docker file transfer",
                )
                .action(Action::EXEC)
                .resource(machine)
                .into());
            }
            _ => {
                return Ok(TarEntry {
                    kind: TransferEntryKind::Other,
                    mode: 0,
                    bytes: Vec::new(),
                });
            }
        }
    }
    Err(ProviderRefusal::new(
        transfer::reason::SW_TRANSFER_INTEGRITY,
        "Docker archive contained no file entry",
    )
    .action(Action::EXEC)
    .resource(machine)
    .into())
}

fn split_parent_and_leaf(abs_path: &str, machine: &str) -> Result<(String, String), ProviderError> {
    let trimmed = abs_path.trim_end_matches('/');
    let Some((parent, leaf)) = trimmed.rsplit_once('/') else {
        return Err(ProviderRefusal::new(
            transfer::reason::SW_TRANSFER_PATH_UNSAFE,
            format!("invalid container destination path {abs_path:?}"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into());
    };
    if leaf.is_empty() || leaf == "." || leaf == ".." {
        return Err(ProviderRefusal::new(
            transfer::reason::SW_TRANSFER_PATH_UNSAFE,
            format!("invalid container destination filename {abs_path:?}"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into());
    }
    let dir = if parent.is_empty() { "/" } else { parent };
    Ok((dir.to_owned(), leaf.to_owned()))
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
            max_response_bytes: MAX_ARCHIVE_FILE_BYTES,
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
            match self
                .docker
                .engine
                .get_archive(&container.id, &full_path, op.deadline)
                .await
            {
                Ok(tar) => {
                    let entry = parse_single_archive_entry(&tar, &request.machine)?;
                    let size = entry.bytes.len() as u64;
                    let sha256 = (entry.kind == TransferEntryKind::Regular)
                        .then(|| sha256_hex(&entry.bytes));
                    Ok(FileTransferReply::Ok(TransferStatReply {
                        exists: true,
                        kind: Some(entry.kind),
                        size,
                        sha256,
                        mode: Some(entry.mode),
                    }))
                }
                Err(EngineError::Refused { status: 404, .. }) => {
                    Ok(FileTransferReply::Ok(TransferStatReply {
                        exists: false,
                        kind: None,
                        size: 0,
                        sha256: None,
                        mode: None,
                    }))
                }
                Err(err) => Err(before(&Action::EXEC, err)),
            }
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
            let entry = parse_single_archive_entry(&tar, &request.machine)?;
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
            let eof = (end as u64) >= total_size;
            Ok(FileTransferReply::Ok(DownloadRangeReply {
                data,
                offset: request.offset,
                total_size,
                eof,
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
            let _container = match self.running_container(op, &request.machine).await? {
                Ok(c) => c,
                Err(state) => return Ok(FileTransferReply::NotRunning(state)),
            };
            let key = (request.machine.clone(), stage_id.to_owned());
            let mut guard = self.staged();
            if request.offset == 0 {
                guard.insert(
                    key.clone(),
                    StagedBuffer {
                        path: clean,
                        bytes: Vec::new(),
                    },
                );
            }
            let Some(buf) = guard.get_mut(&key) else {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_INTEGRITY,
                    "missing staged upload buffer for non-zero offset",
                )
                .action(Action::EXEC)
                .resource(&request.machine)
                .into());
            };
            if buf.bytes.len() as u64 != request.offset {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_INTEGRITY,
                    format!(
                        "staged offset {} does not match current length {}",
                        request.offset,
                        buf.bytes.len()
                    ),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
                .into());
            }
            if (buf.bytes.len() as u64).saturating_add(request.data.len() as u64)
                > MAX_ARCHIVE_FILE_BYTES
            {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_BROKER_BODY_LIMIT,
                    format!("staged Docker file exceeds {MAX_ARCHIVE_FILE_BYTES} bytes"),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
                .into());
            }
            let chunk_sha256 = sha256_hex(&request.data);
            buf.bytes.extend_from_slice(&request.data);
            Ok(FileTransferReply::Ok(StageWriteReply {
                bytes_written: request.data.len() as u64,
                chunk_sha256,
            }))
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
            let key = (request.machine.clone(), stage_id.to_owned());
            let staged = self.staged().remove(&key).ok_or_else(|| {
                ProviderRefusal::new(
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    format!("no staged upload found for stage {stage_id:?}"),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
            })?;
            if staged.path != clean {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                    "commit path does not match staged upload path",
                )
                .action(Action::EXEC)
                .resource(&request.machine)
                .into());
            }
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
            // Refuse overwriting an existing directory or symlink.
            if let Ok(existing_tar) = self
                .docker
                .engine
                .get_archive(&container.id, &full_path, op.deadline)
                .await
            {
                let existing = parse_single_archive_entry(&existing_tar, &request.machine)?;
                if existing.kind != TransferEntryKind::Regular {
                    return Err(ProviderRefusal::new(
                        transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                        format!("refusing to overwrite non-regular destination {full_path:?}"),
                    )
                    .action(Action::EXEC)
                    .resource(&request.machine)
                    .into());
                }
            }
            let (parent_dir, leaf) = split_parent_and_leaf(&full_path, &request.machine)?;
            let tar = single_file_tar_with_mode(&leaf, &staged.bytes, mode);
            self.docker
                .engine
                .put_archive(&container.id, &parent_dir, tar, op.deadline)
                .await
                .map_err(|e| before(&Action::EXEC, e))?;
            Ok(FileTransferReply::Ok(CommitStagedReply {
                size: request.expected_size,
                sha256: got_sha,
                mode,
            }))
        })
    }

    fn abort_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: AbortStagedRequest,
    ) -> TransferFuture<'a, ()> {
        Box::pin(async move {
            let _ = validate_transfer_path(&request.path, &request.machine)?;
            let stage_id = validate_stage_id(&request.stage_id, &request.machine)?;
            match self.running_container(op, &request.machine).await? {
                Ok(_) => {
                    self.staged()
                        .remove(&(request.machine.clone(), stage_id.to_owned()));
                    Ok(FileTransferReply::Ok(()))
                }
                Err(state) => Ok(FileTransferReply::NotRunning(state)),
            }
        })
    }
}

impl Engine {
    /// `GET /containers/{id}/archive?path=...`: fetches a single-entry tar archive from the container.
    pub(crate) async fn get_archive(
        &self,
        id: &str,
        path: &str,
        deadline: Option<jiff::Timestamp>,
    ) -> Result<Vec<u8>, EngineError> {
        let answer = self
            .exchange(
                crate::engine::Call {
                    what: "container get archive",
                    method: "GET",
                    path: self.versioned(&format!(
                        "/containers/{}/archive?path={}",
                        crate::engine::query(id),
                        crate::engine::query(path)
                    )),
                    body: None,
                    default: crate::engine::WRITE_TIMEOUT,
                    limit: (MAX_ARCHIVE_FILE_BYTES as usize).saturating_add(16 * 1024),
                    transfer: sw_compute::Transfer::InMemory,
                },
                &[200],
                deadline,
            )
            .await?;
        Ok(answer.body)
    }
}
