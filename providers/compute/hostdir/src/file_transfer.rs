//! Native confined [`FileTransfer`] for enrolled `hostdir` directories.
//!
//! Performs descriptor-relative `O_NOFOLLOW` traversal anchored at the enrolled directory's
//! `canonical_root` with zero shell invocation, zero base64 framing, atomic `renameat`
//! publication, `fsync` of both staged file and parent directory, and strict refusal of
//! paths outside `canonical_root`, forbidden sensitive subpaths, symlinks, and special files.

use std::fs::File;
use std::os::unix::fs::FileExt as _;

use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, RawMode, fchmod, fstat, fsync, openat, renameat, statat,
    unlinkat,
};
use rustix::io::Errno;
use sw_compute::{
    AbortStagedRequest, Action, CommitStagedReply, CommitStagedRequest, DownloadRangeReply,
    DownloadRangeRequest, FileTransfer, FileTransferReply, InstanceId, MAX_TRANSFER_CHUNK_BYTES,
    MachineState, NetworkScope, OperationContext, ProviderError, ProviderRefusal, StageWriteReply,
    StageWriteRequest, TransferCapabilities, TransferEntryKind, TransferFuture, TransferStatReply,
    TransferStatRequest, normalize_sha256_hex, reason, sha256_hex, transfer, validate_stage_id,
    validate_transfer_mode,
};

use crate::file_transfer_io::{
    bound_stage_name, check_destination_leaf, hash_file, integrity_err, io_err, mode_bits,
    open_parent_dir, open_root_dir, parse_confined_rel, path_unsafe, remove_stage_best_effort,
    run_blocking, split_confined, std_io_err, target_absent,
};
use crate::registry::HostdirRegistry;

const MAX_PARALLEL: u16 = 4;

/// Native host-local [`FileTransfer`] implementation strictly confined to each enrolled
/// directory's `canonical_root`.
pub(crate) struct HostdirFileTransfer {
    id: InstanceId,
    registry: HostdirRegistry,
}

impl std::fmt::Debug for HostdirFileTransfer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostdirFileTransfer")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl HostdirFileTransfer {
    pub(crate) fn new(id: InstanceId, registry: HostdirRegistry) -> Self {
        Self { id, registry }
    }

    fn begin(&self, machine: &str) -> Result<crate::registry::ExecReservation, ProviderError> {
        self.registry.begin_exec(machine).map_err(|_| {
            ProviderRefusal::new(
                reason::SW_PROVIDER_TARGET_ABSENT,
                format!("{} lists no enrolled hostdir {machine}", self.id),
            )
            .action(Action::EXEC)
            .resource(machine)
            .into()
        })
    }
}

impl FileTransfer for HostdirFileTransfer {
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
            max_response_bytes: MAX_TRANSFER_CHUNK_BYTES,
            max_parallel: MAX_PARALLEL,
            network_scope: NetworkScope::LocalOnly,
        }
    }

    fn stat_file<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: TransferStatRequest,
    ) -> TransferFuture<'a, TransferStatReply> {
        Box::pin(async move {
            let reservation = self.begin(&request.machine)?;
            let canon = reservation.canonical_root().to_path_buf();
            let rel = parse_confined_rel(&canon, &request.path, &request.machine)?;
            let machine = request.machine.clone();
            let raw_path = request.path.clone();

            run_blocking("hostdir stat_file", move || {
                let _hold = reservation;
                let Some(root_fd) = open_root_dir(&canon, &machine)? else {
                    return Ok(FileTransferReply::NotRunning(MachineState::Stopped));
                };
                let parsed = split_confined(&rel, &machine, &raw_path)?;
                let Some(parent_fd) =
                    open_parent_dir(&root_fd, &parsed.parents, false, &machine, &parsed.rel)?
                else {
                    return Ok(FileTransferReply::Ok(TransferStatReply {
                        exists: false,
                        kind: None,
                        size: 0,
                        sha256: None,
                        mode: None,
                    }));
                };
                let st = match statat(&parent_fd, parsed.leaf, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(st) => st,
                    Err(Errno::NOENT) => {
                        return Ok(FileTransferReply::Ok(TransferStatReply {
                            exists: false,
                            kind: None,
                            size: 0,
                            sha256: None,
                            mode: None,
                        }));
                    }
                    Err(Errno::LOOP) => {
                        return Err(path_unsafe(
                            &machine,
                            format!("symlink refused ({})", parsed.rel),
                        ));
                    }
                    Err(err) => return Err(io_err(&machine, "stat file", err)),
                };
                let ftype = FileType::from_raw_mode(st.st_mode);
                if ftype == FileType::Symlink {
                    return Err(path_unsafe(
                        &machine,
                        format!("symlink refused ({})", parsed.rel),
                    ));
                }
                if ftype == FileType::Directory {
                    return Ok(FileTransferReply::Ok(TransferStatReply {
                        exists: true,
                        kind: Some(TransferEntryKind::Directory),
                        size: 0,
                        sha256: None,
                        mode: Some(mode_bits(st.st_mode)),
                    }));
                }
                if ftype != FileType::RegularFile {
                    return Ok(FileTransferReply::Ok(TransferStatReply {
                        exists: true,
                        kind: Some(TransferEntryKind::Other),
                        size: 0,
                        sha256: None,
                        mode: None,
                    }));
                }
                let fd = match openat(
                    &parent_fd,
                    parsed.leaf,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(fd) => fd,
                    Err(Errno::NOENT) => {
                        return Ok(FileTransferReply::Ok(TransferStatReply {
                            exists: false,
                            kind: None,
                            size: 0,
                            sha256: None,
                            mode: None,
                        }));
                    }
                    Err(Errno::LOOP) => {
                        return Err(path_unsafe(
                            &machine,
                            format!("symlink refused ({})", parsed.rel),
                        ));
                    }
                    Err(err) => return Err(io_err(&machine, "open file for stat", err)),
                };
                let opened = fstat(&fd).map_err(|e| io_err(&machine, "fstat file", e))?;
                if FileType::from_raw_mode(opened.st_mode) != FileType::RegularFile {
                    return Err(path_unsafe(
                        &machine,
                        format!("non-regular file refused ({})", parsed.rel),
                    ));
                }
                let mut file = File::from(fd);
                let (size, sha256) = hash_file(&mut file, &machine, "hash file")?;
                Ok(FileTransferReply::Ok(TransferStatReply {
                    exists: true,
                    kind: Some(TransferEntryKind::Regular),
                    size,
                    sha256: Some(sha256),
                    mode: Some(mode_bits(opened.st_mode)),
                }))
            })
            .await
        })
    }

    fn download_range<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: DownloadRangeRequest,
    ) -> TransferFuture<'a, DownloadRangeReply> {
        Box::pin(async move {
            let reservation = self.begin(&request.machine)?;
            let canon = reservation.canonical_root().to_path_buf();
            let rel = parse_confined_rel(&canon, &request.path, &request.machine)?;
            let bounded_len = request.length.min(MAX_TRANSFER_CHUNK_BYTES);
            let machine = request.machine.clone();
            let raw_path = request.path.clone();
            let offset = request.offset;

            run_blocking("hostdir download_range", move || {
                let _hold = reservation;
                let Some(root_fd) = open_root_dir(&canon, &machine)? else {
                    return Ok(FileTransferReply::NotRunning(MachineState::Stopped));
                };
                let parsed = split_confined(&rel, &machine, &raw_path)?;
                let Some(parent_fd) =
                    open_parent_dir(&root_fd, &parsed.parents, false, &machine, &parsed.rel)?
                else {
                    return Err(target_absent(
                        &machine,
                        format!("transfer source is absent ({})", parsed.rel),
                    ));
                };
                let fd = match openat(
                    &parent_fd,
                    parsed.leaf,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                    Mode::empty(),
                ) {
                    Ok(fd) => fd,
                    Err(Errno::NOENT) => {
                        return Err(target_absent(
                            &machine,
                            format!("transfer source is absent ({})", parsed.rel),
                        ));
                    }
                    Err(Errno::LOOP) => {
                        return Err(path_unsafe(
                            &machine,
                            format!("symlink refused ({})", parsed.rel),
                        ));
                    }
                    Err(err) => return Err(io_err(&machine, "open file for download", err)),
                };
                let st = fstat(&fd).map_err(|e| io_err(&machine, "fstat download source", e))?;
                if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                    return Err(path_unsafe(
                        &machine,
                        format!("non-regular file refused ({})", parsed.rel),
                    ));
                }
                let total_size = u64::try_from(st.st_size).map_err(|_| ProviderError::Failed {
                    reason: reason::SW_PROVIDER_READ_FAILED,
                    message: format!("negative file size for {}", parsed.rel),
                })?;
                if offset >= total_size || bounded_len == 0 {
                    return Ok(FileTransferReply::Ok(DownloadRangeReply {
                        data: Vec::new(),
                        offset,
                        total_size,
                        eof: offset >= total_size,
                        chunk_sha256: sha256_hex(&[]),
                    }));
                }
                let want = (total_size - offset).min(bounded_len);
                let want_usize = usize::try_from(want).unwrap_or(MAX_TRANSFER_CHUNK_BYTES as usize);
                let file = File::from(fd);
                let mut data = vec![0u8; want_usize];
                let mut filled = 0usize;
                while filled < want_usize {
                    let n = file
                        .read_at(&mut data[filled..], offset.saturating_add(filled as u64))
                        .map_err(|e| std_io_err(&machine, "read file range", e))?;
                    if n == 0 {
                        break;
                    }
                    filled += n;
                }
                data.truncate(filled);
                let chunk_sha256 = sha256_hex(&data);
                let eof = offset.saturating_add(data.len() as u64) >= total_size;
                Ok(FileTransferReply::Ok(DownloadRangeReply {
                    data,
                    offset,
                    total_size,
                    eof,
                    chunk_sha256,
                }))
            })
            .await
        })
    }

    fn stage_write_range<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: StageWriteRequest,
    ) -> TransferFuture<'a, StageWriteReply> {
        Box::pin(async move {
            let reservation = self.begin(&request.machine)?;
            let canon = reservation.canonical_root().to_path_buf();
            let rel = parse_confined_rel(&canon, &request.path, &request.machine)?;
            validate_stage_id(&request.stage_id, &request.machine)?;
            if request.data.len() as u64 > MAX_TRANSFER_CHUNK_BYTES {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_BROKER_BODY_LIMIT,
                    format!(
                        "staged chunk size {} exceeds hostdir limit {}",
                        request.data.len(),
                        MAX_TRANSFER_CHUNK_BYTES
                    ),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
                .into());
            }
            let generation = reservation.generation();
            let machine = request.machine.clone();
            let raw_path = request.path.clone();
            let stage_id = request.stage_id.clone();
            let offset = request.offset;
            let data = request.data;

            run_blocking("hostdir stage_write_range", move || {
                let _hold = reservation;
                let Some(root_fd) = open_root_dir(&canon, &machine)? else {
                    return Ok(FileTransferReply::NotRunning(MachineState::Stopped));
                };
                let parsed = split_confined(&rel, &machine, &raw_path)?;
                let Some(parent_fd) =
                    open_parent_dir(&root_fd, &parsed.parents, true, &machine, &parsed.rel)?
                else {
                    return Err(path_unsafe(
                        &machine,
                        format!("failed to open parent directory ({})", parsed.rel),
                    ));
                };
                check_destination_leaf(&parent_fd, parsed.leaf, &machine, &parsed.rel)?;
                let stage_name = bound_stage_name(&stage_id, &parsed.rel, generation);
                let fd = if offset == 0 {
                    let flags = OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC;
                    match openat(&parent_fd, &stage_name, flags, Mode::from_raw_mode(0o600)) {
                        Ok(fd) => fd,
                        Err(Errno::EXIST) => {
                            return Err(ProviderRefusal::new(
                                transfer::reason::SW_TRANSFER_CONFLICT,
                                format!(
                                    "staging slot already exists for this stage_id and destination ({})",
                                    parsed.rel
                                ),
                            )
                            .action(Action::EXEC)
                            .resource(&machine)
                            .into());
                        }
                        Err(Errno::LOOP) => {
                            return Err(path_unsafe(
                                &machine,
                                format!("symlink refused for staging file ({})", parsed.rel),
                            ));
                        }
                        Err(err) => return Err(io_err(&machine, "create staging file", err)),
                    }
                } else {
                    let flags = OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
                    match openat(&parent_fd, &stage_name, flags, Mode::empty()) {
                        Ok(fd) => fd,
                        Err(Errno::NOENT) => {
                            return Err(integrity_err(
                                &machine,
                                format!("missing staged file for offset {offset} ({})", parsed.rel),
                            ));
                        }
                        Err(Errno::LOOP) => {
                            return Err(path_unsafe(
                                &machine,
                                format!("symlink refused for staging file ({})", parsed.rel),
                            ));
                        }
                        Err(err) => return Err(io_err(&machine, "open staging file", err)),
                    }
                };
                let st = fstat(&fd).map_err(|e| io_err(&machine, "fstat staging file", e))?;
                if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                    return Err(path_unsafe(
                        &machine,
                        format!("staging path is not a regular file ({})", parsed.rel),
                    ));
                }
                let cur_size = u64::try_from(st.st_size).map_err(|_| {
                    integrity_err(
                        &machine,
                        format!("invalid staging file size ({})", parsed.rel),
                    )
                })?;
                if cur_size != offset {
                    return Err(integrity_err(
                        &machine,
                        format!(
                            "staged offset mismatch for {} (have {cur_size}, got {offset})",
                            parsed.rel
                        ),
                    ));
                }
                let file = File::from(fd);
                file.write_all_at(&data, offset)
                    .map_err(|e| std_io_err(&machine, "write staging chunk", e))?;
                fchmod(&file, Mode::from_raw_mode(0o600))
                    .map_err(|e| io_err(&machine, "chmod staging file", e))?;
                Ok(FileTransferReply::Ok(StageWriteReply {
                    bytes_written: data.len() as u64,
                    chunk_sha256: sha256_hex(&data),
                }))
            })
            .await
        })
    }

    fn commit_staged_file<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: CommitStagedRequest,
    ) -> TransferFuture<'a, CommitStagedReply> {
        Box::pin(async move {
            let reservation = self.begin(&request.machine)?;
            let canon = reservation.canonical_root().to_path_buf();
            let rel = parse_confined_rel(&canon, &request.path, &request.machine)?;
            validate_stage_id(&request.stage_id, &request.machine)?;
            let expected_sha = normalize_sha256_hex(&request.expected_sha256, &request.machine)?;
            let mode = validate_transfer_mode(request.mode, &request.machine)?;
            let generation = reservation.generation();
            let machine = request.machine.clone();
            let raw_path = request.path.clone();
            let stage_id = request.stage_id.clone();
            let expected_size = request.expected_size;

            run_blocking("hostdir commit_staged_file", move || {
                let _hold = reservation;
                let Some(root_fd) = open_root_dir(&canon, &machine)? else {
                    return Ok(FileTransferReply::NotRunning(MachineState::Stopped));
                };
                let parsed = split_confined(&rel, &machine, &raw_path)?;
                let Some(parent_fd) =
                    open_parent_dir(&root_fd, &parsed.parents, false, &machine, &parsed.rel)?
                else {
                    return Err(target_absent(
                        &machine,
                        format!("staging parent directory is absent ({})", parsed.rel),
                    ));
                };
                check_destination_leaf(&parent_fd, parsed.leaf, &machine, &parsed.rel)?;
                let stage_name = bound_stage_name(&stage_id, &parsed.rel, generation);
                let fd = match openat(
                    &parent_fd,
                    &stage_name,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(fd) => fd,
                    Err(Errno::NOENT) => {
                        return Err(target_absent(
                            &machine,
                            format!("staging file is absent ({})", parsed.rel),
                        ));
                    }
                    Err(Errno::LOOP) => {
                        return Err(path_unsafe(
                            &machine,
                            format!("symlink refused for staging file ({})", parsed.rel),
                        ));
                    }
                    Err(err) => return Err(io_err(&machine, "open staging file for commit", err)),
                };
                let st = fstat(&fd).map_err(|e| io_err(&machine, "fstat staging file", e))?;
                if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                    remove_stage_best_effort(&parent_fd, &stage_name);
                    return Err(path_unsafe(
                        &machine,
                        format!("staging path is not a regular file ({})", parsed.rel),
                    ));
                }
                let mut file = File::from(fd);
                let (got_size, got_sha) = match hash_file(&mut file, &machine, "verify staging file")
                {
                    Ok(v) => v,
                    Err(e) => {
                        remove_stage_best_effort(&parent_fd, &stage_name);
                        return Err(e);
                    }
                };
                if got_size != expected_size || got_sha != expected_sha {
                    remove_stage_best_effort(&parent_fd, &stage_name);
                    return Err(integrity_err(
                        &machine,
                        format!(
                            "staged file verification failed for {} (expected {expected_size} B / {expected_sha}, got {got_size} B / {got_sha})",
                            parsed.rel
                        ),
                    ));
                }
                if let Err(err) = check_destination_leaf(&parent_fd, parsed.leaf, &machine, &parsed.rel) {
                    remove_stage_best_effort(&parent_fd, &stage_name);
                    return Err(err);
                }
                if let Err(err) = fchmod(&file, Mode::from_raw_mode(mode as RawMode)) {
                    remove_stage_best_effort(&parent_fd, &stage_name);
                    return Err(io_err(&machine, "chmod staging file before commit", err));
                }
                if let Err(err) = file.sync_all() {
                    remove_stage_best_effort(&parent_fd, &stage_name);
                    return Err(std_io_err(&machine, "fsync staging file", err));
                }
                drop(file);
                renameat(&parent_fd, &stage_name, &parent_fd, parsed.leaf)
                    .map_err(|err| io_err(&machine, "atomic rename staging file", err))?;
                fsync(&parent_fd).map_err(|err| io_err(&machine, "fsync parent directory", err))?;
                Ok(FileTransferReply::Ok(CommitStagedReply {
                    size: got_size,
                    sha256: got_sha,
                    mode,
                }))
            })
            .await
        })
    }

    fn abort_staged_file<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: AbortStagedRequest,
    ) -> TransferFuture<'a, ()> {
        Box::pin(async move {
            let reservation = self.begin(&request.machine)?;
            let canon = reservation.canonical_root().to_path_buf();
            let rel = parse_confined_rel(&canon, &request.path, &request.machine)?;
            validate_stage_id(&request.stage_id, &request.machine)?;
            let generation = reservation.generation();
            let machine = request.machine.clone();
            let raw_path = request.path.clone();
            let stage_id = request.stage_id.clone();

            run_blocking("hostdir abort_staged_file", move || {
                let _hold = reservation;
                let Some(root_fd) = open_root_dir(&canon, &machine)? else {
                    return Ok(FileTransferReply::NotRunning(MachineState::Stopped));
                };
                let parsed = split_confined(&rel, &machine, &raw_path)?;
                let Some(parent_fd) =
                    open_parent_dir(&root_fd, &parsed.parents, false, &machine, &parsed.rel)?
                else {
                    return Ok(FileTransferReply::Ok(()));
                };
                let stage_name = bound_stage_name(&stage_id, &parsed.rel, generation);
                match statat(&parent_fd, &stage_name, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Symlink => {
                        return Err(path_unsafe(
                            &machine,
                            format!("symlink refused for staging file ({})", parsed.rel),
                        ));
                    }
                    Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile => {
                        match unlinkat(&parent_fd, &stage_name, AtFlags::empty()) {
                            Ok(()) | Err(Errno::NOENT) => {}
                            Err(err) => return Err(io_err(&machine, "remove staging file", err)),
                        }
                    }
                    Ok(_) | Err(Errno::NOENT) => {}
                    Err(err) => return Err(io_err(&machine, "stat staging file", err)),
                }
                check_destination_leaf(&parent_fd, parsed.leaf, &machine, &parsed.rel)?;
                Ok(FileTransferReply::Ok(()))
            })
            .await
        })
    }
}
