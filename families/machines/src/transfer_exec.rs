//! Execution handler for `machine.transfer.v1` (streaming verified file upload and download).

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;

use serde_json::json;
use sha2::{Digest as _, Sha256};
use sw_compute::{
    AbortStagedRequest, CommitStagedRequest, FileTransferReply, MAX_TRANSFER_CHUNK_BYTES,
    OperationContext, PublishMode, StageWriteRequest, TransferDirection, TransferState,
    download_file_streaming, sha256_hex, transfer as compute_transfer, validate_transfer_mode,
    validate_transfer_path,
};
use sw_kernel_types::EffectCall;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use crate::handlers::{Instances, refused};
use crate::reason;
use crate::row::MachineName;
use crate::transfer_verbs::{
    TransferArguments, TransferOutput, TransferRow, direction_str, negotiate_for_caps,
    observe_running_generation, parse_direction, parse_network_scope, parse_publish_mode,
    route_kind_str, state_str, validate_local_file_path,
};
use crate::verb::{Failure, ran};

static LOCAL_STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

pub(crate) fn describe_transfer_plan() -> Described {
    Described::new(
        "Negotiate a verified file transfer route and chunking plan for a machine.",
        "Checking which transfer tier, chunk ceiling, and network boundary a machine supports before moving bytes.",
    )
    .prerequisite(
        "machine listed",
        Some("Read sw://views/machines to confirm the target machine and provider instance."),
    )
    .arguments(&[
        ("machine", "Target machine identifier (provider/name)."),
        ("instance", "Optional provider instance ID."),
        ("direction", "Transfer direction: upload or download."),
        ("remote_path", "Guest path relative to the user home."),
        ("expected_size_bytes", "Optional expected file size in bytes."),
        ("network_scope", "Allowed network boundary: local_only, existing_control_only, or approved_network."),
        ("publish_mode", "Publication guarantee: replace_file or stage_only."),
    ])
    .example(json!({
        "machine": "local/vm-1",
        "direction": "upload",
        "remote_path": "dist/app.bin"
    }))
}

pub(crate) fn describe_transfer_resume() -> Described {
    Described::new(
        "Verify and resume a generation-bound transfer against a running machine.",
        "Checking whether a prior interrupted transfer already committed on the same machine Generation.",
    )
    .prerequisite(
        "running machine",
        Some("The target machine must still be running on expected_generation."),
    )
    .arguments(&[
        ("transfer_id", "Identifier of the prior transfer attempt to reconcile."),
        ("machine", "Target machine identifier (provider/name)."),
        ("instance", "Optional provider instance ID."),
        ("expected_generation", "Machine Generation observed when the transfer started."),
        ("remote_path", "Guest path relative to the user home."),
        ("expected_size_bytes", "Expected final file size in bytes."),
        ("expected_sha256", "Expected lowercase 64-hex SHA-256 digest."),
    ])
    .example(json!({
        "transfer_id": "tx_01TEST",
        "machine": "local/vm-1",
        "expected_generation": 1,
        "remote_path": "dist/app.bin",
        "expected_size_bytes": 1024,
        "expected_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    }))
}

pub(crate) struct TransferRun {
    pub(crate) instances: Arc<Instances>,
}

impl Verb for TransferRun {
    const NAME: &'static str = "machine.transfer.v1";
    type Input = sw_intent_types::machines::MachineTransfer;
    type Output = TransferOutput;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Stream a verified file upload or download against a running machine and record its metadata receipt.",
            "Moving files to or from a running machine through its negotiated FileTransfer channel without storing file bytes in SQLite.",
        )
        .prerequisite(
            "running machine",
            Some("The target machine must be running with a FileTransfer channel."),
        )
        .arguments(&[
            ("machine", "Target machine identifier (provider/name)."),
            ("instance", "Optional provider instance ID."),
            ("direction", "Transfer direction: upload or download."),
            ("local_path", "Absolute host file path without parent traversal."),
            ("remote_path", "Guest path relative to the user home."),
            ("mode", "Optional POSIX permission mode (0o000-0o777)."),
            ("network_scope", "Allowed network boundary: local_only, existing_control_only, or approved_network."),
            ("publish_mode", "Publication guarantee: replace_file or stage_only."),
        ])
        .example(json!({
            "machine": "local/vm-1",
            "direction": "upload",
            "local_path": "/tmp/app.bin",
            "remote_path": "dist/app.bin"
        }))
    }

    async fn run(
        &self,
        input: TransferArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<TransferOutput>, Failure> {
        let direction = parse_direction(&input.direction)?;
        let scope = parse_network_scope(input.network_scope.as_deref())?;
        let publish = parse_publish_mode(input.publish_mode.as_deref())?;
        let local_path = validate_local_file_path(&input.local_path)?;
        let (id, served, name) = self
            .instances
            .target(&input.machine, input.instance.as_deref())?;
        let clean_remote = validate_transfer_path(&input.remote_path, &name.name)?;
        let ft = served.file_transfer.as_ref().ok_or_else(|| {
            refused(
                compute_transfer::reason::SW_TRANSFER_UNSUPPORTED,
                format!("instance {id} does not support file transfer"),
            )
        })?;
        let caps = ft.capabilities();
        let (route_kind, _) = negotiate_for_caps(&caps, direction, publish, scope)?;
        let op = OperationContext::of(&call, None);
        let generation = observe_running_generation(served, &id, &name.name, &op).await?;
        let transfer_id = format!(
            "tx_{}",
            call.attempt.operation.to_string().trim_start_matches("op_")
        );
        let qualified = format!("{id}/{}", name.name);
        let stage_only = publish == PublishMode::StageOnly;

        let (size_bytes, sha256, mode) = match direction {
            TransferDirection::Upload => {
                run_upload(
                    ft.as_ref(),
                    &op,
                    &name,
                    &qualified,
                    local_path,
                    &clean_remote,
                    &transfer_id,
                    input.mode,
                    caps.max_request_bytes,
                    caps.max_parallel,
                    stage_only,
                )
                .await?
            }
            TransferDirection::Download => {
                run_download(
                    ft.as_ref(),
                    &op,
                    &name,
                    &qualified,
                    local_path,
                    &clean_remote,
                    &transfer_id,
                    input.mode,
                    caps.max_response_bytes,
                    stage_only,
                )
                .await?
            }
        };

        let final_state = if stage_only {
            TransferState::Staging
        } else {
            TransferState::Committed
        };
        let row = TransferRow {
            transfer_id,
            machine: qualified.clone(),
            instance: id.to_string(),
            direction: direction_str(direction),
            remote_path: clean_remote,
            size_bytes,
            sha256,
            mode,
            state: state_str(final_state),
            route_kind: route_kind_str(route_kind),
            resource_generation: generation,
        };
        ran(
            TransferOutput {
                transfer: row.clone(),
            },
            json!({"transfer_id": row.transfer_id, "size_bytes": row.size_bytes}),
            format!("transferred {} bytes on {qualified}", row.size_bytes),
            Some(generation),
            id.as_str(),
        )
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "transfer execution parameters stay explicit and typed"
)]
async fn run_upload(
    ft: &dyn sw_compute::FileTransfer,
    op: &OperationContext,
    name: &MachineName,
    qualified: &str,
    local_path: &std::path::Path,
    clean_remote: &str,
    transfer_id: &str,
    requested_mode: Option<u32>,
    max_request_bytes: u64,
    max_parallel: u16,
    stage_only: bool,
) -> Result<(u64, String, u32), Failure> {
    let lstat = std::fs::symlink_metadata(local_path).map_err(|e| {
        refused(
            compute_transfer::reason::SW_TRANSFER_PATH_UNSAFE,
            format!("local source {}: {e}", local_path.display()),
        )
    })?;
    if !lstat.file_type().is_file() {
        return Err(refused(
            compute_transfer::reason::SW_TRANSFER_PATH_UNSAFE,
            "local upload source must be a regular file".to_owned(),
        )
        .into());
    }
    let mut file = File::open(local_path).map_err(|e| {
        refused(
            compute_transfer::reason::SW_TRANSFER_PATH_UNSAFE,
            format!("open local source: {e}"),
        )
    })?;
    let fstat = file.metadata().map_err(|e| {
        refused(
            compute_transfer::reason::SW_TRANSFER_PATH_UNSAFE,
            format!("stat local source: {e}"),
        )
    })?;
    if !fstat.file_type().is_file() || fstat.dev() != lstat.dev() || fstat.ino() != lstat.ino() {
        return Err(refused(
            compute_transfer::reason::SW_TRANSFER_PATH_UNSAFE,
            "local upload source changed during open".to_owned(),
        )
        .into());
    }
    let raw_mode = requested_mode.unwrap_or_else(|| fstat.permissions().mode() & 0o777);
    let final_mode = validate_transfer_mode(raw_mode, &name.name)?;
    let chunk_cap = (max_request_bytes as usize).clamp(4096, MAX_TRANSFER_CHUNK_BYTES as usize);
    let parallel = usize::from(max_parallel).clamp(1, 8);
    let stage_id = format!("tx_{}", &sha256_hex(transfer_id.as_bytes())[..16]);
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; chunk_cap];
    let mut offset = 0u64;

    let upload_res: Result<sw_compute::CommitStagedReply, Failure> = async {
        let mut in_flight: Vec<sw_compute::TransferFuture<'_, sw_compute::StageWriteReply>> =
            Vec::with_capacity(parallel);
        let mut eof = false;
        std::future::poll_fn(|cx| -> Poll<Result<(), Failure>> {
            loop {
                while !eof && in_flight.len() < parallel {
                    let n = match file.read(&mut buf) {
                        Ok(n) => n,
                        Err(e) => {
                            in_flight.clear();
                            return Poll::Ready(Err(refused(
                                compute_transfer::reason::SW_TRANSFER_INTEGRITY,
                                format!("read local source: {e}"),
                            )
                            .into()));
                        }
                    };
                    if n == 0 {
                        eof = true;
                        if offset == 0 {
                            in_flight.push(ft.stage_write_range(
                                op,
                                StageWriteRequest {
                                    machine: name.name.clone(),
                                    stage_id: stage_id.clone(),
                                    path: clean_remote.to_owned(),
                                    offset: 0,
                                    data: Vec::new(),
                                },
                            ));
                        }
                        break;
                    }
                    let slice = &buf[..n];
                    hasher.update(slice);
                    let chunk_offset = offset;
                    offset = offset.saturating_add(n as u64);
                    in_flight.push(ft.stage_write_range(
                        op,
                        StageWriteRequest {
                            machine: name.name.clone(),
                            stage_id: stage_id.clone(),
                            path: clean_remote.to_owned(),
                            offset: chunk_offset,
                            data: slice.to_vec(),
                        },
                    ));
                }
                if in_flight.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let mut made_progress = false;
                let mut i = 0usize;
                while i < in_flight.len() {
                    match in_flight[i].as_mut().poll(cx) {
                        Poll::Ready(Ok(FileTransferReply::Ok(_))) => {
                            drop(in_flight.swap_remove(i));
                            made_progress = true;
                        }
                        Poll::Ready(Ok(FileTransferReply::NotRunning(state))) => {
                            in_flight.clear();
                            return Poll::Ready(Err(refused(
                                reason::SW_MACHINE_NOT_RUNNING,
                                format!("{qualified} is {}", state.word()),
                            )
                            .into()));
                        }
                        Poll::Ready(Err(err)) => {
                            in_flight.clear();
                            return Poll::Ready(Err(err.into()));
                        }
                        Poll::Pending => {
                            i += 1;
                        }
                    }
                }
                if !made_progress {
                    return Poll::Pending;
                }
            }
        })
        .await?;
        let mut hex = String::with_capacity(64);
        for byte in hasher.finalize() {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
        }
        if stage_only {
            return Ok(sw_compute::CommitStagedReply {
                size: offset,
                sha256: hex,
                mode: final_mode,
            });
        }
        match ft
            .commit_staged_file(
                op,
                CommitStagedRequest {
                    machine: name.name.clone(),
                    stage_id: stage_id.clone(),
                    path: clean_remote.to_owned(),
                    expected_size: offset,
                    expected_sha256: hex,
                    mode: final_mode,
                },
            )
            .await?
        {
            FileTransferReply::NotRunning(state) => Err(refused(
                reason::SW_MACHINE_NOT_RUNNING,
                format!("{qualified} is {}", state.word()),
            )
            .into()),
            FileTransferReply::Ok(committed) => Ok(committed),
        }
    }
    .await;

    let committed = match upload_res {
        Ok(c) => c,
        Err(err) => {
            let _ = ft
                .abort_staged_file(
                    op,
                    AbortStagedRequest {
                        machine: name.name.clone(),
                        stage_id,
                        path: clean_remote.to_owned(),
                    },
                )
                .await;
            return Err(err);
        }
    };
    Ok((committed.size, committed.sha256, committed.mode))
}

#[expect(
    clippy::too_many_arguments,
    reason = "transfer execution parameters stay explicit and typed"
)]
async fn run_download(
    ft: &dyn sw_compute::FileTransfer,
    op: &OperationContext,
    name: &MachineName,
    qualified: &str,
    local_path: &std::path::Path,
    clean_remote: &str,
    transfer_id: &str,
    requested_mode: Option<u32>,
    max_response_bytes: u64,
    stage_only: bool,
) -> Result<(u64, String, u32), Failure> {
    let Some(parent) = local_path.parent() else {
        return Err(refused(
            compute_transfer::reason::SW_TRANSFER_PATH_UNSAFE,
            "local download path has no parent directory".to_owned(),
        )
        .into());
    };
    let seq = LOCAL_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(
        ".sw-tx-{}-{}-{seq}.tmp",
        &sha256_hex(transfer_id.as_bytes())[..12],
        std::process::id(),
    ));
    #[expect(
        clippy::disallowed_methods,
        reason = "private exclusive 0600 staging file beside download destination; synced and atomically renamed"
    )]
    let mut stage_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp_path)
        .map_err(|e| {
            refused(
                compute_transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                format!("create local stage file: {e}"),
            )
        })?;
    let step = max_response_bytes.clamp(4096, MAX_TRANSFER_CHUNK_BYTES);
    let dl_res = download_file_streaming(ft, op, &name.name, clean_remote, step, |chunk| {
        stage_file
            .write_all(chunk)
            .map_err(|e| sw_compute::ProviderError::Failed {
                reason: compute_transfer::reason::SW_TRANSFER_NO_SPACE,
                message: format!("write local stage file: {e}"),
            })
    })
    .await;
    let committed = match dl_res {
        Ok(FileTransferReply::Ok(c)) => c,
        Ok(FileTransferReply::NotRunning(state)) => {
            drop(stage_file);
            let _ = std::fs::remove_file(&temp_path);
            return Err(refused(
                reason::SW_MACHINE_NOT_RUNNING,
                format!("{qualified} is {}", state.word()),
            )
            .into());
        }
        Err(err) => {
            drop(stage_file);
            let _ = std::fs::remove_file(&temp_path);
            return Err(err.into());
        }
    };
    let final_mode = requested_mode.unwrap_or(committed.mode) & 0o777;
    let _ = stage_file.set_permissions(std::fs::Permissions::from_mode(if final_mode == 0 {
        0o644
    } else {
        final_mode
    }));
    stage_file.sync_all().map_err(|e| {
        let _ = std::fs::remove_file(&temp_path);
        refused(
            compute_transfer::reason::SW_TRANSFER_NO_SPACE,
            format!("sync local stage file: {e}"),
        )
    })?;
    drop(stage_file);
    if stage_only {
        // Leave the existing local destination untouched; verified bytes stay in the private stage file.
        return Ok((committed.size, committed.sha256, final_mode));
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "atomic publication of verified private stage file to local download path"
    )]
    std::fs::rename(&temp_path, local_path).map_err(|e| {
        let _ = std::fs::remove_file(&temp_path);
        refused(
            compute_transfer::reason::SW_TRANSFER_PATH_UNSAFE,
            format!("publish local download file: {e}"),
        )
    })?;
    Ok((committed.size, committed.sha256, final_mode))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use sw_compute::{
        CommitStagedReply, DownloadRangeReply, DownloadRangeRequest, FileTransfer, StageWriteReply,
        TransferCapabilities, TransferEntryKind, TransferFuture, TransferStatReply,
        TransferStatRequest,
    };
    use sw_kernel_types::{CapabilityName, DaemonId, DaemonIdentity, OperationId};

    #[derive(Debug)]
    struct MockFt {
        caps: TransferCapabilities,
        committed: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        staged: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    }

    impl FileTransfer for MockFt {
        fn capabilities(&self) -> TransferCapabilities {
            self.caps.clone()
        }
        fn stat_file<'a>(
            &'a self,
            _op: &'a OperationContext,
            req: TransferStatRequest,
        ) -> TransferFuture<'a, TransferStatReply> {
            let committed = self.committed.clone();
            Box::pin(async move {
                let g = committed.lock().unwrap();
                if let Some(d) = g.get(&req.path) {
                    Ok(FileTransferReply::Ok(TransferStatReply {
                        exists: true,
                        kind: Some(TransferEntryKind::Regular),
                        size: d.len() as u64,
                        mode: Some(0o644),
                        sha256: Some(sha256_hex(d)),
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
            _op: &'a OperationContext,
            req: DownloadRangeRequest,
        ) -> TransferFuture<'a, DownloadRangeReply> {
            let committed = self.committed.clone();
            Box::pin(async move {
                let d = committed
                    .lock()
                    .unwrap()
                    .get(&req.path)
                    .cloned()
                    .unwrap_or_default();
                let start = (req.offset as usize).min(d.len());
                let end = start.saturating_add(req.length as usize).min(d.len());
                let slice = d[start..end].to_vec();
                Ok(FileTransferReply::Ok(DownloadRangeReply {
                    chunk_sha256: sha256_hex(&slice),
                    eof: end == d.len(),
                    total_size: d.len() as u64,
                    offset: req.offset,
                    data: slice,
                }))
            })
        }
        fn stage_write_range<'a>(
            &'a self,
            _op: &'a OperationContext,
            req: StageWriteRequest,
        ) -> TransferFuture<'a, StageWriteReply> {
            let staged = self.staged.clone();
            Box::pin(async move {
                staged
                    .lock()
                    .unwrap()
                    .entry(req.stage_id)
                    .or_default()
                    .extend_from_slice(&req.data);
                Ok(FileTransferReply::Ok(StageWriteReply {
                    bytes_written: req.data.len() as u64,
                    chunk_sha256: sha256_hex(&req.data),
                }))
            })
        }
        fn commit_staged_file<'a>(
            &'a self,
            _op: &'a OperationContext,
            req: CommitStagedRequest,
        ) -> TransferFuture<'a, CommitStagedReply> {
            let committed = self.committed.clone();
            let staged = self.staged.clone();
            Box::pin(async move {
                let d = staged
                    .lock()
                    .unwrap()
                    .remove(&req.stage_id)
                    .unwrap_or_default();
                let sha = sha256_hex(&d);
                let size = d.len() as u64;
                committed.lock().unwrap().insert(req.path, d);
                Ok(FileTransferReply::Ok(CommitStagedReply {
                    size,
                    sha256: sha,
                    mode: req.mode,
                }))
            })
        }
        fn abort_staged_file<'a>(
            &'a self,
            _op: &'a OperationContext,
            req: AbortStagedRequest,
        ) -> TransferFuture<'a, ()> {
            let staged = self.staged.clone();
            Box::pin(async move {
                staged.lock().unwrap().remove(&req.stage_id);
                Ok(FileTransferReply::Ok(()))
            })
        }
    }

    fn dummy_op() -> OperationContext {
        let now: jiff::Timestamp = "2026-12-15T12:00:00Z".parse().unwrap();
        OperationContext::unleased(
            OperationId::from_parts(now, 1),
            DaemonIdentity::alone(DaemonId::from_parts(now, 1)),
            CapabilityName::new("machine.transfer.v1").unwrap(),
            None,
        )
    }

    #[tokio::test]
    async fn stage_only_leaves_existing_destination_untouched_and_negotiation_refuses_before_io() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.bin");
        let dst = dir.path().join("dst.bin");
        std::fs::write(&src, b"new-staged-bytes").unwrap();
        std::fs::write(&dst, b"existing-local-bytes").unwrap();

        let mut weak_caps = TransferCapabilities::bounded_exec_baseline(2);
        weak_caps.atomic_file_replace = false;
        assert!(
            negotiate_for_caps(
                &weak_caps,
                TransferDirection::Upload,
                PublishMode::ReplaceFile,
                sw_compute::NetworkScope::ExistingControlOnly,
            )
            .is_err(),
            "upload replace_file must be refused before I/O when atomic_file_replace is false"
        );
        assert!(
            negotiate_for_caps(
                &weak_caps,
                TransferDirection::Download,
                PublishMode::ReplaceFile,
                sw_compute::NetworkScope::ExistingControlOnly,
            )
            .is_ok(),
            "download replace_file publishes atomically on host and must succeed when read_range is true"
        );
        let mut no_read_caps = weak_caps.clone();
        no_read_caps.read_range = false;
        assert!(
            negotiate_for_caps(
                &no_read_caps,
                TransferDirection::Download,
                PublishMode::ReplaceFile,
                sw_compute::NetworkScope::ExistingControlOnly,
            )
            .is_err(),
            "download replace_file must be refused when read_range is false"
        );
        for tree_mode in [PublishMode::ReplaceTree, PublishMode::OverlayTree] {
            assert!(
                negotiate_for_caps(
                    &weak_caps,
                    TransferDirection::Upload,
                    tree_mode,
                    sw_compute::NetworkScope::ExistingControlOnly,
                )
                .is_err(),
                "shared negotiation must refuse tree publish modes consistently across plan and run"
            );
        }

        let mut full_caps = TransferCapabilities::bounded_exec_baseline(2);
        full_caps.atomic_file_replace = true;
        let ft = MockFt {
            caps: full_caps,
            committed: Arc::new(Mutex::new(BTreeMap::from([(
                "dist/app.bin".to_owned(),
                b"existing-remote-bytes".to_vec(),
            )]))),
            staged: Arc::new(Mutex::new(BTreeMap::new())),
        };
        let op = dummy_op();
        let name = MachineName {
            kind: Some("local".into()),
            name: "vm-1".into(),
        };

        // Upload with stage_only=true stages bytes without calling commit_staged_file
        let (sz, sha, _) = run_upload(
            &ft,
            &op,
            &name,
            "local/vm-1",
            &src,
            "dist/app.bin",
            "tx_stage1",
            Some(0o644),
            65536,
            2,
            true,
        )
        .await
        .unwrap();
        assert_eq!(sz, b"new-staged-bytes".len() as u64);
        assert_eq!(sha, sha256_hex(b"new-staged-bytes"));
        assert_eq!(
            ft.committed.lock().unwrap().get("dist/app.bin").unwrap(),
            b"existing-remote-bytes",
            "stage_only upload must leave existing remote destination untouched"
        );
        assert_eq!(ft.staged.lock().unwrap().len(), 1);

        // Download with stage_only=true leaves existing local destination untouched
        let (dl_sz, dl_sha, _) = run_download(
            &ft,
            &op,
            &name,
            "local/vm-1",
            &dst,
            "dist/app.bin",
            "tx_stage2",
            None,
            65536,
            true,
        )
        .await
        .unwrap();
        assert_eq!(dl_sz, b"existing-remote-bytes".len() as u64);
        assert_eq!(dl_sha, sha256_hex(b"existing-remote-bytes"));
        assert_eq!(
            std::fs::read(&dst).unwrap(),
            b"existing-local-bytes",
            "stage_only download must leave existing local destination untouched"
        );
    }

    #[tokio::test]
    async fn run_upload_pipelines_chunks_concurrently_up_to_max_parallel_and_preserves_sha256() {
        use std::sync::atomic::AtomicUsize;

        #[derive(Debug, Default)]
        struct UploadGate {
            in_flight: usize,
            released: bool,
            max_seen: usize,
            wakers: Vec<std::task::Waker>,
        }

        struct GatedWrite {
            gate: Arc<Mutex<UploadGate>>,
            target: usize,
            entered: bool,
            staged: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
            req: Option<StageWriteRequest>,
        }

        impl std::future::Future for GatedWrite {
            type Output = Result<FileTransferReply<StageWriteReply>, sw_compute::ProviderError>;

            fn poll(
                self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> Poll<Self::Output> {
                let this = self.get_mut();
                let mut g = this.gate.lock().unwrap();
                if !this.entered {
                    this.entered = true;
                    g.in_flight += 1;
                    g.max_seen = g.max_seen.max(g.in_flight);
                    if g.in_flight >= this.target {
                        g.released = true;
                        let wakers = std::mem::take(&mut g.wakers);
                        drop(g);
                        for w in wakers {
                            w.wake();
                        }
                    } else {
                        g.wakers.push(cx.waker().clone());
                        return Poll::Pending;
                    }
                } else if !g.released {
                    g.wakers.push(cx.waker().clone());
                    return Poll::Pending;
                } else {
                    drop(g);
                }
                let req = this.req.take().unwrap();
                {
                    let mut g = this.gate.lock().unwrap();
                    g.in_flight = g.in_flight.saturating_sub(1);
                }
                let mut map = this.staged.lock().unwrap();
                let buf = map.entry(req.stage_id).or_default();
                let start = req.offset as usize;
                let end = start + req.data.len();
                if buf.len() < end {
                    buf.resize(end, 0);
                }
                buf[start..end].copy_from_slice(&req.data);
                let reply = StageWriteReply {
                    bytes_written: req.data.len() as u64,
                    chunk_sha256: sha256_hex(&req.data),
                };
                Poll::Ready(Ok(FileTransferReply::Ok(reply)))
            }
        }

        #[derive(Debug)]
        struct ParallelFt {
            caps: TransferCapabilities,
            gate: Arc<Mutex<UploadGate>>,
            staged: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
            committed: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
            writes: Arc<AtomicUsize>,
        }

        impl FileTransfer for ParallelFt {
            fn capabilities(&self) -> TransferCapabilities {
                self.caps.clone()
            }
            fn stat_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: TransferStatRequest,
            ) -> TransferFuture<'a, TransferStatReply> {
                Box::pin(async { unreachable!() })
            }
            fn download_range<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: DownloadRangeRequest,
            ) -> TransferFuture<'a, DownloadRangeReply> {
                Box::pin(async { unreachable!() })
            }
            fn stage_write_range<'a>(
                &'a self,
                _op: &'a OperationContext,
                req: StageWriteRequest,
            ) -> TransferFuture<'a, StageWriteReply> {
                self.writes.fetch_add(1, Ordering::AcqRel);
                Box::pin(GatedWrite {
                    gate: Arc::clone(&self.gate),
                    target: 3,
                    entered: false,
                    staged: Arc::clone(&self.staged),
                    req: Some(req),
                })
            }
            fn commit_staged_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                req: CommitStagedRequest,
            ) -> TransferFuture<'a, CommitStagedReply> {
                let staged = Arc::clone(&self.staged);
                let committed = Arc::clone(&self.committed);
                Box::pin(async move {
                    let data = staged.lock().unwrap().remove(&req.stage_id).unwrap();
                    let sha = sha256_hex(&data);
                    assert_eq!(data.len() as u64, req.expected_size);
                    assert_eq!(sha, req.expected_sha256);
                    let size = data.len() as u64;
                    committed.lock().unwrap().insert(req.path, data);
                    Ok(FileTransferReply::Ok(CommitStagedReply {
                        size,
                        sha256: sha,
                        mode: req.mode,
                    }))
                })
            }
            fn abort_staged_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: AbortStagedRequest,
            ) -> TransferFuture<'a, ()> {
                Box::pin(async { Ok(FileTransferReply::Ok(())) })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("big.bin");
        let payload: Vec<u8> = (0..(4 * 4096 + 13)).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src, &payload).unwrap();

        let ft = ParallelFt {
            caps: TransferCapabilities::bounded_exec_baseline(3),
            gate: Arc::new(Mutex::new(UploadGate::default())),
            staged: Arc::new(Mutex::new(BTreeMap::new())),
            committed: Arc::new(Mutex::new(BTreeMap::new())),
            writes: Arc::new(AtomicUsize::new(0)),
        };
        let op = dummy_op();
        let name = MachineName {
            kind: Some("local".into()),
            name: "vm-1".into(),
        };

        let (sz, sha, _) = run_upload(
            &ft,
            &op,
            &name,
            "local/vm-1",
            &src,
            "dist/big.bin",
            "tx_parallel",
            Some(0o644),
            4096,
            3,
            false,
        )
        .await
        .unwrap();
        assert_eq!(sz, payload.len() as u64);
        assert_eq!(sha, sha256_hex(&payload));
        assert_eq!(ft.writes.load(Ordering::Acquire), 5);
        assert_eq!(ft.gate.lock().unwrap().max_seen, 3);
        assert_eq!(
            ft.committed.lock().unwrap().get("dist/big.bin").unwrap(),
            &payload
        );
    }
}
