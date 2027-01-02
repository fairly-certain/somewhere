//! Execution handler for `machine.transfer.v1` (streaming verified file upload and download).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::Arc;

use serde_json::json;
use sha2::{Digest as _, Sha256};
use sw_compute::{
    AbortStagedRequest, CommitStagedRequest, FileTransferReply, MAX_TRANSFER_CHUNK_BYTES,
    OperationContext, ProviderError, PublishMode, StageWriteRequest, TransferDirection,
    TransferState, UploadFileRequest, sha256_hex, transfer as compute_transfer,
    validate_transfer_mode, validate_transfer_path,
};
use sw_kernel_types::EffectCall;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

#[path = "transfer_exec_download.rs"]
mod download;
use crate::handlers::{Instances, refused};
use crate::reason;
use crate::row::MachineName;
use crate::transfer_verbs::{
    TransferArguments, TransferOutput, TransferRow, direction_str, negotiate_for_caps,
    observe_running_generation, parse_direction, parse_network_scope, parse_publish_mode,
    route_kind_str, state_str, validate_local_file_path,
};
use crate::verb::{Failure, ran};
use download::run_download;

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
        let op = OperationContext::of(&call, None);
        let caps = ft.configured_capabilities().await?;
        let (route_kind, _) = negotiate_for_caps(&caps, direction, publish, scope)?;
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
                    caps.binary_stream,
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
                    caps.binary_stream,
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
    binary_stream: bool,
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
    let stage_id = format!("tx_{}", &sha256_hex(transfer_id.as_bytes())[..16]);

    if binary_stream {
        // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
        let mut pre_hasher = Sha256::new();
        let mut pre_buf = [0u8; 64 << 10];
        let mut pre_size = 0u64;
        loop {
            let n = file.read(&mut pre_buf).map_err(|e| {
                refused(
                    compute_transfer::reason::SW_TRANSFER_INTEGRITY,
                    format!("read local source: {e}"),
                )
            })?;
            if n == 0 {
                break;
            }
            pre_hasher.update(&pre_buf[..n]);
            pre_size = pre_size.saturating_add(n as u64);
        }
        if pre_size != fstat.len() {
            return Err(refused(
                compute_transfer::reason::SW_TRANSFER_SOURCE_CHANGED,
                format!(
                    "local upload source changed size during hash ({} -> {pre_size})",
                    fstat.len()
                ),
            )
            .into());
        }
        let mut pre_hex = String::with_capacity(64);
        for byte in pre_hasher.finalize() {
            use std::fmt::Write as _;
            let _ = write!(pre_hex, "{byte:02x}");
        }
        match ft
            .upload_file(
                op,
                UploadFileRequest {
                    machine: name.name.clone(),
                    stage_id: stage_id.clone(),
                    path: clean_remote.to_owned(),
                    local_path: local_path.to_path_buf(),
                    expected_size: pre_size,
                    expected_sha256: pre_hex,
                    mode: final_mode,
                    stage_only,
                },
            )
            .await
        {
            Ok(FileTransferReply::Ok(committed)) => {
                return Ok((committed.size, committed.sha256, committed.mode));
            }
            Ok(FileTransferReply::NotRunning(state)) => {
                return Err(refused(
                    reason::SW_MACHINE_NOT_RUNNING,
                    format!("{qualified} is {}", state.word()),
                )
                .into());
            }
            Err(ProviderError::Refused(ref r))
                if r.reason == compute_transfer::reason::SW_TRANSFER_UNSUPPORTED =>
            {
                file.seek(SeekFrom::Start(0)).map_err(|e| {
                    refused(
                        compute_transfer::reason::SW_TRANSFER_INTEGRITY,
                        format!("rewind local source: {e}"),
                    )
                })?;
            }
            Err(err) => return Err(err.into()),
        }
    }

    let chunk_cap = max_request_bytes.min(MAX_TRANSFER_CHUNK_BYTES) as usize;
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; chunk_cap];
    let mut offset = 0u64;

    let upload_res: Result<sw_compute::CommitStagedReply, Failure> = async {
        // Real FileTransfer backends (ExecutorTransferFallback, sw-guestd transfer.stage_write,
        // Docker staging) require exclusive creation at offset 0 and strict sequential append
        // (`current_len == offset`) for every subsequent chunk.
        loop {
            let n = file.read(&mut buf).map_err(|e| {
                refused(
                    compute_transfer::reason::SW_TRANSFER_INTEGRITY,
                    format!("read local source: {e}"),
                )
            })?;
            if n == 0 && offset > 0 {
                break;
            }
            let slice = &buf[..n];
            hasher.update(slice);
            match ft
                .stage_write_range(
                    op,
                    StageWriteRequest {
                        machine: name.name.clone(),
                        stage_id: stage_id.clone(),
                        path: clean_remote.to_owned(),
                        offset,
                        data: slice.to_vec(),
                    },
                )
                .await?
            {
                FileTransferReply::NotRunning(state) => {
                    return Err(refused(
                        reason::SW_MACHINE_NOT_RUNNING,
                        format!("{qualified} is {}", state.word()),
                    )
                    .into());
                }
                FileTransferReply::Ok(_) => {
                    offset = offset.saturating_add(n as u64);
                    if n == 0 {
                        break;
                    }
                }
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::sync::atomic::Ordering;
    use sw_compute::{
        CommitStagedReply, DownloadFileRequest, DownloadRangeReply, DownloadRangeRequest,
        FileTransfer, StageWriteReply, TransferCapabilities, TransferEntryKind, TransferFuture,
        TransferStatReply, TransferStatRequest,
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
            false,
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
            false,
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
    async fn run_upload_stages_chunks_sequentially_for_strict_backends() {
        use std::sync::atomic::AtomicUsize;

        #[derive(Debug)]
        struct StrictSequentialFt {
            caps: TransferCapabilities,
            in_flight: Arc<AtomicUsize>,
            max_seen: Arc<AtomicUsize>,
            staged: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
            committed: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
            writes: Arc<AtomicUsize>,
        }

        impl FileTransfer for StrictSequentialFt {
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
                let in_flight = Arc::clone(&self.in_flight);
                let max_seen = Arc::clone(&self.max_seen);
                let staged = Arc::clone(&self.staged);
                let writes = Arc::clone(&self.writes);
                Box::pin(async move {
                    let active = in_flight.fetch_add(1, Ordering::AcqRel) + 1;
                    max_seen.fetch_max(active, Ordering::AcqRel);
                    tokio::task::yield_now().await;
                    let res = (|| {
                        let mut map = staged.lock().unwrap();
                        if req.offset == 0 {
                            if map.contains_key(&req.stage_id) {
                                return Err(sw_compute::ProviderRefusal::new(
                                    compute_transfer::reason::SW_TRANSFER_CONFLICT,
                                    "stage already exists for offset 0",
                                )
                                .into());
                            }
                            map.insert(req.stage_id.clone(), req.data.clone());
                        } else {
                            let Some(buf) = map.get_mut(&req.stage_id) else {
                                return Err(sw_compute::ProviderRefusal::new(
                                    compute_transfer::reason::SW_TRANSFER_INTEGRITY,
                                    "stage file missing for non-zero offset",
                                )
                                .into());
                            };
                            if buf.len() as u64 != req.offset {
                                return Err(sw_compute::ProviderRefusal::new(
                                    compute_transfer::reason::SW_TRANSFER_INTEGRITY,
                                    "offset does not match current staged length",
                                )
                                .into());
                            }
                            buf.extend_from_slice(&req.data);
                        }
                        writes.fetch_add(1, Ordering::AcqRel);
                        Ok(FileTransferReply::Ok(StageWriteReply {
                            bytes_written: req.data.len() as u64,
                            chunk_sha256: sha256_hex(&req.data),
                        }))
                    })();
                    in_flight.fetch_sub(1, Ordering::AcqRel);
                    res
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

        let ft = StrictSequentialFt {
            caps: TransferCapabilities::bounded_exec_baseline(4),
            in_flight: Arc::new(AtomicUsize::new(0)),
            max_seen: Arc::new(AtomicUsize::new(0)),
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
            "tx_sequential",
            Some(0o644),
            4096,
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(sz, payload.len() as u64);
        assert_eq!(sha, sha256_hex(&payload));
        assert_eq!(ft.writes.load(Ordering::Acquire), 5);
        assert_eq!(ft.max_seen.load(Ordering::Acquire), 1);
        assert_eq!(
            ft.committed.lock().unwrap().get("dist/big.bin").unwrap(),
            &payload
        );
    }

    #[tokio::test]
    async fn run_upload_and_download_use_streaming_fast_path_and_fall_back_when_unsupported() {
        use std::sync::atomic::AtomicUsize;

        #[derive(Debug)]
        struct StreamingMockFt {
            caps: TransferCapabilities,
            stream_uploads: Arc<AtomicUsize>,
            stream_downloads: Arc<AtomicUsize>,
            chunk_writes: Arc<AtomicUsize>,
            chunk_reads: Arc<AtomicUsize>,
            unsupported: bool,
            remote_bytes: Arc<Mutex<Vec<u8>>>,
        }

        impl FileTransfer for StreamingMockFt {
            fn capabilities(&self) -> TransferCapabilities {
                self.caps.clone()
            }
            fn stat_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: TransferStatRequest,
            ) -> TransferFuture<'a, TransferStatReply> {
                let d = self.remote_bytes.lock().unwrap().clone();
                Box::pin(async move {
                    Ok(FileTransferReply::Ok(TransferStatReply {
                        exists: true,
                        kind: Some(TransferEntryKind::Regular),
                        size: d.len() as u64,
                        mode: Some(0o644),
                        sha256: Some(sha256_hex(&d)),
                    }))
                })
            }
            fn download_range<'a>(
                &'a self,
                _op: &'a OperationContext,
                req: DownloadRangeRequest,
            ) -> TransferFuture<'a, DownloadRangeReply> {
                self.chunk_reads.fetch_add(1, Ordering::AcqRel);
                let d = self.remote_bytes.lock().unwrap().clone();
                Box::pin(async move {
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
                self.chunk_writes.fetch_add(1, Ordering::AcqRel);
                let remote = Arc::clone(&self.remote_bytes);
                Box::pin(async move {
                    if req.offset == 0 {
                        *remote.lock().unwrap() = req.data.clone();
                    } else {
                        remote.lock().unwrap().extend_from_slice(&req.data);
                    }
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
                let d = self.remote_bytes.lock().unwrap().clone();
                Box::pin(async move {
                    Ok(FileTransferReply::Ok(CommitStagedReply {
                        size: d.len() as u64,
                        sha256: sha256_hex(&d),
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
            fn upload_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                req: UploadFileRequest,
            ) -> TransferFuture<'a, CommitStagedReply> {
                self.stream_uploads.fetch_add(1, Ordering::AcqRel);
                let unsupported = self.unsupported;
                let remote = Arc::clone(&self.remote_bytes);
                Box::pin(async move {
                    if unsupported {
                        return Err(sw_compute::ProviderRefusal::new(
                            compute_transfer::reason::SW_TRANSFER_UNSUPPORTED,
                            "no fast path",
                        )
                        .into());
                    }
                    let data = std::fs::read(&req.local_path).unwrap();
                    let sha = sha256_hex(&data);
                    assert_eq!(data.len() as u64, req.expected_size);
                    assert_eq!(sha, req.expected_sha256);
                    *remote.lock().unwrap() = data;
                    Ok(FileTransferReply::Ok(CommitStagedReply {
                        size: req.expected_size,
                        sha256: sha,
                        mode: req.mode,
                    }))
                })
            }
            fn download_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                req: DownloadFileRequest,
            ) -> TransferFuture<'a, sw_compute::DownloadFileReply> {
                self.stream_downloads.fetch_add(1, Ordering::AcqRel);
                let unsupported = self.unsupported;
                let remote = Arc::clone(&self.remote_bytes);
                Box::pin(async move {
                    if unsupported {
                        return Err(sw_compute::ProviderRefusal::new(
                            compute_transfer::reason::SW_TRANSFER_UNSUPPORTED,
                            "no fast path",
                        )
                        .into());
                    }
                    assert!(!req.local_path.exists(), "must pass non-existent temp path");
                    let data = remote.lock().unwrap().clone();
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "test mock writes streamed file"
                    )]
                    std::fs::write(&req.local_path, &data).unwrap();
                    Ok(FileTransferReply::Ok(sw_compute::DownloadFileReply {
                        size: data.len() as u64,
                        sha256: sha256_hex(&data),
                        mode: None,
                    }))
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.bin");
        let dst = dir.path().join("dst.bin");
        let payload = b"fast-path-streaming-bytes".to_vec();
        std::fs::write(&src, &payload).unwrap();
        let op = dummy_op();
        let name = MachineName {
            kind: Some("modal".into()),
            name: "vm-1".into(),
        };

        // 1. binary_stream=true hits upload_file and download_file with zero chunk calls.
        let mut caps = TransferCapabilities::bounded_exec_baseline(1);
        caps.binary_stream = true;
        let ft = StreamingMockFt {
            caps: caps.clone(),
            stream_uploads: Arc::new(AtomicUsize::new(0)),
            stream_downloads: Arc::new(AtomicUsize::new(0)),
            chunk_writes: Arc::new(AtomicUsize::new(0)),
            chunk_reads: Arc::new(AtomicUsize::new(0)),
            unsupported: false,
            remote_bytes: Arc::new(Mutex::new(Vec::new())),
        };
        let (sz, sha, _) = run_upload(
            &ft,
            &op,
            &name,
            "modal/vm-1",
            &src,
            "out.bin",
            "tx_s1",
            Some(0o644),
            4096,
            true,
            false,
        )
        .await
        .unwrap();
        assert_eq!(sz, payload.len() as u64);
        assert_eq!(sha, sha256_hex(&payload));
        assert_eq!(ft.stream_uploads.load(Ordering::Acquire), 1);
        assert_eq!(ft.chunk_writes.load(Ordering::Acquire), 0);

        let (dl_sz, dl_sha, _) = run_download(
            &ft,
            &op,
            &name,
            "modal/vm-1",
            &dst,
            "out.bin",
            "tx_s2",
            Some(0o644),
            4096,
            true,
            false,
        )
        .await
        .unwrap();
        assert_eq!(dl_sz, payload.len() as u64);
        assert_eq!(dl_sha, sha256_hex(&payload));
        assert_eq!(std::fs::read(&dst).unwrap(), payload);
        assert_eq!(ft.stream_downloads.load(Ordering::Acquire), 1);
        assert_eq!(ft.chunk_reads.load(Ordering::Acquire), 0);

        // 2. SW_TRANSFER_UNSUPPORTED rewinds and falls back cleanly to chunked loops.
        let dst_fb = dir.path().join("dst-fb.bin");
        let ft_fb = StreamingMockFt {
            caps,
            stream_uploads: Arc::new(AtomicUsize::new(0)),
            stream_downloads: Arc::new(AtomicUsize::new(0)),
            chunk_writes: Arc::new(AtomicUsize::new(0)),
            chunk_reads: Arc::new(AtomicUsize::new(0)),
            unsupported: true,
            remote_bytes: Arc::new(Mutex::new(Vec::new())),
        };
        let (sz, _, _) = run_upload(
            &ft_fb,
            &op,
            &name,
            "modal/vm-1",
            &src,
            "out.bin",
            "tx_f1",
            Some(0o644),
            8,
            true,
            false,
        )
        .await
        .unwrap();
        assert_eq!(sz, payload.len() as u64);
        assert_eq!(ft_fb.stream_uploads.load(Ordering::Acquire), 1);
        assert!(ft_fb.chunk_writes.load(Ordering::Acquire) > 1);
        assert_eq!(*ft_fb.remote_bytes.lock().unwrap(), payload);

        let (dl_sz, _, _) = run_download(
            &ft_fb,
            &op,
            &name,
            "modal/vm-1",
            &dst_fb,
            "out.bin",
            "tx_f2",
            Some(0o644),
            8,
            true,
            false,
        )
        .await
        .unwrap();
        assert_eq!(dl_sz, payload.len() as u64);
        assert_eq!(std::fs::read(&dst_fb).unwrap(), payload);
        assert_eq!(ft_fb.stream_downloads.load(Ordering::Acquire), 1);
        assert!(ft_fb.chunk_reads.load(Ordering::Acquire) > 1);

        // 3. binary_stream=false skips fast path completely.
        let dst_no = dir.path().join("dst-no.bin");
        let ft_no = StreamingMockFt {
            caps: TransferCapabilities::bounded_exec_baseline(1),
            stream_uploads: Arc::new(AtomicUsize::new(0)),
            stream_downloads: Arc::new(AtomicUsize::new(0)),
            chunk_writes: Arc::new(AtomicUsize::new(0)),
            chunk_reads: Arc::new(AtomicUsize::new(0)),
            unsupported: false,
            remote_bytes: Arc::new(Mutex::new(Vec::new())),
        };
        run_upload(
            &ft_no,
            &op,
            &name,
            "modal/vm-1",
            &src,
            "out.bin",
            "tx_n1",
            Some(0o644),
            4096,
            false,
            false,
        )
        .await
        .unwrap();
        run_download(
            &ft_no,
            &op,
            &name,
            "modal/vm-1",
            &dst_no,
            "out.bin",
            "tx_n2",
            Some(0o644),
            4096,
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(ft_no.stream_uploads.load(Ordering::Acquire), 0);
        assert_eq!(ft_no.stream_downloads.load(Ordering::Acquire), 0);
        assert_eq!(ft_no.chunk_writes.load(Ordering::Acquire), 1);
        assert_eq!(ft_no.chunk_reads.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn run_download_preserves_remote_mode_and_honours_explicit_zero_mode() {
        #[derive(Debug)]
        struct ModeMockFt {
            caps: TransferCapabilities,
            remote_bytes: Vec<u8>,
            remote_mode: Option<u32>,
        }

        impl FileTransfer for ModeMockFt {
            fn capabilities(&self) -> TransferCapabilities {
                self.caps.clone()
            }
            fn stat_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: TransferStatRequest,
            ) -> TransferFuture<'a, TransferStatReply> {
                let d = self.remote_bytes.clone();
                let mode = self.remote_mode;
                Box::pin(async move {
                    Ok(FileTransferReply::Ok(TransferStatReply {
                        exists: true,
                        kind: Some(TransferEntryKind::Regular),
                        size: d.len() as u64,
                        mode,
                        sha256: Some(sha256_hex(&d)),
                    }))
                })
            }
            fn download_range<'a>(
                &'a self,
                _op: &'a OperationContext,
                req: DownloadRangeRequest,
            ) -> TransferFuture<'a, DownloadRangeReply> {
                let d = self.remote_bytes.clone();
                Box::pin(async move {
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
                _req: StageWriteRequest,
            ) -> TransferFuture<'a, StageWriteReply> {
                Box::pin(async { unreachable!() })
            }
            fn commit_staged_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: CommitStagedRequest,
            ) -> TransferFuture<'a, CommitStagedReply> {
                Box::pin(async { unreachable!() })
            }
            fn abort_staged_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: AbortStagedRequest,
            ) -> TransferFuture<'a, ()> {
                Box::pin(async { unreachable!() })
            }
            fn download_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                req: DownloadFileRequest,
            ) -> TransferFuture<'a, sw_compute::DownloadFileReply> {
                let data = self.remote_bytes.clone();
                Box::pin(async move {
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "test mock writes streamed file"
                    )]
                    std::fs::write(&req.local_path, &data).unwrap();
                    Ok(FileTransferReply::Ok(sw_compute::DownloadFileReply {
                        size: data.len() as u64,
                        sha256: sha256_hex(&data),
                        mode: None,
                    }))
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let op = dummy_op();
        let name = MachineName {
            kind: Some("modal".into()),
            name: "vm-1".into(),
        };
        let mut caps = TransferCapabilities::bounded_exec_baseline(1);
        caps.binary_stream = true;
        let ft = ModeMockFt {
            caps,
            remote_bytes: b"#!/bin/sh\necho hi\n".to_vec(),
            remote_mode: Some(0o755),
        };

        // 1. Streaming download with requested_mode=None preserves remote 0o755.
        let exec_dst = dir.path().join("run.sh");
        let (_, _, mode) = run_download(
            &ft,
            &op,
            &name,
            "modal/vm-1",
            &exec_dst,
            "run.sh",
            "tx_m1",
            None,
            4096,
            true,
            false,
        )
        .await
        .unwrap();
        assert_eq!(mode, 0o755);
        assert_eq!(
            std::fs::metadata(&exec_dst).unwrap().permissions().mode() & 0o777,
            0o755
        );

        // 2. Streaming download with requested_mode=Some(0o000) applies 0o000 on disk.
        let zero_stream_dst = dir.path().join("zero-stream.bin");
        let (_, _, mode) = run_download(
            &ft,
            &op,
            &name,
            "modal/vm-1",
            &zero_stream_dst,
            "run.sh",
            "tx_m2",
            Some(0o000),
            4096,
            true,
            false,
        )
        .await
        .unwrap();
        assert_eq!(mode, 0o000);
        assert_eq!(
            std::fs::metadata(&zero_stream_dst)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o000
        );

        // 3. Chunked download with requested_mode=Some(0o000) also applies 0o000 on disk.
        let zero_chunk_dst = dir.path().join("zero-chunk.bin");
        let (_, _, mode) = run_download(
            &ft,
            &op,
            &name,
            "modal/vm-1",
            &zero_chunk_dst,
            "run.sh",
            "tx_m3",
            Some(0o000),
            4096,
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(mode, 0o000);
        assert_eq!(
            std::fs::metadata(&zero_chunk_dst)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o000
        );
    }

    #[tokio::test]
    async fn run_download_skips_stat_file_when_download_file_reports_mode() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Debug)]
        struct ModeInReplyFt {
            caps: TransferCapabilities,
            remote_bytes: Vec<u8>,
            stat_calls: Arc<AtomicUsize>,
        }

        impl FileTransfer for ModeInReplyFt {
            fn capabilities(&self) -> TransferCapabilities {
                self.caps.clone()
            }
            fn stat_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: TransferStatRequest,
            ) -> TransferFuture<'a, TransferStatReply> {
                self.stat_calls.fetch_add(1, Ordering::AcqRel);
                Box::pin(async {
                    unreachable!("stat_file must not be called when dl.mode is Some")
                })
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
                _req: StageWriteRequest,
            ) -> TransferFuture<'a, StageWriteReply> {
                Box::pin(async { unreachable!() })
            }
            fn commit_staged_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: CommitStagedRequest,
            ) -> TransferFuture<'a, CommitStagedReply> {
                Box::pin(async { unreachable!() })
            }
            fn abort_staged_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: AbortStagedRequest,
            ) -> TransferFuture<'a, ()> {
                Box::pin(async { unreachable!() })
            }
            fn download_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                req: DownloadFileRequest,
            ) -> TransferFuture<'a, sw_compute::DownloadFileReply> {
                let data = self.remote_bytes.clone();
                Box::pin(async move {
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "test mock writes streamed file"
                    )]
                    std::fs::write(&req.local_path, &data).unwrap();
                    Ok(FileTransferReply::Ok(sw_compute::DownloadFileReply {
                        size: data.len() as u64,
                        sha256: sha256_hex(&data),
                        mode: Some(0o755),
                    }))
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("tool.sh");
        let mut caps = TransferCapabilities::bounded_exec_baseline(1);
        caps.binary_stream = true;
        let stat_calls = Arc::new(AtomicUsize::new(0));
        let ft = ModeInReplyFt {
            caps,
            remote_bytes: b"#!/bin/sh\necho ok\n".to_vec(),
            stat_calls: Arc::clone(&stat_calls),
        };
        let (_, _, mode) = run_download(
            &ft,
            &dummy_op(),
            &MachineName {
                kind: Some("modal".into()),
                name: "vm-1".into(),
            },
            "modal/vm-1",
            &dst,
            "tool.sh",
            "tx_mode_fast",
            None,
            4096,
            true,
            false,
        )
        .await
        .unwrap();
        assert_eq!(stat_calls.load(Ordering::Acquire), 0);
        assert_eq!(mode, 0o755);
        assert_eq!(
            std::fs::metadata(&dst).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }

    #[tokio::test]
    async fn run_download_applies_provider_reported_zero_mode_without_stat() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Debug)]
        struct ZeroModeInReplyFt {
            caps: TransferCapabilities,
            remote_bytes: Vec<u8>,
            stat_calls: Arc<AtomicUsize>,
        }

        impl FileTransfer for ZeroModeInReplyFt {
            fn capabilities(&self) -> TransferCapabilities {
                self.caps.clone()
            }
            fn stat_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: TransferStatRequest,
            ) -> TransferFuture<'a, TransferStatReply> {
                self.stat_calls.fetch_add(1, Ordering::AcqRel);
                Box::pin(async {
                    unreachable!("stat_file must not be called when dl.mode is Some(0o000)")
                })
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
                _req: StageWriteRequest,
            ) -> TransferFuture<'a, StageWriteReply> {
                Box::pin(async { unreachable!() })
            }
            fn commit_staged_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: CommitStagedRequest,
            ) -> TransferFuture<'a, CommitStagedReply> {
                Box::pin(async { unreachable!() })
            }
            fn abort_staged_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: AbortStagedRequest,
            ) -> TransferFuture<'a, ()> {
                Box::pin(async { unreachable!() })
            }
            fn download_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                req: DownloadFileRequest,
            ) -> TransferFuture<'a, sw_compute::DownloadFileReply> {
                let data = self.remote_bytes.clone();
                Box::pin(async move {
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "test mock writes streamed file"
                    )]
                    std::fs::write(&req.local_path, &data).unwrap();
                    Ok(FileTransferReply::Ok(sw_compute::DownloadFileReply {
                        size: data.len() as u64,
                        sha256: sha256_hex(&data),
                        mode: Some(0o000),
                    }))
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("locked.bin");
        let mut caps = TransferCapabilities::bounded_exec_baseline(1);
        caps.binary_stream = true;
        let stat_calls = Arc::new(AtomicUsize::new(0));
        let ft = ZeroModeInReplyFt {
            caps,
            remote_bytes: b"secret".to_vec(),
            stat_calls: Arc::clone(&stat_calls),
        };
        let (_, _, mode) = run_download(
            &ft,
            &dummy_op(),
            &MachineName {
                kind: Some("modal".into()),
                name: "vm-1".into(),
            },
            "modal/vm-1",
            &dst,
            "locked.bin",
            "tx_mode_zero",
            None,
            4096,
            true,
            false,
        )
        .await
        .unwrap();
        assert_eq!(stat_calls.load(Ordering::Acquire), 0);
        assert_eq!(mode, 0o000);
        assert_eq!(
            std::fs::metadata(&dst).unwrap().permissions().mode() & 0o777,
            0o000
        );
    }
}
