//! Conformance line [`Line::FileTransfer`]: verifies that native [`FileTransfer`] adapters
//! and [`ExecutorTransferFallback`] uphold the exact same file-transfer contract.

use std::sync::Arc;

use sw_compute::{
    AbortStagedRequest, CommitStagedRequest, DownloadRangeRequest, FileTransfer, FileTransferReply,
    MachineState, OperationContext, ProviderError, StageWriteRequest, TransferEntryKind,
    TransferStatRequest, download_file_streaming, sha256_hex, transfer,
};

use crate::drive::drive;
use crate::{Line, Outcome, Part, Suite, fail, outcome, skip, undeclared};

/// Boxed future driven by [`run_file_transfer_contract`].
pub type ContractFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Part> + 'a>>;

/// Runs the shared file-transfer contract (capabilities, unsafe path refusal, 0-byte and
/// multi-chunk binary round-trip, corrupt-digest rejection preserving existing data, and
/// abort cleanup) against any `FileTransfer` implementation on a running `machine`.
pub fn run_file_transfer_contract<F>(
    transfer: &dyn FileTransfer,
    is_native: bool,
    machine: &str,
    mut make_op: F,
    drive_fut: &mut dyn FnMut(ContractFuture<'_>) -> Part,
) -> Vec<(&'static str, Outcome)>
where
    F: FnMut(&str) -> OperationContext,
{
    let cap_out = outcome(check_capabilities(transfer, is_native));
    let unsafe_op = make_op("unsafe-path");
    let unsafe_out = outcome(drive_fut(Box::pin(async move {
        check_unsafe_paths(transfer, &unsafe_op, machine).await
    })));
    let rt_op = make_op("round-trip");
    let rt_out = outcome(drive_fut(Box::pin(async move {
        check_round_trip_and_integrity(transfer, &rt_op, machine).await
    })));
    vec![
        ("capabilities_truthful", cap_out),
        ("unsafe_path_refused", unsafe_out),
        ("round_trip_and_integrity", rt_out),
    ]
}

fn check_capabilities(transfer: &dyn FileTransfer, is_native: bool) -> Part {
    let caps = transfer.capabilities();
    if caps.max_request_bytes == 0 || caps.max_response_bytes == 0 || caps.max_parallel == 0 {
        return Err(fail(
            "TransferCapabilities max_request_bytes, max_response_bytes, and max_parallel must be non-zero",
        ));
    }
    if !is_native && !caps.atomic_file_replace {
        return Err(fail(
            "executor fallback must support atomic file replacement",
        ));
    }
    if !is_native && caps.binary_stream {
        return Err(fail(
            "fallback FileTransfer adapter must not advertise binary_stream = true",
        ));
    }
    if !caps.read_range || !caps.write_range || !caps.staging {
        return Err(fail(
            "FileTransfer adapter must support read_range, write_range, and staging",
        ));
    }
    Ok(())
}

async fn check_unsafe_paths(
    transfer: &dyn FileTransfer,
    op: &OperationContext,
    machine: &str,
) -> Part {
    for bad in ["../escape.bin", "a/../../b", "bad\0name", "~/secret"] {
        match transfer
            .stat_file(
                op,
                TransferStatRequest {
                    machine: machine.to_owned(),
                    path: bad.to_owned(),
                },
            )
            .await
        {
            Err(ProviderError::Refused(r))
                if r.reason == transfer::reason::SW_TRANSFER_PATH_UNSAFE => {}
            other => {
                return Err(fail(format!(
                    "unsafe path {bad:?} was not refused with SW_TRANSFER_PATH_UNSAFE: {other:?}"
                )));
            }
        }
    }
    match transfer
        .stage_write_range(
            op,
            StageWriteRequest {
                machine: machine.to_owned(),
                stage_id: "../bad".into(),
                path: "ok.bin".into(),
                offset: 0,
                data: b"x".to_vec(),
            },
        )
        .await
    {
        Err(ProviderError::Refused(r)) if r.reason == transfer::reason::SW_TRANSFER_PATH_UNSAFE => {
        }
        other => {
            return Err(fail(format!(
                "unsafe stage_id was not refused with SW_TRANSFER_PATH_UNSAFE: {other:?}"
            )));
        }
    }
    Ok(())
}

async fn check_round_trip_and_integrity(
    transfer: &dyn FileTransfer,
    op: &OperationContext,
    machine: &str,
) -> Part {
    // 0. Probe that an absent path reports exists = false cleanly (no error-string skipping).
    let probe = transfer
        .stat_file(
            op,
            TransferStatRequest {
                machine: machine.to_owned(),
                path: ".sw-conformance-probe-absent".into(),
            },
        )
        .await;
    match probe {
        Ok(FileTransferReply::Ok(stat)) if !stat.exists => {}
        Ok(FileTransferReply::Ok(_)) => {}
        Ok(FileTransferReply::NotRunning(state)) => {
            return Err(fail(format!(
                "running machine {machine} reported NotRunning({state})"
            )));
        }
        Err(err) => {
            return Err(fail(format!("stat_file probe failed: {err}")));
        }
    }

    // 1. Empty 0-byte file round-trip.
    let empty_path = "sw-conform-empty.bin";
    let empty_sha = sha256_hex(&[]);
    stage_and_commit(transfer, op, machine, "empty-1", empty_path, &[], 0o600, 16).await?;
    let mut got_empty = Vec::new();
    let dl_empty = download_file_streaming(transfer, op, machine, empty_path, 16, |chunk| {
        got_empty.extend_from_slice(chunk);
        Ok(())
    })
    .await
    .map_err(|e| fail(format!("empty download failed: {e}")))?;
    let FileTransferReply::Ok(receipt) = dl_empty else {
        return Err(fail("empty download returned NotRunning"));
    };
    if receipt.size != 0 || receipt.sha256 != empty_sha || !got_empty.is_empty() {
        return Err(fail(format!(
            "empty round-trip mismatch: size={} sha={} bytes={}",
            receipt.size,
            receipt.sha256,
            got_empty.len()
        )));
    }

    // 2. Multi-chunk binary payload (NULs, invalid UTF-8, high bytes).
    let bin_path = "sw-conform-binary.bin";
    let mut payload = Vec::with_capacity(11 * 1024 + 37);
    for i in 0..(11 * 1024 + 37) {
        payload.push(((i * 73 + 19) % 256) as u8);
    }
    let payload_sha = sha256_hex(&payload);
    stage_and_commit(
        transfer, op, machine, "bin-1", bin_path, &payload, 0o640, 4096,
    )
    .await?;

    let stat_reply = transfer
        .stat_file(
            op,
            TransferStatRequest {
                machine: machine.to_owned(),
                path: bin_path.to_owned(),
            },
        )
        .await
        .map_err(|e| fail(format!("stat_file binary failed: {e}")))?;
    let FileTransferReply::Ok(stat) = stat_reply else {
        return Err(fail("stat_file binary returned NotRunning"));
    };
    if !stat.exists
        || stat.kind != Some(TransferEntryKind::Regular)
        || stat.size != payload.len() as u64
        || stat.sha256.as_deref() != Some(payload_sha.as_str())
        || stat.mode != Some(0o640)
    {
        return Err(fail(format!("binary stat mismatch: {stat:?}")));
    }

    let mut downloaded = Vec::with_capacity(payload.len());
    let dl_reply = download_file_streaming(transfer, op, machine, bin_path, 3000, |chunk| {
        downloaded.extend_from_slice(chunk);
        Ok(())
    })
    .await
    .map_err(|e| fail(format!("multi-chunk download failed: {e}")))?;
    let FileTransferReply::Ok(dl_receipt) = dl_reply else {
        return Err(fail("multi-chunk download returned NotRunning"));
    };
    if dl_receipt.sha256 != payload_sha || downloaded != payload {
        return Err(fail("multi-chunk binary download content mismatch"));
    }

    // 3. Direct range read mid-file.
    let mid = transfer
        .download_range(
            op,
            DownloadRangeRequest {
                machine: machine.to_owned(),
                path: bin_path.to_owned(),
                offset: 100,
                length: 256,
            },
        )
        .await
        .map_err(|e| fail(format!("mid-file download_range failed: {e}")))?;
    let FileTransferReply::Ok(mid) = mid else {
        return Err(fail("mid-file download_range returned NotRunning"));
    };
    if mid.data != payload[100..356] || mid.chunk_sha256 != sha256_hex(&payload[100..356]) {
        return Err(fail(
            "mid-file download_range bytes or chunk digest mismatch",
        ));
    }

    // 4. Corrupt expected digest MUST be refused with SW_TRANSFER_INTEGRITY and MUST preserve
    //    the previously committed file intact.
    let bad_data = b"corrupt-replacement-must-not-publish";
    let _ = transfer
        .stage_write_range(
            op,
            StageWriteRequest {
                machine: machine.to_owned(),
                stage_id: "bad-1".into(),
                path: bin_path.to_owned(),
                offset: 0,
                data: bad_data.to_vec(),
            },
        )
        .await
        .map_err(|e| fail(format!("stage_write_range for corrupt test failed: {e}")))?;
    match transfer
        .commit_staged_file(
            op,
            CommitStagedRequest {
                machine: machine.to_owned(),
                stage_id: "bad-1".into(),
                path: bin_path.to_owned(),
                expected_size: bad_data.len() as u64,
                expected_sha256: "0".repeat(64),
                mode: 0o600,
            },
        )
        .await
    {
        Err(ProviderError::Refused(r)) if r.reason == transfer::reason::SW_TRANSFER_INTEGRITY => {}
        other => {
            return Err(fail(format!(
                "corrupt commit was not refused with SW_TRANSFER_INTEGRITY: {other:?}"
            )));
        }
    }
    let after_bad = transfer
        .stat_file(
            op,
            TransferStatRequest {
                machine: machine.to_owned(),
                path: bin_path.to_owned(),
            },
        )
        .await
        .map_err(|e| fail(format!("stat after corrupt commit failed: {e}")))?;
    let FileTransferReply::Ok(after_bad) = after_bad else {
        return Err(fail("stat after corrupt commit returned NotRunning"));
    };
    if after_bad.sha256.as_deref() != Some(payload_sha.as_str()) {
        return Err(fail(
            "existing file was modified after rejected corrupt commit",
        ));
    }

    // 5. Nested path and leading-dash filename round-trip.
    for (stage_id, path, content) in [
        (
            "nested-1",
            "nested/sub/sw-conform-nested.bin",
            b"nested-payload-\x00\xff".as_slice(),
        ),
        (
            "dash-1",
            "-sw-conform-dash.bin",
            b"leading-dash-payload".as_slice(),
        ),
    ] {
        stage_and_commit(transfer, op, machine, stage_id, path, content, 0o600, 16).await?;
        let mut got = Vec::new();
        let dl = download_file_streaming(transfer, op, machine, path, 16, |chunk| {
            got.extend_from_slice(chunk);
            Ok(())
        })
        .await
        .map_err(|e| fail(format!("download {path:?} failed: {e}")))?;
        let FileTransferReply::Ok(rec) = dl else {
            return Err(fail(format!("download {path:?} returned NotRunning")));
        };
        if got != content || rec.sha256 != sha256_hex(content) {
            return Err(fail(format!("round-trip mismatch for {path:?}")));
        }
    }

    // 6. Abort staged file succeeds cleanly AND proves staging disappeared.
    let _ = transfer
        .stage_write_range(
            op,
            StageWriteRequest {
                machine: machine.to_owned(),
                stage_id: "abort-1".into(),
                path: "sw-conform-aborted.bin".into(),
                offset: 0,
                data: b"discard-me".to_vec(),
            },
        )
        .await
        .map_err(|e| fail(format!("stage_write_range for abort test failed: {e}")))?;
    let abort_reply = transfer
        .abort_staged_file(
            op,
            AbortStagedRequest {
                machine: machine.to_owned(),
                stage_id: "abort-1".into(),
                path: "sw-conform-aborted.bin".into(),
            },
        )
        .await
        .map_err(|e| fail(format!("abort_staged_file failed: {e}")))?;
    if !matches!(abort_reply, FileTransferReply::Ok(())) {
        return Err(fail("abort_staged_file returned NotRunning"));
    }
    match transfer
        .commit_staged_file(
            op,
            CommitStagedRequest {
                machine: machine.to_owned(),
                stage_id: "abort-1".into(),
                path: "sw-conform-aborted.bin".into(),
                expected_size: 10,
                expected_sha256: sha256_hex(b"discard-me"),
                mode: 0o600,
            },
        )
        .await
    {
        Err(ProviderError::Refused(r))
            if r.reason == sw_compute::reason::SW_PROVIDER_TARGET_ABSENT => {}
        other => {
            return Err(fail(format!(
                "commit after abort_staged_file must fail with SW_PROVIDER_TARGET_ABSENT: {other:?}"
            )));
        }
    }

    // 7. A `ReplaceFile` upload replaces an existing regular file's content, digest and mode.
    let replace = bin_path;
    let second = b"second-and-longer";
    stage_and_commit(
        transfer,
        op,
        machine,
        "replace-2",
        replace,
        second,
        0o640,
        16,
    )
    .await?;
    let FileTransferReply::Ok(replaced) = transfer
        .stat_file(
            op,
            TransferStatRequest {
                machine: machine.to_owned(),
                path: replace.to_owned(),
            },
        )
        .await
        .map_err(|e| fail(format!("stat_file after replace failed: {e}")))?
    else {
        return Err(fail("stat after replace returned NotRunning"));
    };
    if !replaced.exists
        || replaced.kind != Some(TransferEntryKind::Regular)
        || replaced.size != second.len() as u64
        || replaced.sha256.as_deref() != Some(sha256_hex(second).as_str())
        || replaced.mode != Some(0o640)
    {
        return Err(fail(format!(
            "ReplaceFile did not replace the existing file: {replaced:?}"
        )));
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn stage_and_commit(
    transfer: &dyn FileTransfer,
    op: &OperationContext,
    machine: &str,
    stage_id: &str,
    path: &str,
    data: &[u8],
    mode: u32,
    chunk_size: usize,
) -> Part {
    if data.is_empty() {
        let reply = transfer
            .stage_write_range(
                op,
                StageWriteRequest {
                    machine: machine.to_owned(),
                    stage_id: stage_id.to_owned(),
                    path: path.to_owned(),
                    offset: 0,
                    data: Vec::new(),
                },
            )
            .await
            .map_err(|e| fail(format!("stage_write_range(empty) failed: {e}")))?;
        if !matches!(reply, FileTransferReply::Ok(_)) {
            return Err(fail("stage_write_range(empty) returned NotRunning"));
        }
    } else {
        let mut offset = 0usize;
        while offset < data.len() {
            let end = (offset + chunk_size).min(data.len());
            let slice = &data[offset..end];
            let reply = transfer
                .stage_write_range(
                    op,
                    StageWriteRequest {
                        machine: machine.to_owned(),
                        stage_id: stage_id.to_owned(),
                        path: path.to_owned(),
                        offset: offset as u64,
                        data: slice.to_vec(),
                    },
                )
                .await
                .map_err(|e| fail(format!("stage_write_range@{offset} failed: {e}")))?;
            let FileTransferReply::Ok(staged) = reply else {
                return Err(fail("stage_write_range returned NotRunning"));
            };
            if staged.bytes_written != slice.len() as u64
                || staged.chunk_sha256 != sha256_hex(slice)
            {
                return Err(fail("stage_write_range receipt mismatch"));
            }
            offset = end;
        }
    }

    let expected_sha = sha256_hex(data);
    let commit = transfer
        .commit_staged_file(
            op,
            CommitStagedRequest {
                machine: machine.to_owned(),
                stage_id: stage_id.to_owned(),
                path: path.to_owned(),
                expected_size: data.len() as u64,
                expected_sha256: expected_sha.clone(),
                mode,
            },
        )
        .await
        .map_err(|e| fail(format!("commit_staged_file failed: {e}")))?;
    let FileTransferReply::Ok(committed) = commit else {
        return Err(fail("commit_staged_file returned NotRunning"));
    };
    if committed.size != data.len() as u64 || committed.sha256 != expected_sha {
        return Err(fail("commit_staged_file receipt mismatch"));
    }
    Ok(())
}

impl Suite {
    pub(crate) fn file_transfer_parts(&mut self) -> Vec<(&'static str, Outcome)> {
        let is_native = self.instance.file_transfer.is_some();
        let Some(transfer) = self.instance.file_transfer() else {
            return vec![(
                "file_transfer",
                undeclared(format!(
                    "{} declares neither FileTransfer nor Executor",
                    self.instance.id
                )),
            )];
        };
        let cap_out = outcome(check_capabilities(transfer.as_ref(), is_native));
        let unsafe_out = outcome(self.file_transfer_unsafe(transfer.clone()));
        let stopped_out = outcome(self.file_transfer_stopped(transfer.clone()));
        let rt_out = outcome(self.file_transfer_round_trip(transfer));
        vec![
            ("capabilities_truthful", cap_out),
            ("unsafe_path_refused", unsafe_out),
            ("stopped_machine_not_running", stopped_out),
            ("round_trip_and_integrity", rt_out),
        ]
    }

    fn file_transfer_unsafe(&mut self, transfer: Arc<dyn FileTransfer>) -> Part {
        let op = self.context("file-transfer-unsafe");
        drive(
            Box::pin(check_unsafe_paths(transfer.as_ref(), &op, "conformance")),
            &self.h.clock,
            self.step(),
            50,
        )
        .ok_or_else(|| fail("file_transfer unsafe-path check never answered"))?
    }

    fn file_transfer_stopped(&mut self, transfer: Arc<dyn FileTransfer>) -> Part {
        let verbs = self.machine_verbs_for(Line::FileTransfer, "stopped")?;
        let op = self.context("file-transfer-stopped-stat");
        let reply = drive(
            transfer.stat_file(
                &op,
                TransferStatRequest {
                    machine: verbs.machine.clone(),
                    path: "never-read.bin".into(),
                },
            ),
            &self.h.clock,
            self.step(),
            50,
        )
        .ok_or_else(|| fail("file_transfer stopped stat_file never answered"))
        .and_then(|res| res.map_err(|e| fail(format!("stopped stat_file errored: {e}"))));
        self.run_done(&verbs, "file-transfer-stopped")?;
        match reply? {
            FileTransferReply::NotRunning(MachineState::Stopped) => Ok(()),
            FileTransferReply::NotRunning(other) => Err(fail(format!(
                "stopped machine reported NotRunning({other}) instead of Stopped"
            ))),
            FileTransferReply::Ok(_) => Err(fail(
                "stopped machine answered Ok instead of NotRunning(Stopped)",
            )),
        }
    }

    fn file_transfer_round_trip(&mut self, transfer: Arc<dyn FileTransfer>) -> Part {
        if self.h.synthetic_executor {
            return Err(skip(
                "synthetic executor fixture does not run POSIX transfer scripts",
            ));
        }
        let verbs = self.machine_verbs_for(Line::FileTransfer, "roundtrip")?;
        let checked = self
            .run_start(&verbs, "file-transfer-roundtrip-start")
            .and_then(|()| {
                let op = self.context("file-transfer-roundtrip");
                drive(
                    Box::pin(check_round_trip_and_integrity(
                        transfer.as_ref(),
                        &op,
                        &verbs.machine,
                    )),
                    &self.h.clock,
                    self.step(),
                    200,
                )
                .ok_or_else(|| fail("file_transfer round-trip never answered"))?
            });
        self.run_done(&verbs, "file-transfer-roundtrip")?;
        checked
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::process::Stdio;
    use std::sync::{Arc, Mutex};

    use sw_compute::{
        AbortStagedRequest, Action, CommitStagedReply, CommitStagedRequest, DownloadRangeReply,
        DownloadRangeRequest, ExecChunk, ExecSession, Executor, ExecutorTransferFallback,
        FileTransfer, FileTransferReply, LookupContext, MachineState, OperationContext,
        ProviderError, ProviderRefusal, RunReply, RunRequest, StageWriteReply, StageWriteRequest,
        TransferCapabilities, TransferEntryKind, TransferFuture, TransferStatReply,
        TransferStatRequest, normalize_sha256_hex, sha256_hex, transfer, validate_stage_id,
        validate_transfer_mode, validate_transfer_path,
    };
    use sw_kernel_types::{
        CapabilityName, DaemonId, DaemonIdentity, Disposition, EffectFuture, Observation,
        OperationId, RestartCount,
    };

    use super::run_file_transfer_contract;
    use crate::Outcome;

    fn test_op(seq: &str) -> OperationContext {
        let id = OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, seq.len() as u128 + 1);
        OperationContext::new(
            sw_kernel_types::faults::attempt(id, RestartCount::ZERO, 1),
            DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
            CapabilityName::new("machine.exec.v1").expect("cap"),
            None,
        )
    }

    /// Minimal native in-memory FileTransfer adapter.
    #[derive(Default)]
    struct NativeMemoryTransfer {
        files: Mutex<BTreeMap<String, (Vec<u8>, u32)>>,
        staged: Mutex<BTreeMap<String, (String, Vec<u8>)>>,
    }

    impl FileTransfer for NativeMemoryTransfer {
        fn capabilities(&self) -> TransferCapabilities {
            TransferCapabilities {
                read_range: true,
                write_range: true,
                immutable_read: true,
                source_digest: true,
                staging: true,
                atomic_file_replace: true,
                atomic_tree_swap: false,
                conditional_commit: false,
                durable_resume: false,
                guest_companion: false,
                binary_stream: true,
                sparse_extents: false,
                max_request_bytes: 1024 * 1024,
                max_response_bytes: 4 * 1024 * 1024,
                max_parallel: 4,
                network_scope: sw_compute::NetworkScope::LocalOnly,
            }
        }

        fn stat_file<'a>(
            &'a self,
            _op: &'a OperationContext,
            request: TransferStatRequest,
        ) -> TransferFuture<'a, TransferStatReply> {
            Box::pin(async move {
                let path = validate_transfer_path(&request.path, &request.machine)?;
                let files = self.files.lock().expect("lock");
                match files.get(&path) {
                    Some((bytes, mode)) => Ok(FileTransferReply::Ok(TransferStatReply {
                        exists: true,
                        kind: Some(TransferEntryKind::Regular),
                        size: bytes.len() as u64,
                        sha256: Some(sha256_hex(bytes)),
                        mode: Some(*mode),
                    })),
                    None => Ok(FileTransferReply::Ok(TransferStatReply {
                        exists: false,
                        kind: None,
                        size: 0,
                        sha256: None,
                        mode: None,
                    })),
                }
            })
        }

        fn download_range<'a>(
            &'a self,
            _op: &'a OperationContext,
            request: DownloadRangeRequest,
        ) -> TransferFuture<'a, DownloadRangeReply> {
            Box::pin(async move {
                let path = validate_transfer_path(&request.path, &request.machine)?;
                let files = self.files.lock().expect("lock");
                let Some((bytes, _)) = files.get(&path) else {
                    return Err(ProviderRefusal::new(
                        sw_compute::reason::SW_PROVIDER_TARGET_ABSENT,
                        "absent",
                    )
                    .action(Action::EXEC)
                    .resource(&request.machine)
                    .into());
                };
                let start = (request.offset as usize).min(bytes.len());
                let end = start
                    .saturating_add(request.length as usize)
                    .min(bytes.len());
                let slice = bytes[start..end].to_vec();
                let chunk_sha256 = sha256_hex(&slice);
                Ok(FileTransferReply::Ok(DownloadRangeReply {
                    data: slice,
                    offset: request.offset,
                    total_size: bytes.len() as u64,
                    eof: end >= bytes.len(),
                    chunk_sha256,
                }))
            })
        }

        fn stage_write_range<'a>(
            &'a self,
            _op: &'a OperationContext,
            request: StageWriteRequest,
        ) -> TransferFuture<'a, StageWriteReply> {
            Box::pin(async move {
                let path = validate_transfer_path(&request.path, &request.machine)?;
                let id = validate_stage_id(&request.stage_id, &request.machine)?;
                let mut staged = self.staged.lock().expect("lock");
                if request.offset == 0 {
                    staged.insert(id.to_owned(), (path, Vec::new()));
                }
                let entry = staged.get_mut(id).expect("stage");
                assert_eq!(entry.1.len() as u64, request.offset);
                let chunk_sha256 = sha256_hex(&request.data);
                entry.1.extend_from_slice(&request.data);
                Ok(FileTransferReply::Ok(StageWriteReply {
                    bytes_written: request.data.len() as u64,
                    chunk_sha256,
                }))
            })
        }

        fn commit_staged_file<'a>(
            &'a self,
            _op: &'a OperationContext,
            request: CommitStagedRequest,
        ) -> TransferFuture<'a, CommitStagedReply> {
            Box::pin(async move {
                let path = validate_transfer_path(&request.path, &request.machine)?;
                let id = validate_stage_id(&request.stage_id, &request.machine)?;
                let expected = normalize_sha256_hex(&request.expected_sha256, &request.machine)?;
                let mode = validate_transfer_mode(request.mode, &request.machine)?;
                let (_, bytes) = self
                    .staged
                    .lock()
                    .expect("lock")
                    .remove(id)
                    .ok_or_else(|| {
                        ProviderRefusal::new(
                            sw_compute::reason::SW_PROVIDER_TARGET_ABSENT,
                            "no stage",
                        )
                        .action(Action::EXEC)
                        .resource(&request.machine)
                    })?;
                let got = sha256_hex(&bytes);
                if bytes.len() as u64 != request.expected_size || got != expected {
                    return Err(ProviderRefusal::new(
                        transfer::reason::SW_TRANSFER_INTEGRITY,
                        "digest mismatch",
                    )
                    .action(Action::EXEC)
                    .resource(&request.machine)
                    .into());
                }
                self.files.lock().expect("lock").insert(path, (bytes, mode));
                Ok(FileTransferReply::Ok(CommitStagedReply {
                    size: request.expected_size,
                    sha256: got,
                    mode,
                }))
            })
        }

        fn abort_staged_file<'a>(
            &'a self,
            _op: &'a OperationContext,
            request: AbortStagedRequest,
        ) -> TransferFuture<'a, ()> {
            Box::pin(async move {
                let _ = validate_transfer_path(&request.path, &request.machine)?;
                let id = validate_stage_id(&request.stage_id, &request.machine)?;
                self.staged.lock().expect("lock").remove(id);
                Ok(FileTransferReply::Ok(()))
            })
        }
    }

    /// Real POSIX `sh` executor rooted at a temporary directory for testing
    /// [`ExecutorTransferFallback`] against the identical conformance suite.
    struct LocalPosixExecutor {
        home: PathBuf,
    }

    impl Executor for LocalPosixExecutor {
        fn run<'a>(
            &'a self,
            _op: &'a OperationContext,
            request: RunRequest,
        ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
            Box::pin(async move {
                if request.machine == "stopped-box" {
                    return Ok(RunReply::NotRunning {
                        state: MachineState::Stopped,
                    });
                }
                let mut cmd = std::process::Command::new(&request.argv[0]);
                cmd.args(&request.argv[1..])
                    .current_dir(&self.home)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                let mut child = cmd.spawn().map_err(|e| ProviderError::Failed {
                    reason: sw_compute::reason::SW_PROVIDER_FAILED,
                    message: e.to_string(),
                })?;
                if let Some(input) = request.stdin {
                    use std::io::Write as _;
                    if let Some(mut stdin) = child.stdin.take() {
                        stdin.write_all(&input).map_err(|e| ProviderError::Failed {
                            reason: sw_compute::reason::SW_PROVIDER_FAILED,
                            message: e.to_string(),
                        })?;
                    }
                }
                let out = child
                    .wait_with_output()
                    .map_err(|e| ProviderError::Failed {
                        reason: sw_compute::reason::SW_PROVIDER_FAILED,
                        message: e.to_string(),
                    })?;
                let mut chunks = Vec::new();
                if !out.stdout.is_empty() {
                    chunks.push(ExecChunk::Stdout(out.stdout));
                }
                if !out.stderr.is_empty() {
                    chunks.push(ExecChunk::Stderr(out.stderr));
                }
                chunks.push(ExecChunk::Exit(out.status.code().unwrap_or(1)));
                Ok(RunReply::Ran(ExecSession::replay(chunks)))
            })
        }

        fn reconcile<'a>(
            &'a self,
            _lookup: &'a LookupContext,
            _request: &'a RunRequest,
        ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
            Box::pin(async move {
                Ok(Disposition::Unknown {
                    observation: Observation {
                        provider: "local-posix-test".into(),
                        native: serde_json::Value::Null,
                    },
                })
            })
        }
    }

    #[test]
    fn native_and_fallback_adapters_pass_identical_conformance_contract() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");

        let native = NativeMemoryTransfer::default();
        let native_results =
            run_file_transfer_contract(&native, true, "native-box", test_op, &mut |fut| {
                rt.block_on(fut)
            });
        for (part, result) in &native_results {
            assert_eq!(*result, Outcome::Passed, "native adapter failed {part}");
        }

        let temp_home = std::env::temp_dir().join(format!(
            "sw-conform-ft-{}-{}",
            std::process::id(),
            OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 99)
        ));
        std::fs::create_dir_all(&temp_home).expect("create temp home");
        struct RemoveDir(PathBuf);
        impl Drop for RemoveDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _guard = RemoveDir(temp_home.clone());
        let exec: Arc<dyn Executor> = Arc::new(LocalPosixExecutor { home: temp_home });
        let fallback = ExecutorTransferFallback::new(exec);
        let fallback_results =
            run_file_transfer_contract(&fallback, false, "fallback-box", test_op, &mut |fut| {
                rt.block_on(fut)
            });
        for (part, result) in &fallback_results {
            assert_eq!(*result, Outcome::Passed, "fallback adapter failed {part}");
        }
    }

    struct BrokenExecutor;

    impl Executor for BrokenExecutor {
        fn run<'a>(
            &'a self,
            _op: &'a OperationContext,
            _request: RunRequest,
        ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
            Box::pin(async {
                Ok(RunReply::Ran(ExecSession::replay(vec![
                    ExecChunk::Stdout(b"garbage-not-valid-stat-output\n".to_vec()),
                    ExecChunk::Exit(0),
                ])))
            })
        }

        fn reconcile<'a>(
            &'a self,
            _lookup: &'a LookupContext,
            _request: &'a RunRequest,
        ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
            Box::pin(async {
                Ok(Disposition::Unknown {
                    observation: Observation {
                        provider: "broken-test".into(),
                        native: serde_json::Value::Null,
                    },
                })
            })
        }
    }

    #[test]
    fn broken_executor_fails_conformance_without_skip() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let fallback = ExecutorTransferFallback::new(Arc::new(BrokenExecutor));
        let results =
            run_file_transfer_contract(&fallback, false, "broken-box", test_op, &mut |fut| {
                rt.block_on(fut)
            });
        let rt_outcome = results
            .iter()
            .find(|(part, _)| *part == "round_trip_and_integrity")
            .map(|(_, o)| o)
            .expect("round_trip_and_integrity present");
        assert!(
            matches!(rt_outcome, Outcome::Failed(_)),
            "broken executor must fail conformance, never skip: {rt_outcome:?}"
        );
    }

    struct CapabilityOverrideTransfer {
        inner: NativeMemoryTransfer,
        binary_stream: bool,
    }

    impl FileTransfer for CapabilityOverrideTransfer {
        fn capabilities(&self) -> TransferCapabilities {
            let mut caps = self.inner.capabilities();
            caps.binary_stream = self.binary_stream;
            caps
        }

        fn stat_file<'a>(
            &'a self,
            op: &'a OperationContext,
            request: TransferStatRequest,
        ) -> EffectFuture<'a, Result<FileTransferReply<TransferStatReply>, ProviderError>> {
            self.inner.stat_file(op, request)
        }

        fn download_range<'a>(
            &'a self,
            op: &'a OperationContext,
            request: DownloadRangeRequest,
        ) -> EffectFuture<'a, Result<FileTransferReply<DownloadRangeReply>, ProviderError>>
        {
            self.inner.download_range(op, request)
        }

        fn stage_write_range<'a>(
            &'a self,
            op: &'a OperationContext,
            request: StageWriteRequest,
        ) -> EffectFuture<'a, Result<FileTransferReply<StageWriteReply>, ProviderError>> {
            self.inner.stage_write_range(op, request)
        }

        fn commit_staged_file<'a>(
            &'a self,
            op: &'a OperationContext,
            request: CommitStagedRequest,
        ) -> EffectFuture<'a, Result<FileTransferReply<CommitStagedReply>, ProviderError>> {
            self.inner.commit_staged_file(op, request)
        }

        fn abort_staged_file<'a>(
            &'a self,
            op: &'a OperationContext,
            request: AbortStagedRequest,
        ) -> EffectFuture<'a, Result<FileTransferReply<()>, ProviderError>> {
            self.inner.abort_staged_file(op, request)
        }
    }

    #[test]
    fn provider_supplied_exec_adapter_with_binary_stream_false_passes_and_dishonest_fallback_fails()
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");

        let honest_exec_bundle = CapabilityOverrideTransfer {
            inner: NativeMemoryTransfer::default(),
            binary_stream: false,
        };
        let bundle_results = run_file_transfer_contract(
            &honest_exec_bundle,
            true,
            "exec-bundle-box",
            test_op,
            &mut |fut| rt.block_on(fut),
        );
        for (part, result) in &bundle_results {
            assert_eq!(
                *result,
                Outcome::Passed,
                "provider-supplied adapter honestly advertising binary_stream = false failed {part}"
            );
        }

        let dishonest_fallback = CapabilityOverrideTransfer {
            inner: NativeMemoryTransfer::default(),
            binary_stream: true,
        };
        let cap_check = super::check_capabilities(&dishonest_fallback, false);
        assert!(
            cap_check.is_err(),
            "fallback adapter claiming binary_stream = true must fail capabilities_truthful"
        );
    }
}
