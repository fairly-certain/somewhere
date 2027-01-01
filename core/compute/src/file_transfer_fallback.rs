//! Universal [`FileTransfer`] fallback over any [`Executor`].
//!
//! Uses only POSIX `sh`, `dd`, `base64`, `sha256sum`/`shasum`/`openssl`, `stat`/`wc`, `mktemp`,
//! `chmod`, `mv`, `rm`, and `sync` so every exec-capable provider supports bounded-range
//! downloads, destination-bound exclusive staged uploads, SHA-256 verification, and symlink-safe
//! atomic publication.

use std::sync::Arc;

use jiff::SignedDuration;

use crate::error::{ProviderError, ProviderRefusal, reason};
use crate::file_transfer::{
    AbortStagedRequest, CommitStagedReply, CommitStagedRequest, DownloadRangeReply,
    DownloadRangeRequest, FileTransfer, FileTransferReply, MAX_TRANSFER_CHUNK_BYTES,
    StageWriteReply, StageWriteRequest, TransferEntryKind, TransferFuture, TransferStatReply,
    TransferStatRequest, normalize_sha256_hex, sha256_hex, validate_stage_id,
    validate_transfer_mode, validate_transfer_path,
};
use crate::file_transfer_fallback_scripts::{
    abort_staged_script, bound_stage_tag, commit_staged_script, decode_base64_std,
    download_range_script, encode_base64_std, shell_operand_path, stage_write_script, stat_script,
};
use crate::identity::{Action, MachineState};
use crate::run::{ExecChunk, RunReply, RunRequest};
use crate::traits::{Executor, Inventory, InventoryQuery, OperationContext};
use crate::transfer::{DEFAULT_EXEC_CHUNK_BYTES, TransferCapabilities, reason as transfer_reason};

/// Maximum stderr bytes retained from a fallback helper command (4 KiB).
const MAX_STDERR_BYTES: usize = 4096;

/// Maximum control stdout bytes for non-download operations (stat, stage, commit, abort).
const MAX_CONTROL_STDOUT_BYTES: usize = 4096;

/// Serves [`FileTransfer`] over any instance's [`Executor`].
#[derive(Clone)]
pub struct ExecutorTransferFallback {
    executor: Arc<dyn Executor>,
    inventory: Option<Arc<dyn Inventory>>,
    max_chunk_bytes: u64,
}

impl std::fmt::Debug for ExecutorTransferFallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecutorTransferFallback")
            .field("max_chunk_bytes", &self.max_chunk_bytes)
            .field("has_inventory", &self.inventory.is_some())
            .finish_non_exhaustive()
    }
}

impl ExecutorTransferFallback {
    pub fn new(executor: Arc<dyn Executor>) -> Self {
        Self {
            executor,
            inventory: None,
            max_chunk_bytes: DEFAULT_EXEC_CHUNK_BYTES,
        }
    }

    #[must_use]
    pub fn with_inventory(mut self, inventory: Arc<dyn Inventory>) -> Self {
        self.inventory = Some(inventory);
        self
    }

    #[must_use]
    pub fn with_max_chunk_bytes(mut self, max_chunk_bytes: u64) -> Self {
        self.max_chunk_bytes = max_chunk_bytes.clamp(1, MAX_TRANSFER_CHUNK_BYTES);
        self
    }

    async fn generation_token(&self, machine: &str) -> Result<String, ProviderError> {
        let Some(inventory) = &self.inventory else {
            return Ok(format!("m:{machine}:g0"));
        };
        let page = inventory
            .observe(InventoryQuery {
                names: vec![machine.to_owned()],
                if_none_match: None,
            })
            .await?;
        if let Some(res) = page
            .resources
            .iter()
            .find(|r| r.name == machine || r.id.0 == machine)
        {
            Ok(format!(
                "{}:{}:{}",
                res.id.0,
                res.generation.0,
                res.external_id.as_deref().unwrap_or("")
            ))
        } else {
            Ok(format!("m:{machine}:absent"))
        }
    }

    fn max_download_stdout_bytes(&self) -> usize {
        let encoded = (self.max_chunk_bytes as usize)
            .div_ceil(3)
            .saturating_mul(4);
        encoded.saturating_add(4096)
    }

    async fn run_script(
        &self,
        op: &OperationContext,
        machine: &str,
        script: &str,
        args: Vec<String>,
        stdin: Option<Vec<u8>>,
        max_stdout_bytes: usize,
    ) -> Result<Result<(i32, Vec<u8>, Vec<u8>), MachineState>, ProviderError> {
        let mut argv = Vec::with_capacity(4 + args.len());
        argv.push("sh".to_owned());
        argv.push("-c".to_owned());
        argv.push(script.to_owned());
        argv.push("sw-transfer".to_owned());
        argv.extend(args);
        let mut request = RunRequest::home(machine, argv, SignedDuration::from_secs(60));
        if let Some(bytes) = stdin {
            request = request.with_stdin(bytes);
        }
        let reply = self.executor.run(op, request).await?;
        let mut session = match reply {
            RunReply::Ran(session) => session,
            RunReply::NotRunning { state } => return Ok(Err(state)),
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code: Option<i32> = None;
        let mut truncated = false;
        while let Some(chunk) = session.stream.next().await {
            match chunk? {
                ExecChunk::Stdout(bytes) => {
                    if stdout.len().saturating_add(bytes.len()) > max_stdout_bytes {
                        return Err(ProviderRefusal::new(
                            transfer_reason::SW_BROKER_BODY_LIMIT,
                            format!(
                                "transfer fallback stdout exceeded bound of {max_stdout_bytes} bytes"
                            ),
                        )
                        .action(Action::EXEC)
                        .resource(machine)
                        .into());
                    }
                    stdout.extend_from_slice(&bytes);
                }
                ExecChunk::Stderr(bytes) => {
                    let rem = MAX_STDERR_BYTES.saturating_sub(stderr.len());
                    if rem > 0 {
                        let take = bytes.len().min(rem);
                        stderr.extend_from_slice(&bytes[..take]);
                    }
                }
                ExecChunk::Truncated => truncated = true,
                ExecChunk::Exit(code) => exit_code = Some(code),
            }
        }
        if truncated {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_BROKER_BODY_LIMIT,
                "transfer fallback command output was truncated by the provider",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        let Some(status) = exit_code else {
            return Err(ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: "transfer fallback command stream ended without an exit status".into(),
            });
        };
        Ok(Ok((status, stdout, stderr)))
    }
}

// Guest-controlled stderr is intentionally never copied into diagnostics (Finding G):
// return fixed reason codes and operation/path context only.
fn map_exit_error(machine: &str, path: &str, code: i32) -> ProviderError {
    match code {
        77 => ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_PATH_UNSAFE,
            format!("unsafe path or symlink escape refused ({path})"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into(),
        74 => ProviderRefusal::new(
            reason::SW_PROVIDER_TARGET_ABSENT,
            format!("transfer target or staging file is absent ({path})"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into(),
        75 | 76 => ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_INTEGRITY,
            format!("staged file size, offset, or SHA-256 verification failed ({path})"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into(),
        79 => ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_CONFLICT,
            format!("staging slot already exists for this stage_id and destination ({path})"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into(),
        80 => ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_UNSUPPORTED,
            format!("required POSIX transfer utility is unavailable in guest ({path})"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into(),
        81 => ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!(
                "transfer durability sync failed; inspect destination before retrying ({path})"
            ),
        },
        _ => ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("transfer fallback command exited {code} ({path})"),
        },
    }
}

impl FileTransfer for ExecutorTransferFallback {
    fn capabilities(&self) -> TransferCapabilities {
        // Both guest paths verify a file staged in the destination directory, then
        // publish by rename (os.replace or mv). Neither overwrites the live file in place.
        TransferCapabilities {
            max_request_bytes: self.max_chunk_bytes,
            max_response_bytes: self.max_chunk_bytes,
            durable_resume: false,
            ..TransferCapabilities::bounded_exec_baseline(4)
        }
    }

    fn stat_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransferStatRequest,
    ) -> TransferFuture<'a, TransferStatReply> {
        Box::pin(async move {
            let clean = validate_transfer_path(&request.path, &request.machine)?;
            let operand = shell_operand_path(&clean);
            let script = stat_script();
            let ran = match self
                .run_script(
                    op,
                    &request.machine,
                    &script,
                    vec![operand],
                    None,
                    MAX_CONTROL_STDOUT_BYTES,
                )
                .await?
            {
                Ok(out) => out,
                Err(state) => return Ok(FileTransferReply::NotRunning(state)),
            };
            let (status, stdout, _stderr) = ran;
            if status != 0 {
                return Err(map_exit_error(&request.machine, &clean, status));
            }
            let text = String::from_utf8_lossy(&stdout);
            let line = text.trim();
            if line == "absent" {
                return Ok(FileTransferReply::Ok(TransferStatReply {
                    exists: false,
                    kind: None,
                    size: 0,
                    sha256: None,
                    mode: None,
                }));
            }
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() != 4 {
                return Err(ProviderError::Failed {
                    reason: reason::SW_PROVIDER_READ_FAILED,
                    message: format!("malformed transfer stat output for {clean:?}"),
                });
            }
            let kind = match parts[0] {
                "reg" => TransferEntryKind::Regular,
                "dir" => TransferEntryKind::Directory,
                _ => TransferEntryKind::Other,
            };
            let size = parts[1].parse::<u64>().map_err(|_| ProviderError::Failed {
                reason: reason::SW_PROVIDER_READ_FAILED,
                message: format!("malformed transfer file size for {clean:?}"),
            })?;
            let sha256 = if kind == TransferEntryKind::Regular {
                Some(normalize_sha256_hex(parts[2], &request.machine)?)
            } else {
                None
            };
            let mode = u32::from_str_radix(parts[3].trim(), 8)
                .ok()
                .map(|m| m & 0o777);
            Ok(FileTransferReply::Ok(TransferStatReply {
                exists: true,
                kind: Some(kind),
                size,
                sha256,
                mode,
            }))
        })
    }

    fn download_range<'a>(
        &'a self,
        op: &'a OperationContext,
        request: DownloadRangeRequest,
    ) -> TransferFuture<'a, DownloadRangeReply> {
        Box::pin(async move {
            let clean = validate_transfer_path(&request.path, &request.machine)?;
            let operand = shell_operand_path(&clean);
            let bounded_len = request.length.min(self.max_chunk_bytes);
            let script = download_range_script();
            let ran = match self
                .run_script(
                    op,
                    &request.machine,
                    &script,
                    vec![operand, request.offset.to_string(), bounded_len.to_string()],
                    None,
                    self.max_download_stdout_bytes(),
                )
                .await?
            {
                Ok(out) => out,
                Err(state) => return Ok(FileTransferReply::NotRunning(state)),
            };
            let (status, stdout, _stderr) = ran;
            if status != 0 {
                return Err(map_exit_error(&request.machine, &clean, status));
            }
            let text = String::from_utf8_lossy(&stdout);
            let mut lines = text.splitn(2, '\n');
            let total_size = lines
                .next()
                .unwrap_or("")
                .trim()
                .parse::<u64>()
                .map_err(|_| ProviderError::Failed {
                    reason: reason::SW_PROVIDER_READ_FAILED,
                    message: format!("malformed download range size for {clean:?}"),
                })?;
            let b64 = lines.next().unwrap_or("");
            let data = decode_base64_std(b64).ok_or_else(|| {
                ProviderRefusal::new(
                    transfer_reason::SW_TRANSFER_INTEGRITY,
                    format!("corrupt base64 range payload for {clean:?}"),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
            })?;
            let chunk_sha256 = sha256_hex(&data);
            let end = request.offset.saturating_add(data.len() as u64);
            let eof = end >= total_size;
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
            if request.data.len() as u64 > self.max_chunk_bytes {
                return Err(ProviderRefusal::new(
                    transfer_reason::SW_BROKER_BODY_LIMIT,
                    format!(
                        "staged chunk size {} exceeds fallback limit {}",
                        request.data.len(),
                        self.max_chunk_bytes
                    ),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
                .into());
            }
            let chunk_sha256 = sha256_hex(&request.data);
            let expected_len = request.data.len() as u64;
            let encoded = encode_base64_std(&request.data).into_bytes();
            let operand = shell_operand_path(&clean);
            let gen_token = self.generation_token(&request.machine).await?;
            let tag = bound_stage_tag(stage_id, &clean, &gen_token);
            let script = stage_write_script();
            let ran = match self
                .run_script(
                    op,
                    &request.machine,
                    &script,
                    vec![
                        operand,
                        tag,
                        request.offset.to_string(),
                        expected_len.to_string(),
                        chunk_sha256.clone(),
                    ],
                    Some(encoded),
                    MAX_CONTROL_STDOUT_BYTES,
                )
                .await?
            {
                Ok(out) => out,
                Err(state) => return Ok(FileTransferReply::NotRunning(state)),
            };
            let (status, stdout, _stderr) = ran;
            if status != 0 {
                return Err(map_exit_error(&request.machine, &clean, status));
            }
            let line = String::from_utf8_lossy(&stdout);
            let mut cols = line.trim().split('\t');
            let ack_len = cols.next().and_then(|s| s.parse::<u64>().ok());
            let ack_sha = cols.next().map(str::trim);
            if ack_len != Some(expected_len) || ack_sha != Some(chunk_sha256.as_str()) {
                return Err(ProviderRefusal::new(
                    transfer_reason::SW_TRANSFER_INTEGRITY,
                    format!("guest staged write receipt mismatch for {clean:?}"),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
                .into());
            }
            Ok(FileTransferReply::Ok(StageWriteReply {
                bytes_written: expected_len,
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
            let operand = shell_operand_path(&clean);
            let gen_token = self.generation_token(&request.machine).await?;
            let tag = bound_stage_tag(stage_id, &clean, &gen_token);
            let script = commit_staged_script();
            let ran = match self
                .run_script(
                    op,
                    &request.machine,
                    &script,
                    vec![
                        operand,
                        tag,
                        request.expected_size.to_string(),
                        expected_sha.clone(),
                        format!("{mode:04o}"),
                    ],
                    None,
                    MAX_CONTROL_STDOUT_BYTES,
                )
                .await?
            {
                Ok(out) => out,
                Err(state) => return Ok(FileTransferReply::NotRunning(state)),
            };
            let (status, stdout, _stderr) = ran;
            if status != 0 {
                return Err(map_exit_error(&request.machine, &clean, status));
            }
            let line = String::from_utf8_lossy(&stdout);
            let mut cols = line.trim().split('\t');
            let ack_sz = cols.next().and_then(|s| s.parse::<u64>().ok());
            let ack_sha = cols.next().map(str::trim);
            if ack_sz != Some(request.expected_size) || ack_sha != Some(expected_sha.as_str()) {
                return Err(ProviderRefusal::new(
                    transfer_reason::SW_TRANSFER_INTEGRITY,
                    format!("guest commit receipt mismatch for {clean:?}"),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
                .into());
            }
            Ok(FileTransferReply::Ok(CommitStagedReply {
                size: request.expected_size,
                sha256: expected_sha,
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
            let clean = validate_transfer_path(&request.path, &request.machine)?;
            let stage_id = validate_stage_id(&request.stage_id, &request.machine)?;
            let operand = shell_operand_path(&clean);
            let gen_token = self.generation_token(&request.machine).await?;
            let tag = bound_stage_tag(stage_id, &clean, &gen_token);
            let script = abort_staged_script();
            let ran = match self
                .run_script(
                    op,
                    &request.machine,
                    &script,
                    vec![operand, tag],
                    None,
                    MAX_CONTROL_STDOUT_BYTES,
                )
                .await?
            {
                Ok(out) => out,
                Err(state) => return Ok(FileTransferReply::NotRunning(state)),
            };
            let (status, _stdout, _stderr) = ran;
            if status != 0 {
                return Err(map_exit_error(&request.machine, &clean, status));
            }
            Ok(FileTransferReply::Ok(()))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::process::Stdio;
    use std::sync::Arc;

    use sw_kernel_types::{
        CapabilityName, DaemonId, DaemonIdentity, Disposition, EffectFuture, Observation,
        OperationId, RestartCount,
    };

    use super::*;
    use crate::file_transfer::download_file_streaming;
    use crate::run::ExecSession;
    use crate::traits::LookupContext;

    fn test_op() -> OperationContext {
        OperationContext::new(
            sw_kernel_types::faults::attempt(
                OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1),
                RestartCount::ZERO,
                1,
            ),
            DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
            CapabilityName::new("machine.exec.v1").expect("cap"),
            None,
        )
    }

    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        let mut fut = std::pin::pin!(fut);
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        loop {
            if let std::task::Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                return out;
            }
        }
    }

    struct LocalShExec {
        dir: PathBuf,
        path: Option<PathBuf>,
    }
    impl Executor for LocalShExec {
        fn run<'a>(
            &'a self,
            _op: &'a OperationContext,
            request: RunRequest,
        ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
            Box::pin(async move {
                let mut cmd = std::process::Command::new(&request.argv[0]);
                if let Some(path) = &self.path {
                    cmd.env("PATH", path);
                }
                cmd.args(&request.argv[1..])
                    .current_dir(&self.dir)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                let mut child = cmd.spawn().expect("spawn sh");
                if let Some(input) = request.stdin {
                    use std::io::Write as _;
                    if let Some(mut s) = child.stdin.take() {
                        s.write_all(&input).expect("stdin");
                    }
                }
                let out = child.wait_with_output().expect("wait");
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
            Box::pin(async {
                Ok(Disposition::Unknown {
                    observation: Observation {
                        provider: "test".into(),
                        native: serde_json::Value::Null,
                    },
                })
            })
        }
    }

    struct CannedExec(Vec<ExecChunk>);
    impl Executor for CannedExec {
        fn run<'a>(
            &'a self,
            _op: &'a OperationContext,
            _request: RunRequest,
        ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
            let chunks = self.0.clone();
            Box::pin(async move { Ok(RunReply::Ran(ExecSession::replay(chunks))) })
        }
        fn reconcile<'a>(
            &'a self,
            _lookup: &'a LookupContext,
            _request: &'a RunRequest,
        ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
            Box::pin(async {
                Ok(Disposition::Unknown {
                    observation: Observation {
                        provider: "canned".into(),
                        native: serde_json::Value::Null,
                    },
                })
            })
        }
    }

    #[test]
    fn nested_spaces_leading_dash_and_destination_bound_staging_work() {
        let dir = std::env::temp_dir().join(format!("sw-ft-fallback-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let fb = ExecutorTransferFallback::new(Arc::new(LocalShExec {
            dir: dir.clone(),
            path: None,
        }));
        let op = test_op();

        // Finding #1: nested path, nested path with spaces, and leading-dash filename.
        for path in [
            "dist/output.bin",
            "nested dir/with space/file.bin",
            "-leading-dash.bin",
        ] {
            let data = format!("payload-for-{path}").into_bytes();
            let sha = sha256_hex(&data);
            block_on(fb.stage_write_range(
                &op,
                StageWriteRequest {
                    machine: "m".into(),
                    stage_id: "same-stage-id".into(),
                    path: path.into(),
                    offset: 0,
                    data: data.clone(),
                },
            ))
            .expect("stage");
            // Exclusive offset=0 staging rejects duplicate stage_id on same destination (Finding #8).
            let dup = block_on(fb.stage_write_range(
                &op,
                StageWriteRequest {
                    machine: "m".into(),
                    stage_id: "same-stage-id".into(),
                    path: path.into(),
                    offset: 0,
                    data: data.clone(),
                },
            ));
            assert!(
                matches!(dup, Err(ProviderError::Refused(ref r)) if r.reason == transfer_reason::SW_TRANSFER_CONFLICT),
                "duplicate offset=0 stage must be refused: {dup:?}"
            );
            block_on(fb.commit_staged_file(
                &op,
                CommitStagedRequest {
                    machine: "m".into(),
                    stage_id: "same-stage-id".into(),
                    path: path.into(),
                    expected_size: data.len() as u64,
                    expected_sha256: sha.clone(),
                    mode: 0o640,
                },
            ))
            .expect("commit");

            let mut got = Vec::new();
            let dl = block_on(download_file_streaming(&fb, &op, "m", path, 7, |c| {
                got.extend_from_slice(c);
                Ok(())
            }))
            .expect("download");
            assert!(matches!(dl, FileTransferReply::Ok(r) if r.sha256 == sha));
            assert_eq!(got, data);
        }
        assert!(
            dir.join("dist").is_dir(),
            "parent dir dist must remain a dir"
        );

        // Finding #8: two destinations in one directory can share the same stage_id concurrently.
        block_on(fb.stage_write_range(
            &op,
            StageWriteRequest {
                machine: "m".into(),
                stage_id: "shared".into(),
                path: "dist/a.bin".into(),
                offset: 0,
                data: b"AAA".to_vec(),
            },
        ))
        .expect("stage a");
        block_on(fb.stage_write_range(
            &op,
            StageWriteRequest {
                machine: "m".into(),
                stage_id: "shared".into(),
                path: "dist/b.bin".into(),
                offset: 0,
                data: b"BBB".to_vec(),
            },
        ))
        .expect("stage b");
        block_on(fb.commit_staged_file(
            &op,
            CommitStagedRequest {
                machine: "m".into(),
                stage_id: "shared".into(),
                path: "dist/a.bin".into(),
                expected_size: 3,
                expected_sha256: sha256_hex(b"AAA"),
                mode: 0o600,
            },
        ))
        .expect("commit a");
        block_on(fb.commit_staged_file(
            &op,
            CommitStagedRequest {
                machine: "m".into(),
                stage_id: "shared".into(),
                path: "dist/b.bin".into(),
                expected_size: 3,
                expected_sha256: sha256_hex(b"BBB"),
                mode: 0o600,
            },
        ))
        .expect("commit b");
        assert_eq!(std::fs::read(dir.join("dist/a.bin")).expect("a"), b"AAA");
        assert_eq!(std::fs::read(dir.join("dist/b.bin")).expect("b"), b"BBB");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_exit_and_oversized_stdout_fail_closed() {
        let op = test_op();
        // Finding #9: stream ending without ExecChunk::Exit MUST fail.
        let no_exit = ExecutorTransferFallback::new(Arc::new(CannedExec(vec![ExecChunk::Stdout(
            b"absent\n".to_vec(),
        )])));
        let res = block_on(no_exit.stat_file(
            &op,
            TransferStatRequest {
                machine: "m".into(),
                path: "x.bin".into(),
            },
        ));
        assert!(res.is_err(), "missing Exit must fail closed");

        // Finding #10: excessive stdout fails with SW_BROKER_BODY_LIMIT without unbounded growth.
        let huge = ExecutorTransferFallback::new(Arc::new(CannedExec(vec![
            ExecChunk::Stdout(vec![b'A'; MAX_CONTROL_STDOUT_BYTES + 1]),
            ExecChunk::Exit(0),
        ])));
        let res = block_on(huge.stat_file(
            &op,
            TransferStatRequest {
                machine: "m".into(),
                path: "x.bin".into(),
            },
        ));
        assert!(
            matches!(res, Err(ProviderError::Refused(ref r)) if r.reason == transfer_reason::SW_BROKER_BODY_LIMIT),
            "oversized stdout must return SW_BROKER_BODY_LIMIT: {res:?}"
        );

        // Finding G: printable guest stderr MUST never enter returned diagnostics.
        let leaky = ExecutorTransferFallback::new(Arc::new(CannedExec(vec![
            ExecChunk::Stderr(b"ECHOED_SECRET_PAYLOAD_SENTINEL_12345".to_vec()),
            ExecChunk::Exit(1),
        ])));
        let err = block_on(leaky.stat_file(
            &op,
            TransferStatRequest {
                machine: "m".into(),
                path: "x.bin".into(),
            },
        ))
        .expect_err("nonzero exit must fail");
        let rendered = err.to_string();
        assert!(
            !rendered.contains("ECHOED_SECRET_PAYLOAD_SENTINEL_12345"),
            "guest stderr leaked into diagnostic: {rendered}"
        );

        // Finding F: sync failure (exit 81) MUST fail closed instead of succeeding.
        let sync_fail =
            ExecutorTransferFallback::new(Arc::new(CannedExec(vec![ExecChunk::Exit(81)])));
        let err = block_on(sync_fail.commit_staged_file(
            &op,
            CommitStagedRequest {
                machine: "m".into(),
                stage_id: "s1".into(),
                path: "x.bin".into(),
                expected_size: 3,
                expected_sha256: sha256_hex(b"abc"),
                mode: 0o600,
            },
        ))
        .expect_err("sync failure must fail closed");
        assert!(matches!(err, ProviderError::Failed { .. }));
    }

    /// The same shell runs both tests. Restrict its PATH so a python3 installed on the
    /// host cannot accidentally make the POSIX test exercise the Python implementation.
    fn transfer_path(dir: &std::path::Path, python: bool) -> PathBuf {
        let bin = dir.join("bin");
        std::fs::create_dir(&bin).expect("bin");
        let path = std::env::var_os("PATH").expect("PATH");
        let tools = [
            "sh",
            "tr",
            "rm",
            "cat",
            "wc",
            "mktemp",
            "dd",
            "base64",
            "sha256sum",
            "shasum",
            "openssl",
            "awk",
            "stat",
            "chmod",
            "mv",
            "mkdir",
            "sync",
        ];
        for tool in tools.into_iter().chain(python.then_some("python3")) {
            if let Some(found) = std::env::split_paths(&path)
                .map(|p| p.join(tool))
                .find(|p| p.is_file())
            {
                std::os::unix::fs::symlink(found, bin.join(tool)).expect("link tool");
            }
        }
        assert_eq!(bin.join("python3").exists(), python);
        bin
    }

    fn replace_file(python: bool) {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = tempfile::tempdir().expect("transfer home");
        let dir = root.path();
        let fb = ExecutorTransferFallback::new(Arc::new(LocalShExec {
            dir: dir.to_owned(),
            path: Some(transfer_path(dir, python)),
        }))
        .with_max_chunk_bytes(1024);
        let caps = fb.capabilities();
        assert!(caps.atomic_file_replace && !caps.binary_stream && !caps.durable_resume);
        assert_eq!(
            (caps.max_request_bytes, caps.max_response_bytes),
            (1024, 1024)
        );
        let op = test_op();
        let data = b"replacement-payload\x00\xff";
        let digest = sha256_hex(data);
        let upload = |path: &str, stage_id: &str| {
            let staged = block_on(fb.stage_write_range(
                &op,
                StageWriteRequest {
                    machine: "m".into(),
                    stage_id: stage_id.into(),
                    path: path.into(),
                    offset: 0,
                    data: data.to_vec(),
                },
            ))?;
            let FileTransferReply::Ok(receipt) = staged else {
                panic!("guest stopped")
            };
            assert_eq!(receipt.bytes_written, data.len() as u64);
            assert_eq!(receipt.chunk_sha256, digest);
            block_on(fb.commit_staged_file(
                &op,
                CommitStagedRequest {
                    machine: "m".into(),
                    stage_id: stage_id.into(),
                    path: path.into(),
                    expected_size: data.len() as u64,
                    expected_sha256: digest.clone(),
                    mode: 0o640,
                },
            ))
        };

        // A hard link to the original inode distinguishes rename from an in-place write.
        let out = dir.join("out.bin");
        let previous = dir.join("previous.bin");
        std::fs::write(&out, b"unchanged").expect("original");
        std::fs::hard_link(&out, &previous).expect("preserve inode");
        let FileTransferReply::Ok(receipt) = upload("out.bin", "replace").expect("publish") else {
            panic!("guest stopped")
        };
        assert_eq!(receipt.sha256, digest);
        assert_eq!(std::fs::read(&out).expect("new file"), data);
        assert_eq!(
            std::fs::metadata(&out).expect("stat").permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(std::fs::read(&previous).expect("old file"), b"unchanged");
        assert!(std::fs::read_dir(dir).expect("listing").all(|entry| {
            !entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .starts_with(".sw-stage-")
        }));

        let link = dir.join("link.bin");
        symlink(&previous, &link).expect("symlink");
        let err = upload("link.bin", "symlink").expect_err("symlink must be refused");
        assert!(
            matches!(err, ProviderError::Refused(ref r) if r.reason == transfer_reason::SW_TRANSFER_PATH_UNSAFE),
            "{err:?}"
        );
        assert_eq!(std::fs::read_link(link).expect("still a symlink"), previous);
        assert_eq!(std::fs::read(previous).expect("target"), b"unchanged");
    }

    #[test]
    fn replace_file_with_python_preserves_the_old_inode_and_refuses_symlinks() {
        replace_file(true);
    }

    #[test]
    fn replace_file_with_only_posix_tools_preserves_the_old_inode_and_refuses_symlinks() {
        replace_file(false);
    }

    struct GenerationInventory {
        generation: std::sync::atomic::AtomicU64,
    }

    impl Inventory for GenerationInventory {
        fn observe(
            &self,
            query: InventoryQuery,
        ) -> EffectFuture<'_, Result<crate::traits::InventoryPage, ProviderError>> {
            let generation = self.generation.load(std::sync::atomic::Ordering::SeqCst);
            let name = query
                .names
                .first()
                .cloned()
                .unwrap_or_else(|| "m".to_owned());
            Box::pin(async move {
                let res = crate::identity::Resource {
                    id: crate::identity::ResourceId("res-1".into()),
                    name,
                    external_id: Some(format!("ext-{generation}")),
                    generation: crate::identity::ResourceGeneration(generation),
                    state: MachineState::Running,
                    platform: crate::identity::Platform::default(),
                    memory_mib: None,
                    actions: Default::default(),
                    idle_since: None,
                    provenance: None,
                    channel: None,
                    address: None,
                    metadata: Default::default(),
                };
                Ok(crate::traits::InventoryPage {
                    resources: vec![res],
                    coverage: vec![crate::traits::PageCoverage {
                        scope: crate::traits::CoverageScope::Inventory,
                        status: sw_kernel_types::CoverageStatus::Checked,
                        complete: true,
                        detail: None,
                    }],
                    etag: None,
                    not_modified: false,
                })
            })
        }
    }

    #[test]
    fn stage_bound_to_machine_generation_rejects_commit_after_recreation() {
        let dir = std::env::temp_dir().join(format!("sw-fb-gen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        let inv = Arc::new(GenerationInventory {
            generation: std::sync::atomic::AtomicU64::new(1),
        });
        let fb = ExecutorTransferFallback::new(Arc::new(LocalShExec {
            dir: dir.clone(),
            path: None,
        }))
        .with_inventory(inv.clone());
        let op = test_op();

        block_on(fb.stage_write_range(
            &op,
            StageWriteRequest {
                machine: "m".into(),
                stage_id: "gen-stage".into(),
                path: "out.bin".into(),
                offset: 0,
                data: b"gen1".to_vec(),
            },
        ))
        .expect("stage under gen 1");

        // Machine recreated -> generation advances 1 -> 2.
        inv.generation.store(2, std::sync::atomic::Ordering::SeqCst);
        let commit_err = block_on(fb.commit_staged_file(
            &op,
            CommitStagedRequest {
                machine: "m".into(),
                stage_id: "gen-stage".into(),
                path: "out.bin".into(),
                expected_size: 4,
                expected_sha256: sha256_hex(b"gen1"),
                mode: 0o600,
            },
        ))
        .expect_err("commit under generation 2 must not accept generation 1 stage");
        assert!(matches!(
            commit_err,
            ProviderError::Refused(ref r) if r.reason == reason::SW_PROVIDER_TARGET_ABSENT
        ));
        assert!(!dir.join("out.bin").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
