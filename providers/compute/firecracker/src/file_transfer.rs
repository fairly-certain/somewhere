//! Native [`FileTransfer`] adapter for Firecracker microVMs.
//!
//! Uses `/usr/local/bin/somewhere internal send-file <path>` over the guest-control binary
//! stream when pulling whole home-relative regular files within one chunk, avoiding base64
//! overhead, and falls back to [`ExecutorTransferFallback`] over the same vsock executor for
//! ranged reads, large files, staging, or guests without the companion command.

use std::sync::Arc;

use serde::Deserialize;
use sw_compute::{
    AbortStagedRequest, Action, CommitStagedReply, CommitStagedRequest, DownloadRangeReply,
    DownloadRangeRequest, ExecChunk, Executor, ExecutorTransferFallback, FileTransfer,
    FileTransferReply, MAX_TRANSFER_CHUNK_BYTES, NetworkScope, OperationContext, ProviderError,
    ProviderRefusal, RunReply, RunRequest, StageWriteReply, StageWriteRequest,
    TransferCapabilities, TransferFuture, TransferStatReply, TransferStatRequest, reason,
    sha256_hex, transfer, validate_transfer_path,
};

use crate::instance::Firecracker;

const COMPANION_BIN: &str = "/usr/local/bin/somewhere";
const MAX_WIRE_HEADER_BYTES: usize = 4096;
const MAX_STDERR_BYTES: usize = 4096;
const SEND_FILE_TIMEOUT_SECS: i64 = 120;

#[derive(Debug, Deserialize)]
struct SendFileHeader {
    size: u64,
    sha256: String,
    mode: u32,
}

#[derive(Debug, PartialEq, Eq)]
enum SendFileOutcome {
    Payload {
        bytes: Vec<u8>,
        sha256: String,
    },
    /// Companion missing, older guest without `send-file`, or file larger than requested window.
    Fallback,
}

/// Native Firecracker [`FileTransfer`] implementation.
pub(crate) struct FirecrackerFileTransfer {
    executor: Arc<dyn Executor>,
    fallback: ExecutorTransferFallback,
}

impl std::fmt::Debug for FirecrackerFileTransfer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirecrackerFileTransfer")
            .finish_non_exhaustive()
    }
}

impl FirecrackerFileTransfer {
    pub(crate) fn new(provider: Arc<Firecracker>) -> Self {
        let executor: Arc<dyn Executor> = provider;
        Self::from_executor(executor)
    }

    pub(crate) fn from_executor(executor: Arc<dyn Executor>) -> Self {
        let fallback = ExecutorTransferFallback::new(executor.clone());
        Self { executor, fallback }
    }

    async fn try_native_send_file(
        &self,
        op: &OperationContext,
        machine: &str,
        clean_path: &str,
        max_len: u64,
    ) -> Result<FileTransferReply<SendFileOutcome>, ProviderError> {
        let req = RunRequest::home(
            machine,
            vec![
                COMPANION_BIN.to_owned(),
                "internal".to_owned(),
                "send-file".to_owned(),
                clean_path.to_owned(),
            ],
            jiff::SignedDuration::from_secs(SEND_FILE_TIMEOUT_SECS),
        );
        let mut session = match self.executor.run(op, req).await? {
            RunReply::Ran(s) => s,
            RunReply::NotRunning { state } => return Ok(FileTransferReply::NotRunning(state)),
        };

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code: Option<i32> = None;
        let max_buf = usize::try_from(max_len)
            .unwrap_or(usize::MAX)
            .saturating_add(MAX_WIRE_HEADER_BYTES);
        let mut overflowed = false;

        while let Some(chunk) = session.stream.next().await {
            match chunk? {
                ExecChunk::Stdout(bytes) => {
                    if !overflowed {
                        if stdout.len().saturating_add(bytes.len()) > max_buf {
                            overflowed = true;
                            stdout.clear();
                        } else {
                            stdout.extend_from_slice(&bytes);
                        }
                    }
                }
                ExecChunk::Stderr(bytes) => {
                    if stderr.len() < MAX_STDERR_BYTES {
                        let take = (MAX_STDERR_BYTES - stderr.len()).min(bytes.len());
                        stderr.extend_from_slice(&bytes[..take]);
                    }
                }
                ExecChunk::Exit(code) => {
                    exit_code = Some(code);
                }
                ExecChunk::Truncated => {
                    overflowed = true;
                }
            }
        }

        if overflowed {
            return Ok(FileTransferReply::Ok(SendFileOutcome::Fallback));
        }

        let outcome = parse_send_file_output(machine, exit_code, &stdout, &stderr, max_len)?;
        Ok(FileTransferReply::Ok(outcome))
    }
}

fn is_companion_unavailable(exit_code: i32, stderr: &str) -> bool {
    if exit_code == 126 || exit_code == 127 {
        return true;
    }
    let lower = stderr.to_ascii_lowercase();
    lower.contains("unknown command")
        || lower.contains("unknown subcommand")
        || lower.contains("no such file or directory") && lower.contains("somewhere")
}

fn parse_send_file_output(
    machine: &str,
    exit_code: Option<i32>,
    stdout: &[u8],
    stderr: &[u8],
    max_len: u64,
) -> Result<SendFileOutcome, ProviderError> {
    let Some(code) = exit_code else {
        return Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: "guest send-file stream ended without an exit status".into(),
        });
    };
    let err_text = String::from_utf8_lossy(stderr);
    if code != 0 {
        if is_companion_unavailable(code, &err_text) {
            return Ok(SendFileOutcome::Fallback);
        }
        let lower = err_text.to_ascii_lowercase();
        if lower.contains("no such file") || lower.contains("not exist") {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_TARGET_ABSENT,
                "remote file does not exist",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        if lower.contains("regular file") || lower.contains("symlink") || lower.contains("escape") {
            return Err(ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                "remote path is not a regular file under guest home",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        return Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("guest send-file failed (exit {code})"),
        });
    }

    let Some(nl) = stdout.iter().position(|b| *b == b'\n') else {
        return Err(ProviderError::Failed {
            reason: transfer::reason::SW_TRANSFER_INTEGRITY,
            message: "guest send-file omitted wire metadata header".into(),
        });
    };
    if nl + 1 > MAX_WIRE_HEADER_BYTES {
        return Err(ProviderError::Failed {
            reason: transfer::reason::SW_TRANSFER_INTEGRITY,
            message: "guest send-file header exceeded maximum frame size".into(),
        });
    }
    let header: SendFileHeader =
        serde_json::from_slice(&stdout[..nl]).map_err(|_| ProviderError::Failed {
            reason: transfer::reason::SW_TRANSFER_INTEGRITY,
            message: "guest send-file emitted invalid JSON header".into(),
        })?;
    if header.mode > 0o777
        || header.sha256.len() != 64
        || !header
            .sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ProviderError::Failed {
            reason: transfer::reason::SW_TRANSFER_INTEGRITY,
            message: "guest send-file emitted invalid header metadata".into(),
        });
    }
    if header.size > max_len {
        return Ok(SendFileOutcome::Fallback);
    }
    let payload = &stdout[nl + 1..];
    if payload.len() as u64 != header.size {
        return Err(ProviderError::Failed {
            reason: transfer::reason::SW_TRANSFER_INTEGRITY,
            message: format!(
                "guest send-file returned {} bytes, header promised {}",
                payload.len(),
                header.size
            ),
        });
    }
    let got_sha = sha256_hex(payload);
    if got_sha != header.sha256 {
        return Err(ProviderError::Failed {
            reason: transfer::reason::SW_TRANSFER_INTEGRITY,
            message: "guest send-file payload SHA-256 did not match header".into(),
        });
    }
    Ok(SendFileOutcome::Payload {
        bytes: payload.to_vec(),
        sha256: got_sha,
    })
}

impl FileTransfer for FirecrackerFileTransfer {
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
            guest_companion: true,
            binary_stream: true,
            sparse_extents: false,
            max_request_bytes: MAX_TRANSFER_CHUNK_BYTES,
            max_response_bytes: MAX_TRANSFER_CHUNK_BYTES,
            max_parallel: 4,
            network_scope: NetworkScope::LocalOnly,
        }
    }

    fn stat_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransferStatRequest,
    ) -> TransferFuture<'a, TransferStatReply> {
        self.fallback.stat_file(op, request)
    }

    fn download_range<'a>(
        &'a self,
        op: &'a OperationContext,
        request: DownloadRangeRequest,
    ) -> TransferFuture<'a, DownloadRangeReply> {
        Box::pin(async move {
            let clean = validate_transfer_path(&request.path, &request.machine)?;
            let want = request.length.min(MAX_TRANSFER_CHUNK_BYTES);
            if request.offset == 0 && want > 0 && !clean.starts_with('/') {
                match self
                    .try_native_send_file(op, &request.machine, &clean, want)
                    .await?
                {
                    FileTransferReply::NotRunning(state) => {
                        return Ok(FileTransferReply::NotRunning(state));
                    }
                    FileTransferReply::Ok(SendFileOutcome::Payload { bytes, sha256 }) => {
                        let total = bytes.len() as u64;
                        return Ok(FileTransferReply::Ok(DownloadRangeReply {
                            data: bytes,
                            offset: 0,
                            total_size: total,
                            eof: true,
                            chunk_sha256: sha256,
                        }));
                    }
                    FileTransferReply::Ok(SendFileOutcome::Fallback) => {}
                }
            }
            self.fallback.download_range(op, request).await
        })
    }

    fn stage_write_range<'a>(
        &'a self,
        op: &'a OperationContext,
        request: StageWriteRequest,
    ) -> TransferFuture<'a, StageWriteReply> {
        self.fallback.stage_write_range(op, request)
    }

    fn commit_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CommitStagedRequest,
    ) -> TransferFuture<'a, CommitStagedReply> {
        self.fallback.commit_staged_file(op, request)
    }

    fn abort_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: AbortStagedRequest,
    ) -> TransferFuture<'a, ()> {
        self.fallback.abort_staged_file(op, request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_send_file_verifies_header_and_binary_payload() {
        let payload = b"\x00\x01\xffhello firecracker\n";
        let sha = sha256_hex(payload);
        let mut wire = format!(
            "{{\"size\":{},\"sha256\":\"{sha}\",\"mode\":420}}\n",
            payload.len()
        )
        .into_bytes();
        wire.extend_from_slice(payload);

        let parsed =
            parse_send_file_output("vm-1", Some(0), &wire, b"", 4096).expect("valid send-file");
        assert_eq!(
            parsed,
            SendFileOutcome::Payload {
                bytes: payload.to_vec(),
                sha256: sha,
            }
        );
    }

    #[test]
    fn parse_send_file_rejects_corrupt_digest_and_falls_back_when_missing_companion() {
        let payload = b"abc";
        let mut bad = format!(
            "{{\"size\":3,\"sha256\":\"{}\",\"mode\":420}}\n",
            "0".repeat(64)
        )
        .into_bytes();
        bad.extend_from_slice(payload);
        let err = parse_send_file_output("vm-1", Some(0), &bad, b"", 4096)
            .expect_err("corrupt digest must fail");
        assert!(matches!(
            err,
            ProviderError::Failed { reason, .. } if reason == transfer::reason::SW_TRANSFER_INTEGRITY
        ));

        let missing = parse_send_file_output(
            "vm-1",
            Some(127),
            b"",
            b"/usr/local/bin/somewhere: not found\n",
            4096,
        )
        .expect("missing companion falls back");
        assert_eq!(missing, SendFileOutcome::Fallback);

        let no_exit = parse_send_file_output("vm-1", None, b"", b"", 4096)
            .expect_err("missing exit must fail");
        assert!(matches!(
            no_exit,
            ProviderError::Failed { reason, .. } if reason == reason::SW_PROVIDER_READ_FAILED
        ));
    }
}
