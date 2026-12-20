//! Native [`FileTransfer`] adapter for Firecracker microVMs.
//!
//! Uses `/usr/local/bin/somewhere internal send-file <path>` over the guest-control binary
//! stream when pulling whole home-relative regular files within one chunk, avoiding base64
//! overhead, and falls back to [`ExecutorTransferFallback`] over the same vsock executor for
//! ranged reads, large files, staging, or guests without the companion command.

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use sw_compute::{
    AbortStagedRequest, Action, CommitStagedReply, CommitStagedRequest, DownloadRangeReply,
    DownloadRangeRequest, ExecChunk, Executor, ExecutorTransferFallback, FileTransfer,
    FileTransferReply, MAX_TRANSFER_CHUNK_BYTES, NetworkScope, OperationContext, ProviderError,
    ProviderRefusal, RunReply, RunRequest, StageWriteReply, StageWriteRequest,
    TransferCapabilities, TransferEntryKind, TransferFuture, TransferStatReply,
    TransferStatRequest, WorkspaceFsReply, normalize_sha256_hex, reason, sha256_hex, transfer,
    validate_stage_id, validate_transfer_mode, validate_transfer_path,
};
use sw_guest_protocol::wire::{
    MAX_GUEST_TRANSFER_CHUNK, TransferAbortReq, TransferCommitReq, TransferStatReq,
};

use crate::guest_cas::map_guest_problem;
use crate::instance::Firecracker;
use crate::workspace_fs::{FirecrackerFs, Outcome};

const COMPANION_BIN: &str = "/usr/local/bin/somewhere";
const MAX_WIRE_HEADER_BYTES: usize = 4096;
const MAX_STDERR_BYTES: usize = 4096;
const SEND_FILE_TIMEOUT_SECS: i64 = 120;
const V2_TRANSFER_TIMEOUT: Duration = Duration::from_secs(120);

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
    fs: Option<Arc<FirecrackerFs>>,
    fallback: ExecutorTransferFallback,
}

impl std::fmt::Debug for FirecrackerFileTransfer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirecrackerFileTransfer")
            .finish_non_exhaustive()
    }
}

fn finalize_transfer_read_reply(
    reply: FileTransferReply<Result<sw_guest_protocol::wire::TransferReadBytes, ()>>,
) -> Result<FileTransferReply<DownloadRangeReply>, ProviderError> {
    match reply {
        FileTransferReply::NotRunning(s) => Ok(FileTransferReply::NotRunning(s)),
        FileTransferReply::Ok(Err(())) => Err(ProviderError::Failed {
            reason: transfer::reason::SW_TRANSFER_INTEGRITY,
            message: "guest transfer.read returned invalid base64".into(),
        }),
        FileTransferReply::Ok(Ok(r)) => {
            let got_sha = sha256_hex(&r.data);
            if got_sha != r.chunk_sha256 {
                return Err(ProviderError::Failed {
                    reason: transfer::reason::SW_TRANSFER_INTEGRITY,
                    message: "guest transfer.read chunk SHA-256 mismatch".into(),
                });
            }
            Ok(FileTransferReply::Ok(DownloadRangeReply {
                data: r.data,
                offset: r.offset,
                total_size: r.total_size,
                eof: r.eof,
                chunk_sha256: got_sha,
            }))
        }
    }
}

fn decode_legacy_transfer_read_response(
    resp: sw_guest_protocol::wire::TransferReadResp,
) -> Result<sw_guest_protocol::wire::TransferReadBytes, ()> {
    sw_guest_protocol::b64::decode(&resp.data_b64)
        .map(|data| sw_guest_protocol::wire::TransferReadBytes {
            data,
            offset: resp.offset,
            total_size: resp.total_size,
            eof: resp.eof,
            chunk_sha256: resp.chunk_sha256,
        })
        .ok_or(())
}

impl FirecrackerFileTransfer {
    pub(crate) fn new(provider: Arc<Firecracker>, fs: Arc<FirecrackerFs>) -> Self {
        let executor: Arc<dyn Executor> = provider.clone();
        let inventory: Arc<dyn sw_compute::Inventory> = provider;
        let fallback = ExecutorTransferFallback::new(executor.clone()).with_inventory(inventory);
        Self {
            executor,
            fs: Some(fs),
            fallback,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_executor(executor: Arc<dyn Executor>) -> Self {
        let fallback = ExecutorTransferFallback::new(executor.clone());
        Self {
            executor,
            fs: None,
            fallback,
        }
    }

    fn split_v2_target(clean_path: &str) -> (String, String, bool) {
        if let Some((parent, name)) = clean_path.rsplit_once('/')
            && clean_path.starts_with('/')
        {
            let root = if parent.is_empty() { "/" } else { parent };
            (root.to_owned(), name.to_owned(), true)
        } else {
            (String::new(), clean_path.to_owned(), false)
        }
    }

    async fn call_v2<M>(
        &self,
        machine: &str,
        is_abs: bool,
        req: M,
        idempotent: bool,
    ) -> Result<Option<FileTransferReply<M::Reply>>, ProviderError>
    where
        M: sw_guest_protocol::wire::Method + Send + 'static,
        M::Reply: Send + 'static,
    {
        self.call_v2_fn(machine, is_abs, M::NAME, idempotent, move |client, wait| {
            client.invoke(&req, Some(wait))
        })
        .await
    }

    async fn call_v2_fn<R, F>(
        &self,
        machine: &str,
        is_abs: bool,
        method: &'static str,
        idempotent: bool,
        call: F,
    ) -> Result<Option<FileTransferReply<R>>, ProviderError>
    where
        R: Send + 'static,
        F: FnMut(
                &sw_guest_protocol::mux::MuxClient,
                Duration,
            ) -> Result<R, sw_guest_protocol::mux::CallError>
            + Send
            + 'static,
    {
        let Some(fs) = &self.fs else {
            return Ok(None);
        };
        match fs
            .over_v2_fn(machine, method, V2_TRANSFER_TIMEOUT, idempotent, call)
            .await?
        {
            WorkspaceFsReply::NotRunning(state) => Ok(Some(FileTransferReply::NotRunning(state))),
            WorkspaceFsReply::Ok(Outcome::Reply(reply)) => Ok(Some(FileTransferReply::Ok(reply))),
            WorkspaceFsReply::Ok(Outcome::GuestFailure { code, .. })
                if is_abs && matches!(code.as_str(), "escape_refused" | "root_not_found") =>
            {
                Ok(None)
            }
            WorkspaceFsReply::Ok(Outcome::GuestFailure { code, message }) => {
                Err(map_guest_problem(machine, &code, message))
            }
            WorkspaceFsReply::Ok(Outcome::Fallback) => Ok(None),
        }
    }

    async fn try_native_send_file(
        &self,
        op: &OperationContext,
        machine: &str,
        clean_path: &str,
        max_len: u64,
    ) -> Result<FileTransferReply<SendFileOutcome>, ProviderError> {
        // `somewhere internal send-file` requires a clean absolute path beneath the executing
        // guest account's home directory (`runtime/internal/guestfiles/send.go:openSourceParent`).
        // For relative paths, resolve canonical home via `pwd -P` in RunRequest::home before exec.
        let argv = if clean_path.starts_with('/') {
            vec![
                COMPANION_BIN.to_owned(),
                "internal".to_owned(),
                "send-file".to_owned(),
                clean_path.to_owned(),
            ]
        } else {
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "h=$(pwd -P) || exit 1; case \"$h\" in /) p=\"/$1\";; *) p=\"$h/$1\";; esac; exec {COMPANION_BIN} internal send-file \"$p\""
                ),
                "sw-fc-send".to_owned(),
                clean_path.to_owned(),
            ]
        };
        let req = RunRequest::home(
            machine,
            argv,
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
        if lower.contains("beneath the guest home") {
            // Clean absolute paths outside $HOME (e.g. /workspace/...) are not served by
            // `send-file`; fall back to the bounded executor path which handles them safely.
            return Ok(SendFileOutcome::Fallback);
        }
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
        // Writes, staging, and commit delegate to `self.fallback`; advertise their exact
        // request chunk bound and atomic_file_replace guarantee honestly.
        let fb = self.fallback.capabilities();
        TransferCapabilities {
            read_range: true,
            write_range: fb.write_range,
            immutable_read: false,
            source_digest: true,
            staging: fb.staging,
            atomic_file_replace: fb.atomic_file_replace,
            atomic_tree_swap: false,
            conditional_commit: false,
            durable_resume: false,
            guest_companion: true,
            binary_stream: true,
            sparse_extents: false,
            max_request_bytes: fb.max_request_bytes,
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
        Box::pin(async move {
            let clean = validate_transfer_path(&request.path, &request.machine)?;
            let (root, rel, is_abs) = Self::split_v2_target(&clean);
            if let Some(reply) = self
                .call_v2(
                    &request.machine,
                    is_abs,
                    TransferStatReq { root, path: rel },
                    true,
                )
                .await?
            {
                return Ok(reply.map(|r| TransferStatReply {
                    exists: r.exists,
                    kind: r.kind.as_deref().map(|k| match k {
                        "regular" | "file" => TransferEntryKind::Regular,
                        "directory" => TransferEntryKind::Directory,
                        _ => TransferEntryKind::Other,
                    }),
                    size: r.size,
                    sha256: r.sha256,
                    mode: r.mode,
                }));
            }
            self.fallback.stat_file(op, request).await
        })
    }

    fn download_range<'a>(
        &'a self,
        op: &'a OperationContext,
        request: DownloadRangeRequest,
    ) -> TransferFuture<'a, DownloadRangeReply> {
        Box::pin(async move {
            let clean = validate_transfer_path(&request.path, &request.machine)?;
            let want = request.length.min(MAX_TRANSFER_CHUNK_BYTES);
            if want > 0 && want as usize <= MAX_GUEST_TRANSFER_CHUNK {
                let (root, rel, is_abs) = Self::split_v2_target(&clean);
                let offset = request.offset;
                if let Some(reply) = self
                    .call_v2_fn(
                        &request.machine,
                        is_abs,
                        "transfer.read",
                        true,
                        move |client, wait| {
                            if client.supports(sw_guest_protocol::v2::CAP_FS_BINARY_V1) {
                                client
                                    .transfer_read(&root, &rel, offset, want, Some(wait))
                                    .map(Ok)
                            } else {
                                let req = sw_guest_protocol::wire::TransferReadReq {
                                    root: root.clone(),
                                    path: rel.clone(),
                                    offset,
                                    length: want,
                                };
                                let resp = client.invoke(&req, Some(wait))?;
                                Ok(decode_legacy_transfer_read_response(resp))
                            }
                        },
                    )
                    .await?
                {
                    return finalize_transfer_read_reply(reply);
                }
            }
            if request.offset == 0 && want > 0 {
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
        Box::pin(async move {
            let clean = validate_transfer_path(&request.path, &request.machine)?;
            let stage_id = validate_stage_id(&request.stage_id, &request.machine)?.to_owned();
            if request.data.len() <= MAX_GUEST_TRANSFER_CHUNK {
                let (root, rel, is_abs) = Self::split_v2_target(&clean);
                let offset = request.offset;
                let data = Arc::new(request.data);
                let data_for_call = Arc::clone(&data);
                if let Some(reply) = self
                    .call_v2_fn(
                        &request.machine,
                        is_abs,
                        "transfer.stage_write",
                        false,
                        move |client, wait| {
                            client.transfer_stage_write(
                                &root,
                                &rel,
                                &stage_id,
                                offset,
                                &data_for_call,
                                Some(wait),
                            )
                        },
                    )
                    .await?
                {
                    return Ok(reply.map(|r| StageWriteReply {
                        bytes_written: r.bytes_written,
                        chunk_sha256: r.chunk_sha256,
                    }));
                }
                let data = Arc::try_unwrap(data).unwrap_or_else(|shared| (*shared).clone());
                let request = StageWriteRequest { data, ..request };
                return self.fallback.stage_write_range(op, request).await;
            }
            self.fallback.stage_write_range(op, request).await
        })
    }

    fn commit_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CommitStagedRequest,
    ) -> TransferFuture<'a, CommitStagedReply> {
        Box::pin(async move {
            let clean = validate_transfer_path(&request.path, &request.machine)?;
            let stage_id = validate_stage_id(&request.stage_id, &request.machine)?.to_owned();
            let expected_sha256 = normalize_sha256_hex(&request.expected_sha256, &request.machine)?;
            let mode = validate_transfer_mode(request.mode, &request.machine)?;
            let (root, rel, is_abs) = Self::split_v2_target(&clean);
            if let Some(reply) = self
                .call_v2(
                    &request.machine,
                    is_abs,
                    TransferCommitReq {
                        root,
                        path: rel,
                        stage_id,
                        expected_size: request.expected_size,
                        expected_sha256,
                        mode,
                    },
                    false,
                )
                .await?
            {
                return Ok(reply.map(|r| CommitStagedReply {
                    size: r.size,
                    sha256: r.sha256,
                    mode: r.mode,
                }));
            }
            self.fallback.commit_staged_file(op, request).await
        })
    }

    fn abort_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: AbortStagedRequest,
    ) -> TransferFuture<'a, ()> {
        Box::pin(async move {
            let clean = validate_transfer_path(&request.path, &request.machine)?;
            let stage_id = validate_stage_id(&request.stage_id, &request.machine)?.to_owned();
            let (root, rel, is_abs) = Self::split_v2_target(&clean);
            if let Some(reply) = self
                .call_v2(
                    &request.machine,
                    is_abs,
                    TransferAbortReq {
                        root,
                        path: rel,
                        stage_id,
                    },
                    true,
                )
                .await?
            {
                return Ok(reply.map(|_| ()));
            }
            self.fallback.abort_staged_file(op, request).await
        })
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

        let outside_home = parse_send_file_output(
            "vm-1",
            Some(1),
            b"",
            b"file source must be a clean absolute path beneath the guest home\n",
            4096,
        )
        .expect("path outside guest home falls back");
        assert_eq!(outside_home, SendFileOutcome::Fallback);
    }

    #[test]
    fn firecracker_relative_send_file_resolves_absolute_path_under_home_and_honest_caps() {
        use std::sync::Mutex;
        use sw_compute::{ExecSession, LookupContext};
        use sw_kernel_types::{
            CapabilityName, DaemonId, DaemonIdentity, Disposition, EffectFuture, OperationId,
            RestartCount,
        };

        struct FakeGuestExec {
            home: String,
            seen_argv: Mutex<Vec<Vec<String>>>,
            payload: Vec<u8>,
        }

        impl Executor for FakeGuestExec {
            fn run<'a>(
                &'a self,
                _op: &'a OperationContext,
                request: RunRequest,
            ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
                self.seen_argv
                    .lock()
                    .expect("lock")
                    .push(request.argv.clone());
                let home = self.home.clone();
                let payload = self.payload.clone();
                Box::pin(async move {
                    // Simulate executing the guest command in `home` where the companion enforces
                    // `runtime/internal/guestfiles/send.go:openSourceParent`: clean absolute path
                    // strictly beneath `home`.
                    let resolved = if request.argv.first().map(String::as_str) == Some("sh") {
                        assert_eq!(request.argv.get(1).map(String::as_str), Some("-c"));
                        let rel = request.argv.get(4).expect("relative path arg");
                        format!("{home}/{rel}")
                    } else {
                        assert_eq!(
                            request.argv.first().map(String::as_str),
                            Some(COMPANION_BIN)
                        );
                        assert_eq!(request.argv.get(1).map(String::as_str), Some("internal"));
                        assert_eq!(request.argv.get(2).map(String::as_str), Some("send-file"));
                        request.argv.get(3).expect("abs path arg").clone()
                    };
                    assert!(
                        resolved.starts_with(&format!("{home}/")),
                        "guestfiles.SendFile requires absolute path beneath home, got {resolved}"
                    );
                    let sha = sha256_hex(&payload);
                    let mut wire = format!(
                        "{{\"size\":{},\"sha256\":\"{sha}\",\"mode\":420}}\n",
                        payload.len()
                    )
                    .into_bytes();
                    wire.extend_from_slice(&payload);
                    struct VecStream(std::collections::VecDeque<Result<ExecChunk, ProviderError>>);
                    impl sw_compute::ExecStream for VecStream {
                        fn next(
                            &mut self,
                        ) -> EffectFuture<'_, Option<Result<ExecChunk, ProviderError>>>
                        {
                            let item = self.0.pop_front();
                            Box::pin(async move { item })
                        }
                    }
                    let mut q = std::collections::VecDeque::new();
                    q.push_back(Ok(ExecChunk::Stdout(wire)));
                    q.push_back(Ok(ExecChunk::Exit(0)));
                    Ok(RunReply::Ran(ExecSession {
                        stream: Box::new(VecStream(q)),
                        attach: None,
                        control: None,
                    }))
                })
            }

            fn reconcile<'a>(
                &'a self,
                _lookup: &'a LookupContext,
                _request: &'a RunRequest,
            ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
                Box::pin(async { unreachable!() })
            }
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

        let exec = Arc::new(FakeGuestExec {
            home: "/home/dev".into(),
            seen_argv: Mutex::new(Vec::new()),
            payload: b"hello-firecracker-native".to_vec(),
        });
        let ft = FirecrackerFileTransfer::from_executor(exec.clone());
        let caps = ft.capabilities();
        let fb_caps = ExecutorTransferFallback::new(exec.clone()).capabilities();
        assert_eq!(caps.max_request_bytes, fb_caps.max_request_bytes);
        assert_eq!(caps.atomic_file_replace, fb_caps.atomic_file_replace);

        let op = OperationContext::new(
            sw_kernel_types::faults::attempt(
                OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1),
                RestartCount::ZERO,
                1,
            ),
            DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
            CapabilityName::new("compute.run.v1").expect("cap"),
            None,
        );
        let reply = block_on(ft.download_range(
            &op,
            DownloadRangeRequest {
                machine: "vm-1".into(),
                path: "dist/output.bin".into(),
                offset: 0,
                length: 4096,
            },
        ))
        .expect("relative download succeeds");
        let FileTransferReply::Ok(dl) = reply else {
            panic!("expected Ok reply");
        };
        assert_eq!(dl.data, b"hello-firecracker-native");
        assert!(dl.eof);

        let abs_reply = block_on(ft.download_range(
            &op,
            DownloadRangeRequest {
                machine: "vm-1".into(),
                path: "/home/dev/dist/output.bin".into(),
                offset: 0,
                length: 4096,
            },
        ))
        .expect("absolute under-home download succeeds");
        let FileTransferReply::Ok(abs_dl) = abs_reply else {
            panic!("expected Ok reply");
        };
        assert_eq!(abs_dl.data, b"hello-firecracker-native");
        assert_eq!(exec.seen_argv.lock().expect("lock").len(), 2);
    }

    #[test]
    fn legacy_transfer_read_invalid_base64_classifies_as_transfer_integrity() {
        let legacy = sw_guest_protocol::wire::TransferReadResp {
            data_b64: "!!!not-valid-base64!!!".into(),
            offset: 0,
            total_size: 4,
            eof: true,
            chunk_sha256: "0".repeat(64),
        };
        let decoded = decode_legacy_transfer_read_response(legacy);
        let err = finalize_transfer_read_reply(FileTransferReply::Ok(decoded))
            .expect_err("invalid base64 must fail with SW_TRANSFER_INTEGRITY");
        match err {
            ProviderError::Failed { reason, .. } => {
                assert_eq!(reason, transfer::reason::SW_TRANSFER_INTEGRITY);
            }
            other => panic!("expected ProviderError::Failed(SW_TRANSFER_INTEGRITY), got {other:?}"),
        }
    }
}
