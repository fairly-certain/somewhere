//! Native [`FileTransfer`] adapter for Apple Virtualization guests.
//!
//! Uses `/usr/local/bin/somewhere internal send-file` over `container exec` stdout for binary
//! whole-file downloads under the guest user's home directory, and falls back to the
//! generation-bound [`ExecutorTransferFallback`] over the same `AppleGuest` executor for ranged
//! reads, large files, writes, staging, commit, and guests without the companion command.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use serde::Deserialize;
use sw_compute::{
    AbortStagedRequest, Action, CommitStagedReply, CommitStagedRequest, DownloadRangeReply,
    DownloadRangeRequest, ExecChunk, Executor, ExecutorTransferFallback, FileTransfer,
    FileTransferReply, Inventory, InventoryPage, InventoryQuery, MAX_TRANSFER_CHUNK_BYTES,
    MachineState, NetworkScope, OperationContext, ProviderError, ProviderRefusal, RunReply,
    RunRequest, StageWriteReply, StageWriteRequest, TransferCapabilities, TransferFuture,
    TransferStatReply, TransferStatRequest, reason, sha256_hex, transfer, validate_transfer_path,
};
use sw_kernel_types::EffectFuture;

use crate::tools::Tools;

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
    Payload { bytes: Vec<u8>, sha256: String },
    Fallback,
}

#[derive(Debug, Clone)]
struct CachedTargetPage {
    page: InventoryPage,
    target_gen: (u64, u64),
    cached_at: Timestamp,
}

/// Generation- and helper-cache-guarded single-machine inventory cache used by
/// [`ExecutorTransferFallback`] during multi-chunk uploads so a 20 MiB upload does not run
/// `container machine ls --format json` once per 512 KiB chunk.
///
/// Entries are served only while [`Tools::cached_helper`] is warm and [`Tools::target_gen`] is
/// unchanged, so lifecycle transitions, `list()` seeing a stopped/missing machine, and host-side
/// helper errors all invalidate immediately. `commit_staged_file` and `abort_staged_file` always
/// bypass this cache to verify the live machine generation before publishing or removing staging
/// files.
struct CachedTargetInventory {
    inner: Arc<dyn Inventory>,
    tools: Tools,
    entries: Mutex<HashMap<String, CachedTargetPage>>,
}

impl std::fmt::Debug for CachedTargetInventory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedTargetInventory")
            .field("tools", &self.tools)
            .finish_non_exhaustive()
    }
}

impl CachedTargetInventory {
    fn new(inner: Arc<dyn Inventory>, tools: Tools) -> Self {
        Self {
            inner,
            tools,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn invalidate(&self, machine: &str) {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(machine);
    }
}

impl Inventory for CachedTargetInventory {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        Box::pin(async move {
            let single_name = (query.if_none_match.is_none() && query.names.len() == 1)
                .then(|| query.names[0].clone());
            let Some(name) = single_name else {
                return self.inner.observe(query).await;
            };
            let now = self.tools.now();
            let target_gen = self.tools.target_gen(&name);
            let ttl = self.tools.helper_cache_ttl();
            if self.tools.cached_helper(&name).is_some()
                && let Some(cached) = self
                    .entries
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&name)
                    .filter(|e| e.target_gen == target_gen && now.duration_since(e.cached_at) < ttl)
                    .map(|e| e.page.clone())
            {
                return Ok(cached);
            }
            let gen_before = self.tools.target_gen(&name);
            let page = self.inner.observe(query).await?;
            let cacheable = page.coverage.iter().all(|c| c.complete)
                && page.resources.len() == 1
                && page.resources[0].name == name
                && page.resources[0].state == MachineState::Running;
            let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            if cacheable && self.tools.target_gen(&name) == gen_before {
                entries.insert(
                    name,
                    CachedTargetPage {
                        page: page.clone(),
                        target_gen: gen_before,
                        cached_at: self.tools.now(),
                    },
                );
            } else {
                entries.remove(&name);
            }
            Ok(page)
        })
    }
}

/// Native Apple Virtualization [`FileTransfer`] adapter.
pub(crate) struct AppleFileTransfer {
    executor: Arc<dyn Executor>,
    fallback: ExecutorTransferFallback,
    cached_inventory: Option<Arc<CachedTargetInventory>>,
}

impl std::fmt::Debug for AppleFileTransfer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppleFileTransfer").finish_non_exhaustive()
    }
}

impl AppleFileTransfer {
    pub(crate) fn new(
        executor: Arc<dyn Executor>,
        inventory: Arc<dyn Inventory>,
        tools: Tools,
    ) -> Self {
        let cached = Arc::new(CachedTargetInventory::new(inventory, tools));
        let fallback =
            ExecutorTransferFallback::new(executor.clone()).with_inventory(cached.clone());
        Self {
            executor,
            fallback,
            cached_inventory: Some(cached),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_executor(executor: Arc<dyn Executor>) -> Self {
        let fallback = ExecutorTransferFallback::new(executor.clone());
        Self {
            executor,
            fallback,
            cached_inventory: None,
        }
    }

    async fn try_native_send_file(
        &self,
        op: &OperationContext,
        machine: &str,
        clean_path: &str,
        max_len: u64,
    ) -> Result<FileTransferReply<SendFileOutcome>, ProviderError> {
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
                "sw-apple-send".to_owned(),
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
        let mut header_checked = false;

        while let Some(chunk) = session.stream.next().await {
            match chunk? {
                ExecChunk::Stdout(bytes) => {
                    if stdout.len().saturating_add(bytes.len()) > max_buf {
                        overflowed = true;
                        stdout.clear();
                        break;
                    }
                    stdout.extend_from_slice(&bytes);
                    if !header_checked && let Some(nl) = stdout.iter().position(|&b| b == b'\n') {
                        header_checked = true;
                        if let Ok(hdr) = serde_json::from_slice::<SendFileHeader>(&stdout[..nl])
                            && hdr.size > max_len
                        {
                            // Promptly abort the native stream instead of draining an oversized file.
                            overflowed = true;
                            stdout.clear();
                            break;
                        }
                    }
                }
                ExecChunk::Stderr(bytes) => {
                    if stderr.len() < MAX_STDERR_BYTES {
                        let take = (MAX_STDERR_BYTES - stderr.len()).min(bytes.len());
                        stderr.extend_from_slice(&bytes[..take]);
                    }
                }
                ExecChunk::Exit(code) => exit_code = Some(code),
                ExecChunk::Truncated => {
                    overflowed = true;
                    stdout.clear();
                    break;
                }
            }
        }
        drop(session);
        if overflowed {
            return Ok(FileTransferReply::Ok(SendFileOutcome::Fallback));
        }
        Ok(FileTransferReply::Ok(parse_send_file_output(
            machine, exit_code, &stdout, &stderr, max_len,
        )?))
    }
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
            message: "apple guest send-file stream ended without exit status".into(),
        });
    };
    let err_text = String::from_utf8_lossy(stderr);
    if code != 0 {
        let lower = err_text.to_ascii_lowercase();
        if code == 126
            || code == 127
            || lower.contains("unknown command")
            || lower.contains("unknown subcommand")
            || (lower.contains("no such file") && lower.contains("somewhere"))
            || lower.contains("beneath the guest home")
        {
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
            message: format!("apple guest send-file failed (exit {code})"),
        });
    }
    let Some(nl) = stdout.iter().position(|b| *b == b'\n') else {
        return Err(ProviderError::Failed {
            reason: transfer::reason::SW_TRANSFER_INTEGRITY,
            message: "apple guest send-file omitted metadata header".into(),
        });
    };
    if nl + 1 > MAX_WIRE_HEADER_BYTES {
        return Err(ProviderError::Failed {
            reason: transfer::reason::SW_TRANSFER_INTEGRITY,
            message: "apple guest send-file header exceeded limit".into(),
        });
    }
    let header: SendFileHeader =
        serde_json::from_slice(&stdout[..nl]).map_err(|_| ProviderError::Failed {
            reason: transfer::reason::SW_TRANSFER_INTEGRITY,
            message: "apple guest send-file emitted invalid JSON header".into(),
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
            message: "apple guest send-file emitted invalid metadata".into(),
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
                "apple guest send-file returned {} bytes, expected {}",
                payload.len(),
                header.size
            ),
        });
    }
    let got_sha = sha256_hex(payload);
    if got_sha != header.sha256 {
        return Err(ProviderError::Failed {
            reason: transfer::reason::SW_TRANSFER_INTEGRITY,
            message: "apple guest send-file SHA-256 mismatch".into(),
        });
    }
    Ok(SendFileOutcome::Payload {
        bytes: payload.to_vec(),
        sha256: got_sha,
    })
}

impl FileTransfer for AppleFileTransfer {
    fn capabilities(&self) -> TransferCapabilities {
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
        let machine = request.machine.clone();
        Box::pin(async move {
            let reply = self.fallback.stage_write_range(op, request).await?;
            if matches!(reply, FileTransferReply::NotRunning(_))
                && let Some(cache) = &self.cached_inventory
            {
                cache.invalidate(&machine);
            }
            Ok(reply)
        })
    }

    fn commit_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CommitStagedRequest,
    ) -> TransferFuture<'a, CommitStagedReply> {
        // Always re-read live machine generation before committing a staged file.
        if let Some(cache) = &self.cached_inventory {
            cache.invalidate(&request.machine);
        }
        self.fallback.commit_staged_file(op, request)
    }

    fn abort_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: AbortStagedRequest,
    ) -> TransferFuture<'a, ()> {
        if let Some(cache) = &self.cached_inventory {
            cache.invalidate(&request.machine);
        }
        self.fallback.abort_staged_file(op, request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apple_send_file_verifies_payload_and_falls_back_cleanly() {
        let payload = b"\x00\xffapple-vz-binary\n";
        let sha = sha256_hex(payload);
        let mut wire = format!(
            "{{\"size\":{},\"sha256\":\"{sha}\",\"mode\":420}}\n",
            payload.len()
        )
        .into_bytes();
        wire.extend_from_slice(payload);
        assert_eq!(
            parse_send_file_output("mac-1", Some(0), &wire, b"", 4096).unwrap(),
            SendFileOutcome::Payload {
                bytes: payload.to_vec(),
                sha256: sha,
            }
        );

        let mut bad = format!(
            "{{\"size\":{},\"sha256\":\"{}\",\"mode\":420}}\n",
            payload.len(),
            "0".repeat(64)
        )
        .into_bytes();
        bad.extend_from_slice(payload);
        assert!(parse_send_file_output("mac-1", Some(0), &bad, b"", 4096).is_err());

        assert_eq!(
            parse_send_file_output("mac-1", Some(127), b"", b"not found", 4096).unwrap(),
            SendFileOutcome::Fallback
        );
    }

    #[test]
    fn apple_capabilities_mirror_fallback_write_bounds() {
        use sw_compute::LookupContext;
        use sw_kernel_types::{Disposition, EffectFuture};

        struct DummyExec;
        impl Executor for DummyExec {
            fn run<'a>(
                &'a self,
                _op: &'a OperationContext,
                _request: RunRequest,
            ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
                Box::pin(async { unreachable!() })
            }
            fn reconcile<'a>(
                &'a self,
                _lookup: &'a LookupContext,
                _request: &'a RunRequest,
            ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
                Box::pin(async { unreachable!() })
            }
        }
        let exec: Arc<dyn Executor> = Arc::new(DummyExec);
        let ft = AppleFileTransfer::from_executor(exec.clone());
        let fb = ExecutorTransferFallback::new(exec);
        let caps = ft.capabilities();
        assert_eq!(caps.max_request_bytes, fb.capabilities().max_request_bytes);
        assert_eq!(
            caps.atomic_file_replace,
            fb.capabilities().atomic_file_replace
        );
        assert_eq!(caps.network_scope, NetworkScope::LocalOnly);
    }

    #[test]
    fn oversized_native_send_file_aborts_immediately_without_draining_stream() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll, Waker};
        use sw_compute::{ExecSession, ExecStream, LookupContext};
        use sw_kernel_types::{
            CapabilityName, DaemonId, DaemonIdentity, Disposition, EffectFuture, OperationId,
        };

        struct OversizedStream {
            pulled: Arc<AtomicUsize>,
            remaining: usize,
        }
        impl ExecStream for OversizedStream {
            fn next<'a>(
                &'a mut self,
            ) -> EffectFuture<'a, Option<Result<ExecChunk, ProviderError>>> {
                Box::pin(async move {
                    let idx = self.pulled.fetch_add(1, Ordering::SeqCst);
                    if idx == 0 {
                        let hdr = format!(
                            "{{\"size\":50000000,\"sha256\":\"{}\",\"mode\":420}}\n",
                            "a".repeat(64)
                        );
                        return Some(Ok(ExecChunk::Stdout(hdr.into_bytes())));
                    }
                    if self.remaining == 0 {
                        return None;
                    }
                    self.remaining -= 1;
                    Some(Ok(ExecChunk::Stdout(vec![b'x'; 65536])))
                })
            }
        }

        struct FakeExec {
            pulled: Arc<AtomicUsize>,
        }
        impl Executor for FakeExec {
            fn run<'a>(
                &'a self,
                _op: &'a OperationContext,
                _request: RunRequest,
            ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
                let pulled = self.pulled.clone();
                Box::pin(async move {
                    Ok(RunReply::Ran(ExecSession {
                        stream: Box::new(OversizedStream {
                            pulled,
                            remaining: 500,
                        }),
                        control: None,
                        attach: None,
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

        let pulled = Arc::new(AtomicUsize::new(0));
        let ft = AppleFileTransfer::from_executor(Arc::new(FakeExec {
            pulled: pulled.clone(),
        }));
        let now: jiff::Timestamp = "2026-12-15T12:00:00Z".parse().unwrap();
        let op = OperationContext::unleased(
            OperationId::from_parts(now, 1),
            DaemonIdentity::alone(DaemonId::from_parts(now, 1)),
            CapabilityName::new("machine.transfer.v1").unwrap(),
            None,
        );
        let fut = ft.try_native_send_file(&op, "mac-1", "huge.bin", 65536);
        let mut pinned = std::pin::pin!(fut);
        let mut cx = Context::from_waker(Waker::noop());
        let outcome = match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(res) => res.unwrap(),
            Poll::Pending => panic!("fake stream is immediately ready"),
        };
        assert_eq!(outcome, FileTransferReply::Ok(SendFileOutcome::Fallback));
        assert_eq!(
            pulled.load(Ordering::SeqCst),
            1,
            "must abort after reading oversized header without draining subsequent chunks"
        );
    }

    #[test]
    fn multi_chunk_upload_reuses_cached_generation_and_rechecks_on_commit_and_stop() {
        use std::collections::{BTreeMap, BTreeSet};
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll, Waker};
        use sw_compute::{
            Clock, InstanceId, ManualClock, ProcessError, ProcessOutput, ProcessRequest,
            ProcessRunner,
        };
        use sw_kernel_types::{CapabilityName, DaemonId, DaemonIdentity, OperationId};

        struct UploadRunner {
            ls_calls: AtomicUsize,
            ps_calls: AtomicUsize,
            exec_calls: AtomicUsize,
            status: Mutex<String>,
            created_date: Mutex<String>,
        }

        impl std::fmt::Debug for UploadRunner {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("UploadRunner").finish_non_exhaustive()
            }
        }

        impl ProcessRunner for UploadRunner {
            fn run<'a>(
                &'a self,
                request: ProcessRequest,
            ) -> EffectFuture<'a, Result<ProcessOutput, ProcessError>> {
                Box::pin(async move {
                    if request.args.starts_with(&["machine".into(), "ls".into()]) {
                        self.ls_calls.fetch_add(1, Ordering::SeqCst);
                        let status = self.status.lock().unwrap().clone();
                        let created = self.created_date.lock().unwrap().clone();
                        let body = format!(
                            r#"[{{"id":"vm-1","status":"{status}","createdDate":"{created}"}}]"#
                        );
                        return Ok(ProcessOutput {
                            status: 0,
                            stdout: body.into_bytes(),
                            stderr: Vec::new(),
                            truncated: 0,
                        });
                    }
                    if request.program.to_string_lossy() == "/bin/ps" {
                        self.ps_calls.fetch_add(1, Ordering::SeqCst);
                        return Ok(ProcessOutput {
                            status: 0,
                            stdout: b"42 /x/container-runtime-linux start --uuid vm-1-abcdef\n"
                                .to_vec(),
                            stderr: Vec::new(),
                            truncated: 0,
                        });
                    }
                    if request.args.first().map(String::as_str) == Some("exec") {
                        self.exec_calls.fetch_add(1, Ordering::SeqCst);
                        let is_commit = request.args.iter().any(|a| a.contains("mv -f"));
                        let out = if is_commit {
                            let expected_size = request
                                .args
                                .iter()
                                .rev()
                                .nth(2)
                                .cloned()
                                .unwrap_or_default();
                            let expected_sha = request
                                .args
                                .iter()
                                .rev()
                                .nth(1)
                                .cloned()
                                .unwrap_or_default();
                            format!("{expected_size}\t{expected_sha}\n")
                        } else {
                            let expected_len = request
                                .args
                                .iter()
                                .rev()
                                .nth(1)
                                .cloned()
                                .unwrap_or_default();
                            let expected_sha = request.args.last().cloned().unwrap_or_default();
                            format!("{expected_len}\t{expected_sha}\n")
                        };
                        return Ok(ProcessOutput {
                            status: 0,
                            stdout: out.into_bytes(),
                            stderr: Vec::new(),
                            truncated: 0,
                        });
                    }
                    Ok(ProcessOutput {
                        status: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        truncated: 0,
                    })
                })
            }
        }

        fn block_on<F: std::future::Future>(fut: F) -> F::Output {
            let mut fut = std::pin::pin!(fut);
            let mut cx = Context::from_waker(Waker::noop());
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(v) => v,
                Poll::Pending => panic!("unexpected pending future"),
            }
        }

        let runner = Arc::new(UploadRunner {
            ls_calls: AtomicUsize::new(0),
            ps_calls: AtomicUsize::new(0),
            exec_calls: AtomicUsize::new(0),
            status: Mutex::new("running".into()),
            created_date: Mutex::new("2026-12-20T10:00:00Z".into()),
        });
        let clock = Arc::new(ManualClock::new("2026-12-20T10:00:00Z".parse().unwrap()));
        let tools = Tools::new(
            runner.clone(),
            clock.clone(),
            PathBuf::from("/usr/local/bin/container"),
        );
        let id = InstanceId::new("apple-mac").unwrap();
        let inventory = Arc::new(crate::instance::Apple {
            id: id.clone(),
            tools: tools.clone(),
            reserved: BTreeSet::new(),
            image: None,
            cpus: None,
            max_memory_mib: None,
            user: Some("dev".into()),
            home: None,
            seeds_dir: None,
            asked: Mutex::new(BTreeMap::new()),
        });
        let exec = crate::guest::executor(id, tools.clone(), Some("dev".into()));
        let ft = AppleFileTransfer::new(exec, inventory, tools.clone());
        let op = OperationContext::unleased(
            OperationId::from_parts(clock.now(), 1),
            DaemonIdentity::alone(DaemonId::from_parts(clock.now(), 1)),
            CapabilityName::new("machine.transfer.v1").unwrap(),
            None,
        );

        // Simulate 20 MiB upload as 40 x 512 KiB chunks.
        let chunk = vec![b'a'; 512 * 1024];
        let full_sha = sha256_hex(&chunk);
        for i in 0..40u64 {
            let reply = block_on(ft.stage_write_range(
                &op,
                StageWriteRequest {
                    machine: "vm-1".into(),
                    stage_id: "stage-20m".into(),
                    path: "out/big.bin".into(),
                    offset: i * chunk.len() as u64,
                    data: chunk.clone(),
                },
            ))
            .unwrap();
            assert!(matches!(reply, FileTransferReply::Ok(_)));
        }
        assert_eq!(
            runner.ls_calls.load(Ordering::SeqCst),
            2,
            "40 chunks within TTL must issue only initial inventory + helper discovery ls calls"
        );
        assert_eq!(runner.ps_calls.load(Ordering::SeqCst), 1);
        assert_eq!(runner.exec_calls.load(Ordering::SeqCst), 40);

        // Commit always bypasses the cache for a fresh live generation check.
        let committed = block_on(ft.commit_staged_file(
            &op,
            CommitStagedRequest {
                machine: "vm-1".into(),
                stage_id: "stage-20m".into(),
                path: "out/big.bin".into(),
                expected_size: 40 * chunk.len() as u64,
                expected_sha256: full_sha,
                mode: 0o644,
            },
        ))
        .unwrap();
        assert!(matches!(committed, FileTransferReply::Ok(_)));
        assert_eq!(runner.ls_calls.load(Ordering::SeqCst), 3);

        // Stop invalidates both HelperCache and CachedTargetInventory -> next stage sees NotRunning.
        *runner.status.lock().unwrap() = "stopped".into();
        let _ = block_on(tools.stop("vm-1", None));
        let stopped_reply = block_on(ft.stage_write_range(
            &op,
            StageWriteRequest {
                machine: "vm-1".into(),
                stage_id: "stage-after-stop".into(),
                path: "out/big.bin".into(),
                offset: 0,
                data: b"x".to_vec(),
            },
        ))
        .unwrap();
        assert!(
            matches!(
                stopped_reply,
                FileTransferReply::NotRunning(MachineState::Stopped)
            ),
            "expected NotRunning after stop, got {stopped_reply:?}"
        );
    }
}
