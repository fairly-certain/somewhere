//! Native [`FileTransfer`] adapter for Firecracker microVMs.
//!
//! Uses `/usr/local/bin/somewhere internal send-file <path>` over the guest-control binary
//! stream when pulling whole home-relative regular files within one chunk, avoiding base64
//! overhead, and falls back to [`ExecutorTransferFallback`] over the same vsock executor for
//! ranged reads, large files, staging, or guests without the companion command.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sw_compute::{
    AbortStagedRequest, CommitStagedReply, CommitStagedRequest, DownloadRangeReply,
    DownloadRangeRequest, Executor, ExecutorTransferFallback, FileTransfer, FileTransferReply,
    MAX_TRANSFER_CHUNK_BYTES, NetworkScope, OperationContext, ProviderError, StageWriteReply,
    StageWriteRequest, TransferCapabilities, TransferEntryKind, TransferFuture, TransferStatReply,
    TransferStatRequest, WorkspaceFsReply, normalize_sha256_hex, sha256_hex, transfer,
    validate_stage_id, validate_transfer_mode, validate_transfer_path,
};
use sw_guest_protocol::wire::{
    MAX_GUEST_TRANSFER_CHUNK, TransferAbortReq, TransferCommitReq, TransferStatReq,
};

use crate::guest_cas::map_guest_problem;
use crate::instance::Firecracker;
use crate::pool::BootKey;
use crate::send_file::{SendFileOutcome, try_native_send_file};
use crate::workspace_fs::{FirecrackerFs, Outcome};

const V2_TRANSFER_TIMEOUT: Duration = Duration::from_secs(120);

/// Native Firecracker [`FileTransfer`] implementation.
pub(crate) struct FirecrackerFileTransfer {
    executor: Arc<dyn Executor>,
    fs: Option<Arc<FirecrackerFs>>,
    fallback: ExecutorTransferFallback,
    /// Machines whose current boot generation was observed without `somewhere internal send-file`,
    /// avoiding repeated companion probes on non-v2 fallback downloads.
    send_file_absent: Mutex<HashMap<String, BootKey>>,
}

impl std::fmt::Debug for FirecrackerFileTransfer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirecrackerFileTransfer")
            .finish_non_exhaustive()
    }
}

fn finalize_transfer_read_reply(
    reply: FileTransferReply<sw_guest_protocol::wire::TransferReadBytes>,
) -> Result<FileTransferReply<DownloadRangeReply>, ProviderError> {
    match reply {
        FileTransferReply::NotRunning(s) => Ok(FileTransferReply::NotRunning(s)),
        FileTransferReply::Ok(r) => {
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

impl FirecrackerFileTransfer {
    pub(crate) fn new(provider: Arc<Firecracker>, fs: Arc<FirecrackerFs>) -> Self {
        let executor: Arc<dyn Executor> = provider.clone();
        let inventory: Arc<dyn sw_compute::Inventory> = provider;
        let fallback = ExecutorTransferFallback::new(executor.clone()).with_inventory(inventory);
        Self {
            executor,
            fs: Some(fs),
            fallback,
            send_file_absent: Mutex::new(HashMap::new()),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_executor(executor: Arc<dyn Executor>) -> Self {
        let fallback = ExecutorTransferFallback::new(executor.clone());
        Self {
            executor,
            fs: None,
            fallback,
            send_file_absent: Mutex::new(HashMap::new()),
        }
    }

    fn current_boot_key(&self, machine: &str) -> Option<BootKey> {
        self.fs.as_ref()?.last_boot_key(machine)
    }

    fn is_send_file_absent(&self, machine: &str) -> bool {
        let Some(current) = self.current_boot_key(machine) else {
            return false;
        };
        let mut absent = self
            .send_file_absent
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match absent.get(machine) {
            Some(cached) if *cached == current => true,
            Some(_) => {
                absent.remove(machine);
                false
            }
            None => false,
        }
    }

    fn mark_send_file_absent(&self, machine: &str) {
        if let Some(current) = self.current_boot_key(machine) {
            self.send_file_absent
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(machine.to_owned(), current);
        }
    }

    async fn stage_write_fallback(
        &self,
        op: &OperationContext,
        request: StageWriteRequest,
    ) -> Result<FileTransferReply<StageWriteReply>, ProviderError> {
        let fb_max = self.fallback.capabilities().max_request_bytes as usize;
        // Fast path for normal/empty chunks and fail-closed rejection for oversized (>2 MiB) chunks.
        if fb_max == 0
            || request.data.len() <= fb_max
            || request.data.len() > MAX_GUEST_TRANSFER_CHUNK
        {
            return self.fallback.stage_write_range(op, request).await;
        }
        let total_len = request.data.len() as u64;
        let full_sha256 = sha256_hex(&request.data);
        let mut sub_offset = request.offset;
        for chunk in request.data.chunks(fb_max) {
            let sub = StageWriteRequest {
                machine: request.machine.clone(),
                stage_id: request.stage_id.clone(),
                path: request.path.clone(),
                offset: sub_offset,
                data: chunk.to_vec(),
            };
            match self.fallback.stage_write_range(op, sub).await? {
                FileTransferReply::NotRunning(state) => {
                    return Ok(FileTransferReply::NotRunning(state));
                }
                FileTransferReply::Ok(_) => {
                    sub_offset = sub_offset.saturating_add(chunk.len() as u64);
                }
            }
        }
        Ok(FileTransferReply::Ok(StageWriteReply {
            bytes_written: total_len,
            chunk_sha256: full_sha256,
        }))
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
}

impl FileTransfer for FirecrackerFileTransfer {
    fn capabilities(&self) -> TransferCapabilities {
        let fb = self.fallback.capabilities();
        // When `sw-guestd` v2 is attached, advertise its exact 2 MiB binary frame bound for both
        // uploads and downloads so callers never hit the 4 MiB > 2 MiB fallback cliff or stay
        // capped at the 512 KiB executor fallback chunk size. Non-v2 fallback guests transparently
        // split 2 MiB staged writes into `fb.max_request_bytes` sub-chunks.
        let max_guest_chunk = MAX_GUEST_TRANSFER_CHUNK as u64;
        let (max_request_bytes, max_response_bytes) = if self.fs.is_some() {
            (max_guest_chunk, max_guest_chunk)
        } else {
            (fb.max_request_bytes, MAX_TRANSFER_CHUNK_BYTES)
        };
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
            max_request_bytes,
            max_response_bytes,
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
            let v2_want = request.length.min(MAX_GUEST_TRANSFER_CHUNK as u64);
            if v2_want > 0 {
                let (root, rel, is_abs) = Self::split_v2_target(&clean);
                let offset = request.offset;
                if let Some(reply) = self
                    .call_v2_fn(
                        &request.machine,
                        is_abs,
                        "transfer.read",
                        true,
                        move |client, wait| {
                            client.transfer_read(&root, &rel, offset, v2_want, Some(wait))
                        },
                    )
                    .await?
                {
                    return finalize_transfer_read_reply(reply);
                }
            }
            let want = request.length.min(MAX_TRANSFER_CHUNK_BYTES);
            if request.offset == 0 && want > 0 && !self.is_send_file_absent(&request.machine) {
                match try_native_send_file(
                    self.executor.as_ref(),
                    op,
                    &request.machine,
                    &clean,
                    want,
                )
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
                    FileTransferReply::Ok(SendFileOutcome::Unavailable) => {
                        self.mark_send_file_absent(&request.machine);
                    }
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
                return self.stage_write_fallback(op, request).await;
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
    use sw_compute::{ExecChunk, RunReply, RunRequest};

    use super::*;
    use crate::send_file::COMPANION_BIN;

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

    fn test_op() -> OperationContext {
        use sw_kernel_types::{
            CapabilityName, DaemonId, DaemonIdentity, OperationId, RestartCount,
        };
        OperationContext::new(
            sw_kernel_types::faults::attempt(
                OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1),
                RestartCount::ZERO,
                1,
            ),
            DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
            CapabilityName::new("compute.run.v1").expect("cap"),
            None,
        )
    }

    fn poll_blocking<F: std::future::Future>(future: F) -> F::Output {
        use std::sync::Condvar;
        use std::task::{Context, Poll, Wake, Waker};

        struct Notify {
            woken: Mutex<bool>,
            cv: Condvar,
        }
        impl Wake for Notify {
            fn wake(self: Arc<Self>) {
                *self.woken.lock().unwrap_or_else(PoisonError::into_inner) = true;
                self.cv.notify_all();
            }
        }
        let notify = Arc::new(Notify {
            woken: Mutex::new(false),
            cv: Condvar::new(),
        });
        let waker = Waker::from(Arc::clone(&notify));
        let mut cx = Context::from_waker(&waker);
        let mut future = std::pin::pin!(future);
        loop {
            match future.as_mut().poll(&mut cx) {
                Poll::Ready(out) => return out,
                Poll::Pending => {
                    let guard = notify.woken.lock().unwrap_or_else(PoisonError::into_inner);
                    let mut guard = notify
                        .cv
                        .wait_while(guard, |w| !*w)
                        .unwrap_or_else(PoisonError::into_inner);
                    *guard = false;
                }
            }
        }
    }

    #[derive(Debug)]
    struct BootSwitchingRuntime {
        boot: Mutex<String>,
    }

    impl sw_compute::UnixHttp for BootSwitchingRuntime {
        fn request(
            &self,
            request: sw_compute::HttpRequest,
        ) -> sw_kernel_types::EffectFuture<
            '_,
            Result<sw_compute::HttpResponse, sw_compute::ProcessError>,
        > {
            let boot = self
                .boot
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            let body = match (request.method.as_str(), request.path.as_str()) {
                ("GET", "/v1/status") => serde_json::json!({
                    "protocol": 1,
                    "registry_schema": 72,
                    "capabilities": crate::wire::NEEDED,
                }),
                ("GET", path) if path.starts_with("/v1/observations") => serde_json::json!({
                    "started_at": "2026-11-26T09:00:00Z",
                    "completed_at": "2026-11-26T09:00:00Z",
                    "machines": [{
                        "machine": {
                            "id": "face0000000000000000000000000079",
                            "created_at": "2026-11-07T09:00:00Z",
                            "architecture": "amd64",
                            "guest_user": "dev",
                            "spec": {"name": "vm-v2"}
                        },
                        "state": "running",
                        "desired": "running",
                        "attempt_id": boot
                    }]
                }),
                (method, path) => {
                    let message = format!("unexpected {method} {path}");
                    return Box::pin(async move {
                        Err(sw_compute::ProcessError::Io {
                            program: "boot-switching".into(),
                            message,
                        })
                    });
                }
            };
            Box::pin(async move {
                Ok(sw_compute::HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: body.to_string().into_bytes(),
                })
            })
        }
    }

    struct V2TransferDial {
        read_lengths: Arc<Mutex<Vec<u64>>>,
        write_sizes: Arc<Mutex<Vec<usize>>>,
        guests: Mutex<Vec<std::thread::JoinHandle<()>>>,
    }

    impl crate::pool::Dial for Arc<V2TransferDial> {
        fn dial(
            &self,
            _key: &BootKey,
            user: &str,
            _timeout: Duration,
        ) -> Result<sw_guest_protocol::mux::MuxClient, crate::pool::DialError> {
            use std::io::Write as _;
            use std::net::Shutdown;
            use std::os::unix::net::UnixStream;
            use sw_guest_protocol::frame;
            use sw_guest_protocol::mux::MuxClient;
            use sw_guest_protocol::v2::{self, Assembler, CALL_BIN, RESULT, RESULT_BIN};
            use sw_guest_protocol::wire::{TransferReadBinMeta, TransferStageWriteResp, Wire as _};

            let (host, guest) = UnixStream::pair().map_err(|e| {
                crate::pool::DialError::Pool(crate::pool::PoolError::Transport(e.to_string()))
            })?;
            let mut reader = guest.try_clone().map_err(|e| {
                crate::pool::DialError::Pool(crate::pool::PoolError::Transport(e.to_string()))
            })?;
            let mut writer = guest;
            let read_lengths = Arc::clone(&self.read_lengths);
            let write_sizes = Arc::clone(&self.write_sizes);
            self.guests
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(std::thread::spawn(move || {
                    let Ok((frame::REQUEST, _)) = frame::read_frame(&mut reader) else {
                        return;
                    };
                    let ready = v2::encode_ready("test", b"boot", v2::CAPABILITIES);
                    if frame::write_frame(&mut writer, frame::READY, &ready).is_err()
                        || writer.flush().is_err()
                    {
                        return;
                    }
                    let mut assembler = Assembler::new();
                    while let Ok((header, data)) = v2::read_frame(&mut reader) {
                        let Ok(Some((stream, kind, body))) = assembler.push(header, data) else {
                            continue;
                        };
                        if kind != CALL_BIN {
                            return;
                        }
                        let Ok((meta_bytes, raw)) = v2::split_binary_envelope(&body) else {
                            return;
                        };
                        let Ok(call) = v2::decode_call(meta_bytes) else {
                            return;
                        };
                        match call.method.as_str() {
                            "transfer.read" => {
                                let Ok(req) =
                                    sw_guest_protocol::wire::TransferReadReq::decode(call.params)
                                else {
                                    return;
                                };
                                read_lengths
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .push(req.length);
                                assert!(
                                    req.length as usize <= MAX_GUEST_TRANSFER_CHUNK,
                                    "v2 guest rejects transfer.read > MAX_GUEST_TRANSFER_CHUNK"
                                );
                                let payload = vec![0xab; req.length as usize];
                                let meta = TransferReadBinMeta {
                                    offset: req.offset,
                                    total_size: (MAX_GUEST_TRANSFER_CHUNK * 2) as u64,
                                    eof: false,
                                    chunk_sha256: sha256_hex(&payload),
                                };
                                let Ok(env) = v2::encode_binary_envelope(&meta.encode(), &payload)
                                else {
                                    return;
                                };
                                if v2::write_message(&mut writer, stream, RESULT_BIN, &env).is_err()
                                    || writer.flush().is_err()
                                {
                                    return;
                                }
                            }
                            "transfer.stage_write" => {
                                write_sizes
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .push(raw.len());
                                assert!(
                                    raw.len() <= MAX_GUEST_TRANSFER_CHUNK,
                                    "v2 guest rejects transfer.stage_write > MAX_GUEST_TRANSFER_CHUNK"
                                );
                                let reply = TransferStageWriteResp {
                                    bytes_written: raw.len() as u64,
                                    chunk_sha256: sha256_hex(raw),
                                }
                                .encode();
                                if v2::write_message(&mut writer, stream, RESULT, &reply).is_err()
                                    || writer.flush().is_err()
                                {
                                    return;
                                }
                            }
                            _ => return,
                        }
                    }
                }));
            let mut h_reader = host.try_clone().map_err(|e| {
                crate::pool::DialError::Pool(crate::pool::PoolError::Transport(e.to_string()))
            })?;
            let mut h_writer = host.try_clone().map_err(|e| {
                crate::pool::DialError::Pool(crate::pool::PoolError::Transport(e.to_string()))
            })?;
            let ready = MuxClient::handshake(
                &mut h_reader,
                &mut h_writer,
                &MuxClient::session_request(user, ""),
            )
            .map_err(|e| {
                crate::pool::DialError::Pool(crate::pool::PoolError::Transport(e.to_string()))
            })?;
            MuxClient::from_parts(
                h_reader,
                h_writer,
                ready,
                Some(Box::new(move || {
                    let _ = host.shutdown(Shutdown::Both);
                })),
            )
            .map_err(|e| {
                crate::pool::DialError::Pool(crate::pool::PoolError::Transport(e.to_string()))
            })
        }
    }

    fn make_provider(
        http: Arc<dyn sw_compute::UnixHttp>,
        dial: Box<dyn crate::pool::Dial>,
        clock: Arc<sw_compute::ManualClock>,
    ) -> (
        Arc<Firecracker>,
        Arc<FirecrackerFs>,
        Arc<crate::pool::MuxPool>,
    ) {
        use std::collections::BTreeSet;
        use std::path::PathBuf;
        use std::sync::atomic::AtomicBool;
        use sw_compute::{ExecutorFsFallback, InstanceId};

        let pool = Arc::new(crate::pool::MuxPool::new(dial, clock.clone()));
        let provider = Arc::new(Firecracker {
            id: InstanceId::new("fc-test").expect("id"),
            runtime: crate::client::Runtime::new(http, PathBuf::from("/fake.sock"), clock.clone()),
            clock: clock.clone(),
            configured: BTreeSet::new(),
            guest: crate::guest::GuestChannel {
                socket: PathBuf::from("/fake.sock"),
            },
            generation: Mutex::new(None),
            runtime_known: AtomicBool::new(false),
            exec_ids: Mutex::new(HashMap::new()),
            guest_versions: Mutex::new(HashMap::new()),
            cached_clones: crate::clones_cache::ClonesCache::new(),
            machine_metadata: Mutex::new(HashMap::new()),
            metadata_path: None,
            metadata_persist: None,
            workspace: Arc::clone(&pool),
        });
        let fs = Arc::new(FirecrackerFs::new(
            provider.clone(),
            ExecutorFsFallback::new(provider.clone()).with_clock(clock),
        ));
        (provider, fs, pool)
    }

    #[test]
    fn v2_guest_uses_binary_transfer_read_and_2mib_stage_write_without_fallback() {
        let clock = Arc::new(sw_compute::ManualClock::new(
            "2026-11-26T09:00:00Z".parse().expect("ts"),
        ));
        let runtime_http: Arc<dyn sw_compute::UnixHttp> = Arc::new(BootSwitchingRuntime {
            boot: Mutex::new("attempt-1".into()),
        });
        let read_lengths = Arc::new(Mutex::new(Vec::new()));
        let write_sizes = Arc::new(Mutex::new(Vec::new()));
        let dial = Arc::new(V2TransferDial {
            read_lengths: Arc::clone(&read_lengths),
            write_sizes: Arc::clone(&write_sizes),
            guests: Mutex::new(Vec::new()),
        });
        let (provider, fs, pool) = make_provider(runtime_http, Box::new(Arc::clone(&dial)), clock);
        let ft = FirecrackerFileTransfer::new(provider, fs);
        let caps = ft.capabilities();
        assert_eq!(caps.max_request_bytes, MAX_GUEST_TRANSFER_CHUNK as u64);
        assert_eq!(caps.max_response_bytes, MAX_GUEST_TRANSFER_CHUNK as u64);

        let op = test_op();
        // Download exactly caps.max_response_bytes (2 MiB) -> hits v2 transfer.read directly.
        let dl = poll_blocking(ft.download_range(
            &op,
            DownloadRangeRequest {
                machine: "vm-v2".into(),
                path: "artifact.bin".into(),
                offset: 0,
                length: caps.max_response_bytes,
            },
        ))
        .expect("v2 download succeeds");
        let FileTransferReply::Ok(dl) = dl else {
            panic!("expected Ok download reply");
        };
        assert_eq!(dl.data.len(), MAX_GUEST_TRANSFER_CHUNK);
        assert!(!dl.eof);

        // Requesting 4 MiB clamps to 2 MiB and still uses v2 transfer.read instead of falling back.
        let dl_clamped = poll_blocking(ft.download_range(
            &op,
            DownloadRangeRequest {
                machine: "vm-v2".into(),
                path: "artifact.bin".into(),
                offset: MAX_GUEST_TRANSFER_CHUNK as u64,
                length: MAX_TRANSFER_CHUNK_BYTES,
            },
        ))
        .expect("clamped v2 download succeeds");
        let FileTransferReply::Ok(dl_clamped) = dl_clamped else {
            panic!("expected Ok clamped download reply");
        };
        assert_eq!(dl_clamped.data.len(), MAX_GUEST_TRANSFER_CHUNK);
        assert_eq!(
            *read_lengths.lock().unwrap_or_else(PoisonError::into_inner),
            vec![
                MAX_GUEST_TRANSFER_CHUNK as u64,
                MAX_GUEST_TRANSFER_CHUNK as u64
            ]
        );

        // Uploading a full 2 MiB chunk hits v2 transfer.stage_write directly.
        let upload_data = vec![0xcd; MAX_GUEST_TRANSFER_CHUNK];
        let expected_sha = sha256_hex(&upload_data);
        let st = poll_blocking(ft.stage_write_range(
            &op,
            StageWriteRequest {
                machine: "vm-v2".into(),
                stage_id: "stage-v2-2mib".into(),
                path: "upload.bin".into(),
                offset: 0,
                data: upload_data,
            },
        ))
        .expect("v2 2 MiB stage_write succeeds");
        let FileTransferReply::Ok(st) = st else {
            panic!("expected Ok stage_write reply");
        };
        assert_eq!(st.bytes_written, MAX_GUEST_TRANSFER_CHUNK as u64);
        assert_eq!(st.chunk_sha256, expected_sha);
        assert_eq!(
            *write_sizes.lock().unwrap_or_else(PoisonError::into_inner),
            vec![MAX_GUEST_TRANSFER_CHUNK]
        );

        drop(ft);
        drop(pool);
        for h in std::mem::take(&mut *dial.guests.lock().unwrap_or_else(PoisonError::into_inner)) {
            let _ = h.join();
        }
    }

    #[test]
    fn v1_fallback_splits_2mib_stage_write_and_caches_send_file_absence_per_boot() {
        use sw_compute::{ExecSession, LookupContext};
        use sw_kernel_types::{Disposition, EffectFuture};

        struct V1Dial;
        impl crate::pool::Dial for V1Dial {
            fn dial(
                &self,
                _key: &BootKey,
                _user: &str,
                _timeout: Duration,
            ) -> Result<sw_guest_protocol::mux::MuxClient, crate::pool::DialError> {
                Err(crate::pool::DialError::V1Only)
            }
        }

        struct RecordingFallbackExec {
            send_file_probes: Mutex<usize>,
            staged_chunks: Mutex<Vec<(u64, usize)>>,
        }

        impl Executor for RecordingFallbackExec {
            fn run<'a>(
                &'a self,
                _op: &'a OperationContext,
                request: RunRequest,
            ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
                let is_send_file = request.argv.iter().any(|a| a.contains("send-file"));
                let is_stage_write =
                    request.argv.len() == 9 && request.argv.iter().any(|a| a.contains("O_EXCL"));
                let (stdout, stderr, exit) = if is_send_file {
                    *self
                        .send_file_probes
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) += 1;
                    (
                        b"Usage:\n\nFlags:\n  -h, --help   help for internal\n".to_vec(),
                        Vec::new(),
                        0,
                    )
                } else if is_stage_write {
                    // argv = ["sh", "-c", script, "sw-transfer", operand, tag, offset, len, sha]
                    let off: u64 = request.argv[6].parse().expect("offset");
                    let len: usize = request.argv[7].parse().expect("len");
                    let sha = request.argv[8].clone();
                    self.staged_chunks
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push((off, len));
                    (format!("{len}\t{sha}\n").into_bytes(), Vec::new(), 0)
                } else {
                    // Fallback dd+base64 download reply: total size 4, payload "test"
                    (b"4\ndGVzdA==\n".to_vec(), Vec::new(), 0)
                };
                Box::pin(async move {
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
                    if !stdout.is_empty() {
                        q.push_back(Ok(ExecChunk::Stdout(stdout)));
                    }
                    if !stderr.is_empty() {
                        q.push_back(Ok(ExecChunk::Stderr(stderr)));
                    }
                    q.push_back(Ok(ExecChunk::Exit(exit)));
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

        let clock = Arc::new(sw_compute::ManualClock::new(
            "2026-11-26T09:00:00Z".parse().expect("ts"),
        ));
        let boot = Arc::new(BootSwitchingRuntime {
            boot: Mutex::new("attempt-1".into()),
        });
        let (_, fs, _) = make_provider(boot.clone(), Box::new(V1Dial), clock);
        let exec = Arc::new(RecordingFallbackExec {
            send_file_probes: Mutex::new(0),
            staged_chunks: Mutex::new(Vec::new()),
        });
        let ft = FirecrackerFileTransfer {
            executor: exec.clone(),
            fs: Some(fs),
            fallback: ExecutorTransferFallback::new(exec.clone()),
            send_file_absent: Mutex::new(HashMap::new()),
        };
        let op = test_op();

        // 1. 2 MiB staged write transparently slices into four 512 KiB fallback sub-chunks.
        let payload = vec![0x42; MAX_GUEST_TRANSFER_CHUNK];
        let want_sha = sha256_hex(&payload);
        let st = poll_blocking(ft.stage_write_range(
            &op,
            StageWriteRequest {
                machine: "vm-v2".into(),
                stage_id: "stage-v1-split".into(),
                path: "upload.bin".into(),
                offset: 0,
                data: payload,
            },
        ))
        .expect("v1 split stage_write succeeds");
        let FileTransferReply::Ok(st) = st else {
            panic!("expected Ok stage_write");
        };
        assert_eq!(st.bytes_written, MAX_GUEST_TRANSFER_CHUNK as u64);
        assert_eq!(st.chunk_sha256, want_sha);
        let chunk = 512 * 1024;
        assert_eq!(
            *exec
                .staged_chunks
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            vec![
                (0, chunk),
                (chunk as u64, chunk),
                ((chunk * 2) as u64, chunk),
                ((chunk * 3) as u64, chunk)
            ]
        );

        // 2. Legacy send-file help output is cached per BootKey: first download probes once,
        //    second download on the same boot skips probing, and a new boot re-probes.
        let dl1 = poll_blocking(ft.download_range(
            &op,
            DownloadRangeRequest {
                machine: "vm-v2".into(),
                path: "a.txt".into(),
                offset: 0,
                length: 4096,
            },
        ))
        .expect("first v1 download");
        assert!(matches!(dl1, FileTransferReply::Ok(r) if r.data == b"test"));
        assert_eq!(
            *exec
                .send_file_probes
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            1
        );

        let dl2 = poll_blocking(ft.download_range(
            &op,
            DownloadRangeRequest {
                machine: "vm-v2".into(),
                path: "a.txt".into(),
                offset: 0,
                length: 4096,
            },
        ))
        .expect("second v1 download");
        assert!(matches!(dl2, FileTransferReply::Ok(r) if r.data == b"test"));
        assert_eq!(
            *exec
                .send_file_probes
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            1,
            "send-file absence must stay cached for the same boot"
        );

        *boot.boot.lock().unwrap_or_else(PoisonError::into_inner) = "attempt-2".into();
        let dl3 = poll_blocking(ft.download_range(
            &op,
            DownloadRangeRequest {
                machine: "vm-v2".into(),
                path: "a.txt".into(),
                offset: 0,
                length: 4096,
            },
        ))
        .expect("post-reboot v1 download");
        assert!(matches!(dl3, FileTransferReply::Ok(r) if r.data == b"test"));
        assert_eq!(
            *exec
                .send_file_probes
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            2,
            "a new boot generation must re-probe send-file"
        );
    }
}
