//! Provider-neutral file transfer consumer trait (`FileTransfer`).
//!
//! Mirrors [`crate::WorkspaceFs`]: a provider kind with a native binary or archive channel
//! implements [`FileTransfer`], and [`crate::Instance::file_transfer`] falls back to
//! [`crate::ExecutorTransferFallback`] over [`crate::Executor`] for every other exec-capable
//! provider. Every call checks running state without starting a stopped machine, verifies
//! digests and byte counts, and refuses unsafe paths or symlink escapes with typed
//! `SW_TRANSFER_*` reasons.

use std::collections::VecDeque;
use std::task::Poll;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sw_kernel_types::EffectFuture;

use crate::error::{ProviderError, ProviderRefusal};
use crate::identity::{Action, MachineState};
use crate::traits::OperationContext;
use crate::transfer::{TransferCapabilities, reason as transfer_reason};

/// Maximum length of a single transfer stage identifier.
pub const MAX_STAGE_ID_LEN: usize = 64;

/// Maximum permitted raw chunk size in one `download_range` or `stage_write_range` call (4 MiB).
pub const MAX_TRANSFER_CHUNK_BYTES: u64 = 4 * 1024 * 1024;

/// What a [`FileTransfer`] call answered. A machine that is not running answers `NotRunning`
/// with its current state and never starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileTransferReply<T> {
    Ok(T),
    NotRunning(MachineState),
}

impl<T> FileTransferReply<T> {
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> FileTransferReply<U> {
        match self {
            FileTransferReply::Ok(value) => FileTransferReply::Ok(f(value)),
            FileTransferReply::NotRunning(state) => FileTransferReply::NotRunning(state),
        }
    }
}

/// Entry classification returned by [`FileTransfer::stat_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferEntryKind {
    Regular,
    Directory,
    Other,
}

/// Inspect one path inside a running machine before starting a transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferStatRequest {
    pub machine: String,
    pub path: String,
}

/// Metadata observed for one path inside a running machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferStatReply {
    pub exists: bool,
    pub kind: Option<TransferEntryKind>,
    pub size: u64,
    /// Lowercase hex SHA-256 digest when `exists && kind == Some(TransferEntryKind::Regular)`.
    pub sha256: Option<String>,
    /// Unix permission bits (`0o000..=0o777`) when available.
    pub mode: Option<u32>,
}

/// Read one bounded byte range from a regular file inside a running machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadRangeRequest {
    pub machine: String,
    pub path: String,
    pub offset: u64,
    pub length: u64,
}

/// One bounded range read from a regular file inside a running machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadRangeReply {
    pub data: Vec<u8>,
    pub offset: u64,
    pub total_size: u64,
    pub eof: bool,
    /// Lowercase hex SHA-256 of `data`.
    pub chunk_sha256: String,
}

/// Write one bounded byte range into a private staging file for `path`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageWriteRequest {
    pub machine: String,
    pub stage_id: String,
    pub path: String,
    pub offset: u64,
    pub data: Vec<u8>,
}

/// Receipt for one staged byte range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageWriteReply {
    pub bytes_written: u64,
    /// Lowercase hex SHA-256 of the written range.
    pub chunk_sha256: String,
}

/// Verify a staged file's exact size and whole-file SHA-256 and atomically publish it at `path`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitStagedRequest {
    pub machine: String,
    pub stage_id: String,
    pub path: String,
    pub expected_size: u64,
    /// Lowercase 64-hex SHA-256 digest (with or without a `sha256:` prefix).
    pub expected_sha256: String,
    /// Unix permission bits (`0o000..=0o777`).
    pub mode: u32,
}

/// Verified publication receipt returned by [`FileTransfer::commit_staged_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitStagedReply {
    pub size: u64,
    /// Lowercase 64-hex SHA-256 digest of the published file.
    pub sha256: String,
    pub mode: u32,
}

/// Discard a staged file without touching the live destination `path`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbortStagedRequest {
    pub machine: String,
    pub stage_id: String,
    pub path: String,
}

/// Stream one whole local file directly to a running machine without chunked base64 framing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadFileRequest {
    pub machine: String,
    pub stage_id: String,
    pub path: String,
    pub local_path: std::path::PathBuf,
    pub expected_size: u64,
    /// Lowercase 64-hex SHA-256 digest (with or without a `sha256:` prefix).
    pub expected_sha256: String,
    /// Unix permission bits (`0o000..=0o777`).
    pub mode: u32,
    pub stage_only: bool,
}

/// Stream one whole file from a running machine directly to a local path without chunked base64 framing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadFileRequest {
    pub machine: String,
    pub path: String,
    pub local_path: std::path::PathBuf,
    pub max_bytes: Option<u64>,
}

/// Verified receipt for a whole-file streaming download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadFileReply {
    pub size: u64,
    /// Lowercase 64-hex SHA-256 digest of the downloaded file.
    pub sha256: String,
    /// Unix permission bits (`0o000..=0o777`) when reported by the provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

/// A file transfer call's future.
pub type TransferFuture<'a, T> = EffectFuture<'a, Result<FileTransferReply<T>, ProviderError>>;

/// Provider-neutral verified file transfer operations in a running machine.
///
/// Implementations never start a stopped machine, never follow escaping symlinks, and never
/// publish a file whose byte count or SHA-256 digest differs from what the caller declared.
pub trait FileTransfer: Send + Sync {
    /// A snapshot of this adapter's transfer capabilities. A cold adapter can only
    /// report the baseline of its transport until the provider is configured.
    fn capabilities(&self) -> TransferCapabilities;

    /// Resolve the configured limits before planning a transfer or choosing a chunk.
    /// In-process adapters already know their limits, even for stopped guests.
    fn configured_capabilities(
        &self,
    ) -> EffectFuture<'_, Result<TransferCapabilities, ProviderError>> {
        Box::pin(std::future::ready(Ok(self.capabilities())))
    }

    fn stat_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransferStatRequest,
    ) -> TransferFuture<'a, TransferStatReply>;

    fn download_range<'a>(
        &'a self,
        op: &'a OperationContext,
        request: DownloadRangeRequest,
    ) -> TransferFuture<'a, DownloadRangeReply>;

    fn stage_write_range<'a>(
        &'a self,
        op: &'a OperationContext,
        request: StageWriteRequest,
    ) -> TransferFuture<'a, StageWriteReply>;

    fn commit_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CommitStagedRequest,
    ) -> TransferFuture<'a, CommitStagedReply>;

    fn abort_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: AbortStagedRequest,
    ) -> TransferFuture<'a, ()>;

    /// Stream one whole local file directly to the machine (optional fast path).
    /// Returns [`transfer_reason::SW_TRANSFER_UNSUPPORTED`] when the adapter only supports
    /// chunked range transfers.
    fn upload_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: UploadFileRequest,
    ) -> TransferFuture<'a, CommitStagedReply> {
        let _ = op;
        let machine = request.machine;
        Box::pin(async move {
            Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_UNSUPPORTED,
                "whole-file streaming upload is not supported by this transfer adapter",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into())
        })
    }

    /// Stream one whole remote file directly to a local path (optional fast path).
    /// Returns [`transfer_reason::SW_TRANSFER_UNSUPPORTED`] when the adapter only supports
    /// chunked range transfers.
    fn download_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: DownloadFileRequest,
    ) -> TransferFuture<'a, DownloadFileReply> {
        let _ = op;
        let machine = request.machine;
        Box::pin(async move {
            Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_UNSUPPORTED,
                "whole-file streaming download is not supported by this transfer adapter",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into())
        })
    }
}

/// Lowercase 64-character hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Normalises and validates a lowercase 64-hex SHA-256 digest (accepting optional `sha256:` prefix).
pub fn normalize_sha256_hex(raw: &str, machine: &str) -> Result<String, ProviderError> {
    let trimmed = raw.trim();
    let hex = trimmed.strip_prefix("sha256:").unwrap_or(trimmed);
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_INTEGRITY,
            format!("invalid SHA-256 digest {raw:?}"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into());
    }
    Ok(hex.to_ascii_lowercase())
}

/// Validates and normalises a transfer path.
///
/// Rejects empty strings, control characters, NUL bytes, `..` traversal segments, `~`,
/// backslashes, and Windows drive prefixes. Relative paths resolve under `$HOME`; clean
/// absolute POSIX paths (for example `/workspace/app/dist/out.bin`) are kept absolute.
pub fn validate_transfer_path(raw: &str, machine: &str) -> Result<String, ProviderError> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if trimmed.is_empty()
        || trimmed.chars().any(char::is_control)
        || trimmed.contains('\\')
        || trimmed.starts_with('~')
        || (bytes.len() >= 2 && bytes[1] == b':')
    {
        return Err(ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_PATH_UNSAFE,
            format!("unsafe transfer path {raw:?}"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into());
    }
    let is_abs = trimmed.starts_with('/');
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_PATH_UNSAFE,
                format!("transfer path {raw:?} must not contain '..'"),
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_PATH_UNSAFE,
            format!("transfer path {raw:?} must name a file"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into());
    }
    if is_abs {
        Ok(format!("/{}", parts.join("/")))
    } else {
        Ok(parts.join("/"))
    }
}

/// Validates a stage identifier (`[A-Za-z0-9_-]{1,64}`).
pub fn validate_stage_id<'a>(raw: &'a str, machine: &str) -> Result<&'a str, ProviderError> {
    if raw.is_empty()
        || raw.len() > MAX_STAGE_ID_LEN
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_PATH_UNSAFE,
            format!("invalid transfer stage identifier {raw:?}"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into());
    }
    Ok(raw)
}

/// Validates POSIX file permission bits (`0o000..=0o777`).
pub fn validate_transfer_mode(mode: u32, machine: &str) -> Result<u32, ProviderError> {
    if mode > 0o777 {
        return Err(ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_PATH_UNSAFE,
            format!("transfer permission mode {mode:#o} must stay within 0000..=0777"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into());
    }
    Ok(mode)
}

/// Streams a regular file from `transfer` in bounded chunks of at most `chunk_bytes`, feeding
/// each verified chunk to `on_chunk` and verifying the whole-file byte count and SHA-256 against
/// `stat_file` before returning.
pub async fn download_file_streaming<F>(
    transfer: &dyn FileTransfer,
    op: &OperationContext,
    machine: &str,
    path: &str,
    chunk_bytes: u64,
    mut on_chunk: F,
) -> Result<FileTransferReply<CommitStagedReply>, ProviderError>
where
    F: FnMut(&[u8]) -> Result<(), ProviderError>,
{
    let clean_path = validate_transfer_path(path, machine)?;
    let step = chunk_bytes.clamp(1, MAX_TRANSFER_CHUNK_BYTES);
    let stat = match transfer
        .stat_file(
            op,
            TransferStatRequest {
                machine: machine.to_owned(),
                path: clean_path.clone(),
            },
        )
        .await?
    {
        FileTransferReply::NotRunning(state) => return Ok(FileTransferReply::NotRunning(state)),
        FileTransferReply::Ok(s) => s,
    };
    if !stat.exists {
        return Err(ProviderRefusal::new(
            crate::error::reason::SW_PROVIDER_TARGET_ABSENT,
            format!("remote file {clean_path:?} does not exist"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into());
    }
    if stat.kind != Some(TransferEntryKind::Regular) {
        return Err(ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_PATH_UNSAFE,
            format!("remote path {clean_path:?} is not a regular file"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into());
    }
    let expected_sha = stat
        .sha256
        .as_deref()
        .map(|s| normalize_sha256_hex(s, machine))
        .transpose()?;
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let mut offset: u64 = 0;

    if stat.size > 0 {
        struct PrefetchSlot<'a> {
            want: u64,
            state: PrefetchState<'a>,
        }
        enum PrefetchState<'a> {
            Pending(TransferFuture<'a, DownloadRangeReply>),
            Ready(Result<FileTransferReply<DownloadRangeReply>, ProviderError>),
        }

        let mut parallel = if stat.size > step {
            usize::from(transfer.capabilities().max_parallel).clamp(1, 8)
        } else {
            1
        };
        let mut next_launch_offset: u64 = 0;
        let mut queue: VecDeque<PrefetchSlot<'_>> = VecDeque::with_capacity(parallel);

        while offset < stat.size {
            let slot = std::future::poll_fn(|cx| {
                while next_launch_offset < stat.size && queue.len() < parallel {
                    let want = (stat.size - next_launch_offset).min(step);
                    let fut = transfer.download_range(
                        op,
                        DownloadRangeRequest {
                            machine: machine.to_owned(),
                            path: clean_path.clone(),
                            offset: next_launch_offset,
                            length: want,
                        },
                    );
                    queue.push_back(PrefetchSlot {
                        want,
                        state: PrefetchState::Pending(fut),
                    });
                    next_launch_offset = next_launch_offset.saturating_add(want);
                }
                for item in &mut queue {
                    if let PrefetchState::Pending(fut) = &mut item.state
                        && let Poll::Ready(res) = fut.as_mut().poll(cx)
                    {
                        item.state = PrefetchState::Ready(res);
                    }
                }
                if matches!(
                    queue.front(),
                    Some(PrefetchSlot {
                        state: PrefetchState::Ready(_),
                        ..
                    })
                ) {
                    Poll::Ready(queue.pop_front())
                } else {
                    Poll::Pending
                }
            })
            .await;

            let Some(PrefetchSlot {
                want,
                state: PrefetchState::Ready(res),
            }) = slot
            else {
                break;
            };
            let reply = match res? {
                FileTransferReply::NotRunning(state) => {
                    return Ok(FileTransferReply::NotRunning(state));
                }
                FileTransferReply::Ok(r) => r,
            };
            if reply.total_size != stat.size {
                return Err(ProviderRefusal::new(
                    transfer_reason::SW_TRANSFER_SOURCE_CHANGED,
                    format!(
                        "remote file {clean_path:?} changed size during download ({} -> {})",
                        stat.size, reply.total_size
                    ),
                )
                .action(Action::EXEC)
                .resource(machine)
                .into());
            }
            if reply.offset != offset || reply.data.is_empty() || reply.data.len() as u64 > want {
                return Err(ProviderRefusal::new(
                    transfer_reason::SW_TRANSFER_INTEGRITY,
                    format!("unexpected chunk bounds at offset {offset} for {clean_path:?}"),
                )
                .action(Action::EXEC)
                .resource(machine)
                .into());
            }
            let got_chunk_sha = sha256_hex(&reply.data);
            if got_chunk_sha != reply.chunk_sha256 {
                return Err(ProviderRefusal::new(
                    transfer_reason::SW_TRANSFER_INTEGRITY,
                    format!("chunk SHA-256 mismatch at offset {offset} for {clean_path:?}"),
                )
                .action(Action::EXEC)
                .resource(machine)
                .into());
            }
            hasher.update(&reply.data);
            on_chunk(&reply.data)?;
            let got_len = reply.data.len() as u64;
            offset = offset.saturating_add(got_len);
            if got_len < want {
                // Short read: drop remaining prefetched ranges that assumed full chunks and
                // continue sequentially from the actual offset.
                queue.clear();
                parallel = 1;
                next_launch_offset = offset;
            }
        }
    }

    let final_digest = hasher.finalize();
    let mut final_hex = String::with_capacity(64);
    for byte in final_digest {
        use std::fmt::Write as _;
        let _ = write!(final_hex, "{byte:02x}");
    }
    if let Some(expected) = expected_sha
        && expected != final_hex
    {
        return Err(ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_SOURCE_CHANGED,
            format!(
                "remote file {clean_path:?} digest changed during download (expected {expected}, got {final_hex})"
            ),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into());
    }
    Ok(FileTransferReply::Ok(CommitStagedReply {
        size: stat.size,
        sha256: final_hex,
        mode: stat.mode.unwrap_or(0o600) & 0o777,
    }))
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::task::{Context, Waker};

    use sw_kernel_types::{CapabilityName, DaemonId, DaemonIdentity, OperationId, RestartCount};

    use super::*;

    fn test_op() -> OperationContext {
        OperationContext::new(
            sw_kernel_types::faults::attempt(
                OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1),
                RestartCount::ZERO,
                1,
            ),
            DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
            CapabilityName::new("machine.transfer.v1").expect("cap"),
            None,
        )
    }

    fn block_on<F: Future>(fut: F) -> F::Output {
        let mut fut = pin!(fut);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        loop {
            if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                return out;
            }
        }
    }

    #[derive(Debug, Default)]
    struct GateState {
        in_flight: usize,
        released: bool,
        max_seen: usize,
        wakers: Vec<Waker>,
    }

    #[derive(Debug)]
    struct ParallelDownloadMock {
        payload: Vec<u8>,
        max_parallel: u16,
        gate_target: usize,
        short_first_len: Option<usize>,
        gate: Arc<Mutex<GateState>>,
        dropped_after_short: Arc<AtomicUsize>,
        offsets_requested: Arc<Mutex<Vec<u64>>>,
    }

    impl ParallelDownloadMock {
        fn new(payload: Vec<u8>, max_parallel: u16, gate_target: usize) -> Self {
            Self {
                payload,
                max_parallel,
                gate_target,
                short_first_len: None,
                gate: Arc::new(Mutex::new(GateState::default())),
                dropped_after_short: Arc::new(AtomicUsize::new(0)),
                offsets_requested: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    struct DropCounter(Arc<AtomicUsize>, bool);

    impl Drop for DropCounter {
        fn drop(&mut self) {
            if self.1 {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }
    }

    struct GatedRangeFuture {
        gate: Arc<Mutex<GateState>>,
        gate_target: usize,
        entered: bool,
        ready: bool,
        reply: Option<DownloadRangeReply>,
        // Delay early offsets until later offsets finish to prove ordering.
        delay_polls: usize,
        drop_counter: DropCounter,
    }

    impl Future for GatedRangeFuture {
        type Output = Result<FileTransferReply<DownloadRangeReply>, ProviderError>;

        fn poll(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.get_mut();
            if this.gate_target > 1 {
                let mut g = this.gate.lock().unwrap_or_else(PoisonError::into_inner);
                if !this.entered {
                    this.entered = true;
                    g.in_flight += 1;
                    g.max_seen = g.max_seen.max(g.in_flight);
                    if g.in_flight >= this.gate_target {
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
                }
            }
            if this.delay_polls > 0 {
                this.delay_polls -= 1;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            this.ready = true;
            this.drop_counter.1 = false;
            if this.gate_target > 1 {
                let mut g = this.gate.lock().unwrap_or_else(PoisonError::into_inner);
                g.in_flight = g.in_flight.saturating_sub(1);
            }
            let reply = this.reply.take().expect("polled after ready");
            Poll::Ready(Ok(FileTransferReply::Ok(reply)))
        }
    }

    impl Drop for GatedRangeFuture {
        fn drop(&mut self) {
            if self.entered && !self.ready && self.gate_target > 1 {
                let mut g = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
                g.in_flight = g.in_flight.saturating_sub(1);
            }
        }
    }

    impl FileTransfer for ParallelDownloadMock {
        fn capabilities(&self) -> TransferCapabilities {
            TransferCapabilities::bounded_exec_baseline(self.max_parallel)
        }

        fn stat_file<'a>(
            &'a self,
            _op: &'a OperationContext,
            _request: TransferStatRequest,
        ) -> TransferFuture<'a, TransferStatReply> {
            let size = self.payload.len() as u64;
            let sha = sha256_hex(&self.payload);
            Box::pin(async move {
                Ok(FileTransferReply::Ok(TransferStatReply {
                    exists: true,
                    kind: Some(TransferEntryKind::Regular),
                    size,
                    sha256: Some(sha),
                    mode: Some(0o644),
                }))
            })
        }

        fn download_range<'a>(
            &'a self,
            _op: &'a OperationContext,
            request: DownloadRangeRequest,
        ) -> TransferFuture<'a, DownloadRangeReply> {
            let start = request.offset as usize;
            let mut len = request.length as usize;
            let is_short_victim = self.short_first_len.is_some() && matches!(request.offset, 4 | 8);
            if let Some(short) = self.short_first_len
                && request.offset == 0
            {
                len = len.min(short);
            }
            let end = start.saturating_add(len).min(self.payload.len());
            let data = self.payload[start..end].to_vec();
            let reply = DownloadRangeReply {
                chunk_sha256: sha256_hex(&data),
                eof: end == self.payload.len(),
                total_size: self.payload.len() as u64,
                offset: request.offset,
                data,
            };
            self.offsets_requested
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(request.offset);
            let delay_polls = if request.offset == 0 && self.short_first_len.is_none() {
                3
            } else if is_short_victim {
                5
            } else {
                0
            };
            let gate_target =
                if self.short_first_len.is_some() && !matches!(request.offset, 0 | 4 | 8) {
                    1
                } else {
                    self.gate_target
                };
            Box::pin(GatedRangeFuture {
                gate: Arc::clone(&self.gate),
                gate_target,
                entered: false,
                ready: false,
                reply: Some(reply),
                delay_polls,
                drop_counter: DropCounter(Arc::clone(&self.dropped_after_short), is_short_victim),
            })
        }

        fn stage_write_range<'a>(
            &'a self,
            _op: &'a OperationContext,
            _request: StageWriteRequest,
        ) -> TransferFuture<'a, StageWriteReply> {
            Box::pin(async { unreachable!() })
        }

        fn commit_staged_file<'a>(
            &'a self,
            _op: &'a OperationContext,
            _request: CommitStagedRequest,
        ) -> TransferFuture<'a, CommitStagedReply> {
            Box::pin(async { unreachable!() })
        }

        fn abort_staged_file<'a>(
            &'a self,
            _op: &'a OperationContext,
            _request: AbortStagedRequest,
        ) -> TransferFuture<'a, ()> {
            Box::pin(async { unreachable!() })
        }
    }

    #[test]
    fn download_file_streaming_pipelines_in_parallel_and_emits_in_exact_order() {
        let payload: Vec<u8> = (0..22u8).collect();
        let mock = ParallelDownloadMock::new(payload.clone(), 3, 3);
        let op = test_op();
        let mut received = Vec::new();
        let mut chunk_sizes = Vec::new();
        let reply = block_on(download_file_streaming(
            &mock,
            &op,
            "vm-1",
            "dist/data.bin",
            4,
            |chunk| {
                chunk_sizes.push(chunk.len());
                received.extend_from_slice(chunk);
                Ok(())
            },
        ))
        .expect("download succeeds");
        let FileTransferReply::Ok(committed) = reply else {
            panic!("expected Ok reply");
        };
        assert_eq!(committed.size, payload.len() as u64);
        assert_eq!(committed.sha256, sha256_hex(&payload));
        assert_eq!(received, payload);
        assert_eq!(chunk_sizes, vec![4, 4, 4, 4, 4, 2]);
        let max_seen = mock
            .gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .max_seen;
        assert_eq!(max_seen, 3, "must pipeline exactly up to max_parallel=3");
    }

    #[test]
    fn download_file_streaming_drops_prefetched_chunks_on_short_read_and_continues_sequentially() {
        let payload: Vec<u8> = (0..14u8).collect();
        let mut mock = ParallelDownloadMock::new(payload.clone(), 3, 3);
        mock.short_first_len = Some(2);
        let op = test_op();
        let mut received = Vec::new();
        let mut chunk_sizes = Vec::new();
        let reply = block_on(download_file_streaming(
            &mock,
            &op,
            "vm-1",
            "dist/short.bin",
            4,
            |chunk| {
                chunk_sizes.push(chunk.len());
                received.extend_from_slice(chunk);
                Ok(())
            },
        ))
        .expect("short-read download succeeds");
        let FileTransferReply::Ok(committed) = reply else {
            panic!("expected Ok reply");
        };
        assert_eq!(committed.size, payload.len() as u64);
        assert_eq!(committed.sha256, sha256_hex(&payload));
        assert_eq!(received, payload);
        assert_eq!(chunk_sizes, vec![2, 4, 4, 4]);
        let offsets = mock
            .offsets_requested
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        assert_eq!(offsets, vec![0, 4, 8, 2, 6, 10]);
        assert_eq!(mock.dropped_after_short.load(Ordering::Acquire), 2);
    }
}
