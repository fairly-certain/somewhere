//! Composition-root bridge between `machine.exec.v1` interactive [`ExecSession`]s and
//! `forge-transport`'s `/v1/terminal/{operation}` channel (Phase P4 of
//! `provisioning-on-verbs.md`).

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use sw_compute::{ExecChunk, ExecControl, ExecSession, ProviderError, RunOutput, TerminalSize};
use sw_contract as wire;
use sw_family_machines::TerminalSink;
use sw_kernel::{Code, EffectFuture, OperationId, Reason, Refusal};
use sw_transport::{TerminalHost, TerminalStream};
use tokio::sync::Notify;

const MAX_BUFFERED_BYTES: usize = 2 << 20;
/// Most output of one stream kept for its command's result.
const OUTPUT_CAP: usize = 16 << 20;
/// Output of one stream that is always kept, whatever other commands print.
const OWN_OUTPUT: usize = 1 << 20;
/// Most output kept past [`OWN_OUTPUT`] over every command at once. A cloud instance runs 64
/// commands together, and with both streams full they would hold 2 GiB. What finds no room is
/// left out of the result, which says so; the attached client has read it by then.
const SHARED_OUTPUT: usize = 512 << 20;

const TERMINAL_NOT_FOUND: Reason = Reason::new("SW_TERMINAL_NOT_FOUND");
const TERMINAL_INVALID_INPUT: Reason = Reason::new("SW_TERMINAL_INVALID_INPUT");
const TERMINAL_WRITE_FAILED: Reason = Reason::new("SW_TERMINAL_WRITE_FAILED");

enum StoredFrame {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Exit(i64),
    Error(Box<wire::ErrorDetail>),
}

impl StoredFrame {
    fn is_output(&self) -> bool {
        matches!(self, Self::Stdout(_) | Self::Stderr(_))
    }

    /// Exact base64-encoded byte length without allocating or running the encoder.
    fn buffered_bytes(&self) -> usize {
        match self {
            Self::Stdout(bytes) | Self::Stderr(bytes) => bytes.len().div_ceil(3).saturating_mul(4),
            Self::Exit(_) | Self::Error(_) => 0,
        }
    }

    fn into_wire(self) -> wire::TerminalFrame {
        match self {
            Self::Stdout(bytes) => wire::TerminalFrame {
                kind: wire::TerminalFrameKind::Stdout,
                data_base64: Some(BASE64.encode(&bytes)),
                status: None,
                error: None,
            },
            Self::Stderr(bytes) => wire::TerminalFrame {
                kind: wire::TerminalFrameKind::Stderr,
                data_base64: Some(BASE64.encode(&bytes)),
                status: None,
                error: None,
            },
            Self::Exit(status) => wire::TerminalFrame {
                kind: wire::TerminalFrameKind::Exit,
                data_base64: None,
                status: Some(status),
                error: None,
            },
            Self::Error(error) => wire::TerminalFrame {
                kind: wire::TerminalFrameKind::Error,
                data_base64: None,
                status: None,
                error: Some(*error),
            },
        }
    }
}

#[derive(Default)]
struct FrameBuffer {
    frames: VecDeque<StoredFrame>,
    bytes: usize,
    closed: bool,
}

impl FrameBuffer {
    fn push(&mut self, frame: StoredFrame) {
        let approx_bytes = frame.buffered_bytes();
        while self.bytes.saturating_add(approx_bytes) > MAX_BUFFERED_BYTES
            && let Some(old) = self.frames.front()
            && old.is_output()
        {
            if let Some(dropped) = self.frames.pop_front() {
                self.bytes = self.bytes.saturating_sub(dropped.buffered_bytes());
            }
        }
        self.bytes = self.bytes.saturating_add(approx_bytes);
        self.frames.push_back(frame);
    }
}

struct SessionEntry {
    control: Option<Arc<dyn ExecControl>>,
    buffer: Mutex<FrameBuffer>,
    notify: Notify,
}

impl SessionEntry {
    fn push(&self, frame: StoredFrame) {
        if let Ok(mut buf) = self.buffer.lock() {
            buf.push(frame);
        }
        self.notify.notify_waiters();
    }

    fn close(&self) {
        if let Ok(mut buf) = self.buffer.lock() {
            buf.closed = true;
        }
        self.notify.notify_waiters();
    }
}

/// Active interactive `machine.exec.v1` terminal sessions served by one `forged` instance.
#[derive(Default)]
pub struct TerminalHub {
    sessions: Arc<Mutex<HashMap<OperationId, Arc<SessionEntry>>>>,
    /// Bytes of [`SHARED_OUTPUT`] in use.
    shared_output: AtomicUsize,
}

impl std::fmt::Debug for TerminalHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.sessions.lock().map(|s| s.len()).unwrap_or(0);
        f.debug_struct("TerminalHub")
            .field("active_sessions", &count)
            .finish()
    }
}

impl TerminalHub {
    pub fn new() -> Self {
        Self::default()
    }

    fn lookup(&self, operation: OperationId) -> Result<Arc<SessionEntry>, Refusal> {
        self.sessions
            .lock()
            .ok()
            .and_then(|s| s.get(&operation).cloned())
            .ok_or_else(|| {
                Refusal::new(
                    Code::Failed,
                    TERMINAL_NOT_FOUND,
                    format!("no active terminal session for {operation}"),
                )
            })
    }
}

struct CleanupGuard {
    sessions: Arc<Mutex<HashMap<OperationId, Arc<SessionEntry>>>>,
    operation: OperationId,
    entry: Arc<SessionEntry>,
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        self.entry.close();
        if let Ok(mut map) = self.sessions.lock() {
            map.remove(&self.operation);
        }
    }
}

impl TerminalSink for TerminalHub {
    fn drive<'a>(
        &'a self,
        operation: OperationId,
        mut session: ExecSession,
    ) -> EffectFuture<'a, Result<RunOutput, ProviderError>> {
        Box::pin(async move {
            let control: Option<Arc<dyn ExecControl>> = session.control.take().map(Arc::from);
            let entry = Arc::new(SessionEntry {
                control,
                buffer: Mutex::new(FrameBuffer::default()),
                notify: Notify::new(),
            });
            if let Ok(mut map) = self.sessions.lock() {
                map.insert(operation, Arc::clone(&entry));
            }
            let _guard = CleanupGuard {
                sessions: Arc::clone(&self.sessions),
                operation,
                entry: Arc::clone(&entry),
            };

            let mut stdout = KeptOutput::new(&self.shared_output);
            let mut stderr = KeptOutput::new(&self.shared_output);
            let mut truncated = false;
            while let Some(chunk) = session.stream.next().await {
                match chunk {
                    Ok(ExecChunk::Stdout(bytes)) => {
                        stdout.keep(&bytes);
                        entry.push(StoredFrame::Stdout(bytes));
                    }
                    Ok(ExecChunk::Stderr(bytes)) => {
                        stderr.keep(&bytes);
                        entry.push(StoredFrame::Stderr(bytes));
                    }
                    Ok(ExecChunk::Truncated) => {
                        truncated = true;
                    }
                    Ok(ExecChunk::Exit(status)) => {
                        entry.push(StoredFrame::Exit(i64::from(status)));
                        return Ok(RunOutput {
                            status,
                            truncated: truncated || stdout.full || stderr.full,
                            stdout: std::mem::take(&mut stdout.bytes),
                            stderr: std::mem::take(&mut stderr.bytes),
                        });
                    }
                    Err(err) => {
                        entry.push(StoredFrame::Error(Box::new(wire::ErrorDetail {
                            actions: Vec::new(),
                            binding: None,
                            capability: None,
                            code: wire::ErrorCode::Failed,
                            detail: None,
                            generation: None,
                            hint: None,
                            identity: None,
                            intent: None,
                            message: err.to_string(),
                            module: None,
                            provider: None,
                            reason: None,
                            undo: None,
                            vpn: None,
                            when_busy: None,
                        })));
                        return Err(err);
                    }
                }
            }
            Err(ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_READ_FAILED,
                message: "the terminal command ended with no exit status".into(),
            })
        })
    }
}

struct HubStream {
    entry: Arc<SessionEntry>,
}

impl TerminalStream for HubStream {
    fn next(&mut self) -> Pin<Box<dyn Future<Output = Option<wire::TerminalFrame>> + Send + '_>> {
        Box::pin(async move {
            loop {
                let notified = self.entry.notify.notified();
                tokio::pin!(notified);
                // Register in the waiter list BEFORE locking `buffer`, so a `notify_waiters()`
                // from `push()` or `close()` between unlock and `.await` is never lost.
                notified.as_mut().enable();
                let next = {
                    let mut buf = self.entry.buffer.lock().ok()?;
                    if let Some(frame) = buf.frames.pop_front() {
                        buf.bytes = buf.bytes.saturating_sub(frame.buffered_bytes());
                        Some(frame)
                    } else if buf.closed {
                        return None;
                    } else {
                        None
                    }
                };
                if let Some(frame) = next {
                    // Base64-encode lazily outside the buffer lock only when a client reads.
                    return Some(frame.into_wire());
                }
                notified.await;
            }
        })
    }
}

impl TerminalHost for TerminalHub {
    fn attach(&self, operation: OperationId) -> Result<Box<dyn TerminalStream>, Refusal> {
        let entry = self.lookup(operation)?;
        Ok(Box::new(HubStream { entry }))
    }

    fn write<'a>(
        &'a self,
        operation: OperationId,
        input: wire::TerminalInput,
    ) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + Send + 'a>> {
        Box::pin(async move {
            let entry = self.lookup(operation)?;
            let Some(control) = entry.control.as_ref() else {
                return Err(Refusal::new(
                    Code::Failed,
                    TERMINAL_WRITE_FAILED,
                    format!("{operation} has no interactive input control"),
                ));
            };
            match input.kind {
                wire::TerminalInputKind::Stdin => {
                    let encoded = input.data_base64.as_deref().unwrap_or("");
                    let bytes = BASE64.decode(encoded).map_err(|e| {
                        Refusal::new(
                            Code::Failed,
                            TERMINAL_INVALID_INPUT,
                            format!("invalid base64 in data_base64: {e}"),
                        )
                    })?;
                    control.write_stdin(bytes).await.map_err(|e| {
                        Refusal::new(Code::Failed, TERMINAL_WRITE_FAILED, e.to_string())
                    })
                }
                wire::TerminalInputKind::Resize => {
                    let cols = input
                        .cols
                        .and_then(|c| u16::try_from(c.get()).ok())
                        .ok_or_else(|| {
                            Refusal::new(
                                Code::Failed,
                                TERMINAL_INVALID_INPUT,
                                "resize requires cols in 1..=65535",
                            )
                        })?;
                    let rows = input
                        .rows
                        .and_then(|r| u16::try_from(r.get()).ok())
                        .ok_or_else(|| {
                            Refusal::new(
                                Code::Failed,
                                TERMINAL_INVALID_INPUT,
                                "resize requires rows in 1..=65535",
                            )
                        })?;
                    control
                        .resize(TerminalSize { cols, rows })
                        .await
                        .map_err(|e| {
                            Refusal::new(Code::Failed, TERMINAL_WRITE_FAILED, e.to_string())
                        })
                }
                wire::TerminalInputKind::Eof => control
                    .close_stdin()
                    .await
                    .map_err(|e| Refusal::new(Code::Failed, TERMINAL_WRITE_FAILED, e.to_string())),
            }
        })
    }
}

/// One stream's output, kept for the command's result.
struct KeptOutput<'a> {
    bytes: Vec<u8>,
    /// Something was left out, and so is all that follows: the result is the start of the output.
    full: bool,
    shared: &'a AtomicUsize,
    from_shared: usize,
}

impl<'a> KeptOutput<'a> {
    fn new(shared: &'a AtomicUsize) -> Self {
        Self {
            bytes: Vec::new(),
            full: false,
            shared,
            from_shared: 0,
        }
    }

    fn keep(&mut self, chunk: &[u8]) {
        if self.full {
            return;
        }
        let wanted = chunk.len().min(OUTPUT_CAP.saturating_sub(self.bytes.len()));
        let own = wanted.min(OWN_OUTPUT.saturating_sub(self.bytes.len()));
        let room = own + self.take_shared(wanted - own);
        let (kept, left) = chunk.split_at(room);
        self.bytes.extend_from_slice(kept);
        self.full = !left.is_empty();
    }

    /// Takes up to `wanted` bytes of the shared room, and answers how many it got.
    fn take_shared(&mut self, wanted: usize) -> usize {
        if wanted == 0 {
            return 0;
        }
        let got = |used: usize| wanted.min(SHARED_OUTPUT.saturating_sub(used));
        let taken = match self
            .shared
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                let take = got(used);
                (take > 0).then_some(used + take)
            }) {
            Ok(used) => got(used),
            Err(_) => 0,
        };
        self.from_shared += taken;
        taken
    }
}

impl Drop for KeptOutput<'_> {
    fn drop(&mut self) {
        self.shared.fetch_sub(self.from_shared, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use sw_compute::ExecStream;
    use tokio::sync::mpsc;

    use super::*;

    struct PipeStream(mpsc::UnboundedReceiver<Result<ExecChunk, ProviderError>>);

    impl ExecStream for PipeStream {
        fn next(&mut self) -> EffectFuture<'_, Option<Result<ExecChunk, ProviderError>>> {
            Box::pin(async move { self.0.recv().await })
        }
    }

    struct PipeControl {
        out: mpsc::UnboundedSender<Result<ExecChunk, ProviderError>>,
        events: Mutex<Vec<String>>,
    }

    impl ExecControl for PipeControl {
        fn write_stdin(&self, bytes: Vec<u8>) -> EffectFuture<'_, Result<(), ProviderError>> {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            if let Ok(mut log) = self.events.lock() {
                log.push(format!("stdin:{text}"));
            }
            let _ = self.out.send(Ok(ExecChunk::Stdout(bytes)));
            Box::pin(async { Ok(()) })
        }

        fn resize(&self, size: TerminalSize) -> EffectFuture<'_, Result<(), ProviderError>> {
            if let Ok(mut log) = self.events.lock() {
                log.push(format!("resize:{}x{}", size.cols, size.rows));
            }
            Box::pin(async { Ok(()) })
        }

        fn close_stdin(&self) -> EffectFuture<'_, Result<(), ProviderError>> {
            if let Ok(mut log) = self.events.lock() {
                log.push("eof".into());
            }
            let _ = self.out.send(Ok(ExecChunk::Exit(0)));
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn terminal_hub_streams_output_and_forwards_stdin_resize_eof() {
        let hub = Arc::new(TerminalHub::new());
        let op: OperationId = "op_01J00000000000000000000002".parse().unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        let events = Arc::new(Mutex::new(Vec::<String>::new()));
        let control = PipeControl {
            out: tx.clone(),
            events: Mutex::new(Vec::new()),
        };
        let _ = events;
        let session = ExecSession::interactive(Box::new(PipeStream(rx)), Box::new(control));

        let hub_drive = Arc::clone(&hub);
        let driver = tokio::spawn(async move { hub_drive.drive(op, session).await });

        let mut stream = loop {
            match hub.attach(op) {
                Ok(s) => break s,
                Err(_) => tokio::task::yield_now().await,
            }
        };

        hub.write(
            op,
            wire::TerminalInput {
                kind: wire::TerminalInputKind::Resize,
                data_base64: None,
                cols: NonZeroU64::new(120),
                rows: NonZeroU64::new(40),
            },
        )
        .await
        .expect("resize");
        hub.write(
            op,
            wire::TerminalInput {
                kind: wire::TerminalInputKind::Stdin,
                data_base64: Some(BASE64.encode(b"ping\n")),
                cols: None,
                rows: None,
            },
        )
        .await
        .expect("stdin");
        hub.write(
            op,
            wire::TerminalInput {
                kind: wire::TerminalInputKind::Eof,
                data_base64: None,
                cols: None,
                rows: None,
            },
        )
        .await
        .expect("eof");

        let frame1 = stream.next().await.expect("stdout frame");
        assert_eq!(frame1.kind, wire::TerminalFrameKind::Stdout);
        assert_eq!(
            BASE64.decode(frame1.data_base64.unwrap()).unwrap(),
            b"ping\n"
        );
        let frame2 = stream.next().await.expect("exit frame");
        assert_eq!(frame2.kind, wire::TerminalFrameKind::Exit);
        assert_eq!(frame2.status, Some(0));
        assert!(stream.next().await.is_none());

        let output = driver.await.unwrap().expect("run output");
        assert_eq!(output.status, 0);
        assert_eq!(output.stdout, b"ping\n");
    }

    #[test]
    fn many_commands_output_shares_one_budget_and_each_keeps_its_first_mebibyte() {
        let shared = AtomicUsize::new(0);
        let chunk = vec![b'x'; 4 << 20];
        let mut streams: Vec<_> = (0..64).map(|_| KeptOutput::new(&shared)).collect();
        for _ in 0..5 {
            streams.iter_mut().for_each(|s| s.keep(&chunk));
        }
        let kept: usize = streams.iter().map(|s| s.bytes.len()).sum();
        assert_eq!(kept, SHARED_OUTPUT + 64 * OWN_OUTPUT);
        assert!(
            streams
                .iter()
                .all(|s| s.full && s.bytes.len() >= OWN_OUTPUT)
        );

        // Once full, a stream keeps nothing more, though room came free: no gap in the middle.
        let mut last = streams.pop().expect("a stream");
        let before = last.bytes.len();
        drop(streams);
        last.keep(b"later");
        assert_eq!(last.bytes.len(), before);
        drop(last);
        assert_eq!(shared.load(Ordering::Acquire), 0);

        // One command alone keeps what it always did.
        let mut alone = KeptOutput::new(&shared);
        (0..4).for_each(|_| alone.keep(&chunk));
        assert!(alone.bytes.len() == OUTPUT_CAP && !alone.full);
        alone.keep(b"x");
        assert!(alone.bytes.len() == OUTPUT_CAP && alone.full);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hub_stream_never_loses_concurrent_push_or_close_wakeups() {
        // Deterministic check: once `next()` returns `Pending`, a `close()` or `push()` must
        // wake it (proves `Notified::enable()` registered the waiter before yielding).
        {
            let entry = Arc::new(SessionEntry {
                control: None,
                buffer: Mutex::new(FrameBuffer::default()),
                notify: Notify::new(),
            });
            let mut stream = HubStream {
                entry: Arc::clone(&entry),
            };
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            let mut fut = stream.next();
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            entry.close();
            assert!(matches!(
                fut.as_mut().poll(&mut cx),
                std::task::Poll::Ready(None)
            ));
        }

        // Concurrent stress across 200 push/close races on two worker threads.
        for round in 0..200u32 {
            let entry = Arc::new(SessionEntry {
                control: None,
                buffer: Mutex::new(FrameBuffer::default()),
                notify: Notify::new(),
            });
            let mut stream = HubStream {
                entry: Arc::clone(&entry),
            };
            let producer_entry = Arc::clone(&entry);
            let producer = tokio::spawn(async move {
                if round % 2 == 0 {
                    producer_entry.push(StoredFrame::Stdout(b"x".to_vec()));
                }
                producer_entry.close();
            });

            let mut seen = 0usize;
            while stream.next().await.is_some() {
                seen += 1;
            }
            producer.await.unwrap();
            let expected = usize::from(round % 2 == 0);
            assert_eq!(seen, expected, "round {round}");
        }
    }

    #[test]
    fn frame_buffer_tracks_encoded_budget_and_evicts_oldest_output_lazily() {
        let mut buf = FrameBuffer::default();
        let half = (MAX_BUFFERED_BYTES / 4) * 3 / 2;
        buf.push(StoredFrame::Stdout(vec![b'a'; half]));
        buf.push(StoredFrame::Stderr(vec![b'b'; half]));
        assert_eq!(buf.frames.len(), 2);
        buf.push(StoredFrame::Stdout(vec![b'c'; half]));
        assert_eq!(buf.frames.len(), 2);
        assert!(buf.bytes <= MAX_BUFFERED_BYTES);
        let first = buf.frames.pop_front().unwrap().into_wire();
        assert_eq!(first.kind, wire::TerminalFrameKind::Stderr);
        assert_eq!(
            BASE64.decode(first.data_base64.unwrap()).unwrap(),
            vec![b'b'; half]
        );
        let second = buf.frames.pop_front().unwrap().into_wire();
        assert_eq!(second.kind, wire::TerminalFrameKind::Stdout);
        assert_eq!(
            BASE64.decode(second.data_base64.unwrap()).unwrap(),
            vec![b'c'; half]
        );
    }
}
