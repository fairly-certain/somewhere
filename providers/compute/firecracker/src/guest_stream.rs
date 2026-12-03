//! Bounded streaming output pump for interactive Firecracker guest exec sessions.
//!
//! Backpressure on [`StreamChannel`] bounds both buffered bytes and chunk count so a chatty
//! guest command with a slow consumer cannot OOM the host, while dropping the stream unblocks
//! and terminates the reader thread immediately.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use sw_compute::{ExecChunk, ExecStream, ProviderError, reason};
use sw_guest_protocol::interactive::{Event, InteractiveReader, InteractiveWriter};
use sw_kernel_types::EffectFuture;

use crate::guest::map_client_error;

/// Maximum buffered bytes in a streaming guest exec queue before applying backpressure to the
/// reader thread.
const STREAM_QUEUE_MAX_BYTES: usize = 4 << 20;

/// Maximum buffered chunks in a streaming guest exec queue before applying backpressure to the
/// reader thread.
const STREAM_QUEUE_MAX_ITEMS: usize = 256;

fn chunk_bytes(item: &Result<ExecChunk, ProviderError>) -> usize {
    match item {
        Ok(ExecChunk::Stdout(bytes) | ExecChunk::Stderr(bytes)) => bytes.len(),
        Ok(ExecChunk::Truncated | ExecChunk::Exit(_)) | Err(_) => 0,
    }
}

#[derive(Debug)]
struct StreamQueue {
    items: VecDeque<Result<ExecChunk, ProviderError>>,
    queued_bytes: usize,
    closed: bool,
    aborted: bool,
    waker: Option<Waker>,
}

#[derive(Debug)]
pub(crate) struct StreamChannel {
    state: Mutex<StreamQueue>,
    space: Condvar,
    max_bytes: usize,
    max_items: usize,
}

impl StreamChannel {
    fn new(max_bytes: usize, max_items: usize) -> Self {
        Self {
            state: Mutex::new(StreamQueue {
                items: VecDeque::new(),
                queued_bytes: 0,
                closed: false,
                aborted: false,
                waker: None,
            }),
            space: Condvar::new(),
            max_bytes: max_bytes.max(1),
            max_items: max_items.max(1),
        }
    }

    pub(crate) fn abort(&self) {
        let waker = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.aborted = true;
            guard.closed = true;
            guard.items.clear();
            guard.queued_bytes = 0;
            guard.waker.take()
        };
        self.space.notify_all();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

struct StreamCloseGuard {
    name: String,
    channel: Arc<StreamChannel>,
    finished: bool,
}

impl Drop for StreamCloseGuard {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let waker = {
            let mut guard = self
                .channel
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !guard.closed && !guard.aborted {
                guard.items.push_back(Err(ProviderError::Failed {
                    reason: reason::SW_PROVIDER_FAILED,
                    message: format!(
                        "guest stream reader for {} terminated unexpectedly",
                        self.name
                    ),
                }));
                guard.closed = true;
            }
            guard.waker.take()
        };
        self.channel.space.notify_all();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

pub(crate) fn spawn_stream_pump_with(
    name: String,
    next_item: impl FnMut() -> Option<Result<ExecChunk, ProviderError>> + Send + 'static,
    spawn: impl FnOnce(Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()>,
) -> Result<Arc<StreamChannel>, ProviderError> {
    spawn_stream_pump_bounded(
        name,
        STREAM_QUEUE_MAX_BYTES,
        STREAM_QUEUE_MAX_ITEMS,
        next_item,
        spawn,
    )
}

pub(crate) fn spawn_stream_pump_bounded(
    name: String,
    max_bytes: usize,
    max_items: usize,
    mut next_item: impl FnMut() -> Option<Result<ExecChunk, ProviderError>> + Send + 'static,
    spawn: impl FnOnce(Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()>,
) -> Result<Arc<StreamChannel>, ProviderError> {
    let channel = Arc::new(StreamChannel::new(max_bytes, max_items));
    let shared = Arc::clone(&channel);
    let err_name = name.clone();
    spawn(Box::new(move || {
        let mut close_guard = StreamCloseGuard {
            name,
            channel: Arc::clone(&shared),
            finished: false,
        };
        loop {
            let next = next_item();
            let mut guard = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.aborted {
                guard.closed = true;
                close_guard.finished = true;
                let waker = guard.waker.take();
                drop(guard);
                if let Some(waker) = waker {
                    waker.wake();
                }
                break;
            }
            match next {
                Some(item) => {
                    let done = matches!(item, Ok(ExecChunk::Exit(_)) | Err(_));
                    let item_bytes = chunk_bytes(&item);
                    // Apply backpressure on non-terminal data chunks when the queue hits its
                    // byte or item bound so a chatty guest with a slow consumer cannot OOM the
                    // host. Always admit one chunk into an empty queue so a single large frame
                    // still makes progress.
                    if !done {
                        guard = shared
                            .space
                            .wait_while(guard, |q| {
                                !q.aborted
                                    && !q.closed
                                    && (q.items.len() >= shared.max_items
                                        || (q.queued_bytes > 0
                                            && q.queued_bytes.saturating_add(item_bytes)
                                                > shared.max_bytes))
                            })
                            .unwrap_or_else(PoisonError::into_inner);
                        if guard.aborted || guard.closed {
                            guard.closed = true;
                            close_guard.finished = true;
                            let waker = guard.waker.take();
                            drop(guard);
                            if let Some(waker) = waker {
                                waker.wake();
                            }
                            break;
                        }
                    }
                    let waker = guard.waker.take();
                    guard.queued_bytes = guard.queued_bytes.saturating_add(item_bytes);
                    guard.items.push_back(item);
                    if done {
                        guard.closed = true;
                        close_guard.finished = true;
                    }
                    drop(guard);
                    if let Some(waker) = waker {
                        waker.wake();
                    }
                    if done {
                        break;
                    }
                }
                None => {
                    let waker = guard.waker.take();
                    guard.closed = true;
                    close_guard.finished = true;
                    drop(guard);
                    if let Some(waker) = waker {
                        waker.wake();
                    }
                    break;
                }
            }
        }
    }))
    .map_err(|err| ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: format!("could not spawn guest stream reader for {err_name}: {err}"),
    })?;
    Ok(channel)
}

pub(crate) struct InteractiveGuestStream {
    channel: Arc<StreamChannel>,
    abort: InteractiveWriter,
}

impl InteractiveGuestStream {
    pub(crate) fn spawn(
        name: String,
        timeout: jiff::SignedDuration,
        mut reader: InteractiveReader,
        abort: InteractiveWriter,
    ) -> Result<Self, ProviderError> {
        let err_name = name.clone();
        let channel = spawn_stream_pump_with(
            name,
            move || match reader.next_event() {
                Ok(Some(Event::Stdout(bytes))) => Some(Ok(ExecChunk::Stdout(bytes))),
                Ok(Some(Event::Stderr(bytes))) => Some(Ok(ExecChunk::Stderr(bytes))),
                Ok(Some(Event::Exit(code))) => Some(Ok(ExecChunk::Exit(code))),
                Ok(None) => None,
                Err(err) => Some(Err(map_client_error(&err_name, timeout, err))),
            },
            |body| {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "owned by InteractiveGuestStream; Drop aborts the channel and socket to exit the reader thread"
                )]
                std::thread::Builder::new()
                    .name("fc-guest-read".to_owned())
                    .spawn(body)
                    .map(|_| ())
            },
        );
        match channel {
            Ok(channel) => Ok(Self { channel, abort }),
            Err(err) => {
                abort.abort();
                Err(err)
            }
        }
    }
}

impl Drop for InteractiveGuestStream {
    fn drop(&mut self) {
        self.channel.abort();
        self.abort.abort();
    }
}

pub(crate) struct NextChunk(pub(crate) Arc<StreamChannel>);

impl Future for NextChunk {
    type Output = Option<Result<ExecChunk, ProviderError>>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut guard = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(item) = guard.items.pop_front() {
            let item_bytes = chunk_bytes(&item);
            guard.queued_bytes = guard.queued_bytes.saturating_sub(item_bytes);
            drop(guard);
            self.0.space.notify_one();
            Poll::Ready(Some(item))
        } else if guard.closed {
            Poll::Ready(None)
        } else {
            guard.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

impl ExecStream for InteractiveGuestStream {
    fn next(&mut self) -> EffectFuture<'_, Option<Result<ExecChunk, ProviderError>>> {
        Box::pin(NextChunk(Arc::clone(&self.channel)))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Wake, Waker};

    use super::*;

    struct TestWake(AtomicBool);

    impl Wake for TestWake {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        let wake = Arc::new(TestWake(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&wake));
        let mut cx = Context::from_waker(&waker);
        let mut future = std::pin::pin!(future);
        loop {
            match future.as_mut().poll(&mut cx) {
                Poll::Ready(value) => return value,
                Poll::Pending => std::thread::yield_now(),
            }
        }
    }

    #[test]
    fn interactive_stream_pump_terminates_on_reader_panic_and_spawn_failure() {
        // 1. Spawn failure returns a ProviderError immediately.
        let spawn_err = spawn_stream_pump_with(
            "vm-1".into(),
            || None,
            |_body| Err(std::io::Error::other("EAGAIN")),
        )
        .expect_err("spawn failure must surface error");
        assert_eq!(spawn_err.reason(), reason::SW_PROVIDER_FAILED);
        assert!(spawn_err.to_string().contains("EAGAIN"), "{spawn_err}");

        // 2. A panic inside the reader thread pushes an error chunk, closes the queue, and wakes
        //    NextChunk instead of hanging forever.
        let mut emitted = false;
        let queue = spawn_stream_pump_with(
            "vm-panic".into(),
            move || {
                if !emitted {
                    emitted = true;
                    Some(Ok(ExecChunk::Stdout(b"partial".to_vec())))
                } else {
                    panic!("simulated reader panic");
                }
            },
            |body| std::thread::Builder::new().spawn(body).map(|_| ()),
        )
        .expect("reader thread spawns");

        let first = block_on(NextChunk(Arc::clone(&queue)));
        assert!(matches!(first, Some(Ok(ExecChunk::Stdout(ref b))) if b == b"partial"));
        let second = block_on(NextChunk(Arc::clone(&queue)));
        match second {
            Some(Err(err)) => {
                assert_eq!(err.reason(), reason::SW_PROVIDER_FAILED);
                assert!(err.to_string().contains("vm-panic"), "{err}");
            }
            other => panic!("expected ProviderError after reader panic, got {other:?}"),
        }
        let third = block_on(NextChunk(queue));
        assert!(third.is_none(), "queue must close after reader panic");
    }

    #[test]
    fn interactive_stream_pump_applies_backpressure_and_aborts_cleanly() {
        // 1. Byte-bounded backpressure: with max_bytes = 32 and 16-byte chunks, at most 2 chunks
        //    are buffered in the queue while the consumer pauses, and the producer blocks on the
        //    3rd chunk until the consumer drains, then delivers all chunks + Exit(0) in order.
        let produced = Arc::new(AtomicUsize::new(0));
        let produced_bg = Arc::clone(&produced);
        let handle = Arc::new(Mutex::new(None));
        let handle_slot = Arc::clone(&handle);
        let mut next_idx = 0usize;
        let total_chunks = 10usize;
        let channel = spawn_stream_pump_bounded(
            "vm-bounded".into(),
            32,
            64,
            move || {
                if next_idx < total_chunks {
                    let byte = u8::try_from(next_idx).expect("small index");
                    next_idx += 1;
                    produced_bg.fetch_add(1, Ordering::SeqCst);
                    Some(Ok(ExecChunk::Stdout(vec![byte; 16])))
                } else if next_idx == total_chunks {
                    next_idx += 1;
                    Some(Ok(ExecChunk::Exit(0)))
                } else {
                    None
                }
            },
            move |body| {
                let join = std::thread::Builder::new().spawn(body)?;
                *handle_slot.lock().expect("lock") = Some(join);
                Ok(())
            },
        )
        .expect("spawn bounded pump");

        // Wait until the queue has filled to its 32-byte cap (2 chunks queued, 3rd read and
        // blocked waiting for space).
        while produced.load(Ordering::SeqCst) < 3 {
            std::thread::yield_now();
        }
        {
            let guard = channel.state.lock().expect("state");
            assert!(
                guard.queued_bytes <= 32,
                "queued_bytes {} exceeded 32-byte bound",
                guard.queued_bytes
            );
            assert_eq!(guard.items.len(), 2, "only 2 chunks fit in 32 bytes");
            assert_eq!(
                produced.load(Ordering::SeqCst),
                3,
                "producer must block on 3rd chunk rather than buffering all {total_chunks}"
            );
        }

        // Drain every chunk and confirm nothing was lost and order is preserved.
        let mut received = Vec::new();
        let mut exit_code = None;
        while let Some(chunk) = block_on(NextChunk(Arc::clone(&channel))) {
            match chunk.expect("chunk ok") {
                ExecChunk::Stdout(bytes) => received.push(bytes),
                ExecChunk::Exit(code) => exit_code = Some(code),
                other => panic!("unexpected chunk: {other:?}"),
            }
        }
        assert_eq!(received.len(), total_chunks);
        for (i, chunk) in received.iter().enumerate() {
            assert_eq!(chunk.as_slice(), &vec![i as u8; 16]);
        }
        assert_eq!(exit_code, Some(0));
        handle
            .lock()
            .expect("lock")
            .take()
            .expect("join handle")
            .join()
            .expect("pump thread exited cleanly");

        // 2. Aborting while producer is blocked on a full queue unblocks and exits the thread
        //    immediately with zero leak.
        let blocked_count = Arc::new(AtomicUsize::new(0));
        let blocked_bg = Arc::clone(&blocked_count);
        let abort_handle = Arc::new(Mutex::new(None));
        let abort_slot = Arc::clone(&abort_handle);
        let abort_channel = spawn_stream_pump_bounded(
            "vm-abort".into(),
            16,
            1,
            move || {
                blocked_bg.fetch_add(1, Ordering::SeqCst);
                Some(Ok(ExecChunk::Stdout(vec![b'x'; 16])))
            },
            move |body| {
                let join = std::thread::Builder::new().spawn(body)?;
                *abort_slot.lock().expect("lock") = Some(join);
                Ok(())
            },
        )
        .expect("spawn abort pump");

        while blocked_count.load(Ordering::SeqCst) < 2 {
            std::thread::yield_now();
        }
        abort_channel.abort();
        abort_handle
            .lock()
            .expect("lock")
            .take()
            .expect("abort join handle")
            .join()
            .expect("aborted pump thread must exit cleanly");
        assert!(block_on(NextChunk(abort_channel)).is_none());
    }
}
