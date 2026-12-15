//! Bounded streaming primitives for `sw-broker`: per-principal concurrency caps,
//! per-direction byte ceilings, per-frame idle deadlines, and live revocation watches.
//!
//! No frame is buffered beyond the in-flight frame handed to `hyper` / `reqwest`, so
//! downstream read pressure propagates directly upstream without unbounded broker RAM growth.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::StatusCode;
use hyper::body::{Body, Bytes, Frame, SizeHint};
use hyper::header::HeaderMap;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use crate::protocol::FromBroker;

/// Default per-principal concurrent active stream ceiling.
pub const DEFAULT_MAX_STREAMS_PER_PRINCIPAL: usize = 32;

/// Typed broker abort reasons surfaced in `FromBroker::Used` and HTTP refusals.
pub(crate) const REASON_BODY_LIMIT: &str = "SW_BROKER_BODY_LIMIT";
pub(crate) const REASON_REVOKED: &str = "SW_TRANSFER_REVOKED";
pub(crate) const REASON_IDLE_TIMEOUT: &str = "SW_TRANSFER_IDLE_TIMEOUT";
pub(crate) const REASON_RATE_LIMITED: &str = "SW_PROVIDER_RATE_LIMITED";

/// Why a streaming body was terminated early by the broker.
#[derive(Debug, thiserror::Error)]
pub enum StreamAbort {
    #[error("stream aborted: body exceeded the {limit}-byte limit ({REASON_BODY_LIMIT})")]
    BodyLimit { limit: u64 },
    #[error("stream aborted: grant revoked ({0})")]
    Revoked(&'static str),
    #[error("stream aborted: idle for more than {timeout_ms}ms ({REASON_IDLE_TIMEOUT})")]
    IdleTimeout { timeout_ms: u64 },
}

struct ActiveEntry {
    principal: String,
    epoch: String,
    destination: String,
    cancels: Vec<oneshot::Sender<&'static str>>,
}

struct RegistryState {
    next_id: u64,
    active: HashMap<u64, ActiveEntry>,
    semaphores: HashMap<String, Arc<Semaphore>>,
}

/// Tracks every active granted stream for live revocation and per-principal concurrency caps.
pub(crate) struct ActiveStreams {
    max_per_principal: usize,
    state: Mutex<RegistryState>,
}

impl ActiveStreams {
    pub(crate) fn new(max_per_principal: usize) -> Arc<Self> {
        let cap = if max_per_principal == 0 {
            DEFAULT_MAX_STREAMS_PER_PRINCIPAL
        } else {
            max_per_principal
        };
        Arc::new(Self {
            max_per_principal: cap,
            state: Mutex::new(RegistryState {
                next_id: 1,
                active: HashMap::new(),
                semaphores: HashMap::new(),
            }),
        })
    }

    /// Registers an active stream and acquires a per-principal concurrency slot.
    /// Returns `Err(max_per_principal)` when the principal already holds all slots.
    pub(crate) fn register(
        self: &Arc<Self>,
        principal: &str,
        epoch: &str,
        destination: &str,
    ) -> Result<ActiveStream, usize> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let sem = state
            .semaphores
            .entry(principal.to_owned())
            .or_insert_with(|| Arc::new(Semaphore::new(self.max_per_principal)))
            .clone();
        let Ok(permit) = sem.try_acquire_owned() else {
            return Err(self.max_per_principal);
        };
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1).max(1);
        let (send_tx, send_rx) = oneshot::channel();
        let (req_tx, req_rx) = oneshot::channel();
        let (resp_tx, resp_rx) = oneshot::channel();
        state.active.insert(
            id,
            ActiveEntry {
                principal: principal.to_owned(),
                epoch: epoch.to_owned(),
                destination: destination.to_owned(),
                cancels: vec![send_tx, req_tx, resp_tx],
            },
        );
        Ok(ActiveStream {
            guard: StreamGuard {
                registry: Arc::clone(self),
                id,
                principal: principal.to_owned(),
                permit: Some(permit),
            },
            send_cancel: send_rx,
            req_body_cancel: req_rx,
            resp_body_cancel: resp_rx,
        })
    }

    /// Signals every active stream matching `principal` (and optional `destination`/`epoch`).
    pub(crate) fn revoke(
        &self,
        principal: &str,
        destination: Option<&str>,
        epoch: Option<&str>,
    ) -> usize {
        let mut to_signal = Vec::new();
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            for entry in state.active.values_mut() {
                if entry.principal != principal {
                    continue;
                }
                if destination.is_some_and(|d| entry.destination != d) {
                    continue;
                }
                if epoch.is_some_and(|e| entry.epoch != e) {
                    continue;
                }
                if !entry.cancels.is_empty() {
                    to_signal.push(std::mem::take(&mut entry.cancels));
                }
            }
        }
        let count = to_signal.len();
        for group in to_signal {
            for tx in group {
                let _ = tx.send(REASON_REVOKED);
            }
        }
        count
    }

    fn unregister(&self, id: u64, principal: &str) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.active.remove(&id);
        let removable = state.semaphores.get(principal).is_some_and(|sem| {
            Arc::strong_count(sem) == 1 && sem.available_permits() == self.max_per_principal
        });
        if removable {
            state.semaphores.remove(principal);
        }
    }
}

/// Active stream registration and concurrency permit; unregistered automatically on drop.
pub(crate) struct StreamGuard {
    registry: Arc<ActiveStreams>,
    id: u64,
    principal: String,
    permit: Option<OwnedSemaphorePermit>,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        drop(self.permit.take());
        self.registry.unregister(self.id, &self.principal);
    }
}

/// Handles returned by [`ActiveStreams::register`].
pub(crate) struct ActiveStream {
    pub(crate) guard: StreamGuard,
    pub(crate) send_cancel: oneshot::Receiver<&'static str>,
    pub(crate) req_body_cancel: oneshot::Receiver<&'static str>,
    pub(crate) resp_body_cancel: oneshot::Receiver<&'static str>,
}

/// Shared abort-reason slot populated by [`BoundedBody`] when it cuts a stream short.
#[derive(Clone, Default)]
pub(crate) struct AbortSlot(Arc<Mutex<Option<&'static str>>>);

impl AbortSlot {
    pub(crate) fn set(&self, reason: &'static str) {
        let mut guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.is_none() {
            *guard = Some(reason);
        }
    }

    pub(crate) fn get(&self) -> Option<&'static str> {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

type IdleTimer = Pin<Box<tokio::time::Timeout<std::future::Pending<()>>>>;

/// Streaming `hyper::body::Body` wrapper that enforces an optional byte ceiling, an optional
/// per-frame idle deadline, and immediate live revocation with zero extra buffering.
pub(crate) struct BoundedBody<B> {
    inner: B,
    max_bytes: Option<u64>,
    seen: u64,
    bytes: Arc<AtomicU64>,
    idle_timeout: Option<Duration>,
    idle_timer: Option<IdleTimer>,
    revoked: Option<oneshot::Receiver<&'static str>>,
    abort: AbortSlot,
    terminated: bool,
    _hold: Option<Box<dyn Send + Sync>>,
}

impl<B> BoundedBody<B> {
    pub(crate) fn new(
        inner: B,
        max_bytes: Option<u64>,
        idle_timeout: Option<Duration>,
        revoked: oneshot::Receiver<&'static str>,
        bytes: Arc<AtomicU64>,
        abort: AbortSlot,
    ) -> Self {
        Self {
            inner,
            max_bytes,
            seen: 0,
            bytes,
            idle_timeout,
            idle_timer: None,
            revoked: Some(revoked),
            abort,
            terminated: false,
            _hold: None,
        }
    }

    pub(crate) fn with_hold<T: Send + Sync + 'static>(mut self, hold: T) -> Self {
        self._hold = Some(Box::new(hold));
        self
    }
}

impl<B> Body for BoundedBody<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        if this.terminated {
            return Poll::Ready(None);
        }
        if let Some(rx) = this.revoked.as_mut() {
            match Pin::new(rx).poll(cx) {
                Poll::Ready(Ok(reason)) => {
                    this.terminated = true;
                    this.idle_timer = None;
                    this.abort.set(reason);
                    return Poll::Ready(Some(Err(Box::new(StreamAbort::Revoked(reason)))));
                }
                Poll::Ready(Err(_)) => {
                    this.revoked = None;
                }
                Poll::Pending => {}
            }
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                this.idle_timer = None;
                if let Some(data) = frame.data_ref() {
                    let len = data.len() as u64;
                    let next = this.seen.saturating_add(len);
                    if let Some(limit) = this.max_bytes
                        && next > limit
                    {
                        this.terminated = true;
                        this.abort.set(REASON_BODY_LIMIT);
                        return Poll::Ready(Some(Err(Box::new(StreamAbort::BodyLimit { limit }))));
                    }
                    this.seen = next;
                    this.bytes.fetch_add(len, Ordering::Relaxed);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                this.terminated = true;
                this.idle_timer = None;
                Poll::Ready(Some(Err(Box::new(err))))
            }
            Poll::Ready(None) => {
                this.terminated = true;
                this.idle_timer = None;
                Poll::Ready(None)
            }
            Poll::Pending => {
                if let Some(idle) = this.idle_timeout {
                    let timer = this.idle_timer.get_or_insert_with(|| {
                        Box::pin(tokio::time::timeout(idle, std::future::pending()))
                    });
                    if timer.as_mut().poll(cx).is_ready() {
                        this.terminated = true;
                        this.idle_timer = None;
                        this.abort.set(REASON_IDLE_TIMEOUT);
                        return Poll::Ready(Some(Err(Box::new(StreamAbort::IdleTimeout {
                            timeout_ms: u64::try_from(idle.as_millis()).unwrap_or(u64::MAX),
                        }))));
                    }
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.terminated || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

pub(crate) fn content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(hyper::header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
}

/// Maps a request-side stream abort reason to its HTTP status and diagnostic message.
pub(crate) fn request_abort_status(reason: &'static str) -> (StatusCode, String) {
    match reason {
        REASON_BODY_LIMIT => (
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("request body exceeded the configured limit ({reason})"),
        ),
        REASON_REVOKED => (
            StatusCode::FORBIDDEN,
            "grant was revoked while streaming the request body".to_owned(),
        ),
        REASON_IDLE_TIMEOUT => (
            StatusCode::REQUEST_TIMEOUT,
            "request body stream stalled past its idle deadline".to_owned(),
        ),
        _ => (
            StatusCode::BAD_GATEWAY,
            format!("stream aborted ({reason})"),
        ),
    }
}

/// Counts an answer's body as it streams, keeps the active-stream guard alive for the whole
/// response body, and tells `forged` when it is dropped: when the answer finished, aborted,
/// or the guest went away.
pub(crate) struct Counted {
    pub(crate) out: mpsc::UnboundedSender<FromBroker>,
    pub(crate) principal: String,
    pub(crate) destination: String,
    pub(crate) status: u16,
    pub(crate) bytes: Arc<AtomicU64>,
    pub(crate) request_bytes: Arc<AtomicU64>,
    pub(crate) abort: AbortSlot,
    pub(crate) _guard: StreamGuard,
}

impl Drop for Counted {
    fn drop(&mut self) {
        let _ = self.out.send(FromBroker::Used {
            principal: std::mem::take(&mut self.principal),
            destination: std::mem::take(&mut self.destination),
            status: self.status,
            bytes: self.bytes.load(Ordering::Relaxed),
            request_bytes: self.request_bytes.load(Ordering::Relaxed),
            aborted_reason: self.abort.get().map(str::to_owned),
        });
    }
}
