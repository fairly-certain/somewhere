//! Per-listener bounded notification buffers for [`super::Conn`].
//!
//! Each listener registered with [`super::Conn::listen`] has its own bounded buffer
//! ([`MAX_STREAM_FRAMES`], [`MAX_STREAM_BYTES`]) so one slow or unread consumer never stalls
//! the connection reader for sibling calls (F186).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::Value;
use tokio::sync::{Notify, mpsc};

use super::MAX_WAITING;

/// The most buffered notifications a single stream listener holds in memory at once.
/// Past either this count or [`MAX_STREAM_BYTES`], further notifications for that listener
/// are discarded instead of stalling the connection's reader (F186), and the listener receives
/// [`StreamItem::Overflowed`] once its intact buffered prefix is drained.
pub const MAX_STREAM_FRAMES: usize = MAX_WAITING * 4;

/// The most buffered bytes a single stream listener holds in memory at once (32 MiB).
pub const MAX_STREAM_BYTES: usize = 32 << 20;

/// Per-frame accounting overhead so small JSON frames cannot bypass [`MAX_STREAM_BYTES`].
const STREAM_FRAME_OVERHEAD: usize = 256;

/// One delivery from a stream listener ([`super::Conn::listen`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamItem {
    /// A notification's parameters, in arrival order.
    Item(Value),
    /// Further notifications for this listener did not fit in its bounded buffer and were
    /// discarded so sibling calls on the same connection could continue (F186). Delivered
    /// once after the intact buffered prefix; no later notifications follow.
    Overflowed,
}

#[derive(Debug)]
struct StreamState {
    queue: VecDeque<(Value, usize)>,
    queued_bytes: usize,
    max_frames: usize,
    max_bytes: usize,
    /// Sticky: once a frame does not fit, it and every later frame for this listener are
    /// dropped so the consumer sees an intact prefix followed by [`StreamItem::Overflowed`].
    overflowed: bool,
    /// Whether [`StreamItem::Overflowed`] has already been yielded to the consumer.
    overflow_reported: bool,
    /// Set when the connection ends or the listener is removed via [`super::Conn::unlisten`].
    ended: bool,
    /// Set when [`StreamReceiver`] is dropped; any further frames are discarded at once.
    receiver_dropped: bool,
}

#[derive(Debug)]
pub(super) struct StreamInner {
    state: Mutex<StreamState>,
    notify: Notify,
}

impl StreamInner {
    pub(super) fn new(max_frames: usize, max_bytes: usize) -> Self {
        Self {
            state: Mutex::new(StreamState {
                queue: VecDeque::new(),
                queued_bytes: 0,
                max_frames,
                max_bytes,
                overflowed: false,
                overflow_reported: false,
                ended: false,
                receiver_dropped: false,
            }),
            notify: Notify::new(),
        }
    }

    pub(super) fn push(&self, value: Value, frame_bytes: usize) {
        let should_notify = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.receiver_dropped || state.overflowed || state.ended {
                return;
            }
            let cost = frame_bytes.saturating_add(STREAM_FRAME_OVERHEAD);
            let fits_frames = state.queue.len() < state.max_frames;
            let fits_bytes = state.queued_bytes.saturating_add(cost) <= state.max_bytes;
            if fits_frames && fits_bytes {
                state.queue.push_back((value, cost));
                state.queued_bytes = state.queued_bytes.saturating_add(cost);
                true
            } else {
                state.overflowed = true;
                true
            }
        };
        if should_notify {
            self.notify.notify_one();
        }
    }

    pub(super) fn end(&self) {
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.ended {
                return;
            }
            state.ended = true;
        }
        self.notify.notify_one();
    }

    fn try_recv(&self) -> Result<StreamItem, mpsc::error::TryRecvError> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((value, cost)) = state.queue.pop_front() {
            state.queued_bytes = state.queued_bytes.saturating_sub(cost);
            return Ok(StreamItem::Item(value));
        }
        if state.overflowed {
            if !state.overflow_reported {
                state.overflow_reported = true;
                return Ok(StreamItem::Overflowed);
            }
            return Err(mpsc::error::TryRecvError::Disconnected);
        }
        if state.ended {
            return Err(mpsc::error::TryRecvError::Disconnected);
        }
        Err(mpsc::error::TryRecvError::Empty)
    }
}

/// Receives notifications registered with [`super::Conn::listen`] from a per-listener bounded
/// buffer without blocking the connection's reader task.
#[derive(Debug)]
pub struct StreamReceiver {
    inner: Arc<StreamInner>,
}

impl StreamReceiver {
    pub(super) fn new(inner: Arc<StreamInner>) -> Self {
        Self { inner }
    }

    /// Returns the next buffered item if one is ready right now.
    pub fn try_recv(&mut self) -> Result<StreamItem, mpsc::error::TryRecvError> {
        self.inner.try_recv()
    }

    /// Waits for the next notification, [`StreamItem::Overflowed`], or stream end (`None`).
    /// Cancellation-safe: dropping the future before completion loses no item or wakeup.
    pub async fn recv(&mut self) -> Option<StreamItem> {
        loop {
            // Register the waiter before checking state so a concurrent `push`/`end` cannot
            // slip between the check and the await.
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.inner.try_recv() {
                Ok(item) => return Some(item),
                Err(mpsc::error::TryRecvError::Disconnected) => return None,
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
            notified.await;
        }
    }
}

impl Drop for StreamReceiver {
    fn drop(&mut self) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.receiver_dropped = true;
        state.queue.clear();
        state.queued_bytes = 0;
    }
}

/// The listeners for notifications that name a call or a stream, by [`Listen`]'s key.
pub(super) type Streams = Arc<Mutex<HashMap<String, Arc<StreamInner>>>>;

/// What a notification names that someone may listen for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listen {
    /// The call with this ID: a command's output while it runs.
    Call(i64),
    /// The stream with this token: the parts of a command's standard input.
    Stream(String),
}

impl Listen {
    pub(super) fn key(&self) -> String {
        match self {
            Listen::Call(id) => format!("call:{id}"),
            Listen::Stream(token) => format!("stream:{token}"),
        }
    }

    /// What `params` names when `method` is `stream.chunk`. Other notifications (such as
    /// `cancel`) must never be consumed by stream listeners even when peer-allocated numeric
    /// call IDs overlap.
    pub(super) fn of(method: &str, params: &Value) -> Option<Listen> {
        if method != crate::wire::Method::StreamChunk.name() {
            return None;
        }
        if let Some(id) = params.get("call").and_then(Value::as_i64) {
            return Some(Listen::Call(id));
        }
        params
            .get("stream")
            .and_then(Value::as_str)
            .map(|s| Listen::Stream(s.to_owned()))
    }
}

/// Uniform `stream.chunk` sequence and EOF validator shared across `remote_output`,
/// `role_http`, and `serve_run`.
#[derive(Debug, Default)]
pub(crate) struct StreamTracker {
    next_seq: u64,
    eof_seen: bool,
}

impl StreamTracker {
    /// Validates `part`'s sequence number and EOF state.
    ///
    /// Returns `Ok(true)` when `part` is the terminal `eof: true` frame (after validating
    /// `seq == next_seq`), `Ok(false)` for non-terminal chunks, or an error message on
    /// sequence gap, duplicate EOF, or late chunk after EOF.
    pub(crate) fn accept(&mut self, part: &crate::wire::Part) -> Result<bool, String> {
        if self.eof_seen {
            return Err(format!("chunk {} arrived after EOF", part.seq));
        }
        if part.seq != self.next_seq {
            return Err(format!(
                "chunk {} came where {} was due",
                part.seq, self.next_seq
            ));
        }
        self.next_seq += 1;
        if part.eof {
            self.eof_seen = true;
        }
        Ok(part.eof)
    }
}

/// Why a call has no answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CallError {
    /// The process answered with an error.
    #[error("{}", .0.message)]
    Answered(Box<crate::frame::RpcError>),
    /// The connection ended; the reason says why.
    #[error("the connection ended: {0}")]
    Ended(Ended),
    /// The process is not reading what the host writes.
    #[error(
        "the process is not reading its input: {} frames are waiting",
        crate::frame::QUEUE
    )]
    Full,
    /// The answer is not the shape the method answers.
    #[error("the answer does not decode: {0}")]
    Shape(String),
}

/// Why a connection ended.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Ended {
    /// The process closed its output, which it does as it exits.
    #[error("the process closed its output")]
    Closed,
    /// A frame broke the protocol; the host can no longer trust what the process says.
    #[error("{0}")]
    Violation(String),
    /// The host closed it.
    #[error("the host closed the connection")]
    Stopped,
}

impl Ended {
    /// Whether the process broke the protocol, rather than ended.
    pub fn violated(&self) -> bool {
        matches!(self, Ended::Violation(_))
    }
}

/// A request the process sent, which the host answers through [`crate::frame::Conn::answer`].
#[derive(Debug, Clone)]
pub struct Incoming {
    pub id: i64,
    pub method: String,
    pub params: serde_json::Value,
}

/// A notification the process sent.
#[derive(Debug, Clone)]
pub struct Notice {
    pub method: String,
    pub params: serde_json::Value,
}
