//! The framing both sides of the extension host protocol speak (capabilities.md, "Module
//! lifecycle"; provider-kinds-k2.md, "The wire protocol"): framed, versioned JSON-RPC 2.0
//! between `forged` and a bundle's supervised process over the process's standard input and
//! output. One frame is one JSON document on one line, split only on LF, at most
//! [`MAX_FRAME`] bytes with its LF. Protocol 1's methods are the Go host's, so a connector
//! written for it, such as `forge-testconn`, speaks to this one unchanged:
//!
//! - `hello`, `probe`, `invoke` and the notification `cancel`, from the host;
//! - `progress` (a notification) and `ask`, from the process. Protocol 1's `secret.redeem` is
//!   gone (K3, F143): a bundle holds no secret, and reaches a service through the broker.
//!
//! Protocol 2 adds the provider methods ([`crate::wire`]). The same connection serves both
//! sides: the daemon's host and a provider's process each open one over their pipes.
//!
//! A frame over the bound, a frame that is not a JSON-RPC 2.0 document, or an empty line
//! breaks the connection: the reader stops and every call still waiting fails with why.
//! Writes go through one bounded queue. A call or a notification made with [`Conn::call`] or
//! [`Conn::notify`] fails at once when the queue is full, so a process that stops reading
//! never holds its caller; the `_waiting` forms wait for room, for the parts of one stream.
//! A notification that names a call (`call`) or a stream (`stream`) someone listens for goes
//! to that listener, in order; any other goes to the inbox.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};

#[path = "frame_stream.rs"]
mod stream;

pub(crate) use stream::StreamTracker;
pub use stream::{Listen, MAX_STREAM_BYTES, MAX_STREAM_FRAMES, StreamItem, StreamReceiver};
use stream::{StreamInner, Streams};

/// The single authority for host protocol versions this build speaks: 1 (capability bundles)
/// through 2 (provider bundles).
pub const SUPPORTED: std::ops::RangeInclusive<i64> = 1..=2;

/// The newest host protocol this build speaks: derived from [`SUPPORTED`].
pub const VERSION: i64 = *SUPPORTED.end();

/// The oldest host protocol this build speaks: derived from [`SUPPORTED`].
pub const MIN_VERSION: i64 = *SUPPORTED.start();

/// The longest frame, its LF included.
pub const MAX_FRAME: usize = 4 << 20;

/// The frames waiting to be written to a process.
pub const QUEUE: usize = 64;

/// The most a peer may leave waiting on this side (provider-kinds-k4.md, decision 9): its
/// requests not yet answered, and its notifications that no listener has taken. Past it the
/// connection breaks as a protocol violation, and the module host kills the process. A
/// notification for a listener goes into that listener's own bounded buffer
/// ([`MAX_STREAM_FRAMES`], [`MAX_STREAM_BYTES`]) without blocking the connection reader, so
/// one slow or unread listener never stalls sibling calls (F186).
pub const MAX_WAITING: usize = 256;

/// The methods, derived from [`crate::wire::Method`].
pub const HELLO: &str = crate::wire::Method::Hello.name();
pub const PROBE: &str = crate::wire::Method::Probe.name();
pub const INVOKE: &str = crate::wire::Method::Invoke.name();
pub const CANCEL: &str = crate::wire::Method::Cancel.name();
pub const ASK: &str = crate::wire::Method::Ask.name();
pub use crate::host_wire::method::{HOST_CURSOR_ACK, HOST_CURSOR_READ, HOST_INVOKE, HOST_VIEW};

/// JSON-RPC's own error codes, and the one for a typed failure.
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const FAILED: i64 = -32000;

/// One frame: a request (method and ID), a notification (method alone) or a response (ID
/// with a result or an error).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Message {
    jsonrpc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    params: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<RpcError>,
}

/// A JSON-RPC error; a typed failure carries the contract's `ErrorDetail` shape as data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Box<Detail>>,
}

/// Provider-scoped refusal fields matching `contract/openapi.yaml`'s `ErrorDetail.provider`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderDetail {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constraint: Option<String>,
}

impl ProviderDetail {
    pub fn is_empty(&self) -> bool {
        self.action.is_none() && self.resource.is_none() && self.constraint.is_none()
    }
}

/// A failure as a process reports it: aligned with `contract/openapi.yaml`'s `ErrorDetail`
/// (`code`, `reason`, `message`, `hint`, `retryable`, `next_action`, and nested `provider`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detail {
    pub code: String,
    pub reason: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retryable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderDetail>,
}

pub use stream::{CallError, Ended, Incoming, Notice};

type Pending = Arc<Mutex<HashMap<i64, oneshot::Sender<Result<Value, CallError>>>>>;

/// The host's side of one connection: it calls and notifies the process, and hands what
/// the process sends to its supervisor.
#[derive(Clone)]
pub struct Conn {
    queue: mpsc::Sender<Vec<u8>>,
    pending: Pending,
    streams: Streams,
    next: Arc<Mutex<i64>>,
    ended: watch::Receiver<Option<Ended>>,
    closer: Arc<dyn Fn(Ended) + Send + Sync>,
    /// The peer's requests not yet answered.
    unanswered: Arc<std::sync::atomic::AtomicUsize>,
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conn")
            .field("ended", &*self.ended.borrow())
            .finish_non_exhaustive()
    }
}

/// What a connection delivers to its supervisor beside the answers to its own calls.
#[derive(Debug)]
pub struct Inbox {
    pub requests: mpsc::UnboundedReceiver<Incoming>,
    /// At most [`MAX_WAITING`] wait here; one more breaks the connection.
    pub notices: mpsc::Receiver<Notice>,
}

/// Waits until the connection has ended, holding no borrow across a wait.
async fn until_ended(ended: &mut watch::Receiver<Option<Ended>>) {
    loop {
        if ended.borrow_and_update().is_some() {
            return;
        }
        if ended.changed().await.is_err() {
            return;
        }
    }
}

/// Reads one frame of at most `limit` bytes without its LF; none at the end of input.
async fn frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<Option<Vec<u8>>, Ended> {
    let mut line = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| Ended::Violation(format!("reading the process's output: {e}")))?;
        if available.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err(Ended::Violation(
                    "the process's output ended inside a frame".into(),
                ))
            };
        }
        let (taken, done) = match available.iter().position(|b| *b == b'\n') {
            Some(at) => (at + 1, true),
            None => (available.len(), false),
        };
        if line.len() + taken > limit {
            return Err(Ended::Violation(format!(
                "a frame is longer than {limit} bytes"
            )));
        }
        line.extend_from_slice(&available[..taken]);
        reader.consume(taken);
        if done {
            line.pop();
            return Ok(Some(line));
        }
    }
}

impl Conn {
    /// A connection reading frames from `reader` and writing to `writer`, served on the
    /// current runtime until either side ends it.
    pub fn open<R, W>(reader: R, writer: W) -> (Conn, Inbox)
    where
        R: AsyncBufRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (queue, mut queued) = mpsc::channel::<Vec<u8>>(QUEUE);
        let (end, ended) = watch::channel(None);
        let end = Arc::new(end);
        let pending: Pending = Arc::default();
        let streams: Streams = Arc::default();
        let (requests_tx, requests) = mpsc::unbounded_channel();
        let (notices_tx, notices) = mpsc::channel(MAX_WAITING);
        let unanswered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reader_unanswered = unanswered.clone();
        let closer: Arc<dyn Fn(Ended) + Send + Sync> = Arc::new({
            let end = end.clone();
            let pending = pending.clone();
            let streams = streams.clone();
            move |why: Ended| {
                end.send_if_modified(|current| {
                    if current.is_some() {
                        return false;
                    }
                    *current = Some(why.clone());
                    true
                });
                let waiting: Vec<_> = pending
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .drain()
                    .collect();
                for (_, reply) in waiting {
                    let _ = reply.send(Err(CallError::Ended(why.clone())));
                }
                let listening: Vec<_> = streams
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .drain()
                    .collect();
                for (_, stream) in listening {
                    stream.end();
                }
            }
        });
        let close_writer = closer.clone();
        let mut writer_ended = ended.clone();
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(spawn): a session's frame writer task, detached"
        )]
        tokio::spawn(async move {
            let mut writer = writer;
            loop {
                tokio::select! {
                    () = until_ended(&mut writer_ended) => return,
                    frame = queued.recv() => {
                        let Some(frame) = frame else { return };
                        if let Err(e) = writer.write_all(&frame).await.and(writer.flush().await) {
                            close_writer(Ended::Violation(format!("writing to the process: {e}")));
                            return;
                        }
                    }
                }
            }
        });
        let reader_pending = pending.clone();
        let reader_streams = streams.clone();
        let mut reader_ended = ended.clone();
        let close_reader = closer.clone();
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(spawn): a session's closer task, detached"
        )]
        tokio::spawn(async move {
            let closer = close_reader;
            let mut reader = reader;
            loop {
                let next = tokio::select! {
                    () = until_ended(&mut reader_ended) => return,
                    next = frame(&mut reader, MAX_FRAME) => next,
                };
                let line = match next {
                    Ok(Some(line)) => line,
                    Ok(None) => return closer(Ended::Closed),
                    Err(why) => return closer(why),
                };
                if line.iter().all(u8::is_ascii_whitespace) {
                    return closer(Ended::Violation(
                        "an empty frame: each line is one JSON-RPC document".into(),
                    ));
                }
                let message: Message = match serde_json::from_slice(&line) {
                    Ok(m @ Message { .. }) if m.jsonrpc == "2.0" => m,
                    _ => {
                        let shown: String =
                            String::from_utf8_lossy(&line).chars().take(120).collect();
                        return closer(Ended::Violation(format!(
                            "a frame that is not a JSON-RPC 2.0 document: {shown:?}"
                        )));
                    }
                };
                match (message.method, message.id) {
                    (Some(method), Some(id)) => {
                        let waiting =
                            reader_unanswered.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                        if waiting > MAX_WAITING && !cfg!(feature = "planted") {
                            return closer(Ended::Violation(format!(
                                "it left more than {MAX_WAITING} requests waiting for an answer"
                            )));
                        }
                        let _ = requests_tx.send(Incoming {
                            id,
                            method,
                            params: message.params.unwrap_or(Value::Null),
                        });
                    }
                    (Some(method), None) => {
                        let params = message.params.unwrap_or(Value::Null);
                        let listener = Listen::of(&method, &params).and_then(|l| {
                            reader_streams
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .get(&l.key())
                                .cloned()
                        });
                        match listener {
                            // A listener has its own bounded buffer and never blocks the
                            // connection reader: if one stream consumer falls behind or stops
                            // reading, sibling calls on this connection keep receiving their
                            // answers and requests (F186).
                            Some(listener) => {
                                listener.push(params, line.len());
                            }
                            None => match notices_tx.try_send(Notice { method, params }) {
                                Err(mpsc::error::TrySendError::Full(_))
                                    if !cfg!(feature = "planted") =>
                                {
                                    return closer(Ended::Violation(format!(
                                        "it left more than {MAX_WAITING} notifications waiting"
                                    )));
                                }
                                Ok(()) | Err(_) => {}
                            },
                        }
                    }
                    (None, Some(id)) => {
                        let reply = reader_pending
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .remove(&id);
                        if let Some(reply) = reply {
                            let answer = match message.error {
                                Some(error) => Err(CallError::Answered(Box::new(error))),
                                None => Ok(message.result.unwrap_or(Value::Null)),
                            };
                            let _ = reply.send(answer);
                        }
                    }
                    (None, None) => {
                        return closer(Ended::Violation(
                            "a frame with neither a method nor an ID".into(),
                        ));
                    }
                }
            }
        });
        (
            Conn {
                queue,
                pending,
                streams,
                next: Arc::default(),
                ended,
                closer,
                unanswered,
            },
            Inbox { requests, notices },
        )
    }

    /// The frame of `message` with its LF, or why it cannot be sent.
    fn frame(&self, message: &Message) -> Result<Vec<u8>, CallError> {
        if let Some(why) = self.ended.borrow().clone() {
            return Err(CallError::Ended(why));
        }
        let mut text = serde_json::to_vec(message).map_err(|e| CallError::Shape(e.to_string()))?;
        if text.len() + 1 > MAX_FRAME {
            return Err(CallError::Shape(format!(
                "a frame of {} bytes is over the bound",
                text.len()
            )));
        }
        text.push(b'\n');
        Ok(text)
    }

    fn send(&self, message: &Message) -> Result<(), CallError> {
        let text = self.frame(message)?;
        self.queue.try_send(text).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => CallError::Full,
            mpsc::error::TrySendError::Closed(_) => CallError::Ended(Ended::Stopped),
        })
    }

    /// Sends `message`, waiting for room in the queue.
    async fn send_waiting(&self, message: &Message) -> Result<(), CallError> {
        let text = self.frame(message)?;
        let mut ended = self.ended.clone();
        tokio::select! {
            sent = self.queue.send(text) => sent.map_err(|_| CallError::Ended(Ended::Stopped)),
            () = until_ended(&mut ended) => Err(CallError::Ended(
                ended.borrow().clone().unwrap_or(Ended::Stopped),
            )),
        }
    }

    /// The ID the next call takes. [`Conn::call_as`] sends a call under it, so a caller
    /// can make ready what the call's peer may ask about before the call is written.
    pub fn reserve(&self) -> i64 {
        let mut next = self.next.lock().unwrap_or_else(PoisonError::into_inner);
        *next += 1;
        *next
    }

    /// Sends a request under `id`, which [`Conn::reserve`] gave, and answers the future of
    /// what the process answers. An error here means nothing was written.
    pub fn call_as(
        &self,
        id: i64,
        method: &str,
        params: Value,
    ) -> Result<impl Future<Output = Result<Value, CallError>> + Send + 'static, CallError> {
        let (reply, answer) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, reply);
        let sent = self.send(&Message {
            jsonrpc: "2.0".into(),
            id: Some(id),
            method: Some(method.to_owned()),
            params: Some(params),
            result: None,
            error: None,
        });
        if let Err(error) = sent {
            self.forget(id);
            return Err(error);
        }
        let ended = self.ended.clone();
        Ok(async move {
            match answer.await {
                Ok(answer) => answer,
                Err(_) => Err(CallError::Ended(
                    ended.borrow().clone().unwrap_or(Ended::Stopped),
                )),
            }
        })
    }

    /// Sends a request under `id` as [`Conn::call_as`] does, waiting for room in the queue.
    pub async fn call_as_waiting(
        &self,
        id: i64,
        method: &str,
        params: Value,
    ) -> Result<impl Future<Output = Result<Value, CallError>> + Send + 'static, CallError> {
        let (reply, answer) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, reply);
        let sent = self
            .send_waiting(&Message {
                jsonrpc: "2.0".into(),
                id: Some(id),
                method: Some(method.to_owned()),
                params: Some(params),
                result: None,
                error: None,
            })
            .await;
        if let Err(error) = sent {
            self.forget(id);
            return Err(error);
        }
        let ended = self.ended.clone();
        Ok(async move {
            match answer.await {
                Ok(answer) => answer,
                Err(_) => Err(CallError::Ended(
                    ended.borrow().clone().unwrap_or(Ended::Stopped),
                )),
            }
        })
    }

    /// Sends a request, waiting for room in the queue, and answers what the peer answers.
    pub async fn call_waiting(&self, method: &str, params: Value) -> Result<Value, CallError> {
        self.call_as_waiting(self.reserve(), method, params)
            .await?
            .await
    }

    /// Sends a request and answers with what the process answers, or why it did not.
    pub fn call(
        &self,
        method: &str,
        params: Value,
    ) -> impl Future<Output = Result<Value, CallError>> + Send + 'static {
        let sent = self.call_as(self.reserve(), method, params);
        async move { sent?.await }
    }

    /// Stops waiting for the answer to call `id` and for its notifications: a caller that
    /// gave the call up.
    pub fn forget(&self, id: i64) {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
        self.unlisten(&Listen::Call(id));
    }

    /// The notifications that name `what`, in the order they arrive, from now until
    /// [`Conn::unlisten`]. Each listener has its own bounded buffer ([`MAX_STREAM_FRAMES`]
    /// frames, [`MAX_STREAM_BYTES`] bytes); a slow or unread listener overflows its own
    /// buffer instead of stalling the connection's reader for other calls (F186).
    pub fn listen(&self, what: &Listen) -> StreamReceiver {
        self.listen_bounded(what, MAX_STREAM_FRAMES, MAX_STREAM_BYTES)
    }

    /// Like [`Conn::listen`], with explicit per-listener frame and byte bounds.
    pub fn listen_bounded(
        &self,
        what: &Listen,
        max_frames: usize,
        max_bytes: usize,
    ) -> StreamReceiver {
        let inner = Arc::new(StreamInner::new(max_frames, max_bytes));
        let replaced = self
            .streams
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(what.key(), inner.clone());
        if let Some(old) = replaced {
            old.end();
        }
        StreamReceiver::new(inner)
    }

    /// Stops listening for `what`; its notifications go to the inbox again.
    pub fn unlisten(&self, what: &Listen) {
        if let Some(stream) = self
            .streams
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&what.key())
        {
            stream.end();
        }
    }

    fn notice(method: &str, params: Value) -> Message {
        Message {
            jsonrpc: "2.0".into(),
            id: None,
            method: Some(method.to_owned()),
            params: Some(params),
            result: None,
            error: None,
        }
    }

    /// Sends a notification.
    pub fn notify(&self, method: &str, params: Value) -> Result<(), CallError> {
        self.send(&Self::notice(method, params))
    }

    /// Sends a notification, waiting for room in the queue: one part of a stream.
    pub async fn notify_waiting(&self, method: &str, params: Value) -> Result<(), CallError> {
        self.send_waiting(&Self::notice(method, params)).await
    }

    fn reply(id: i64, answer: Result<Value, RpcError>) -> Message {
        let (result, error) = match answer {
            Ok(result) => (Some(result), None),
            Err(error) => (None, Some(error)),
        };
        Message {
            jsonrpc: "2.0".into(),
            id: Some(id),
            method: None,
            params: None,
            result,
            error,
        }
    }

    /// Answers a request the process sent.
    pub fn answer(&self, id: i64, answer: Result<Value, RpcError>) -> Result<(), CallError> {
        self.send(&Self::reply(id, answer))?;
        self.answered();
        Ok(())
    }

    /// One of the peer's requests is answered.
    fn answered(&self) {
        let _ = self.unanswered.try_update(
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
            |n| Some(n.saturating_sub(1)),
        );
    }

    /// Releases one incoming request's unanswered slot when its server-side handler
    /// is cancelled or dropped before sending a reply.
    pub fn abandon_unanswered(&self) {
        self.answered();
    }

    /// Tracks one incoming peer request so dropping the returned guard without
    /// marking it answered releases its unanswered slot.
    pub(crate) fn track_unanswered(&self) -> UnansweredGuard {
        UnansweredGuard {
            conn: self.clone(),
            answered: false,
        }
    }

    /// Answers a request the peer sent, waiting for room in the queue.
    pub async fn answer_waiting(
        &self,
        id: i64,
        answer: Result<Value, RpcError>,
    ) -> Result<(), CallError> {
        self.send_waiting(&Self::reply(id, answer)).await?;
        self.answered();
        Ok(())
    }
}

/// RAII guard for one incoming peer request on [`Conn`].
///
/// Constructed before spawning the request handler task and moved into it so
/// that aborting the task (for example via a `cancel` notification) before
/// [`Conn::answer_waiting`] succeeds still releases the `unanswered` slot.
pub(crate) struct UnansweredGuard {
    conn: Conn,
    answered: bool,
}

impl UnansweredGuard {
    pub(crate) fn mark_answered(&mut self) {
        self.answered = true;
    }
}

impl Drop for UnansweredGuard {
    fn drop(&mut self) {
        if !self.answered {
            self.conn.abandon_unanswered();
        }
    }
}

impl Conn {
    /// Ends the connection from the host's side: the writer stops, which closes the
    /// process's input, and every call still waiting fails.
    pub fn close(&self) {
        (self.closer)(Ended::Stopped);
    }

    /// Why the connection ended, once it has.
    pub fn ended(&self) -> Option<Ended> {
        self.ended.borrow().clone()
    }

    /// Waits until the connection ends and answers why.
    pub async fn closed(&self) -> Ended {
        let mut ended = self.ended.clone();
        until_ended(&mut ended).await;
        let why = ended.borrow().clone();
        why.unwrap_or(Ended::Stopped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    #[tokio::test]
    async fn frames_split_only_on_lf_and_are_bounded() {
        let text = b"{\"a\":\"x\\ny\"}\n{\"b\":1}\n";
        let mut reader = BufReader::new(&text[..]);
        let first = frame(&mut reader, 64).await.unwrap().unwrap();
        assert_eq!(first, b"{\"a\":\"x\\ny\"}");
        assert_eq!(frame(&mut reader, 64).await.unwrap().unwrap(), b"{\"b\":1}");
        assert_eq!(frame(&mut reader, 64).await.unwrap(), None);
        let long = [b'x'; 100];
        let mut reader = BufReader::new(&long[..]);
        assert!(frame(&mut reader, 64).await.unwrap_err().violated());
        let mut reader = BufReader::new(&b"{\"open\":"[..]);
        assert!(frame(&mut reader, 64).await.is_err());
    }

    #[tokio::test]
    async fn a_peer_that_leaves_more_than_its_bound_waiting_breaks_the_connection() {
        let (host_side, process_side) = tokio::io::duplex(1 << 20);
        let (host_read, host_write) = tokio::io::split(host_side);
        let (conn, mut inbox) = Conn::open(BufReader::new(host_read), host_write);
        let (_process_read, mut process_write) = tokio::io::split(process_side);
        // Answered requests leave nothing waiting.
        for id in 0..(MAX_WAITING as i64 + 10) {
            let ask = format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"ask\"}}\n");
            process_write.write_all(ask.as_bytes()).await.unwrap();
            let asked = inbox.requests.recv().await.unwrap();
            conn.answer(asked.id, Ok(Value::Null)).unwrap();
        }
        assert!(conn.ended().is_none());
        // Requests left unanswered past the bound break it.
        let mut flood = String::new();
        for id in 0..=(MAX_WAITING as i64) {
            flood.push_str(&format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"ask\"}}\n",
                1000 + id
            ));
        }
        if cfg!(feature = "planted") {
            return;
        }
        process_write.write_all(flood.as_bytes()).await.unwrap();
        let ended = conn.closed().await;
        assert!(ended.violated(), "{ended:?}");
        assert!(ended.to_string().contains("requests waiting"), "{ended}");
    }

    #[tokio::test]
    async fn a_listeners_notifications_wait_for_room_and_none_is_lost() {
        let (host_side, process_side) = tokio::io::duplex(1 << 20);
        let (host_read, host_write) = tokio::io::split(host_side);
        let (conn, _inbox) = Conn::open(BufReader::new(host_read), host_write);
        let (_process_read, mut process_write) = tokio::io::split(process_side);
        let mut parts = conn.listen(&Listen::Call(9));
        let total = MAX_WAITING * 3;
        let writer = tokio::spawn(async move {
            for seq in 0..total {
                let part = format!(
                    "{{\"jsonrpc\":\"2.0\",\"method\":\"stream.chunk\",\"params\":{{\"call\":9,\"seq\":{seq}}}}}\n"
                );
                process_write.write_all(part.as_bytes()).await.unwrap();
            }
            process_write
        });
        for seq in 0..total {
            let StreamItem::Item(part) = parts.recv().await.unwrap() else {
                panic!("unexpected overflow at seq {seq}");
            };
            assert_eq!(part["seq"], seq);
        }
        let _process_write = writer.await.unwrap();
        assert!(conn.ended().is_none());
    }

    #[tokio::test]
    async fn slow_unread_stream_listener_does_not_stall_sibling_calls() {
        let (host_side, process_side) = tokio::io::duplex(1 << 20);
        let (host_read, host_write) = tokio::io::split(host_side);
        let (conn, mut inbox) = Conn::open(BufReader::new(host_read), host_write);
        let (process_read, mut process_write) = tokio::io::split(process_side);
        let mut process_read = BufReader::new(process_read);

        // Register a stream listener and leave it completely unread.
        let mut stream = conn.listen(&Listen::Call(1));

        // Issue a sibling RPC call on the same connection.
        let sibling = tokio::spawn(conn.call(PROBE, Value::Null));
        let req = frame(&mut process_read, MAX_FRAME).await.unwrap().unwrap();
        let req: Value = serde_json::from_slice(&req).unwrap();
        let sibling_id = req["id"].as_i64().unwrap();

        // Flood the unread stream well past both MAX_WAITING and MAX_STREAM_FRAMES, then
        // send the sibling call's response and an incoming peer request on the same pipe.
        let flood_count = MAX_STREAM_FRAMES + 200;
        let mut wire = String::new();
        for seq in 0..flood_count {
            wire.push_str(&format!(
                "{{\"jsonrpc\":\"2.0\",\"method\":\"stream.chunk\",\"params\":{{\"call\":1,\"seq\":{seq}}}}}\n"
            ));
        }
        wire.push_str(&format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{sibling_id},\"result\":{{\"ready\":true}}}}\n"
        ));
        wire.push_str("{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"ask\",\"params\":{}}\n");
        process_write.write_all(wire.as_bytes()).await.unwrap();

        // Both the sibling response and the incoming peer request arrive promptly while
        // `stream` has not been read at all.
        let answer = sibling.await.unwrap().unwrap();
        assert_eq!(answer["ready"], true);
        let asked = inbox.requests.recv().await.unwrap();
        assert_eq!((asked.id, asked.method.as_str()), (42, "ask"));
        conn.answer(asked.id, Ok(Value::Null)).unwrap();

        // Draining the unread stream yields the intact prefix in order, then Overflowed, then None.
        for seq in 0..MAX_STREAM_FRAMES {
            let StreamItem::Item(part) = stream.recv().await.unwrap() else {
                panic!("expected buffered item at seq {seq}");
            };
            assert_eq!(part["seq"], seq);
        }
        assert_eq!(stream.recv().await, Some(StreamItem::Overflowed));
        assert_eq!(stream.recv().await, None);
        assert!(conn.ended().is_none());
    }

    #[tokio::test]
    async fn stream_listener_enforces_byte_bound_and_never_stalls_sibling_calls() {
        let (host_side, process_side) = tokio::io::duplex(1 << 20);
        let (host_read, host_write) = tokio::io::split(host_side);
        let (conn, _inbox) = Conn::open(BufReader::new(host_read), host_write);
        let (process_read, mut process_write) = tokio::io::split(process_side);
        let mut process_read = BufReader::new(process_read);

        // Byte cap allows only a small prefix even though frame cap is generous.
        let mut stream = conn.listen_bounded(&Listen::Call(2), 100, 1024);
        let sibling = tokio::spawn(conn.call(PROBE, Value::Null));
        let req = frame(&mut process_read, MAX_FRAME).await.unwrap().unwrap();
        let req: Value = serde_json::from_slice(&req).unwrap();
        let sibling_id = req["id"].as_i64().unwrap();

        let payload = "x".repeat(200);
        let mut wire = String::new();
        for seq in 0..10 {
            wire.push_str(&format!(
                "{{\"jsonrpc\":\"2.0\",\"method\":\"stream.chunk\",\"params\":{{\"call\":2,\"seq\":{seq},\"data\":\"{payload}\"}}}}\n"
            ));
        }
        wire.push_str(&format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{sibling_id},\"result\":{{\"ok\":true}}}}\n"
        ));
        process_write.write_all(wire.as_bytes()).await.unwrap();

        assert_eq!(sibling.await.unwrap().unwrap()["ok"], true);

        let mut received = Vec::new();
        while let Some(item) = stream.recv().await {
            match item {
                StreamItem::Item(part) => received.push(part["seq"].as_u64().unwrap()),
                StreamItem::Overflowed => {
                    assert_eq!(stream.recv().await, None);
                    break;
                }
            }
        }
        assert!(
            !received.is_empty() && received.len() < 10,
            "expected partial prefix bounded by bytes, got {received:?}"
        );
        let expected: Vec<u64> = (0..received.len() as u64).collect();
        assert_eq!(received, expected);
        assert!(conn.ended().is_none());
    }

    #[tokio::test]
    async fn a_call_is_answered_a_failure_is_typed_and_an_ended_peer_fails_what_waits() {
        let (host_side, process_side) = tokio::io::duplex(1 << 16);
        let (host_read, host_write) = tokio::io::split(host_side);
        let (conn, mut inbox) = Conn::open(BufReader::new(host_read), host_write);
        let (process_read, mut process_write) = tokio::io::split(process_side);
        let call =
            tokio::spawn(conn.call(HELLO, serde_json::json!({"protocol": {"min": 1, "max": 1}})));
        let failed = tokio::spawn(conn.call(PROBE, Value::Null));
        let mut process_read = BufReader::new(process_read);
        let first = frame(&mut process_read, MAX_FRAME).await.unwrap().unwrap();
        let first: Value = serde_json::from_slice(&first).unwrap();
        assert_eq!(first["method"], "hello");
        let second = frame(&mut process_read, MAX_FRAME).await.unwrap().unwrap();
        let second: Value = serde_json::from_slice(&second).unwrap();
        let reply = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"protocol\":1}}}}\n{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32000,\"message\":\"no\",\"data\":{{\"code\":\"failed\",\"reason\":\"X\",\"message\":\"no\"}}}}}}\n{{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ask\",\"params\":{{}}}}\n",
            first["id"], second["id"]
        );
        process_write.write_all(reply.as_bytes()).await.unwrap();
        assert_eq!(call.await.unwrap().unwrap()["protocol"], 1);
        match failed.await.unwrap() {
            Err(CallError::Answered(e)) => assert_eq!(e.data.expect("data").reason, "X"),
            other => panic!("{other:?}"),
        }
        let asked = inbox.requests.recv().await.unwrap();
        assert_eq!((asked.id, asked.method.as_str()), (7, "ask"));
        let waiting = tokio::spawn(conn.call(INVOKE, Value::Null));
        process_write.write_all(b"not json\n").await.unwrap();
        match waiting.await.unwrap() {
            Err(CallError::Ended(Ended::Violation(_))) => {}
            other => panic!("{other:?}"),
        }
        assert!(conn.ended().is_some_and(|e| e.violated()));
    }

    #[tokio::test]
    async fn overlapping_call_ids_route_cancel_to_inbox_and_stream_chunk_to_listener() {
        let (host_side, process_side) = tokio::io::duplex(1 << 16);
        let (host_read, host_write) = tokio::io::split(host_side);
        let (conn, mut inbox) = Conn::open(BufReader::new(host_read), host_write);
        let (_process_read, mut process_write) = tokio::io::split(process_side);

        // Listener registered for outbound call ID 1 (e.g. deps.http).
        let mut listener = conn.listen(&Listen::Call(1));

        // Peer sends cancel for its own overlapping call ID 1, followed by a stream.chunk
        // for outbound call ID 1.
        let frames = concat!(
            "{\"jsonrpc\":\"2.0\",\"method\":\"cancel\",\"params\":{\"call\":1}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"stream.chunk\",\"params\":{\"call\":1,\"seq\":0,\"bytes\":\"aGk=\"}}\n",
        );
        process_write.write_all(frames.as_bytes()).await.unwrap();

        let notice = inbox.notices.recv().await.expect("cancel notice in inbox");
        assert_eq!(notice.method, CANCEL);
        assert_eq!(notice.params["call"], 1);

        let StreamItem::Item(chunk) = listener.recv().await.expect("chunk on listener") else {
            panic!("expected stream item");
        };
        assert_eq!(chunk["call"], 1);
        assert_eq!(chunk["seq"], 0);
        assert_eq!(chunk["bytes"], "aGk=");
        assert!(listener.try_recv().is_err());
    }
}
