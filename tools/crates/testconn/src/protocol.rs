//! Stdio JSON-RPC 2.0 extension host protocol framing and bidirectional connection.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_contract::ErrorCode;

use crate::TestConnError;
use crate::bundle::ProtocolRange;

/// Host protocol version spoken by this build.
pub const VERSION: i32 = 1;
/// Maximum byte length of one frame, including its trailing LF.
pub const MAX_FRAME_BYTES: usize = 4 << 20;
/// Bounded frame queue depth (kept for parity with Go constants).
pub const QUEUE_FRAMES: usize = 64;

/// JSON-RPC method names.
pub const METHOD_HELLO: &str = "hello";
/// Readiness probe method.
pub const METHOD_PROBE: &str = "probe";
/// Capability invocation method.
pub const METHOD_INVOKE: &str = "invoke";
/// Invocation cancellation notification.
pub const METHOD_CANCEL: &str = "cancel";
/// Invocation progress notification.
pub const METHOD_PROGRESS: &str = "progress";
/// Process-to-host interaction ask request.
pub const METHOD_ASK: &str = "ask";

/// JSON-RPC parse error code.
pub const CODE_PARSE: i32 = -32700;
/// JSON-RPC invalid request code.
pub const CODE_INVALID_REQUEST: i32 = -32600;
/// JSON-RPC method not found code.
pub const CODE_METHOD_NOT_FOUND: i32 = -32601;
/// JSON-RPC invalid params code.
pub const CODE_INVALID_PARAMS: i32 = -32602;
/// Typed failure error code carrying a [`Detail`] payload.
pub const CODE_FAILED: i32 = -32000;

/// Ask outcome: the person answered the interaction attempt.
pub const ASK_ANSWERED: &str = "answered";
/// Ask outcome: the operation was cancelled before an answer arrived.
pub const ASK_CANCELLED: &str = "cancelled";
/// Ask outcome: the operation failed or expired before an answer arrived.
pub const ASK_FAILED: &str = "failed";

/// One JSON-RPC 2.0 frame.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    /// Always `"2.0"`.
    pub jsonrpc: String,
    /// Request/response identifier (omitted on notifications).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    /// Method name on requests and notifications.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Raw JSON parameters on requests and notifications.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
    /// Raw JSON result on successful responses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Error object on failed responses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

/// JSON-RPC error object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcError {
    /// Numeric JSON-RPC or server error code.
    pub code: i32,
    /// Human-readable error message.
    pub message: String,
    /// Typed failure detail when `code == CODE_FAILED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Detail>,
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Contract `ErrorDetail` shape carried inside a typed failure response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detail {
    /// Contract error code.
    pub code: ErrorCode,
    /// Machine-readable reason code.
    pub reason: String,
    /// Human-readable message.
    pub message: String,
    /// Optional remediation hint.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hint: String,
}

/// Constructs a typed [`RpcError`] with code [`CODE_FAILED`].
pub fn failed(
    code: ErrorCode,
    reason: impl Into<String>,
    message: impl Into<String>,
    hint: impl Into<String>,
) -> RpcError {
    let msg = message.into();
    RpcError {
        code: CODE_FAILED,
        message: msg.clone(),
        data: Some(Detail {
            code,
            reason: reason.into(),
            message: msg,
            hint: hint.into(),
        }),
    }
}

/// Parameters sent by the host with `hello`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloParams {
    /// Host protocol version range supported by the host.
    pub protocol: ProtocolRange,
}

/// Result returned by the connector in response to `hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloResult {
    /// Negotiated protocol version.
    pub protocol: i32,
    /// Canonical bundle manifest digest (`sha256:...`).
    pub bundle: String,
    /// Provided capability identifiers.
    pub capabilities: Vec<String>,
}

/// Result returned in response to `probe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    /// Whether the connector is ready to accept invocations.
    pub ready: bool,
    /// Optional explanation when not ready.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// Parameters sent by the host with `invoke`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvokeParams {
    /// Operation identifier.
    pub operation: String,
    /// Capability identifier.
    pub capability: String,
    /// Raw JSON capability arguments.
    pub arguments: Value,
    /// Pinned generations map.
    #[serde(default)]
    pub pinned: Value,
    /// RFC 3339 deadline timestamp.
    pub deadline: String,
}

/// Result returned for a completed `invoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvokeResult {
    /// Machine data conforming to `schema_out`.
    pub data: Value,
    /// One-line human summary.
    pub summary: String,
    /// Bulk fields spilled to kernel artifacts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spill: Option<BTreeSpill>,
}

/// Ordered map of spilled member names to full text bodies.
pub type BTreeSpill = std::collections::BTreeMap<String, String>;

/// Parameters for the `cancel` notification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CancelParams {
    /// Operation identifier to cancel.
    pub operation: String,
}

/// Parameters for the `progress` notification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressParams {
    /// Operation identifier.
    pub operation: String,
    /// Current stage label.
    pub stage: String,
    /// Completed step count.
    pub completed: i32,
    /// Total step count.
    pub total: i32,
}

/// Parameters sent by the connector with `ask`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskParams {
    /// Operation identifier raising the ask.
    pub operation: String,
    /// Interaction kind (`"confirm"`).
    pub kind: String,
    /// Subject identifier.
    pub subject: String,
    /// Human-readable purpose text.
    pub purpose: String,
    /// Where the interaction appears (`"app"`).
    pub place: String,
    /// Optional account identifier.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub account: String,
    /// Secret path (`"none"`).
    pub secret_path: String,
    /// Expiry duration in seconds.
    pub expiry_seconds: i32,
}

/// Host response to an `ask` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskResult {
    /// Outcome (`"answered"`, `"cancelled"`, or `"failed"`).
    pub outcome: String,
    /// Assigned interaction attempt ID.
    pub attempt: String,
    /// Optional typed error when the operation ended without an answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Detail>,
}

/// Reads newline-delimited frames split strictly on LF (`\n`), bounded by `limit`.
#[derive(Debug)]
pub struct FrameReader<R> {
    reader: BufReader<R>,
    limit: usize,
}

impl<R: std::io::Read> FrameReader<R> {
    /// Creates a frame reader bounded by `limit` bytes (`MAX_FRAME_BYTES` when `limit == 0`).
    pub fn new(inner: R, limit: usize) -> Self {
        let effective = if limit == 0 { MAX_FRAME_BYTES } else { limit };
        Self {
            reader: BufReader::with_capacity(64 << 10, inner),
            limit: effective,
        }
    }

    /// Reads the next frame without its trailing LF. Returns `Ok(None)` on clean EOF.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, TestConnError> {
        let mut frame = Vec::new();
        loop {
            let chunk = self
                .reader
                .fill_buf()
                .map_err(|e| TestConnError::Message(format!("read frame: {e}")))?;
            if chunk.is_empty() {
                if frame.is_empty() {
                    return Ok(None);
                }
                return Err(TestConnError::Message("unexpected EOF".to_owned()));
            }
            if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if frame.len() + take > self.limit {
                    self.reader.consume(take);
                    return Err(TestConnError::Message(format!(
                        "a frame is longer than {MAX_FRAME_BYTES} bytes"
                    )));
                }
                frame.extend_from_slice(&chunk[..pos]);
                self.reader.consume(take);
                return Ok(Some(frame));
            }
            let len = chunk.len();
            if frame.len() + len > self.limit {
                self.reader.consume(len);
                return Err(TestConnError::Message(format!(
                    "a frame is longer than {MAX_FRAME_BYTES} bytes"
                )));
            }
            frame.extend_from_slice(chunk);
            self.reader.consume(len);
        }
    }
}

/// Shared sender side of a bidirectional JSON-RPC connection.
#[derive(Clone)]
pub(crate) struct PeerSender {
    state: Arc<Mutex<PeerState>>,
}

struct PeerState {
    writer: Box<dyn Write + Send>,
    next_id: i64,
    pending: HashMap<i64, mpsc::Sender<Message>>,
    closed: Option<String>,
}

impl std::fmt::Debug for PeerSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerSender").finish_non_exhaustive()
    }
}

impl PeerSender {
    pub(crate) fn new(writer: Box<dyn Write + Send>) -> Self {
        Self {
            state: Arc::new(Mutex::new(PeerState {
                writer,
                next_id: 0,
                pending: HashMap::new(),
                closed: None,
            })),
        }
    }

    pub(crate) fn send_message(&self, msg: &Message) -> Result<(), TestConnError> {
        let mut bytes = serde_json::to_vec(msg)
            .map_err(|e| TestConnError::Message(format!("encode frame: {e}")))?;
        if bytes.len() + 1 > MAX_FRAME_BYTES {
            return Err(TestConnError::Message(format!(
                "a frame is longer than {MAX_FRAME_BYTES} bytes"
            )));
        }
        bytes.push(b'\n');
        let mut guard = self
            .state
            .lock()
            .map_err(|_| TestConnError::Message("connection lock poisoned".to_owned()))?;
        if let Some(reason) = &guard.closed {
            return Err(TestConnError::Message(format!(
                "the connection ended: {reason}"
            )));
        }
        guard.writer.write_all(&bytes).map_err(|e| {
            let reason = format!("writing to the peer: {e}");
            guard.closed = Some(reason.clone());
            TestConnError::Message(reason)
        })?;
        guard.writer.flush().map_err(|e| {
            let reason = format!("flushing to the peer: {e}");
            guard.closed = Some(reason.clone());
            TestConnError::Message(reason)
        })?;
        Ok(())
    }

    pub(crate) fn notify<T: Serialize>(
        &self,
        method: &str,
        params: &T,
    ) -> Result<(), TestConnError> {
        let raw = serde_json::to_value(params)
            .map_err(|e| TestConnError::Message(format!("encode notification params: {e}")))?;
        self.send_message(&Message {
            jsonrpc: "2.0".to_owned(),
            id: None,
            method: Some(method.to_owned()),
            params: Some(raw),
            result: None,
            error: None,
        })
    }

    pub(crate) fn call<P: Serialize, R: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        params: &P,
        cancelled: &AtomicBool,
        deadline_remaining: Duration,
    ) -> Result<Result<R, RpcError>, TestConnError> {
        let raw = serde_json::to_value(params)
            .map_err(|e| TestConnError::Message(format!("encode call params: {e}")))?;
        let (tx, rx) = mpsc::channel();
        let id = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| TestConnError::Message("connection lock poisoned".to_owned()))?;
            if let Some(reason) = &guard.closed {
                return Err(TestConnError::Message(format!(
                    "the connection ended: {reason}"
                )));
            }
            guard.next_id += 1;
            let id = guard.next_id;
            guard.pending.insert(id, tx);
            id
        };
        let msg = Message {
            jsonrpc: "2.0".to_owned(),
            id: Some(id),
            method: Some(method.to_owned()),
            params: Some(raw),
            result: None,
            error: None,
        };
        if let Err(err) = self.send_message(&msg) {
            if let Ok(mut guard) = self.state.lock() {
                guard.pending.remove(&id);
            }
            return Err(err);
        }
        let started = sw_tools_core::time::monotonic_elapsed();
        let reply = loop {
            if cancelled.load(Ordering::Acquire) {
                if let Ok(mut guard) = self.state.lock() {
                    guard.pending.remove(&id);
                }
                return Err(TestConnError::Message("context canceled".to_owned()));
            }
            let elapsed = sw_tools_core::time::monotonic_elapsed().saturating_sub(started);
            let Some(rem) = deadline_remaining
                .checked_sub(elapsed)
                .filter(|d| !d.is_zero())
            else {
                if let Ok(mut guard) = self.state.lock() {
                    guard.pending.remove(&id);
                }
                return Err(TestConnError::Message(
                    "context deadline exceeded".to_owned(),
                ));
            };
            match rx.recv_timeout(rem.min(Duration::from_millis(25))) {
                Ok(msg) => break msg,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let reason = self
                        .state
                        .lock()
                        .ok()
                        .and_then(|g| g.closed.clone())
                        .unwrap_or_else(|| "EOF".to_owned());
                    return Err(TestConnError::Message(format!(
                        "the connection ended: {reason}"
                    )));
                }
            }
        };
        if let Some(err) = reply.error {
            return Ok(Err(err));
        }
        let value = reply.result.unwrap_or(Value::Null);
        let decoded: R = serde_json::from_value(value)
            .map_err(|e| TestConnError::Message(format!("decode {method} result: {e}")))?;
        Ok(Ok(decoded))
    }

    pub(crate) fn deliver_response(&self, id: i64, msg: Message) {
        let sender = self
            .state
            .lock()
            .ok()
            .and_then(|mut g| g.pending.remove(&id));
        if let Some(tx) = sender {
            let _ = tx.send(msg);
        }
    }

    pub(crate) fn close_pending(&self, reason: &str) {
        if let Ok(mut guard) = self.state.lock() {
            if guard.closed.is_none() {
                guard.closed = Some(reason.to_owned());
            }
            guard.pending.clear();
        }
    }

    pub(crate) fn close(&self, reason: &str) {
        self.close_pending(reason);
    }

    pub(crate) fn send_reply(&self, msg: &Message) -> Result<(), TestConnError> {
        let mut bytes = serde_json::to_vec(msg)
            .map_err(|e| TestConnError::Message(format!("encode frame: {e}")))?;
        if bytes.len() + 1 > MAX_FRAME_BYTES {
            return Err(TestConnError::Message(format!(
                "a frame is longer than {MAX_FRAME_BYTES} bytes"
            )));
        }
        bytes.push(b'\n');
        let mut guard = self
            .state
            .lock()
            .map_err(|_| TestConnError::Message("connection lock poisoned".to_owned()))?;
        guard
            .writer
            .write_all(&bytes)
            .map_err(|e| TestConnError::Message(format!("writing to the peer: {e}")))?;
        guard
            .writer
            .flush()
            .map_err(|e| TestConnError::Message(format!("flushing to the peer: {e}")))?;
        Ok(())
    }

    pub(crate) fn write_raw(&self, bytes: &[u8]) -> std::io::Result<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| std::io::Error::other("connection lock poisoned"))?;
        guard.writer.write_all(bytes)?;
        guard.writer.flush()
    }
}

/// Parses one JSON-RPC 2.0 frame, refusing empty lines, invalid JSON, wrong version,
/// or frames with neither `method` nor `id`.
pub fn parse_frame(frame: &[u8]) -> Result<Message, TestConnError> {
    if frame.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(TestConnError::Message(
            "an empty frame: each line is one JSON-RPC document".to_owned(),
        ));
    }
    let msg: Message = serde_json::from_slice(frame).map_err(|_| {
        let preview = String::from_utf8_lossy(&frame[..frame.len().min(120)]);
        TestConnError::Message(format!(
            "a frame that is not a JSON-RPC 2.0 document: {preview:?}"
        ))
    })?;
    if msg.jsonrpc != "2.0" {
        let preview = String::from_utf8_lossy(&frame[..frame.len().min(120)]);
        return Err(TestConnError::Message(format!(
            "a frame that is not a JSON-RPC 2.0 document: {preview:?}"
        )));
    }
    if msg.method.as_deref().is_none_or(str::is_empty) && msg.id.is_none() {
        return Err(TestConnError::Message(
            "a frame with neither a method nor an ID".to_owned(),
        ));
    }
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_split_only_on_lf_and_are_bounded() {
        let input = b"{\"a\":1}\r\n{\"b\":\"x\\ny\"}\n".to_vec();
        let mut reader = FrameReader::new(input.as_slice(), 64);
        assert_eq!(
            reader.next_frame().expect("first"),
            Some(br#"{"a":1}"#.iter().copied().chain(*b"\r").collect())
        );
        assert_eq!(
            reader.next_frame().expect("second"),
            Some(br#"{"b":"x\ny"}"#.to_vec())
        );
        assert_eq!(reader.next_frame().expect("eof"), None);

        let long = format!("{}\n", "x".repeat(200));
        let mut long_reader = FrameReader::new(long.as_bytes(), 64);
        assert!(
            long_reader
                .next_frame()
                .expect_err("oversized")
                .to_string()
                .contains("longer than")
        );

        let mut cut = FrameReader::new(br#"{"a":1}"#.as_slice(), 64);
        assert!(
            cut.next_frame()
                .expect_err("no LF")
                .to_string()
                .contains("unexpected EOF")
        );
    }

    #[test]
    fn non_jsonrpc_2_frame_is_refused() {
        let err = parse_frame(br#"{"jsonrpc":"1.0"}"#).expect_err("bad version");
        assert!(err.to_string().contains("not a JSON-RPC 2.0 document"));
        assert!(parse_frame(b"   ").is_err());
        assert!(parse_frame(br#"{"jsonrpc":"2.0"}"#).is_err());
    }
}
