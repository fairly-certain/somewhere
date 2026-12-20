//! The host's protocol v2 client: one persistent connection, many concurrent calls.
//!
//! [`MuxClient::handshake`] opens the session over any byte stream (a Unix socket, a vsock
//! relay, the runtime's chunked HTTP stream); [`MuxClient::from_parts`] then starts one reader
//! thread that routes each reply to its caller by stream ID. Callers on any thread use
//! [`MuxClient::invoke`] with a typed request, or [`MuxClient::start`] to overlap calls. A guest
//! that answers the session request with `FAILURE` speaks v1 only:
//! [`CallError::Unsupported`] tells the caller to fall back to v1 `exec`.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, TryLockError, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::b64;
use crate::jsonw::DecodeError;
use crate::request::{Ready, Request, decode_ready, encode_request};
use crate::v2::{self, Assembler, CALL, CALL_BIN, CANCEL, FAILURE, Failure, RESULT, RESULT_BIN};
use crate::wire::{
    CasPutBinMeta, CasPutReq, CasPutResp, Method, TransferReadBinMeta, TransferReadBytes,
    TransferReadReq, TransferStageWriteBinMeta, TransferStageWriteReq, TransferStageWriteResp,
    Wire,
};
use crate::{client, frame};

/// Why a session or a call failed.
#[derive(Debug)]
pub enum CallError {
    /// The guest does not speak v2 (it refused the session), or lacks the method.
    Unsupported(String),
    /// The guest ran the call and reports it failed as a whole.
    Failure(Failure),
    /// The connection ended before the reply.
    Closed(String),
    Timeout,
    Io(io::Error),
    Decode(DecodeError),
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CallError::Unsupported(message) => {
                write!(f, "guest protocol v2 unsupported: {message}")
            }
            CallError::Failure(failure) => write!(f, "{}: {}", failure.code, failure.message),
            CallError::Closed(message) => write!(f, "guest connection closed: {message}"),
            CallError::Timeout => f.write_str("guest call timed out"),
            CallError::Io(error) => error.fmt(f),
            CallError::Decode(error) => write!(f, "guest reply undecodable: {error}"),
        }
    }
}

impl std::error::Error for CallError {}

impl From<io::Error> for CallError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => CallError::Timeout,
            _ => CallError::Io(error),
        }
    }
}

type Reply = Result<(u8, Vec<u8>), CallError>;

const STREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

struct Shared {
    writer: Mutex<Box<dyn Write + Send>>,
    pending: Mutex<Pending>,
    next: AtomicU32,
    /// Streams whose `CANCEL` waits for the writer. A cancel never waits on a writer another
    /// call holds: the holder sends it after its own frame.
    cancels: Mutex<Vec<u32>>,
    closer: Option<Box<dyn Fn() + Send + Sync>>,
}

#[derive(Default)]
struct Pending {
    calls: HashMap<u32, mpsc::Sender<Reply>>,
    closed: Option<String>,
}

impl Shared {
    fn fail_closed(&self, reason: String) {
        {
            let mut pending = self.pending();
            if pending.closed.is_none() {
                pending.closed = Some(reason.clone());
            }
            let closed = pending.closed.clone().unwrap_or(reason);
            for (_, sender) in pending.calls.drain() {
                let _ = sender.send(Err(CallError::Closed(closed.clone())));
            }
        }
        if let Some(closer) = &self.closer {
            closer();
        }
    }

    fn send(&self, stream: u32, kind: u8, data: &[u8]) -> io::Result<()> {
        let sent = v2::for_each_frame(stream, kind, data, |wire| {
            let mut writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
            writer.write_all(wire)?;
            writer.flush()?;
            self.write_cancels(&mut writer);
            Ok(())
        });
        if let Err(error) = &sent {
            self.fail_closed(error.to_string());
        } else {
            self.flush_cancels();
        }
        sent
    }

    fn take_cancels(&self) -> Vec<u32> {
        std::mem::take(&mut *self.cancels.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Writes the queued cancels; the caller holds the writer.
    fn write_cancels(&self, writer: &mut Box<dyn Write + Send>) {
        for stream in self.take_cancels() {
            if let Ok(wire) = v2::encode_frame(stream, CANCEL, &[]) {
                let _ = writer.write_all(&wire).and_then(|()| writer.flush());
            }
        }
    }

    /// Sends queued cancels if the writer is free. Every writer runs this after releasing it,
    /// so a cancel queued while it held the writer is never left behind.
    fn flush_cancels(&self) {
        loop {
            if self
                .cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
            {
                return;
            }
            let mut writer = match self.writer.try_lock() {
                Ok(writer) => writer,
                Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
                Err(TryLockError::WouldBlock) => return,
            };
            self.write_cancels(&mut writer);
        }
    }

    fn pending(&self) -> std::sync::MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn read_loop(&self, mut reader: Box<dyn Read + Send>) {
        let mut assembler = Assembler::new();
        let ended = loop {
            let message = v2::read_frame(&mut reader).and_then(|(h, d)| assembler.push(h, d));
            let (stream, kind, data) = match message {
                Ok(Some(message)) => message,
                Ok(None) => continue,
                Err(error) => break error.to_string(),
            };
            let Some(sender) = self.pending().calls.remove(&stream) else {
                continue; // A cancelled or timed-out call's late reply.
            };
            let reply = match kind {
                RESULT | RESULT_BIN => Ok((kind, data)),
                FAILURE => Err(CallError::Failure(Failure::decode(&data))),
                other => Err(CallError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected guest v2 frame kind {other}"),
                ))),
            };
            let _ = sender.send(reply);
        };
        let mut pending = self.pending();
        pending.closed = Some(ended.clone());
        for (_, sender) in pending.calls.drain() {
            let _ = sender.send(Err(CallError::Closed(ended.clone())));
        }
    }
}

/// A call in flight.
#[derive(Debug)]
pub struct PendingCall {
    stream: u32,
    receiver: mpsc::Receiver<Reply>,
    shared: SharedRef,
}

/// Keeps [`Shared`] out of the public Debug surface.
struct SharedRef(Arc<Shared>);

impl fmt::Debug for SharedRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MuxShared")
    }
}

impl PendingCall {
    pub fn stream(&self) -> u32 {
        self.stream
    }

    /// Waits for the reply frame kind and raw bytes; on timeout the call is cancelled at the guest.
    pub fn wait_raw(self, timeout: Option<Duration>) -> Result<(u8, Vec<u8>), CallError> {
        let received = match timeout {
            None => self
                .receiver
                .recv()
                .map_err(|_| mpsc::RecvTimeoutError::Disconnected),
            Some(timeout) => self.receiver.recv_timeout(timeout),
        };
        match received {
            Ok(reply) => reply,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.cancel();
                Err(CallError::Timeout)
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(CallError::Closed("reply channel ended".into()))
            }
        }
    }

    /// Waits for a JSON [`RESULT`] reply; on timeout the call is cancelled at the guest.
    pub fn wait(self, timeout: Option<Duration>) -> Result<Vec<u8>, CallError> {
        let (kind, data) = self.wait_raw(timeout)?;
        if kind != RESULT {
            return Err(CallError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected binary guest v2 reply frame kind {kind}"),
            )));
        }
        Ok(data)
    }

    /// Abandons the call; its reply, if any, is dropped. It never blocks: while another call
    /// holds the writer, the `CANCEL` is queued and that call sends it.
    pub fn cancel(self) {
        let shared = &self.shared.0;
        if shared.pending().calls.remove(&self.stream).is_some() {
            shared
                .cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(self.stream);
            shared.flush_cancels();
        }
    }
}

/// A v2 session. Dropping it closes the connection when a closer was given.
pub struct MuxClient {
    shared: Arc<Shared>,
    ready: Ready,
    reader: Option<JoinHandle<()>>,
}

impl fmt::Debug for MuxClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuxClient")
            .field("ready", &self.ready)
            .finish()
    }
}

impl MuxClient {
    /// The v1 request that opens a v2 session for `user`. The guest binds the session to that
    /// user: it refuses an empty user or root, and every call runs as it.
    pub fn session_request(user: &str, expected_boot_id: &str) -> Request {
        Request {
            protocol: crate::PROTOCOL_VERSION_V2,
            method: v2::SESSION_METHOD.into(),
            user: user.into(),
            expected_boot_id: expected_boot_id.into(),
            ..Request::default()
        }
    }

    /// Sends the session request and reads the guest's answer in v1 framing.
    pub fn handshake<R: Read, W: Write>(
        reader: &mut R,
        writer: &mut W,
        session: &Request,
    ) -> Result<Ready, CallError> {
        frame::write_frame(writer, frame::REQUEST, &encode_request(session))?;
        writer.flush()?;
        let (kind, data) = frame::read_frame(reader)?;
        match kind {
            frame::READY => {
                let ready = decode_ready(&data)
                    .ok_or_else(|| CallError::Decode(DecodeError("invalid READY".into())))?;
                if ready.protocol != crate::PROTOCOL_VERSION_V2 {
                    return Err(CallError::Unsupported(format!(
                        "guest answered protocol {}",
                        ready.protocol
                    )));
                }
                Ok(ready)
            }
            frame::FAILURE => Err(CallError::Unsupported(
                String::from_utf8_lossy(&data).into_owned(),
            )),
            other => Err(CallError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected guest handshake frame kind {other}"),
            ))),
        }
    }

    /// Starts the reader over a stream whose handshake has completed. `closer` must make a
    /// blocked read on `reader` return (as shutting a socket down does); with it, drop joins the
    /// reader thread.
    pub fn from_parts<R, W>(
        reader: R,
        writer: W,
        ready: Ready,
        closer: Option<Box<dyn Fn() + Send + Sync>>,
    ) -> Result<Self, CallError>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let shared = Arc::new(Shared {
            writer: Mutex::new(Box::new(writer)),
            pending: Mutex::new(Pending::default()),
            next: AtomicU32::new(1),
            cancels: Mutex::new(Vec::new()),
            closer,
        });
        let routing = Arc::clone(&shared);
        let reader: Box<dyn Read + Send> = Box::new(reader);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(spawn): the session's frame reader, joined on drop when a closer is given"
        )]
        let handle = std::thread::Builder::new()
            .name("guest-v2-reader".into())
            .spawn(move || routing.read_loop(reader))?;
        Ok(Self {
            shared,
            ready,
            reader: Some(handle),
        })
    }

    /// Connects to a guest agent's Unix socket (its `--listen-unix` mode) and opens a session.
    pub fn connect_unix(
        path: &Path,
        user: &str,
        expected_boot_id: &str,
        handshake_timeout: Duration,
    ) -> Result<Self, CallError> {
        let mut stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(handshake_timeout))?;
        stream.set_write_timeout(Some(handshake_timeout))?;
        let mut reader = stream.try_clone()?;
        let ready = Self::handshake(
            &mut reader,
            &mut stream,
            &Self::session_request(user, expected_boot_id),
        )?;
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(Some(STREAM_WRITE_TIMEOUT))?;
        let closer = stream.try_clone()?;
        Self::from_parts(
            reader,
            stream,
            ready,
            Some(Box::new(move || {
                let _ = closer.shutdown(Shutdown::Both);
            })),
        )
    }

    /// Opens a session to the guest of `machine_id` through `sw-machined`'s chunked
    /// `guest-control` stream at `socket`, as `user`. The runtime binds the session to the
    /// machine's recorded boot; a guest that speaks v1 only answers [`CallError::Unsupported`].
    pub fn connect_runtime(
        socket: &Path,
        machine_id: &str,
        user: &str,
        handshake_timeout: Duration,
    ) -> Result<Self, CallError> {
        let refused = |message: String| CallError::Io(io::Error::other(message));
        if !client::valid_machine_id(machine_id) {
            return Err(refused(format!(
                "invalid runtime machine ID {machine_id:?}"
            )));
        }
        let stream = UnixStream::connect(socket)?;
        stream.set_read_timeout(Some(handshake_timeout))?;
        stream.set_write_timeout(Some(handshake_timeout))?;
        let mut head = stream.try_clone()?;
        write!(
            head,
            "POST /v1/machines/{machine_id}/guest-control HTTP/1.1\r\nHost: forge\r\nContent-Type: {}\r\n{}: {}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            client::GUEST_STREAM_TYPE,
            client::RUNTIME_PROTOCOL_HEADER,
            client::RUNTIME_PROTOCOL_VERSION,
        )?;
        head.flush()?;
        let mut reader = BufReader::new(stream.try_clone()?);
        let response = client::read_http_response_head(&mut reader).map_err(|e| match e {
            client::ClientError::Timeout => CallError::Timeout,
            client::ClientError::Io(error) => CallError::Io(error),
            other => refused(other.to_string()),
        })?;
        if response.status != 200 {
            let text = client::read_http_error_body(&mut reader, &response, &head);
            return Err(refused(format!(
                "host runtime HTTP {}: {text}",
                response.status
            )));
        }
        if response.protocol.as_deref() != Some(client::RUNTIME_PROTOCOL_VERSION)
            || response.content_type.as_deref() != Some(client::GUEST_STREAM_TYPE)
        {
            return Err(refused(
                "unexpected guest stream protocol or content type".into(),
            ));
        }
        let chunked = response.is_chunked;
        let mut body: Box<dyn Read + Send> = if chunked {
            Box::new(client::ChunkedReader::new(reader))
        } else {
            Box::new(reader)
        };
        let mut writer = client::ChunkedWriter::new(stream.try_clone()?);
        let ready = Self::handshake(&mut body, &mut writer, &Self::session_request(user, ""))?;
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(Some(STREAM_WRITE_TIMEOUT))?;
        Self::from_parts(
            body,
            writer,
            ready,
            Some(Box::new(move || {
                let _ = stream.shutdown(Shutdown::Both);
            })),
        )
    }

    pub fn ready(&self) -> &Ready {
        &self.ready
    }

    pub fn supports(&self, capability: &str) -> bool {
        self.ready.capabilities.iter().any(|c| c == capability)
    }

    /// Whether the connection has ended; every later call fails with [`CallError::Closed`].
    pub fn is_closed(&self) -> bool {
        self.shared.pending().closed.is_some()
    }

    fn start_encoded(&self, kind: u8, payload: &[u8]) -> Result<PendingCall, CallError> {
        let (sender, receiver) = mpsc::channel();
        let stream = {
            let mut pending = self.shared.pending();
            if let Some(reason) = &pending.closed {
                return Err(CallError::Closed(reason.clone()));
            }
            let mut stream = 0;
            while stream == 0 || pending.calls.contains_key(&stream) {
                stream = self.shared.next.fetch_add(1, Ordering::Relaxed);
            }
            pending.calls.insert(stream, sender);
            stream
        };
        if let Err(error) = self.shared.send(stream, kind, payload) {
            self.shared.pending().calls.remove(&stream);
            return Err(error.into());
        }
        Ok(PendingCall {
            stream,
            receiver,
            shared: SharedRef(Arc::clone(&self.shared)),
        })
    }

    /// Sends one call and returns without waiting for its reply.
    pub fn start(&self, method: &str, user: &str, params: &[u8]) -> Result<PendingCall, CallError> {
        self.start_encoded(CALL, &v2::encode_call(method, user, params))
    }

    /// Sends one binary [`CALL_BIN`] call and returns without waiting for its reply.
    pub fn start_binary(
        &self,
        method: &str,
        user: &str,
        params: &[u8],
        raw: &[u8],
    ) -> Result<PendingCall, CallError> {
        let payload = v2::encode_binary_call(method, user, params, raw)?;
        self.start_encoded(CALL_BIN, &payload)
    }

    /// One binary call's reply frame kind and raw bytes.
    pub fn call_binary(
        &self,
        method: &str,
        user: &str,
        params: &[u8],
        raw: &[u8],
        timeout: Option<Duration>,
    ) -> Result<(u8, Vec<u8>), CallError> {
        self.start_binary(method, user, params, raw)?
            .wait_raw(timeout)
    }

    /// One call's raw JSON result.
    pub fn call(
        &self,
        method: &str,
        user: &str,
        params: &[u8],
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, CallError> {
        self.start(method, user, params)?.wait(timeout)
    }

    /// One typed call as the session's user.
    pub fn invoke<M: Method>(
        &self,
        request: &M,
        timeout: Option<Duration>,
    ) -> Result<M::Reply, CallError> {
        self.invoke_as("", request, timeout)
    }

    /// One typed call as `user`.
    pub fn invoke_as<M: Method>(
        &self,
        user: &str,
        request: &M,
        timeout: Option<Duration>,
    ) -> Result<M::Reply, CallError> {
        let reply = self.call(M::NAME, user, &request.encode(), timeout)?;
        M::Reply::from_json(&reply).map_err(CallError::Decode)
    }

    /// Uploads a content-addressed chunk via `cas.put`, using [`CALL_BIN`] when the peer
    /// advertises [`v2::CAP_FS_BINARY_V1`] and falling back to JSON `data_b64` otherwise.
    pub fn cas_put(
        &self,
        root: &str,
        digest: &str,
        data: &[u8],
        timeout: Option<Duration>,
    ) -> Result<CasPutResp, CallError> {
        if self.supports(v2::CAP_FS_BINARY_V1) {
            let meta = CasPutBinMeta {
                root: root.to_owned(),
                digest: digest.to_owned(),
            };
            let (kind, reply) = self.call_binary("cas.put", "", &meta.encode(), data, timeout)?;
            if kind != RESULT {
                return Err(CallError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected reply frame kind {kind} for binary cas.put"),
                )));
            }
            return CasPutResp::from_json(&reply).map_err(CallError::Decode);
        }
        self.invoke(
            &CasPutReq {
                root: root.to_owned(),
                digest: digest.to_owned(),
                data_b64: b64::encode(data),
            },
            timeout,
        )
    }

    /// Writes a staged transfer chunk via `transfer.stage_write`, using [`CALL_BIN`] when the
    /// peer advertises [`v2::CAP_FS_BINARY_V1`] and falling back to JSON `data_b64` otherwise.
    pub fn transfer_stage_write(
        &self,
        root: &str,
        path: &str,
        stage_id: &str,
        offset: u64,
        data: &[u8],
        timeout: Option<Duration>,
    ) -> Result<TransferStageWriteResp, CallError> {
        if self.supports(v2::CAP_FS_BINARY_V1) {
            let meta = TransferStageWriteBinMeta {
                root: root.to_owned(),
                path: path.to_owned(),
                stage_id: stage_id.to_owned(),
                offset,
            };
            let (kind, reply) =
                self.call_binary("transfer.stage_write", "", &meta.encode(), data, timeout)?;
            if kind != RESULT {
                return Err(CallError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected reply frame kind {kind} for binary transfer.stage_write"),
                )));
            }
            return TransferStageWriteResp::from_json(&reply).map_err(CallError::Decode);
        }
        self.invoke(
            &TransferStageWriteReq {
                root: root.to_owned(),
                path: path.to_owned(),
                stage_id: stage_id.to_owned(),
                offset,
                data_b64: b64::encode(data),
            },
            timeout,
        )
    }

    /// Reads a file range via `transfer.read`, using [`CALL_BIN`] / [`RESULT_BIN`] when the peer
    /// advertises [`v2::CAP_FS_BINARY_V1`] and falling back to JSON `data_b64` otherwise.
    pub fn transfer_read(
        &self,
        root: &str,
        path: &str,
        offset: u64,
        length: u64,
        timeout: Option<Duration>,
    ) -> Result<TransferReadBytes, CallError> {
        let req = TransferReadReq {
            root: root.to_owned(),
            path: path.to_owned(),
            offset,
            length,
        };
        if self.supports(v2::CAP_FS_BINARY_V1) {
            let (kind, reply) =
                self.call_binary("transfer.read", "", &req.encode(), &[], timeout)?;
            if kind != RESULT_BIN {
                return Err(CallError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected reply frame kind {kind} for binary transfer.read"),
                )));
            }
            let (meta_bytes, raw) = v2::split_binary_envelope(&reply).map_err(CallError::Decode)?;
            let meta = TransferReadBinMeta::from_json(meta_bytes).map_err(CallError::Decode)?;
            return Ok(TransferReadBytes {
                data: raw.to_vec(),
                offset: meta.offset,
                total_size: meta.total_size,
                eof: meta.eof,
                chunk_sha256: meta.chunk_sha256,
            });
        }
        let resp = self.invoke(&req, timeout)?;
        let data = b64::decode(&resp.data_b64)
            .ok_or_else(|| CallError::Decode(DecodeError("invalid transfer.read base64".into())))?;
        Ok(TransferReadBytes {
            data,
            offset: resp.offset,
            total_size: resp.total_size,
            eof: resp.eof,
            chunk_sha256: resp.chunk_sha256,
        })
    }
}

impl Drop for MuxClient {
    fn drop(&mut self) {
        if let Some(closer) = &self.shared.closer {
            closer();
            if let Some(reader) = self.reader.take() {
                let _ = reader.join();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{ReadRequest, ReadResponse};

    /// A fake guest on the other end of a socket pair: answers the handshake, then echoes
    /// each call's method back as a read result, in reverse arrival order of two calls.
    fn fake_guest(mut guest: UnixStream) {
        let (kind, _) = frame::read_frame(&mut guest).unwrap();
        assert_eq!(kind, frame::REQUEST);
        let ready = v2::encode_ready("t", b"boot", v2::CAPABILITIES);
        frame::write_frame(&mut guest, frame::READY, &ready).unwrap();
        let mut assembler = Assembler::new();
        let mut calls = Vec::new();
        while calls.len() < 2 {
            let (header, data) = v2::read_frame(&mut guest).unwrap();
            if let Some(message) = assembler.push(header, data).unwrap() {
                calls.push(message);
            }
        }
        for (stream, kind, data) in calls.into_iter().rev() {
            assert_eq!(kind, CALL);
            let call = v2::decode_call(&data).unwrap();
            if call.method == "boom" {
                let failure = Failure::new("unknown_method", "boom").encode();
                v2::write_message(&mut guest, stream, FAILURE, &failure).unwrap();
                continue;
            }
            let reply = ReadResponse {
                total_bytes: data.len() as u64,
                ..ReadResponse::default()
            };
            v2::write_message(&mut guest, stream, RESULT, &reply.encode()).unwrap();
        }
    }

    #[test]
    fn concurrent_calls_route_by_stream() {
        let (host, guest) = UnixStream::pair().unwrap();
        #[expect(
            clippy::disallowed_methods,
            reason = "test: the fake guest, joined below"
        )]
        let guest = std::thread::spawn(move || fake_guest(guest));
        let mut reader = host.try_clone().unwrap();
        let mut writer = host.try_clone().unwrap();
        let session = MuxClient::session_request("dev", "");
        let ready = MuxClient::handshake(&mut reader, &mut writer, &session).unwrap();
        let closer = host.try_clone().unwrap();
        let client = MuxClient::from_parts(
            reader,
            writer,
            ready,
            Some(Box::new(move || {
                let _ = closer.shutdown(Shutdown::Both);
            })),
        )
        .unwrap();
        assert!(client.supports("fs.read"));
        let first = client.start("boom", "", b"{}").unwrap();
        let request = ReadRequest {
            root: "x".repeat(70_000),
            ..ReadRequest::default()
        };
        let second = client
            .invoke(&request, Some(Duration::from_secs(10)))
            .unwrap();
        assert!(second.total_bytes > 70_000);
        match first.wait(Some(Duration::from_secs(10))) {
            Err(CallError::Failure(failure)) => assert_eq!(failure.code, "unknown_method"),
            other => panic!("{other:?}"),
        }
        guest.join().unwrap();
        // The guest hung up: later calls fail as closed.
        // The send may also see the closed socket first.
        match client.call("ping", "", b"{}", Some(Duration::from_secs(10))) {
            Err(CallError::Closed(_) | CallError::Io(_)) => {}
            other => panic!("{other:?}"),
        }
    }

    /// A writer that blocks while its gate is shut, as a socket to a stalled guest does.
    struct Gated {
        gate: Arc<(Mutex<bool>, std::sync::Condvar)>,
        out: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for Gated {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let (open, changed) = &*self.gate;
            let mut open = open.lock().unwrap();
            while !*open {
                open = changed.wait(open).unwrap();
            }
            self.out.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_timeout_does_not_wait_behind_a_blocked_writer() {
        let gate = Arc::new((Mutex::new(true), std::sync::Condvar::new()));
        let out = Arc::new(Mutex::new(Vec::new()));
        let (host, _guest) = UnixStream::pair().unwrap();
        let closer = host.try_clone().unwrap();
        let writer = Gated {
            gate: Arc::clone(&gate),
            out: Arc::clone(&out),
        };
        let client = Arc::new(
            MuxClient::from_parts(
                host,
                writer,
                Ready::default(),
                Some(Box::new(move || {
                    let _ = closer.shutdown(Shutdown::Both);
                })),
            )
            .unwrap(),
        );
        let early = client.start("fs.read", "", b"{}").unwrap();
        let early_stream = early.stream();
        *gate.0.lock().unwrap() = false;
        let blocked = Arc::clone(&client);
        #[expect(
            clippy::disallowed_methods,
            reason = "test: a call whose send blocks on the shut gate, joined below"
        )]
        let sender = std::thread::spawn(move || {
            let _ = blocked.start("fs.read", "", b"{}");
        });
        // Let the sender take the writer and block in it.
        while client.shared.writer.try_lock().is_ok() {
            std::thread::yield_now();
        }
        let (finished, done) = mpsc::channel();
        #[expect(
            clippy::disallowed_methods,
            reason = "test: the timed-out wait, which must return while the writer is blocked"
        )]
        std::thread::spawn(move || {
            let _ = finished.send(early.wait(Some(Duration::from_millis(50))));
        });
        match done.recv_timeout(Duration::from_secs(10)) {
            Ok(Err(CallError::Timeout)) => {}
            other => panic!("the timeout waited behind the writer: {other:?}"),
        }
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        sender.join().unwrap();
        let wire = out.lock().unwrap().clone();
        let mut reader = wire.as_slice();
        let mut cancelled = false;
        while let Ok((header, _)) = v2::read_frame(&mut reader) {
            cancelled |= header.stream == early_stream && header.kind == CANCEL;
        }
        assert!(
            cancelled,
            "the queued cancel was sent once the writer freed"
        );
    }

    #[test]
    fn a_v1_guest_refuses_the_session() {
        let (host, mut guest) = UnixStream::pair().unwrap();
        let mut reader = host.try_clone().unwrap();
        let mut writer = host;
        frame::write_frame(
            &mut guest,
            frame::FAILURE,
            b"unsupported guest protocol or method",
        )
        .unwrap();
        let session = MuxClient::session_request("dev", "");
        match MuxClient::handshake(&mut reader, &mut writer, &session) {
            Err(CallError::Unsupported(message)) => assert!(message.contains("unsupported")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn write_failure_closes_session_and_wakes_waiters() {
        struct FailAfterFirst {
            calls: usize,
        }
        impl Write for FailAfterFirst {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.calls += 1;
                if self.calls == 1 {
                    Ok(buf.len())
                } else {
                    Err(io::Error::new(io::ErrorKind::TimedOut, "stalled write"))
                }
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let (host, _guest) = UnixStream::pair().unwrap();
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let closed_flag = Arc::clone(&closed);
        let closer_sock = host.try_clone().unwrap();
        let client = MuxClient::from_parts(
            host,
            FailAfterFirst { calls: 0 },
            Ready {
                protocol: crate::PROTOCOL_VERSION_V2,
                boot_id: "b".into(),
                version: "t".into(),
                capabilities: Vec::new(),
            },
            Some(Box::new(move || {
                closed_flag.store(true, Ordering::SeqCst);
                let _ = closer_sock.shutdown(Shutdown::Both);
            })),
        )
        .unwrap();

        let pending = client.start("ping", "dev", b"{}").unwrap();
        assert!(matches!(
            client.start("ping", "dev", b"{}"),
            Err(CallError::Timeout)
        ));
        assert!(closed.load(Ordering::SeqCst));
        assert!(client.is_closed());
        assert!(matches!(
            pending.wait(Some(Duration::from_secs(1))),
            Err(CallError::Closed(_))
        ));
    }

    #[test]
    fn binary_calls_negotiate_capability_and_wait_rejects_binary_reply() {
        let (host, mut guest) = UnixStream::pair().unwrap();
        let reader = host.try_clone().unwrap();
        let closer = host.try_clone().unwrap();
        let ready = Ready {
            protocol: crate::PROTOCOL_VERSION_V2,
            boot_id: "b".into(),
            version: "t".into(),
            capabilities: vec![v2::CAP_FS_BINARY_V1.into()],
        };
        let client = MuxClient::from_parts(
            reader,
            host,
            ready,
            Some(Box::new(move || {
                let _ = closer.shutdown(Shutdown::Both);
            })),
        )
        .unwrap();

        let server = std::thread::spawn(move || {
            let mut assembler = Assembler::new();
            let (stream, kind, data) = loop {
                let (h, d) = v2::read_frame(&mut guest).unwrap();
                if let Some(msg) = assembler.push(h, d).unwrap() {
                    break msg;
                }
            };
            assert_eq!(kind, CALL_BIN);
            let (call, raw) = v2::decode_binary_call(&data).unwrap();
            assert_eq!(call.method, "cas.put");
            assert_eq!(raw, b"\x00\xffraw");
            // Unexpectedly reply with RESULT_BIN to verify wait() rejects it.
            let env = v2::encode_binary_envelope(br#"{"stored":true,"size":5}"#, b"x").unwrap();
            v2::write_message(&mut guest, stream, RESULT_BIN, &env).unwrap();
        });

        let pending = client
            .start_binary(
                "cas.put",
                "",
                br#"{"root":"r","digest":"d"}"#,
                b"\x00\xffraw",
            )
            .unwrap();
        assert!(matches!(
            pending.wait(Some(Duration::from_secs(5))),
            Err(CallError::Io(e)) if e.kind() == io::ErrorKind::InvalidData
        ));
        server.join().unwrap();
    }
}
