//! The peer credential guard (rust-r2.md, "forge-transport", and risk 1). `axum::serve`
//! takes the socket's listener with a connect-info type that reads `UnixStream::peer_cred()`:
//! the peer's user, group and, where the platform gives it, process. Before any handler
//! runs, the guard refuses a request without `X-Sw-API: 1`, one with an `Origin`, and one
//! from a peer of another user. The principal of a local request is the person the socket's
//! owner is; a caller-supplied header never names a principal.

use std::collections::BTreeSet;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use axum::extract::connect_info::Connected;
use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::serve::{IncomingStream, Listener};
use sw_kernel::{Code, ContextId, Principal, Reason, Refusal};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{UnixListener, UnixStream};

use crate::errors;

/// The local socket's header: every request carries it, so a browser page cannot reach the
/// socket through a local proxy by accident.
pub const API_HEADER: &str = "X-Sw-API";

/// The guard's reasons.
pub mod reason {
    use sw_kernel::Reason;

    /// A request without `X-Sw-API: 1`, or with an `Origin`.
    pub const SW_REQUEST_HEADER: Reason = Reason::new("SW_REQUEST_HEADER");
    /// A peer the guard cannot identify, or one of another user.
    pub const SW_REQUEST_PRINCIPAL: Reason = Reason::new("SW_REQUEST_PRINCIPAL");
}

/// The process at the other end of the socket, as the operating system reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub uid: u32,
    pub gid: u32,
    /// The process, where the platform reports it: Linux does, macOS's `getpeereid` does not.
    pub pid: Option<i32>,
}

/// Zero-FD control cell allowing SSE handlers to request a bounded `SO_SNDBUF` on their
/// underlying [`BoundUnixStream`] without duplicating file descriptors (F27).
#[derive(Debug, Clone)]
pub(crate) struct SocketBuf(Arc<AtomicUsize>);

impl PartialEq for SocketBuf {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for SocketBuf {}

/// Minimum and maximum `SO_SNDBUF` target applied to SSE event streams (F27).
/// On Linux the kernel doubles this value (so 4 KiB..16 KiB becomes 8 KiB..32 KiB of kernel
/// accounting); on macOS it is applied directly.
const MIN_STREAM_SNDBUF: usize = 4 << 10;
const MAX_STREAM_SNDBUF: usize = 16 << 10;

impl SocketBuf {
    fn new() -> Self {
        Self(Arc::new(AtomicUsize::new(0)))
    }

    /// Requests a bounded kernel send buffer for a server-sent events stream so a stalled or
    /// slow subscriber triggers write backpressure well before filling multi-MB socket buffers.
    pub(crate) fn bound_send_buffer(&self, max_lag_bytes: usize) {
        if max_lag_bytes == 0 {
            return;
        }
        let target = (max_lag_bytes / 4).clamp(MIN_STREAM_SNDBUF, MAX_STREAM_SNDBUF);
        self.0.store(target, Ordering::Release);
    }

    fn requested(&self) -> usize {
        self.0.load(Ordering::Acquire)
    }
}

/// `UnixStream` wrapper that applies a lazily requested `SO_SNDBUF` cap on the next write
/// using the stream's own descriptor (zero extra FDs).
#[derive(Debug)]
pub(crate) struct BoundUnixStream {
    inner: UnixStream,
    sndbuf: SocketBuf,
    applied: usize,
}

impl BoundUnixStream {
    fn apply_if_requested(&mut self) {
        let req = self.sndbuf.requested();
        if req != 0 && req != self.applied {
            let _ = rustix::net::sockopt::set_socket_send_buffer_size(&self.inner, req);
            self.applied = req;
        }
    }
}

impl AsyncRead for BoundUnixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for BoundUnixStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.apply_if_requested();
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.apply_if_requested();
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.apply_if_requested();
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// `UnixListener` adapter for `axum::serve` that wraps each accepted stream in
/// [`BoundUnixStream`] without duplicating file descriptors.
#[derive(Debug)]
pub(crate) struct BoundUnixListener(pub(crate) UnixListener);

impl Listener for BoundUnixListener {
    type Io = BoundUnixStream;
    type Addr = tokio::net::unix::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (inner, addr) = Listener::accept(&mut self.0).await;
        (
            BoundUnixStream {
                inner,
                sndbuf: SocketBuf::new(),
                applied: 0,
            },
            addr,
        )
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

/// What one connection's peer credentials read, or why they could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    pub peer: Result<Peer, String>,
    pub(crate) socket: Option<SocketBuf>,
}

fn read_peer(stream: &UnixStream) -> Result<Peer, String> {
    stream
        .peer_cred()
        .map(|cred| Peer {
            uid: cred.uid(),
            gid: cred.gid(),
            pid: cred.pid(),
        })
        .map_err(|e| e.to_string())
}

impl Connected<IncomingStream<'_, UnixListener>> for Connection {
    fn connect_info(stream: IncomingStream<'_, UnixListener>) -> Self {
        Connection {
            peer: read_peer(stream.io()),
            socket: None,
        }
    }
}

impl Connected<IncomingStream<'_, BoundUnixListener>> for Connection {
    fn connect_info(stream: IncomingStream<'_, BoundUnixListener>) -> Self {
        let io = stream.io();
        Connection {
            peer: read_peer(&io.inner),
            socket: Some(io.sndbuf.clone()),
        }
    }
}

/// Whose socket this is: the user it serves and the person that user is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub uid: u32,
    pub principal: Principal,
}

/// Who called: the principal the guard authenticated, the peer it read, and the Context
/// resolved for this request (`"default"` when omitted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub principal: Principal,
    pub peer: Peer,
    pub context: ContextId,
    pub(crate) all_contexts: bool,
    pub(crate) socket: Option<SocketBuf>,
    /// The enrolled client device a remote carrier authenticated; `None` on the local socket.
    pub(crate) remote_client: Option<RemoteClient>,
}

/// An enrolled client device reaching the contract routes over a remote carrier, with the
/// Contexts its enrolment allows (crate::client_devices).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteClient {
    pub device_id: String,
    pub device_key: String,
    pub allowed_contexts: BTreeSet<ContextId>,
}

/// The peer a remote client is given: no local process, and the invalid user and group
/// `(uid_t)-1`, so it never matches a socket owner.
const REMOTE_PEER: Peer = Peer {
    uid: u32::MAX,
    gid: u32::MAX,
    pid: None,
};

impl Caller {
    /// The caller an enrolled client device is: `principal`, scoped to `remote_client`'s
    /// Contexts, in `"default"` until the Context layer resolves the request's.
    #[must_use]
    pub fn for_remote_client(principal: Principal, remote_client: RemoteClient) -> Self {
        Self {
            principal,
            peer: REMOTE_PEER,
            context: ContextId::default(),
            all_contexts: false,
            socket: None,
            remote_client: Some(remote_client),
        }
    }

    /// Whether a remote carrier, not the local socket, delivered the request.
    #[must_use]
    pub fn is_remote_client(&self) -> bool {
        self.remote_client.is_some()
    }

    /// The enrolled client device, for a remote caller.
    #[must_use]
    pub fn remote_client(&self) -> Option<&RemoteClient> {
        self.remote_client.as_ref()
    }

    /// Whether the caller may act in `ctx`: always on the local socket, and only in its
    /// enrolled Contexts for a remote client.
    #[must_use]
    pub fn allows_context(&self, ctx: &ContextId) -> bool {
        self.remote_client
            .as_ref()
            .is_none_or(|rc| rc.allowed_contexts.contains(ctx))
    }

    /// Bounds the underlying connection's send buffer for an SSE stream (F27).
    pub(crate) fn bound_stream_buffer(&self, max_lag_bytes: usize) {
        if let Some(socket) = &self.socket {
            socket.bound_send_buffer(max_lag_bytes);
        }
    }
}

fn refused(reason: Reason, code: Code, message: impl Into<String>) -> Response {
    errors::raw(
        axum::http::StatusCode::FORBIDDEN,
        &Refusal::new(code, reason, message),
    )
}

/// The guard, as `axum` middleware over the owner.
pub async fn guard(
    State(owner): State<Arc<Owner>>,
    ConnectInfo(connection): ConnectInfo<Connection>,
    mut request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let marked = headers
        .get(API_HEADER)
        .is_some_and(|v| v.as_bytes() == b"1");
    if !marked || headers.contains_key(axum::http::header::ORIGIN) {
        return refused(
            reason::SW_REQUEST_HEADER,
            Code::Failed,
            "local Somewhere API requests need the X-Sw-API header and no Origin",
        );
    }
    let peer = match connection.peer {
        Ok(peer) => peer,
        Err(why) => {
            return refused(
                reason::SW_REQUEST_PRINCIPAL,
                Code::DecisionDenied,
                format!("the caller cannot be identified: {why}"),
            );
        }
    };
    if peer.uid != owner.uid {
        return refused(
            reason::SW_REQUEST_PRINCIPAL,
            Code::DecisionDenied,
            format!(
                "the socket serves user {}; a peer of user {} is refused",
                owner.uid, peer.uid
            ),
        );
    }
    request.extensions_mut().insert(Caller {
        principal: owner.principal.clone(),
        peer,
        context: ContextId::default(),
        all_contexts: false,
        socket: connection.socket,
        remote_client: None,
    });
    next.run(request).await.into_response()
}
