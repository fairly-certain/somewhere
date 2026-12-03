//! The peer credential guard (rust-r2.md, "forge-transport", and risk 1). `axum::serve`
//! takes the socket's listener with a connect-info type that reads `UnixStream::peer_cred()`:
//! the peer's user, group and, where the platform gives it, process. Before any handler
//! runs, the guard refuses a request without `X-Sw-API: 1`, one with an `Origin`, and one
//! from a peer of another user. The principal of a local request is the person the socket's
//! owner is; a caller-supplied header never names a principal.

use std::sync::Arc;

use axum::extract::connect_info::Connected;
use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::serve::IncomingStream;
use sw_kernel::{Code, ContextId, Principal, Reason, Refusal};
use tokio::net::UnixListener;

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

/// What one connection's peer credentials read, or why they could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection(pub Result<Peer, String>);

impl Connected<IncomingStream<'_, UnixListener>> for Connection {
    fn connect_info(stream: IncomingStream<'_, UnixListener>) -> Self {
        Connection(
            stream
                .io()
                .peer_cred()
                .map(|cred| Peer {
                    uid: cred.uid(),
                    gid: cred.gid(),
                    pid: cred.pid(),
                })
                .map_err(|e| e.to_string()),
        )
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
    let peer = match connection.0 {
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
    });
    next.run(request).await.into_response()
}
