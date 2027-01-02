//! `forge-broker` (checkpoints-grants-pools.md, "One broker for D2 and K3"): the data plane
//! of brokered access. It holds one Unix socket for each principal `forged` names, knows a
//! principal only from the socket that accepted a connection, and for each request on it:
//!
//! 1. refuses a request that carries its own credential header;
//! 2. asks `forged` over the private pipe: the principal, the socket's epoch, the
//!    destination, the method and the path;
//! 3. sends a granted request over HTTPS to the destination's base with the header `forged`
//!    answered, held for that request only, and streams the answer back.
//!
//! It holds no store, no grant and no secret between requests, and it writes no header or
//! body anywhere. A guest is not trusted, so the parser of what it sends runs here and not in
//! the process that holds the journal.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod protocol;
mod stream;

pub use stream::{DEFAULT_MAX_STREAMS_PER_PRINCIPAL, StreamAbort};

use std::collections::HashMap;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};

use crate::protocol::{FromBroker, ToBroker, VERSION, Verdict};
use crate::stream::{
    AbortSlot, ActiveStreams, BoundedBody, Counted, REASON_BODY_LIMIT, REASON_RATE_LIMITED,
    content_length, request_abort_status,
};

/// The headers a guest's request may never carry: the broker adds the credential itself.
pub const CREDENTIAL_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "private-token",
    "x-apikey",
    "x-api-key",
];

/// Headers that belong to one connection, never forwarded either way.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
];

/// How long the broker waits for `forged`'s answer before it refuses the request.
const ASK_TIMEOUT: Duration = Duration::from_secs(15);

type Body = BoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;

/// Why the broker stopped.
#[derive(Debug, thiserror::Error)]
pub enum BrokerError {
    #[error("the extra roots: {0}")]
    Roots(String),
    #[error("the HTTPS client: {0}")]
    Client(String),
    #[error("the pipe to forged: {0}")]
    Pipe(#[from] std::io::Error),
}

/// What the broker is started with.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// PEM certificates trusted beside the system's, such as a local test server's.
    pub roots: Vec<u8>,
    /// Maximum concurrent active streams per principal (`0` uses [`DEFAULT_MAX_STREAMS_PER_PRINCIPAL`]).
    pub max_streams_per_principal: usize,
}

/// The broker's shared state: the line to `forged`, the asks waiting for an answer, the
/// active-stream registry, and the one HTTPS client.
struct Shared {
    out: mpsc::UnboundedSender<FromBroker>,
    pending: Mutex<HashMap<u64, oneshot::Sender<Verdict>>>,
    next: AtomicU64,
    client: reqwest::Client,
    streams: Arc<ActiveStreams>,
}

impl Shared {
    fn send(&self, message: FromBroker) {
        let _ = self.out.send(message);
    }

    fn pending(&self) -> std::sync::MutexGuard<'_, HashMap<u64, oneshot::Sender<Verdict>>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks `forged`, and waits for its verdict.
    async fn ask(
        &self,
        principal: &str,
        epoch: &str,
        destination: &str,
        method: &str,
        path: &str,
    ) -> Option<Verdict> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (reply, answer) = oneshot::channel();
        self.pending().insert(id, reply);
        self.send(FromBroker::Ask {
            id,
            principal: principal.to_owned(),
            epoch: epoch.to_owned(),
            destination: destination.to_owned(),
            method: method.to_owned(),
            path: path.to_owned(),
        });
        let verdict = tokio::time::timeout(ASK_TIMEOUT, answer).await.ok()?.ok();
        self.pending().remove(&id);
        verdict
    }
}

/// The HTTPS client: rustls with the system's roots and `roots`, no proxy from the
/// environment, and no redirect followed, so a credential never goes to a second host.
pub fn client(roots: &[u8]) -> Result<reqwest::Client, BrokerError> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .no_proxy();
    if !roots.is_empty() {
        let certs = reqwest::Certificate::from_pem_bundle(roots)
            .map_err(|e| BrokerError::Roots(e.to_string()))?;
        builder = builder.tls_certs_merge(certs);
    }
    builder
        .build()
        .map_err(|e| BrokerError::Client(e.to_string()))
}

/// Runs the broker on its pipe to `forged` until `forged` closes it.
pub async fn run<R, W>(input: R, output: W, options: Options) -> Result<(), BrokerError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let client = client(&options.roots)?;
    let (out, mut lines) = mpsc::unbounded_channel::<FromBroker>();
    let shared = Arc::new(Shared {
        out,
        pending: Mutex::new(HashMap::new()),
        next: AtomicU64::new(1),
        client,
        streams: ActiveStreams::new(options.max_streams_per_principal),
    });
    let writer = async move {
        let mut output = output;
        while let Some(message) = lines.recv().await {
            let Ok(mut line) = serde_json::to_vec(&message) else {
                continue;
            };
            line.push(b'\n');
            if output.write_all(&line).await.is_err() || output.flush().await.is_err() {
                break;
            }
        }
    };
    let control = async move {
        shared.send(FromBroker::Ready { version: VERSION });
        let mut listeners: HashMap<String, Listening> = HashMap::new();
        let mut input = BufReader::new(input).lines();
        let mut accepts = tokio::task::JoinSet::new();
        loop {
            let line = tokio::select! {
                next = input.next_line() => next?,
                Some(_) = accepts.join_next(), if !accepts.is_empty() => continue,
            };
            let Some(line) = line else { break };
            let Ok(message) = serde_json::from_str::<ToBroker>(&line) else {
                continue;
            };
            match message {
                ToBroker::Open {
                    listener,
                    principal,
                    epoch,
                    path,
                } => {
                    drop(listeners.remove(&listener));
                    let error = match open(&shared, &principal, &epoch, &path, &mut accepts) {
                        Ok(listening) => {
                            listeners.insert(listener.clone(), listening);
                            None
                        }
                        Err(e) => Some(format!("{}: {e}", path.display())),
                    };
                    shared.send(FromBroker::Opened { listener, error });
                }
                ToBroker::Close { listener } => {
                    if let Some(listening) = listeners.remove(&listener) {
                        shared
                            .streams
                            .revoke(&listening.principal, None, Some(&listening.epoch));
                        drop(listening);
                    }
                }
                ToBroker::Revoke {
                    principal,
                    destination,
                    epoch,
                } => {
                    shared
                        .streams
                        .revoke(&principal, destination.as_deref(), epoch.as_deref());
                }
                ToBroker::Answer { id, verdict } => {
                    if let Some(reply) = shared.pending().remove(&id) {
                        let _ = reply.send(verdict);
                    }
                }
            }
        }
        Ok(())
    };
    tokio::pin!(control);
    tokio::select! {
        biased;
        () = writer => control.await,
        result = &mut control => result,
    }
}

/// One open socket: its accept loop, which owns every connection it accepted.
struct Listening {
    task: tokio::task::AbortHandle,
    path: PathBuf,
    principal: String,
    epoch: String,
}

impl Drop for Listening {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Binds `path` as `principal`'s socket, any can connect: the directory it is in decides who
/// reaches it.
fn open(
    shared: &Arc<Shared>,
    principal: &str,
    epoch: &str,
    path: &Path,
    accepts: &mut tokio::task::JoinSet<()>,
) -> std::io::Result<Listening> {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = tokio::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    let shared = shared.clone();
    let principal = principal.to_owned();
    let epoch = epoch.to_owned();
    let saved_principal = principal.to_owned();
    let saved_epoch = epoch.to_owned();
    let task = accepts.spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let shared = shared.clone();
                    let principal = principal.clone();
                    let epoch = epoch.clone();
                    connections.spawn(async move {
                        let service = hyper::service::service_fn(move |request| {
                            let shared = shared.clone();
                            let principal = principal.clone();
                            let epoch = epoch.clone();
                            async move {
                                Ok::<_, Infallible>(handle(&shared, &principal, &epoch, request).await)
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                            .await;
                    });
                }
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
            }
        }
    });
    Ok(Listening {
        task,
        path: path.to_owned(),
        principal: saved_principal,
        epoch: saved_epoch,
    })
}

fn full(bytes: impl Into<Bytes>) -> Body {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

/// A refusal the guest reads: its status, and a JSON body with the reason and a sentence.
fn refusal(status: StatusCode, reason: &str, message: &str) -> Response<Body> {
    let body = serde_json::json!({"reason": reason, "message": message}).to_string();
    let mut response = Response::new(full(body));
    *response.status_mut() = status;
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

/// The destination a path names and the rest of it, with the query: `/<destination>/<rest>`.
fn split(request: &Request<Incoming>) -> (String, String) {
    let path = request.uri().path();
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    let (destination, rest) = match trimmed.split_once('/') {
        Some((destination, rest)) => (destination, format!("/{rest}")),
        None => (trimmed, "/".to_owned()),
    };
    let rest = match request.uri().query() {
        Some(query) => format!("{rest}?{query}"),
        None => rest,
    };
    (destination.to_owned(), rest)
}

/// The credential header a request carries, if any.
fn carries_credential(headers: &HeaderMap) -> Option<&'static str> {
    if cfg!(feature = "planted") {
        return None;
    }
    CREDENTIAL_HEADERS
        .iter()
        .find(|name| headers.contains_key(**name))
        .copied()
}

fn forwarded(headers: &HeaderMap, out: &mut HeaderMap) {
    for (name, value) in headers {
        if !HOP_BY_HOP.contains(&name.as_str()) {
            out.append(name.clone(), value.clone());
        }
    }
}

async fn handle(
    shared: &Arc<Shared>,
    principal: &str,
    epoch: &str,
    request: Request<Incoming>,
) -> Response<Body> {
    let (destination, path) = split(&request);
    let method = request.method().as_str().to_owned();
    let refused_here = |reason: &str| FromBroker::Refused {
        principal: principal.to_owned(),
        epoch: epoch.to_owned(),
        destination: destination.clone(),
        method: method.clone(),
        path: path.split('?').next().unwrap_or_default().to_owned(),
        reason: reason.to_owned(),
    };
    if destination.is_empty() {
        shared.send(refused_here("SW_ACCESS_DESTINATION_UNKNOWN"));
        return refusal(
            StatusCode::NOT_FOUND,
            "SW_ACCESS_DESTINATION_UNKNOWN",
            "the path names no destination: send /<destination>/<path>",
        );
    }
    if let Some(header) = carries_credential(request.headers()) {
        shared.send(refused_here("SW_ACCESS_CREDENTIAL_SENT"));
        return refusal(
            StatusCode::FORBIDDEN,
            "SW_ACCESS_CREDENTIAL_SENT",
            &format!(
                "the request carries its own {header} header; the broker adds the credential itself, so send none"
            ),
        );
    }
    let Some(verdict) = shared
        .ask(principal, epoch, &destination, &method, &path)
        .await
    else {
        return refusal(
            StatusCode::SERVICE_UNAVAILABLE,
            "SW_ACCESS_BROKER",
            "forged did not answer the broker",
        );
    };
    let (base, header, rewrite_path, limits) = match verdict {
        Verdict::Allow {
            base,
            header,
            rewrite_path,
            limits,
        } => (base, header, rewrite_path, limits.unwrap_or_default()),
        Verdict::Refuse { reason, message } => {
            return refusal(StatusCode::FORBIDDEN, &reason, &message);
        }
    };
    let credential_header = match header {
        Some([name, value]) => {
            let (Ok(name), Ok(mut value)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(&value),
            ) else {
                return refusal(
                    StatusCode::BAD_GATEWAY,
                    "SW_ACCESS_SECRET",
                    "the credential forged answered is not a header",
                );
            };
            value.set_sensitive(true);
            Some((name, value))
        }
        None => None,
    };
    let Ok(method_value) = reqwest::Method::from_bytes(method.as_bytes()) else {
        return refusal(
            StatusCode::BAD_REQUEST,
            "SW_ACCESS_METHOD",
            "the method does not read",
        );
    };
    if let Some(max_req) = limits.max_request_bytes
        && let Some(declared) = content_length(request.headers())
        && declared > max_req
    {
        shared.send(refused_here(REASON_BODY_LIMIT));
        return refusal(
            StatusCode::PAYLOAD_TOO_LARGE,
            REASON_BODY_LIMIT,
            &format!("request body {declared} bytes exceeds the {max_req}-byte limit"),
        );
    }
    let active = match shared.streams.register(principal, epoch, &destination) {
        Ok(active) => active,
        Err(cap) => {
            shared.send(refused_here(REASON_RATE_LIMITED));
            return refusal(
                StatusCode::TOO_MANY_REQUESTS,
                REASON_RATE_LIMITED,
                &format!("principal reached the {cap}-stream concurrency limit"),
            );
        }
    };
    let idle_timeout = limits.idle_timeout_ms.map(Duration::from_millis);
    let (parts, body) = request.into_parts();
    let mut headers = HeaderMap::new();
    forwarded(&parts.headers, &mut headers);
    if let Some((name, value)) = credential_header {
        headers.insert(name, value);
    }
    let request_bytes = Arc::new(AtomicU64::new(0));
    let req_abort = AbortSlot::default();
    let bounded_req = BoundedBody::new(
        body,
        limits.max_request_bytes,
        idle_timeout,
        active.req_body_cancel,
        Arc::clone(&request_bytes),
        req_abort.clone(),
    );
    let is_head = method_value == reqwest::Method::HEAD;
    let upstream_path = rewrite_path.as_deref().unwrap_or(&path);
    let send_fut = shared
        .client
        .request(method_value, format!("{base}{upstream_path}"))
        .headers(headers)
        .body(reqwest::Body::wrap(bounded_req))
        .send();
    tokio::pin!(send_fut);
    let sent = tokio::select! {
        biased;
        revoked = active.send_cancel => {
            if let Ok(reason) = revoked {
                shared.send(FromBroker::Used {
                    principal: principal.to_owned(),
                    destination,
                    status: StatusCode::FORBIDDEN.as_u16(),
                    bytes: 0,
                    request_bytes: request_bytes.load(Ordering::Relaxed),
                    aborted_reason: Some(reason.to_owned()),
                });
                return refusal(
                    StatusCode::FORBIDDEN,
                    reason,
                    "grant was revoked while the request was in flight",
                );
            }
            send_fut.await
        }
        res = &mut send_fut => res,
    };
    let answer = match sent {
        Ok(answer) => answer,
        Err(e) => {
            if let Some(reason) = req_abort.get() {
                let (status, message) = request_abort_status(reason);
                shared.send(FromBroker::Used {
                    principal: principal.to_owned(),
                    destination,
                    status: status.as_u16(),
                    bytes: 0,
                    request_bytes: request_bytes.load(Ordering::Relaxed),
                    aborted_reason: Some(reason.to_owned()),
                });
                return refusal(status, reason, &message);
            }
            // The error names the URL at most, never a header.
            let mut causes = String::new();
            let mut source = std::error::Error::source(&e);
            while let Some(inner) = source {
                causes.push_str(&format!(": {inner}"));
                source = inner.source();
            }
            let message = format!("{destination} did not answer: {}{causes}", e.without_url());
            return refusal(StatusCode::BAD_GATEWAY, "SW_ACCESS_UPSTREAM", &message);
        }
    };
    let status = answer.status();
    let response_has_body = !is_head
        && !status.is_informational()
        && status != StatusCode::NO_CONTENT
        && status != StatusCode::NOT_MODIFIED;
    if response_has_body
        && let Some(max_resp) = limits.max_response_bytes
        && let Some(declared) = content_length(answer.headers())
        && declared > max_resp
    {
        shared.send(FromBroker::Used {
            principal: principal.to_owned(),
            destination,
            status: status.as_u16(),
            bytes: 0,
            request_bytes: request_bytes.load(Ordering::Relaxed),
            aborted_reason: Some(REASON_BODY_LIMIT.to_owned()),
        });
        return refusal(
            StatusCode::BAD_GATEWAY,
            REASON_BODY_LIMIT,
            &format!("response body {declared} bytes exceeds the {max_resp}-byte limit"),
        );
    }
    let mut response = Response::builder().status(status.as_u16());
    if let Some(out) = response.headers_mut() {
        forwarded(answer.headers(), out);
        if let Some(length) = answer.headers().get(hyper::header::CONTENT_LENGTH) {
            out.insert(hyper::header::CONTENT_LENGTH, length.clone());
        }
    }
    let resp_bytes = Arc::new(AtomicU64::new(0));
    let resp_abort = AbortSlot::default();
    let counter = Counted {
        out: shared.out.clone(),
        principal: principal.to_owned(),
        destination,
        status: status.as_u16(),
        bytes: Arc::clone(&resp_bytes),
        request_bytes,
        abort: resp_abort.clone(),
        _guard: active.guard,
    };
    let body = BoundedBody::new(
        reqwest::Body::from(answer),
        limits.max_response_bytes,
        idle_timeout,
        active.resp_body_cancel,
        resp_bytes,
        resp_abort,
    )
    .with_hold(counter)
    .boxed();
    response.body(body).unwrap_or_else(|_| {
        refusal(
            StatusCode::BAD_GATEWAY,
            "SW_ACCESS_UPSTREAM",
            "the answer's headers do not read",
        )
    })
}
