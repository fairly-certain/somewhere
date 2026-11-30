//! The kind's only way out of its process. A request names a destination the kind's
//! [`Describe`](crate::Describe) declares. A name it does not declare fails here, before
//! anything is sent.
//!
//! A Unix socket is reached through `deps.http`: the daemon's own client makes the exchange
//! for the process. An HTTPS destination is reached through the broker's socket in the
//! process's private directory, which the host names in hello: the request goes as
//! `<method> /<destination>/<path>`, and the broker adds the credential and sends it on. A
//! provider's process has no network of its own, so it has no other route.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::Value;
use sw_compute::{
    HttpRequest, HttpResponse, ProcessError, ProviderRefusal, Transfer, UnixHttp, reason,
};
use sw_kernel_types::EffectFuture;

use crate::describe::Destination;

/// What the kind declared of an HTTPS destination: the methods and paths it uses.
#[derive(Debug, Clone, Default)]
struct Https {
    methods: BTreeSet<String>,
    paths: Vec<String>,
}

/// One request, relative to its destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    /// The path and query, such as `/v1/machines?state=running`.
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    /// How long the whole exchange may take.
    pub timeout: SignedDuration,
    /// The most body bytes read; a longer answer is an error, never cut.
    pub limit: usize,
    pub transfer: Transfer,
}

impl Request {
    /// `method` `path` with no body, 30 seconds and 4 MiB.
    pub fn new(method: impl Into<String>, path: impl Into<String>) -> Request {
        Request {
            method: method.into(),
            path: path.into(),
            headers: Vec::new(),
            body: None,
            timeout: SignedDuration::from_secs(30),
            limit: 4 << 20,
            transfer: Transfer::InMemory,
        }
    }

    /// The same request with `value` as its JSON body.
    #[must_use]
    pub fn json(mut self, value: &Value) -> Request {
        self.body = Some(value.to_string().into_bytes());
        self.headers
            .push(("Content-Type".into(), "application/json".into()));
        self
    }

    /// The same request with the header `name`.
    #[must_use]
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Request {
        self.headers.push((name.into(), value.into()));
        self
    }

    #[must_use]
    pub fn timeout(mut self, timeout: SignedDuration) -> Request {
        self.timeout = timeout;
        self
    }
}

struct Inner {
    unix: BTreeMap<String, PathBuf>,
    https: BTreeMap<String, Https>,
    http: Option<Arc<dyn UnixHttp>>,
    broker: Option<PathBuf>,
}

/// The kind's network handle. Cloning it is cheap.
#[derive(Clone)]
pub struct Net {
    inner: Arc<Inner>,
}

impl fmt::Debug for Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Net")
            .field("unix", &self.inner.unix)
            .field("https", &self.inner.https.keys().collect::<Vec<_>>())
            .field("broker", &self.inner.broker)
            .finish_non_exhaustive()
    }
}

fn unanswered(message: impl Into<String>) -> ProcessError {
    ProcessError::Io {
        program: "sw-sdk".into(),
        message: message.into(),
    }
}

impl Net {
    /// The handle of an instance with `configuration`, whose declared Unix sockets the
    /// daemon's client `http` reaches, and whose HTTPS destinations the broker's socket
    /// `broker` does.
    pub(crate) fn new(
        destinations: &[Destination],
        configuration: &Value,
        http: Option<Arc<dyn UnixHttp>>,
        broker: Option<PathBuf>,
    ) -> Net {
        let mut unix = BTreeMap::new();
        let mut https = BTreeMap::new();
        for destination in destinations {
            match destination {
                Destination::Unix {
                    name,
                    pointer,
                    default,
                } => {
                    if let Some(path) = configuration
                        .pointer(pointer)
                        .and_then(Value::as_str)
                        .map(PathBuf::from)
                        .or_else(|| default.clone())
                    {
                        unix.insert(name.clone(), path);
                    }
                }
                Destination::Https {
                    name,
                    methods,
                    paths,
                    ..
                } => {
                    https.insert(
                        name.clone(),
                        Https {
                            methods: methods.iter().map(|m| m.to_ascii_uppercase()).collect(),
                            paths: paths.clone(),
                        },
                    );
                }
            }
        }
        Net {
            inner: Arc::new(Inner {
                unix,
                https,
                http,
                broker,
            }),
        }
    }

    /// A client of the Unix socket `destination` names: every request it sends goes to that
    /// socket, whatever socket the request names.
    pub fn unix(&self, destination: &str) -> Result<UnixClient, ProviderRefusal> {
        let socket = self.inner.unix.get(destination).ok_or_else(|| {
            ProviderRefusal::new(
                reason::SW_PROVIDER_CONFIGURATION,
                format!("the kind declares no Unix socket destination {destination}"),
            )
        })?;
        let http = self.inner.http.clone().ok_or_else(|| {
            ProviderRefusal::new(
                reason::SW_PROVIDER_CONFIGURATION,
                "the process was given no client for Unix sockets",
            )
        })?;
        Ok(UnixClient {
            socket: socket.clone(),
            http,
        })
    }

    /// Sends `request` to `destination` and answers its answer, whatever its status. A
    /// refusal of the broker's own is an answer too: `403` with `{"reason": ..., "message":
    /// ...}`, such as `SW_ACCESS_NOT_GRANTED`.
    pub async fn http(
        &self,
        destination: &str,
        request: Request,
    ) -> Result<HttpResponse, ProcessError> {
        if let Some(https) = self.inner.https.get(destination) {
            let method = request.method.to_ascii_uppercase();
            if !https.methods.is_empty() && !https.methods.contains(&method) {
                return Err(unanswered(format!(
                    "the kind declares {method} for no request to {destination}"
                )));
            }
            let path = if request.path.starts_with('/') {
                request.path.clone()
            } else {
                format!("/{}", request.path)
            };
            let bare = path.split(['?', '#']).next().unwrap_or_default();
            if !https.paths.is_empty() && !https.paths.iter().any(|p| bare.starts_with(p.as_str()))
            {
                return Err(unanswered(format!(
                    "the kind declares no path of {destination} under which {bare} falls"
                )));
            }
            let broker = self.inner.broker.clone().ok_or_else(|| {
                unanswered(
                    "the host named no broker socket, so the process reaches no HTTPS destination",
                )
            })?;
            return broker::send(&broker, destination, &path, request).await;
        }
        let client = self
            .unix(destination)
            .map_err(|refusal| unanswered(refusal.message))?;
        client
            .request(HttpRequest {
                socket: client.socket.clone(),
                method: request.method,
                path: request.path,
                headers: request.headers,
                body: request.body,
                timeout: request.timeout,
                limit: request.limit,
                transfer: request.transfer,
            })
            .await
    }
}

/// The client of one declared Unix socket.
#[derive(Clone)]
pub struct UnixClient {
    socket: PathBuf,
    http: Arc<dyn UnixHttp>,
}

impl fmt::Debug for UnixClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnixClient")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

impl UnixClient {
    /// The socket, for messages.
    pub fn socket(&self) -> &Path {
        &self.socket
    }
}

impl UnixHttp for UnixClient {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        self.http.request(HttpRequest {
            socket: self.socket.clone(),
            ..request
        })
    }
}

/// HTTP/1.1 to the broker's socket.
mod broker {
    use std::path::Path;

    use http_body_util::{BodyExt, Full, Limited};
    use hyper::body::Bytes;
    use hyper_util::rt::TokioIo;
    use sw_compute::{HttpResponse, ProcessError};

    use super::{Request, unanswered};

    pub(super) async fn send(
        socket: &Path,
        destination: &str,
        path: &str,
        request: Request,
    ) -> Result<HttpResponse, ProcessError> {
        let timeout = std::time::Duration::try_from(request.timeout)
            .unwrap_or(std::time::Duration::from_secs(30));
        let limit = request.limit;
        let exchange = async {
            let stream = tokio::net::UnixStream::connect(socket).await.map_err(|e| {
                unanswered(format!("the broker's socket {}: {e}", socket.display()))
            })?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(|e| unanswered(format!("the broker's socket: {e}")))?;
            let mut builder = hyper::Request::builder()
                .method(request.method.as_str())
                .uri(format!("/{destination}{path}"))
                .header("host", "broker");
            for (name, value) in &request.headers {
                builder = builder.header(name.as_str(), value.as_str());
            }
            let body = Full::new(Bytes::from(request.body.unwrap_or_default()));
            let sent = builder
                .body(body)
                .map_err(|e| unanswered(format!("the request does not build: {e}")))?;
            let round_trip = async {
                let answer = sender
                    .send_request(sent)
                    .await
                    .map_err(|e| unanswered(format!("the broker did not answer: {e}")))?;
                let status = answer.status().as_u16();
                let headers = answer
                    .headers()
                    .iter()
                    .filter_map(|(n, v)| Some((n.as_str().to_owned(), v.to_str().ok()?.to_owned())))
                    .collect();
                let body = Limited::new(answer.into_body(), limit)
                    .collect()
                    .await
                    .map_err(|e| unanswered(format!("the answer's body: {e}")))?
                    .to_bytes()
                    .to_vec();
                Ok(HttpResponse {
                    status,
                    headers,
                    body,
                })
            };
            tokio::pin!(round_trip);
            tokio::select! {
                biased;
                result = &mut round_trip => result,
                _ = connection => round_trip.await,
            }
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| ProcessError::Timeout {
                program: "sw-broker".into(),
                timeout: request.timeout,
            })?
    }
}
