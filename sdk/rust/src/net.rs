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

    /// Sets the maximum in-memory response body size in bytes.
    #[must_use]
    pub fn limit(mut self, limit: usize) -> Request {
        self.limit = limit;
        self
    }

    /// Streams the full contents of `path` as the request body.
    #[must_use]
    pub fn upload_file(mut self, path: impl Into<PathBuf>) -> Request {
        self.transfer = Transfer::Upload(path.into());
        self
    }

    /// Streams the exact byte range `[offset, offset + len)` of `path` as the request body.
    #[must_use]
    pub fn upload_range(mut self, path: impl Into<PathBuf>, offset: u64, len: u64) -> Request {
        self.transfer = Transfer::UploadRange {
            path: path.into(),
            offset,
            len,
        };
        self
    }

    /// Streams a successful response body into a new file at `path`.
    #[must_use]
    pub fn download_to(mut self, path: impl Into<PathBuf>) -> Request {
        self.transfer = Transfer::Download(path.into());
        self
    }

    /// Streams a successful response body into `path` with optional size and SHA-256 verification.
    #[must_use]
    pub fn download_bounded(
        mut self,
        path: impl Into<PathBuf>,
        max_bytes: Option<u64>,
        expected_sha256: Option<String>,
    ) -> Request {
        self.transfer = Transfer::DownloadBounded {
            path: path.into(),
            max_bytes,
            expected_sha256,
        };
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

pub(crate) fn unanswered(message: impl Into<String>) -> ProcessError {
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

    fn resolve_https(
        &self,
        destination: &str,
        request: &Request,
    ) -> Option<Result<(PathBuf, String), ProcessError>> {
        let https = self.inner.https.get(destination)?;
        let method = request.method.to_ascii_uppercase();
        if !https.methods.is_empty() && !https.methods.contains(&method) {
            return Some(Err(unanswered(format!(
                "the kind declares {method} for no request to {destination}"
            ))));
        }
        let path = if request.path.starts_with('/') {
            request.path.clone()
        } else {
            format!("/{}", request.path)
        };
        let bare = path.split(['?', '#']).next().unwrap_or_default();
        if !https.paths.is_empty() && !https.paths.iter().any(|p| bare.starts_with(p.as_str())) {
            return Some(Err(unanswered(format!(
                "the kind declares no path of {destination} under which {bare} falls"
            ))));
        }
        let broker = match self.inner.broker.clone() {
            Some(broker) => broker,
            None => {
                return Some(Err(unanswered(
                    "the host named no broker socket, so the process reaches no HTTPS destination",
                )));
            }
        };
        Some(Ok((broker, path)))
    }

    /// Sends `request` to `destination` and answers its answer, whatever its status. A
    /// refusal of the broker's own is an answer too: `403` with `{"reason": ..., "message":
    /// ...}`, such as `SW_ACCESS_NOT_GRANTED`.
    pub async fn http(
        &self,
        destination: &str,
        request: Request,
    ) -> Result<HttpResponse, ProcessError> {
        if let Some(resolved) = self.resolve_https(destination, &request) {
            let (broker, path) = resolved?;
            return crate::net_broker::send(&broker, destination, &path, request).await;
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

    /// Sends `request` to a declared HTTPS `destination` over `sw-broker` and returns a
    /// streaming [`StreamResponse`] as soon as response headers arrive, without buffering
    /// the response body in memory.
    pub async fn http_stream(
        &self,
        destination: &str,
        request: Request,
    ) -> Result<crate::net_broker::StreamResponse, ProcessError> {
        let Some(resolved) = self.resolve_https(destination, &request) else {
            return Err(unanswered(format!(
                "the kind declares no HTTPS destination {destination} for streaming"
            )));
        };
        let (broker, path) = resolved?;
        crate::net_broker::send_stream(&broker, destination, &path, request).await
    }

    /// Streams a declared HTTPS response body directly into `sink`, enforcing an optional
    /// `max_bytes` ceiling (`SW_BROKER_BODY_LIMIT`) and returning `(status, headers, bytes)`.
    pub async fn download_into<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        destination: &str,
        request: Request,
        sink: &mut W,
        max_bytes: Option<u64>,
    ) -> Result<(u16, Vec<(String, String)>, u64), ProcessError> {
        let mut resp = self.http_stream(destination, request).await?;
        let status = resp.status;
        let headers = resp.headers.clone();
        let written = resp.write_to(sink, max_bytes).await?;
        Ok((status, headers, written))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::describe::{Credential, Destination};
    use serde_json::json;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    async fn serve_broker_once(
        socket: &Path,
        response_bytes: Vec<u8>,
    ) -> tokio::task::JoinSet<String> {
        let listener = tokio::net::UnixListener::bind(socket).expect("bind");
        let mut set = tokio::task::JoinSet::new();
        set.spawn(async move {
            let (mut conn, _) = listener.accept().await.expect("accept");
            let mut req_bytes = Vec::new();
            let mut buf = [0u8; 4096];
            let mut header_end = None;
            let mut expected_len = 0usize;
            loop {
                let n = conn.read(&mut buf).await.expect("read");
                if n == 0 {
                    break;
                }
                req_bytes.extend_from_slice(&buf[..n]);
                if header_end.is_none()
                    && let Some(pos) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let headers = String::from_utf8_lossy(&req_bytes[..pos]);
                    for line in headers.lines() {
                        if let Some(rest) =
                            line.to_ascii_lowercase().strip_prefix("content-length:")
                        {
                            expected_len = rest.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(start) = header_end
                    && req_bytes.len() >= start + expected_len
                {
                    break;
                }
            }
            let _ = conn.write_all(&response_bytes).await;
            let _ = conn.shutdown().await;
            String::from_utf8_lossy(&req_bytes).into_owned()
        });
        set
    }

    fn test_net(socket: PathBuf) -> Net {
        Net::new(
            &[Destination::Https {
                name: "files".into(),
                base: "https://files.example.test".into(),
                account: "FILES_TOKEN".into(),
                credential: Credential::Bearer,
                methods: vec!["GET".into(), "PUT".into()],
                paths: vec!["/v1/".into()],
            }],
            &json!({}),
            None,
            Some(socket),
        )
    }

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
            let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("sw-sdk-{label}-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn rust_sdk_streams_downloads_uploads_ranges_and_preserves_buffered_limit() {
        let dir = TestDir::new("net-stream");

        // 1. Streaming download past 4 MiB default buffered limit into a sink.
        let sock_stream = dir.path().join("stream.sock");
        let big_payload = vec![0x7au8; 5 * 1024 * 1024];
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            big_payload.len()
        )
        .into_bytes();
        resp.extend_from_slice(&big_payload);
        let mut srv = serve_broker_once(&sock_stream, resp).await;
        let net = test_net(sock_stream);
        let mut sink = Vec::new();
        let (status, _, written) = net
            .download_into(
                "files",
                Request::new("GET", "/v1/blob"),
                &mut sink,
                Some(6 * 1024 * 1024),
            )
            .await
            .expect("stream download");
        assert_eq!(status, 200);
        assert_eq!(written, 5 * 1024 * 1024);
        assert_eq!(sink.len(), 5 * 1024 * 1024);
        let _ = srv.join_next().await;

        // 2. Buffered Net::http preserves default 4 MiB limit and reports SW_BROKER_BODY_LIMIT.
        let sock_limit = dir.path().join("limit.sock");
        let mut over = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            big_payload.len()
        )
        .into_bytes();
        over.extend_from_slice(&big_payload);
        let mut srv2 = serve_broker_once(&sock_limit, over).await;
        let err = test_net(sock_limit)
            .http("files", Request::new("GET", "/v1/blob"))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("SW_BROKER_BODY_LIMIT"), "{err}");
        let _ = srv2.join_next().await;

        // 3. UploadRange streams exact file slice without reading surrounding bytes.
        let sock_up = dir.path().join("upload.sock");
        let src = dir.path().join("range.bin");
        std::fs::write(&src, b"PREFIX-exact-range-body-SUFFIX").expect("write");
        let mut srv3 = serve_broker_once(
            &sock_up,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
        )
        .await;
        let res = test_net(sock_up)
            .http(
                "files",
                Request::new("PUT", "/v1/upload").upload_range(&src, 7, 16),
            )
            .await
            .expect("upload range");
        assert_eq!(res.status, 200);
        let seen = srv3.join_next().await.expect("srv3").expect("join");
        assert!(seen.contains("exact-range-body"), "{seen}");
        assert!(!seen.contains("PREFIX"), "{seen}");
        assert!(!seen.contains("SUFFIX"), "{seen}");

        // 4. Both http_stream and download_into reject file-handle Download/DownloadBounded
        // rather than silently ignoring expected_sha256 / max_bytes.
        let unused_sock = dir.path().join("never-opened.sock");
        let bounded_req = Request::new("GET", "/v1/blob").download_bounded(
            dir.path().join("ignored.bin"),
            Some(1),
            Some("0".repeat(64)),
        );
        let stream_err = test_net(unused_sock.clone())
            .http_stream("files", bounded_req.clone())
            .await
            .unwrap_err();
        assert!(
            stream_err.to_string().contains("Download/DownloadBounded"),
            "{stream_err}"
        );
        let mut sink2 = Vec::new();
        let dl_err = test_net(unused_sock)
            .download_into("files", bounded_req, &mut sink2, None)
            .await
            .unwrap_err();
        assert!(
            dl_err.to_string().contains("Download/DownloadBounded"),
            "{dl_err}"
        );
    }
}
