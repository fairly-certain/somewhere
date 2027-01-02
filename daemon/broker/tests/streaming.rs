//! Phase 2 broker streaming tests: bounded upload/download streaming, slow-sink backpressure,
//! live revocation interruption, per-direction byte ceilings, idle deadlines, per-principal
//! concurrency caps, and the 10 GiB `< 32 MiB` VmRSS qualification test.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes, Frame};
use sw_broker::protocol::{FromBroker, StreamLimits, ToBroker, Verdict};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Notify, mpsc, watch};

const SECRET: &str = "broker-stream-test-secret";

fn openssl(dir: &Path, args: &[&str]) {
    let made = std::process::Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("openssl for test certificates");
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
}

fn certificate(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let ec = [
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
    ];
    let mut ca = vec!["req", "-x509"];
    ca.extend(ec);
    ca.extend([
        "-days",
        "1",
        "-subj",
        "/CN=sw-broker-stream-ca",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
    ]);
    openssl(dir, &ca);
    let mut csr = vec!["req"];
    csr.extend(ec);
    csr.extend([
        "-subj",
        "/CN=localhost",
        "-keyout",
        "key.pem",
        "-out",
        "server.csr",
    ]);
    openssl(dir, &csr);
    std::fs::write(
        dir.join("server.ext"),
        "subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n",
    )
    .expect("server.ext");
    openssl(
        dir,
        &[
            "x509",
            "-req",
            "-in",
            "server.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            "server.ext",
            "-out",
            "cert.pem",
        ],
    );
    (
        dir.join("ca.pem"),
        dir.join("cert.pem"),
        dir.join("key.pem"),
    )
}

/// Zero-copy synthetic stream that emits `total_chunks` frames of `chunk_bytes`,
/// counting how many chunks have been polled by hyper so backpressure tests can
/// observe producer progress directly.
struct CountingStream {
    remaining: u64,
    sent_self: u64,
    chunk: Bytes,
    produced: Arc<AtomicUsize>,
    first_sent: Option<Arc<Notify>>,
    hold_after_first: Option<Arc<Notify>>,
    gate_reached: bool,
    hold_fut: Mutex<Option<Pin<Box<dyn std::future::Future<Output = ()> + Send>>>>,
}

impl Body for CountingStream {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        if this.remaining == 0 {
            return Poll::Ready(None);
        }
        if this.gate_reached {
            let mut slot = this.hold_fut.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(fut) = slot.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {
                        *slot = None;
                        this.gate_reached = false;
                    }
                }
            }
        }
        this.remaining -= 1;
        this.sent_self += 1;
        this.produced.fetch_add(1, Ordering::SeqCst);
        if this.sent_self == 1 {
            if let Some(n) = this.first_sent.take() {
                n.notify_waiters();
            }
            if let Some(hold) = this.hold_after_first.take() {
                this.gate_reached = true;
                *this.hold_fut.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some(Box::pin(async move { hold.notified().await }));
            }
        }
        Poll::Ready(Some(Ok(Frame::data(this.chunk.clone()))))
    }
}

struct UpstreamState {
    produced: Arc<AtomicUsize>,
    received_bytes: Arc<AtomicU64>,
    requests_seen: Arc<AtomicUsize>,
    first_chunk_sent: Arc<Notify>,
    release_hold: Arc<Notify>,
}

async fn start_upstream(cert: &Path, key: &Path, state: Arc<UpstreamState>) -> SocketAddr {
    use rustls::pki_types::pem::PemObject;
    let certs = rustls::pki_types::CertificateDer::pem_file_iter(cert)
        .expect("cert")
        .collect::<Result<Vec<_>, _>>()
        .expect("cert reads");
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(key).expect("key");
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .expect("server cert");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let state = state.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let service = hyper::service::service_fn(
                    move |mut request: hyper::Request<hyper::body::Incoming>| {
                        let state = state.clone();
                        async move {
                            state.requests_seen.fetch_add(1, Ordering::SeqCst);
                            let method = request.method().clone();
                            let path = request.uri().path().to_owned();
                            let query = request.uri().query().unwrap_or_default().to_owned();
                            let mut req_len = 0u64;
                            while let Some(frame) = request.body_mut().frame().await {
                                match frame {
                                    Ok(f) => {
                                        if let Some(d) = f.data_ref() {
                                            req_len += d.len() as u64;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            state.received_bytes.fetch_add(req_len, Ordering::SeqCst);

                            let response = match path.as_str() {
                                "/upload" => hyper::Response::new(
                                    Full::new(Bytes::from(format!("received={req_len}")))
                                        .map_err(|never| match never {})
                                        .boxed(),
                                ),
                                "/download" => {
                                    let mut chunks = 64u64;
                                    let mut chunk_size = 64 * 1024usize;
                                    for pair in query.split('&') {
                                        if let Some(v) = pair.strip_prefix("chunks=") {
                                            chunks = v.parse().unwrap_or(chunks);
                                        } else if let Some(v) = pair.strip_prefix("size=") {
                                            chunk_size = v.parse().unwrap_or(chunk_size);
                                        }
                                    }
                                    let body = CountingStream {
                                        remaining: chunks,
                                        sent_self: 0,
                                        chunk: Bytes::from(vec![0x5au8; chunk_size]),
                                        produced: state.produced.clone(),
                                        first_sent: Some(state.first_chunk_sent.clone()),
                                        hold_after_first: None,
                                        gate_reached: false,
                                        hold_fut: Mutex::new(None),
                                    };
                                    hyper::Response::new(body.boxed())
                                }
                                "/declared-big" => {
                                    if method == hyper::Method::HEAD {
                                        hyper::Response::builder()
                                            .status(200)
                                            .header("content-length", "8192")
                                            .body(
                                                Full::new(Bytes::new())
                                                    .map_err(|never| match never {})
                                                    .boxed(),
                                            )
                                            .expect("head response")
                                    } else {
                                        let data = Bytes::from(vec![0x42u8; 8192]);
                                        hyper::Response::builder()
                                            .status(200)
                                            .header("content-length", "8192")
                                            .body(
                                                Full::new(data)
                                                    .map_err(|never| match never {})
                                                    .boxed(),
                                            )
                                            .expect("response")
                                    }
                                }
                                "/not-modified-big" => hyper::Response::builder()
                                    .status(304)
                                    .header("content-length", "8192")
                                    .body(
                                        Full::new(Bytes::new())
                                            .map_err(|never| match never {})
                                            .boxed(),
                                    )
                                    .expect("304 response"),
                                "/hold" => {
                                    let body = CountingStream {
                                        remaining: 1024,
                                        sent_self: 0,
                                        chunk: Bytes::from(vec![0x33u8; 16 * 1024]),
                                        produced: state.produced.clone(),
                                        first_sent: Some(state.first_chunk_sent.clone()),
                                        hold_after_first: Some(state.release_hold.clone()),
                                        gate_reached: false,
                                        hold_fut: Mutex::new(None),
                                    };
                                    hyper::Response::new(body.boxed())
                                }
                                _ => hyper::Response::new(
                                    Full::new(Bytes::from("ok"))
                                        .map_err(|never| match never {})
                                        .boxed(),
                                ),
                            };
                            Ok::<_, std::convert::Infallible>(response)
                        }
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    addr
}

struct Rig {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    to_broker: mpsc::UnboundedSender<ToBroker>,
    limits_by_dest: Arc<Mutex<BTreeMap<String, Option<StreamLimits>>>>,
    from_broker: Arc<Mutex<Vec<FromBroker>>>,
    heard: watch::Receiver<usize>,
    upstream: Arc<UpstreamState>,
}

impl Rig {
    async fn wait_for(&self, wanted: impl Fn(&FromBroker) -> bool) {
        let mut heard = self.heard.clone();
        heard
            .wait_for(|_| {
                self.from_broker
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .iter()
                    .any(&wanted)
            })
            .await
            .expect("broker message");
    }

    async fn wait_for_log(&self, wanted: impl Fn(&[FromBroker]) -> bool) {
        let mut heard = self.heard.clone();
        heard
            .wait_for(|_| {
                let log = self
                    .from_broker
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                wanted(&log)
            })
            .await
            .expect("broker log condition");
    }

    fn used_events(&self) -> Vec<FromBroker> {
        self.from_broker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|m| matches!(m, FromBroker::Used { .. }))
            .cloned()
            .collect()
    }
}

async fn start_rig(max_streams_per_principal: usize) -> Rig {
    let dir = tempfile::Builder::new()
        .prefix("swb")
        .tempdir()
        .expect("tempdir");
    let (ca, cert, key) = certificate(dir.path());
    let upstream = Arc::new(UpstreamState {
        produced: Arc::new(AtomicUsize::new(0)),
        received_bytes: Arc::new(AtomicU64::new(0)),
        requests_seen: Arc::new(AtomicUsize::new(0)),
        first_chunk_sent: Arc::new(Notify::new()),
        release_hold: Arc::new(Notify::new()),
    });
    let addr = start_upstream(&cert, &key, upstream.clone()).await;
    let base = format!("https://127.0.0.1:{}", addr.port());
    let roots = std::fs::read(&ca).expect("ca");
    let (forged_end, broker_in) = tokio::io::duplex(1 << 16);
    let (broker_out, forged_read) = tokio::io::duplex(1 << 16);
    tokio::spawn(sw_broker::run(
        broker_in,
        broker_out,
        sw_broker::Options {
            roots,
            max_streams_per_principal,
        },
    ));
    let (to_broker, mut outbox) = mpsc::unbounded_channel::<ToBroker>();
    let (answers, mut answer_box) = mpsc::unbounded_channel::<ToBroker>();
    let limits_by_dest: Arc<Mutex<BTreeMap<String, Option<StreamLimits>>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let from_broker = Arc::new(Mutex::new(Vec::new()));
    let (heard_tx, heard) = watch::channel(0usize);

    let mut forged_write = forged_end;
    tokio::spawn(async move {
        loop {
            let msg = tokio::select! {
                Some(m) = outbox.recv() => m,
                Some(m) = answer_box.recv() => m,
                else => break,
            };
            let mut line = serde_json::to_vec(&msg).expect("serialize");
            line.push(b'\n');
            if forged_write.write_all(&line).await.is_err() {
                break;
            }
        }
    });

    let from_clone = from_broker.clone();
    let limits_clone = limits_by_dest.clone();
    tokio::spawn(async move {
        let mut lines = BufReader::new(forged_read).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let msg: FromBroker = serde_json::from_str(&line).expect("broker msg");
            if let FromBroker::Ask {
                id, destination, ..
            } = &msg
            {
                let limits = limits_clone
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(destination)
                    .cloned()
                    .flatten();
                let _ = answers.send(ToBroker::Answer {
                    id: *id,
                    verdict: Verdict::Allow {
                        base: base.clone(),
                        header: Some(["PRIVATE-TOKEN".into(), SECRET.into()]),
                        rewrite_path: None,
                        limits,
                    },
                });
            }
            let count = {
                let mut log = from_clone.lock().unwrap_or_else(PoisonError::into_inner);
                log.push(msg);
                log.len()
            };
            let _ = heard_tx.send(count);
        }
    });

    let socket = dir.path().join("broker.sock");
    let rig = Rig {
        _dir: dir,
        socket: socket.clone(),
        to_broker,
        limits_by_dest,
        from_broker,
        heard,
        upstream,
    };
    rig.wait_for(|m| matches!(m, FromBroker::Ready { .. }))
        .await;
    rig.to_broker
        .send(ToBroker::Open {
            listener: "p1".into(),
            principal: "machine:test/s1".into(),
            epoch: "e1".into(),
            path: socket,
        })
        .expect("open");
    rig.wait_for(|m| matches!(m, FromBroker::Opened { error: None, .. }))
        .await;
    rig
}

async fn open_broker_response<B>(
    socket: &Path,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: B,
) -> (
    hyper::Response<hyper::body::Incoming>,
    tokio::task::JoinSet<()>,
)
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let stream = tokio::net::UnixStream::connect(socket)
        .await
        .expect("connect");
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .expect("handshake");
    let mut driver = tokio::task::JoinSet::new();
    driver.spawn(async move {
        let _ = conn.await;
    });
    let mut builder = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "broker");
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(body).expect("req");
    let resp = sender.send_request(req).await.expect("send");
    (resp, driver)
}

#[tokio::test]
async fn streams_large_upload_and_download_with_exact_byte_counts() {
    let rig = start_rig(0).await;

    // 16 MiB streaming upload (256 x 64 KiB) without buffering the full payload in the client.
    let upload_produced = Arc::new(AtomicUsize::new(0));
    let upload_body = CountingStream {
        remaining: 256,
        sent_self: 0,
        chunk: Bytes::from(vec![0xab; 64 * 1024]),
        produced: upload_produced,
        first_sent: None,
        hold_after_first: None,
        gate_reached: false,
        hold_fut: Mutex::new(None),
    };
    let (resp, _driver) =
        open_broker_response(&rig.socket, "POST", "/bulk/upload", &[], upload_body).await;
    assert_eq!(resp.status(), 200);
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    assert_eq!(body.as_ref(), b"received=16777216");

    // 16 MiB streaming download (256 x 64 KiB).
    let (mut resp, _driver) = open_broker_response(
        &rig.socket,
        "GET",
        "/bulk/download?chunks=256&size=65536",
        &[],
        Full::new(Bytes::new()),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let mut got = 0u64;
    while let Some(frame) = resp.body_mut().frame().await {
        let frame = frame.expect("frame");
        if let Some(data) = frame.data_ref() {
            got += data.len() as u64;
        }
    }
    assert_eq!(got, 16 * 1024 * 1024);

    rig.wait_for(|m| {
        matches!(
            m,
            FromBroker::Used {
                bytes: 16_777_216,
                aborted_reason: None,
                ..
            }
        )
    })
    .await;
    let used = rig.used_events();
    assert!(used.iter().any(|m| matches!(
        m,
        FromBroker::Used {
            request_bytes: 16_777_216,
            aborted_reason: None,
            ..
        }
    )));
}

#[tokio::test]
async fn slow_sink_exerts_backpressure_on_upstream_producer() {
    let rig = start_rig(0).await;
    // Ask upstream for 512 x 64 KiB = 32 MiB.
    let (mut resp, _driver) = open_broker_response(
        &rig.socket,
        "GET",
        "/bulk/download?chunks=512&size=65536",
        &[],
        Full::new(Bytes::new()),
    )
    .await;
    assert_eq!(resp.status(), 200);

    // Read only the first frame, then stop reading and yield repeatedly.
    let first = resp.body_mut().frame().await.expect("first").expect("ok");
    let mut got = first.data_ref().map_or(0u64, |d| d.len() as u64);
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    // Upstream must NOT have drained all 512 chunks into broker RAM while client paused.
    let produced_while_paused = rig.upstream.produced.load(Ordering::SeqCst);
    assert!(
        produced_while_paused < 256,
        "expected backpressure to hold upstream well below 512 chunks, saw {produced_while_paused}"
    );

    // Drain the rest cleanly.
    while let Some(frame) = resp.body_mut().frame().await {
        let frame = frame.expect("frame");
        if let Some(d) = frame.data_ref() {
            got += d.len() as u64;
        }
    }
    assert_eq!(got, 512 * 64 * 1024);
}

#[tokio::test]
async fn live_revocation_interrupts_in_flight_download_and_preserves_other_destinations() {
    let rig = start_rig(0).await;
    let (mut resp, _driver) = open_broker_response(
        &rig.socket,
        "GET",
        "/bulk/hold",
        &[],
        Full::new(Bytes::new()),
    )
    .await;
    assert_eq!(resp.status(), 200);

    // Read the first chunk so the response stream is actively in flight and blocked at the hold gate.
    let first = resp.body_mut().frame().await.expect("first").expect("ok");
    assert!(first.data_ref().is_some_and(|d| !d.is_empty()));

    // Revoke only destination "bulk" for this principal while the stream is open.
    rig.to_broker
        .send(ToBroker::Revoke {
            principal: "machine:test/s1".into(),
            destination: Some("bulk".into()),
            epoch: None,
        })
        .expect("revoke");

    // The in-flight stream must terminate with an error (never a clean complete EOF).
    let mut saw_error = false;
    while let Some(frame) = resp.body_mut().frame().await {
        if frame.is_err() {
            saw_error = true;
            break;
        }
    }
    assert!(saw_error, "revoked stream must fail mid-body");

    rig.wait_for(|m| {
        matches!(
            m,
            FromBroker::Used {
                destination,
                aborted_reason: Some(reason),
                ..
            } if destination == "bulk" && reason == "SW_TRANSFER_REVOKED"
        )
    })
    .await;

    // A different destination on the same principal socket remains unaffected.
    let (ok_resp, _driver2) = open_broker_response(
        &rig.socket,
        "GET",
        "/other/ping",
        &[],
        Full::new(Bytes::new()),
    )
    .await;
    assert_eq!(ok_resp.status(), 200);
    let text = ok_resp.into_body().collect().await.expect("ok").to_bytes();
    assert_eq!(text.as_ref(), b"ok");
}

#[tokio::test]
async fn enforces_request_and_response_byte_ceilings() {
    let rig = start_rig(0).await;
    rig.limits_by_dest
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(
            "capped".into(),
            Some(StreamLimits {
                max_request_bytes: Some(4096),
                max_response_bytes: Some(4096),
                idle_timeout_ms: None,
            }),
        );

    // 1. Declared request Content-Length > max_request_bytes -> 413 without touching upstream.
    let before = rig.upstream.requests_seen.load(Ordering::SeqCst);
    let (resp, _d1) = open_broker_response(
        &rig.socket,
        "POST",
        "/capped/upload",
        &[("content-length", "8192")],
        Full::new(Bytes::from(vec![b'a'; 8192])),
    )
    .await;
    assert_eq!(resp.status(), 413);
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    assert!(
        String::from_utf8_lossy(&body).contains("SW_BROKER_BODY_LIMIT"),
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(
        rig.upstream.requests_seen.load(Ordering::SeqCst),
        before,
        "oversized declared upload must not hit upstream"
    );

    // 2. Bodyless HEAD 200 and GET 304 with oversized representation Content-Length are preserved,
    // while GET 200 with the same oversized declared Content-Length is rejected with 502.
    let (head_resp, _dh) = open_broker_response(
        &rig.socket,
        "HEAD",
        "/capped/declared-big",
        &[],
        Full::new(Bytes::new()),
    )
    .await;
    assert_eq!(head_resp.status(), 200);
    assert_eq!(
        head_resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok()),
        Some("8192")
    );
    let head_body = head_resp
        .into_body()
        .collect()
        .await
        .expect("head")
        .to_bytes();
    assert!(head_body.is_empty());

    let (nm_resp, _dnm) = open_broker_response(
        &rig.socket,
        "GET",
        "/capped/not-modified-big",
        &[],
        Full::new(Bytes::new()),
    )
    .await;
    assert_eq!(nm_resp.status(), 304);
    let nm_body = nm_resp.into_body().collect().await.expect("304").to_bytes();
    assert!(nm_body.is_empty());

    let (resp, _d2) = open_broker_response(
        &rig.socket,
        "GET",
        "/capped/declared-big",
        &[],
        Full::new(Bytes::new()),
    )
    .await;
    assert_eq!(resp.status(), 502);
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    assert!(String::from_utf8_lossy(&body).contains("SW_BROKER_BODY_LIMIT"));

    // 3. Chunked response exceeding max_response_bytes -> aborted mid-body + Used reports SW_BROKER_BODY_LIMIT.
    let (mut resp, _d3) = open_broker_response(
        &rig.socket,
        "GET",
        "/capped/download?chunks=4&size=2048",
        &[],
        Full::new(Bytes::new()),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let mut saw_err = false;
    let mut read_bytes = 0usize;
    while let Some(frame) = resp.body_mut().frame().await {
        match frame {
            Ok(f) => {
                if let Some(d) = f.data_ref() {
                    read_bytes += d.len();
                }
            }
            Err(_) => {
                saw_err = true;
                break;
            }
        }
    }
    assert!(saw_err, "oversized chunked response must abort mid-stream");
    assert!(
        read_bytes <= 4096,
        "broker must never forward past max_response_bytes, saw {read_bytes}"
    );
    rig.wait_for(|m| {
        matches!(
            m,
            FromBroker::Used {
                destination,
                aborted_reason: Some(reason),
                ..
            } if destination == "capped" && reason == "SW_BROKER_BODY_LIMIT"
        )
    })
    .await;
}

#[tokio::test]
async fn enforces_per_principal_concurrency_cap_and_idle_timeout() {
    let rig = start_rig(2).await;
    rig.limits_by_dest
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(
            "idle".into(),
            Some(StreamLimits {
                max_request_bytes: None,
                max_response_bytes: None,
                idle_timeout_ms: Some(150),
            }),
        );

    // Open 2 held streams (consuming all 2 permits).
    let (mut r1, _d1) = open_broker_response(
        &rig.socket,
        "GET",
        "/bulk/hold",
        &[],
        Full::new(Bytes::new()),
    )
    .await;
    let _ = r1.body_mut().frame().await;
    let (mut r2, _d2) = open_broker_response(
        &rig.socket,
        "GET",
        "/bulk/hold",
        &[],
        Full::new(Bytes::new()),
    )
    .await;
    let _ = r2.body_mut().frame().await;

    // 3rd concurrent stream must be rejected with 429 SW_PROVIDER_RATE_LIMITED.
    let (r3, _d3) = open_broker_response(
        &rig.socket,
        "GET",
        "/bulk/ping",
        &[],
        Full::new(Bytes::new()),
    )
    .await;
    assert_eq!(r3.status(), 429);
    let body = r3.into_body().collect().await.expect("body").to_bytes();
    assert!(String::from_utf8_lossy(&body).contains("SW_PROVIDER_RATE_LIMITED"));

    // Release the held streams by revoking "bulk" and draining their revocation errors so both
    // permits return deterministically.
    rig.to_broker
        .send(ToBroker::Revoke {
            principal: "machine:test/s1".into(),
            destination: Some("bulk".into()),
            epoch: None,
        })
        .expect("revoke");
    while let Some(frame) = r1.body_mut().frame().await {
        if frame.is_err() {
            break;
        }
    }
    while let Some(frame) = r2.body_mut().frame().await {
        if frame.is_err() {
            break;
        }
    }
    drop(r1);
    drop(r2);
    drop(_d1);
    drop(_d2);
    rig.wait_for_log(|log| {
        log.iter()
            .filter(|m| {
                matches!(
                    m,
                    FromBroker::Used {
                        aborted_reason: Some(r),
                        ..
                    } if r == "SW_TRANSFER_REVOKED"
                )
            })
            .count()
            >= 2
    })
    .await;

    // Idle timeout aborts a stalled upstream stream cleanly.
    let (mut stalled, _d4) = open_broker_response(
        &rig.socket,
        "GET",
        "/idle/hold",
        &[],
        Full::new(Bytes::new()),
    )
    .await;
    assert_eq!(stalled.status(), 200);
    let mut saw_err = false;
    while let Some(frame) = stalled.body_mut().frame().await {
        if frame.is_err() {
            saw_err = true;
            break;
        }
    }
    assert!(saw_err, "stalled stream must abort on idle timeout");
    rig.wait_for(|m| {
        matches!(
            m,
            FromBroker::Used {
                destination,
                aborted_reason: Some(reason),
                ..
            } if destination == "idle" && reason == "SW_TRANSFER_IDLE_TIMEOUT"
        )
    })
    .await;
}

#[cfg(target_os = "linux")]
fn current_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn current_rss_kib() -> Option<u64> {
    None
}

/// Phase 2 falsifiable exit gate: stream 10 GiB through `sw-broker` with `< 32 MiB` peak
/// memory delta. Run explicitly with `cargo test -p sw-broker --test streaming -- --ignored`.
#[tokio::test]
#[ignore = "10 GiB memory-delta qualification; run explicitly with --ignored"]
async fn streams_10_gib_within_32_mib_rss_delta() {
    const TOTAL_BYTES: u64 = 10 * 1024 * 1024 * 1024;
    const CHUNK_SIZE: usize = 1024 * 1024;
    const CHUNKS: u64 = TOTAL_BYTES / (CHUNK_SIZE as u64);

    let rig = start_rig(0).await;
    // Warm up one small request so TLS/allocator pools are initialized before baseline RSS.
    let (warm, _dw) = open_broker_response(
        &rig.socket,
        "GET",
        "/bulk/download?chunks=8&size=1048576",
        &[],
        Full::new(Bytes::new()),
    )
    .await;
    let _ = warm.into_body().collect().await.expect("warm");

    let baseline_kib = current_rss_kib().unwrap_or(0);
    let mut peak_kib = baseline_kib;

    let (mut resp, _driver) = open_broker_response(
        &rig.socket,
        "GET",
        &format!("/bulk/download?chunks={CHUNKS}&size={CHUNK_SIZE}"),
        &[],
        Full::new(Bytes::new()),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let mut got = 0u64;
    let mut sample_counter = 0u64;
    while let Some(frame) = resp.body_mut().frame().await {
        let frame = frame.expect("frame");
        if let Some(d) = frame.data_ref() {
            got += d.len() as u64;
            sample_counter += 1;
            if sample_counter.is_multiple_of(256)
                && let Some(rss) = current_rss_kib()
            {
                peak_kib = peak_kib.max(rss);
            }
        }
    }
    assert_eq!(got, TOTAL_BYTES);
    if let Some(rss) = current_rss_kib() {
        peak_kib = peak_kib.max(rss);
    }
    let delta_kib = peak_kib.saturating_sub(baseline_kib);
    eprintln!(
        "10 GiB broker stream: baseline={} KiB, peak={} KiB, delta={} KiB ({:.2} MiB)",
        baseline_kib,
        peak_kib,
        delta_kib,
        (delta_kib as f64) / 1024.0
    );
    assert!(
        delta_kib < 32 * 1024,
        "RSS delta {delta_kib} KiB exceeded 32 MiB ceiling"
    );
}
