//! The broker against a local HTTPS server with a test certificate, the test standing in for
//! `forged` on the private pipe: a granted request reaches the server with the credential
//! added and none from the guest, a request that carries its own credential is refused before
//! anything is asked or sent, a revoked grant and a path outside the grant are refused as
//! `forged` answers, and a closed socket takes no connection. Under the planted bug that
//! forwards a guest's own credential header, the refusal row fails, which is what proves it.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use sw_broker::protocol::{FromBroker, ToBroker, Verdict};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const SECRET: &str = "glpat-broker-test-secret";

fn openssl(dir: &Path, args: &[&str]) {
    let made = std::process::Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("openssl, which the broker's tests make their certificates with");
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
}

/// A test authority, and a certificate it signed for 127.0.0.1 with its key, made with
/// openssl for this run only: the authority's certificate, the server's and its key.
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
        "/CN=forge-broker-test-ca",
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
    .expect("the extensions");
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

/// What the HTTPS server saw: each request's path and the credential headers it carried.
#[derive(Debug, Default)]
struct Seen(Mutex<Vec<(String, BTreeMap<String, String>)>>);

impl Seen {
    fn all(&self) -> Vec<(String, BTreeMap<String, String>)> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// A local HTTPS server that answers every request 200 with its path.
async fn upstream(cert: &Path, key: &Path, seen: Arc<Seen>) -> SocketAddr {
    use rustls::pki_types::pem::PemObject;
    let certs = rustls::pki_types::CertificateDer::pem_file_iter(cert)
        .expect("the certificate")
        .collect::<Result<Vec<_>, _>>()
        .expect("the certificate reads");
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(key).expect("the key");
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS versions")
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .expect("the server's certificate");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let address = listener.local_addr().expect("its address");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let seen = seen.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let service = hyper::service::service_fn(
                    move |request: hyper::Request<hyper::body::Incoming>| {
                        let seen = seen.clone();
                        async move {
                            let headers: BTreeMap<String, String> = sw_broker::CREDENTIAL_HEADERS
                                .iter()
                                .filter_map(|name| {
                                    request.headers().get(*name).map(|v| {
                                        (
                                            (*name).to_owned(),
                                            v.to_str().unwrap_or_default().to_owned(),
                                        )
                                    })
                                })
                                .collect();
                            let path = request.uri().to_string();
                            seen.0
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .push((path.clone(), headers));
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                                Bytes::from(path),
                            )))
                        }
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    address
}

/// The test's stand-in for forged: the grants it holds, each a destination and the path
/// prefix it allows, which it answers each ask from.
#[derive(Debug, Default)]
struct Grants(Mutex<BTreeMap<String, String>>);

struct Rig {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    to_broker: tokio::sync::mpsc::UnboundedSender<ToBroker>,
    grants: Arc<Grants>,
    seen: Arc<Seen>,
    from_broker: Arc<Mutex<Vec<FromBroker>>>,
    /// How many messages the broker has sent, moved after each is kept.
    heard: tokio::sync::watch::Receiver<usize>,
}

impl Rig {
    /// Waits until the broker has sent a message that `wanted` passes. The timeout bounds a
    /// hang; no wait runs it out.
    async fn hear(&self, what: &str, wanted: impl Fn(&FromBroker) -> bool) {
        let mut heard = self.heard.clone();
        let found = heard.wait_for(|_| {
            self.from_broker
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .any(&wanted)
        });
        // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the broker's message
        tokio::time::timeout(std::time::Duration::from_secs(10), found)
            .await
            .unwrap_or_else(|_| panic!("the broker never sent {what}"))
            .expect("the rig's reader");
    }
}

async fn rig() -> Rig {
    let dir = tempfile::Builder::new()
        .prefix("fb")
        .tempdir()
        .expect("a directory");
    let (ca, cert, key) = certificate(dir.path());
    let seen = Arc::new(Seen::default());
    let address = upstream(&cert, &key, seen.clone()).await;
    let base = format!("https://127.0.0.1:{}", address.port());
    let roots = std::fs::read(&ca).expect("the authority's certificate");
    let (forged_end, broker_in) = tokio::io::duplex(1 << 16);
    let (broker_out, forged_read) = tokio::io::duplex(1 << 16);
    tokio::spawn(sw_broker::run(
        broker_in,
        broker_out,
        sw_broker::Options {
            roots,
            ..sw_broker::Options::default()
        },
    ));
    let (to_broker, mut outbox) = tokio::sync::mpsc::unbounded_channel::<ToBroker>();
    let grants = Arc::new(Grants::default());
    let from_broker = Arc::new(Mutex::new(Vec::new()));
    let (mut forged_write, _) = (forged_end, ());
    let (answers, mut answer_box) = tokio::sync::mpsc::unbounded_channel::<ToBroker>();
    tokio::spawn(async move {
        loop {
            let message = tokio::select! {
                Some(m) = outbox.recv() => m,
                Some(m) = answer_box.recv() => m,
                else => break,
            };
            let mut line = serde_json::to_vec(&message).expect("a line");
            line.push(b'\n');
            if forged_write.write_all(&line).await.is_err() {
                break;
            }
        }
    });
    let reader_grants = grants.clone();
    let log = from_broker.clone();
    let (count, heard) = tokio::sync::watch::channel(0usize);
    tokio::spawn(async move {
        let mut lines = BufReader::new(forged_read).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let message: FromBroker = serde_json::from_str(&line).expect("the broker's line");
            if let FromBroker::Ask {
                id,
                destination,
                path,
                ..
            } = &message
            {
                let prefix = reader_grants
                    .0
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(destination)
                    .cloned();
                let verdict = match prefix {
                    None => Verdict::Refuse {
                        reason: "SW_ACCESS_NOT_GRANTED".into(),
                        message: "no grant".into(),
                    },
                    Some(prefix) if prefix == "no-header:" => Verdict::Allow {
                        base: base.clone(),
                        header: None,
                        rewrite_path: Some(
                            path.strip_prefix("/@box-node-a30972dc49b49f75.on.boat.dev")
                                .unwrap_or(path)
                                .to_owned(),
                        ),
                        limits: None,
                    },
                    Some(prefix) if !path.starts_with(&prefix) => Verdict::Refuse {
                        reason: "SW_ACCESS_PATH".into(),
                        message: "outside the grant".into(),
                    },
                    Some(_) => Verdict::Allow {
                        base: base.clone(),
                        header: Some(["PRIVATE-TOKEN".into(), SECRET.into()]),
                        rewrite_path: None,
                        limits: None,
                    },
                };
                let _ = answers.send(ToBroker::Answer { id: *id, verdict });
            }
            log.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(message);
            count.send_modify(|n| *n += 1);
        }
    });
    let socket = dir.path().join("broker.sock");
    to_broker
        .send(ToBroker::Open {
            listener: "l1".into(),
            principal: "machine:docker/a".into(),
            epoch: "e1".into(),
            path: socket.clone(),
        })
        .expect("open");
    let rig = Rig {
        _dir: dir,
        socket,
        to_broker,
        grants,
        seen,
        from_broker,
        heard,
    };
    rig.hear("the socket opened", |m| {
        matches!(m, FromBroker::Opened { .. })
    })
    .await;
    rig
}

/// One request on the socket, as a guest sends it: its status and its body.
async fn request(
    socket: &Path,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> std::io::Result<(u16, String)> {
    let stream = tokio::net::UnixStream::connect(socket).await?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .map_err(std::io::Error::other)?;
    tokio::spawn(connection);
    let mut builder = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "127.0.0.1:7700");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let answer = sender
        .send_request(
            builder
                .body(Full::new(Bytes::new()))
                .map_err(std::io::Error::other)?,
        )
        .await
        .map_err(std::io::Error::other)?;
    let status = answer.status().as_u16();
    let body = answer
        .into_body()
        .collect()
        .await
        .map_err(std::io::Error::other)?
        .to_bytes();
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_granted_request_reaches_the_server_with_the_credential_added() {
    let rig = rig().await;
    rig.grants
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert("gitlab".into(), "/api/v4/".into());
    let (status, body) = request(
        &rig.socket,
        "GET",
        "/gitlab/api/v4/projects?per_page=1",
        &[],
    )
    .await
    .expect("a request");
    assert_eq!(
        (status, body.as_str()),
        (200, "/api/v4/projects?per_page=1")
    );
    let seen = rig.seen.all();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].1.get("private-token").map(String::as_str),
        Some(SECRET)
    );
    // forged hears how many bytes the answer moved, and nothing of the secret.
    rig.hear("the answer's use", |m| matches!(m, FromBroker::Used { .. }))
        .await;
    let lines = format!(
        "{:?}",
        rig.from_broker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    );
    assert!(lines.contains("Used"), "{lines}");
    assert!(!lines.contains(SECRET), "the secret went back to forged");
}

/// The refusal row: a request that carries its own credential is refused before forged is
/// asked or anything is sent.
async fn refusal_row(rig: &Rig) -> Result<(), String> {
    rig.grants
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert("gitlab".into(), "/".into());
    for header in ["PRIVATE-TOKEN", "Authorization", "X-ApiKey", "x-api-key"] {
        let before = rig.seen.all().len();
        let (status, body) = request(
            &rig.socket,
            "GET",
            "/gitlab/api/v4/user",
            &[(header, "guest-own-token")],
        )
        .await
        .map_err(|e| e.to_string())?;
        if status != 403 || !body.contains("SW_ACCESS_CREDENTIAL_SENT") {
            return Err(format!(
                "a request with its own {header} was answered {status} {body}"
            ));
        }
        if rig.seen.all().len() != before {
            return Err(format!(
                "a request with its own {header} reached the server"
            ));
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_carries_its_own_credential_is_refused() {
    let rig = rig().await;
    let row = refusal_row(&rig).await;
    if cfg!(feature = "planted") {
        assert!(row.is_err(), "the planted bug passed the refusal row");
    } else {
        row.expect("the refusal row");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoked_grant_and_a_path_outside_it_are_refused_and_a_closed_socket_takes_nothing() {
    let rig = rig().await;
    rig.grants
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert("gitlab".into(), "/api/v4/".into());
    let (status, body) = request(&rig.socket, "GET", "/gitlab/admin/users", &[])
        .await
        .expect("a request");
    assert_eq!(status, 403);
    assert!(body.contains("SW_ACCESS_PATH"), "{body}");
    rig.grants
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
    let (status, body) = request(&rig.socket, "GET", "/gitlab/api/v4/projects", &[])
        .await
        .expect("a request");
    assert_eq!(status, 403);
    assert!(body.contains("SW_ACCESS_NOT_GRANTED"), "{body}");
    let (status, body) = request(&rig.socket, "GET", "/", &[])
        .await
        .expect("a request");
    assert_eq!(status, 404, "{body}");
    assert!(
        rig.seen.all().is_empty(),
        "a refused request reached the server"
    );
    rig.to_broker
        .send(ToBroker::Close {
            listener: "l1".into(),
        })
        .expect("close");
    // The broker takes its messages in order and a close removes the socket at once, so its
    // answer to an open sent after the close shows the close was taken.
    rig.to_broker
        .send(ToBroker::Open {
            listener: "after-close".into(),
            principal: "machine:docker/a".into(),
            epoch: "e2".into(),
            path: rig.socket.with_file_name("after-close.sock"),
        })
        .expect("open");
    rig.hear(
        "the open after the close",
        |m| matches!(m, FromBroker::Opened { listener, .. } if listener == "after-close"),
    )
    .await;
    assert!(!rig.socket.exists(), "the closed socket stays");
    assert!(
        request(&rig.socket, "GET", "/gitlab/api/v4/projects", &[])
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verdict_without_header_forwards_rewrite_path_and_injects_no_credential() {
    let rig = rig().await;
    rig.grants
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert("signed".into(), "no-header:".into());
    let (status, body) = request(
        &rig.socket,
        "GET",
        "/signed/@box-node-a30972dc49b49f75.on.boat.dev/file-transfer?op=upload&sig=abc",
        &[],
    )
    .await
    .expect("a request");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, "/file-transfer?op=upload&sig=abc");
    let seen = rig.seen.all();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, "/file-transfer?op=upload&sig=abc");
    assert!(
        seen[0].1.is_empty(),
        "expected no credential header injected upstream, got {:?}",
        seen[0].1
    );
}
