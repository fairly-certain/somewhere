//! The core over a connector of the host's own (loopback TCP here, never a Unix socket),
//! HTTP/1.1 keep-alive for its unary requests, and the uncertain-outcome rules a pooled
//! connection must keep: a stale `GET` goes again once, a `POST` never does.
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "tests: loopback server threads run on the real clock and end with the test, and a failed setup step fails the test"
)]

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use sw_client_core::fake::FakeDaemon;
use sw_client_core::fixture::load_client_fixture;
use sw_client_core::{
    ClientStream, Core, CoreConfig, CoreError, ForeignStream, ForeignStreamConnector, Interrupter,
    Outcome, StreamConnector, StreamError, SystemClock, default_config,
};
use sw_digest::{Schema, digest};

const UNIX_SOCKET_THAT_DOES_NOT_EXIST: &str = "/nonexistent/sw-api.sock";

fn sample(name: &str) -> Value {
    let path = format!(
        "{}/../../contract/samples/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// One request as the test server read it.
#[derive(Debug, Clone)]
struct Req {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Req {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

enum Reply {
    Json(u16, Value),
    /// Read the request, then close without an answer: the daemon died after it arrived.
    Drop,
}

type Handler = Arc<dyn Fn(&Req) -> Reply + Send + Sync>;

/// An HTTP/1.1 server on loopback TCP that keeps each connection for as many requests as the
/// client sends on it, as the daemon's server does.
struct Server {
    addr: SocketAddr,
    accepts: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<Req>>>,
    open: Arc<Mutex<Vec<TcpStream>>>,
}

impl Server {
    fn start(handler: Handler) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let open = Arc::new(Mutex::new(Vec::new()));
        let (a, r, o) = (accepts.clone(), requests.clone(), open.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                a.fetch_add(1, Ordering::SeqCst);
                o.lock().unwrap().push(stream.try_clone().unwrap());
                let (handler, requests) = (handler.clone(), r.clone());
                std::thread::spawn(move || serve(stream, &handler, &requests));
            }
        });
        Server {
            addr,
            accepts,
            requests,
            open,
        }
    }

    fn accepts(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }

    fn count(&self, method: &str, target: &str) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.method == method && r.target.split('?').next() == Some(target))
            .count()
    }

    /// Closes every connection the server holds, as a daemon closes its idle ones.
    fn close_idle(&self) {
        for stream in self.open.lock().unwrap().drain(..) {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

fn serve(stream: TcpStream, handler: &Handler, requests: &Mutex<Vec<Req>>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut out = stream;
    while let Some(req) = read_req(&mut reader) {
        requests.lock().unwrap().push(req.clone());
        match handler(&req) {
            Reply::Json(status, body) => {
                let text = body.to_string();
                let head = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    text.len()
                );
                if out
                    .write_all(format!("{head}{text}").as_bytes())
                    .and_then(|()| out.flush())
                    .is_err()
                {
                    return;
                }
            }
            Reply::Drop => {
                let _ = out.shutdown(Shutdown::Both);
                return;
            }
        }
    }
}

fn read_req(reader: &mut BufReader<TcpStream>) -> Option<Req> {
    let mut line = String::new();
    if reader.read_line(&mut line).ok()? == 0 {
        return None;
    }
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let headers = sw_client_core::http::read_headers(reader).ok()?;
    let length = sw_client_core::http::header(&headers, "Content-Length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    Some(Req {
        method,
        target,
        headers,
        body,
    })
}

/// The daemon's routes the tests call: negotiation, the registry and schema a submission
/// reads, a View, the device diagnostics, and `POST /v1/intents`, whose answer is lost.
fn daemon_routes() -> Handler {
    let schema = json!({
        "type": "object",
        "properties": { "machine": { "type": "string" } },
        "required": ["machine"]
    });
    let schema_digest = digest::<Schema>(&schema.to_string()).unwrap().to_string();
    let daemon = sample("kernel-view-daemon");
    let mut registry = sample("kernel-view-registry");
    for row in registry["rows"].as_array_mut().unwrap() {
        if row["capability"] == "machine.start.v1" {
            row["schema_in"] = json!(schema_digest);
        }
    }
    let version = sw_contract::CONTRACT_VERSION;
    Arc::new(move |req: &Req| {
        let path = req.target.split('?').next().unwrap_or_default();
        let ok = |body: Value| Reply::Json(200, body);
        match (req.method.as_str(), path) {
            ("GET", "/v1/daemon") => ok(daemon.clone()),
            ("GET", "/v1/views/registry") => ok(registry.clone()),
            ("GET", p) if p.starts_with("/v1/schemas/") => ok(json!({
                "contract_version": version,
                "dialect": "https://json-schema.org/draft/2020-12/schema",
                "digest": schema_digest,
                "limits": { "max_bytes": 65536, "max_depth": 32, "max_validate_ms": 100, "remote_refs": false },
                "schema": schema,
            })),
            ("GET", p) if p.starts_with("/v1/views/") => ok(json!({
                "contract_version": version,
                "view": p.trim_start_matches("/v1/views/"),
                "cursor": "dmn_00000000000000000000000001:1:10",
                "fold": "sha256:0000000000000000000000000000000000000000000000000000000000000002",
                "arguments": {},
                "budget": { "bytes": 16384 },
                "contradictions": [],
                "coverage": [],
                "rows": [],
                "omissions": { "rows": 0 }
            })),
            ("GET", "/v1/devices/status") => ok(json!({
                "contract_version": version,
                "scope": "diagnostics:read",
                "delegated": req.header("Sw-Delegation").is_some(),
                "policy": { "allow_router_portmapping_hints": false },
                "local": { "daemon": "dmn_00000000000000000000000001", "draining": false },
                "peers": [],
            })),
            ("POST", "/v1/devices/presleep") => {
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                ok(json!({
                    "contract_version": version,
                    "action": body["action"],
                    "daemon": "dmn_00000000000000000000000001",
                    "epoch": 1,
                    "draining": body["action"] == "sleep",
                    "hlc": null,
                    "peers_notified": 0,
                    "peers_failed": 0,
                }))
            }
            ("POST", "/v1/intents") => Reply::Drop,
            _ => Reply::Json(404, json!({"contract_version": version})),
        }
    })
}

/// Dials loopback TCP, counting its dials; `fail` refuses every dial.
struct TcpConnector {
    addr: SocketAddr,
    dials: AtomicUsize,
    fail: AtomicBool,
    /// Hides the stream's idle probe, so a stale pooled connection is found by its use.
    unprobed: bool,
}

impl TcpConnector {
    fn new(addr: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            addr,
            dials: AtomicUsize::new(0),
            fail: AtomicBool::new(false),
            unprobed: false,
        })
    }

    fn dials(&self) -> usize {
        self.dials.load(Ordering::SeqCst)
    }
}

impl StreamConnector for TcpConnector {
    fn connect(&self, timeout: Duration) -> io::Result<Box<dyn ClientStream>> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "the test refuses the dial",
            ));
        }
        self.dials.fetch_add(1, Ordering::SeqCst);
        let stream = TcpStream::connect_timeout(&self.addr, timeout)?;
        if self.unprobed {
            Ok(Box::new(Unprobed(stream)))
        } else {
            Ok(Box::new(stream))
        }
    }

    fn endpoint(&self) -> String {
        format!("tcp://{}", self.addr)
    }
}

/// A TCP stream whose idle probe cannot tell, as a host's foreign stream may not.
struct Unprobed(TcpStream);

impl Read for Unprobed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for Unprobed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl ClientStream for Unprobed {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.set_write_timeout(timeout)
    }

    fn interrupter(&self) -> io::Result<Interrupter> {
        ClientStream::interrupter(&self.0)
    }
}

fn config(dir: &tempfile::TempDir) -> CoreConfig {
    CoreConfig {
        request_timeout_ms: 5000,
        seed: Some(7),
        ..default_config(
            UNIX_SOCKET_THAT_DOES_NOT_EXIST.into(),
            dir.path().join("client.db").display().to_string(),
            "transport-test".into(),
        )
    }
}

fn core_over(connector: Arc<dyn StreamConnector>) -> (tempfile::TempDir, Arc<Core>) {
    let dir = tempfile::tempdir().unwrap();
    let core = Core::with_transport(config(&dir), None, connector).unwrap();
    (dir, core)
}

#[test]
fn a_tcp_connector_drives_the_core_without_a_unix_socket() {
    let server = Server::start(daemon_routes());
    let connector = TcpConnector::new(server.addr);
    let (_dir, core) = core_over(connector.clone());

    let daemon = core.probe().unwrap();
    assert_eq!(daemon.id, "dmn_00000000000000000000000001");
    let page = core.view("machines".into(), None, None, None).unwrap();
    assert_eq!(page.name, "machines");
    assert!(!page.cached);

    let status: Value = serde_json::from_str(&core.devices_status_json().unwrap()).unwrap();
    assert_eq!(status["contract_version"], sw_contract::CONTRACT_VERSION);
    assert_eq!(status["delegated"], false);
    let delegated: Value =
        serde_json::from_str(&core.devices_status_json_delegated("dec_01".into()).unwrap())
            .unwrap();
    assert_eq!(delegated["delegated"], true);

    let report: Value = serde_json::from_str(
        &core
            .devices_presleep(" Sleep ".into(), Some("lid".into()))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(report["action"], "sleep");
    let sent = server.requests.lock().unwrap().clone();
    let presleep = sent
        .iter()
        .find(|r| r.target == "/v1/devices/presleep")
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&presleep.body).unwrap(),
        json!({"action": "sleep", "reason": "lid"})
    );
    let status_read = sent
        .iter()
        .rfind(|r| r.target == "/v1/devices/status")
        .unwrap();
    assert_eq!(status_read.header("Sw-Delegation"), Some("dec_01"));
    assert_eq!(
        status_read.header("Sw-Device-Scope"),
        Some("diagnostics:read")
    );
    assert!(connector.dials() >= 1, "every request went over TCP");
}

#[test]
fn sequential_unary_requests_reuse_one_connection() {
    let server = Server::start(daemon_routes());
    let connector = TcpConnector::new(server.addr);
    let (_dir, core) = core_over(connector.clone());

    core.probe().unwrap();
    for _ in 0..3 {
        core.view("machines".into(), None, None, None).unwrap();
    }
    core.devices_status_json().unwrap();
    core.probe().unwrap();

    assert_eq!(server.accepts(), 1, "six unary GETs share one connection");
    assert_eq!(connector.dials(), 1);
    assert_eq!(core.idle_connections(), 1);
    let sent = server.requests.lock().unwrap().clone();
    assert_eq!(sent.len(), 6);
    assert!(
        sent.iter()
            .all(|r| r.header("Connection") == Some("keep-alive"))
    );
}

/// A daemon that closed its idle connection: the client's probe of the idle stream sees it
/// closed, or its first read does, and the `GET` goes once on a fresh connection.
fn a_stale_connection_is_redialed(unprobed: bool) {
    let server = Server::start(daemon_routes());
    let connector = Arc::new(TcpConnector {
        addr: server.addr,
        dials: AtomicUsize::new(0),
        fail: AtomicBool::new(false),
        unprobed,
    });
    let (_dir, core) = core_over(connector.clone());

    core.probe().unwrap();
    assert_eq!(server.accepts(), 1);
    assert_eq!(core.idle_connections(), 1);

    server.close_idle();
    let page = core.view("machines".into(), None, None, None).unwrap();
    assert!(
        !page.cached,
        "the GET was answered, not served from the cache"
    );
    assert_eq!(
        server.accepts(),
        2,
        "one fresh connection replaced the stale one"
    );
    assert_eq!(connector.dials(), 2);
    assert_eq!(server.count("GET", "/v1/views/machines"), 1);

    core.view("machines".into(), None, None, None).unwrap();
    assert_eq!(
        server.accepts(),
        2,
        "the fresh connection is pooled in turn"
    );
}

#[test]
fn a_stale_pooled_connection_found_idle_is_redialed_for_a_get() {
    a_stale_connection_is_redialed(false);
}

#[test]
fn a_stale_pooled_connection_found_by_its_first_read_is_retried_once_for_a_get() {
    a_stale_connection_is_redialed(true);
}

#[test]
fn a_post_lost_after_submission_is_unknown_acceptance_and_never_replayed() {
    let server = Server::start(daemon_routes());
    let connector = TcpConnector::new(server.addr);
    let (_dir, core) = core_over(connector.clone());
    core.probe().unwrap();
    core.view("machines".into(), None, None, None).unwrap();
    assert_eq!(
        core.idle_connections(),
        1,
        "a warm pooled connection is idle"
    );

    let submission = core
        .submit(
            "machine.start.v1".into(),
            json!({"machine": "m1"}).to_string(),
            Some("transport-test-lost".into()),
        )
        .unwrap();

    assert_eq!(submission.outcome, Outcome::UnknownAcceptance);
    assert_eq!(
        server.count("POST", "/v1/intents"),
        1,
        "the POST reached the daemon once and was not replayed"
    );
    assert_eq!(
        server.accepts(),
        2,
        "the POST dialed its own connection instead of taking the pooled one"
    );
}

#[test]
fn a_post_whose_dial_fails_is_not_submitted() {
    let server = Server::start(daemon_routes());
    let connector = TcpConnector::new(server.addr);
    let (_dir, core) = core_over(connector.clone());
    core.probe().unwrap();

    // Negotiation's reads ride the pooled connection; only the POST dials, and fails.
    connector.fail.store(true, Ordering::SeqCst);
    let submission = core
        .submit(
            "machine.start.v1".into(),
            json!({"machine": "m1"}).to_string(),
            Some("transport-test-refused".into()),
        )
        .unwrap();

    assert_eq!(submission.outcome, Outcome::NotSubmitted);
    assert_eq!(server.count("POST", "/v1/intents"), 0);
    assert!(
        server.count("GET", "/v1/views/registry") >= 1,
        "the submission read the registry on the pooled connection"
    );
}

#[test]
fn delegated_status_and_presleep_refuse_bad_arguments_before_dialing() {
    let server = Server::start(daemon_routes());
    let connector = TcpConnector::new(server.addr);
    let (_dir, core) = core_over(connector.clone());
    for bad in ["", "   ", "dec\r\nX: 1"] {
        assert!(matches!(
            core.devices_status_json_delegated(bad.into()),
            Err(CoreError::Invalid { .. })
        ));
    }
    assert!(matches!(
        core.devices_presleep("nap".into(), None),
        Err(CoreError::Invalid { .. })
    ));
    assert_eq!(connector.dials(), 0);
}

/// A host's stream through the UniFFI seam: a Rust stand-in for a Swift or Kotlin one.
struct HostTcp(TcpStream);

impl ForeignStream for HostTcp {
    fn read(&self, max_bytes: u32) -> Result<Vec<u8>, StreamError> {
        let mut buf = vec![0; max_bytes as usize];
        let n = (&self.0).read(&mut buf).map_err(|e| match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => StreamError::TimedOut,
            _ => StreamError::Reset {
                detail: e.to_string(),
            },
        })?;
        buf.truncate(n);
        Ok(buf)
    }

    fn write(&self, bytes: Vec<u8>) -> Result<(), StreamError> {
        (&self.0).write_all(&bytes).map_err(|e| StreamError::Reset {
            detail: e.to_string(),
        })
    }

    fn set_read_timeout_ms(&self, ms: Option<u64>) -> Result<(), StreamError> {
        self.0
            .set_read_timeout(ms.map(Duration::from_millis))
            .map_err(|e| StreamError::Other {
                detail: e.to_string(),
            })
    }

    fn set_write_timeout_ms(&self, ms: Option<u64>) -> Result<(), StreamError> {
        self.0
            .set_write_timeout(ms.map(Duration::from_millis))
            .map_err(|e| StreamError::Other {
                detail: e.to_string(),
            })
    }

    fn shutdown(&self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

struct HostConnector(SocketAddr);

impl ForeignStreamConnector for HostConnector {
    fn connect(&self, timeout_ms: u64) -> Result<Arc<dyn ForeignStream>, StreamError> {
        TcpStream::connect_timeout(&self.0, Duration::from_millis(timeout_ms))
            .map(|s| Arc::new(HostTcp(s)) as Arc<dyn ForeignStream>)
            .map_err(|e| StreamError::Refused {
                detail: e.to_string(),
            })
    }

    fn endpoint(&self) -> String {
        format!("host-tcp://{}", self.0)
    }
}

#[test]
fn a_foreign_connector_carries_the_core() {
    let server = Server::start(daemon_routes());
    let dir = tempfile::tempdir().unwrap();
    let core = Core::with_connector(config(&dir), Arc::new(HostConnector(server.addr))).unwrap();
    core.probe().unwrap();
    core.view("machines".into(), None, None, None).unwrap();
    core.devices_status_json().unwrap();
    assert_eq!(
        server.accepts(),
        1,
        "a foreign stream is pooled too, its staleness found by use"
    );
}

#[test]
fn an_unreachable_connector_names_its_endpoint() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let (_dir, core) = core_over(TcpConnector::new(addr));
    match core.probe() {
        Err(CoreError::Unreachable { socket, .. }) => assert_eq!(socket, format!("tcp://{addr}")),
        other => panic!("expected Unreachable, got {other:?}"),
    }
}

#[test]
fn devices_status_and_presleep_against_the_fake_daemon() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let fixture = load_client_fixture(
        root.join("docs/proposals/forge/core-platform/fixtures/client-s1.yaml")
            .display()
            .to_string(),
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("sw.sock").display().to_string();
    let store = dir.path().join("client.db").display().to_string();
    let _fake = FakeDaemon::start(
        socket.clone(),
        root.display().to_string(),
        fixture.setup.clone(),
        Arc::new(SystemClock),
    )
    .unwrap();
    let core = Core::new(default_config(socket, store, fixture.setup.client.clone())).unwrap();

    let status: Value = serde_json::from_str(&core.devices_status_json().unwrap()).unwrap();
    assert_eq!(status["contract_version"], sw_contract::CONTRACT_VERSION);
    assert_eq!(status["scope"], "diagnostics:read");
    assert_eq!(status["delegated"], false);
    assert_eq!(status["policy"]["allow_router_portmapping_hints"], false);
    assert_eq!(status["local"]["tailscale"]["backend_state"], "Running");
    let peers = status["peers"].as_array().unwrap();
    assert!(
        peers
            .iter()
            .all(|p| p["network_path"]["kind"] == p["network_path_kind"])
    );
    assert!(peers.iter().any(|p| p["draining"] == true));

    let delegated: Value =
        serde_json::from_str(&core.devices_status_json_delegated("dec_01".into()).unwrap())
            .unwrap();
    assert_eq!(delegated["delegated"], true);

    let wake: Value =
        serde_json::from_str(&core.devices_presleep("  WAKE ".into(), None).unwrap()).unwrap();
    assert_eq!(wake["contract_version"], sw_contract::CONTRACT_VERSION);
    assert_eq!(wake["action"], "wake");
    assert_eq!(wake["draining"], false);
    let sleep: Value = serde_json::from_str(
        &core
            .devices_presleep("sleep".into(), Some("lid closed".into()))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sleep["action"], "sleep");
    assert_eq!(sleep["draining"], true);
    for key in ["daemon", "epoch", "hlc", "peers_notified", "peers_failed"] {
        assert!(
            sleep.get(key).is_some(),
            "the presleep report carries {key}"
        );
    }
    assert!(matches!(
        core.devices_presleep("hibernate".into(), None),
        Err(CoreError::Invalid { .. })
    ));
    assert_eq!(
        core.idle_connections(),
        0,
        "the fake daemon answers Connection: close, so nothing is pooled"
    );
}
