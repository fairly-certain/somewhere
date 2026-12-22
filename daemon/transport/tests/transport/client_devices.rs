//! Enrolled client devices: the local socket's administration and `client_devices` View, the
//! remote carrier's scoped `Caller`, its Context enforcement and its instant revocation, and
//! the local socket's behaviour left as it was.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value, json};
use sw_compute::ManualClock;
use sw_core::driver::{self, Open};
use sw_core::{Composer, DriverConfig};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute,
    KernelConfig, Principal, Receipt, RngIds, SchemaDoc,
};
use sw_transport::client_devices::{self as cd, ClientDevices};
use sw_transport::{
    EnrollClientDeviceRequest, EnrolledClientDevice, Owner, RemoteClientEvidence, Transport, app,
    remote_client_app, serve_remote_tcp,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};

const OWNER: &str = "example@mac";
const LOGIN: &str = "person@example.com";
const PHONE: &str = "tailscale:nPhone";

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"client-devices"}"#).expect("digest"),
    }
}

#[derive(Debug)]
struct Echo;

impl Execute for Echo {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let ctx = call.context.as_str().to_owned();
        Box::pin(async move {
            let mut output = Map::new();
            output.insert("context".into(), json!(ctx));
            Ok(Receipt {
                provider: "echo".into(),
                native: json!({"context": ctx}),
                output,
                summary: format!("Echoed in {ctx}."),
                resource_generation: None,
            })
        })
    }
}

/// The enrolled client devices in memory, as the composition's store answers them.
#[derive(Debug, Default)]
struct Memory {
    devices: Mutex<Vec<EnrolledClientDevice>>,
}

fn at() -> jiff::Timestamp {
    "2026-12-08T10:00:00Z".parse().expect("ts")
}

impl ClientDevices for Memory {
    fn list(&self) -> EffectFuture<'_, Result<Vec<EnrolledClientDevice>, EffectError>> {
        let all = self.devices.lock().expect("lock").clone();
        Box::pin(async move { Ok(all) })
    }

    fn lookup_by_key(
        &self,
        key: &str,
    ) -> EffectFuture<'_, Result<Option<EnrolledClientDevice>, EffectError>> {
        let found = self
            .devices
            .lock()
            .expect("lock")
            .iter()
            .find(|d| d.device_key == key)
            .cloned();
        Box::pin(async move { Ok(found) })
    }

    fn lookup_by_id(
        &self,
        id: &str,
    ) -> EffectFuture<'_, Result<Option<EnrolledClientDevice>, EffectError>> {
        let found = self
            .devices
            .lock()
            .expect("lock")
            .iter()
            .find(|d| d.device_id == id)
            .cloned();
        Box::pin(async move { Ok(found) })
    }

    fn enroll(
        &self,
        request: EnrollClientDeviceRequest,
    ) -> EffectFuture<'_, Result<EnrolledClientDevice, EffectError>> {
        let mut devices = self.devices.lock().expect("lock");
        let answer = if devices
            .iter()
            .any(|d| d.device_key == request.device_key && d.is_active())
        {
            Err(cd::invalid("already enrolled"))
        } else {
            let device = EnrolledClientDevice {
                device_id: request
                    .device_id
                    .unwrap_or_else(|| format!("cdv_{}", devices.len() + 1)),
                device_key: request.device_key,
                principal: request.principal.expect("the route names the caller"),
                login_or_owner_grant: request.login_or_owner_grant,
                allowed_contexts: request.allowed_contexts,
                device_label: request.device_label,
                enrolled_at: at(),
                revoked_at: None,
            };
            devices.push(device.clone());
            Ok(device)
        };
        Box::pin(async move { answer })
    }

    fn revoke(&self, id: &str) -> EffectFuture<'_, Result<EnrolledClientDevice, EffectError>> {
        let mut devices = self.devices.lock().expect("lock");
        let answer = match devices.iter_mut().find(|d| d.device_id == id) {
            Some(device) => {
                device.revoked_at.get_or_insert(at());
                Ok(device.clone())
            }
            None => Err(cd::unknown(format!("no {id}"))),
        };
        Box::pin(async move { answer })
    }
}

/// What the test's carrier proves for the next connection.
type Presented = Arc<Mutex<Option<RemoteClientEvidence>>>;

struct Rig {
    _dir: tempfile::TempDir,
    socket: std::path::PathBuf,
    remote: SocketAddr,
    presented: Presented,
    daemon: sw_core::Daemon,
    _stops: Vec<tokio::sync::oneshot::Sender<()>>,
}

impl Rig {
    fn present(&self, key: &str, login: Option<&str>) {
        *self.presented.lock().expect("lock") = Some(RemoteClientEvidence {
            device_key: key.into(),
            carrier: "tailscale".into(),
            peer_login: login.map(str::to_owned),
            remote_addr: None,
        });
    }
}

async fn start() -> Rig {
    start_with_seats(None).await
}

async fn start_with_seats(device_seats: Option<Arc<dyn sw_transport::DeviceSeats>>) -> Rig {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = std::fs::metadata(dir.path()).expect("meta").uid();
    let mut composer = Composer::new();
    composer.adapter("echo");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("echo.ping.v1").expect("cap"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(Arc::new(Echo)),
        "echo",
    ));
    let started = driver::open(
        &composer.compose(1).expect("compose"),
        Open {
            path: &dir.path().join("store.db"),
            policy: allow_all(),
            kernel: KernelConfig {
                served_beside: sw_transport::VIEWS.iter().map(|v| (*v).into()).collect(),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(5)),
            clock: Arc::new(ManualClock::new(at())),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let devices: Arc<dyn ClientDevices> = Arc::new(Memory::default());
    let mut transport = Transport::new(started.daemon.clone()).with_client_devices(devices.clone());
    if let Some(seats) = device_seats {
        transport = transport.with_device_seats(seats);
    }

    let socket = dir.path().join("sw-cd.sock");
    let local = app(
        transport.clone(),
        Owner {
            uid,
            principal: Principal::Person(OWNER.into()),
        },
    );
    let (stop_local, stopped_local) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(sw_transport::serve(
        UnixListener::bind(&socket).expect("bind"),
        local,
        async move {
            let _ = stopped_local.await;
        },
    ));

    let presented: Presented = Arc::default();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("tcp");
    let remote = listener.local_addr().expect("addr");
    let resolve = {
        let presented = presented.clone();
        move |addr: SocketAddr| {
            let evidence = presented.lock().expect("lock").clone().map(|mut e| {
                e.remote_addr = Some(addr);
                e
            });
            async move { evidence }
        }
    };
    let (stop_remote, stopped_remote) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(serve_remote_tcp(
        listener,
        remote_client_app(transport, devices),
        resolve,
        async move {
            let _ = stopped_remote.await;
        },
    ));
    Rig {
        _dir: dir,
        socket,
        remote,
        presented,
        daemon: started.daemon,
        _stops: vec![stop_local, stop_remote],
    }
}

fn request_text(
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&Value>,
) -> String {
    let payload = body.map(Value::to_string).unwrap_or_default();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: sw\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(&payload);
    req
}

/// One response off `stream`: its status, and its JSON body (`{"raw": …}` otherwise). An
/// event stream answers only its head.
async fn read_response<S: AsyncRead + Unpin>(stream: &mut S) -> (u16, Value) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let n = stream.read(&mut buf).await.expect("read");
        assert!(n > 0, "closed before the head");
        raw.extend_from_slice(&buf[..n]);
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).to_ascii_lowercase();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status");
    if head.contains("text/event-stream") {
        return (status, json!({"stream": true}));
    }
    let mut body = raw[head_end..].to_vec();
    if let Some(len) = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        while body.len() < len {
            let n = stream.read(&mut buf).await.expect("read");
            assert!(n > 0, "closed in the body");
            body.extend_from_slice(&buf[..n]);
        }
        body.truncate(len);
    } else if head.contains("transfer-encoding: chunked") {
        // Read the whole chunked body, then decode it.
        while !body.ends_with(b"0\r\n\r\n") {
            let n = stream.read(&mut buf).await.expect("read");
            assert!(n > 0, "closed in the chunks");
            body.extend_from_slice(&buf[..n]);
        }
        let text = String::from_utf8_lossy(&body).into_owned();
        let mut out = String::new();
        let mut rest = text.as_str();
        while let Some((len_hex, tail)) = rest.split_once("\r\n") {
            let len = usize::from_str_radix(len_hex.trim(), 16).unwrap_or(0);
            if len == 0 {
                break;
            }
            out.push_str(&tail[..len]);
            rest = &tail[len + 2..];
        }
        body = out.into_bytes();
    }
    let value = serde_json::from_slice(&body)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&body)}));
    (status, value)
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&Value>,
) -> (u16, Value) {
    let text = request_text(method, path, headers, body);
    stream.write_all(text.as_bytes()).await.expect("write");
    read_response(stream).await
}

/// One request on the local socket, with `X-Sw-API: 1` unless `bare`.
async fn local(
    socket: &Path,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = UnixStream::connect(socket).await.expect("connect");
    let mut all = vec![("X-Sw-API", "1"), ("Connection", "close")];
    all.extend_from_slice(headers);
    exchange(&mut stream, method, path, &all, body).await
}

/// One request over the remote carrier, as the W4-01 `StreamConnector` writes it.
async fn remote(
    rig: &Rig,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = TcpStream::connect(rig.remote).await.expect("connect");
    let mut all = vec![("X-Sw-API", "1"), ("Connection", "close")];
    all.extend_from_slice(headers);
    exchange(&mut stream, method, path, &all, body).await
}

/// One remote request: its method, path, headers and body.
type Case<'a> = (&'a str, String, Vec<(&'a str, &'a str)>, Option<&'a Value>);

fn reason(answer: &Value) -> &str {
    answer["error"]["reason"].as_str().unwrap_or_default()
}

fn intent(daemon: &sw_core::Daemon, key: &str, context: Option<&str>) -> Value {
    let cap = CapabilityName::new("echo.ping.v1").expect("cap");
    let args = json!({});
    let mut body = json!({
        "contract_version": sw_contract::CONTRACT_VERSION,
        "key": key,
        "capability": "echo.ping.v1",
        "schema": daemon.schema_digest(&cap).expect("schema"),
        "authority": daemon.info().id.to_string(),
        "principal": OWNER,
        "arguments": args,
        "payload_digest": sw_digest::digest::<sw_digest::Payload>(&args.to_string())
            .expect("digest")
            .to_string(),
    });
    if let Some(ctx) = context {
        body["context"] = json!(ctx);
    }
    body
}

async fn enroll(rig: &Rig, key: &str, contexts: &[&str]) -> Value {
    let (status, answer) = local(
        &rig.socket,
        "POST",
        "/v1/client-devices/enroll",
        &[],
        Some(&json!({
            "device_key": key,
            "login_or_owner_grant": LOGIN,
            "allowed_contexts": contexts,
            "device_label": "Phone",
        })),
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    answer["device"].clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_enrolled_device_reads_submits_and_streams_only_in_its_contexts() {
    let rig = start().await;
    let device = enroll(&rig, PHONE, &["work"]).await;
    assert_eq!(
        device["principal"], OWNER,
        "the principal defaults to the caller"
    );
    assert_eq!(device["allowed_contexts"], json!(["work"]));

    // The local socket lists it, and its View holds it.
    let (status, listed) = local(&rig.socket, "GET", "/v1/client-devices", &[], None).await;
    assert_eq!(status, 200);
    assert_eq!(listed["devices"][0]["device_key"], PHONE);
    let (status, view) = local(&rig.socket, "GET", "/v1/views/client_devices", &[], None).await;
    assert_eq!(status, 200, "{view}");
    assert_eq!(view["view"], "client_devices");
    assert_eq!(view["rows"][0]["device_key"], PHONE);
    assert_eq!(view["rows"][0]["active"], true);

    rig.present(PHONE, Some(LOGIN));
    let work = [("X-Sw-Context", "work")];

    // Views in its Context, two on one kept-alive connection.
    let mut conn = TcpStream::connect(rig.remote).await.expect("connect");
    for path in ["/v1/views/operations?context=work", "/v1/views/daemon"] {
        let (status, page) = exchange(
            &mut conn,
            "GET",
            path,
            &[("X-Sw-API", "1"), ("X-Sw-Context", "work")],
            None,
        )
        .await;
        assert_eq!(status, 200, "{path}: {page}");
    }

    // An Intent, reconciled by key and read as its Operation.
    let body = intent(&rig.daemon, "phone-1", None);
    let (status, op) = remote(&rig, "POST", "/v1/intents", &work, Some(&body)).await;
    assert!(status == 202 || status == 200, "{status} {op}");
    let id = op["id"].as_str().expect("id").to_owned();
    let (status, by_key) = remote(&rig, "GET", "/v1/intents/phone-1", &work, None).await;
    assert_eq!(status, 200, "{by_key}");
    assert_eq!(by_key["id"], id.as_str());
    let (status, read) = remote(&rig, "GET", &format!("/v1/operations/{id}"), &work, None).await;
    assert_eq!(status, 200, "{read}");

    // The event stream in its Context.
    let (status, sse) = remote(&rig, "GET", "/v1/events?context=work", &[], None).await;
    assert_eq!((status, &sse), (200, &json!({"stream": true})));

    // Any other Context, the default it was not enrolled for, or every Context: 403.
    let personal_body = intent(&rig.daemon, "phone-2", Some("personal"));
    let cases: Vec<Case<'_>> = vec![
        (
            "GET",
            "/v1/views/operations".into(),
            vec![("X-Sw-Context", "personal")],
            None,
        ),
        (
            "GET",
            "/v1/views/operations?context=personal".into(),
            vec![],
            None,
        ),
        ("GET", "/v1/views/operations".into(), vec![], None),
        (
            "GET",
            "/v1/views/operations".into(),
            vec![("X-Sw-All-Contexts", "true")],
            None,
        ),
        ("GET", "/v1/events?context=personal".into(), vec![], None),
        (
            "GET",
            "/v1/events".into(),
            vec![("X-Sw-All-Contexts", "true")],
            None,
        ),
        ("POST", "/v1/intents".into(), vec![], Some(&personal_body)),
        ("POST", "/v1/intents".into(), vec![], Some(&body)),
        ("GET", format!("/v1/operations/{id}"), vec![], None),
    ];
    for (method, path, headers, body) in cases {
        let (status, refused) = remote(&rig, method, &path, &headers, body).await;
        assert_eq!(status, 403, "{method} {path} {headers:?}: {refused}");
        assert_eq!(
            reason(&refused),
            "SW_CLIENT_DEVICE_CONTEXT_FORBIDDEN",
            "{method} {path}"
        );
    }

    // The host's local KVM/admin routes, Tailscale node, client device administration and
    // daemon peer routes are never served to a client device.
    let local_only = [
        ("POST", "/v1/devices/share"),
        ("POST", "/v1/devices/stop"),
        ("POST", "/v1/devices/focus"),
        ("POST", "/v1/devices/permission"),
        ("POST", "/v1/devices/presleep"),
        ("GET", "/v1/host/tailscale/status"),
        ("POST", "/v1/client-devices/enroll"),
        ("POST", "/v1/client-devices/revoke"),
        ("GET", "/v1/client-devices"),
        ("GET", "/v1/views/client_devices"),
        ("GET", "/v1/peers/hello"),
        ("GET", "/v1/peers/replicate"),
        ("POST", "/v1/peers/intents"),
    ];
    let empty = json!({});
    for (method, path) in local_only {
        let body = (method == "POST").then_some(&empty);
        let (status, refused) = remote(&rig, method, path, &work, body).await;
        assert_eq!(status, 403, "{method} {path}: {refused}");
        assert_eq!(
            reason(&refused),
            "SW_CLIENT_DEVICE_FORBIDDEN",
            "{method} {path}"
        );
    }
    // Screen start without client-owned v2 pins and screen stop without session_id fail closed.
    let (status, refused) = remote(
        &rig,
        "POST",
        "/v1/devices/screen/start",
        &work,
        Some(&json!({"peer": "local"})),
    )
    .await;
    assert_eq!(
        (status, reason(&refused)),
        (403, "SW_CLIENT_DEVICE_FORBIDDEN")
    );
    let (status, refused) =
        remote(&rig, "POST", "/v1/devices/screen/stop", &work, Some(&empty)).await;
    assert_eq!(
        (status, reason(&refused)),
        (403, "SW_CLIENT_DEVICE_FORBIDDEN")
    );
    // Without a device seat coordinator attached, permitted roster/status routes answer 501.
    for path in ["/v1/devices/seats", "/v1/devices/status"] {
        let (status, answer) = remote(&rig, "GET", path, &work, None).await;
        assert_eq!(status, 501, "{path}: {answer}");
    }
    // Nothing above enrolled another device.
    let (_, listed) = local(&rig.socket, "GET", "/v1/client-devices", &[], None).await;
    assert_eq!(listed["devices"].as_array().map(Vec::len), Some(1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_remote_guard_refuses_what_it_cannot_prove() {
    let rig = start().await;
    enroll(&rig, PHONE, &["work"]).await;
    enroll(&rig, "tailscale:nGrant", &["work"]).await;
    let work = [("X-Sw-Context", "work")];
    let path = "/v1/views/operations";

    // No evidence from the carrier.
    let (status, refused) = remote(&rig, "GET", path, &work, None).await;
    assert_eq!((status, reason(&refused)), (403, "SW_REQUEST_PRINCIPAL"));
    // A key nobody enrolled.
    rig.present("tailscale:nStranger", Some(LOGIN));
    let (status, refused) = remote(&rig, "GET", path, &work, None).await;
    assert_eq!(
        (status, reason(&refused)),
        (403, "SW_CLIENT_DEVICE_UNKNOWN")
    );
    // The enrolled key under another login.
    rig.present(PHONE, Some("other@example.com"));
    let (status, refused) = remote(&rig, "GET", path, &work, None).await;
    assert_eq!((status, reason(&refused)), (403, "SW_REQUEST_PRINCIPAL"));
    // Without the API header, or with an Origin.
    rig.present(PHONE, Some(LOGIN));
    let mut conn = TcpStream::connect(rig.remote).await.expect("connect");
    let (status, refused) =
        exchange(&mut conn, "GET", path, &[("Connection", "close")], None).await;
    assert_eq!((status, reason(&refused)), (403, "SW_REQUEST_HEADER"));
    let (status, refused) = remote(
        &rig,
        "GET",
        path,
        &[("Origin", "https://evil.example")],
        None,
    )
    .await;
    assert_eq!((status, reason(&refused)), (403, "SW_REQUEST_HEADER"));
    // The enrolled key with its login, or with no login (a tagged node), passes.
    for login in [Some(LOGIN), None] {
        rig.present(PHONE, login);
        let (status, page) = remote(&rig, "GET", path, &work, None).await;
        assert_eq!(status, 200, "{page}");
    }
    // An unknown route is answered as one.
    let (status, refused) = remote(&rig, "GET", "/v1/mcp", &work, None).await;
    assert_eq!(
        (status, reason(&refused)),
        (404, "SW_REQUEST_ROUTE_UNKNOWN")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoked_device_is_refused_on_its_next_request() {
    let rig = start().await;
    let device = enroll(&rig, PHONE, &["work", "default"]).await;
    rig.present(PHONE, Some(LOGIN));
    let work = [("X-Sw-Context", "work")];
    let body = intent(&rig.daemon, "before", None);
    let (status, op) = remote(&rig, "POST", "/v1/intents", &work, Some(&body)).await;
    assert!(status == 202 || status == 200, "{op}");
    let id = op["id"].as_str().expect("id").to_owned();
    let (status, _) = remote(&rig, "GET", "/v1/views/operations", &[], None).await;
    assert_eq!(status, 200, "the default Context is enrolled here");

    // Revoked by key on the local socket.
    let (status, revoked) = local(
        &rig.socket,
        "POST",
        "/v1/client-devices/revoke",
        &[],
        Some(&json!({"device_key": PHONE})),
    )
    .await;
    assert_eq!(status, 200, "{revoked}");
    assert_eq!(revoked["device"]["device_id"], device["device_id"]);
    assert!(revoked["device"]["revoked_at"].is_string());
    let (_, view) = local(&rig.socket, "GET", "/v1/views/client_devices", &[], None).await;
    assert!(view["rows"][0]["revoked_at"].is_string(), "{view}");
    assert_eq!(view["rows"][0]["active"], false);
    let (_, active) = local(
        &rig.socket,
        "GET",
        "/v1/views/client_devices?active_only=true",
        &[],
        None,
    )
    .await;
    assert!(
        active["rows"].as_array().is_none_or(Vec::is_empty),
        "{active}"
    );

    let after = intent(&rig.daemon, "after", None);
    let calls: Vec<(&str, String, Option<&Value>)> = vec![
        ("GET", "/v1/views/operations".into(), None),
        ("POST", "/v1/intents".into(), Some(&after)),
        ("GET", "/v1/intents/before".into(), None),
        ("GET", format!("/v1/operations/{id}"), None),
        ("GET", "/v1/events".into(), None),
    ];
    for (method, path, body) in calls {
        let (status, refused) = remote(&rig, method, &path, &work, body).await;
        assert_eq!(status, 403, "{method} {path}: {refused}");
        assert_eq!(
            reason(&refused),
            "SW_CLIENT_DEVICE_REVOKED",
            "{method} {path}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_local_socket_works_as_before() {
    let rig = start().await;
    // The guard still wants X-Sw-API and refuses an Origin.
    let mut bare = UnixStream::connect(&rig.socket).await.expect("connect");
    let (status, refused) = exchange(
        &mut bare,
        "GET",
        "/v1/views/operations",
        &[("Connection", "close")],
        None,
    )
    .await;
    assert_eq!((status, reason(&refused)), (403, "SW_REQUEST_HEADER"));
    let (status, refused) = local(
        &rig.socket,
        "GET",
        "/v1/views/operations",
        &[("Origin", "https://evil.example")],
        None,
    )
    .await;
    assert_eq!((status, reason(&refused)), (403, "SW_REQUEST_HEADER"));

    // Views, Intents and every Context, as the owner.
    let (status, _) = local(&rig.socket, "GET", "/v1/views/daemon", &[], None).await;
    assert_eq!(status, 200);
    for ctx in ["default", "work", "personal"] {
        let (status, page) = local(
            &rig.socket,
            "GET",
            "/v1/views/operations",
            &[("X-Sw-Context", ctx)],
            None,
        )
        .await;
        assert_eq!(status, 200, "{ctx}: {page}");
    }
    let (status, _) = local(
        &rig.socket,
        "GET",
        "/v1/views/operations",
        &[("X-Sw-All-Contexts", "true")],
        None,
    )
    .await;
    assert_eq!(status, 200);
    let body = intent(&rig.daemon, "local-1", Some("personal"));
    let (status, op) = local(&rig.socket, "POST", "/v1/intents", &[], Some(&body)).await;
    assert!(status == 202 || status == 200, "{op}");
    let id = op["id"].as_str().expect("id");
    let (status, read) = local(
        &rig.socket,
        "GET",
        &format!("/v1/operations/{id}"),
        &[("X-Sw-Context", "personal")],
        None,
    )
    .await;
    assert_eq!(status, 200, "{read}");

    // The seat routes answer as they did: not configured here, never refused.
    let (status, answer) = local(&rig.socket, "GET", "/v1/devices/seats", &[], None).await;
    assert_eq!(status, 501, "{answer}");

    // Administration refuses a delegated run and malformed enrolments.
    let delegated = [("Sw-Delegation", "dec_01JBQ8K3N2Z5X7Y9W1V385T7R9")];
    let (status, refused) = local(&rig.socket, "GET", "/v1/client-devices", &delegated, None).await;
    assert_eq!(
        (status, reason(&refused)),
        (403, "SW_CLIENT_DEVICE_FORBIDDEN")
    );
    let (status, refused) = local(
        &rig.socket,
        "GET",
        "/v1/views/client_devices",
        &delegated,
        None,
    )
    .await;
    assert_eq!(
        (status, reason(&refused)),
        (403, "SW_CLIENT_DEVICE_FORBIDDEN")
    );
    let (status, refused) = local(
        &rig.socket,
        "POST",
        "/v1/client-devices/enroll",
        &delegated,
        Some(&json!({})),
    )
    .await;
    assert_eq!(
        (status, reason(&refused)),
        (403, "SW_CLIENT_DEVICE_FORBIDDEN")
    );
    for bad in [
        json!({"device_key": PHONE, "login_or_owner_grant": LOGIN, "allowed_contexts": [], "device_label": "Phone"}),
        json!({"device_key": " ", "login_or_owner_grant": LOGIN, "allowed_contexts": ["work"], "device_label": "Phone"}),
        json!({"device_key": PHONE}),
    ] {
        let (status, refused) = local(
            &rig.socket,
            "POST",
            "/v1/client-devices/enroll",
            &[],
            Some(&bad),
        )
        .await;
        assert_eq!(
            (status, reason(&refused)),
            (400, "SW_CLIENT_DEVICE_INVALID"),
            "{bad}"
        );
    }
    let (status, refused) = local(
        &rig.socket,
        "POST",
        "/v1/client-devices/revoke",
        &[],
        Some(&json!({"device_id": "cdv_404"})),
    )
    .await;
    assert_eq!(
        (status, reason(&refused)),
        (404, "SW_CLIENT_DEVICE_UNKNOWN")
    );
    let (status, refused) = local(
        &rig.socket,
        "POST",
        "/v1/client-devices/revoke",
        &[],
        Some(&json!({"device_id": "a", "device_key": "b"})),
    )
    .await;
    assert_eq!(
        (status, reason(&refused)),
        (400, "SW_CLIENT_DEVICE_INVALID")
    );

    // The kernel lists the View among those served beside it.
    let contexts: BTreeSet<&str> = sw_transport::VIEWS.iter().copied().collect();
    assert!(contexts.contains("client_devices"));
}

/// Stateful DeviceSeats test double enforcing per-session client device ownership and revocation.
#[derive(Debug, Default)]
struct CustodySeats {
    sessions: Mutex<BTreeMap<String, Option<String>>>,
    revoked_devices: Mutex<Vec<String>>,
    next_id: Mutex<u32>,
}

/// The one P-256 controller the custody host has enrolled in a seat grant.
fn enrolled_controller_key() -> String {
    format!("p256:{}", "3".repeat(64))
}

impl sw_transport::DeviceSeats for CustodySeats {
    fn controller_spki(&self, key_id: &str) -> Option<String> {
        (key_id == enrolled_controller_key()).then(|| "AAAA".to_owned())
    }

    fn seats(
        &self,
        caller_device_key: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        let remote_client = caller_device_key.is_some();
        Box::pin(async move {
            Ok(json!({
                "local": {
                    "daemon": "dmn_local",
                    "display_name": "Mac",
                    "peer": "local",
                    "is_self": true,
                    "agent_running": true,
                    "remote_client": remote_client,
                },
                "peers": [{ "daemon": "dmn_maybe", "display_name": "maybe", "reachable": true }],
            }))
        })
    }

    fn share(
        &self,
        _peer: String,
        _edge: String,
        _enable_clipboard: bool,
        _switch_direction: bool,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async { Ok(json!({ "ok": true })) })
    }

    fn stop(
        &self,
        _peer: Option<String>,
        _session_id: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async { Ok(json!({ "ok": true })) })
    }

    fn focus(&self, _remote: bool) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async { Ok(json!({ "ok": true })) })
    }

    fn permission(&self, _kind: String) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async { Ok(json!({ "ok": true })) })
    }

    fn screen_start(
        &self,
        params: sw_transport::ScreenStartParams,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        let mut n = self.next_id.lock().expect("lock");
        *n += 1;
        let sid = format!("screen-{}", *n);
        self.sessions
            .lock()
            .expect("lock")
            .insert(sid.clone(), params.owner_client_device_id.clone());
        Box::pin(async move {
            Ok(json!({
                "session_id": sid,
                "peer": params.peer,
                "owner_client_device_id": params.owner_client_device_id,
                "pin_scheme": params.pin_scheme,
                "direction": params.direction,
            }))
        })
    }

    fn screen_stop(
        &self,
        _peer: Option<String>,
        session_id: Option<String>,
        caller_client_device_id: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        let res = {
            let mut sessions = self.sessions.lock().expect("lock");
            match (caller_client_device_id, session_id) {
                (Some(caller_id), Some(sid)) => match sessions.get(&sid) {
                    Some(Some(owner)) if owner == &caller_id => {
                        sessions.remove(&sid);
                        Ok(json!({ "stopped": sid }))
                    }
                    _ => Err(EffectError::new(
                        sw_kernel::Code::DecisionDenied,
                        cd::SW_CLIENT_DEVICE_FORBIDDEN,
                        format!("client device {caller_id} does not own screen session {sid}"),
                    )),
                },
                (Some(caller_id), None) => Err(EffectError::new(
                    sw_kernel::Code::DecisionDenied,
                    cd::SW_CLIENT_DEVICE_FORBIDDEN,
                    format!("client device {caller_id} must specify session_id"),
                )),
                (None, Some(sid)) => {
                    sessions.remove(&sid);
                    Ok(json!({ "stopped": sid }))
                }
                (None, None) => {
                    sessions.clear();
                    Ok(json!({ "stopped": "all" }))
                }
            }
        };
        Box::pin(async move { res })
    }

    fn revoke_client_device(&self, device_id: String) -> EffectFuture<'_, Result<(), EffectError>> {
        self.revoked_devices
            .lock()
            .expect("lock")
            .push(device_id.clone());
        self.sessions
            .lock()
            .expect("lock")
            .retain(|_, owner| owner.as_deref() != Some(device_id.as_str()));
        Box::pin(async { Ok(()) })
    }

    fn status(&self, delegated: bool) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            Ok(json!({
                "scope": sw_transport::SCOPE_DIAGNOSTICS_READ,
                "delegated": delegated,
                "local": { "daemon": "dmn_local", "agent_running": true },
                "peers": [],
            }))
        })
    }

    fn presleep(
        &self,
        action: String,
        _reason: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move { Ok(json!({ "action": action })) })
    }

    fn seat_admin(
        &self,
        op: sw_transport::seat_wire::SeatAdminOp,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            match op {
                sw_transport::seat_wire::SeatAdminOp::AccessRequest {
                    req,
                    caller_device_key,
                } => Ok(json!({
                    "peer": req.peer,
                    "caller_device_key": caller_device_key,
                })),
                sw_transport::seat_wire::SeatAdminOp::DismissAccessRequest(req) => Ok(json!({
                    "dismissed": true,
                    "controller_key_id": req.controller_key_id,
                })),
                _ => Err(sw_transport::devices_seat::unsupported()),
            }
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enrolled_remote_device_screen_custody_invariants_and_revocation() {
    let seats = Arc::new(CustodySeats::default());
    let rig = start_with_seats(Some(seats.clone())).await;
    // A hardware-anchored P-256 controller key: only such a key can sign a seat request.
    let ipad_key = format!("p256:{}", "1".repeat(64));
    let ipad = enroll(&rig, &ipad_key, &["work"]).await;
    let ipad_id = ipad["device_id"].as_str().expect("ipad id").to_owned();
    let android = enroll(&rig, "tailscale:nAndroid", &["work"]).await;
    let android_id = android["device_id"]
        .as_str()
        .expect("android id")
        .to_owned();
    let work = [("X-Sw-Context", "work")];

    // Local desktop starts a session (owner_client_device_id == None).
    let (status, local_started) = local(
        &rig.socket,
        "POST",
        "/v1/devices/screen/start",
        &[],
        Some(&json!({ "peer": "dmn_maybe" })),
    )
    .await;
    assert_eq!(status, 200, "{local_started}");
    let local_sid = local_started["session_id"]
        .as_str()
        .expect("local sid")
        .to_owned();

    // Enrolled iPad can read seats and diagnostics status in its enrolled context.
    rig.present(&ipad_key, Some(LOGIN));
    let (status, roster) = remote(&rig, "GET", "/v1/devices/seats", &work, None).await;
    assert_eq!(status, 200, "{roster}");
    assert_eq!(roster["local"]["remote_client"], json!(true));
    assert_eq!(roster["local"]["peer"], json!("local"));

    let (status, diag) = remote(&rig, "GET", "/v1/devices/status", &work, None).await;
    assert_eq!(status, 200, "{diag}");
    assert_eq!(diag["delegated"], json!(false));

    // Delegated runs via a remote client are refused on EVERY /v1/devices/* route including status.
    let delegated_headers = [
        ("X-Sw-Context", "work"),
        ("Sw-Delegation", "dec_01JBQ8K3N2Z5X7Y9W1V385T7R9"),
        ("Sw-Device-Scope", "diagnostics:read"),
    ];
    for (method, path, body) in [
        ("GET", "/v1/devices/seats", None),
        ("GET", "/v1/devices/status", None),
        (
            "POST",
            "/v1/devices/screen/start",
            Some(json!({
                "peer": "local",
                "viewer_node_id": "a".repeat(64),
                "viewer_media_node_id": "b".repeat(64),
                "pin_scheme": "spki_der_sha256_v2",
                "direction": "viewer_dials_host",
            })),
        ),
        (
            "POST",
            "/v1/devices/screen/stop",
            Some(json!({ "session_id": local_sid })),
        ),
        (
            "POST",
            "/v1/devices/seat/access-request",
            Some(json!({ "peer": "dmn_maybe" })),
        ),
    ] {
        let (status, refused) = remote(&rig, method, path, &delegated_headers, body.as_ref()).await;
        assert_eq!(
            (status, reason(&refused)),
            (403, "SW_DEVICE_DELEGATION_FORBIDDEN"),
            "{method} {path}: {refused}"
        );
    }

    // Host-local KVM & admin endpoints remain strictly 403 SW_CLIENT_DEVICE_FORBIDDEN.
    let empty = json!({});
    for path in [
        "/v1/devices/share",
        "/v1/devices/stop",
        "/v1/devices/focus",
        "/v1/devices/permission",
        "/v1/devices/presleep",
        "/v1/devices/seat/grant",
        "/v1/devices/seat/revoke",
        "/v1/devices/seat/pair",
        "/v1/devices/seat/access-request/dismiss",
    ] {
        let (status, refused) = remote(&rig, "POST", path, &work, Some(&empty)).await;
        assert_eq!(
            (status, reason(&refused)),
            (403, "SW_CLIENT_DEVICE_FORBIDDEN"),
            "{path}: {refused}"
        );
    }

    // A remote client never clears a lockdown, and engages one only signed by its own key.
    for body in [json!({ "locked": false }), json!({ "locked": true })] {
        let (status, refused) = remote(
            &rig,
            "POST",
            "/v1/devices/seat/lockdown",
            &work,
            Some(&body),
        )
        .await;
        assert_eq!(
            (status, reason(&refused)),
            (403, "SW_CLIENT_DEVICE_FORBIDDEN"),
            "{body}: {refused}"
        );
    }
    let (status, refused) = remote(&rig, "GET", "/v1/devices/seat/list", &work, None).await;
    assert_eq!(
        (status, reason(&refused)),
        (403, "SW_CLIENT_DEVICE_FORBIDDEN")
    );

    // Enrolled remote client CAN submit POST /v1/devices/seat/access-request, and receives its own device key.
    let (status, access_req) = remote(
        &rig,
        "POST",
        "/v1/devices/seat/access-request",
        &work,
        Some(&json!({ "peer": "dmn_maybe" })),
    )
    .await;
    assert_eq!(status, 200, "{access_req}");
    assert_eq!(access_req["peer"], json!("dmn_maybe"));
    assert_eq!(access_req["caller_device_key"], json!(ipad_key));

    // Local socket CAN call both access-request (caller_device_key: null) and access-request/dismiss.
    let (status, local_req) = local(
        &rig.socket,
        "POST",
        "/v1/devices/seat/access-request",
        &[],
        Some(&json!({ "peer": "dmn_maybe", "controller_key_id": enrolled_controller_key() })),
    )
    .await;
    assert_eq!(status, 200, "{local_req}");
    assert_eq!(local_req["caller_device_key"], Value::Null);
    let (status, local_dismiss) = local(
        &rig.socket,
        "POST",
        "/v1/devices/seat/access-request/dismiss",
        &[],
        Some(&json!({ "controller_key_id": enrolled_controller_key() })),
    )
    .await;
    assert_eq!(status, 200, "{local_dismiss}");
    assert_eq!(local_dismiss["dismissed"], json!(true));

    // Screen start from remote client MUST provide both v2 pins, spki_der_sha256_v2, and viewer_dials_host.
    let ctrl_pin = "a".repeat(64);
    let media_pin = "b".repeat(64);
    let invalid_starts = [
        // Missing viewer_node_id (would trigger agent_owned window on host)
        json!({
            "peer": "local",
            "viewer_media_node_id": media_pin,
            "pin_scheme": "spki_der_sha256_v2",
            "direction": "viewer_dials_host",
        }),
        // Missing viewer_media_node_id
        json!({
            "peer": "local",
            "viewer_node_id": ctrl_pin,
            "pin_scheme": "spki_der_sha256_v2",
            "direction": "viewer_dials_host",
        }),
        // Missing pin_scheme
        json!({
            "peer": "local",
            "viewer_node_id": ctrl_pin,
            "viewer_media_node_id": media_pin,
            "direction": "viewer_dials_host",
        }),
        // Legacy v1 pin_scheme
        json!({
            "peer": "local",
            "viewer_node_id": ctrl_pin,
            "viewer_media_node_id": media_pin,
            "pin_scheme": "cert_der_sha256_v1",
            "direction": "viewer_dials_host",
        }),
        // Missing direction
        json!({
            "peer": "local",
            "viewer_node_id": ctrl_pin,
            "viewer_media_node_id": media_pin,
            "pin_scheme": "spki_der_sha256_v2",
        }),
        // Forbidden host_dials_viewer direction
        json!({
            "peer": "local",
            "viewer_node_id": ctrl_pin,
            "viewer_media_node_id": media_pin,
            "pin_scheme": "spki_der_sha256_v2",
            "direction": "host_dials_viewer",
        }),
    ];
    for payload in invalid_starts {
        let (status, refused) = remote(
            &rig,
            "POST",
            "/v1/devices/screen/start",
            &work,
            Some(&payload),
        )
        .await;
        assert_eq!(
            (status, reason(&refused)),
            (403, "SW_CLIENT_DEVICE_FORBIDDEN"),
            "{payload}: {refused}"
        );
    }

    // A well-formed v2 start without a signed seat_request by the device's own key is the
    // confused-deputy shape (G2) and is refused before the coordinator sees it.
    let seat_request = |key: &str| {
        json!({
            "version": 1,
            "controller_key_id": key,
            "controller_spki_b64": "AAAA",
            "target_daemon": "local",
            "target_seat": "host",
            "requested_caps": { "view": true, "input": true },
            "viewer_vo_pin": ctrl_pin,
            "viewer_vi_pin": media_pin,
            "nonce": "c".repeat(32),
            "issued_at_unix_s": 1_796_840_000,
            "expires_at_unix_s": 1_796_840_060,
            "signature_b64": "AAAA",
        })
    };
    let mut valid_v2 = json!({
        "peer": "local",
        "source_mode": "display",
        "allow_input": true,
        "viewer_node_id": ctrl_pin,
        "viewer_media_node_id": media_pin,
        "pin_scheme": "spki_der_sha256_v2",
        "direction": "viewer_dials_host",
    });
    for request in [
        None,
        Some(seat_request(&format!("p256:{}", "2".repeat(64)))),
    ] {
        let mut unsigned = valid_v2.clone();
        if let Some(request) = request {
            unsigned["seat_request"] = request;
        }
        let (status, refused) = remote(
            &rig,
            "POST",
            "/v1/devices/screen/start",
            &work,
            Some(&unsigned),
        )
        .await;
        assert_eq!(
            (status, reason(&refused)),
            (403, "SW_SEAT_REQUEST_REQUIRED"),
            "{refused}"
        );
    }

    // Valid v2 self-target screen start succeeds and binds owner_client_device_id to iPad.
    valid_v2["seat_request"] = seat_request(&ipad_key);
    let (status, started) = remote(
        &rig,
        "POST",
        "/v1/devices/screen/start",
        &work,
        Some(&valid_v2),
    )
    .await;
    assert_eq!(status, 200, "{started}");
    assert_eq!(started["owner_client_device_id"], json!(ipad_id));
    let ipad_sid = started["session_id"].as_str().expect("ipad sid").to_owned();

    // A device enrolled under a legacy carrier key (Android, `tailscale:`) may present a
    // request by a P-256 controller this host enrolled; the target verifies its signature.
    rig.present("tailscale:nAndroid", Some(LOGIN));
    let mut by_enrolled = valid_v2.clone();
    by_enrolled["seat_request"] = seat_request(&enrolled_controller_key());
    let (status, android_started) = remote(
        &rig,
        "POST",
        "/v1/devices/screen/start",
        &work,
        Some(&by_enrolled),
    )
    .await;
    assert_eq!(status, 200, "{android_started}");
    assert_eq!(android_started["owner_client_device_id"], json!(android_id));
    let android_sid = android_started["session_id"]
        .as_str()
        .expect("sid")
        .to_owned();
    let (status, _) = remote(
        &rig,
        "POST",
        "/v1/devices/screen/stop",
        &work,
        Some(&json!({ "session_id": android_sid })),
    )
    .await;
    assert_eq!(status, 200);
    rig.present(&ipad_key, Some(LOGIN));

    // iPad cannot stop without session_id, nor stop the local desktop's session.
    let (status, refused) =
        remote(&rig, "POST", "/v1/devices/screen/stop", &work, Some(&empty)).await;
    assert_eq!(
        (status, reason(&refused)),
        (403, "SW_CLIENT_DEVICE_FORBIDDEN")
    );
    let (status, refused) = remote(
        &rig,
        "POST",
        "/v1/devices/screen/stop",
        &work,
        Some(&json!({ "session_id": local_sid })),
    )
    .await;
    assert_eq!(
        (status, reason(&refused)),
        (403, "SW_CLIENT_DEVICE_FORBIDDEN")
    );

    // Android cannot stop iPad's session!
    rig.present("tailscale:nAndroid", Some(LOGIN));
    let (status, refused) = remote(
        &rig,
        "POST",
        "/v1/devices/screen/stop",
        &work,
        Some(&json!({ "session_id": ipad_sid })),
    )
    .await;
    assert_eq!(
        (status, reason(&refused)),
        (403, "SW_CLIENT_DEVICE_FORBIDDEN"),
        "android ({android_id}) must not stop ipad's session: {refused}"
    );

    // iPad CAN stop its own session cleanly.
    rig.present(&ipad_key, Some(LOGIN));
    let (status, stopped) = remote(
        &rig,
        "POST",
        "/v1/devices/screen/stop",
        &work,
        Some(&json!({ "session_id": ipad_sid })),
    )
    .await;
    assert_eq!(status, 200, "{stopped}");

    // Start a fresh iPad session and then revoke iPad: revocation must immediately tear down its screen session.
    let (status, started2) = remote(
        &rig,
        "POST",
        "/v1/devices/screen/start",
        &work,
        Some(&valid_v2),
    )
    .await;
    assert_eq!(status, 200, "{started2}");
    let ipad_sid2 = started2["session_id"]
        .as_str()
        .expect("ipad sid 2")
        .to_owned();
    assert!(
        seats
            .sessions
            .lock()
            .expect("lock")
            .contains_key(&ipad_sid2)
    );

    let (status, revoked) = local(
        &rig.socket,
        "POST",
        "/v1/client-devices/revoke",
        &[],
        Some(&json!({ "device_id": ipad_id })),
    )
    .await;
    assert_eq!(status, 200, "{revoked}");
    assert_eq!(
        seats.revoked_devices.lock().expect("lock").as_slice(),
        std::slice::from_ref(&ipad_id)
    );
    assert!(
        !seats
            .sessions
            .lock()
            .expect("lock")
            .contains_key(&ipad_sid2),
        "revocation must tear down the revoked device's active screen session"
    );
    assert!(
        seats
            .sessions
            .lock()
            .expect("lock")
            .contains_key(&local_sid),
        "revoking iPad must not disturb the local desktop's session"
    );

    // Revoked iPad is immediately refused on subsequent /v1/devices/* calls.
    let (status, refused) = remote(&rig, "GET", "/v1/devices/seats", &work, None).await;
    assert_eq!(
        (status, reason(&refused)),
        (403, "SW_CLIENT_DEVICE_REVOKED")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seat_enrolled_device_is_restricted_to_seat_routes_and_machine_listings() {
    let seats = Arc::new(CustodySeats::default());
    let rig = start_with_seats(Some(seats)).await;
    let work = [("X-Sw-Context", "work")];

    for (label, key, grant_tag) in [
        (
            "View Only Phone",
            format!("p256:{}", "a".repeat(64)),
            "owner_grant:seat-pair:sgr_view",
        ),
        (
            "Interactive Phone",
            format!("p256:{}", "b".repeat(64)),
            "owner_grant:seat-grant:enr_int",
        ),
    ] {
        let (status, answer) = local(
            &rig.socket,
            "POST",
            "/v1/client-devices/enroll",
            &[],
            Some(&json!({
                "device_key": key,
                "login_or_owner_grant": grant_tag,
                "allowed_contexts": ["work"],
                "device_label": label,
            })),
        )
        .await;
        assert_eq!(status, 200, "{answer}");

        rig.present(&key, Some(LOGIN));
        let (status, seats_resp) = remote(&rig, "GET", "/v1/devices/seats", &work, None).await;
        assert_eq!(status, 200, "{label} seats: {seats_resp}");
        // The bare transport test rig does not mount the machines family View, so reaching
        // 404 SW_VIEW_UNKNOWN (rather than 403 SW_CLIENT_DEVICE_FORBIDDEN) proves the guard allows it.
        let (status, machines_resp) = remote(&rig, "GET", "/v1/views/machines", &work, None).await;
        assert_eq!(
            (status, reason(&machines_resp)),
            (404, "SW_VIEW_UNKNOWN"),
            "{label} machines must pass the seat guard: {machines_resp}"
        );

        let body = intent(&rig.daemon, &format!("seat-intent-{label}"), None);
        let (status, refused) = remote(&rig, "POST", "/v1/intents", &work, Some(&body)).await;
        assert_eq!(
            (status, reason(&refused)),
            (403, "SW_CLIENT_DEVICE_FORBIDDEN"),
            "{label} must be refused POST /v1/intents: {refused}"
        );
        let (status, refused) = remote(&rig, "GET", "/v1/views/operations", &work, None).await;
        assert_eq!(
            (status, reason(&refused)),
            (403, "SW_CLIENT_DEVICE_FORBIDDEN"),
            "{label} must be refused GET /v1/views/operations: {refused}"
        );
        let (status, refused) = remote(&rig, "GET", "/v1/events?context=work", &[], None).await;
        assert_eq!(
            (status, reason(&refused)),
            (403, "SW_CLIENT_DEVICE_FORBIDDEN"),
            "{label} must be refused GET /v1/events: {refused}"
        );
    }
}
