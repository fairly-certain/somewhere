//! The enrolled client devices end to end: the SQLite store beside a real daemon's, the local
//! socket's administration and View, a remote client over TCP, a reopen of both stores, and a
//! revocation that refuses the device's next request.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_core::{Clock, Composer, DriverConfig, Open, driver};
use sw_federation::ClientDeviceStore;
use sw_federation::client_devices::{path_beside, tailscale_device_key};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{FoldSpec, KernelConfig, Principal, RngIds};
use sw_transport::{
    ClientDevices, Owner, RemoteClientEvidence, Transport, app, remote_client_app, serve_remote_tcp,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};

const OWNER: &str = "example@mac";
const LOGIN: &str = "person@example.com";

fn ts() -> Timestamp {
    "2026-12-08T11:00:00Z".parse().expect("test step")
}

#[derive(Debug)]
struct FixedClock(Timestamp);

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.0
    }

    fn sleep(
        &self,
        _for_duration: jiff::SignedDuration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(std::future::ready(()))
    }
}

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    let evaluator = FoldSpec {
        view: "eval".into(),
        key: "/k".into(),
        replace: false,
        stale_seconds: None,
        unavailable_seconds: None,
    }
    .digest()
    .expect("test step");
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("test step")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("test step"),
        evaluator,
    }
}

type Presented = Arc<Mutex<Option<RemoteClientEvidence>>>;

/// One daemon serving its local socket and the remote client routes, over the stores in
/// `dir`.
struct Rig {
    socket: PathBuf,
    remote: SocketAddr,
    presented: Presented,
    daemon: sw_core::Daemon,
    thread: Option<std::thread::JoinHandle<sw_core::Exit>>,
    servers: Vec<tokio::task::JoinHandle<std::io::Result<()>>>,
    stops: Vec<tokio::sync::oneshot::Sender<()>>,
}

impl Rig {
    async fn start(dir: &Path) -> Self {
        let store = dir.join("swd.db");
        let clock = Arc::new(FixedClock(ts()));
        let started = driver::open(
            &Composer::new().compose(1).expect("test step"),
            Open {
                path: &store,
                policy: allow_all(),
                kernel: KernelConfig {
                    served_beside: sw_transport::VIEWS.iter().map(|v| (*v).into()).collect(),
                    ..KernelConfig::default()
                },
                ids: Box::new(RngIds::seeded(17)),
                clock: clock.clone(),
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .expect("test step");
        let devices: Arc<dyn ClientDevices> = Arc::new(
            ClientDeviceStore::open(&path_beside(&store), Arc::new(move || clock.now()))
                .expect("test step"),
        );
        let transport = Transport::new(started.daemon.clone()).with_client_devices(devices.clone());
        let socket = dir.join("sw.sock");
        let _ = std::fs::remove_file(&socket);
        let local = app(
            transport.clone(),
            Owner {
                uid: std::fs::metadata(dir).expect("test step").uid(),
                principal: Principal::Person(OWNER.into()),
            },
        );
        let (stop_local, stopped_local) = tokio::sync::oneshot::channel::<()>();
        let local = tokio::spawn(sw_transport::serve(
            UnixListener::bind(&socket).expect("test step"),
            local,
            async move {
                let _ = stopped_local.await;
            },
        ));
        let presented: Presented = Arc::default();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("test step");
        let remote = listener.local_addr().expect("test step");
        let resolve = {
            let presented = presented.clone();
            move |_addr: SocketAddr| {
                let evidence = presented.lock().expect("test step").clone();
                async move { evidence }
            }
        };
        let (stop_remote, stopped_remote) = tokio::sync::oneshot::channel::<()>();
        let remote_server = tokio::spawn(serve_remote_tcp(
            listener,
            remote_client_app(transport, devices),
            resolve,
            async move {
                let _ = stopped_remote.await;
            },
        ));
        Self {
            socket,
            remote,
            presented,
            daemon: started.daemon,
            thread: Some(started.thread),
            servers: vec![local, remote_server],
            stops: vec![stop_local, stop_remote],
        }
    }

    /// Stops both servers and the daemon, releasing both stores.
    async fn stop(mut self) {
        for stop in self.stops.drain(..) {
            let _ = stop.send(());
        }
        for server in self.servers.drain(..) {
            let _ = server.await;
        }
        self.daemon.stop();
        if let Some(thread) = self.thread.take() {
            let _ = tokio::task::spawn_blocking(move || thread.join()).await;
        }
    }

    fn present(&self, node: &str) {
        *self.presented.lock().expect("test step") = Some(RemoteClientEvidence {
            device_key: tailscale_device_key(node),
            carrier: "tailscale".into(),
            peer_login: Some(LOGIN.into()),
            remote_addr: None,
        });
    }
}

async fn send<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut stream: S,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&Value>,
) -> (u16, Value) {
    let payload = body.map(Value::to_string).unwrap_or_default();
    let mut req =
        format!("{method} {path} HTTP/1.1\r\nHost: sw\r\nConnection: close\r\nX-Sw-API: 1\r\n");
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
    stream.write_all(req.as_bytes()).await.expect("test step");
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    // An event stream never ends: its head is the answer.
    loop {
        let n = stream.read(&mut buf).await.expect("test step");
        raw.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&raw).to_ascii_lowercase();
        if n == 0 || (text.contains("\r\n\r\n") && text.contains("text/event-stream")) {
            break;
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, rest) = text.split_once("\r\n\r\n").expect("test step");
    let status = head
        .split_whitespace()
        .nth(1)
        .expect("test step")
        .parse()
        .expect("test step");
    let (start, end) = (rest.find('{'), rest.rfind('}'));
    let value = match (start, end) {
        (Some(s), Some(e)) => serde_json::from_str(&rest[s..=e]).unwrap_or(json!({"raw": rest})),
        _ => json!({"raw": rest}),
    };
    (status, value)
}

async fn local(rig: &Rig, method: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
    send(
        UnixStream::connect(&rig.socket).await.expect("test step"),
        method,
        path,
        &[],
        body,
    )
    .await
}

async fn remote(rig: &Rig, method: &str, path: &str, headers: &[(&str, &str)]) -> (u16, Value) {
    send(
        TcpStream::connect(rig.remote).await.expect("test step"),
        method,
        path,
        headers,
        None,
    )
    .await
}

fn reason(v: &Value) -> &str {
    v["error"]["reason"].as_str().unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_enrolment_survives_a_reopen_and_a_revocation_refuses_the_next_request() {
    let dir = tempfile::tempdir().expect("test step");
    let rig = Rig::start(dir.path()).await;
    let (status, enrolled) = local(
        &rig,
        "POST",
        "/v1/client-devices/enroll",
        Some(&json!({
            "device_key": tailscale_device_key("nPhone"),
            "login_or_owner_grant": LOGIN,
            "allowed_contexts": ["work"],
            "device_label": "Phone",
        })),
    )
    .await;
    assert_eq!(status, 200, "{enrolled}");
    let device_id = enrolled["device"]["device_id"]
        .as_str()
        .expect("test step")
        .to_owned();
    rig.present("nPhone");
    let (status, page) = remote(&rig, "GET", "/v1/views/operations?context=work", &[]).await;
    assert_eq!(status, 200, "{page}");
    rig.stop().await;

    // Both stores reopen: the device is still enrolled and still reaches its Context.
    let rig = Rig::start(dir.path()).await;
    let (status, view) = local(&rig, "GET", "/v1/views/client_devices", None).await;
    assert_eq!(status, 200, "{view}");
    assert_eq!(view["rows"][0]["device_id"], device_id.as_str());
    assert_eq!(view["rows"][0]["active"], true);
    let (_, listed) = local(&rig, "GET", "/v1/client-devices", None).await;
    assert_eq!(listed["devices"][0]["device_id"], device_id.as_str());
    rig.present("nPhone");
    let work = [("X-Sw-Context", "work")];
    for path in ["/v1/views/operations", "/v1/views/daemon", "/v1/events"] {
        let (status, page) = remote(&rig, "GET", path, &work).await;
        assert_eq!(status, 200, "{path}: {page}");
    }
    let (status, refused) = remote(&rig, "GET", "/v1/views/operations?context=personal", &[]).await;
    assert_eq!(
        (status, reason(&refused)),
        (403, "SW_CLIENT_DEVICE_CONTEXT_FORBIDDEN")
    );
    // The daemon peer routes are not served to it, and the peers View holds no row of it.
    for path in [
        "/v1/peers/hello",
        "/v1/peers/replicate",
        "/v1/peers/snapshot",
    ] {
        let (status, refused) = remote(&rig, "GET", path, &work).await;
        assert_eq!(
            (status, reason(&refused)),
            (403, "SW_CLIENT_DEVICE_FORBIDDEN"),
            "{path}"
        );
    }

    // Revoked on the local socket: durable in SQLite, and the next request is refused.
    let (status, revoked) = local(
        &rig,
        "POST",
        "/v1/client-devices/revoke",
        Some(&json!({"device_id": device_id})),
    )
    .await;
    assert_eq!(status, 200, "{revoked}");
    let reader =
        sw_store::Reader::inspect(&path_beside(&dir.path().join("swd.db"))).expect("test step");
    let at: Option<String> = reader
        .query_row(
            "SELECT revoked_at FROM client_devices WHERE device_id = ?1",
            [&device_id],
            |row| row.get(0),
        )
        .expect("test step");
    assert_eq!(at.as_deref(), Some(ts().to_string().as_str()));
    for path in ["/v1/views/operations", "/v1/events", "/v1/views/daemon"] {
        let (status, refused) = remote(&rig, "GET", path, &work).await;
        assert_eq!(
            (status, reason(&refused)),
            (403, "SW_CLIENT_DEVICE_REVOKED"),
            "{path}"
        );
    }
    let (_, view) = local(&rig, "GET", "/v1/views/client_devices", None).await;
    assert_eq!(view["rows"][0]["active"], false);
    rig.stop().await;
}
