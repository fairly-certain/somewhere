//! The web proxy's behaviour on fake machines and real loopback sockets.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use sw_compute::ManualClock;
use sw_kernel_types::EffectFuture;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

use super::machines::{Listed, Listing, Machines, ReadRoutes};
use super::proxy::{Change, WebProxy};
use super::{routes, serve};

#[derive(Default)]
pub(super) struct Fake {
    pub(super) machines: Mutex<Vec<Listed>>,
    /// A listing that never answers, as a hung provider's.
    pub(super) hang: AtomicBool,
}

impl Machines for Fake {
    fn list(&self) -> EffectFuture<'_, Listing> {
        if self.hang.load(Ordering::SeqCst) {
            return Box::pin(std::future::pending());
        }
        let machines = self.machines.lock().unwrap().clone();
        Box::pin(async move {
            Listing {
                machines,
                failed: Vec::new(),
            }
        })
    }
}

/// Each machine's routes file, or why it cannot be read.
pub(super) struct Files(BTreeMap<String, Result<String, String>>);

impl ReadRoutes for Files {
    fn read<'a>(&'a self, machine: &'a Listed) -> EffectFuture<'a, Result<Vec<u8>, String>> {
        let answer = self
            .0
            .get(&machine.name)
            .cloned()
            .unwrap_or_else(|| Ok(String::new()))
            .map(String::into_bytes);
        Box::pin(async move { answer })
    }
}

pub(super) fn files(entries: &[(&str, Result<String, String>)]) -> Files {
    Files(
        entries
            .iter()
            .map(|(n, f)| ((*n).to_owned(), f.clone()))
            .collect(),
    )
}

pub(super) fn machine(name: &str, address: IpAddr, running: bool) -> Listed {
    machine_with_gen(name, address, running, &format!("res-{name}:1"))
}

pub(super) fn machine_with_gen(
    name: &str,
    address: IpAddr,
    running: bool,
    generation: &str,
) -> Listed {
    Listed {
        name: name.into(),
        instance: 0,
        provider_instance: "local".into(),
        generation: Some(generation.into()),
        realm: None,
        running,
        state: if running { "running" } else { "stopped" }.into(),
        allow_loopback: false,
        routes_file: None,
        address: running.then_some(address),
    }
}

impl Listed {
    pub(super) fn with_host_loopback(mut self, routes_file: Option<std::path::PathBuf>) -> Self {
        self.allow_loopback = true;
        self.routes_file = routes_file;
        self
    }
}

pub(super) fn machine_in_realm(name: &str, address: IpAddr, running: bool, realm: &str) -> Listed {
    let mut listed = machine(name, address, running);
    listed.realm = Some(realm.into());
    listed
}

pub(super) fn world(
    machines: Vec<Listed>,
    serving: bool,
) -> (WebProxy, Arc<Fake>, Arc<ManualClock>) {
    let fake = Arc::new(Fake {
        machines: Mutex::new(machines),
        hang: AtomicBool::new(false),
    });
    let clock = Arc::new(ManualClock::new("2026-11-21T09:00:00Z".parse().unwrap()));
    let reserved = BTreeMap::from([(9419, "forged's artifact cache")]);
    let proxy = WebProxy::new(fake.clone(), clock.clone(), serving, reserved);
    (proxy, fake, clock)
}

/// A proxy whose guests listen on loopback, as these tests' do.
pub(super) fn proxy(machines: Vec<Listed>, serving: bool) -> (Arc<WebProxy>, Arc<Fake>) {
    let (proxy, fake, _) = world(machines, serving);
    (Arc::new(proxy.with_loopback_guests()), fake)
}

pub(super) const LOCAL: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

/// Reads a request or response head, up to its blank line.
pub(super) async fn head(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut byte = [0u8; 1];
    while !bytes.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.unwrap() == 0 {
            break;
        }
        bytes.push(byte[0]);
    }
    String::from_utf8(bytes).unwrap()
}

/// A guest web server that answers each request with its name, the host and the path it saw.
pub(super) fn guest(listener: TcpListener, id: &'static str) {
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let head = head(&mut stream).await;
                let path = head.split_whitespace().nth(1).unwrap_or("").to_owned();
                let host = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("host:")
                            .map(|h| h.trim().to_owned())
                    })
                    .unwrap_or_default();
                let forwarded = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("x-forwarded-for:")
                            .map(|v| v.trim().to_owned())
                    })
                    .unwrap_or_default();
                let body = format!("{id} {host} {path} forwarded={forwarded}");
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(reply.as_bytes()).await.unwrap();
            });
        }
    });
}

/// Serves `proxy` for guest port `port` on an ephemeral loopback listener while `client`
/// runs, as the daemon's pool does.
pub(super) async fn through<F, Fut, T>(proxy: Arc<WebProxy>, port: u16, client: F) -> T
where
    F: FnOnce(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (pool, tasks) = mpsc::unbounded_channel();
    let (_close, closed) = oneshot::channel();
    pool.send(Box::pin(serve::accept(
        proxy,
        listener,
        serve::ListenerMode::Direct(port),
        pool.clone(),
        closed,
    )))
    .unwrap();
    tokio::select! {
        () = serve::run_pool(tasks) => unreachable!("the pool holds its own sender"),
        out = client(address) => out,
    }
}

/// Serves `proxy`'s conflict-free mux listener on an ephemeral loopback port while `client` runs.
pub(super) async fn through_mux<F, Fut, T>(proxy: Arc<WebProxy>, client: F) -> T
where
    F: FnOnce(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (pool, tasks) = mpsc::unbounded_channel();
    let (_close, closed) = oneshot::channel();
    pool.send(Box::pin(serve::accept(
        proxy,
        listener,
        serve::ListenerMode::Mux(address.port()),
        pool.clone(),
        closed,
    )))
    .unwrap();
    tokio::select! {
        () = serve::run_pool(tasks) => unreachable!("the pool holds its own sender"),
        out = client(address) => out,
    }
}

/// One GET through the proxy: its status and body.
pub(super) async fn get(proxy: SocketAddr, host: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let request = format!("GET /app/?q=1 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).await.unwrap();
    let status = reply.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = reply
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.trim().to_owned());
    (status, body.unwrap_or_default())
}

/// Two guests on one port: A on 127.0.0.1, and B on ::1 or 127.0.0.2 where the host has
/// either; none where it has neither.
async fn two_guests() -> (u16, Option<IpAddr>) {
    let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = a.local_addr().unwrap().port();
    guest(a, "A");
    let others = [
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2)),
    ];
    for other in others {
        if let Ok(b) = TcpListener::bind(SocketAddr::new(other, port)).await {
            guest(b, "B");
            return (port, Some(other));
        }
    }
    (port, None)
}

#[test]
fn the_routes_file_keeps_good_lines_and_reports_bad_ones() {
    let (routes, problems) = routes::parse(
        b"# App\nfrontend 30000\nmis 8080 # MIS\nvite 5173 host=localhost\n\nBad 9000\nlow 80\nmis 8081\nextra\nbadopt 4000 host=evil\n",
    );
    assert_eq!(
        routes
            .iter()
            .map(|r| (r.name.as_str(), r.port, r.host_rewrite))
            .collect::<Vec<_>>(),
        [
            ("frontend", 30000, routes::HostRewrite::Preserve),
            ("mis", 8080, routes::HostRewrite::Preserve),
            ("vite", 5173, routes::HostRewrite::Localhost),
        ]
    );
    assert_eq!(problems.len(), 5, "{problems:?}");
    assert!(problems[0].starts_with("line 6"));
    let many: String = (0..40).map(|i| format!("s{i} {}\n", 2000 + i)).collect();
    assert_eq!(routes::parse(many.as_bytes()).0.len(), routes::MAX_ROUTES);
}

#[tokio::test]
async fn the_host_header_picks_the_machine_and_its_address() {
    let (port, other) = two_guests().await;
    let routes = format!("web {port}\n");
    let mut machines = vec![machine("int-1", LOCAL, true)];
    machines.extend(other.map(|b| machine("int-2", b, true)));
    let (proxy, _) = proxy(machines, false);
    proxy
        .refresh(
            &files(&[("int-1", Ok(routes.clone())), ("int-2", Ok(routes))]),
            false,
        )
        .await;
    let (one, two) = through(proxy, port, |at| async move {
        (
            get(at, &format!("int-1.localhost:{port}")).await,
            get(at, &format!("INT-2.localhost:{port}")).await,
        )
    })
    .await;
    assert_eq!(
        one,
        (
            200,
            format!("A int-1.localhost:{port} /app/?q=1 forwarded=127.0.0.1")
        )
    );
    if other.is_some() {
        assert_eq!(two.0, 200);
        assert!(two.1.starts_with("B int-2.localhost"), "{}", two.1);
    } else {
        assert_eq!(
            two.0, 404,
            "with no second loopback address int-2 is not listed"
        );
    }
}

#[tokio::test]
async fn an_unknown_host_a_foreign_host_and_an_undeclared_port_are_refused() {
    let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = guest_listener.local_addr().unwrap().port();
    guest(guest_listener, "A");
    let (proxy, _) = proxy(
        vec![machine("int-1", LOCAL, true), machine("int-3", LOCAL, true)],
        false,
    );
    proxy
        .refresh(
            &files(&[
                ("int-1", Ok(format!("web {port}"))),
                ("int-3", Ok("other 1999".into())),
            ]),
            false,
        )
        .await;
    let answers = through(proxy, port, |at| async move {
        [
            get(at, &format!("nobody.localhost:{port}")).await,
            get(at, "example.com").await,
            get(at, &format!("int-3.localhost:{port}")).await,
        ]
    })
    .await;
    assert_eq!(answers[0].0, 404);
    assert!(answers[0].1.contains("no machine named nobody"));
    assert_eq!(answers[1].0, 421);
    assert_eq!(answers[2].0, 404);
    assert!(
        answers[2].1.contains(".config/somewhere/routes"),
        "{}",
        answers[2].1
    );
}

#[tokio::test]
async fn a_stopped_machine_or_one_with_unread_routes_is_refused_and_never_woken() {
    let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = guest_listener.local_addr().unwrap().port();
    guest(guest_listener, "A");
    let (proxy, fake) = proxy(
        vec![machine("int-1", LOCAL, true), machine("int-4", LOCAL, true)],
        false,
    );
    let declared = files(&[
        ("int-1", Ok(format!("web {port}"))),
        ("int-4", Err("ssh failed".into())),
    ]);
    proxy.refresh(&declared, false).await;
    // int-1 stops after its routes were read.
    fake.machines.lock().unwrap()[0] = machine("int-1", LOCAL, false);
    proxy.refresh(&declared, false).await;
    let answers = through(proxy.clone(), port, |at| async move {
        [
            get(at, &format!("int-1.localhost:{port}")).await,
            get(at, &format!("int-4.localhost:{port}")).await,
        ]
    })
    .await;
    assert_eq!(answers[0].0, 503, "{}", answers[0].1);
    assert!(
        answers[0].1.contains("sw machine wake int-1"),
        "{}",
        answers[0].1
    );
    assert_eq!(answers[1].0, 503);
    assert!(answers[1].1.contains("not read yet"));
    let status = proxy.status();
    let int4 = status.machines.iter().find(|m| m.name == "int-4").unwrap();
    assert_eq!(int4.error.as_deref(), Some("ssh failed"));
}

#[tokio::test]
async fn a_websocket_upgrade_passes_through_both_ways() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let head = head(&mut stream).await.to_ascii_lowercase();
        assert!(head.contains("upgrade: websocket"), "{head}");
        assert!(head.contains("connection: upgrade"), "{head}");
        stream
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
            .await
            .unwrap();
        let mut frame = [0u8; 4];
        stream.read_exact(&mut frame).await.unwrap();
        stream.write_all(&frame).await.unwrap();
    });
    let (proxy, _) = proxy(vec![machine("int-5", LOCAL, true)], false);
    proxy
        .refresh(&files(&[("int-5", Ok(format!("vite {port}")))]), false)
        .await;
    let echoed = through(proxy, port, |at| async move {
        let mut stream = TcpStream::connect(at).await.unwrap();
        let request = format!(
            "GET /hmr HTTP/1.1\r\nHost: int-5.localhost:{port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let reply = head(&mut stream).await;
        assert!(reply.starts_with("HTTP/1.1 101"), "{reply}");
        stream.write_all(b"ping").await.unwrap();
        let mut frame = [0u8; 4];
        stream.read_exact(&mut frame).await.unwrap();
        frame
    })
    .await;
    assert_eq!(&echoed, b"ping");
}

pub(super) fn opened(inbox: &mut mpsc::UnboundedReceiver<Change>) -> Vec<(u16, Vec<SocketAddr>)> {
    let mut opened = Vec::new();
    while let Ok(change) = inbox.try_recv() {
        if let Change::Open(port, listeners) = change {
            let addresses = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
            opened.push((port, addresses));
        }
    }
    opened
}

/// A port free on 127.0.0.1 and, where the host has it, on ::1, for the proxy to bind. It is
/// free only once its probes are dropped, so another test can take it in between; the probes
/// make that unlikely.
pub(super) fn free_port() -> u16 {
    loop {
        let v4 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = v4.local_addr().unwrap().port();
        if !has_v6_loopback() || std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, port)).is_ok() {
            return port;
        }
    }
}

/// Whether this host has IPv6 loopback, as a host with IPv6 turned off has not.
pub(super) fn has_v6_loopback() -> bool {
    std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok()
}

pub(super) const LOCAL_V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

#[tokio::test]
async fn a_port_in_use_is_reported_and_the_others_bind_on_loopback_only() {
    let holder = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let busy = holder.local_addr().unwrap().port();
    let free = free_port();
    let (proxy, fake) = proxy(vec![machine("int-6", LOCAL, true)], true);
    let mut inbox = proxy.inbox.lock().unwrap().take().unwrap();
    let declared = files(&[("int-6", Ok(format!("busy {busy}\nfree {free}\n")))]);
    let status = proxy.refresh(&declared, false).await;
    assert_eq!(status.ports, [free]);
    assert_eq!(status.conflicts.len(), 1);
    assert_eq!(status.conflicts[0].port, busy);
    let (holds, detail) = super::readiness(&proxy);
    assert!(!holds);
    assert!(detail.contains(&format!("127.0.0.1:{busy}")), "{detail}");
    let bound = opened(&mut inbox);
    assert_eq!(bound.len(), 1);
    assert_eq!(bound[0].0, free);
    let mut loopback = vec![SocketAddr::new(LOCAL, free)];
    if has_v6_loopback() {
        loopback.push(SocketAddr::new(LOCAL_V6, free));
    }
    assert_eq!(bound[0].1, loopback, "the proxy binds loopback only");

    // Freed, the port binds at the next read; a stopped machine keeps its ports.
    drop(holder);
    fake.machines.lock().unwrap()[0] = machine("int-6", LOCAL, false);
    let status = proxy.refresh(&declared, false).await;
    let mut ports = vec![busy, free];
    ports.sort_unstable();
    assert_eq!(status.ports, ports);
    assert!(status.conflicts.is_empty());
    assert!(super::readiness(&proxy).0);
    assert_eq!(
        opened(&mut inbox)
            .iter()
            .map(|(p, _)| *p)
            .collect::<Vec<_>>(),
        [busy]
    );

    // A deleted machine's ports close.
    fake.machines.lock().unwrap().clear();
    let status = proxy.refresh(&declared, false).await;
    assert!(status.ports.is_empty() && status.machines.is_empty());
    let mut closed = Vec::new();
    while let Ok(change) = inbox.try_recv() {
        if let Change::Close(port) = change {
            closed.push(port);
        }
    }
    closed.sort_unstable();
    assert_eq!(closed, ports);
}

#[tokio::test]
async fn a_proxy_that_does_not_serve_binds_nothing() {
    let free = free_port();
    let (proxy, _) = proxy(vec![machine("int-7", LOCAL, true)], false);
    let status = proxy
        .refresh(&files(&[("int-7", Ok(format!("web {free}")))]), false)
        .await;
    assert!(status.ports.is_empty() && status.conflicts.is_empty());
    assert_eq!(status.machines[0].routes.len(), 1);
    assert!(super::readiness(&proxy).0);
}
