//! Phase 2 unified ingress tests: Tailnet peer tunnel routing, cloud HTTP(S) upstream auth
//! injection with no-redirect credential guard, and CSRF-protected Wake-on-HTTP interstitial.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use hyper::header::{HeaderName, HeaderValue};
use sw_kernel::EffectFuture;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::tests::{LOCAL, files, machine, through, through_mux, world};
use super::upstream::{BoxStream, CloudResolver, CloudTarget, PeerDialer, WakeController};

type DialCall = (String, String, u16, Option<String>);

struct FakePeerDialer {
    peer_label: String,
    owner_id: String,
    backend_port: u16,
    expected_generation: Option<String>,
    peer_ports: Mutex<Vec<u16>>,
    calls: Mutex<Vec<DialCall>>,
}

impl PeerDialer for FakePeerDialer {
    fn resolve_peer(&self, label: &str) -> EffectFuture<'_, Option<(String, String)>> {
        let hit = label.eq_ignore_ascii_case(&self.peer_label);
        let pair = hit.then(|| (self.owner_id.clone(), self.peer_label.clone()));
        Box::pin(async move { pair })
    }

    fn endpoint_generation(&self, owner: &str, _machine: &str, _port: u16) -> Option<String> {
        (owner == self.owner_id)
            .then(|| self.expected_generation.clone())
            .flatten()
    }

    fn peer_endpoint_ports(&self) -> Vec<u16> {
        self.peer_ports.lock().unwrap().clone()
    }

    fn dial_peer(
        &self,
        owner: &str,
        machine: &str,
        port: u16,
        _instance: Option<&str>,
        generation: Option<&str>,
    ) -> EffectFuture<'_, Result<BoxStream, String>> {
        self.calls.lock().unwrap().push((
            owner.to_owned(),
            machine.to_owned(),
            port,
            generation.map(str::to_owned),
        ));
        let backend_port = self.backend_port;
        Box::pin(async move {
            let stream = TcpStream::connect(("127.0.0.1", backend_port))
                .await
                .map_err(|e| e.to_string())?;
            Ok(Box::pin(stream) as BoxStream)
        })
    }
}

struct FakeCloudResolver {
    machine: String,
    target: CloudTarget,
}

impl CloudResolver for FakeCloudResolver {
    fn resolve_cloud(
        &self,
        machine: &str,
        _port: u16,
    ) -> EffectFuture<'_, Result<Option<CloudTarget>, String>> {
        let hit = machine == self.machine;
        let target = hit.then(|| self.target.clone());
        Box::pin(async move { Ok(target) })
    }
}

struct FakeWakeController {
    started: Mutex<Vec<String>>,
}

impl WakeController for FakeWakeController {
    fn start_machine(&self, machine: &str) -> EffectFuture<'_, Result<String, String>> {
        let machine = machine.to_owned();
        self.started.lock().unwrap().push(machine);
        Box::pin(async move { Ok("op_wake_01".into()) })
    }
}

async fn raw_http(at: std::net::SocketAddr, req: &str) -> String {
    let mut stream = TcpStream::connect(at).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    stream.read_to_string(&mut out).await.unwrap();
    out
}

#[tokio::test]
async fn peer_tunnel_routes_sw_localhost_and_mux_hosts_with_cookie_guard() {
    // Remote peer's guest server emits a broad Set-Cookie domain to verify cookie stripping.
    let remote_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote_port = remote_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = remote_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let host = req
                    .lines()
                    .find_map(|l| l.strip_prefix("host:").or_else(|| l.strip_prefix("Host:")))
                    .unwrap_or("")
                    .trim();
                let body = format!("PEER_OK host={host}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nSet-Cookie: sid=remote123; Domain=.sw.localhost; Path=/\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dialer = Arc::new(FakePeerDialer {
        peer_label: "linux-ws".into(),
        owner_id: "dmn_linux".into(),
        backend_port: remote_port,
        expected_generation: Some("res_fc_int-remote:42".into()),
        peer_ports: Mutex::new(Vec::new()),
        calls: Mutex::new(Vec::new()),
    });
    let (base, _, _) = world(Vec::new(), false);
    let proxy = Arc::new(base.with_loopback_guests());
    proxy.attach_peer_dialer(dialer.clone());

    // 1. Direct `<machine>.<peer>.sw.localhost:<port>` routes through PeerDialer & strips broad cookie.
    let reply = through(proxy.clone(), remote_port, |at| async move {
        raw_http(
            at,
            &format!("GET /app HTTP/1.1\r\nHost: int-remote.linux-ws.sw.localhost:{remote_port}\r\nConnection: close\r\n\r\n"),
        )
        .await
    })
    .await;
    assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
    assert!(reply.contains("PEER_OK"), "{reply}");
    assert!(
        !reply.to_ascii_lowercase().contains("domain=.sw.localhost"),
        "broad cookie domain must be stripped on peer tunnel responses: {reply}"
    );

    // 2. Conflict-free mux `<port>--<machine>.<peer>.sw.localhost:<mux>` routes through PeerDialer.
    let mux_reply = through_mux(proxy, |at| async move {
        let mux_port = at.port();
        raw_http(
            at,
            &format!("GET /mux HTTP/1.1\r\nHost: {remote_port}--int-remote.linux-ws.sw.localhost:{mux_port}\r\nConnection: close\r\n\r\n"),
        )
        .await
    })
    .await;
    assert!(mux_reply.starts_with("HTTP/1.1 200 OK"), "{mux_reply}");
    assert!(mux_reply.contains("PEER_OK"), "{mux_reply}");

    let calls = dialer.calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0],
        (
            "dmn_linux".into(),
            "int-remote".into(),
            remote_port,
            Some("res_fc_int-remote:42".into()),
        )
    );
    assert_eq!(
        calls[1],
        (
            "dmn_linux".into(),
            "int-remote".into(),
            remote_port,
            Some("res_fc_int-remote:42".into()),
        )
    );
}

#[tokio::test]
async fn unknown_peer_or_realm_fails_closed_instead_of_routing_to_local_machine() {
    let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let guest_port = guest_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = guest_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nLOCAL",
                    )
                    .await;
            });
        }
    });

    let (base, _, _) = world(vec![machine("int-9709", LOCAL, true)], false);
    let proxy = Arc::new(base.with_loopback_guests());
    proxy
        .refresh(
            &files(&[("int-9709", Ok(format!("web {guest_port}")))]),
            false,
        )
        .await;

    // 1. Canonical 1-label local host works.
    let ok = through(proxy.clone(), guest_port, |at| async move {
        raw_http(
            at,
            &format!("GET / HTTP/1.1\r\nHost: int-9709.sw.localhost:{guest_port}\r\nConnection: close\r\n\r\n"),
        )
        .await
    })
    .await;
    assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");

    // 2. Unknown 2-label `<machine>.<unknown-peer>.sw.localhost` MUST fail closed (404), NOT hit local VM!
    let unknown_2 = through(proxy.clone(), guest_port, |at| async move {
        raw_http(
            at,
            &format!("GET / HTTP/1.1\r\nHost: int-9709.no-such-peer.sw.localhost:{guest_port}\r\nConnection: close\r\n\r\n"),
        )
        .await
    })
    .await;
    assert!(
        unknown_2.starts_with("HTTP/1.1 404 Not Found"),
        "2-label unknown peer/realm must fail closed with 404, got: {unknown_2}"
    );

    // 3. Unknown 3-label `<machine>.<unknown-peer>.<realm>.sw.localhost` MUST fail closed (404), NOT hit local VM!
    let unknown_3 = through(proxy.clone(), guest_port, |at| async move {
        raw_http(
            at,
            &format!("GET / HTTP/1.1\r\nHost: int-9709.no-such-peer.acme.sw.localhost:{guest_port}\r\nConnection: close\r\n\r\n"),
        )
        .await
    })
    .await;
    assert!(
        unknown_3.starts_with("HTTP/1.1 404 Not Found"),
        "3-label unknown peer must fail closed with 404, got: {unknown_3}"
    );

    // 4. Mux with unknown peer/realm MUST also fail closed (404)!
    let unknown_mux = through_mux(proxy, |at| async move {
        let mux_port = at.port();
        raw_http(
            at,
            &format!("GET / HTTP/1.1\r\nHost: web--int-9709.no-such-peer.sw.localhost:{mux_port}\r\nConnection: close\r\n\r\n"),
        )
        .await
    })
    .await;
    assert!(
        unknown_mux.starts_with("HTTP/1.1 404 Not Found"),
        "mux unknown peer/realm must fail closed with 404, got: {unknown_mux}"
    );
}

/// The peer-tunnel and cloud paths skip the local auth pipeline, so the strip must not live
/// only there: a client could otherwise hand a peer's guest or a cloud sandbox a forged
/// `X-Somewhere-*` identity, or leak a grant credential to it.
#[tokio::test]
async fn peer_and_cloud_upstreams_never_see_client_identity_headers_or_grant_credentials() {
    // One upstream for both paths: it answers with the request head it received.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{head}",
                    head.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let (base, _, _) = world(Vec::new(), false);
    let proxy = Arc::new(base.with_loopback_guests());
    proxy.attach_peer_dialer(Arc::new(FakePeerDialer {
        peer_label: "linux-ws".into(),
        owner_id: "dmn_linux".into(),
        backend_port: port,
        expected_generation: None,
        peer_ports: Mutex::new(Vec::new()),
        calls: Mutex::new(Vec::new()),
    }));
    proxy.attach_cloud_resolver(Arc::new(FakeCloudResolver {
        machine: "boat-box".into(),
        target: CloudTarget {
            url: reqwest::Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap(),
            headers: Vec::new(),
        },
    }));

    for host in ["int-remote.linux-ws.sw.localhost", "boat-box.sw.localhost"] {
        let reply = through(proxy.clone(), port, |at| async move {
            raw_http(
                at,
                &format!(
                    "GET /app HTTP/1.1\r\nHost: {host}:{port}\r\n\
                     X-Somewhere-JWT: forged.jwt.token\r\n\
                     X-Somewhere-Persona: superadmin\r\n\
                     X-Somewhere-Grant-Principal: agent:forged\r\n\
                     X-Somewhere-Grant: swg_header_token\r\n\
                     Authorization: Bearer sws_bearer_token\r\n\
                     Cookie: app=keepme; __sw_grant=sws_cookie_token\r\n\
                     Connection: close\r\n\r\n"
                ),
            )
            .await
        })
        .await;
        assert!(reply.starts_with("HTTP/1.1 200 OK"), "{host}: {reply}");
        let (_, upstream_saw) = reply.split_once("\r\n\r\n").unwrap();
        assert!(upstream_saw.starts_with("get /app"), "{host}: {reply}");
        for forbidden in [
            "x-somewhere-jwt",
            "x-somewhere-persona",
            "x-somewhere-grant",
            "swg_header_token",
            "sws_bearer_token",
            "sws_cookie_token",
        ] {
            assert!(
                !upstream_saw.contains(forbidden),
                "{host} upstream saw {forbidden}: {upstream_saw}"
            );
        }
        assert!(
            upstream_saw.contains("app=keepme"),
            "{host}: {upstream_saw}"
        );
    }
}

#[tokio::test]
async fn cloud_upstream_injects_auth_pins_host_strips_cookies_and_never_follows_3xx_with_credentials()
 {
    // External redirect sink: MUST NEVER receive a request or server-side credentials!
    let sink_hits = Arc::new(AtomicUsize::new(0));
    let sink_hits_c = sink_hits.clone();
    let sink_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_port = sink_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = sink_listener.accept().await {
            sink_hits_c.fetch_add(1, Ordering::SeqCst);
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nEVIL")
                .await;
        }
    });

    // Mock cloud sandbox edge server.
    let cloud_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cloud_port = cloud_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = cloud_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let auth = req
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("authorization:")
                            .or_else(|| l.strip_prefix("Authorization:"))
                    })
                    .unwrap_or("")
                    .trim();
                if first_line.starts_with("GET /redirect") {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{sink_port}/steal?_token=secret_tok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    return;
                }
                let body = format!("CLOUD auth={auth} line={first_line}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nSet-Cookie: c=1; Domain=.sw.localhost; Path=/\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let (base, _, _) = world(Vec::new(), false);
    let proxy = Arc::new(base.with_loopback_guests());
    proxy.attach_cloud_resolver(Arc::new(FakeCloudResolver {
        machine: "boat-box".into(),
        target: CloudTarget {
            url: reqwest::Url::parse(&format!(
                "http://127.0.0.1:{cloud_port}/?_token=edge_secret"
            ))
            .unwrap(),
            headers: vec![(
                HeaderName::from_static("authorization"),
                HeaderValue::from_static("Bearer cloud_server_only_secret"),
            )],
        },
    }));

    // 1. Normal request injects server-side auth & query token, strips broad cookies, browser never sees secret.
    let reply = through(proxy.clone(), 3000, |at| async move {
        raw_http(
            at,
            "GET /hello?x=1 HTTP/1.1\r\nHost: boat-box.sw.localhost:3000\r\nConnection: close\r\n\r\n",
        )
        .await
    })
    .await;
    assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
    assert!(
        reply.contains("CLOUD auth=Bearer cloud_server_only_secret"),
        "{reply}"
    );
    assert!(reply.contains("_token=edge_secret"), "{reply}");
    assert!(
        !reply.to_ascii_lowercase().contains("domain=.sw.localhost"),
        "broad cookie domain must be stripped: {reply}"
    );

    // 2. 302 redirect is returned directly to browser without following server-side or leaking _token!
    let redir = through(proxy, 3000, |at| async move {
        raw_http(
            at,
            "GET /redirect HTTP/1.1\r\nHost: boat-box.sw.localhost:3000\r\nConnection: close\r\n\r\n",
        )
        .await
    })
    .await;
    assert!(redir.starts_with("HTTP/1.1 302 Found"), "{redir}");
    assert_eq!(
        sink_hits.load(Ordering::SeqCst),
        0,
        "proxy must NEVER follow 3xx redirects server-side with credentials"
    );
    assert!(
        !redir.contains("secret_tok"),
        "redirect Location must strip _token: {redir}"
    );
}

#[tokio::test]
async fn stopped_machine_serves_wake_interstitial_on_get_without_waking_and_wakes_only_on_csrf_post()
 {
    let (base, _, _) = world(vec![machine("int-stopped", LOCAL, false)], false);
    let proxy = Arc::new(base.with_loopback_guests());
    proxy
        .refresh(&files(&[("int-stopped", Ok("web 3000".into()))]), false)
        .await;
    let wake = Arc::new(FakeWakeController {
        started: Mutex::new(Vec::new()),
    });
    proxy.attach_wake_controller(wake.clone());

    // 1. Browser GET (Accept: text/html) gets 503 HTML interstitial and NEVER wakes machine.
    let html_resp = through(proxy.clone(), 3000, |at| async move {
        raw_http(
            at,
            "GET / HTTP/1.1\r\nHost: int-stopped.sw.localhost:3000\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
        )
        .await
    })
    .await;
    assert!(html_resp.starts_with("HTTP/1.1 503"), "{html_resp}");
    assert!(html_resp.contains("text/html"), "{html_resp}");
    assert!(html_resp.contains("action=\"/__sw_wake\""), "{html_resp}");
    assert!(
        wake.started.lock().unwrap().is_empty(),
        "GET must NEVER wake a stopped machine"
    );

    // Extract the embedded CSRF token from the interstitial form.
    let marker = "name=\"csrf_token\" value=\"";
    let start = html_resp.find(marker).expect("csrf input") + marker.len();
    let end = html_resp[start..].find('"').expect("closing quote") + start;
    let csrf_token = html_resp[start..end].to_owned();
    assert_eq!(csrf_token.len(), 64);

    // 2. Non-browser GET (no text/html Accept) gets plain-text 503 and NEVER wakes.
    let plain_resp = through(proxy.clone(), 3000, |at| async move {
        raw_http(
            at,
            "GET /api HTTP/1.1\r\nHost: int-stopped.sw.localhost:3000\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        )
        .await
    })
    .await;
    assert!(plain_resp.starts_with("HTTP/1.1 503"), "{plain_resp}");
    assert!(plain_resp.contains("text/plain"), "{plain_resp}");

    // 3. POST /__sw_wake with bad CSRF token or cross-site Sec-Fetch-Site is refused (403) and NEVER wakes.
    let bad_csrf = through(proxy.clone(), 3000, |at| async move {
        let body = "csrf_token=wrong";
        raw_http(
            at,
            &format!(
                "POST /__sw_wake HTTP/1.1\r\nHost: int-stopped.sw.localhost:3000\r\nOrigin: http://int-stopped.sw.localhost:3000\r\nSec-Fetch-Site: same-origin\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await
    })
    .await;
    assert!(bad_csrf.starts_with("HTTP/1.1 403"), "{bad_csrf}");

    let cross_site = through(proxy.clone(), 3000, {
        let csrf = csrf_token.clone();
        move |at| async move {
            let body = format!("csrf_token={csrf}");
            raw_http(
                at,
                &format!(
                    "POST /__sw_wake HTTP/1.1\r\nHost: int-stopped.sw.localhost:3000\r\nOrigin: http://evil.example\r\nSec-Fetch-Site: cross-site\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                ),
            )
            .await
        }
    })
    .await;
    assert!(cross_site.starts_with("HTTP/1.1 403"), "{cross_site}");
    assert!(
        wake.started.lock().unwrap().is_empty(),
        "rejected POSTs must NEVER wake the machine"
    );

    // 4. Valid same-origin POST /__sw_wake with matching CSRF token wakes once and returns 303.
    let ok_wake = through(proxy, 3000, move |at| async move {
        let body = format!("csrf_token={csrf_token}");
        raw_http(
            at,
            &format!(
                "POST /__sw_wake HTTP/1.1\r\nHost: int-stopped.sw.localhost:3000\r\nOrigin: http://int-stopped.sw.localhost:3000\r\nSec-Fetch-Site: same-origin\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await
    })
    .await;
    assert!(ok_wake.starts_with("HTTP/1.1 303"), "{ok_wake}");
    assert_eq!(wake.started.lock().unwrap().as_slice(), &["int-stopped"]);
}

#[tokio::test]
async fn peer_endpoint_ports_auto_bind_route_and_unbind_without_local_machines() {
    // Fake remote guest backend.
    let remote = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = remote.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = remote.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let body = "PEER_DIRECT_OK";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Reserve a free loopback port, then drop the probe so WebProxy can bind it directly.
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_port = probe.local_addr().unwrap().port();
    drop(probe);

    let dialer = Arc::new(FakePeerDialer {
        peer_label: "actuallymaybe-linux".into(),
        owner_id: "dmn_linux".into(),
        backend_port,
        expected_generation: Some("res_fc_int-9758:1".into()),
        peer_ports: Mutex::new(vec![direct_port]),
        calls: Mutex::new(Vec::new()),
    });

    // Zero local machines, serving enabled: attach BEFORE entering serve_while (matching
    // composition-root startup) and verify serve() proactively binds & serves peer ports.
    let (base, _, _) = world(Vec::new(), true);
    let proxy = Arc::new(base.with_loopback_guests());
    proxy.attach_peer_dialer(dialer.clone());
    proxy
        .serve_while(async {
            // Give the serving loop a beat to run sync_peer_ports and install the opened listener.
            for _ in 0..32 {
                if proxy.status().ports.contains(&direct_port) {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert!(
                proxy.status().ports.contains(&direct_port),
                "serve() must proactively bind running peer ports: {:?}",
                proxy.status().ports
            );
            assert!(proxy.peer_port_bound(direct_port));
            tokio::task::yield_now().await;
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], direct_port));
            let reply = raw_http(
                addr,
                &format!(
                    "GET / HTTP/1.1\r\nHost: int-9758.actuallymaybe-linux.sw.localhost:{direct_port}\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
            assert!(reply.contains("PEER_DIRECT_OK"), "{reply}");

            // Subsequent local settle with zero local machines must keep the peer port bound.
            let status = proxy.refresh(&files(&[]), false).await;
            assert!(
                status.ports.contains(&direct_port),
                "settle with zero local machines must keep running peer ports bound: {:?}",
                status.ports
            );

            // Stopping the remote VM (no longer advertised) closes the direct listener cleanly.
            dialer.peer_ports.lock().unwrap().clear();
            // Even while the socket is still open, the next refresh will close it.
            assert!(!proxy.peer_port_bound(direct_port));
            let snap = proxy.ingress_snapshot("mac-local");
            assert!(
                !snap.ports.contains(&direct_port),
                "stopped peer endpoint port must be closed on reconcile: {:?}",
                snap.ports
            );
        })
        .await;
}

#[test]
fn attach_peer_dialer_and_sync_peer_ports_do_not_panic_outside_tokio_runtime() {
    let dialer = Arc::new(FakePeerDialer {
        peer_label: "actuallymaybe-linux".into(),
        owner_id: "dmn_linux".into(),
        backend_port: 9,
        expected_generation: None,
        peer_ports: Mutex::new(vec![30000]),
        calls: Mutex::new(Vec::new()),
    });
    let (base, _, _) = world(Vec::new(), true);
    let proxy = Arc::new(base.with_loopback_guests());
    proxy.attach_peer_dialer(dialer);
    proxy.sync_peer_ports();
}
