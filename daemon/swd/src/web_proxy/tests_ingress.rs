//! End-to-end ingress tests for `*.sw.localhost`, cookie-domain stripping, mux routing,
//! and optional `host=localhost` header rewriting.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use super::proxy::WebProxy;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use super::tests::{
    LOCAL, files, free_port, get, guest, head, machine, machine_in_realm, machine_with_gen, proxy,
    through, through_mux, world,
};

#[tokio::test]
async fn sw_localhost_and_realm_hosts_route_and_strip_broad_cookie_domains() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = head(&mut stream).await;
                let reply = concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Set-Cookie: sid=1; Path=/; Domain=.sw.localhost; HttpOnly\r\n",
                    "Set-Cookie: org=2; Domain=.acme.sw.localhost; Path=/\r\n",
                    "Set-Cookie: exact=3; Domain=int-1.acme.sw.localhost; Path=/\r\n",
                    "Content-Length: 2\r\n",
                    "Connection: close\r\n\r\n",
                    "ok"
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });

    let (proxy, _) = proxy(vec![machine_in_realm("int-1", LOCAL, true, "acme")], false);
    proxy
        .refresh(&files(&[("int-1", Ok(format!("web {port}")))]), false)
        .await;

    let reply = through(proxy.clone(), port, |at| async move {
        let mut stream = TcpStream::connect(at).await.unwrap();
        let req = format!(
            "GET / HTTP/1.1\r\nHost: int-1.acme.sw.localhost:{port}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).await.unwrap();
        out
    })
    .await;

    assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
    let lower = reply.to_ascii_lowercase();
    assert!(
        lower.contains("set-cookie: sid=1; path=/; httponly"),
        "expected broad .sw.localhost domain to be stripped: {reply}"
    );
    assert!(
        lower.contains("set-cookie: org=2; path=/"),
        "expected broad .acme.sw.localhost domain to be stripped: {reply}"
    );
    assert!(
        lower.contains("set-cookie: exact=3; domain=int-1.acme.sw.localhost; path=/"),
        "expected exact machine host domain to be preserved: {reply}"
    );
    assert!(
        !lower.contains("domain=.sw.localhost") && !lower.contains("domain=.acme.sw.localhost"),
        "{reply}"
    );
}

#[tokio::test]
async fn mux_listener_routes_by_service_or_port_and_survives_direct_port_conflict() {
    let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let guest_port = guest_listener.local_addr().unwrap().port();
    guest(guest_listener, "MUX");

    let (proxy, _) = proxy(vec![machine_in_realm("int-7", LOCAL, true, "acme")], false);
    proxy
        .refresh(&files(&[("int-7", Ok(format!("web {guest_port}")))]), false)
        .await;

    let answers = through_mux(proxy, |at| async move {
        let mux_port = at.port();
        [
            get(at, &format!("web--int-7.sw.localhost:{mux_port}")).await,
            get(at, &format!("web--int-7.acme.sw.localhost:{mux_port}")).await,
            get(at, &format!("{guest_port}--int-7.sw.localhost:{mux_port}")).await,
            get(at, &format!("missing--int-7.sw.localhost:{mux_port}")).await,
            get(at, &format!("int-7.sw.localhost:{mux_port}")).await,
            get(at, "evil.example.com").await,
        ]
    })
    .await;

    assert_eq!(answers[0].0, 200, "{}", answers[0].1);
    assert!(
        answers[0].1.starts_with("MUX web--int-7.sw.localhost"),
        "{}",
        answers[0].1
    );
    assert_eq!(answers[1].0, 200, "{}", answers[1].1);
    assert!(
        answers[1].1.starts_with("MUX web--int-7.acme.sw.localhost"),
        "{}",
        answers[1].1
    );
    assert_eq!(answers[2].0, 200, "{}", answers[2].1);
    assert!(
        answers[2]
            .1
            .starts_with(&format!("MUX {guest_port}--int-7.sw.localhost")),
        "{}",
        answers[2].1
    );
    assert_eq!(answers[3].0, 404, "{}", answers[3].1);
    assert!(
        answers[3].1.contains("no service named missing"),
        "{}",
        answers[3].1
    );
    assert_eq!(answers[4].0, 421, "{}", answers[4].1);
    assert_eq!(answers[5].0, 421, "{}", answers[5].1);
}

#[tokio::test]
async fn serving_mux_listener_binds_and_reports_mux_port_even_when_direct_port_conflicts() {
    let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let guest_port = guest_listener.local_addr().unwrap().port();
    guest(guest_listener, "M");
    let mux_port = free_port();

    let (base, _, _) = world(vec![machine("int-mux", LOCAL, true)], true);
    let proxy = Arc::new(base.with_loopback_guests().with_mux_port(Some(mux_port)));
    let status = proxy
        .refresh(
            &files(&[("int-mux", Ok(format!("web {guest_port}")))]),
            false,
        )
        .await;
    assert_eq!(status.mux_port, Some(mux_port));
    assert!(status.mux_conflict.is_none());
    assert!(
        status.conflicts.iter().any(|c| c.port == guest_port),
        "expected direct conflict on {guest_port}: {:?}",
        status.conflicts
    );

    let addr = SocketAddr::new(LOCAL, mux_port);
    let (code, body) = proxy
        .serve_while(
            async move { get(addr, &format!("web--int-mux.sw.localhost:{mux_port}")).await },
        )
        .await;
    assert_eq!(code, 200, "{body}");
    assert!(body.starts_with("M web--int-mux.sw.localhost"), "{body}");
}

/// A mux port another process holds used to read as ready, under the line "no local machine
/// declares a web route", while every mux URL was refused.
#[tokio::test]
async fn a_mux_port_in_use_fails_readiness_and_is_named_in_the_status_line() {
    let holder = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let busy = holder.local_addr().unwrap().port();
    let (base, _, _) = world(Vec::new(), true);
    let proxy = Arc::new(base.with_mux_port(Some(busy)));
    let status = proxy.refresh(&files(&[]), false).await;
    assert!(status.mux_port.is_none() && status.conflicts.is_empty());
    assert!(status.mux_conflict.is_some());

    let line = super::message(&status);
    assert!(line.contains("cannot bind the mux port"), "{line}");
    assert!(!line.contains("no local machine declares"), "{line}");
    let (holds, detail) = super::readiness(&proxy);
    assert!(!holds, "{detail}");
    assert!(detail.contains("mux port"), "{detail}");

    // Freed, the mux port binds at the next read and the step holds again.
    drop(holder);
    let status = proxy.refresh(&files(&[]), false).await;
    assert_eq!(status.mux_port, Some(busy));
    assert!(super::readiness(&proxy).0);
}

#[tokio::test]
async fn route_with_host_localhost_rewrites_host_origin_and_location_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let req = head(&mut stream).await;
        let seen_host = req
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("host:")
                    .map(|v| v.trim().to_owned())
            })
            .unwrap_or_default();
        let seen_origin = req
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("origin:")
                    .map(|v| v.trim().to_owned())
            })
            .unwrap_or_default();
        let seen_xfh = req
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("x-forwarded-host:")
                    .map(|v| v.trim().to_owned())
            })
            .unwrap_or_default();
        let body = format!("host={seen_host} origin={seen_origin} xfh={seen_xfh}");
        let reply = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://localhost:{port}/dashboard?ok=1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(reply.as_bytes()).await;
    });

    let (proxy, _) = proxy(vec![machine("int-vite", LOCAL, true)], false);
    proxy
        .refresh(
            &files(&[("int-vite", Ok(format!("vite {port} host=localhost")))]),
            false,
        )
        .await;

    let reply = through(proxy, port, |at| async move {
        let mut stream = TcpStream::connect(at).await.unwrap();
        let req = format!(
            "GET /login HTTP/1.1\r\nHost: int-vite.sw.localhost:{port}\r\nOrigin: http://int-vite.sw.localhost:{port}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).await.unwrap();
        out
    })
    .await;

    assert!(reply.starts_with("HTTP/1.1 302 Found"), "{reply}");
    assert!(
        reply.to_ascii_lowercase().contains(&format!(
            "location: http://int-vite.sw.localhost:{port}/dashboard?ok=1"
        )),
        "expected localhost redirect to be rewritten back to browser host: {reply}"
    );
    assert!(
        reply.contains(&format!(
            "host=localhost:{port} origin=http://localhost:{port} xfh=int-vite.sw.localhost:{port}"
        )),
        "expected rewritten Host/Origin and preserved X-Forwarded-Host: {reply}"
    );
}

#[tokio::test]
async fn bare_localhost_pin_routes_fences_conflicts_and_invalidates_on_generation_change() {
    let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = guest_listener.local_addr().unwrap().port();
    guest(guest_listener, "PINNED");

    let (base, fake, clock) = world(
        vec![
            machine_with_gen("int-1", LOCAL, true, "res-a:1"),
            machine_with_gen("int-2", LOCAL, true, "res-b:1"),
        ],
        false,
    );
    let proxy = Arc::new(base.with_loopback_guests());
    proxy
        .refresh(
            &files(&[
                ("int-1", Ok(format!("web {port}"))),
                ("int-2", Ok(format!("web {port}"))),
            ]),
            false,
        )
        .await;

    // 1. Unpinned bare localhost:<port> returns 421 Misdirected Request.
    let (status, body) = through(proxy.clone(), port, |at| async move {
        get(at, &format!("localhost:{port}")).await
    })
    .await;
    assert_eq!(status, 421, "{body}");

    // 2. Pinning int-1 routes bare localhost:<port> to int-1 and advertises pinned_localhost in snapshot.
    let pinned = proxy.pin("int-1", port, false).await.unwrap();
    assert_eq!(pinned.pin.machine, "int-1");
    assert_eq!(pinned.pin.machine_generation.as_deref(), Some("res-a:1"));
    let snap = proxy.ingress_snapshot("dmn_local");
    let ep = snap
        .endpoints
        .iter()
        .find(|e| e.machine == "int-1" && e.port == port)
        .expect("int-1 endpoint present");
    assert!(ep.pinned_localhost);
    assert_eq!(ep.key, "dmn_local/local/int-1@res-a:1/web");
    assert!(ep.incarnation.is_none());
    let (status, body) = through(proxy.clone(), port, |at| async move {
        get(at, &format!("localhost:{port}")).await
    })
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.starts_with("PINNED localhost"), "{body}");

    // 3. Pinning int-2 without force refuses with PortPinned.
    let err = proxy.pin("int-2", port, false).await.unwrap_err();
    assert!(matches!(
        err,
        sw_family_ingress::IngressError::PortPinned { port: p, ref holder } if p == port && holder == "int-1"
    ));

    // 4. Recreating int-1 with a new Generation immediately invalidates the bare localhost pin.
    fake.machines.lock().unwrap()[0] = machine_with_gen("int-1", LOCAL, true, "res-a-new:1");
    clock.advance(jiff::SignedDuration::from_secs(5));
    let (status, body) = through(proxy.clone(), port, |at| async move {
        get(at, &format!("localhost:{port}")).await
    })
    .await;
    assert_eq!(status, 404, "{body}");
    assert!(body.contains("stale"), "{body}");

    // 5. Force moving the pin to int-2 succeeds, and unpinning returns localhost:<port> to 421.
    let moved = proxy.pin("int-2", port, true).await.unwrap();
    assert_eq!(moved.pin.machine, "int-2");
    assert_eq!(moved.replaced_machine.as_deref(), Some("int-1"));
    let unpinned = proxy.unpin(port);
    assert!(unpinned.removed);
    let (status, _) = through(proxy, port, |at| async move {
        get(at, &format!("localhost:{port}")).await
    })
    .await;
    assert_eq!(status, 421);
}

#[tokio::test]
async fn cold_cache_pin_fetches_routes_and_survives_proxy_restart_until_generation_changes() {
    let dir = tempfile::tempdir().unwrap();
    let pins_path = dir.path().join("ingress-pins.json");
    let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = guest_listener.local_addr().unwrap().port();
    guest(guest_listener, "DURABLE");

    let (base, fake, clock) = world(
        vec![machine_with_gen("int-cold", LOCAL, true, "res-cold:1")],
        false,
    );
    let reader = files(&[("int-cold", Ok(format!("web {port}")))]);

    // 1. Brand-new proxy with cold cache (no prior refresh): pin_with_reader fetches routes lazily.
    let first = Arc::new(
        base.with_pins_path(pins_path.clone())
            .with_loopback_guests(),
    );
    let pinned = first
        .pin_with_reader(Some(&reader), "int-cold", port, false)
        .await
        .expect("cold-cache pin lazily reads routes");
    assert_eq!(pinned.pin.machine, "int-cold");
    assert!(pins_path.exists(), "pins.json should be persisted on disk");

    // 2. Simulate swd restart: a new WebProxy loads pins.json and still routes bare localhost.
    let restarted = Arc::new(
        WebProxy::new(fake.clone(), clock.clone(), false, BTreeMap::new())
            .with_pins_path(pins_path.clone())
            .with_loopback_guests(),
    );
    restarted.refresh(&reader, false).await;
    let (status, body) = through(restarted.clone(), port, |at| async move {
        get(at, &format!("localhost:{port}")).await
    })
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.starts_with("DURABLE localhost"), "{body}");

    // 3. If the machine was recreated across restart, the restored pin is rejected as stale (404).
    fake.machines.lock().unwrap()[0] = machine_with_gen("int-cold", LOCAL, true, "res-cold:2");
    clock.advance(jiff::SignedDuration::from_secs(5));
    let (status, body) = through(restarted.clone(), port, |at| async move {
        get(at, &format!("localhost:{port}")).await
    })
    .await;
    assert_eq!(status, 404, "{body}");
    assert!(body.contains("stale"), "{body}");

    // 4. Unpinning updates pins.json so a subsequent restart has zero pins.
    assert!(restarted.unpin(port).removed);
    let after_unpin = WebProxy::new(fake, clock, false, BTreeMap::new()).with_pins_path(pins_path);
    assert!(after_unpin.ingress_snapshot("dmn_local").pins.is_empty());
}
