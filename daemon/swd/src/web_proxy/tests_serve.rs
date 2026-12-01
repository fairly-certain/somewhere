//! Serving, timeouts, port conflicts and upstream-reachability tests for the web proxy.

use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use super::serve;
use super::tests::{
    LOCAL, LOCAL_V6, files, free_port, get, guest, has_v6_loopback, head, machine, opened, proxy,
    through, through_mux, world,
};

#[test]
fn only_a_machines_own_kind_of_address_is_a_guest_address() {
    for ip in ["172.16.0.2", "192.168.64.5", "10.0.0.9", "fd00::2"] {
        assert!(
            super::proxy::guest_address(ip.parse().unwrap(), false),
            "{ip}"
        );
    }
    for ip in [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "ff02::1",
        "169.254.1.1",
        "fe80::1",
        "255.255.255.255",
    ] {
        assert!(
            !super::proxy::guest_address(ip.parse().unwrap(), false),
            "{ip}"
        );
    }
    assert!(super::proxy::guest_address(LOCAL, true));
}

#[tokio::test]
async fn a_provider_reporting_loopback_gets_a_502_not_the_host_itself() {
    let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = guest_listener.local_addr().unwrap().port();
    guest(guest_listener, "A");
    // The production rule: no loopback guests.
    let (proxy, _, _) = world(vec![machine("int-8", LOCAL, true)], false);
    let proxy = Arc::new(proxy);
    proxy
        .refresh(&files(&[("int-8", Ok(format!("web {port}")))]), false)
        .await;
    let (status, body) = through(proxy, port, |at| async move {
        get(at, &format!("int-8.localhost:{port}")).await
    })
    .await;
    assert_eq!(status, 502);
    assert!(body.contains("127.0.0.1"), "{body}");
}

#[tokio::test]
async fn an_absolute_target_is_sent_in_origin_form_and_a_claimed_forward_is_replaced() {
    let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = guest_listener.local_addr().unwrap().port();
    guest(guest_listener, "A");
    let (proxy, _) = proxy(vec![machine("int-1", LOCAL, true)], false);
    proxy
        .refresh(&files(&[("int-1", Ok(format!("web {port}")))]), false)
        .await;
    let reply = through(proxy, port, |at| async move {
        let mut stream = TcpStream::connect(at).await.unwrap();
        let request = format!(
            "GET http://int-1.localhost:{port}/app/?q=1 HTTP/1.1\r\nHost: int-1.localhost:{port}\r\nX-Forwarded-For: 6.6.6.6\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).await.unwrap();
        reply
    })
    .await;
    assert!(
        reply.ends_with(&format!(
            "A int-1.localhost:{port} /app/?q=1 forwarded=127.0.0.1"
        )),
        "{reply}"
    );
}

#[tokio::test]
async fn a_101_to_a_request_that_asked_for_no_upgrade_is_a_502() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
            .await
            .unwrap();
    });
    let (proxy, _) = proxy(vec![machine("int-5", LOCAL, true)], false);
    proxy
        .refresh(&files(&[("int-5", Ok(format!("web {port}")))]), false)
        .await;
    let (status, _) = through(proxy, port, |at| async move {
        get(at, &format!("int-5.localhost:{port}")).await
    })
    .await;
    assert_eq!(status, 502);
}

#[tokio::test(start_paused = true)]
async fn a_hung_listing_gives_way_to_the_last_one_after_five_seconds() {
    let (proxy, fake, clock) = world(vec![machine("int-9", LOCAL, true)], false);
    let proxy = proxy.with_loopback_guests();
    proxy
        .refresh(&files(&[("int-9", Ok("web 30000".into()))]), false)
        .await;
    fake.hang.store(true, Ordering::SeqCst);
    clock.set("2026-11-21T09:00:10Z".parse().unwrap());
    // The listing is stale and the provider hangs: the last listing stands in.
    let target = proxy.resolve("int-9", 30000).await.unwrap();
    assert_eq!(target, SocketAddr::new(LOCAL, 30000));
    // A refresh that cannot list keeps what it knew.
    let status = proxy.refresh(&files(&[]), false).await;
    assert_eq!(status.machines.len(), 1);
    assert_eq!(status.unlisted.len(), 1, "{:?}", status.unlisted);
}

#[tokio::test(start_paused = true)]
async fn a_guest_that_never_accepts_times_out_after_five_seconds() {
    let error = serve::within(
        serve::CONNECT_TIMEOUT,
        "connecting",
        std::future::pending::<std::io::Result<()>>(),
    )
    .await
    .unwrap_err();
    assert_eq!(error.message, "connecting took longer than 5s");
    assert!(
        error.unreachable,
        "a guest that never answers counts as unreachable"
    );
}

#[tokio::test]
async fn a_port_forged_reserves_is_never_bound_for_a_machine() {
    let (proxy, _) = proxy(vec![machine("int-6", LOCAL, true)], true);
    let status = proxy
        .refresh(&files(&[("int-6", Ok("cache 9419".into()))]), false)
        .await;
    assert!(status.ports.is_empty());
    assert_eq!(status.conflicts[0].port, 9419);
    assert!(status.conflicts[0].error.contains("artifact cache"));
}

#[tokio::test]
async fn the_serving_loop_answers_on_127_0_0_1_and_stops_when_the_port_closes() {
    // The proxy must bind the port itself, so this one is free only once its probe is dropped.
    let port = free_port();
    let (proxy, fake) = proxy(vec![machine("int-7", LOCAL, true)], true);
    let declared = files(&[("int-7", Ok(format!("web {port}")))]);
    proxy.refresh(&declared, false).await;
    fake.machines.lock().unwrap()[0] = machine("int-7", LOCAL, false);
    let status = proxy.refresh(&declared, false).await;
    assert_eq!(status.ports, [port]);
    let client = {
        let proxy = proxy.clone();
        let fake = fake.clone();
        async move {
            let mut addresses = vec![SocketAddr::new(LOCAL, port)];
            if has_v6_loopback() {
                addresses.push(SocketAddr::new(LOCAL_V6, port));
            }
            let mut answers = Vec::new();
            for at in &addresses {
                answers.push(get(*at, &format!("int-7.localhost:{port}")).await);
            }
            fake.machines.lock().unwrap().clear();
            assert!(proxy.refresh(&declared, false).await.ports.is_empty());
            let mut closed = true;
            for at in &addresses {
                let mut refused = false;
                for _ in 0..10_000 {
                    if TcpStream::connect(at).await.is_err() {
                        refused = true;
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                closed &= refused;
            }
            (answers, closed)
        }
    };
    let (answers, closed) = proxy.serve_while(client).await;
    for stopped in answers {
        assert_eq!(stopped.0, 503, "{}", stopped.1);
        assert!(stopped.1.contains("sw machine wake int-7"));
    }
    assert!(
        closed,
        "the port still accepts after its machine was deleted"
    );
}

#[tokio::test]
async fn a_port_held_on_ipv6_loopback_is_a_conflict_and_nothing_is_kept() {
    if !has_v6_loopback() {
        return;
    }
    // Held on ::1 only, at a port 127.0.0.1 has free.
    let (holder, port) = loop {
        let holder = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        let port = holder.local_addr().unwrap().port();
        if std::net::TcpListener::bind((LOCAL, port)).is_ok() {
            break (holder, port);
        }
    };
    let (proxy, _) = proxy(vec![machine("int-6", LOCAL, true)], true);
    let mut inbox = proxy.inbox.lock().unwrap().take().unwrap();
    let status = proxy
        .refresh(&files(&[("int-6", Ok(format!("web {port}")))]), false)
        .await;
    assert!(status.ports.is_empty());
    assert_eq!(status.conflicts.len(), 1);
    assert!(
        status.conflicts[0].error.starts_with("[::1]:"),
        "{:?}",
        status.conflicts
    );
    assert!(opened(&mut inbox).is_empty());
    drop(holder);
    // The 127.0.0.1 listener was not kept either.
    assert!(std::net::TcpListener::bind((LOCAL, port)).is_ok());
    let (holds, detail) = super::readiness(&proxy);
    assert!(!holds);
    assert!(detail.contains("[::1]"), "{detail}");
}

#[test]
fn an_unreachable_network_is_told_apart_from_a_refused_port() {
    let of = |code| super::serve::Failure::of(&std::io::Error::from_raw_os_error(code));
    assert!(of(libc::EHOSTUNREACH).unreachable);
    assert!(of(libc::ENETUNREACH).unreachable);
    assert!(!of(libc::ECONNREFUSED).unreachable);
}

#[tokio::test]
async fn the_last_unreachable_guest_is_named_in_the_status_and_readiness_until_one_answers() {
    let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = guest_listener.local_addr().unwrap().port();
    let refused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = refused.local_addr().unwrap().port();
    drop(refused);
    guest(guest_listener, "A");
    let (proxy, _) = proxy(vec![machine("int-2", LOCAL, true)], false);
    proxy
        .refresh(
            &files(&[("int-2", Ok(format!("web {port}\nother {closed_port}\n")))]),
            false,
        )
        .await;

    // A refused port is recorded but is no network warning.
    let (status, _) = through(proxy.clone(), closed_port, |at| async move {
        get(at, &format!("int-2.localhost:{closed_port}")).await
    })
    .await;
    assert_eq!(status, 502);
    let recorded = proxy.status().machines[0].upstream_error.clone().unwrap();
    assert_eq!((recorded.port, recorded.unreachable), (closed_port, false));
    assert!(!super::readiness(&proxy).1.contains("Warning"));

    // An unreachable guest is a warning that names the machine; the step still holds.
    proxy.record_upstream(
        "int-2",
        port,
        Some(("No route to host (os error 113)".into(), true)),
    );
    let (holds, detail) = super::readiness(&proxy);
    assert!(holds);
    assert!(
        detail.contains("Warning: the proxy could not reach int-2 on port"),
        "{detail}"
    );
    if cfg!(target_os = "macos") {
        assert!(detail.contains("Local Network"), "{detail}");
    }

    // A request that reaches the guest clears it.
    let (status, _) = through(proxy.clone(), port, |at| async move {
        get(at, &format!("int-2.localhost:{port}")).await
    })
    .await;
    assert_eq!(status, 200);
    assert!(proxy.status().machines[0].upstream_error.is_none());
    assert!(!super::readiness(&proxy).1.contains("Warning"));
}

#[tokio::test]
async fn a_slow_listing_is_stamped_after_it_finishes_and_coalesces_concurrent_requests() {
    use std::sync::atomic::AtomicUsize;

    use jiff::SignedDuration;
    use sw_compute::ManualClock;
    use sw_kernel::EffectFuture;

    use super::machines::{Listed, Listing, Machines};
    use super::proxy::WebProxy;

    struct SlowMachines {
        clock: Arc<ManualClock>,
        calls: AtomicUsize,
        gate: tokio::sync::Notify,
        started: tokio::sync::Notify,
        advance: SignedDuration,
        machines: Vec<Listed>,
    }

    impl Machines for SlowMachines {
        fn list(&self) -> EffectFuture<'_, Listing> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.started.notify_one();
                self.gate.notified().await;
                // Simulate a listing that took longer than LISTING_TTL (2s).
                self.clock.advance(self.advance);
                Listing {
                    machines: self.machines.clone(),
                    failed: Vec::new(),
                }
            })
        }
    }

    let clock = Arc::new(ManualClock::new("2026-11-27T11:00:00Z".parse().unwrap()));
    let slow = Arc::new(SlowMachines {
        clock: clock.clone(),
        calls: AtomicUsize::new(0),
        gate: tokio::sync::Notify::new(),
        started: tokio::sync::Notify::new(),
        advance: SignedDuration::from_secs(3),
        machines: vec![machine("int-8847", LOCAL, true)],
    });
    let proxy = Arc::new(
        WebProxy::new(
            slow.clone(),
            clock.clone(),
            false,
            std::collections::BTreeMap::new(),
        )
        .with_loopback_guests(),
    );

    // Seed routes via an initial refresh (unblocking the gate once refresh starts listing).
    let gate_task = tokio::spawn({
        let slow = slow.clone();
        async move {
            slow.started.notified().await;
            slow.gate.notify_waiters();
        }
    });
    proxy
        .refresh(&files(&[("int-8847", Ok("fe 30000".into()))]), false)
        .await;
    gate_task.await.unwrap();
    assert_eq!(slow.calls.load(Ordering::SeqCst), 1);

    // Expire the listing cache, then fire 8 concurrent resolves: only one list() may run.
    clock.advance(SignedDuration::from_secs(5));
    let resolves: Vec<_> = (0..8)
        .map(|_| {
            let proxy = proxy.clone();
            tokio::spawn(async move { proxy.resolve("int-8847", 30000).await })
        })
        .collect();
    slow.started.notified().await;
    // Give sibling tasks a turn to queue on the singleflight lock before releasing.
    tokio::task::yield_now().await;
    slow.gate.notify_waiters();
    for handle in resolves {
        assert_eq!(
            handle.await.unwrap().unwrap(),
            SocketAddr::new(LOCAL, 30000)
        );
    }
    assert_eq!(
        slow.calls.load(Ordering::SeqCst),
        2,
        "concurrent resolves must coalesce into one listing call"
    );

    // Immediately resolving again must hit the cache (timestamp recorded AFTER list() returned,
    // not before the 3s slow list elapsed).
    let target = proxy.resolve("int-8847", 30000).await.unwrap();
    assert_eq!(target, SocketAddr::new(LOCAL, 30000));
    assert_eq!(
        slow.calls.load(Ordering::SeqCst),
        2,
        "cache entry must stay fresh for LISTING_TTL after a slow listing completes"
    );
}

#[tokio::test(start_paused = true)]
async fn cold_cache_timeout_burst_coalesces_with_cooldown_and_no_convoy() {
    use std::sync::atomic::AtomicUsize;

    use sw_compute::ManualClock;
    use sw_kernel::EffectFuture;

    use super::machines::{Listing, Machines};
    use super::proxy::{Refusal, WebProxy};

    struct HungMachines {
        calls: AtomicUsize,
    }

    impl Machines for HungMachines {
        fn list(&self) -> EffectFuture<'_, Listing> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                std::future::pending().await
            })
        }
    }

    let clock = Arc::new(ManualClock::new("2026-11-28T01:00:00Z".parse().unwrap()));
    let hung = Arc::new(HungMachines {
        calls: AtomicUsize::new(0),
    });
    let proxy = Arc::new(
        WebProxy::new(
            hung.clone(),
            clock,
            false,
            std::collections::BTreeMap::new(),
        )
        .with_loopback_guests(),
    );

    // 10 concurrent resolves on a cold cache when list() hangs: only 1 list() call runs,
    // and all 10 fail with Unreadable without forming an N x 5s timeout convoy.
    let tasks: Vec<_> = (0..10)
        .map(|_| {
            let proxy = proxy.clone();
            tokio::spawn(async move { proxy.resolve("int-1", 30000).await })
        })
        .collect();
    for t in tasks {
        let res = t.await.unwrap();
        assert!(matches!(res, Err(Refusal::Unreadable(_))), "{res:?}");
    }
    assert_eq!(
        hung.calls.load(Ordering::SeqCst),
        1,
        "10 concurrent cold-cache timeouts must coalesce into 1 list() call via 2s cooldown"
    );
}

#[tokio::test(start_paused = true)]
async fn stale_fallback_preserves_orig_at_and_enforces_60s_max_stale_age() {
    use jiff::SignedDuration;
    use sw_kernel::EffectFuture;

    use super::machines::{Listed, Listing, Machines};
    use super::proxy::{Refusal, WebProxy};

    struct ToggleMachines {
        hang: std::sync::atomic::AtomicBool,
        calls: std::sync::atomic::AtomicUsize,
        machines: Vec<Listed>,
    }

    impl Machines for ToggleMachines {
        fn list(&self) -> EffectFuture<'_, Listing> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.hang.load(Ordering::SeqCst) {
                    std::future::pending().await
                } else {
                    Listing {
                        machines: self.machines.clone(),
                        failed: Vec::new(),
                    }
                }
            })
        }
    }

    let clock = Arc::new(sw_compute::ManualClock::new(
        "2026-11-28T01:00:00Z".parse().unwrap(),
    ));
    let m = Arc::new(ToggleMachines {
        hang: std::sync::atomic::AtomicBool::new(false),
        calls: std::sync::atomic::AtomicUsize::new(0),
        machines: vec![machine("int-60", LOCAL, true)],
    });
    let proxy = Arc::new(
        WebProxy::new(
            m.clone(),
            clock.clone(),
            false,
            std::collections::BTreeMap::new(),
        )
        .with_loopback_guests(),
    );
    proxy
        .refresh(&files(&[("int-60", Ok("web 30000".into()))]), false)
        .await;
    m.hang.store(true, Ordering::SeqCst);

    // At t=30s (within 60s), stale fallback succeeds without resetting orig_at.
    clock.advance(SignedDuration::from_secs(30));
    assert_eq!(
        proxy.resolve("int-60", 30000).await.unwrap(),
        SocketAddr::new(LOCAL, 30000)
    );
    assert_eq!(m.calls.load(Ordering::SeqCst), 2);

    // At t=31s (within 2s retry cooldown), serves stale without calling list() again.
    clock.advance(SignedDuration::from_secs(1));
    assert_eq!(
        proxy.resolve("int-60", 30000).await.unwrap(),
        SocketAddr::new(LOCAL, 30000)
    );
    assert_eq!(m.calls.load(Ordering::SeqCst), 2);

    // At t=65s (> 60s from original t=0 fetch), stale age cap expires and refuses Unreadable.
    clock.advance(SignedDuration::from_secs(34));
    let err = proxy.resolve("int-60", 30000).await.unwrap_err();
    assert!(matches!(err, Refusal::Unreadable(_)), "{err:?}");
}

#[tokio::test(start_paused = true)]
async fn hung_upstream_response_headers_time_out_after_header_timeout() {
    let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = guest_listener.local_addr().unwrap().port();
    // Accept TCP, read request headers, and hang forever without writing response headers.
    tokio::spawn(async move {
        let (mut stream, _) = guest_listener.accept().await.unwrap();
        head(&mut stream).await;
        std::future::pending::<()>().await;
    });
    let (proxy, _) = proxy(vec![machine("int-hang", LOCAL, true)], false);
    proxy
        .refresh(&files(&[("int-hang", Ok(format!("web {port}")))]), false)
        .await;
    let (status, body) = through(proxy, port, |at| async move {
        get(at, &format!("int-hang.localhost:{port}")).await
    })
    .await;
    assert_eq!(status, 502, "{body}");
    assert!(
        body.contains("reading response headers took longer than 30s"),
        "{body}"
    );
}

#[tokio::test]
async fn slow_refresh_does_not_overwrite_newer_listed_cache_entry() {
    use std::sync::Mutex;

    use jiff::SignedDuration;
    use sw_compute::ManualClock;
    use sw_kernel::EffectFuture;

    use super::machines::{Listed, Listing, Machines, ReadRoutes};
    use super::proxy::WebProxy;

    struct ScriptedMachines {
        state: Mutex<Vec<Listed>>,
    }

    impl Machines for ScriptedMachines {
        fn list(&self) -> EffectFuture<'_, Listing> {
            let machines = self.state.lock().unwrap().clone();
            Box::pin(async move {
                Listing {
                    machines,
                    failed: Vec::new(),
                }
            })
        }
    }

    struct SlowReader {
        started: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    impl ReadRoutes for SlowReader {
        fn read<'a>(&'a self, _machine: &'a Listed) -> EffectFuture<'a, Result<Vec<u8>, String>> {
            Box::pin(async move {
                self.started.notify_one();
                self.release.notified().await;
                Ok(b"web 30000\n".to_vec())
            })
        }
    }

    let clock = Arc::new(ManualClock::new("2026-11-28T01:00:00Z".parse().unwrap()));
    let scripted = Arc::new(ScriptedMachines {
        state: Mutex::new(vec![machine("int-race", LOCAL, true)]),
    });
    let proxy = Arc::new(
        WebProxy::new(
            scripted.clone(),
            clock.clone(),
            false,
            std::collections::BTreeMap::new(),
        )
        .with_loopback_guests(),
    );
    let reader = Arc::new(SlowReader {
        started: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });

    // Start refresh at t=0 (fetches running machine, then blocks inside route read).
    let refresh_task = tokio::spawn({
        let proxy = proxy.clone();
        let reader = reader.clone();
        async move { proxy.refresh(reader.as_ref(), true).await }
    });
    reader.started.notified().await;

    // While refresh is reading routes, machine stops at t=10s and a request triggers listed().
    *scripted.state.lock().unwrap() = vec![machine("int-race", LOCAL, false)];
    clock.advance(SignedDuration::from_secs(10));
    let during = proxy.resolve("int-race", 30000).await;
    assert!(
        matches!(during, Err(super::proxy::Refusal::Unavailable(_))),
        "{during:?}"
    );

    // Release slow refresh: its older t=0 listing must NOT overwrite the newer t=10s listing!
    reader.release.notify_one();
    let _ = refresh_task.await.unwrap();
    let after = proxy.resolve("int-race", 30000).await;
    assert!(
        matches!(after, Err(super::proxy::Refusal::Unavailable(_))),
        "older refresh overwrote newer listed() snapshot: {after:?}"
    );
}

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

    let (proxy, _) = proxy(vec![machine("int-1", LOCAL, true)], false);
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

    let (proxy, _) = proxy(vec![machine("int-7", LOCAL, true)], false);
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
    // Hold a port to simulate a conflicting host process; guest listens on another port.
    let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let guest_port = guest_listener.local_addr().unwrap().port();
    guest(guest_listener, "M");
    let mux_port = free_port();

    let (base, _, _) = world(vec![machine("int-mux", LOCAL, true)], true);
    let proxy = Arc::new(base.with_loopback_guests().with_mux_port(Some(mux_port)));
    // Refresh binds the mux port; guest_port is already held by guest_listener on 127.0.0.1,
    // so direct binding conflicts while mux succeeds!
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
