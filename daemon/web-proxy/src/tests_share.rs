//! End-to-end tests for Phase 3A ingress sharing: guarded loopback forwarding, dev-introspection
//! path filtering, Generation invalidation, TTL expiry + sweep, and durable persistence across
//! `ShareManager` restarts.

use std::sync::{Arc, Mutex};

use jiff::SignedDuration;
use sw_bundle::ingress_role::{
    IngressExposeRequest, IngressExposure, IngressRevokeRequest, IngressScope,
};
use sw_ingress_types::{IngressError, ShareRequest, ShareScope};
use sw_kernel_types::EffectFuture;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use super::share::{ShareBackend, ShareManager};
use super::share_proxy::{
    is_blocked_dev_path, is_blocked_dev_path_for_scope, is_service_worker_script_request,
    strip_edge_auth,
};
use super::tests::{LOCAL, files, machine_with_gen, world};

#[derive(Default)]
struct RecordingShareBackend {
    exposed: Mutex<Vec<IngressExposeRequest>>,
    revoked: Mutex<Vec<IngressRevokeRequest>>,
}

impl ShareBackend for RecordingShareBackend {
    fn expose<'a>(
        &'a self,
        provider: &'a str,
        attempt_key: &'a str,
        request: &'a IngressExposeRequest,
    ) -> EffectFuture<'a, Result<IngressExposure, IngressError>> {
        self.exposed.lock().unwrap().push(request.clone());
        let exposure = IngressExposure {
            share_id: request.share_id.clone(),
            owner_attempt: attempt_key.to_owned(),
            kind: provider.to_owned(),
            url: "https://node.tailnet.ts.net:8443/".into(),
            https_port: Some(8443),
            scope: IngressScope::Tailnet,
            detail: None,
        };
        Box::pin(async move { Ok(exposure) })
    }

    fn revoke<'a>(
        &'a self,
        _provider: &'a str,
        _attempt_key: &'a str,
        request: &'a IngressRevokeRequest,
    ) -> EffectFuture<'a, Result<(), IngressError>> {
        self.revoked.lock().unwrap().push(request.clone());
        Box::pin(async { Ok(()) })
    }
}

async fn send_get(addr: std::net::SocketAddr, path: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: node.tailnet.ts.net:8443\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

#[test]
fn dev_introspection_path_filter_blocks_encoded_and_raw_dev_paths() {
    for blocked in [
        "/.env",
        "/.env.local",
        "/%2eenv",
        "/.git/config",
        "/%2egit/HEAD",
        "/@vite/client",
        "/@fs/etc/passwd",
        "/__open-in-editor?file=foo",
        "/__vite_ping",
        "/__sw_wake",
        "/__sw_grant",
        "/__sw_oidc/jwks.json",
        "/actuator/env",
        "//ACTUATOR/health",
        "/swagger-ui/index.html",
        "/debug/pprof/heap",
    ] {
        assert!(
            is_blocked_dev_path(blocked),
            "must block {blocked} on public"
        );
    }
    // Tailnet shares allow Vite browser runtime shims while still blocking sensitive paths.
    for tailnet_allowed in [
        "/@vite/client",
        "/@react-refresh",
        "/@id/dep",
        "/__vite_ping",
    ] {
        assert!(
            !is_blocked_dev_path_for_scope(tailnet_allowed, ShareScope::Tailnet),
            "tailnet share must allow Vite runtime shim {tailnet_allowed}"
        );
        assert!(
            is_blocked_dev_path_for_scope(tailnet_allowed, ShareScope::Public),
            "public share must block {tailnet_allowed}"
        );
    }
    for always_blocked in [
        "/.env",
        "/%2eenv",
        "/%2e%2e/.env",
        "/app/../.env",
        "/a/b/../../.env",
        "/.git/config",
        "/@fs/etc/passwd",
        "/__sw_oidc/jwks.json",
        "/actuator/env",
    ] {
        assert!(
            is_blocked_dev_path_for_scope(always_blocked, ShareScope::Tailnet),
            "tailnet share must still block {always_blocked}"
        );
    }
    for allowed in ["/", "/api/v1/users", "/assets/app.js", "/env-status"] {
        assert!(!is_blocked_dev_path(allowed), "must allow {allowed}");
    }
}

#[tokio::test]
async fn share_guards_dev_paths_generation_and_ttl_and_persists_across_restart() {
    let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let guest_port = guest_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = guest_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let body = format!("SHAREOK\n{req_text}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc; Domain=.ts.net; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let (base, fake, clock) = world(
        vec![machine_with_gen("int-1", LOCAL, true, "res-int-1:1")],
        false,
    );
    let proxy = Arc::new(base.with_loopback_guests());
    proxy
        .refresh(
            &files(&[("int-1", Ok(format!("frontend {guest_port}")))]),
            false,
        )
        .await;

    let dir = tempfile::tempdir().unwrap();
    let shares_path = dir.path().join("ingress-shares.json");
    let backend = Arc::new(RecordingShareBackend::default());
    let manager = ShareManager::new(
        proxy.clone(),
        clock.clone(),
        backend.clone(),
        shares_path.clone(),
        "dmn_local".into(),
    );

    let outcome = manager
        .share(
            None,
            ShareRequest {
                attempt_key: "op_1:0".into(),
                machine: "int-1".into(),
                service: Some("frontend".into()),
                port: None,
                provider: "tailscale-serve".into(),
                scope: ShareScope::Tailnet,
                ttl_seconds: 600,
                block_dev_paths: true,
            },
        )
        .await
        .unwrap();
    let share_id = outcome.share.share_id.clone();
    assert_eq!(outcome.share.url, "https://node.tailnet.ts.net:8443/");
    assert!(shares_path.exists());
    let addr = manager.local_addr(&share_id).expect("guarded addr");

    // 1. Normal path forwards, rewrites upstream Host to localhost:<guest_port> for Vite/Next
    //    allowedHosts compatibility, preserves X-Forwarded-Host, and strips broad Set-Cookie domain.
    let ok = send_get(addr, "/dashboard").await;
    assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
    assert!(ok.contains("SHAREOK"), "{ok}");
    assert!(
        ok.to_ascii_lowercase()
            .contains(&format!("host: localhost:{guest_port}")),
        "external share must rewrite Host to localhost:{guest_port}, got:\n{ok}"
    );
    assert!(
        ok.to_ascii_lowercase()
            .contains("x-forwarded-host: node.tailnet.ts.net:8443"),
        "external share must preserve X-Forwarded-Host, got:\n{ok}"
    );
    assert!(!ok.to_ascii_lowercase().contains("domain=.ts.net"), "{ok}");

    // 2. Sensitive/dev-introspection paths return 403 Forbidden, while Vite runtime shims pass on
    //    tailnet shares and spoofed X-Somewhere-* headers are unconditionally stripped.
    for blocked in [
        "/.env",
        "/%2eenv",
        "/@fs/etc/passwd",
        "/__sw_oidc/jwks.json",
        "/actuator/env",
    ] {
        let res = send_get(addr, blocked).await;
        assert!(
            res.starts_with("HTTP/1.1 403 Forbidden"),
            "expected 403 for {blocked}, got {res}"
        );
    }
    let vite_ok = send_get(addr, "/@vite/client").await;
    assert!(
        vite_ok.starts_with("HTTP/1.1 200 OK"),
        "tailnet share must permit /@vite/client, got {vite_ok}"
    );
    let mut spoof_stream = TcpStream::connect(addr).await.unwrap();
    spoof_stream
        .write_all(
            b"GET /dashboard HTTP/1.1\r\nHost: node.tailnet.ts.net:8443\r\nX-Somewhere-Persona: admin\r\nX-Somewhere-JWT: forged.jwt.sig\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut spoof_resp = String::new();
    spoof_stream.read_to_string(&mut spoof_resp).await.unwrap();
    assert!(spoof_resp.starts_with("HTTP/1.1 200 OK"), "{spoof_resp}");
    assert!(
        !spoof_resp
            .to_ascii_lowercase()
            .contains("x-somewhere-persona"),
        "share listener must strip spoofed X-Somewhere-Persona:\n{spoof_resp}"
    );
    assert!(
        !spoof_resp.contains("forged.jwt.sig"),
        "share listener must strip spoofed X-Somewhere-JWT:\n{spoof_resp}"
    );

    // 3. Recreating the VM with a new Generation immediately returns 410 Gone.
    *fake.machines.lock().unwrap() = vec![machine_with_gen("int-1", LOCAL, true, "res-int-1:2")];
    clock.advance(SignedDuration::from_secs(10));
    let stale_resp = send_get(addr, "/dashboard").await;
    assert!(stale_resp.starts_with("HTTP/1.1 410 Gone"), "{stale_resp}");

    // 4. Reloading ShareManager from disk after restart still sees the persisted share and sweeps it!
    let reloaded = ShareManager::new(
        proxy.clone(),
        clock.clone(),
        backend.clone(),
        shares_path.clone(),
        "dmn_local".into(),
    );
    clock.advance(SignedDuration::from_secs(700));
    let swept = reloaded.sweep_expired().await;
    assert_eq!(swept.revoked_ids, vec![share_id]);
    assert!(swept.rows.is_empty());
    assert_eq!(backend.revoked.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn share_recovers_live_listener_across_swd_restart_without_zombie_502() {
    let dir = tempfile::tempdir().unwrap();
    let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let guest_port = guest_listener.local_addr().unwrap().port();
    let _guest = tokio::spawn(async move {
        while let Ok((mut s, _)) = guest_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nRECOVERED",
                )
                .await;
        }
    });

    let (base, _fake, clock) = world(
        vec![machine_with_gen("int-r", LOCAL, true, "res-r:1")],
        false,
    );
    let proxy = Arc::new(base.with_loopback_guests());
    let reader = files(&[("int-r", Ok(format!("frontend {guest_port}")))]);
    let _ = proxy.refresh(&reader, true).await;

    let backend = Arc::new(RecordingShareBackend::default());
    let shares_path = dir.path().join("ingress-shares.json");
    let first = ShareManager::new(
        proxy.clone(),
        clock.clone(),
        backend.clone(),
        shares_path.clone(),
        "dmn_local".into(),
    );
    let outcome = first
        .share(
            Some(&reader),
            ShareRequest {
                attempt_key: "op_r1:0".into(),
                machine: "int-r".into(),
                service: Some("frontend".into()),
                port: None,
                provider: "tailscale-serve".into(),
                scope: ShareScope::Tailnet,
                ttl_seconds: 600,
                block_dev_paths: true,
            },
        )
        .await
        .unwrap();
    let share_id = outcome.share.share_id.clone();
    let original_addr = first.local_addr(&share_id).expect("original addr");
    // Simulate swd restart with a COLD WebProxy (no refresh() yet!): eager startup recovery
    // MUST immediately re-bind the original loopback port without falsely revoking the share.
    drop(first);
    // Dropping ShareManager aborts the listener task asynchronously; wait until the OS socket
    // is actually released before cold boot tries to re-bind `original_addr`.
    let mut released = false;
    for attempt in 0..200 {
        if let Ok(probe) = TcpListener::bind(original_addr).await {
            drop(probe);
            released = true;
            break;
        }
        if attempt < 20 {
            tokio::task::yield_now().await;
        } else {
            let _ = tokio::task::spawn_blocking(|| {
                let mu = std::sync::Mutex::new(());
                let cv = std::sync::Condvar::new();
                let g = mu.lock().unwrap();
                let _ = cv.wait_timeout(g, std::time::Duration::from_millis(5));
            })
            .await;
        }
    }
    assert!(
        released,
        "previous share listener did not release {original_addr}"
    );

    let (cold_base, _cold_fake, cold_clock) = world(
        vec![machine_with_gen("int-r", LOCAL, true, "res-r:1")],
        true,
    );
    let cold_proxy = Arc::new(cold_base.with_loopback_guests());
    let restarted = Arc::new(ShareManager::new(
        cold_proxy.clone(),
        cold_clock,
        backend.clone(),
        shares_path.clone(),
        "dmn_local".into(),
    ));
    cold_proxy.set_shares(restarted.clone());
    assert!(restarted.local_addr(&share_id).is_none());
    cold_proxy.recover_shares_on_start().await;
    let recovered_addr = restarted
        .local_addr(&share_id)
        .expect("rebound guarded listener immediately on cold boot");
    assert_eq!(recovered_addr, original_addr);
    let resp = send_get(recovered_addr, "/hello").await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(resp.contains("RECOVERED"), "{resp}");
}

#[tokio::test]
async fn share_forwards_websocket_upgrade_through_guarded_listener() {
    let dir = tempfile::tempdir().unwrap();
    let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let guest_port = guest_listener.local_addr().unwrap().port();
    let _guest = tokio::spawn(async move {
        if let Ok((mut s, _)) = guest_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                )
                .await;
            let mut frame = [0u8; 4];
            if s.read_exact(&mut frame).await.is_ok() && &frame == b"ping" {
                let _ = s.write_all(b"pong").await;
            }
        }
    });

    let (base, _fake, clock) = world(
        vec![machine_with_gen("int-ws", LOCAL, true, "res-ws:1")],
        false,
    );
    let proxy = Arc::new(base.with_loopback_guests());
    let reader = files(&[("int-ws", Ok(format!("frontend {guest_port}")))]);
    let _ = proxy.refresh(&reader, true).await;

    let backend = Arc::new(RecordingShareBackend::default());
    let mgr = ShareManager::new(
        proxy.clone(),
        clock.clone(),
        backend,
        dir.path().join("ingress-shares.json"),
        "dmn_local".into(),
    );
    let outcome = mgr
        .share(
            Some(&reader),
            ShareRequest {
                attempt_key: "op_ws:0".into(),
                machine: "int-ws".into(),
                service: Some("frontend".into()),
                port: None,
                provider: "tailscale-serve".into(),
                scope: ShareScope::Tailnet,
                ttl_seconds: 600,
                block_dev_paths: true,
            },
        )
        .await
        .unwrap();
    let addr = mgr.local_addr(&outcome.share.share_id).unwrap();

    let mut client = TcpStream::connect(addr).await.unwrap();
    client
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: node.tailnet.ts.net:8443\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        )
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    let head_str = String::from_utf8_lossy(&head);
    assert!(head_str.starts_with("HTTP/1.1 101"), "{head_str}");
    client.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong");
}

#[test]
fn edge_auth_stripping_and_service_worker_detection() {
    use hyper::header::{HeaderMap, HeaderValue};

    let mut headers = HeaderMap::new();
    headers.insert("cf-access-jwt-assertion", HeaderValue::from_static("jwt.1"));
    headers.insert(
        "cf-access-authenticated-user-email",
        HeaderValue::from_static("ada@example.com"),
    );
    headers.insert("tailscale-user-login", HeaderValue::from_static("ada@ts"));
    headers.insert("tailscale-user-name", HeaderValue::from_static("Ada"));
    headers.insert("tailscale-caps", HeaderValue::from_static("{}"));
    headers.insert("x-app-header", HeaderValue::from_static("keep"));
    headers.append(
        hyper::header::COOKIE,
        HeaderValue::from_bytes(
            b"app=1; CF_Authorization=edge.tok; CF_AppSession=sess; __sw_grant=sws_1; bin=\xc3\xa9",
        )
        .unwrap(),
    );
    headers.append(
        hyper::header::COOKIE,
        HeaderValue::from_static("CF_Authorization=only_edge"),
    );

    strip_edge_auth(&mut headers);

    assert!(!headers.contains_key("cf-access-jwt-assertion"));
    assert!(!headers.contains_key("cf-access-authenticated-user-email"));
    assert!(!headers.contains_key("tailscale-user-login"));
    assert!(!headers.contains_key("tailscale-user-name"));
    assert!(!headers.contains_key("tailscale-caps"));
    assert_eq!(headers.get("x-app-header").unwrap(), "keep");
    let cookies: Vec<&[u8]> = headers
        .get_all(hyper::header::COOKIE)
        .iter()
        .map(HeaderValue::as_bytes)
        .collect();
    assert_eq!(cookies, vec![b"app=1; bin=\xc3\xa9".as_slice()]);

    let mut sw = HeaderMap::new();
    sw.insert("service-worker", HeaderValue::from_static("script"));
    assert!(is_service_worker_script_request(&sw));

    let mut fetch_dest = HeaderMap::new();
    fetch_dest.insert("sec-fetch-dest", HeaderValue::from_static("ServiceWorker"));
    assert!(is_service_worker_script_request(&fetch_dest));

    let mut normal = HeaderMap::new();
    normal.insert("sec-fetch-dest", HeaderValue::from_static("script"));
    assert!(!is_service_worker_script_request(&normal));
}

#[tokio::test]
async fn share_strips_edge_auth_and_blocks_service_worker_scripts() {
    let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let guest_port = guest_listener.local_addr().unwrap().port();
    let hits = Arc::new(Mutex::new(0usize));
    let guest_hits = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = guest_listener.accept().await {
            let guest_hits = guest_hits.clone();
            tokio::spawn(async move {
                *guest_hits.lock().unwrap() += 1;
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let body = String::from_utf8_lossy(&buf[..n]).into_owned();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let (base, _fake, clock) = world(
        vec![machine_with_gen("int-edge", LOCAL, true, "res-int-edge:1")],
        false,
    );
    let proxy = Arc::new(base.with_loopback_guests());
    let reader = files(&[("int-edge", Ok(format!("frontend {guest_port}")))]);
    proxy.refresh(&reader, false).await;

    let dir = tempfile::tempdir().unwrap();
    let mgr = ShareManager::new(
        proxy.clone(),
        clock.clone(),
        Arc::new(RecordingShareBackend::default()),
        dir.path().join("ingress-shares.json"),
        "dmn_local".into(),
    );
    let outcome = mgr
        .share(
            Some(&reader),
            ShareRequest {
                attempt_key: "op_edge:0".into(),
                machine: "int-edge".into(),
                service: Some("frontend".into()),
                port: None,
                provider: "tailscale-serve".into(),
                scope: ShareScope::Tailnet,
                ttl_seconds: 600,
                block_dev_paths: true,
            },
        )
        .await
        .unwrap();
    let addr = mgr.local_addr(&outcome.share.share_id).unwrap();

    // 1. Edge-auth headers and cookies are stripped while app cookies survive.
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(
        b"GET /app HTTP/1.1\r\n\
          Host: node.tailnet.ts.net:8443\r\n\
          Cf-Access-Jwt-Assertion: cf.secret.jwt\r\n\
          Tailscale-User-Login: ada@example.ts.net\r\n\
          Cookie: app_sid=keepme; CF_Authorization=cf.cookie.jwt; __sw_grant=sws_secret\r\n\
          Connection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(resp.contains("app_sid=keepme"), "{resp}");
    for forbidden in [
        "cf.secret.jwt",
        "cf-access-jwt-assertion",
        "ada@example.ts.net",
        "tailscale-user-login",
        "cf.cookie.jwt",
        "CF_Authorization",
        "sws_secret",
        "__sw_grant",
    ] {
        assert!(
            !resp
                .to_ascii_lowercase()
                .contains(&forbidden.to_ascii_lowercase()),
            "guest must never observe {forbidden}:\n{resp}"
        );
    }
    assert_eq!(*hits.lock().unwrap(), 1);

    // 2. Service worker script fetches are refused with 403 and never reach the guest.
    for req in [
        b"GET /sw.js HTTP/1.1\r\nHost: node.tailnet.ts.net:8443\r\nService-Worker: script\r\nConnection: close\r\n\r\n".as_slice(),
        b"GET /worker.js HTTP/1.1\r\nHost: node.tailnet.ts.net:8443\r\nSec-Fetch-Dest: serviceworker\r\nConnection: close\r\n\r\n".as_slice(),
    ] {
        let mut sw_stream = TcpStream::connect(addr).await.unwrap();
        sw_stream.write_all(req).await.unwrap();
        let mut sw_resp = String::new();
        sw_stream.read_to_string(&mut sw_resp).await.unwrap();
        assert!(
            sw_resp.starts_with("HTTP/1.1 403 Forbidden"),
            "expected 403 for service worker fetch, got:\n{sw_resp}"
        );
    }
    assert_eq!(
        *hits.lock().unwrap(),
        1,
        "blocked service worker fetches must not reach guest"
    );
}
