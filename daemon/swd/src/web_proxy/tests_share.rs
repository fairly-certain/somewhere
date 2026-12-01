//! End-to-end tests for Phase 3A ingress sharing: guarded loopback forwarding, dev-introspection
//! path filtering, Generation invalidation, TTL expiry + sweep, and durable persistence across
//! `ShareManager` restarts.

use std::sync::{Arc, Mutex};

use jiff::SignedDuration;
use sw_bundle::ingress_role::{
    IngressExposeRequest, IngressExposure, IngressRevokeRequest, IngressScope,
};
use sw_family_ingress::{IngressError, ShareRequest, ShareScope};
use sw_kernel::EffectFuture;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use super::share::{ShareBackend, ShareManager, is_blocked_dev_path};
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
        "/__vite_ping",
        "/__sw_wake",
        "/actuator/env",
        "//ACTUATOR/health",
        "/swagger-ui/index.html",
        "/debug/pprof/heap",
    ] {
        assert!(is_blocked_dev_path(blocked), "must block {blocked}");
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
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let resp = concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Set-Cookie: sid=abc; Domain=.ts.net; Path=/\r\n",
                    "Content-Length: 7\r\n",
                    "Connection: close\r\n\r\n",
                    "SHAREOK"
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

    // 1. Normal path forwards and strips broad Set-Cookie domain.
    let ok = send_get(addr, "/dashboard").await;
    assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
    assert!(ok.contains("SHAREOK"), "{ok}");
    assert!(!ok.to_ascii_lowercase().contains("domain=.ts.net"), "{ok}");

    // 2. Dev-introspection paths return 403 Forbidden.
    for blocked in ["/.env", "/%2eenv", "/@vite/client", "/actuator/env"] {
        let res = send_get(addr, blocked).await;
        assert!(
            res.starts_with("HTTP/1.1 403 Forbidden"),
            "expected 403 for {blocked}, got {res}"
        );
    }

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
