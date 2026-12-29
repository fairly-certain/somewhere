//! End-to-end tests for Phase 2 Slice 2 directed both-end-fenced service bindings, redacted
//! in-memory `--tap` rings, `pin` vs `follow` restart semantics, and epistemic witnesses.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use sw_family_ingress::{
    AttachRequest, BindRequest, BindingMode, BindingStatus, EpistemicStatus, HostRewrite,
    IngressRuntime, WitnessRequest,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use super::binding::BindingManager;
use super::ingress_runtime::WebProxyIngress;
use super::observed::ObservedStore;
use super::tests::world;

pub(super) struct ServerHandle {
    pub(super) addr: SocketAddr,
    pub(super) hits: Arc<AtomicUsize>,
    pub(super) headers: Arc<std::sync::Mutex<Vec<String>>>,
    stop: Option<oneshot::Sender<()>>,
    tasks: JoinSet<()>,
}

impl ServerHandle {
    pub(super) async fn start(addr: SocketAddr, revision: &'static str, echo_nonce: bool) -> Self {
        Self::start_with(addr, revision, echo_nonce, 200, None).await
    }

    pub(super) async fn start_with(
        addr: SocketAddr,
        revision: &'static str,
        echo_nonce: bool,
        status_code: u16,
        fixture: Option<&'static str>,
    ) -> Self {
        let listener = TcpListener::bind(addr).await.unwrap();
        let bound = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let headers = Arc::new(std::sync::Mutex::new(Vec::new()));
        let hits_bg = hits.clone();
        let headers_bg = headers.clone();
        let (stop_tx, mut stop_rx) = oneshot::channel();
        let mut tasks = JoinSet::new();
        let reason = match status_code {
            200 => "OK",
            500 => "Internal Server Error",
            _ => "Status",
        };
        tasks.spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => {
                        drop(listener);
                        return;
                    }
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else { return };
                        hits_bg.fetch_add(1, Ordering::SeqCst);
                        let mut buf = vec![0u8; 4096];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                        headers_bg.lock().unwrap().push(raw.clone());
                        let mut witness_nonce = None;
                        for line in raw.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("x-somewhere-witness-nonce")
                            {
                                witness_nonce = Some(v.trim().to_owned());
                            }
                        }
                        let mut extra = String::new();
                        if echo_nonce && let Some(ref wn) = witness_nonce {
                            extra.push_str(&format!("X-Somewhere-Nonce: {wn}\r\n"));
                        }
                        if let Some(fx) = fixture {
                            extra.push_str(&format!("X-Somewhere-Fixture: {fx}\r\n"));
                        }
                        let body = format!("{{\"revision\":\"{revision}\"}}");
                        let resp = format!(
                            "HTTP/1.1 {status_code} {reason}\r\nContent-Type: application/json\r\nX-Somewhere-Revision: {revision}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                }
            }
        });
        Self {
            addr: bound,
            hits,
            headers,
            stop: Some(stop_tx),
            tasks,
        }
    }

    pub(super) async fn shutdown(mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        while self.tasks.join_next().await.is_some() {}
    }
}

pub(super) async fn raw_get(addr: SocketAddr, path: &str, extra_headers: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{extra_headers}Connection: close\r\n\r\n",
        addr.port()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    stream.read_to_string(&mut out).await.unwrap();
    let status = out
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, out)
}

fn header_value(raw_request: &str, name: &str) -> Option<String> {
    raw_request.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_owned())
    })
}

#[tokio::test]
async fn three_to_one_fan_in_and_tap_redaction() {
    let backend = ServerHandle::start(SocketAddr::from(([127, 0, 0, 1], 0)), "rev-1", true).await;
    let dir = tempfile::tempdir().unwrap();
    let bindings_path = dir.path().join("ingress-bindings.json");
    let observed = Arc::new(ObservedStore::new(None));
    let (base, _fake, clock) = world(Vec::new(), false);
    base.set_observed(observed.clone());
    let proxy = Arc::new(base);
    let mgr = Arc::new(BindingManager::new(
        proxy.clone(),
        clock,
        bindings_path.clone(),
        "dmn_local".into(),
    ));
    proxy.set_bindings(mgr.clone());
    let runtime = WebProxyIngress::new(proxy, "dmn_local".into())
        .with_observed(observed)
        .with_bindings(mgr.clone());

    runtime
        .attach(AttachRequest {
            machine: "api-host".into(),
            service: "api".into(),
            port: backend.addr.port(),
            host_rewrite: HostRewrite::Preserve,
            incarnation: Some("inc-v1".into()),
            realm: None,
        })
        .await
        .unwrap();

    let mut bound = Vec::new();
    for (i, scope) in ["fe-master", "fe-9758", "fe-grid"].iter().enumerate() {
        let out = runtime
            .bind(BindRequest {
                attempt_key: format!("fanin:{i}"),
                machine: "api-host".into(),
                service: "api".into(),
                consumer_scope: (*scope).into(),
                consumer_generation: None,
                mode: BindingMode::Follow,
                port: None,
                listen_port: Some(0),
                ttl_seconds: 3600,
                tap: i == 0,
                fixture_ref: Some("fx-fanin".into()),
                wiretap_session_id: None,
            })
            .await
            .unwrap();
        bound.push(out.binding);
    }

    let snap = runtime.observe_bindings().await.unwrap();
    assert_eq!(snap.rows.len(), 3);
    for row in &snap.rows {
        assert!(
            row.shared_target,
            "expected shared_target=true for {}",
            row.consumer_scope
        );
        assert_eq!(row.consumer_count, 3);
    }

    for (i, b) in bound.iter().enumerate() {
        let addr = SocketAddr::from(([127, 0, 0, 1], b.listen_port));
        let (path, hdrs) = if i == 0 {
            (
                "/orders?secret=topsecret&page=2",
                "Cookie: sid=bad\r\nAuthorization: Bearer bad\r\n",
            )
        } else {
            ("/health", "")
        };
        let (status, _) = raw_get(addr, path, hdrs).await;
        assert_eq!(status, 200);
    }

    let seen = backend.headers.lock().unwrap().clone();
    assert_eq!(seen.len(), 3);
    let seen_bindings: Vec<_> = seen
        .iter()
        .filter_map(|r| header_value(r, "x-somewhere-binding"))
        .collect();
    let seen_consumers: Vec<_> = seen
        .iter()
        .filter_map(|r| header_value(r, "x-somewhere-consumer"))
        .collect();
    assert_eq!(seen_bindings.len(), 3);
    assert_eq!(seen_consumers, vec!["fe-master", "fe-9758", "fe-grid"]);
    assert_ne!(seen_bindings[0], seen_bindings[1]);
    assert_ne!(seen_bindings[1], seen_bindings[2]);

    let w = runtime
        .witness(WitnessRequest {
            binding_id: Some(bound[0].binding_id.clone()),
            machine: None,
            service: None,
            probe_path: Some("/health".into()),
            probe: true,
            expected_revision: Some("rev-1".into()),
            fixture_ref: None,
            wiretap_session_id: None,
        })
        .await
        .unwrap();
    assert!(w.shared_target);
    assert_eq!(w.consumer_count, 3);
    assert_eq!(w.tap_recent.len(), 2);
    let first_tap = &w.tap_recent[0];
    assert_eq!(first_tap.method, "GET");
    assert_eq!(first_tap.path, "/orders");
    assert_eq!(first_tap.query_keys, vec!["page", "secret"]);
    let tap_json = serde_json::to_string(&w.tap_recent).unwrap();
    for secret in ["topsecret", "sid=bad", "Bearer bad"] {
        assert!(!tap_json.contains(secret), "tap leaked secret {secret}");
    }

    let disk = std::fs::read_to_string(&bindings_path).unwrap();
    for forbidden in ["topsecret", "sid=bad", "Bearer bad", "/orders"] {
        assert!(!disk.contains(forbidden), "disk leaked {forbidden}");
    }

    backend.shutdown().await;
}

#[tokio::test]
async fn pin_fails_closed_while_follow_transitions_across_backend_restart() {
    let v1 = ServerHandle::start(SocketAddr::from(([127, 0, 0, 1], 0)), "rev-v1", true).await;
    let shared_port = v1.addr.port();
    let dir = tempfile::tempdir().unwrap();
    let observed = Arc::new(ObservedStore::new(None));
    let (base, _fake, clock) = world(Vec::new(), false);
    base.set_observed(observed.clone());
    let proxy = Arc::new(base);
    let mgr = Arc::new(BindingManager::new(
        proxy.clone(),
        clock,
        dir.path().join("ingress-bindings.json"),
        "dmn_local".into(),
    ));
    proxy.set_bindings(mgr.clone());
    let runtime = WebProxyIngress::new(proxy, "dmn_local".into())
        .with_observed(observed)
        .with_bindings(mgr);

    runtime
        .attach(AttachRequest {
            machine: "svc-restart".into(),
            service: "api".into(),
            port: shared_port,
            host_rewrite: HostRewrite::Preserve,
            incarnation: Some("inc-v1".into()),
            realm: None,
        })
        .await
        .unwrap();

    let pinned = runtime
        .bind(BindRequest {
            attempt_key: "restart:pin".into(),
            machine: "svc-restart".into(),
            service: "api".into(),
            consumer_scope: "pin-consumer".into(),
            consumer_generation: None,
            mode: BindingMode::Pin,
            port: None,
            listen_port: Some(0),
            ttl_seconds: 3600,
            tap: false,
            fixture_ref: None,
            wiretap_session_id: None,
        })
        .await
        .unwrap()
        .binding;
    let followed = runtime
        .bind(BindRequest {
            attempt_key: "restart:follow".into(),
            machine: "svc-restart".into(),
            service: "api".into(),
            consumer_scope: "follow-consumer".into(),
            consumer_generation: None,
            mode: BindingMode::Follow,
            port: None,
            listen_port: Some(0),
            ttl_seconds: 3600,
            tap: false,
            fixture_ref: None,
            wiretap_session_id: None,
        })
        .await
        .unwrap()
        .binding;

    let pin_addr = SocketAddr::from(([127, 0, 0, 1], pinned.listen_port));
    let follow_addr = SocketAddr::from(([127, 0, 0, 1], followed.listen_port));
    assert_eq!(raw_get(pin_addr, "/", "").await.0, 200);
    assert_eq!(raw_get(follow_addr, "/", "").await.0, 200);

    // Swap v1 -> v2 on the exact same port with a new incarnation.
    v1.shutdown().await;
    let v2 = ServerHandle::start(
        SocketAddr::from(([127, 0, 0, 1], shared_port)),
        "rev-v2",
        true,
    )
    .await;
    runtime
        .attach(AttachRequest {
            machine: "svc-restart".into(),
            service: "api".into(),
            port: shared_port,
            host_rewrite: HostRewrite::Preserve,
            incarnation: Some("inc-v2".into()),
            realm: None,
        })
        .await
        .unwrap();

    let (pin_status, pin_resp) = raw_get(pin_addr, "/", "Accept: application/json\r\n").await;
    assert_eq!(pin_status, 410, "{pin_resp}");
    assert!(
        pin_resp.contains("SW_BINDING_INCARNATION_MISMATCH"),
        "{pin_resp}"
    );
    assert!(pin_resp.contains("inc-v1"), "{pin_resp}");
    assert!(pin_resp.contains("inc-v2"), "{pin_resp}");
    assert_eq!(
        v2.hits.load(Ordering::SeqCst),
        0,
        "pinned binding must never hit v2"
    );

    let (follow_status, follow_resp) = raw_get(follow_addr, "/", "").await;
    assert_eq!(follow_status, 200, "{follow_resp}");
    assert!(follow_resp.contains("rev-v2"), "{follow_resp}");
    assert_eq!(v2.hits.load(Ordering::SeqCst), 1);

    let rows = runtime.observe_bindings().await.unwrap().rows;
    let pin_row = rows
        .iter()
        .find(|r| r.binding_id == pinned.binding_id)
        .unwrap();
    assert_eq!(pin_row.status, BindingStatus::IncarnationMismatch);
    assert_eq!(pin_row.observed_incarnation.as_deref(), Some("inc-v2"));
    let follow_row = rows
        .iter()
        .find(|r| r.binding_id == followed.binding_id)
        .unwrap();
    assert_eq!(follow_row.pinned_incarnation.as_deref(), Some("inc-v2"));
    assert_eq!(follow_row.transitions.len(), 1);
    assert_eq!(follow_row.transitions[0].from.as_deref(), Some("inc-v1"));
    assert_eq!(follow_row.transitions[0].to.as_deref(), Some("inc-v2"));

    v2.shutdown().await;
}

#[tokio::test]
async fn witness_distinguishes_confirmed_observed_and_unknown() {
    let backend = ServerHandle::start_with(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        "rev-good",
        true,
        200,
        Some("fx-wit"),
    )
    .await;
    let port = backend.addr.port();
    let dir = tempfile::tempdir().unwrap();
    let observed = Arc::new(ObservedStore::new(None));
    let (base, _fake, clock) = world(Vec::new(), false);
    base.set_observed(observed.clone());
    let proxy = Arc::new(base);
    let mgr = Arc::new(BindingManager::new(
        proxy.clone(),
        clock,
        dir.path().join("ingress-bindings.json"),
        "dmn_local".into(),
    ));
    proxy.set_bindings(mgr.clone());
    let runtime = WebProxyIngress::new(proxy, "dmn_local".into())
        .with_observed(observed)
        .with_bindings(mgr);

    runtime
        .attach(AttachRequest {
            machine: "wit-svc".into(),
            service: "api".into(),
            port,
            host_rewrite: HostRewrite::Preserve,
            incarnation: Some("inc-1".into()),
            realm: None,
        })
        .await
        .unwrap();

    let binding = runtime
        .bind(BindRequest {
            attempt_key: "wit:1".into(),
            machine: "wit-svc".into(),
            service: "api".into(),
            consumer_scope: "tester".into(),
            consumer_generation: None,
            mode: BindingMode::Pin,
            port: None,
            listen_port: Some(0),
            ttl_seconds: 3600,
            tap: false,
            fixture_ref: Some("fx-wit".into()),
            wiretap_session_id: Some("wt-1".into()),
        })
        .await
        .unwrap()
        .binding;

    // 1. IndependentlyConfirmed: echoed fresh nonce + matching revision + matching incarnation.
    let confirmed = runtime
        .witness(WitnessRequest {
            binding_id: Some(binding.binding_id.clone()),
            machine: None,
            service: None,
            probe_path: Some("/healthz".into()),
            probe: true,
            expected_revision: Some("rev-good".into()),
            fixture_ref: None,
            wiretap_session_id: None,
        })
        .await
        .unwrap();
    assert_eq!(
        confirmed.epistemic_status,
        EpistemicStatus::IndependentlyConfirmed
    );
    assert_eq!(
        confirmed.echoed_nonce.as_deref(),
        Some(confirmed.request_nonce.as_str())
    );
    assert_eq!(confirmed.revision_match, Some(true));
    assert_eq!(confirmed.incarnation_match, Some(true));
    assert_eq!(confirmed.fixture_ref.as_deref(), Some("fx-wit"));
    assert_eq!(confirmed.wiretap_session_id.as_deref(), Some("wt-1"));

    // 2. Wrong-backend HTTP 200 trap -> Observed with revision_match == Some(false).
    let wrong = runtime
        .witness(WitnessRequest {
            binding_id: Some(binding.binding_id.clone()),
            machine: None,
            service: None,
            probe_path: Some("/healthz".into()),
            probe: true,
            expected_revision: Some("rev-expected-other".into()),
            fixture_ref: None,
            wiretap_session_id: None,
        })
        .await
        .unwrap();
    assert_eq!(wrong.epistemic_status, EpistemicStatus::Observed);
    assert_eq!(wrong.probe_status, Some(200));
    assert_eq!(wrong.revision_match, Some(false));

    // 3. Unreachable/stopped target -> Unknown with explicit reason.
    backend.shutdown().await;
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    runtime
        .attach(AttachRequest {
            machine: "dead-svc".into(),
            service: "api".into(),
            port: dead_port,
            host_rewrite: HostRewrite::Preserve,
            incarnation: None,
            realm: None,
        })
        .await
        .unwrap();
    let unknown = runtime
        .witness(WitnessRequest {
            binding_id: None,
            machine: Some("dead-svc".into()),
            service: Some("api".into()),
            probe_path: Some("/".into()),
            probe: true,
            expected_revision: None,
            fixture_ref: None,
            wiretap_session_id: None,
        })
        .await
        .unwrap();
    assert_eq!(unknown.epistemic_status, EpistemicStatus::Unknown);
    assert!(!unknown.reason.is_empty());

    // 4. probe=false with no incarnation/tap -> Declared.
    let declared = runtime
        .witness(WitnessRequest {
            binding_id: None,
            machine: Some("dead-svc".into()),
            service: Some("api".into()),
            probe_path: None,
            probe: false,
            expected_revision: None,
            fixture_ref: None,
            wiretap_session_id: None,
        })
        .await
        .unwrap();
    assert_eq!(declared.epistemic_status, EpistemicStatus::Declared);
}
