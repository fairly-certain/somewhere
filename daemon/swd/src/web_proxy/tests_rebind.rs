//! Tests for atomic `ingress.rebind.v1` and proactive `BindingManager::sweep_expired`
//! incarnation drift detection.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use sw_compute::Clock as _;
use sw_family_ingress::{
    AttachRequest, BindRequest, BindingMode, BindingStatus, DetachRequest, HostRewrite,
    IngressError, IngressRuntime, RebindRequest,
};

use super::binding::BindingManager;
use super::ingress_runtime::WebProxyIngress;
use super::observed::ObservedStore;
use super::tests::world;
use super::tests_bindings::{ServerHandle, raw_get};

#[tokio::test]
async fn rebind_preserves_id_and_listen_port_and_restores_traffic_after_restart() {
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
            machine: "rebind-svc".into(),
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
            attempt_key: "rebind:1".into(),
            machine: "rebind-svc".into(),
            service: "api".into(),
            consumer_scope: "fe".into(),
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
    let addr = SocketAddr::from(([127, 0, 0, 1], pinned.listen_port));
    assert_eq!(raw_get(addr, "/", "").await.0, 200);

    // Restart backend on the same port with a new incarnation -> pinned listener fails closed (410).
    v1.shutdown().await;
    let v2 = ServerHandle::start(
        SocketAddr::from(([127, 0, 0, 1], shared_port)),
        "rev-v2",
        true,
    )
    .await;
    runtime
        .attach(AttachRequest {
            machine: "rebind-svc".into(),
            service: "api".into(),
            port: shared_port,
            host_rewrite: HostRewrite::Preserve,
            incarnation: Some("inc-v2".into()),
            realm: None,
        })
        .await
        .unwrap();

    let (status_before, _) = raw_get(addr, "/", "Accept: application/json\r\n").await;
    assert_eq!(status_before, 410);
    assert_eq!(v2.hits.load(Ordering::SeqCst), 0);

    let outcome = runtime
        .rebind(RebindRequest {
            binding_id: pinned.binding_id.clone(),
            expected_incarnation: Some("inc-v2".into()),
            mode: None,
            tap: None,
            ttl_seconds: None,
        })
        .await
        .unwrap();
    let updated = &outcome.binding;
    assert_eq!(updated.binding_id, pinned.binding_id);
    assert_eq!(updated.listen_port, pinned.listen_port);
    assert_eq!(updated.listen_url, pinned.listen_url);
    assert_eq!(updated.status, BindingStatus::Active);
    assert_eq!(updated.pinned_incarnation.as_deref(), Some("inc-v2"));
    assert_eq!(updated.observed_incarnation.as_deref(), Some("inc-v2"));
    assert_eq!(updated.transitions.len(), 1);
    assert_eq!(updated.transitions[0].from.as_deref(), Some("inc-v1"));
    assert_eq!(updated.transitions[0].to.as_deref(), Some("inc-v2"));

    let (status_after, body_after) = raw_get(addr, "/", "").await;
    assert_eq!(status_after, 200, "{body_after}");
    assert!(body_after.contains("rev-v2"), "{body_after}");
    assert_eq!(v2.hits.load(Ordering::SeqCst), 1);

    v2.shutdown().await;
}

#[tokio::test]
async fn rebind_rejects_stale_expected_incarnation_without_mutating() {
    let backend = ServerHandle::start(SocketAddr::from(([127, 0, 0, 1], 0)), "rev-v2", true).await;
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
            machine: "stale-svc".into(),
            service: "api".into(),
            port: backend.addr.port(),
            host_rewrite: HostRewrite::Preserve,
            incarnation: Some("inc-v1".into()),
            realm: None,
        })
        .await
        .unwrap();
    let pinned = runtime
        .bind(BindRequest {
            attempt_key: "stale:1".into(),
            machine: "stale-svc".into(),
            service: "api".into(),
            consumer_scope: "fe".into(),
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

    // Move target to inc-v2, then attempt rebind expecting stale inc-v1.
    runtime
        .attach(AttachRequest {
            machine: "stale-svc".into(),
            service: "api".into(),
            port: backend.addr.port(),
            host_rewrite: HostRewrite::Preserve,
            incarnation: Some("inc-v2".into()),
            realm: None,
        })
        .await
        .unwrap();

    let err = runtime
        .rebind(RebindRequest {
            binding_id: pinned.binding_id.clone(),
            expected_incarnation: Some("inc-v1".into()),
            mode: Some(BindingMode::Follow),
            tap: Some(true),
            ttl_seconds: Some(7200),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, IngressError::BindingIncarnationMismatch { .. }),
        "{err:?}"
    );

    let rows = runtime.observe_bindings().await.unwrap().rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].pinned_incarnation.as_deref(), Some("inc-v1"));
    assert_eq!(rows[0].mode, BindingMode::Pin);
    assert!(!rows[0].tap_enabled);
    assert_eq!(rows[0].expires_at, pinned.expires_at);
    assert!(rows[0].transitions.is_empty());

    backend.shutdown().await;
}

#[tokio::test]
async fn rebind_updates_ttl_mode_and_tap_persisted() {
    let backend = ServerHandle::start(SocketAddr::from(([127, 0, 0, 1], 0)), "rev-1", true).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ingress-bindings.json");
    let observed = Arc::new(ObservedStore::new(None));
    let (base, _fake, clock) = world(Vec::new(), false);
    base.set_observed(observed.clone());
    let proxy = Arc::new(base);
    let mgr = Arc::new(BindingManager::new(
        proxy.clone(),
        clock.clone(),
        path.clone(),
        "dmn_local".into(),
    ));
    proxy.set_bindings(mgr.clone());
    let runtime = WebProxyIngress::new(proxy.clone(), "dmn_local".into())
        .with_observed(observed)
        .with_bindings(mgr);

    runtime
        .attach(AttachRequest {
            machine: "opts-svc".into(),
            service: "api".into(),
            port: backend.addr.port(),
            host_rewrite: HostRewrite::Preserve,
            incarnation: Some("inc-1".into()),
            realm: None,
        })
        .await
        .unwrap();
    let created = runtime
        .bind(BindRequest {
            attempt_key: "opts:1".into(),
            machine: "opts-svc".into(),
            service: "api".into(),
            consumer_scope: "fe".into(),
            consumer_generation: None,
            mode: BindingMode::Pin,
            port: None,
            listen_port: Some(0),
            ttl_seconds: 600,
            tap: false,
            fixture_ref: None,
            wiretap_session_id: None,
        })
        .await
        .unwrap()
        .binding;

    let expected_expires = clock.now() + jiff::SignedDuration::from_secs(7200);
    let rebound = runtime
        .rebind(RebindRequest {
            binding_id: created.binding_id.clone(),
            expected_incarnation: None,
            mode: Some(BindingMode::Follow),
            tap: Some(true),
            ttl_seconds: Some(7200),
        })
        .await
        .unwrap()
        .binding;
    assert_eq!(rebound.mode, BindingMode::Follow);
    assert!(rebound.tap_enabled);
    assert_eq!(rebound.expires_at, expected_expires);
    assert!(rebound.transitions.is_empty());

    // Reload from disk and verify persistence.
    let reloaded = BindingManager::new(proxy, clock, path, "dmn_local".into())
        .observe()
        .rows;
    assert_eq!(reloaded.len(), 1);
    assert_eq!(reloaded[0].mode, BindingMode::Follow);
    assert!(reloaded[0].tap_enabled);
    assert_eq!(reloaded[0].expires_at, expected_expires);

    backend.shutdown().await;
}

#[tokio::test]
async fn sweep_expired_proactively_detects_incarnation_drift_and_detach_without_traffic() {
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
            machine: "sweep-svc".into(),
            service: "api".into(),
            port: 15100,
            host_rewrite: HostRewrite::Preserve,
            incarnation: Some("inc-v1".into()),
            realm: None,
        })
        .await
        .unwrap();
    let pinned = runtime
        .bind(BindRequest {
            attempt_key: "sweep:1".into(),
            machine: "sweep-svc".into(),
            service: "api".into(),
            consumer_scope: "fe".into(),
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
    assert_eq!(pinned.status, BindingStatus::Active);

    // Swap incarnation with zero HTTP traffic sent through the listener.
    runtime
        .attach(AttachRequest {
            machine: "sweep-svc".into(),
            service: "api".into(),
            port: 15100,
            host_rewrite: HostRewrite::Preserve,
            incarnation: Some("inc-v2".into()),
            realm: None,
        })
        .await
        .unwrap();
    let swept_drift = runtime.sweep_bindings().await.unwrap();
    assert!(swept_drift.persist_error.is_none());
    let row = swept_drift
        .rows
        .iter()
        .find(|r| r.binding_id == pinned.binding_id)
        .unwrap();
    assert_eq!(row.status, BindingStatus::IncarnationMismatch);
    assert_eq!(row.observed_incarnation.as_deref(), Some("inc-v2"));

    // Detach the observed endpoint with zero HTTP traffic sent -> TargetStopped.
    runtime
        .detach(DetachRequest {
            machine: "sweep-svc".into(),
            service: "api".into(),
        })
        .await
        .unwrap();
    let swept_stop = runtime.sweep_bindings().await.unwrap();
    assert!(swept_stop.persist_error.is_none());
    let stopped_row = swept_stop
        .rows
        .iter()
        .find(|r| r.binding_id == pinned.binding_id)
        .unwrap();
    assert_eq!(stopped_row.status, BindingStatus::TargetStopped);
}
