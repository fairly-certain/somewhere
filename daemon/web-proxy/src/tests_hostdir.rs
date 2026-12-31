//! Host-service loopback ingress and honest external share revoke tests (Phase 1 Commit 3).

use std::sync::Arc;

use jiff::SignedDuration;
use sw_bundle::ingress_role::{
    IngressExposeRequest, IngressExposure, IngressRevokeRequest, IngressScope,
};
use sw_ingress_types::{
    AttachRequest, DetachRequest, HostRewrite, IngressError, IngressRuntime, ShareRequest,
    ShareScope,
};
use sw_kernel_types::EffectFuture;
use tokio::net::TcpListener;

use super::ingress_runtime::WebProxyIngress;
use super::observed::{OBSERVED_PROVIDER, ObservedStore};
use super::share::{ShareBackend, ShareManager};
use super::tests::{
    LOCAL, files, free_port, get, guest, machine, machine_with_gen, through, through_mux, world,
};

#[tokio::test]
async fn allow_loopback_routes_host_services_while_guests_stay_blocked() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    guest(listener, "HOST");
    let (proxy, _, _) = world(
        vec![
            machine("guest-vm", LOCAL, true),
            machine("host-svc", LOCAL, true).with_host_loopback(None),
        ],
        false,
    );
    let proxy = Arc::new(proxy);
    proxy
        .refresh(
            &files(&[
                ("guest-vm", Ok(format!("web {port}"))),
                ("host-svc", Ok(format!("web {port}"))),
            ]),
            false,
        )
        .await;
    let (guest_answer, host_answer) = through(proxy, port, |at| async move {
        (
            get(at, &format!("guest-vm.localhost:{port}")).await,
            get(at, &format!("host-svc.localhost:{port}")).await,
        )
    })
    .await;
    assert_eq!(guest_answer.0, 502, "{}", guest_answer.1);
    assert!(guest_answer.1.contains("127.0.0.1"), "{}", guest_answer.1);
    assert_eq!(host_answer.0, 200, "{}", host_answer.1);
    assert!(host_answer.1.starts_with("HOST "), "{}", host_answer.1);
}

#[derive(Default)]
pub(super) struct FailingRevokeBackend;

impl ShareBackend for FailingRevokeBackend {
    fn expose<'a>(
        &'a self,
        provider: &'a str,
        attempt_key: &'a str,
        request: &'a IngressExposeRequest,
    ) -> EffectFuture<'a, Result<IngressExposure, IngressError>> {
        let exposure = IngressExposure {
            share_id: request.share_id.clone(),
            owner_attempt: attempt_key.to_owned(),
            kind: provider.to_owned(),
            url: "https://node.tailnet.ts.net:8444/".into(),
            https_port: Some(8444),
            scope: IngressScope::Tailnet,
            detail: None,
        };
        Box::pin(async move { Ok(exposure) })
    }

    fn revoke<'a>(
        &'a self,
        _provider: &'a str,
        _attempt_key: &'a str,
        _request: &'a IngressRevokeRequest,
    ) -> EffectFuture<'a, Result<(), IngressError>> {
        Box::pin(async {
            Err(IngressError::ProviderUnavailable(
                "tailscale serve off failed".into(),
            ))
        })
    }
}

#[tokio::test]
async fn failing_external_revoke_still_shuts_down_local_share_and_surfaces_error() {
    let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let guest_port = guest_listener.local_addr().unwrap().port();
    let (base, _fake, clock) = world(
        vec![machine_with_gen("int-rev", LOCAL, true, "res-rev:1")],
        false,
    );
    let proxy = Arc::new(base.with_loopback_guests());
    let reader = files(&[("int-rev", Ok(format!("frontend {guest_port}")))]);
    proxy.refresh(&reader, false).await;

    let dir = tempfile::tempdir().unwrap();
    let mgr = ShareManager::new(
        proxy.clone(),
        clock.clone(),
        Arc::new(FailingRevokeBackend),
        dir.path().join("ingress-shares.json"),
        "dmn_local".into(),
    );
    let shared = mgr
        .share(
            Some(&reader),
            ShareRequest {
                attempt_key: "op_rev:0".into(),
                machine: "int-rev".into(),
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
    let share_id = shared.share.share_id;
    assert!(mgr.local_addr(&share_id).is_some());

    let outcome = mgr.revoke(&share_id).await.unwrap();
    assert!(outcome.revoked);
    assert!(outcome.rows.is_empty());
    assert!(mgr.local_addr(&share_id).is_none());
    assert!(
        outcome
            .external_revoke_error
            .as_deref()
            .is_some_and(|e| e.contains("tailscale serve off failed")),
        "expected surfaced external revoke error, got: {:?}",
        outcome.external_revoke_error
    );

    let second = mgr
        .share(
            Some(&reader),
            ShareRequest {
                attempt_key: "op_rev:1".into(),
                machine: "int-rev".into(),
                service: Some("frontend".into()),
                port: None,
                provider: "tailscale-serve".into(),
                scope: ShareScope::Tailnet,
                ttl_seconds: 60,
                block_dev_paths: true,
            },
        )
        .await
        .unwrap();
    clock.advance(SignedDuration::from_secs(120));
    let swept = mgr.sweep_expired().await;
    assert_eq!(swept.revoked_ids, vec![second.share.share_id.clone()]);
    assert!(swept.rows.is_empty());
    assert!(
        swept
            .external_revoke_errors
            .get(&second.share.share_id)
            .is_some_and(|e| e.contains("tailscale serve off failed")),
        "expected surfaced sweep revoke error, got: {:?}",
        swept.external_revoke_errors
    );
}

#[tokio::test]
async fn attach_routes_observed_host_listener_and_detach_leaves_process_alive() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    guest(listener, "OBS");

    let dir = tempfile::tempdir().unwrap();
    let observed_path = dir.path().join("ingress-observed.json");
    let observed = Arc::new(ObservedStore::new(Some(observed_path.clone())));
    let (base, _, _) = world(Vec::new(), false);
    base.set_observed(observed.clone());
    let proxy = Arc::new(base);
    let runtime = WebProxyIngress::new(proxy.clone(), "dmn_local".into()).with_observed(observed);

    let attached = runtime
        .attach(AttachRequest {
            machine: "tmux-app".into(),
            service: "web".into(),
            port,
            host_rewrite: HostRewrite::Preserve,
            incarnation: Some("inc-1".into()),
            realm: None,
        })
        .await
        .unwrap();
    assert!(attached.endpoint.observed);
    assert_eq!(
        attached.endpoint.key,
        format!("dmn_local/{OBSERVED_PROVIDER}/tmux-app/web#inc-1")
    );
    assert_eq!(attached.endpoint.provider_instance, OBSERVED_PROVIDER);
    assert_eq!(attached.endpoint.state, "observed");
    assert_eq!(attached.endpoint.incarnation.as_deref(), Some("inc-1"));
    assert_eq!(attached.mux_port, None);
    assert!(observed_path.exists());

    // Reloading from disk preserves the attached observed endpoint.
    let reloaded = ObservedStore::new(Some(observed_path));
    assert_eq!(reloaded.list().len(), 1);
    assert_eq!(reloaded.list()[0].incarnation.as_deref(), Some("inc-1"));

    // Snapshot reports observed == true and incarnation == Some("inc-1").
    let snap = proxy.ingress_snapshot("dmn_local");
    let ep = snap
        .endpoints
        .iter()
        .find(|e| e.machine == "tmux-app" && e.service == "web")
        .expect("observed endpoint in snapshot");
    assert!(ep.observed);
    assert_eq!(ep.incarnation.as_deref(), Some("inc-1"));

    // Request through mux returns 200; after detach, mux returns 404 while listener stays alive.
    let (before, detached, after) = through_mux(proxy.clone(), |at| async move {
        let before = get(at, "web--tmux-app.sw.localhost:7480").await;
        let detached = runtime
            .detach(DetachRequest {
                machine: "tmux-app".into(),
                service: "web".into(),
            })
            .await
            .unwrap();
        let after = get(at, "web--tmux-app.sw.localhost:7480").await;
        (before, detached, after)
    })
    .await;

    assert_eq!(before.0, 200, "{}", before.1);
    assert!(before.1.starts_with("OBS "), "{}", before.1);
    assert!(detached.detached);
    assert!(detached.endpoints.is_empty());
    assert!(
        matches!(after.0, 404 | 503),
        "expected 404/503 after detach, got {}: {}",
        after.0,
        after.1
    );
    assert!(
        proxy.ingress_snapshot("dmn_local").endpoints.is_empty(),
        "detached endpoint must be removed from snapshot"
    );

    // Direct connection proves the observed listener was neither killed nor signaled.
    let direct = get(
        std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        &format!("127.0.0.1:{port}"),
    )
    .await;
    assert_eq!(direct.0, 200, "{}", direct.1);
    assert!(direct.1.starts_with("OBS "), "{}", direct.1);
}

#[tokio::test]
async fn serving_proxy_never_binds_hostdir_ports_in_either_startup_order() {
    // 1. Enrol before listen: proxy refreshes first; test must still be able to bind `port_a`.
    let port_a = free_port();
    let mux_a = free_port();
    let (base_a, _, _) = world(
        vec![machine("app-first", LOCAL, true).with_host_loopback(None)],
        true,
    );
    let proxy_a = Arc::new(base_a.with_mux_port(Some(mux_a)));
    let (status_a, resp_a) = proxy_a
        .serve_while(async {
            let status = proxy_a
                .refresh(&files(&[("app-first", Ok(format!("web {port_a}")))]), false)
                .await;
            let listener = TcpListener::bind(("127.0.0.1", port_a))
                .await
                .expect("proxy must not bind hostdir port before service starts");
            guest(listener, "ENROL_FIRST");
            let mux_addr = std::net::SocketAddr::from(([127, 0, 0, 1], mux_a));
            let resp = get(mux_addr, &format!("web--app-first.sw.localhost:{mux_a}")).await;
            (status, resp)
        })
        .await;
    assert!(
        !status_a.ports.contains(&port_a),
        "hostdir port must not be bound directly: {:?}",
        status_a.ports
    );
    assert!(status_a.conflicts.is_empty(), "{:?}", status_a.conflicts);
    assert_eq!(status_a.mux_port, Some(mux_a));
    assert_eq!(resp_a.0, 200, "{}", resp_a.1);
    assert!(resp_a.1.starts_with("ENROL_FIRST "), "{}", resp_a.1);

    // 2. Listen before enrol: service binds `port_b` first; proxy refresh sees zero conflicts.
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_b = listener_b.local_addr().unwrap().port();
    guest(listener_b, "LISTEN_FIRST");
    let mux_b = free_port();
    let (base_b, _, _) = world(
        vec![machine("app-second", LOCAL, true).with_host_loopback(None)],
        true,
    );
    let proxy_b = Arc::new(base_b.with_mux_port(Some(mux_b)));
    let (status_b, resp_b) = proxy_b
        .serve_while(async {
            let status = proxy_b
                .refresh(
                    &files(&[("app-second", Ok(format!("web {port_b}")))]),
                    false,
                )
                .await;
            let mux_addr = std::net::SocketAddr::from(([127, 0, 0, 1], mux_b));
            let resp = get(mux_addr, &format!("web--app-second.sw.localhost:{mux_b}")).await;
            (status, resp)
        })
        .await;
    assert!(
        !status_b.ports.contains(&port_b),
        "hostdir port must not be bound directly: {:?}",
        status_b.ports
    );
    assert!(status_b.conflicts.is_empty(), "{:?}", status_b.conflicts);
    assert_eq!(status_b.mux_port, Some(mux_b));
    assert_eq!(resp_b.0, 200, "{}", resp_b.1);
    assert!(resp_b.1.starts_with("LISTEN_FIRST "), "{}", resp_b.1);
}

#[tokio::test]
async fn pin_refuses_host_loopback_and_observed_endpoints() {
    let observed = Arc::new(ObservedStore::new(None));
    let (base, _, _) = world(
        vec![machine("host-svc", LOCAL, true).with_host_loopback(None)],
        false,
    );
    base.set_observed(observed.clone());
    let proxy = Arc::new(base);
    let reader = files(&[("host-svc", Ok("web 3000".into()))]);
    proxy.refresh(&reader, false).await;

    let err = proxy
        .pin_with_reader(Some(&reader), "host-svc", 3000, false)
        .await
        .expect_err("pin must refuse allow_loopback machine");
    assert!(
        matches!(err, IngressError::PinUnsupported(_)),
        "expected PinUnsupported, got {err:?}"
    );

    let runtime = WebProxyIngress::new(proxy.clone(), "dmn_local".into()).with_observed(observed);
    runtime
        .attach(AttachRequest {
            machine: "obs-only".into(),
            service: "web".into(),
            port: 3001,
            host_rewrite: HostRewrite::Preserve,
            incarnation: None,
            realm: None,
        })
        .await
        .unwrap();
    let err = proxy
        .pin_with_reader(Some(&reader), "obs-only", 3001, false)
        .await
        .expect_err("pin must refuse observed endpoint");
    assert!(
        matches!(err, IngressError::PinUnsupported(_)),
        "expected PinUnsupported, got {err:?}"
    );
}
