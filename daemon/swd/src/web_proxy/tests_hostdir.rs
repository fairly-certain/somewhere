//! Host-service loopback ingress and honest external share revoke tests (Phase 1 Commit 3).

use std::sync::Arc;

use jiff::SignedDuration;
use sw_bundle::ingress_role::{
    IngressExposeRequest, IngressExposure, IngressRevokeRequest, IngressScope,
};
use sw_family_ingress::{IngressError, ShareRequest, ShareScope};
use sw_kernel::EffectFuture;
use tokio::net::TcpListener;

use super::share::{ShareBackend, ShareManager};
use super::tests::{LOCAL, files, get, guest, machine, machine_with_gen, through, world};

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
struct FailingRevokeBackend;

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
