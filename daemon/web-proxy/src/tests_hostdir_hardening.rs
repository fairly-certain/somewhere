//! Hardening tests for `hostdir` ingress observation, re-enrolment invalidation,
//! qualified identities, observed realm filtering, share/grant refusal, and corrupt-store safety.

use std::sync::Arc;

use sw_ingress_types::{
    AttachRequest, GrantRequest, HostRewrite, IngressError, IngressRuntime, ShareRequest,
    ShareScope,
};
use sw_kernel_types::EffectFuture;

use super::grant::GrantManager;
use super::ingress_runtime::WebProxyIngress;
use super::observed::ObservedStore;
use super::proxy::MuxTarget;
use super::share::ShareManager;
use super::tests::{LOCAL, files, machine_with_gen, world};
use super::tests_hostdir::FailingRevokeBackend;

#[tokio::test]
async fn invalidate_listing_forces_immediate_observe_refresh() {
    use std::collections::{BTreeMap, BTreeSet};

    use sw_compute::{
        Allocation, Constraints, Factory, Instance, InstanceId, Inventory, InventoryPage,
        InventoryQuery, Isolation, MachineState, Persistence, Platform, ProviderError,
        ProviderKind, Resource, ResourceGeneration, ResourceId,
    };
    use sw_kernel_types::{ProviderClass, SchemaDoc};

    use super::ingress_runtime::InstancesRouteReader;
    use super::machines::Instances;

    struct ToggleInventory {
        dir: tempfile::TempDir,
        names: std::sync::Mutex<Vec<&'static str>>,
    }
    impl Inventory for ToggleInventory {
        fn observe(
            &self,
            _query: InventoryQuery,
        ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
            let names = self.names.lock().unwrap().clone();
            let resources = names
                .into_iter()
                .map(|name| {
                    let routes_path = self.dir.path().join(format!("{name}.routes"));
                    let mut metadata = BTreeMap::new();
                    metadata.insert("routes_file".into(), routes_path.display().to_string());
                    Resource {
                        id: ResourceId(format!("res_{name}")),
                        name: name.into(),
                        external_id: None,
                        generation: ResourceGeneration(1),
                        state: MachineState::Running,
                        platform: Platform::default(),
                        memory_mib: None,
                        actions: BTreeSet::new(),
                        idle_since: None,
                        provenance: None,
                        channel: None,
                        address: Some("127.0.0.1".into()),
                        metadata,
                    }
                })
                .collect();
            Box::pin(async move {
                Ok(InventoryPage {
                    resources,
                    coverage: vec![sw_compute::PageCoverage {
                        scope: sw_compute::CoverageScope::Inventory,
                        status: sw_kernel_types::CoverageStatus::Checked,
                        complete: true,
                        detail: None,
                    }],
                    etag: None,
                    not_modified: false,
                })
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("app-a.routes"), b"web 3100\n").unwrap();
    std::fs::write(dir.path().join("app-b.routes"), b"web 3200\n").unwrap();
    let inv = Arc::new(ToggleInventory {
        dir,
        names: std::sync::Mutex::new(vec!["app-a"]),
    });
    let factory = Factory {
        kind: ProviderKind::new("hostdir").unwrap(),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).unwrap(),
        verbs: BTreeSet::new(),
        constraints: Constraints {
            architectures: vec!["x86_64".into()],
            isolation: Isolation::Process,
            persistence: Persistence::Persistent,
            max_memory_mib: None,
            allocation: Allocation::Enroll,
            hosts: vec!["linux/amd64".into()],
            channel: true,
        },
        class: ProviderClass::EvidenceOnly,
        build: Arc::new(|_, _, _| unreachable!()),
    };
    let mut instance = Instance::new(InstanceId::new("hostdir").unwrap(), &factory);
    instance.inventory = Some(inv.clone());
    let instances = Instances::of([&instance].into_iter(), None, |_| true);
    let clock = Arc::new(sw_compute::ManualClock::new(
        "2026-12-01T12:00:00Z".parse().unwrap(),
    ));
    let proxy = Arc::new(super::proxy::WebProxy::new(
        Arc::new(instances.clone()),
        clock,
        false,
        BTreeMap::new(),
    ));
    let reader = Arc::new(InstancesRouteReader::new(instances));
    let runtime = WebProxyIngress::new(proxy.clone(), "dmn_local".into()).with_reader(reader);

    // Cold observe(false) loads app-a.
    let snap = runtime.observe(false).await.unwrap();
    let names: Vec<String> = snap.endpoints.into_iter().map(|e| e.machine).collect();
    assert_eq!(names, vec!["app-a"]);

    // Add app-b without invalidating -> cached observe(false) still returns app-a.
    inv.names.lock().unwrap().push("app-b");
    let snap = runtime.observe(false).await.unwrap();
    let names: Vec<String> = snap.endpoints.into_iter().map(|e| e.machine).collect();
    assert_eq!(names, vec!["app-a"]);

    // Invalidate -> the very next observe(false) picks up app-b immediately.
    proxy.invalidate_listing();
    let snap = runtime.observe(false).await.unwrap();
    let names: Vec<String> = snap.endpoints.into_iter().map(|e| e.machine).collect();
    assert_eq!(names, vec!["app-a", "app-b"]);

    // Remove app-b + invalidate -> the very next observe(false) drops app-b immediately.
    inv.names.lock().unwrap().retain(|n| *n != "app-b");
    proxy.invalidate_listing();
    let snap = runtime.observe(false).await.unwrap();
    let names: Vec<String> = snap.endpoints.into_iter().map(|e| e.machine).collect();
    assert_eq!(names, vec!["app-a"]);
}

#[tokio::test]
async fn reenrollment_invalidates_stale_routes_and_drops_old_routes_on_read_error() {
    let (base, fake, _) = world(
        vec![machine_with_gen("app", LOCAL, true, "res-app:1").with_host_loopback(None)],
        false,
    );
    let proxy = Arc::new(base);
    let status = proxy
        .refresh(&files(&[("app", Ok("web 3000".into()))]), false)
        .await;
    assert_eq!(status.machines[0].routes[0].port, 3000);

    // Re-enrol gen 2 at the same 127.0.0.1 address with port 4000 (reread = false).
    fake.machines.lock().unwrap()[0] =
        machine_with_gen("app", LOCAL, true, "res-app:2").with_host_loopback(None);
    let status = proxy
        .refresh(&files(&[("app", Ok("web 4000".into()))]), false)
        .await;
    assert_eq!(status.machines[0].routes.len(), 1);
    assert_eq!(status.machines[0].routes[0].port, 4000);

    // Re-enrol gen 3 with unreadable routes file -> old port 4000 MUST NOT carry over.
    fake.machines.lock().unwrap()[0] =
        machine_with_gen("app", LOCAL, true, "res-app:3").with_host_loopback(None);
    let status = proxy
        .refresh(&files(&[("app", Err("missing routes file".into()))]), false)
        .await;
    assert!(!status.machines[0].read);
    assert!(
        status.machines[0].routes.is_empty(),
        "stale gen 2 routes leaked into gen 3: {:?}",
        status.machines[0].routes
    );
}

#[tokio::test]
async fn qualified_identities_preserve_endpoints_and_generation_keys() {
    let mut vm = machine_with_gen("app", LOCAL, true, "res-vm:1");
    vm.provider_instance = "local".into();
    let mut hd = machine_with_gen("app", LOCAL, true, "res-hd:2").with_host_loopback(None);
    hd.provider_instance = "hostdir".into();
    hd.realm = Some("team".into());

    let (base, _, _) = world(vec![vm, hd], false);
    let proxy = Arc::new(base.with_loopback_guests());
    let status = proxy
        .refresh(&files(&[("app", Ok("web 3000".into()))]), false)
        .await;
    assert_eq!(status.duplicates, vec!["app"]);
    assert_eq!(status.machines.len(), 2);

    let snap = proxy.ingress_snapshot("dmn_local");
    let keys: Vec<&str> = snap.endpoints.iter().map(|e| e.key.as_str()).collect();
    assert!(
        keys.contains(&"dmn_local/hostdir/app@res-hd:2/web"),
        "{keys:?}"
    );
    assert!(
        keys.contains(&"dmn_local/local/app@res-vm:1/web"),
        "{keys:?}"
    );
    let hd_ep = snap
        .endpoints
        .iter()
        .find(|e| e.provider_instance == "hostdir")
        .unwrap();
    assert_eq!(hd_ep.realm.as_deref(), Some("team"));

    // Ambiguous bare lookup fails loudly; qualified lookup succeeds.
    let err = proxy
        .resolve_mux("app", &MuxTarget::Service("web".into()), None)
        .await
        .expect_err("bare lookup of duplicate machine must fail");
    assert!(format!("{err:?}").contains("ambiguous"), "{err:?}");
    let resolved = proxy
        .resolve_mux(
            "hostdir/app",
            &MuxTarget::Service("web".into()),
            Some("team"),
        )
        .await
        .expect("qualified lookup must succeed");
    assert_eq!(resolved.1, 3000);
}

#[tokio::test]
async fn observed_numeric_mux_lookup_filters_realm_inside_find() {
    let store = ObservedStore::new(None);
    let now = "2026-12-01T12:00:00Z".parse().unwrap();
    store
        .attach(
            &AttachRequest {
                machine: "multi".into(),
                service: "alpha-web".into(),
                port: 4100,
                host_rewrite: HostRewrite::Preserve,
                incarnation: None,
                realm: Some("alpha".into()),
            },
            now,
        )
        .unwrap();
    store
        .attach(
            &AttachRequest {
                machine: "multi".into(),
                service: "beta-web".into(),
                port: 4100,
                host_rewrite: HostRewrite::Preserve,
                incarnation: None,
                realm: Some("beta".into()),
            },
            now,
        )
        .unwrap();
    let alpha = store
        .resolve_mux("multi", Some("alpha"), &MuxTarget::Port(4100))
        .expect("alpha realm must match");
    assert_eq!(alpha.service, "alpha-web");
    let beta = store
        .resolve_mux("multi", Some("beta"), &MuxTarget::Port(4100))
        .expect("beta realm must match");
    assert_eq!(beta.service, "beta-web");
    assert!(
        store
            .resolve_mux("multi", Some("gamma"), &MuxTarget::Port(4100))
            .is_none()
    );
}

#[tokio::test]
async fn share_and_grant_refuse_observed_endpoints() {
    let observed = Arc::new(ObservedStore::new(None));
    let (base, _, clock) = world(Vec::new(), false);
    base.set_observed(observed.clone());
    let proxy = Arc::new(base);
    let runtime = WebProxyIngress::new(proxy.clone(), "dmn_local".into()).with_observed(observed);
    runtime
        .attach(AttachRequest {
            machine: "tmux-app".into(),
            service: "web".into(),
            port: 3055,
            host_rewrite: HostRewrite::Preserve,
            incarnation: None,
            realm: None,
        })
        .await
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let share_mgr = ShareManager::new(
        proxy.clone(),
        clock.clone(),
        Arc::new(FailingRevokeBackend),
        dir.path().join("shares.json"),
        "dmn_local".into(),
    );
    let err = share_mgr
        .share(
            None,
            ShareRequest {
                attempt_key: "op_obs:0".into(),
                machine: "tmux-app".into(),
                service: Some("web".into()),
                port: None,
                provider: "tailscale-serve".into(),
                scope: ShareScope::Tailnet,
                ttl_seconds: 600,
                block_dev_paths: true,
            },
        )
        .await
        .expect_err("sharing observed endpoint must be refused");
    assert!(
        matches!(err, IngressError::ShareUnsupported(_)),
        "expected ShareUnsupported, got {err:?}"
    );

    let grant_mgr = GrantManager::new(
        proxy,
        clock,
        dir.path().join("grants.json"),
        "dmn_local".into(),
    );
    let err = grant_mgr
        .grant(
            None,
            GrantRequest {
                attempt_key: "op_obsg:0".into(),
                machine: "tmux-app".into(),
                service: Some("web".into()),
                port: None,
                agent_principal: "agent:test".into(),
                methods: vec!["GET".into()],
                path_prefixes: vec!["/".into()],
                ttl_seconds: 300,
                persona: None,
            },
        )
        .await
        .expect_err("granting observed endpoint must be refused");
    assert!(
        matches!(err, IngressError::GrantUnsupported(_)),
        "expected GrantUnsupported, got {err:?}"
    );
}

#[test]
fn corrupt_observed_store_refuses_attach_and_detach_without_overwriting() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ingress-observed.json");
    let corrupt = "{not valid json";
    std::fs::write(&path, corrupt).unwrap();

    let store = ObservedStore::new(Some(path.clone()));
    let now = "2026-12-01T12:00:00Z".parse().unwrap();
    let attach_err = store
        .attach(
            &AttachRequest {
                machine: "tmux-app".into(),
                service: "web".into(),
                port: 3000,
                host_rewrite: HostRewrite::Preserve,
                incarnation: None,
                realm: None,
            },
            now,
        )
        .expect_err("attach must fail on corrupt observed store");
    assert!(
        attach_err.to_string().contains("ingress-observed.json"),
        "{attach_err}"
    );
    let detach_err = store
        .detach("tmux-app", "web")
        .expect_err("detach must fail on corrupt observed store");
    assert!(
        detach_err.to_string().contains("ingress-observed.json"),
        "{detach_err}"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), corrupt);
}

#[tokio::test]
async fn failed_share_revoke_persists_pending_queue_and_retries_after_restart() {
    use sw_bundle::ingress_role::{IngressExposeRequest, IngressExposure, IngressRevokeRequest};

    struct SucceedingRevokeBackend {
        revoked: std::sync::Mutex<Vec<String>>,
    }
    impl super::share::ShareBackend for SucceedingRevokeBackend {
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
                url: "https://node.tailnet.ts.net:8445/".into(),
                https_port: Some(8445),
                scope: sw_bundle::ingress_role::IngressScope::Tailnet,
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
            self.revoked.lock().unwrap().push(request.share_id.clone());
            Box::pin(async { Ok(()) })
        }
    }

    let guest_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let guest_port = guest_listener.local_addr().unwrap().port();
    let (base, _fake, clock) = world(
        vec![machine_with_gen("int-q", LOCAL, true, "res-q:1")],
        false,
    );
    let proxy = Arc::new(base.with_loopback_guests());
    let reader = files(&[("int-q", Ok(format!("web {guest_port}")))]);
    proxy.refresh(&reader, false).await;

    let dir = tempfile::tempdir().unwrap();
    let store_path = dir.path().join("ingress-shares.json");
    let mgr1 = ShareManager::new(
        proxy.clone(),
        clock.clone(),
        Arc::new(FailingRevokeBackend),
        store_path.clone(),
        "dmn_local".into(),
    );
    let shared = mgr1
        .share(
            Some(&reader),
            ShareRequest {
                attempt_key: "op_q:0".into(),
                machine: "int-q".into(),
                service: Some("web".into()),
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

    let outcome = mgr1.revoke(&share_id).await.unwrap();
    assert!(outcome.revoked);
    assert!(outcome.external_revoke_error.is_some());

    // Pending revocation MUST be persisted to disk with incremented attempts and last_error.
    let saved: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&store_path).unwrap()).unwrap();
    assert!(saved["shares"].as_array().unwrap().is_empty());
    let pending = saved["pending_revocations"].as_array().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["share_id"], share_id);
    assert_eq!(pending[0]["attempts"], 1);
    assert!(
        pending[0]["last_error"]
            .as_str()
            .is_some_and(|e| e.contains("tailscale serve off failed"))
    );

    // Simulate swd restart with a fresh ShareManager and a succeeding backend.
    let backend2 = Arc::new(SucceedingRevokeBackend {
        revoked: std::sync::Mutex::new(Vec::new()),
    });
    let mgr2 = ShareManager::new(
        proxy,
        clock,
        backend2.clone(),
        store_path.clone(),
        "dmn_local".into(),
    );
    let swept = mgr2.sweep_expired().await;
    assert!(swept.external_revoke_errors.is_empty(), "{swept:?}");
    assert_eq!(*backend2.revoked.lock().unwrap(), vec![share_id]);

    let after: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&store_path).unwrap()).unwrap();
    assert!(
        after
            .get("pending_revocations")
            .and_then(serde_json::Value::as_array)
            .is_none_or(Vec::is_empty),
        "pending_revocations must be cleared after successful retry: {after}"
    );
}

#[test]
fn endpoint_fold_keys_distinguish_incarnations_on_same_generation_idempotently() {
    use sw_ingress_types::{Exposure, ServiceEndpoint};

    let base_key = "dmn_local/hostdir/app@res-hd:2/web";
    let make_ep = |inc: &str| ServiceEndpoint {
        key: base_key.into(),
        authority: "dmn_local".into(),
        provider_instance: "hostdir".into(),
        machine: "app".into(),
        machine_generation: Some("res-hd:2".into()),
        realm: None,
        service: "web".into(),
        port: 3000,
        protocol: "http".into(),
        host_rewrite: HostRewrite::Preserve,
        state: "running".into(),
        pinned_localhost: false,
        incarnation: Some(inc.into()),
        exposure: Exposure::LocalOnly,
        observed: false,
        mux_port: Some(7480),
    };
    let candidates = std::collections::BTreeMap::from([(base_key.to_owned(), true)]);
    let mut snap_a = vec![make_ep("boot:pid:10:100")];
    let mut snap_b = vec![make_ep("boot:pid:20:200")];
    super::endpoints::populate_incarnations(&mut snap_a, &candidates);
    super::endpoints::populate_incarnations(&mut snap_b, &candidates);
    assert_eq!(snap_a[0].key, format!("{base_key}#boot:pid:10:100"));
    assert_eq!(snap_b[0].key, format!("{base_key}#boot:pid:20:200"));
    assert_ne!(snap_a[0].key, snap_b[0].key);

    // Calling populate_incarnations again is idempotent (no double `#inc#inc` suffix).
    super::endpoints::populate_incarnations(&mut snap_a, &candidates);
    assert_eq!(snap_a[0].key, format!("{base_key}#boot:pid:10:100"));
}
