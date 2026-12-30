use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use serde_json::json;
use sw_compute::{
    Inventory, InventoryPage, InventoryQuery, LookupContext, MachineState, Platform, ProviderError,
    ProviderKind, Resource, ResourceGeneration, ResourceId, RunOutput,
};
use sw_kernel_types::{
    CapabilityName, DaemonId, DaemonIdentity, Disposition, OperationId, ProviderClass,
};

use super::*;
use crate::freshness::{FreshnessHandles, InventoryFreshness};
use crate::handlers::{Idleness, Instances};
use crate::url::PreviewUrlSlot;

fn entry(platform: &str, state: &str) -> Value {
    json!({"id":"sim", "serial":"serial-1", "platform":platform, "state":state,
        "headless":true, "controller":"agent", "boot_id":"boot", "stream_port":27183,
        "updated_at":"2026-12-13T02:00:00Z"})
}

#[test]
fn bounded_entries_have_only_public_validated_fields() {
    let valid = entry("android", "ready");
    let mut extra = valid.clone();
    extra["private"] = json!("secret");
    let mut bytes = json!([extra]).to_string().into_bytes();
    bytes.resize(MAX_BYTES, b' ');
    assert_eq!(parse(&bytes), std::slice::from_ref(&valid));
    bytes.push(b' ');
    assert!(parse(&bytes).is_empty());
    assert_eq!(
        parse(&serde_json::to_vec(&vec![valid.clone(); 33]).unwrap()).len(),
        32
    );
    for (field, bad) in [
        ("platform", json!("unknown")),
        ("serial", json!("")),
        ("id", json!("a/b")),
        ("boot_id", json!("")),
        ("controller", json!("bad")),
        ("headless", json!(1)),
        ("state", json!("unknown")),
        ("adb_port", json!(-1)),
        ("stream_port", json!(65536)),
        ("updated_at", json!("invalid")),
        ("app_package", json!("a".repeat(257))),
    ] {
        let mut item = valid.clone();
        item[field] = bad;
        assert!(
            parse(&serde_json::to_vec(&[item]).unwrap()).is_empty(),
            "{field}"
        );
    }
}

struct InventoryWithEtag(Vec<Resource>);

impl Inventory for InventoryWithEtag {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        Box::pin(async move {
            let not_modified = query.if_none_match.as_deref() == Some("unchanged");
            Ok(InventoryPage {
                resources: if not_modified {
                    Vec::new()
                } else {
                    self.0.clone()
                },
                coverage: vec![sw_compute::PageCoverage {
                    scope: sw_compute::CoverageScope::Inventory,
                    status: sw_kernel_types::CoverageStatus::Checked,
                    complete: true,
                    detail: None,
                }],
                etag: Some("unchanged".into()),
                not_modified,
            })
        })
    }
}

fn resource(name: &str, state: MachineState) -> Resource {
    Resource {
        id: ResourceId(format!("vm-{name}")),
        name: name.into(),
        external_id: None,
        generation: ResourceGeneration(1),
        state,
        platform: Platform {
            os: "linux".into(),
            arch: "amd64".into(),
        },
        memory_mib: None,
        actions: Default::default(),
        idle_since: None,
        provenance: None,
        channel: None,
        address: Some("10.0.0.1".into()),
        metadata: BTreeMap::new(),
    }
}

fn instances(
    kind: &str,
    path: Option<PathBuf>,
    resources: Vec<Resource>,
    executor: Option<Arc<dyn Executor>>,
) -> Arc<Instances> {
    let id = InstanceId::new("local").unwrap();
    let served = Served {
        kind: ProviderKind::new(kind).unwrap(),
        emulator_path: path,
        class: ProviderClass::EvidenceOnly,
        isolation: sw_compute::Isolation::Container,
        inventory: Some(Arc::new(InventoryWithEtag(resources))),
        lifecycle: None,
        provisioning: crate::provisioning::Provisioning::None,
        ready: None,
        guest: None,
        idleness: Idleness::Reported,
        captures: None,
        executor,
        file_transfer: None,
        preview: None,
        channel: false,
        restores: None,
        data_locality: None,
        cost: None,
        economics: None,
    };
    Arc::new(Instances::new(
        id.clone(),
        "test".into(),
        BTreeMap::from([(id, served)]),
        sw_compose::FamilyDaemonSlot::default(),
        Arc::new(InventoryFreshness::new(FreshnessHandles::default())),
        &crate::GuestUpgradeOptions::default(),
        None,
    ))
}

fn op() -> OperationContext {
    let now = Timestamp::UNIX_EPOCH;
    OperationContext::unleased(
        OperationId::from_parts(now, 1),
        DaemonIdentity::alone(DaemonId::from_parts(now, 1)),
        CapabilityName::new("inventory.observe.v1").unwrap(),
        None,
    )
}

#[derive(Default)]
struct Guest(AtomicUsize);

impl Executor for Guest {
    fn run<'a>(
        &'a self,
        _: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        assert_eq!(request.machine, "active");
        assert_eq!(request.timeout, SignedDuration::from_secs(5));
        assert_eq!(request.argv, ["sh", "-c", PROBE]);
        let call = self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(async move {
            let mut item = entry("android", if call == 0 { "booting" } else { "ready" });
            if call >= 2 {
                item["controller"] = json!("human");
            }
            if call == 3 {
                return Err(ProviderError::Failed {
                    reason: reason::SW_MACHINE_GUEST_UNREACHABLE,
                    message: "timed out".into(),
                });
            }
            Ok(RunReply::Ran(
                RunOutput {
                    stdout: serde_json::to_vec(&[item]).unwrap(),
                    stderr: vec![],
                    status: 0,
                    truncated: call == 5,
                }
                .into(),
            ))
        })
    }
    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        unreachable!()
    }
}

#[tokio::test]
async fn guest_changes_survive_unchanged_inventory_and_failures_clear_stale_entries() {
    let guest = Arc::new(Guest::default());
    let fleet = instances(
        "boat",
        None,
        vec![
            resource("active", MachineState::Running),
            resource("off", MachineState::Stopped),
        ],
        Some(guest.clone()),
    );
    let id = &fleet.host;
    let op = op();
    for (state, controller) in [("booting", "agent"), ("ready", "agent"), ("ready", "human")] {
        let observed = fleet.observe_inventory(&op, id).await.unwrap();
        assert!(!observed.decision.unchanged);
        assert_eq!(observed.rows[0].emulators[0]["state"], state);
        assert_eq!(observed.rows[0].emulators[0]["controller"], controller);
        assert!(json!(observed.rows[1]).get("emulators").is_none());
    }
    let failed = fleet.observe_inventory(&op, id).await.unwrap();
    assert!(failed.rows[0].emulators.is_empty());
    assert!(!failed.decision.unchanged);
    let _ = fleet.listing_unprobed(&op, id).await.unwrap();
    assert_eq!(guest.0.load(Ordering::Relaxed), 4);
    assert_eq!(
        fleet.listing(&op, id).await.unwrap().0[0].emulators.len(),
        1
    );
    assert!(
        fleet.listing(&op, id).await.unwrap().0[0]
            .emulators
            .is_empty()
    );
}

#[tokio::test]
async fn simulator_appears_and_disappears_even_on_unchanged_inventory() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("emulators.json");
    let fleet = instances("apple", Some(path.clone()), vec![], None);
    let op = op();
    let id = &fleet.host;
    assert!(
        fleet
            .observe_inventory(&op, id)
            .await
            .unwrap()
            .rows
            .is_empty()
    );
    let active = entry("ios", "ready");
    let file = json!([entry("android", "ready"), entry("ios", "stopped"), active]);
    std::fs::write(&path, file.to_string()).unwrap();
    let observed = fleet.observe_inventory(&op, id).await.unwrap();
    let row = &observed.rows[0];
    assert_eq!(row.machine, "apple/ios-sim");
    assert_eq!(row.resource.id, "res_apple_ios-sim");
    assert_eq!(row.resource.generation, 1);
    assert_eq!(row.provider_instance, "local");
    assert_eq!(row.address.as_deref(), Some("127.0.0.1"));
    assert_eq!(row.fleet.state, "running");
    assert!(!row.can_sleep && !row.can_wake);
    assert_eq!(row.emulators, [active]);
    assert!(
        fleet
            .observe_inventory(&op, id)
            .await
            .unwrap()
            .decision
            .unchanged
    );
    assert_eq!(
        fleet.listing_unprobed(&op, id).await.unwrap().0,
        observed.rows
    );
    let other = instances(
        "apple",
        Some(path.clone()),
        vec![resource("ios-sim", MachineState::Running)],
        None,
    );
    let listed = other.listing(&op, id).await.unwrap().0;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].resource.id, "vm-ios-sim");
    std::fs::write(&path, json!([entry("ios", "stopped")]).to_string()).unwrap();
    let stopped = fleet.observe_inventory(&op, id).await.unwrap();
    assert!(stopped.rows.is_empty() && !stopped.decision.unchanged);
}

#[tokio::test]
async fn only_current_ios_stream_ports_pass_both_resolvers() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("emulators.json");
    let fleet = instances("macos", Some(path.clone()), vec![], None);
    let slot = PreviewUrlSlot::new();
    slot.bind(fleet.clone());
    let served = &fleet.by_id[&fleet.host];
    let resolve = |port, pin| {
        slot.resolve_tcp_target_checked(
            "macos/ios-sim",
            port,
            None,
            pin,
            op().daemon,
            Timestamp::UNIX_EPOCH,
        )
    };
    let mut active = entry("ios", "ready");
    active["adb_port"] = json!(5555);
    std::fs::write(&path, json!([active]).to_string()).unwrap();
    let stream = served.simulator_stream(SIMULATOR, 27183).unwrap().unwrap();
    assert_eq!(
        resolve(27183, Some("res_macos_ios-sim:1")).await.unwrap(),
        ("127.0.0.1".into(), 27183)
    );
    assert!(resolve(27183, Some("res_macos_ios-sim:2")).await.is_err());
    for port in [0, 5555, 8080] {
        assert!(served.simulator_stream(SIMULATOR, port).is_err());
        assert!(resolve(port, None).await.is_err());
    }
    active["serial"] = json!("");
    for bad in [
        vec![b' '; MAX_BYTES + 1],
        b"bad json".to_vec(),
        serde_json::to_vec(&[active]).unwrap(),
        serde_json::to_vec(&[entry("android", "ready"), entry("ios", "stopped")]).unwrap(),
    ] {
        std::fs::write(&path, bad).unwrap();
        assert!(!stream.allows(27183));
        assert!(served.simulator_stream(SIMULATOR, 27183).is_err());
        assert!(resolve(27183, None).await.is_err());
    }
    std::fs::remove_file(&path).unwrap();
    assert!(resolve(27183, None).await.is_err());
    #[cfg(unix)]
    {
        let target = temp.path().join("real");
        std::fs::write(&target, json!([entry("ios", "ready")]).to_string()).unwrap();
        std::os::unix::fs::symlink(target, &path).unwrap();
        assert!(resolve(27183, None).await.is_err());
        assert!(!stream.allows(27183));
    }
}

#[tokio::test]
async fn forward_uses_raw_loopback_and_never_falls_back_to_inventory() {
    use crate::forward::{Forward, ForwardReport, ForwardSpec, PortForwarder};
    use sw_kernel_types::{ContextId, EffectCall, IntentKey};
    use sw_verb::Verb;

    #[derive(Debug, Default)]
    struct Capture(Mutex<Option<ForwardSpec>>);

    impl PortForwarder for Capture {
        fn forward(
            &self,
            _: OperationId,
            spec: ForwardSpec,
        ) -> EffectFuture<'_, Result<ForwardReport, EffectError>> {
            Box::pin(async move {
                let report = ForwardReport {
                    listen_host: spec.listen_host.clone(),
                    listen_port: spec.listen_port,
                    target_host: spec.target_host.clone(),
                    target_port: spec.target_port,
                    connections: 0,
                };
                *self.0.lock().unwrap() = Some(spec);
                Ok(report)
            })
        }
    }

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("emulators.json");
    std::fs::write(&path, json!([entry("ios", "ready")]).to_string()).unwrap();
    let capture = Arc::new(Capture::default());
    let fleet = instances("apple", Some(path.clone()), vec![], None);
    let forward = Forward::new(fleet, Some(capture.clone()));
    let op = op();
    let run = async |arguments: Value| {
        let call = EffectCall {
            attempt: &op.attempt,
            daemon: &op.daemon,
            capability: &CapabilityName::new(Forward::NAME).unwrap(),
            arguments: &arguments,
            provider: "local",
            fences: &[],
            children: &[],
            key: &IntentKey::new("forward-test").unwrap(),
            accepted: Timestamp::UNIX_EPOCH,
            leases: &[],
            steps: &[],
            missing: &[],
            delegation: None,
            context: &ContextId::default(),
        };
        forward
            .run(serde_json::from_value(arguments.clone()).unwrap(), call)
            .await
    };
    let local = json!({"machine":"apple/ios-sim", "guest_port":27183});
    let _ = run(local.clone()).await.unwrap();
    let spec = capture.0.lock().unwrap().take().unwrap();
    assert_eq!(spec.target_host, "127.0.0.1");
    assert_eq!(spec.target_port, 27183);
    assert_eq!(spec.listen_port, 0);
    assert!(spec.upstream_http.is_none());
    assert!(spec.peer.is_none());
    assert!(
        run(json!({"machine":"apple/ios-sim", "guest_port":8080}))
            .await
            .is_err()
    );
    std::fs::remove_file(path).unwrap();
    assert!(!spec.simulator.unwrap().allows(27183));
    assert!(run(local.clone()).await.is_err());
    let mut remote = local;
    for owner in [op.daemon.id.to_string(), "   ".to_owned()] {
        remote["owner"] = json!(owner);
        assert!(run(remote.clone()).await.is_err());
    }
    remote["owner"] = json!("  peer  ");
    remote["instance"] = json!("mac-only");
    let mut bad_machine = remote.clone();
    bad_machine["machine"] = json!("apple/bad/name");
    assert!(
        serde_json::from_value::<crate::forward::ForwardArguments>(bad_machine).is_err(),
        "MachineRef must reject invalid machine name at wire deserialization"
    );
    for (field, bad) in [("listen_host", json!("0.0.0.0")), ("guest_port", json!(0))] {
        let mut invalid = remote.clone();
        invalid[field] = bad;
        assert!(run(invalid).await.is_err());
    }
    assert!(capture.0.lock().unwrap().is_none());
    let _ = run(remote).await.unwrap();
    let spec = capture.0.lock().unwrap().take().unwrap();
    assert_eq!(spec.target_host, "peer");
    assert_eq!(spec.listen_port, 0);
    assert!(spec.simulator.is_none() && spec.upstream_http.is_none());
    assert_eq!(
        spec.peer,
        Some(crate::PeerForwardTarget {
            owner: "peer".into(),
            machine: "apple/ios-sim".into(),
            instance: Some("mac-only".into()),
            port: 27183,
        })
    );
}
