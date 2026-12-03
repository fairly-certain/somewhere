//! Integration tests proving fake-provider fidelity upgrades:
//! 1. Preservation of `metadata`, `lease_until`, and `reap_action` on `AllocationRequest::Create`,
//!    `RestoreInto::New`, seeded resources, and `World::make_running_with_metadata`.
//! 2. `Economics::observe` fault-injection knobs (`hang`, `delay`, `auth_error`,
//!    `transient_error`) both via configuration/setter and via `Faults::inject` on
//!    `action: "economics"`.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: uses ManualClock and synchronous future polling"
)]

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use jiff::{SignedDuration, Timestamp};
use serde_json::json;
#[cfg(feature = "faults")]
use sw_compute::{Action, Fault, FaultKind};
use sw_compute::{
    AllocationRequest, CaptureRequest, Deps, InstanceConfig, InstanceId, InstanceRegistry,
    InventoryQuery, ManualClock, OperationContext, ProviderError, ProviderKind, ReapAction,
    RestoreInto, Spec, reason,
};
use sw_kernel_types::{Attempt, CapabilityName, DaemonId, DaemonIdentity};
use sw_provider_fake::EconomicsFault;

fn poll_once<F: Future>(future: &mut std::pin::Pin<&mut F>) -> Poll<F::Output> {
    let mut cx = Context::from_waker(Waker::noop());
    future.as_mut().poll(&mut cx)
}

fn ready<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    match poll_once(&mut future) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("expected immediate Ready"),
    }
}

fn op(id: &str, capability: &str) -> OperationContext {
    let attempt: Attempt = serde_json::from_value(json!({
        "operation": id,
        "restart": 0,
        "fence": 1
    }))
    .expect("valid attempt");
    OperationContext::new(
        attempt,
        DaemonIdentity::alone(DaemonId::from_parts(Timestamp::UNIX_EPOCH, 1)),
        CapabilityName::new(capability).expect("valid capability"),
        None,
    )
}

fn configure(
    clock: Arc<ManualClock>,
    configuration: serde_json::Value,
) -> (sw_provider_fake::Fake, sw_compute::Instance) {
    let captured = Arc::new(std::sync::Mutex::new(None));
    let slot = Arc::clone(&captured);
    let factory = sw_provider_fake::factory_with(Arc::new(move |_, fake| {
        *slot.lock().expect("lock slot") = Some(fake.clone());
    }))
    .expect("fake factory");
    let mut registry = InstanceRegistry::new();
    registry.register(factory).expect("register factory");
    let instance = registry
        .configure(
            &InstanceConfig {
                id: InstanceId::new("fake").expect("valid instance id"),
                kind: ProviderKind::new(sw_provider_fake::KIND).expect("valid provider kind"),
                configuration,
            },
            &Deps::clock(clock),
        )
        .expect("configure fake instance")
        .clone();
    let fake = captured
        .lock()
        .expect("lock captured")
        .clone()
        .expect("fake built");
    (fake, instance)
}

#[test]
fn create_restore_seed_and_world_preserve_metadata_lease_until_and_reap_action() {
    let clock = Arc::new(ManualClock::new("2026-11-28T10:00:00Z".parse().unwrap()));
    let (fake, instance) = configure(
        clock,
        json!({
            "resources": [{
                "name": "seeded-managed",
                "state": "stopped",
                "metadata": {
                    "sw.managed": "true",
                    "sw.lease_until": "2026-11-28T10:15:00Z",
                    "sw.reap_action": "delete",
                    "sw.owner_daemon": "dmn_01JBQB3C4D5E6F7G8H9J0K1M2N"
                }
            }]
        }),
    );

    // 1. Seeded resource preserves metadata from configuration.
    let seeded = fake.resource("seeded-managed").expect("seeded resource");
    assert_eq!(
        seeded.metadata.get("sw.managed").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        seeded.metadata.get("sw.lease_until").map(String::as_str),
        Some("2026-11-28T10:15:00Z")
    );
    assert_eq!(
        seeded.metadata.get("sw.reap_action").map(String::as_str),
        Some("delete")
    );

    // 2. AllocationRequest::Create preserves metadata AND stamps lease_until + reap_action.
    let allocator = instance.allocator.as_ref().unwrap();
    let lease: Timestamp = "2026-11-28T10:30:00Z".parse().unwrap();
    let mut custom_meta = BTreeMap::new();
    custom_meta.insert("sw.managed".into(), "true".into());
    custom_meta.insert("custom.ticket".into(), "INT-9999".into());
    let plan = allocator
        .plan(AllocationRequest::Create {
            name: Some("ephemeral-1".into()),
            spec: Spec::default(),
            purpose: Some("offload".into()),
            metadata: custom_meta,
            ttl_seconds: Some(1800),
            reap_action: Some(ReapAction::Delete),
            lease_until: Some(lease),
        })
        .unwrap();
    let create_op = op("op_01JBQB3C4D5E6F7G8H9J0K1M2N", "machine.create.v1");
    let receipt = ready(allocator.apply(&create_op, plan)).unwrap();
    assert_eq!(
        receipt
            .resource
            .metadata
            .get("sw.managed")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        receipt
            .resource
            .metadata
            .get("custom.ticket")
            .map(String::as_str),
        Some("INT-9999")
    );
    assert_eq!(
        receipt
            .resource
            .metadata
            .get("sw.lease_until")
            .map(String::as_str),
        Some("2026-11-28T10:30:00Z")
    );
    assert_eq!(
        receipt
            .resource
            .metadata
            .get("sw.reap_action")
            .map(String::as_str),
        Some("delete")
    );

    // Inventory observe returns the exact same metadata.
    let inventory = instance.inventory.as_ref().unwrap();
    let page = ready(inventory.observe(InventoryQuery {
        names: vec!["ephemeral-1".into()],
        ..InventoryQuery::default()
    }))
    .unwrap();
    assert_eq!(page.resources.len(), 1);
    assert_eq!(page.resources[0].metadata, receipt.resource.metadata);

    // 3. Capture + RestoreInto::New also preserves metadata, lease_until, and reap_action.
    let captures = instance.captures.as_ref().unwrap();
    let cap_op = op("op_01JBQB3C4D5E6F7G8H9J0K1M2P", "machine.checkpoint.v1");
    let captured = ready(captures.apply(
        &cap_op,
        CaptureRequest::Capture {
            resource: "ephemeral-1".into(),
            generation: None,
        },
    ))
    .unwrap();
    let restore_op = op("op_01JBQB3C4D5E6F7G8H9J0K1M2Q", "machine.create.v1");
    let restore_lease: Timestamp = "2026-11-28T11:00:00Z".parse().unwrap();
    let restored = ready(captures.apply(
        &restore_op,
        CaptureRequest::Restore {
            capture: captured.capture,
            into: RestoreInto::New {
                name: "ephemeral-clone".into(),
                spec: Spec::default(),
                metadata: BTreeMap::from([("sw.managed".into(), "true".into())]),
                reap_action: Some(ReapAction::Stop),
                lease_until: Some(restore_lease),
            },
        },
    ))
    .unwrap();
    assert_eq!(
        restored
            .resource
            .metadata
            .get("sw.lease_until")
            .map(String::as_str),
        Some("2026-11-28T11:00:00Z")
    );
    assert_eq!(
        restored
            .resource
            .metadata
            .get("sw.reap_action")
            .map(String::as_str),
        Some("stop")
    );

    // 4. World::make_running_with_metadata preserves metadata on lifecycle-created machines.
    fake.world().make_running_with_metadata(
        "world-created",
        BTreeMap::from([
            ("sw.managed".into(), "true".into()),
            ("sw.lease_until".into(), "2026-11-28T12:00:00Z".into()),
            ("sw.reap_action".into(), "delete".into()),
        ]),
    );
    let world_machine = fake.resource("world-created").expect("world machine");
    assert_eq!(
        world_machine.metadata.get("sw.managed").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        world_machine
            .metadata
            .get("sw.reap_action")
            .map(String::as_str),
        Some("delete")
    );
}

#[test]
fn economics_observe_fault_injection_supports_hang_delay_auth_and_transient_errors() {
    let clock = Arc::new(ManualClock::new("2026-11-28T10:00:00Z".parse().unwrap()));
    let (fake, instance) = configure(
        Arc::clone(&clock),
        json!({
            "economics_fault": {
                "kind": "auth_error",
                "message": "token revoked"
            }
        }),
    );
    let econ = instance.economics.as_ref().unwrap();

    // 1. Standing auth_error from configuration.
    let err = ready(econ.observe()).expect_err("auth_error must fail");
    assert!(
        matches!(err, ProviderError::Refused(ref r) if r.reason == reason::SW_PROVIDER_CREDENTIALS_EXPIRED && r.message == "token revoked"),
        "unexpected error: {err:?}"
    );

    // 2. Clearing via setter recovers observation.
    fake.set_economics_fault(None);
    let ok = ready(econ.observe()).expect("recovered after clear");
    assert_eq!(ok.currency, "USD");

    // 3. Standing transient_error via setter.
    fake.set_economics_fault(Some(EconomicsFault::TransientError {
        message: Some("upstream 503".into()),
    }));
    let err = ready(econ.observe()).expect_err("transient_error must fail");
    assert!(
        matches!(err, ProviderError::Failed { reason: ref r, ref message } if *r == reason::SW_PROVIDER_FAILED && message == "upstream 503"),
        "unexpected error: {err:?}"
    );

    // 4. Standing hang via setter stays Pending (triggers ECON_OBSERVE_TIMEOUT in callers).
    fake.set_economics_fault(Some(EconomicsFault::Hang));
    {
        let mut fut = std::pin::pin!(econ.observe());
        assert!(poll_once(&mut fut).is_pending(), "hang must stay Pending");
        assert!(
            poll_once(&mut fut).is_pending(),
            "hang must stay Pending on repoll"
        );
    }

    // 5. Standing delay waits on ManualClock until advanced, then succeeds.
    fake.set_economics_fault(Some(EconomicsFault::Delay { delay_ms: 9_000 }));
    {
        let mut fut = std::pin::pin!(econ.observe());
        assert!(
            poll_once(&mut fut).is_pending(),
            "must wait before 9s elapse"
        );
        clock.advance(SignedDuration::from_secs(5));
        assert!(poll_once(&mut fut).is_pending(), "still pending at 5s");
        clock.advance(SignedDuration::from_secs(4));
        let delayed = match poll_once(&mut fut) {
            Poll::Ready(Ok(val)) => val,
            other => panic!("expected Ready(Ok) after 9s, got {other:?}"),
        };
        assert_eq!(delayed.currency, "USD");
    }
    fake.set_economics_fault(None);
}

#[cfg(feature = "faults")]
#[test]
fn economics_observe_honors_faults_inject_and_clear() {
    let clock = Arc::new(ManualClock::new("2026-11-28T10:00:00Z".parse().unwrap()));
    let (fake, instance) = configure(
        clock,
        json!({
            "economics_fault": {
                "kind": "auth_error",
                "message": "initial revoked"
            }
        }),
    );
    let econ = instance.economics.as_ref().unwrap();
    let faults = instance.faults.as_ref().unwrap();

    // Faults::clear() clears standing economics_fault configured via forge.yaml.
    assert!(ready(econ.observe()).is_err());
    faults.clear();
    assert!(ready(econ.observe()).is_ok());

    // One-shot Faults::inject on action "economics" (the exact /faults control route path).
    faults.inject(Fault::once(FaultKind::HangBefore, Action::new("economics")));
    {
        let mut fut = std::pin::pin!(econ.observe());
        assert!(
            poll_once(&mut fut).is_pending(),
            "HangBefore on economics must hang"
        );
    }
    assert!(ready(econ.observe()).is_ok());

    faults.inject(Fault::once(FaultKind::FailRead, Action::new("economics")));
    let err = ready(econ.observe()).expect_err("FailRead on economics must fail");
    assert!(
        matches!(err, ProviderError::Failed { reason: ref r, .. } if *r == reason::SW_PROVIDER_FAILED),
        "unexpected error: {err:?}"
    );
    assert!(ready(econ.observe()).is_ok());

    // Standing fault set programmatically is also cleared by Faults::clear().
    fake.set_economics_fault(Some(EconomicsFault::Hang));
    faults.clear();
    assert!(ready(econ.observe()).is_ok());
}
