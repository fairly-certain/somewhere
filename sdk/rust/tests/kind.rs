//! The SDK's own tests: a kind written on it passes the conformance suite in this process, a
//! verb declared and left at its default fails, a verb not declared is not served, an absence
//! a kind answers for a run reads unknown, and a kind's manifest is the checked-in fixture.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

mod ledger;

use std::sync::Arc;

use ledger::Ledger;
use sw_compute::{
    Clock as _, Deps, InstanceConfig, InstanceId, InstanceRegistry, LookupContext, ManualClock,
    OperationContext, ProviderKind, RunRequest,
};
use sw_conformance::{self as conformance, Harness, Outcome};
use sw_kernel_types::{
    CapabilityName, DaemonId, DaemonIdentity, Disposition, OperationId, RestartCount,
};
use sw_sdk::serde_json::{Value, json};
use sw_sdk::{
    Allocation, Attempted, Constraints, Describe, Found, Isolation, Kind, Lookup, Package, Page,
    Persistence, ProviderError, Query, Read, Refusal, Setup, Verb,
};

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(
        "2026-11-14T12:00:00Z".parse().expect("an instant"),
    ))
}

fn now<T>(future: impl std::future::Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    {
        std::task::Poll::Ready(value) => value,
        std::task::Poll::Pending => panic!("the call waited"),
    }
}

/// The ledger kind passes every line the suite can run in this process. The parts that need
/// a fault are skipped here: an instance in process takes no fault points, and
/// `forge provider conform` injects them at the pipe.
#[test]
fn a_kind_on_the_sdk_passes_the_suite_in_process() {
    let dir = tempfile_dir();
    let clock = clock();
    let configuration = json!({"ledger": dir.join("ledger.json")});
    // A seeded machine, made before the suite runs, as a person's machine would be.
    let seeding = instance_named::<Ledger>("ledger", configuration.clone());
    let allocator = seeding.allocator.clone().expect("an allocator");
    let plan = allocator
        .plan(sw_compute::AllocationRequest::Create {
            name: Some("seed".into()),
            spec: sw_compute::Spec::default(),
            purpose: None,
            metadata: Default::default(),
            ttl_seconds: None,
            reap_action: None,
            lease_until: None,
        })
        .expect("a plan");
    now(allocator.apply(&context(1 << 64), plan)).expect("seeded");
    let mut harness = Harness::new(InstanceId::new("ledger").expect("an ID"), clock.clone());
    harness.configuration = configuration;
    harness.seeded = Some("seed".into());
    harness.synthetic_executor = true;
    let report = conformance::run(sw_sdk::factory::<Ledger>().expect("a factory"), harness)
        .expect("the suite runs");
    eprint!("{report}");
    let (mut passed, mut skipped) = (0, 0);
    for line in &report.lines {
        for (part, outcome) in &line.parts {
            match outcome {
                Outcome::Passed => passed += 1,
                Outcome::Skipped(why) => {
                    skipped += 1;
                    assert!(
                        why.contains("fault")
                            || why.contains("channel")
                            || why.contains("paused")
                            || why.contains("both a start and a stop")
                            || why.contains("synthetic executor"),
                        "{}/{part} skipped for another reason: {why}",
                        line.line
                    );
                }
                Outcome::NotDeclared(_) => skipped += 1,
                Outcome::Failed(why) => panic!("{}/{part}: {why}", line.line),
            }
        }
    }
    eprintln!("{passed} passed, {skipped} skipped in process");
    assert!(passed >= 20, "only {passed} parts passed");
}

fn tempfile_dir() -> std::path::PathBuf {
    // The process and a count within it name each folder apart.
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "forge-sdk-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    // A folder left by an earlier process of the same number is emptied first.
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a directory");
    dir
}

/// A kind that declares a start and a stop and leaves both at the SDK's default.
#[derive(Debug)]
struct Lazy;

#[derive(Debug, sw_sdk::serde::Deserialize, sw_sdk::schemars::JsonSchema)]
#[serde(crate = "sw_sdk::serde")]
#[schemars(crate = "sw_sdk::schemars")]
struct Nothing {}

impl Kind for Lazy {
    type Config = Nothing;
    const NAME: &'static str = "lazy";
    const VERBS: &'static [Verb] = &[Verb::Inventory, Verb::Start, Verb::Stop];

    fn describe() -> Describe {
        Describe::new(Constraints {
            architectures: vec!["amd64".into()],
            isolation: Isolation::Container,
            persistence: Persistence::Persistent,
            max_memory_mib: None,
            allocation: Allocation::Enroll,
            hosts: Vec::new(),
            channel: false,
        })
    }

    fn configure(_: Nothing, _: Setup) -> Result<Lazy, Refusal> {
        Ok(Lazy)
    }

    async fn list(&self, _: &Read, _: Query) -> Result<Page, ProviderError> {
        let mut resource = sw_sdk::Resource {
            id: sw_sdk::ResourceId("res_lazy_one".into()),
            name: "one".into(),
            external_id: None,
            generation: sw_sdk::ResourceGeneration(1),
            state: sw_sdk::MachineState::Stopped,
            platform: sw_sdk::Platform::default(),
            memory_mib: None,
            actions: sw_sdk::LifecycleAction::both(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: Default::default(),
        };
        resource.platform.os = "linux".into();
        Ok(Page {
            resources: vec![resource],
            coverage: vec![sw_sdk::PageCoverage {
                scope: sw_sdk::CoverageScope::Inventory,
                status: sw_sdk::CoverageStatus::Checked,
                complete: true,
                detail: None,
            }],
            ..Page::default()
        })
    }

    async fn lookup(&self, _: &Lookup, _: Attempted) -> Result<Found, ProviderError> {
        Ok(Found::absent("the lazy kind keeps a record of nothing"))
    }
}

fn instance<K: Kind>(configuration: Value) -> sw_compute::Instance {
    instance_named::<K>("one", configuration)
}

fn instance_named<K: Kind>(id: &str, configuration: Value) -> sw_compute::Instance {
    let mut registry = InstanceRegistry::new();
    registry
        .register(sw_sdk::factory::<K>().expect("a factory"))
        .expect("registered");
    registry
        .configure(
            &InstanceConfig {
                id: InstanceId::new(id).expect("an ID"),
                kind: ProviderKind::new(K::NAME).expect("a kind"),
                configuration,
            },
            &Deps::clock(clock()),
        )
        .expect("configured")
        .clone()
}

fn context(n: u128) -> OperationContext {
    OperationContext::new(
        sw_kernel_types::faults::attempt(
            OperationId::from_parts(clock().now(), n),
            RestartCount::ZERO,
            1,
        ),
        DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
        CapabilityName::new("conformance.call.v1").expect("a name"),
        None,
    )
}

/// A planted bug: a kind that keeps its records in its process's memory answers a lookup
/// after a restart from nothing, so the suite fails it at lookup-after-restart.
#[test]
fn a_lookup_that_answers_from_memory_fails_after_a_restart() {
    let dir = tempfile_dir();
    let mut harness = Harness::new(InstanceId::new("forgetful").expect("an ID"), clock());
    harness.configuration = json!({"ledger": dir.join("ledger.json"), "memory": true});
    harness.restart = Some(conformance::Restart(Arc::new(|| {
        ledger::forget();
        Ok(())
    })));
    let report = conformance::run(sw_sdk::factory::<Ledger>().expect("a factory"), harness)
        .expect("the suite runs");
    let failed = report.failed();
    assert!(
        failed.contains(&conformance::Line::LookupAfterRestart),
        "the suite passed a kind that forgets its records:\n{report}"
    );
}

/// A verb declared and left at its default refuses before any effect, so the suite fails it.
#[test]
fn a_declared_verb_left_at_its_default_fails_conformance() {
    let lazy = instance::<Lazy>(json!({}));
    let lifecycle = lazy.lifecycle.clone().expect("a declared start is served");
    let refused = now(lifecycle.transition(
        &context(1),
        sw_compute::TransitionRequest {
            resource: "one".into(),
            action: sw_compute::LifecycleAction::Start,
            generation: None,
            force: false,
        },
    ));
    match refused {
        Err(ProviderError::Refused(refusal)) => {
            assert_eq!(
                refusal.reason,
                sw_sdk::reason::SW_PROVIDER_ACTION_UNSUPPORTED
            );
            assert!(refusal.message.contains("default"), "{}", refusal.message);
        }
        other => panic!("a default start answered {other:?}"),
    }
    let mut harness = Harness::new(InstanceId::new("lazy").expect("an ID"), clock());
    harness.configuration = json!({});
    let report = conformance::run(sw_sdk::factory::<Lazy>().expect("a factory"), harness)
        .expect("the suite runs");
    assert!(
        !report.failed().is_empty(),
        "the suite passed a kind whose declared start is its default:\n{report}"
    );
}

/// A verb the kind does not declare is not served at all, so a caller is refused before any
/// effect reaches the kind.
#[test]
fn an_undeclared_verb_is_not_served() {
    let lazy = instance::<Lazy>(json!({}));
    assert!(lazy.allocator.is_none());
    assert!(lazy.executor.is_none());
    assert!(lazy.captures.is_none());
    assert!(lazy.ready.is_none());
    assert!(sw_sdk::factory::<Lazy>().expect("a factory").verbs.len() == 3);
}

/// A run leaves nothing in a machine's state, so an absence the kind answers for one reads
/// unknown and the kernel never runs it again.
#[test]
fn an_absence_for_a_run_reads_unknown() {
    let lazy_run = instance::<Ledger>(json!({"ledger": tempfile_dir().join("l.json")}));
    let executor = lazy_run.executor.clone().expect("an executor");
    let at = LookupContext::new(
        context(9).attempt,
        DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
        CapabilityName::new("conformance.call.v1").expect("a name"),
    );
    let request = RunRequest::home("m", ["true"], jiff::SignedDuration::from_secs(5));
    match now(executor.reconcile(&at, &request)) {
        Ok(Disposition::Unknown { .. }) => {}
        other => panic!("a run's absence answered {other:?}"),
    }
}

/// The manifest the ledger kind's executable would write is the checked-in fixture.
#[test]
fn a_kinds_manifest_is_its_fixture() {
    let package = Package {
        bundle: "sw-kind-ledger",
        version: "0.1.0",
        authors: "Forge <forge@example.com>",
    };
    let (manifest, schemas) = sw_sdk::manifest::manifest::<Ledger>(&package).expect("a manifest");
    let written = json!({"manifest": manifest, "schemas": schemas});
    let fixture =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/ledger-manifest.json");
    if std::env::var_os("SOMEWHERE_SDK_BLESS").is_some() {
        std::fs::create_dir_all(fixture.parent().expect("a parent")).expect("a directory");
        let text = sw_sdk::serde_json::to_string_pretty(&written).expect("JSON") + "\n";
        std::fs::write(&fixture, text).expect("the fixture");
    }
    let text = std::fs::read_to_string(&fixture).expect("testdata/ledger-manifest.json");
    let checked: Value = sw_sdk::serde_json::from_str(&text).expect("JSON");
    assert_eq!(
        checked, written,
        "rerun with SOMEWHERE_SDK_BLESS=1 to write the fixture"
    );
    assert_eq!(manifest["publisher"], "Forge");
    assert_eq!(manifest["provider"]["class"], "evidence_only");
}
