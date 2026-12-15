//! The docker kind as a provider bundle's process (provider-kinds-k2.md, phase 2): the
//! bundle's checked-in manifest is the one its executable writes, and the provider
//! conformance suite passes every part through `sw-kind-docker` run as a real process,
//! over the fake engine, with the suite's fault layer at the daemon's `deps.http`.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use crate::common;

use std::path::Path;
use std::sync::Arc;

use common::{FakeEngine, Faulting, IMAGE, clock};
use serde_json::{Value, json};
use sw_bundle::testing::{Counting, Spawned, provider, settled_factory};
use sw_bundle::{Forbidden, Session};
use sw_compute::{
    AllocationRequest, Deps, Faults, InstanceConfig, InstanceId, InstanceRegistry,
    OperationContext, ProviderKind, Spec, UnixHttp,
};
use sw_conformance::{self as conformance, Harness, Line, Outcome};
use sw_kernel_types::{CapabilityName, OperationId, RestartCount};

const PREFIX: &str = "forge-docker-test-";

/// The seeded machine's attempt, far from the suite's own.
const SEED: u128 = 1 << 64;

fn config() -> Value {
    json!({"image": IMAGE, "prefix": PREFIX, "command": ["sleep", "3600"]})
}

#[test]
fn the_checked_in_bundle_is_the_one_its_executable_writes() {
    let (manifest, schemas) = sw_bundle::role::manifest(
        &sw_provider_docker::factory().expect("the factory"),
        &sw_sdk::manifest::role::<sw_provider_docker::Docker>(&sw_provider_docker::package()),
    );
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("bundle");
    let read = |name: &str| -> Value {
        let text = std::fs::read_to_string(dir.join(name)).expect("a checked-in file");
        serde_json::from_str(&text).expect("JSON")
    };
    assert_eq!(
        read("manifest.json"),
        manifest,
        "bundle/manifest.json is stale: run sw-kind-docker manifest providers/compute/docker/bundle"
    );
    assert_eq!(
        read("schemas.json"),
        json!(schemas),
        "bundle/schemas.json is stale"
    );
}

fn context(clock: &sw_compute::ManualClock, n: u128) -> OperationContext {
    use sw_compute::Clock as _;
    OperationContext::new(
        sw_kernel_types::faults::attempt(
            OperationId::from_parts(clock.now(), n),
            RestartCount::ZERO,
            1,
        ),
        sw_kernel_types::DaemonIdentity::alone(sw_kernel_types::DaemonId::from_parts(
            jiff::Timestamp::UNIX_EPOCH,
            1,
        )),
        CapabilityName::new("conformance.call.v1").expect("a name"),
        None,
    )
}

#[test]
fn the_conformance_suite_passes_every_line_through_the_process() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime");
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let layer = Faulting::new(fake.clone(), PREFIX);
    let counting = Counting::new(layer.clone());
    // The seeded machine and a paused one, made by the kind compiled into this test over the
    // same engine.
    let compiled = {
        let mut registry = InstanceRegistry::new();
        registry
            .register(sw_provider_docker::factory().expect("the factory"))
            .expect("registered");
        registry
            .configure(
                &InstanceConfig {
                    id: InstanceId::new("docker-test").expect("an ID"),
                    kind: ProviderKind::new("docker").expect("a kind"),
                    configuration: config(),
                },
                &Deps {
                    clock: clock.clone(),
                    process: None,
                    http: Some(fake.clone()),
                    secrets: None,
                },
            )
            .expect("configured")
            .clone()
    };
    let allocator = compiled.allocator.clone().expect("an allocator");
    for (n, name) in [(SEED, "seed"), (SEED + 1, "paused")] {
        let plan = allocator
            .plan(AllocationRequest::Create {
                name: Some(name.into()),
                spec: Spec::default(),
                purpose: None,
                metadata: Default::default(),
                ttl_seconds: None,
                reap_action: None,
                lease_until: None,
            })
            .expect("a plan");
        common::now(allocator.apply(&context(&clock, n), plan)).expect("made");
    }
    let started = compiled.lifecycle.clone().expect("a lifecycle");
    common::now(started.transition(
        &context(&clock, SEED + 2),
        sw_compute::TransitionRequest {
            resource: "paused".into(),
            action: sw_compute::LifecycleAction::Start,
            generation: None,
        },
    ))
    .expect("started");
    fake.set_status("forge-docker-test-paused", "paused");

    let factory = sw_provider_docker::factory().expect("the factory");
    let session = Session::new(
        provider(
            &factory,
            &sw_sdk::manifest::role::<sw_provider_docker::Docker>(&sw_provider_docker::package()),
        ),
        Forbidden::default(),
    );
    let mut process = runtime
        .block_on(Spawned::start(
            Path::new(env!("CARGO_BIN_EXE_sw-kind-docker")),
            &session,
            &factory,
            16,
        ))
        .expect("the bundle's process starts");
    let held = counting.clone();
    let mut remote = settled_factory(
        session.factory(),
        runtime.handle().clone(),
        Arc::new(move || held.held()),
    );
    let build = remote.build.clone();
    let faults: Arc<dyn Faults> = layer.clone();
    let preview_handle = runtime.handle().clone();
    remote.build = Arc::new(move |factory, config, deps| {
        let mut instance = build(factory, config, deps)?;
        // The fault layer takes the suite's fault points at the daemon's side of deps.http.
        instance.faults = Some(faults.clone());
        let handle = preview_handle.clone();
        instance.preview = instance.preview.map(|inner| {
            struct SettledPreview(tokio::runtime::Handle, Arc<dyn sw_compute::Preview>);
            impl sw_compute::Preview for SettledPreview {
                fn resolve<'a>(
                    &'a self,
                    machine: &'a str,
                    port: u16,
                ) -> sw_kernel_types::EffectFuture<
                    'a,
                    Result<sw_compute::PreviewAccess, sw_compute::ProviderError>,
                > {
                    let handle = self.0.clone();
                    let inner = self.1.clone();
                    let machine = machine.to_owned();
                    Box::pin(async move { handle.block_on(inner.resolve(&machine, port)) })
                }
            }
            Arc::new(SettledPreview(handle, inner)) as Arc<dyn sw_compute::Preview>
        });
        Ok(instance)
    });
    let mut harness = Harness::new(
        InstanceId::new("docker-test").expect("an ID"),
        clock.clone(),
    );
    harness.configuration = config();
    harness.seeded = Some("seed".into());
    let http: Arc<dyn UnixHttp> = counting;
    harness.deps = Deps {
        clock: clock.clone(),
        process: None,
        http: Some(http),
        secrets: None,
    };
    // The fake engine binds a channel by its path only.
    harness.channels = Some(["/fake/channel-a".into(), "/fake/channel-b".into()]);
    let report = conformance::run(remote, harness).expect("the suite runs");
    eprint!("{report}");
    let mut parts = 0;
    for line in &report.lines {
        for (part, outcome) in &line.parts {
            parts += 1;
            let excused = matches!(
                (line.line, outcome),
                (Line::KilledMidCall, Outcome::Skipped(_))
                    | (Line::CredentialsExpired, Outcome::NotDeclared(_))
                    | (Line::PreviewAccess, Outcome::NotDeclared(_))
                    | (Line::ServerTtlCeiling, Outcome::NotDeclared(_))
                    | (Line::AccountScopePrivacy, Outcome::NotDeclared(_))
            );
            if !excused {
                assert_eq!(*outcome, Outcome::Passed, "{}: {part}", line.line);
            }
        }
    }
    eprintln!(
        "{} lines, {parts} parts, every one passed through the process",
        report.lines.len()
    );
    assert_eq!(report.lines.len(), Line::ALL.len());
    assert!(
        fake.archive_calls() > 0,
        "native Docker archive API must be exercised through sw-kind-docker"
    );
    let left: Vec<String> = fake
        .containers()
        .into_iter()
        .map(|c| c.name)
        .filter(|n| n != "forge-docker-test-seed" && n != "forge-docker-test-paused")
        .collect();
    assert!(left.is_empty(), "the suite left {left:?}");
    runtime.block_on(process.kill());
}
