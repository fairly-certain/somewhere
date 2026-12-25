//! Runs the full 23-line provider conformance suite against the ~100-line minimal 3rd-party
//! TypeScript provider (`sdk/ts/provider-sdk/examples/minimal-provider/index.ts`) over real
//! Protocol 2 stdio via `bun run`.
#![allow(
    clippy::disallowed_methods,
    reason = "integration test spawns bun and uses wall-clock timeout for RPC settling"
)]

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use sw_bundle::faults::Pipe;
use sw_bundle::frame::Conn;
use sw_bundle::limit::Limit;
use sw_bundle::role::Provider;
use sw_bundle::testing::settled;
use sw_bundle::{Forbidden, Session};
use sw_compute::{
    Action, AllocationRequest, Clock, Deps, Economics, Factory, Fault, FaultKind, Faults, Instance,
    InstanceConfig, InstanceId, InstanceRegistry, Inventory, InventoryPage, InventoryQuery,
    LifecycleAction, MachineState, ManualClock, OperationContext, ProviderEconomics, ProviderError,
    Spec, SystemClock, TransitionRequest, reason,
};
use sw_conformance::{self as conformance, Harness, Line, Outcome};
use sw_kernel_types::{
    CapabilityName, DaemonId, DaemonIdentity, EffectFuture, OperationId, RestartCount, SchemaDoc,
};
use tokio::io::BufReader;
use tokio::runtime::Handle;

const SEED: &str = "conform-seed";

/// Wraps `Pipe`'s `Faults` so fault injection (`HangBefore`, `HangAfter`, `LoseAnswer`,
/// `FailRead`) works against the in-memory provider (which makes zero external HTTP calls)
/// while `exchanges()` returns `None` (no external backing store survives an OS kill).
struct InMemoryPipeFaults {
    inner: Arc<dyn Faults>,
    fail_next_read: Arc<std::sync::atomic::AtomicBool>,
}

impl Faults for InMemoryPipeFaults {
    fn inject(&self, fault: Fault) {
        if fault.action == Action::INVENTORY && fault.kind == FaultKind::FailRead {
            self.fail_next_read
                .store(true, std::sync::atomic::Ordering::SeqCst);
            return;
        }
        self.inner.inject(fault);
    }

    fn clear(&self) {
        self.fail_next_read
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.inner.clear();
    }

    fn effects(&self, action: &Action) -> Option<usize> {
        self.inner.effects(action)
    }

    fn exchanges(&self) -> Option<usize> {
        None
    }

    fn whole_read(&self) -> bool {
        true
    }
}

struct FaultedInventory {
    inner: Arc<dyn Inventory>,
    fail_next_read: Arc<std::sync::atomic::AtomicBool>,
}

impl Inventory for FaultedInventory {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        if self
            .fail_next_read
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Box::pin(std::future::ready(Err(ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: "injected inventory read failure".into(),
            })));
        }
        self.inner.observe(query)
    }
}

struct SettledEconomics {
    runtime: Handle,
    inner: Arc<dyn Economics>,
}

impl Economics for SettledEconomics {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        let runtime = self.runtime.clone();
        let inner = self.inner.clone();
        Box::pin(async move { runtime.block_on(inner.observe()) })
    }
}

fn settle_economics(mut instance: Instance, runtime: Handle) -> Instance {
    instance.economics = instance
        .economics
        .map(|inner| Arc::new(SettledEconomics { runtime, inner }) as Arc<dyn Economics>);
    instance
}

fn block<T>(mut future: EffectFuture<'_, T>) -> T {
    use std::task::{Context, Poll, Wake, Waker};
    struct Thread(std::thread::Thread);
    impl Wake for Thread {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Thread(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
        std::thread::park_timeout(Duration::from_millis(20));
    }
}

fn seed_context(n: u128, at: jiff::Timestamp) -> OperationContext {
    OperationContext::new(
        sw_kernel_types::faults::attempt(
            // Keep the random component inside ULID's 80-bit space and disjoint from Suite's 1..N.
            OperationId::from_parts(at, (1u128 << 70) + n),
            RestartCount::ZERO,
            1,
        ),
        DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
        CapabilityName::new("conformance.seed.v1").expect("capability"),
        None,
    )
}

fn seed_machine(factory: &Factory, config: &InstanceConfig, deps: &Deps) {
    let mut registry = InstanceRegistry::new();
    registry.register(factory.clone()).expect("register");
    let instance = registry.configure(config, deps).expect("configure").clone();
    let allocator = instance.allocator.expect("allocator");
    let plan = allocator
        .plan(AllocationRequest::create(
            Some(SEED.into()),
            Spec::default(),
            None,
        ))
        .expect("plan seed");
    let op = seed_context(1, deps.clock.now());
    block(allocator.apply(&op, plan)).expect("apply seed");
}

fn unseed_machine(factory: &Factory, config: &InstanceConfig, deps: &Deps) {
    let mut registry = InstanceRegistry::new();
    registry.register(factory.clone()).expect("register");
    let instance = registry.configure(config, deps).expect("configure").clone();
    let inventory = instance.inventory.expect("inventory");
    let allocator = instance.allocator.expect("allocator");
    let page = block(inventory.observe(Default::default())).expect("observe");
    let Some(mut r) = page.find(SEED).cloned() else {
        return;
    };
    if r.state == MachineState::Running
        && let Some(lifecycle) = instance.lifecycle
    {
        let op = seed_context(2, deps.clock.now());
        block(lifecycle.transition(
            &op,
            TransitionRequest {
                resource: SEED.into(),
                action: LifecycleAction::Stop,
                generation: None,
                force: false,
            },
        ))
        .expect("stop seed");
        if let Some(stopped) = block(inventory.observe(Default::default()))
            .expect("observe after stop")
            .find(SEED)
        {
            r = stopped.clone();
        }
    }
    let plan = allocator
        .plan(AllocationRequest::Delete {
            id: r.id,
            generation: r.generation,
        })
        .expect("plan unseed");
    let op = seed_context(3, deps.clock.now());
    block(allocator.apply(&op, plan)).expect("delete seed");
}

fn minimal_provider_entry() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../sdk/ts/provider-sdk/examples/minimal-provider/index.ts")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn minimal_ts_provider_passes_full_23_line_conformance_suite() {
    let entry = minimal_provider_entry();
    assert!(
        entry.is_file(),
        "minimal provider entrypoint missing at {}",
        entry.display()
    );

    let tmp = std::env::temp_dir().join(format!("forge-minimal-conform-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("create temp manifest dir");

    let manifest_status = std::process::Command::new("bun")
        .arg("run")
        .arg(&entry)
        .arg("manifest")
        .arg(&tmp)
        .status()
        .expect("run bun manifest generation");
    assert!(
        manifest_status.success(),
        "bun run minimal-provider manifest failed: {manifest_status}"
    );

    let manifest: Value = serde_json::from_slice(
        &std::fs::read(tmp.join("manifest.json")).expect("read manifest.json"),
    )
    .expect("parse manifest.json");
    let schemas: Value = serde_json::from_slice(
        &std::fs::read(tmp.join("schemas.json")).expect("read schemas.json"),
    )
    .expect("parse schemas.json");
    let _ = std::fs::remove_dir_all(&tmp);

    let bundle = manifest["bundle"].as_str().expect("bundle id");
    let config_key = manifest["configuration"]
        .as_str()
        .expect("configuration schema key");
    let schema = SchemaDoc::parse(&schemas[config_key].to_string()).expect("schema doc");
    let provider = Provider::read(bundle, &manifest["provider"], schema).expect("read provider");
    let kind = provider.kind.clone();

    let session = Session::new(provider, Forbidden::default());

    let mut child = tokio::process::Command::new("bun")
        .arg("run")
        .arg(&entry)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn minimal TS provider via bun run");
    let stdin = child.stdin.take().expect("child stdin");
    let stdout = child.stdout.take().expect("child stdout");
    let (conn, _inbox) = Conn::open(BufReader::new(stdout), stdin);

    let hello = conn
        .call(
            "hello",
            json!({"protocol": {"min": 2, "max": 2}, "capabilities": []}),
        )
        .await
        .expect("hello handshake");
    let generation = hello["bundle"].as_str().expect("bundle digest").to_owned();
    conn.call("probe", json!({})).await.expect("probe");
    session
        .attach(conn.clone(), Arc::new(Limit::new(16)), generation, None)
        .await
        .expect("attach session");

    let wall: Arc<dyn Clock> = Arc::new(SystemClock);
    let clock = Arc::new(ManualClock::new(wall.now()));
    let pipe = Pipe::new(clock.clone(), Arc::new(|| {}));
    let runtime = Handle::current();
    let remote = session.factory();
    let inner_build = remote.build.clone();
    let pipe_for_build = pipe.clone();
    let held_pipe = pipe.clone();
    let fail_next_read = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let factory = Factory {
        build: Arc::new(move |f, c, d| {
            let mut instance = pipe_for_build.instance(inner_build(f, c, d)?);
            let fail_read = fail_next_read.clone();
            instance.faults = instance.faults.map(|inner| {
                Arc::new(InMemoryPipeFaults {
                    inner,
                    fail_next_read: fail_read.clone(),
                }) as Arc<dyn Faults>
            });
            instance.inventory = instance.inventory.map(|inner| {
                Arc::new(FaultedInventory {
                    inner,
                    fail_next_read: fail_read,
                }) as Arc<dyn Inventory>
            });
            let held = held_pipe.clone();
            let instance = settled(instance, runtime.clone(), Arc::new(move || held.held()));
            Ok(settle_economics(instance, runtime.clone()))
        }),
        ..remote
    };

    let deps = Deps::clock(clock.clone());
    let id = InstanceId::new("minimal-conform").expect("instance id");
    let config = InstanceConfig {
        id: id.clone(),
        kind,
        configuration: json!({"account_id": "minimal-conform-acct"}),
    };
    let mut harness = Harness::new(id, clock);
    harness.configuration = config.configuration.clone();
    harness.deps = deps.clone();
    harness.seeded = Some(SEED.into());
    harness.no_partial = Some(
        "in-memory provider reads all machines in one listing without per-resource RPCs".into(),
    );
    harness.synthetic_executor = true;

    let run_factory = factory.clone();
    let report = tokio::task::spawn_blocking(move || {
        seed_machine(&run_factory, &config, &deps);
        let report = conformance::run(run_factory.clone(), harness).expect("conformance run");
        unseed_machine(&run_factory, &config, &deps);
        report
    })
    .await
    .expect("conformance task join");

    let _ = child.kill().await;

    eprint!("{report}");
    assert_eq!(report.lines.len(), Line::ALL.len());
    assert_eq!(report.lines.len(), 24);
    assert!(report.failed().is_empty(), "failures:\n{report}");

    for expected_pass in [
        Line::InventoryIdentity,
        Line::UnsupportedActions,
        Line::Timeout,
        Line::Cancellation,
        Line::DuplicateIntent,
        Line::AmbiguousRemoteOutcome,
        Line::ExactTargetDeletion,
        Line::PartialObservation,
        Line::LookupAfterRestart,
        Line::RunCommand,
        Line::LargeBinaryStdin,
        Line::PostDeleteVisibility,
        Line::MetadataAndAttemptLookup,
        Line::PostDeleteTombstoneStability,
        Line::ServerTtlCeiling,
        Line::AccountScopePrivacy,
        Line::FileTransfer,
        Line::ResourceLeaks,
    ] {
        let outcome = report
            .line(expected_pass)
            .map(|l| l.outcome())
            .expect("line present");
        assert_eq!(
            outcome,
            Outcome::Passed,
            "{expected_pass} did not pass:\n{report}"
        );
    }
}
