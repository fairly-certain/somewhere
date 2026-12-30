//! Runs the full 24-line provider conformance suite against the native Rust reference bundle
//! (`sw-reference-provider`) over real Protocol 2 stdio without any TypeScript/Bun dependency.
#![allow(
    clippy::disallowed_methods,
    reason = "integration test spawns sw-reference-provider and uses wall-clock timeout for RPC settling"
)]

use std::path::PathBuf;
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

fn reference_provider_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sw-reference-provider"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_reference_provider_passes_full_conformance_suite() {
    let bin = reference_provider_bin();
    assert!(
        bin.is_file(),
        "reference provider binary missing at {}",
        bin.display()
    );

    let tmp = std::env::temp_dir().join(format!("forge-minimal-conform-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("create temp manifest dir");

    let manifest_status = std::process::Command::new(&bin)
        .arg("manifest")
        .arg(&tmp)
        .status()
        .expect("run sw-reference-provider manifest generation");
    assert!(
        manifest_status.success(),
        "sw-reference-provider manifest failed: {manifest_status}"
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

    let mut child = tokio::process::Command::new(&bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn native sw-reference-provider");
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

#[test]
fn sw_conform_binary_runs_reference_provider_with_persistent_restart_state() {
    let conform_bin = PathBuf::from(env!("CARGO_BIN_EXE_sw-conform"));
    let provider_bin = reference_provider_bin();
    let dir = tempfile::tempdir().expect("tempdir");
    let bundle_dir = dir.path().join("bundle");
    let state_dir = dir.path().join("ref-state");
    let report_path = dir.path().join("conformance-report.json");
    std::fs::create_dir_all(&bundle_dir).expect("mkdir bundle");
    std::fs::create_dir_all(&state_dir).expect("mkdir state");

    let status = std::process::Command::new(&provider_bin)
        .arg("manifest")
        .arg(&bundle_dir)
        .status()
        .expect("generate reference manifest");
    assert!(status.success(), "manifest failed: {status}");

    let plan = json!({
        "bundle": bundle_dir,
        "executable": provider_bin,
        "configuration": {
            "account_id": "e2e-sw-conform",
            "state_dir": state_dir,
        },
        "no_partial": "reference provider lists all machines in one read",
        "report": report_path,
    });
    let plan_path = dir.path().join("plan.json");
    std::fs::write(&plan_path, serde_json::to_vec_pretty(&plan).unwrap()).expect("write plan");

    let mut child = std::process::Command::new(&conform_bin)
        .arg(&plan_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sw-conform");
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write as _;
        stdin.write_all(b"{}").expect("write empty creds");
    }
    let output = child.wait_with_output().expect("wait sw-conform");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "sw-conform failed ({}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );

    let report: Value =
        serde_json::from_slice(&std::fs::read(&report_path).expect("read report.json"))
            .expect("parse report.json");
    assert_eq!(report["counts"]["lines"], 24);
    assert_eq!(report["counts"]["failed"], 0);
    assert_eq!(report["counts"]["skipped"], 0);
    assert!(
        report["restarts"].as_u64().unwrap_or(0) >= 1,
        "expected at least one real OS process restart: {report}"
    );
    let digest = report["report_sha256"].as_str().expect("report_sha256");
    assert!(
        digest
            .strip_prefix("sha256:")
            .is_some_and(sw_extensions::installed::valid_sha256),
        "invalid report_sha256: {digest}"
    );
    let lookup_line = report["lines"]
        .as_array()
        .expect("lines")
        .iter()
        .find(|l| l["line"].as_str() == Some("lookup_after_restart"))
        .expect("lookup_after_restart line");
    let lookup_parts = lookup_line["parts"].as_array().expect("parts");
    for required_part in ["create", "delete", "start", "stop"] {
        let part = lookup_parts
            .iter()
            .find(|p| p["part"].as_str() == Some(required_part))
            .unwrap_or_else(|| panic!("missing lookup_after_restart/{required_part}"));
        assert_eq!(
            part["outcome"].as_str(),
            Some("pass"),
            "lookup_after_restart/{required_part}: {part}"
        );
    }
}

#[test]
fn cli_install_layout_loads_cleanly_via_sw_extensions_installed_load() {
    use sha2::Digest as _;

    let provider_bin = reference_provider_bin();
    let dir = tempfile::tempdir().expect("tempdir");
    let source = dir.path().join("source");
    let bundles_root = dir.path().join("state/bundles");
    std::fs::create_dir_all(&source).expect("mkdir source");

    let status = std::process::Command::new(&provider_bin)
        .arg("manifest")
        .arg(&source)
        .status()
        .expect("generate manifest");
    assert!(status.success(), "manifest failed: {status}");

    let manifest_text = std::fs::read_to_string(source.join("manifest.json")).unwrap();
    let schemas_text = std::fs::read_to_string(source.join("schemas.json")).unwrap();
    let exe_bytes = std::fs::read(&provider_bin).unwrap();
    let exe_sha: String = sha2::Sha256::digest(&exe_bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let manifest_val: Value = serde_json::from_str(&manifest_text).unwrap();
    let bundle_id = manifest_val["bundle"].as_str().unwrap();
    let manifest_digest = sw_extensions::manifest::Manifest::read(
        &manifest_text,
        &serde_json::from_str(&schemas_text).unwrap(),
    )
    .expect("parse manifest")
    .digest;
    let generation =
        sw_extensions::installed::generation(&manifest_digest, &exe_sha).expect("generation");
    let slot = sw_extensions::installed::digest_dir_name(&generation);
    assert_eq!(slot.len(), 64);

    let bundle_dir = bundles_root.join(bundle_id);
    let slot_dir = bundle_dir.join(&slot);
    std::fs::create_dir_all(&slot_dir).expect("mkdir slot");
    std::fs::write(slot_dir.join("manifest.json"), &manifest_text).unwrap();
    std::fs::write(slot_dir.join("schemas.json"), &schemas_text).unwrap();
    let dst_exe = slot_dir.join("sw-reference-provider");
    std::fs::write(&dst_exe, &exe_bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dst_exe, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let install_json = json!({
        "executable": "sw-reference-provider",
        "executable_sha256": exe_sha,
        "trust": "trusted",
    });
    std::fs::write(
        slot_dir.join("install.json"),
        serde_json::to_vec_pretty(&install_json).unwrap(),
    )
    .unwrap();
    std::fs::write(bundle_dir.join(".current"), format!("{slot}\n")).unwrap();

    let (loaded, problems) = sw_extensions::installed::load(&bundles_root);
    assert!(
        problems.is_empty(),
        "sw_extensions::installed::load problems: {problems:?}"
    );
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].manifest.id(), bundle_id);
    assert_eq!(loaded[0].generation, generation);
    let current = sw_extensions::installed::current_dir(&bundle_dir).expect(".current");
    assert_eq!(
        current.file_name().and_then(|n| n.to_str()),
        Some(slot.as_str())
    );
}
