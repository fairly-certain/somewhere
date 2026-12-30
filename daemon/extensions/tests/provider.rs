//! The risk K2 names first (provider-kinds-k2.md, "Risks"): a lookup that waits for a
//! restarted provider process must not hold what the restart's own start Operation needs.
//!
//! A real daemon composes the extensions and one provider bundle, whose installed executable
//! runs this test binary again as the bundle's process (`--provider`). Its kind, `filed`,
//! keeps each machine as a file outside the daemon's directories. A reconcilable write of the
//! test's own, `test.create.v1`, creates a machine through the adapter's allocator on the
//! instance's bulkhead, as the machines family's create does. The process exits during the
//! create, after it wrote the machine and before it answered. The kernel reads the outcome
//! unknown and looks the attempt up; the lookup waits while the module host records the exit
//! and starts the bundle again through `kernel.module.stop.v1` and `kernel.module.start.v1`;
//! the restarted process answers the lookup from the file, and the create settles succeeded
//! through the kernel, not a mock.
//!
//! The harness is this file's own (`harness = false`): the binary is also the bundle's
//! process, whose standard output carries only protocol frames.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use sha2::Digest as _;
use sw_compute::{
    Action, Allocation, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, Clock,
    Constraints, Deps, Factory, Instance, InstanceConfig, InstanceId, InstanceRegistry, Isolation,
    LifecycleAction, LookupContext, MachineState, OperationContext, Persistence, Platform,
    ProviderError, ProviderKind, Resource, ResourceGeneration, ResourceId, Spec, SystemClock, Verb,
};
use sw_core::{Composer, DriverConfig, Open, Started, driver};
use sw_extensions::confine::Confine;
use sw_extensions::{Settings, installed};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::revision::{HistoryOf, InterruptedHistory};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Disposition, Effect, EffectCall, EffectError, EffectFuture,
    Execute, FoldSpec, Intent, IntentKey, KernelConfig, Observation, OperationId, Principal,
    ProviderClass, Receipt, Reconcilable, RngIds, SchemaDoc, Submitted,
};

#[path = "provider/hot_reload_and_startup.rs"]
mod hot_reload_and_startup;
#[path = "support/mod.rs"]
mod support;

const BUNDLE: &str = "sw-kind-filed";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--provider") {
        std::process::exit(match sw_bundle::main(Ok::<_, String>(factory()), role()) {
            code if code == std::process::ExitCode::SUCCESS => 0,
            _ => 1,
        });
    }
    if args.get(1).map(String::as_str) == Some("--hot-provider") {
        hot_reload_and_startup::run_provider(&args);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        a_lookup_waits_for_the_restarted_process_and_the_kernel_settles_the_create().await;
        eprintln!(
            "test a_lookup_waits_for_the_restarted_process_and_the_kernel_settles_the_create ... ok"
        );
        hot_reload_and_startup::run_all().await;
    });
}

// --- the bundle's process --------------------------------------------------------------

/// The filed kind: each machine a file named for it in the configured directory, holding the
/// key of the attempt that made it.
struct Filed {
    id: InstanceId,
    dir: PathBuf,
}

fn resource(name: &str) -> Resource {
    Resource {
        id: ResourceId(name.into()),
        name: name.into(),
        external_id: None,
        generation: ResourceGeneration(1),
        state: MachineState::Stopped,
        platform: Platform::default(),
        memory_mib: None,
        actions: [LifecycleAction::Start].into(),
        idle_since: None,
        provenance: None,
        channel: None,
        address: None,
        metadata: Default::default(),
    }
}

fn name_of(request: &AllocationRequest) -> String {
    match request {
        AllocationRequest::Create { name, .. } => name.clone().unwrap_or_default(),
        AllocationRequest::Delete { id, .. } => id.0.clone(),
    }
}

impl Allocator for Filed {
    fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        Ok(AllocationPlan {
            request,
            detail: Value::Null,
        })
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        plan: AllocationPlan,
    ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>> {
        Box::pin(async move {
            let name = name_of(&plan.request);
            let _ = std::fs::write(self.dir.join(&name), op.key.as_str());
            // A fetch's create sends one request to the broker's socket hello named (K3), and
            // notes the answer and the process's environment.
            if name.starts_with("fetch") {
                let answer = sw_bundle::serve::broker()
                    .ok_or_else(|| "hello named no broker".to_owned())
                    .and_then(|socket| fetch(&socket));
                let _ = std::fs::write(
                    self.dir.join(format!("{name}.fetch")),
                    answer.unwrap_or_else(|e| format!("failed: {e}")),
                );
                let _ = std::fs::write(
                    self.dir.join(format!("{name}.env")),
                    std::env::vars()
                        .map(|(n, _)| n)
                        .collect::<Vec<_>>()
                        .join(","),
                );
            }
            // A probe's create tries the network the box left it (K3 decision 5).
            if name.starts_with("probe")
                && let Ok(address) = std::fs::read_to_string(self.dir.join("probe-addr"))
            {
                let reached = match std::net::TcpStream::connect(address.trim()) {
                    Ok(_) => "connected".to_owned(),
                    Err(e) => e.raw_os_error().unwrap_or(-1).to_string(),
                };
                let _ = std::fs::write(self.dir.join(format!("{name}.net")), reached);
            }
            // The first create of a dying machine ends the process after its effect and
            // before its answer.
            let died = self.dir.join("died");
            if name.starts_with("die") && !died.exists() {
                let _ = std::fs::write(&died, "");
                std::process::exit(9);
            }
            Ok(AllocationReceipt {
                action: Action::CREATE,
                resource: resource(&name),
                repeated: false,
                native: json!({"file": name}),
            })
        })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async move {
            let name = name_of(request);
            let observation = Observation {
                provider: self.id.to_string(),
                native: json!({"file": name}),
            };
            Ok(match std::fs::read_to_string(self.dir.join(&name)) {
                Ok(key) if key == at.key.as_str() => Disposition::Completed {
                    outcome: AllocationReceipt {
                        action: Action::CREATE,
                        resource: resource(&name),
                        repeated: true,
                        native: json!({"file": name}),
                    }
                    .receipt(&self.id),
                    observation,
                },
                _ => Disposition::absent(observation, "the directory's listing"),
            })
        })
    }
}

/// One request to the broker's socket, as the SDK's client sends it, and the answer whole.
fn fetch(socket: &Path) -> Result<String, String> {
    use std::io::{Read as _, Write as _};
    let mut stream = std::os::unix::net::UnixStream::connect(socket).map_err(|e| e.to_string())?;
    stream
        .write_all(b"GET /cloud/v1/ping HTTP/1.1\r\nHost: broker\r\nConnection: close\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let mut answer = String::new();
    stream
        .read_to_string(&mut answer)
        .map_err(|e| e.to_string())?;
    Ok(answer)
}

fn factory() -> Factory {
    Factory {
        kind: ProviderKind::new("filed").expect("a kind"),
        schema: SchemaDoc::parse(
            r#"{"type":"object","required":["dir"],"properties":{"dir":{"type":"string"}}}"#,
        )
        .expect("a schema"),
        verbs: [Verb::Allocate, Verb::Delete].into(),
        constraints: Constraints {
            architectures: vec!["amd64".into(), "arm64".into()],
            isolation: Isolation::Container,
            persistence: Persistence::Persistent,
            max_memory_mib: None,
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        class: ProviderClass::EvidenceOnly,
        build: Arc::new(|factory, config, _deps| {
            let dir = config.configuration["dir"].as_str().unwrap_or_default();
            let mut instance = Instance::new(config.id.clone(), factory);
            instance.allocator = Some(Arc::new(Filed {
                id: config.id.clone(),
                dir: PathBuf::from(dir),
            }));
            Ok(instance)
        }),
    }
}

fn role() -> sw_bundle::Role {
    sw_bundle::Role {
        bundle: BUNDLE.into(),
        version: "1".into(),
        publisher: "forge".into(),
        platforms: vec!["any".into()],
        narrowing: Default::default(),
        sockets: Vec::new(),
        ready: Vec::new(),
        economics: false,
        file_transfer: false,
        tty_attach: false,
        sealed: sw_bundle::Sealed {
            pointers: Vec::new(),
            pattern: ".".into(),
        },
        in_flight: 2,
        resources: Default::default(),
        destinations: vec![json!({
            "name": "cloud",
            "base": "https://cloud.example.com",
            "account": "CLOUD_TOKEN",
            "credential": "bearer",
        })],
    }
}

// --- the daemon ------------------------------------------------------------------------

/// The broker as the test stands in for it: it records what the module host declares, opens
/// and closes, and answers each request on a socket it opened with `ok`, noting its head.
#[derive(Debug, Default)]
struct Broker {
    declared: Mutex<Vec<(String, String, usize)>>,
    opened: Mutex<Vec<(String, PathBuf)>>,
    closed: Mutex<Vec<String>>,
    heard: Arc<Mutex<Vec<String>>>,
}

impl sw_extensions::Brokering for Broker {
    fn declare(
        &self,
        principal: &str,
        channel: &str,
        destinations: &[Value],
    ) -> Result<(), String> {
        self.declared.lock().expect("a lock").push((
            principal.to_owned(),
            channel.to_owned(),
            destinations.len(),
        ));
        Ok(())
    }

    fn open<'a>(
        &'a self,
        principal: &'a str,
        socket: &'a Path,
    ) -> EffectFuture<'a, Result<(), String>> {
        let listener = std::os::unix::net::UnixListener::bind(socket).map_err(|e| e.to_string());
        let heard = self.heard.clone();
        self.opened
            .lock()
            .expect("a lock")
            .push((principal.to_owned(), socket.to_path_buf()));
        Box::pin(async move {
            let listener = listener?;
            std::thread::spawn(move || {
                use std::io::{BufRead as _, Write as _};
                for stream in listener.incoming().flatten() {
                    let mut reader = std::io::BufReader::new(&stream);
                    let mut head = String::new();
                    while reader.read_line(&mut head).is_ok_and(|n| n > 2) {}
                    heard.lock().expect("a lock").push(head);
                    let _ = (&stream).write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                }
            });
            Ok(())
        })
    }

    fn close(&self, principal: &str) {
        self.closed
            .lock()
            .expect("a lock")
            .push(principal.to_owned());
    }
}

/// Whether the test's own grant refuses, as a Decision denied would.
static DENY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The test's own `access.grant.v1`: the grants each start dispatches, refused when DENY
/// says so.
#[derive(Debug, Default)]
struct Grants(Mutex<Vec<Value>>);

impl Execute for Grants {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        self.0.lock().expect("a lock").push(call.arguments.clone());
        Box::pin(async move {
            if DENY.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(EffectError::new(
                    sw_kernel::Code::Failed,
                    sw_kernel::Reason::new("SW_DECISION_DENIED"),
                    "the test's policy denies the grant",
                ));
            }
            Ok(Receipt {
                provider: "access".into(),
                native: json!({}),
                output: serde_json::Map::new(),
                summary: "granted".into(),
                resource_generation: None,
            })
        })
    }
}

/// The test's reconcilable write: a create through the instance's allocator, on its
/// bulkhead, as the machines family's create runs.
struct Create {
    instance: InstanceId,
    allocator: Arc<dyn Allocator>,
    clock: Arc<dyn Clock>,
}

fn request(call: &EffectCall<'_>) -> AllocationRequest {
    AllocationRequest::Create {
        name: call.arguments["name"].as_str().map(str::to_owned),
        spec: Spec::default(),
        purpose: None,
        metadata: Default::default(),
        ttl_seconds: None,
        reap_action: None,
        lease_until: None,
    }
}

impl Execute for Create {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let deadline = self.clock.now() + jiff::SignedDuration::from_secs(60);
        let op = OperationContext::of(&call, Some(deadline));
        let request = request(&call);
        Box::pin(async move {
            let plan = self.allocator.plan(request).map_err(EffectError::from)?;
            let receipt = self
                .allocator
                .apply(&op, plan)
                .await
                .map_err(EffectError::from)?;
            Ok(receipt.receipt(&self.instance))
        })
    }
}

impl Reconcilable for Create {
    fn reconcile<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        let at = LookupContext::of(&call);
        let request = request(&call);
        Box::pin(async move {
            self.allocator
                .reconcile(&at, &request)
                .await
                .map_err(EffectError::from)
        })
    }
}

fn sha256(bytes: &[u8]) -> String {
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn policy() -> Policy {
    Policy {
        // The person's statement that lets the daemon grant an installed bundle's declared
        // destinations at its module's start (K3): the shipped layer allows a daemon's own
        // write only for its kernel Operations.
        layers: vec![
            Layer::shipped("test").expect("the shipped layer"),
            Layer::parse(
                "policy.yaml",
                "layer: user\nversion: 1\nstatements:\n  - {id: daemon-grants-bundles, when: {principal: 'dmn_*', action: 'access.grant.v1'}, effect: allow}\n",
            )
            .expect("the user layer"),
        ],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            ["kernel.module.*", "test.*", "access.*"]
                .into_iter()
                .map(|action| SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: action.into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                })
                .collect(),
        )
        .expect("saved"),
        evaluator: FoldSpec {
            view: "evaluator".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .expect("a digest"),
    }
}

/// Installs the filed kind's bundle with this binary as its process.
fn install(bundles: &Path) {
    let dir = bundles.join(BUNDLE);
    sw_bundle::serve::write_manifest(&factory(), &role(), &dir).expect("the manifest");
    let me = std::env::current_exe().expect("this test binary");
    let script = format!("#!/bin/sh\nexec '{}' --provider\n", me.display());
    let executable = dir.join("filed");
    std::fs::write(&executable, &script).expect("the executable");
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    std::fs::write(
        dir.join(installed::INSTALL),
        json!({"executable": "filed", "executable_sha256": sha256(script.as_bytes()), "trust": "trusted"}).to_string(),
    )
    .expect("install.json");
}

/// Waits up to `within` for the Operation to settle, reading it again at each commit the
/// driver publishes. `within` bounds a hang; no read waits it out.
async fn settled(daemon: &sw_core::Daemon, operation: OperationId, within: Duration) -> Value {
    let mut changes = daemon.feed().changes();
    let settle = async {
        loop {
            changes.borrow_and_update();
            let read = daemon
                .operation(operation)
                .await
                .expect("a read")
                .expect("the Operation");
            if read.record.settled() {
                let error = read
                    .record
                    .result
                    .as_ref()
                    .and_then(|r| r.error.as_ref())
                    .map(|e| json!({"reason": e.reason, "message": e.message}));
                return json!({"state": read.record.state.as_str(), "error": error});
            }
            changes.changed().await.expect("the feed");
        }
    };
    bounded(within, settle)
        .await
        .unwrap_or_else(|_| panic!("{operation} never settled"))
}

pub(crate) async fn bounded<F: std::future::Future>(
    within: Duration,
    future: F,
) -> Result<F::Output, tokio::time::error::Elapsed> {
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): bounds a test wait on an event so hangs fail cleanly
    tokio::time::timeout(within, future).await
}

async fn a_lookup_waits_for_the_restarted_process_and_the_kernel_settles_the_create() {
    let home = tempfile::Builder::new()
        .prefix("fp")
        // Short, under /tmp: the broker's socket sits deep in it, and a Unix socket path
        // past 103 bytes fails on macOS, as the default temporary directory there makes it.
        .tempdir_in("/tmp")
        .expect("a home");
    let state = home.path().join("state");
    let config = home.path().join("config");
    let engine = home.path().join("engine");
    for dir in [&state, &config, &engine] {
        std::fs::create_dir_all(dir).expect("a directory");
    }
    let bundles = config.join("bundles");
    install(&bundles);
    let socket = state.join("sw-api.sock");
    let providers = sw_extensions::providers(
        &bundles,
        sw_bundle::Forbidden {
            socket: Some(socket.clone()),
            state: Some(state.clone()),
        },
        &sw_extensions::scope::Ceilings::default(),
    );
    let mut registry = InstanceRegistry::new();
    for factory in providers.factories() {
        registry.register(factory).expect("the bundle's kind");
    }
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let local = InstanceId::new("local").expect("an ID");
    let instance = registry
        .configure(
            &InstanceConfig {
                id: local.clone(),
                kind: ProviderKind::new("filed").expect("a kind"),
                configuration: json!({"dir": engine}),
            },
            &Deps::clock(clock.clone()),
        )
        .expect("the instance")
        .clone();
    let session = providers.session(BUNDLE).expect("the session").clone();
    let mut composer = Composer::new();
    composer.hints(sw_extensions::HINTS);
    let name = CapabilityName::new("test.create.v1").expect("a name");
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema");
    let mut decl = CapabilityDecl::new(
        name.clone(),
        schema.clone(),
        schema,
        Effect::ReconcilableWrite(Arc::new(Create {
            instance: local.clone(),
            allocator: instance.allocator.clone().expect("an allocator"),
            clock: clock.clone(),
        })),
        local.as_str(),
    );
    let arguments = json!({"name": "die-1"});
    decl.recovery.histories.extend([
        InterruptedHistory::own(0, arguments.clone(), sw_kernel::DispositionKind::Absent),
        InterruptedHistory::effect_ran(HistoryOf::Own { semantic: 0 }, arguments.clone()),
    ]);
    composer.capability(decl);
    let grants = Arc::new(Grants::default());
    composer.adapter("access");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("access.grant.v1").expect("a name"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        Effect::IdempotentWrite(grants.clone()),
        "access",
    ));
    composer.instance(instance);
    let broker = Arc::new(Broker::default());
    let reading = clock.clone();
    let extensions = sw_extensions::register(
        &mut composer,
        Settings {
            installed: bundles.clone(),
            compiled: Vec::new(),
            work: state.join("extensions"),
            now: Arc::new(move || reading.now()),
            kill_group: Arc::new(|group| {
                if group <= 1 {
                    return;
                }
                let _ = std::process::Command::new("kill")
                    .args(["-KILL", "--", &format!("-{group}")])
                    .status();
            }),
            brokering: Some(broker.clone()),
            confine: Confine {
                state: state.clone(),
                socket,
                config: config.clone(),
                runtime: None,
                sockets: Vec::new(),
            },
            providers,
            ceilings: sw_extensions::scope::Ceilings::default(),
            claim_types: None,
        },
    )
    .expect("the extensions register")
    .expect("a bundle is installed");
    assert!(extensions.problems.is_empty(), "{:?}", extensions.problems);
    let composition = composer.compose(1).expect("the composition");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &state.join("swd.db"),
            policy: policy(),
            kernel: KernelConfig {
                bundles: composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composition.registry, "provider")
                        .expect("the built-in bundle"),
                ),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(11)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    extensions.start_providers(&daemon).await;
    // The session is told when the bundle's process serves; the timeout bounds a hang.
    if bounded(Duration::from_secs(20), session.served())
        .await
        .is_err()
    {
        let page = daemon
            .view(sw_kernel::ViewRequest {
                view: "modules".into(),
                operation: None,
                budget: sw_kernel::Budget {
                    rows: None,
                    bytes: None,
                },
                offset: 0,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            })
            .await;
        panic!("the bundle never served: {page:?}");
    }
    let submitted = daemon
        .submit(Intent {
            principal: Principal::Person("owner@host".into()),
            delegation: None,
            parent: None,
            key: IntentKey::new("create-die-1".to_owned()).expect("a key"),
            capability: name,
            arguments,
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("the create submits");
    let operation = match submitted {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("the create was not accepted: {other:?}"),
    };
    // ast-grep-ignore: no-real-time-in-test-files -- ok(time): times the kernel's settle of the create
    let began = tokio::time::Instant::now();
    let created = settled(&daemon, operation, Duration::from_secs(60)).await;
    assert!(
        engine.join("died").exists(),
        "the process never died mid-create"
    );
    assert_eq!(created["state"], "succeeded", "{created}");
    eprintln!(
        "the create settled {} ms after it was submitted",
        began.elapsed().as_millis()
    );
    assert!(
        began.elapsed() < sw_bundle::remote::LOOKUP_WAIT,
        "the create settled only after the lookup's whole wait: {:?}",
        began.elapsed()
    );
    assert!(session.serving(), "the restarted process serves");

    // A provider bundle's process has no network of its own: its TCP connect to a listener
    // on this host's loopback reaches only the box's own loopback, where nothing listens, so
    // it fails ECONNREFUSED (111) and the listener hears nothing. The planted build runs it
    // unboxed, and it connects.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
    listener.set_nonblocking(true).expect("nonblocking");
    let address = listener.local_addr().expect("its address");
    std::fs::write(engine.join("probe-addr"), address.to_string()).expect("the address");
    let submitted = daemon
        .submit(Intent {
            principal: Principal::Person("owner@host".into()),
            delegation: None,
            parent: None,
            key: IntentKey::new("create-probe-1".to_owned()).expect("a key"),
            capability: CapabilityName::new("test.create.v1").expect("a name"),
            arguments: json!({"name": "probe-1"}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("the probe submits");
    let operation = match submitted {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("the probe was not accepted: {other:?}"),
    };
    let probed = settled(&daemon, operation, Duration::from_secs(60)).await;
    assert_eq!(probed["state"], "succeeded", "{probed}");
    let reached = std::fs::read_to_string(engine.join("probe-1.net")).expect("the probe's result");
    let heard = listener.accept().is_ok();
    if cfg!(feature = "planted") {
        assert_eq!(
            reached, "connected",
            "the planted build runs the process unboxed"
        );
        assert!(heard);
    } else {
        // Linux's empty network namespace refuses the connect (ECONNREFUSED, 111); macOS's
        // sandbox denies it outright (EPERM, 1). Either way it fails and nothing listens.
        let refused = if cfg!(target_os = "macos") {
            "1"
        } else {
            "111"
        };
        assert_eq!(
            reached, refused,
            "a provider's TCP connect reaches no host listener"
        );
        assert!(!heard, "the listener heard the boxed process");
    }
    eprintln!("a provider process's TCP connect: {reached}");

    // K3 phase 2: each start granted the bundle's one destination to its principal, the
    // executable's digest its channel, before its process ran; the socket opened in the
    // private directory, hello named it, and the process's request reached it with nothing
    // in its environment.
    let declared = broker.declared.lock().expect("a lock").clone();
    let principal = declared.first().map(|d| d.0.clone()).expect("a declare");
    assert!(
        principal.starts_with("bundle:sw-kind-filed@"),
        "{principal}"
    );
    assert!(
        declared.iter().all(|d| d.0 == principal && d.2 == 1),
        "{declared:?}"
    );
    let granted = grants.0.lock().expect("a lock").clone();
    assert!(
        !granted.is_empty()
            && granted
                .iter()
                .all(|g| *g == json!({"principal": principal, "destination": "cloud"})),
        "{granted:?}"
    );
    let opened = broker.opened.lock().expect("a lock").clone();
    assert!(
        opened
            .iter()
            .all(|(_, socket)| socket.ends_with("broker.sock")),
        "{opened:?}"
    );
    let created = |key: &str, name: &str| Intent {
        principal: Principal::Person("owner@host".into()),
        delegation: None,
        parent: None,
        key: IntentKey::new(key.to_owned()).expect("a key"),
        capability: CapabilityName::new("test.create.v1").expect("a name"),
        arguments: json!({"name": name}),
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    };
    let operation = match daemon
        .submit(created("create-fetch-1", "fetch-1"))
        .await
        .expect("the fetch submits")
    {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("the fetch was not accepted: {other:?}"),
    };
    let fetched = settled(&daemon, operation, Duration::from_secs(60)).await;
    assert_eq!(fetched["state"], "succeeded", "{fetched}");
    let answer = std::fs::read_to_string(engine.join("fetch-1.fetch")).expect("the fetch's answer");
    assert!(
        answer.starts_with("HTTP/1.1 200") && answer.ends_with("ok"),
        "{answer}"
    );
    let heard = broker.heard.lock().expect("a lock").clone();
    assert!(
        heard
            .iter()
            .any(|h| h.starts_with("GET /cloud/v1/ping HTTP/1.1")),
        "{heard:?}"
    );
    let environment = std::fs::read_to_string(engine.join("fetch-1.env")).expect("the environment");
    // The host clears the environment; the test's /bin/sh wrapper sets PWD, and macOS's
    // /bin/sh, which is bash, also SHLVL and `_`: names a shell makes, never the host's.
    assert!(
        environment
            .split(',')
            .all(|n| n.is_empty() || matches!(n, "PWD" | "SHLVL" | "_")),
        "the process's environment holds {environment}"
    );

    // A grant refused fails the next start SW_EXTENSION_GRANT with nothing spawned: no
    // socket opens, and the module's stop closed the one before.
    DENY.store(true, std::sync::atomic::Ordering::SeqCst);
    let lifecycle = |key: &str, capability: &str| Intent {
        principal: Principal::Daemon(daemon.info().id),
        delegation: None,
        parent: None,
        key: IntentKey::new(key.to_owned()).expect("a key"),
        capability: CapabilityName::new(capability).expect("a name"),
        arguments: json!({"bundle": BUNDLE}),
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    };
    for (key, capability) in [
        ("stop-denied", "kernel.module.stop.v1"),
        ("start-denied", "kernel.module.start.v1"),
    ] {
        let operation = match daemon
            .submit(lifecycle(key, capability))
            .await
            .expect("submits")
        {
            Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
            other => panic!("{key} was not accepted: {other:?}"),
        };
        let ended = settled(&daemon, operation, Duration::from_secs(60)).await;
        if capability.ends_with("start.v1") {
            assert_eq!(ended["state"], "failed", "{ended}");
            assert_eq!(ended["error"]["reason"], "SW_EXTENSION_GRANT", "{ended}");
        }
    }
    assert_eq!(
        broker.opened.lock().expect("a lock").len(),
        opened.len(),
        "a denied start opened a socket"
    );
    assert!(broker.closed.lock().expect("a lock").contains(&principal));
    eprintln!("a denied grant failed the start, and nothing was spawned");
    daemon.stop();
}
