//! `forge-conform`, the runner behind `forge provider conform` (provider-kinds-k3.md, "forge
//! provider conform"). It hosts a kind's bundle as `forged` would, outside any daemon, and runs
//! the conformance suite through it:
//!
//! 1. makes a home under `$TMPDIR` with `state` and `config/bundles/<bundle>`, and installs
//!    the bundle there as `forge provider install` would;
//! 2. starts `forge-broker`, answered from the declared destinations and the credentials
//!    `forge` passes on standard input, when the kind names an HTTPS destination;
//! 3. starts the kind's process with the module host's own spawn, so with the pinned copy, the
//!    box with no network of its own, the broker's socket and hello, and starts it again
//!    whenever it ends;
//! 4. builds the instance through the adapter, under the pipe's faults;
//! 5. runs every conformance line, writes the report, stops the process and the broker, and
//!    deletes the home.
//!
//! `forge-conform <plan.json>` reads the plan `forge` writes and a JSON object of credentials,
//! by destination, on standard input. It exits 0 when no part failed or was skipped, 1
//! otherwise, and 2 when the run could not start.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod broker;
mod fault_read;
mod home;

use home::make_home;
mod client;
mod preview;
mod report;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context as _, bail};
use serde::Deserialize;
use serde_json::Value;
use sha2::Digest as _;
use sw_bundle::faults::Pipe;
use sw_bundle::testing::settled;
use sw_bundle::{Forbidden, Session};
use sw_compute::{
    AllocationRequest, Clock, Deps, Factory, InstanceConfig, InstanceId, InstanceRegistry,
    LifecycleAction, MachineState, ManualClock, OperationContext, Spec, SystemClock,
    TransitionRequest, UnixHttp, Verb,
};
use sw_conformance::{self as conformance, Harness, Restart};
use sw_extensions::confine::Confine;
use sw_extensions::host::Standalone;
use sw_kernel_types::{CapabilityName, DaemonId, DaemonIdentity, OperationId, RestartCount};

/// The plan `forge provider conform` writes.
#[derive(Debug, Deserialize)]
struct Plan {
    /// The directory the kind's executable wrote its manifest and schemas into.
    bundle: PathBuf,
    executable: PathBuf,
    #[serde(default)]
    configuration: Value,
    #[serde(default)]
    spec: Option<Spec>,
    #[serde(default)]
    seeded: Option<String>,
    #[serde(default)]
    no_partial: Option<String>,
    #[serde(default)]
    roots: Option<PathBuf>,
    report: PathBuf,
    #[serde(default)]
    broker: Option<PathBuf>,
    /// A third party's prebuilt bundle, which runs in the second tier's box with its limits,
    /// as forged runs it (K4).
    #[serde(default)]
    untrusted: bool,
}

/// Sends SIGKILL to the provider and every process in its group.
fn kill_group(group: u32) {
    if let Some(pid) = i32::try_from(group)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
}

fn sha256(path: &Path) -> anyhow::Result<String> {
    let bytes = std::fs::read(path).with_context(|| path.display().to_string())?;
    Ok(sha2::Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// Installs the bundle into `bundles` as `forge provider install` would.
fn install(plan: &Plan, bundles: &Path) -> anyhow::Result<(String, String)> {
    let manifest: Value = serde_json::from_slice(
        &std::fs::read(plan.bundle.join("manifest.json")).context("the bundle's manifest.json")?,
    )?;
    let bundle = manifest["bundle"]
        .as_str()
        .context("the manifest names no bundle")?
        .to_owned();
    let dir = bundles.join(&bundle);
    std::fs::create_dir_all(&dir)?;
    let executable = plan
        .executable
        .file_name()
        .context("the executable has no name")?
        .to_string_lossy()
        .into_owned();
    let files = [
        (
            plan.bundle.join("manifest.json"),
            dir.join("manifest.json"),
            "manifest.json",
        ),
        (
            plan.bundle.join("schemas.json"),
            dir.join("schemas.json"),
            "schemas.json",
        ),
        (plan.executable.clone(), dir.join(&executable), "executable"),
    ];
    for (from, to, label) in files {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(files): the conformance run installs the bundle's files and executable"
        )]
        std::fs::copy(from, to).with_context(|| label.to_owned())?;
    }
    let sum = sha256(&plan.executable)?;
    // A prebuilt third party's bundle runs untrusted, as forged would run it. The run checks
    // what the kind does, not who signed it: forge provider install --untrusted checks that.
    let record = if plan.untrusted {
        serde_json::json!({"executable": executable, "executable_sha256": sum, "trust": "untrusted", "signer": "sw-conform"})
    } else {
        serde_json::json!({"executable": executable, "executable_sha256": sum, "trust": "trusted"})
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(files): the conformance run writes the install record"
    )]
    std::fs::write(dir.join("install.json"), record.to_string())?;
    Ok((bundle, sum))
}

/// The process host: starts the kind's process, attaches it to the session, serves what it
/// asks, and starts it again whenever it ends, until the run stops.
struct Host {
    session: Session,
    clock: Arc<dyn Clock>,
    stopping: AtomicBool,
    current: Mutex<Option<Arc<Standalone>>>,
    starts: AtomicU64,
    served: tokio::sync::Notify,
    ready: (Mutex<u64>, Condvar),
}

impl Host {
    async fn run(
        self: Arc<Self>,
        installed: sw_extensions::installed::Installed,
        work: PathBuf,
        confine: Confine,
        broker: Option<Arc<broker::Broker>>,
        principal: String,
    ) {
        let kill: sw_extensions::KillGroup = Arc::new(kill_group);
        while !self.stopping.load(Ordering::SeqCst) {
            let started = Standalone::start(
                &installed,
                &work,
                &kill,
                broker
                    .as_deref()
                    .map(|b| (b as &dyn sw_extensions::Brokering, principal.as_str())),
                &confine,
            )
            .await;
            let mut process = match started {
                Ok(process) => process,
                Err(error) => {
                    eprintln!("sw-conform: the kind's process did not start: {error}");
                    self.clock
                        .sleep(jiff::SignedDuration::from_millis(200))
                        .await;
                    continue;
                }
            };
            self.starts.fetch_add(1, Ordering::SeqCst);
            let conn = process.conn();
            let end: Option<sw_bundle::remote::End> = process
                .group()
                .map(|group| Arc::new(move || kill_group(group)) as sw_bundle::remote::End);
            let epoch = match self
                .session
                .attach_with_broker(
                    conn.clone(),
                    process.limit(),
                    installed.generation.to_string(),
                    end,
                    process.broker_socket(),
                )
                .await
            {
                Ok(epoch) => epoch,
                Err(error) => {
                    eprintln!("sw-conform: the instance's configuration: {error}");
                    process.stop(&kill).await;
                    self.clock
                        .sleep(jiff::SignedDuration::from_millis(200))
                        .await;
                    continue;
                }
            };
            let mut requests = process.requests();
            let process = Arc::new(process);
            *self.current.lock().unwrap_or_else(PoisonError::into_inner) = Some(process.clone());
            {
                let mut attached = self.ready.0.lock().unwrap_or_else(PoisonError::into_inner);
                *attached += 1;
            }
            self.ready.1.notify_all();
            self.served.notify_waiters();
            loop {
                tokio::select! {
                    request = async {
                        match requests.as_mut() {
                            Some(r) => r.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        let Some(request) = request else { break };
                        if !self.session.serve(epoch, &request) {
                            let _ = conn.answer(
                                request.id,
                                Err(sw_bundle::frame::RpcError {
                                    code: sw_bundle::frame::METHOD_NOT_FOUND,
                                    message: format!("{} is not served", request.method),
                                    data: None,
                                }),
                            );
                        }
                    }
                    () = process.ended() => break,
                }
            }
            self.session.detach(epoch);
            if let Some(broker) = &broker {
                sw_extensions::Brokering::close(broker.as_ref(), &principal);
            }
            process.stop(&kill).await;
        }
    }

    /// Kills the process that serves now and waits for the next to serve.
    fn restart(&self) -> Result<(), String> {
        let before = *self.ready.0.lock().unwrap_or_else(PoisonError::into_inner);
        self.session.end_process();
        let began = self.clock.awake();
        let limit = Duration::from_secs(30);
        let mut attached = self.ready.0.lock().unwrap_or_else(PoisonError::into_inner);
        while !(*attached > before && self.session.serving()) {
            let Some(left) = limit.checked_sub(self.clock.awake().saturating_sub(began)) else {
                return Err("the kind's process did not serve again within 30 seconds".into());
            };
            if left.is_zero() {
                return Err("the kind's process did not serve again within 30 seconds".into());
            }
            let (next, _) = self
                .ready
                .1
                .wait_timeout(attached, left)
                .unwrap_or_else(PoisonError::into_inner);
            attached = next;
        }
        Ok(())
    }
}

/// An operation context for the run's own writes, such as the seeded machine.
fn context(n: u128, at: jiff::Timestamp) -> anyhow::Result<OperationContext> {
    Ok(OperationContext::new(
        sw_kernel_types::faults::attempt(
            // Keep the random component inside ULID's 80-bit space and disjoint from Suite's 1..N.
            OperationId::from_parts(at, (1u128 << 70) + n),
            RestartCount::ZERO,
            1,
        ),
        DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
        // ast-grep-ignore: no-capability-literal-rust -- home(names): the conformance runner's seed Operation, which no registry row gives
        CapabilityName::new("conformance.seed.v1")?,
        None,
    ))
}

const SEED: &str = "conform-seed";

/// Makes the run's seeded machine, stopped, when the plan names none and the kind allocates.
fn seed(
    factory: &Factory,
    config: &InstanceConfig,
    deps: &Deps,
    spec: &Spec,
) -> anyhow::Result<bool> {
    if !factory.verbs.contains(&Verb::Allocate) {
        return Ok(false);
    }
    let mut registry = InstanceRegistry::new();
    registry.register(factory.clone())?;
    let instance = registry.configure(config, deps)?.clone();
    let Some(allocator) = instance.allocator.clone() else {
        return Ok(false);
    };
    let plan = allocator
        .plan(AllocationRequest::Create {
            name: Some(SEED.into()),
            spec: spec.clone(),
            purpose: None,
            metadata: Default::default(),
            ttl_seconds: None,
            reap_action: None,
            lease_until: None,
        })
        .map_err(|e| anyhow::anyhow!("the seeded machine's plan: {e}"))?;
    let op = context(1, deps.clock.now())?;
    block(allocator.apply(&op, plan)).map_err(|e| anyhow::anyhow!("the seeded machine: {e}"))?;
    Ok(true)
}

/// Deletes the run's seeded machine.
fn unseed(factory: &Factory, config: &InstanceConfig, deps: &Deps) -> anyhow::Result<()> {
    let mut registry = InstanceRegistry::new();
    registry.register(factory.clone())?;
    let instance = registry.configure(config, deps)?.clone();
    let (Some(inventory), Some(allocator)) =
        (instance.inventory.clone(), instance.allocator.clone())
    else {
        return Ok(());
    };
    let page = block(inventory.observe(sw_compute::InventoryQuery::default()))
        .map_err(|e| anyhow::anyhow!("listing: {e}"))?;
    let Some(mut r) = page.find(SEED).cloned() else {
        return Ok(());
    };
    if r.state == MachineState::Running
        && let Some(lifecycle) = instance.lifecycle.clone()
    {
        let op = context(2, deps.clock.now())?;
        block(lifecycle.transition(
            &op,
            TransitionRequest {
                resource: SEED.into(),
                action: LifecycleAction::Stop,
                generation: None,
                force: false,
            },
        ))
        .map_err(|e| anyhow::anyhow!("stopping the seeded machine: {e}"))?;
        let page = block(inventory.observe(sw_compute::InventoryQuery::default()))
            .map_err(|e| anyhow::anyhow!("listing: {e}"))?;
        if let Some(stopped) = page.find(SEED) {
            r = stopped.clone();
        }
    }
    let plan = allocator
        .plan(AllocationRequest::Delete {
            id: r.id,
            generation: r.generation,
        })
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let op = context(3, deps.clock.now())?;
    block(allocator.apply(&op, plan))
        .map_err(|e| anyhow::anyhow!("deleting the seeded machine: {e}"))?;
    Ok(())
}

/// Waits for a settled future on this blocking thread.
fn block<T>(future: sw_kernel_types::EffectFuture<'_, T>) -> T {
    futures_lite_block(future)
}

/// Polls \`future\` to its end, parking the thread between wakes.
fn futures_lite_block<T>(mut future: sw_kernel_types::EffectFuture<'_, T>) -> T {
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
        std::thread::park_timeout(Duration::from_millis(50));
    }
}

async fn run(plan_path: &Path) -> anyhow::Result<ExitCode> {
    let plan: Plan = serde_json::from_slice(
        &std::fs::read(plan_path).with_context(|| plan_path.display().to_string())?,
    )
    .context("the plan")?;
    let mut input = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut input).context("the credentials")?;
    let secrets: BTreeMap<String, String> = if input.trim().is_empty() {
        BTreeMap::new()
    } else {
        serde_json::from_str(&input).context("the credentials on standard input")?
    };

    let home = make_home()?;
    let state = home.0.join("s");
    let config = home.0.join("c");
    let bundles = config.join("bundles");
    std::fs::create_dir_all(&state)?;
    std::fs::create_dir_all(&bundles)?;
    let (bundle, executable_sha256) = install(&plan, &bundles)?;
    let (loaded, problems) = sw_extensions::installed::load(&bundles);
    if let Some(problem) = problems.first() {
        bail!("the bundle does not load: {problem}");
    }
    let installed = loaded
        .into_iter()
        .find(|i| i.manifest.id() == bundle)
        .context("the bundle did not load")?;
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(plan.bundle.join("manifest.json"))?)?;
    let socket = state.join("swd.sock");
    let providers = sw_extensions::providers(
        &bundles,
        Forbidden {
            socket: Some(socket.clone()),
            state: Some(state.clone()),
        },
        &sw_extensions::scope::Ceilings::default(),
    );
    let session = providers
        .session(&bundle)
        .cloned()
        .context("the bundle serves no provider kind")?;
    let provider = session.provider().clone();

    let wall: Arc<dyn Clock> = Arc::new(SystemClock);
    let clock = Arc::new(ManualClock::new(wall.now()));
    let pipe_session = session.clone();
    let pipe = Pipe::new(
        clock.clone(),
        Arc::new(move || {
            pipe_session.end_process();
        }),
    );
    let destinations: Vec<broker::Destination> = manifest["destinations"]
        .as_array()
        .map(|list| list.iter().map(broker::Destination::read).collect())
        .transpose()?
        .unwrap_or_default();
    let credentials = !destinations.is_empty();
    let broker = if destinations.is_empty() {
        None
    } else {
        let executable = match &plan.broker {
            Some(path) => path.clone(),
            None => std::env::current_exe()?
                .parent()
                .map(|d| d.join("sw-broker"))
                .context("sw-broker is not beside sw-conform")?,
        };
        Some(
            broker::Broker::start(
                &executable,
                plan.roots.as_deref(),
                destinations,
                secrets,
                pipe.clone(),
            )
            .await?,
        )
    };

    let host = Arc::new(Host {
        session: session.clone(),
        clock: wall.clone(),
        stopping: AtomicBool::new(false),
        current: Mutex::new(None),
        starts: AtomicU64::new(0),
        served: tokio::sync::Notify::new(),
        ready: (Mutex::new(0), Condvar::new()),
    });
    let principal = format!("bundle:{bundle}@{executable_sha256}");
    let confine = Confine {
        state: state.clone(),
        socket,
        config: config.clone(),
        // The user's service manager, through which a bundle's limits hold (K4).
        runtime: std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|d| d.is_absolute()),
        sockets: Vec::new(),
    };
    let mut hosting = tokio::task::JoinSet::new();
    hosting.spawn(host.clone().run(
        installed.clone(),
        state.join("extensions"),
        confine,
        broker.clone(),
        principal,
    ));

    let runtime = tokio::runtime::Handle::current();
    let held_pipe = pipe.clone();
    let remote = session.factory();
    let inner = remote.build.clone();
    let piping = pipe.clone();
    let settling = runtime.clone();
    let has_sockets = manifest["provider"]["sockets"]
        .as_array()
        .is_some_and(|list| !list.is_empty());
    let has_http = broker.is_some() || has_sockets;
    let factory = Factory {
        build: Arc::new(move |f, c, d| {
            let instance = piping.instance(inner(f, c, d)?);
            let instance = fault_read::wrap_if_no_http(instance, has_http);
            let held = held_pipe.clone();
            let instance = settled(instance, settling.clone(), Arc::new(move || held.held()));
            Ok(preview::settle(instance, settling.clone()))
        }),
        ..remote
    };
    let http: Arc<dyn UnixHttp> = pipe.http(Arc::new(client::UnixClient));
    let deps = Deps {
        clock: clock.clone(),
        process: None,
        http: Some(http),
        secrets: None,
    };
    let id = InstanceId::new("conform").context("an instance ID")?;
    let config_doc = InstanceConfig {
        id: id.clone(),
        kind: provider.kind.clone(),
        configuration: plan.configuration.clone(),
    };
    let mut harness = Harness::new(id, clock.clone());
    harness.configuration = plan.configuration.clone();
    harness.no_partial = plan.no_partial.clone();
    harness.spec = plan.spec.clone().unwrap_or_default();
    harness.deps = deps.clone();
    harness.ready = Some(provider.ready.clone());
    harness.credentials = credentials;
    let restarting = host.clone();
    harness.restart = Some(Restart(Arc::new(move || restarting.restart())));
    if provider.constraints.channel {
        let a = home.0.join("ch-a");
        let b = home.0.join("ch-b");
        std::fs::create_dir_all(&a)?;
        std::fs::create_dir_all(&b)?;
        harness.channels = Some([a.display().to_string(), b.display().to_string()]);
    }

    // The process serves before the suite asks it anything.
    let began = wall.awake();
    tokio::time::timeout(Duration::from_secs(30), async {
        while !session.serving() {
            let notified = host.served.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if session.serving() {
                break;
            }
            notified.await;
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("the kind's process did not serve within 30 seconds"))?;
    let started_at = wall.now();
    let seeded_by_run = plan.seeded.is_none();
    let suite_factory = factory.clone();
    let suite_spec = harness.spec.clone();
    let seeded_name = plan.seeded.clone();
    let suite_config = config_doc.clone();
    let suite_deps = deps.clone();
    let mut suite = tokio::task::JoinSet::new();
    suite.spawn_blocking(move || -> anyhow::Result<conformance::Report> {
        let mut harness = harness;
        harness.seeded = match seeded_name {
            Some(name) => Some(name),
            None => seed(&suite_factory, &suite_config, &suite_deps, &suite_spec)?
                .then(|| SEED.to_owned()),
        };
        let report = conformance::run(suite_factory.clone(), harness)?;
        if seeded_by_run {
            unseed(&suite_factory, &suite_config, &suite_deps)?;
        }
        Ok(report)
    });
    let outcome = suite
        .join_next()
        .await
        .context("the conformance suite ended without a report")??;
    let report = outcome?;
    let elapsed = wall.awake().saturating_sub(began);

    host.stopping.store(true, Ordering::SeqCst);
    let current = host
        .current
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if let Some(process) = current {
        process
            .stop(&(Arc::new(kill_group) as sw_extensions::KillGroup))
            .await;
    }
    hosting.abort_all();
    if let Some(broker) = &broker {
        broker.stop();
    }

    let summary = report::write(
        &plan.report,
        &report::Run {
            bundle: &bundle,
            version: manifest["version"].as_str().unwrap_or_default(),
            generation: &installed.generation.to_string(),
            executable_sha256: &executable_sha256,
            started_at,
            seconds: elapsed.as_secs_f64(),
            restarts: host.starts.load(Ordering::SeqCst).saturating_sub(1),
        },
        &report,
    )?;
    // The run's output goes to standard output, which forge passes on.
    std::io::Write::write_all(&mut std::io::stdout(), summary.text.as_bytes())?;
    Ok(if summary.failed == 0 && summary.skipped == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let Some(plan) = args.get(1) else {
        eprintln!("usage: sw-conform <plan.json>, with the credentials on standard input");
        return ExitCode::from(2);
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("sw-conform: a runtime: {error}");
            return ExitCode::from(2);
        }
    };
    match runtime.block_on(run(Path::new(plan))) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("sw-conform: the run could not start: {error:#}");
            ExitCode::from(2)
        }
    }
}
