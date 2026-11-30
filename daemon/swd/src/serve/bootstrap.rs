//! Bootstrap, tailnet join, restore export placement, registry printing and rebuild helpers
//! for `crate::serve`.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};
use sw_core::driver::Started;
use sw_core::{Composition, Exit};
use sw_federation::{Federation, Incoming, Listener, LocalApi, Node, PeerClient};
use sw_kernel::{IntentKey, OperationIntent, Principal};

use crate::SwdError;
use crate::config::{self, Config};
use crate::flags::Flags;

use super::Extras;

/// Tokio worker threads for `forged`'s runtime.
pub(crate) const WORKER_THREADS: usize = 2;

/// Explicit upper bound on Tokio's blocking thread pool (`serve/bootstrap.rs`, Phase 0).
pub(crate) const MAX_BLOCKING_THREADS: usize = 64;

/// Builds `forged`'s Tokio multi-thread runtime with explicit worker and blocking-pool bounds.
pub(crate) fn build_runtime() -> Result<tokio::runtime::Runtime, SwdError> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(WORKER_THREADS)
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .enable_all()
        .build()
        .map_err(|e| SwdError::Failed(format!("the runtime: {e}")))
}

/// Spawns the periodic Tier 0 soft-RSS monitor on `background` using the daemon's injected clock.
pub(super) fn spawn_memory_monitor(
    background: &mut tokio::task::JoinSet<()>,
    monitor: crate::memory::MemoryMonitor,
    daemon: sw_core::Daemon,
    clock: Arc<dyn sw_compute::Clock>,
    no_schedules: bool,
) {
    if no_schedules {
        return;
    }
    background.spawn(async move {
        let every = jiff::SignedDuration::from_secs(60);
        loop {
            clock.sleep(every).await;
            let _ = monitor
                .check_and_shed(&daemon, crate::memory::SHED_KEEP_SETTLED)
                .await;
        }
    });
}

/// Converts optional `placement.allowance` configuration into a compute-family
/// [`sw_family_compute::PersonAllowancePolicy`] preserving separate per-run, UTC-day,
/// and hard `max_lease_seconds` ceilings.
pub(super) fn compute_allowance_policy(
    cfg: Option<&crate::config::ComputeAllowanceConfig>,
) -> Option<sw_family_compute::PersonAllowancePolicy> {
    let cfg = cfg?;
    Some(sw_family_compute::PersonAllowancePolicy {
        allow_billing_models: cfg.allowed_cost_classes.clone(),
        max_usd_per_run: cfg.max_usd_per_run,
        max_usd_per_day: cfg.max_usd_per_day,
        max_concurrent_sandboxes: cfg.max_concurrent_sandboxes,
        max_lease_seconds: cfg.max_lease_seconds,
    })
}

/// Converts optional `placement.allowance` configuration into a machines-family
/// [`sw_family_machines::PersonAllowancePolicy`] enforced on direct `machine.create.v1`.
pub(super) fn machine_allowance_policy(
    cfg: Option<&crate::config::ComputeAllowanceConfig>,
) -> Option<sw_family_machines::PersonAllowancePolicy> {
    let cfg = cfg?;
    Some(sw_family_machines::PersonAllowancePolicy {
        allow_billing_models: cfg.allowed_cost_classes.clone(),
        max_usd_per_run: cfg.max_usd_per_run,
        max_usd_per_day: cfg.max_usd_per_day,
        max_concurrent_sandboxes: cfg.max_concurrent_sandboxes,
        max_lease_seconds: cfg.max_lease_seconds,
    })
}

/// Formats the `--check-store` inspection output for `store`.
pub(super) fn check_store_row(
    store: &Path,
    registry: &sw_kernel::Registry,
) -> Result<Value, SwdError> {
    let check = sw_kernel::inspect::check_install(store, registry)?;
    let (entries, live) = match &check {
        sw_kernel::inspect::InstallCheck::Existing(s)
        | sw_kernel::inspect::InstallCheck::Kept(s)
        | sw_kernel::inspect::InstallCheck::Converted(s) => (s.entries, s.live),
        _ => (0, 0),
    };
    Ok(json!({
        "store": store,
        "readable": !matches!(check, sw_kernel::inspect::InstallCheck::Replaced),
        "opening": check.opening(),
        "build": crate::stamp::build(),
        "entries": entries,
        "live": live,
    }))
}

/// Installs `swd.log`, the clock-aware process panic hook, and raises open-file limits.
pub(super) fn install_logging(
    state: &Path,
    clock: Arc<dyn sw_compute::Clock>,
) -> Result<PathBuf, SwdError> {
    let log = crate::log::install(state)?;
    crate::log::install_panic_hook_with_clock(state, crate::log::flight_recorder(), clock);
    match crate::limits::raise_open_files() {
        Ok((before, after)) => tracing::info!(before, after, "daemon.open_files"),
        Err(error) => {
            tracing::warn!(%error, "the open file limit could not be raised; the daemon serves at the limit it was given");
        }
    }
    Ok(log)
}

/// Where a run reads and writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    pub home: PathBuf,
    pub socket: PathBuf,
    pub store: PathBuf,
    /// The store's directory: the log, the identity and the configuration Generation.
    pub state: PathBuf,
    pub config: PathBuf,
    /// The harness's control socket, which the shipped daemon never has.
    pub control: Option<PathBuf>,
}

impl Paths {
    pub fn of(flags: &Flags) -> Result<Paths, SwdError> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| SwdError::Flags("HOME is not set".into()))?;
        let state = home.join(".local").join("state").join("somewhere");
        let socket = flags
            .socket
            .clone()
            .unwrap_or_else(|| state.join("sw-api.sock"));
        let store = flags.store.clone().unwrap_or_else(|| state.join("swd.db"));
        let state = store.parent().map_or(state, Path::to_path_buf);
        let config = config::path(flags.config.as_deref(), &home);
        Ok(Paths {
            home,
            socket,
            store,
            state,
            config,
            control: flags.control.clone(),
        })
    }
}

pub(super) fn out(value: &Value) -> Result<(), SwdError> {
    writeln!(std::io::stdout().lock(), "{value}").map_err(|e| SwdError::Failed(e.to_string()))
}

pub(super) fn composition_error(e: impl std::fmt::Display) -> SwdError {
    SwdError::Failed(format!("the composition: {e}"))
}

/// The host's node, its listener and the replicas' store, under `--tailnet`; none otherwise.
pub(super) struct Tailnet {
    pub(super) node: Option<Node>,
    pub(super) listener: Listener,
    pub(super) replicas: Option<sw_federation::store::Replicas>,
}

impl Tailnet {
    pub(super) fn off() -> Self {
        Tailnet {
            node: None,
            listener: Listener::off(),
            replicas: None,
        }
    }

    /// The host's node through its `tailscaled`, the listener following it on `fleet.port`
    /// until `stopped` turns true, and the replicas' store beside the daemon's.
    pub(super) fn join(
        extras: &dyn Extras,
        flags: &Flags,
        config: &Config,
        paths: &Paths,
        runtime: &tokio::runtime::Runtime,
        stopped: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(Tailnet, Incoming), SwdError> {
        let port = config.fleet.port.unwrap_or(sw_federation::DEFAULT_PORT);
        let api = LocalApi::new(extras.localapi(flags));
        tracing::info!(localapi = %api.endpoint(), port, "tailnet.start");
        let client = PeerClient::new(api.clone(), port, &extras.peer_roots(flags)?)
            .map_err(|e| SwdError::Failed(e.to_string()))?;
        let replicas =
            sw_federation::store::Replicas::open(&sw_federation::store::path_beside(&paths.store))
                .map_err(|e| SwdError::Failed(format!("the replicas' store: {e}")))?;
        let _entered = runtime.enter();
        let (listener, incoming) = Listener::start(api.clone(), port, stopped);
        Ok((
            Tailnet {
                node: Some(Node { api, client }),
                listener,
                replicas: Some(replicas),
            },
            incoming,
        ))
    }
}

/// Verifies the checkpoint export at `export` from its own files and places its store
/// snapshot at `store`, before anything is activated (durability delivery: "Backup bytes
/// corrupt or a required artifact/key is missing: Restore refuses activation and names the
/// missing prerequisite"). A store already at `store` is never written over.
pub(super) fn place_export(export: &Path, store: &Path) -> Result<(), SwdError> {
    use sw_family_machines::export;
    let manifest = export::verify(export).map_err(|damage| SwdError::Config {
        reason: "SW_CHECKPOINT_EXPORT_DAMAGED",
        message: format!(
            "the checkpoint export at {} does not verify, so nothing was activated: {damage}",
            export.display()
        ),
    })?;
    if store.exists() {
        return Err(SwdError::Config {
            reason: "SW_CHECKPOINT_EXPORT_FAILED",
            message: format!(
                "{} already holds a store; restore a checkpoint export only into an empty home",
                store.display()
            ),
        });
    }
    let failed = |e: std::io::Error| SwdError::Config {
        reason: "SW_CHECKPOINT_EXPORT_FAILED",
        message: format!("placing the store snapshot at {}: {e}", store.display()),
    };
    if let Some(dir) = store.parent() {
        std::fs::create_dir_all(dir).map_err(failed)?;
    }
    let from: sw_kernel::DaemonId = manifest.daemon.parse().map_err(|_| SwdError::Config {
        reason: "SW_CHECKPOINT_EXPORT_DAMAGED",
        message: format!(
            "the checkpoint export at {} names no daemon it was exported from: {:?}",
            export.display(),
            manifest.daemon
        ),
    })?;
    let bytes = std::fs::read(export.join(export::STORE)).map_err(failed)?;
    sw_store::durable::replace(store, &bytes).map_err(|e| SwdError::Config {
        reason: "SW_CHECKPOINT_EXPORT_FAILED",
        message: format!("placing the store snapshot at {}: {e}", store.display()),
    })?;
    // The placed snapshot is marked as a restore, durably and with its folder synced, before
    // anything opens it: if the daemon dies before the restore's first commit, the next start,
    // plain or not, carries the restore on instead of opening the copy as the daemon it came
    // from (durability/checkpoint.md, "The identity through a power loss").
    sw_kernel::mark_restore(store, from).map_err(|e| SwdError::Config {
        reason: "SW_CHECKPOINT_EXPORT_FAILED",
        message: format!("marking {} as a restore: {e}", store.display()),
    })?;
    tracing::warn!(export = %export.display(), checkpoint = %manifest.checkpoint, cursor = %manifest.cursor, from = %manifest.daemon, "daemon.restore_from: the export verified and its store snapshot is placed; this daemon opens it as a restore");
    Ok(())
}

/// This build's registrations as the generated Agent Skills and the descriptor counts read
/// them (rust-r2.md, commit 23): each capability's registry facts, its Describe text and its
/// input schema, and the kernel's Operation Intents, which every registry View lists beside
/// the registrations.
pub(super) fn registry_rows(composition: &Composition) -> Result<Value, SwdError> {
    let rows: Vec<Value> = composition
        .registry
        .decls()
        .map(|d| {
            let mut row = json!({
                "capability": d.name,
                "effect": d.class(),
                "when_busy": d.when_busy,
                "restart_limit": d.restart_limit,
                "schema_in": d.input.digest().to_string(),
                "schema_out": d.output.digest().to_string(),
                "timeout_seconds": d.timeout.as_secs(),
                "compensates": d.compensates(),
                "instance": d.provider,
                "leases": d.leases.iter().map(|l| l.kind).collect::<Vec<_>>(),
                "publishes": d.publishes,
                "schema": d.input.value(),
            });
            described(&mut row, &d.describe);
            row
        })
        .collect();
    let intents: Vec<Value> = sw_kernel::describe::operation_intents()
        .map_err(|e| SwdError::Failed(e.to_string()))?
        .into_iter()
        .map(|(capability, schema, mut describe)| {
            // A client names the Operation an Intent is for as its `operation` argument, as
            // the MCP export's tool takes it; the route takes it in its path instead.
            let mut input = schema.value().clone();
            input["properties"]["operation"] = json!({"type": "string"});
            if let Some(required) = input["required"].as_array_mut() {
                required.push(json!("operation"));
            }
            describe.arguments.insert(
                "operation".into(),
                sw_transport::mcp::OPERATION_ARGUMENT.into(),
            );
            let mut row = json!({
                "capability": capability,
                "effect": sw_kernel::EffectClass::IdempotentWrite,
                "schema_in": schema.digest().to_string(),
                "schema": input,
            });
            described(&mut row, &describe);
            row
        })
        .collect();
    Ok(json!({
        "registry": composition.registry.generation(),
        "rows": rows,
        "operation_intents": intents,
    }))
}

/// Writes a capability's Describe text into its printed row: the summary, the selection
/// guidance, the prerequisites, the example's arguments and what each argument means.
fn described(row: &mut Value, d: &sw_kernel::describe::Describe) {
    row["summary"] = json!(d.summary);
    row["selection"] = json!({"use_when": d.use_when, "avoid_when": d.avoid_when});
    row["prerequisites"] = d
        .prerequisites
        .iter()
        .map(|p| json!({"name": p.name, "detail": p.detail}))
        .collect();
    row["example"] = json!(d.example);
    row["arguments"] = json!(d.arguments);
}

/// The person the socket's owner is: the user and this host's short name.
pub(super) fn owner_principal() -> Result<Principal, SwdError> {
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .map_err(|_| {
            SwdError::Failed("USER is not set, so the socket's owner has no name".into())
        })?;
    let host = crate::config::short_host_name();
    format!("{user}@{host}")
        .parse()
        .map_err(|e: sw_kernel::InvalidPrincipal| SwdError::Failed(e.to_string()))
}

/// Joins the driver's OS thread on the blocking pool through a `JoinSet` owned by this future.
pub(super) async fn join_driver(
    thread: std::thread::JoinHandle<Exit>,
) -> Result<std::thread::Result<Exit>, SwdError> {
    let mut set = tokio::task::JoinSet::new();
    set.spawn_blocking(move || thread.join());
    set.join_next()
        .await
        .ok_or_else(|| SwdError::Failed("the driver: join task missing".into()))?
        .map_err(|e| SwdError::Failed(format!("the driver: {e}")))
}

/// `forged --rebuild-catalogue`: rebuilds every enrolled authority's replica through the
/// host's `tailscaled`, prints the report with the recovery time, and gives way, so the next
/// start resumes the log with the replicas rebuilt.
pub(super) async fn rebuild_catalogue(
    started: Started,
    federation: &Arc<Federation>,
) -> Result<Exit, SwdError> {
    let Started { daemon, thread, .. } = started;
    let report = sw_federation::rebuild::rebuild(federation).await;
    tracing::info!(
        seconds = report.seconds,
        authorities = report.authorities.len(),
        "federation.rebuild"
    );
    out(&serde_json::to_value(&report).map_err(|e| SwdError::Failed(e.to_string()))?)?;
    let info = daemon.info().clone();
    let key = IntentKey::new(format!("give-way-rebuild-{}", info.epoch.get()))
        .map_err(|e| SwdError::Failed(e.to_string()))?;
    if let Err(error) = daemon
        .deliver(
            info.lifetime,
            OperationIntent::GiveWay { key },
            Principal::Daemon(info.id),
        )
        .await
    {
        tracing::warn!(%error, "the rebuild's give-way was refused; stopping");
        daemon.stop();
    }
    join_driver(thread)
        .await?
        .map_err(|_| SwdError::Failed("the driver thread panicked".into()))
}

/// The protocol adapters' revisions the lifetime pins: the MCP export's and the journal
/// exports'.
pub(super) fn protocol() -> std::collections::BTreeMap<String, String> {
    std::iter::once((
        sw_transport::mcp::GENERATION.to_owned(),
        sw_transport::mcp::REVISION.to_owned(),
    ))
    .chain(
        sw_transport::export::revisions()
            .into_iter()
            .map(|(name, revision)| (name.to_owned(), revision.to_owned())),
    )
    .collect()
}

/// Builds the machines family's [`sw_family_machines::DurabilityOptions`] and startup intent
/// reconciler slot, opening the durable write-ahead `allocation-intents` store in `paths.state`
/// and wiring the daemon clock.
pub(super) fn machine_durability_options(
    paths: &Paths,
    config: &Config,
    clock: &Arc<dyn sw_compute::Clock>,
    preview_slot: &Arc<sw_family_machines::PreviewUrlSlot>,
    daily_spend: &Arc<sw_compute::DailySpendTracker>,
) -> Result<
    (
        sw_family_machines::DurabilityOptions,
        sw_family_machines::StartupIntentReconcilerSlot,
    ),
    SwdError,
> {
    let intents = Arc::new(
        sw_family_machines::intent::IntentStore::open(paths.state.join("allocation-intents"))
            .map_err(|e| composition_error(e.to_string()))?,
    );
    let slot = Arc::new(std::sync::OnceLock::new());
    let lifecycle_clock = clock.clone();
    Ok((
        sw_family_machines::DurabilityOptions {
            intents: Some(intents),
            preview_urls: Some(preview_slot.clone()),
            allowance: machine_allowance_policy(config.placement.allowance.as_ref()),
            daily_spend: Some(daily_spend.clone()),
            machine_contexts_path: Some(paths.state.join("machine-contexts.json")),
            now: Some(Arc::new(move || Some(lifecycle_clock.now()))),
            startup_reconciler: Some(slot.clone()),
            ..sw_family_machines::DurabilityOptions::default()
        },
        slot,
    ))
}

/// Startup intent reconciler bundled with the pre-`driver::open` snapshot of unsettled intents
/// so live operations dispatched by the driver thread can never have their fresh intents scanned.
#[derive(Debug)]
pub(crate) struct StartupIntents {
    pub(crate) reconciler: sw_family_machines::StartupIntentReconciler,
    pub(crate) pre_open: Vec<sw_family_machines::intent::AllocationIntent>,
}

/// Snapshots unsettled intents BEFORE `driver::open` spawns background work.
pub(crate) fn snapshot_startup_intents(
    reconciler: Option<sw_family_machines::StartupIntentReconciler>,
) -> Result<Option<StartupIntents>, SwdError> {
    let Some(reconciler) = reconciler else {
        return Ok(None);
    };
    let pre_open = reconciler
        .snapshot_unsettled()
        .map_err(|e| composition_error(e.to_string()))?;
    Ok(Some(StartupIntents {
        reconciler,
        pre_open,
    }))
}

/// Runs startup reconciliation of pre-open unsettled write-ahead allocation and restore intents
/// unless the daemon opened as a transferring store awaiting `kernel.daemon.establish.v1`,
/// skipping any operation in `recovery.interrupted` OR still non-terminal (`Live`) in the kernel.
pub(crate) async fn reconcile_startup_intents(
    intents: Option<&StartupIntents>,
    daemon: &sw_core::Daemon,
    recovery: &sw_kernel::Recovery,
) -> Vec<sw_family_machines::intent::IntentResolution> {
    if recovery.transfer.is_some() {
        return Vec::new();
    }
    let Some(intents) = intents else {
        return Vec::new();
    };
    let identity = sw_kernel::DaemonIdentity::alone(recovery.daemon);
    let mut skip: std::collections::BTreeSet<_> =
        recovery.interrupted.iter().map(|(id, _)| *id).collect();
    for candidate in &intents.pre_open {
        if skip.contains(&candidate.operation_id) {
            continue;
        }
        match daemon.operation(candidate.operation_id).await {
            Ok(Some(op_read)) => {
                if matches!(op_read.record.state, sw_kernel::OperationState::Live(_)) {
                    skip.insert(candidate.operation_id);
                }
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(
                    attempt_key = %candidate.attempt_key,
                    operation = %candidate.operation_id,
                    %error,
                    "startup intent check could not read kernel operation; preserving intent"
                );
                skip.insert(candidate.operation_id);
            }
        }
    }
    match intents
        .reconciler
        .reconcile_candidates(intents.pre_open.clone(), &identity, &skip)
        .await
    {
        Ok(resolutions) => {
            for res in &resolutions {
                match res {
                    sw_family_machines::intent::IntentResolution::Adopted {
                        intent,
                        adopted_via_lifecycle,
                        ..
                    } => tracing::info!(
                        attempt_key = %intent.attempt_key,
                        machine = %intent.target_name,
                        instance = %intent.provider_instance,
                        adopted_via_lifecycle,
                        "startup intent reconciled: adopted"
                    ),
                    sw_family_machines::intent::IntentResolution::Abandoned { intent, reason } => {
                        tracing::info!(
                            attempt_key = %intent.attempt_key,
                            machine = %intent.target_name,
                            instance = %intent.provider_instance,
                            %reason,
                            "startup intent reconciled: abandoned"
                        )
                    }
                    sw_family_machines::intent::IntentResolution::StillPending {
                        intent,
                        reason,
                    } => tracing::warn!(
                        attempt_key = %intent.attempt_key,
                        machine = %intent.target_name,
                        instance = %intent.provider_instance,
                        %reason,
                        "startup intent reconciliation deferred"
                    ),
                }
            }
            resolutions
        }
        Err(error) => {
            tracing::warn!(%error, "startup intent reconciliation failed");
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_builder_sets_bounded_blocking_pool() {
        assert_eq!(WORKER_THREADS, 2);
        assert_eq!(MAX_BLOCKING_THREADS, 64);
        let rt = build_runtime().expect("runtime should build cleanly");
        let answer = rt.block_on(async { tokio::task::spawn_blocking(|| 42usize).await.unwrap() });
        assert_eq!(answer, 42);
    }
}
