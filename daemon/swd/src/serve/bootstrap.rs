//! Bootstrap, tailnet join, restore export placement, and registry printing helpers
//! for `crate::serve`.

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};
use sw_core::{Composition, Exit};
use sw_federation::{Federation, Incoming, Listener, LocalApi, Node, PeerClient};
use sw_kernel::Principal;

use crate::SwdError;
use crate::config::{self, Config};
use crate::flags::Flags;

use super::{Composed, Extras};

impl Composed {
    /// Returns the daemon's managed mobile session authority.
    pub fn mobile_sessions(&self) -> &Arc<crate::mobile_session::MobileSessionManager> {
        &self.mobile_sessions
    }
}

pub(super) fn mobile_sessions(
    composer: &sw_core::Composer,
    paths: &Paths,
    clock: &Arc<dyn sw_compute::Clock>,
) -> Result<Arc<crate::mobile_session::MobileSessionManager>, SwdError> {
    let mgr = crate::mobile_session::MobileSessionManager::with_state_dir(
        clock.clone(),
        paths.state.join("mobile_sessions"),
    )
    .map(Arc::new)
    .map_err(SwdError::Failed)?;
    let guest_runner = crate::network_work::InstanceGuestRunner::from_composer(composer);
    let socket_dir = resolve_mobile_socket_dir(&paths.state);
    mgr.set_daemon_http_config(guest_runner, socket_dir);
    Ok(mgr)
}

pub(super) fn resolve_mobile_socket_dir(state_dir: &Path) -> PathBuf {
    use std::os::unix::fs::MetadataExt as _;
    let preferred = state_dir.join("mob");
    let probe = format!("m-{}-999999999.sock", std::process::id());
    if preferred.join(probe).as_os_str().len()
        <= crate::mobile_session::MANAGED_SESSION_SOCKET_MAX_BYTES
    {
        return preferred;
    }
    let uid = std::fs::metadata(state_dir)
        .or_else(|_| std::fs::metadata("/proc/self"))
        .map(|m| m.uid())
        .unwrap_or(0);
    PathBuf::from(format!("/tmp/sw-mob-{uid}"))
}

pub(super) fn mobile_router(
    mobile_sessions: &Arc<crate::mobile_session::MobileSessionManager>,
    owner: &sw_transport::Owner,
) -> axum::Router {
    let (guest_runner, socket_dir) = mobile_sessions
        .daemon_http_config()
        .unwrap_or_else(|| (None, resolve_mobile_socket_dir(Path::new("/tmp"))));
    crate::mobile_session::http::router(
        Arc::clone(mobile_sessions),
        guest_runner,
        socket_dir,
        owner.clone(),
    )
}

pub(super) async fn wait_stop(mut stopped: tokio::sync::watch::Receiver<bool>) {
    let _ = stopped.wait_for(|s| *s).await;
}

/// Minimum and maximum Tokio worker threads for `swd`'s runtime.
pub(crate) const MIN_WORKER_THREADS: usize = 2;
pub(crate) const MAX_WORKER_THREADS: usize = 4;

/// Computes Tokio worker thread count from host parallelism, clamped to `2..=4`.
pub(crate) fn worker_threads() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(MIN_WORKER_THREADS)
        .clamp(MIN_WORKER_THREADS, MAX_WORKER_THREADS)
}

/// Explicit upper bound on Tokio's blocking thread pool (`serve/bootstrap.rs`, Phase 0).
pub(crate) const MAX_BLOCKING_THREADS: usize = 16;

/// Loads the host config, validating it unless `validate` is false (e.g. `--print-registry`).
pub(super) fn load_config(path: &Path, validate: bool) -> Result<Config, SwdError> {
    let cfg = config::load(path)?;
    if validate {
        cfg.validate()?;
    }
    Ok(cfg)
}

/// Builds `forged`'s Tokio multi-thread runtime with explicit worker and blocking-pool bounds.
pub(crate) fn build_runtime() -> Result<tokio::runtime::Runtime, SwdError> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads())
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .enable_all()
        .build()
        .map_err(|e| SwdError::Failed(format!("the runtime: {e}")))
}

/// Spawns the periodic Tier 0 soft-RSS monitor and idle View cache eviction on `background`
/// using the daemon's injected clock.
pub(super) fn spawn_memory_monitor(
    background: &mut tokio::task::JoinSet<()>,
    monitor: crate::memory::MemoryMonitor,
    daemon: sw_core::Daemon,
    federation: Arc<Federation>,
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
            federation.evict_idle_views(clock.now());
            let _ = monitor
                .check_and_shed(&daemon, crate::memory::SHED_KEEP_SETTLED)
                .await;
        }
    });
}

/// Converts optional `placement.allowance` configuration into the shared
/// [`sw_compute::allowance::PersonAllowancePolicy`] preserving separate per-run, UTC-day,
/// and hard `max_lease_seconds` ceilings.
fn person_allowance_policy(
    cfg: Option<&crate::config::ComputeAllowanceConfig>,
) -> Option<sw_compute::allowance::PersonAllowancePolicy> {
    let cfg = cfg?;
    Some(sw_compute::allowance::PersonAllowancePolicy {
        allow_billing_models: cfg.allowed_cost_classes.clone(),
        max_usd_per_run: cfg.max_usd_per_run,
        max_usd_per_day: cfg.max_usd_per_day,
        max_concurrent_sandboxes: cfg.max_concurrent_sandboxes,
        max_lease_seconds: cfg.max_lease_seconds,
    })
}

/// Converts optional `placement.allowance` configuration into a compute-family
/// [`sw_compute::allowance::PersonAllowancePolicy`] preserving separate per-run, UTC-day,
/// and hard `max_lease_seconds` ceilings.
pub(super) fn compute_allowance_policy(
    cfg: Option<&crate::config::ComputeAllowanceConfig>,
) -> Option<sw_compute::allowance::PersonAllowancePolicy> {
    person_allowance_policy(cfg)
}

/// Converts optional `placement.allowance` configuration into a machines-family
/// [`sw_compute::allowance::PersonAllowancePolicy`] enforced on direct `machine.create.v1`.
pub(super) fn machine_allowance_policy(
    cfg: Option<&crate::config::ComputeAllowanceConfig>,
) -> Option<sw_compute::allowance::PersonAllowancePolicy> {
    person_allowance_policy(cfg)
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
        let default_state = std::env::var_os("SW_STATE_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local").join("state").join("somewhere"));
        let socket = flags
            .socket
            .clone()
            .unwrap_or_else(|| default_state.join("sw-api.sock"));
        let store = flags
            .store
            .clone()
            .or_else(|| {
                std::env::var_os("SW_STORE")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| default_state.join("swd.db"));
        let state = store.parent().map_or(default_state, Path::to_path_buf);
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

/// The socket's owner: the user the state folder belongs to, and the person `extras` names.
pub(super) fn socket_owner(
    paths: &Paths,
    extras: &dyn Extras,
) -> Result<sw_transport::Owner, SwdError> {
    use std::os::unix::fs::MetadataExt as _;
    Ok(sw_transport::Owner {
        uid: std::fs::metadata(&paths.state)
            .map_err(|e| SwdError::Failed(e.to_string()))?
            .uid(),
        principal: extras.owner_principal()?,
    })
}

/// The enrolled client devices, in their own store beside the daemon's
/// (`swd.client-devices.db`), stamped by the daemon's clock.
pub(super) fn client_devices(
    paths: &Paths,
    clock: &Arc<dyn sw_compute::Clock>,
) -> Result<Arc<sw_federation::ClientDeviceStore>, SwdError> {
    let clock = clock.clone();
    let path = sw_federation::client_devices::path_beside(&paths.store);
    let store = sw_federation::ClientDeviceStore::open(&path, Arc::new(move || clock.now()))
        .map_err(|e| SwdError::Failed(format!("the client device store: {e}")))?;
    Ok(Arc::new(store))
}

/// Wires immediate active-screen teardown whenever an enrolled client device is revoked
/// directly in `ClientDeviceStore` (in addition to the synchronous HTTP revoke handler),
/// running teardown on a supervised task owned by `background`.
pub(super) fn wire_client_device_revocation(
    background: &mut tokio::task::JoinSet<()>,
    client_devices: &sw_federation::ClientDeviceStore,
    device_seats: Arc<dyn sw_transport::DeviceSeats>,
    mut stopped: tokio::sync::watch::Receiver<bool>,
) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    client_devices.on_device_revoked(Arc::new(move |dev| {
        let _ = tx.send(dev.device_id.clone());
    }));
    background.spawn(async move {
        loop {
            let device_id = tokio::select! {
                _ = stopped.wait_for(|s| *s) => break,
                id = rx.recv() => match id {
                    Some(id) => id,
                    None => break,
                },
            };
            if let Err(err) = device_seats.revoke_client_device(device_id.clone()).await {
                tracing::warn!(
                    %device_id,
                    reason = %err.reason,
                    error = %err.message,
                    "client_devices.on_device_revoked: screen teardown failed"
                );
            }
        }
    });
}

/// The tailnet listener's half of the lifetime: its federation, the connections it accepts
/// under `--tailnet`, and the person a redeemed controller is enrolled for.
pub(super) struct TailnetServing {
    pub(super) federation: Arc<Federation>,
    pub(super) incoming: Option<Incoming>,
    pub(super) stop: tokio::sync::watch::Receiver<bool>,
    pub(super) gate: Option<sw_federation::PeerGate>,
    pub(super) owner: Principal,
    pub(super) clock: Arc<dyn sw_compute::Clock>,
}

/// Serves the peer routes and, beside them, enrolled client devices under dual evidence (G3)
/// on the tailnet listener, and greets enrolled peers. The client app is set before the
/// listener serves its first request.
fn serve_tailnet(
    background: &mut tokio::task::JoinSet<()>,
    tailnet: TailnetServing,
    client_devices: &Arc<sw_federation::ClientDeviceStore>,
    transport: &sw_transport::Transport,
) {
    let Some(incoming) = tailnet.incoming else {
        return;
    };
    let federation = tailnet.federation.clone();
    if let Some(device_seats) = transport.device_seats() {
        let devices: Arc<dyn sw_transport::ClientDevices> = client_devices.clone();
        let clock = tailnet.clock.clone();
        federation.set_tailnet_client_app(sw_federation::tailnet_clients::TailnetClientApp {
            client: sw_transport::remote_client_app(transport.clone(), devices),
            redeem: sw_transport::seat_redeem_app(transport),
            spki: Arc::new(move |key_id: &str| device_seats.controller_spki(key_id)),
            now: Arc::new(move || clock.now().as_second()),
        });
    }
    let (stop, gate) = (tailnet.stop, tailnet.gate);
    background.spawn(async move {
        let _ = sw_federation::serve_gated(federation, incoming, stop, gate).await;
    });
}

/// Spawns pre-sleep goodbye observation and, when compiled with `--features iroh` and
/// explicitly enabled by operator config, the opt-in sovereign `iroh` carrier.
#[allow(unused_variables)]
pub(super) fn spawn_carriers(
    background: &mut tokio::task::JoinSet<()>,
    log_path: &std::path::Path,
    tailnet: TailnetServing,
    client_devices: Arc<sw_federation::ClientDeviceStore>,
    transport: sw_transport::Transport,
    stopped: tokio::sync::watch::Receiver<bool>,
) {
    let federation = tailnet.federation.clone();
    #[cfg(feature = "iroh")]
    let clock = tailnet.clock.clone();
    super::devices::presleep::spawn(background, federation.clone(), stopped.clone());
    if let Some(device_seats) = transport.device_seats() {
        let devices: Arc<dyn sw_transport::ClientDevices> = client_devices.clone();
        device_seats.attach(sw_transport::SeatAttachment::ClientDevices(
            devices,
            tailnet.owner.clone(),
        ));
        wire_client_device_revocation(background, &client_devices, device_seats, stopped.clone());
    }
    serve_tailnet(background, tailnet, &client_devices, &transport);
    #[cfg(feature = "iroh")]
    {
        let state_dir = log_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."));
        crate::iroh_carrier::spawn_if_configured(
            background,
            state_dir,
            federation,
            client_devices,
            transport,
            clock,
            stopped,
        );
    }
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

pub(super) type FederationSlot = Arc<std::sync::OnceLock<Arc<sw_federation::Federation>>>;

pub(super) type MachineDurabilitySetup = (
    sw_family_machines::DurabilityOptions,
    sw_family_machines::StartupIntentReconcilerSlot,
    FederationSlot,
);

/// Builds the machines family's [`sw_family_machines::DurabilityOptions`] and startup intent
/// reconciler slot, opening the durable write-ahead `allocation-intents` store in `paths.state`
/// and wiring the daemon clock.
pub(super) fn machine_durability_options(
    paths: &Paths,
    config: &Config,
    clock: &Arc<dyn sw_compute::Clock>,
    preview_slot: &Arc<sw_family_machines::PreviewUrlSlot>,
    daily_spend: &Arc<sw_compute::DailySpendTracker>,
    inventory_freshness: sw_family_machines::InventoryFreshnessSlot,
    provider_access: Arc<dyn sw_family_machines::ProviderAccessPolicy>,
) -> Result<MachineDurabilitySetup, SwdError> {
    let intents = Arc::new(
        sw_family_machines::intent::IntentStore::open(paths.state.join("allocation-intents"))
            .map_err(|e| composition_error(e.to_string()))?,
    );
    let slot = Arc::new(std::sync::OnceLock::new());
    let federation_slot: Arc<std::sync::OnceLock<Arc<sw_federation::Federation>>> =
        Arc::new(std::sync::OnceLock::new());
    let liveness_fed = federation_slot.clone();
    let owner_liveness: sw_family_machines::options::OwnerLivenessOracle =
        Arc::new(move |owner_daemon, now| {
            let Some(federation) = liveness_fed.get() else {
                return sw_family_machines::reap::OwnerLiveness::Unknown;
            };
            let Some(link) = federation.links.link(owner_daemon) else {
                return sw_family_machines::reap::OwnerLiveness::Unknown;
            };
            let last_hb = link.last().and_then(|a| a.heartbeat_at.or(Some(a.at)));
            let draining = link.last().is_some_and(|a| a.meta.draining);
            let reachable = !draining && link.is_reachable(now);
            sw_family_machines::reap::OwnerLiveness::from_heartbeat(
                last_hb,
                reachable,
                now,
                sw_federation::DEFAULT_LIVENESS_THRESHOLD,
            )
        });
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
            inventory_freshness: Some(inventory_freshness),
            provider_access: Some(provider_access),
            // Layer-3 cross-daemon reaping stays fail-closed (designated_reaper=false, empty
            // scopes & qualifications) until a host/provider is explicitly qualified.
            owner_liveness: Some(owner_liveness),
            ..sw_family_machines::DurabilityOptions::default()
        },
        slot,
        federation_slot,
    ))
}

/// Makes `dir`, readable by its owner alone.
pub(super) fn private_dir(dir: &Path) -> Result<(), SwdError> {
    std::fs::create_dir_all(dir)
        .and_then(|()| std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)))
        .map_err(|e| SwdError::Failed(format!("{}: {e}", dir.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_builder_sets_bounded_blocking_pool() {
        let workers = worker_threads();
        assert!(
            (MIN_WORKER_THREADS..=MAX_WORKER_THREADS).contains(&workers),
            "worker_threads={workers} outside {MIN_WORKER_THREADS}..={MAX_WORKER_THREADS}"
        );
        assert_eq!(MAX_BLOCKING_THREADS, 16);
        let rt = build_runtime().expect("runtime should build cleanly");
        let answer = rt.block_on(async { tokio::task::spawn_blocking(|| 42usize).await.unwrap() });
        assert_eq!(answer, 42);
    }

    #[test]
    fn load_config_skips_validation_only_when_requested() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(&cfg_path, "[vpn.pool]\neviction = \"error\"\n").expect("write");
        assert!(load_config(&cfg_path, false).is_ok());
        assert!(load_config(&cfg_path, true).is_err());
    }
}
