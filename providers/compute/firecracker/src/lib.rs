//! The Firecracker provider kind (rust-r2.md, "The provider crates"): a typed client of
//! `sw-machined`'s private HTTP socket, the Linux host runtime another team owns, reached
//! only through the [`UnixHttp`](sw_compute::UnixHttp) the composition root hands the
//! kind. An instance lists every ticket machine cloned from a published application base,
//! and the older imported machines its configuration names, from the runtime's records and
//! observations ([`members`]), and starts and stops them cold.
//!
//! - **Recorded first.** The runtime's API has no schema outside its Go structs (risk 6), so
//!   every type in [`wire`] decodes the exchanges recorded live from the runtime under
//!   `testdata/runtime/`, and the fixture tests fail first when the runtime changes.
//! - **Known runtimes only.** Every call reads `/v1/status` and refuses a runtime whose
//!   protocol or capabilities this build does not know.
//! - **Reconcilable start and stop.** A start carries a request ID derived from its
//!   Operation, which the runtime keys its launch by, so the reconcile read after a lost
//!   answer or a killed daemon finds the launch in the runtime's history. A stop's reconcile
//!   read is the machine's observed state.
//! - **A Generation without a counter.** The runtime keeps no version per machine, so a
//!   machine's Generation is the milliseconds of the newest change the runtime recorded,
//!   which only moves forward.
//!
//! - **No machine lifecycle.** The kind allocates nothing. A create, provision or refresh of
//!   one of its machines is the managed guest lifecycle program, which the machines family runs for
//!   the instances the composition root gives it (K1 phase 5). The kind is told no stage.
//!
//! - **Direct guest control** (Phase P1 of `provisioning-on-verbs.md`): a command runs its
//!   argument vector in a running machine directly over `sw-machined`'s chunked
//!   `guest-control` stream using `forge-guest-protocol`, which never wakes a machine and
//!   never shells out to the `forge` CLI. The kind is told nothing of what the command is for.
//!
//! - **Warm workspace calls** (fast-agent-workspace-plan.md, Phase 2): typed file and command
//!   calls go over one persistent guest-control protocol v2 session per running machine
//!   ([`pool`]), shared by concurrent calls and dropped on a stop, a delete or a new boot. A
//!   guest that speaks v1 only is served by the executor fallback.
//!
//! Suspension and resume stay with the installed daemon until the commits that move them.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod allocator;
mod captures;
#[cfg(test)]
mod captures_metadata_tests;
mod captures_reconcile;
mod client;
mod clones_cache;
mod file_transfer;
mod guest;
mod guest_cas;
mod guest_stream;
mod guest_version;
pub mod host;
mod instance;
mod members;
mod metadata;
mod pool;
mod ready;
mod reconcile;
mod send_file;
mod wire_fs;
mod workspace_fs;
pub use host::{
    ActiveVmAccounting, CHECKS as HOST_CHECKS, CapacityError, active_vm_accounting,
    capacity_from_meminfo, parse_meminfo,
};
pub use ready::STEP_RUNTIME;
pub mod wire;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use serde::Deserialize;
use sw_compute::{
    Allocation, Constraints, Factory, Instance, InstanceConfig, InstanceId, Isolation, Persistence,
    ProviderError, ProviderKind, ProviderRefusal, Verb, reason,
};
use sw_kernel_types::{ProviderClass, SchemaDoc};

pub use client::{Runtime, RuntimeError};
pub use instance::{
    HistoryAbsence, RequestRetention, RuntimeGeneration, actions, generation, request_id, resource,
    state,
};
pub use members::{Inconsistent, Member, members};

/// The kind's name.
pub const KIND: &str = "firecracker";

/// Where the runtime listens unless an instance's configuration says otherwise.
pub const DEFAULT_SOCKET: &str = "/run/sw-machined/api.sock";

/// An instance's configuration.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    /// The runtime's socket.
    #[serde(default)]
    socket: Option<PathBuf>,
    /// The imported machines the instance manages besides the published clones it finds
    /// itself, by the runtime's machine ID: the host's `firecracker.imported_machine_ids`.
    #[serde(default)]
    imported_machine_ids: Vec<String>,
    /// The guests' architecture, the host's when unset.
    #[serde(default)]
    arch: Option<String>,
    /// Legacy optional `forge` executable path accepted until `forged --forge` is retired.
    #[serde(default, rename = "forge")]
    _forge: Option<PathBuf>,
    /// Optional path where per-machine metadata (`forge.context`, `forge.reap_action`,
    /// `forge.lease_until`, custom metadata) is persisted across provider reopens.
    #[serde(default)]
    metadata_path: Option<PathBuf>,
}

const SCHEMA: &str = r#"{"type":"object","additionalProperties":false,"properties":{"socket":{"type":"string"},"imported_machine_ids":{"type":"array"},"arch":{"type":"string"},"forge":{"type":"string"},"metadata_path":{"type":"string"}}}"#;

/// The verbs the kind serves: all eight compute verbs over `sw-machined`'s socket.
pub const VERBS: [Verb; 8] = [
    Verb::Inventory,
    Verb::Allocate,
    Verb::Start,
    Verb::Stop,
    Verb::Run,
    Verb::Capture,
    Verb::Restore,
    Verb::Delete,
];

/// Why the factory could not be described.
#[derive(Debug, thiserror::Error)]
pub enum FactoryError {
    #[error(transparent)]
    Identity(#[from] sw_compute::InvalidIdentity),
    #[error(transparent)]
    Schema(#[from] sw_kernel_types::RegistryError),
}

fn configuration_error(id: &InstanceId, problem: impl std::fmt::Display) -> ProviderError {
    ProviderRefusal::new(
        reason::SW_PROVIDER_CONFIGURATION,
        format!("the {id} instance's configuration: {problem}"),
    )
    .into()
}

pub(crate) fn runtime_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The kind's constraints: a microVM per guest on a Linux host, disks kept across stops.
pub fn constraints() -> Constraints {
    Constraints {
        architectures: vec!["amd64".into(), "arm64".into()],
        isolation: Isolation::Vm,
        persistence: Persistence::Persistent,
        max_memory_mib: None,
        allocation: Allocation::Allocate,
        hosts: vec!["linux/amd64".into(), "linux/arm64".into()],
        // A machine made from a capture takes a broker channel, which the runtime relays to
        // its guest over vsock where it lists broker-channels (F181).
        channel: true,
    }
}

/// Durable atomic write callback injected by the composition root (e.g. `sw_store::durable::replace`)
/// so `forge-provider-firecracker` stays free of `forge-store` while persisting machine metadata safely.
pub type MetadataPersist = Arc<dyn Fn(&std::path::Path, &[u8]) -> Result<(), String> + Send + Sync>;

/// Builds an instance over the runtime its configuration names.
fn build(
    factory: &Factory,
    config: &InstanceConfig,
    deps: &sw_compute::Deps,
    metadata_persist: Option<MetadataPersist>,
) -> Result<Instance, ProviderError> {
    let parsed: Configuration = serde_json::from_value(config.configuration.clone())
        .map_err(|e| configuration_error(&config.id, e))?;
    if let Some(bad) = parsed
        .imported_machine_ids
        .iter()
        .find(|id| !runtime_id(id))
    {
        return Err(configuration_error(
            &config.id,
            format!("{bad:?} is not a runtime machine ID of 32 lowercase hexadecimal digits"),
        ));
    }
    if parsed.metadata_path.is_some() && metadata_persist.is_none() {
        return Err(configuration_error(
            &config.id,
            "metadata_path requires a durable persist hook via factory_with_persist",
        ));
    }
    let http = deps.http.clone().ok_or_else(|| {
        configuration_error(
            &config.id,
            "the kind needs the HTTP client for Unix sockets",
        )
    })?;
    let socket = parsed
        .socket
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET));
    let mut instance = Instance::new(config.id.clone(), factory);
    if let Some(arch) = parsed.arch {
        if !instance.constraints.architectures.contains(&arch) {
            return Err(configuration_error(
                &config.id,
                format!("arch {arch} is not one the kind runs"),
            ));
        }
        instance.constraints.architectures = vec![arch];
    }
    let guest = guest::GuestChannel {
        socket: socket.clone(),
    };
    let guest_socket = socket.clone();
    let host_runtime = Runtime::new(http.clone(), socket.clone(), deps.clock.clone());
    instance.ready = Some(Arc::new(ready::Checklist {
        runtime: Runtime::new(http.clone(), socket.clone(), deps.clock.clone()),
    }));
    let metadata_path = parsed.metadata_path;
    let initial_metadata = metadata::load_persisted(metadata_path.as_deref());
    let provider = Arc::new(instance::Firecracker {
        id: config.id.clone(),
        runtime: Runtime::new(http, socket, deps.clock.clone()),
        clock: deps.clock.clone(),
        configured: parsed
            .imported_machine_ids
            .into_iter()
            .collect::<BTreeSet<_>>(),
        guest,
        generation: std::sync::Mutex::new(None),
        runtime_known: std::sync::atomic::AtomicBool::new(false),
        exec_ids: std::sync::Mutex::new(std::collections::HashMap::new()),
        guest_versions: std::sync::Mutex::new(std::collections::HashMap::new()),
        cached_clones: crate::clones_cache::ClonesCache::new(),
        machine_metadata: std::sync::Mutex::new(initial_metadata),
        metadata_path,
        metadata_persist,
        workspace: Arc::new(pool::MuxPool::new(
            Box::new(pool::RuntimeDial {
                socket: guest_socket,
            }),
            deps.clock.clone(),
        )),
    });
    let host = Arc::new(host::Host::new(
        host_runtime,
        deps.clock.clone(),
        Arc::downgrade(&provider),
    ));
    instance.host = Some(host.clone());
    instance.economics = Some(host);
    let fc_fs = Arc::new(workspace_fs::FirecrackerFs::new(
        provider.clone(),
        sw_compute::ExecutorFsFallback::new(provider.clone()).with_clock(deps.clock.clone()),
    ));
    instance.workspace_fs = Some(fc_fs.clone());
    instance.file_transfer = Some(Arc::new(file_transfer::FirecrackerFileTransfer::new(
        provider.clone(),
        fc_fs.clone(),
    )));
    instance.guest_cas = Some(Arc::new(guest_cas::FirecrackerGuestCas::new(fc_fs)));
    instance.allocator = Some(provider.clone());
    instance.executor = Some(provider.clone());
    instance.inventory = Some(provider.clone());
    instance.captures = Some(provider.clone());
    instance.lifecycle = Some(provider);
    Ok(instance)
}

fn factory_inner(persist: Option<MetadataPersist>) -> Result<Factory, FactoryError> {
    Ok(Factory {
        kind: ProviderKind::new(KIND)?,
        schema: SchemaDoc::parse(SCHEMA)?,
        verbs: VERBS.into(),
        constraints: constraints(),
        // Evidence only until its live gate proves the chain (ownership design, decision 2).
        class: ProviderClass::EvidenceOnly,
        build: Arc::new(move |fac, cfg, deps| build(fac, cfg, deps, persist.clone())),
    })
}

/// The kind's factory (in-memory metadata only unless `factory_with_persist` is used).
pub fn factory() -> Result<Factory, FactoryError> {
    factory_inner(None)
}

/// The kind's factory with a durable atomic file-replace callback for `metadata_path`.
pub fn factory_with_persist(persist: MetadataPersist) -> Result<Factory, FactoryError> {
    factory_inner(Some(persist))
}
