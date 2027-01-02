//! The Apple provider kind (rust-r2.md, "The provider crates"): Apple's `container` tools on
//! an Apple silicon Mac, each guest an arm64 Linux machine in a lightweight virtual machine
//! of its own, its disk kept across stops. Every call runs through the
//! [`ProcessRunner`](sw_compute::ProcessRunner) the composition root hands the kind, under
//! a deadline, its output capped, its process group killed at the deadline (risk 5).
//!
//! - **Inventory.** `container machine ls --format json`, every machine it lists. A listing
//!   that fails is unavailable coverage, never an empty host.
//! - **Cold start and stop**, as reconcilable writes whose evidence is the listed state,
//!   because the tools keep no request key ([`instance`]).
//! - **Host checks and capacity** through [`HostReport`](sw_compute::HostReport): the
//!   container service, the pinned image, and the memory `sysctl hw.memsize` and `vm_stat`
//!   report.
//!
//! - **Run a command** (commit 16; K1 phase 4) through `container exec` against the
//!   machine's one runtime helper, which reaches a running guest and never boots one, as
//!   the configured `user` with the guest's `~/.local/bin` first on `PATH`.
//!
//! Creation, provisioning and the web proxy stay with the CLI and the installed daemon until
//! the commits that move them. The crate builds on every host; only
//! a Mac has the tools.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod allocator;
mod file_transfer;
mod guest;
mod host;
mod instance;
mod seeds;
pub mod tools;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::Deserialize;
use sw_compute::{
    Allocation, Constraints, Factory, Instance, InstanceConfig, InstanceId, Isolation, Persistence,
    ProviderError, ProviderKind, ProviderRefusal, Verb, reason,
};
use sw_kernel_types::{ProviderClass, SchemaDoc};

pub use host::{CHECKS, CapacityError, capacity};
pub use instance::{actions, generation, resource};
pub use tools::{Machine, ToolError, Tools, state};

/// The kind's name.
pub const KIND: &str = "apple";

/// An instance's configuration.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    /// The `container` CLI, `/usr/local/bin/container` when unset.
    #[serde(default)]
    container: Option<PathBuf>,
    /// The pinned OCI image machines are created from, which a host check looks for.
    #[serde(default)]
    image: Option<String>,
    /// The most memory one machine may have.
    #[serde(default)]
    max_memory_mib: Option<u32>,
    /// The machines never started or stopped; none when unset.
    #[serde(default)]
    reserved: Option<Vec<String>>,
    /// The guest user commands run as, under whose home they run: the host's user, as the
    /// machines are created. The image's default user when unset.
    #[serde(default)]
    user: Option<String>,
    /// Default vCPUs passed to `container machine create`.
    #[serde(default)]
    cpus: Option<u32>,
    /// Host home directory holding Apple container state.
    #[serde(default)]
    home: Option<PathBuf>,
    /// Directory holding published seed disks (`<seeds_dir>/<seed>/current`).
    #[serde(default)]
    seeds_dir: Option<PathBuf>,
}

const SCHEMA: &str = r#"{"type":"object","additionalProperties":false,"properties":{"container":{"type":"string"},"image":{"type":"string"},"max_memory_mib":{"type":"integer"},"reserved":{"type":"array"},"user":{"type":"string"},"cpus":{"type":"integer"},"home":{"type":"string"},"seeds_dir":{"type":"string"}}}"#;

/// The verbs the kind serves: inventory, allocate, start, stop, run, and delete.
pub const VERBS: [Verb; 6] = [
    Verb::Inventory,
    Verb::Allocate,
    Verb::Start,
    Verb::Stop,
    Verb::Run,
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

/// The kind's constraints: an arm64 Linux virtual machine per guest on an Apple silicon
/// Mac, its disk kept across stops.
pub fn constraints() -> Constraints {
    Constraints {
        architectures: vec!["arm64".into()],
        isolation: Isolation::Vm,
        persistence: Persistence::Persistent,
        max_memory_mib: None,
        allocation: Allocation::Allocate,
        hosts: vec!["darwin/arm64".into()],
        channel: false,
    }
}

/// Builds an instance over the tools its configuration names.
fn build(
    factory: &Factory,
    config: &InstanceConfig,
    deps: &sw_compute::Deps,
) -> Result<Instance, ProviderError> {
    let parsed: Configuration = serde_json::from_value(config.configuration.clone())
        .map_err(|e| configuration_error(&config.id, e))?;
    let runner = deps
        .process
        .clone()
        .ok_or_else(|| configuration_error(&config.id, "the kind needs the process runner"))?;
    let container = parsed
        .container
        .unwrap_or_else(|| PathBuf::from(tools::CONTAINER));
    if !container.is_absolute() {
        return Err(configuration_error(
            &config.id,
            format!("container {} is not an absolute path", container.display()),
        ));
    }
    let image = parsed.image.filter(|i| !i.trim().is_empty());
    let tools = Tools::new(runner, deps.clock.clone(), container);
    let mut instance = Instance::new(config.id.clone(), factory);
    let max_memory_mib = parsed.max_memory_mib.filter(|m| *m > 0);
    instance.constraints.max_memory_mib = max_memory_mib;
    let user = parsed.user.filter(|u| {
        !u.is_empty()
            && u.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    });
    let provider = Arc::new(instance::Apple {
        id: config.id.clone(),
        tools: tools.clone(),
        reserved: parsed
            .reserved
            .unwrap_or_default()
            .into_iter()
            .collect::<BTreeSet<_>>(),
        image: image.clone(),
        cpus: parsed.cpus.filter(|c| *c > 0),
        max_memory_mib,
        user: user.clone(),
        home: parsed.home,
        seeds_dir: parsed.seeds_dir,
        asked: Mutex::new(BTreeMap::new()),
    });
    let guest_exec = guest::executor(config.id.clone(), tools.clone(), user);
    instance.allocator = Some(provider.clone());
    instance.inventory = Some(provider.clone());
    instance.lifecycle = Some(provider.clone());
    instance.executor = Some(guest_exec.clone());
    instance.file_transfer = Some(Arc::new(file_transfer::AppleFileTransfer::new(
        guest_exec,
        provider.clone(),
        provider.tools.clone(),
    )));
    instance.host = Some(Arc::new(host::Host { tools, image }));
    instance.economics = Some(Arc::new(sw_compute::LocalFreeEconomics::new(Some(
        "Local Apple Virtualization containers on this Mac ($0/h, bounded by host memory).".into(),
    ))));
    Ok(instance)
}

/// The kind's factory.
pub fn factory() -> Result<Factory, FactoryError> {
    Ok(Factory {
        kind: ProviderKind::new(KIND)?,
        schema: SchemaDoc::parse(SCHEMA)?,
        verbs: VERBS.into(),
        constraints: constraints(),
        // Evidence only until its live gate proves the chain (ownership design, decision 2).
        class: ProviderClass::EvidenceOnly,
        build: Arc::new(build),
    })
}
