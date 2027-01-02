//! The `hostdir` compute provider kind: enroll-only local host directories running at
//! `Isolation::Process` and `Allocation::Enroll` with bounded `WorkspaceFs` confinement
//! and tracked process-group execution.
//!
//! - **Inventory.** Lists every enrolled folder with `isolation=network_only`,
//!   `mode=enrolled`, `root`, optional `routes_file`, and optional `realm`.
//! - **Run.** Runs commands directly in the enrolled folder inside a tracked process group
//!   (`process_group(0)`), never deleting files on detach.
//! - **WorkspaceFs.** Strictly confined to `canonical_root` with traversal, symlink escape,
//!   special-file, and sensitive-subpath refusals.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests use filesystem, process, and clock helpers"
    )
)]

mod exec;
mod file_transfer;
mod file_transfer_io;
mod fs;
mod fs_patch;
mod fs_patch_tx;
mod fs_read;
mod fs_search;
mod managed_services;
mod registry;
mod routes_validate;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_file_transfer;
#[cfg(test)]
mod tests_hardening;
#[cfg(test)]
mod tests_hardening_io;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use serde::Deserialize;
use sw_compute::{
    Allocation, Constraints, CoverageScope, Deps, Factory, Instance, InstanceConfig, InstanceId,
    Inventory, InventoryPage, InventoryQuery, Isolation, LocalFreeEconomics, MachineState,
    PageCoverage, Persistence, Platform, ProviderError, ProviderKind, ProviderRefusal, Resource,
    ResourceGeneration, ResourceId, Verb, reason,
};
use sw_kernel_types::{CoverageStatus, EffectFuture, ProviderClass, SchemaDoc};

pub use registry::{EnrolledEntry, HostdirRegistry};

/// The kind's name.
pub const KIND: &str = "hostdir";

/// The verbs the kind serves: inventory and run only (enroll-only, no allocator or delete).
pub const VERBS: &[Verb] = &[Verb::Inventory, Verb::Run];

const SCHEMA: &str = r#"{"type":"object","additionalProperties":false,"properties":{"state_dir":{"type":"string"},"enrolments":{"type":"object","additionalProperties":{"type":"object","additionalProperties":false,"required":["path"],"properties":{"path":{"type":"string"},"realm":{"type":"string"},"routes":{"type":"array","items":{"type":"string"}}}}}}}"#;

/// Static seed entry in an instance's configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolledSpec {
    pub path: PathBuf,
    #[serde(default)]
    pub realm: Option<String>,
    #[serde(default)]
    pub routes: Vec<String>,
}

/// An instance's configuration.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    /// Directory storing `enrolments.json` and per-enrolment `routes/<name>` files.
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
    /// Static seed enrolments loaded when the instance is built.
    #[serde(default)]
    pub enrolments: BTreeMap<String, EnrolledSpec>,
}

/// Why the factory could not be described.
#[derive(Debug, thiserror::Error)]
pub enum FactoryError {
    #[error(transparent)]
    Identity(#[from] sw_compute::InvalidIdentity),
    #[error(transparent)]
    Schema(#[from] sw_kernel_types::RegistryError),
}

pub(crate) fn current_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn current_host() -> String {
    format!("{}/{}", std::env::consts::OS, current_arch())
}

/// The kind's constraints: process isolation on the current host, persistent enrolled folders.
pub fn constraints() -> Constraints {
    Constraints {
        architectures: vec![current_arch().to_owned()],
        isolation: Isolation::Process,
        persistence: Persistence::Persistent,
        max_memory_mib: None,
        allocation: Allocation::Enroll,
        hosts: vec![current_host()],
        channel: false,
    }
}

fn configuration_error(id: &InstanceId, problem: impl std::fmt::Display) -> ProviderError {
    ProviderRefusal::new(
        reason::SW_PROVIDER_CONFIGURATION,
        format!("the {id} instance's configuration: {problem}"),
    )
    .into()
}

/// Opens a durable [`HostdirRegistry`] backed by `state_dir`.
pub fn shared_registry(state_dir: PathBuf) -> Result<HostdirRegistry, ProviderError> {
    HostdirRegistry::open(state_dir)
}

/// One `hostdir` provider instance implementing [`Inventory`].
#[derive(Debug, Clone)]
pub(crate) struct HostdirProvider {
    pub(crate) registry: HostdirRegistry,
}

impl HostdirProvider {
    fn resource_for(&self, entry: &EnrolledEntry) -> Resource {
        let state = if entry.canonical_root.is_dir() {
            MachineState::Running
        } else {
            MachineState::Stopped
        };
        let mut metadata = BTreeMap::new();
        metadata.insert("isolation".to_owned(), "network_only".to_owned());
        metadata.insert("mode".to_owned(), "enrolled".to_owned());
        metadata.insert(
            "root".to_owned(),
            entry.canonical_root.display().to_string(),
        );
        if let Some(routes_file) = self.registry.routes_file(&entry.name) {
            metadata.insert("routes_file".to_owned(), routes_file.display().to_string());
        }
        if let Some(realm) = entry.realm.as_deref().filter(|r| !r.is_empty()) {
            metadata.insert("realm".to_owned(), realm.to_owned());
        }
        Resource {
            id: ResourceId(format!("res_hostdir_{}", entry.name)),
            name: entry.name.clone(),
            external_id: Some(entry.canonical_root.display().to_string()),
            generation: ResourceGeneration(entry.generation),
            state,
            platform: Platform {
                os: std::env::consts::OS.to_owned(),
                arch: current_arch().to_owned(),
            },
            memory_mib: None,
            actions: BTreeSet::new(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: Some("127.0.0.1".to_owned()),
            metadata,
        }
    }
}

impl Inventory for HostdirProvider {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let registry = self.registry.clone();
        let this = self.clone();
        Box::pin(async move {
            let entries = registry.list();
            let resources: Vec<Resource> = entries
                .iter()
                .filter(|entry| query.names.is_empty() || query.names.contains(&entry.name))
                .map(|entry| this.resource_for(entry))
                .collect();
            let page = InventoryPage {
                resources,
                coverage: vec![PageCoverage {
                    scope: CoverageScope::Inventory,
                    status: CoverageStatus::Checked,
                    complete: true,
                    detail: None,
                }],
                etag: None,
                not_modified: false,
            };
            Ok(page)
        })
    }
}

fn seed_enrolments(
    registry: &HostdirRegistry,
    enrolments: &BTreeMap<String, EnrolledSpec>,
) -> Result<(), ProviderError> {
    for (name, spec) in enrolments {
        registry.ensure_seed(name, &spec.path, spec.realm.clone(), &spec.routes)?;
    }
    Ok(())
}

fn build_with(
    factory: &Factory,
    config: &InstanceConfig,
    deps: &Deps,
    shared: Option<&HostdirRegistry>,
) -> Result<Instance, ProviderError> {
    let parsed: Configuration = serde_json::from_value(config.configuration.clone())
        .map_err(|e| configuration_error(&config.id, e))?;
    let registry = match shared {
        Some(existing) => existing.clone(),
        None => match parsed.state_dir {
            Some(dir) => HostdirRegistry::open(dir)?,
            None => HostdirRegistry::in_memory(),
        },
    };
    seed_enrolments(&registry, &parsed.enrolments)?;
    let mut instance = Instance::new(config.id.clone(), factory);
    let provider = Arc::new(HostdirProvider {
        registry: registry.clone(),
    });
    let executor = Arc::new(exec::HostdirExecutor::new(
        config.id.clone(),
        registry.clone(),
        deps.clock.clone(),
    ));
    let workspace_fs = Arc::new(fs::HostdirWorkspaceFs::new(
        config.id.clone(),
        registry.clone(),
        deps.clock.clone(),
    ));
    let file_transfer = Arc::new(file_transfer::HostdirFileTransfer::new(
        config.id.clone(),
        registry,
    ));
    instance.inventory = Some(provider);
    instance.executor = Some(executor);
    instance.workspace_fs = Some(workspace_fs);
    instance.file_transfer = Some(file_transfer);
    instance.economics = Some(Arc::new(LocalFreeEconomics::new(Some(
        "Enrolled local host directories ($0/h, process isolation, network-only boundary).".into(),
    ))));
    Ok(instance)
}

/// The kind's factory, opening a registry from each instance's `state_dir` (or in memory).
pub fn factory() -> Result<Factory, FactoryError> {
    Ok(Factory {
        kind: ProviderKind::new(KIND)?,
        schema: SchemaDoc::parse(SCHEMA)?,
        verbs: VERBS.iter().copied().collect(),
        constraints: constraints(),
        class: ProviderClass::EvidenceOnly,
        build: Arc::new(|fac, cfg, deps| build_with(fac, cfg, deps, None)),
    })
}

/// The kind's factory bound to a caller-owned [`HostdirRegistry`], so `swd` can wire
/// `machine.enroll.v1` and `machine.detach.v1` directly to the same registry.
pub fn factory_with_registry(registry: HostdirRegistry) -> Result<Factory, FactoryError> {
    Ok(Factory {
        kind: ProviderKind::new(KIND)?,
        schema: SchemaDoc::parse(SCHEMA)?,
        verbs: VERBS.iter().copied().collect(),
        constraints: constraints(),
        class: ProviderClass::EvidenceOnly,
        build: Arc::new(move |fac, cfg, deps| build_with(fac, cfg, deps, Some(&registry))),
    })
}
