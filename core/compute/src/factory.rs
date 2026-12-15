//! Provider kinds and their instances ("Provider addition"): a factory per kind with its
//! configuration schema, the verbs it serves and its constraints, and the instance registry
//! that configures instances by ID. Only the composition root registers factories, and no
//! client or core code switches on a provider's name. A kind lists no capability: each
//! family says which of its capabilities it serves on an instance from the verbs the
//! instance has (provider-kinds.md, "What moves, where it goes, and what stays").

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_kernel_types::{CapabilityName, ProviderClass, SchemaDoc};

use crate::deps::Deps;
use crate::economics::Economics;
use crate::error::ProviderError;
use crate::faults::Faults;
use crate::file_transfer::FileTransfer;
use crate::file_transfer_fallback::ExecutorTransferFallback;
use crate::guest_cas::GuestCas;
use crate::identity::{Constraints, IdleAction, InstanceId, ProviderKind};
use crate::pressure::HostPressureSource;
use crate::preview::Preview;
use crate::ready::Ready;
use crate::traits::{Allocator, Captures, Executor, HostReport, Inventory, Lifecycle, Verb};
use crate::workspace_fs::WorkspaceFs;
use crate::workspace_fs_fallback::ExecutorFsFallback;

/// How a kind builds an instance from its factory, its configuration and the narrow
/// dependencies.
pub type Builder =
    Arc<dyn Fn(&Factory, &InstanceConfig, &Deps) -> Result<Instance, ProviderError> + Send + Sync>;

/// One provider kind.
#[derive(Clone)]
pub struct Factory {
    pub kind: ProviderKind,
    /// The JSON Schema of an instance's configuration.
    pub schema: SchemaDoc,
    /// The verbs the kind serves. An instance serves these or fewer, as its configuration
    /// reaches them, and the registry refuses one that serves a verb its kind left out.
    pub verbs: BTreeSet<Verb>,
    pub constraints: Constraints,
    /// The strongest provider class an instance of the kind may claim (ownership design,
    /// decision 3): authoritative over the chain of supervisors it names, or evidence only.
    /// An instance may narrow it and never widen it.
    pub class: ProviderClass,
    pub build: Builder,
}

impl fmt::Debug for Factory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Factory")
            .field("kind", &self.kind)
            .field("verbs", &self.verbs)
            .field("constraints", &self.constraints)
            .field("class", &self.class)
            .finish_non_exhaustive()
    }
}

/// One instance's configuration, by ID.
#[derive(Debug, Clone, PartialEq)]
pub struct InstanceConfig {
    pub id: InstanceId,
    pub kind: ProviderKind,
    pub configuration: Value,
}

/// An instance's price: so much an hour in a currency.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cost {
    pub per_hour: f64,
    pub currency: String,
}

/// What placement may spend on an instance and what it costs, which the composition root
/// configures beside the instance, as Go's `providers.yaml` states `placement`. A kind never
/// reads them: they are the owner's terms, not the provider's.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementTerms {
    /// The memory placement may spend, in MiB; the host's total memory when unstated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity_mib: Option<u64>,
    /// The price; unknown when unstated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<Cost>,
    /// Optional operator-declared data locality override (`region`, `residency`, `jurisdiction`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_locality: Option<crate::economics::DataLocality>,
    /// What the idle policy does to a running machine on this instance once idle timeout passes.
    #[serde(default, skip_serializing_if = "IdleAction::is_default")]
    pub idle_action: IdleAction,
    /// Workload and sealed-snapshot capability tags configured or derived for this instance.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// True when this instance is a reference catalog entry excluded from active compute-brief pools.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub catalog_only: bool,
}

/// One configured instance and the consumer traits it serves.
#[derive(Clone)]
pub struct Instance {
    pub id: InstanceId,
    pub kind: ProviderKind,
    /// The digest of the configuration the instance was built from, which the composition
    /// root sets and a placement plan pins; none when it set none.
    pub configuration: Option<String>,
    /// What placement may spend on it and its price.
    pub placement: PlacementTerms,
    /// The kind's constraints as this instance narrows them.
    pub constraints: Constraints,
    /// The kind's provider class as this instance narrows it: the class every capability
    /// it runs inherits, by which the kernel reads its lookups.
    pub class: ProviderClass,
    /// The capabilities the families serve on the instance, which the composition root
    /// writes for placement and the `providers` View. A kind never sets them, and an
    /// instance has none until the root writes them.
    pub capabilities: Vec<CapabilityName>,
    pub inventory: Option<Arc<dyn Inventory>>,
    pub allocator: Option<Arc<dyn Allocator>>,
    pub lifecycle: Option<Arc<dyn Lifecycle>>,
    /// Runs a command in a running machine and never starts one: the path facts,
    /// diagnosis, builds, tests, the idle measure and workspaces take.
    pub executor: Option<Arc<dyn Executor>>,
    /// Typed file and command calls in a running machine, when the kind has a native channel
    /// for them. [`Instance::workspace_fs`] falls back to the executor without one.
    pub workspace_fs: Option<Arc<dyn WorkspaceFs>>,
    /// Verified file transfer calls in a running machine, when the kind has a native channel
    /// for them. [`Instance::file_transfer`] falls back to the executor without one.
    pub file_transfer: Option<Arc<dyn FileTransfer>>,
    /// Content-addressed incremental tree sync over a guest companion, when supported.
    pub guest_cas: Option<Arc<dyn GuestCas>>,
    /// The checks and capacity of the host the instance runs on, when it reports them.
    pub host: Option<Arc<dyn HostReport>>,
    /// Live local host load, memory, and heavy-job pressure source (local instances only).
    pub host_pressure: Option<Arc<dyn HostPressureSource>>,
    /// The instance's readiness checklist.
    pub ready: Option<Arc<dyn Ready>>,
    /// The instance's pricing tiers, allowance, and live quotas, when it reports them.
    pub economics: Option<Arc<dyn Economics>>,
    /// Resolves HTTP(S) preview endpoints and in-memory auth headers for guest ports.
    pub preview: Option<Arc<dyn Preview>>,
    /// The fault points the instance takes, in a build that has them.
    pub faults: Option<Arc<dyn Faults>>,
    /// Writes a capture's bytes to a file and loads them back, when the instance can: what
    /// checkpoint export and its restore reach.
    pub captures: Option<Arc<dyn Captures>>,
}

impl Instance {
    /// The instance's workspace calls: its kind's native channel, else
    /// [`ExecutorFsFallback`] over its executor, else none.
    pub fn workspace_fs(&self) -> Option<Arc<dyn WorkspaceFs>> {
        self.workspace_fs.clone().or_else(|| {
            let executor = self.executor.clone()?;
            Some(Arc::new(ExecutorFsFallback::new(executor)) as Arc<dyn WorkspaceFs>)
        })
    }

    /// The instance's verified file transfer calls: its kind's native channel, else
    /// [`ExecutorTransferFallback`] over its executor, else none.
    pub fn file_transfer(&self) -> Option<Arc<dyn FileTransfer>> {
        self.file_transfer.clone().or_else(|| {
            let executor = self.executor.clone()?;
            let mut fallback = ExecutorTransferFallback::new(executor);
            if let Some(inventory) = self.inventory.clone() {
                fallback = fallback.with_inventory(inventory);
            }
            Some(Arc::new(fallback) as Arc<dyn FileTransfer>)
        })
    }

    /// An instance that serves nothing yet: a kind fills in the traits it implements.
    pub fn new(id: InstanceId, factory: &Factory) -> Self {
        Self {
            id,
            kind: factory.kind.clone(),
            configuration: None,
            placement: PlacementTerms::default(),
            constraints: factory.constraints.clone(),
            class: factory.class.clone(),
            capabilities: Vec::new(),
            inventory: None,
            allocator: None,
            lifecycle: None,
            executor: None,
            workspace_fs: None,
            file_transfer: None,
            guest_cas: None,
            host: None,
            host_pressure: None,
            ready: None,
            economics: None,
            preview: None,
            faults: None,
            captures: None,
        }
    }

    /// The verbs the instance serves, read from the traits it fills: an allocator allocates
    /// and deletes, a lifecycle starts and stops, an executor runs a command, and the capture
    /// verbs capture and restore.
    pub fn verbs(&self) -> BTreeSet<Verb> {
        [
            (self.inventory.is_some(), &[Verb::Inventory][..]),
            (self.allocator.is_some(), &[Verb::Allocate, Verb::Delete]),
            (self.lifecycle.is_some(), &[Verb::Start, Verb::Stop]),
            (self.executor.is_some(), &[Verb::Run]),
            (self.captures.is_some(), &[Verb::Capture, Verb::Restore]),
        ]
        .into_iter()
        .filter(|(filled, _)| *filled)
        .flat_map(|(_, verbs)| verbs.iter().copied())
        .collect()
    }
}

impl fmt::Debug for Instance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Instance")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("inventory", &self.inventory.is_some())
            .field("allocator", &self.allocator.is_some())
            .field("lifecycle", &self.lifecycle.is_some())
            .field("executor", &self.executor.is_some())
            .field("workspace_fs", &self.workspace_fs.is_some())
            .field("file_transfer", &self.file_transfer.is_some())
            .field("guest_cas", &self.guest_cas.is_some())
            .field("host", &self.host.is_some())
            .field("ready", &self.ready.is_some())
            .field("faults", &self.faults.is_some())
            .field("captures", &self.captures.is_some())
            .finish_non_exhaustive()
    }
}

/// Why the registry refuses a factory or an instance.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    #[error("the {0} kind is registered twice")]
    DuplicateKind(ProviderKind),
    #[error("no factory for the {0} kind")]
    UnknownKind(ProviderKind),
    #[error("the {0} instance is configured twice")]
    DuplicateInstance(InstanceId),
    #[error("the {id} instance's configuration: {problem}")]
    Configuration { id: InstanceId, problem: String },
    #[error("the {kind} factory built an instance named {built}, not {asked}")]
    Misnamed {
        kind: ProviderKind,
        asked: InstanceId,
        built: InstanceId,
    },
    #[error("the {id} instance claims to be {claimed}, stronger than its {kind} kind's {declared}")]
    ClassWidened {
        id: InstanceId,
        kind: ProviderKind,
        declared: ProviderClass,
        claimed: ProviderClass,
    },
    #[error("the {id} instance serves {undeclared:?}, which its {kind} kind does not declare")]
    VerbsWidened {
        id: InstanceId,
        kind: ProviderKind,
        undeclared: Vec<Verb>,
    },
    #[error(transparent)]
    Provider(Box<ProviderError>),
}

impl From<ProviderError> for RegistryError {
    fn from(error: ProviderError) -> Self {
        RegistryError::Provider(Box::new(error))
    }
}

/// The factories by kind and the instances by ID.
#[derive(Default)]
pub struct InstanceRegistry {
    factories: BTreeMap<ProviderKind, Factory>,
    instances: BTreeMap<InstanceId, Instance>,
}

impl fmt::Debug for InstanceRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstanceRegistry")
            .field("kinds", &self.factories.keys().collect::<Vec<_>>())
            .field("instances", &self.instances.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl InstanceRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, factory: Factory) -> Result<(), RegistryError> {
        if self.factories.contains_key(&factory.kind) {
            return Err(RegistryError::DuplicateKind(factory.kind));
        }
        self.factories.insert(factory.kind.clone(), factory);
        Ok(())
    }

    /// Builds the instance `config` names through its kind's factory, after checking the
    /// configuration against the kind's schema.
    pub fn configure(
        &mut self,
        config: &InstanceConfig,
        deps: &Deps,
    ) -> Result<&Instance, RegistryError> {
        let factory = self
            .factories
            .get(&config.kind)
            .ok_or_else(|| RegistryError::UnknownKind(config.kind.clone()))?;
        if self.instances.contains_key(&config.id) {
            return Err(RegistryError::DuplicateInstance(config.id.clone()));
        }
        factory
            .schema
            .check(&config.configuration)
            .map_err(|problem| RegistryError::Configuration {
                id: config.id.clone(),
                problem,
            })?;
        let instance = (factory.build)(factory, config, deps)?;
        if instance.id != config.id {
            return Err(RegistryError::Misnamed {
                kind: config.kind.clone(),
                asked: config.id.clone(),
                built: instance.id,
            });
        }
        // An instance narrows its kind's class and never widens it: a kind declared
        // evidence only has no chain an instance could rest an authoritative promise on.
        if !factory.class.allows(&instance.class) {
            return Err(RegistryError::ClassWidened {
                id: instance.id,
                kind: config.kind.clone(),
                declared: factory.class.clone(),
                claimed: instance.class,
            });
        }
        // An instance serves its kind's verbs or fewer, as its configuration reaches them:
        // one whose configuration names no way into its guests runs no command. It never
        // serves a verb its kind did not declare.
        let undeclared: Vec<Verb> = instance
            .verbs()
            .difference(&factory.verbs)
            .copied()
            .collect();
        if !undeclared.is_empty() {
            return Err(RegistryError::VerbsWidened {
                id: instance.id,
                kind: config.kind.clone(),
                undeclared,
            });
        }
        Ok(self.instances.entry(config.id.clone()).or_insert(instance))
    }

    pub fn get(&self, id: &InstanceId) -> Option<&Instance> {
        self.instances.get(id)
    }

    pub fn instances(&self) -> impl Iterator<Item = &Instance> {
        self.instances.values()
    }

    pub fn factories(&self) -> impl Iterator<Item = &Factory> {
        self.factories.values()
    }
}

#[cfg(test)]
mod tests {
    use sw_kernel_types::EffectFuture;

    use super::*;
    use crate::deps::SystemClock;
    use crate::identity::{Allocation, Isolation, Persistence};
    use crate::traits::{InventoryPage, InventoryQuery};

    struct Listing;

    impl Inventory for Listing {
        fn observe(
            &self,
            _: InventoryQuery,
        ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
            unreachable!("never read")
        }
    }

    /// A kind that declares `verbs` and whose instances list machines when `lists` says so.
    fn factory(verbs: &[Verb], lists: bool) -> Factory {
        Factory {
            kind: ProviderKind::new("test").expect("a kind"),
            schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
            verbs: verbs.iter().copied().collect(),
            constraints: Constraints {
                architectures: vec!["arm64".into()],
                isolation: Isolation::Vm,
                persistence: Persistence::Persistent,
                max_memory_mib: None,
                allocation: Allocation::Enroll,
                hosts: Vec::new(),
                channel: false,
            },
            class: ProviderClass::EvidenceOnly,
            build: Arc::new(move |factory, config, _| {
                let mut instance = Instance::new(config.id.clone(), factory);
                if lists {
                    instance.inventory = Some(Arc::new(Listing));
                }
                Ok(instance)
            }),
        }
    }

    fn configured(factory: Factory) -> Result<BTreeSet<Verb>, RegistryError> {
        let mut registry = InstanceRegistry::new();
        registry.register(factory)?;
        let config = InstanceConfig {
            id: InstanceId::new("local").expect("an ID"),
            kind: ProviderKind::new("test").expect("a kind"),
            configuration: Value::Object(serde_json::Map::new()),
        };
        Ok(registry
            .configure(&config, &Deps::clock(Arc::new(SystemClock)))?
            .verbs())
    }

    /// An instance serves its kind's verbs or fewer, and the registry refuses one that serves
    /// a verb its kind did not declare. An instance lists no capability until the composition
    /// root writes the families' to it.
    #[test]
    fn an_instance_serves_its_kinds_verbs_or_fewer() {
        assert_eq!(
            configured(factory(&[Verb::Inventory], true)),
            Ok([Verb::Inventory].into())
        );
        assert_eq!(
            configured(factory(&[Verb::Inventory, Verb::Run], false)),
            Ok(BTreeSet::new())
        );
        assert_eq!(
            configured(factory(&[Verb::Start], true)),
            Err(RegistryError::VerbsWidened {
                id: InstanceId::new("local").expect("an ID"),
                kind: ProviderKind::new("test").expect("a kind"),
                undeclared: vec![Verb::Inventory],
            })
        );
        let instance = Instance::new(
            InstanceId::new("local").expect("an ID"),
            &factory(&[Verb::Inventory], true),
        );
        assert!(instance.capabilities.is_empty());
    }
}
