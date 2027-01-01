//! The compose seam: families register their capabilities, folds, readiness steps and the
//! provider instances their handlers need through [`sw_compose::FamilyRegistrar`], and
//! the composition root freezes them into one registry the kernel opens with.

use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, OnceLock};

use sw_compute::{Instance, InstanceId};
use sw_kernel::approval::ApprovalStore;
use sw_kernel::{EffectClass, NotificationRule, Registry, RegistryBuilder, ViewDecl};

pub use sw_compose::{
    ActivityPhase, ActivitySink, ComposeError, DAEMON_PROVIDER, FamilyDaemonSlot, FamilyRegistrar,
    OperationActivity, ReadinessStep, StartRead,
};

use crate::catalogue::Catalogue;
use crate::output::OutputReader;
use crate::plan::Planner;

/// The daemon's handle, for a composition component that reads the daemon directly. It is
/// empty until the driver starts.
#[derive(Debug, Clone, Default)]
pub struct DaemonSlot(Arc<OnceLock<crate::Daemon>>);

impl DaemonSlot {
    /// The daemon, once the driver started.
    pub fn get(&self) -> Option<&crate::Daemon> {
        self.0.get()
    }

    pub(crate) fn fill(&self, daemon: &crate::Daemon) {
        let _ = self.0.set(daemon.clone());
    }
}

/// What families and daemon subsystems register, before it is frozen.
///
/// Derefs to [`FamilyRegistrar`], so any family's `register(&mut FamilyRegistrar, ...)` takes
/// `&mut Composer` directly without depending on `forge-core` or `forge-kernel`.
#[derive(Debug, Default)]
pub struct Composer {
    family: FamilyRegistrar,
    slot: DaemonSlot,
    approvals: Option<Arc<dyn ApprovalStore>>,
    catalogue: Option<Arc<dyn Catalogue>>,
    modules: Option<(sw_kernel::ModuleHandlers, Arc<dyn sw_kernel::BundleSource>)>,
    bundle_views: BTreeMap<String, String>,
    bundle_notifications: BTreeMap<String, String>,
}

impl Deref for Composer {
    type Target = FamilyRegistrar;

    fn deref(&self) -> &Self::Target {
        &self.family
    }
}

impl DerefMut for Composer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.family
    }
}

impl Composer {
    pub fn new() -> Self {
        Self {
            family: FamilyRegistrar::new(),
            ..Self::default()
        }
    }

    /// The daemon's full handle as it will be once the driver starts.
    pub fn daemon(&self) -> DaemonSlot {
        self.slot.clone()
    }

    /// The family-facing daemon handle slot as it will be once the driver starts.
    pub fn family_daemon(&self) -> FamilyDaemonSlot {
        self.family.daemon()
    }

    /// Where the daemon keeps its saved approvals, which an always reply to an ask adds
    /// to through the kernel's `kernel.approval.save.v1`. Without one, an always reply is
    /// refused: an approval that does not outlive the process is not saved.
    pub fn approvals(&mut self, store: Arc<dyn ApprovalStore>) -> &mut Self {
        self.approvals = Some(store);
        self
    }

    /// The module host: the handlers of the kernel's module lifecycle and the bundles the
    /// kernel loads from (forge-extensions).
    pub fn modules(
        &mut self,
        handlers: sw_kernel::ModuleHandlers,
        source: Arc<dyn sw_kernel::BundleSource>,
    ) -> &mut Self {
        self.modules = Some((handlers, source));
        self
    }

    /// Registers a bundle-owned declarative `FoldSpec` View, recording its owning bundle ID
    /// so `Daemon::replace_bundle_declarations` can remove or replace it on upgrade.
    pub fn fold_for_bundle(&mut self, bundle: impl Into<String>, view: ViewDecl) -> &mut Self {
        self.bundle_views
            .insert(view.fold.view.clone(), bundle.into());
        self.family.fold(view);
        self
    }

    /// Registers a bundle-owned [`NotificationRule`], recording its owning bundle ID so
    /// `Daemon::replace_bundle_declarations` can replace or withdraw it on upgrade.
    pub fn notify_for_bundle(
        &mut self,
        bundle: impl Into<String>,
        rule: NotificationRule,
    ) -> &mut Self {
        self.bundle_notifications
            .insert(rule.id.clone(), bundle.into());
        self.family.notify(rule);
        self
    }

    /// The other authorities this daemon replicates, which the catalogue Views a client
    /// reads add, and whose machines' output it relays. The federation registers it.
    pub fn catalogue(&mut self, catalogue: Arc<dyn Catalogue>) -> &mut Self {
        self.catalogue = Some(catalogue);
        self
    }

    /// Freezes the registrations under the registry Generation `generation`. Every
    /// capability's provider must be a registered instance or adapter, and every readiness
    /// step must read a registered capability.
    pub fn compose(self, generation: u64) -> Result<Composition, ComposeError> {
        let reg = self.family.into_registered();
        if let Some(duplicate) = reg.duplicate {
            return Err(duplicate);
        }
        let mut builder = RegistryBuilder::new(generation);
        for id in &reg.machine_instances {
            if let Some(instance) = reg.instances.get(id) {
                builder.machine_instance(id.as_str(), instance.kind.as_str());
            }
        }
        let mut names = Vec::new();
        for decl in reg.capabilities {
            if decl.provider != DAEMON_PROVIDER
                && !reg.instances.keys().any(|id| id.as_str() == decl.provider)
                && !reg.adapters.contains(&decl.provider)
            {
                return Err(ComposeError::NoInstance {
                    capability: decl.name,
                    provider: decl.provider,
                });
            }
            names.push(decl.name.clone());
            builder.register(decl)?;
        }
        if let Some(store) = self.approvals {
            builder.approvals(store)?;
        }
        let bundles = match self.modules {
            Some((handlers, source)) => {
                builder.modules(&handlers)?;
                Some(source)
            }
            None => None,
        };
        if let Some(instance) = reg
            .outputs
            .keys()
            .find(|id| !reg.instances.contains_key(*id))
        {
            return Err(ComposeError::Output(instance.clone()));
        }
        for step in &reg.readiness {
            if !names.contains(&step.capability) {
                return Err(ComposeError::Readiness {
                    name: step.name.clone(),
                    capability: step.capability.clone(),
                });
            }
        }
        let registry = builder.build()?;
        for read in &reg.at_start {
            let reads = registry
                .get(&read.capability)
                .is_some_and(|d| d.class() == EffectClass::RepeatableRead);
            if !reads {
                return Err(ComposeError::StartRead {
                    name: read.name.clone(),
                    capability: read.capability.clone(),
                });
            }
        }
        for read in &reg.schedules {
            let recurs = registry
                .get(&read.capability)
                .is_some_and(|d| d.schedule.is_some());
            if !recurs {
                return Err(ComposeError::Schedule {
                    name: read.name.clone(),
                    capability: read.capability.clone(),
                });
            }
        }
        Ok(Composition {
            registry,
            views: reg.views,
            bundle_views: self.bundle_views,
            readiness: reg.readiness,
            at_start: reg.at_start,
            schedules: reg.schedules,
            schedule_contexts: reg.schedule_contexts,
            notifications: reg.notifications,
            bundle_notifications: self.bundle_notifications,
            packets: reg.packets,
            slot: self.slot,
            family_slot: reg.family_slot,
            instances: reg.instances,
            outputs: reg.outputs,
            planner: reg.planner,
            catalogue: self.catalogue,
            bundles,
            hints: Arc::new(reg.hints),
            classes: reg.classes,
            activity_sinks: reg.activity_sinks,
        })
    }
}

/// The frozen registrations.
#[derive(Debug, Clone)]
pub struct Composition {
    pub registry: Registry,
    pub views: Vec<ViewDecl>,
    pub bundle_views: BTreeMap<String, String>,
    pub readiness: Vec<ReadinessStep>,
    /// The reads the daemon submits as itself at each start.
    pub at_start: Vec<StartRead>,
    /// The recurring reads the daemon follows as itself.
    pub schedules: Vec<StartRead>,
    /// Optional non-default Context bindings for entries in `schedules`, keyed by `StartRead.name`.
    pub schedule_contexts: BTreeMap<String, sw_kernel::ContextId>,
    /// The notification rules of the `notifications` View.
    pub notifications: Vec<NotificationRule>,
    pub bundle_notifications: BTreeMap<String, String>,
    /// The compiled folds clients read as Views.
    pub packets: Vec<sw_kernel::PacketDecl>,
    /// The daemon's full handle, filled when the driver starts.
    pub slot: DaemonSlot,
    /// The family-facing daemon handle, filled when the driver starts.
    pub family_slot: FamilyDaemonSlot,
    pub instances: BTreeMap<InstanceId, Instance>,
    /// The raw output readers, by the instance whose machines they read.
    pub outputs: BTreeMap<InstanceId, Arc<dyn OutputReader>>,
    /// The placement planner, when the compute family registered one.
    pub planner: Option<Arc<dyn Planner>>,
    /// The other authorities' rows and output, when the federation registered them.
    pub catalogue: Option<Arc<dyn Catalogue>>,
    /// The bundles the kernel loads from, when the composition runs any.
    pub bundles: Option<Arc<dyn sw_kernel::BundleSource>>,
    /// The next action of each reason the composition can answer with.
    pub hints: Arc<sw_kernel::next::Hints>,
    /// The persistence of each reason the composition classifies, the kernel's included.
    pub classes: sw_kernel::reason::Classes,
    /// Post-step operation activity observers registered by families and the composition root.
    pub activity_sinks: Vec<Arc<dyn ActivitySink>>,
}
