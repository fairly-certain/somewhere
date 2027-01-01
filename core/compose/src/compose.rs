//! The family-facing compose registrar: families register capabilities, Views, readiness
//! steps, start reads, schedules, notification rules, packets, adapters, instances, output
//! readers and planners without depending on `forge-kernel` or `forge-core`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde_json::Value;
use sw_compute::{Instance, InstanceId};
use sw_kernel_types::{
    CapabilityDecl, CapabilityName, ContextId, NotificationRule, PacketDecl, RegistryError,
    ViewDecl, ViewUpdate,
};

use crate::activity::ActivitySink;
use crate::daemon::FamilyDaemonSlot;
use crate::output::OutputReader;
use crate::plan::Planner;

/// A readiness check a family contributes: a name and the capability that reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadinessStep {
    pub name: String,
    pub capability: CapabilityName,
}

/// A read the daemon submits as itself at each start, once its log is open: how the empty
/// store's first start inventories every provider instance, and how a restarted daemon reads
/// what changed while it was down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartRead {
    /// Names the read within an epoch; the Intent key is `start-<epoch>-<name>`.
    pub name: String,
    pub capability: CapabilityName,
    pub arguments: Value,
}

/// The bulkhead key of the capabilities the composition root runs itself, such as the
/// daemon's own readiness checks, which no provider instance serves.
pub const DAEMON_PROVIDER: &str = "swd";

/// Why a composition is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ComposeError {
    #[error(transparent)]
    Registry(#[from] RegistryError),
    #[error("the View {0} is folded twice")]
    DuplicateView(String),
    #[error("the provider instance {0} is registered twice")]
    DuplicateInstance(InstanceId),
    #[error("{capability} runs on {provider}, which no registered instance or adapter is")]
    NoInstance {
        capability: CapabilityName,
        provider: String,
    },
    #[error("the readiness step {name} reads {capability}, which is not registered")]
    Readiness {
        name: String,
        capability: CapabilityName,
    },
    #[error("the raw output of {0} is read twice, or on an instance that is not registered")]
    Output(InstanceId),
    #[error("the start read {name} runs {capability}, which is not a registered repeatable read")]
    StartRead {
        name: String,
        capability: CapabilityName,
    },
    #[error("an update names the View {0}, which nothing folds")]
    NoView(String),
    #[error("the schedule {name} runs {capability}, which is not a registered recurring read")]
    Schedule {
        name: String,
        capability: CapabilityName,
    },
}

/// The collected registrations a composition root consumes when freezing a [`FamilyRegistrar`].
#[derive(Debug)]
pub struct Registered {
    pub capabilities: Vec<CapabilityDecl>,
    pub views: Vec<ViewDecl>,
    pub readiness: Vec<ReadinessStep>,
    pub at_start: Vec<StartRead>,
    pub schedules: Vec<StartRead>,
    pub schedule_contexts: BTreeMap<String, ContextId>,
    pub notifications: Vec<NotificationRule>,
    pub packets: Vec<PacketDecl>,
    pub family_slot: FamilyDaemonSlot,
    pub instances: BTreeMap<InstanceId, Instance>,
    /// Instances the machine family actually serves, including ones yet to be polled.
    pub machine_instances: BTreeSet<InstanceId>,
    pub adapters: BTreeSet<String>,
    pub outputs: BTreeMap<InstanceId, Arc<dyn OutputReader>>,
    pub planner: Option<Arc<dyn Planner>>,
    pub duplicate: Option<ComposeError>,
    pub hints: sw_kernel_types::next::Hints,
    pub classes: sw_kernel_types::reason::Classes,
    pub activity_sinks: Vec<Arc<dyn ActivitySink>>,
}

/// What families register before the composition root freezes the registry.
#[derive(Debug, Default)]
pub struct FamilyRegistrar {
    capabilities: Vec<CapabilityDecl>,
    views: Vec<ViewDecl>,
    readiness: Vec<ReadinessStep>,
    at_start: Vec<StartRead>,
    schedules: Vec<StartRead>,
    schedule_contexts: BTreeMap<String, ContextId>,
    notifications: Vec<NotificationRule>,
    packets: Vec<PacketDecl>,
    slot: FamilyDaemonSlot,
    instances: BTreeMap<InstanceId, Instance>,
    machine_instances: BTreeSet<InstanceId>,
    adapters: BTreeSet<String>,
    outputs: BTreeMap<InstanceId, Arc<dyn OutputReader>>,
    planner: Option<Arc<dyn Planner>>,
    duplicate: Option<ComposeError>,
    hints: sw_kernel_types::next::Hints,
    classes: sw_kernel_types::reason::Classes,
    activity_sinks: Vec<Arc<dyn ActivitySink>>,
}

impl FamilyRegistrar {
    pub fn new() -> Self {
        Self {
            hints: sw_kernel_types::next::Hints::kernel().with(crate::error::reason::HINTS),
            ..Self::default()
        }
    }

    /// Consumes the registrar and hands all collected registrations to the composition root.
    pub fn into_registered(self) -> Registered {
        Registered {
            capabilities: self.capabilities,
            views: self.views,
            readiness: self.readiness,
            at_start: self.at_start,
            schedules: self.schedules,
            schedule_contexts: self.schedule_contexts,
            notifications: self.notifications,
            packets: self.packets,
            family_slot: self.slot,
            instances: self.instances,
            machine_instances: self.machine_instances,
            adapters: self.adapters,
            outputs: self.outputs,
            planner: self.planner,
            duplicate: self.duplicate,
            hints: self.hints,
            classes: self.classes,
            activity_sinks: self.activity_sinks,
        }
    }

    /// The next action each of a family's reasons names when the site that raised it named
    /// none.
    pub fn hints(&mut self, hints: &[sw_kernel_types::next::Hint]) -> &mut Self {
        self.hints.add(hints);
        self
    }

    /// Whether each of a family's reasons can pass with nothing changed by the caller.
    pub fn classes(&mut self, classes: &[sw_kernel_types::reason::Class]) -> &mut Self {
        self.classes.add(classes);
        self
    }

    /// A capability: its declaration and handler as one value.
    pub fn capability(&mut self, decl: CapabilityDecl) -> &mut Self {
        self.capabilities.push(decl);
        self
    }

    /// Attaches a journal-only result redactor to an already-registered capability, so
    /// sensitive fields returned to the live caller are scrubbed before SQLite journal or
    /// artifact persistence.
    pub fn redact_result_journal(
        &mut self,
        capability: &str,
        f: impl Fn(&mut Value) + Send + Sync + 'static,
    ) -> &mut Self {
        if let Some(decl) = self
            .capabilities
            .iter_mut()
            .find(|d| d.name.as_str() == capability)
        {
            decl.redact_result_journal = Some(sw_kernel_types::ArgumentsRedact(Arc::new(f)));
        }
        self
    }

    /// Updates the input [`sw_kernel_types::SchemaDoc`] of an already-registered capability.
    pub fn update_input_schema(
        &mut self,
        capability: &str,
        f: impl FnOnce(&mut Value),
    ) -> Result<(), sw_kernel_types::RegistryError> {
        if let Some(decl) = self
            .capabilities
            .iter_mut()
            .find(|d| d.name.as_str() == capability)
        {
            let mut value = decl.input.value().clone();
            f(&mut value);
            let text = serde_json::to_string(&value)
                .map_err(|e| sw_kernel_types::RegistryError::Schema(e.to_string()))?;
            decl.input = sw_kernel_types::SchemaDoc::parse(&text)?;
        }
        Ok(())
    }

    /// Transforms every registered capability declaration in place before composition freezes.
    pub fn wrap_capabilities(&mut self, mut f: impl FnMut(&mut CapabilityDecl)) -> &mut Self {
        for decl in &mut self.capabilities {
            f(decl);
        }
        self
    }

    /// A keyed-latest View the kernel folds from a capability's results.
    pub fn fold(&mut self, view: ViewDecl) -> &mut Self {
        if self.duplicate.is_none() && self.views.iter().any(|v| v.fold.view == view.fold.view) {
            self.duplicate = Some(ComposeError::DuplicateView(view.fold.view.clone()));
        }
        self.views.push(view);
        self
    }

    /// Whether a View of this name is folded already.
    pub fn folds(&self, view: &str) -> bool {
        self.views.iter().any(|v| v.fold.view == view)
    }

    /// A write or another read whose succeeded results update the rows they name in a View
    /// folded already.
    pub fn update(&mut self, view: &str, update: ViewUpdate) -> &mut Self {
        match self.views.iter_mut().find(|v| v.fold.view == view) {
            Some(decl) => decl.updates.push(update),
            None => {
                if self.duplicate.is_none() {
                    self.duplicate = Some(ComposeError::NoView(view.to_owned()));
                }
            }
        }
        self
    }

    pub fn readiness(&mut self, step: ReadinessStep) -> &mut Self {
        self.readiness.push(step);
        self
    }

    /// A read the daemon submits as itself at each start.
    pub fn at_start(&mut self, read: StartRead) -> &mut Self {
        self.at_start.push(read);
        self
    }

    /// A recurring read the daemon follows as itself.
    pub fn follow(&mut self, read: StartRead) -> &mut Self {
        self.schedules.push(read);
        self
    }

    /// A recurring read the daemon follows as itself inside a specific [`ContextId`].
    pub fn follow_in(&mut self, context: ContextId, read: StartRead) -> &mut Self {
        if !context.is_default() {
            self.schedule_contexts.insert(read.name.clone(), context);
        }
        self.schedules.push(read);
        self
    }

    /// A compiled fold a client reads as a View, such as a family's evidence packet.
    pub fn packet(&mut self, packet: PacketDecl) -> &mut Self {
        self.packets.push(packet);
        self
    }

    /// A notification rule the kernel's one router folds into the `notifications` View.
    pub fn notify(&mut self, rule: NotificationRule) -> &mut Self {
        self.notifications.push(rule);
        self
    }

    /// A capability the composition root runs itself, on the bulkhead [`DAEMON_PROVIDER`].
    pub fn daemon_capability(&mut self, mut decl: CapabilityDecl) -> &mut Self {
        decl.provider = DAEMON_PROVIDER.to_owned();
        self.capabilities.push(decl);
        self
    }

    /// The family-facing daemon handle slot as it will be once the driver starts.
    pub fn daemon(&self) -> FamilyDaemonSlot {
        self.slot.clone()
    }

    /// The provider instances registered so far, which a family's handlers run on.
    pub fn instances(&self) -> impl Iterator<Item = &Instance> {
        self.instances.values()
    }

    /// A provider instance a family's handlers run on.
    pub fn instance(&mut self, instance: Instance) -> &mut Self {
        if self.duplicate.is_none() && self.instances.contains_key(&instance.id) {
            self.duplicate = Some(ComposeError::DuplicateInstance(instance.id.clone()));
        }
        self.instances.insert(instance.id.clone(), instance);
        self
    }

    /// Register the instances eligible for machine name resolution. Non-machine
    /// adapters must not shadow a provider kind merely by sharing its name.
    pub fn machine_instances(&mut self, ids: impl IntoIterator<Item = InstanceId>) {
        self.machine_instances.extend(ids);
    }

    /// A family's own adapter, such as the account stores and services.
    pub fn adapter(&mut self, name: impl Into<String>) -> &mut Self {
        self.adapters.insert(name.into());
        self
    }

    /// The placement planner `POST /v1/placements/plan` answers through.
    pub fn planner(&mut self, planner: Arc<dyn Planner>) -> &mut Self {
        self.planner = Some(planner);
        self
    }

    /// The reader of the raw output of the machines on `instance`, one per instance.
    pub fn output(&mut self, instance: InstanceId, reader: Arc<dyn OutputReader>) -> &mut Self {
        if self.duplicate.is_none() && self.outputs.contains_key(&instance) {
            self.duplicate = Some(ComposeError::Output(instance.clone()));
        }
        self.outputs.insert(instance, reader);
        self
    }

    /// Registers a non-blocking observer notified when Operations begin or settle.
    pub fn activity_sink(&mut self, sink: Arc<dyn ActivitySink>) -> &mut Self {
        self.activity_sinks.push(sink);
        self
    }
}
