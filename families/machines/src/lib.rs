//! The machines family (rust-r2.md, "forge-family-machines"; commit 5): the inventory of
//! every provider instance as the `machines` View, and a machine's wake and sleep as
//! reconcilable writes. The family reaches instances only through `forge-compute`'s
//! traits, so no provider is named here (rule 5).
//!
//! - **`inventory.observe.v1`**, a repeatable read of one instance's inventory. Its result
//!   is the whole of that instance's rows, so a machine it no longer lists leaves the View.
//!   The daemon runs it as itself at each start, so the empty store's first start lists every
//!   live machine, as unaccounted work until a person resolves it.
//! - **`machine.start.v1`** and **`machine.stop.v1`**, reconcilable writes on one machine,
//!   named `<qualifier>/<name>` where the qualifier is the instance's ID or its kind, or by its
//!   bare name on the host's instance,
//!   under the machine's owner (O5): each takes the sub-Lease under the owner, which the first
//!   owned write on the machine creates, with the caller's `resource_generation` as the
//!   precondition the kernel checks against its own resource fold. Each answers the machine's
//!   row, which updates that row of the View and the fold at once. A write on live work this
//!   daemon never started is refused until the person adopts the machine.
//! - **The `machines` View**, keyed by resource ID, in the contract's row shape. Its rows name
//!   their resources, so the kernel folds their Generations, and the `ownership` View lists
//!   live work it never wrote as `unaccounted`.
//! - **`machine.adopt.v1`** (R3), an idempotent write on one machine under the same Lease
//!   and precondition as a start: the person's resolution of unaccounted work, and the one
//!   owned write that may create the owner of a machine this daemon never started (O5). It
//!   changes nothing on the machine and answers its row, whose Generation the kernel folds as
//!   this daemon's own, so the row is accounted for from then on.
//! - **`machine.checkpoint.v1`** (M6), a reconcilable write on one stopped machine through
//!   its instance's lifecycle, as `checkpoint`: the kernel's checkpoint boundary pauses the
//!   machine's owned writes through its sub-Lease, and its success seals the journal cursor
//!   the capture covers with the capture's identity. The fake instance captures; the
//!   Firecracker and Apple instances refuse the action before any effect until their
//!   runtimes serve a capture (durability/checkpoint.md).
//!
//! - **The lifecycle** (commit 9, [`lifecycle`]): `machine.create.v1`,
//!   `machine.provision.v1` and `machine.refresh.v1` as composite Operations with one
//!   `machine.stage.<stage>.v1` child per stage, steer on a provision's `offline`, and
//!   `machine.delete.v1`, over any instance that creates machines: composed from its verbs,
//!   where a create is the machine stage then a `machine.start.v1` child, or run by the
//!   lifecycle program the composition root gives it ([`program`]). staged guest provisioning and its
//!   lifecycle request are the family's ([`stages`]): no kind is told them.
//! - **Readiness checklists per instance** (commit 9, [`readiness`]): the `readiness` View of
//!   `readiness.check.machine.v1`, read for every instance with a checklist at each start.
//!
//! - **The idle sweep** (commit 11, [`idle`]): `machine.idle-sweep.v1`, the daemon's own
//!   recurring read over the host's instance, which stops each machine measured idle past
//!   `machines.idle_timeout` through an ordinary `machine.stop.v1`. The family measures
//!   idleness itself on the instances [`Settings::idle_probe`] names, by running the busy
//!   probe through each one's executor (K1 phase 4).
//!
//! - **Facts, diagnosis, builds and tests** (commit 16): `facts.observe.v1`,
//!   `diagnosis.network.v1`, `build.plan.v1`,
//!   `build.records.observe.v1`, `build.run.v1` and `test.run.v1` in a running guest through
//!   its instance's [`Executor`](sw_compute::Executor), which never starts a machine. The
//!   reads keep their documents as evidence, and the `facts` and `diagnosis` packets serve
//!   them by subject within the agent budget, with coverage per group or source. A read's
//!   command is a read and a run's is idempotent, as each capability declares, so the kernel
//!   never runs one again on a lookup's say-so (F147).
//!
//! - **What it serves on an instance** ([`offered`]): the capabilities placement and the
//!   `providers` View list for the instance, from the verbs it has, the program it was given
//!   and whether it hosts managed guests. A kind lists none.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod alerts;
pub mod build;
pub mod clock_guard;
mod describe;
mod describe_request;
pub mod diagnosis;
mod emulators;
pub mod enroll;
pub mod exec;
pub mod export;
pub mod facts;
pub mod fork;
pub mod forward;
pub mod freshness;
pub mod guest;
pub mod guest_release;
pub mod guest_upgrade;
mod handlers;
pub mod idle;
pub mod intent;
mod intent_startup;
pub mod lifecycle;
mod offered;
pub mod options;
mod packet;
pub mod program;
mod provisioning;
pub mod readiness;
pub mod reads;
pub mod reap;
pub mod recipe;
pub mod recipe_verb;
pub mod resize;
pub mod retire;
pub mod revert;
pub mod row;
pub mod service_verbs;
mod singleflight;
pub mod stages;
mod target;
pub mod tombstone;
mod transfer_exec;
pub mod transfer_verbs;
pub mod url;
mod verb;

pub use enroll::{DETACH, ENROLL, EnrollError, EnrolledSummary, HostdirRegistrar};
pub use exec::TerminalSink;
pub use forward::{ForwardReport, ForwardSpec, PeerForwardTarget, PortForwarder, UpstreamHttp};
pub use freshness::{
    ACTIVE_INTERVAL_SECS, ACTIVE_JITTER_SECS, FreshnessHandles, InFlightTransition,
    InventoryFlightKey, InventoryFreshness, MOVING_BACKOFF_STEPS_SECS, MachineActivityStore,
    PollDecision, PollRegime, QUIESCENT_INTERVAL_SECS, QUIESCENT_JITTER_SECS, Singleflight,
    TransitionKind, canonical_inventory_hash, is_machine_activity_capability,
};
pub use guest_release::GuestUpgradeOptions;
pub use intent_startup::{StartupIntentReconciler, StartupIntentReconcilerSlot};
pub use lifecycle::PersonAllowancePolicy;
pub use offered::{offered, offered_with_context, offered_with_guest_upgrade};
pub use options::{Channels, ContextOptions, DurabilityOptions};
pub use packet::SW_MACHINE_SUBJECT;
pub use program::Program;
pub use reap::{
    DEFAULT_LEASE_EXPIRY_GRACE, DEFAULT_OWNER_LIVENESS_GRACE, META_ACCOUNT_SCOPE, META_LEASE_UNTIL,
    META_MANAGED, META_OWNER_DAEMON, META_REAP_ACTION, OwnerLiveness, REAP, ReapArguments,
    ReapCandidate, ReapDecision, ReapPolicyContext, ReapResult, ReapSkipReason,
    evaluate_reap_candidate, parse_lease_until, parse_reap_action,
};
pub use reason::{CLASSES, HINTS};
pub use resize::MemoryResizer;
pub use stages::{GuestProfile, ProvisionFlow};
pub use target::{SW_MACHINE_GUEST_UNREACHABLE, SW_MACHINE_NOT_FOUND};
pub use tombstone::{
    DELETE_RESURRECTED_POLL_RULE_ID, DELETE_RESURRECTED_RULE_ID, DeletionTombstones,
    ReconcileOutcome, ResurrectionAlert, TOMBSTONE_GRACE_WINDOW, TombstoneEntry,
    delete_resurrected_poll_rule, delete_resurrected_rule,
};
pub use url::{PreviewUrlSlot, ResolvedPreviewUrl, UrlArguments, UrlResult};

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use jiff::SignedDuration;
use serde_json::json;
use sw_compose::{FamilyRegistrar as Composer, StartRead};
use sw_compute::{Instance, InstanceId, LifecycleAction};
use sw_kernel_types::{
    CapabilityName, FoldSpec, InvalidCapability, QualifiedBulkhead, RegistryError, ResourceRows,
    ViewDecl, ViewUpdate,
};

use crate::handlers::{Adopt, Checkpoint, Idleness, Instances, Observe, Served};

/// The family's reasons, each with its class and the next action it names when the site that
/// raised it named none: one table, in place of the constants, `CLASSES` and `HINTS` kept by
/// hand. The composition root adds `CLASSES` and `HINTS` to the kernel's: a recurring read,
/// such as a readiness checklist, that fails with a permanent reason ends rather than reading
/// again. A subject or argument this daemon cannot serve is permanent, since the same call
/// fails alike; a machine that is stopped or still starting, or a write that failed on the
/// host, is transient, since it may pass once that changes.
pub mod reason {
    sw_verb::reasons! {
        /// The reason a read names when the instance lists no such machine.
        SW_MACHINE_NOT_FOUND: permanent =>
            "Read the machines View for the names each instance lists, and name the machine as provider/name as it shows, such as apple/int-9313.",
        /// The reason a read names when the instance reaches no guest.
        SW_MACHINE_GUEST_UNREACHABLE: transient =>
            "Read the machines View for the machine's state, and start it with machine.start.v1 if it is stopped; the readiness View says what the instance lacks.",
        /// A write or read names a provider instance this daemon does not have.
        SW_MACHINE_INSTANCE_UNKNOWN: permanent =>
            "Read the providers View for the instances this daemon has, and the machines View for the instance each machine is on.",
        /// A machine name that is not a name or `<provider>/<name>`, or arguments that do not
        /// read.
        SW_MACHINE_NAME_INVALID: permanent =>
            "Read sw://views/registry?capability=<capability> for the arguments it takes and their values; a machine is named as provider/name, as the machines View shows it.",
        /// A host directory path passed to `machine.enroll.v1` is empty or invalid.
        SW_MACHINE_PATH_INVALID: permanent =>
            "Pass an existing local directory path to machine.enroll.v1.",
        /// A create names a machine its instance already has: the create changes nothing.
        /// It has no class: the composition root never classed it, so the kernel reads it as
        /// transient.
        SW_MACHINE_EXISTS =>
            "Bring the existing machine up to date with machine.provision.v1 or machine.refresh.v1, or start it with machine.start.v1.",
        /// A run names a machine that is not running.
        SW_MACHINE_NOT_RUNNING: transient =>
            "Start the machine with machine.start.v1, then retry the same call with the same key.",
        /// The packets' reason for a subject they cannot read.
        SW_MACHINE_SUBJECT: permanent =>
            "Read the machines View for the machine's provider/name, then read the View again with ?subject=<provider>/<name>.",
        /// A run names a component its stack does not build.
        SW_STACK_COMPONENT_INVALID: permanent =>
            "Read the machine's build plan with build.plan.v1 for the components its stack builds, such as api or web.",
        /// The checkpoint the export names is not a sealed `machine.checkpoint.v1`.
        SW_CHECKPOINT_UNSEALED: permanent =>
            "Read the ownership View for the machine's last sealed checkpoint, or seal one with machine.checkpoint.v1 while the machine is stopped, then name that checkpoint under a new key.",
        /// A fork on an instance that hosts managed guests, which serves no D2 channel yet.
        SW_MACHINE_FORK_UNSERVED: permanent =>
            "Read the providers View for an instance whose machines take a broker channel or host no managed guest, such as docker, and fork there with machine.fork.v1; this instance waits for brokered access to reach its machines (F181).",
        /// A machine's broker channel directory could not be made, so nothing was created.
        SW_MACHINE_CHANNEL: transient =>
            "Read swd.log for the directory under the daemon's state that could not be made, free space or fix its permissions, then retry the same call with the same key.",
        /// The machine's instance fills no capture seam, so its capture cannot leave its host.
        SW_CHECKPOINT_EXPORT_UNSUPPORTED: permanent =>
            "Read the providers View for an instance whose kind exports captures; this machine's checkpoints stay on its host until its kind fills the capture seam.",
        /// An export's files do not verify: one is missing or its digest or size differs.
        SW_CHECKPOINT_EXPORT_DAMAGED: permanent =>
            "Nothing was activated. Restore an earlier export that verifies, or write the checkpoint again with machine.checkpoint.export.v1 into another directory.",
        /// Writing the export failed, such as a full disk or a directory it may not write.
        SW_CHECKPOINT_EXPORT_FAILED: transient =>
            "Read sw://views/operation?operation=<op_ID> for the file that failed, free space or fix the directory's permissions, then retry the same call with the same key.",
        /// A requested memory limit is outside the allowed MiB range.
        SW_MACHINE_MEMORY_INVALID: permanent =>
            "Choose a memory limit between 512 and 1048576 MiB, then call machine.resize.v1 again.",
        /// The machine's provider instance does not support memory resizing.
        SW_MACHINE_RESIZE_UNSUPPORTED: permanent =>
            "Read the providers View; memory resizing with machine.resize.v1 is supported only on Apple container machines.",
        /// A machine create violates the delegation's compute_allowance guardrail.
        SW_MACHINE_ALLOWANCE: permanent =>
            "Choose a provider instance within your delegation's compute_allowance using placement.plan.v1, or ask the person for a grant with sw agent grant.",
        /// A foreign unowned process holds the declared TCP port of a managed service slot.
        SW_SERVICE_PORT_CONFLICT: permanent =>
            "A foreign unowned process holds the service's declared port; stop it manually or choose another port, then retry machine.service.ensure.v1.",
        /// A service ensure or stop presented a fence older than the slot's recorded fence.
        SW_SERVICE_STALE_FENCE: permanent =>
            "A newer fenced service operation owns this slot; inspect the slot with machine.service.inspect.v1 before retrying.",
        /// The guest supervision backend lacks a mandatory capability such as memory_ceiling.
        SW_SERVICE_CAPABILITY_UNSUPPORTED: permanent =>
            "The guest supervision backend lacks a mandatory capability (such as memory_ceiling); run on a systemd guest or make the ceiling optional before calling machine.service.ensure.v1.",
        /// The guest service actuator failed to execute or returned an invalid payload.
        SW_SERVICE_ACTUATOR_FAILED: transient =>
            "Check the guest service slot with machine.service.inspect.v1, then retry the same call with the same key.",
        /// The guest service slot remained active, enabled, or bound to its port after stop.
        SW_SERVICE_STOP_FAILED: transient =>
            "Check the guest service unit or process with machine.service.inspect.v1, then retry machine.service.stop.v1 with the same key.",
        /// A managed service specification or hydrated ensure record is invalid.
        SW_SERVICE_SPEC_INVALID: permanent =>
            "Fix the invalid service specification (such as force_backend or unhydrated ensure arguments), then send machine.service.ensure.v1 again under a new key.",
    }
}

/// The capabilities the family registers.
pub const INVENTORY: &str = <handlers::Observe as sw_verb::Verb>::NAME;
pub const INVENTORY_POLL: &str = sw_names::INVENTORY_POLL_V1;
pub const START: &str = <handlers::Start as sw_verb::Variant>::NAME;
pub const STOP: &str = <handlers::Stop as sw_verb::Variant>::NAME;
pub const ADOPT: &str = <handlers::Adopt as sw_verb::Verb>::NAME;
/// The capture of a stopped machine inside the checkpoint boundary (durability/checkpoint.md).
pub const CHECKPOINT: &str = <handlers::Checkpoint as sw_verb::Verb>::NAME;
/// The View.
pub const VIEW: &str = "machines";

/// The states in which a machine does no work. Any other observed state is live.
pub const AT_REST: &[&str] = &["stopped", "suspended", "defined", "snapshot", "destroyed"];

/// How long a start or stop may run before the driver gives its worker up: a cold start
/// prepares disks and the network first.
const WRITE_TIMEOUT: SignedDuration = SignedDuration::from_mins(15);

/// How long an inventory read may run.
const READ_TIMEOUT: SignedDuration = SignedDuration::from_mins(1);

/// The `machines` View: the inventory read's rows by resource ID, updated by a start's and a
/// stop's row and replaced by a delete's listing of its instance. A daemon registers it with
/// the updates its instances take; a catalogue folds every authority's replicated rows with
/// all of them, whether or not it runs machines itself.
pub fn view() -> Result<ViewDecl, RegisterError> {
    Ok(ViewDecl {
        fold: FoldSpec {
            view: VIEW.into(),
            key: "/resource/id".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        capability: name(INVENTORY)?,
        rows: "/machines".into(),
        updates: vec![
            ViewUpdate::rows(name(START)?, "/machine/row"),
            // A create whose provider made the machine running has no start to name its row.
            ViewUpdate::rows(name(&stages::Stage::Machine.capability())?, "/machine/row"),
            ViewUpdate::rows(name(STOP)?, "/machine/row"),
            ViewUpdate::rows(name(ADOPT)?, "/machine/row"),
            // A delete lists its instance once the machine is gone, and that listing replaces
            // the instance's rows, so the deleted machine leaves the View with the delete's
            // result.
            ViewUpdate::whole(name(lifecycle::DELETE)?, "/machines"),
            ViewUpdate::whole(name(ENROLL)?, "/machines"),
            ViewUpdate::whole(name(DETACH)?, "/machines"),
            ViewUpdate::whole(name(INVENTORY_POLL)?, "/machines"),
        ],
        completeness: None,
        source: None,
        resources: Some(ResourceRows {
            name: "/machine".into(),
            generation: "/resource/generation".into(),
            state: "/observed".into(),
            at_rest: AT_REST.iter().map(|s| (*s).to_owned()).collect(),
        }),
        dynamic: None,
        index: None,
        partition: Default::default(),
    })
}

/// What the composition root tells the family.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The host's name, which every row carries: `fleet.local_name`, or the host name.
    pub host: String,
    /// `machines.idle_timeout`: how long a machine measured idle runs before the idle sweep
    /// stops it. None or zero turns the sweep off.
    pub idle_timeout: Option<SignedDuration>,
    /// The instances whose machines host managed guests: a stack, a checkout and the Forge
    /// companion. The family offers facts, diagnosis, builds and tests over their executors,
    /// and over no other instance's, since a command on an unmanaged machine
    /// can only fail. The composition root names them, never a kind's name in the family:
    /// today Firecracker's and Apple's, the instances that served these reads before K1's
    /// phase 4. Widening it to an instance composed from its verbs waits for managed guest
    /// provisioning over the verbs, the track's last proof.
    pub managed_guests: BTreeSet<InstanceId>,
    /// The instances whose machines the family measures idle by running the busy probe
    /// through the instance's executor at every read of its inventory. The composition root
    /// names them: today the Firecracker instance, whose kind measured the same way before
    /// K1's phase 4. It is not `managed_guests`: Apple's machines host managed guests and were
    /// never measured, so the sweep never stopped them. An instance named here that runs no
    /// command is measured by nothing.
    pub idle_probe: BTreeSet<InstanceId>,
    /// The lifecycle program the composition root gives each instance it names, which runs
    /// the instance's create, provision, refresh and delete instead of its verbs: today the
    /// host's `sw host runtime lifecycle` for each Firecracker instance, and the harness's
    /// simulation for its fakes. The root chooses, never a kind's name in the family.
    pub programs: BTreeMap<InstanceId, Program>,
    /// Per-instance staged guest provisioning profiles driven over the instance's compute verbs
    /// (`Executor`, `Allocator`, `Lifecycle`, `Captures`).
    pub profiles: BTreeMap<InstanceId, GuestProfile>,
    /// Makes each machine's broker channel directory (track D's D2), when the daemon brokers
    /// access. A machine an instance makes from its verbs is given one where the instance's
    /// constraints take a channel, and a fork is offered on an instance that hosts managed
    /// guests only where its machines are given one.
    pub channels: Option<Arc<dyn Channels>>,
    /// Live terminal bridge for interactive `machine.exec.v1` Operations (Phase P4).
    pub terminals: Option<Arc<dyn TerminalSink>>,
    /// Host TCP loopback port forwarder for `machine.forward.v1` Operations (Phase P4).
    pub forwarder: Option<Arc<dyn PortForwarder>>,
    /// Host memory-cap resizer backing `machine.resize.v1`.
    pub resizer: Option<Arc<dyn MemoryResizer>>,
    /// Host-directory registrar backing `machine.enroll.v1` and `machine.detach.v1`.
    pub hostdir: Option<Arc<dyn HostdirRegistrar>>,
}

impl Settings {
    /// The channel directories `instance`'s machines are given, when the daemon brokers
    /// access and the instance's kind takes a channel.
    pub(crate) fn channels_for(&self, instance: &Instance) -> Option<Arc<dyn Channels>> {
        self.channels
            .clone()
            .filter(|_| instance.constraints.channel)
    }
}

/// Why the family could not register.
#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    #[error(transparent)]
    Capability(#[from] InvalidCapability),
    #[error(transparent)]
    Schema(#[from] RegistryError),
    #[error("a packet's fold Generation: {0}")]
    Packet(String),
}

/// A verb's declaration that is not one: its name or a schema its types derive, as the
/// registry would refuse them.
impl From<sw_verb::Invalid> for RegisterError {
    fn from(invalid: sw_verb::Invalid) -> Self {
        match invalid {
            sw_verb::Invalid::Name(e) => RegisterError::Capability(e),
            sw_verb::Invalid::Registry(e) => RegisterError::Schema(e),
        }
    }
}

fn name(text: &str) -> Result<CapabilityName, RegisterError> {
    Ok(CapabilityName::new(text)?)
}

/// A machine write's options: an exclusive Lease on the machine under its owner (O5), the
/// machine as the Decision's resource and the fold's, the View it publishes to, its timeout,
/// and the bulkhead of the instance its machine's qualifier names, so a stuck instance holds
/// only its own writes (P7). Adoption is the one owned write that accounts for live work
/// this daemon never started.
fn write_options(o: &mut sw_verb::Options, instances: &Arc<Instances>, adopts: bool) {
    o.bulkhead = Some(bulkheads(instances));
    o.leases = vec![handlers::machine_lease(instances, WRITE_TIMEOUT).owned()];
    o.resource = Some("/machine".into());
    o.publishes = vec![VIEW.into(), "operation".into()];
    o.timeout = WRITE_TIMEOUT;
    o.adopts = adopts;
}

/// Each qualifier a machine's name may carry, mapped to its instance as target resolution
/// maps it: an instance's ID, or a kind, to the first instance of that kind.
pub(crate) fn bulkheads(instances: &Instances) -> QualifiedBulkhead {
    let mut map = BTreeMap::new();
    for (id, served) in &instances.by_id {
        map.entry(served.kind.as_str().to_owned())
            .or_insert_with(|| id.as_str().to_owned());
    }
    for id in instances.by_id.keys() {
        map.insert(id.as_str().to_owned(), id.as_str().to_owned());
    }
    QualifiedBulkhead {
        pointer: "/machine".into(),
        instances: map,
    }
}

/// Registers the family over every instance the composer holds that keeps an inventory or
/// transitions machines. The host's own instance is `local` when one is so named, else the
/// first. With no such instance the family registers nothing.
pub fn register(composer: &mut Composer, settings: &Settings) -> Result<(), RegisterError> {
    register_with_context(composer, settings, &ContextOptions::default())
}

/// Registers the family over every instance with context-scoped options.
pub fn register_with_context(
    composer: &mut Composer,
    settings: &Settings,
    context: &ContextOptions,
) -> Result<(), RegisterError> {
    register_all(
        composer,
        settings,
        context,
        &GuestUpgradeOptions::default(),
        FreshnessHandles::new(),
        &DurabilityOptions::default(),
    )
}

/// Registers the family over every instance with explicit shared [`FreshnessHandles`].
pub fn register_with_freshness(
    composer: &mut Composer,
    settings: &Settings,
    context: &ContextOptions,
    handles: FreshnessHandles,
) -> Result<(), RegisterError> {
    register_all(
        composer,
        settings,
        context,
        &GuestUpgradeOptions::default(),
        handles,
        &DurabilityOptions::default(),
    )
}

/// Registers the family over every instance with context-scoped and durability options.
pub fn register_with_durability(
    composer: &mut Composer,
    settings: &Settings,
    context: &ContextOptions,
    durability: &DurabilityOptions,
) -> Result<(), RegisterError> {
    register_all(
        composer,
        settings,
        context,
        &GuestUpgradeOptions::default(),
        FreshnessHandles::new(),
        durability,
    )
}

/// Registers the family over every instance with context, guest upgrade, and durability options.
pub fn register_with_guest_upgrade(
    composer: &mut Composer,
    settings: &Settings,
    context: &ContextOptions,
    guest: &GuestUpgradeOptions,
    durability: &DurabilityOptions,
) -> Result<(), RegisterError> {
    register_all(
        composer,
        settings,
        context,
        guest,
        FreshnessHandles::new(),
        durability,
    )
}

fn register_all(
    composer: &mut Composer,
    settings: &Settings,
    context: &ContextOptions,
    guest: &GuestUpgradeOptions,
    handles: FreshnessHandles,
    durability: &DurabilityOptions,
) -> Result<(), RegisterError> {
    let clock = idle::Probe::daemon_clock(composer.daemon());
    let mut idle_actions = BTreeMap::new();
    let by_id: BTreeMap<InstanceId, Served> = composer
        .instances()
        .filter(|i| {
            let program = settings.programs.get(&i.id);
            let profile = settings.profiles.get(&i.id);
            i.inventory.is_some()
                || i.lifecycle.is_some()
                || provisioning::Provisioning::of(i, program, profile, settings.channels_for(i))
                    .creates()
                || i.ready.is_some()
                || program.is_some_and(|p| p.ready.is_some())
                || (i.executor.is_some() && settings.managed_guests.contains(&i.id))
                || (context.recipe_runner && i.executor.is_some())
                || (guest.guest_upgrade && i.executor.is_some())
        })
        .map(|i| {
            idle_actions.insert(i.id.clone(), i.placement.idle_action);
            let program = settings.programs.get(&i.id);
            let profile = settings.profiles.get(&i.id);
            let inventory = i.inventory.clone().map(|inv| match &durability.alerts {
                Some(alerts) => Arc::new(alerts::AlertingInventory::new(
                    i.id.clone(),
                    inv,
                    alerts.clone(),
                    clock.clone(),
                )) as Arc<dyn sw_compute::Inventory>,
                None => inv,
            });
            let idleness = match &i.executor {
                Some(executor) if settings.idle_probe.contains(&i.id) => {
                    Idleness::Probed(Arc::new(idle::Probe::new(
                        executor.clone(),
                        clock.clone(),
                        context.idle_probe_ports.clone(),
                    )))
                }
                _ => Idleness::Reported,
            };
            (
                i.id.clone(),
                Served {
                    kind: i.kind.clone(),
                    emulator_path: emulators::host_path(i.kind.as_str()),
                    class: i.class.clone(),
                    isolation: i.constraints.isolation,
                    inventory,
                    lifecycle: i.lifecycle.clone(),
                    provisioning: provisioning::Provisioning::of(
                        i,
                        program,
                        profile,
                        settings.channels_for(i),
                    ),
                    ready: readiness::Checklist::of([
                        i.ready.clone(),
                        program.and_then(|p| p.ready.clone()),
                    ]),
                    guest: i
                        .executor
                        .clone()
                        .filter(|_| settings.managed_guests.contains(&i.id)),
                    idleness,
                    captures: i.captures.clone(),
                    executor: i.executor.clone(),
                    file_transfer: i.file_transfer(),
                    preview: i.preview.clone(),
                    channel: settings.channels_for(i).is_some(),
                    restores: program.and_then(|_| {
                        provisioning::Provisioning::restores(i, settings.channels_for(i))
                    }),
                    data_locality: i.placement.data_locality.clone(),
                    cost: i.placement.cost.clone(),
                    economics: i.economics.clone(),
                },
            )
        })
        .collect();
    let non_enroll: BTreeSet<InstanceId> = composer
        .instances()
        .filter(|i| i.constraints.allocation != sw_compute::Allocation::Enroll)
        .map(|i| i.id.clone())
        .collect();
    let host = by_id
        .keys()
        .find(|id| id.as_str() == "local")
        .or_else(|| by_id.keys().find(|id| non_enroll.contains(*id)))
        .or_else(|| by_id.keys().next())
        .cloned();
    let Some(host) = host else {
        if let Some(registrar) = settings.hostdir.as_ref() {
            enroll::register(composer, None, registrar.clone())?;
        }
        return Ok(());
    };
    let reads: Vec<InstanceId> = by_id
        .iter()
        .filter(|(_, s)| s.inventory.is_some())
        .map(|(id, _)| id.clone())
        .collect();
    let writes = by_id.values().any(|s| s.lifecycle.is_some());
    let mut qualifiers = BTreeMap::new();
    for (id, served) in &by_id {
        qualifiers
            .entry(served.kind.as_str().to_owned())
            .or_insert_with(|| id.as_str().to_owned());
    }
    for id in by_id.keys() {
        qualifiers.insert(id.as_str().to_owned(), id.as_str().to_owned());
    }
    handles
        .activity
        .configure_instances(host.as_str(), qualifiers);
    composer.activity_sink(handles.activity.clone());
    let freshness = Arc::new(InventoryFreshness::new(handles));
    let instances = Arc::new(Instances {
        host: host.clone(),
        host_name: settings.host.clone(),
        by_id,
        daemon: composer.daemon(),
        freshness,
        target_guestd_version: guest.target_guestd_version.clone(),
        guestd_versions: Mutex::new(BTreeMap::new()),
        machine_contexts: Mutex::new(Instances::load_machine_contexts(
            durability.machine_contexts_path.as_ref(),
        )),
        machine_contexts_path: durability.machine_contexts_path.clone(),
    });
    let lifecycle_durability =
        intent_startup::wire_durability(durability, &instances, &idle_actions, clock);
    let creates = instances.by_id.values().any(|s| s.provisioning.creates());
    if creates {
        lifecycle::register(composer, &instances, &lifecycle_durability)?;
    }
    readiness::register(composer, &instances)?;
    if instances.by_id.values().any(|s| s.guest.is_some()) {
        reads::register(composer, &instances, &host)?;
    }
    if instances.by_id.values().any(|s| s.executor.is_some()) {
        exec::register(composer, &instances, settings.terminals.clone())?;
        service_verbs::register(composer, &instances)?;
        if instances.by_id.values().any(|s| s.file_transfer.is_some()) {
            transfer_verbs::register(composer, &instances)?;
        }
        if context.recipe_runner {
            recipe_verb::register(composer, &instances, context.workspace_dir.as_deref())?;
        }
        if guest.guest_upgrade {
            guest_upgrade::register(composer, &instances, guest.evidence_path.as_deref())?;
        }
    }
    if !reads.is_empty() {
        forward::register(composer, &instances, settings.forwarder.clone())?;
        url::register(composer, &instances, durability.preview_urls.as_ref())?;
        resize::register(composer, &instances, settings.resizer.clone())?;
        reap::register(composer, &instances)?;
    }
    if let Some(registrar) = settings.hostdir.as_ref() {
        enroll::register(composer, Some(&instances), registrar.clone())?;
    }
    if writes && !reads.is_empty() {
        idle::register(
            composer,
            &host,
            settings.idle_timeout,
            idle_actions,
            durability.activity.clone(),
            durability.clock_guard.clone(),
        )?;
    }
    if writes {
        let host = instances.host.as_str();
        let start: handlers::Transition<handlers::Start> =
            handlers::Transition::new(&instances, LifecycleAction::Start);
        composer.capability(sw_verb::complete(
            sw_verb::declare(start, host)
                .options(|o| write_options(o, &instances, false))
                .recovery(verb::interrupted(0, json!({}))),
        )?);
        let stop: handlers::Transition<handlers::Stop> =
            handlers::Transition::new(&instances, LifecycleAction::Stop);
        composer.capability(sw_verb::complete(
            sw_verb::declare(stop, host)
                .options(|o| write_options(o, &instances, false))
                .recovery(verb::interrupted(0, json!({}))),
        )?);
        // The capture runs through the instance's capture verbs, inside the kernel's
        // checkpoint boundary: its sub-Lease under the machine's owner is the pause, and its
        // success seals the journal cursor it covers. An instance that serves no capture
        // refuses it before any effect.
        let checkpoint = Checkpoint {
            instances: instances.clone(),
        };
        composer.capability(sw_verb::complete(
            sw_verb::declare(checkpoint, host)
                .options(|o| {
                    write_options(o, &instances, false);
                    o.checkpoint = true;
                    o.publishes = vec!["operation".into()];
                })
                .recovery(verb::interrupted(0, json!({}))),
        )?);
        export::register(composer, &instances)?;
        // A revert, a retire and a fork run through the capture verbs, and an instance that
        // serves none refuses each before any effect, as it refuses a checkpoint.
        revert::register(composer, &instances)?;
        retire::register(composer, &instances)?;
        if creates {
            fork::register(composer, &instances)?;
        }
    }
    if !reads.is_empty() {
        let adopt = Adopt {
            instances: instances.clone(),
        };
        composer.capability(sw_verb::complete(
            sw_verb::declare(adopt, instances.host.as_str())
                .options(|o| write_options(o, &instances, true)),
        )?);
    }
    if reads.is_empty() {
        return Ok(());
    }
    let observe = Observe {
        instances: instances.clone(),
    };
    let poll = handlers::Poll {
        instances: instances.clone(),
    };
    let recurrence = verb::inventory_recurrence(&host, &reads);
    let mut triggered_by = if creates {
        vec![name(lifecycle::CREATE)?]
    } else {
        Vec::new()
    };
    if settings.hostdir.is_some() {
        triggered_by.extend([name(ENROLL)?, name(DETACH)?]);
    }
    composer.capability(sw_verb::complete(
        sw_verb::declare(observe, host.as_str()).options(|o| {
            o.publishes = vec![VIEW.into(), "operation".into()];
            o.timeout = READ_TIMEOUT;
        }),
    )?);
    composer.capability(sw_verb::complete(
        sw_verb::declare(poll, host.as_str()).options(|o| {
            o.recurring(recurrence);
            o.publishes = vec![VIEW.into(), "operation".into()];
            o.timeout = READ_TIMEOUT;
            o.triggered_by = triggered_by;
        }),
    )?);
    let mut decl = view()?;
    decl.updates.retain(|u| match u.capability.as_str() {
        lifecycle::DELETE => creates,
        c if c == stages::Stage::Machine.capability() => creates,
        ADOPT | INVENTORY_POLL => true,
        ENROLL | DETACH => settings.hostdir.is_some(),
        _ => writes,
    });
    composer.fold(decl);
    composer.notify(delete_resurrected_rule()?);
    composer.notify(delete_resurrected_poll_rule()?);
    for id in reads {
        composer.at_start(StartRead {
            name: format!("inventory-{id}"),
            capability: name(INVENTORY)?,
            arguments: json!({"instance": id}),
        });
        composer.follow(StartRead {
            name: format!("inventory-poll-{id}"),
            capability: name(INVENTORY_POLL)?,
            arguments: json!({"instance": id}),
        });
    }
    Ok(())
}
