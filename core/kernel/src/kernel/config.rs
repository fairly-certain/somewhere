//! Kernel configuration and submission/step outcome types extracted from `kernel.rs`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use jiff::SignedDuration;

use crate::attempt::Attempt;
use crate::bucket::Rate;
use crate::cursor::Cursor;
use crate::effect::EffectRequest;
use crate::entry::Entry;
use crate::id::{DaemonId, OperationId};
use crate::policy::{Ask, ModuleFacts, Question};

use sw_kernel_types::ViewDecl;

/// Supplies facts to a question at Decide. A module supplies facts only; it cannot replace
/// the evaluation.
pub trait FactSource: Send {
    fn facts(&self, question: &Question) -> Option<ModuleFacts>;
}

/// A principal's admission budget: a bucket per principal, so an agent's Intents never
/// starve a person's.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AdmissionBudget {
    pub capacity: u32,
    pub refill: Rate,
}

/// What the kernel is configured with beside its registry and policy.
pub struct KernelConfig {
    pub build: String,
    pub protocol: BTreeMap<String, String>,
    /// How long a busy claim lasts before it is renewed. Expiry never fences it.
    pub busy_ttl: SignedDuration,
    pub admission: Option<AdmissionBudget>,
    /// The in-memory tail's length.
    pub tail: usize,
    pub views: Vec<ViewDecl>,
    /// Owning bundle ID for bundle-registered `FoldSpec` Views (`view_name -> bundle_id`).
    pub bundle_views: BTreeMap<String, String>,
    pub facts: Vec<Box<dyn FactSource>>,
    /// The configuration Generation the composition root read, pinned on every Operation.
    pub configuration: Option<u64>,
    /// The contract version the transport serves, pinned on every Operation.
    pub contract: Option<u32>,
    /// Which of the kernel's own recurring Operations, the heartbeat and the compaction,
    /// the daemon runs. None by default.
    pub own: crate::own::OwnSchedules,
    /// The notification rules the one router folds into the `notifications` View. None
    /// makes no such View.
    pub notifications: Vec<crate::notify::NotificationRule>,
    /// Owning bundle ID for bundle-registered notification rules (`rule_id -> bundle_id`).
    pub bundle_notifications: BTreeMap<String, String>,
    /// The compiled folds a client reads as Views, such as a family's evidence packet.
    pub packets: Vec<crate::packet::PacketDecl>,
    /// Runs a delegated run's own capabilities. None refuses every registration.
    pub run_host: Option<std::sync::Arc<dyn crate::delegation::RunHost>>,
    /// The bundles this daemon can load besides its registry, which its lifecycle
    /// Operations start. None runs no bundle.
    pub bundles: Option<std::sync::Arc<dyn crate::bundle::BundleSource>>,
    /// The built-in bundle's digest, which an Operation of a registered capability pins.
    pub builtin: Option<crate::bundle::Builtin>,
    /// Each reason's persistence, the kernel's and those the composition adds: whether a
    /// recurring read that fails with it reads again (crate::schedule).
    pub classes: crate::reason::Classes,
    /// The Views the composition serves beside the kernel's own, such as the transport's
    /// `daemon`. The refusal of a read that names no View lists them with the kernel's, so it
    /// names only Views a read can reach; none when nothing serves the kernel but itself.
    pub served_beside: Vec<String>,
    /// What measures the store's volume against its floor. Below the floor a new Intent is
    /// refused `SW_STORE_HEADROOM` and a recurring read waits, while accepted work
    /// settles (sw_store::Headroom). None measures nothing.
    pub headroom: Option<sw_store::Gauge>,
    /// Optional cap on unpinned settled Operation records kept in memory (defaults to 256).
    pub settled_limit: Option<usize>,
    /// Optional retention policy for settled `Retention::Full` artifacts pruned during
    /// `kernel.log.compact.v1`. `None` disables automatic artifact pruning.
    pub artifact_retention: Option<crate::ArtifactRetention>,
    /// Optional pre-redacted flight recorder attached to failed / `outcome_unknown` Operations.
    pub flight_recorder: Option<std::sync::Arc<dyn crate::FlightRecorderSource>>,
    /// The sweep's hook and planted bugs.
    #[cfg(feature = "faults")]
    pub faults: crate::faults::Faults,
}

impl std::fmt::Debug for KernelConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KernelConfig")
            .field("build", &self.build)
            .field("admission", &self.admission)
            .field("views", &self.views)
            .finish_non_exhaustive()
    }
}

impl Default for KernelConfig {
    fn default() -> Self {
        Self {
            build: "dev".into(),
            protocol: BTreeMap::new(),
            busy_ttl: SignedDuration::from_mins(5),
            admission: None,
            tail: 512,
            views: Vec::new(),
            bundle_views: BTreeMap::new(),
            facts: Vec::new(),
            configuration: None,
            contract: None,
            own: crate::own::OwnSchedules::default(),
            notifications: Vec::new(),
            bundle_notifications: BTreeMap::new(),
            packets: Vec::new(),
            run_host: None,
            bundles: None,
            builtin: None,
            classes: crate::reason::Classes::default(),
            served_beside: Vec::new(),
            headroom: None,
            settled_limit: None,
            artifact_retention: None,
            flight_recorder: None,
            #[cfg(feature = "faults")]
            faults: crate::faults::Faults::default(),
        }
    }
}

/// What a submission or a delivery answered.
#[derive(Debug, Clone, PartialEq)]
pub enum Submitted {
    /// A new Operation, recorded.
    Accepted {
        operation: OperationId,
        cursor: Option<Cursor>,
    },
    /// The key already names this Operation with the same payload.
    Existing { operation: OperationId },
    /// Recorded waiting on a person's reply.
    Asked {
        operation: OperationId,
        ask: Box<Ask>,
    },
    /// An Intent admitted into an existing Operation.
    Delivered { operation: OperationId },
}

impl Submitted {
    /// The Operation the answer names.
    pub fn operation(&self) -> OperationId {
        match self {
            Submitted::Accepted { operation, .. }
            | Submitted::Existing { operation }
            | Submitted::Asked { operation, .. }
            | Submitted::Delivered { operation } => *operation,
        }
    }
}

/// What one step did: the effects to run and the entries it appended.
#[derive(Debug, Default)]
pub struct Step {
    pub effects: Vec<EffectRequest>,
    /// Effects in flight a cancel stops: the driver drops each one's future and reports it
    /// lost, and the Operation ends cancelled. Only an interruptible capability's.
    pub interrupts: Vec<Attempt>,
    pub published: Vec<(Cursor, Entry)>,
    /// The daemon gave way: its lifetime settled and the driver exits.
    pub exit: bool, // ast-grep-ignore: no-new-state-flag -- ok(flag): a one-step instruction to the driver
    /// The `time:` wakes this step fired late, after the daemon was down or the host
    /// slept: each fired once (crate::wake::Due).
    pub overdue: Vec<crate::wake::Overdue>,
}

/// What the store held when the kernel opened it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opened {
    /// A new or renamed-aside store: a new daemon identity, epoch 1.
    EmptyStore,
    Existing,
    /// The store was unreadable to this build and was renamed aside.
    Replaced {
        aside: PathBuf,
    },
    /// A copy of another daemon's store, opened by [`super::Kernel::restore`] as a new
    /// incarnation: a new daemon identity at the next epoch, writing nothing until a person
    /// establishes its exclusive ownership (crate::restore).
    Restored {
        from: DaemonId,
    },
}
