//! Context, durability, and broker-channel options for registering the machines family.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use sw_compute::InstanceId;
use sw_kernel_types::ContextId;

use crate::{
    InventoryFreshness, PersonAllowancePolicy, PreviewUrlSlot, alerts, clock_guard, idle, intent,
};

/// Slot populated during machines-family registration with the shared [`InventoryFreshness`]
/// coordinator so composition roots can invalidate cached ETags/hashes on provider plugin exit.
pub type InventoryFreshnessSlot = Arc<OnceLock<Arc<InventoryFreshness>>>;

/// Provider context-access policy supplied by the composition root so target lookup
/// (`exec`, `start`, `stop`, `delete`, `Target::resolve`) enforces the exact same
/// orphan-reclaim visibility rules as the `machines` View.
pub trait ProviderAccessPolicy: Send + Sync + std::fmt::Debug {
    /// Returns whether `(context, delegated)` may access provider `instance`.
    fn allows_instance(&self, context: &ContextId, delegated: bool, instance: &str) -> bool;
    /// Returns the uniquely owning context for provider `instance`, if any.
    fn provider_owner(&self, instance: &str) -> Option<ContextId>;
}

/// Per-context options applied when registering or listing offered capabilities for a
/// workspace context, kept separate from [`crate::Settings`] so existing composition roots remain
/// compatible.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContextOptions {
    /// Whether `machine.recipe.run.v1` is registered and offered for instances with an executor.
    pub recipe_runner: bool,
    /// Optional relative workspace directory inside guests (defaulting to `stack`).
    pub workspace_dir: Option<String>,
    /// Optional idle probe HTTP ports (`None` keeps `[8080, 30000]`, `Some(vec![])` runs load-only).
    pub idle_probe_ports: Option<Vec<u16>>,
}

/// Optional durability, operation-activity, clock-jump and alert wiring passed beside
/// [`crate::Settings`] and [`ContextOptions`] so existing composition roots remain compatible.
#[derive(Clone, Default)]
pub struct DurabilityOptions {
    /// Durable pre-flight write-ahead allocation intent store for crash-safe creates.
    pub intents: Option<Arc<intent::IntentStore>>,
    /// Operation-activity source consulted when a provider reports `idle_since: None`.
    pub activity: Option<Arc<dyn idle::ActivitySource>>,
    /// Wall-clock / sleep jump staleness guard for the idle sweep.
    pub clock_guard: Option<Arc<clock_guard::ClockJumpGuard>>,
    /// Structured alert sink receiving billing, drift, and resurrection alerts.
    pub alerts: Option<Arc<dyn alerts::AlertSink>>,
    /// Optional slot bound on registration for non-journaled ephemeral preview URL resolution.
    pub preview_urls: Option<Arc<PreviewUrlSlot>>,
    /// Optional person-level default compute allowance policy (`placement.allowance`).
    pub allowance: Option<PersonAllowancePolicy>,
    /// Optional durable file path for tracking per-person UTC-day PAYG spend on direct creates.
    pub daily_spend_path: Option<PathBuf>,
    /// Optional shared atomic daily spend tracker coordinated with `forge-family-compute`.
    pub daily_spend: Option<Arc<sw_compute::DailySpendTracker>>,
    /// Optional durable file path for persisting non-default machine context ownership across restarts.
    pub machine_contexts_path: Option<PathBuf>,
    /// Optional durable file path for persisting sliding-TTL machine activity timestamps across restarts.
    pub machine_activity_path: Option<PathBuf>,
    /// Optional per-instance context bindings for scheduling `machine.idle-sweep.v1` in each owning
    /// (or sharing) active context.
    pub sweep_contexts: std::collections::BTreeMap<InstanceId, Vec<ContextId>>,
    /// Optional wall-clock source overriding the daemon clock slot for lifecycle intent/lease timing.
    pub now: Option<Arc<dyn Fn() -> Option<jiff::Timestamp> + Send + Sync>>,
    /// Optional slot populated during registration with the startup unsettled-intent reconciler.
    pub startup_reconciler: Option<crate::StartupIntentReconcilerSlot>,
    /// Optional slot populated during registration with the shared [`InventoryFreshness`] handle.
    pub inventory_freshness: Option<InventoryFreshnessSlot>,
    /// Optional provider context-access policy matching the `machines` View orphan-reclaim rules.
    pub provider_access: Option<Arc<dyn ProviderAccessPolicy>>,
    /// Whether this daemon is a designated Layer-3 host eligible for foreign cross-daemon reaping.
    pub designated_reaper: bool,
    /// Optional non-secret account scopes this daemon is designated to reap.
    /// When non-empty, a candidate's `account_scope` MUST appear in this set.
    pub designated_reaper_scopes: std::collections::BTreeSet<String>,
    /// Per-instance Layer-3 provider qualification flags for foreign cross-daemon reaping.
    /// Absent instances default to unqualified (all flags `false`, fail-closed).
    pub provider_reap_qualifications:
        std::collections::BTreeMap<InstanceId, crate::reap::ProviderReapQualification>,
    /// Optional peer-liveness oracle consulted by both `machine.idle-sweep.v1` and direct
    /// `machine.reap.v1` cross-daemon execution. When absent, foreign reaping fails closed.
    pub owner_liveness: Option<OwnerLivenessOracle>,
}

/// Callback reporting whether a remote owner daemon is healthy or dead at a given timestamp.
pub type OwnerLivenessOracle =
    Arc<dyn Fn(&str, jiff::Timestamp) -> crate::reap::OwnerLiveness + Send + Sync>;

impl std::fmt::Debug for DurabilityOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DurabilityOptions")
            .field("intents", &self.intents)
            .field("activity", &self.activity)
            .field("clock_guard", &self.clock_guard)
            .field("alerts", &self.alerts)
            .field("preview_urls", &self.preview_urls)
            .field("allowance", &self.allowance)
            .field("daily_spend_path", &self.daily_spend_path)
            .field("daily_spend", &self.daily_spend)
            .field("machine_contexts_path", &self.machine_contexts_path)
            .field("machine_activity_path", &self.machine_activity_path)
            .field("sweep_contexts", &self.sweep_contexts)
            .field("now", &self.now.as_ref().map(|_| "<fn>"))
            .field("startup_reconciler", &self.startup_reconciler.is_some())
            .field("inventory_freshness", &self.inventory_freshness.is_some())
            .field("provider_access", &self.provider_access.is_some())
            .field("designated_reaper", &self.designated_reaper)
            .field("designated_reaper_scopes", &self.designated_reaper_scopes)
            .field(
                "provider_reap_qualifications",
                &self.provider_reap_qualifications,
            )
            .field("owner_liveness", &self.owner_liveness.is_some())
            .finish()
    }
}

impl DurabilityOptions {
    /// Returns the shared daily spend tracker if supplied, otherwise opens a local one.
    pub(crate) fn resolve_daily_spend(&self) -> Arc<sw_compute::DailySpendTracker> {
        self.daily_spend.clone().unwrap_or_else(|| {
            Arc::new(sw_compute::DailySpendTracker::open_durable(
                self.daily_spend_path.clone(),
                |path, bytes| {
                    sw_store::durable::replace(path, bytes).map_err(|error| {
                        tracing::error!(
                            path = %path.display(),
                            %error,
                            "daily-spend: failed to persist ledger"
                        );
                        error.to_string()
                    })
                },
            ))
        })
    }

    /// Wires durable activity persistence, `started_at`, and combined lease activity source.
    pub(crate) fn wire_activity(
        &self,
        handles: &crate::FreshnessHandles,
    ) -> Arc<dyn idle::ActivitySource> {
        let started_at = self.now.as_ref().and_then(|f| f());
        if let Some(path) = &self.machine_activity_path {
            handles
                .activity
                .configure_persistence(path.clone(), started_at);
        } else if let Some(at) = started_at {
            handles.activity.record_daemon_started(at);
        }
        Arc::new(idle::lease::CombinedActivity {
            primary: self.activity.clone(),
            secondary: Some(handles.activity.clone()),
        })
    }

    /// Publishes `freshness` to `inventory_freshness` (if supplied) and constructs the shared
    /// [`crate::handlers::Instances`] table wired with `provider_access`.
    pub(crate) fn build_instances(
        &self,
        host: InstanceId,
        host_name: String,
        by_id: std::collections::BTreeMap<InstanceId, crate::handlers::Served>,
        daemon: sw_compose::FamilyDaemonSlot,
        freshness: Arc<InventoryFreshness>,
        guest: &crate::GuestUpgradeOptions,
    ) -> Arc<crate::handlers::Instances> {
        if let Some(slot) = &self.inventory_freshness {
            let _ = slot.set(freshness.clone());
        }
        Arc::new(
            crate::handlers::Instances::new(
                host,
                host_name,
                by_id,
                daemon,
                freshness,
                guest,
                self.machine_contexts_path.clone(),
            )
            .with_provider_access(self.provider_access.clone()),
        )
    }
}

/// Makes the host directory a machine is given as its broker channel (track D's D2), one for
/// each Operation that makes a machine: a machine made again under the same name, or a copy
/// made from a capture, gets another, so the grants of the machine before it never reach it.
/// The composition root gives it, and makes the directory before the kind binds it.
pub trait Channels: Send + Sync + std::fmt::Debug {
    /// The directory the machine `machine` of `instance`, made by `operation`, is given,
    /// made now if it is not there. The same Operation always names the same directory.
    fn directory(
        &self,
        instance: &InstanceId,
        machine: &str,
        operation: sw_kernel_types::OperationId,
    ) -> Result<String, String>;
}

/// Why the family could not register.
#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    #[error(transparent)]
    Capability(#[from] sw_kernel_types::InvalidCapability),
    #[error(transparent)]
    Schema(#[from] sw_kernel_types::RegistryError),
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
