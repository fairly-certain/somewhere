//! Context, durability, and broker-channel options for registering the machines family.

use std::path::PathBuf;
use std::sync::Arc;

use sw_compute::InstanceId;

use crate::{PersonAllowancePolicy, PreviewUrlSlot, alerts, clock_guard, idle, intent};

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
    /// Optional wall-clock source overriding the daemon clock slot for lifecycle intent/lease timing.
    pub now: Option<Arc<dyn Fn() -> Option<jiff::Timestamp> + Send + Sync>>,
    /// Optional slot populated during registration with the startup unsettled-intent reconciler.
    pub startup_reconciler: Option<crate::StartupIntentReconcilerSlot>,
}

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
            .field("now", &self.now.as_ref().map(|_| "<fn>"))
            .field("startup_reconciler", &self.startup_reconciler.is_some())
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
                    let _ = sw_store::durable::replace(path, bytes);
                },
            ))
        })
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
