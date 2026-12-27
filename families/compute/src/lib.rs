//! The compute family (rust-r2.md, "forge-family-compute"; commit 20): the `providers`
//! View, placement plans across the provider instances, and placement apply and release at
//! the instance's own daemon.
//!
//! - **`providers.observe.v1`**, a recurring read of the composition's instances into the
//!   `providers` View keyed by instance ([`providers`]), read again once a placement or an
//!   inventory read settles.
//! - **`placement.plan.v1`**, a read that judges every instance against the requirements
//!   and records the plan as its evidence; `POST /v1/placements/plan` answers the same plan
//!   through the [`sw_compose::Planner`] the family registers, recording nothing.
//! - **`placement.apply.v1`** and **`placement.release.v1`**, the admission of a plan's
//!   memory and its undo, each under an exclusive Lease on the instance's placements, folded
//!   into the `placements` View, the ledger by instance ([`placement`]).
//!
//! A family never names a provider crate: it reads each instance through `forge-compute`'s
//! [`Instance`], its host's capacity through [`sw_compute::HostReport`], and its health
//! from the `machines` View the machines family folds, never by calling the provider.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod admission;
mod advise;
mod advise_allowlist;
mod advise_decision;
mod advise_sanitize;
mod advise_types;
mod allowance;
mod apply;
pub mod artifact_verbs;
mod compute_brief;
mod compute_brief_budget;
mod failure;
pub use failure::reason::{self, HINTS};
mod fleet_dedup;
mod offload;
mod offload_artifacts;
mod offload_artifacts_hash;
mod offload_capture;
mod offload_capture_bind;
mod offload_cleanup;
mod offload_cleanup_admission;
mod offload_machines;
mod offload_plan;
mod output;
pub mod placement;
mod placement_types;
mod plan;
pub mod providers;
mod providers_freshness;
mod ranking;
pub mod requirements;
mod schema;

use std::collections::BTreeSet;
use std::sync::Arc;

use sw_compose::{FamilyDaemon, FamilyDaemonSlot, FamilyRegistrar, StartRead};
use sw_compute::{DailySpendTracker, Instance, InstanceId};
use sw_kernel_types::{
    CapabilityName, ChildOnly, ChildSpec, Clause, Compensation, Composite, FoldSpec, FollowUpDecl,
    IntentKey, InvalidCapability, LeaseDecl, Mode, NotificationRule, PacketDecl, Predicate, Rate,
    Recurrence, Refetch, RegistryError, ResourceKind, RuleSource, Side, SourceBudget, ViewDecl,
    ViewUpdate, WaitPolicy,
};
use sw_verb::{Invalid, Verb, complete, declare};

use crate::failure::ComputeFailure;
use jiff::SignedDuration;
use serde_json::{Map, Value, json};

pub use allowance::PersonAllowancePolicy;
pub use providers::{
    ProviderAlert, ProviderFreshnessTracker, QuotaMismatch, canonical_providers_hash, is_auth_error,
};

/// Notification rule ID routing `SW_UNTRACKED_CLOUD_RESOURCES` and
/// `SW_BILLING_UNMANAGEABLE` alerts from `providers.observe.v1`.
pub const PROVIDER_ALERTS_RULE_ID: &str = "provider-quota-and-billing-alerts";

/// The adapter every capability of the family runs on: the key of their bulkhead. No
/// capability of the family calls a provider, so a hung instance never holds it.
pub const ADAPTER: &str = "compute";

/// The capabilities and the Views.
pub const PROVIDERS_OBSERVE: &str = providers::Observe::NAME;
pub const PLAN: &str = plan::PlanRead::NAME;
pub const APPLY: &str = apply::ApplyWrite::NAME;
pub const RELEASE: &str = apply::ReleaseWrite::NAME;
pub const ADVISE: &str = advise::AdviseRead::NAME;
pub const OFFLOAD_RUN: &str = offload::OffloadRun::NAME;
pub const OFFLOAD_CLEANUP: &str = offload::OffloadCleanup::NAME;
pub const OFFLOAD_CAPTURE_ARTIFACTS: &str = offload_capture::OffloadCaptureArtifacts::NAME;
pub const ARTIFACTS_PUBLISH: &str = artifact_verbs::ARTIFACTS_PUBLISH;
pub const ARTIFACTS_MATERIALIZE: &str = artifact_verbs::ARTIFACTS_MATERIALIZE;
pub const ARTIFACTS_RETIRE: &str = artifact_verbs::ARTIFACTS_RETIRE;
pub const ARTIFACTS_VIEW: &str = artifact_verbs::ARTIFACTS_VIEW;
pub const PROVIDERS_VIEW: &str = "providers";
pub const PLACEMENTS_VIEW: &str = "placements";
pub const COMPUTE_BRIEF_VIEW: &str = compute_brief::COMPUTE_BRIEF_VIEW;
/// The machines family's View, whose coverage is each instance's health.
pub const MACHINES_VIEW: &str = "machines";
/// The machines family's inventory read, whose settlement reads the providers again.
pub const INVENTORY: &str = sw_names::INVENTORY_OBSERVE_V1;
/// The providers read's source and budget.
pub const PROVIDERS_SOURCE: &str = "providers";

/// What `forged` tells the family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The instance that serves the daemon's own machines, the first configured.
    pub primary: Option<InstanceId>,
    /// The contract version a plan states.
    pub contract_version: u32,
    /// Whether the daemon follows the recurring providers read.
    pub follow: bool,
}

/// What the family's handlers share.
#[derive(Debug)]
pub struct Family {
    pub(crate) slot: FamilyDaemonSlot,
    pub(crate) instances: Vec<Instance>,
    pub(crate) primary: Option<InstanceId>,
    pub(crate) contract_version: u32,
    pub(crate) freshness: Arc<providers::ProviderFreshnessTracker>,
    pub(crate) default_allowance: Option<PersonAllowancePolicy>,
    pub(crate) daily_spend: Arc<DailySpendTracker>,
    pub(crate) artifact_store: Option<Arc<dyn sw_compute::OffloadArtifactStore>>,
}

impl Family {
    /// The daemon, once it is open.
    pub(crate) fn daemon(&self) -> Result<&FamilyDaemon, ComputeFailure> {
        self.slot.get().ok_or(ComputeFailure::DaemonNotOpen)
    }

    /// The instance this daemon configures under `id`.
    pub(crate) fn instance(&self, id: &str) -> Option<&Instance> {
        self.instances.iter().find(|i| i.id.as_str() == id)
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

impl From<Invalid> for RegisterError {
    fn from(invalid: Invalid) -> Self {
        match invalid {
            Invalid::Name(e) => RegisterError::Capability(e),
            Invalid::Registry(e) => RegisterError::Schema(e),
        }
    }
}

fn name(text: &str) -> Result<CapabilityName, RegisterError> {
    Ok(CapabilityName::new(text)?)
}

/// How long a plan, an apply or a release may run.
const SHORT: SignedDuration = SignedDuration::from_mins(1);

/// The exclusive Leases an apply or a release holds: one on its instance's placements (refused
/// while held), and one unconditional host-scoped waiting Lease (`spend:ledger`) so concurrent
/// applies across instances and contexts serialize atomically without relying on caller input.
fn placements_lease() -> Vec<LeaseDecl> {
    vec![
        LeaseDecl::member(
            ResourceKind::Workflow,
            Mode::ExclusiveWrite,
            "/instance",
            SignedDuration::from_mins(10),
        ),
        LeaseDecl::fixed(
            ResourceKind::Workflow,
            Mode::ExclusiveWrite,
            "spend:ledger",
            SignedDuration::from_mins(10),
        )
        .naming("spend:ledger")
        .waiting(),
    ]
}

/// The `providers` View declaration, shared with federation so replicas fold replicated
/// provider observations with the exact same key and freshness spec.
pub fn providers_view() -> Result<ViewDecl, RegisterError> {
    Ok(ViewDecl::new(
        FoldSpec {
            view: PROVIDERS_VIEW.into(),
            key: "/instance".into(),
            replace: true,
            stale_seconds: Some(900),
            unavailable_seconds: Some(1800),
        },
        name(PROVIDERS_OBSERVE)?,
        "/providers",
    ))
}

/// The `placements` View declaration, shared with federation so replicas fold replicated
/// placement ledgers alongside provider capacity.
pub fn placements_view() -> Result<ViewDecl, RegisterError> {
    let mut placements = ViewDecl::new(
        FoldSpec {
            view: PLACEMENTS_VIEW.into(),
            key: "/instance".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        name(APPLY)?,
        "/ledger",
    );
    placements.updates.push(ViewUpdate {
        capability: name(RELEASE)?,
        rows: "/ledger".into(),
        whole: false,
    });
    Ok(placements)
}

/// Registers the family over the instances registered so far, so it registers after the
/// composition root registers its instances.
pub fn register(composer: &mut FamilyRegistrar, settings: Settings) -> Result<(), RegisterError> {
    register_inner(
        composer,
        settings,
        Arc::new(providers::ProviderFreshnessTracker::new()),
        None,
        Arc::new(DailySpendTracker::open(None)),
        None,
        std::collections::BTreeMap::new(),
    )
}

/// Registers the family over the instances registered so far with an optional person-level
/// [`PersonAllowancePolicy`] carrying separate per-run, UTC-day, and hard lease ceilings.
pub fn register_with_policy(
    composer: &mut FamilyRegistrar,
    settings: Settings,
    default_policy: Option<PersonAllowancePolicy>,
) -> Result<(), RegisterError> {
    register_inner(
        composer,
        settings,
        Arc::new(providers::ProviderFreshnessTracker::new()),
        default_policy,
        Arc::new(DailySpendTracker::open(None)),
        None,
        std::collections::BTreeMap::new(),
    )
}

/// Registers the family with a person-level [`PersonAllowancePolicy`] and a shared atomic
/// [`DailySpendTracker`] coordinated with `forge-family-machines`.
pub fn register_with_policy_and_spend(
    composer: &mut FamilyRegistrar,
    settings: Settings,
    default_policy: Option<PersonAllowancePolicy>,
    daily_spend: Arc<DailySpendTracker>,
) -> Result<(), RegisterError> {
    register_inner(
        composer,
        settings,
        Arc::new(providers::ProviderFreshnessTracker::new()),
        default_policy,
        daily_spend,
        None,
        std::collections::BTreeMap::new(),
    )
}

/// Registers the family with allowance policy, shared daily spend tracker, and durable
/// disk-backed offload artefact storage for artefacts exceeding the inline cap.
pub fn register_with_policy_spend_and_artifacts(
    composer: &mut FamilyRegistrar,
    settings: Settings,
    default_policy: Option<PersonAllowancePolicy>,
    daily_spend: Arc<DailySpendTracker>,
    artifact_store: Option<Arc<dyn sw_compute::OffloadArtifactStore>>,
) -> Result<(), RegisterError> {
    register_inner(
        composer,
        settings,
        Arc::new(providers::ProviderFreshnessTracker::new()),
        default_policy,
        daily_spend,
        artifact_store,
        std::collections::BTreeMap::new(),
    )
}

/// Registers the family with allowance policy, shared daily spend tracker, durable offload
/// artefact storage, and per-instance owning context metadata for `compute-brief`.
pub fn register_with_policy_spend_artifacts_and_owners(
    composer: &mut FamilyRegistrar,
    settings: Settings,
    default_policy: Option<PersonAllowancePolicy>,
    daily_spend: Arc<DailySpendTracker>,
    artifact_store: Option<Arc<dyn sw_compute::OffloadArtifactStore>>,
    provider_owners: std::collections::BTreeMap<String, String>,
) -> Result<(), RegisterError> {
    register_inner(
        composer,
        settings,
        Arc::new(providers::ProviderFreshnessTracker::new()),
        default_policy,
        daily_spend,
        artifact_store,
        provider_owners,
    )
}

/// Registers the family over the instances registered so far with a shared
/// [`ProviderFreshnessTracker`] so callers or tests can inspect tracked running counts and
/// emitted quota/billing alerts.
pub fn register_with_tracker(
    composer: &mut FamilyRegistrar,
    settings: Settings,
    freshness: Arc<providers::ProviderFreshnessTracker>,
) -> Result<(), RegisterError> {
    register_inner(
        composer,
        settings,
        freshness,
        None,
        Arc::new(DailySpendTracker::open(None)),
        None,
        std::collections::BTreeMap::new(),
    )
}

fn register_inner(
    composer: &mut FamilyRegistrar,
    settings: Settings,
    freshness: Arc<providers::ProviderFreshnessTracker>,
    default_allowance: Option<PersonAllowancePolicy>,
    daily_spend: Arc<DailySpendTracker>,
    artifact_store: Option<Arc<dyn sw_compute::OffloadArtifactStore>>,
    provider_owners: std::collections::BTreeMap<String, String>,
) -> Result<(), RegisterError> {
    let durable_capture = artifact_store.is_some();
    let family = Arc::new(Family {
        slot: composer.daemon(),
        instances: composer.instances().cloned().collect(),
        primary: settings.primary,
        contract_version: settings.contract_version,
        freshness,
        default_allowance,
        daily_spend,
        artifact_store,
    });
    composer.adapter(ADAPTER);

    let observe = providers::Observe {
        family: family.clone(),
    };
    let triggers = vec![
        name(APPLY)?,
        name(RELEASE)?,
        name(INVENTORY)?,
        name(sw_names::MACHINE_CREATE_V1)?,
        name(sw_names::MACHINE_START_V1)?,
        name(sw_names::MACHINE_STOP_V1)?,
        name(sw_names::MACHINE_DELETE_V1)?,
        name(sw_names::MACHINE_CHECKPOINT_V1)?,
        name(sw_names::MACHINE_CHECKPOINT_RETIRE_V1)?,
    ];
    composer.capability(complete(declare(observe, ADAPTER).options(|o| {
        o.recurring(Recurrence {
            interval: SignedDuration::from_mins(5),
            jitter: SignedDuration::from_secs(15),
            while_failing: None,
            source: Arc::new(|_| Ok(PROVIDERS_SOURCE.to_owned())),
            budget: SourceBudget {
                capacity: 4,
                refill: Rate {
                    tokens_per_hour: 60.0,
                },
            },
        });
        o.timeout = SignedDuration::from_mins(2);
        o.follow_up = Some(FollowUpDecl(Arc::new(quota_mismatch_follow_ups)));
        o.triggered_by = triggers;
        o.publishes = vec![PROVIDERS_VIEW.into(), "operation".into()];
    }))?);
    composer.fold(providers_view()?);
    composer.notify(provider_alerts_rule()?);

    let plan = plan::PlanRead {
        family: family.clone(),
    };
    composer.capability(complete(declare(plan, ADAPTER).options(|o| {
        o.timeout = SHORT;
        o.evidence = true;
    }))?);

    let apply = apply::ApplyWrite {
        family: family.clone(),
    };
    let compensation = Compensation {
        capability: name(RELEASE)?,
        reverse: Arc::new(apply::release_of),
    };
    composer.capability(complete(declare(apply, ADAPTER).options(|o| {
        o.timeout = SHORT;
        o.leases = placements_lease();
        o.compensation = Some(compensation);
        o.publishes = vec![PLACEMENTS_VIEW.into(), "operation".into()];
    }))?);

    let release = apply::ReleaseWrite {
        family: family.clone(),
    };
    composer.capability(complete(declare(release, ADAPTER).options(|o| {
        o.timeout = SHORT;
        o.leases = placements_lease();
        o.publishes = vec![PLACEMENTS_VIEW.into(), "operation".into()];
    }))?);

    composer.fold(placements_view()?);
    let local_pressure = family
        .instances
        .iter()
        .find_map(|i| i.host_pressure.clone());
    let brief = compute_brief::ComputeBriefPacket::new(family.freshness.clone(), local_pressure)
        .map_err(|e| RegisterError::Packet(e.to_string()))?
        .with_provider_owners(provider_owners);
    composer.packet(PacketDecl(Arc::new(brief)));

    let advise = advise::AdviseRead {
        family: family.clone(),
    };
    composer.capability(complete(declare(advise, ADAPTER).options(|o| {
        o.timeout = SHORT;
        o.redact = Some(sw_kernel_types::ArgumentsRedact(Arc::new(
            advise::redact_arguments,
        )));
    }))?);

    let offload_comp = Compensation {
        capability: name(RELEASE)?,
        reverse: Arc::new(offload_cleanup::reverse_offload),
    };
    let offload_run = offload::OffloadRun {
        family: family.clone(),
    };
    composer.capability(complete(declare(offload_run, ADAPTER).options(|o| {
        o.admits = Some(sw_kernel_types::ArgumentsCheck(Arc::new(
            offload_artifacts::validate_offload_arguments,
        )));
        o.policy_facts = Some(sw_kernel_types::ArgumentsFacts(Arc::new(
            |arguments: &serde_json::Value| {
                let allow_payg = arguments
                    .get("allow_payg")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                std::collections::BTreeMap::from([(
                    "allow_payg".to_owned(),
                    serde_json::json!(allow_payg),
                )])
            },
        )));
        o.timeout = SignedDuration::from_mins(30);
        o.interruptible = true;
        o.composite = Some(Composite {
            plan: Arc::new(move |arguments, dispatched| {
                offload_plan::plan_offload_with_capture(arguments, dispatched, durable_capture)
            }),
            policy: WaitPolicy::AllSettled,
            cleanup: Some(Arc::new(offload_cleanup::cleanup_offload)),
        });
        o.compensation = Some(offload_comp);
    }))?);

    let offload_parent = name(OFFLOAD_RUN)?;
    let offload_capture = offload_capture::OffloadCaptureArtifacts {
        family: family.clone(),
    };
    composer.capability(complete(declare(offload_capture, ADAPTER).options(|o| {
        o.timeout = SignedDuration::from_mins(15);
        o.admits = Some(sw_kernel_types::ArgumentsCheck(Arc::new(
            offload_capture::validate_capture_arguments,
        )));
        o.child_of = Some(ChildOnly {
            parent: offload_parent.clone(),
            reason: reason::SW_REQUEST_PLACEMENT,
        });
    }))?);
    composer.capability(complete(
        declare(offload::OffloadCleanup, ADAPTER).options(|o| {
            o.timeout = SignedDuration::from_mins(10);
            // `child_of` proves only that the parent is some live offload: the arguments
            // check holds the machines to the placement's own ephemeral sandboxes.
            o.admits = Some(sw_kernel_types::ArgumentsCheck(Arc::new(
                offload_cleanup_admission::validate_cleanup_arguments,
            )));
            // The Decision's resource, so an ask names the placement and each machine.
            o.resource = Some(sw_kernel_types::ResourceAt::Derived(
                sw_kernel_types::DeriveLease(Arc::new(offload_cleanup_admission::cleanup_resource)),
            ));
            o.child_of = Some(ChildOnly {
                parent: offload_parent,
                reason: reason::SW_REQUEST_PLACEMENT,
            });
            o.composite = Some(Composite {
                plan: Arc::new(offload_cleanup::plan_offload_cleanup),
                policy: WaitPolicy::AllSettled,
                cleanup: None,
            });
        }),
    )?);

    artifact_verbs::register(composer, family.clone())?;
    composer.planner(Arc::new(plan::PlanRoute { family }));
    if settings.follow {
        composer.follow(StartRead {
            name: "providers".into(),
            capability: name(PROVIDERS_OBSERVE)?,
            arguments: json!({}),
        });
    }
    Ok(())
}

/// Follow-up generator dispatching an out-of-band `inventory.observe.v1` background child
/// whenever `active_sandboxes.used != known_running` on an instance.
pub(crate) fn quota_mismatch_follow_ups(output: &Map<String, Value>) -> Vec<ChildSpec> {
    let Some(mismatches) = output.get("quota_mismatches").and_then(Value::as_array) else {
        return Vec::new();
    };
    let Ok(capability) = CapabilityName::new(INVENTORY) else {
        return Vec::new();
    };
    let mut specs = Vec::new();
    let mut seen = BTreeSet::new();
    for item in mismatches {
        let Some(instance) = item.get("instance").and_then(Value::as_str) else {
            continue;
        };
        if !seen.insert(instance.to_owned()) {
            continue;
        }
        let used = item.get("used").and_then(Value::as_u64).unwrap_or(0);
        let known = item
            .get("known_running")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        specs.push(ChildSpec {
            key: IntentKey::new(format!(
                "quota-mismatch-inventory:{instance}:{used}:{known}"
            ))
            .ok(),
            capability: capability.clone(),
            arguments: json!({"instance": instance}),
            background: true,
            after: Vec::new(),
            authority: None,
        });
    }
    specs
}

/// Notification rule routing both `SW_UNTRACKED_CLOUD_RESOURCES` and
/// `SW_BILLING_UNMANAGEABLE` alerts from `providers.observe.v1` under one router pass.
pub fn provider_alerts_rule() -> Result<NotificationRule, InvalidCapability> {
    Ok(NotificationRule {
        id: PROVIDER_ALERTS_RULE_ID.into(),
        source: RuleSource::Capability(CapabilityName::new(PROVIDERS_OBSERVE)?),
        key: "compute:{instance}:{kind}".into(),
        rows: "/alert_states".into(),
        alert_when: Predicate(vec![
            Clause::Exists(Side::Previous),
            Clause::not(Side::Previous, "status", "alerting"),
            Clause::is_in(Side::Current, "status", &["alerting"]),
        ]),
        keep: vec![
            "reason".into(),
            "scope".into(),
            "used".into(),
            "known_running".into(),
            "delta".into(),
            "message".into(),
        ],
        show: vec!["reason".into(), "delta".into(), "known_running".into()],
        refetch: Some(Refetch {
            view: PROVIDERS_VIEW.into(),
            arguments: Map::new(),
        }),
        message: Some(Arc::new(|current| {
            current
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| "Provider quota or billing alert triggered.".into())
        })),
        retain: None,
    })
}
