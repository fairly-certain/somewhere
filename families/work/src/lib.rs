//! The work family (docs/proposals/forge/core-platform/facts-and-offers.md, F3 and F6):
//!
//! Exposes `work.plan.v1`, `work.start.v1`, `work.continue.v1`, `work.finish.v1`, the `plans`
//! View, and the `workspaces` View over the pure bounded planner in `forge-conditions`.
//! By design and Rule 14, this crate names no compute, network, code-host, ticket or registry kind.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod front_door;
pub mod lifecycle;
pub mod plan_apply;
mod verbs;

use std::fmt;
use std::sync::Arc;

use jiff::SignedDuration;
use sw_bundle::code_role::DynCodeHost;
use sw_bundle::ticket_role::DynTicketSource;
use sw_claims::ClaimTypeRegistry;
use sw_compose::{FamilyDaemonSlot, FamilyRegistrar as Composer};
use sw_conditions::{
    AccessChecker, AccessDecision, CONDITIONS_VIEW, ConditionRow, Offer, register_condition_types,
};
use sw_kernel_types::{
    CapabilityName, FoldSpec, InvalidCapability, RegistryError, ViewDecl, ViewRequest, ViewUpdate,
};
use sw_verb::{Invalid, Verb, complete, declare};

pub use lifecycle::{
    DEFAULT_RECIPE_NAME, DeliverOutcome, MAX_REPLANS, NoopWorkspaceHooks, RecipeCatalog,
    StaticRecipeCatalog, UncommittedReport, WorkRecord, WorkStore, WorkspaceHooks,
    builtin_default_recipe, deliver_change_link, focuses_claim_value, implements_claim_value,
};
pub use verbs::reason::{self, CLASSES, HINTS};

/// The adapter name every work capability registers under.
pub const ADAPTER: &str = "work";

/// Capability names owned by the work family.
pub const PLAN: &str = verbs::Plan::NAME;
pub const PLAN_APPLY: &str = plan_apply::PLAN_APPLY;
pub const WORK_CLEANUP: &str = plan_apply::WORK_CLEANUP;
pub const WORK_CLEANUP_VERIFY: &str = plan_apply::WORK_CLEANUP_VERIFY;
pub const PROJECT_APPROVE: &str = plan_apply::PROJECT_APPROVE;
pub const START: &str = front_door::Start::NAME;
pub const CONTINUE: &str = front_door::Continue::NAME;
pub const FINISH: &str = front_door::Finish::NAME;

/// View names owned by the work family.
pub const PLANS_VIEW: &str = "plans";
pub const WORKSPACES_VIEW: &str = "workspaces";

/// Supplies the currently configured [`Offer`]s from all registered roles to the planner.
pub trait OfferSource: Send + Sync + fmt::Debug {
    fn offers(&self) -> Vec<Offer>;
}

/// Static list of offers for tests and static compositions.
#[derive(Debug, Clone, Default)]
pub struct StaticOffers(pub Vec<Offer>);

impl OfferSource for StaticOffers {
    fn offers(&self) -> Vec<Offer> {
        self.0.clone()
    }
}

/// Thread-safe policy checker consulted by the work planner on `access.v1` prerequisites.
pub trait WorkAccessChecker: AccessChecker + Send + Sync + fmt::Debug {}

impl<T: AccessChecker + Send + Sync + fmt::Debug> WorkAccessChecker for T {}

/// Default access checker that allows access without raising an ask.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllAccess;

impl AccessChecker for AllowAllAccess {
    fn check(&self, _principal: &str, _destination: &str, _scope: &str) -> AccessDecision {
        AccessDecision::Allow { decision_id: None }
    }
}

/// Context-aware resolver for bundle-backed [`DynCodeHost`] adapters so `work.start.v1`
/// selects the active code-host bundle session for the invoking [`sw_kernel_types::ContextId`].
pub trait ContextCodeHost: Send + Sync + std::fmt::Debug {
    fn for_context(&self, context: &sw_kernel_types::ContextId) -> Option<Arc<dyn DynCodeHost>>;
}

/// Configuration for registering the work family.
#[derive(Debug, Clone)]
pub struct Settings {
    pub offers: Arc<dyn OfferSource>,
    pub access: Arc<dyn WorkAccessChecker>,
    pub recipes: Arc<dyn RecipeCatalog>,
    pub hooks: Arc<dyn WorkspaceHooks>,
    pub tickets: Option<Arc<dyn DynTicketSource>>,
    pub code: Option<Arc<dyn DynCodeHost>>,
    pub code_for_context: Option<Arc<dyn ContextCodeHost>>,
    pub claim_types: Option<ClaimTypeRegistry>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            offers: Arc::new(StaticOffers::default()),
            access: Arc::new(AllowAllAccess),
            recipes: Arc::new(StaticRecipeCatalog::default()),
            hooks: Arc::new(NoopWorkspaceHooks),
            tickets: None,
            code: None,
            code_for_context: None,
            claim_types: None,
        }
    }
}

/// Why the work family could not register.
#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    #[error(transparent)]
    Capability(#[from] InvalidCapability),
    #[error(transparent)]
    Schema(#[from] RegistryError),
    #[error(transparent)]
    Claims(#[from] sw_claims::ClaimError),
}

impl From<Invalid> for RegisterError {
    fn from(invalid: Invalid) -> Self {
        match invalid {
            Invalid::Name(e) => Self::Capability(e),
            Invalid::Registry(e) => Self::Schema(e),
        }
    }
}

/// Reads current checked condition rows from the daemon's `conditions` View.
pub(crate) async fn read_condition_rows(daemon: &FamilyDaemonSlot) -> Vec<ConditionRow> {
    let Some(handle) = daemon.get() else {
        return Vec::new();
    };
    let Ok(page) = handle
        .view(ViewRequest {
            view: CONDITIONS_VIEW.into(),
            ..ViewRequest::default()
        })
        .await
    else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for entry in page.rows {
        let payload = entry.get("current").cloned().unwrap_or(entry);
        if let Ok(row) = serde_json::from_value::<ConditionRow>(payload) {
            rows.push(row);
        }
    }
    rows
}

/// Rehydrates a durable [`WorkRecord`] for `ticket_key` from the kernel `workspaces` View.
pub(crate) async fn read_workspace_record(
    daemon: &FamilyDaemonSlot,
    ticket_key: &str,
) -> Option<WorkRecord> {
    let handle = daemon.get()?;
    let mut offset = 0usize;
    loop {
        let page = handle
            .view(ViewRequest {
                view: WORKSPACES_VIEW.into(),
                offset,
                ..ViewRequest::default()
            })
            .await
            .ok()?;
        let count = page.rows.len();
        for entry in page.rows {
            let payload = entry.get("current").cloned().unwrap_or(entry);
            if let Ok(record) = serde_json::from_value::<WorkRecord>(payload)
                && record.ticket.eq_ignore_ascii_case(ticket_key)
            {
                return Some(record);
            }
        }
        if let Some(next) = page.omissions.continuation
            && next.offset > offset
            && count > 0
        {
            offset = next.offset;
        } else {
            return None;
        }
    }
}

/// Registers `work.plan.v1`, `work.start.v1`, `work.continue.v1`, `work.finish.v1`,
/// the `plans` View, and the `workspaces` View.
pub fn register(composer: &mut Composer, settings: &Settings) -> Result<(), RegisterError> {
    register_with_store(composer, settings, Arc::new(WorkStore::default()))
}

/// Registers the work family with a caller-provided [`WorkStore`] (e.g. file-backed).
pub fn register_with_store(
    composer: &mut Composer,
    settings: &Settings,
    store: Arc<WorkStore>,
) -> Result<(), RegisterError> {
    if let Some(reg) = &settings.claim_types {
        register_condition_types(reg)?;
    }
    composer.adapter(ADAPTER);
    plan_apply::register(composer)?;
    let daemon = composer.daemon();

    let plan_verb = verbs::Plan {
        daemon: daemon.clone(),
        offers: settings.offers.clone(),
        access: settings.access.clone(),
    };
    composer.capability(complete(declare(plan_verb, ADAPTER).options(|o| {
        o.timeout = SignedDuration::from_secs(15);
        o.publishes = vec![PLANS_VIEW.into(), "operation".into()];
    }))?);
    composer.fold(ViewDecl {
        fold: FoldSpec {
            view: PLANS_VIEW.into(),
            key: "/subject".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        capability: CapabilityName::new(PLAN)?,
        rows: "/plans".into(),
        updates: Vec::new(),
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    });

    let ctx = front_door::FrontDoor {
        daemon,
        offers: settings.offers.clone(),
        access: settings.access.clone(),
        recipes: settings.recipes.clone(),
        hooks: settings.hooks.clone(),
        tickets: settings.tickets.clone(),
        code: settings.code.clone(),
        code_for_context: settings.code_for_context.clone(),
        store,
    };
    composer.capability(complete(
        declare(front_door::Start { ctx: ctx.clone() }, ADAPTER).options(|o| {
            o.timeout = SignedDuration::from_mins(5);
            o.publishes = vec![WORKSPACES_VIEW.into(), "operation".into()];
        }),
    )?);
    composer.capability(complete(
        declare(front_door::Continue { ctx: ctx.clone() }, ADAPTER).options(|o| {
            o.timeout = SignedDuration::from_mins(5);
            o.publishes = vec![WORKSPACES_VIEW.into(), "operation".into()];
        }),
    )?);
    composer.capability(complete(
        declare(front_door::Finish { ctx }, ADAPTER).options(|o| {
            o.timeout = SignedDuration::from_mins(2);
            o.publishes = vec![WORKSPACES_VIEW.into(), "operation".into()];
        }),
    )?);
    composer.fold(ViewDecl {
        fold: FoldSpec {
            view: WORKSPACES_VIEW.into(),
            key: "/ticket".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        capability: CapabilityName::new(START)?,
        rows: "/workspaces".into(),
        updates: vec![
            ViewUpdate {
                capability: CapabilityName::new(CONTINUE)?,
                rows: "/workspaces".into(),
                whole: false,
            },
            ViewUpdate {
                capability: CapabilityName::new(FINISH)?,
                rows: "/workspaces".into(),
                whole: false,
            },
        ],
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    });
    Ok(())
}
