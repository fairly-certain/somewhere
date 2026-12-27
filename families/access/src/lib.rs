//! The access family (checkpoints-grants-pools.md, "Phase D2: brokered access"): a grant lets a
//! machine use a service with the person's authority while the secret stays on the host.
//!
//! - **`access.grant.v1`**, an idempotent write keyed by principal and destination: the
//!   Decision on a transfer to a machine, with the resource `access:<principal>/<destination>`,
//!   so asks, saved approvals and delegation ceilings apply with no new rule. It binds the grant
//!   to the machine's channel as it is now.
//! - **`access.revoke.v1`**, an idempotent write that ends a grant. The next request is
//!   refused: `forged` drops the grant from memory as the revoke runs.
//! - **`access.observe.v1`**, a recurring read that folds the counts `forged` keeps in
//!   memory into the `access` View: requests, refusals by reason, bytes and last use of each
//!   grant, and each principal's last 20 refusals. Counts since the last read are lost if
//!   `forged` dies.
//!
//! [`Access`] answers the broker for each request, from memory ([`Access::decide`]).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod access;
mod access_types;
pub mod context;
pub mod destination;
mod destination_base;
mod failure;
mod grant;
mod output;
pub mod principal;

use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compose::{FamilyRegistrar as Composer, StartRead};
use sw_kernel_types::{
    CapabilityName, DeriveLease, FoldSpec, InvalidCapability, LeaseDecl, LeaseOn, Mode, Rate,
    Recurrence, RegistryError, ResourceAt, ResourceKind, SourceBudget, ViewDecl, ViewUpdate,
};
use sw_verb::{Invalid, Options, Verb, complete, declare};

pub use access::{Access, Answer, Ask, GrantRow, REFUSALS_KEPT};
pub use context::ContextPolicy;
pub use destination::{Credential, Destination, Destinations};
pub use failure::reason::{self, CLASSES, HINTS, SW_CONTEXT_BOUNDARY_VIOLATION};
pub use principal::Principal;

/// The adapter every capability of the family runs on.
pub const ADAPTER: &str = "access";

/// The capabilities, each named by its verb, and the View.
pub const GRANT: &str = grant::Grant::NAME;
pub const REVOKE: &str = grant::Revoke::NAME;
pub const OBSERVE: &str = grant::Observe::NAME;
pub const VIEW: &str = "access";

/// What `forged` tells the family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// Whether the daemon follows the recurring read of the counts: only when it brokers.
    pub follow: bool,
}

/// Why the family could not register.
#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    #[error(transparent)]
    Capability(#[from] InvalidCapability),
    #[error(transparent)]
    Schema(#[from] RegistryError),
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

/// How long one grant or revoke may run: a grant reads its destination's secret once.
const WRITE_TIMEOUT: SignedDuration = SignedDuration::from_mins(2);

/// The resource a grant's Decision is asked about, and its writer Lease is held on:
/// `access:machine:<machine>/<destination>`, the machine named as the machines View names it,
/// or `access:bundle:<bundle>@<digest>/<destination>` for a bundle's process (K3).
fn grant_resource(
    arguments: &Value,
    machines: &dyn sw_kernel_types::MachineNames,
) -> Option<String> {
    let destination = arguments.get("destination").and_then(Value::as_str)?;
    if let Some(principal) = arguments.get("principal").and_then(Value::as_str) {
        return Some(format!("access:{principal}/{destination}"));
    }
    let machine = arguments.get("machine").and_then(Value::as_str)?;
    Some(format!(
        "access:machine:{}/{destination}",
        machines.machine(machine)
    ))
}

fn derived() -> DeriveLease {
    DeriveLease(Arc::new(grant_resource))
}

/// What a grant and a revoke declare beside their verb.
fn write(o: &mut Options) {
    o.timeout = WRITE_TIMEOUT;
    o.resource = Some(ResourceAt::Derived(derived()));
    // One grant or revoke of a principal's destination per Context at a time, the second waiting.
    o.leases = vec![
        LeaseDecl::on(
            ResourceKind::Workflow,
            Mode::ExclusiveWrite,
            LeaseOn::Derived(derived()),
            WRITE_TIMEOUT,
        )
        .naming("access:<principal>/<destination>")
        .waiting()
        .context_scoped(),
    ];
    o.publishes = vec![VIEW.into(), "operation".into()];
}

/// Registers the family's capabilities and the `access` View over `access`.
pub fn register(
    composer: &mut Composer,
    settings: Settings,
    access: Arc<Access>,
) -> Result<(), RegisterError> {
    composer.adapter(ADAPTER);
    let grant = grant::Grant {
        access: access.clone(),
    };
    composer.capability(complete(declare(grant, ADAPTER).options(write))?);
    let revoke = grant::Revoke {
        access: access.clone(),
    };
    composer.capability(complete(declare(revoke, ADAPTER).options(write))?);
    let triggers = vec![name(GRANT)?, name(REVOKE)?];
    let observe = grant::Observe { access };
    composer.capability(complete(declare(observe, ADAPTER).options(|o| {
        o.recurring(Recurrence {
            interval: SignedDuration::from_secs(60),
            jitter: SignedDuration::from_secs(5),
            while_failing: None,
            source: Arc::new(|_| Ok(ADAPTER.to_owned())),
            budget: SourceBudget {
                capacity: 4,
                refill: Rate {
                    tokens_per_hour: 120.0,
                },
            },
        });
        o.timeout = SignedDuration::from_secs(30);
        o.triggered_by = triggers;
        o.publishes = vec![VIEW.into(), "operation".into()];
    }))?);
    composer.fold(ViewDecl {
        fold: FoldSpec {
            view: VIEW.into(),
            key: "/key".into(),
            // A grant's row stays when it is revoked, saying so; no read removes one.
            replace: false,
            stale_seconds: Some(180),
            unavailable_seconds: Some(600),
        },
        capability: name(OBSERVE)?,
        rows: "/rows".into(),
        updates: vec![
            ViewUpdate::rows(name(GRANT)?, "/grants"),
            ViewUpdate::rows(name(REVOKE)?, "/grants"),
        ],
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    });
    if settings.follow {
        composer.follow(StartRead {
            name: "access".into(),
            capability: name(OBSERVE)?,
            arguments: json!({}),
        });
    }
    Ok(())
}
