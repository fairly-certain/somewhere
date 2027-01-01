//! The pools family (checkpoints-grants-pools.md, "Phase D3: pools"): a pool is a set of warm
//! machines that a delegated agent run borrows and gives back, each put back to its own clean
//! checkpoint, with every grant it was given revoked, before the next run borrows it.
//!
//! - **`pool.fill.v1`**, a composite serialized per pool in journal acceptance order at
//!   `pool.fill.read.v1`: its read awaits any earlier live fill for the same pool, then finds
//!   the members the pool lacks, one `machine.fork.v1` of the pool's source makes them, and each
//!   is stopped, sealed with `machine.checkpoint.v1` and started again, so each member has a
//!   clean checkpoint of its own to revert to.
//! - **`pool.borrow.v1`**, an idempotent write that holds the member's exclusive sub-Lease
//!   under the machine's owner, the environment owner Lease, for as long as it is in flight.
//!   It refuses a member that is not free and otherwise waits, lent, until the run returns it
//!   with `pool.return.v1`, or the run's delegation ends and the kernel fails what waits under
//!   the run. Either way the borrow settles and its Lease goes. Expiry alone returns nothing:
//!   each run of the borrow renews its Lease.
//! - **`pool.return.v1`**, an idempotent write that marks a borrow returned; its settlement
//!   wakes the borrow, which settles.
//! - **`pool.reset.v1`**, a composite that holds no Lease on the member: it revokes every
//!   grant of the member with `access.revoke.v1`, then reverts the member to its clean
//!   checkpoint with `machine.revert.v1` and starts it. A reset that fails leaves the member
//!   broken.
//! - **`pool.observe.v1`**, the daemon's recurring read that folds the pool View from the
//!   Operations and submits each reset due as its background child, keyed by the borrow it
//!   follows, so a repeated reading is a no-op (F155: the kernel has no way for one
//!   Operation's settlement to start another).
//!
//! The family dispatches the machines and access families' capabilities by name and reads
//! their Views through the daemon; it depends on neither (rule 5).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod borrow;
pub mod config;
mod failure;
mod fill;
mod observe;
mod output;
mod reset;
pub mod standing;

use std::collections::BTreeMap;
use std::sync::Arc;

use sw_compose::{
    FamilyDaemon as Daemon, FamilyDaemonSlot as DaemonSlot, FamilyRegistrar as Composer, StartRead,
};
use sw_kernel_types::{
    CapabilityName, Composite, FoldSpec, FollowUpDecl, InvalidCapability, LeaseDecl, Mode, Rate,
    Recurrence, RegistryError, SourceBudget, ViewDecl, WaitPolicy,
};
use sw_verb::{Invalid, Verb, complete, declare};

use crate::failure::PoolFailure;
use jiff::SignedDuration;
use serde_json::{Value, json};

pub use config::{MAX_SIZE, Pool, PoolError, Pools};
pub use failure::reason::{self, CLASSES, HINTS};
pub use standing::{Ledger, Member, MemberAt, Record, ResetDue};

/// The adapter every capability of the family runs on.
pub const ADAPTER: &str = "pools";

/// The capabilities, each named by its verb, and the View.
pub const OBSERVE: &str = observe::Observe::NAME;
pub const FILL: &str = fill::Compose::NAME;
pub const FILL_READ: &str = fill::Read::NAME;
pub const BORROW: &str = borrow::Borrow::NAME;
pub const RETURN: &str = borrow::Return::NAME;
pub const RESET: &str = reset::Compose::NAME;
pub const GRANTS: &str = reset::Grants::NAME;
pub const VIEW: &str = "pool";

/// The name the daemon follows the pool's read under: its key is `schedule-pool`.
pub const FOLLOW: &str = "pool";

/// The other families' capabilities a pool dispatches, by name.
pub(crate) const FORK: &str = sw_names::MACHINE_FORK_V1;
pub(crate) const STOP: &str = sw_names::MACHINE_STOP_V1;
pub(crate) const START: &str = sw_names::MACHINE_START_V1;
pub(crate) const CHECKPOINT: &str = sw_names::MACHINE_CHECKPOINT_V1;
pub(crate) const REVERT: &str = sw_names::MACHINE_REVERT_V1;
pub(crate) const REVOKE: &str = sw_names::ACCESS_REVOKE_V1;

/// What `forged` tells the family.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub pools: Pools,
    /// Whether the daemon follows the pool's read: only when a pool is configured.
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

pub(crate) fn name(text: &str) -> Result<CapabilityName, RegisterError> {
    Ok(CapabilityName::new(text)?)
}

/// What the family's handlers share: the pools, each instance's kind, and the daemon.
#[derive(Debug)]
pub(crate) struct Family {
    pub(crate) pools: Pools,
    /// Kind aliases for configured instances. A configured ID always takes precedence.
    pub(crate) kinds: BTreeMap<String, String>,
    pub(crate) slot: DaemonSlot,
}

impl Family {
    pub(crate) fn daemon(&self) -> Result<&Daemon, PoolFailure> {
        self.slot.get().ok_or(PoolFailure::DaemonNotOpen)
    }

    pub(crate) fn pool(&self, name: &str) -> Result<&Pool, PoolFailure> {
        self.pools
            .get(name)
            .ok_or_else(|| PoolFailure::UnknownPool {
                name: name.to_owned(),
                configured: self.pools.names(),
            })
    }

    /// Pool members and the machines View must agree, including for two
    /// configured instances of one kind. Standalone rigs may have no instances.
    fn qualified(&self, instance: &str, name: &str) -> String {
        if self.kinds.contains_key(instance) {
            format!("{instance}/{name}")
        } else {
            name.to_owned()
        }
    }

    /// The pool pins the instance for a new borrow. A qualifier that is
    /// itself a configured ID must never be treated as another ID's kind.
    fn member_name(&self, pool: &Pool, member: &str) -> String {
        match member.split_once('/') {
            None => self.qualified(&pool.instance, member),
            Some((prefix, name))
                if !self.kinds.contains_key(prefix)
                    && self
                        .kinds
                        .get(&pool.instance)
                        .is_some_and(|kind| kind == prefix) =>
            {
                self.qualified(&pool.instance, name)
            }
            Some(_) => member.to_owned(),
        }
    }

    fn borrow_scope(self: &Arc<Self>) -> sw_kernel_types::DeriveLease {
        let family = self.clone();
        sw_kernel_types::DeriveLease(Arc::new(move |args, machines| {
            let member = args.get("member")?.as_str()?;
            let pool = args
                .get("pool")
                .and_then(Value::as_str)
                .and_then(|name| family.pools.get(name));
            Some(match pool {
                Some(pool) if family.kinds.contains_key(&pool.instance) => {
                    family.member_name(pool, member)
                }
                _ => machines.machine(member),
            })
        }))
    }

    /// The pools' Operations as the daemon holds them now.
    pub(crate) async fn ledger(&self, daemon: &Daemon) -> Result<Ledger, PoolFailure> {
        let capabilities = [FILL, BORROW, RETURN, RESET]
            .into_iter()
            .filter_map(|c| CapabilityName::new(c).ok())
            .collect();
        let records = daemon
            .operations_of(capabilities)
            .await
            .map_err(|e| PoolFailure::Operations(e.to_string()))?;
        Ledger::replay(records.iter().map(Record::of), &self.kinds)
    }
}

/// The rows of the View `name`, or none when the composition serves no such View.
pub(crate) async fn rows_of(
    daemon: &Daemon,
    name: &str,
) -> Result<Option<Vec<Value>>, PoolFailure> {
    sw_compose::view_rows(daemon, name)
        .await
        .map_err(|e| PoolFailure::View {
            view: name.to_owned(),
            error: e.to_string(),
        })
}

/// One child of a composite of the family, keyed `key`.
pub(crate) fn child(
    key: &str,
    capability: &str,
    arguments: Value,
) -> Option<sw_kernel_types::ChildSpec> {
    Some(sw_kernel_types::ChildSpec {
        key: Some(sw_kernel_types::IntentKey::new(key).ok()?),
        capability: CapabilityName::new(capability).ok()?,
        arguments,
        background: false,
        after: Vec::new(),
        authority: None,
    })
}

/// The child under `key` once it succeeded.
pub(crate) fn succeeded<'a>(
    dispatched: &'a [sw_kernel_types::Dispatched],
    key: &str,
) -> Option<&'a sw_kernel_types::Dispatched> {
    dispatched.iter().find(|d| {
        d.key.as_str() == key && d.settled == Some(sw_kernel_types::TerminalKind::Succeeded)
    })
}

/// How long a read, a return or a composite's own effect may run.
const SHORT: SignedDuration = SignedDuration::from_mins(1);
/// How long a borrow's Lease lasts between the runs of its effect, each of which renews it.
/// The borrow runs again at least every [`borrow::LOOK_AGAIN`].
const BORROW_TTL: SignedDuration = SignedDuration::from_mins(30);

/// Registers the family's capabilities and the `pool` View.
pub fn register(composer: &mut Composer, settings: Settings) -> Result<(), RegisterError> {
    let kinds = composer
        .instances()
        .map(|i| (i.id.to_string(), i.kind.to_string()))
        .collect();
    let family = Arc::new(Family {
        pools: settings.pools,
        kinds,
        slot: composer.daemon(),
    });
    composer.adapter(ADAPTER);

    let triggers = vec![name(FILL)?, name(BORROW)?, name(RETURN)?, name(RESET)?];
    let observe = observe::Observe {
        family: family.clone(),
    };
    composer.capability(complete(declare(observe, ADAPTER).options(|o| {
        o.timeout = SHORT;
        o.recurring(Recurrence {
            interval: observe::INTERVAL,
            jitter: SignedDuration::from_secs(3),
            while_failing: None,
            source: Arc::new(|_| Ok(ADAPTER.to_owned())),
            budget: SourceBudget {
                capacity: 20,
                refill: Rate {
                    tokens_per_hour: 1200.0,
                },
            },
        });
        o.triggered_by = triggers;
        o.follow_up = Some(FollowUpDecl(Arc::new(observe::resets)));
        o.publishes = vec![VIEW.into(), "operation".into()];
    }))?);

    let read = fill::Read {
        family: family.clone(),
    };
    composer.capability(complete(
        declare(read, ADAPTER).options(|o| o.timeout = SHORT),
    )?);

    composer.capability(complete(declare(fill::Compose, ADAPTER).options(|o| {
        o.timeout = SHORT;
        o.resource = Some("/pool".into());
        o.composite = Some(Composite {
            plan: Arc::new(fill::plan),
            policy: WaitPolicy::FailFast,
            cleanup: None,
        });
    }))?);

    let borrow = borrow::Borrow {
        family: family.clone(),
    };
    composer.capability(complete(declare(borrow, ADAPTER).options(|o| {
        o.timeout = SHORT;
        let scope = family.borrow_scope();
        o.resource = Some(sw_kernel_types::ResourceAt::Derived(scope.clone()));
        // Claim the same instance the Decision authorised, even before inventory refreshes.
        o.leases = vec![
            LeaseDecl::on(
                sw_kernel_types::ResourceKind::Resource,
                Mode::ExclusiveWrite,
                sw_kernel_types::LeaseOn::Derived(scope),
                BORROW_TTL,
            )
            .owned(),
        ];
        o.interruptible = true;
    }))?);

    let ret = borrow::Return {
        family: family.clone(),
    };
    composer.capability(complete(declare(ret, ADAPTER).options(|o| {
        o.timeout = SHORT;
        o.resource = Some("/borrow".into());
    }))?);

    let grants = reset::Grants {
        family: family.clone(),
    };
    composer.capability(complete(
        declare(grants, ADAPTER).options(|o| o.timeout = SHORT),
    )?);

    composer.capability(complete(declare(reset::Compose, ADAPTER).options(|o| {
        o.timeout = SHORT;
        o.resource = Some("/member".into());
        o.composite = Some(Composite {
            plan: Arc::new(reset::plan),
            policy: WaitPolicy::FailFast,
            cleanup: None,
        });
    }))?);

    composer.fold(ViewDecl {
        fold: FoldSpec {
            view: VIEW.into(),
            key: "/key".into(),
            // Each read folds every pool and member whole from the Operations.
            replace: true,
            stale_seconds: Some(180),
            unavailable_seconds: Some(600),
        },
        capability: name(OBSERVE)?,
        rows: "/rows".into(),
        updates: Vec::new(),
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    });
    if settings.follow {
        composer.follow(StartRead {
            name: FOLLOW.into(),
            capability: name(OBSERVE)?,
            arguments: json!({}),
        });
    }
    Ok(())
}
