//! The accounts family (rust-r2.md, "forge-family-accounts"; commit 12): the external
//! accounts Forge uses, the temporary AWS session it copies into ticket machines, and the
//! two logins a person finishes outside Forge. Its adapters live here, as the design puts
//! them: the login Keychain through `security` on macOS and 1Password through `op`
//! ([`store`]), the AWS profile through the configured source and STS ([`aws`]), and HTTPS
//! to GitLab, Jenkins and Tailscale ([`web`]). Every command runs through the process
//! runner `forged` hands the family, and every secret travels on standard input only.
//!
//! - **`accounts.observe.v1`**, a repeatable read of every account into the `accounts`
//!   View, keyed by `id`, in the contract's `Account` shape.
//! - **`accounts.set.v1`**, an idempotent write that stores an account's values, asking for
//!   its secret as a one-time code ([`set`]), and updates its row in the View.
//! - **`aws.session.observe.v1`**, a repeatable read of the session into the `aws` View,
//!   keyed by `profile`, in the contract's `AWSSession` shape.
//! - **`aws.login.v1`** and **`gcloud.login.v1`**, interaction requests that name their
//!   account and purpose before anything is asked ([`login`]); each updates its row once
//!   its check sees the person signed in.
//! - **`aws.sync.v1`**, an idempotent write that copies the verified session into running
//!   ticket machines ([`sync`]).
//!
//! The two reads recur (commit 11's schedules): the daemon follows one Operation of each as
//! itself, accounts every two minutes and the session every five, each on its own source's
//! budget, and reads again early when a set, login or sync settles.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod accounts;
pub mod aws;
mod failure;
mod login;
mod observe;
mod output;
pub mod secrets;
mod set;
mod sigv4;
pub mod store;
pub mod sync;
pub mod values;
pub mod web;

use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::json;
use sw_compose::{FamilyRegistrar as Composer, StartRead};
use sw_kernel_types::{
    CapabilityName, FoldSpec, InvalidCapability, LeaseDecl, Mode, Rate, Recurrence, RegistryError,
    ResourceKind, SourceBudget, ViewDecl, ViewUpdate,
};
use sw_verb::{Invalid, Verb, complete, declare};

pub use accounts::{AccountState, Reach, Service};
pub use aws::{AwsSource, SessionState};
pub use failure::reason::{self, HINTS};
pub use login::{LOGIN_CHECK, LOGIN_EXPIRY, LoginAt, LoginStep};
pub use secrets::SecretsStatus;
pub use store::StoreChoice;

/// The adapter every capability of the family runs on: the key of their bulkhead and the
/// source their reads name.
pub const ADAPTER: &str = "accounts";

/// The capabilities, each named by its verb, and the Views.
pub const OBSERVE: &str = observe::ObserveAccounts::NAME;
pub const SET: &str = set::AccountsSet::NAME;
pub const SESSION: &str = observe::ObserveSession::NAME;
pub const AWS_LOGIN: &str = login::AwsLogin::NAME;
pub const AWS_SYNC: &str = sync::AwsSync::NAME;
pub const GCLOUD_LOGIN: &str = login::GcloudLogin::NAME;
pub const SECRETS_CHECK: &str = secrets::SecretsCheck::NAME;
pub const SECRETS_SYNC: &str = secrets::SecretsSync::NAME;
pub const ACCOUNTS_VIEW: &str = "accounts";
pub const AWS_VIEW: &str = "aws";

/// What the family's handlers share: what the checks reach.
#[derive(Debug)]
pub struct Family {
    pub reach: Reach,
}

/// What `forged` tells the family beside its adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// Whether the daemon follows the recurring check of every account. The harness leaves
    /// it off, so a gate never asks a real service.
    pub observe_accounts_at_start: bool,
    /// Whether the daemon follows the recurring read of the AWS session. The harness follows
    /// it only when its configuration names a profile, so a world with none has an `aws`
    /// View never read, as Go's evaluation world had.
    pub follow_aws_session: bool,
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

/// The reads' schedules and freshness, the Go daemon's hypotheses: accounts every 120 s with
/// up to 10 s of jitter on a budget of 4 reads refilled at 60 an hour, the session every
/// 300 s with up to 15 s on 4 refilled at 24 an hour, each twice its schedule's rate. Each
/// View is stale after two missed reads and unavailable after six.
fn every(interval: i64, jitter: i64, refill: f64, source: &'static str) -> Recurrence {
    Recurrence {
        interval: SignedDuration::from_secs(interval),
        jitter: SignedDuration::from_secs(jitter),
        while_failing: None,
        source: Arc::new(move |_| Ok(source.to_owned())),
        budget: SourceBudget {
            capacity: 4,
            refill: Rate {
                tokens_per_hour: refill,
            },
        },
    }
}

/// How long one run of each handler may take.
const OBSERVE_TIMEOUT: SignedDuration = SignedDuration::from_mins(3);
const SESSION_TIMEOUT: SignedDuration = SignedDuration::from_mins(1);
const SET_TIMEOUT: SignedDuration = SignedDuration::from_mins(2);

/// Registers the family's capabilities, its two Views and the recurring reads the daemon
/// follows as itself.
pub fn register(
    composer: &mut Composer,
    settings: Settings,
    family: Family,
) -> Result<(), RegisterError> {
    let family = Arc::new(family);
    composer.adapter(ADAPTER);

    let observe = observe::ObserveAccounts {
        family: family.clone(),
    };
    let triggers = vec![name(SET)?, name(GCLOUD_LOGIN)?];
    composer.capability(complete(declare(observe, ADAPTER).options(|o| {
        o.timeout = OBSERVE_TIMEOUT;
        o.recurring(every(120, 10, 60.0, ADAPTER));
        o.triggered_by = triggers;
        o.publishes = vec![ACCOUNTS_VIEW.into(), "operation".into()];
    }))?);

    let session = observe::ObserveSession {
        family: family.clone(),
    };
    let triggers = vec![name(AWS_LOGIN)?, name(AWS_SYNC)?];
    composer.capability(complete(declare(session, ADAPTER).options(|o| {
        o.timeout = SESSION_TIMEOUT;
        o.recurring(every(300, 15, 24.0, "aws"));
        o.triggered_by = triggers;
        o.publishes = vec![AWS_VIEW.into(), "operation".into()];
    }))?);

    // A change to one account holds that account's workflow, so a second change while the
    // first waits for its secret is refused, naming the first.
    let set = set::AccountsSet {
        family: family.clone(),
    };
    composer.capability(complete(declare(set, ADAPTER).options(|o| {
        o.timeout = SET_TIMEOUT;
        o.leases = vec![LeaseDecl::member(
            ResourceKind::Workflow,
            Mode::Owner,
            "/account",
            set::SECRET_EXPIRY + SET_TIMEOUT,
        )];
        o.resource = Some("/account".into());
        o.publishes = vec![ACCOUNTS_VIEW.into(), "operation".into()];
        o.admits = Some(sw_kernel_types::ArgumentsCheck(Arc::new(
            set::admit_set_arguments,
        )));
        o.redact_journal = Some(sw_kernel_types::ArgumentsRedact(Arc::new(
            set::redact_set_journal_arguments,
        )));
    }))?);

    let aws_login = login::AwsLogin {
        family: family.clone(),
    };
    composer.capability(complete(declare(aws_login, ADAPTER).options(|o| {
        o.timeout = SESSION_TIMEOUT;
        o.publishes = vec![AWS_VIEW.into(), "operation".into()];
    }))?);

    let gcloud_login = login::GcloudLogin {
        family: family.clone(),
    };
    composer.capability(complete(declare(gcloud_login, ADAPTER).options(|o| {
        o.timeout = SESSION_TIMEOUT;
        o.publishes = vec![ACCOUNTS_VIEW.into(), "operation".into()];
    }))?);

    let instances: Vec<sync::SyncInstance> = composer
        .instances()
        .filter_map(|instance| {
            Some(sync::SyncInstance {
                id: instance.id.clone(),
                inventory: instance.inventory.clone()?,
                executor: instance.executor.clone()?,
            })
        })
        .collect();
    let aws_sync = sync::AwsSync {
        family: family.clone(),
        instances,
    };
    composer.capability(complete(declare(aws_sync, ADAPTER).options(|o| {
        o.timeout = sync::SYNC_TIMEOUT;
        o.resource = Some("/machine".into());
    }))?);

    let secrets_check = secrets::SecretsCheck {
        family: family.clone(),
    };
    composer.capability(complete(declare(secrets_check, ADAPTER).options(|o| {
        o.timeout = SESSION_TIMEOUT;
    }))?);

    let secrets_sync = secrets::SecretsSync { family };
    composer.capability(complete(declare(secrets_sync, ADAPTER).options(|o| {
        o.timeout = SESSION_TIMEOUT;
    }))?);

    composer.fold(ViewDecl {
        fold: FoldSpec {
            view: ACCOUNTS_VIEW.into(),
            key: "/id".into(),
            replace: true,
            stale_seconds: Some(300),
            unavailable_seconds: Some(720),
        },
        capability: name(OBSERVE)?,
        rows: "/accounts".into(),
        updates: vec![
            ViewUpdate {
                capability: name(SET)?,
                rows: login::UPDATE_ROWS.into(),
                whole: false,
            },
            ViewUpdate {
                capability: name(GCLOUD_LOGIN)?,
                rows: login::UPDATE_ROWS.into(),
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
    composer.fold(ViewDecl {
        fold: FoldSpec {
            view: AWS_VIEW.into(),
            key: "/profile".into(),
            replace: true,
            stale_seconds: Some(750),
            unavailable_seconds: Some(1800),
        },
        capability: name(SESSION)?,
        rows: "/sessions".into(),
        updates: vec![ViewUpdate {
            capability: name(AWS_LOGIN)?,
            rows: login::UPDATE_ROWS.into(),
            whole: false,
        }],
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    });
    if settings.observe_accounts_at_start {
        composer.follow(StartRead {
            name: "accounts".into(),
            capability: name(OBSERVE)?,
            arguments: json!({}),
        });
    }
    if settings.follow_aws_session {
        composer.follow(StartRead {
            name: "aws-session".into(),
            capability: name(SESSION)?,
            arguments: json!({}),
        });
    }
    Ok(())
}
