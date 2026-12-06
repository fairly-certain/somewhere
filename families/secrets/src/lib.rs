//! The secrets family: first-class pluggable password-manager providers, named non-secret
//! bindings, kernel-gated secret verification, and redacted host command execution.
//!
//! - **`secrets.providers.observe.v1`** -> `secrets_providers` View (`id`, `kind`, `state`,
//!   capabilities, remediation).
//! - **`secrets.bindings.observe.v1`** -> `secrets_bindings` View (named non-secret pointers,
//!   never raw secret material).
//! - **`secrets.bind.v1`** & **`secrets.unbind.v1`** -> durable metadata edits on
//!   `secret:<context>/<name>`.
//! - **`secrets.test.v1`** -> resolves a binding inside `swd` to verify reachability without
//!   returning secret bytes.
//! - **`secrets.run.v1`** -> executes a host command with bindings injected into child
//!   environment variables only, scrubbing resolved secrets from stdout/stderr.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod failure;
pub mod provider;
mod providers;
pub mod resolver;
mod verbs_manage;
mod verbs_observe;
mod verbs_providers;
pub mod verbs_store;

use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::Value;
use sw_compose::FamilyRegistrar as Composer;
use sw_kernel_types::{
    CapabilityName, DeriveLease, FoldSpec, InvalidCapability, LeaseDecl, LeaseOn, Mode,
    RegistryError, ResourceAt, ResourceKind, ViewDecl, ViewUpdate,
};
use sw_verb::{Invalid, Verb, complete, declare};

pub use failure::{SecretError, reason};
pub use provider::{
    ProviderCaps, ProviderHealth, ProviderState, SecretItemMeta, SecretProvider, open_provider,
};
pub use resolver::{
    BindingRow, SecretCommandOutput, SecretCommandRunner, SecretsConfigStore, SecretsRegistry,
};
pub use verbs_manage::{BindOut, RunSecretOut, TestSecretOut, UnbindOut};
pub use verbs_observe::{ObserveBindingsOut, ObserveProvidersOut};
pub use verbs_providers::{ProviderDeleteOut, ProviderItemsOut, ProviderUpsertOut};
pub use verbs_store::{StoreSecretOut, parse_tailscale_oauth_paste};

/// Adapter and bulkhead name for the secrets family.
pub const ADAPTER: &str = "secrets";

/// Capability names and Views registered by `sw-family-secrets`.
pub const PROVIDERS_OBSERVE: &str = verbs_observe::ObserveProviders::NAME;
pub const PROVIDER_UPSERT: &str = verbs_providers::UpsertProvider::NAME;
pub const PROVIDER_DELETE: &str = verbs_providers::DeleteProvider::NAME;
pub const PROVIDER_ITEMS: &str = verbs_providers::ListProviderItems::NAME;
pub const BINDINGS_OBSERVE: &str = verbs_observe::ObserveBindings::NAME;
pub const BIND: &str = verbs_manage::BindSecret::NAME;
pub const STORE: &str = verbs_store::StoreSecret::NAME;
pub const UNBIND: &str = verbs_manage::UnbindSecret::NAME;
pub const TEST: &str = verbs_manage::TestSecret::NAME;
pub const RUN: &str = verbs_manage::RunWithSecrets::NAME;
pub const PROVIDERS_VIEW: &str = "secrets_providers";
pub const BINDINGS_VIEW: &str = "secrets_bindings";

const OBSERVE_TIMEOUT: SignedDuration = SignedDuration::from_secs(60);
const MANAGE_TIMEOUT: SignedDuration = SignedDuration::from_secs(30);
const RUN_TIMEOUT: SignedDuration = SignedDuration::from_mins(10);

/// Dependencies shared across all secrets verbs.
#[derive(Debug)]
pub struct Family {
    pub registry: Arc<SecretsRegistry>,
    pub config_store: Arc<dyn SecretsConfigStore>,
    pub command_runner: Arc<dyn SecretCommandRunner>,
}

/// The Context a verb acts in: the trimmed explicit argument, else the Operation's own.
/// `None` is the default (host) scope.
pub(crate) fn effective_context<'a>(
    explicit: Option<&'a str>,
    ambient: &'a str,
) -> Option<&'a str> {
    let ctx = explicit
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .unwrap_or(ambient);
    (!ctx.is_empty() && ctx != "default").then_some(ctx)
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

fn cap_name(text: &str) -> Result<CapabilityName, RegisterError> {
    Ok(CapabilityName::new(text)?)
}

/// Derives kernel resource `secret:<context>/<binding>` for Decisions, saved approvals,
/// and delegation ceilings.
fn named_secret_resource(
    arguments: &Value,
    _machines: &dyn sw_kernel_types::MachineNames,
) -> Option<String> {
    let name = arguments
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let ctx = arguments
        .get("context")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    Some(format!("secret:{ctx}/{name}"))
}

/// Derives kernel resource `secret-provider:<context>/<id>` for provider mutations.
fn provider_secret_resource(
    arguments: &Value,
    _machines: &dyn sw_kernel_types::MachineNames,
) -> Option<String> {
    let id = arguments
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let ctx = arguments
        .get("context")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    Some(format!("secret-provider:{ctx}/{id}"))
}

/// Derives kernel resource `secret:<context>/<bindings>` for `secrets.run.v1`.
fn run_secret_resource(
    arguments: &Value,
    _machines: &dyn sw_kernel_types::MachineNames,
) -> Option<String> {
    let obj = arguments.get("secrets")?.as_object()?;
    let mut bindings: Vec<&str> = obj
        .values()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if bindings.is_empty() {
        return None;
    }
    bindings.sort_unstable();
    bindings.dedup();
    let ctx = arguments
        .get("context")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    Some(format!("secret:{ctx}/{}", bindings.join("+")))
}

/// Registers all `sw-family-secrets` capabilities and Views into `composer`.
pub fn register(composer: &mut Composer, family: Family) -> Result<(), RegisterError> {
    let family = Arc::new(family);
    composer.adapter(ADAPTER);

    let observe_providers = verbs_observe::ObserveProviders {
        family: family.clone(),
    };
    composer.capability(complete(declare(observe_providers, ADAPTER).options(
        |o| {
            o.timeout = OBSERVE_TIMEOUT;
            o.publishes = vec![PROVIDERS_VIEW.into(), "operation".into()];
        },
    ))?);

    let upsert_provider = verbs_providers::UpsertProvider {
        family: family.clone(),
    };
    composer.capability(complete(declare(upsert_provider, ADAPTER).options(|o| {
        o.timeout = MANAGE_TIMEOUT;
        o.resource = Some(ResourceAt::Derived(DeriveLease(Arc::new(
            provider_secret_resource,
        ))));
        o.leases = vec![
            LeaseDecl::on(
                ResourceKind::Workflow,
                Mode::ExclusiveWrite,
                LeaseOn::Derived(DeriveLease(Arc::new(provider_secret_resource))),
                MANAGE_TIMEOUT,
            )
            .naming("secret-provider:<context>/<id>")
            .waiting()
            .context_scoped(),
        ];
        o.publishes = vec![PROVIDERS_VIEW.into(), "operation".into()];
    }))?);

    let delete_provider = verbs_providers::DeleteProvider {
        family: family.clone(),
    };
    composer.capability(complete(declare(delete_provider, ADAPTER).options(|o| {
        o.timeout = MANAGE_TIMEOUT;
        o.resource = Some(ResourceAt::Derived(DeriveLease(Arc::new(
            provider_secret_resource,
        ))));
        o.leases = vec![
            LeaseDecl::on(
                ResourceKind::Workflow,
                Mode::ExclusiveWrite,
                LeaseOn::Derived(DeriveLease(Arc::new(provider_secret_resource))),
                MANAGE_TIMEOUT,
            )
            .naming("secret-provider:<context>/<id>")
            .waiting()
            .context_scoped(),
        ];
        o.publishes = vec![PROVIDERS_VIEW.into(), "operation".into()];
    }))?);

    let list_items = verbs_providers::ListProviderItems {
        family: family.clone(),
    };
    composer.capability(complete(declare(list_items, ADAPTER).options(|o| {
        o.timeout = OBSERVE_TIMEOUT;
    }))?);

    let observe_bindings = verbs_observe::ObserveBindings {
        family: family.clone(),
    };
    composer.capability(complete(declare(observe_bindings, ADAPTER).options(|o| {
        o.timeout = OBSERVE_TIMEOUT;
        o.publishes = vec![BINDINGS_VIEW.into(), "operation".into()];
    }))?);

    let bind = verbs_manage::BindSecret {
        family: family.clone(),
    };
    composer.capability(complete(declare(bind, ADAPTER).options(|o| {
        o.timeout = MANAGE_TIMEOUT;
        o.resource = Some(ResourceAt::Derived(DeriveLease(Arc::new(
            named_secret_resource,
        ))));
        o.leases = vec![
            LeaseDecl::on(
                ResourceKind::Workflow,
                Mode::ExclusiveWrite,
                LeaseOn::Derived(DeriveLease(Arc::new(named_secret_resource))),
                MANAGE_TIMEOUT,
            )
            .naming("secret:<context>/<name>")
            .waiting()
            .context_scoped(),
        ];
        o.publishes = vec![BINDINGS_VIEW.into(), "operation".into()];
    }))?);

    let store_verb = verbs_store::StoreSecret {
        family: family.clone(),
    };
    composer.capability(complete(declare(store_verb, ADAPTER).options(|o| {
        o.timeout = MANAGE_TIMEOUT;
        o.resource = Some(ResourceAt::Derived(DeriveLease(Arc::new(
            named_secret_resource,
        ))));
        o.leases = vec![
            LeaseDecl::on(
                ResourceKind::Workflow,
                Mode::ExclusiveWrite,
                LeaseOn::Derived(DeriveLease(Arc::new(named_secret_resource))),
                MANAGE_TIMEOUT,
            )
            .naming("secret:<context>/<name>")
            .waiting()
            .context_scoped(),
        ];
        o.publishes = vec![
            BINDINGS_VIEW.into(),
            PROVIDERS_VIEW.into(),
            "operation".into(),
        ];
    }))?);

    let unbind = verbs_manage::UnbindSecret {
        family: family.clone(),
    };
    composer.capability(complete(declare(unbind, ADAPTER).options(|o| {
        o.timeout = MANAGE_TIMEOUT;
        o.resource = Some(ResourceAt::Derived(DeriveLease(Arc::new(
            named_secret_resource,
        ))));
        o.leases = vec![
            LeaseDecl::on(
                ResourceKind::Workflow,
                Mode::ExclusiveWrite,
                LeaseOn::Derived(DeriveLease(Arc::new(named_secret_resource))),
                MANAGE_TIMEOUT,
            )
            .naming("secret:<context>/<name>")
            .waiting()
            .context_scoped(),
        ];
        o.publishes = vec![BINDINGS_VIEW.into(), "operation".into()];
    }))?);

    let test_verb = verbs_manage::TestSecret {
        family: family.clone(),
    };
    composer.capability(complete(declare(test_verb, ADAPTER).options(|o| {
        o.timeout = OBSERVE_TIMEOUT;
        o.resource = Some(ResourceAt::Derived(DeriveLease(Arc::new(
            named_secret_resource,
        ))));
    }))?);

    let run_verb = verbs_manage::RunWithSecrets { family };
    composer.capability(complete(declare(run_verb, ADAPTER).options(|o| {
        o.timeout = RUN_TIMEOUT;
        o.resource = Some(ResourceAt::Derived(DeriveLease(Arc::new(
            run_secret_resource,
        ))));
    }))?);

    composer.fold(ViewDecl {
        fold: FoldSpec {
            view: PROVIDERS_VIEW.into(),
            key: "/id".into(),
            replace: true,
            stale_seconds: Some(300),
            unavailable_seconds: Some(900),
        },
        capability: cap_name(PROVIDERS_OBSERVE)?,
        rows: "/providers".into(),
        updates: vec![
            ViewUpdate::rows(cap_name(PROVIDER_UPSERT)?, "/providers"),
            ViewUpdate::rows(cap_name(PROVIDER_DELETE)?, "/providers"),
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
            view: BINDINGS_VIEW.into(),
            key: "/id".into(),
            replace: true,
            stale_seconds: Some(300),
            unavailable_seconds: Some(900),
        },
        capability: cap_name(BINDINGS_OBSERVE)?,
        rows: "/bindings".into(),
        updates: vec![
            ViewUpdate::rows(cap_name(BIND)?, "/bindings"),
            ViewUpdate::rows(cap_name(STORE)?, "/bindings"),
            ViewUpdate::rows(cap_name(UNBIND)?, "/bindings"),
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

#[cfg(test)]
mod tests {
    use super::effective_context;

    /// Observe once passed a padded name through untrimmed and matched no Context.
    #[test]
    fn effective_context_trims_padding_and_folds_default() {
        assert_eq!(effective_context(Some(" work "), "default"), Some("work"));
        assert_eq!(effective_context(Some(" default "), "work"), None);
        assert_eq!(effective_context(Some("  "), "work"), Some("work"));
        assert_eq!(effective_context(None, "default"), None);
    }
}
