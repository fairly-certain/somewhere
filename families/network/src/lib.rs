//! The network family (docs/proposals/forge/core-platform/facts-and-offers.md, F3):
//!
//! Serves the five built-in network path kinds (`routed`, `ssh-forward`, `tailscale-guest`,
//! `host-routes`, `host-gateway`), exports their typed condition [`Offer`]s to the composition
//! root for the planner, and registers `network.verify.v1` plus the `conditions` View.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod kinds;
mod verbs;

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::SignedDuration;
use sw_bundle::network_role::{GuestRunner, NetworkDescribe, NetworkKind, ServiceTarget};
use sw_claims::ClaimTypeRegistry;
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::{Executor, OperationContext, ProviderError, RunOutput, RunReply, RunRequest};
use sw_conditions::{Offer, conditions_view, register_condition_types};
use sw_kernel_types::{CapabilityName, EffectFuture, InvalidCapability, RegistryError};
use sw_verb::{Invalid, Verb, complete, declare};

pub use kinds::{
    HostGatewayKind, HostRoutesKind, MobileBindingKind, RoutedKind, SshForwardKind,
    TailscaleGuestKind, WireGuardKind,
};
pub use verbs::reason::{self, CLASSES, HINTS};

/// The adapter name every network capability registers under.
pub const ADAPTER: &str = "network";

/// The network family's verification capability name.
pub const VERIFY: &str = verbs::Verify::NAME;

/// Configured network path instance registered in the network family.
#[derive(Debug, Clone)]
pub enum ConfiguredNetwork {
    Routed(Arc<RoutedKind>),
    SshForward(Arc<SshForwardKind>),
    TailscaleGuest(Arc<TailscaleGuestKind>),
    WireGuard(Arc<WireGuardKind>),
    HostRoutes(Arc<HostRoutesKind>),
    HostGateway(Arc<HostGatewayKind>),
    MobileAdbReverse(Arc<MobileBindingKind>),
}

impl ConfiguredNetwork {
    pub fn describe(&self) -> NetworkDescribe {
        match self {
            Self::Routed(k) => k.describe(),
            Self::SshForward(k) => k.describe(),
            Self::TailscaleGuest(k) => k.describe(),
            Self::WireGuard(k) => k.describe(),
            Self::HostRoutes(k) => k.describe(),
            Self::HostGateway(k) => k.describe(),
            Self::MobileAdbReverse(k) => k.describe(),
        }
    }

    pub fn offers(&self) -> Vec<Offer> {
        self.describe().offers
    }

    pub async fn verify(
        &self,
        guest: &str,
        scope: &str,
        services: &[ServiceTarget],
        runner: &dyn GuestRunner,
    ) -> Result<Vec<sw_bundle::network_role::VerifyRow>, ProviderError> {
        let req = sw_bundle::network_role::NetworkVerifyRequest {
            guest: guest.to_owned(),
            scope: scope.to_owned(),
            services: services.to_vec(),
        };
        match self {
            Self::Routed(k) => k.verify(&req, runner).await,
            Self::SshForward(k) => k.verify(&req, runner).await,
            Self::TailscaleGuest(k) => k.verify(&req, runner).await,
            Self::WireGuard(k) => k.verify(&req, runner).await,
            Self::HostRoutes(k) => k.verify(&req, runner).await,
            Self::HostGateway(k) => k.verify(&req, runner).await,
            Self::MobileAdbReverse(k) => k.verify(&req, runner).await,
        }
    }
}

/// Adapts a compute [`Executor`] into a [`GuestRunner`] so `verify` runs inside real guests.
pub struct ExecutorGuestRunner {
    executor: Arc<dyn Executor>,
    op: OperationContext,
    timeout: SignedDuration,
}

impl std::fmt::Debug for ExecutorGuestRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecutorGuestRunner")
            .field("op", &self.op)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl ExecutorGuestRunner {
    pub fn new(executor: Arc<dyn Executor>, op: OperationContext, timeout: SignedDuration) -> Self {
        Self {
            executor,
            op,
            timeout,
        }
    }
}

impl GuestRunner for ExecutorGuestRunner {
    fn run_in_guest<'a>(
        &'a self,
        guest: &'a str,
        argv: &'a [String],
    ) -> EffectFuture<'a, Result<RunOutput, ProviderError>> {
        let request = RunRequest::home(guest, argv.iter().cloned(), self.timeout);
        Box::pin(async move {
            match self.executor.run(&self.op, request).await? {
                RunReply::Ran(session) => session.output().await,
                RunReply::NotRunning { state } => Err(ProviderError::Failed {
                    reason: sw_compute::reason::SW_PROVIDER_FAILED,
                    message: format!("guest is not running ({state:?})"),
                }),
            }
        })
    }
}

/// Configuration for registering the network family.
#[derive(Debug, Default, Clone)]
pub struct Settings {
    pub paths: BTreeMap<String, ConfiguredNetwork>,
    pub claim_types: Option<ClaimTypeRegistry>,
    pub guest_runner: Option<Arc<dyn GuestRunner>>,
}

impl Settings {
    /// Collects all planner offers declared by the configured network instances.
    pub fn offers(&self) -> Vec<Offer> {
        self.paths
            .values()
            .flat_map(ConfiguredNetwork::offers)
            .collect()
    }
}

/// Why the network family could not register.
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

/// Registers `network.verify.v1`, the `conditions` View, and the closed condition types in
/// [`ClaimTypeRegistry`].
pub fn register(composer: &mut Composer, settings: &Settings) -> Result<(), RegisterError> {
    if let Some(reg) = &settings.claim_types {
        register_condition_types(reg)?;
    }
    composer.adapter(ADAPTER);
    let verify = verbs::Verify {
        paths: settings.paths.clone(),
        guest_runner: settings.guest_runner.clone(),
    };
    composer.capability(complete(declare(verify, ADAPTER).options(|o| {
        o.timeout = SignedDuration::from_secs(30);
        o.publishes = vec![sw_conditions::CONDITIONS_VIEW.into(), "operation".into()];
    }))?);
    if composer.folds(sw_conditions::CONDITIONS_VIEW) {
        composer.update(
            sw_conditions::CONDITIONS_VIEW,
            sw_kernel_types::ViewUpdate {
                capability: CapabilityName::new(VERIFY)?,
                rows: "/conditions".into(),
                whole: false,
            },
        );
    } else {
        composer.fold(conditions_view(CapabilityName::new(VERIFY)?));
    }
    Ok(())
}
