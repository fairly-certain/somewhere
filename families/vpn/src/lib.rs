//! The Multi-VPN and Split-Tunnel Gateway family (`sw-family-vpn`):
//!
//! - **`vpn.observe.v1`**: recurring read of managed Multi-VPN profiles, Split-Tunnel Gateway
//!   status, enrolled BP2 VPN packs, and host reachability conditions into `sw://views/vpn`
//!   and `sw://views/conditions`.
//! - **`vpn.profiles.observe.v1`**, **`vpn.profiles.discover.v1`**, **`vpn.profile.upsert.v1`**,
//!   **`vpn.profile.delete.v1`**, **`vpn.profile.connect.v1`**, **`vpn.profile.disconnect.v1`**,
//!   **`vpn.profile.switch-default.v1`**: multi-VPN profile lifecycle and interactive 2FA connect.
//! - **`vpn.gateway.reconcile.v1`** and **`vpn.gateway.verify.v1`**: Tailscale Split-Tunnel
//!   Gateway drift audit, Split DNS reconciliation, and data-plane verification.
//! - **`vpn.packs.observe.v1`**: enrolled context-scoped BP2 `vpn_pack_role` summaries.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod cidr;
mod conditions;
mod failure;
mod gateway_audit;
pub mod gateway_ledger;
pub mod gateway_reconcile;
mod gateway_reconcile_support;
pub mod gateway_types;
pub mod gateway_verify;
pub mod mode;
pub mod netd;
pub mod netd_secrets;
mod netd_types;
mod observe;
pub mod ovpn_sanitize;
pub mod pack_templates;
mod profile_connect;
pub mod profile_discover;
mod profile_log;
pub mod profile_store;
pub mod profile_verbs;
pub mod profiles;
mod schemas;

use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::json;
use sw_compose::{FamilyRegistrar as Composer, StartRead};
use sw_compute::{Clock, ProcessRunner, SecretReader};
use sw_kernel_types::{
    CapabilityName, FoldSpec, InvalidCapability, LeaseDecl, Mode, Rate, Recurrence, RegistryError,
    ResourceKind, SourceBudget, ViewDecl,
};
use sw_verb::{Invalid, Verb, complete, declare};

pub use conditions::{CONDITIONS_VIEW, ConditionEmitter};
pub use failure::reason::{self, HINTS};
pub use gateway_reconcile::{
    GATEWAY_RECONCILE, GatewayBridgeStatus, GatewayHostSnapshot, GatewayPlacement, OAuthTestStatus,
    SplitDnsAudit, SplitDnsFinding, VpnGatewayController, audit_split_dns,
    parse_tailscale_dns_status,
};
pub use gateway_types::{
    BridgeSyncOptions, GatewayCapabilityCheck, GatewayVerifyOptions, GatewayVerifyReport,
};
pub use gateway_verify::GATEWAY_VERIFY;
pub use mode::{ModeOptions, ProbeOutcome, TargetProber, TcpProber, VpnMode};
pub use netd::{
    NETD_PROTOCOL, NetdChallenge, NetdClient, NetdCreateUplinkRequest, NetdDnsRule, NetdErrorBody,
    NetdGatewayStatus, NetdHello, NetdProfileMeta, NetdProfileStatus, NetdStatus, NetdUplinkGrant,
    NetdUpsertProfileRequest,
};
pub use netd_secrets::{
    NetdWireGuardConfig, normalize_cidr_or_host_route, split_ovpn_for_netd,
    split_wireguard_for_netd,
};
pub use pack_templates::{
    PACKS_OBSERVE, VpnPackBindingStatus, VpnPackProfileSummary, VpnPackRuleSummary, VpnPackSource,
    VpnPackSummary,
};
pub use profile_connect::allows_automatic_code;
pub use profile_discover::{
    DiscoveredProfileRow, has_ovpn_external_files, inline_ovpn_external_files, is_wireguard_config,
    parse_viscosity_name, slugify_profile_id,
};
pub use profile_log::ConnectionLogLine;
pub use profile_store::{
    DiscoverProfilesResult, ParsedVpnConfig, ProfileConnectRequest, ProfileUpsertRequest,
    StoredProfileRow, VpnMfaMode, VpnProfileStore, VpnRoutingMode, parse_ovpn_config,
    parse_wireguard_config, validate_binding_name, validate_profile_id,
};
pub use profiles::{HelperVersion, LiveProfileStatus, MultiGateway, VpnDriver};

/// The adapter every capability of the family runs on: the key of their bulkhead.
pub const ADAPTER: &str = "vpn";

/// The capabilities, each named by its verb, and the Views the family folds.
pub const OBSERVE: &str = observe::ObserveVpn::NAME;
pub const PROFILES_OBSERVE: &str = profile_verbs::ObserveProfiles::NAME;
pub const PROFILES_DISCOVER: &str = profile_discover::DiscoverProfiles::NAME;
pub const PROFILE_UPSERT: &str = profile_verbs::UpsertProfile::NAME;
pub const PROFILE_DELETE: &str = profile_verbs::DeleteProfile::NAME;
pub const PROFILE_CONNECT: &str = profile_verbs::ConnectProfile::NAME;
pub const PROFILE_DISCONNECT: &str = profile_verbs::DisconnectProfile::NAME;
pub const PROFILE_SWITCH_DEFAULT: &str = profile_verbs::SwitchDefaultProfile::NAME;
pub const VPN_VIEW: &str = sw_vpn_types::VPN_VIEW;

/// What the family reaches.
#[derive(Debug)]
pub struct Reach {
    pub runner: Arc<dyn ProcessRunner>,
    pub clock: Arc<dyn Clock>,
    pub contract_version: u32,
    /// Control socket of `sw-vpnd multi` when managing simultaneous userspace VPNs.
    pub multi_gateway: Option<MultiGateway>,
    /// Composition-root store for user-managed multi-VPN profiles (`vpns.yaml` + `0600` configs).
    pub profile_store: Option<Arc<dyn VpnProfileStore>>,
    /// Context-scoped secret reader for resolving VPN `otp_binding` / `password_binding` references.
    pub secrets: Option<Arc<dyn SecretReader>>,
    /// Host controller for Split-Tunnel Gateway drift audit and Tailscale Split DNS reconciliation.
    pub gateway_controller: Option<Arc<dyn VpnGatewayController>>,
    /// Context-scoped BP2 `vpn_pack_role` source (optional; empty when no packs are enrolled).
    pub pack_source: Option<Arc<dyn VpnPackSource>>,
}

/// What the family's handlers share.
#[derive(Debug)]
pub struct Family {
    pub reach: Reach,
    pub options: ModeOptions,
    /// Optional emitter that produces typed `gateway.reach.v1` / `host.reach.v1` rows for
    /// the kernel's `conditions` View during `vpn.observe.v1`.
    pub condition_emitter: Option<Arc<dyn ConditionEmitter>>,
}

/// What `swd` tells the family beside its adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// Whether the daemon follows the recurring `vpn.observe.v1` read.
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

fn every(interval: i64, jitter: i64, refill: f64, source: String) -> Recurrence {
    Recurrence {
        interval: SignedDuration::from_secs(interval),
        jitter: SignedDuration::from_secs(jitter),
        while_failing: None,
        source: Arc::new(move |_| Ok(source.clone())),
        budget: SourceBudget {
            capacity: 4,
            refill: Rate {
                tokens_per_hour: refill,
            },
        },
    }
}

/// A Lease on one named workflow every Operation of the capability shares, so a second
/// Intent while the first runs or waits on a person is refused, naming the first.
pub(crate) fn workflow(name: &str, ttl: SignedDuration) -> Vec<LeaseDecl> {
    vec![LeaseDecl::fixed(
        ResourceKind::Workflow,
        Mode::Owner,
        name,
        ttl,
    )]
}

/// Registers the Multi-VPN and Split-Tunnel Gateway family with default [`ModeOptions`].
pub fn register(
    composer: &mut Composer,
    settings: Settings,
    reach: Reach,
) -> Result<(), RegisterError> {
    register_with_options(composer, settings, reach, ModeOptions::default())
}

/// Registers the family with explicit [`ModeOptions`] (`none`, `external`, or `managed`).
pub fn register_with_options(
    composer: &mut Composer,
    settings: Settings,
    reach: Reach,
    options: ModeOptions,
) -> Result<(), RegisterError> {
    register_inner(composer, settings, reach, options, None)
}

/// Registers the family with explicit [`ModeOptions`] and a [`ConditionEmitter`] so
/// `vpn.observe.v1` publishes typed `gateway.reach.v1` / `host.reach.v1` rows into the
/// kernel's `conditions` View.
pub fn register_with_conditions(
    composer: &mut Composer,
    settings: Settings,
    reach: Reach,
    options: ModeOptions,
    emitter: Arc<dyn ConditionEmitter>,
) -> Result<(), RegisterError> {
    register_inner(composer, settings, reach, options, Some(emitter))
}

fn attach_conditions(composer: &mut Composer, cap: CapabilityName) {
    if composer.folds(CONDITIONS_VIEW) {
        composer.update(
            CONDITIONS_VIEW,
            sw_kernel_types::ViewUpdate {
                capability: cap,
                rows: "/conditions".into(),
                whole: false,
            },
        );
    } else {
        composer.fold(ViewDecl::new(
            FoldSpec {
                view: CONDITIONS_VIEW.into(),
                key: "/condition/digest".into(),
                replace: true,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            cap,
            "/conditions",
        ));
    }
}

fn register_inner(
    composer: &mut Composer,
    settings: Settings,
    reach: Reach,
    options: ModeOptions,
    condition_emitter: Option<Arc<dyn ConditionEmitter>>,
) -> Result<(), RegisterError> {
    let mode = options.mode;
    if let Some(store) = &reach.profile_store {
        composer.activity_sink(Arc::new(profile_connect::ConnectSettlement(store.clone())));
    }
    let publish_conditions = condition_emitter.is_some();
    let family = Arc::new(Family {
        reach,
        options,
        condition_emitter,
    });
    composer.adapter(ADAPTER);

    let source = format!("vpn/{mode}");
    let triggered_by = [
        PROFILE_UPSERT,
        PROFILE_DELETE,
        PROFILE_CONNECT,
        PROFILE_DISCONNECT,
        PROFILE_SWITCH_DEFAULT,
        GATEWAY_RECONCILE,
    ]
    .into_iter()
    .map(name)
    .collect::<Result<Vec<_>, _>>()?;
    let verb = observe::ObserveVpn {
        family: family.clone(),
    };
    let mut publishes = vec![VPN_VIEW.into(), "operation".into()];
    if publish_conditions {
        publishes.push(CONDITIONS_VIEW.into());
    }
    composer.capability(complete(declare(verb, ADAPTER).options(|o| {
        o.timeout = SignedDuration::from_mins(1);
        o.recurring(every(60, 5, 120.0, source));
        o.triggered_by = triggered_by;
        o.publishes = publishes;
    }))?);
    composer.fold(ViewDecl::new(
        FoldSpec {
            view: VPN_VIEW.into(),
            key: "/kind".into(),
            replace: true,
            stale_seconds: Some(150),
            unavailable_seconds: Some(360),
        },
        name(OBSERVE)?,
        "/rows",
    ));
    if publish_conditions {
        attach_conditions(composer, name(OBSERVE)?);
    }
    // Profiles and sharing exist without a configured mode, and their state changes on its own.
    if settings.follow {
        composer.follow(StartRead {
            name: "vpn".into(),
            capability: name(OBSERVE)?,
            arguments: json!({}),
        });
    }

    profile_verbs::register_profiles(composer, &family)?;
    Ok(())
}
