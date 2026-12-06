//! The work VPN family (rust-r2.md, "forge-family-vpn"; commit 14): the work VPN gateway's
//! state, where it runs, the switch on this computer, its hostname rules, first-time setup
//! and the cloud gateway's upgrade. Its adapters live here, as the design puts them: the
//! native gateway's HTTP API and `sw-vpnd` over Tailscale SSH ([`gateway`]), and the
//! CLI's own part, the setup steps that touch this computer's files and the root helper,
//! the cloud machine and the upgrade ([`cli`]). Every command runs through the process
//! runner `forged` hands the family, and a one-time code travels in a request body or on
//! standard input, never in an argument.
//!
//! - **`vpn.observe.v1`**, a recurring read of where the gateway runs, its VPN state and
//!   health, a cloud gateway's machine and this computer's switch, into the `vpn` View keyed
//!   by `kind`.
//! - **`vpn.rules.observe.v1`**, a recurring read of the gateway's hostname rules into the
//!   `rules` View; **`vpn.rule.change.v1`**, a reconcilable write of one rule ([`rules`]).
//! - **`vpn.off.v1`** and **`vpn.on.v1`**, the switch on this computer ([`switch`]).
//! - **`vpn.connect.v1`**, which asks the person for a fresh code ([`connect`]).
//! - **`vpn.setup.v1`**, a composite of one `vpn.setup.<step>.v1` child per step of the
//!   configured placement, a step that needs root an interaction request; and
//!   **`readiness.check.vpn.v1`**, the checklist of the subject `vpn` ([`setup`]).
//! - **`vpn.gateway.upgrade.v1`**, the cloud gateway's daemon replaced through the CLI
//!   ([`upgrade`]).
//!
//! The gateway's state is the explicit [`state::GatewayState`]. Each person's write asks
//! under the shipped default layer like every other write, so the daemon never switches the
//! VPN, changes a rule or upgrades the gateway unless a person submitted it or saved an
//! approval for it.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod checklist;
pub mod cidr;
mod conditions;
pub mod connect;
mod failure;
pub mod gateway;
mod gateway_audit;
pub mod gateway_ledger;
pub mod gateway_reconcile;
mod gateway_reconcile_support;
pub mod gateway_types;
pub mod gateway_upgrade;
pub mod gateway_verify;
pub mod host;
mod input;
pub mod mode;
mod observe;
mod output;
pub mod ovpn_sanitize;
pub mod pack_templates;
pub mod placement;
mod profile_connect;
pub mod profile_discover;
pub mod profile_store;
mod profile_verbs;
pub mod profiles;
pub mod protocol;
mod release;
pub mod rules;
pub mod setup;
pub mod state;
mod switch;
pub mod upgrade;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::json;
use sw_compose::{FamilyRegistrar as Composer, StartRead};
use sw_compute::{Clock, ProcessRunner, SecretReader};
use sw_kernel_types::{
    CapabilityName, FoldSpec, InvalidCapability, LeaseDecl, Mode, Rate, Recurrence, RegistryError,
    ResourceKind, SourceBudget, ViewDecl,
};
use sw_verb::{Invalid, Variant, Verb, complete, declare};

pub use conditions::{CONDITIONS_VIEW, ConditionEmitter};
pub use failure::reason::{self, HINTS};
pub use gateway::{Gateway, GatewayError, NativeGateway, RemoteGateway};
pub use gateway_reconcile::{
    GATEWAY_RECONCILE, GatewayBridgeStatus, GatewayHostSnapshot, GatewayPlacement, OAuthTestStatus,
    SplitDnsAudit, SplitDnsFinding, VpnGatewayController, audit_split_dns,
    parse_tailscale_dns_status,
};
pub use gateway_types::{
    BridgeSyncOptions, GatewayCapabilityCheck, GatewayVerifyOptions, GatewayVerifyReport,
};
pub use gateway_verify::GATEWAY_VERIFY;
pub use host::{HostSteps, NativeHostSteps, RootWork, StepError};
pub use mode::{ModeOptions, ProbeOutcome, TargetProber, TcpProber, VpnMode};
pub use pack_templates::{
    PACKS_OBSERVE, VpnPackBindingStatus, VpnPackProfileSummary, VpnPackRuleSummary, VpnPackSource,
    VpnPackSummary,
};
pub use placement::Placement;
pub use profile_discover::{
    DiscoveredProfileRow, has_ovpn_external_files, inline_ovpn_external_files, is_wireguard_config,
    parse_viscosity_name, slugify_profile_id,
};
pub use profile_store::{
    DiscoverProfilesResult, ParsedVpnConfig, ProfileConnectRequest, ProfileUpsertRequest,
    StoredProfileRow, VpnMfaMode, VpnProfileStore, VpnRoutingMode, parse_ovpn_config,
    parse_wireguard_config, validate_binding_name, validate_profile_id,
};
pub use profiles::{HelperVersion, LiveProfileStatus, MultiGateway, VpnDriver, VpnProfileSpec};
pub use state::{GatewayState, Known};

/// The adapter every capability of the family runs on: the key of their bulkhead.
pub const ADAPTER: &str = "vpn";

/// The capabilities, each named by its verb, the Views and the readiness subject.
pub const OBSERVE: &str = observe::ObserveVpn::NAME;
pub const RULES_OBSERVE: &str = observe::ObserveRules::NAME;
pub const RULE_CHANGE: &str = rules::ChangeRule::NAME;
pub const CONNECT: &str = connect::Connect::NAME;
pub const OFF: &str = <switch::Off as Variant>::NAME;
pub const ON: &str = <switch::On as Variant>::NAME;
pub const SETUP: &str = setup::Compose::NAME;
pub const UPGRADE: &str = upgrade::Upgrade::NAME;
pub const GATEWAY_UPGRADE: &str = gateway_upgrade::GATEWAY_UPGRADE;
pub const CHECK: &str = checklist::Checklist::NAME;
pub const PROFILES_OBSERVE: &str = profile_verbs::ObserveProfiles::NAME;
pub const PROFILES_DISCOVER: &str = profile_discover::DiscoverProfiles::NAME;
pub const PROFILE_UPSERT: &str = profile_verbs::UpsertProfile::NAME;
pub const PROFILE_DELETE: &str = profile_verbs::DeleteProfile::NAME;
pub const PROFILE_CONNECT: &str = profile_verbs::ConnectProfile::NAME;
pub const PROFILE_DISCONNECT: &str = profile_verbs::DisconnectProfile::NAME;
pub const PROFILE_SWITCH_DEFAULT: &str = profile_verbs::SwitchDefaultProfile::NAME;
pub const VPN_VIEW: &str = "vpn";
pub const RULES_VIEW: &str = "rules";
pub const READINESS_VIEW: &str = "readiness";
pub const SUBJECT: &str = "vpn";

/// Fallback cloud gateway Tailscale DNS name for unconfigured setups.
/// Override via `SOMEWHERE_VPN_TARGET` or `vpn.target` / `vpns.<id>.target` in `config.toml`.
pub const REMOTE_TARGET: &str = "sw-work-vpn.example.ts.net";

/// What only the composition root can read or write on this computer.
pub trait Host: Send + Sync + fmt::Debug {
    /// `vpn.placement` as the configuration says it now, read again at each check, so a
    /// placement changed since the daemon started shows.
    fn placement(&self) -> Result<Placement, String>;
    /// Whether the switch record says the person turned the work VPN off on this computer.
    fn switched_off(&self) -> bool;
    /// Records the switch on this computer.
    fn record_switch(&self, off: bool) -> Result<(), String>;
    /// Whether one named VPN profile is switched off on this computer.
    fn profile_switched_off(&self, _id: &str) -> bool {
        self.switched_off()
    }
    /// Records the switch for one named VPN profile independently of other profiles.
    fn record_profile_switch(&self, _id: &str, off: bool) -> Result<(), String> {
        self.record_switch(off)
    }
}

/// What the family reaches.
#[derive(Debug)]
pub struct Reach {
    /// The placement the daemon started with.
    pub placement: Placement,
    /// Its gateway; none for a placement Forge cannot run yet.
    pub gateway: Option<Gateway>,
    pub runner: Arc<dyn ProcessRunner>,
    pub clock: Arc<dyn Clock>,
    pub host: Arc<dyn Host>,
    /// Native host steps for setup checks/fixes, GCP machine read, and gateway upgrade.
    pub steps: Option<Arc<dyn HostSteps>>,
    /// Whether this computer keeps resolver guards, as macOS does in `/etc/resolver`.
    pub guards: bool,
    pub contract_version: u32,
    /// All configured VPN profiles (`vpns:` in `forge.yaml`), keyed by profile ID.
    pub profiles: BTreeMap<String, VpnProfileSpec>,
    /// Default profile ID targeted when `vpn` is omitted from arguments.
    pub default_vpn: String,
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

/// What the family's handlers share: what they reach and what they know of the gateway.
#[derive(Debug)]
pub struct Family {
    pub reach: Reach,
    pub known: Known,
    pub options: ModeOptions,
    /// Optional emitter that produces typed `gateway.reach.v1` / `host.reach.v1` rows for
    /// the kernel's `conditions` View during `vpn.observe.v1`.
    pub condition_emitter: Option<Arc<dyn ConditionEmitter>>,
}

/// What `forged` tells the family beside its adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// Whether the daemon follows the recurring reads of the gateway and its checklist.
    /// The harness follows them only when its configuration names a placement, so a gate
    /// never reaches a real gateway.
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

/// A read's schedule: the Go daemon's hypotheses, a budget of 4 reads refilled at twice
/// the schedule's rate.
fn every(
    interval: i64,
    jitter: i64,
    refill: f64,
    while_failing: Option<sw_kernel_types::WhileFailing>,
    source: String,
) -> Recurrence {
    Recurrence {
        interval: SignedDuration::from_secs(interval),
        jitter: SignedDuration::from_secs(jitter),
        while_failing,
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

/// Registers the family: the checklist and the switch always, and the gateway's reads,
/// rules, connect, setup and, for the cloud gateway, the upgrade when the placement has a
/// gateway. The `readiness` View is folded here when nothing folds it yet, and updated
/// otherwise, so the family registers after any family that folds it.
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
    let managed = mode == VpnMode::Managed;
    let has_gateway = managed && reach.gateway.is_some();
    let remote = managed && reach.placement == Placement::Remote;
    let publish_conditions = condition_emitter.is_some();
    let family = Arc::new(Family {
        reach,
        known: Known::default(),
        options,
        condition_emitter,
    });
    composer.adapter(ADAPTER);

    if managed {
        setup::register(composer, &family)?;
        switch::register(composer, &family)?;
    }
    if !managed {
        let source = format!("vpn/{mode}");
        let verb = observe::ObserveVpn {
            family: family.clone(),
        };
        let mut publishes = vec![VPN_VIEW.into(), "operation".into()];
        if publish_conditions {
            publishes.push(CONDITIONS_VIEW.into());
        }
        composer.capability(complete(declare(verb, ADAPTER).options(|o| {
            o.timeout = SignedDuration::from_mins(1);
            o.recurring(every(60, 5, 120.0, None, source));
            if let Ok(triggers) = [
                PROFILE_UPSERT,
                PROFILE_DELETE,
                PROFILE_CONNECT,
                PROFILE_DISCONNECT,
                PROFILE_SWITCH_DEFAULT,
            ]
            .into_iter()
            .map(name)
            .collect::<Result<Vec<_>, _>>()
            {
                o.triggered_by = triggers;
            }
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
        if mode == VpnMode::External && settings.follow {
            composer.follow(StartRead {
                name: "vpn".into(),
                capability: name(OBSERVE)?,
                arguments: json!({}),
            });
        }
    }
    if has_gateway {
        let source = format!("vpn/{}", family.reach.placement);
        let mut triggered_by = vec![
            name(CONNECT)?,
            name(OFF)?,
            name(ON)?,
            name(SETUP)?,
            name(PROFILE_UPSERT)?,
            name(PROFILE_DELETE)?,
            name(PROFILE_CONNECT)?,
            name(PROFILE_DISCONNECT)?,
            name(PROFILE_SWITCH_DEFAULT)?,
        ];
        if remote {
            triggered_by.push(name(UPGRADE)?);
            if family.options.signed_gateway_upgrade {
                triggered_by.push(name(GATEWAY_UPGRADE)?);
            }
        }
        let verb = observe::ObserveVpn {
            family: family.clone(),
        };
        let mut publishes = vec![VPN_VIEW.into(), "operation".into()];
        if publish_conditions {
            publishes.push(CONDITIONS_VIEW.into());
        }
        composer.capability(complete(declare(verb, ADAPTER).options(|o| {
            o.timeout = SignedDuration::from_mins(1);
            o.recurring(every(60, 5, 120.0, None, source));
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

        let source = format!("gateway/{}", family.reach.placement);
        let triggered_by = vec![name(RULE_CHANGE)?];
        let verb = observe::ObserveRules {
            family: family.clone(),
        };
        composer.capability(complete(declare(verb, ADAPTER).options(|o| {
            o.timeout = SignedDuration::from_mins(1);
            o.recurring(every(300, 15, 24.0, None, source));
            o.triggered_by = triggered_by;
            o.publishes = vec![RULES_VIEW.into(), "operation".into()];
        }))?);
        composer.fold(ViewDecl::new(
            FoldSpec {
                view: RULES_VIEW.into(),
                key: "/key".into(),
                replace: true,
                stale_seconds: Some(750),
                unavailable_seconds: Some(1800),
            },
            name(RULES_OBSERVE)?,
            "/rules",
        ));

        let verb = rules::ChangeRule {
            family: family.clone(),
        };
        let change = declare(verb, ADAPTER)
            .options(|o| {
                o.timeout = SignedDuration::from_mins(2);
                o.leases = workflow("vpn-rules", SignedDuration::from_mins(10));
            })
            .recovery(rules::recovery());
        composer.capability(complete(change)?);

        let verb = connect::Connect {
            family: family.clone(),
        };
        composer.capability(complete(declare(verb, ADAPTER).options(|o| {
            o.timeout = connect::CONNECT_LIMIT + SignedDuration::from_mins(1);
            o.leases = workflow("work-vpn", connect::CODE_EXPIRY + connect::CONNECT_LIMIT);
        }))?);

        if remote {
            let verb = upgrade::Upgrade {
                family: family.clone(),
            };
            composer.capability(complete(declare(verb, ADAPTER).options(|o| {
                o.timeout = SignedDuration::from_mins(7);
                o.leases = workflow("vpn-rules", SignedDuration::from_mins(10));
                o.publishes = vec![VPN_VIEW.into(), "operation".into()];
            }))?);
        }
        if settings.follow {
            composer.follow(StartRead {
                name: "vpn".into(),
                capability: name(OBSERVE)?,
                arguments: json!({}),
            });
            composer.follow(StartRead {
                name: "vpn-rules".into(),
                capability: name(RULES_OBSERVE)?,
                arguments: json!({}),
            });
        }
    }
    profile_verbs::register_profiles(composer, &family)?;
    if family.options.signed_gateway_upgrade && family.reach.placement == Placement::Remote {
        let verb = gateway_upgrade::GatewayUpgrade {
            family: family.clone(),
        };
        composer.capability(complete(declare(verb, ADAPTER).options(|o| {
            o.timeout = SignedDuration::from_mins(7);
            o.leases = workflow("vpn-rules", SignedDuration::from_mins(10));
            o.publishes = vec![VPN_VIEW.into(), "operation".into()];
        }))?);
    }

    // The checklist reads the whole subject once a person's change to it settles. Setup's
    // step children do not trigger it: each read checks every step, so a read per step
    // spent the subject's one budget of 4 within a second, and the read after the last fix
    // waited half a minute for a token.
    let mut fixes = Vec::new();
    if managed {
        fixes.extend([name(SETUP)?, name(ON)?, name(OFF)?]);
    }
    if has_gateway {
        fixes.push(name(CONNECT)?);
    }
    let verb = checklist::Checklist {
        family: family.clone(),
    };
    composer.capability(complete(declare(verb, ADAPTER).options(|o| {
        o.recurring(every(
            300,
            30,
            120.0,
            Some(sw_kernel_types::WhileFailing {
                interval: SignedDuration::from_secs(60),
                holds: Some(Arc::new(setup::every_step_holds)),
            }),
            format!("readiness:{SUBJECT}"),
        ));
        o.timeout = SignedDuration::from_mins(3);
        o.publishes = vec![READINESS_VIEW.into(), "operation".into()];
        o.triggered_by = fixes;
    }))?);
    if composer.folds(READINESS_VIEW) {
        composer.update(
            READINESS_VIEW,
            sw_kernel_types::ViewUpdate {
                capability: name(CHECK)?,
                rows: "/steps".into(),
                whole: false,
            },
        );
    } else {
        composer.fold(ViewDecl::new(
            FoldSpec {
                view: READINESS_VIEW.into(),
                key: "/key".into(),
                replace: true,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            name(CHECK)?,
            "/steps",
        ));
    }
    composer.readiness(sw_compose::ReadinessStep {
        name: SUBJECT.into(),
        capability: name(CHECK)?,
    });
    if settings.follow && mode != VpnMode::None {
        composer.follow(StartRead {
            name: "readiness-vpn".into(),
            capability: name(CHECK)?,
            arguments: json!({"subject": SUBJECT}),
        });
    }
    Ok(())
}
