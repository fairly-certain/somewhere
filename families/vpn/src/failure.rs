//! Everything the family refuses with, and its reasons: one table gives each reason its
//! constant and the next action it names (sw_kernel_types::next), and one enum gives each
//! failure its code, reason, message and retry flag. The person enters every code and
//! approves every change, so most hints name what they run.
//!
//! No message carries a code the person gave. A message quotes what main's code quoted: a
//! rule's action or name and an upgrade's binary path that do not read, and a gateway's,
//! `sw-vpnd`'s or the CLI's own words.

use sw_kernel_types::{Code, EffectError, Reason};
use sw_verb::Unreadable;

use crate::gateway::GatewayError;
use crate::host::StepError;
use crate::protocol::UnknownState;
use crate::state::Busy;

/// The family's own reasons, with no class: swd registers no classes for this family, so
/// the kernel answers each as it answers any unclassified reason, transient
/// (tests/reasons.json reads "unregistered"). A real classification changes what the kernel
/// answers, a behaviour change that is the owner's to make, in swd.
pub mod reason {
    sw_verb::reasons! {
        /// A switch or an upgrade while another is in flight.
        SW_VPN_BUSY => "Read the vpn View for the change in flight, then retry the same call with the same key once it settles.",
        /// A connect that did not reach connected within its limit.
        SW_VPN_CONNECT_TIMEOUT => "Read the vpn View for the state it reached; the person connects again with vpn.connect.v1 and a fresh code.",
        /// The gateway refused a control request.
        SW_VPN_CONTROL => "Read the vpn View for the gateway's health; sw vpn status shows it to the person.",
        /// The gateway speaks a protocol or a state this build does not.
        SW_VPN_GATEWAY_INCOMPATIBLE => "The person upgrades the gateway with vpn.gateway.upgrade.v1, as sw vpn setup does.",
        /// The gateway did not answer.
        SW_VPN_GATEWAY_UNREACHABLE => "Read the vpn View for the gateway's health; sw vpn status shows it to the person.",
        /// The work VPN cannot connect without a fresh code.
        SW_VPN_NOT_CONNECTED => "The person connects again with vpn.connect.v1 and a fresh code; the vpn View shows the state.",
        /// The person turned the work VPN off.
        SW_VPN_OFF => "The person turned the VPN off; they turn it on with vpn.on.v1, as sw vpn on does.",
        /// The configured placement has no gateway Forge can run.
        SW_VPN_PLACEMENT_UNAVAILABLE => "Read the vpn View for the placement; the person sets vpn.placement to remote or native in config.toml and runs sw vpn setup.",
        /// The gateway's rules could not be read.
        SW_VPN_RULES_UNREACHABLE => "Read the vpn View for the gateway's health, then read the rules View again.",
        /// The gateway refused a rule change or answered without it.
        SW_VPN_RULE_REFUSED => "Read the rules View for the rules the gateway holds now.",
        /// A setup step's fix did not make it hold.
        SW_VPN_SETUP_STEP_FAILED => "Read sw://views/operation?operation=<op_ID> for the step that failed; the person runs sw vpn setup again once it is fixed.",
        /// Setup reached a step only the person can fix.
        SW_VPN_SETUP_STOPPED => "Read sw://views/operation?operation=<op_ID> for where setup stopped; the person runs sw vpn setup again.",
        /// A setup step needs the CLI, which swd was started without.
        SW_VPN_SETUP_UNAVAILABLE => "Read the vpn View for the placement; the person sets vpn.placement in config.toml and runs sw vpn setup.",
        /// The switch could not change, or did not.
        SW_VPN_SWITCH => "Read the vpn View for the state it is in now; sw vpn status shows it to the person.",
        /// The cloud gateway's daemon was not replaced.
        SW_VPN_UPGRADE => "Read the vpn View for the gateway's health: the previous daemon was restored.",
        /// An upgrade on a placement or a daemon that cannot make one.
        SW_VPN_UPGRADE_UNAVAILABLE => "Read the vpn View for the placement: only a gateway Forge set up is upgraded with vpn.gateway.upgrade.v1.",
        /// Tailscale Split DNS routes point to an offline, unknown, or non-active gateway IP.
        SW_VPN_SPLIT_DNS_STALE => "Run vpn.gateway.reconcile.v1 (or sw vpn gateway reconcile) to update or clear stale Tailscale Split DNS routes.",
        /// The gateway's synthetic subnet route is advertised but not approved in Tailscale.
        SW_VPN_ROUTE_UNAPPROVED => "Approve the gateway synthetic subnet route in Tailscale admin or ACL autoApprovers, then re-audit with vpn.gateway.reconcile.v1.",
        /// A local full-tunnel VPN route is shadowing Tailscale while split-tunneling is enabled.
        SW_VPN_FULL_TUNNEL_CONFLICT => "Switch the conflicting VPN profile via vpn.profile.upsert.v1 (routing_mode=split_gateway) or disconnect it via vpn.profile.disconnect.v1.",
        /// The installed privileged multi-VPN helper speaks protocol v1 and must be upgraded to content-only v2.
        SW_VPN_HELPER_UPGRADE_REQUIRED => "Upgrade the privileged VPN helper with: sudo sw admin vpn multi-helper install.",
        /// A Tailscale Split DNS domain is currently owned by another nameserver and was not adopted.
        SW_VPN_SPLIT_DNS_CONFLICT => "Inspect the existing Tailscale Split DNS entry or re-run vpn.gateway.reconcile.v1 with take_over=true to adopt it.",
        /// The local Split-Tunnel Gateway bridge is not ready (no active Tailscale IP yet).
        SW_VPN_BRIDGE_NOT_READY => "Wait for the local Split-Tunnel Gateway bridge to finish joining Tailscale, then run vpn.gateway.reconcile.v1 again.",
        /// A requested Split DNS domain suffix is reserved, single-label, public, or collides with the VPN server host.
        SW_VPN_INVALID_DOMAIN => "Supply a valid organisation domain suffix (not ts.net, a public suffix, .local/.arpa, or the VPN server hostname).",
    }
}

/// Why one of the family's effects failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum VpnFailure {
    /// Arguments that do not read, for a verb that words that refusal no other way: every
    /// verb's decoder accepts anything but the rule change's, which refuses with
    /// [`VpnFailure::RuleArguments`], so nothing raises it.
    #[error("the arguments do not read: {}", .0.redacted())]
    Unreadable(#[from] Unreadable),
    /// A gateway that did not answer, as the contract's codes name it.
    #[error("{}", gateway(.0))]
    Gateway(GatewayError),
    /// A read or a change on a placement with no gateway.
    #[error("{0}")]
    NoGateway(String),
    /// A rule change's arguments, action or name refused, in the old parser's words.
    #[error("{0}")]
    RuleArguments(String),
    #[error("The gateway's rules could not be read: {0}. Nothing was changed.")]
    RulesUnread(GatewayError),
    #[error("The gateway refused to {action} {name}: {error}. Read the rules View.")]
    RuleRefused {
        action: &'static str,
        name: String,
        error: GatewayError,
    },
    #[error("The gateway answered without the change to {0}. Read the rules View.")]
    RuleNotMade(String),
    /// A connect, run outside the kernel's driver.
    #[error("a connect runs only as an interaction")]
    ConnectOnlyAsked,
    #[error("The VPN gateway refused: {0}")]
    Control(String),
    /// A local VPN profile, helper, or Split-DNS configuration failure.
    #[error("{0}")]
    Local(String),
    /// A failure with an explicit typed `SW_VPN_*` wire reason code.
    #[error("{message}")]
    Coded { reason: Reason, message: String },
    /// A state this build does not know.
    #[error("{0}")]
    UnknownState(UnknownState),
    /// A state the connect cannot go on from: its reason, code and message as
    /// [`crate::connect::ConnectStep::Fail`] names them.
    #[error("{message}")]
    CannotConnect {
        reason: Reason,
        code: Code,
        message: String,
    },
    #[error("The work VPN did not connect in time; it is {0}. Check it with sw vpn status.")]
    ConnectTimeout(crate::protocol::VpnState),
    #[error("{0}")]
    Busy(Busy),
    /// The switch could not change: why, cut to 300 characters, and the switch after.
    #[error(
        "The switch could not change: {why}; the work VPN is {detail} Check it with sw vpn status."
    )]
    SwitchFailed { why: String, detail: String },
    #[error("The work VPN is {0} Check it with sw vpn status.")]
    SwitchNotDone(String),
    /// Setup reached a step only the person can fix: the step, what its check read, and the
    /// command, with a space before it, or nothing.
    #[error("Setup stopped at {step}: {detail}.{hint}")]
    SetupStopped {
        step: &'static str,
        detail: String,
        hint: String,
    },
    /// A setup step whose host operations are unavailable.
    #[error("{0}")]
    SetupUnavailable(StepError),
    #[error("The {step} step's root work could not be planned: {error}")]
    RootUnplanned {
        step: &'static str,
        error: StepError,
    },
    #[error("The {step} step: {why}")]
    StepFailed { step: &'static str, why: String },
    /// A setup step, run outside the kernel's driver, that did not end at once.
    #[error("a setup step runs only as an interaction")]
    StepOnlyAsked,
    #[error("The {0} VPN placement is not available yet; set vpn.placement to remote or native.")]
    PlacementNotAvailable(crate::placement::Placement),
    #[error("{} reads the subject {}", crate::CHECK, crate::SUBJECT)]
    WrongSubject,
    #[error("the binary is an absolute path on the daemon's host, not {0:?}")]
    Binary(String),
    #[error(
        "Only the cloud gateway is upgraded this way; sw vpn native updates a gateway on this computer."
    )]
    UpgradeOnlyCloud,
    #[error("{0}")]
    UpgradeUnavailable(StepError),
    #[error(
        "The gateway daemon was not replaced: {0}. The upgrade restores the previous daemon when its reconfiguration fails; read the vpn View for the gateway's health."
    )]
    Upgrade(StepError),
}

/// A gateway that did not answer, in the words the contract's codes go with.
fn gateway(error: &GatewayError) -> String {
    match error {
        GatewayError::Incompatible(_) => {
            format!("{error}. Upgrade the gateway with sw vpn setup.")
        }
        GatewayError::Unreachable(_) | GatewayError::Refused(_) => {
            format!("The VPN gateway is not answering: {error}. Check it with sw vpn status.")
        }
    }
}

impl From<VpnFailure> for EffectError {
    fn from(failure: VpnFailure) -> Self {
        use sw_kernel_types::reason as kernel;
        let (code, reason) = match &failure {
            VpnFailure::Unreadable(_) | VpnFailure::RuleArguments(_) | VpnFailure::Binary(_) => {
                (Code::Failed, kernel::SW_INTENT_ARGUMENTS)
            }
            VpnFailure::Gateway(GatewayError::Incompatible(_)) | VpnFailure::UnknownState(_) => (
                Code::GatewayIncompatible,
                reason::SW_VPN_GATEWAY_INCOMPATIBLE,
            ),
            VpnFailure::Gateway(GatewayError::Unreachable(_) | GatewayError::Refused(_)) => {
                (Code::GatewayUnreachable, reason::SW_VPN_GATEWAY_UNREACHABLE)
            }
            VpnFailure::NoGateway(_) | VpnFailure::PlacementNotAvailable(_) => {
                (Code::Failed, reason::SW_VPN_PLACEMENT_UNAVAILABLE)
            }
            VpnFailure::RulesUnread(_) => {
                (Code::GatewayUnreachable, reason::SW_VPN_RULES_UNREACHABLE)
            }
            VpnFailure::RuleRefused { .. } | VpnFailure::RuleNotMade(_) => {
                (Code::Failed, reason::SW_VPN_RULE_REFUSED)
            }
            VpnFailure::ConnectOnlyAsked | VpnFailure::StepOnlyAsked => {
                (Code::Failed, kernel::SW_EFFECT_FAILED)
            }
            VpnFailure::Control(_) | VpnFailure::Local(_) => (Code::Failed, reason::SW_VPN_CONTROL),
            VpnFailure::Coded { reason, .. } => (Code::Failed, reason.clone()),
            VpnFailure::CannotConnect { reason, code, .. } => (*code, reason.clone()),
            VpnFailure::ConnectTimeout(_) => (Code::Timeout, reason::SW_VPN_CONNECT_TIMEOUT),
            VpnFailure::Busy(_) => (Code::Failed, reason::SW_VPN_BUSY),
            VpnFailure::SwitchFailed { .. } | VpnFailure::SwitchNotDone(_) => {
                (Code::Failed, reason::SW_VPN_SWITCH)
            }
            VpnFailure::SetupStopped { .. } => (Code::Failed, reason::SW_VPN_SETUP_STOPPED),
            VpnFailure::SetupUnavailable(_) => (Code::Failed, reason::SW_VPN_SETUP_UNAVAILABLE),
            VpnFailure::RootUnplanned { .. } | VpnFailure::StepFailed { .. } => {
                (Code::Failed, reason::SW_VPN_SETUP_STEP_FAILED)
            }
            VpnFailure::WrongSubject => (Code::Failed, kernel::SW_ARGUMENTS_INVALID),
            VpnFailure::UpgradeOnlyCloud | VpnFailure::UpgradeUnavailable(_) => {
                (Code::Failed, reason::SW_VPN_UPGRADE_UNAVAILABLE)
            }
            VpnFailure::Upgrade(_) => (Code::Failed, reason::SW_VPN_UPGRADE),
        };
        EffectError {
            code,
            reason,
            message: failure.to_string(),
            chain: Vec::new(),
            retryable: false,
        }
    }
}
