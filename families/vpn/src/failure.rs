//! Everything the multi-VPN and Split-Tunnel Gateway family refuses with, and its reasons:
//! one table gives each reason its constant and next action (`sw_kernel_types::next`), and
//! one enum maps each failure to its code, reason, message, and retry flag.

use sw_kernel_types::{Code, EffectError, Reason};
use sw_verb::Unreadable;

/// The family's own reasons, with their next-action hints.
pub mod reason {
    sw_verb::reasons! {
        /// A profile connect attempt did not reach connected within its limit.
        SW_VPN_CONNECT_TIMEOUT => "Read the vpn View for the profile state it reached; connect again with vpn.profile.connect.v1 (sw vpn connect <profile>) and a fresh code.",
        /// Sharing through another computer was asked for, but none on the tailnet is sharing a VPN.
        SW_VPN_NO_REMOTE_GATEWAY => "Turn sharing on at the other computer first, or share from this one with vpn.gateway.reconcile.v1 (placement=local-macos or local-linux).",
        /// The VPN server rejected the username, password, or one-time code.
        SW_VPN_SIGN_IN_REJECTED => "Check the saved username and password with vpn.profile.upsert.v1, then connect again with vpn.profile.connect.v1 and a new code.",
        /// The VPN server's hostname could not be looked up from this network.
        SW_VPN_SERVER_NOT_FOUND => "Check this computer is online and the server name in the vpn View is right, then run vpn.profile.connect.v1 again.",
        /// The VPN server did not answer from this network.
        SW_VPN_SERVER_UNREACHABLE => "Check this network allows VPN traffic or try another network, then run vpn.profile.connect.v1 again.",
        /// Sign-in succeeded but this computer could not set up the tunnel's network interface.
        SW_VPN_TUNNEL_SETUP_FAILED => "Reinstall the privileged VPN helper with: sw admin vpn multi-helper install. Then run vpn.profile.connect.v1 again.",
        /// The VPN server's certificate, or this profile's own, was not accepted.
        SW_VPN_CERTIFICATE_REJECTED => "Ask the VPN administrator for a current profile and import it with vpn.profile.upsert.v1.",
        /// A local VPN profile, helper, or Split-Tunnel Gateway control request failed.
        SW_VPN_CONTROL => "Read the vpn View for profile and gateway status; sw vpn status shows it to the person.",
        /// A VPN profile could not connect without a fresh code or active credentials.
        SW_VPN_NOT_CONNECTED => "Connect again with vpn.profile.connect.v1 (sw vpn connect <profile>) and a fresh code; the vpn View shows the state.",
        /// Tailscale Split DNS routes point to an offline, unknown, or non-active gateway IP.
        SW_VPN_SPLIT_DNS_STALE => "Run vpn.gateway.reconcile.v1 (or sw vpn gateway reconcile) to update or clear stale Tailscale Split DNS routes.",
        /// The gateway's synthetic subnet route is advertised but not approved in Tailscale.
        SW_VPN_ROUTE_UNAPPROVED => "Approve the gateway synthetic subnet route in Tailscale admin or ACL autoApprovers, then re-audit with vpn.gateway.reconcile.v1.",
        /// A local full-tunnel VPN route is shadowing Tailscale while split-tunneling is enabled.
        SW_VPN_FULL_TUNNEL_CONFLICT => "Switch the conflicting VPN profile via vpn.profile.upsert.v1 (routing_mode=split_gateway) or disconnect it via vpn.profile.disconnect.v1.",
        /// The installed privileged multi-VPN helper speaks protocol v1 and must be upgraded to content-only v2.
        SW_VPN_HELPER_UPGRADE_REQUIRED => "Upgrade the privileged VPN helper with: sw admin vpn multi-helper install.",
        /// A Tailscale Split DNS domain is currently owned by another nameserver and was not adopted.
        SW_VPN_SPLIT_DNS_CONFLICT => "Inspect the existing Tailscale Split DNS entry or re-run vpn.gateway.reconcile.v1 with take_over=true to adopt it.",
        /// The local Split-Tunnel Gateway bridge is not ready (no active Tailscale IP yet).
        SW_VPN_BRIDGE_NOT_READY => "Wait for the local Split-Tunnel Gateway bridge to finish joining Tailscale, then run vpn.gateway.reconcile.v1 again.",
        /// A requested Split DNS domain suffix is reserved, single-label, public, or collides with the VPN server host.
        SW_VPN_INVALID_DOMAIN => "Retry vpn.profile.upsert.v1 or vpn.gateway.reconcile.v1 with a valid organisation domain suffix (not ts.net, a public suffix, .local/.arpa, or the VPN server hostname).",
        /// Native OS DNS lookup for a configured corporate domain bypassed the gateway's synthetic prefix.
        SW_VPN_DNS_BYPASSED => "Run vpn.gateway.reconcile.v1 and vpn.gateway.verify.v1 (or sw vpn gateway verify) to restore Split DNS routing.",
        /// A competing OS resolver file (such as /etc/resolver/<domain>) shadows Tailscale Split DNS.
        SW_VPN_OS_DNS_HIJACKED => "Remove the competing OS resolver override, then run vpn.gateway.reconcile.v1 and vpn.gateway.verify.v1.",
        /// A public or non-VPN domain unexpectedly resolved into the synthetic VPN prefix.
        SW_VPN_PUBLIC_DNS_HIJACKED => "Check configured profile domains via the vpn View and fix them with vpn.profile.upsert.v1, then run vpn.gateway.verify.v1.",
        /// An unowned Tailscale Split DNS suffix was skipped rather than clobbered during reconcile.
        SW_VPN_SPLIT_DNS_UNOWNED_SKIPPED => "Inspect the vpn View or re-run vpn.gateway.reconcile.v1 with take_over=true if you intend to adopt that suffix.",
        /// The VPN tunnel established a route or synthetic address but live probe traffic timed out.
        SW_VPN_TUNNEL_BLACKHOLE => "Inspect the vpn View and reconnect the profile with vpn.profile.connect.v1, then re-check with vpn.gateway.verify.v1.",
        /// A sw-netd tunnel connect or challenge supply requires fresh authentication credentials or a 2FA code.
        SW_NET_AUTH_REQUIRED => "Read the vpn View for the pending challenge prompt, then connect again with vpn.profile.connect.v1 (sw vpn connect <profile>).",
        /// The VPN engine reported that the server rejected the credentials it was given.
        SW_NET_AUTH_FAILED => "Check the saved username and password with vpn.profile.upsert.v1, then connect again with vpn.profile.connect.v1 and a new code.",
        /// The VPN engine could not look up the server's hostname.
        SW_NET_ENDPOINT_UNRESOLVED => "Check this computer is online and the server name in the vpn View is right, then run vpn.profile.connect.v1 again.",
        /// The VPN engine got no answer from the server.
        SW_NET_SERVER_UNREACHABLE => "Check this network allows VPN traffic or try another network, then run vpn.profile.connect.v1 again.",
        /// The VPN engine signed in but could not set up the tunnel's network interface.
        SW_NET_TUNNEL_SETUP_FAILED => "Reinstall the privileged VPN helper with: sw admin vpn multi-helper install. Then run vpn.profile.connect.v1 again.",
        /// The VPN engine did not accept the server's certificate, or the profile's own was refused.
        SW_NET_CERTIFICATE_INVALID => "Ask the VPN administrator for a current profile and import it with vpn.profile.upsert.v1.",
        /// This network wants a browser sign-in before it lets any traffic out.
        SW_VPN_CAPTIVE_PORTAL => "Sign in to the Wi-Fi network in a browser, then run vpn.profile.connect.v1 again.",
        /// The local split-DNS responder on this computer did not answer.
        SW_VPN_LOCAL_DNS_UNRESPONSIVE => "Read the vpn View for the local routing state; if it stays unanswered, reinstall the helper with: sw admin vpn multi-helper install.",
        /// The privileged VPN helper did not answer about its local routing.
        SW_VPN_LOCAL_GATEWAY_UNREACHABLE => "Check the helper with sw vpn multi-helper status; if it is not running, reinstall it with: sw admin vpn multi-helper install.",
        /// The connected VPN names no DNS server, so its internal names cannot be looked up.
        SW_VPN_UPSTREAM_DNS_MISSING => "Set the VPN's DNS server with vpn.profile.upsert.v1 (dns), then run vpn.profile.connect.v1 again.",
        /// A sw-netd profile or DNS rule mutation conflicted with a newer policy revision or active state.
        SW_NET_CONFLICT => "Read the vpn View to refresh the current profile state, then retry vpn.profile.upsert.v1 or vpn.profile.connect.v1.",
        /// A sw-netd profile, config block, or uplink request contained malformed arguments.
        SW_NET_INVALID_ARGUMENT => "Fix the VPN profile configuration with vpn.profile.upsert.v1 and inspect the vpn View.",
        /// A requested VPN profile, challenge, or uplink was not found in sw-netd.
        SW_NET_NOT_FOUND => "Read the vpn View for configured profiles or register the profile with vpn.profile.upsert.v1.",
        /// A VPN configuration directive or lifecycle hook violated sw-netd security policy.
        SW_NET_POLICY_DENIED => "Remove prohibited hooks or directives and update the profile with vpn.profile.upsert.v1.",
        /// Inline private key or credential material was rejected from persistable sw-netd profile metadata.
        SW_NET_SECRET_IN_CONFIG => "Re-import or update the profile via vpn.profile.upsert.v1 so secret material is separated from public config metadata.",
        /// The challenge expired or belongs to a different attempt.
        SW_NET_CHALLENGE_EXPIRED => "Run vpn.profile.connect.v1 again and answer the new challenge before it expires.",
        /// The login challenge was already answered.
        SW_NET_CHALLENGE_CONSUMED => "Check the vpn View for the result of the first answer. Start a new challenge with vpn.profile.connect.v1 if still disconnected.",
        /// Two DNS rules compete for the same domain.
        SW_NET_DNS_CONFLICT => "Check the vpn View for overlapping domains and correct the profile rules with vpn.profile.upsert.v1.",
        /// The active driver does not support this request.
        SW_NET_DRIVER_UNSUPPORTED => "Check the profile's driver in the vpn View and choose a profile that supports this request.",
        /// This operation requires the privileged network helper.
        SW_NET_HELPER_REQUIRED => "Install or repair the privileged helper with sudo sw-netd helper install (or sudo sw admin vpn multi-helper install) on the VPN host, then retry.",
        /// The key was already used with different arguments.
        SW_NET_IDEMPOTENCY_MISMATCH => "Check the vpn View for the original request's effect. Use the original arguments for a retry or a fresh key for a new request.",
        /// Traffic could not stay on the chosen VPN path.
        SW_NET_LEAK_BLOCKED => "Keep traffic paused and check the profile's routes and DNS in the vpn View before reconnecting.",
        /// No synthetic address is available for this mapping.
        SW_NET_MAPPING_EXHAUSTED => "Check active profiles in the vpn View and wait for unused address mappings to expire before trying again.",
        /// A packet is too large for the tunnel.
        SW_NET_MTU_EXCEEDED => "Check the active tunnel in the vpn View and reduce the datagram size to fit its MTU.",
        /// No synthetic address range is available for another profile.
        SW_NET_SLICE_EXHAUSTED => "Check allocated profiles in the vpn View and free an unused address range before adding a profile.",
        /// The requested tunnel is down.
        SW_NET_TUNNEL_DOWN => "Check the profile state in the vpn View and reconnect with vpn.profile.connect.v1.",
        /// The local caller cannot use this network service.
        SW_NET_UNAUTHORIZED_PEER => "Check which user owns the VPN service and run sw vpn status under the authorized account.",
    }
}

/// Why one of the family's effects failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum VpnFailure {
    /// Arguments that do not read for a verb whose decoder rejected the payload.
    #[error("the arguments do not read: {}", .0.redacted())]
    Unreadable(#[from] Unreadable),
    /// Invalid profile, binding, domain, or route arguments.
    #[error("{0}")]
    RuleArguments(String),
    /// A profile connect run outside the kernel's interactive driver.
    #[error("a connect runs only as an interaction")]
    ConnectOnlyAsked,
    /// A multi-VPN profile store or helper control failure.
    #[error("The VPN control request failed: {0}")]
    Control(String),
    /// A local VPN profile, helper, or Split-DNS configuration failure.
    #[error("{0}")]
    Local(String),
    /// A failure with an explicit typed `SW_VPN_*` wire reason code.
    #[error("{message}")]
    Coded { reason: Reason, message: String },
    /// A profile connect failure with explicit reason and contract code.
    #[error("{message}")]
    CannotConnect {
        reason: Reason,
        code: Code,
        message: String,
    },
}

impl From<VpnFailure> for EffectError {
    fn from(failure: VpnFailure) -> Self {
        use sw_kernel_types::reason as kernel;
        let (code, reason) = match &failure {
            VpnFailure::Unreadable(_) | VpnFailure::RuleArguments(_) => {
                (Code::Failed, kernel::SW_INTENT_ARGUMENTS)
            }
            VpnFailure::ConnectOnlyAsked => (Code::Failed, kernel::SW_EFFECT_FAILED),
            VpnFailure::Control(_) | VpnFailure::Local(_) => (Code::Failed, reason::SW_VPN_CONTROL),
            VpnFailure::Coded { reason, .. } => (Code::Failed, reason.clone()),
            VpnFailure::CannotConnect { reason, code, .. } => (*code, reason.clone()),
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

#[cfg(test)]
mod tests {
    use super::reason;

    #[test]
    fn reason_constants_match_sw_vpn_types() {
        assert_eq!(
            reason::SW_VPN_SPLIT_DNS_STALE.as_str(),
            sw_vpn_types::failure::reason::SW_VPN_SPLIT_DNS_STALE
        );
        assert_eq!(
            reason::SW_VPN_ROUTE_UNAPPROVED.as_str(),
            sw_vpn_types::failure::reason::SW_VPN_ROUTE_UNAPPROVED
        );
        assert_eq!(
            reason::SW_VPN_FULL_TUNNEL_CONFLICT.as_str(),
            sw_vpn_types::failure::reason::SW_VPN_FULL_TUNNEL_CONFLICT
        );
    }
}
