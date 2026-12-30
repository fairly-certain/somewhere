//! Runtime-free VPN reason code string constants shared with `gateway_audit`.

/// Reason code strings emitted by pure audit helpers. Verified against `sw-family-vpn`'s
/// `sw_verb::reasons!` table by a unit test in `sw-family-vpn`.
pub mod reason {
    /// Tailscale Split DNS routes point to an offline, unknown, or non-active gateway IP.
    pub const SW_VPN_SPLIT_DNS_STALE: &str = "SW_VPN_SPLIT_DNS_STALE";
    /// The gateway's synthetic subnet route is advertised but not approved in Tailscale.
    pub const SW_VPN_ROUTE_UNAPPROVED: &str = "SW_VPN_ROUTE_UNAPPROVED";
    /// A local full-tunnel VPN route is shadowing Tailscale while split-tunneling is enabled.
    pub const SW_VPN_FULL_TUNNEL_CONFLICT: &str = "SW_VPN_FULL_TUNNEL_CONFLICT";
}
