//! Runtime-free shared VPN vocabulary, gateway ledger, CIDR, and netd wire types
//! shared between `sw-family-vpn` and `sw-vpn-host` (extracted in A4).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod challenge;
pub mod cidr;
pub mod failure;
pub mod gateway_audit;
pub mod gateway_ledger;
pub mod gateway_types;
pub mod mode;
pub mod netd;
pub mod netd_secrets;
pub mod netd_types;
pub mod netd_wire;
pub mod ovpn_sanitize;
pub mod pack_types;
pub mod profile_discover;
pub mod profile_log;
pub mod profile_store;
pub mod profiles;

/// Canonical View name folded by `sw-family-vpn`.
pub const VPN_VIEW: &str = "vpn";

pub use challenge::{allows_automatic_code, challenge_allows_auto_otp};
pub use gateway_audit::{audit_split_dns, parse_tailscale_dns_status};
pub use gateway_types::{
    BridgeSyncOptions, GatewayBridgeStatus, GatewayCapabilityCheck, GatewayHostSnapshot,
    GatewayPlacement, GatewayVerifyOptions, GatewayVerifyReport, OAuthTestStatus, SplitDnsAudit,
    SplitDnsFinding, VpnGatewayController,
};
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
pub use netd_wire::{
    NetdChallengeKind, NetdChallengeListResponse, NetdConnectPhase, NetdConnectRequest,
    NetdConnectResponse, NetdDeleteProfileResponse, NetdDialRequest, NetdDisconnectRequest,
    NetdDisconnectResponse, NetdDnsAuthToken, NetdDnsMode, NetdDnsQType, NetdDnsResolveRequest,
    NetdDnsResolveResponse, NetdDnsRuleKind, NetdDnsRulesResponse, NetdDriverCapabilities,
    NetdErrorEnvelope, NetdEvent, NetdEventType, NetdGatewayCheckStatus,
    NetdGatewayReconcileRequest, NetdGatewayVerification, NetdGatewayVerifyCheck,
    NetdGatewayVerifyResponse, NetdProfileListResponse, NetdReasonCode, NetdReplaceDnsRulesRequest,
    NetdRevokeUplinkResponse, NetdSessionEvent, NetdSessionState, NetdSessionStats,
    NetdSupplyChallengeRequest, NetdSupplyChallengeResponse, NetdSyntheticPlan,
    NetdUplinkListResponse, NetdValidationLevel, is_valid_netd_identifier,
};
pub use pack_types::{
    VpnPackBindingStatus, VpnPackProfileSummary, VpnPackRuleSummary, VpnPackSource, VpnPackSummary,
};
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
