//! Canonical `sw.net.v1` wire enums, stats, synthetic plan, events, and request/response
//! envelopes matching `contract/sw-net-v1/sw-net-v1.schema.json`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::netd_types::{
    NetdChallenge, NetdDnsRule, NetdErrorBody, NetdGatewayStatus, NetdProfileStatus, NetdStatus,
    NetdUplinkGrant, null_as_default,
};

/// Returns `true` if `raw` satisfies the `sw.net.v1` `Identifier` grammar
/// (`^[a-z0-9][a-z0-9_-]{0,62}$`).
#[must_use]
pub fn is_valid_netd_identifier(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if bytes.len() > 63 || !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// Closed set of canonical `SW_NET_*` error codes declared by `sw.net.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum NetdReasonCode {
    #[serde(rename = "SW_NET_AUTH_REQUIRED")]
    AuthRequired,
    #[serde(rename = "SW_NET_CHALLENGE_EXPIRED")]
    ChallengeExpired,
    #[serde(rename = "SW_NET_CHALLENGE_CONSUMED")]
    ChallengeConsumed,
    #[serde(rename = "SW_NET_SECRET_IN_CONFIG")]
    SecretInConfig,
    #[serde(rename = "SW_NET_TUNNEL_DOWN")]
    TunnelDown,
    #[serde(rename = "SW_NET_LEAK_BLOCKED")]
    LeakBlocked,
    #[serde(rename = "SW_NET_POLICY_DENIED")]
    PolicyDenied,
    #[serde(rename = "SW_NET_DNS_CONFLICT")]
    DnsConflict,
    #[serde(rename = "SW_NET_DRIVER_UNSUPPORTED")]
    DriverUnsupported,
    #[serde(rename = "SW_NET_HELPER_REQUIRED")]
    HelperRequired,
    #[serde(rename = "SW_NET_SLICE_EXHAUSTED")]
    SliceExhausted,
    #[serde(rename = "SW_NET_MAPPING_EXHAUSTED")]
    MappingExhausted,
    #[serde(rename = "SW_NET_UNAUTHORIZED_PEER")]
    UnauthorizedPeer,
    #[serde(rename = "SW_NET_CONFLICT")]
    Conflict,
    #[serde(rename = "SW_NET_IDEMPOTENCY_MISMATCH")]
    IdempotencyMismatch,
    #[serde(rename = "SW_NET_MTU_EXCEEDED")]
    MtuExceeded,
    #[serde(rename = "SW_NET_NOT_FOUND")]
    NotFound,
    #[serde(rename = "SW_NET_INVALID_ARGUMENT")]
    InvalidArgument,
    #[serde(rename = "SW_NET_AUTH_FAILED")]
    AuthFailed,
    #[serde(rename = "SW_NET_ENDPOINT_UNRESOLVED")]
    EndpointUnresolved,
    #[serde(rename = "SW_NET_SERVER_UNREACHABLE")]
    ServerUnreachable,
    #[serde(rename = "SW_NET_TUNNEL_SETUP_FAILED")]
    TunnelSetupFailed,
    #[serde(rename = "SW_NET_CERTIFICATE_INVALID")]
    CertificateInvalid,
}

impl NetdReasonCode {
    /// All 23 canonical `SW_NET_*` reason codes in schema order.
    pub const ALL: &'static [Self] = &[
        Self::AuthRequired,
        Self::ChallengeExpired,
        Self::ChallengeConsumed,
        Self::SecretInConfig,
        Self::TunnelDown,
        Self::LeakBlocked,
        Self::PolicyDenied,
        Self::DnsConflict,
        Self::DriverUnsupported,
        Self::HelperRequired,
        Self::SliceExhausted,
        Self::MappingExhausted,
        Self::UnauthorizedPeer,
        Self::Conflict,
        Self::IdempotencyMismatch,
        Self::MtuExceeded,
        Self::NotFound,
        Self::InvalidArgument,
        Self::AuthFailed,
        Self::EndpointUnresolved,
        Self::ServerUnreachable,
        Self::TunnelSetupFailed,
        Self::CertificateInvalid,
    ];

    /// Canonical wire string (`SW_NET_*`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthRequired => "SW_NET_AUTH_REQUIRED",
            Self::ChallengeExpired => "SW_NET_CHALLENGE_EXPIRED",
            Self::ChallengeConsumed => "SW_NET_CHALLENGE_CONSUMED",
            Self::SecretInConfig => "SW_NET_SECRET_IN_CONFIG",
            Self::TunnelDown => "SW_NET_TUNNEL_DOWN",
            Self::LeakBlocked => "SW_NET_LEAK_BLOCKED",
            Self::PolicyDenied => "SW_NET_POLICY_DENIED",
            Self::DnsConflict => "SW_NET_DNS_CONFLICT",
            Self::DriverUnsupported => "SW_NET_DRIVER_UNSUPPORTED",
            Self::HelperRequired => "SW_NET_HELPER_REQUIRED",
            Self::SliceExhausted => "SW_NET_SLICE_EXHAUSTED",
            Self::MappingExhausted => "SW_NET_MAPPING_EXHAUSTED",
            Self::UnauthorizedPeer => "SW_NET_UNAUTHORIZED_PEER",
            Self::Conflict => "SW_NET_CONFLICT",
            Self::IdempotencyMismatch => "SW_NET_IDEMPOTENCY_MISMATCH",
            Self::MtuExceeded => "SW_NET_MTU_EXCEEDED",
            Self::NotFound => "SW_NET_NOT_FOUND",
            Self::InvalidArgument => "SW_NET_INVALID_ARGUMENT",
            Self::AuthFailed => "SW_NET_AUTH_FAILED",
            Self::EndpointUnresolved => "SW_NET_ENDPOINT_UNRESOLVED",
            Self::ServerUnreachable => "SW_NET_SERVER_UNREACHABLE",
            Self::TunnelSetupFailed => "SW_NET_TUNNEL_SETUP_FAILED",
            Self::CertificateInvalid => "SW_NET_CERTIFICATE_INVALID",
        }
    }

    /// Parses a canonical `SW_NET_*` code string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.as_str() == raw)
    }
}

/// Top-level JSON error envelope `{ "error": NetError }`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdErrorEnvelope {
    pub error: NetdErrorBody,
}

/// Driver verification level reported in [`NetdDriverCapabilities`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetdValidationLevel {
    RealHandshake,
    FramedLoopback,
    EnrollOnly,
    Unverified,
}

/// Capability matrix reported per driver in `GET /v1/hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdDriverCapabilities {
    pub tcp: bool,
    pub udp: bool,
    pub dns_udp: bool,
    pub dns_tcp: bool,
    pub ipv6: bool,
    pub numeric_dial: bool,
    pub inner_mtu: u64,
    pub validation: NetdValidationLevel,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub supported_modes: Vec<String>,
}

/// Canonical RFC 2544 synthetic IPv4 allocation plan reported in `GET /v1/hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdSyntheticPlan {
    pub supernet: String,
    pub local_advertised: String,
    pub local_slot_count: u64,
    pub local_slot_prefix_bits: u64,
    pub cloud_advertised: String,
    pub host_local: String,
    pub host_local_slice_count: u64,
    pub host_local_slice_bits: u64,
    pub usable_per_slice: u64,
}

impl NetdSyntheticPlan {
    /// Returns the fixed `sw.net.v1` RFC 2544 plan required by `sw-net-v1.schema.json`.
    #[must_use]
    pub fn canonical() -> Self {
        Self {
            supernet: "198.18.0.0/15".to_owned(),
            local_advertised: "198.18.0.0/17".to_owned(),
            local_slot_count: 8,
            local_slot_prefix_bits: 20,
            cloud_advertised: "198.18.128.0/17".to_owned(),
            host_local: "198.19.0.0/16".to_owned(),
            host_local_slice_count: 64,
            host_local_slice_bits: 22,
            usable_per_slice: 1022,
        }
    }
}

/// DNS routing mode enum in `sw.net.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetdDnsMode {
    Split,
    VpnOnly,
    Bypass,
}

/// Tunnel lifecycle state enum in `sw.net.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetdSessionState {
    Disconnected,
    DisconnectedGuarded,
    Connecting,
    NeedsAuth,
    Connected,
    Reconnecting,
    Failed,
}

/// Step reached by an in-progress tunnel attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetdConnectPhase {
    Resolving,
    Contacting,
    Authenticating,
    Configuring,
    SettingUp,
    Reconnecting,
}

/// Traffic and handshake counters embedded in [`NetdProfileStatus`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdSessionStats {
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub rx_packets: u64,
    #[serde(default)]
    pub tx_packets: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_handshake: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected_at: Option<String>,
    #[serde(default)]
    pub inner_mtu: u64,
}

/// Interactive challenge kind enum in `sw.net.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetdChallengeKind {
    Totp,
    Passphrase,
    SamlUrl,
    Token,
}

/// Split-DNS rule match kind enum in `sw.net.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetdDnsRuleKind {
    Exact,
    Wildcard,
    Suffix,
}

/// Supported DNS query types in `sw.net.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetdDnsQType {
    A,
    AAAA,
}

/// Gateway verification status enum in `sw.net.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetdGatewayVerification {
    Verified,
    Unverified,
    Failed,
}

/// Individual gateway verification check outcome in `sw.net.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetdGatewayCheckStatus {
    Pass,
    Fail,
    Unverified,
}

/// NDJSON event discriminator in `GET /v1/events`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetdEventType {
    SnapshotReset,
    ProfileUpserted,
    ProfileDeleted,
    ProfileState,
    ChallengeIssued,
    ChallengeSupplied,
    DnsRulesUpdated,
    UplinkCreated,
    UplinkRevoked,
    GatewayUpdated,
}

/// Response payload for `GET /v1/profiles`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdProfileListResponse {
    #[serde(default, deserialize_with = "null_as_default")]
    pub profiles: Vec<NetdProfileStatus>,
    #[serde(default)]
    pub policy_rev: u64,
}

/// Response payload for `DELETE /v1/profiles/{id}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdDeleteProfileResponse {
    #[serde(default)]
    pub deleted: bool,
    #[serde(default)]
    pub profile_id: String,
}

/// Request payload for `POST /v1/profiles/{id}/connect`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdConnectRequest {
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub secrets: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
}

/// Request payload for `POST /v1/profiles/{id}/disconnect`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdDisconnectRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
}

/// Response payload for `POST /v1/profiles/{id}/disconnect`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdDisconnectResponse {
    pub profile: NetdProfileStatus,
}

/// Session transition event embedded in [`NetdConnectResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdSessionEvent {
    pub profile_id: String,
    pub session_id: String,
    pub attempt_id: String,
    pub state: NetdSessionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<NetdConnectPhase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<NetdChallenge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<NetdErrorBody>,
    pub at: String,
}

/// Canonical response payload for `POST /v1/profiles/{id}/connect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdConnectResponse {
    pub event: NetdSessionEvent,
    pub profile: NetdProfileStatus,
}

/// Response payload for `GET /v1/challenges`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdChallengeListResponse {
    #[serde(default, deserialize_with = "null_as_default")]
    pub challenges: Vec<NetdChallenge>,
}

/// Request payload for `POST /v1/challenges/{id}/supply`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdSupplyChallengeRequest {
    pub attempt_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_instance_id: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub secrets: BTreeMap<String, String>,
}

/// Response payload for `POST /v1/challenges/{id}/supply`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdSupplyChallengeResponse {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub challenge_id: String,
}

/// Response payload for `GET /v1/dns/rules` and `PUT /v1/dns/rules`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdDnsRulesResponse {
    #[serde(default)]
    pub revision: u64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub rules: Vec<NetdDnsRule>,
}

/// Request payload for `PUT /v1/dns/rules`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdReplaceDnsRulesRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub rules: Vec<NetdDnsRule>,
}

/// Request payload for `POST /v1/dns/resolve`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdDnsResolveRequest {
    pub qname: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qtype: Option<NetdDnsQType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<NetdDnsMode>,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub allow_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocate_synthetic: Option<bool>,
}

/// Authorisation token returned by `POST /v1/dns/resolve`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdDnsAuthToken {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<String>,
    pub profile_id: String,
    pub session_id: String,
    pub policy_rev: u64,
    pub canonical_qname: String,
    pub single_use: bool,
    pub cached: bool,
    pub expires_at: String,
}

/// Response payload for `POST /v1/dns/resolve`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdDnsResolveResponse {
    pub canonical_qname: String,
    pub qtype: String,
    pub profile_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub rcode: String,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub addrs: Vec<String>,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub cname_chain: Vec<String>,
    pub effective_ttl_seconds: u64,
    pub used_tcp: bool,
    pub from_cache: bool,
    pub token: NetdDnsAuthToken,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synthetic_ip: Option<String>,
}

/// Response payload for `GET /v1/uplinks`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdUplinkListResponse {
    #[serde(default, deserialize_with = "null_as_default")]
    pub uplinks: Vec<NetdUplinkGrant>,
}

/// Response payload for `DELETE /v1/uplinks/{id}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdRevokeUplinkResponse {
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub uplink_id: String,
}

/// Request payload for uplink dial operations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdDialRequest {
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub allow_hosts: Vec<String>,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub allow_cidrs: Vec<String>,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub allow_diagnostic_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qtype: Option<NetdDnsQType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_datagram_bytes: Option<u32>,
}

/// Request payload for `POST /v1/gateway/reconcile`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdGatewayReconcileRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dry_run: Option<bool>,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Map::is_empty"
    )]
    pub config: Map<String, Value>,
}

/// Individual check row returned by `POST /v1/gateway/verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdGatewayVerifyCheck {
    pub name: String,
    pub status: NetdGatewayCheckStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Response payload for `POST /v1/gateway/verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdGatewayVerifyResponse {
    pub verification: NetdGatewayVerification,
    #[serde(default, deserialize_with = "null_as_default")]
    pub checks: Vec<NetdGatewayVerifyCheck>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub checked_at: String,
}

/// NDJSON event frame emitted by `GET /v1/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdEvent {
    #[serde(rename = "type")]
    pub event_type: NetdEventType,
    pub instance_id: String,
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_rev: Option<u64>,
    pub at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Box<NetdStatus>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<NetdSessionState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<NetdConnectPhase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<NetdChallenge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uplink: Option<NetdUplinkGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uplink_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<NetdGatewayStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<NetdErrorBody>,
}
