//! Wire data structures and `LiveProfileStatus` projection for `sw.net.v1` (`sw-netd`).

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use crate::netd_wire::{NetdReasonCode, NetdSessionStats, NetdSyntheticPlan};
use crate::profiles::LiveProfileStatus;

/// Canonical `sw-netd` wire protocol identifier returned by `GET /v1/hello`.
pub const NETD_PROTOCOL: &str = "sw.net.v1"; // ast-grep-ignore: no-capability-literal-rust -- sw-netd wire protocol identifier, not a swd capability

pub(crate) fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Handshake metadata returned by `GET /v1/hello`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdHello {
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub daemon_instance_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synthetic_plan: Option<NetdSyntheticPlan>,
    #[serde(default)]
    pub seq: u64,
    #[serde(default)]
    pub policy_rev: u64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub drivers: BTreeMap<String, Value>,
}

/// Strictly secret-free, persistable profile metadata on `sw.net.v1`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdProfileMeta {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    pub driver: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_mode: Option<String>,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub dns_servers: Vec<String>,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub domains: Vec<String>,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub routes: Vec<String>,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub allow_hosts: Vec<String>,
    #[serde(default)]
    pub kill_switch: bool,
    #[serde(default)]
    pub auto_reconnect: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub secret_refs: BTreeMap<String, String>,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Map::is_empty"
    )]
    pub config: Map<String, Value>,
    #[serde(default)]
    pub revision: u64,
}

/// Request payload for `PUT /v1/profiles/{id}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdUpsertProfileRequest {
    #[serde(flatten)]
    pub meta: NetdProfileMeta,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
}

/// Structured error detail returned by `sw-netd` in error envelopes and [`NetdProfileStatus`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdErrorBody {
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_action: Option<String>,
}

impl NetdErrorBody {
    /// Parses `self.code` into the closed `sw.net.v1` [`NetdReasonCode`] enum when known.
    #[must_use]
    pub fn parsed_code(&self) -> Option<NetdReasonCode> {
        NetdReasonCode::parse(&self.code)
    }
}

/// Live session status paired with persistable [`NetdProfileMeta`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdProfileStatus {
    pub meta: NetdProfileMeta,
    #[serde(default)]
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<NetdErrorBody>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase_since: Option<String>,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub pushed_dns: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub stats: NetdSessionStats,
}

/// Single-use, attempt-bound interactive authentication challenge.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdChallenge {
    pub id: String,
    #[serde(default)]
    pub daemon_instance_id: String,
    #[serde(default)]
    pub profile_id: String,
    #[serde(default)]
    pub attempt_id: String,
    #[serde(default)]
    pub responder_uid: i64,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub prompt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub created_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expires_at: String,
}

/// Immutable per-sandbox data-plane uplink grant returned by `sw-netd`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdUplinkGrant {
    pub uplink_id: String,
    #[serde(default)]
    pub profile_id: String,
    #[serde(default)]
    pub socket_path: String,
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
    #[serde(default)]
    pub reject_quic: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// Request payload for `POST /v1/uplinks`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdCreateUplinkRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uplink_id: Option<String>,
    pub profile_id: String,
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
    #[serde(default)]
    pub reject_quic: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
}

/// Split-DNS routing rule for `PUT /v1/dns/rules`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdDnsRule {
    #[serde(rename = "pattern", alias = "suffix")]
    pub suffix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical: Option<String>,
    #[serde(
        rename = "kind",
        alias = "mode",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub mode: String,
    #[serde(
        rename = "profile_id",
        alias = "owner_profile_id",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub owner_profile_id: Option<String>,
    #[serde(default)]
    pub priority: i32,
}

/// Split-Tunnel Gateway status embedded in [`NetdStatus`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdGatewayStatus {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement: Option<String>,
    #[serde(default)]
    pub verification: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

/// Full control-plane snapshot returned by `GET /v1/status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdStatus {
    #[serde(default)]
    pub daemon_instance_id: String,
    #[serde(default)]
    pub seq: u64,
    #[serde(default)]
    pub policy_rev: u64,
    #[serde(default)]
    pub dns_revision: u64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub profiles: Vec<NetdProfileStatus>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub dns_rules: Vec<NetdDnsRule>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub challenges: Vec<NetdChallenge>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub uplinks: Vec<NetdUplinkGrant>,
    #[serde(default)]
    pub gateway: NetdGatewayStatus,
}

pub(crate) fn project_live_status(
    profile: NetdProfileStatus,
    challenges: &[NetdChallenge],
) -> LiveProfileStatus {
    let meta = profile.meta;
    let driver = if meta.driver == "hostiface" {
        "host-interface".to_owned()
    } else {
        meta.driver
    };
    let state = match profile.state.as_str() {
        "needs_auth" => "needs_code",
        "reconnecting" => "connecting",
        "disconnected_guarded" | "" => "disconnected",
        other => other,
    }
    .to_owned();

    let preferred_attempt = profile.attempt_id.as_deref().filter(|s| !s.is_empty());
    let matched_challenge = preferred_attempt
        .and_then(|att| {
            challenges
                .iter()
                .find(|c| c.profile_id == meta.id && c.attempt_id == att)
        })
        .or_else(|| challenges.iter().find(|c| c.profile_id == meta.id));

    let attempt_id = matched_challenge
        .map(|c| c.attempt_id.as_str())
        .filter(|s| !s.is_empty())
        .or(preferred_attempt)
        .unwrap_or("")
        .to_owned();
    let challenge_kind = matched_challenge
        .map(|c| c.kind.clone())
        .unwrap_or_default();
    let challenge_url = matched_challenge
        .and_then(|c| c.url.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("")
        .to_owned();
    let challenge_prompt = match matched_challenge {
        Some(ch) => {
            let prompt = ch.prompt.trim();
            if !challenge_url.is_empty() && !prompt.contains(challenge_url.as_str()) {
                if prompt.is_empty() {
                    challenge_url.clone()
                } else {
                    format!("{prompt} ({challenge_url})")
                }
            } else {
                ch.prompt.clone()
            }
        }
        None => String::new(),
    };
    let pushed_dns = if profile.pushed_dns.is_empty() {
        meta.dns_servers
    } else {
        profile.pushed_dns
    };
    let error = profile.error.unwrap_or_default();
    let problem_code = error.code.trim().to_owned();
    let mut problem = match error.message.trim() {
        "" => problem_code.clone(),
        message => message.to_owned(),
    };
    if problem.is_empty() && profile.state == "disconnected_guarded" {
        problem = "disconnected_guarded (kill-switch active)".to_owned();
    }

    LiveProfileStatus {
        id: meta.id,
        driver,
        state,
        default: config_bool(&meta.config, "compat_default"),
        endpoint: meta.endpoint.unwrap_or_default(),
        addresses: config_string_list(&meta.config, "local_addresses"),
        domains: meta.domains,
        routes: meta.routes,
        pushed_dns,
        socks_addr: config_str(&meta.config, "compat_socks_listen"),
        http_addr: config_str(&meta.config, "compat_http_listen"),
        mfa_mode: config_str(&meta.config, "mfa_mode"),
        routing_mode: config_str(&meta.config, "compat_routing_mode"),
        attempt_id,
        challenge_kind,
        challenge_url,
        challenge_prompt,
        problem,
        problem_code,
        next_action: error.next_action.unwrap_or_default(),
        phase: profile.phase.unwrap_or_default(),
        phase_since: profile.phase_since.unwrap_or_default(),
    }
}

fn config_str(cfg: &Map<String, Value>, key: &str) -> String {
    cfg.get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

fn config_bool(cfg: &Map<String, Value>, key: &str) -> bool {
    cfg.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn config_string_list(cfg: &Map<String, Value>, key: &str) -> Vec<String> {
    cfg.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn select_challenge(
    challenges: Vec<NetdChallenge>,
    profile_id: &str,
    attempt_id: Option<&str>,
) -> Result<NetdChallenge, String> {
    let matching: Vec<NetdChallenge> = challenges
        .into_iter()
        .filter(|c| c.profile_id == profile_id)
        .collect();
    if let Some(att) = attempt_id.map(str::trim).filter(|s| !s.is_empty()) {
        return matching
            .into_iter()
            .find(|c| c.attempt_id == att)
            .ok_or_else(|| {
                format!(
                    "SW_NET_NOT_FOUND: no active challenge for profile {profile_id:?} matching attempt_id {att:?}"
                )
            });
    }
    match matching.len() {
        0 => Err(format!(
            "SW_NET_NOT_FOUND: no active challenge for profile {profile_id:?}"
        )),
        1 => matching.into_iter().next().ok_or_else(|| {
            format!("SW_NET_NOT_FOUND: no active challenge for profile {profile_id:?}")
        }),
        _ => Err(format!(
            "SW_NET_CONFLICT: multiple active challenges for profile {profile_id:?}; attempt_id is required"
        )),
    }
}

pub(crate) fn normalize_dns_rule_kind<'a>(suffix: &str, mode: &'a str) -> Option<&'a str> {
    if suffix.trim().starts_with("*.") {
        return Some("wildcard");
    }
    let trimmed = mode.trim();
    if trimmed.is_empty() {
        None
    } else if trimmed.eq_ignore_ascii_case("exact") {
        Some("exact")
    } else if trimmed.eq_ignore_ascii_case("wildcard") {
        Some("wildcard")
    } else if trimmed.eq_ignore_ascii_case("suffix")
        || trimmed.eq_ignore_ascii_case("split")
        || trimmed.eq_ignore_ascii_case("vpn_only")
        || trimmed.eq_ignore_ascii_case("bypass")
    {
        Some("suffix")
    } else {
        Some(trimmed)
    }
}

pub(crate) fn decode_error_envelope(status: u16, body: &[u8]) -> String {
    #[derive(Deserialize)]
    struct Envelope {
        error: NetdErrorBody,
    }

    let format_body = |err: NetdErrorBody| -> String {
        let mut out = if let Some(pid) = err.profile_id.as_deref().filter(|s| !s.is_empty()) {
            format!("{} ({pid}): {}", err.code, err.message)
        } else {
            format!("{}: {}", err.code, err.message)
        };
        if let Some(next) = err.next_action.as_deref().filter(|s| !s.is_empty()) {
            out.push_str(" [next_action: ");
            out.push_str(next);
            out.push(']');
        }
        out
    };

    if let Ok(env) = serde_json::from_slice::<Envelope>(body)
        && !env.error.code.is_empty()
    {
        return format_body(env.error);
    }
    if let Ok(direct) = serde_json::from_slice::<NetdErrorBody>(body)
        && !direct.code.is_empty()
    {
        return format_body(direct);
    }
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        format!("sw.net.v1 HTTP {status}")
    } else {
        format!("sw.net.v1 HTTP {status}: {trimmed}")
    }
}

pub(crate) fn encode_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}
