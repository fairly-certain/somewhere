//! Lenient N-1 / N+1 wire types for Stage 7 fleet convergence (`PeerClaim` v2, `Peer`
//! additive metadata, `updates` View `quarantine:*` / `snooze:*` rows, and `RiskTierAutonomy`).

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::core::parse_rfc3339;
use crate::updates::{UpdateChannel, UpdateState};

pub(crate) fn default_on_null<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(
    d: D,
) -> std::result::Result<T, D::Error> {
    Option::<T>::deserialize(d).map(Option::unwrap_or_default)
}

pub(crate) fn deserialize_lenient_vec<'de, D: Deserializer<'de>, T: serde::de::DeserializeOwned>(
    d: D,
) -> std::result::Result<Vec<T>, D::Error> {
    let Some(items) = Option::<Vec<Value>>::deserialize(d)? else {
        return Ok(Vec::new());
    };
    Ok(items
        .into_iter()
        .filter_map(|v| serde_json::from_value(v).ok())
        .collect())
}

/// Host role tier (`NodeRole`), preserving unknown future roles for N+1 tolerance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerNodeRole {
    Server,
    Workstation,
    Laptop,
    EphemeralCi,
    Unknown(String),
}

impl PeerNodeRole {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Server => "server",
            Self::Workstation => "workstation",
            Self::Laptop => "laptop",
            Self::EphemeralCi => "ephemeral_ci",
            Self::Unknown(other) => other.as_str(),
        }
    }
}

impl Default for PeerNodeRole {
    fn default() -> Self {
        Self::Unknown(String::new())
    }
}

impl fmt::Display for PeerNodeRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for PeerNodeRole {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for PeerNodeRole {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Ok(match Option::<String>::deserialize(d)? {
            Some(s) => match s.as_str() {
                "server" => Self::Server,
                "workstation" => Self::Workstation,
                "laptop" => Self::Laptop,
                "ephemeral_ci" => Self::EphemeralCi,
                _ => Self::Unknown(s),
            },
            None => Self::default(),
        })
    }
}

/// Running host release metadata advertised on `PeerClaim` v2 and `Peer`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerRelease {
    #[serde(deserialize_with = "default_on_null")]
    pub version: String,
    pub channel: Option<UpdateChannel>,
    pub manifest_digest: Option<String>,
    pub platform: Option<String>,
}

/// Protocol revision ranges advertised on `PeerClaim` v2 and `Peer`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerProtocols {
    pub api_min: Option<u32>,
    pub api_max: Option<u32>,
    pub peers: Option<String>,
    pub guest: Option<u32>,
}

/// Installed capability bundle metadata advertised on `PeerClaim` v2 and `Peer`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerBundle {
    #[serde(deserialize_with = "default_on_null")]
    pub name: String,
    #[serde(deserialize_with = "default_on_null")]
    pub version: String,
    pub digest: Option<String>,
    pub trust: Option<String>,
}

/// Host convergence and quarantine status advertised on `PeerClaim` v2 and `Peer`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerUpdateStatus {
    #[serde(deserialize_with = "default_on_null")]
    pub state: UpdateState,
    pub target_version: Option<String>,
    #[serde(deserialize_with = "deserialize_lenient_vec")]
    pub quarantined: Vec<String>,
    pub last_error: Option<String>,
    pub updated_at: Option<String>,
}

/// Leniently decoded `PeerClaim` v2 payload from `/v1/peers/hello`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerClaimV2 {
    #[serde(deserialize_with = "default_on_null")]
    pub daemon: String,
    #[serde(deserialize_with = "default_on_null")]
    pub epoch: u64,
    #[serde(deserialize_with = "default_on_null")]
    pub build: String,
    pub display_name: Option<String>,
    #[serde(deserialize_with = "deserialize_lenient_vec")]
    pub endpoints: Vec<String>,
    pub heartbeat_at: Option<String>,
    pub node_role: Option<PeerNodeRole>,
    pub release: Option<PeerRelease>,
    pub protocols: Option<PeerProtocols>,
    #[serde(deserialize_with = "deserialize_lenient_vec")]
    pub contexts: Vec<String>,
    #[serde(deserialize_with = "deserialize_lenient_vec")]
    pub bundles: Vec<PeerBundle>,
    pub update_status: Option<PeerUpdateStatus>,
}

/// Leniently decoded row of the `peers` View (`Peer` + additive Stage 7 metadata).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerRow {
    #[serde(deserialize_with = "default_on_null")]
    pub daemon: String,
    #[serde(deserialize_with = "default_on_null")]
    pub epoch: u64,
    #[serde(deserialize_with = "default_on_null")]
    pub node: String,
    pub address: Option<String>,
    pub build: Option<String>,
    pub display_name: Option<String>,
    pub login: Option<String>,
    #[serde(deserialize_with = "deserialize_lenient_vec")]
    pub roles: Vec<String>,
    #[serde(deserialize_with = "deserialize_lenient_vec")]
    pub endpoints: Vec<String>,
    #[serde(deserialize_with = "default_on_null")]
    pub enrolled_at: String,
    #[serde(rename = "self", deserialize_with = "default_on_null")]
    pub is_self: bool,
    pub revoked_at: Option<String>,
    pub quarantined: Option<Value>,
    pub node_role: Option<PeerNodeRole>,
    pub release: Option<PeerRelease>,
    pub protocols: Option<PeerProtocols>,
    #[serde(deserialize_with = "deserialize_lenient_vec")]
    pub contexts: Vec<String>,
    #[serde(deserialize_with = "deserialize_lenient_vec")]
    pub bundles: Vec<PeerBundle>,
    pub update_status: Option<PeerUpdateStatus>,
}

/// Leniently decoded `quarantine:<version>` row from the `updates` View.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct QuarantineRow {
    #[serde(deserialize_with = "default_on_null")]
    pub key: String,
    #[serde(deserialize_with = "default_on_null")]
    pub kind: String,
    #[serde(deserialize_with = "default_on_null")]
    pub version: String,
    pub manifest_digest: Option<String>,
    #[serde(deserialize_with = "default_on_null")]
    pub quarantined: bool,
    #[serde(deserialize_with = "default_on_null")]
    pub reason: String,
    #[serde(deserialize_with = "default_on_null")]
    pub updated_at: String,
}

/// Leniently decoded `snooze:<operation>` row from the `updates` View.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SnoozeRow {
    #[serde(deserialize_with = "default_on_null")]
    pub key: String,
    #[serde(deserialize_with = "default_on_null")]
    pub kind: String,
    #[serde(deserialize_with = "default_on_null")]
    pub operation: String,
    #[serde(deserialize_with = "default_on_null")]
    pub until: String,
    #[serde(deserialize_with = "default_on_null")]
    pub snoozed_at: String,
    pub snoozed_by: Option<String>,
    #[serde(deserialize_with = "default_on_null")]
    pub reason: String,
}

impl SnoozeRow {
    /// True when `until` parses as an RFC 3339 timestamp strictly after `now_ms`.
    pub fn is_active(&self, now_ms: i64) -> bool {
        parse_rfc3339(&self.until).is_some_and(|until_ms| until_ms > now_ms)
    }
}

/// Fleet convergence autonomy posture across risk tiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTierAutonomy {
    CanaryAuto,
    ScopedAuto,
    #[default]
    #[serde(other)]
    Advisory,
}

impl RiskTierAutonomy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Advisory => "advisory",
            Self::CanaryAuto => "canary_auto",
            Self::ScopedAuto => "scoped_auto",
        }
    }

    pub fn allows_auto_wave(self, wave: &str) -> bool {
        match self {
            Self::Advisory => false,
            Self::CanaryAuto => wave == "canary",
            Self::ScopedAuto => matches!(
                wave,
                "canary" | "gateways" | "hosts_bundles" | "sandboxes" | "clients"
            ),
        }
    }

    pub fn requires_approval(self, wave: &str) -> bool {
        !self.allows_auto_wave(wave)
    }
}

/// Scoped autonomy configuration governing automatic vs operator-approved convergence waves.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RiskTierAutonomyConfig {
    pub tier: RiskTierAutonomy,
    #[serde(deserialize_with = "deserialize_lenient_vec")]
    pub allowed_contexts: Vec<String>,
    #[serde(deserialize_with = "deserialize_lenient_vec")]
    pub allowed_channels: Vec<UpdateChannel>,
    pub max_batch_size: Option<u32>,
}

impl RiskTierAutonomyConfig {
    pub fn allows(
        &self,
        wave: &str,
        context: Option<&str>,
        channel: Option<&UpdateChannel>,
    ) -> bool {
        self.tier.allows_auto_wave(wave)
            && (self.allowed_contexts.is_empty()
                || context.is_some_and(|ctx| self.allowed_contexts.iter().any(|c| c == ctx)))
            && (self.allowed_channels.is_empty()
                || channel.is_some_and(|ch| self.allowed_channels.iter().any(|c| c == ch)))
    }
}
