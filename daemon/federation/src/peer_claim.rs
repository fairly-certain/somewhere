//! Additive `PeerClaim` v2 and `Peer` metadata types (Stage 7): release, protocols,
//! contexts, installed bundles, and update/quarantine status.
//!
//! All fields are optional/defaulted and omitted when empty/unset so N-1 and N+1 peers
//! interoperate cleanly.

use std::fmt;
use std::str::FromStr;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// Host role tier advertised by a federated daemon on peer claims and heartbeats.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    Server,
    #[default]
    Workstation,
    Laptop,
    EphemeralCi,
}

impl NodeRole {
    /// Canonical snake_case wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            NodeRole::Server => "server",
            NodeRole::Workstation => "workstation",
            NodeRole::Laptop => "laptop",
            NodeRole::EphemeralCi => "ephemeral_ci",
        }
    }

    /// Whether this role equals [`NodeRole::default`], used by `skip_serializing_if` for
    /// backward-compatible wire omissions.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

impl fmt::Display for NodeRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing a [`NodeRole`] string.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown node role {0:?}: expected server, workstation, laptop, or ephemeral_ci")]
pub struct ParseNodeRoleError(pub String);

impl FromStr for NodeRole {
    type Err = ParseNodeRoleError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "server" => Ok(NodeRole::Server),
            "workstation" => Ok(NodeRole::Workstation),
            "laptop" => Ok(NodeRole::Laptop),
            "ephemeral_ci" => Ok(NodeRole::EphemeralCi),
            other => Err(ParseNodeRoleError(other.to_owned())),
        }
    }
}

/// Running host release metadata advertised on `PeerClaim` v2 and `Peer`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PeerRelease {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
}

/// Protocol revision ranges advertised on `PeerClaim` v2 and `Peer`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PeerProtocols {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_min: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_max: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peers: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest: Option<u32>,
}

/// Installed capability bundle metadata advertised on `PeerClaim` v2 and `Peer`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PeerBundle {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<String>,
}

/// Host convergence and quarantine status advertised on `PeerClaim` v2 and `Peer`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PeerUpdateStatus {
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quarantined: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<Timestamp>,
}

/// Bundle of additive `PeerClaim` v2 metadata held by a daemon's [`crate::Federation`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PeerClaimV2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<PeerRelease>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocols: Option<PeerProtocols>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contexts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bundles: Vec<PeerBundle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_status: Option<PeerUpdateStatus>,
}

impl PeerClaimV2 {
    pub fn is_empty(&self) -> bool {
        self.release.is_none()
            && self.protocols.is_none()
            && self.contexts.is_empty()
            && self.bundles.is_empty()
            && self.update_status.is_none()
    }
}

/// Converts generated contract `PeerRelease` into federation [`PeerRelease`].
pub(crate) fn from_wire_claim(claim: &sw_contract::PeerClaim) -> PeerClaimV2 {
    PeerClaimV2 {
        release: claim.release.as_ref().map(|r| PeerRelease {
            version: r.version.clone(),
            channel: r.channel.clone(),
            manifest_digest: r.manifest_digest.clone(),
            platform: r.platform.clone(),
        }),
        protocols: claim.protocols.as_ref().map(|p| PeerProtocols {
            api_min: p.api_min.and_then(|v| u32::try_from(v).ok()),
            api_max: p.api_max.and_then(|v| u32::try_from(v).ok()),
            peers: p.peers.clone(),
            guest: p.guest.and_then(|v| u32::try_from(v).ok()),
        }),
        contexts: claim.contexts.clone(),
        bundles: claim
            .bundles
            .iter()
            .map(|b| PeerBundle {
                name: b.name.clone(),
                version: b.version.clone(),
                digest: b.digest.clone(),
                trust: b.trust.clone(),
            })
            .collect(),
        update_status: claim.update_status.as_ref().map(|u| PeerUpdateStatus {
            state: u.state.clone(),
            target_version: u.target_version.clone(),
            quarantined: u.quarantined.clone(),
            last_error: u.last_error.clone(),
            updated_at: u.updated_at,
        }),
    }
}

/// Resolves wire [`sw_contract::NodeRole`] to [`NodeRole`].
pub(crate) fn node_role_from_wire(role: sw_contract::NodeRole) -> NodeRole {
    match role {
        sw_contract::NodeRole::Server => NodeRole::Server,
        sw_contract::NodeRole::Workstation => NodeRole::Workstation,
        sw_contract::NodeRole::Laptop => NodeRole::Laptop,
        sw_contract::NodeRole::EphemeralCi => NodeRole::EphemeralCi,
    }
}

/// Formats `claim` into the wire `PeerClaim` JSON object plus additive peer fields.
pub(crate) fn build_hello_response(
    claim: &crate::peers::Claim,
    protocol_name: &str,
    protocol_rev: &str,
    contract_version: u32,
) -> Result<(serde_json::Value, bool), sw_kernel::EffectError> {
    let mut answer = serde_json::json!({
        "daemon": claim.daemon,
        "epoch": claim.epoch,
        "build": claim.build,
        "api": {"min": contract_version, "max": contract_version},
        "protocol": {protocol_name: protocol_rev},
        "display_name": claim.display_name,
        "endpoints": claim.endpoints,
        "heartbeat_at": claim.heartbeat_at,
    });
    if let Some(obj) = answer.as_object_mut() {
        if !claim.node_role.is_default() {
            obj.insert("node_role".into(), serde_json::json!(claim.node_role));
        }
        if let Some(release) = &claim.release {
            obj.insert("release".into(), serde_json::json!(release));
        }
        if let Some(protocols) = &claim.protocols {
            obj.insert("protocols".into(), serde_json::json!(protocols));
        }
        if !claim.contexts.is_empty() {
            obj.insert("contexts".into(), serde_json::json!(claim.contexts));
        }
        if !claim.bundles.is_empty() {
            obj.insert("bundles".into(), serde_json::json!(claim.bundles));
        }
        if let Some(update_status) = &claim.update_status {
            obj.insert("update_status".into(), serde_json::json!(update_status));
        }
        if !claim.account_scopes.is_empty() {
            obj.insert(
                "account_scopes".into(),
                serde_json::json!(claim.account_scopes),
            );
        }
        if claim.draining {
            obj.insert("draining".into(), serde_json::json!(true));
        }
        if let Some(seq) = claim.lifecycle_seq {
            obj.insert("lifecycle_seq".into(), serde_json::json!(seq));
        }
    }
    let has_additive =
        !claim.account_scopes.is_empty() || claim.draining || claim.lifecycle_seq.is_some();
    Ok((answer, has_additive))
}
