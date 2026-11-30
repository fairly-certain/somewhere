//! The network path role (docs/proposals/forge/core-platform/facts-and-offers.md, F2):
//! five fixed verbs (`inspect`, `establish`, `verify`, `release`, `lookup`), manifest
//! declaration (`network_role`), guest-side command verification seam (`GuestRunner`), and
//! the [`NetworkKind`] trait implemented by network path kinds (`routed`, `ssh-forward`,
//! `tailscale-guest`, `host-routes`, `host-gateway`, etc.).

use std::collections::BTreeSet;
use std::future::Future;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compute::{ProviderError, RunOutput};
use sw_conditions::{Carries, Offer};
use sw_kernel_types::{EffectFuture, ProviderClass};

use crate::role::RoleError;

/// The five verbs of the network path role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkVerb {
    Inspect,
    Establish,
    Verify,
    Release,
    Lookup,
}

impl NetworkVerb {
    pub const ALL: &'static [NetworkVerb] = &[
        Self::Inspect,
        Self::Establish,
        Self::Verify,
        Self::Release,
        Self::Lookup,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::Establish => "establish",
            Self::Verify => "verify",
            Self::Release => "release",
            Self::Lookup => "lookup",
        }
    }
}

/// One service endpoint required by a guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceTarget {
    pub service: String,
    pub host: String,
    pub port: u16,
    pub protocol: String,
    pub dns: String,
}

/// One resource owned or observed on a guest or path (e.g. a forward, host entry, or guest node).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedResource {
    pub id: String,
    pub kind: String,
    /// Attempt key that created and owns this resource (decision 8: release touches only its own).
    pub owner_attempt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Request to `establish` a network path for one guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkEstablishRequest {
    pub guest: String,
    pub scope: String,
    pub services: Vec<ServiceTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
}

/// Request to `verify` connectivity **from the guest**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkVerifyRequest {
    pub guest: String,
    pub scope: String,
    pub services: Vec<ServiceTarget>,
}

/// Per-service verification answer produced by running a probe inside the guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyRow {
    pub service: String,
    pub protocol: String,
    pub dns: String,
    pub holds: bool,
    pub evidence: String,
}

/// Request to `release` owned resources created by `attempt_key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkReleaseRequest {
    pub guest: String,
    pub scope: String,
}

/// Result of `lookup` for an earlier `establish` or `release` attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum NetworkLookupResult {
    Established { resources: Vec<OwnedResource> },
    Released,
    Absent,
}

/// Seam through which a network kind runs commands **inside the guest** (via compute's `run`
/// verb in production, or a recording runner in conformance).
pub trait GuestRunner: Send + Sync + std::fmt::Debug {
    fn run_in_guest<'a>(
        &'a self,
        guest: &'a str,
        argv: &'a [String],
    ) -> EffectFuture<'a, Result<RunOutput, ProviderError>>;
}

/// Static description of a network path kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkDescribe {
    pub kind: String,
    pub verbs: Vec<NetworkVerb>,
    pub class: ProviderClass,
    pub uses: Vec<String>,
    pub carries: Carries,
    pub owns: Vec<String>,
    pub offers: Vec<Offer>,
}

/// Checked `network_role` manifest member for a network bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkRole {
    pub bundle: String,
    pub describe: NetworkDescribe,
}

impl NetworkRole {
    /// Reads and validates a `BundleManifest.network_role` JSON value.
    pub fn read(bundle: &str, member: &Value) -> Result<Self, RoleError> {
        #[derive(Deserialize)]
        struct Member {
            kind: String,
            verbs: Vec<NetworkVerb>,
            class: String,
            #[serde(default)]
            uses: Vec<String>,
            carries: Carries,
            #[serde(default)]
            owns: Vec<String>,
            offers: Vec<Offer>,
        }
        let parsed: Member =
            serde_json::from_value(member.clone()).map_err(|e| RoleError(e.to_string()))?;
        let class = match parsed.class.as_str() {
            "evidence_only" => ProviderClass::EvidenceOnly,
            other => {
                return Err(RoleError(format!(
                    "network role class must be \"evidence_only\", got {other:?}"
                )));
            }
        };
        let describe = NetworkDescribe {
            kind: parsed.kind,
            verbs: parsed.verbs,
            class,
            uses: parsed.uses,
            carries: parsed.carries,
            owns: parsed.owns,
            offers: parsed.offers,
        };
        validate_network_describe(&describe)?;
        Ok(Self {
            bundle: bundle.to_owned(),
            describe,
        })
    }

    /// Serializes this network role into a `BundleManifest.network_role` JSON object.
    pub fn to_manifest_member(&self) -> Result<Value, RoleError> {
        validate_network_describe(&self.describe)?;
        Ok(json!({
            "kind": self.describe.kind,
            "verbs": self.describe.verbs,
            "class": "evidence_only",
            "uses": self.describe.uses,
            "carries": self.describe.carries,
            "owns": self.describe.owns,
            "offers": self.describe.offers,
        }))
    }
}

/// Validates a [`NetworkDescribe`] against F2's role invariants.
pub fn validate_network_describe(describe: &NetworkDescribe) -> Result<(), RoleError> {
    if describe.kind.trim().is_empty() {
        return Err(RoleError("network kind must not be empty".into()));
    }
    if describe.verbs.is_empty() {
        return Err(RoleError(
            "network role must declare at least one verb".into(),
        ));
    }
    let set: BTreeSet<NetworkVerb> = describe.verbs.iter().copied().collect();
    if set.len() != describe.verbs.len() {
        return Err(RoleError("network role declares a duplicate verb".into()));
    }
    if !set.contains(&NetworkVerb::Verify) {
        return Err(RoleError(
            "network role must declare the `verify` verb".into(),
        ));
    }
    if set.contains(&NetworkVerb::Establish)
        && (!set.contains(&NetworkVerb::Release) || !set.contains(&NetworkVerb::Lookup))
    {
        return Err(RoleError(
            "network role with `establish` must also declare `release` and `lookup`".into(),
        ));
    }
    for offer in &describe.offers {
        offer
            .validate()
            .map_err(|e| RoleError(format!("invalid offer in network role: {e}")))?;
    }
    Ok(())
}

/// Trait implemented by every network path kind (facts-and-offers.md, F2).
pub trait NetworkKind: Send + Sync {
    /// Stable kind identifier (e.g. `routed`, `ssh-forward`, `tailscale-guest`).
    const NAME: &'static str;
    /// Verbs implemented by this kind.
    const VERBS: &'static [NetworkVerb];

    /// Static description of `uses`, `carries`, `owns`, and condition `offers`.
    fn describe(&self) -> NetworkDescribe;

    /// Lists routes, forwards, or enrolments currently observed for `guest`.
    fn inspect(
        &self,
        guest: &str,
    ) -> impl Future<Output = Result<Vec<OwnedResource>, ProviderError>> + Send;

    /// Establishes owned network resources for `attempt_key`.
    fn establish(
        &self,
        attempt_key: &str,
        request: &NetworkEstablishRequest,
        guest: &dyn GuestRunner,
    ) -> impl Future<Output = Result<Vec<OwnedResource>, ProviderError>> + Send;

    /// Verifies each requested service **from the guest** through `guest`.
    fn verify(
        &self,
        request: &NetworkVerifyRequest,
        guest: &dyn GuestRunner,
    ) -> impl Future<Output = Result<Vec<VerifyRow>, ProviderError>> + Send;

    /// Removes ONLY the resources owned by `attempt_key`.
    fn release(
        &self,
        attempt_key: &str,
        request: &NetworkReleaseRequest,
        guest: &dyn GuestRunner,
    ) -> impl Future<Output = Result<Vec<OwnedResource>, ProviderError>> + Send;

    /// Reads the outside system for the state of `attempt_key`.
    fn lookup(
        &self,
        attempt_key: &str,
        guest: &str,
    ) -> impl Future<Output = Result<NetworkLookupResult, ProviderError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_role_ignores_unknown_optional_fields_and_keeps_required_checks() {
        let member = json!({
            "kind": "routed",
            "verbs": ["verify"],
            "class": "evidence_only",
            "carries": {"protocols": ["tcp"], "dns": ["internal.test"]},
            "owns": ["route"],
            "offers": [],
            "future_topology": "mesh"
        });
        assert!(NetworkRole::read("net-bundle", &member).is_ok());

        let missing_required = json!({
            "verbs": ["verify"],
            "class": "evidence_only",
            "carries": {"protocols": ["tcp"]},
            "owns": ["route"],
            "offers": [],
            "future_topology": "mesh"
        });
        assert!(NetworkRole::read("net-bundle", &missing_required).is_err());
    }
}
