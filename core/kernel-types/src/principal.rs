//! Who asks (kernel.md, Intent; fixtures decision 15), under which key, for which
//! capability.

use std::fmt;
use std::str::FromStr;

use jiff::Timestamp;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::id::{DaemonId, DecisionId, OperationId};

/// A caller-chosen Intent key, stable across retries: 1 to 128 characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IntentKey(String);

/// Why a text is not an Intent key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("an Intent key is 1 to 128 characters, not {0}")]
pub struct InvalidKey(usize);

impl IntentKey {
    pub const MAX: usize = 128;

    pub fn new(key: impl Into<String>) -> Result<Self, InvalidKey> {
        let key = key.into();
        let len = key.chars().count();
        if len == 0 || len > Self::MAX {
            return Err(InvalidKey(len));
        }
        Ok(Self(key))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for IntentKey {
    type Error = InvalidKey;

    fn try_from(key: String) -> Result<Self, InvalidKey> {
        Self::new(key)
    }
}

impl From<IntentKey> for String {
    fn from(key: IntentKey) -> String {
        key.0
    }
}

impl fmt::Display for IntentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A registered, versioned interface: `machine.start.v1`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CapabilityName(String);

/// Why a text is not a capability name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not a capability name: dotted lower-case words ending in .v<N>")]
pub struct InvalidCapability(String);

impl CapabilityName {
    pub fn new(name: impl Into<String>) -> Result<Self, InvalidCapability> {
        let name = name.into();
        let words: Vec<&str> = name.split('.').collect();
        let word_ok = |w: &&str| {
            !w.is_empty()
                && w.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        };
        let version_ok = words
            .last()
            .and_then(|v| v.strip_prefix('v'))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        if words.len() < 2 || !words.iter().all(word_ok) || !version_ok {
            return Err(InvalidCapability(name));
        }
        Ok(Self(name))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for CapabilityName {
    type Error = InvalidCapability;

    fn try_from(name: String) -> Result<Self, InvalidCapability> {
        Self::new(name)
    }
}

impl From<CapabilityName> for String {
    fn from(name: CapabilityName) -> String {
        name.0
    }
}

impl fmt::Display for CapabilityName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Who asked: a person's account, an agent run, or a daemon acting for itself.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Principal {
    /// `example@mac`.
    Person(String),
    /// `agent:<harness>/<run>`, which always acts under a delegation.
    Agent { harness: String, run: String },
    /// A daemon's own Operations: its lifetime, heartbeat and compaction.
    Daemon(DaemonId),
}

impl Principal {
    /// The run's harness for an agent: `claude` for `agent:claude/session-3f9a`.
    pub fn harness(&self) -> Option<&str> {
        match self {
            Principal::Agent { harness, .. } => Some(harness),
            Principal::Person(_) | Principal::Daemon(_) => None,
        }
    }
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Principal::Person(account) => f.write_str(account),
            Principal::Agent { harness, run } => write!(f, "agent:{harness}/{run}"),
            Principal::Daemon(id) => id.fmt(f),
        }
    }
}

/// Why a text is not a principal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not a principal: user@host, agent:<harness>/<run> or a daemon ID")]
pub struct InvalidPrincipal(String);

impl FromStr for Principal {
    type Err = InvalidPrincipal;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let bad = || InvalidPrincipal(text.to_owned());
        if let Some(run) = text.strip_prefix("agent:") {
            let (harness, run) = run.split_once('/').ok_or_else(bad)?;
            if harness.is_empty() || run.is_empty() {
                return Err(bad());
            }
            return Ok(Principal::Agent {
                harness: harness.to_owned(),
                run: run.to_owned(),
            });
        }
        if text.starts_with("dmn_") {
            return text.parse().map(Principal::Daemon).map_err(|_| bad());
        }
        match text.split_once('@') {
            Some((user, host)) if !user.is_empty() && !host.is_empty() => {
                Ok(Principal::Person(text.to_owned()))
            }
            _ => Err(bad()),
        }
    }
}

impl Serialize for Principal {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Principal {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Compute-offloading guardrails carried by a delegation grant.
///
/// Child delegations may only tighten parent limits; omitted fields inherit the parent's
/// constraint when present.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeAllowance {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_billing_models: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payg_max_usd_per_run: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_sandboxes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_lease_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_residency: Option<String>,
}

impl ComputeAllowance {
    /// Validates billing models, numeric bounds, and residency strings.
    pub fn validate(&self) -> Result<(), String> {
        for model in &self.allow_billing_models {
            if !matches!(model.as_str(), "local_free" | "included_pool" | "payg") {
                return Err(format!(
                    "compute_allowance.allow_billing_models: unknown billing model {model:?}"
                ));
            }
        }
        if let Some(max) = self.payg_max_usd_per_run
            && (!max.is_finite() || max < 0.0)
        {
            return Err("compute_allowance.payg_max_usd_per_run must be finite and >= 0.0".into());
        }
        if let Some(mins) = self.default_lease_minutes
            && mins == 0
        {
            return Err("compute_allowance.default_lease_minutes must be at least 1".into());
        }
        if let Some(res) = &self.require_residency
            && !matches!(res.as_str(), "local" | "eu" | "us" | "ch" | "uk" | "ap")
        {
            return Err(format!(
                "compute_allowance.require_residency: unknown residency {res:?}"
            ));
        }
        Ok(())
    }

    /// Checks that `child` does not widen any constraint established by `self` (the parent).
    pub fn allows_child(&self, child: &Self) -> Result<(), String> {
        if !self.allow_billing_models.is_empty() && !child.allow_billing_models.is_empty() {
            for model in &child.allow_billing_models {
                if !self.allow_billing_models.iter().any(|m| m == model) {
                    return Err(format!(
                        "child billing model {model:?} widens parent allowance {:?}",
                        self.allow_billing_models
                    ));
                }
            }
        }
        if let (Some(p_max), Some(c_max)) = (self.payg_max_usd_per_run, child.payg_max_usd_per_run)
            && c_max > p_max
        {
            return Err(format!(
                "child payg_max_usd_per_run {c_max} exceeds parent {p_max}"
            ));
        }
        if let (Some(p_max), Some(c_max)) = (
            self.max_concurrent_sandboxes,
            child.max_concurrent_sandboxes,
        ) && c_max > p_max
        {
            return Err(format!(
                "child max_concurrent_sandboxes {c_max} exceeds parent {p_max}"
            ));
        }
        if let (Some(p_min), Some(c_min)) =
            (self.default_lease_minutes, child.default_lease_minutes)
            && c_min > p_min
        {
            return Err(format!(
                "child default_lease_minutes {c_min} exceeds parent {p_min}"
            ));
        }
        if let (Some(p_res), Some(c_res)) = (&self.require_residency, &child.require_residency)
            && p_res != c_res
        {
            return Err(format!(
                "child require_residency {c_res:?} conflicts with parent {p_res:?}"
            ));
        }
        Ok(())
    }

    /// Resolves a child's effective allowance by inheriting any omitted constraint from `parent`.
    pub fn narrowed_from(&self, parent: &Self) -> Self {
        Self {
            allow_billing_models: if self.allow_billing_models.is_empty() {
                parent.allow_billing_models.clone()
            } else {
                self.allow_billing_models.clone()
            },
            payg_max_usd_per_run: self.payg_max_usd_per_run.or(parent.payg_max_usd_per_run),
            max_concurrent_sandboxes: self
                .max_concurrent_sandboxes
                .or(parent.max_concurrent_sandboxes),
            default_lease_minutes: self.default_lease_minutes.or(parent.default_lease_minutes),
            require_residency: self
                .require_residency
                .clone()
                .or_else(|| parent.require_residency.clone()),
        }
    }

    /// Resolves a grant's effective `ComputeAllowance` given an optional child block and parent block.
    pub fn resolve(child: Option<Self>, parent: Option<&Self>) -> Option<Self> {
        match (child, parent) {
            (Some(c), Some(p)) => Some(c.narrowed_from(p)),
            (Some(c), None) => Some(c),
            (None, Some(p)) => Some(p.clone()),
            (None, None) => None,
        }
    }
}

/// Who a delegation lets act for a person (fixtures decisions 21 and 39): an agent run under
/// a grant, or a daemon that carried the person's one Intent here under a proxy. It never
/// widens past the person and never outlives its expiry.
///
/// The wire writes a proxy's members flat beside the grant's, `kind: proxy` with its
/// audience, the daemon it came through, its record there, its scope and the person's
/// login; a grant's block names none of them. [`Delegation::proxy`] holds them as one value,
/// so a half-written proxy cannot be built.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "WireDelegation", into = "WireDelegation")]
pub struct Delegation {
    pub for_person: Principal,
    pub ceiling: String,
    pub expires: Timestamp,
    pub granted_by: DecisionId,
    /// Set when another daemon carried the Intent here under a proxy.
    pub proxy: Option<Box<Proxied>>,
    /// Optional compute-offloading guardrails on this delegation.
    pub compute_allowance: Option<ComputeAllowance>,
}

impl Delegation {
    /// The tailnet login a proxy carried for the person, none for a grant or a proxy from a
    /// tagged node.
    pub fn login(&self) -> Option<&str> {
        self.proxy.as_ref().and_then(|p| p.login.as_deref())
    }
}

/// What a proxy delegation adds to a grant's block: the daemon it was for, the daemon that
/// carried it and its record there, what it covers and the person's tailnet login as this
/// daemon's enrolment of the carrier recorded it.
/// The ceiling a proxy delegation names when it carries a person: its scope.
pub const PROXY_CEILING: &str = "proxy";

/// The action of a read a proxy carries.
pub const TRANSFER: &str = "information.transfer";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proxied {
    pub audience: DaemonId,
    pub via: DaemonId,
    pub record: OperationId,
    pub scope: ProxyScope,
    pub login: Option<String>,
}

/// What one proxy covers, its ceiling: one Intent, by its capability, parent, key and payload
/// digest, or one read, `information.transfer` of the resources named to a destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyScope {
    pub action: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<OperationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<IntentKey>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::wire::opt_digest"
    )]
    pub payload_digest: Option<sw_digest::Digest<sw_digest::Payload>>,
}

/// A delegation's kind on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Grant,
    Proxy,
}

/// A delegation as the wire and the journal write it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireDelegation {
    #[serde(rename = "for")]
    for_person: Principal,
    ceiling: String,
    expires: Timestamp,
    granted_by: DecisionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kind: Option<Kind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audience: Option<DaemonId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    via: Option<DaemonId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proxy: Option<OperationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope: Option<ProxyScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    login: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    compute_allowance: Option<ComputeAllowance>,
}

impl TryFrom<WireDelegation> for Delegation {
    type Error = String;

    fn try_from(w: WireDelegation) -> Result<Self, String> {
        let proxy = match (w.kind, w.audience, w.via, w.proxy, w.scope) {
            (Some(Kind::Proxy), Some(audience), Some(via), Some(record), Some(scope)) => {
                Some(Box::new(Proxied {
                    audience,
                    via,
                    record,
                    scope,
                    login: w.login,
                }))
            }
            (Some(Kind::Proxy), ..) => {
                return Err(
                    "a proxy delegation names its audience, via, proxy record and scope".into(),
                );
            }
            (_, None, None, None, None) if w.login.is_none() => None,
            _ => {
                return Err(
                    "only a proxy delegation names an audience, via, proxy record, scope or login"
                        .into(),
                );
            }
        };
        Ok(Delegation {
            for_person: w.for_person,
            ceiling: w.ceiling,
            expires: w.expires,
            granted_by: w.granted_by,
            proxy,
            compute_allowance: w.compute_allowance,
        })
    }
}

impl From<Delegation> for WireDelegation {
    fn from(d: Delegation) -> Self {
        let (kind, audience, via, proxy, scope, login) = match d.proxy.map(|p| *p) {
            Some(p) => (
                Some(Kind::Proxy),
                Some(p.audience),
                Some(p.via),
                Some(p.record),
                Some(p.scope),
                p.login,
            ),
            None => (None, None, None, None, None, None),
        };
        WireDelegation {
            for_person: d.for_person,
            ceiling: d.ceiling,
            expires: d.expires,
            granted_by: d.granted_by,
            kind,
            audience,
            via,
            proxy,
            scope,
            login,
            compute_allowance: d.compute_allowance,
        }
    }
}

const _: () = assert!(IntentKey::MAX == sw_ident::IntentKey::MAX);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principals_parse_by_their_form() {
        let agent: Principal = "agent:claude/session-3f9a".parse().unwrap();
        assert_eq!(agent.harness(), Some("claude"));
        assert_eq!(agent.to_string(), "agent:claude/session-3f9a");
        assert!(matches!(
            "example@mac".parse::<Principal>(),
            Ok(Principal::Person(_))
        ));
        assert!(matches!(
            "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse::<Principal>(),
            Ok(Principal::Daemon(_))
        ));
        for bad in ["agent:claude", "example", "@mac", "dmn_x"] {
            assert!(bad.parse::<Principal>().is_err(), "{bad}");
        }
    }

    #[test]
    fn keys_and_capabilities_are_checked_where_they_are_made() {
        assert!(IntentKey::new("mac-app-7f3e2c1a-start-int-9313").is_ok());
        assert!(IntentKey::new("").is_err());
        assert!(IntentKey::new("k".repeat(129)).is_err());
        assert!(serde_json::from_str::<IntentKey>("\"\"").is_err());
        assert!(CapabilityName::new("machine.start.v1").is_ok());
        assert!(CapabilityName::new("kernel.operation.give-way.v1").is_ok());
        for bad in [
            "machine",
            "machine.start",
            "Machine.start.v1",
            "machine..v1",
        ] {
            assert!(CapabilityName::new(bad).is_err(), "{bad}");
        }
    }
}
