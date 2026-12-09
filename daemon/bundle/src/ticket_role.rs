//! The ticket source role (docs/proposals/forge/core-platform/facts-and-offers.md, F5):
//! `TicketVerb`, `TicketKind` trait (`read`, `search`, `resolve`, `link`, `lookup`),
//! `TicketRole` manifest member, and object-safe `DynTicketSource`.

use std::future::Future;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compute::ProviderError;
use sw_kernel_types::{EffectFuture, ProviderClass};

use crate::role::RoleError;

/// The five verbs of the ticket source role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketVerb {
    Read,
    Search,
    Resolve,
    Link,
    Lookup,
}

impl TicketVerb {
    pub const ALL: &'static [Self] = &[
        Self::Read,
        Self::Search,
        Self::Resolve,
        Self::Link,
        Self::Lookup,
    ];
}

/// Canonical ticket reference returned by `resolve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketRef {
    pub source: String,
    pub id: String,
    pub canonical_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_url: Option<String>,
}

/// Web link attached to a ticket (keyed idempotently by `url`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketLink {
    pub url: String,
    pub title: String,
}

/// Snapshot of a ticket returned by `read` and `search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketRecord {
    pub id: String,
    pub canonical_key: String,
    pub title: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default)]
    pub components: Vec<String>,
    #[serde(default)]
    pub links: Vec<TicketLink>,
    pub revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_url: Option<String>,
}

/// Query for `search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketSearchQuery {
    pub query: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Lookup answer for whether a link exists on a ticket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TicketLookupResult {
    Absent,
    Linked(TicketLink),
}

/// Static description of a ticket source kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketDescribe {
    pub kind: String,
    pub verbs: Vec<TicketVerb>,
    pub class: ProviderClass,
}

/// Per-link Generation provenance captured from the exact subprocess link that answered a role call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallProvenance {
    pub bundle: String,
    pub generation: String,
}

/// Optional versioned routing matchers declared on a `ticket_role` manifest member.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketMatchers {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub schemes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_prefixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
}

/// Result of matching a raw ticket input against a [`TicketRole`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketMatch {
    /// Explicitly claimed by this role's declared scheme/prefix/host matcher (or canonical `<kind>:`).
    Exact,
    /// Role declares no explicit matchers and serves as a legacy default fallback.
    LegacyDefault,
    /// Role explicitly scopes matchers that do not cover this input.
    NoMatch,
}

/// Parses an HTTP/HTTPS URL's authority host (case-insensitive scheme, IPv6-safe bracketed
/// host/port splitting), returning `(host_with_port_lower, host_without_port_lower)`.
pub fn parse_http_url_host(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, h)| h)
        .to_ascii_lowercase();
    if host_port.is_empty() {
        return None;
    }
    let host_no_port = if let Some(rest_v6) = host_port.strip_prefix('[') {
        if let Some((addr, _)) = rest_v6.split_once(']') {
            format!("[{addr}]")
        } else {
            host_port.clone()
        }
    } else if let Some((h, port)) = host_port.rsplit_once(':')
        && !h.contains(':')
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        h.to_owned()
    } else {
        host_port.clone()
    };
    Some((host_port, host_no_port))
}

impl TicketMatchers {
    pub fn is_empty(&self) -> bool {
        self.version.is_none()
            && self.schemes.is_empty()
            && self.key_prefixes.is_empty()
            && self.hosts.is_empty()
    }

    pub fn has_explicit_rules(&self) -> bool {
        !self.schemes.is_empty() || !self.key_prefixes.is_empty() || !self.hosts.is_empty()
    }

    pub fn normalize(&mut self) {
        self.schemes = self
            .schemes
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect();
        self.key_prefixes = self
            .key_prefixes
            .iter()
            .map(|p| p.trim().to_ascii_uppercase())
            .collect();
        self.hosts = self
            .hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
    }

    pub fn validate(&self) -> Result<(), RoleError> {
        if let Some(v) = self.version
            && v != 1
        {
            return Err(RoleError(format!(
                "ticket role matcher_version must be 1, got {v}"
            )));
        }
        check_matcher_list("schemes", &self.schemes)?;
        check_matcher_list("key_prefixes", &self.key_prefixes)?;
        check_matcher_list("hosts", &self.hosts)?;
        Ok(())
    }

    pub fn matches_input(&self, kind: &str, raw: &str) -> TicketMatch {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return TicketMatch::NoMatch;
        }
        if let Some((host, host_no_port)) = parse_http_url_host(trimmed) {
            if self.hosts.iter().any(|h| {
                let h = h.trim().to_ascii_lowercase();
                h == host || h == host_no_port
            }) {
                return TicketMatch::Exact;
            }
            return if self.has_explicit_rules() {
                TicketMatch::NoMatch
            } else {
                TicketMatch::LegacyDefault
            };
        }
        if let Some((scheme, id)) = trimmed.split_once(':')
            && !scheme.trim().is_empty()
            && !id.trim().is_empty()
        {
            let scheme = scheme.trim();
            if self.schemes.iter().any(|s| s.eq_ignore_ascii_case(scheme))
                || (!self.has_explicit_rules() && kind.eq_ignore_ascii_case(scheme))
            {
                return TicketMatch::Exact;
            }
            return if self.has_explicit_rules() {
                TicketMatch::NoMatch
            } else {
                TicketMatch::LegacyDefault
            };
        }
        if let Some((prefix, digits)) = trimmed.split_once('-')
            && !prefix.is_empty()
            && !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
            && self
                .key_prefixes
                .iter()
                .any(|p| p.eq_ignore_ascii_case(prefix))
        {
            return TicketMatch::Exact;
        }
        if self.has_explicit_rules() {
            TicketMatch::NoMatch
        } else {
            TicketMatch::LegacyDefault
        }
    }
}

fn check_matcher_list(field: &str, values: &[String]) -> Result<(), RoleError> {
    let mut seen = std::collections::BTreeSet::new();
    for raw in values {
        let norm = raw.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return Err(RoleError(format!(
                "ticket role `{field}` has an empty entry"
            )));
        }
        if !seen.insert(norm) {
            return Err(RoleError(format!(
                "ticket role `{field}` declares duplicate entry {raw:?}"
            )));
        }
    }
    Ok(())
}

/// Checked `ticket_role` manifest member for a ticket bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketRole {
    pub bundle: String,
    pub describe: TicketDescribe,
}

impl TicketRole {
    pub fn read(bundle: &str, value: &Value) -> Result<Self, RoleError> {
        Self::read_with_matchers(bundle, value).map(|(role, _)| role)
    }

    /// Reads a `ticket_role` manifest member together with its versioned optional routing
    /// [`TicketMatchers`].
    pub fn read_with_matchers(
        bundle: &str,
        value: &Value,
    ) -> Result<(Self, TicketMatchers), RoleError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Member {
            kind: String,
            verbs: Vec<TicketVerb>,
            class: String,
            #[serde(default)]
            matcher_version: Option<u32>,
            #[serde(default)]
            schemes: Vec<String>,
            #[serde(default)]
            key_prefixes: Vec<String>,
            #[serde(default)]
            hosts: Vec<String>,
        }
        let m: Member = serde_json::from_value(value.clone())
            .map_err(|e| RoleError(format!("ticket role manifest: {e}")))?;
        let class = match m.class.as_str() {
            "evidence_only" => ProviderClass::EvidenceOnly,
            other => {
                return Err(RoleError(format!(
                    "ticket role class must be \"evidence_only\", got {other:?}"
                )));
            }
        };
        let describe = TicketDescribe {
            kind: m.kind,
            verbs: m.verbs,
            class,
        };
        validate_ticket_describe(&describe)?;
        let mut matchers = TicketMatchers {
            version: m.matcher_version,
            schemes: m.schemes,
            key_prefixes: m.key_prefixes,
            hosts: m.hosts,
        };
        matchers.validate()?;
        matchers.normalize();
        Ok((
            Self {
                bundle: bundle.to_owned(),
                describe,
            },
            matchers,
        ))
    }

    pub fn to_manifest_member(&self) -> Result<Value, RoleError> {
        validate_ticket_describe(&self.describe)?;
        Ok(json!({
            "kind": self.describe.kind,
            "verbs": self.describe.verbs,
            "class": "evidence_only",
        }))
    }
}

/// Validates a [`TicketDescribe`]: non-empty kind, no duplicates, includes `read` and `resolve`,
/// and pairs `link` with `lookup`.
pub fn validate_ticket_describe(desc: &TicketDescribe) -> Result<(), RoleError> {
    if desc.kind.trim().is_empty() {
        return Err(RoleError("ticket kind must not be empty".into()));
    }
    if desc.verbs.is_empty() {
        return Err(RoleError(
            "ticket role must declare at least one verb".into(),
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for v in &desc.verbs {
        if !seen.insert(*v) {
            return Err(RoleError("ticket role declares a duplicate verb".into()));
        }
    }
    if !seen.contains(&TicketVerb::Read) || !seen.contains(&TicketVerb::Resolve) {
        return Err(RoleError(
            "ticket role must declare both `read` and `resolve`".into(),
        ));
    }
    if seen.contains(&TicketVerb::Link) && !seen.contains(&TicketVerb::Lookup) {
        return Err(RoleError(
            "ticket role with `link` must also declare `lookup`".into(),
        ));
    }
    Ok(())
}

/// Trait implemented by every ticket source kind (`youtrack`, `github-issues`, `linear`, etc.).
pub trait TicketKind: Send + Sync + 'static {
    const NAME: &'static str;
    const VERBS: &'static [TicketVerb];

    fn describe(&self) -> TicketDescribe;

    fn resolve(
        &self,
        key_or_url: &str,
    ) -> impl Future<Output = Result<TicketRef, ProviderError>> + Send;

    fn read(
        &self,
        ticket_id: &str,
    ) -> impl Future<Output = Result<TicketRecord, ProviderError>> + Send;

    fn search(
        &self,
        query: &TicketSearchQuery,
    ) -> impl Future<Output = Result<Vec<TicketRecord>, ProviderError>> + Send;

    /// Adds or updates a web link on `ticket_id`, keyed idempotently by `link.url`.
    fn link(
        &self,
        attempt_key: &str,
        ticket_id: &str,
        link: &TicketLink,
    ) -> impl Future<Output = Result<TicketLink, ProviderError>> + Send;

    fn lookup(
        &self,
        ticket_id: &str,
        url: &str,
    ) -> impl Future<Output = Result<TicketLookupResult, ProviderError>> + Send;
}

/// Object-safe seam for families consuming any configured [`TicketKind`] without naming its vendor.
pub trait DynTicketSource: Send + Sync + std::fmt::Debug {
    fn kind(&self) -> &str;
    /// Optional owning bundle ID when backed by a Protocol 2 bundle subprocess.
    fn bundle_id(&self) -> Option<&str> {
        None
    }
    /// Optional declared [`TicketRole`] metadata.
    fn ticket_role(&self) -> Option<&TicketRole> {
        None
    }
    /// Optional versioned routing [`TicketMatchers`] declared on `ticket_role`.
    fn ticket_matchers(&self) -> Option<&TicketMatchers> {
        None
    }
    fn resolve<'a>(
        &'a self,
        key_or_url: &'a str,
    ) -> EffectFuture<'a, Result<TicketRef, ProviderError>>;
    /// Resolves `key_or_url` under an explicit per-call `budget`, returning the exact link
    /// [`CallProvenance`] that answered when backed by a subprocess link.
    fn resolve_with_provenance_budget<'a>(
        &'a self,
        key_or_url: &'a str,
        _budget: Duration,
    ) -> EffectFuture<'a, Result<(TicketRef, Option<CallProvenance>), ProviderError>> {
        Box::pin(async move { self.resolve(key_or_url).await.map(|r| (r, None)) })
    }
    fn read<'a>(
        &'a self,
        ticket_id: &'a str,
    ) -> EffectFuture<'a, Result<TicketRecord, ProviderError>>;
    /// Reads `ticket_id` under an explicit per-call `budget`, returning the exact link
    /// [`CallProvenance`] that answered when backed by a subprocess link.
    fn read_with_provenance_budget<'a>(
        &'a self,
        ticket_id: &'a str,
        _budget: Duration,
    ) -> EffectFuture<'a, Result<(TicketRecord, Option<CallProvenance>), ProviderError>> {
        Box::pin(async move { self.read(ticket_id).await.map(|r| (r, None)) })
    }
    fn search<'a>(
        &'a self,
        query: &'a TicketSearchQuery,
    ) -> EffectFuture<'a, Result<Vec<TicketRecord>, ProviderError>>;
    fn link<'a>(
        &'a self,
        attempt_key: &'a str,
        ticket_id: &'a str,
        link: &'a TicketLink,
    ) -> EffectFuture<'a, Result<TicketLink, ProviderError>>;
    fn lookup<'a>(
        &'a self,
        ticket_id: &'a str,
        url: &'a str,
    ) -> EffectFuture<'a, Result<TicketLookupResult, ProviderError>>;
}

impl<T: TicketKind + std::fmt::Debug> DynTicketSource for T {
    fn kind(&self) -> &str {
        T::NAME
    }

    fn resolve<'a>(
        &'a self,
        key_or_url: &'a str,
    ) -> EffectFuture<'a, Result<TicketRef, ProviderError>> {
        Box::pin(TicketKind::resolve(self, key_or_url))
    }

    fn read<'a>(
        &'a self,
        ticket_id: &'a str,
    ) -> EffectFuture<'a, Result<TicketRecord, ProviderError>> {
        Box::pin(TicketKind::read(self, ticket_id))
    }

    fn search<'a>(
        &'a self,
        query: &'a TicketSearchQuery,
    ) -> EffectFuture<'a, Result<Vec<TicketRecord>, ProviderError>> {
        Box::pin(TicketKind::search(self, query))
    }

    fn link<'a>(
        &'a self,
        attempt_key: &'a str,
        ticket_id: &'a str,
        link: &'a TicketLink,
    ) -> EffectFuture<'a, Result<TicketLink, ProviderError>> {
        Box::pin(TicketKind::link(self, attempt_key, ticket_id, link))
    }

    fn lookup<'a>(
        &'a self,
        ticket_id: &'a str,
        url: &'a str,
    ) -> EffectFuture<'a, Result<TicketLookupResult, ProviderError>> {
        Box::pin(TicketKind::lookup(self, ticket_id, url))
    }
}
