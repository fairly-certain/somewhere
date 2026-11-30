//! The ticket source role (docs/proposals/forge/core-platform/facts-and-offers.md, F5):
//! `TicketVerb`, `TicketKind` trait (`read`, `search`, `resolve`, `link`, `lookup`),
//! `TicketRole` manifest member, and object-safe `DynTicketSource`.

use std::future::Future;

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

/// Checked `ticket_role` manifest member for a ticket bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketRole {
    pub bundle: String,
    pub describe: TicketDescribe,
}

impl TicketRole {
    pub fn read(bundle: &str, value: &Value) -> Result<Self, RoleError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Member {
            kind: String,
            verbs: Vec<TicketVerb>,
            class: String,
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
        Ok(Self {
            bundle: bundle.to_owned(),
            describe,
        })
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
    fn resolve<'a>(
        &'a self,
        key_or_url: &'a str,
    ) -> EffectFuture<'a, Result<TicketRef, ProviderError>>;
    fn read<'a>(
        &'a self,
        ticket_id: &'a str,
    ) -> EffectFuture<'a, Result<TicketRecord, ProviderError>>;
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
