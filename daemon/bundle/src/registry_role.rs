//! The artifact registry role (docs/proposals/forge/core-platform/facts-and-offers.md, F7):
//! `RegistryVerb`, `RegistryKind` trait (`resolve`, `observe`, `publish`, `lookup`),
//! `RegistryRole` manifest member, and object-safe `DynArtifactRegistry`.

use std::future::Future;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compute::ProviderError;
use sw_kernel_types::{EffectFuture, ProviderClass};

use crate::role::RoleError;

/// The four verbs of the artifact registry role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryVerb {
    Resolve,
    Observe,
    Publish,
    Lookup,
}

impl RegistryVerb {
    pub const ALL: &'static [Self] = &[Self::Resolve, Self::Observe, Self::Publish, Self::Lookup];
}

/// Resolved package or image artifact location and content digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactLocation {
    pub name: String,
    pub version: String,
    pub digest: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_destination: Option<String>,
}

/// Published version metadata observed for an artifact name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedVersion {
    pub name: String,
    pub version: String,
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ref: Option<String>,
}

/// Request to publish an artifact keyed by its content digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishRequest {
    pub name: String,
    pub version: String,
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ref: Option<String>,
    pub bytes: Vec<u8>,
}

/// Lookup answer for whether an artifact digest is published.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RegistryLookupResult {
    Absent,
    Published(ArtifactLocation),
}

/// Static description of an artifact registry kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryDescribe {
    pub kind: String,
    pub verbs: Vec<RegistryVerb>,
    pub class: ProviderClass,
}

/// Checked `registry_role` manifest member for a registry bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryRole {
    pub bundle: String,
    pub describe: RegistryDescribe,
}

impl RegistryRole {
    pub fn read(bundle: &str, value: &Value) -> Result<Self, RoleError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Member {
            kind: String,
            verbs: Vec<RegistryVerb>,
            class: String,
        }
        let m: Member = serde_json::from_value(value.clone())
            .map_err(|e| RoleError(format!("registry role manifest: {e}")))?;
        let class = match m.class.as_str() {
            "evidence_only" => ProviderClass::EvidenceOnly,
            other => {
                return Err(RoleError(format!(
                    "registry role class must be \"evidence_only\", got {other:?}"
                )));
            }
        };
        let describe = RegistryDescribe {
            kind: m.kind,
            verbs: m.verbs,
            class,
        };
        validate_registry_describe(&describe)?;
        Ok(Self {
            bundle: bundle.to_owned(),
            describe,
        })
    }

    pub fn to_manifest_member(&self) -> Result<Value, RoleError> {
        validate_registry_describe(&self.describe)?;
        Ok(json!({
            "kind": self.describe.kind,
            "verbs": self.describe.verbs,
            "class": "evidence_only",
        }))
    }
}

/// Validates a [`RegistryDescribe`]: non-empty kind, no duplicates, includes `resolve`, and
/// pairs `publish` with `lookup`.
pub fn validate_registry_describe(desc: &RegistryDescribe) -> Result<(), RoleError> {
    if desc.kind.trim().is_empty() {
        return Err(RoleError("registry kind must not be empty".into()));
    }
    if desc.verbs.is_empty() {
        return Err(RoleError(
            "registry role must declare at least one verb".into(),
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for v in &desc.verbs {
        if !seen.insert(*v) {
            return Err(RoleError("registry role declares a duplicate verb".into()));
        }
    }
    if !seen.contains(&RegistryVerb::Resolve) {
        return Err(RoleError(
            "registry role must declare the `resolve` verb".into(),
        ));
    }
    if seen.contains(&RegistryVerb::Publish) && !seen.contains(&RegistryVerb::Lookup) {
        return Err(RoleError(
            "registry role with `publish` must also declare `lookup`".into(),
        ));
    }
    Ok(())
}

/// Trait implemented by every artifact registry kind (`proget`, `oci`, etc.).
pub trait RegistryKind: Send + Sync + 'static {
    const NAME: &'static str;
    const VERBS: &'static [RegistryVerb];

    fn describe(&self) -> RegistryDescribe;

    fn resolve(
        &self,
        name: &str,
        version: &str,
    ) -> impl Future<Output = Result<ArtifactLocation, ProviderError>> + Send;

    fn observe(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Vec<PublishedVersion>, ProviderError>> + Send;

    fn publish(
        &self,
        attempt_key: &str,
        request: &PublishRequest,
    ) -> impl Future<Output = Result<ArtifactLocation, ProviderError>> + Send;

    fn lookup(
        &self,
        digest: &str,
    ) -> impl Future<Output = Result<RegistryLookupResult, ProviderError>> + Send;
}

/// Object-safe seam for families consuming any configured [`RegistryKind`] without naming its vendor.
pub trait DynArtifactRegistry: Send + Sync + std::fmt::Debug {
    fn kind(&self) -> &str;
    fn resolve<'a>(
        &'a self,
        name: &'a str,
        version: &'a str,
    ) -> EffectFuture<'a, Result<ArtifactLocation, ProviderError>>;
    fn observe<'a>(
        &'a self,
        name: &'a str,
    ) -> EffectFuture<'a, Result<Vec<PublishedVersion>, ProviderError>>;
    fn publish<'a>(
        &'a self,
        attempt_key: &'a str,
        request: &'a PublishRequest,
    ) -> EffectFuture<'a, Result<ArtifactLocation, ProviderError>>;
    fn lookup<'a>(
        &'a self,
        digest: &'a str,
    ) -> EffectFuture<'a, Result<RegistryLookupResult, ProviderError>>;
}

impl<T: RegistryKind + std::fmt::Debug> DynArtifactRegistry for T {
    fn kind(&self) -> &str {
        T::NAME
    }

    fn resolve<'a>(
        &'a self,
        name: &'a str,
        version: &'a str,
    ) -> EffectFuture<'a, Result<ArtifactLocation, ProviderError>> {
        Box::pin(RegistryKind::resolve(self, name, version))
    }

    fn observe<'a>(
        &'a self,
        name: &'a str,
    ) -> EffectFuture<'a, Result<Vec<PublishedVersion>, ProviderError>> {
        Box::pin(RegistryKind::observe(self, name))
    }

    fn publish<'a>(
        &'a self,
        attempt_key: &'a str,
        request: &'a PublishRequest,
    ) -> EffectFuture<'a, Result<ArtifactLocation, ProviderError>> {
        Box::pin(RegistryKind::publish(self, attempt_key, request))
    }

    fn lookup<'a>(
        &'a self,
        digest: &'a str,
    ) -> EffectFuture<'a, Result<RegistryLookupResult, ProviderError>> {
        Box::pin(RegistryKind::lookup(self, digest))
    }
}
