//! The ingress provider role (Phase 3A unified ingress): `IngressVerb`, `IngressKind` trait
//! (`inspect`, `expose`, `verify`, `revoke`, `lookup`), `IngressRole` manifest member, and
//! object-safe `DynIngressProvider`.
//!
//! Mirrors [`crate::network_role`] and [`crate::registry_role`]: every exposed share carries
//! an explicit `owner_attempt` so `revoke` touches only resources created by that attempt, and
//! `expose` always pairs with `revoke` and `lookup` for crash-safe reconciliation across `swd`
//! restarts.

use std::collections::BTreeSet;
use std::future::Future;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compute::ProviderError;
use sw_kernel_types::{EffectFuture, ProviderClass};

use crate::role::RoleError;

/// The five verbs of the ingress provider role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngressVerb {
    Inspect,
    Expose,
    Verify,
    Revoke,
    Lookup,
}

impl IngressVerb {
    pub const ALL: &'static [Self] = &[
        Self::Inspect,
        Self::Expose,
        Self::Verify,
        Self::Revoke,
        Self::Lookup,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::Expose => "expose",
            Self::Verify => "verify",
            Self::Revoke => "revoke",
            Self::Lookup => "lookup",
        }
    }
}

/// Network audience scope of an exposed ingress share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngressScope {
    /// Reachable only by devices authenticated on the host's private Tailnet (e.g. Tailscale Serve).
    Tailnet,
    /// Reachable over the public internet (e.g. Cloudflare Tunnel or public wildcard gateway).
    Public,
}

impl IngressScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tailnet => "tailnet",
            Self::Public => "public",
        }
    }
}

/// Request to expose a local `swd`-guarded loopback endpoint through an ingress provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressExposeRequest {
    pub share_id: String,
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_generation: Option<String>,
    pub service: String,
    pub local_target_host: String,
    pub local_target_port: u16,
    pub scope: IngressScope,
    pub ttl_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub https_port: Option<u16>,
}

/// One active exposure owned by an ingress provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressExposure {
    pub share_id: String,
    /// Attempt key that created and owns this exposure (`revoke` touches only its own).
    pub owner_attempt: String,
    pub kind: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub https_port: Option<u16>,
    pub scope: IngressScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Request to verify an exposed ingress URL is reachable and backed by the expected route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressVerifyRequest {
    pub share_id: String,
    pub url: String,
}

/// Verification result for one exposed ingress share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressVerifyResult {
    pub share_id: String,
    pub url: String,
    pub holds: bool,
    pub evidence: String,
}

/// Request to revoke a share created by `owner_attempt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressRevokeRequest {
    pub share_id: String,
    pub owner_attempt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub https_port: Option<u16>,
}

/// Outcome of `revoke` for one share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressRevokeResult {
    pub share_id: String,
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Lookup answer for whether an earlier `expose` attempt is still active on the outside system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum IngressLookupResult {
    Exposed { exposure: IngressExposure },
    Revoked,
    Absent,
}

/// Confinement profile for an `IngressActuator` role bundle: a separate role from Tier-2
/// compute providers that carries an explicit single-binary argv allowlist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressActuatorProfile {
    /// Absolute path to the single permitted actuator binary (e.g. `/usr/bin/tailscale`).
    pub binary: PathBuf,
    /// Exact permitted argv prefixes (excluding `argv[0]`). Each entry must match the start
    /// of the requested arguments; empty list refuses all executions.
    pub allowed_argv_prefixes: Vec<Vec<String>>,
}

impl IngressActuatorProfile {
    /// Authorises `argv` against this single-binary allowlist, refusing wrong binaries,
    /// empty argv, or any argument list not matched by an explicit allowlisted prefix.
    pub fn authorize(&self, argv: &[String]) -> Result<(), RoleError> {
        let Some((program, rest)) = argv.split_first() else {
            return Err(RoleError("ingress actuator argv must not be empty".into()));
        };
        if !self.binary.is_absolute() {
            return Err(RoleError(format!(
                "ingress actuator binary must be an absolute path, got {:?}",
                self.binary
            )));
        }
        if std::path::Path::new(program) != self.binary.as_path() {
            return Err(RoleError(format!(
                "ingress actuator refused binary {program:?}; only {:?} is permitted",
                self.binary
            )));
        }
        if self.allowed_argv_prefixes.iter().any(|prefix| {
            !prefix.is_empty()
                && rest.len() >= prefix.len()
                && &rest[..prefix.len()] == prefix.as_slice()
        }) {
            return Ok(());
        }
        Err(RoleError(format!(
            "ingress actuator refused unallowlisted argv {:?} for {:?}",
            rest, self.binary
        )))
    }
}

/// Static description of an ingress provider kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngressDescribe {
    pub kind: String,
    pub verbs: Vec<IngressVerb>,
    pub class: ProviderClass,
    pub scopes: Vec<IngressScope>,
    pub owns: Vec<String>,
}

/// Checked `ingress_role` manifest member for an ingress bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngressRole {
    pub bundle: String,
    pub describe: IngressDescribe,
}

impl IngressRole {
    /// Reads and validates a `BundleManifest.ingress_role` JSON value.
    pub fn read(bundle: &str, value: &Value) -> Result<Self, RoleError> {
        #[derive(Deserialize)]
        struct Member {
            kind: String,
            verbs: Vec<IngressVerb>,
            class: String,
            #[serde(default)]
            scopes: Vec<IngressScope>,
            #[serde(default)]
            owns: Vec<String>,
        }
        let m: Member = serde_json::from_value(value.clone())
            .map_err(|e| RoleError(format!("ingress role manifest: {e}")))?;
        let class = match m.class.as_str() {
            "evidence_only" => ProviderClass::EvidenceOnly,
            other => {
                return Err(RoleError(format!(
                    "ingress role class must be \"evidence_only\", got {other:?}"
                )));
            }
        };
        let describe = IngressDescribe {
            kind: m.kind,
            verbs: m.verbs,
            class,
            scopes: m.scopes,
            owns: m.owns,
        };
        validate_ingress_describe(&describe)?;
        Ok(Self {
            bundle: bundle.to_owned(),
            describe,
        })
    }

    /// Serializes this ingress role into a `BundleManifest.ingress_role` JSON object.
    pub fn to_manifest_member(&self) -> Result<Value, RoleError> {
        validate_ingress_describe(&self.describe)?;
        Ok(json!({
            "kind": self.describe.kind,
            "verbs": self.describe.verbs,
            "class": "evidence_only",
            "scopes": self.describe.scopes,
            "owns": self.describe.owns,
        }))
    }
}

/// Validates an [`IngressDescribe`]: non-empty kind, no duplicates, at least one scope,
/// includes `inspect`, and pairs `expose` with `revoke` and `lookup`.
pub fn validate_ingress_describe(desc: &IngressDescribe) -> Result<(), RoleError> {
    if desc.kind.trim().is_empty() {
        return Err(RoleError("ingress kind must not be empty".into()));
    }
    if desc.verbs.is_empty() {
        return Err(RoleError(
            "ingress role must declare at least one verb".into(),
        ));
    }
    let set: BTreeSet<IngressVerb> = desc.verbs.iter().copied().collect();
    if set.len() != desc.verbs.len() {
        return Err(RoleError("ingress role declares a duplicate verb".into()));
    }
    if !set.contains(&IngressVerb::Inspect) {
        return Err(RoleError(
            "ingress role must declare the `inspect` verb".into(),
        ));
    }
    if set.contains(&IngressVerb::Expose)
        && (!set.contains(&IngressVerb::Revoke) || !set.contains(&IngressVerb::Lookup))
    {
        return Err(RoleError(
            "ingress role with `expose` must also declare `revoke` and `lookup`".into(),
        ));
    }
    if desc.scopes.is_empty() {
        return Err(RoleError(
            "ingress role must declare at least one scope (tailnet or public)".into(),
        ));
    }
    Ok(())
}

/// Trait implemented by every ingress provider kind (`tailscale-serve`, `dns01-wildcard`, etc.).
pub trait IngressKind: Send + Sync + 'static {
    const NAME: &'static str;
    const VERBS: &'static [IngressVerb];

    fn describe(&self) -> IngressDescribe;

    /// Lists all active exposures currently managed by this ingress provider.
    fn inspect(&self) -> impl Future<Output = Result<Vec<IngressExposure>, ProviderError>> + Send;

    /// Exposes a `swd`-guarded loopback endpoint under `attempt_key`.
    fn expose(
        &self,
        attempt_key: &str,
        request: &IngressExposeRequest,
    ) -> impl Future<Output = Result<IngressExposure, ProviderError>> + Send;

    /// Verifies that `request.url` is live and points at `request.share_id`.
    fn verify(
        &self,
        request: &IngressVerifyRequest,
    ) -> impl Future<Output = Result<IngressVerifyResult, ProviderError>> + Send;

    /// Revokes ONLY the exposure owned by `request.owner_attempt`.
    fn revoke(
        &self,
        attempt_key: &str,
        request: &IngressRevokeRequest,
    ) -> impl Future<Output = Result<IngressRevokeResult, ProviderError>> + Send;

    /// Looks up the outside system's current state for `attempt_key` / `share_id`.
    fn lookup(
        &self,
        attempt_key: &str,
        share_id: &str,
    ) -> impl Future<Output = Result<IngressLookupResult, ProviderError>> + Send;
}

/// Object-safe ingress provider seam for daemon composition and Protocol 2 subprocess adapters.
pub trait DynIngressProvider: Send + Sync + std::fmt::Debug {
    fn kind(&self) -> &str;

    fn scopes(&self) -> &[IngressScope];

    fn inspect(&self) -> EffectFuture<'_, Result<Vec<IngressExposure>, ProviderError>>;

    fn expose<'a>(
        &'a self,
        attempt_key: &'a str,
        request: &'a IngressExposeRequest,
    ) -> EffectFuture<'a, Result<IngressExposure, ProviderError>>;

    fn verify<'a>(
        &'a self,
        request: &'a IngressVerifyRequest,
    ) -> EffectFuture<'a, Result<IngressVerifyResult, ProviderError>>;

    fn revoke<'a>(
        &'a self,
        attempt_key: &'a str,
        request: &'a IngressRevokeRequest,
    ) -> EffectFuture<'a, Result<IngressRevokeResult, ProviderError>>;

    fn lookup<'a>(
        &'a self,
        attempt_key: &'a str,
        share_id: &'a str,
    ) -> EffectFuture<'a, Result<IngressLookupResult, ProviderError>>;
}

impl<T: IngressKind + std::fmt::Debug> DynIngressProvider for T {
    fn kind(&self) -> &str {
        T::NAME
    }

    fn scopes(&self) -> &[IngressScope] {
        &[IngressScope::Tailnet]
    }

    fn inspect(&self) -> EffectFuture<'_, Result<Vec<IngressExposure>, ProviderError>> {
        Box::pin(IngressKind::inspect(self))
    }

    fn expose<'a>(
        &'a self,
        attempt_key: &'a str,
        request: &'a IngressExposeRequest,
    ) -> EffectFuture<'a, Result<IngressExposure, ProviderError>> {
        Box::pin(IngressKind::expose(self, attempt_key, request))
    }

    fn verify<'a>(
        &'a self,
        request: &'a IngressVerifyRequest,
    ) -> EffectFuture<'a, Result<IngressVerifyResult, ProviderError>> {
        Box::pin(IngressKind::verify(self, request))
    }

    fn revoke<'a>(
        &'a self,
        attempt_key: &'a str,
        request: &'a IngressRevokeRequest,
    ) -> EffectFuture<'a, Result<IngressRevokeResult, ProviderError>> {
        Box::pin(IngressKind::revoke(self, attempt_key, request))
    }

    fn lookup<'a>(
        &'a self,
        attempt_key: &'a str,
        share_id: &'a str,
    ) -> EffectFuture<'a, Result<IngressLookupResult, ProviderError>> {
        Box::pin(IngressKind::lookup(self, attempt_key, share_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingress_role_validates_verbs_scopes_and_ignores_future_optional_fields() {
        let valid = json!({
            "kind": "tailscale-serve",
            "verbs": ["inspect", "expose", "verify", "revoke", "lookup"],
            "class": "evidence_only",
            "scopes": ["tailnet"],
            "owns": ["tailscale_serve_port"],
            "future_hint": true
        });
        let role = IngressRole::read("sw-ingress-tailscale-serve", &valid).unwrap();
        assert_eq!(role.describe.kind, "tailscale-serve");
        assert_eq!(role.describe.scopes, vec![IngressScope::Tailnet]);

        // expose without lookup is refused.
        let missing_lookup = json!({
            "kind": "tailscale-serve",
            "verbs": ["inspect", "expose", "revoke"],
            "class": "evidence_only",
            "scopes": ["tailnet"]
        });
        assert!(IngressRole::read("bad", &missing_lookup).is_err());

        // empty scopes is refused.
        let no_scopes = json!({
            "kind": "tailscale-serve",
            "verbs": ["inspect"],
            "class": "evidence_only",
            "scopes": []
        });
        assert!(IngressRole::read("bad", &no_scopes).is_err());
    }

    #[test]
    fn ingress_actuator_profile_enforces_single_binary_argv_allowlist() {
        let profile = IngressActuatorProfile {
            binary: PathBuf::from("/usr/bin/tailscale"),
            allowed_argv_prefixes: vec![
                vec!["serve".into(), "status".into()],
                vec!["serve".into(), "--bg".into()],
            ],
        };
        assert!(
            profile
                .authorize(&["/usr/bin/tailscale".into(), "serve".into(), "status".into()])
                .is_ok()
        );
        assert!(
            profile
                .authorize(&[
                    "/usr/bin/tailscale".into(),
                    "serve".into(),
                    "--bg".into(),
                    "8080".into()
                ])
                .is_ok()
        );
        assert!(profile.authorize(&[]).is_err());
        assert!(
            profile
                .authorize(&["/bin/sh".into(), "-c".into(), "id".into()])
                .is_err()
        );
        assert!(
            profile
                .authorize(&["/usr/bin/tailscale".into(), "up".into()])
                .is_err()
        );
    }
}
