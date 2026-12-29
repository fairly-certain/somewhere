//! Pure domain types and composition-root runtime trait for the ingress family.
//!
//! Owning daemons publish abstract [`ServiceEndpoint`] facts (never hardcoded owner-local
//! `.localhost` URLs or secret preview tokens) into the `endpoints` View so every viewer
//! (CLI, Desktop, Mobile) projects the right URL for its own location.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_kernel_types::EffectFuture;

use crate::binding_types::{
    BindOutcome, BindRequest, BindingsSnapshot, BindingsSweepOutcome, LocalListenersSnapshot,
    RebindOutcome, RebindRequest, ServiceWitness, UnbindOutcome, UnbindRequest, WitnessRequest,
};
use crate::failure::IngressError;

/// How the ingress proxy forwards `Host` (and matching `Origin` / `Location`) headers upstream.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    sw_verb::schemars::JsonSchema,
)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "lowercase")]
pub enum HostRewrite {
    /// Forward the browser's `Host` header unchanged.
    #[default]
    Preserve,
    /// Rewrite upstream `Host` and matching `Origin` to `localhost:<port>`, translating
    /// matching `Location` redirects back to the browser host.
    Localhost,
}

impl HostRewrite {
    fn is_preserve(&self) -> bool {
        matches!(self, Self::Preserve)
    }
}

/// Exposure scope advertised by a service endpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Exposure {
    /// Reachable only via the owning host's loopback proxy (or peer tunnel in Phase 2).
    #[default]
    LocalOnly,
    /// Reachable across enrolled Tailnet peers.
    Tailnet,
    /// Published externally via an explicit time-bounded Share Lease.
    Shared,
}

/// One abstract web/TCP service endpoint published into the `endpoints` View.
///
/// Carries identity, guest port, and machine resource Generation—never a literal `.localhost`
/// URL string or secret credential—so viewers project the right URL locally (closing F201).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceEndpoint {
    /// Stable fold key: `<authority>/<provider_instance>/<machine>[@<generation>]/<service>`.
    pub key: String,
    /// Owning daemon ID (or host label when standalone).
    pub authority: String,
    /// Compute provider instance ID (e.g. `local`, `docker`, `boat-small`).
    pub provider_instance: String,
    /// Machine name on the owning authority.
    pub machine: String,
    /// Machine resource Generation when observed; invalidates stale pins/shares on recreate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_generation: Option<String>,
    /// Optional project/org realm label for `<machine>.<realm>.sw.localhost`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    /// Route service name declared in `~/.config/somewhere/routes`.
    pub service: String,
    /// Guest TCP port (1024..=65535).
    pub port: u16,
    /// Local loopback mux port hosting this endpoint, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mux_port: Option<u16>,
    /// Transport protocol (`http`, `https`, `ws`, `tcp`).
    pub protocol: String,
    /// Optional upstream `Host` rewrite mode.
    #[serde(default, skip_serializing_if = "HostRewrite::is_preserve")]
    pub host_rewrite: HostRewrite,
    /// Observed machine state (`running`, `stopped`, etc.).
    pub state: String,
    /// Whether bare `localhost:<port>` is currently pinned to this machine and generation.
    #[serde(default)]
    pub pinned_localhost: bool,
    /// Optional listener incarnation identity (changes when a service restarts on the same port).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incarnation: Option<String>,
    /// Current exposure scope.
    #[serde(default)]
    pub exposure: Exposure,
    /// True when attached as an observed host listener with zero kill authority.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub observed: bool,
}

/// One active bare `localhost:<port>` pin held by the local ingress proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortPin {
    pub port: u16,
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_generation: Option<String>,
    pub pinned_at: Timestamp,
    /// True when the machine's current Generation no longer matches `machine_generation` or the
    /// machine is gone; stale pins refuse traffic rather than routing to a replacement machine.
    #[serde(default)]
    pub stale: bool,
}

/// A loopback port another process holds on this host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortConflict {
    pub port: u16,
    pub error: String,
}

/// Snapshot returned by [`IngressRuntime::observe`] for `ingress.observe.v1` and the `endpoints` View.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressSnapshot {
    pub serving: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mux_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mux_conflict: Option<String>,
    pub ports: Vec<u16>,
    pub endpoints: Vec<ServiceEndpoint>,
    pub pins: Vec<PortPin>,
    pub conflicts: Vec<PortConflict>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unlisted: Vec<String>,
}

/// Result of pinning bare `localhost:<port>` to a running machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinOutcome {
    pub pin: PortPin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_machine: Option<String>,
}

/// Result of releasing a bare `localhost:<port>` pin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnpinOutcome {
    pub port: u16,
    pub removed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_machine: Option<String>,
}

/// Request passed to [`IngressRuntime::attach`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachRequest {
    pub machine: String,
    pub service: String,
    pub port: u16,
    pub host_rewrite: HostRewrite,
    pub incarnation: Option<String>,
    pub realm: Option<String>,
}

/// Result of attaching an already-running observed host listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachOutcome {
    pub endpoint: ServiceEndpoint,
    pub endpoints: Vec<ServiceEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mux_port: Option<u16>,
}

/// Request passed to [`IngressRuntime::detach`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachRequest {
    pub machine: String,
    pub service: String,
}

/// Result of detaching an observed host listener without killing or signaling its process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetachOutcome {
    pub machine: String,
    pub service: String,
    pub detached: bool,
    pub endpoints: Vec<ServiceEndpoint>,
}

/// Network audience scope for an explicit ingress share.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    sw_verb::schemars::JsonSchema,
)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "snake_case")]
pub enum ShareScope {
    /// Reachable only by authenticated devices on the host's Tailnet (e.g. Tailscale Serve).
    #[default]
    Tailnet,
    /// Reachable over the public internet via an explicitly configured public ingress provider.
    Public,
}

/// One active time-bounded share published into the `shares` View.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveShare {
    /// Stable fold key (`<authority>/<share_id>`).
    pub key: String,
    pub share_id: String,
    pub authority: String,
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_generation: Option<String>,
    pub service: String,
    pub port: u16,
    pub provider: String,
    pub scope: ShareScope,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub https_port: Option<u16>,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    #[serde(default = "default_true")]
    pub block_dev_paths: bool,
    /// True when the machine's current Generation changed or the share passed `expires_at`.
    #[serde(default)]
    pub stale: bool,
}

fn default_true() -> bool {
    true
}

/// Request passed to [`IngressRuntime::share`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareRequest {
    pub attempt_key: String,
    pub machine: String,
    pub service: Option<String>,
    pub port: Option<u16>,
    pub provider: String,
    pub scope: ShareScope,
    pub ttl_seconds: u64,
    pub block_dev_paths: bool,
}

/// Result of creating or refreshing an ingress share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareOutcome {
    pub share: ActiveShare,
    pub rows: Vec<ActiveShare>,
}

/// Result of revoking an ingress share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeOutcome {
    pub share_id: String,
    pub revoked: bool,
    /// Error returned by the external share provider during teardown, if any.
    /// Local listener shutdown and removal still succeed when this is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_revoke_error: Option<String>,
    pub rows: Vec<ActiveShare>,
}

/// Result of sweeping expired or stale-Generation shares.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepOutcome {
    pub revoked_ids: Vec<String>,
    /// External provider teardown errors keyed by `share_id`, if any.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub external_revoke_errors: BTreeMap<String, String>,
    pub rows: Vec<ActiveShare>,
}

/// One active scoped agent browser grant published into the `grants` View.
///
/// Stores only the SHA-256 digest of the capability token — raw bearer tokens are returned once
/// in `GrantOutcome` and never written to Views, journals, or logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveGrant {
    /// Stable fold key (`<authority>/<grant_id>`).
    pub key: String,
    pub grant_id: String,
    pub authority: String,
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_generation: Option<String>,
    pub service: String,
    pub port: u16,
    pub agent_principal: String,
    pub methods: Vec<String>,
    pub path_prefixes: Vec<String>,
    /// Forward-compatible Phase 4B persona slot (always `None` in Phase 4A).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persona: Option<String>,
    /// 64-hex SHA-256 digest of the opaque bearer token (`sha256:<hex>`).
    pub token_sha256: String,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    /// True when the machine's current Generation changed or the grant passed `expires_at`.
    #[serde(default)]
    pub stale: bool,
}

/// Request passed to [`IngressRuntime::grant`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRequest {
    pub attempt_key: String,
    pub machine: String,
    pub service: Option<String>,
    pub port: Option<u16>,
    pub agent_principal: String,
    pub methods: Vec<String>,
    pub path_prefixes: Vec<String>,
    pub ttl_seconds: u64,
    pub persona: Option<String>,
}

/// Result of issuing a scoped agent browser grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantOutcome {
    pub grant: ActiveGrant,
    /// One-time opaque bearer token (`swg_<hex>`) redeemed once at `redeem_path` for an `HttpOnly`
    /// host-only cookie; never persisted in plaintext or published to Views.
    pub token: String,
    /// Loopback redemption path (`/__sw_grant`) on the machine's `*.sw.localhost` host.
    pub redeem_path: String,
    pub rows: Vec<ActiveGrant>,
}

/// Result of revoking a scoped agent browser grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRevokeOutcome {
    pub grant_id: String,
    pub revoked: bool,
    pub rows: Vec<ActiveGrant>,
}

/// Result of sweeping expired or stale-Generation agent browser grants.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantSweepOutcome {
    pub revoked_ids: Vec<String>,
    pub rows: Vec<ActiveGrant>,
}

fn default_agent_allowed() -> bool {
    true
}

/// One org-neutral dev SSO persona specification loaded from `personas.yaml` (or a future
/// workload-identity credential runtime).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonaSpec {
    pub name: String,
    pub sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    /// Optional non-secret OIDC claims merged into signed dev JWTs (e.g. `tenant_id`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub claims: BTreeMap<String, Value>,
    /// Whether delegated agent grants (`ingress.grant.v1 --persona <name>`) may bind this persona.
    #[serde(default = "default_agent_allowed")]
    pub agent_allowed: bool,
}

/// One active human-selected machine dev persona published in the `personas` View.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivePersonaBinding {
    /// Stable fold key (`<authority>/<machine>`).
    pub key: String,
    pub authority: String,
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_generation: Option<String>,
    pub persona: String,
    pub sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    pub acting_principal: String,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    #[serde(default)]
    pub stale: bool,
}

/// Request passed to [`IngressRuntime::set_persona`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonaSetRequest {
    pub machine: String,
    pub persona: String,
    pub acting_principal: String,
    pub ttl_seconds: u64,
}

/// Result of binding a dev persona to a machine's current Generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonaSetOutcome {
    pub binding: ActivePersonaBinding,
    pub issuer_path: String,
    pub jwks_path: String,
    pub key_id: String,
    pub rows: Vec<ActivePersonaBinding>,
}

/// Result of clearing a machine's active dev persona.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonaClearOutcome {
    pub machine: String,
    pub cleared: bool,
    pub rows: Vec<ActivePersonaBinding>,
}

/// Snapshot of configured dev personas and active machine persona bindings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonasSnapshot {
    pub authority: String,
    pub issuer_path: String,
    pub jwks_path: String,
    pub key_id: String,
    pub catalog: Vec<PersonaSpec>,
    pub rows: Vec<ActivePersonaBinding>,
}

/// Composition-root hook implemented by `swd`'s local ingress proxy.
pub trait IngressRuntime: Send + Sync {
    /// Observes local endpoints, bound ports, conflicts, and active pins.
    fn observe(&self, reread: bool) -> EffectFuture<'_, Result<IngressSnapshot, IngressError>>;

    /// Pins bare `localhost:<port>` to `machine`'s current resource Generation.
    fn pin(
        &self,
        machine: &str,
        port: u16,
        force: bool,
    ) -> EffectFuture<'_, Result<PinOutcome, IngressError>>;

    /// Releases any bare `localhost:<port>` pin.
    fn unpin(&self, port: u16) -> EffectFuture<'_, Result<UnpinOutcome, IngressError>>;

    /// Attaches an already-running observed host listener without assuming kill authority.
    fn attach(
        &self,
        _request: AttachRequest,
    ) -> EffectFuture<'_, Result<AttachOutcome, IngressError>> {
        Box::pin(async {
            Err(IngressError::Unavailable(
                "observed host listener attachment is not enabled on this daemon".into(),
            ))
        })
    }

    /// Detaches an observed host listener without killing or signaling its process.
    fn detach(
        &self,
        _request: DetachRequest,
    ) -> EffectFuture<'_, Result<DetachOutcome, IngressError>> {
        Box::pin(async {
            Err(IngressError::Unavailable(
                "observed host listener attachment is not enabled on this daemon".into(),
            ))
        })
    }

    /// Exposes a running local machine's service through a pluggable ingress provider under a
    /// time-bounded, Generation-fenced, path-filtered share.
    fn share(
        &self,
        _request: ShareRequest,
    ) -> EffectFuture<'_, Result<ShareOutcome, IngressError>> {
        Box::pin(async {
            Err(IngressError::ProviderUnavailable(
                "ingress sharing is not configured on this daemon".into(),
            ))
        })
    }

    /// Revokes an active ingress share by ID.
    fn revoke(&self, _share_id: &str) -> EffectFuture<'_, Result<RevokeOutcome, IngressError>> {
        Box::pin(async {
            Err(IngressError::ProviderUnavailable(
                "ingress sharing is not configured on this daemon".into(),
            ))
        })
    }

    /// Sweeps expired or stale-Generation shares and returns the current `shares` View rows.
    fn sweep_shares(&self) -> EffectFuture<'_, Result<SweepOutcome, IngressError>> {
        Box::pin(async { Ok(SweepOutcome::default()) })
    }

    /// Issues a short-lived, Generation-bound, method/path-scoped browser grant for an agent run.
    fn grant(
        &self,
        _request: GrantRequest,
    ) -> EffectFuture<'_, Result<GrantOutcome, IngressError>> {
        Box::pin(async {
            Err(IngressError::Unavailable(
                "scoped agent ingress grants are not enabled on this daemon".into(),
            ))
        })
    }

    /// Revokes an active scoped agent browser grant by ID.
    fn revoke_grant(
        &self,
        _grant_id: &str,
    ) -> EffectFuture<'_, Result<GrantRevokeOutcome, IngressError>> {
        Box::pin(async {
            Err(IngressError::Unavailable(
                "scoped agent ingress grants are not enabled on this daemon".into(),
            ))
        })
    }

    /// Sweeps expired or stale-Generation agent browser grants and returns the `grants` View rows.
    fn sweep_grants(&self) -> EffectFuture<'_, Result<GrantSweepOutcome, IngressError>> {
        Box::pin(async { Ok(GrantSweepOutcome::default()) })
    }

    /// Observes configured dev personas and active machine persona bindings.
    fn observe_personas(&self) -> EffectFuture<'_, Result<PersonasSnapshot, IngressError>> {
        Box::pin(async {
            Err(IngressError::PersonaUnavailable(
                "dev SSO personas are not enabled on this daemon".into(),
            ))
        })
    }

    /// Binds a configured dev persona to `machine`'s current Generation.
    fn set_persona(
        &self,
        _request: PersonaSetRequest,
    ) -> EffectFuture<'_, Result<PersonaSetOutcome, IngressError>> {
        Box::pin(async {
            Err(IngressError::PersonaUnavailable(
                "dev SSO personas are not enabled on this daemon".into(),
            ))
        })
    }

    /// Clears the active dev persona binding for `machine`.
    fn clear_persona(
        &self,
        _machine: &str,
    ) -> EffectFuture<'_, Result<PersonaClearOutcome, IngressError>> {
        Box::pin(async {
            Err(IngressError::PersonaUnavailable(
                "dev SSO personas are not enabled on this daemon".into(),
            ))
        })
    }

    /// Creates or refreshes a directed both-end-fenced service binding.
    fn bind(&self, _request: BindRequest) -> EffectFuture<'_, Result<BindOutcome, IngressError>> {
        Box::pin(async {
            Err(IngressError::Unavailable(
                "directed service bindings are not enabled on this daemon".into(),
            ))
        })
    }

    /// Releases an active directed service binding by ID.
    fn unbind(
        &self,
        _request: UnbindRequest,
    ) -> EffectFuture<'_, Result<UnbindOutcome, IngressError>> {
        Box::pin(async {
            Err(IngressError::Unavailable(
                "directed service bindings are not enabled on this daemon".into(),
            ))
        })
    }

    /// Atomically rebinds an existing directed service binding in place, preserving its
    /// `binding_id` and `listen_port`.
    fn rebind(
        &self,
        _request: RebindRequest,
    ) -> EffectFuture<'_, Result<RebindOutcome, IngressError>> {
        Box::pin(async {
            Err(IngressError::Unavailable(
                "directed service bindings are not enabled on this daemon".into(),
            ))
        })
    }

    /// Observes active directed service bindings.
    fn observe_bindings(&self) -> EffectFuture<'_, Result<BindingsSnapshot, IngressError>> {
        Box::pin(async {
            Err(IngressError::Unavailable(
                "directed service bindings are not enabled on this daemon".into(),
            ))
        })
    }

    /// Sweeps expired or stale directed service bindings and returns current rows.
    fn sweep_bindings(&self) -> EffectFuture<'_, Result<BindingsSweepOutcome, IngressError>> {
        Box::pin(async { Ok(BindingsSweepOutcome::default()) })
    }

    /// Probes a bound or addressed service and emits an epistemic witness.
    fn witness(
        &self,
        _request: WitnessRequest,
    ) -> EffectFuture<'_, Result<ServiceWitness, IngressError>> {
        Box::pin(async {
            Err(IngressError::Unavailable(
                "service witness probing is not enabled on this daemon".into(),
            ))
        })
    }

    /// Discovers local loopback/wildcard listening TCP ports (`>= 1024`) on demand without
    /// reading process argv or environment variables.
    fn observe_listeners(&self) -> EffectFuture<'_, Result<LocalListenersSnapshot, IngressError>> {
        Box::pin(async {
            Err(IngressError::Unavailable(
                "local listener discovery is not enabled on this daemon".into(),
            ))
        })
    }
}
