//! Pure domain types and composition-root runtime trait for the ingress family.
//!
//! Owning daemons publish abstract [`ServiceEndpoint`] facts (never hardcoded owner-local
//! `.localhost` URLs or secret preview tokens) into the `endpoints` View so every viewer
//! (CLI, Desktop, Mobile) projects the right URL for its own location.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_kernel_types::EffectFuture;

use crate::failure::IngressError;

/// How the ingress proxy forwards `Host` (and matching `Origin` / `Location`) headers upstream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Stable fold key: `<authority>/<machine>/<service>`.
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
    /// Current exposure scope.
    #[serde(default)]
    pub exposure: Exposure,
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
}
