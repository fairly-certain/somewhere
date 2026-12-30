//! Typed refusal reasons and failure mapping for the ingress family and host proxy.

use sw_kernel_types::EffectError;

/// Ingress family reason codes shared between `sw-family-ingress` and `sw-web-proxy`.
pub mod reason {
    use sw_kernel_types::Reason;

    /// A pin or unpin named a port outside the unprivileged 1024–65535 range.
    pub const SW_INGRESS_PORT_INVALID: Reason = Reason::new("SW_INGRESS_PORT_INVALID");
    /// Another machine already holds the bare `localhost:<port>` pin.
    pub const SW_INGRESS_PORT_PINNED: Reason = Reason::new("SW_INGRESS_PORT_PINNED");
    /// The named machine is not listed on this host.
    pub const SW_INGRESS_MACHINE_NOT_FOUND: Reason = Reason::new("SW_INGRESS_MACHINE_NOT_FOUND");
    /// The named machine is stopped or has no routable address yet.
    pub const SW_INGRESS_MACHINE_NOT_RUNNING: Reason =
        Reason::new("SW_INGRESS_MACHINE_NOT_RUNNING");
    /// The named machine does not declare the requested port in `~/.config/somewhere/routes`.
    pub const SW_INGRESS_ROUTE_UNDECLARED: Reason = Reason::new("SW_INGRESS_ROUTE_UNDECLARED");
    /// A bare `localhost:<port>` pin targets an older machine resource Generation.
    pub const SW_INGRESS_PIN_STALE: Reason = Reason::new("SW_INGRESS_PIN_STALE");
    /// Bare `localhost:<port>` capture is unsupported for host-loopback or observed endpoints.
    pub const SW_INGRESS_PIN_UNSUPPORTED: Reason = Reason::new("SW_INGRESS_PIN_UNSUPPORTED");
    /// Sharing an observed external listener is not supported.
    pub const SW_INGRESS_SHARE_UNSUPPORTED: Reason = Reason::new("SW_INGRESS_SHARE_UNSUPPORTED");
    /// Issuing a scoped grant for an observed external listener is not supported.
    pub const SW_INGRESS_GRANT_UNSUPPORTED: Reason = Reason::new("SW_INGRESS_GRANT_UNSUPPORTED");
    /// The local ingress proxy is not serving on this daemon.
    pub const SW_INGRESS_UNAVAILABLE: Reason = Reason::new("SW_INGRESS_UNAVAILABLE");
    /// The requested share TTL is outside the allowed 60s–86400s (24h) window.
    pub const SW_INGRESS_TTL_INVALID: Reason = Reason::new("SW_INGRESS_TTL_INVALID");
    /// No active share matches the given share ID.
    pub const SW_INGRESS_SHARE_NOT_FOUND: Reason = Reason::new("SW_INGRESS_SHARE_NOT_FOUND");
    /// The requested ingress provider (e.g. tailscale-serve) is not available or ready on this host.
    pub const SW_INGRESS_PROVIDER_UNAVAILABLE: Reason =
        Reason::new("SW_INGRESS_PROVIDER_UNAVAILABLE");
    /// No active scoped browser grant matches the given grant ID.
    pub const SW_INGRESS_GRANT_NOT_FOUND: Reason = Reason::new("SW_INGRESS_GRANT_NOT_FOUND");
    /// The requested dev SSO persona is not configured or not permitted for this caller.
    pub const SW_INGRESS_PERSONA_UNAVAILABLE: Reason =
        Reason::new("SW_INGRESS_PERSONA_UNAVAILABLE");
    /// The request named an unknown binding ID.
    pub const SW_BINDING_NOT_FOUND: Reason = Reason::new("SW_BINDING_NOT_FOUND");
    /// A pinned binding observed a different target service incarnation.
    pub const SW_BINDING_INCARNATION_MISMATCH: Reason =
        Reason::new("SW_BINDING_INCARNATION_MISMATCH");
    /// A binding's fenced consumer machine generation no longer matches.
    pub const SW_BINDING_CONSUMER_MISMATCH: Reason = Reason::new("SW_BINDING_CONSUMER_MISMATCH");
    /// A binding request carried invalid arguments (service label, port, TTL, or target).
    pub const SW_BINDING_INVALID: Reason = Reason::new("SW_BINDING_INVALID");
    /// The local ingress runtime failed unexpectedly while applying or observing routes.
    pub const SW_INGRESS_FAILED: Reason = Reason::new("SW_INGRESS_FAILED");
}

/// Why an ingress family effect failed.
#[derive(Debug, thiserror::Error)]
pub enum IngressError {
    #[error("the arguments do not read: {0}")]
    Unreadable(String),
    #[error("port {0} must be between 1024 and 65535")]
    PortInvalid(u16),
    #[error("localhost:{port} is already pinned to {holder}; unpin it or pass force=true")]
    PortPinned { port: u16, holder: String },
    #[error("no machine named {0} on this host")]
    MachineNotFound(String),
    #[error("{machine} is {state}, not running")]
    MachineNotRunning { machine: String, state: String },
    #[error("{machine} declares no web route on port {port}")]
    RouteUndeclared { machine: String, port: u16 },
    #[error("{}", format_service_route_undeclared(machine, service.as_deref()))]
    ServiceRouteUndeclared {
        machine: String,
        service: Option<String>,
    },
    #[error("bare localhost pinning is unsupported: {0}")]
    PinUnsupported(String),
    #[error("sharing is unsupported: {0}")]
    ShareUnsupported(String),
    #[error("browser grant is unsupported: {0}")]
    GrantUnsupported(String),
    #[error("share TTL {0}s must be between 60 and 86400 seconds (1m to 24h)")]
    TtlInvalid(u64),
    #[error("no active share with id {0}")]
    ShareNotFound(String),
    #[error("no active browser grant with id {0}")]
    GrantNotFound(String),
    #[error("ingress persona unavailable: {0}")]
    PersonaUnavailable(String),
    #[error("ingress provider unavailable: {0}")]
    ProviderUnavailable(String),
    #[error("the local ingress proxy is not serving: {0}")]
    Unavailable(String),
    #[error("no active service binding with id {0}")]
    BindingNotFound(String),
    #[error(
        "binding incarnation mismatch for {binding_id}: pinned {pinned:?}, observed {observed:?}"
    )]
    BindingIncarnationMismatch {
        binding_id: String,
        pinned: Option<String>,
        observed: Option<String>,
    },
    #[error(
        "binding consumer mismatch for {binding_id}: expected generation {expected:?}, observed {observed:?}"
    )]
    BindingConsumerMismatch {
        binding_id: String,
        expected: Option<String>,
        observed: Option<String>,
    },
    #[error("invalid service binding: {0}")]
    BindingInvalid(String),
    #[error("{0}")]
    Failed(String),
}

fn format_service_route_undeclared(machine: &str, service: Option<&str>) -> String {
    match service {
        Some(svc) => format!("{machine} declares no web route for service {svc}"),
        None => format!("{machine} declares no web routes"),
    }
}

impl From<IngressError> for EffectError {
    fn from(error: IngressError) -> Self {
        use sw_kernel_types::reason as kernel;
        let message = error.to_string();
        let (reason, retryable) = match error {
            IngressError::Unreadable(_) => (kernel::SW_INTENT_ARGUMENTS, false),
            IngressError::PortInvalid(_) => (reason::SW_INGRESS_PORT_INVALID, false),
            IngressError::PortPinned { .. } => (reason::SW_INGRESS_PORT_PINNED, false),
            IngressError::PinUnsupported(_) => (reason::SW_INGRESS_PIN_UNSUPPORTED, false),
            IngressError::ShareUnsupported(_) => (reason::SW_INGRESS_SHARE_UNSUPPORTED, false),
            IngressError::GrantUnsupported(_) => (reason::SW_INGRESS_GRANT_UNSUPPORTED, false),
            IngressError::MachineNotFound(_) => (reason::SW_INGRESS_MACHINE_NOT_FOUND, false),
            IngressError::MachineNotRunning { .. } => {
                (reason::SW_INGRESS_MACHINE_NOT_RUNNING, true)
            }
            IngressError::RouteUndeclared { .. } | IngressError::ServiceRouteUndeclared { .. } => {
                (reason::SW_INGRESS_ROUTE_UNDECLARED, false)
            }
            IngressError::TtlInvalid(_) => (reason::SW_INGRESS_TTL_INVALID, false),
            IngressError::ShareNotFound(_) => (reason::SW_INGRESS_SHARE_NOT_FOUND, false),
            IngressError::GrantNotFound(_) => (reason::SW_INGRESS_GRANT_NOT_FOUND, false),
            IngressError::PersonaUnavailable(_) => (reason::SW_INGRESS_PERSONA_UNAVAILABLE, false),
            IngressError::ProviderUnavailable(_) => (reason::SW_INGRESS_PROVIDER_UNAVAILABLE, true),
            IngressError::Unavailable(_) => (reason::SW_INGRESS_UNAVAILABLE, true),
            IngressError::BindingNotFound(_) => (reason::SW_BINDING_NOT_FOUND, false),
            IngressError::BindingIncarnationMismatch { .. } => {
                (reason::SW_BINDING_INCARNATION_MISMATCH, false)
            }
            IngressError::BindingConsumerMismatch { .. } => {
                (reason::SW_BINDING_CONSUMER_MISMATCH, false)
            }
            IngressError::BindingInvalid(_) => (reason::SW_BINDING_INVALID, false),
            IngressError::Failed(_) => (reason::SW_INGRESS_FAILED, true),
        };
        Self::failed(reason, message, retryable)
    }
}
