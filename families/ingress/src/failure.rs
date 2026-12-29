//! Typed refusal reasons and failure mapping for the ingress family.

use sw_kernel_types::{Code, EffectError};
use sw_verb::Unreadable;

/// Ingress family reason codes, persistence classes, and operator hints.
pub mod reason {
    mod table {
        sw_verb::reasons! {
            /// A pin or unpin named a port outside the unprivileged 1024–65535 range.
            SW_INGRESS_PORT_INVALID: permanent => "Read the endpoints View for declared routes, then retry with a guest web port between 1024 and 65535.",
            /// Another machine already holds the bare `localhost:<port>` pin.
            SW_INGRESS_PORT_PINNED: permanent => "Run ingress.unpin.v1 on that port first, or pass force=true to move the localhost pin to the new machine.",
            /// The named machine is not listed on this host.
            SW_INGRESS_MACHINE_NOT_FOUND: permanent => "Read the machines View for the running machines on this host, then retry with the machine's name.",
            /// The named machine is stopped or has no routable address yet.
            SW_INGRESS_MACHINE_NOT_RUNNING: transient => "Start the machine with machine.start.v1 first, then pin its port again.",
            /// The named machine does not declare the requested port in `~/.config/somewhere/routes`.
            SW_INGRESS_ROUTE_UNDECLARED: permanent => "Add \"<service> <port>\" to ~/.config/somewhere/routes inside the machine and run ingress.observe.v1 with reread=true.",
            /// A bare `localhost:<port>` pin targets an older machine resource Generation.
            SW_INGRESS_PIN_STALE: permanent => "The pinned machine was recreated with a new Generation; run ingress.pin.v1 again to bind bare localhost to the new machine.",
            /// Bare `localhost:<port>` capture is unsupported for host-loopback or observed endpoints.
            SW_INGRESS_PIN_UNSUPPORTED: permanent => "Host-loopback and observed listeners already hold their host port; read the endpoints View and open the mux URL (http://<service>--<machine>.sw.localhost:<mux_port>/) instead of pinning bare localhost.",
            /// Sharing an observed external listener is not supported.
            SW_INGRESS_SHARE_UNSUPPORTED: permanent => "Observed external listeners cannot be shared directly; enrol the directory with machine.enroll.v1 or declare the route inside a managed machine.",
            /// Issuing a scoped grant for an observed external listener is not supported.
            SW_INGRESS_GRANT_UNSUPPORTED: permanent => "Observed external listeners cannot receive scoped browser grants directly; enrol the directory with machine.enroll.v1 or declare the route inside a managed machine.",
            /// The local ingress proxy is not serving on this daemon.
            SW_INGRESS_UNAVAILABLE: transient => "Check sw readiness daemon for the web-proxy step and verify swd is serving the local ingress proxy.",
            /// The requested share TTL is outside the allowed 60s–86400s (24h) window.
            SW_INGRESS_TTL_INVALID: permanent => "Run ingress.share.v1 with ttl_seconds between 60 and 86400 (1 minute to 24 hours).",
            /// No active share matches the given share ID.
            SW_INGRESS_SHARE_NOT_FOUND: permanent => "Read the shares View to see active share IDs.",
            /// The requested ingress provider (e.g. tailscale-serve) is not available or ready on this host.
            SW_INGRESS_PROVIDER_UNAVAILABLE: transient => "Check sw readiness daemon and ensure the ingress provider (such as Tailscale Serve or an enrolled ingress_role bundle) is ready, then run ingress.share.v1 again.",
            /// No active scoped browser grant matches the given grant ID.
            SW_INGRESS_GRANT_NOT_FOUND: permanent => "Read the grants View to see active grant IDs.",
            /// The requested dev SSO persona is not configured or not permitted for this caller.
            SW_INGRESS_PERSONA_UNAVAILABLE: permanent => "Define the persona in personas.yaml beside config.toml and retry ingress.grant.v1 (with agent_allowed: true for agent grants) or omit persona.",
            /// The request named an unknown binding ID.
            SW_BINDING_NOT_FOUND: permanent => "Read the bindings View to see active binding IDs.",
            /// A pinned binding observed a different target service incarnation.
            SW_BINDING_INCARNATION_MISMATCH: permanent => "The target service restarted with a different incarnation; run ingress.bind.v1 <machine> <service> --mode pin to re-pin, or use --mode follow.",
            /// A binding's fenced consumer machine generation no longer matches.
            SW_BINDING_CONSUMER_MISMATCH: permanent => "The consumer machine generation changed; run ingress.bind.v1 to create a fresh binding for the new consumer generation.",
            /// A binding request carried invalid arguments (service label, port, TTL, or target).
            SW_BINDING_INVALID: permanent => "Check machine, service (matching [a-z][a-z0-9-]{0,30} without \"--\"), port (1024-65535), and ttl_seconds (60-86400), then retry ingress.bind.v1.",
            /// The local ingress runtime failed unexpectedly while applying or observing routes.
            SW_INGRESS_FAILED: transient => "Read the readiness View and retry the ingress Operation.",
        }
    }

    pub use table::{
        CLASSES, HINTS, SW_BINDING_CONSUMER_MISMATCH, SW_BINDING_INCARNATION_MISMATCH,
        SW_BINDING_INVALID, SW_BINDING_NOT_FOUND, SW_INGRESS_FAILED, SW_INGRESS_GRANT_NOT_FOUND,
        SW_INGRESS_GRANT_UNSUPPORTED, SW_INGRESS_MACHINE_NOT_FOUND, SW_INGRESS_MACHINE_NOT_RUNNING,
        SW_INGRESS_PERSONA_UNAVAILABLE, SW_INGRESS_PIN_STALE, SW_INGRESS_PIN_UNSUPPORTED,
        SW_INGRESS_PORT_INVALID, SW_INGRESS_PORT_PINNED, SW_INGRESS_PROVIDER_UNAVAILABLE,
        SW_INGRESS_ROUTE_UNDECLARED, SW_INGRESS_SHARE_NOT_FOUND, SW_INGRESS_SHARE_UNSUPPORTED,
        SW_INGRESS_TTL_INVALID, SW_INGRESS_UNAVAILABLE,
    };
}

/// Why an ingress family effect failed.
#[derive(Debug, thiserror::Error)]
pub enum IngressError {
    #[error("the arguments do not read: {0}")]
    Unreadable(#[from] Unreadable),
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
        Self {
            code: Code::Failed,
            reason,
            message,
            chain: Vec::new(),
            retryable,
        }
    }
}
