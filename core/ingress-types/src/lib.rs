//! Runtime-free shared ingress vocabulary, traits, and path filters (extracted in A4).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod binding_types;
pub mod failure;
pub mod path_filter;
pub mod types;

pub use binding_types::{
    BindOutcome, BindRequest, BindingMode, BindingStatus, BindingsSnapshot, BindingsSweepOutcome,
    DEFAULT_BINDING_TTL_SECONDS, EpistemicStatus, IncarnationTransition, LocalListener,
    LocalListenersSnapshot, MAX_BINDING_TTL_SECONDS, MIN_BINDING_TTL_SECONDS, RebindOutcome,
    RebindRequest, ServiceBinding, ServiceWitness, TapSummary, UnbindOutcome, UnbindRequest,
    WitnessRequest,
};
pub use failure::{IngressError, reason};
pub use path_filter::{
    BLOCKED_PUBLIC_HMR_PREFIXES, BLOCKED_SENSITIVE_PREFIXES, contains_path_traversal,
    is_blocked_dev_path_for_scope, normalize_path_for_filter, path_matches_prefix,
};
pub use types::{
    ActiveGrant, ActivePersonaBinding, ActiveShare, AttachOutcome, AttachRequest, DetachOutcome,
    DetachRequest, Exposure, GrantOutcome, GrantRequest, GrantRevokeOutcome, GrantSweepOutcome,
    HostRewrite, IngressRuntime, IngressSnapshot, PersonaClearOutcome, PersonaSetOutcome,
    PersonaSetRequest, PersonaSpec, PersonasSnapshot, PinOutcome, PortConflict, PortPin,
    RevokeOutcome, ServiceEndpoint, ShareOutcome, ShareRequest, ShareScope, SweepOutcome,
    UnpinOutcome,
};
