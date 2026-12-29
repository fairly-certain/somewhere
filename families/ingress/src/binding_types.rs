//! Pure domain types for Phase 2 Slice 2 directed both-end-fenced service bindings and
//! structured epistemic witnesses.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_verb::schema::{open, string};
use sw_verb::schemars::JsonSchema;

use crate::types::HostRewrite;

/// How a service binding reacts when the target service restarts with a new incarnation on the
/// same port.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "snake_case")]
pub enum BindingMode {
    /// Fail closed with HTTP 410 `SW_BINDING_INCARNATION_MISMATCH` if the target's incarnation
    /// diverges from `pinned_incarnation`.
    Pin,
    /// Record an [`IncarnationTransition`] and advance `pinned_incarnation` when the target
    /// restarts cleanly with a new incarnation.
    #[default]
    Follow,
}

/// Current lifecycle and fence status of a [`ServiceBinding`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "snake_case")]
pub enum BindingStatus {
    #[default]
    Active,
    IncarnationMismatch,
    TargetStopped,
    Unavailable,
    Expired,
    Released,
}

/// Recorded transition of a binding's observed target incarnation (capped in memory/state).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct IncarnationTransition {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[schemars(schema_with = "string")]
    pub at: Timestamp,
}

/// Strictly redacted L7 summary captured in memory when a binding has `--tap` enabled.
///
/// Never stores query values, cookies, authorization headers, or request/response bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct TapSummary {
    #[schemars(schema_with = "string")]
    pub at: Timestamp,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub query_keys: Vec<String>,
    pub status: u16,
    pub latency_ms: u64,
    pub request_nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_incarnation: Option<String>,
    #[serde(default)]
    pub upgrade: bool,
}

/// One directed, both-end-fenced service binding published into the `bindings` View.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct ServiceBinding {
    pub key: String,
    pub binding_id: String,
    pub attempt_key: String,
    pub authority: String,
    pub consumer_scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer_generation: Option<String>,
    pub listen_port: u16,
    pub listen_url: String,
    pub provider_instance: String,
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_generation: Option<String>,
    pub service: String,
    pub target_port: u16,
    #[serde(default)]
    pub host_rewrite: HostRewrite,
    #[serde(default)]
    pub mode: BindingMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_incarnation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_incarnation: Option<String>,
    #[serde(default)]
    pub status: BindingStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub shared_target: bool,
    #[serde(default)]
    pub consumer_count: usize,
    #[serde(default)]
    pub tap_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wiretap_session_id: Option<String>,
    #[schemars(schema_with = "string")]
    pub created_at: Timestamp,
    #[schemars(schema_with = "string")]
    pub expires_at: Timestamp,
    #[serde(default)]
    pub transitions: Vec<IncarnationTransition>,
}

/// Epistemic confidence grade reported by `ingress.witness.v1`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "snake_case")]
pub enum EpistemicStatus {
    /// Target metadata is declared locally, with no live probe or runtime observation.
    Declared,
    /// A response or runtime observation was gathered, but independent nonce/revision/incarnation
    /// confirmation did not hold.
    Observed,
    /// Live probe echoed the fresh request nonce and matched expected incarnation and revision.
    IndependentlyConfirmed,
    /// Target could not be reached or probed.
    #[default]
    Unknown,
}

/// Structured witness report returned by `ingress.witness.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct ServiceWitness {
    pub epistemic_status: EpistemicStatus,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<BindingMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_incarnation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_incarnation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incarnation_match: Option<bool>,
    #[serde(default)]
    pub shared_target: bool,
    #[serde(default)]
    pub consumer_count: usize,
    pub request_nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub responding_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub echoed_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_match: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub responding_fixture_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture_match: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wiretap_session_id: Option<String>,
    #[schemars(schema_with = "string")]
    pub observed_at: Timestamp,
    pub source: String,
    #[serde(default)]
    pub tap_recent: Vec<TapSummary>,
}

/// Request passed to [`crate::types::IngressRuntime::bind`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindRequest {
    pub attempt_key: String,
    pub machine: String,
    pub service: String,
    pub consumer_scope: String,
    pub consumer_generation: Option<String>,
    pub mode: BindingMode,
    pub port: Option<u16>,
    pub listen_port: Option<u16>,
    pub ttl_seconds: u64,
    pub tap: bool,
    pub fixture_ref: Option<String>,
    pub wiretap_session_id: Option<String>,
}

/// Result of creating or refreshing a directed service binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct BindOutcome {
    pub binding: ServiceBinding,
    pub rows: Vec<ServiceBinding>,
}

/// Request passed to [`crate::types::IngressRuntime::unbind`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnbindRequest {
    pub binding_id: String,
}

/// Result of releasing a directed service binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct UnbindOutcome {
    pub binding_id: String,
    pub unbound: bool,
    pub rows: Vec<ServiceBinding>,
}

/// Request passed to [`crate::types::IngressRuntime::rebind`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebindRequest {
    pub binding_id: String,
    pub expected_incarnation: Option<String>,
    pub mode: Option<BindingMode>,
    pub tap: Option<bool>,
    pub ttl_seconds: Option<u64>,
}

/// Result of atomically rebinding a directed service binding in place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct RebindOutcome {
    pub binding: ServiceBinding,
    pub rows: Vec<ServiceBinding>,
}

/// Snapshot returned by [`crate::types::IngressRuntime::observe_bindings`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct BindingsSnapshot {
    pub authority: String,
    pub rows: Vec<ServiceBinding>,
}

/// Result of sweeping expired or stale bindings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct BindingsSweepOutcome {
    pub expired_ids: Vec<String>,
    pub rows: Vec<ServiceBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persist_error: Option<String>,
}

/// Request passed to [`crate::types::IngressRuntime::witness`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessRequest {
    pub binding_id: Option<String>,
    pub machine: Option<String>,
    pub service: Option<String>,
    pub probe_path: Option<String>,
    pub probe: bool,
    pub expected_revision: Option<String>,
    pub fixture_ref: Option<String>,
    pub wiretap_session_id: Option<String>,
}

/// Argument descriptions advertised by `ingress.bind.v1`.
pub(crate) const BIND_ARGUMENTS: &[(&str, &str)] = &[
    ("machine", "Target machine name (managed or observed)."),
    (
        "service",
        "Service label matching [a-z][a-z0-9-]{0,30} without \"--\".",
    ),
    (
        "consumer_scope",
        "Consumer label stamped on non-authoritative forwarding headers.",
    ),
    (
        "consumer_generation",
        "Optional consumer generation checked on every request.",
    ),
    (
        "mode",
        "Incarnation handling mode: follow (default) or pin.",
    ),
    ("port", "Optional explicit target port (1024..=65535)."),
    (
        "listen_port",
        "Optional loopback listen port (0 or omitted for ephemeral).",
    ),
    (
        "ttl_seconds",
        "Binding lifetime in seconds between 60 and 86400 (default 14400).",
    ),
    ("tap", "Capture bounded in-memory redacted L7 summaries."),
    ("fixture_ref", "Optional fixture reference identifier."),
    (
        "wiretap_session_id",
        "Optional external wiretap session identifier.",
    ),
];

/// Argument descriptions advertised by `ingress.witness.v1`.
pub(crate) const WITNESS_ARGUMENTS: &[(&str, &str)] = &[
    (
        "binding_id",
        "Active binding ID to witness (or supply both machine and service).",
    ),
    (
        "machine",
        "Target machine name (managed or observed) when binding_id is omitted.",
    ),
    (
        "service",
        "Target service label when binding_id is omitted.",
    ),
    (
        "probe_path",
        "Optional HTTP path to probe on the target (default \"/\").",
    ),
    (
        "probe",
        "Whether to send a live nonce probe request (default true).",
    ),
    (
        "expected_revision",
        "Optional revision identifier to compare against the responding service.",
    ),
    (
        "fixture_ref",
        "Optional fixture reference identifier to verify against the response.",
    ),
    (
        "wiretap_session_id",
        "Optional external wiretap session identifier.",
    ),
];

/// One local loopback/wildcard TCP listener discovered on demand by `ingress.listeners.observe.v1`.
///
/// Never exposes process argv or environment variables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct LocalListener {
    pub port: u16,
    pub pid: u32,
    pub process_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incarnation: Option<String>,
    pub attached: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attached_machine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attached_service: Option<String>,
}

/// Snapshot returned by [`crate::types::IngressRuntime::observe_listeners`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct LocalListenersSnapshot {
    pub authority: String,
    pub listeners: Vec<LocalListener>,
}
