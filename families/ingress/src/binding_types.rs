//! Directed service binding and epistemic witness types (re-exported from `sw-ingress-types`).

pub use sw_ingress_types::binding_types::{
    BIND_ARGUMENTS, BindOutcome, BindRequest, BindingMode, BindingStatus, BindingsSnapshot,
    BindingsSweepOutcome, DEFAULT_BINDING_TTL_SECONDS, EpistemicStatus, IncarnationTransition,
    LocalListener, LocalListenersSnapshot, MAX_BINDING_TTL_SECONDS, MIN_BINDING_TTL_SECONDS,
    RebindOutcome, RebindRequest, ServiceBinding, ServiceWitness, TapSummary, UnbindOutcome,
    UnbindRequest, WITNESS_ARGUMENTS, WitnessRequest,
};

use jiff::Timestamp;
use serde::Serialize;
use sw_verb::schema::{open, string};
use sw_verb::schemars::{JsonSchema, Schema, SchemaGenerator};

/// JSON Schema matching `serde(rename_all = "snake_case")` for [`BindingMode`].
pub(crate) fn binding_mode_schema(_gen: &mut SchemaGenerator) -> Schema {
    sw_verb::schemars::json_schema!({
        "oneOf": [
            {"const": "pin", "type": "string"},
            {"const": "follow", "type": "string"}
        ]
    })
}

/// JSON Schema matching `Option<BindingMode>`.
pub(crate) fn opt_binding_mode_schema(_gen: &mut SchemaGenerator) -> Schema {
    sw_verb::schemars::json_schema!({
        "anyOf": [
            {
                "oneOf": [
                    {"const": "pin", "type": "string"},
                    {"const": "follow", "type": "string"}
                ]
            },
            {"type": "null"}
        ]
    })
}

/// JSON Schema matching `serde(rename_all = "snake_case")` for [`EpistemicStatus`].
fn epistemic_status_schema(_gen: &mut SchemaGenerator) -> Schema {
    sw_verb::schemars::json_schema!({
        "oneOf": [
            {"const": "declared", "type": "string"},
            {"const": "observed", "type": "string"},
            {"const": "independently_confirmed", "type": "string"},
            {"const": "unknown", "type": "string"}
        ]
    })
}

/// Schema mirror of [`TapSummary`] for `ingress.witness.v1` output schema generation.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct WitnessTapSchema {
    #[schemars(schema_with = "string")]
    pub(crate) at: Timestamp,
    pub(crate) method: String,
    pub(crate) path: String,
    #[serde(default)]
    pub(crate) query_keys: Vec<String>,
    pub(crate) status: u16,
    pub(crate) latency_ms: u64,
    pub(crate) request_nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) witness_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) observed_incarnation: Option<String>,
    #[serde(default)]
    pub(crate) upgrade: bool,
}

/// Transparent output wrapper giving `ingress.witness.v1` its exact committed JSON schema
/// without dragging `sw-verb`/`schemars` into `sw-ingress-types`.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct WitnessOutput {
    #[schemars(schema_with = "epistemic_status_schema")]
    pub(crate) epistemic_status: EpistemicStatus,
    pub(crate) reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) binding_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) consumer_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) target_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "opt_binding_mode_schema")]
    pub(crate) mode: Option<BindingMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pinned_incarnation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) observed_incarnation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) incarnation_match: Option<bool>,
    #[serde(default)]
    pub(crate) shared_target: bool,
    #[serde(default)]
    pub(crate) consumer_count: usize,
    pub(crate) request_nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) probe_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) responding_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) echoed_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) expected_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) revision_match: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) fixture_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) responding_fixture_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) fixture_match: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) wiretap_session_id: Option<String>,
    #[schemars(schema_with = "string")]
    pub(crate) observed_at: Timestamp,
    pub(crate) source: String,
    #[serde(default)]
    #[schemars(with = "Vec<WitnessTapSchema>")]
    pub(crate) tap_recent: Vec<TapSummary>,
}

impl From<ServiceWitness> for WitnessOutput {
    fn from(w: ServiceWitness) -> Self {
        Self {
            epistemic_status: w.epistemic_status,
            reason: w.reason,
            binding_id: w.binding_id,
            consumer_scope: w.consumer_scope,
            target_endpoint: w.target_endpoint,
            mode: w.mode,
            pinned_incarnation: w.pinned_incarnation,
            observed_incarnation: w.observed_incarnation,
            incarnation_match: w.incarnation_match,
            shared_target: w.shared_target,
            consumer_count: w.consumer_count,
            request_nonce: w.request_nonce,
            probe_status: w.probe_status,
            responding_revision: w.responding_revision,
            echoed_nonce: w.echoed_nonce,
            expected_revision: w.expected_revision,
            revision_match: w.revision_match,
            fixture_ref: w.fixture_ref,
            responding_fixture_ref: w.responding_fixture_ref,
            fixture_match: w.fixture_match,
            wiretap_session_id: w.wiretap_session_id,
            observed_at: w.observed_at,
            source: w.source,
            tap_recent: w.tap_recent,
        }
    }
}
