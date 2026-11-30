//! Closed, versioned condition type catalog registered in `forge-claims`
//! (facts-and-offers.md, decision 5).

use std::collections::BTreeMap;

use serde_json::{Value, json};
use sw_claims::{
    Cardinality, ClaimError, ClaimType, ClaimTypeRegistry, DisplayHint, ObjectKind, Role, StaleRule,
};

use crate::model::{ConditionError, DEFAULT_SCOPE};

pub const EXEC_V1: &str = "exec.v1";
pub const IDENTITY_V1: &str = "identity.v1";
pub const REACH_V1: &str = "reach.v1";
pub const GATEWAY_REACH_V1: &str = "gateway.reach.v1"; // ast-grep-ignore: no-capability-literal-rust -- closed condition type name (facts-and-offers.md), not a capability
pub const HOST_REACH_V1: &str = "host.reach.v1"; // ast-grep-ignore: no-capability-literal-rust -- closed condition type name (work-vpn-architecture-upgrade-plan.md), not a capability
pub const ACCESS_V1: &str = "access.v1";
pub const RECIPE_V1: &str = "recipe.v1";
pub const REPOSITORY_V1: &str = "repository.v1";
pub const READY_V1: &str = "ready.v1";
pub const CAPACITY_V1: &str = "capacity.v1";

/// Closed list of all built-in versioned condition type names.
pub const CONDITION_TYPES: &[&str] = &[
    EXEC_V1,
    IDENTITY_V1,
    REACH_V1,
    GATEWAY_REACH_V1,
    HOST_REACH_V1,
    ACCESS_V1,
    RECIPE_V1,
    REPOSITORY_V1,
    READY_V1,
    CAPACITY_V1,
];

/// Reports whether `name` is one of the closed versioned condition types.
pub fn is_condition_type(name: &str) -> bool {
    CONDITION_TYPES.contains(&name)
}

fn holds_object() -> ObjectKind {
    ObjectKind::Value {
        schema: json!({"type": "string", "enum": ["true", "false", "unknown"]}),
    }
}

fn condition_claim_type(
    name: &str,
    subject_kind: &str,
    stale: StaleRule,
    arguments_schema: Value,
) -> ClaimType {
    ClaimType {
        name: name.to_owned(),
        version: 1,
        subject_kind: subject_kind.to_owned(),
        object: holds_object(),
        cardinality: Cardinality::One,
        role: Role::About,
        derived: false,
        corroborates: None,
        stale,
        display: DisplayHint::default(),
        arguments_schema: Some(arguments_schema),
    }
}

/// Returns all nine closed condition types as [`ClaimType`] declarations for `forge-claims`.
pub fn condition_types() -> Vec<ClaimType> {
    vec![
        condition_claim_type(
            EXEC_V1,
            "machine",
            StaleRule::OnResourceGenerationChange,
            json!({
                "type": "object",
                "required": ["machine"],
                "properties": {
                    "machine": {"type": "string", "minLength": 1},
                    "transport": {"type": "string"}
                },
                "additionalProperties": false
            }),
        ),
        condition_claim_type(
            IDENTITY_V1,
            "machine",
            StaleRule::OnResourceGenerationChange,
            json!({
                "type": "object",
                "required": ["machine"],
                "properties": {
                    "machine": {"type": "string", "minLength": 1},
                    "provider_identity": {"type": "string"}
                },
                "additionalProperties": false
            }),
        ),
        condition_claim_type(
            REACH_V1,
            "machine",
            StaleRule::AfterSecondsOrGenerationChange { seconds: 600 },
            json!({
                "type": "object",
                "required": ["from", "service", "protocol", "dns"],
                "properties": {
                    "from": {"type": "string", "minLength": 1},
                    "service": {"type": "string", "minLength": 1},
                    "protocol": {"type": "string", "enum": ["https", "ssh", "tcp", "ip", "udp"]},
                    "dns": {"type": "string", "enum": ["private", "public", "any"]}
                },
                "additionalProperties": false
            }),
        ),
        condition_claim_type(
            GATEWAY_REACH_V1,
            "gateway",
            StaleRule::AfterSeconds { seconds: 600 },
            json!({
                "type": "object",
                "required": ["gateway", "service"],
                "properties": {
                    "gateway": {"type": "string", "minLength": 1},
                    "service": {"type": "string", "minLength": 1}
                },
                "additionalProperties": false
            }),
        ),
        condition_claim_type(
            HOST_REACH_V1,
            "host",
            StaleRule::AfterSeconds { seconds: 300 },
            json!({
                "type": "object",
                "required": ["host", "target"],
                "properties": {
                    "host": {"type": "string", "minLength": 1},
                    "target": {"type": "string", "minLength": 1}
                },
                "additionalProperties": false
            }),
        ),
        condition_claim_type(
            ACCESS_V1,
            "principal",
            StaleRule::Never,
            json!({
                "type": "object",
                "required": ["principal", "destination"],
                "properties": {
                    "principal": {"type": "string", "minLength": 1},
                    "destination": {"type": "string", "minLength": 1}
                },
                "additionalProperties": false
            }),
        ),
        condition_claim_type(
            RECIPE_V1,
            "machine",
            StaleRule::OnResourceGenerationChange,
            json!({
                "type": "object",
                "required": ["machine", "recipe"],
                "properties": {
                    "machine": {"type": "string", "minLength": 1},
                    "recipe": {"type": "string", "minLength": 1},
                    "recipe_generation": {"type": "string"}
                },
                "additionalProperties": false
            }),
        ),
        condition_claim_type(
            REPOSITORY_V1,
            "machine",
            StaleRule::AfterSeconds { seconds: 600 },
            json!({
                "type": "object",
                "required": ["machine", "repository", "branch"],
                "properties": {
                    "machine": {"type": "string", "minLength": 1},
                    "repository": {"type": "string", "minLength": 1},
                    "branch": {"type": "string", "minLength": 1}
                },
                "additionalProperties": false
            }),
        ),
        condition_claim_type(
            READY_V1,
            "machine",
            StaleRule::AfterSeconds { seconds: 300 },
            json!({
                "type": "object",
                "required": ["machine", "check"],
                "properties": {
                    "machine": {"type": "string", "minLength": 1},
                    "check": {"type": "string", "minLength": 1}
                },
                "additionalProperties": false
            }),
        ),
        condition_claim_type(
            CAPACITY_V1,
            "instance",
            StaleRule::AfterSeconds { seconds: 300 },
            json!({
                "type": "object",
                "required": ["instance"],
                "properties": {
                    "instance": {"type": "string", "minLength": 1},
                    "requirements": {"type": "object"}
                },
                "additionalProperties": false
            }),
        ),
    ]
}

/// Registers every closed condition type in [`ClaimTypeRegistry`].
pub fn register_condition_types(registry: &ClaimTypeRegistry) -> Result<(), ClaimError> {
    for ty in condition_types() {
        registry.register_type(ty)?;
    }
    Ok(())
}

/// Computes the canonical RFC 8785 SHA-256 digest of a condition `(type, arguments, scope)`.
pub fn condition_digest(
    condition_type: &str,
    arguments: &BTreeMap<String, Value>,
    scope: &str,
) -> Result<String, ConditionError> {
    if !is_condition_type(condition_type) {
        return Err(ConditionError::UnknownType(condition_type.to_owned()));
    }
    let scope = if scope.is_empty() {
        DEFAULT_SCOPE
    } else {
        scope
    };
    let doc = json!({
        "type": condition_type,
        "arguments": arguments,
        "scope": scope,
    });
    let encoded = serde_json::to_string(&doc).map_err(|e| ConditionError::Digest(e.to_string()))?;
    let digest = sw_digest::digest::<sw_digest::Payload>(&encoded)
        .map_err(|e| ConditionError::Digest(e.to_string()))?;
    Ok(digest.to_string())
}
