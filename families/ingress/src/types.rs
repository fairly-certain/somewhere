//! Pure domain types and composition-root runtime trait (re-exported from `sw-ingress-types`).

pub use sw_ingress_types::types::{
    ActiveGrant, ActivePersonaBinding, ActiveShare, AttachOutcome, AttachRequest, DetachOutcome,
    DetachRequest, Exposure, GrantOutcome, GrantRequest, GrantRevokeOutcome, GrantSweepOutcome,
    HostRewrite, IngressRuntime, IngressSnapshot, PersonaClearOutcome, PersonaSetOutcome,
    PersonaSetRequest, PersonaSpec, PersonasSnapshot, PinOutcome, PortConflict, PortPin,
    RevokeOutcome, ServiceEndpoint, ShareOutcome, ShareRequest, ShareScope, SweepOutcome,
    UnpinOutcome,
};

/// JSON Schema matching the `serde(rename_all = "lowercase")` representation of [`HostRewrite`].
pub(crate) fn host_rewrite_schema(
    _gen: &mut sw_verb::schemars::SchemaGenerator,
) -> sw_verb::schemars::Schema {
    sw_verb::schemars::json_schema!({
        "oneOf": [
            {"const": "preserve", "type": "string"},
            {"const": "localhost", "type": "string"}
        ]
    })
}

/// JSON Schema matching the `serde(rename_all = "snake_case")` representation of [`ShareScope`].
pub(crate) fn share_scope_schema(
    _gen: &mut sw_verb::schemars::SchemaGenerator,
) -> sw_verb::schemars::Schema {
    sw_verb::schemars::json_schema!({
        "oneOf": [
            {"const": "tailnet", "type": "string"},
            {"const": "public", "type": "string"}
        ]
    })
}
