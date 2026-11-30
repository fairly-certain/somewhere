//! Starting claim vocabulary registered in [`sw_claims::ClaimTypeRegistry`] (edges.md).

use serde_json::json;
use sw_claims::{Cardinality, ClaimType, DisplayHint, ObjectKind, Role, StaleRule};

/// Observer claim staleness window (3x the 30 s recurring interval).
pub(super) const CLAIM_STALE_SECONDS: u64 = 90;

/// The starting claim vocabulary registered as data in [`sw_claims::ClaimTypeRegistry`] (edges.md).
pub fn vocabulary() -> Vec<ClaimType> {
    let stale_obs = StaleRule::AfterSeconds {
        seconds: CLAIM_STALE_SECONDS,
    };
    vec![
        ClaimType {
            name: "contains".into(),
            version: 1,
            subject_kind: "any".into(),
            object: ObjectKind::Subject { subject_kind: None },
            cardinality: Cardinality::Many,
            role: Role::Structure,
            derived: false,
            corroborates: None,
            stale: stale_obs.clone(),
            display: DisplayHint::default(),
            arguments_schema: None,
        },
        ClaimType {
            name: "checked_out".into(),
            version: 1,
            subject_kind: "checkout".into(),
            object: ObjectKind::Subject {
                subject_kind: Some("branch".into()),
            },
            cardinality: Cardinality::One,
            role: Role::About,
            derived: false,
            corroborates: None,
            stale: stale_obs.clone(),
            display: DisplayHint {
                label: Some("Branch".into()),
                column: Some("BRANCHES".into()),
                priority: Some(20),
                format: None,
            },
            arguments_schema: None,
        },
        ClaimType {
            name: "tracks".into(),
            version: 1,
            subject_kind: "branch".into(),
            object: ObjectKind::Reference { source: None },
            cardinality: Cardinality::One,
            role: Role::About,
            derived: false,
            corroborates: None,
            stale: stale_obs.clone(),
            display: DisplayHint::default(),
            arguments_schema: None,
        },
        ClaimType {
            name: "path".into(),
            version: 1,
            subject_kind: "checkout".into(),
            object: ObjectKind::Value {
                schema: json!({"type": "string", "minLength": 1}),
            },
            cardinality: Cardinality::One,
            role: Role::About,
            derived: false,
            corroborates: None,
            stale: stale_obs.clone(),
            display: DisplayHint::default(),
            arguments_schema: None,
        },
        ClaimType {
            name: "dirty".into(),
            version: 1,
            subject_kind: "checkout".into(),
            object: ObjectKind::Value {
                schema: json!({"type": "integer", "minimum": 0}),
            },
            cardinality: Cardinality::One,
            role: Role::About,
            derived: false,
            corroborates: None,
            stale: stale_obs.clone(),
            display: DisplayHint::default(),
            arguments_schema: None,
        },
        ClaimType {
            name: "ahead".into(),
            version: 1,
            subject_kind: "checkout".into(),
            object: ObjectKind::Value {
                schema: json!({"type": "integer", "minimum": 0}),
            },
            cardinality: Cardinality::One,
            role: Role::About,
            derived: false,
            corroborates: None,
            stale: stale_obs.clone(),
            display: DisplayHint::default(),
            arguments_schema: None,
        },
        ClaimType {
            name: "behind".into(),
            version: 1,
            subject_kind: "checkout".into(),
            object: ObjectKind::Value {
                schema: json!({"type": "integer", "minimum": 0}),
            },
            cardinality: Cardinality::One,
            role: Role::About,
            derived: false,
            corroborates: None,
            stale: stale_obs.clone(),
            display: DisplayHint::default(),
            arguments_schema: None,
        },
        ClaimType {
            name: "implements".into(),
            version: 1,
            subject_kind: "branch".into(),
            object: ObjectKind::Reference { source: None },
            cardinality: Cardinality::Many,
            role: Role::About,
            derived: false,
            corroborates: None,
            stale: StaleRule::Never,
            display: DisplayHint {
                label: Some("Tickets".into()),
                column: Some("TICKETS".into()),
                priority: Some(10),
                format: None,
            },
            arguments_schema: None,
        },
        ClaimType {
            name: "implements.matched".into(),
            version: 1,
            subject_kind: "branch".into(),
            object: ObjectKind::Reference { source: None },
            cardinality: Cardinality::Many,
            role: Role::About,
            derived: true,
            corroborates: Some("implements".into()),
            stale: stale_obs.clone(),
            display: DisplayHint {
                label: Some("Matched tickets".into()),
                column: Some("TICKETS".into()),
                priority: Some(15),
                format: None,
            },
            arguments_schema: None,
        },
        ClaimType {
            name: "reviewing".into(),
            version: 1,
            subject_kind: "checkout".into(),
            object: ObjectKind::Reference { source: None },
            cardinality: Cardinality::Many,
            role: Role::About,
            derived: false,
            corroborates: None,
            stale: StaleRule::Never,
            display: DisplayHint::default(),
            arguments_schema: None,
        },
        ClaimType {
            name: "delivers".into(),
            version: 1,
            subject_kind: "branch".into(),
            object: ObjectKind::Reference { source: None },
            cardinality: Cardinality::Many,
            role: Role::About,
            derived: false,
            corroborates: None,
            stale: StaleRule::Never,
            display: DisplayHint::default(),
            arguments_schema: None,
        },
        ClaimType {
            name: "delivers.matched".into(),
            version: 1,
            subject_kind: "branch".into(),
            object: ObjectKind::Reference { source: None },
            cardinality: Cardinality::Many,
            role: Role::About,
            derived: true,
            corroborates: Some("delivers".into()),
            stale: stale_obs,
            display: DisplayHint::default(),
            arguments_schema: None,
        },
        ClaimType {
            name: "focuses".into(),
            version: 1,
            subject_kind: "session".into(),
            object: ObjectKind::Reference { source: None },
            cardinality: Cardinality::One,
            role: Role::About,
            derived: false,
            corroborates: None,
            stale: StaleRule::Never,
            display: DisplayHint::default(),
            arguments_schema: None,
        },
        ClaimType {
            name: "label".into(),
            version: 1,
            subject_kind: "any".into(),
            object: ObjectKind::Value {
                schema: json!({"type": "string", "minLength": 1}),
            },
            cardinality: Cardinality::One,
            role: Role::About,
            derived: false,
            corroborates: None,
            stale: StaleRule::Never,
            display: DisplayHint {
                label: Some("Label".into()),
                column: Some("TITLE".into()),
                priority: Some(5),
                format: None,
            },
            arguments_schema: None,
        },
        ClaimType {
            name: "workspace.checkout".into(),
            version: 1,
            subject_kind: "machine".into(),
            object: ObjectKind::Value {
                schema: json!({
                    "type": "object",
                    "required": ["root"],
                    "properties": {
                        "root": { "type": "string", "minLength": 1 },
                        "project_root": { "type": "string" }
                    },
                    "additionalProperties": false
                }),
            },
            cardinality: Cardinality::Many,
            role: Role::About,
            derived: false,
            corroborates: None,
            stale: StaleRule::Never,
            display: DisplayHint::default(),
            arguments_schema: None,
        },
    ]
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sw_claims::{ClaimInput, ClaimObject, ClaimTypeRegistry, Subject};

    use super::vocabulary;

    #[test]
    fn workspace_checkout_claim_type_validates_roots_and_rejects_invalid_shapes() {
        let registry = ClaimTypeRegistry::new();
        for ty in vocabulary() {
            registry.register_type(ty).expect("register type");
        }
        let subject = Subject::new("docker/custom-box").expect("subject");
        assert_eq!(subject.resource(), "docker");

        let valid = ClaimInput {
            subject: subject.clone(),
            claim_type: "workspace.checkout".into(),
            object: ClaimObject::Value {
                value: json!({
                    "root": "/workspace/proj-a",
                    "project_root": "/home/alice/proj-a"
                }),
            },
            resource_generation: None,
            evidence: None,
            note: None,
            arguments: None,
        };
        let registered = registry
            .validate_claim(&valid)
            .expect("workspace.checkout must be valid");
        assert_eq!(registered.cardinality, sw_claims::Cardinality::Many);

        // Missing required `root` is rejected.
        let missing_root = ClaimInput {
            subject: subject.clone(),
            claim_type: "workspace.checkout".into(),
            object: ClaimObject::Value {
                value: json!({ "project_root": "/home/alice/proj-a" }),
            },
            resource_generation: None,
            evidence: None,
            note: None,
            arguments: None,
        };
        registry
            .validate_claim(&missing_root)
            .expect_err("missing root must be rejected");

        // Unknown fields are rejected (`additionalProperties: false`).
        let extra_field = ClaimInput {
            subject,
            claim_type: "workspace.checkout".into(),
            object: ClaimObject::Value {
                value: json!({
                    "root": "/workspace/proj-a",
                    "extra": true
                }),
            },
            resource_generation: None,
            evidence: None,
            note: None,
            arguments: None,
        };
        registry
            .validate_claim(&extra_field)
            .expect_err("unknown field must be rejected");
    }
}
