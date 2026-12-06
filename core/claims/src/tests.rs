use jiff::Timestamp;
use serde_json::json;
use sw_kernel_types::Freshness;

use crate::{
    Cardinality, ClaimError, ClaimInput, ClaimObject, ClaimRow, ClaimType, ClaimTypeRegistry,
    DisplayHint, NamedWalk, ObjectKind, Reference, Role, StaleRule, Subject, Writer,
    compute_claim_key,
};

fn label_type() -> ClaimType {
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
            priority: Some(10),
            format: None,
        },
        arguments_schema: None,
    }
}

fn implements_type() -> ClaimType {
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
        display: DisplayHint::default(),
        arguments_schema: None,
    }
}

#[test]
fn subject_extracts_resource_and_rejects_bad_paths() {
    let sub = Subject::new("res_1/repo/app/branch/main").expect("valid subject");
    assert_eq!(sub.resource(), "res_1");
    assert_eq!(sub.path(), Some("repo/app/branch/main"));
    assert!(!sub.is_resource());

    let root = Subject::new("res_1").expect("valid root");
    assert_eq!(root.resource(), "res_1");
    assert_eq!(root.path(), None);
    assert!(root.is_resource());

    for bad in ["", "/leading", "trailing/", "a//b", "has space"] {
        assert!(Subject::new(bad).is_err(), "{bad}");
    }
}

#[test]
fn single_valued_key_ignores_object_while_many_valued_includes_object_and_writer() {
    let subject = Subject::new("res_1").expect("subject");
    let p1 = Writer::principal("alice@host");
    let p2 = Writer::principal("bob@host");
    let o1 = Writer::observer("git.observe.v1", Some("sha256:abc".into()));
    let o1_rebuilt = Writer::observer("git.observe.v1", Some("sha256:def".into()));
    let o1_unpinned = Writer::observer("git.observe.v1", None);
    let o2 = Writer::observer("other.observe.v1", Some("sha256:abc".into()));

    let k1 = compute_claim_key(
        &subject,
        "label",
        Cardinality::One,
        &ClaimObject::value(json!("first")),
        &p1,
    )
    .expect("key");
    let k2 = compute_claim_key(
        &subject,
        "label",
        Cardinality::One,
        &ClaimObject::value(json!("second")),
        &p1,
    )
    .expect("key");
    let k_other_writer = compute_claim_key(
        &subject,
        "label",
        Cardinality::One,
        &ClaimObject::value(json!("first")),
        &p2,
    )
    .expect("key");
    assert_eq!(k1, k2, "single-valued replaces in place for same writer");
    assert_ne!(k1, k_other_writer, "different writers never collide");

    let r1 = ClaimObject::reference(Reference::new("tracker", "T-1").expect("ref"));
    let r2 = ClaimObject::reference(Reference::new("tracker", "T-2").expect("ref"));
    let m1 = compute_claim_key(&subject, "implements", Cardinality::Many, &r1, &p1).expect("key");
    let m2 = compute_claim_key(&subject, "implements", Cardinality::Many, &r2, &p1).expect("key");
    let m_obs =
        compute_claim_key(&subject, "implements", Cardinality::Many, &r1, &o1).expect("key");
    let m_obs_rebuilt =
        compute_claim_key(&subject, "implements", Cardinality::Many, &r1, &o1_rebuilt)
            .expect("key");
    let m_obs_unpinned =
        compute_claim_key(&subject, "implements", Cardinality::Many, &r1, &o1_unpinned)
            .expect("key");
    let m_obs_other_cap =
        compute_claim_key(&subject, "implements", Cardinality::Many, &r1, &o2).expect("key");
    assert_ne!(m1, m2);
    assert_ne!(m1, m_obs);
    assert_eq!(
        m_obs, m_obs_rebuilt,
        "rebuilding a bundle digest preserves the observer's claim key (F206)"
    );
    assert_eq!(m_obs, m_obs_unpinned);
    assert_ne!(
        m_obs, m_obs_other_cap,
        "distinct observer capabilities never share a claim key"
    );
}

#[test]
fn registry_validates_claims_conditions_and_bundle_lifecycle() {
    let reg = ClaimTypeRegistry::new();
    reg.register_type(label_type()).expect("label");
    reg.register_type(implements_type()).expect("implements");

    // Re-registering identical definition is idempotent.
    reg.register_type(label_type()).expect("idempotent");

    // Conflicting definition is refused.
    let mut bad_label = label_type();
    bad_label.cardinality = Cardinality::Many;
    assert!(matches!(
        reg.register_type(bad_label),
        Err(ClaimError::TypeConflict { .. })
    ));

    // Value schema validation.
    let ok_input = ClaimInput {
        subject: Subject::new("res_1").expect("sub"),
        claim_type: "label".into(),
        object: ClaimObject::value(json!("Working title")),
        resource_generation: Some(1),
        evidence: None,
        note: None,
        arguments: None,
    };
    reg.validate_claim(&ok_input).expect("valid label");

    let bad_input = ClaimInput {
        object: ClaimObject::value(json!("")),
        ..ok_input
    };
    assert!(matches!(
        reg.validate_claim(&bad_input),
        Err(ClaimError::InvalidClaim { .. })
    ));

    // Condition type with typed arguments (decision 16).
    let cond_type = ClaimType {
        name: "repository.v1".into(),
        version: 1,
        subject_kind: "machine".into(),
        object: ObjectKind::Value {
            schema: json!({"type": "object", "required": ["holds"], "properties": {"holds": {"type": "boolean"}}}),
        },
        cardinality: Cardinality::One,
        role: Role::About,
        derived: false,
        corroborates: None,
        stale: StaleRule::AfterSecondsOrGenerationChange { seconds: 60 },
        display: DisplayHint::default(),
        arguments_schema: Some(
            json!({"type": "object", "required": ["repo"], "properties": {"repo": {"type": "string"}}}),
        ),
    };
    let walk = NamedWalk {
        name: "custom-walk".into(),
        root_kind: "machine".into(),
        reverse: false,
        depth: 2,
        types: vec![],
        include_derived: true,
        max_rows: Some(100),
        max_bytes: Some(4096),
        more: vec!["claims".into()],
    };
    let d_before = reg.digest().expect("digest");
    reg.register_bundle("sha256:bundle1", vec![cond_type], vec![walk])
        .expect("register bundle");
    let d_after = reg.digest().expect("digest");
    assert_ne!(d_before, d_after);

    let missing_args = ClaimInput {
        subject: Subject::new("res_1").expect("sub"),
        claim_type: "repository.v1".into(),
        object: ClaimObject::value(json!({"holds": true})),
        resource_generation: Some(2),
        evidence: None,
        note: None,
        arguments: None,
    };
    assert!(reg.validate_claim(&missing_args).is_err());

    let valid_cond = ClaimInput {
        arguments: Some(json!({"repo": "backend"})),
        ..missing_args
    };
    let ty = reg.validate_claim(&valid_cond).expect("valid condition");
    let t0: Timestamp = "2026-11-20T10:00:00Z".parse().expect("ts");
    let row = ClaimRow::build(
        valid_cond,
        ty.cardinality,
        ty.derived,
        &ty.stale,
        Writer::observer("git.observe.v1", None),
        t0,
    )
    .expect("row");
    assert_eq!(
        row.freshness(t0, Some(&ty.stale), Some(2)),
        Freshness::Current
    );
    let t_late: Timestamp = "2026-11-20T10:02:00Z".parse().expect("ts");
    assert_eq!(
        row.freshness(t_late, Some(&ty.stale), Some(2)),
        Freshness::Stale
    );
    assert_eq!(
        row.freshness(t0, Some(&ty.stale), Some(3)),
        Freshness::Stale,
        "resource generation advance marks stale"
    );

    reg.unregister_bundle("sha256:bundle1");
    assert!(reg.get_type("repository.v1").is_none());
    assert!(reg.get_walk("custom-walk").is_none());
    assert_eq!(reg.digest().expect("digest"), d_before);
}
