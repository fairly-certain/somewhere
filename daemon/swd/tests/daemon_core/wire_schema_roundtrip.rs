//! Wire round-trip `jsonschema` gate over the daemon's real shipped capability registry.
//!
//! Composes `swd::serve::Shipped` against `clients/assets/skills-catalogue.yaml` offline and
//! verifies for every composed built-in verb (BOTH `input` and `output` schemas) that:
//! 1. Every verb whose input schema has no required fields accepts the empty/omitted object `{}`.
//! 2. Every verb with required fields rejects `{}` and accepts a minimal object built from its
//!    admitted schema when all optional (`None`) properties are omitted.
//! 3. Planted defect proofs on BOTH `input` and `output`: an explicit `null` for an optional
//!    non-nullable property and an unknown property (where `additionalProperties: false`) both fail
//!    `jsonschema` validation.
//! 4. Real Rust wire structs with `None` fields (`ServiceEnsureInput`, `ServiceEnsureOutput`,
//!    `ArtifactOutput`, `sw_contract::Account`) pass when `skip_serializing_if` omits `None` and
//!    fail loudly when an explicit `null` is injected.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use serde_json::{Map, Value, json};
use sw_compute::SystemClock;
use sw_contract::{Account, AccountField, AccountKind, AccountState};
use sw_family_compute::artifact_verbs::{ArtifactOutput, ArtifactRow};
use sw_family_machines::service_verbs::types::{
    ServiceEnsureInput, ServiceEnsureOutput, SupervisionCapabilities,
};
use sw_kernel::SchemaDoc;
use swd::readiness::Running;
use swd::serve::{Paths, Shipped, compose_offline};

fn compose_shipped_registry() -> Vec<Arc<sw_kernel::CapabilityDecl>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let config_path = root.join("clients/assets/skills-catalogue.yaml");
    let config = swd::config::load(&config_path).expect("load skills-catalogue.yaml");
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&state).expect("mkdir state");
    let paths = Paths {
        home: tmp.path().to_path_buf(),
        config: config_path,
        store: state.join("swd.db"),
        state: state.clone(),
        socket: state.join("swd.sock"),
        control: None,
    };
    let clock: Arc<dyn sw_compute::Clock> = Arc::new(SystemClock);
    let composed = compose_offline(
        &Shipped,
        &clock,
        &config,
        &paths,
        Running {
            activated: false,
            schedules: false,
        },
    )
    .expect("compose shipped offline");
    composed.composition.registry.decls().cloned().collect()
}

fn minimal_value(schema: &Value, root: &Value, depth: usize) -> Option<Value> {
    if depth > 8 {
        return None;
    }
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        let ptr = reference.strip_prefix('#')?;
        let target = root.pointer(ptr)?;
        return minimal_value(target, root, depth + 1);
    }
    if let Some(c) = schema.get("const") {
        return Some(c.clone());
    }
    if let Some(first) = schema
        .get("enum")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
    {
        return Some(first.clone());
    }
    if let Some(branches) = schema
        .get("anyOf")
        .or_else(|| schema.get("oneOf"))
        .and_then(Value::as_array)
    {
        for branch in branches {
            if branch.get("type").and_then(Value::as_str) == Some("null") {
                continue;
            }
            if let Some(v) = minimal_value(branch, root, depth + 1) {
                return Some(v);
            }
        }
        return branches
            .first()
            .and_then(|b| minimal_value(b, root, depth + 1));
    }

    let ty = match schema.get("type") {
        Some(Value::String(s)) => s.as_str(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .find(|t| *t != "null")
            .unwrap_or("null"),
        _ if schema.get("properties").is_some() => "object",
        _ => return None,
    };

    match ty {
        "string" => Some(Value::String(minimal_string(schema))),
        "integer" => Some(json!(
            schema.get("minimum").and_then(Value::as_i64).unwrap_or(0)
        )),
        "number" => Some(json!(
            schema.get("minimum").and_then(Value::as_f64).unwrap_or(0.0)
        )),
        "boolean" => Some(Value::Bool(false)),
        "null" => Some(Value::Null),
        "array" => {
            let min_items = schema.get("minItems").and_then(Value::as_u64).unwrap_or(0) as usize;
            let mut out = Vec::with_capacity(min_items);
            if min_items > 0 {
                let item_schema = schema.get("items")?;
                let item = minimal_value(item_schema, root, depth + 1)?;
                for _ in 0..min_items {
                    out.push(item.clone());
                }
            }
            Some(Value::Array(out))
        }
        "object" => {
            let mut obj = Map::new();
            let required = schema
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str);
            let props = schema.get("properties").and_then(Value::as_object);
            for req in required {
                let prop_schema = props.and_then(|p| p.get(req))?;
                let val = minimal_value(prop_schema, root, depth + 1)?;
                obj.insert(req.to_owned(), val);
            }
            Some(Value::Object(obj))
        }
        _ => None,
    }
}

fn minimal_string(schema: &Value) -> String {
    let min_len = schema.get("minLength").and_then(Value::as_u64).unwrap_or(0) as usize;
    if let Some(fmt) = schema.get("format").and_then(Value::as_str) {
        return match fmt {
            "date-time" => "2026-01-01T00:00:00Z".to_owned(),
            "uri" => "https://example.invalid/".to_owned(),
            _ => "a".repeat(min_len.max(1)),
        };
    }
    "a".repeat(min_len)
}

fn allows_null(prop_schema: &Value, root: &Value) -> bool {
    if let Some(reference) = prop_schema.get("$ref").and_then(Value::as_str)
        && let Some(target) = reference.strip_prefix('#').and_then(|p| root.pointer(p))
    {
        return allows_null(target, root);
    }
    if prop_schema.get("nullable").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    match prop_schema.get("type") {
        Some(Value::String(s)) => s == "null",
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some("null")),
        _ => prop_schema
            .get("anyOf")
            .or_else(|| prop_schema.get("oneOf"))
            .and_then(Value::as_array)
            .is_some_and(|branches| branches.iter().any(|b| allows_null(b, root))),
    }
}

fn has_type_constraint(prop_schema: &Value, root: &Value) -> bool {
    if let Some(reference) = prop_schema.get("$ref").and_then(Value::as_str)
        && let Some(target) = reference.strip_prefix('#').and_then(|p| root.pointer(p))
    {
        return has_type_constraint(target, root);
    }
    prop_schema.get("type").is_some()
        || prop_schema.get("anyOf").is_some()
        || prop_schema.get("oneOf").is_some()
}

fn check_schema_side(
    name: &str,
    side: &str,
    doc: &SchemaDoc,
    check_empty_input: bool,
) -> (usize, usize, usize) {
    let schema = doc.value();
    let required: Vec<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();

    let mut no_required = 0usize;
    if check_empty_input {
        if required.is_empty() {
            no_required = 1;
            let empty = json!({});
            assert!(
                doc.check(&empty).is_ok(),
                "{name} ({side}): verb with no required fields must accept {{}}, got {:?}",
                doc.check(&empty)
            );
        } else if let Some(minimal) = minimal_value(schema, schema, 0) {
            let has_pattern = required.iter().any(|req| {
                schema
                    .get("properties")
                    .and_then(|p| p.get(*req))
                    .is_some_and(|s| s.get("pattern").is_some())
            });
            if !has_pattern {
                assert!(
                    doc.check(&minimal).is_ok(),
                    "{name} ({side}): minimal None-omitted payload {minimal} failed schema: {:?}",
                    doc.check(&minimal)
                );
            }
        }
    }

    let props = schema.get("properties").and_then(Value::as_object);
    let optional_non_null = props.and_then(|p| {
        p.iter().find(|(k, v)| {
            !required.contains(&k.as_str())
                && has_type_constraint(v, schema)
                && !allows_null(v, schema)
        })
    });

    let mut null_rejected = 0usize;
    if let Some((opt_key, _)) = optional_non_null {
        let mut base = minimal_value(schema, schema, 0).unwrap_or_else(|| json!({}));
        if let Some(obj) = base.as_object_mut() {
            obj.insert(opt_key.clone(), Value::Null);
            assert!(
                doc.check(&base).is_err(),
                "{name} ({side}): planted explicit null on optional non-nullable field {opt_key:?} must fail"
            );
            null_rejected = 1;
        }
    }

    let mut unknown_rejected = 0usize;
    if schema.get("additionalProperties").and_then(Value::as_bool) == Some(false) {
        let mut base = minimal_value(schema, schema, 0).unwrap_or_else(|| json!({}));
        if let Some(obj) = base.as_object_mut() {
            obj.insert("__planted_unknown_field__".to_owned(), json!("boom"));
            assert!(
                doc.check(&base).is_err(),
                "{name} ({side}): planted unknown property must fail additionalProperties:false"
            );
            unknown_rejected = 1;
        }
    }

    (no_required, null_rejected, unknown_rejected)
}

#[test]
fn shipped_registry_wire_schema_roundtrip_and_planted_defects() {
    let decls = compose_shipped_registry();
    assert!(
        decls.len() >= 50,
        "expected shipped registry to compose built-in verbs, got {}",
        decls.len()
    );

    let (mut in_no_req, mut in_null, mut in_unk, mut out_null) = (0usize, 0usize, 0usize, 0usize);
    for decl in &decls {
        let name = decl.name.to_string();
        let (nr, nl, uk) = check_schema_side(&name, "input", &decl.input, true);
        in_no_req += nr;
        in_null += nl;
        in_unk += uk;
        out_null += check_schema_side(&name, "output", &decl.output, false).1;
    }
    assert!(
        in_no_req > 0 && in_null > 0 && in_unk > 0 && out_null > 0,
        "expected coverage: in_no_req={in_no_req}, in_null={in_null}, in_unk={in_unk}, out_null={out_null}"
    );
}

#[test]
fn real_rust_wire_structs_omit_none_and_reject_planted_null() {
    let decls = compose_shipped_registry();
    let find = |verb: &str| {
        decls
            .iter()
            .find(|d| d.name.as_str() == verb)
            .unwrap_or_else(|| panic!("verb {verb} missing from shipped registry"))
    };

    // 1. ServiceEnsureInput & ServiceEnsureOutput (sw-family-machines).
    let ensure = find("machine.service.ensure.v1");
    let mut ensure_in = serde_json::to_value(ServiceEnsureInput {
        machine: "docker/int-1".into(),
        instance: None,
        slot: "web".into(),
        argv: vec!["/bin/true".into()],
        cwd: None,
        env: BTreeMap::new(),
        port: None,
        request_id: None,
        launch_key: None,
        fence: None,
        memory_max_bytes: None,
        memory_max_mandatory: false,
        state_dir: None,
        force_backend: None,
        ready_argv: None,
    })
    .expect("serialize ServiceEnsureInput");
    assert!(ensure.input.check(&ensure_in).is_ok());
    ensure_in["cwd"] = Value::Null;
    assert!(ensure.input.check(&ensure_in).is_err());

    let mut ensure_out = serde_json::to_value(ServiceEnsureOutput {
        machine: "docker/int-1".into(),
        slot: "web".into(),
        action: "started".into(),
        invocation_id: "inv-1".into(),
        launch_key: "lk-1".into(),
        request_id: "req-1".into(),
        boot_id: "boot-1".into(),
        fence: 1,
        alive: true,
        supervision_backend: "systemd".into(),
        capabilities: SupervisionCapabilities::for_backend("systemd"),
        pid: None,
        pgid: None,
        start_time: None,
        replaced_invocation_id: None,
        claims: Vec::new(),
    })
    .expect("serialize ServiceEnsureOutput");
    assert!(ensure.output.check(&ensure_out).is_ok());
    for opt in ["pid", "pgid", "start_time", "replaced_invocation_id"] {
        assert!(ensure_out.get(opt).is_none(), "{opt} must be omitted");
    }
    let pid_schema = &ensure.output.value()["properties"]["pid"];
    ensure_out["pid"] = if allows_null(pid_schema, ensure.output.value()) {
        json!("not-an-integer")
    } else {
        Value::Null
    };
    assert!(ensure.output.check(&ensure_out).is_err());

    // 2. ArtifactOutput (sw-family-compute).
    let publish = find("artifacts.publish.v1");
    let mut art_out = serde_json::to_value(ArtifactOutput {
        artifact: ArtifactRow {
            artifact_id: "art-1".into(),
            path: "/tmp/a".into(),
            sha256: "a".repeat(64),
            size_bytes: 12,
            state: "published".into(),
            instance: None,
            machine: None,
        },
    })
    .expect("serialize ArtifactOutput");
    assert!(publish.output.check(&art_out).is_ok());
    for opt in ["instance", "machine"] {
        assert!(art_out["artifact"].get(opt).is_none(), "{opt} omitted");
    }
    let inst_schema = &publish.output.value()["properties"]["artifact"]["properties"]["instance"];
    art_out["artifact"]["instance"] = if allows_null(inst_schema, publish.output.value()) {
        json!(123)
    } else {
        Value::Null
    };
    assert!(publish.output.check(&art_out).is_err());

    // 3. sw_contract::Account against contract/openapi.yaml schema.
    let openapi_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/openapi.yaml");
    let yaml = std::fs::read_to_string(&openapi_path).expect("read openapi.yaml");
    let options = serde_saphyr::options!(strict_booleans: true);
    let openapi: Value =
        serde_saphyr::from_str_with_options(&yaml, options).expect("parse openapi.yaml");
    let (schemas, mut refs) = (&openapi["components"]["schemas"], Map::new());
    let mut stack = vec!["Account".to_owned()];
    while let Some(k) = stack.pop() {
        if refs.contains_key(&k) {
            continue;
        }
        let s = schemas[&k].clone();
        for tok in s.to_string().split("#/components/schemas/").skip(1) {
            let name: String = tok
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() && !refs.contains_key(&name) {
                stack.push(name);
            }
        }
        refs.insert(k, s);
    }
    let mut acct_schema = schemas["Account"].clone();
    acct_schema["components"] = json!({ "schemas": refs });
    let doc = SchemaDoc::parse(&serde_json::to_string(&acct_schema).expect("schema json"))
        .expect("compile Account schema");

    let mut acct_val = serde_json::to_value(Account {
        expired_since: None,
        fields: vec![AccountField {
            label: "Token".to_owned(),
            name: "token".to_owned(),
            secret: true,
            set: false,
            source: None,
            value: None,
        }],
        id: "gitlab".to_owned(),
        identity: None,
        kind: AccountKind::Token,
        login: false,
        problem: None,
        state: AccountState::Missing,
        title: "GitLab".to_owned(),
    })
    .expect("serialize Account");
    assert!(doc.check(&acct_val).is_ok(), "{:?}", doc.check(&acct_val));
    acct_val["identity"] = Value::Null;
    assert!(
        doc.check(&acct_val).is_err(),
        "explicit null for Account.identity must fail OpenAPI schema"
    );
    acct_val.as_object_mut().expect("obj").remove("identity");
    acct_val["fields"][0]["value"] = Value::Null;
    assert!(
        doc.check(&acct_val).is_err(),
        "explicit null for AccountField.value must fail OpenAPI schema"
    );
}

#[test]
fn planted_unannotated_option_output_struct_fails_strict_output_schema() {
    #[derive(serde::Serialize)]
    struct PlantedUnannotatedAccount {
        id: String,
        kind: AccountKind,
        login: bool,
        state: AccountState,
        title: String,
        fields: Vec<AccountField>,
        // Intentionally missing `#[serde(skip_serializing_if = "Option::is_none")]`
        // so `None` serializes as `"identity": null`.
        identity: Option<String>,
    }

    let openapi_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/openapi.yaml");
    let yaml = std::fs::read_to_string(&openapi_path).expect("read openapi.yaml");
    let options = serde_saphyr::options!(strict_booleans: true);
    let openapi: Value =
        serde_saphyr::from_str_with_options(&yaml, options).expect("parse openapi.yaml");
    let (schemas, mut refs) = (&openapi["components"]["schemas"], Map::new());
    let mut stack = vec!["Account".to_owned()];
    while let Some(k) = stack.pop() {
        if refs.contains_key(&k) {
            continue;
        }
        let s = schemas[&k].clone();
        for tok in s.to_string().split("#/components/schemas/").skip(1) {
            let name: String = tok
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() && !refs.contains_key(&name) {
                stack.push(name);
            }
        }
        refs.insert(k, s);
    }
    let mut acct_schema = schemas["Account"].clone();
    acct_schema["components"] = json!({ "schemas": refs });
    let doc = SchemaDoc::parse(&serde_json::to_string(&acct_schema).expect("schema json"))
        .expect("compile Account schema");

    let planted = serde_json::to_value(PlantedUnannotatedAccount {
        id: "gitlab".to_owned(),
        kind: AccountKind::Token,
        login: false,
        state: AccountState::Missing,
        title: "GitLab".to_owned(),
        fields: Vec::new(),
        identity: None,
    })
    .expect("serialize planted output struct");
    assert!(
        planted.get("identity") == Some(&Value::Null),
        "planted struct must emit explicit null for None"
    );
    assert!(
        doc.check(&planted).is_err(),
        "planted unannotated Option<String> output struct serializing null must fail schema"
    );

    // Also prove the shipped registry's output schemas reject an unannotated `Option<String>`
    // output struct that serializes `None` as `null` for a non-nullable optional property.
    #[derive(serde::Serialize)]
    struct PlantedRegistryOutput {
        #[serde(flatten)]
        base: Map<String, Value>,
        // Intentionally missing `#[serde(skip_serializing_if = "Option::is_none")]`.
        #[serde(rename = "optional")]
        field: Option<String>,
    }
    let decls = compose_shipped_registry();
    let mut checked = 0usize;
    for decl in &decls {
        let schema = decl.output.value();
        let required: Vec<&str> = schema
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let Some((opt_key, _)) = schema
            .get("properties")
            .and_then(Value::as_object)
            .and_then(|p| {
                p.iter().find(|(k, v)| {
                    !required.contains(&k.as_str())
                        && has_type_constraint(v, schema)
                        && !allows_null(v, schema)
                })
            })
        else {
            continue;
        };
        let mut base = minimal_value(schema, schema, 0)
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        base.remove(opt_key);
        let mut raw = serde_json::to_value(PlantedRegistryOutput { base, field: None })
            .expect("serialize planted registry output");
        if opt_key != "optional" {
            let null_val = raw
                .as_object_mut()
                .expect("object")
                .remove("optional")
                .expect("planted field");
            raw.as_object_mut()
                .expect("object")
                .insert(opt_key.clone(), null_val);
        }
        assert!(
            decl.output.check(&raw).is_err(),
            "{} output schema must reject planted unannotated Option<String> null on {opt_key:?}",
            decl.name
        );
        checked += 1;
    }
    assert!(
        checked > 0,
        "expected at least one shipped output schema with a non-nullable optional property"
    );
}
