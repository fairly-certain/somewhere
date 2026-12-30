//! Structural OpenAPI path and schema tree comparison (rules O1–O9).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::model::{Finding, Severity};

const HTTP_METHODS: &[&str] = &[
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

fn escape_pointer(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

pub(crate) fn compare_paths(baseline: &Value, current: &Value, findings: &mut Vec<Finding>) {
    let Some(base_paths) = baseline.get("paths").and_then(Value::as_object) else {
        return;
    };
    let curr_paths = current.get("paths").and_then(Value::as_object);
    for (path_key, base_item) in base_paths {
        let Some(base_ops) = base_item.as_object() else {
            continue;
        };
        let curr_ops = curr_paths
            .and_then(|p| p.get(path_key))
            .and_then(Value::as_object);
        for method in HTTP_METHODS {
            let Some(base_op) = base_ops.get(*method) else {
                continue;
            };
            let loc = format!("#/paths/{}/{method}", escape_pointer(path_key));
            let Some(curr_op) = curr_ops.and_then(|ops| ops.get(*method)) else {
                findings.push(Finding::new(
                    "O1",
                    "no-removed-path",
                    Severity::Error,
                    loc,
                    format!(
                        "removed path operation {} {path_key}",
                        method.to_ascii_uppercase()
                    ),
                ));
                continue;
            };
            let base_id = base_op.get("operationId").and_then(Value::as_str);
            let curr_id = curr_op.get("operationId").and_then(Value::as_str);
            if base_id != curr_id {
                findings.push(Finding::new(
                    "O1",
                    "no-removed-path",
                    Severity::Error,
                    loc,
                    format!(
                        "operationId changed from {base_id:?} to {curr_id:?} on {} {path_key}",
                        method.to_ascii_uppercase()
                    ),
                ));
            }
        }
    }
}

pub(crate) fn compare_schemas(baseline: &Value, current: &Value, findings: &mut Vec<Finding>) {
    let Some(base_schemas) = baseline
        .pointer("/components/schemas")
        .and_then(Value::as_object)
    else {
        return;
    };
    let curr_schemas = current
        .pointer("/components/schemas")
        .and_then(Value::as_object);

    for (name, base_schema) in base_schemas {
        let pointer = format!("#/components/schemas/{}", escape_pointer(name));
        let Some(curr_schema) = curr_schemas.and_then(|s| s.get(name)) else {
            findings.push(Finding::new(
                "O2",
                "no-removed-schema",
                Severity::Error,
                pointer,
                format!("removed component schema {name}"),
            ));
            continue;
        };
        let is_contract_version = name == "ContractVersion";
        compare_schema_node(
            &pointer,
            base_schema,
            curr_schema,
            is_contract_version,
            findings,
        );
    }
}

fn compare_schema_node(
    pointer: &str,
    base: &Value,
    curr: &Value,
    is_contract_version: bool,
    findings: &mut Vec<Finding>,
) {
    let (Some(b), Some(c)) = (base.as_object(), curr.as_object()) else {
        return;
    };

    check_o6_type_and_ref(pointer, b, c, findings);
    check_o7_format(pointer, b, c, findings);
    check_o8_o9_constraints(pointer, b, c, findings);
    check_o3_required(pointer, b, c, findings);

    if !is_contract_version {
        check_o5_enum(pointer, b, c, findings);
    }

    if let Some(bp) = b.get("properties").and_then(Value::as_object) {
        let cp = c.get("properties").and_then(Value::as_object);
        for (prop, b_prop) in bp {
            let prop_ptr = format!("{pointer}/properties/{}", escape_pointer(prop));
            let Some(c_prop) = cp.and_then(|m| m.get(prop)) else {
                findings.push(Finding::new(
                    "O4",
                    "no-removed-property",
                    Severity::Error,
                    prop_ptr,
                    format!("removed property {prop:?}"),
                ));
                continue;
            };
            compare_schema_node(&prop_ptr, b_prop, c_prop, false, findings);
        }
    }

    if let (Some(bi), Some(ci)) = (b.get("items"), c.get("items")) {
        compare_schema_node(&format!("{pointer}/items"), bi, ci, false, findings);
    }

    if let (Some(base_add), Some(curr_add)) =
        (b.get("additionalProperties"), c.get("additionalProperties"))
        && base_add.is_object()
        && curr_add.is_object()
    {
        compare_schema_node(
            &format!("{pointer}/additionalProperties"),
            base_add,
            curr_add,
            false,
            findings,
        );
    }

    for kw in ["allOf", "anyOf", "oneOf"] {
        if let (Some(base_items), Some(curr_items)) = (
            b.get(kw).and_then(Value::as_array),
            c.get(kw).and_then(Value::as_array),
        ) {
            for (idx, (bi, ci)) in base_items.iter().zip(curr_items.iter()).enumerate() {
                compare_schema_node(&format!("{pointer}/{kw}/{idx}"), bi, ci, false, findings);
            }
        }
    }
}

fn check_o3_required(
    pointer: &str,
    b: &serde_json::Map<String, Value>,
    c: &serde_json::Map<String, Value>,
    findings: &mut Vec<Finding>,
) {
    let base_req = string_set(b.get("required"));
    let curr_req = string_set(c.get("required"));
    if base_req != curr_req {
        let removed: Vec<&str> = base_req.difference(&curr_req).map(String::as_str).collect();
        let added: Vec<&str> = curr_req.difference(&base_req).map(String::as_str).collect();
        findings.push(Finding::new(
            "O3",
            "no-required-change",
            Severity::Error,
            pointer,
            format!("required set changed (removed={removed:?}, added={added:?})"),
        ));
    }
}

fn check_o5_enum(
    pointer: &str,
    b: &serde_json::Map<String, Value>,
    c: &serde_json::Map<String, Value>,
    findings: &mut Vec<Finding>,
) {
    let (Some(base_arr), Some(curr_arr)) = (
        b.get("enum").and_then(Value::as_array),
        c.get("enum").and_then(Value::as_array),
    ) else {
        return;
    };
    let base_set = canonical_value_set(base_arr);
    let curr_set = canonical_value_set(curr_arr);

    let removed: Vec<&str> = base_set.difference(&curr_set).map(String::as_str).collect();
    let added: Vec<&str> = curr_set.difference(&base_set).map(String::as_str).collect();

    if !removed.is_empty() {
        findings.push(Finding::new(
            "O5a",
            "no-enum-removal",
            Severity::Error,
            pointer,
            format!("enum value(s) removed: {removed:?}"),
        ));
    } else if !added.is_empty() {
        findings.push(Finding::new(
            "O5b",
            "additive-enum-permitted",
            Severity::Note,
            pointer,
            format!("additive enum value(s) permitted under pre-1.0 policy: {added:?}"),
        ));
    }
}

fn check_o6_type_and_ref(
    pointer: &str,
    b: &serde_json::Map<String, Value>,
    c: &serde_json::Map<String, Value>,
    findings: &mut Vec<Finding>,
) {
    let base_type = b.get("type").and_then(Value::as_str);
    let curr_type = c.get("type").and_then(Value::as_str);
    if base_type != curr_type {
        findings.push(Finding::new(
            "O6",
            "no-type-flip",
            Severity::Error,
            pointer,
            format!("type changed from {base_type:?} to {curr_type:?}"),
        ));
    }
    let base_ref = b.get("$ref").and_then(Value::as_str);
    let curr_ref = c.get("$ref").and_then(Value::as_str);
    if base_ref != curr_ref {
        findings.push(Finding::new(
            "O6",
            "no-type-flip",
            Severity::Error,
            pointer,
            format!("$ref changed from {base_ref:?} to {curr_ref:?}"),
        ));
    }
}

fn check_o7_format(
    pointer: &str,
    b: &serde_json::Map<String, Value>,
    c: &serde_json::Map<String, Value>,
    findings: &mut Vec<Finding>,
) {
    let base_fmt = b.get("format").and_then(Value::as_str);
    let curr_fmt = c.get("format").and_then(Value::as_str);
    if base_fmt != curr_fmt {
        findings.push(Finding::new(
            "O7",
            "no-format-narrowing",
            Severity::Error,
            pointer,
            format!("format changed from {base_fmt:?} to {curr_fmt:?}"),
        ));
    }
}

fn check_o8_o9_constraints(
    pointer: &str,
    b: &serde_json::Map<String, Value>,
    c: &serde_json::Map<String, Value>,
    findings: &mut Vec<Finding>,
) {
    for kw in ["minimum", "minLength", "minItems"] {
        check_lower_bound(pointer, kw, b.get(kw), c.get(kw), findings);
    }
    for kw in ["maximum", "maxLength", "maxItems"] {
        check_upper_bound(pointer, kw, b.get(kw), c.get(kw), findings);
    }

    let base_ap_false = b.get("additionalProperties").and_then(Value::as_bool) == Some(false);
    let curr_ap_false = c.get("additionalProperties").and_then(Value::as_bool) == Some(false);
    if !base_ap_false && curr_ap_false {
        findings.push(Finding::new(
            "O8",
            "no-constraint-tightening",
            Severity::Error,
            pointer,
            "added additionalProperties: false",
        ));
    }

    if b.get("nullable") == Some(&Value::Bool(true))
        && c.get("nullable") != Some(&Value::Bool(true))
    {
        findings.push(Finding::new(
            "O8",
            "no-constraint-tightening",
            Severity::Error,
            pointer,
            "removed nullable: true",
        ));
    }

    if b.get("enum").is_none() && c.get("enum").is_some() {
        findings.push(Finding::new(
            "O8",
            "no-constraint-tightening",
            Severity::Error,
            pointer,
            "added enum restriction",
        ));
    }

    let base_pat = b.get("pattern").and_then(Value::as_str);
    let curr_pat = c.get("pattern").and_then(Value::as_str);
    match (base_pat, curr_pat) {
        (None, Some(pat)) => findings.push(Finding::new(
            "O8",
            "no-constraint-tightening",
            Severity::Error,
            pointer,
            format!("added pattern constraint {pat:?}"),
        )),
        (Some(bp), Some(cp)) if bp != cp => findings.push(Finding::new(
            "O9",
            "no-pattern-change",
            Severity::Error,
            pointer,
            format!("pattern changed from {bp:?} to {cp:?}"),
        )),
        _ => {}
    }
}

fn check_lower_bound(
    pointer: &str,
    kw: &str,
    base: Option<&Value>,
    curr: Option<&Value>,
    findings: &mut Vec<Finding>,
) {
    let base_n = base.and_then(Value::as_f64);
    let curr_n = curr.and_then(Value::as_f64);
    match (base_n, curr_n) {
        (None, Some(cn)) => findings.push(Finding::new(
            "O8",
            "no-constraint-tightening",
            Severity::Error,
            pointer,
            format!("added {kw}: {cn}"),
        )),
        (Some(bn), Some(cn)) if cn > bn => findings.push(Finding::new(
            "O8",
            "no-constraint-tightening",
            Severity::Error,
            pointer,
            format!("tightened {kw} from {bn} to {cn}"),
        )),
        _ => {}
    }
}

fn check_upper_bound(
    pointer: &str,
    kw: &str,
    base: Option<&Value>,
    curr: Option<&Value>,
    findings: &mut Vec<Finding>,
) {
    let base_n = base.and_then(Value::as_f64);
    let curr_n = curr.and_then(Value::as_f64);
    match (base_n, curr_n) {
        (None, Some(cn)) => findings.push(Finding::new(
            "O8",
            "no-constraint-tightening",
            Severity::Error,
            pointer,
            format!("added {kw}: {cn}"),
        )),
        (Some(bn), Some(cn)) if cn < bn => findings.push(Finding::new(
            "O8",
            "no-constraint-tightening",
            Severity::Error,
            pointer,
            format!("tightened {kw} from {bn} to {cn}"),
        )),
        _ => {}
    }
}

fn string_set(value: Option<&Value>) -> BTreeSet<String> {
    value
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn canonical_value_set(values: &[Value]) -> BTreeSet<String> {
    let mut map = BTreeMap::new();
    for v in values {
        let key = serde_json::to_string(v).unwrap_or_default();
        map.insert(key, ());
    }
    map.into_keys().collect()
}
