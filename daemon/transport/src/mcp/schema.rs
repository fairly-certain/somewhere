//! Input schema normalization helpers for MCP `tools/list`.

use serde_json::{Value, json};
use sw_kernel::describe::Describe;

use super::operation_intent;
use super::tools::{OPERATION_ARGUMENT, Shared};

/// `schema` with every `description` and `title` in it cut to the description limit and
/// cleaned: an untrusted bundle wrote them (K4).
pub(super) fn third_party_schema(schema: Value) -> Value {
    use sw_kernel::third_party::{DESCRIPTION_LIMIT, brief};
    match schema {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| match (key.as_str(), value) {
                    ("description" | "title", Value::String(text)) => {
                        (key, Value::String(brief(&text, DESCRIPTION_LIMIT)))
                    }
                    (_, value) => (key, third_party_schema(value)),
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(third_party_schema).collect()),
        other => other,
    }
}

/// The input schema the registry names, each argument with what the descriptor says it
/// means unless the description says it as a shared meaning, and an Operation Intent's
/// `operation`.
pub(super) fn input_schema(
    schema: Option<Value>,
    capability: &str,
    describe: Option<&Describe>,
    shared: &[Shared],
) -> Value {
    let mut schema = schema
        .filter(|s| s.get("type").and_then(Value::as_str) == Some("object"))
        .unwrap_or_else(|| json!({"type": "object"}));
    let mut properties = schema
        .get("properties")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if let Some(describe) = describe {
        for (name, text) in &describe.arguments {
            if shared.iter().any(|s| s.names.contains(name)) {
                properties.entry(name.clone()).or_insert_with(|| json!({}));
                continue;
            }
            let property = properties.entry(name.clone()).or_insert_with(|| json!({}));
            if let Some(member) = property.as_object_mut() {
                member.entry("description").or_insert_with(|| json!(text));
            }
        }
    }
    if operation_intent(capability) {
        properties.insert(
            "operation".into(),
            json!({"type": "string", "pattern": "^op_[0-9A-HJKMNP-TV-Z]{26}$", "description": OPERATION_ARGUMENT}),
        );
        let mut required: Vec<Value> = schema
            .get("required")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        required.push(json!("operation"));
        schema["required"] = Value::Array(required);
    }
    if !properties.is_empty() {
        schema["properties"] = Value::Object(properties);
    }
    schema
}

/// Rust numeric bit-width `format` annotations emitted by `schemars` that carry no standard
/// JSON Schema or MCP tool-calling semantics.
const RUST_NUMERIC_FORMATS: &[&str] = &[
    "uint8", "uint16", "uint32", "uint64", "uint", "int8", "int16", "int32", "int64", "int",
    "float", "double",
];

fn is_null_type(value: &Value) -> bool {
    value
        .as_object()
        .is_some_and(|m| m.len() == 1 && m.get("type").and_then(Value::as_str) == Some("null"))
}

fn type_only_branch(value: &Value) -> Option<Vec<&str>> {
    let map = value.as_object()?;
    if map.len() != 1 {
        return None;
    }
    match map.get("type")? {
        Value::String(t) => Some(vec![t.as_str()]),
        Value::Array(items) if !items.is_empty() => items.iter().map(Value::as_str).collect(),
        _ => None,
    }
}

const COMBINATOR_OR_REF_KEYS: &[&str] = &[
    "oneOf",
    "allOf",
    "anyOf",
    "not",
    "$ref",
    "$dynamicRef",
    "if",
    "then",
    "else",
];

fn collapse_const_one_of(members: &mut serde_json::Map<String, Value>) {
    if members.contains_key("enum") {
        return;
    }
    let Some(items) = members.get("oneOf").and_then(Value::as_array) else {
        return;
    };
    if items.is_empty() {
        return;
    }
    let mut shared_type: Option<Option<&str>> = None;
    let mut values = Vec::with_capacity(items.len());
    for item in items {
        let Some(obj) = item.as_object() else {
            return;
        };
        let Some(constant) = obj.get("const") else {
            return;
        };
        if !obj.keys().all(|k| k == "const" || k == "type") {
            return;
        }
        let item_type = match obj.get("type") {
            None => None,
            Some(Value::String(t)) => Some(t.as_str()),
            Some(_) => return,
        };
        match shared_type {
            None => shared_type = Some(item_type),
            Some(prev) if prev == item_type => {}
            Some(_) => return,
        }
        values.push(constant.clone());
    }
    let shared_type = shared_type.flatten().map(str::to_owned);
    if let Some(outer_type) = members.get("type") {
        match (outer_type.as_str(), shared_type.as_deref()) {
            (Some(outer), Some(shared)) if outer == shared => {}
            _ => return,
        }
    }
    members.remove("oneOf");
    if let Some(t) = shared_type {
        members.entry("type").or_insert(Value::String(t));
    }
    members.insert("enum".into(), Value::Array(values));
}

fn collapse_any_of(members: &mut serde_json::Map<String, Value>) {
    let Some(items) = members.get("anyOf").and_then(Value::as_array) else {
        return;
    };
    let mut flat: Vec<&Value> = Vec::new();
    for item in items {
        if let Some(obj) = item.as_object()
            && obj.len() == 1
            && let Some(nested) = obj.get("anyOf").and_then(Value::as_array)
        {
            flat.extend(nested.iter());
        } else {
            flat.push(item);
        }
    }
    if !flat.is_empty()
        && !members.contains_key("type")
        && flat.iter().all(|v| type_only_branch(v).is_some())
    {
        let mut types: Vec<Value> = Vec::new();
        for branch in flat {
            for t in type_only_branch(branch).into_iter().flatten() {
                let val = Value::String(t.to_owned());
                if !types.contains(&val) {
                    types.push(val);
                }
            }
        }
        members.remove("anyOf");
        members.insert("type".into(), Value::Array(types));
        return;
    }
    if flat.len() == 2 {
        let other = if is_null_type(flat[0]) && !is_null_type(flat[1]) {
            flat[1]
        } else if is_null_type(flat[1]) && !is_null_type(flat[0]) {
            flat[0]
        } else {
            return;
        };
        let Some(other_obj) = other.as_object() else {
            return;
        };
        let Some(base_type) = other_obj.get("type").and_then(Value::as_str) else {
            return;
        };
        if other_obj
            .keys()
            .any(|k| COMBINATOR_OR_REF_KEYS.contains(&k.as_str()))
        {
            return;
        }
        if other_obj.get("enum").is_some_and(|e| !e.is_array()) {
            return;
        }
        if let Some(const_val) = other_obj.get("const")
            && (const_val.is_null()
                || other_obj.contains_key("enum")
                || members.contains_key("enum"))
        {
            return;
        }
        if other_obj
            .keys()
            .any(|k| k != "anyOf" && members.contains_key(k))
        {
            return;
        }
        let cloned = other_obj.clone();
        let base_type = base_type.to_owned();
        members.remove("anyOf");
        for (key, value) in cloned {
            if key == "type" {
                let merged_type = if base_type == "null" {
                    Value::String("null".into())
                } else {
                    Value::Array(vec![
                        Value::String(base_type.clone()),
                        Value::String("null".into()),
                    ])
                };
                members.insert("type".into(), merged_type);
            } else if key == "enum"
                && let Value::Array(mut variants) = value
            {
                if !variants.contains(&Value::Null) {
                    variants.push(Value::Null);
                }
                members.insert("enum".into(), Value::Array(variants));
            } else if key == "const" {
                members.insert("enum".into(), Value::Array(vec![value, Value::Null]));
            } else {
                members.insert(key, value);
            }
        }
    }
}

/// A schema as a tool carries it: without the document metadata (`$schema`, `$id`,
/// `capability`, `title`) or redundant `schemars` boilerplate (`additionalProperties: false`
/// or `true`, `default: null`, Rust integer bit-width `format` annotations, verbose
/// `oneOf`/`const` enums, and nullable `anyOf` wrappers) that a model does not need, while
/// preserving full JSON Schema validation in the daemon's canonical registry.
pub(super) fn bare(schema: Value) -> Value {
    bare_schema(schema, true, false)
}

/// An output schema as a tool carries it: everything [`bare`] strips, plus output-irrelevant
/// validation metadata (`default`, numeric/length/item bounds, `format`, `description`) that
/// only describe input constraints or prose and never change the response object's shape.
pub(super) fn bare_output(schema: Value) -> Value {
    bare_schema(schema, true, true)
}

fn bare_schema_map(value: Value, output: bool) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(name, subschema)| (name, bare_schema(subschema, false, output)))
                .collect(),
        ),
        other => other,
    }
}

fn bare_schema_list(value: Value, output: bool) -> Value {
    match value {
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|v| bare_schema(v, false, output))
                .collect(),
        ),
        other => other,
    }
}

fn bare_schema(schema: Value, top_level: bool, output: bool) -> Value {
    let Value::Object(map) = schema else {
        return schema;
    };
    let mut members = serde_json::Map::with_capacity(map.len());
    for (key, value) in map {
        if matches!(key.as_str(), "$schema" | "$id" | "title") || (top_level && key == "capability")
        {
            continue;
        }
        if key == "additionalProperties" && value.is_boolean() {
            continue;
        }
        if key == "default" && (output || value.is_null()) {
            continue;
        }
        if output
            && matches!(
                key.as_str(),
                "minimum"
                    | "maximum"
                    | "exclusiveMinimum"
                    | "exclusiveMaximum"
                    | "minLength"
                    | "maxLength"
                    | "minItems"
                    | "maxItems"
                    | "format"
                    | "description"
            )
        {
            continue;
        }
        if key == "format"
            && value
                .as_str()
                .is_some_and(|f| RUST_NUMERIC_FORMATS.contains(&f))
        {
            continue;
        }
        let next = match key.as_str() {
            "properties" | "patternProperties" | "$defs" | "definitions" | "dependentSchemas" => {
                bare_schema_map(value, output)
            }
            "anyOf" | "oneOf" | "allOf" | "prefixItems" => bare_schema_list(value, output),
            "items"
            | "additionalProperties"
            | "additionalItems"
            | "not"
            | "if"
            | "then"
            | "else"
            | "contains"
            | "propertyNames" => bare_schema(value, false, output),
            _ => value,
        };
        members.insert(key, next);
    }
    collapse_const_one_of(&mut members);
    collapse_any_of(&mut members);
    Value::Object(members)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_trims_schemars_boilerplate_while_preserving_semantics() {
        let input = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "urn:example",
            "capability": "vpn.profile.upsert.v1",
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "capability": {
                    "type": "string"
                },
                "format": {
                    "type": "string"
                },
                "default": {
                    "type": "boolean"
                },
                "mtu": {
                    "type": ["integer", "null"],
                    "format": "uint16",
                    "minimum": 0,
                    "maximum": 65535,
                    "default": null
                },
                "created_at": {
                    "type": "string",
                    "format": "date-time"
                },
                "enabled": {
                    "type": "boolean",
                    "default": true
                },
                "labels": {
                    "type": "object",
                    "additionalProperties": {"type": "string"}
                },
                "mode": {
                    "anyOf": [
                        {
                            "oneOf": [
                                {"const": "apply", "type": "string"},
                                {"const": "diff", "type": "string"}
                            ]
                        },
                        {"type": "null"}
                    ],
                    "default": null
                },
                "vpn": {
                    "anyOf": [
                        {"anyOf": [{"type": "boolean"}, {"type": "string"}]},
                        {"type": "null"}
                    ]
                }
            },
            "oneOf": [
                {"required": ["mtu"]},
                {"required": ["enabled"]}
            ]
        });

        let compacted = bare(input);
        assert!(compacted.get("$schema").is_none());
        assert!(compacted.get("$id").is_none());
        assert!(compacted.get("capability").is_none());
        assert!(compacted.get("additionalProperties").is_none());
        assert_eq!(
            compacted["properties"]["capability"],
            json!({"type": "string"}),
            "property literally named 'capability' must be preserved"
        );
        assert_eq!(
            compacted["properties"]["format"],
            json!({"type": "string"}),
            "property literally named 'format' must be preserved"
        );
        assert_eq!(
            compacted["properties"]["default"],
            json!({"type": "boolean"}),
            "property literally named 'default' must be preserved"
        );
        assert_eq!(
            compacted["properties"]["mtu"],
            json!({"type": ["integer", "null"], "minimum": 0, "maximum": 65535})
        );
        assert_eq!(
            compacted["properties"]["created_at"],
            json!({"type": "string", "format": "date-time"})
        );
        assert_eq!(
            compacted["properties"]["enabled"],
            json!({"type": "boolean", "default": true})
        );
        assert_eq!(
            compacted["properties"]["labels"],
            json!({"type": "object", "additionalProperties": {"type": "string"}})
        );
        assert_eq!(
            compacted["properties"]["mode"],
            json!({"type": ["string", "null"], "enum": ["apply", "diff", null]})
        );
        assert_eq!(
            compacted["properties"]["vpn"],
            json!({"type": ["boolean", "string", "null"]})
        );
        assert_eq!(
            compacted["oneOf"],
            json!([{"required": ["mtu"]}, {"required": ["enabled"]}])
        );
    }

    #[test]
    fn nullable_const_and_combinator_or_ref_preserve_null_validity() {
        let input = json!({
            "type": "object",
            "properties": {
                "nullable_const": {
                    "anyOf": [
                        {"type": "string", "const": "v1"},
                        {"type": "null"}
                    ]
                },
                "nullable_one_of": {
                    "anyOf": [
                        {
                            "type": "object",
                            "oneOf": [
                                {"required": ["a"]},
                                {"required": ["b"]}
                            ]
                        },
                        {"type": "null"}
                    ]
                },
                "nullable_ref": {
                    "anyOf": [
                        {"type": "object", "$ref": "#/$defs/Target"},
                        {"type": "null"}
                    ]
                },
                "nullable_not": {
                    "anyOf": [
                        {"type": "string", "not": {"const": "forbidden"}},
                        {"type": "null"}
                    ]
                },
                "nullable_if": {
                    "anyOf": [
                        {
                            "type": "object",
                            "if": {"required": ["x"]},
                            "then": {"required": ["y"]}
                        },
                        {"type": "null"}
                    ]
                }
            }
        });

        let compacted = bare(input);
        assert_eq!(
            compacted["properties"]["nullable_const"],
            json!({"type": ["string", "null"], "enum": ["v1", null]}),
            "nullable const must allow null via enum instead of rejecting null with bare const"
        );
        assert!(
            compacted["properties"]["nullable_one_of"]
                .get("anyOf")
                .is_some(),
            "nullable oneOf must keep anyOf so null remains valid"
        );
        assert!(
            compacted["properties"]["nullable_ref"]
                .get("anyOf")
                .is_some(),
            "nullable $ref must keep anyOf so null remains valid"
        );
        assert!(
            compacted["properties"]["nullable_not"]
                .get("anyOf")
                .is_some(),
            "nullable not must keep anyOf so null remains valid"
        );
        assert!(
            compacted["properties"]["nullable_if"]
                .get("anyOf")
                .is_some(),
            "nullable if/then must keep anyOf so null remains valid"
        );
    }

    #[test]
    fn collapse_guards_do_not_clobber_outer_type_or_enum_siblings() {
        let input = json!({
            "type": "object",
            "properties": {
                "outer_type_any_of": {
                    "type": "string",
                    "anyOf": [{"type": "string"}, {"type": "null"}]
                },
                "outer_enum_one_of": {
                    "enum": ["a", "b"],
                    "oneOf": [{"const": "a", "type": "string"}]
                },
                "mismatched_type_one_of": {
                    "type": "integer",
                    "oneOf": [
                        {"const": "a", "type": "string"},
                        {"const": "b", "type": "string"}
                    ]
                },
                "matching_type_one_of": {
                    "type": "string",
                    "oneOf": [
                        {"const": "a", "type": "string"},
                        {"const": "b", "type": "string"}
                    ]
                }
            }
        });

        let compacted = bare(input);
        assert_eq!(
            compacted["properties"]["outer_type_any_of"],
            json!({"type": "string", "anyOf": [{"type": "string"}, {"type": "null"}]})
        );
        assert_eq!(
            compacted["properties"]["outer_enum_one_of"],
            json!({"enum": ["a", "b"], "oneOf": [{"const": "a", "type": "string"}]})
        );
        assert_eq!(
            compacted["properties"]["mismatched_type_one_of"],
            json!({
                "type": "integer",
                "oneOf": [
                    {"const": "a", "type": "string"},
                    {"const": "b", "type": "string"}
                ]
            })
        );
        assert_eq!(
            compacted["properties"]["matching_type_one_of"],
            json!({"type": "string", "enum": ["a", "b"]})
        );
    }

    #[test]
    fn bare_output_strips_validation_constraints_and_prose_while_preserving_shape() {
        let output = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "VerifyOutput",
            "type": "object",
            "additionalProperties": true,
            "required": ["ok", "count"],
            "properties": {
                "ok": {"type": "boolean", "default": false, "description": "Whether verify passed."},
                "count": {"type": "integer", "minimum": 0, "maximum": 100, "format": "uint32"},
                "checked_at": {"type": "string", "default": "", "format": "date-time"},
                "title": {"type": "string", "minLength": 1},
                "minimum": {"type": "integer", "minimum": 0},
                "items": {
                    "type": "array",
                    "minItems": 0,
                    "items": {
                        "type": "object",
                        "title": "Item",
                        "properties": {
                            "name": {"type": "string", "description": "Item name."}
                        },
                        "required": ["name"]
                    }
                }
            }
        });
        let compacted = bare_output(output);
        assert_eq!(
            compacted,
            json!({
                "type": "object",
                "required": ["ok", "count"],
                "properties": {
                    "ok": {"type": "boolean"},
                    "count": {"type": "integer"},
                    "checked_at": {"type": "string"},
                    "title": {"type": "string"},
                    "minimum": {"type": "integer"},
                    "items": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": {"type": "string"}
                            },
                            "required": ["name"]
                        }
                    }
                }
            })
        );
    }
}
