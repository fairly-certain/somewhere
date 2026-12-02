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

/// A schema as a tool carries it: without the members that name the document rather than
/// the arguments, `$schema`, `$id` and `capability`, which a model does not need.
pub(super) fn bare(mut schema: Value) -> Value {
    if let Some(members) = schema.as_object_mut() {
        for name in ["$schema", "$id", "capability"] {
            members.remove(name);
        }
    }
    schema
}
