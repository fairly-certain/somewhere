//! A verb's schema documents, derived from its types with schemars 1: JSON Schema 2020-12,
//! every subschema inline, no `$schema` member, and no `title` or `description`, so a doc
//! comment on a type never changes its digest. The digest is over canonical JSON, so the
//! order of an object's members is free and the order of `required`, which follows the
//! fields, is not.
//!
//! A schema that admission pins can only be reproduced, never changed, so the helpers here
//! give a member or a type a fixed shape: [`object`], [`array`], [`string`] and [`integer`]
//! for a member whose own type says more than its schema did, [`open`] for a type whose
//! members are all optional in its schema, and [`undefaulted`] for a type whose
//! `#[serde(default)]` members' schemas never named their default.

use schemars1::generate::SchemaSettings;
use schemars1::transform::{Transform, transform_subschemas};
use schemars1::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde_json::Value;
use sw_kernel_types::{RegistryError, SchemaDoc};

/// Removes every `title` and `description`.
#[derive(Debug, Clone, Copy)]
struct Untitled;

impl Transform for Untitled {
    fn transform(&mut self, schema: &mut Schema) {
        if let Some(members) = schema.as_object_mut() {
            members.remove("title");
            members.remove("description");
        }
        transform_subschemas(self, schema);
    }
}

/// The schema document of `T`, as a value.
pub fn value_of<T: JsonSchema>() -> Value {
    SchemaSettings::draft2020_12()
        .with(|s| {
            s.inline_subschemas = true;
            s.meta_schema = None;
        })
        .with_transform(Untitled)
        .into_generator()
        .into_root_schema_for::<T>()
        .to_value()
}

/// The schema document of `T`, parsed and compiled as the registry holds it.
pub fn doc_of<T: JsonSchema>() -> Result<SchemaDoc, RegistryError> {
    let text = serde_json::to_string(&value_of::<T>())
        .map_err(|e| RegistryError::Schema(e.to_string()))?;
    SchemaDoc::parse(&text)
}

/// A member whose schema says only that it is an object.
pub fn object(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "object"})
}

/// A member whose schema says only that it is an array.
pub fn array(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "array"})
}

/// A member whose schema says only that it is a string.
pub fn string(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "string"})
}

/// A member whose schema says only that it is an integer: no `format` and no `minimum`, which
/// schemars derives for every Rust integer type.
pub fn integer(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "integer"})
}

/// A type whose properties' schemas name no `default`: `#[schemars(transform = undefaulted)]`.
/// schemars 1 adds `"default"` to the schema of every `#[serde(default)]` field, except one
/// whose `skip_serializing_if` holds for the default value (`Option::is_none`,
/// `Vec::is_empty`), and no hand-written schema admission pins names one, so a member it adds
/// changes the digest.
///
/// It removes `default` from each of the type's own properties, whatever put it there: a
/// default written on purpose, with `#[schemars(extend("default" = ..))]`, goes too. A type
/// whose schema must name a default does not use this transform; none does today. A nested
/// type's properties are its own, and it takes the transform itself.
pub fn undefaulted(schema: &mut Schema) {
    if let Some(Value::Object(properties)) = schema
        .as_object_mut()
        .and_then(|members| members.get_mut("properties"))
    {
        for property in properties.values_mut() {
            if let Some(members) = property.as_object_mut() {
                members.remove("default");
            }
        }
    }
}

/// A type whose schema requires none of its members: `#[schemars(transform = open)]`.
pub fn open(schema: &mut Schema) {
    if let Some(members) = schema.as_object_mut() {
        members.remove("required");
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};
    use serde_json::json;

    use super::*;

    /// Some arguments.
    #[derive(Deserialize, JsonSchema)]
    #[schemars(crate = "schemars1")]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "only its schema is read")]
    struct Arguments {
        /// The pool.
        #[schemars(length(min = 1))]
        pool: String,
        member: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(with = "String")]
        run: Option<String>,
    }

    #[derive(Serialize, JsonSchema)]
    #[schemars(crate = "schemars1", transform = open)]
    struct Output {
        #[schemars(schema_with = "object")]
        thing: Value,
    }

    #[test]
    fn a_schema_keeps_the_fields_order_in_required_and_drops_titles() {
        assert_eq!(
            serde_json::to_string(&value_of::<Arguments>()).ok(),
            Some(
                json!({"type": "object", "additionalProperties": false, "required": ["pool", "member"],
                    "properties": {"pool": {"type": "string", "minLength": 1}, "member": {"type": "string"}, "run": {"type": "string"}}})
                .to_string()
            )
        );
        assert_eq!(
            value_of::<Output>(),
            json!({"type": "object", "properties": {"thing": {"type": "object"}}})
        );
    }

    /// Defaulted members, as a family's input with optional lists and flags has them.
    #[derive(Deserialize, JsonSchema)]
    #[schemars(crate = "schemars1", transform = undefaulted)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "only its schema is read")]
    struct Defaulted {
        #[schemars(schema_with = "integer")]
        count: u64,
        #[serde(default)]
        force: bool,
        #[serde(default)]
        names: Vec<String>,
    }

    /// The same members with nothing removed.
    #[derive(Deserialize, JsonSchema)]
    #[schemars(crate = "schemars1")]
    #[expect(dead_code, reason = "only its schema is read")]
    struct Kept {
        #[serde(default)]
        force: bool,
    }

    #[test]
    fn undefaulted_takes_out_what_serde_default_adds_and_integer_is_plain() {
        assert_eq!(
            value_of::<Kept>(),
            json!({"type": "object", "properties": {"force": {"type": "boolean", "default": false}}})
        );
        assert_eq!(
            value_of::<Defaulted>(),
            json!({"type": "object", "additionalProperties": false, "required": ["count"],
                "properties": {"count": {"type": "integer"}, "force": {"type": "boolean"},
                    "names": {"type": "array", "items": {"type": "string"}}}})
        );
    }

    #[test]
    fn the_digest_is_the_hand_written_documents() {
        let written = SchemaDoc::parse(
            r#"{"type":"object","required":["pool","member"],"additionalProperties":false,"properties":{"pool":{"type":"string","minLength":1},"member":{"type":"string"},"run":{"type":"string"}}}"#,
        )
        .map(|d| d.digest());
        assert_eq!(doc_of::<Arguments>().map(|d| d.digest()), written);
    }
}
