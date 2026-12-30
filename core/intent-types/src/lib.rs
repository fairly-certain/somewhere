//! Runtime-free shared typed Intent argument structs for built-in Somewhere capabilities.
//!
//! Every struct in this crate:
//! - carries `#[serde(deny_unknown_fields)]` (checked by `sw-contract-guard` rule C3),
//! - marks every `Option<T>` field with `skip_serializing_if = "Option::is_none"` (rule C4),
//! - implements [`TypedIntent`] with its canonical `CAPABILITY` constant (rule C2).
#![cfg_attr(
    not(test),
    deny(
        clippy::wildcard_enum_match_arm,
        clippy::expect_used,
        clippy::indexing_slicing
    )
)]
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

use serde::Serialize;

pub mod bundles;
pub mod machines;
pub mod workspace;

#[cfg(feature = "schema")]
pub(crate) mod schema_helpers {
    use schemars1::{Schema, SchemaGenerator, json_schema};

    /// A member whose schema says only that it is an integer (matching `sw_verb::schema::integer`).
    pub(crate) fn integer(_: &mut SchemaGenerator) -> Schema {
        json_schema!({"type": "integer"})
    }

    /// Removes `"default"` from each property of this type's schema (matching `sw_verb::schema::undefaulted`).
    pub(crate) fn undefaulted(schema: &mut Schema) {
        if let Some(properties) = schema
            .as_object_mut()
            .and_then(|members| members.get_mut("properties"))
            .and_then(|value| value.as_object_mut())
        {
            for property in properties.values_mut() {
                if let Some(members) = property.as_object_mut() {
                    members.remove("default");
                }
            }
        }
    }
}

/// A statically typed capability argument payload that names its built-in capability.
pub trait TypedIntent: Serialize {
    /// Canonical capability name (for example `"machine.start.v1"`).
    const CAPABILITY: &'static str;
}

/// Helper for omitting default-false boolean fields from canonical JSON wire payloads.
pub(crate) fn is_false(value: &bool) -> bool {
    !*value
}

/// Helper for building a [`sw_ident::IntentKey`] check without leaking runtime deps.
pub use sw_ident::IntentKey;
