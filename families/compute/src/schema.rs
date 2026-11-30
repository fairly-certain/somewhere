//! The shapes the family's schemas give a member where its Rust type says more, or other,
//! than the schema admission pins: each is today's hand-written member exactly, so every
//! derived document keeps its digest (tests/schemas.json).

use sw_verb::schemars::{Schema, SchemaGenerator, json_schema};

/// A count of MiB that is at least 1: `memory_mib`.
pub(crate) fn positive(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "integer", "minimum": 1})
}

/// A Generation, a count from 0.
pub(crate) fn count(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "integer", "minimum": 0})
}

/// A price an hour, 0 or more.
pub(crate) fn budget(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "number", "minimum": 0})
}

/// [`sw_compute::Persistence`], whose crate derives no schema.
pub(crate) fn persistence(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "string", "enum": ["persistent", "ephemeral"]})
}

/// An object, or null where there is none: a plan's `selected` and `apply`.
pub(crate) fn object_or_null(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": ["object", "null"]})
}
