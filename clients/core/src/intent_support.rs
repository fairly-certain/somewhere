//! Helpers shared by [`crate::intents`]: RAII in-flight Intent tracking and local
//! input-schema checks.

use serde_json::Value;

use crate::core::Inner;
use crate::error::{CoreError, Result};

/// RAII guard marking an Intent key as actively in flight while its POST is underway so
/// concurrent `reconcile()` calls never race with a live submission.
pub(crate) struct InFlightGuard<'a> {
    inner: &'a Inner,
    key: String,
}

impl<'a> InFlightGuard<'a> {
    pub(crate) fn acquire(inner: &'a Inner, key: &str) -> Self {
        inner
            .in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.to_string());
        Self {
            inner,
            key: key.to_string(),
        }
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.inner
            .in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.key);
    }
}

/// Checks the arguments against a schema document as the Go CLI does: every argument is
/// a declared property and every required member is present. Full validation is the
/// daemon's.
pub fn check_schema(capability: &str, schema: &Value, arguments: &Value) -> Result<()> {
    let empty = serde_json::Map::new();
    let properties = schema
        .get("properties")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let members = arguments.as_object().unwrap_or(&empty);
    let mismatch = |detail: String| CoreError::SchemaMismatch {
        capability: capability.to_string(),
        detail,
    };
    if let Some(name) = members.keys().find(|n| !properties.contains_key(*n)) {
        return Err(mismatch(format!("the input schema declares no {name}")));
    }
    for required in schema
        .get("required")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(name) = required.as_str()
            && !members.contains_key(name)
        {
            return Err(mismatch(format!("the input schema requires {name}")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn schemas_check_declared_and_required_members() {
        let schema =
            json!({"properties": {"machine": {}, "instance": {}}, "required": ["machine"]});
        check_schema("c", &schema, &json!({"machine": "m"})).unwrap();
        assert!(check_schema("c", &schema, &json!({"instance": "i"})).is_err());
        assert!(check_schema("c", &schema, &json!({"machine": "m", "force": true})).is_err());
    }
}
