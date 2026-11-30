//! What each capability's result carries beside its state. The schemas admission pins name
//! only each member's JSON type, so every member is opaque here and none is required: a
//! typed output that said more would change its digest.

use serde::Serialize;
use serde_json::Value;
use sw_verb::schema::{array, object, open, string};
use sw_verb::schemars::JsonSchema;

use crate::access::GrantRow;

/// `access.grant.v1`'s and `access.revoke.v1`'s output: the grant's row, and the same row
/// as the one member of `grants`, which the `access` View's updates fold.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Granted {
    #[schemars(schema_with = "object")]
    pub(crate) grant: GrantRow,
    #[schemars(schema_with = "array")]
    pub(crate) grants: Vec<GrantRow>,
}

impl Granted {
    pub(crate) fn of(row: &GrantRow) -> Self {
        Self {
            grant: row.clone(),
            grants: vec![row.clone()],
        }
    }
}

/// `access.observe.v1`'s output: the rows of the `access` View. The schema names only the
/// source and the rows.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Observed {
    #[schemars(schema_with = "string")]
    pub(crate) source: &'static str,
    #[schemars(skip)]
    pub(crate) coverage: &'static str,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<Value>,
}

/// What the observe read says its counts cover.
pub(crate) const COVERAGE: &str = "the counts swd keeps in memory since it started; counts since the last read are lost if swd dies";

#[cfg(test)]
mod tests {
    //! Each output serialises to the value the handler built by hand before it was typed.
    //! The hand-built side is the handlers' code as it was.
    use serde_json::{Map, json};

    use super::*;

    fn members<T: Serialize>(output: T) -> Map<String, Value> {
        match serde_json::to_value(output) {
            Ok(Value::Object(map)) => map,
            other => panic!("not an object: {other:?}"),
        }
    }

    fn text(map: &Map<String, Value>) -> String {
        serde_json::to_string(map).expect("text")
    }

    fn row(state: &str, channel: Option<&str>, methods: &[&str]) -> GrantRow {
        GrantRow {
            key: "grant:machine:docker/a/gitlab".into(),
            kind: "grant".into(),
            principal: "machine:docker/a".into(),
            destination: "gitlab".into(),
            state: state.into(),
            methods: methods.iter().map(|m| (*m).to_owned()).collect(),
            paths: methods.iter().map(|_| "/api/v4/".to_owned()).collect(),
            channel: channel.map(str::to_owned),
            operation: "op_1".into(),
            at: "2026-11-14T09:00:00Z".parse().expect("an instant"),
        }
    }

    #[test]
    fn each_output_is_the_value_built_by_hand() {
        for row in [
            row("active", Some("/ch/a1"), &["GET", "POST"]),
            row("revoked", None, &[]),
        ] {
            // The receipt as grant.rs built it.
            let value = serde_json::to_value(&row).unwrap_or_default();
            let mut hand = Map::new();
            hand.insert("grant".into(), value.clone());
            hand.insert("grants".into(), json!([value]));
            assert_eq!(text(&members(Granted::of(&row))), text(&hand));
        }

        for rows in [
            Vec::new(),
            vec![json!({"key": "usage:machine:docker/a/gitlab", "kind": "usage"})],
        ] {
            let mut hand = Map::new();
            hand.insert("source".into(), json!(crate::ADAPTER));
            hand.insert(
                "coverage".into(),
                json!("the counts swd keeps in memory since it started; counts since the last read are lost if swd dies"),
            );
            hand.insert("rows".into(), json!(rows));
            let typed = Observed {
                source: crate::ADAPTER,
                coverage: COVERAGE,
                rows,
            };
            assert_eq!(text(&members(typed)), text(&hand));
        }
    }
}
