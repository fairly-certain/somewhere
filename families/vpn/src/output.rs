//! What each capability's result carries beside its state. The schemas admission pins name
//! only each member's JSON type, so every member is opaque here and none is required, and a
//! member the schema never named is skipped by it: a typed output that said more would
//! change its digest.

use serde::Serialize;
use serde_json::{Map, Value};
use sw_verb::schema::{array, object, open, string};
use sw_verb::schemars::JsonSchema;

/// The output of every write and of each setup step: one row, which a View update or the
/// person reads from `/machine`.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Machine {
    #[schemars(schema_with = "object")]
    pub(crate) machine: Value,
}

impl From<Machine> for Map<String, Value> {
    /// The output's members, as a step's check that changed nothing records them.
    fn from(output: Machine) -> Self {
        let mut members = Map::new();
        members.insert("machine".into(), output.machine);
        members
    }
}

/// `vpn.observe.v1`'s output: the source the read names and the rows of the `vpn` View. The
/// schema names only the source.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct VpnRead {
    #[schemars(schema_with = "string")]
    pub(crate) source: String,
    #[schemars(skip)]
    pub(crate) rows: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(skip)]
    pub(crate) conditions: Vec<Value>,
}

/// `vpn.rules.observe.v1`'s output: the source the read names and the rows of the `rules`
/// View. The schema names only the source.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct RulesRead {
    #[schemars(schema_with = "string")]
    pub(crate) source: String,
    #[schemars(skip)]
    pub(crate) rules: Vec<Value>,
}

/// `readiness.check.vpn.v1`'s output: the subject and its steps, the rows of the `readiness`
/// View.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Checklist {
    #[schemars(schema_with = "string")]
    pub(crate) subject: &'static str,
    #[schemars(schema_with = "array")]
    pub(crate) steps: Vec<Value>,
}

#[cfg(test)]
mod tests {
    //! Each output serialises to the value the handler built by hand before it was typed.
    //! The hand-built side is the handlers' code as it was.
    use serde_json::json;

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

    #[test]
    fn each_output_is_the_value_built_by_hand() {
        let row = json!({"contract_version": 8, "state": "connected"});
        let mut hand = Map::new();
        hand.insert("machine".into(), row.clone());
        let typed = || Machine {
            machine: row.clone(),
        };
        assert_eq!(text(&members(typed())), text(&hand));
        assert_eq!(text(&Map::from(typed())), text(&hand));

        let rows = vec![json!({"kind": "placement", "placement": {"placement": "native"}})];
        let source = "vpn/native";
        let mut hand = Map::new();
        hand.insert("source".into(), json!(source));
        hand.insert("rows".into(), json!(rows));
        let typed = VpnRead {
            source: source.into(),
            rows: rows.clone(),
            conditions: Vec::new(),
        };
        assert_eq!(text(&members(typed)), text(&hand));

        let rules = vec![json!({"key": "native/proxy/example.com"})];
        let source = "gateway/native";
        let mut hand = Map::new();
        hand.insert("source".into(), json!(source));
        hand.insert("rules".into(), json!(rules));
        let typed = RulesRead {
            source: source.into(),
            rules: rules.clone(),
        };
        assert_eq!(text(&members(typed)), text(&hand));

        let steps = vec![json!({"key": "vpn#profile", "holds": false, "fix": null})];
        let mut hand = Map::new();
        hand.insert("subject".into(), json!("vpn"));
        hand.insert("steps".into(), json!(steps));
        let typed = Checklist {
            subject: "vpn",
            steps: steps.clone(),
        };
        assert_eq!(text(&members(typed)), text(&hand));
    }
}
