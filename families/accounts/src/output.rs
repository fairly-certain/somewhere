//! What each capability's result carries beside its state. The schemas admission pins name
//! only one member's JSON type, so every member is opaque here and none is required, and a
//! member the schema never named is skipped by it: a typed output that said more would
//! change its digest.

use serde::Serialize;
use serde_json::{Map, Value};
use sw_verb::schema::{object, open, string};
use sw_verb::schemars::JsonSchema;

/// `accounts.observe.v1`'s output: the rows of the `accounts` View, the store they were read
/// from, and the source the read names. The schema names only the source.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Accounts {
    #[schemars(schema_with = "string")]
    pub(crate) source: &'static str,
    #[schemars(skip)]
    pub(crate) store: &'static str,
    #[schemars(skip)]
    pub(crate) accounts: Vec<Value>,
}

/// `aws.session.observe.v1`'s output: the row of the `aws` View, what a notification of an
/// expiring session reads, and the source the read names. The schema names only the source.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Sessions {
    #[schemars(schema_with = "string")]
    pub(crate) source: String,
    #[schemars(skip)]
    pub(crate) sessions: Vec<Value>,
    #[schemars(skip)]
    pub(crate) expiry: Vec<Value>,
}

/// The output of `accounts.set.v1`, `aws.login.v1`, `gcloud.login.v1` and `aws.sync.v1`:
/// one row, which a View update reads from `/machine`.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Machine {
    #[schemars(schema_with = "object")]
    pub(crate) machine: Value,
}

impl From<Machine> for Map<String, Value> {
    /// The output's members, as a check that ran nothing at a provider records them.
    fn from(output: Machine) -> Self {
        let mut members = Map::new();
        members.insert("machine".into(), output.machine);
        members
    }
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
        let rows = vec![json!({"id": "gitlab", "state": "ok"})];
        let mut hand = Map::new();
        hand.insert("source".into(), json!(crate::ADAPTER));
        hand.insert("store".into(), json!("1password"));
        hand.insert("accounts".into(), json!(rows));
        let typed = || Accounts {
            source: crate::ADAPTER,
            store: "1password",
            accounts: rows.clone(),
        };
        assert_eq!(text(&members(typed())), text(&hand));

        let row = json!({"profile": "gate", "state": "valid"});
        let expiry = json!({"profile": "gate", "state": "valid", "expiring": false});
        let mut hand = Map::new();
        hand.insert("source".into(), json!(format!("aws/{}", "gate")));
        hand.insert("sessions".into(), json!([row]));
        hand.insert("expiry".into(), json!([expiry]));
        let typed = || Sessions {
            source: "aws/gate".into(),
            sessions: vec![row.clone()],
            expiry: vec![expiry.clone()],
        };
        assert_eq!(text(&members(typed())), text(&hand));

        let row = json!({"contract_version": 8, "machines": [{"name": "int-9313"}]});
        let mut hand = Map::new();
        hand.insert("machine".into(), row.clone());
        let typed = || Machine {
            machine: row.clone(),
        };
        assert_eq!(text(&members(typed())), text(&hand));
        assert_eq!(text(&Map::from(typed())), text(&hand));
    }
}
