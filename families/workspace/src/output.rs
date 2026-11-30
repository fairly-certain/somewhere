//! What a writer step's result carries beside its state. Every capability of the family has
//! this one output; combine never answers with it. Its schema is the placeholder the
//! registry has always held, `workspace`, `generation` and `touched` with nothing required:
//! the step's key, its command's exit and the Operation a revert reverted are emitted and
//! not named, as they always were.

use serde::Serialize;
use sw_verb::schemars::JsonSchema;

/// A writer step's output.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub(crate) struct Stepped {
    /// The workspace the step moved.
    pub(crate) workspace: String,
    /// The Generation the step moves it to.
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) generation: u64,
    /// The step's key.
    #[schemars(skip)]
    pub(crate) step: String,
    /// The paths whose state the step moved.
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) touched: Vec<String>,
    /// The step's command's exit; a revert's is 0.
    #[schemars(skip)]
    pub(crate) exit_code: i32,
    /// The edit Operation a revert reverted.
    #[schemars(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) reverted: Option<String>,
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    use super::*;

    /// The output as the handler built it before it was typed.
    fn by_hand(s: &Stepped) -> Value {
        let mut output = Map::new();
        output.insert("workspace".into(), json!(s.workspace));
        output.insert("generation".into(), json!(s.generation));
        output.insert("step".into(), json!(s.step));
        output.insert("touched".into(), json!(s.touched));
        output.insert("exit_code".into(), json!(s.exit_code));
        if let Some(operation) = &s.reverted {
            output.insert("reverted".into(), json!(operation));
        }
        Value::Object(output)
    }

    #[test]
    fn the_typed_output_is_the_one_built_by_hand() {
        let edit = Stepped {
            workspace: "ws:apple/int-9313#app,web".into(),
            generation: 7,
            step: "agent-a".into(),
            touched: vec!["src/a.txt".into(), "src/b.txt".into()],
            exit_code: -1,
            reverted: None,
        };
        let revert = Stepped {
            touched: Vec::new(),
            exit_code: 0,
            reverted: Some("op_01M6GZ0NM81S1D9JQ8GS4GHR68".into()),
            ..edit.clone()
        };
        for s in [edit, revert] {
            assert_eq!(serde_json::to_value(&s).ok(), Some(by_hand(&s)));
        }
    }

    #[test]
    fn the_schema_is_the_placeholder() {
        assert_eq!(
            sw_verb::schema::value_of::<Stepped>(),
            json!({"type": "object", "properties": {
                "workspace": {"type": "string"},
                "generation": {"type": "integer"},
                "touched": {"type": "array"},
            }})
        );
    }
}
