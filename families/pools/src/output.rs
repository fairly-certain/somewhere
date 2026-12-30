//! What each capability's result carries beside its state. The schemas admission pins name
//! only each member's JSON type, so every member is opaque here and none is required: a
//! typed output that said more would change its digest.

use serde::Serialize;
use serde_json::Value;
use sw_verb::schema::{array, object, open, string};
use sw_verb::schemars::JsonSchema;

use crate::fill::Found;
use crate::standing::{Member, ResetDue};

/// `pool.observe.v1`'s output: the rows of the pool View and the resets due.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Observed {
    #[schemars(schema_with = "string")]
    pub(crate) source: &'static str,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<Value>,
    #[schemars(schema_with = "array")]
    pub(crate) resets: Vec<ResetDue>,
}

/// `pool.fill.read.v1`'s output: what the read found.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct FillRead {
    #[schemars(schema_with = "object")]
    pub(crate) fill: Found,
}

/// `pool.fill.v1`'s output: the members it made.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Filled {
    #[schemars(schema_with = "object")]
    pub(crate) fill: Made,
}

#[derive(Debug, Serialize)]
pub(crate) struct Made {
    pub(crate) pool: String,
    pub(crate) members: Vec<Member>,
    pub(crate) made: usize,
}

/// `pool.borrow.v1`'s output, once the member is back.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct BorrowEnded {
    #[schemars(schema_with = "object")]
    pub(crate) borrow: Borrowed,
}

#[derive(Debug, Serialize)]
pub(crate) struct Borrowed {
    pub(crate) pool: String,
    pub(crate) member: String,
    pub(crate) run: String,
    pub(crate) returned_by: String,
}

/// `pool.return.v1`'s output.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ReturnDone {
    #[schemars(schema_with = "object")]
    pub(crate) r#return: Returned,
}

/// The borrow's own `pool` and `member` arguments as it recorded them, null when absent.
#[derive(Debug, Serialize)]
pub(crate) struct Returned {
    pub(crate) borrow: String,
    pub(crate) pool: Value,
    pub(crate) member: Value,
    pub(crate) run: String,
    pub(crate) settled_before: bool,
}

/// `pool.grants.read.v1`'s output.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct GrantsRead {
    #[schemars(schema_with = "object")]
    pub(crate) grants: Granted,
}

#[derive(Debug, Serialize)]
pub(crate) struct Granted {
    pub(crate) machine: String,
    pub(crate) destinations: Vec<String>,
}

/// `pool.reset.v1`'s output: the reset, and the revert's own result when it ran, which
/// names the capture the member runs from again. The schema names only the reset.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ResetDone {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(skip)]
    pub(crate) revert: Option<Value>,
    #[schemars(schema_with = "object")]
    pub(crate) reset: Reset,
}

/// A run that is not named is null.
#[derive(Debug, Serialize)]
pub(crate) struct Reset {
    pub(crate) pool: String,
    pub(crate) member: String,
    pub(crate) borrow: String,
    // ast-grep-ignore: no-null-optional-on-wire-output -- contract(pools): unnamed run serializes as null
    pub(crate) run: Option<String>,
    pub(crate) checkpoint: String,
    pub(crate) revoked: Vec<String>,
    pub(crate) reverted: bool,
}

#[cfg(test)]
mod tests {
    //! Each output serialises to the value the handler built by hand before it was typed.
    //! The hand-built side is the handlers' code as it was.
    use serde_json::{Map, json};

    use super::*;
    use crate::fill::Missing;

    fn members<T: Serialize>(output: T) -> Map<String, Value> {
        match serde_json::to_value(output) {
            Ok(Value::Object(map)) => map,
            other => panic!("not an object: {other:?}"),
        }
    }

    fn by_hand(pairs: &[(&str, Value)]) -> Map<String, Value> {
        let mut output = Map::new();
        for (k, v) in pairs {
            output.insert((*k).into(), v.clone());
        }
        output
    }

    fn text(map: &Map<String, Value>) -> String {
        serde_json::to_string(map).expect("text")
    }

    #[test]
    fn each_output_is_the_value_built_by_hand() {
        let due = ResetDue {
            pool: "eval".into(),
            member: "docker/eval-1".into(),
            instance: "docker".into(),
            checkpoint: "op_s".into(),
            borrow: "op_b".into(),
            run: "agent:claude/r".into(),
        };
        let rows = vec![json!({"kind": "member", "state": "free"})];
        let typed = Observed {
            source: crate::ADAPTER,
            rows: rows.clone(),
            resets: vec![due.clone()],
        };
        let hand = by_hand(&[
            ("source", json!(crate::ADAPTER)),
            ("rows", json!(rows)),
            ("resets", json!(vec![due])),
        ]);
        assert_eq!(text(&members(typed)), text(&hand));

        for checkpoint in [None, Some("op_c".to_owned())] {
            let found = || Found {
                pool: "eval".into(),
                instance: "docker".into(),
                source: "seed".into(),
                checkpoint: checkpoint.clone(),
                members: 1,
                missing: vec![Missing {
                    name: "eval-2".into(),
                    machine: "docker/eval-2".into(),
                }],
            };
            let hand = by_hand(&[("fill", json!(found()))]);
            assert_eq!(text(&members(FillRead { fill: found() })), text(&hand));
        }

        let member = Member {
            pool: "eval".into(),
            machine: "docker/eval-1".into(),
            instance: "docker".into(),
            checkpoint: "op_s".into(),
        };
        let made = vec![member.clone()];
        let hand = by_hand(&[(
            "fill",
            json!({"pool": "eval", "members": made, "made": made.len()}),
        )]);
        let typed = Filled {
            fill: Made {
                pool: "eval".into(),
                members: vec![member.clone()],
                made: 1,
            },
        };
        assert_eq!(text(&members(typed)), text(&hand));

        let hand = by_hand(&[(
            "borrow",
            json!({"pool": member.pool, "member": member.machine, "run": "agent:claude/r", "returned_by": "op_r"}),
        )]);
        let typed = BorrowEnded {
            borrow: Borrowed {
                pool: "eval".into(),
                member: "docker/eval-1".into(),
                run: "agent:claude/r".into(),
                returned_by: "op_r".into(),
            },
        };
        assert_eq!(text(&members(typed)), text(&hand));

        for (pool, member) in [
            (json!("eval"), json!("docker/eval-1")),
            (Value::Null, Value::Null),
        ] {
            let hand = by_hand(&[(
                "return",
                json!({"borrow": "op_b", "pool": pool, "member": member, "run": "agent:claude/r", "settled_before": true}),
            )]);
            let typed = ReturnDone {
                r#return: Returned {
                    borrow: "op_b".into(),
                    pool,
                    member,
                    run: "agent:claude/r".into(),
                    settled_before: true,
                },
            };
            assert_eq!(text(&members(typed)), text(&hand));
        }

        let destinations = vec!["gitlab".to_owned()];
        let hand = by_hand(&[(
            "grants",
            json!({"machine": "docker/eval-1", "destinations": destinations}),
        )]);
        let typed = GrantsRead {
            grants: Granted {
                machine: "docker/eval-1".into(),
                destinations,
            },
        };
        assert_eq!(text(&members(typed)), text(&hand));
    }

    #[test]
    fn a_resets_output_names_its_revert_only_when_it_ran_and_its_run_as_null_when_absent() {
        for (revert, run) in [
            (None, None),
            (
                Some(json!({"capture": "cap_1"})),
                Some("agent:claude/r".to_owned()),
            ),
        ] {
            let revoked = vec!["gitlab".to_owned()];
            let mut hand = Map::new();
            if let Some(done) = &revert {
                hand.insert("revert".into(), done.clone());
            }
            hand.insert(
                "reset".into(),
                json!({
                    "pool": "eval",
                    "member": "docker/eval-1",
                    "borrow": "op_b",
                    "run": run,
                    "checkpoint": "op_s",
                    "revoked": revoked,
                    "reverted": revert.is_some(),
                }),
            );
            let typed = ResetDone {
                revert: revert.clone(),
                reset: Reset {
                    pool: "eval".into(),
                    member: "docker/eval-1".into(),
                    borrow: "op_b".into(),
                    run,
                    checkpoint: "op_s".into(),
                    revoked,
                    reverted: revert.is_some(),
                },
            };
            assert_eq!(text(&members(typed)), text(&hand));
        }
    }
}
