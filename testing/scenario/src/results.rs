//! `expect.results` (fixtures README, "Results and pass forms"): checks of an Operation's
//! result by its key. `at` maps an RFC 6901 pointer into the result's machine data, its
//! output members, to the value expected there: `present` is anything but null, and a text
//! such as `">= 1"` compares a number. `same_as` and `differs_from` name another
//! Operation's key and the pointers at which the two results hold the same, or different,
//! values.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

use crate::world::World;

/// One result check.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultCheck {
    pub key: String,
    #[serde(default)]
    pub at: BTreeMap<String, Value>,
    pub same_as: Option<Compare>,
    pub differs_from: Option<Compare>,
}

/// Another Operation's result and the pointers compared with it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Compare {
    pub key: String,
    pub at: Vec<String>,
}

/// Whether `got` is what `want` says: `present`, a comparison such as `>= 1`, or the value.
fn matches(got: Option<&Value>, want: &Value) -> bool {
    if want.as_str() == Some("present") {
        return got.is_some_and(|v| !v.is_null());
    }
    if let Some(text) = want.as_str()
        && let Some((op, number)) = text.trim().split_once(' ')
        && let Ok(comparison) = crate::pass::Comparison::parse(op)
        && let Ok(n) = number.trim().parse::<u64>()
    {
        return got
            .and_then(Value::as_u64)
            .is_some_and(|g| comparison.holds(g, n));
    }
    got == Some(want)
}

impl World {
    /// The machine data of the result of the Operation `key` names.
    fn result_data(&self, key: &str) -> Result<Value, String> {
        let (_, record) = self.one(key).map_err(|e| e.to_string())?;
        let result = record
            .result
            .as_ref()
            .ok_or_else(|| format!("{key} has no result yet"))?;
        Ok(Value::Object(result.output.clone()))
    }

    /// `results`.
    pub(crate) fn expect_results(&self, checks: &[ResultCheck]) -> Result<(), String> {
        let mut problems = Vec::new();
        for check in checks {
            let data = match self.result_data(&check.key) {
                Ok(data) => data,
                Err(why) => {
                    problems.push(why);
                    continue;
                }
            };
            for (pointer, want) in &check.at {
                let got = data.pointer(pointer);
                if !matches(got, want) {
                    problems.push(format!(
                        "{}{pointer} is {}, want {want}",
                        check.key,
                        got.map_or_else(|| "absent".to_owned(), Value::to_string)
                    ));
                }
            }
            for (compare, same) in [(&check.same_as, true), (&check.differs_from, false)] {
                let Some(compare) = compare else {
                    continue;
                };
                let other = match self.result_data(&compare.key) {
                    Ok(other) => other,
                    Err(why) => {
                        problems.push(why);
                        continue;
                    }
                };
                for pointer in &compare.at {
                    let (a, b) = (data.pointer(pointer), other.pointer(pointer));
                    if (a == b) != same {
                        problems.push(format!(
                            "{}{pointer} {} {}{pointer}",
                            check.key,
                            if same {
                                "differs from"
                            } else {
                                "is the same as"
                            },
                            compare.key
                        ));
                    }
                }
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }
}
