//! An answer as a comparable value, and where two values first differ.

use serde_json::{Value, json};
use sw_kernel_types::{EffectError, Interacted, Receipt};

/// One answer of a handler as a comparable value: `{"done": receipt}`, `{"checked": ..}`,
/// `{"ask": ..}`, `{"await": ..}`, `{"stepped": ..}` or `{"error": ..}`.
pub fn answer(answered: &Result<Interacted, EffectError>) -> Value {
    let receipt = |r: &Receipt| {
        json!({"provider": r.provider, "native": r.native, "output": r.output,
               "summary": r.summary, "resource_generation": r.resource_generation})
    };
    match answered {
        Ok(Interacted::Done(r)) => json!({"done": receipt(r)}),
        Ok(Interacted::Checked(c)) => {
            json!({"checked": {"output": c.output, "summary": c.summary}})
        }
        Ok(Interacted::Ask(request)) => json!({"ask": format!("{request:?}")}),
        Ok(Interacted::Await(wait)) => json!({"await": format!("{wait:?}")}),
        Ok(Interacted::Stepped(stepped)) => {
            let (r, step) = stepped.as_ref();
            json!({"stepped": {"receipt": receipt(r), "step": format!("{step:?}")}})
        }
        Err(error) => json!({"error": error}),
    }
}

/// The first place `before` and `after` differ, as a pointer and both values.
pub fn difference(before: &Value, after: &Value) -> Option<String> {
    fn walk(at: &str, a: &Value, b: &Value) -> Option<String> {
        match (a, b) {
            (Value::Object(x), Value::Object(y)) => {
                let keys: std::collections::BTreeSet<&String> = x.keys().chain(y.keys()).collect();
                keys.into_iter().find_map(|k| {
                    let here = format!("{at}/{k}");
                    match (x.get(k), y.get(k)) {
                        (Some(p), Some(q)) => walk(&here, p, q),
                        (p, q) => Some(format!("at {here}: {} then {}", shown(p), shown(q))),
                    }
                })
            }
            (Value::Array(x), Value::Array(y)) if x.len() == y.len() => x
                .iter()
                .zip(y)
                .enumerate()
                .find_map(|(i, (p, q))| walk(&format!("{at}/{i}"), p, q)),
            (Value::Array(x), Value::Array(y)) => {
                // Each member of one matched with an equal member of the other once.
                let mut gained: Vec<&Value> = y.iter().collect();
                let mut lost = Vec::new();
                for v in x {
                    match gained.iter().position(|g| *g == v) {
                        Some(at) => {
                            gained.remove(at);
                        }
                        None => lost.push(v),
                    }
                }
                Some(format!(
                    "at {}: {} members then {}, losing {} and gaining {}",
                    if at.is_empty() { "/" } else { at },
                    x.len(),
                    y.len(),
                    shown(Some(&json!(lost))),
                    shown(Some(&json!(gained)))
                ))
            }
            _ if a == b => None,
            _ => Some(format!(
                "at {}: {} then {}",
                if at.is_empty() { "/" } else { at },
                shown(Some(a)),
                shown(Some(b))
            )),
        }
    }
    fn shown(v: Option<&Value>) -> String {
        let text = v.map_or_else(|| "nothing".to_owned(), Value::to_string);
        if text.chars().count() > 300 {
            format!("{}...", text.chars().take(300).collect::<String>())
        } else {
            text
        }
    }
    walk("", before, after)
}
