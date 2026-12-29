//! JSON-pointer lookup and observation decoders for `sw-eval` measures.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::digest::canonical_json_digest;

pub(crate) fn machine_of(content: &str) -> Option<Value> {
    for (i, ch) in content.char_indices() {
        let start = if i == 0 {
            0
        } else if ch == '\n' {
            i + 1
        } else {
            continue;
        };
        if let Ok(v @ Value::Object(_)) = serde_json::from_str::<Value>(&content[start..]) {
            return Some(v);
        }
    }
    None
}

pub(crate) fn failure_of(content: &str) -> Option<Value> {
    let (state, rest) = content.split_once(": ")?;
    if state.contains([' ', '\n']) || !rest.ends_with(')') {
        return None;
    }
    let without_paren = rest.strip_suffix(')')?;
    let (code, reason) = without_paren.split_once(" (")?;
    if !reason.starts_with("SW_") || code.contains([' ', '\n']) || reason.contains([' ', '\n']) {
        return None;
    }
    Some(json!({"state": state, "error": {"code": code, "reason": reason}}))
}

pub(crate) fn read_digest(
    view: &str,
    operation: &str,
    arguments: &BTreeMap<String, String>,
) -> String {
    let named = if operation.is_empty() {
        Value::Null
    } else {
        Value::String(operation.to_owned())
    };
    let val = json!({
        "view": view,
        "operation": named,
        "arguments": arguments,
        "offset": 0,
    });
    canonical_json_digest(&val).unwrap_or_default()
}

pub(crate) struct Located<'a> {
    pub(crate) pointer: String,
    pub(crate) value: &'a Value,
}

#[cfg(test)]
pub(crate) fn lookup<'a>(doc: &'a Value, path: &str) -> Vec<&'a Value> {
    locate(doc, path).into_iter().map(|l| l.value).collect()
}

pub(crate) fn locate<'a>(doc: &'a Value, path: &str) -> Vec<Located<'a>> {
    let mut current = vec![Located {
        pointer: String::new(),
        value: doc,
    }];
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    for raw_seg in trimmed.split('/') {
        let seg = raw_seg.replace("~1", "/").replace("~0", "~");
        let mut next = Vec::new();
        for loc in current {
            match loc.value {
                Value::Object(map) => {
                    if seg == "*" {
                        let mut keys: Vec<&String> = map.keys().collect();
                        keys.sort();
                        for k in keys {
                            let esc = k.replace('~', "~0").replace('/', "~1");
                            next.push(Located {
                                pointer: format!("{}/{esc}", loc.pointer),
                                value: &map[k],
                            });
                        }
                    } else if let Some(child) = map.get(&seg) {
                        let esc = seg.replace('~', "~0").replace('/', "~1");
                        next.push(Located {
                            pointer: format!("{}/{esc}", loc.pointer),
                            value: child,
                        });
                    }
                }
                Value::Array(items) => {
                    let filter = seg
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .and_then(|s| s.split_once('='));
                    let index = seg.parse::<usize>().ok();
                    for (i, item) in items.iter().enumerate() {
                        let matches_filter = filter.is_some_and(|(name, val)| {
                            item.as_object()
                                .and_then(|m| m.get(name))
                                .is_some_and(|fv| value_display(fv) == val)
                        });
                        if seg == "*" || matches_filter || index == Some(i) {
                            next.push(Located {
                                pointer: format!("{}/{i}", loc.pointer),
                                value: item,
                            });
                        }
                    }
                }
                _ => {}
            }
        }
        current = next;
    }
    current
}

pub(crate) fn value_display(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "<nil>".to_owned(),
        other => other.to_string(),
    }
}

pub(crate) fn own_record(capability: &str) -> bool {
    capability.starts_with("kernel.operation.") || capability.starts_with("kernel.agent.")
}
