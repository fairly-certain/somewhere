//! What keeps a rendered page's text within bounds: only a page shaped as the renderer knows
//! it, every value on its own line, and the whole within 38 KiB.

use serde_json::Value;

/// Maximum inline plain-text bytes a rendered page answers (38 KiB), as the workspace verbs.
pub(super) const MAX_RENDERED_BYTES: usize = 38 << 10;

/// `value` with every string and member name kept to one line: a control character or a
/// Unicode line or paragraph separator is written as its escape, `\n` for a line feed. JSON
/// escapes these too, so the text says no less than the page it replaces.
pub(super) fn one_line(value: &Value) -> Value {
    fn breaks(c: char) -> bool {
        c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
    }
    fn text(s: &str) -> String {
        if !s.chars().any(breaks) {
            return s.to_owned();
        }
        let mut out = String::with_capacity(s.len() + 8);
        for c in s.chars() {
            if breaks(c) {
                out.extend(c.escape_default());
            } else {
                out.push(c);
            }
        }
        out
    }
    match value {
        Value::String(s) => Value::String(text(s)),
        Value::Array(items) => Value::Array(items.iter().map(one_line).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(name, member)| (text(name), one_line(member)))
                .collect(),
        ),
        Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
    }
}

/// Whether `page` is a page of `view` shaped as the renderer reads it: each row an object
/// with the members it leads with, and every member it reads by type of that type, absent or
/// null. A page of another shape, or of another View, is answered as its JSON, so a member
/// of a type the renderer does not expect is never left out.
pub(super) fn known_shape(view: &str, page: &Value) -> bool {
    fn optional(value: Option<&Value>, is: impl Fn(&Value) -> bool) -> bool {
        value.is_none_or(|v| v.is_null() || is(v))
    }
    fn all(value: &Value, is: impl Fn(&Value) -> bool) -> bool {
        value.as_array().is_some_and(|items| items.iter().all(is))
    }
    let strings = |row: &Value, names: &[&str]| {
        names
            .iter()
            .all(|n| row.get(*n).is_some_and(Value::is_string))
    };
    // Members read as a string where there is one.
    let texts =
        |of: &Value, names: &[&str]| names.iter().all(|n| optional(of.get(*n), Value::is_string));
    let row = |row: &Value| match view {
        "machines" | "endpoints" => {
            strings(row, &["key"])
                && ["current", "previous"]
                    .iter()
                    .all(|n| optional(row.get(*n), Value::is_object))
                && optional(row.get("reachable"), Value::is_boolean)
                && texts(
                    row,
                    &["freshness", "owner_freshness", "origin", "owner", "source"],
                )
        }
        "operations" => {
            strings(row, &["id", "state", "capability"])
                && optional(row.get("result"), |result| {
                    result.is_object()
                        && texts(result, &["summary"])
                        && optional(result.get("error"), |error| {
                            error.is_object() && texts(error, &["reason", "message"])
                        })
                })
        }
        "compute-brief" => {
            let objects = ["host", "policy"]
                .iter()
                .all(|n| optional(row.get(*n), Value::is_object));
            let lists = optional(row.get("alerts"), Value::is_array)
                && optional(row.get("next_actions"), |actions| {
                    all(actions, |a| {
                        !a.is_object() || texts(a, &["capability", "when"])
                    })
                });
            let pools = optional(row.get("active_pools"), |pools| {
                all(pools, |pool| {
                    pool.is_object() && optional(pool.get("profiles"), |p| all(p, Value::is_object))
                })
            });
            let payg = optional(row.get("payg_summary"), |payg| {
                payg.is_object()
                    && optional(payg.get("instances"), Value::is_array)
                    && optional(payg.get("note"), Value::is_string)
            });
            row.is_object() && objects && lists && pools && payg
        }
        _ => false,
    };
    // What the page says of itself: its arguments, each source's coverage, and what it left
    // out and how to read on.
    let count = |v: &Value| v.is_u64();
    let page_members = optional(page.get("arguments"), Value::is_object)
        && optional(page.get("coverage"), |coverage| {
            all(coverage, |c| c.is_object() && texts(c, &["source"]))
        })
        && optional(page.get("omissions"), |omissions| {
            omissions.is_object()
                && texts(omissions, &["continuation"])
                && optional(omissions.get("rows"), count)
                && optional(omissions.get("bytes"), count)
        });
    page_members
        && match page.get("rows") {
            // A page with no rows leaves `rows` out.
            None => matches!(
                view,
                "machines" | "endpoints" | "operations" | "compute-brief"
            ),
            Some(rows) => all(rows, row),
        }
}

/// `text` cut to whole lines within [`MAX_RENDERED_BYTES`], saying so and how to read less.
/// The rows begin at byte `rows_at`: a first row too long to fit is cut where the bound falls
/// rather than left out, so the page never answers its header alone.
pub(super) fn cap_bytes(mut text: String, rows_at: usize) -> String {
    const SUFFIX: &str =
        "\n[truncated to 38 KiB: read fewer rows with \"arguments\": {\"rows\": <n>}]";
    let trimmed = text.trim_end().len();
    text.truncate(trimmed);
    if text.len() <= MAX_RENDERED_BYTES {
        return text;
    }
    let mut end = MAX_RENDERED_BYTES.saturating_sub(SUFFIX.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    if let Some(line) = text.rfind('\n')
        && line >= rows_at
    {
        text.truncate(line);
    }
    text.push_str(SUFFIX);
    text
}
