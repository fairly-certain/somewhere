//! Plain text for the `workspace.*` results a model reads: file contents verbatim, one search
//! match per line, one symbol per line, each step's output under its own header. JSON escapes
//! every newline and quote in a file's content, and a model pays for each one; this text says
//! the same in a fraction of the tokens. It reads the output as `serde_json::Value`, so a
//! member the workspace family adds later is skipped rather than refused, and an output whose
//! shape it does not know renders as compact JSON.

use std::fmt::Write as _;

use serde_json::{Map, Value};

/// Maximum inline plain-text bytes emitted for a `workspace.*` MCP tool result (38 KiB).
pub(super) const MAX_RENDERED_BYTES: usize = 38 << 10;

/// Keep the full `sha256:<64 hex>` digest so callers can pass it verbatim back into
/// `workspace.patch.v1`'s `expected_sha256` guard without triggering `stale_digest`.
fn digest(sha: &str) -> &str {
    sha
}

/// The workspace verbs this module renders.
const VERBS: [&str; 9] = [
    sw_names::WORKSPACE_READ_V1,
    sw_names::WORKSPACE_OUTLINE_V1,
    sw_names::WORKSPACE_SEARCH_V1,
    sw_names::WORKSPACE_LIST_V1,
    sw_names::WORKSPACE_CAPSULE_V1,
    sw_names::WORKSPACE_RUN_V1,
    sw_names::WORKSPACE_EVAL_V1,
    sw_names::WORKSPACE_PATCH_V1,
    sw_names::WORKSPACE_REVERT_V1,
];

/// Whether `capability` has a plain-text rendering.
pub(super) fn renders(capability: &str) -> bool {
    VERBS.contains(&capability)
}

/// Whether `capability` omits `structuredContent` (and its matching `outputSchema` in
/// `tools/list`) under `profile` so harnesses present the compact plain-text rendering directly
/// without paying JSON-escaping token overhead.
pub(super) fn omits_structured(profile: super::Profile, capability: &str) -> bool {
    profile == super::Profile::Coding && renders(capability)
}

/// `output` of `capability` as plain text, headed by `summary` when it is not empty, bounded to
/// [`MAX_RENDERED_BYTES`], or none for a capability this module does not render.
pub(super) fn render(capability: &str, summary: &str, output: &Value) -> Option<String> {
    let text = render_unbounded(capability, summary, output)?;
    Some(cap_bytes(text, MAX_RENDERED_BYTES))
}

/// `output` of `capability` as plain text without the inline cap, for head+tail previewing of
/// oversized spilled artifacts.
pub(super) fn render_unbounded(capability: &str, summary: &str, output: &Value) -> Option<String> {
    if !renders(capability) {
        return None;
    }
    let mut out = String::new();
    if !summary.is_empty() {
        out.push_str(summary.trim_end());
        out.push('\n');
    }
    let Some(map) = output.as_object() else {
        out.push_str(&output.to_string());
        return Some(finish(out));
    };
    match capability {
        sw_names::WORKSPACE_READ_V1 => read(&mut out, map),
        sw_names::WORKSPACE_OUTLINE_V1 => outline(&mut out, map),
        sw_names::WORKSPACE_SEARCH_V1 => search(&mut out, map),
        sw_names::WORKSPACE_LIST_V1 => list(&mut out, map),
        sw_names::WORKSPACE_CAPSULE_V1 => capsule(&mut out, map),
        sw_names::WORKSPACE_RUN_V1 => run(&mut out, map),
        sw_names::WORKSPACE_EVAL_V1 => eval(&mut out, map),
        sw_names::WORKSPACE_PATCH_V1 => patch(&mut out, map),
        sw_names::WORKSPACE_REVERT_V1 => revert(&mut out, map),
        _ => {}
    }
    Some(finish(out))
}

fn cap_bytes(mut text: String, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text;
    }
    const SUFFIX: &str = "\n[truncated to 38 KiB]";
    let keep = max_bytes.saturating_sub(SUFFIX.len());
    let mut end = keep.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    let trimmed = text.trim_end().len();
    text.truncate(trimmed);
    text.push_str(SUFFIX);
    text
}

fn finish(mut out: String) -> String {
    let end = out.trim_end().len();
    out.truncate(end);
    out
}

fn str_of<'a>(v: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn u64_of(v: &Map<String, Value>, key: &str) -> Option<u64> {
    v.get(key).and_then(Value::as_u64)
}

fn i64_of(v: &Map<String, Value>, key: &str) -> Option<i64> {
    v.get(key).and_then(Value::as_i64)
}

fn bool_of(v: &Map<String, Value>, key: &str) -> bool {
    v.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn array_of<'a>(v: &'a Map<String, Value>, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn objects<'a>(
    v: &'a Map<String, Value>,
    key: &str,
) -> impl Iterator<Item = &'a Map<String, Value>> {
    array_of(v, key).iter().filter_map(Value::as_object)
}

/// Text as a block of its own: ending in one newline, nothing when it is empty.
fn block(out: &mut String, text: &str) {
    if text.is_empty() {
        return;
    }
    out.push_str(text);
    if !text.ends_with('\n') {
        out.push('\n');
    }
}

/// A problem object, `{code, message}`, as `code: message`.
fn problem(v: &Value) -> String {
    match v {
        Value::Object(p) => match (str_of(p, "code"), str_of(p, "message")) {
            (Some(code), Some(message)) => format!("{code}: {message}"),
            (None, Some(message)) => message.to_owned(),
            _ => v.to_string(),
        },
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// One value on one line: a string as itself, an object of scalars as `name=value` pairs, and
/// anything else as compact JSON.
fn line_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Object(map) if map.values().all(|v| !v.is_object() && !v.is_array()) => map
            .iter()
            .map(|(k, v)| match v {
                Value::String(s) => format!("{k}={s}"),
                other => format!("{k}={other}"),
            })
            .collect::<Vec<_>>()
            .join(" "),
        other => other.to_string(),
    }
}

fn read(out: &mut String, map: &Map<String, Value>) {
    for item in objects(map, "items") {
        let path = str_of(item, "path").unwrap_or("?");
        if let Some(error) = item.get("error") {
            let _ = writeln!(out, "=== {path} (error {}) ===", problem(error));
            continue;
        }
        if item.get("exists").and_then(Value::as_bool) == Some(false) {
            let _ = writeln!(out, "=== {path} (missing) ===");
            continue;
        }
        let mut facts = Vec::new();
        if let Some(sha) = str_of(item, "sha256") {
            facts.push(digest(sha).to_owned());
        }
        match (
            u64_of(item, "start_line"),
            u64_of(item, "end_line"),
            u64_of(item, "total_lines"),
        ) {
            (Some(start), Some(end), Some(total)) => {
                facts.push(format!("lines {start}-{end}/{total}"))
            }
            (Some(start), Some(end), None) => facts.push(format!("lines {start}-{end}")),
            (_, _, Some(total)) => facts.push(format!("{total} lines")),
            _ => {}
        }
        let _ = writeln!(out, "=== {path} ({}) ===", facts.join(", "));
        block(out, str_of(item, "content").unwrap_or_default());
        if bool_of(item, "truncated") {
            match u64_of(item, "next_byte_offset") {
                Some(next) => {
                    let _ = writeln!(out, "[truncated; read on with byte_offset {next}]");
                }
                None => out.push_str("[truncated]\n"),
            }
        }
    }
}

fn outline(out: &mut String, map: &Map<String, Value>) {
    for file in objects(map, "files") {
        let path = str_of(file, "path").unwrap_or("?");
        let mut facts = Vec::new();
        if let Some(lines) = u64_of(file, "lines") {
            facts.push(format!("{lines}L"));
        }
        if let Some(sha) = str_of(file, "sha256") {
            facts.push(digest(sha).to_owned());
        }
        if facts.is_empty() {
            let _ = writeln!(out, "=== {path} ===");
        } else {
            let _ = writeln!(out, "=== {path} ({}) ===", facts.join(", "));
        }
        if let Some(error) = file.get("error") {
            let _ = writeln!(out, "error {}", problem(error));
        }
        let imports: Vec<String> = array_of(file, "imports").iter().map(line_of).collect();
        if !imports.is_empty() {
            let _ = writeln!(out, "imports: {}", imports.join(", "));
        }
        for symbol in objects(file, "symbols") {
            let line = u64_of(symbol, "line").unwrap_or(0);
            let end = u64_of(symbol, "end_line").unwrap_or(line);
            let export = if bool_of(symbol, "exported") {
                "export "
            } else {
                ""
            };
            let kind = str_of(symbol, "kind").unwrap_or("symbol");
            let name = str_of(symbol, "name").unwrap_or("?");
            let _ = write!(out, "L{line}-{end} {export}{kind} {name}");
            match str_of(symbol, "signature").map(str::trim) {
                Some(sig) if !sig.is_empty() && sig != name => {
                    let _ = writeln!(out, " — {sig}");
                }
                _ => out.push('\n'),
            }
        }
    }
    if bool_of(map, "truncated") {
        let count = u64_of(map, "file_count").map_or(String::new(), |n| format!(" at {n} files"));
        let _ = writeln!(out, "[truncated{count}; narrow paths or raise max_files]");
    }
}

fn search(out: &mut String, map: &Map<String, Value>) {
    for m in objects(map, "matches") {
        let path = str_of(m, "path").unwrap_or("?");
        let line = u64_of(m, "line").unwrap_or(0);
        let before = array_of(m, "context_before");
        for (i, text) in before.iter().enumerate() {
            let at = line.saturating_sub((before.len() - i) as u64);
            let _ = writeln!(out, "{path}-{at}- {}", line_of(text));
        }
        let _ = writeln!(
            out,
            "{path}:{line}: {}",
            str_of(m, "text").unwrap_or_default()
        );
        for (i, text) in array_of(m, "context_after").iter().enumerate() {
            let _ = writeln!(out, "{path}-{}- {}", line + 1 + i as u64, line_of(text));
        }
    }
    let count = u64_of(map, "match_count").unwrap_or(array_of(map, "matches").len() as u64);
    let mut note = format!("{count} matches");
    if let Some(files) = u64_of(map, "files_searched") {
        let _ = write!(note, " in {files} files searched");
    }
    if bool_of(map, "truncated") {
        note.push_str("; truncated, narrow the pattern or path");
    }
    let _ = writeln!(out, "[{note}]");
    if let Some(error) = map.get("error") {
        let _ = writeln!(out, "error {}", problem(error));
    }
}

fn list(out: &mut String, map: &Map<String, Value>) {
    if let Some(path) = str_of(map, "path") {
        let _ = writeln!(out, "=== {} ===", if path.is_empty() { "." } else { path });
    }
    for entry in objects(map, "entries") {
        let path = str_of(entry, "path").unwrap_or("?");
        if let Some(error) = entry.get("error") {
            let _ = writeln!(out, "{path} (error {})", problem(error));
            continue;
        }
        match str_of(entry, "kind") {
            Some("directory") => {
                let _ = writeln!(out, "{path}/");
            }
            Some("file") | None => match u64_of(entry, "size") {
                Some(size) => {
                    let _ = writeln!(out, "{path} ({size} B)");
                }
                None => {
                    let _ = writeln!(out, "{path}");
                }
            },
            Some(kind) => {
                let _ = writeln!(out, "{path} ({kind})");
            }
        }
    }
    let skipped: Vec<String> = array_of(map, "skipped").iter().map(line_of).collect();
    if !skipped.is_empty() {
        let _ = writeln!(out, "[skipped: {}]", skipped.join(", "));
    }
    if bool_of(map, "truncated") {
        out.push_str("[truncated; list a narrower path]\n");
    }
    if let Some(error) = map.get("error") {
        let _ = writeln!(out, "error {}", problem(error));
    }
}

/// The members a capsule carries, in the order a model wants them; the rest follow.
const CAPSULE_ORDER: [&str; 9] = [
    "package_name",
    "ecosystems",
    "recommended_commands",
    "commands",
    "scripts",
    "hints",
    "top_entries",
    "entries",
    "files",
];

fn capsule(out: &mut String, map: &Map<String, Value>) {
    let rest = map
        .keys()
        .filter(|k| !CAPSULE_ORDER.contains(&k.as_str()))
        .map(String::as_str);
    for key in CAPSULE_ORDER.into_iter().chain(rest) {
        if matches!(key, "machine" | "root") {
            continue;
        }
        let Some(value) = map.get(key) else { continue };
        match value {
            Value::Null => {}
            Value::Array(items) if items.is_empty() => {}
            Value::Array(items) if items.iter().all(Value::is_string) => {
                let items: Vec<String> = items.iter().map(line_of).collect();
                let _ = writeln!(out, "{key}: {}", items.join(", "));
            }
            Value::Array(items) => {
                let _ = writeln!(out, "{key}:");
                for item in items {
                    let _ = writeln!(out, "  {}", line_of(item));
                }
            }
            Value::Object(members) if members.is_empty() => {}
            Value::Object(members) => {
                let _ = writeln!(out, "{key}:");
                for (name, v) in members {
                    let _ = writeln!(out, "  {name}: {}", line_of(v));
                }
            }
            other => {
                let _ = writeln!(out, "{key}: {}", line_of(other));
            }
        }
    }
}

/// Each step as its own block: its argv, exit and time, then stdout and stderr verbatim.
fn steps(out: &mut String, label: &str, steps: &[Value]) {
    for (i, step) in steps.iter().filter_map(Value::as_object).enumerate() {
        let argv: Vec<String> = array_of(step, "argv").iter().map(line_of).collect();
        let mut facts = vec![format!("exit {}", i64_of(step, "exit_code").unwrap_or(-1))];
        if let Some(ms) = u64_of(step, "duration_ms") {
            facts.push(format!("{ms} ms"));
        }
        if bool_of(step, "timed_out") {
            facts.push("timed out".to_owned());
        }
        let _ = write!(out, "=== {label} {} ({}) ===", i + 1, facts.join(", "));
        if argv.is_empty() {
            out.push('\n');
        } else {
            let _ = writeln!(out, " $ {}", argv.join(" "));
        }
        if let Some(error) = step.get("error").filter(|e| !e.is_null()) {
            let _ = writeln!(out, "error {}", problem(error));
        }
        block(out, str_of(step, "stdout").unwrap_or_default());
        if bool_of(step, "stdout_truncated") {
            out.push_str("[stdout truncated]\n");
        }
        let stderr = str_of(step, "stderr").unwrap_or_default();
        if !stderr.is_empty() {
            out.push_str("--- stderr ---\n");
            block(out, stderr);
        }
        if bool_of(step, "stderr_truncated") {
            out.push_str("[stderr truncated]\n");
        }
    }
}

fn run(out: &mut String, map: &Map<String, Value>) {
    let ok = bool_of(map, "ok");
    let mut head = if ok {
        "ok".to_owned()
    } else {
        format!("failed, exit {}", i64_of(map, "exit_code").unwrap_or(-1))
    };
    if let Some(ms) = u64_of(map, "duration_ms") {
        let _ = write!(head, ", {ms} ms");
    }
    let _ = writeln!(out, "[{head}]");
    steps(out, "step", array_of(map, "steps"));
}

/// Touched files with the digest each has now, `(deleted)` for one that no longer exists.
fn touched(out: &mut String, map: &Map<String, Value>) {
    let digests: Vec<&Map<String, Value>> = objects(map, "after_digests").collect();
    let touched = array_of(map, "touched");
    if touched.is_empty() && digests.is_empty() {
        return;
    }
    out.push_str("touched:\n");
    let mut seen = Vec::new();
    for d in &digests {
        let path = str_of(d, "path").unwrap_or("?");
        seen.push(path);
        if d.get("exists").and_then(Value::as_bool) == Some(false) {
            let _ = writeln!(out, "  {path} (deleted)");
        } else {
            let sha = str_of(d, "sha256").map(digest).unwrap_or("?");
            let _ = writeln!(out, "  {path} {sha}");
        }
    }
    for path in touched.iter().filter_map(Value::as_str) {
        if !seen.contains(&path) {
            let _ = writeln!(out, "  {path}");
        }
    }
}

fn eval(out: &mut String, map: &Map<String, Value>) {
    let mut head = if bool_of(map, "ok") {
        "ok".to_owned()
    } else {
        "failed".to_owned()
    };
    if let Some(ms) = u64_of(map, "duration_ms") {
        let _ = write!(head, ", {ms} ms");
    }
    if bool_of(map, "rolled_back") {
        head.push_str(", writes rolled back");
    }
    let _ = writeln!(out, "[{head}]");
    if let Some(error) = map.get("error").filter(|e| !e.is_null()) {
        let _ = writeln!(out, "error {}", problem(error));
    }
    let stdout = str_of(map, "stdout").unwrap_or_default();
    if !stdout.is_empty() {
        out.push_str("--- stdout ---\n");
        block(out, stdout);
    }
    let stderr = str_of(map, "stderr").unwrap_or_default();
    if !stderr.is_empty() {
        out.push_str("--- stderr ---\n");
        block(out, stderr);
    }
    match map.get("result") {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) => {
            out.push_str("--- result ---\n");
            block(out, s);
        }
        Some(result) => {
            out.push_str("--- result ---\n");
            let pretty =
                serde_json::to_string_pretty(result).unwrap_or_else(|_| result.to_string());
            block(out, &pretty);
        }
    }
    touched(out, map);
}

/// A patch problem: its code and message, where it struck, and the lines near a missed target.
fn patch_problem(out: &mut String, label: &str, p: &Value) {
    let _ = write!(out, "{label} {}", problem(p));
    if let Some(p) = p.as_object() {
        let mut at = Vec::new();
        if let Some(i) = u64_of(p, "edit_index") {
            at.push(format!("edit {i}"));
        }
        if let Some(path) = str_of(p, "path") {
            at.push(path.to_owned());
        }
        if let Some(n) = u64_of(p, "count") {
            at.push(format!("{n} matches"));
        }
        let lines: Vec<String> = array_of(p, "lines").iter().map(line_of).collect();
        if !lines.is_empty() {
            at.push(format!("lines {}", lines.join(",")));
        }
        if !at.is_empty() {
            let _ = write!(out, " ({})", at.join(", "));
        }
        out.push('\n');
        for c in objects(p, "context") {
            let _ = writeln!(
                out,
                "  L{}: {}",
                u64_of(c, "line").unwrap_or(0),
                str_of(c, "text").unwrap_or_default()
            );
        }
    } else {
        out.push('\n');
    }
}

fn patch(out: &mut String, map: &Map<String, Value>) {
    let mut head = vec![if bool_of(map, "applied") {
        "applied".to_owned()
    } else {
        "not applied".to_owned()
    }];
    if let Some(step) = str_of(map, "step") {
        head.push(format!("step {step}"));
    }
    if let Some(generation) = u64_of(map, "generation") {
        head.push(format!("generation {generation}"));
    }
    if let Some(operation) = str_of(map, "operation") {
        head.push(format!("revert with operation {operation}"));
    }
    if bool_of(map, "reverted") {
        head.push("reverted after verify failed".to_owned());
    }
    let _ = writeln!(out, "[{}]", head.join(", "));
    touched(out, map);
    if let Some(error) = map.get("error").filter(|e| !e.is_null()) {
        patch_problem(out, "error", error);
    }
    for failed in array_of(map, "failed_edits") {
        patch_problem(out, "failed edit", failed);
    }
    if let Some(verify) = map.get("verify").and_then(Value::as_object) {
        let mut head = if bool_of(verify, "ok") {
            "verify ok".to_owned()
        } else {
            format!(
                "verify failed, exit {}",
                i64_of(verify, "exit_code").unwrap_or(-1)
            )
        };
        if let Some(ms) = u64_of(verify, "duration_ms") {
            let _ = write!(head, ", {ms} ms");
        }
        let _ = writeln!(out, "[{head}]");
        steps(out, "verify", array_of(verify, "steps"));
    }
}

fn revert(out: &mut String, map: &Map<String, Value>) {
    let mut head = Vec::new();
    if let Some(op) = str_of(map, "reverted") {
        head.push(format!("reverted {op}"));
    } else if i64_of(map, "exit_code").is_some_and(|c| c != 0) {
        head.push("partial revert".to_owned());
    } else if map.contains_key("generation")
        || map.contains_key("touched")
        || map.contains_key("workspace")
    {
        head.push("reverted".to_owned());
    }
    if let Some(step) = str_of(map, "step") {
        head.push(format!("step {step}"));
    }
    if let Some(generation) = u64_of(map, "generation") {
        head.push(format!("generation {generation}"));
    }
    if let Some(ws) = str_of(map, "workspace") {
        head.push(ws.to_owned());
    }
    if !head.is_empty() {
        let _ = writeln!(out, "[{}]", head.join(", "));
    }
    touched(out, map);
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const SHA: &str = "sha256:0123456789abcdef0123456789abcdef";

    #[test]
    fn a_read_is_its_content_verbatim_under_a_header() {
        let output = json!({"machine": "m", "root": "app", "total_bytes": 20, "items": [
            {"path": "src/a.ts", "exists": true, "sha256": SHA, "start_line": 1, "end_line": 2,
             "total_lines": 9, "truncated": true, "next_byte_offset": 20,
             "content": "const a = \"x\";\n\tlet b;\n"},
            {"path": "gone.ts", "exists": false, "truncated": false, "content": ""},
        ]});
        let text = render("workspace.read.v1", "Read 1 of 2 files.", &output).expect("text");
        assert_eq!(
            text,
            format!(
                "Read 1 of 2 files.\n=== src/a.ts ({SHA}, lines 1-2/9) ===\nconst a = \"x\";\n\tlet b;\n[truncated; read on with byte_offset 20]\n=== gone.ts (missing) ==="
            )
        );
        // No JSON escapes: the content's quotes and tabs are themselves.
        assert!(!text.contains("\\\"") && !text.contains("\\t") && !text.contains("\\n"));
        assert!(text.len() < output.to_string().len());
    }

    #[test]
    fn an_outline_is_one_symbol_per_line() {
        let output = json!({"machine": "m", "root": "app", "file_count": 1, "truncated": false,
        "files": [{"path": "src/a.ts", "lines": 40, "sha256": SHA, "imports": ["react"],
            "symbols": [
                {"kind": "function", "name": "go", "line": 3, "end_line": 9, "exported": true, "signature": "function go(a: number): void"},
                {"kind": "const", "name": "x", "line": 11, "end_line": 11, "exported": false, "signature": "x"},
            ]}]});
        let text = render("workspace.outline.v1", "", &output).expect("text");
        assert_eq!(
            text,
            format!(
                "=== src/a.ts (40L, {SHA}) ===\nimports: react\nL3-9 export function go — function go(a: number): void\nL11-11 const x"
            )
        );
    }

    #[test]
    fn a_search_is_one_match_per_line_with_its_count() {
        let output = json!({"machine": "m", "root": "app", "match_count": 2, "truncated": true,
        "files_searched": 7, "engine": "rg", "matches": [
            {"path": "a.ts", "line": 4, "column": 1, "text": "let x = 1;", "context_before": ["// x"]},
            {"path": "b.ts", "line": 9, "column": 3, "text": "  x++;"},
        ]});
        let text = render("workspace.search.v1", "", &output).expect("text");
        assert_eq!(
            text,
            "a.ts-3- // x\na.ts:4: let x = 1;\nb.ts:9:   x++;\n[2 matches in 7 files searched; truncated, narrow the pattern or path]"
        );
    }

    #[test]
    fn a_list_names_directories_and_sizes() {
        let output = json!({"machine": "m", "root": "app", "path": "src", "truncated": false,
        "skipped": ["node_modules"], "entries": [
            {"path": "src/lib", "exists": true, "kind": "directory"},
            {"path": "src/a.ts", "exists": true, "kind": "file", "size": 120},
        ]});
        let text = render("workspace.list.v1", "", &output).expect("text");
        assert_eq!(
            text,
            "=== src ===\nsrc/lib/\nsrc/a.ts (120 B)\n[skipped: node_modules]"
        );
    }

    #[test]
    fn a_run_is_each_steps_output_under_its_header() {
        let output = json!({"machine": "m", "root": "app", "ok": false, "exit_code": 2,
        "duration_ms": 30, "steps": [
            {"argv": ["npm", "test"], "exit_code": 2, "timed_out": false, "duration_ms": 30,
             "stdout": "1 failed\n", "stderr": "Error: \"boom\"", "stdout_truncated": false,
             "stderr_truncated": false, "error": null},
        ]});
        let text = render("workspace.run.v1", "", &output).expect("text");
        assert_eq!(
            text,
            "[failed, exit 2, 30 ms]\n=== step 1 (exit 2, 30 ms) === $ npm test\n1 failed\n--- stderr ---\nError: \"boom\""
        );
    }

    #[test]
    fn an_eval_is_its_stdout_result_and_digests() {
        let output = json!({"machine": "m", "root": "app", "ok": true, "stdout": "hi\n",
            "stderr": "", "result": {"n": 1}, "touched": ["a.ts"],
            "after_digests": [{"path": "a.ts", "exists": true, "sha256": SHA}],
            "rolled_back": false, "duration_ms": 12});
        let text = render("workspace.eval.v1", "", &output).expect("text");
        assert_eq!(
            text,
            format!(
                "[ok, 12 ms]\n--- stdout ---\nhi\n--- result ---\n{{\n  \"n\": 1\n}}\ntouched:\n  a.ts {SHA}"
            )
        );
        let failed = json!({"ok": false, "stdout": "", "stderr": "", "touched": [],
            "after_digests": [], "rolled_back": true, "error": "TypeError: x", "duration_ms": 3});
        let text = render("workspace.eval.v1", "", &failed).expect("text");
        assert_eq!(
            text,
            "[failed, 3 ms, writes rolled back]\nerror TypeError: x"
        );
    }

    #[test]
    fn a_patch_is_its_digests_verify_steps_and_failures() {
        let output = json!({"machine": "m", "root": "app", "workspace": "w", "generation": 2,
            "step": "s1", "operation": "op_1", "applied": true, "touched": ["a.ts", "b.ts"],
            "after_digests": [{"path": "a.ts", "exists": true, "sha256": SHA},
                              {"path": "b.ts", "exists": false, "sha256": null}],
            "failed_edits": [{"code": "target_not_found", "message": "no match", "edit_index": 2,
                "path": "c.ts", "context": [{"line": 5, "text": "let y;"}]}],
            "verify": {"ok": true, "exit_code": 0, "duration_ms": 8, "steps": [
                {"argv": ["eslint", "a.ts"], "exit_code": 0, "timed_out": false, "duration_ms": 8,
                 "stdout": "", "stderr": "", "stdout_truncated": false, "stderr_truncated": false}]}});
        let text = render("workspace.patch.v1", "", &output).expect("text");
        assert_eq!(
            text,
            format!(
                "[applied, step s1, generation 2, revert with operation op_1]\ntouched:\n  a.ts {SHA}\n  b.ts (deleted)\nfailed edit target_not_found: no match (edit 2, c.ts)\n  L5: let y;\n[verify ok, 8 ms]\n=== verify 1 (exit 0, 8 ms) === $ eslint a.ts"
            )
        );
    }

    #[test]
    fn a_capsule_leads_with_ecosystems_and_commands() {
        let output = json!({"machine": "m", "root": "app", "package_name": "web",
            "hints": ["Use pnpm."], "ecosystems": ["node", "rust"],
            "recommended_commands": [{"purpose": "test", "command": "pnpm test"}],
            "scripts": {"build": "vite build"},
            "top_entries": [{"path": "src/", "kind": "directory"}]});
        let text = render("workspace.capsule.v1", "Capsule of app.", &output).expect("text");
        assert_eq!(
            text,
            "Capsule of app.\npackage_name: web\necosystems: node, rust\nrecommended_commands:\n  command=pnpm test purpose=test\nscripts:\n  build: vite build\nhints: Use pnpm.\ntop_entries:\n  kind=directory path=src/"
        );
    }

    #[test]
    fn every_rendered_sha256_keeps_its_full_64_hex_digest() {
        let full = "sha256:5e41a285d09c493bd7d0065243dce370d727874c413821dd13203f3ebada64e3";
        assert_eq!(full.len(), 71);
        for (cap, output) in [
            (
                sw_names::WORKSPACE_READ_V1,
                json!({"items": [{"path": "a.ts", "exists": true, "sha256": full, "content": "x\n"}]}),
            ),
            (
                sw_names::WORKSPACE_OUTLINE_V1,
                json!({"files": [{"path": "a.ts", "lines": 1, "sha256": full, "symbols": []}]}),
            ),
            (
                sw_names::WORKSPACE_EVAL_V1,
                json!({"ok": true, "touched": ["a.ts"], "after_digests": [{"path": "a.ts", "exists": true, "sha256": full}]}),
            ),
            (
                sw_names::WORKSPACE_PATCH_V1,
                json!({"applied": true, "touched": ["a.ts"], "after_digests": [{"path": "a.ts", "exists": true, "sha256": full}]}),
            ),
        ] {
            let text = render(cap, "", &output).expect("text");
            assert!(
                text.contains(full),
                "{cap} truncated sha256 digest (breaks expected_sha256 on workspace.patch.v1): {text}"
            );
        }
    }

    #[test]
    fn a_revert_renders_its_operation_generation_and_touched_paths() {
        let output = json!({
            "workspace": "ws:m#app",
            "generation": 4,
            "step": "revert:op_1",
            "touched": ["src/a.ts", "src/b.ts"],
            "exit_code": 0,
            "reverted": "op_1",
        });
        let text = render(sw_names::WORKSPACE_REVERT_V1, "", &output).expect("text");
        assert_eq!(
            text,
            "[reverted op_1, step revert:op_1, generation 4, ws:m#app]\ntouched:\n  src/a.ts\n  src/b.ts"
        );

        let partial = json!({
            "workspace": "ws:m#app",
            "generation": 5,
            "step": "revert:op_2",
            "touched": ["src/a.ts"],
            "exit_code": 1,
        });
        let text = render(sw_names::WORKSPACE_REVERT_V1, "", &partial).expect("text");
        assert_eq!(
            text,
            "[partial revert, step revert:op_2, generation 5, ws:m#app]\ntouched:\n  src/a.ts"
        );
    }

    #[test]
    fn rendered_workspace_text_is_bounded_to_38_kib() {
        let huge = "a".repeat(60 << 10);
        let output = json!({
            "items": [{"path": "big.txt", "exists": true, "sha256": SHA, "content": huge}]
        });
        let text = render(sw_names::WORKSPACE_READ_V1, "", &output).expect("text");
        assert!(text.len() <= MAX_RENDERED_BYTES, "len {}", text.len());
        assert!(text.ends_with("[truncated to 38 KiB]"));
    }

    #[test]
    fn only_the_workspace_verbs_render_and_an_odd_output_is_json() {
        assert_eq!(render("machine.start.v1", "x", &json!({})), None);
        assert_eq!(
            render("workspace.revert.v1", "Reverted.", &json!({})).as_deref(),
            Some("Reverted.")
        );
        assert_eq!(
            render("workspace.read.v1", "Read.", &json!([1])).as_deref(),
            Some("Read.\n[1]")
        );
        // An output without the members a verb names is its summary alone, as the fast
        // path's placeholder answers are.
        assert_eq!(
            render(
                "workspace.read.v1",
                "Read 1 of 1 files.",
                &json!({"arguments": {}})
            )
            .as_deref(),
            Some("Read 1 of 1 files.")
        );
    }
}
