//! The run's output: one line a part, the summary, and `report.json`, which names the
//! bundle's Generation it ran, the host, the time and this runner's version.

use std::fmt::Write as _;
use std::path::Path;

use serde_json::{Value, json};
use sha2::Digest as _;
use sw_conformance::{Outcome, Report};

/// What the report says of the run itself.
pub(crate) struct Run<'a> {
    pub(crate) bundle: &'a str,
    pub(crate) version: &'a str,
    pub(crate) generation: &'a str,
    pub(crate) executable_sha256: &'a str,
    pub(crate) started_at: jiff::Timestamp,
    pub(crate) seconds: f64,
    /// How many times the run started the kind's process again.
    pub(crate) restarts: u64,
}

/// The printed output and its counts.
pub(crate) struct Summary {
    pub(crate) text: String,
    pub(crate) failed: usize,
    pub(crate) skipped: usize,
}

fn write_canonical_json(value: &Value, out: &mut String) -> anyhow::Result<()> {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (idx, key) in keys.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key)?);
                out.push(':');
                write_canonical_json(&map[key], out)?;
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out)?;
            }
            out.push(']');
        }
        other => out.push_str(&serde_json::to_string(other)?),
    }
    Ok(())
}

fn canonical_report_sha256(document: &Value) -> anyhow::Result<String> {
    let mut canonical = String::new();
    write_canonical_json(document, &mut canonical)?;
    let hex: String = sha2::Sha256::digest(canonical.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(format!("sha256:{hex}"))
}

fn host() -> String {
    std::fs::read_to_string("/etc/hostname")
        .map(|h| h.trim().to_owned())
        .unwrap_or_else(|_| "unknown".into())
}

/// Writes \`report.json\` at \`path\` and answers the text to print.
pub(crate) fn write(path: &Path, run: &Run<'_>, report: &Report) -> anyhow::Result<Summary> {
    let mut text = String::new();
    let _ = writeln!(
        text,
        "bundle {} {}, generation {}, executable sha256:{}",
        run.bundle, run.version, run.generation, run.executable_sha256
    );
    let (mut passed, mut failed, mut skipped, mut undeclared) = (0, 0, 0, 0);
    let mut lines = Vec::new();
    for line in &report.lines {
        let mut parts = Vec::new();
        for (part, outcome) in &line.parts {
            let key = format!("{}/{part}", line.line);
            let note = report.notes.get(&key);
            let (word, detail) = match outcome {
                Outcome::Passed => {
                    passed += 1;
                    ("pass", None)
                }
                Outcome::Failed(why) => {
                    failed += 1;
                    ("fail", Some(why.clone()))
                }
                Outcome::Skipped(why) => {
                    skipped += 1;
                    ("skip", Some(why.clone()))
                }
                Outcome::NotDeclared(why) => {
                    undeclared += 1;
                    ("not declared", Some(why.clone()))
                }
            };
            let shown = match (word, &detail, note) {
                ("pass", _, Some(note)) => format!("pass ({note})"),
                ("pass", _, None) => "pass".into(),
                ("fail", Some(why), _) => format!("FAIL: {why}"),
                (word, Some(why), _) => format!("{word}: {why}"),
                (word, None, _) => word.into(),
            };
            let _ = writeln!(text, "{key}: {shown}");
            parts.push(json!({"part": part, "outcome": word, "detail": detail, "note": note}));
        }
        lines.push(json!({"line": line.line.as_str(), "parts": parts}));
    }
    let total = passed + failed + skipped + undeclared;
    let _ = writeln!(
        text,
        "{} lines, {total} parts: {passed} passed, {failed} failed, {skipped} skipped, {undeclared} not declared",
        report.lines.len()
    );
    let _ = writeln!(
        text,
        "{:.1} s, the process started {} times again",
        run.seconds, run.restarts
    );
    let mut document = json!({
        "bundle": run.bundle,
        "version": run.version,
        "generation": run.generation,
        "executable_sha256": run.executable_sha256,
        "host": host(),
        "started_at": run.started_at.to_string(),
        "seconds": run.seconds,
        "restarts": run.restarts,
        "sw_conform": env!("CARGO_PKG_VERSION"),
        "lines": lines,
        "counts": {"lines": report.lines.len(), "parts": total, "passed": passed, "failed": failed, "skipped": skipped, "not_declared": undeclared},
    });
    let report_sha256 = canonical_report_sha256(&document)?;
    if let Some(obj) = document.as_object_mut() {
        obj.insert("report_sha256".into(), Value::String(report_sha256));
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(files): the conformance report file"
    )]
    std::fs::write(path, serde_json::to_string_pretty(&document)? + "\n")?;
    let _ = writeln!(text, "report: {}", path.display());
    Ok(Summary {
        text,
        failed,
        skipped,
    })
}
