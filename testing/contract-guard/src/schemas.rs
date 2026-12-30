//! C5-baseline: schema golden digest format and bless-mode guard.

use std::path::Path;

use serde_json::Value;

use crate::GuardError;
use crate::model::{Finding, Severity};

/// Rules evaluated by the schema golden checker.
pub const RULES: &[&str] = &["C5"];

/// Environment variable used to bless `families/*/tests/schemas.json`.
pub const BLESS_ENV: &str = "SOMEWHERE_SCHEMA_BLESS";

/// Runs C5-baseline against `root`.
pub fn check(root: &Path) -> Result<Vec<Finding>, GuardError> {
    let mut findings = Vec::new();
    if std::env::var_os(BLESS_ENV).is_some() {
        findings.push(Finding::new(
            "C5",
            "guard-bless-active",
            Severity::Error,
            BLESS_ENV,
            format!("refusing to check while {BLESS_ENV} is set"),
        ));
    }

    let families_dir = root.join("families");
    if !families_dir.is_dir() {
        return Ok(findings);
    }

    let mut schema_files = Vec::new();
    let entries = std::fs::read_dir(&families_dir).map_err(|source| GuardError::Io {
        path: families_dir.clone(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| GuardError::Io {
            path: families_dir.clone(),
            source,
        })?;
        let candidate = entry.path().join("tests/schemas.json");
        if candidate.is_file() {
            schema_files.push(candidate);
        }
    }
    schema_files.sort();

    for path in schema_files {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .display()
            .to_string();
        let text = std::fs::read_to_string(&path).map_err(|source| GuardError::Io {
            path: path.clone(),
            source,
        })?;
        let rows: Value = serde_json::from_str(&text)
            .map_err(|e| GuardError::JsonParse(format!("{rel}: {e}")))?;
        let Some(items) = rows.as_array() else {
            findings.push(Finding::new(
                "C5",
                "schema-digest-format",
                Severity::Error,
                rel,
                "schemas.json must contain a JSON array",
            ));
            continue;
        };
        for (idx, row) in items.iter().enumerate() {
            let cap = row
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("<unnamed>");
            for field in ["input_digest", "output_digest"] {
                let loc = format!("{rel}[{idx}]({cap}).{field}");
                match row.get(field).and_then(Value::as_str) {
                    Some(digest) if is_sha256_digest(digest) => {}
                    Some(other) => findings.push(Finding::new(
                        "C5",
                        "schema-digest-format",
                        Severity::Error,
                        loc,
                        format!("invalid digest {other:?}: expected ^sha256:[0-9a-f]{{64}}$"),
                    )),
                    None => findings.push(Finding::new(
                        "C5",
                        "schema-digest-format",
                        Severity::Error,
                        loc,
                        format!("missing string field {field}"),
                    )),
                }
            }
        }
    }

    Ok(findings)
}

/// Returns true iff `text` matches `^sha256:[0-9a-f]{64}$`.
pub fn is_sha256_digest(text: &str) -> bool {
    let Some(hex) = text.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
