//! C3 (data half) and C5: schema golden digest format, `additionalProperties: false`,
//! bless-mode guard, and three-way capability-name parity (`schemas.json` ↔ `declarations.json`
//! ↔ `core/names/src/generated.rs`).

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::Value;

use crate::GuardError;
use crate::intent_types::{self, EXEMPT_FILE};
use crate::model::{Finding, Severity};

/// Rules evaluated by the schema golden checker.
pub const RULES: &[&str] = &["C5"];

/// Environment variable used to bless `families/*/tests/schemas.json`.
pub const BLESS_ENV: &str = "SOMEWHERE_SCHEMA_BLESS";

/// Relative path to generated capability name constants.
pub const NAMES_FILE: &str = "core/names/src/generated.rs";

/// Explicit allowlist of non-`KERNEL_` capabilities registered directly by `daemon/swd` rather
/// than a `families/*` crate, so they do not live in `families/*/tests/schemas.json`.
pub const NON_FAMILY_CAPABILITIES: &[&str] = &[
    "artifacts.fetch.v1",
    "artifacts.serve.v1",
    "artifacts.status.v1",
    "bundle.sync.v1",
    "fleet.converge.v1",
    "gateway.start.v1",
    "gateway.status.v1",
    "gateway.stop.v1",
    "gitlab.mirror.refresh.v1",
    "host.contexts.observe.v1",
    "host.setup.apply.v1",
    "host.setup.check.v1",
    "host.upgrade.v1",
    "machine.base.history.v1",
    "machine.base.select.v1",
    "machine.base.status.v1",
    "machine.proxy.install.v1",
    "machine.proxy.poll.v1",
    "machine.proxy.status.v1",
    "machine.proxy.uninstall.v1",
    "mirror.serve.v1",
    "pipelines.observe.v1",
    "readiness.check.daemon.v1",
    "release.quarantine.v1",
    "tickets.resolve.v1",
    "tickets.snapshots.observe.v1",
    "updates.check.v1",
    "updates.client.register.v1",
    "updates.client.reload.v1",
    "updates.decision.snooze.v1",
    "updates.gc.v1",
];

/// Runs C3 (schema data half) and C5 against `root`.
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

    let exempt = intent_types::load_exempt(root)?;
    let generated_names = load_generated_names(root)?;

    let mut fam_dirs = Vec::new();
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
            fam_dirs.push(entry.path());
        }
    }
    fam_dirs.sort();

    let mut all_schema_caps = BTreeSet::new();
    for fam_dir in fam_dirs {
        let fam_name = fam_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("<family>");
        let path = fam_dir.join("tests/schemas.json");
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .display()
            .to_string()
            .replace('\\', "/");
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

        let mut schema_caps = BTreeSet::new();
        for (idx, row) in items.iter().enumerate() {
            let cap = row
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("<unnamed>");
            if cap != "<unnamed>" {
                schema_caps.insert(cap.to_owned());
            }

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

            // C3 data half: every input schema enforces additionalProperties: false unless exempted.
            if let Some(input_str) = row.get("input").and_then(Value::as_str)
                && !exempt.additional_properties.contains_key(cap)
            {
                let input_doc: Value = serde_json::from_str(input_str).map_err(|e| {
                    GuardError::JsonParse(format!("{rel}[{idx}]({cap}).input: {e}"))
                })?;
                if input_doc
                    .get("additionalProperties")
                    .and_then(Value::as_bool)
                    != Some(false)
                {
                    findings.push(Finding::new(
                        "C3",
                        "intent-deny-unknown-fields",
                        Severity::Error,
                        format!("{rel}[{idx}]({cap}).input"),
                        format!(
                            "input schema for `{cap}` must set \"additionalProperties\": false (or be exempted in {EXEMPT_FILE})"
                        ),
                    ));
                }
            }
        }

        // C5 three-way parity (1): schemas.json == declarations.json when declarations.json exists.
        let decl_path = fam_dir.join("tests/declarations.json");
        if decl_path.is_file() {
            let decl_rel = decl_path
                .strip_prefix(root)
                .unwrap_or(&decl_path)
                .display()
                .to_string()
                .replace('\\', "/");
            let decl_text =
                std::fs::read_to_string(&decl_path).map_err(|source| GuardError::Io {
                    path: decl_path.clone(),
                    source,
                })?;
            let decl_rows: Value = serde_json::from_str(&decl_text)
                .map_err(|e| GuardError::JsonParse(format!("{decl_rel}: {e}")))?;
            if let Some(arr) = decl_rows
                .as_array()
                .or_else(|| decl_rows.get("capabilities").and_then(Value::as_array))
            {
                let decl_caps: BTreeSet<String> = arr
                    .iter()
                    .filter_map(|r| r.get("name").and_then(Value::as_str).map(ToOwned::to_owned))
                    .collect();
                for only_schema in schema_caps.difference(&decl_caps) {
                    findings.push(Finding::new(
                        "C5",
                        "schema-digest-and-three-way-parity",
                        Severity::Error,
                        rel.clone(),
                        format!(
                            "family `{fam_name}`: capability `{only_schema}` is in schemas.json but missing from declarations.json"
                        ),
                    ));
                }
                for only_decl in decl_caps.difference(&schema_caps) {
                    findings.push(Finding::new(
                        "C5",
                        "schema-digest-and-three-way-parity",
                        Severity::Error,
                        decl_rel.clone(),
                        format!(
                            "family `{fam_name}`: capability `{only_decl}` is in declarations.json but missing from schemas.json"
                        ),
                    ));
                }
            }
        }

        // C5 three-way parity (2): every schemas.json capability exists in core/names/src/generated.rs.
        if let Some(ref names) = generated_names {
            for cap in &schema_caps {
                if !names.contains(cap) {
                    findings.push(Finding::new(
                        "C5",
                        "schema-digest-and-three-way-parity",
                        Severity::Error,
                        NAMES_FILE,
                        format!("capability `{cap}` from `{rel}` is missing from {NAMES_FILE}"),
                    ));
                }
            }
        }
        all_schema_caps.extend(schema_caps);
    }

    // C5 three-way parity (3): every non-kernel, non-daemon capability in core/names/src/generated.rs
    // must exist in families/*/tests/schemas.json (and declarations.json when present) unless
    // explicitly exempted in core/intent-types/exempt.toml `[schemas]`.
    if let Some(ref names) = generated_names {
        for cap in names {
            if all_schema_caps.contains(cap)
                || NON_FAMILY_CAPABILITIES.binary_search(&cap.as_str()).is_ok()
                || exempt.schemas.contains_key(cap)
            {
                continue;
            }
            findings.push(Finding::new(
                "C5",
                "schema-digest-and-three-way-parity",
                Severity::Error,
                NAMES_FILE,
                format!(
                    "capability `{cap}` in {NAMES_FILE} is missing from families/*/tests/schemas.json (or list it in {EXEMPT_FILE} [schemas])"
                ),
            ));
        }
    }

    Ok(findings)
}

/// Loads non-`KERNEL_` capability constants from `core/names/src/generated.rs` if present.
fn load_generated_names(root: &Path) -> Result<Option<BTreeSet<String>>, GuardError> {
    let path = root.join(NAMES_FILE);
    if !path.is_file() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&path).map_err(|source| GuardError::Io {
        path: path.clone(),
        source,
    })?;
    let mut caps = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("pub const ") else {
            continue;
        };
        let Some((ident, rhs)) = rest.split_once(':') else {
            continue;
        };
        let ident = ident.trim();
        if ident.starts_with("KERNEL_") {
            continue;
        }
        let Some((_, val_part)) = rhs.split_once('"') else {
            continue;
        };
        let Some((cap, _)) = val_part.split_once('"') else {
            continue;
        };
        caps.insert(cap.to_owned());
    }
    Ok(Some(caps))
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
