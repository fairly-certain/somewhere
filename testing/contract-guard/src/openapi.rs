//! OpenAPI structural breaking-change checker (O1–O13) under the locked two-tier pre-1.0 policy.
//!
//! This is a *structural* checker. It compares canonical JSON representations of OpenAPI 3.0
//! documents and cannot detect semantic changes where a field's meaning changes without altering
//! its structural type, name, or constraints.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use sw_digest::{Digest, Schema};

use crate::GuardError;
use crate::model::{BaselineEntry, Finding, Severity};
use crate::openapi_diff::{compare_paths, compare_schemas};

/// Rules evaluated by the OpenAPI checker.
pub const RULES: &[&str] = &[
    "O1", "O2", "O3", "O4", "O5a", "O5b", "O6", "O7", "O8", "O9", "O10", "O11", "O12", "O13",
];

const BREAKING_RULES: &[&str] = &["O1", "O2", "O3", "O4", "O5a", "O6", "O7", "O8", "O9"];
const OPENAPI_REL: &str = "contract/openapi.yaml";
const BASELINE_DIR_REL: &str = "contract/baseline";
const BASELINE_INDEX_REL: &str = "contract/baseline/index.json";

/// Parses an OpenAPI YAML document with YAML 1.2 strict booleans and returns its RFC 8785
/// canonical JSON string and typed digest.
pub fn canonicalize_openapi_yaml(yaml: &str) -> Result<(String, String), GuardError> {
    let options = serde_saphyr::options!(strict_booleans: true);
    let value: Value = serde_saphyr::from_str_with_options(yaml, options)
        .map_err(|e| GuardError::YamlParse(e.to_string()))?;
    let json = serde_json::to_string(&value).map_err(|e| GuardError::JsonParse(e.to_string()))?;
    let canonical =
        sw_digest::canonicalize(&json).map_err(|e| GuardError::Canonical(e.to_string()))?;
    let digest = sw_digest::digest::<Schema>(&canonical)
        .map_err(|e| GuardError::Canonical(e.to_string()))?;
    Ok((canonical, digest.to_string()))
}

#[derive(Clone, Copy)]
struct O13Mode {
    strict_tags: bool,
    strict_git: bool,
}

/// Evaluates rules O1–O13 against `root/contract/openapi.yaml` and `root/contract/baseline/`.
pub fn check(root: &Path, strict_tags: bool, strict_git: bool) -> Result<Vec<Finding>, GuardError> {
    let mode = O13Mode {
        strict_tags,
        strict_git,
    };
    let openapi_path = root.join(OPENAPI_REL);
    let current_yaml = std::fs::read_to_string(&openapi_path).map_err(|source| GuardError::Io {
        path: openapi_path.clone(),
        source,
    })?;
    let options = serde_saphyr::options!(strict_booleans: true);
    let current: Value = serde_saphyr::from_str_with_options(&current_yaml, options)
        .map_err(|e| GuardError::YamlParse(e.to_string()))?;
    let mut current_digest_cache: Option<String> = None;

    let mut findings = Vec::new();
    let (current_info_ver, current_enum_ver) = check_o12(&current, &mut findings);

    let index_path = root.join(BASELINE_INDEX_REL);
    if !index_path.is_file() {
        findings.push(Finding::new(
            "O13",
            "baseline-matches-tag",
            Severity::Error,
            BASELINE_INDEX_REL,
            "missing baseline index file",
        ));
        return Ok(findings);
    }
    let index_text = std::fs::read_to_string(&index_path).map_err(|source| GuardError::Io {
        path: index_path.clone(),
        source,
    })?;
    let entries: Vec<BaselineEntry> =
        serde_json::from_str(&index_text).map_err(|e| GuardError::JsonParse(e.to_string()))?;
    if entries.is_empty() {
        findings.push(Finding::new(
            "O13",
            "baseline-matches-tag",
            Severity::Error,
            BASELINE_INDEX_REL,
            "baseline index is empty",
        ));
        return Ok(findings);
    }

    let mut loaded_baselines: BTreeMap<String, Value> = BTreeMap::new();
    for entry in &entries {
        if let Some(val) = check_o13(
            root,
            entry,
            &current_yaml,
            &current,
            &mut current_digest_cache,
            mode,
            &mut findings,
        )? {
            loaded_baselines.insert(entry.file.clone(), val);
        }
    }

    let Some(baseline_entry) = entries.iter().max_by_key(|e| e.version) else {
        return Ok(findings);
    };
    let Some(baseline) = loaded_baselines.get(&baseline_entry.file) else {
        return Ok(findings);
    };

    compare_paths(baseline, &current, &mut findings);
    compare_schemas(baseline, &current, &mut findings);

    let has_breaking = findings
        .iter()
        .any(|f| f.severity == Severity::Error && BREAKING_RULES.contains(&f.rule.as_str()));

    check_o10_o11(
        has_breaking,
        baseline_entry.version,
        current_enum_ver,
        current_info_ver.as_deref(),
        &mut findings,
    );

    Ok(findings)
}

fn check_o12(current: &Value, findings: &mut Vec<Finding>) -> (Option<String>, Option<i64>) {
    let info_ver = current
        .pointer("/info/version")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let enum_ver = current
        .pointer("/components/schemas/ContractVersion/enum")
        .and_then(Value::as_array)
        .and_then(|arr| {
            if arr.len() == 1 {
                arr.first().and_then(Value::as_i64)
            } else {
                None
            }
        });

    match (info_ver.as_deref(), enum_ver) {
        (Some(info_s), Some(enum_n)) => match info_s.parse::<i64>() {
            Ok(info_n) if info_n == enum_n => {}
            Ok(info_n) => findings.push(Finding::new(
                "O12",
                "version-fields-agree",
                Severity::Error,
                OPENAPI_REL,
                format!(
                    "info.version ({info_n}) does not equal ContractVersion.enum[0] ({enum_n})"
                ),
            )),
            Err(_) => findings.push(Finding::new(
                "O12",
                "version-fields-agree",
                Severity::Error,
                OPENAPI_REL,
                format!("info.version ({info_s:?}) is not an integer"),
            )),
        },
        (None, _) => findings.push(Finding::new(
            "O12",
            "version-fields-agree",
            Severity::Error,
            OPENAPI_REL,
            "missing string info.version",
        )),
        (_, None) => findings.push(Finding::new(
            "O12",
            "version-fields-agree",
            Severity::Error,
            OPENAPI_REL,
            "components.schemas.ContractVersion.enum must contain a single integer",
        )),
    }

    (info_ver, enum_ver)
}

fn check_o10_o11(
    has_breaking: bool,
    baseline_version: i64,
    current_enum_ver: Option<i64>,
    current_info_ver: Option<&str>,
    findings: &mut Vec<Finding>,
) {
    let Some(curr_ver) = current_enum_ver else {
        return;
    };
    let expected = baseline_version + 1;
    if has_breaking {
        let info_matches = current_info_ver == Some(expected.to_string().as_str());
        if curr_ver == expected && info_matches {
            let prefix =
                format!("acknowledged by ContractVersion bump {baseline_version}->{expected}: ");
            for finding in findings.iter_mut() {
                if finding.severity == Severity::Error
                    && BREAKING_RULES.contains(&finding.rule.as_str())
                {
                    finding.severity = Severity::Note;
                    finding.message = format!("{prefix}{}", finding.message);
                }
            }
        } else {
            let breaking_count = findings
                .iter()
                .filter(|f| {
                    f.severity == Severity::Error && BREAKING_RULES.contains(&f.rule.as_str())
                })
                .count();
            findings.push(Finding::new(
                "O10",
                "version-bump-required",
                Severity::Error,
                OPENAPI_REL,
                format!(
                    "breaking change requires ContractVersion={expected} and info.version=\"{expected}\" (baseline {baseline_version}, current enum={curr_ver}, info.version={current_info_ver:?}, {breaking_count} breaking finding(s))"
                ),
            ));
        }
    } else if curr_ver != baseline_version {
        findings.push(Finding::new(
            "O11",
            "no-vacuous-bump",
            Severity::Error,
            OPENAPI_REL,
            format!(
                "ContractVersion bumped from {baseline_version} to {curr_ver} with no breaking change"
            ),
        ));
    }
}

fn check_o13(
    root: &Path,
    entry: &BaselineEntry,
    current_yaml: &str,
    current_value: &Value,
    current_digest_cache: &mut Option<String>,
    mode: O13Mode,
    findings: &mut Vec<Finding>,
) -> Result<Option<Value>, GuardError> {
    let rel_file = format!("{BASELINE_DIR_REL}/{}", entry.file);
    let baseline_path = root.join(BASELINE_DIR_REL).join(&entry.file);
    if !baseline_path.is_file() {
        findings.push(Finding::new(
            "O13",
            "baseline-matches-tag",
            Severity::Error,
            rel_file,
            "baseline file referenced in index.json does not exist",
        ));
        return Ok(None);
    }
    let baseline_text =
        std::fs::read_to_string(&baseline_path).map_err(|source| GuardError::Io {
            path: baseline_path.clone(),
            source,
        })?;
    let trimmed = baseline_text.trim_end_matches(['\r', '\n']);
    let parsed_baseline: Value =
        serde_json::from_str(trimmed).map_err(|e| GuardError::JsonParse(e.to_string()))?;
    let file_digest = match sw_digest::digest::<Schema>(trimmed) {
        Ok(d) => d.to_string(),
        Err(e) => {
            findings.push(Finding::new(
                "O13",
                "baseline-matches-tag",
                Severity::Error,
                rel_file,
                format!("baseline file is not valid canonical JSON: {e}"),
            ));
            return Ok(Some(parsed_baseline));
        }
    };
    if entry.digest.parse::<Digest<Schema>>().is_err() {
        findings.push(Finding::new(
            "O13",
            "baseline-matches-tag",
            Severity::Error,
            rel_file,
            format!("invalid baseline digest format: {:?}", entry.digest),
        ));
        return Ok(Some(parsed_baseline));
    }
    if file_digest != entry.digest {
        findings.push(Finding::new(
            "O13",
            "baseline-matches-tag",
            Severity::Error,
            rel_file,
            format!(
                "baseline file digest ({file_digest}) does not match index.json ({})",
                entry.digest
            ),
        ));
        return Ok(Some(parsed_baseline));
    }

    let tag_ref = format!("refs/tags/{}", entry.tag);
    let has_tag = !entry.tag.is_empty() && git_ref_exists(root, &tag_ref);
    let has_commit =
        !entry.commit.is_empty() && git_ref_exists(root, &format!("{}^{{commit}}", entry.commit));

    let git_target = if has_tag {
        Some(entry.tag.as_str())
    } else if has_commit {
        if mode.strict_tags {
            findings.push(Finding::new(
                "O13",
                "baseline-matches-tag",
                Severity::Error,
                &rel_file,
                format!("git tag {:?} not found (--strict-tags enabled)", entry.tag),
            ));
        }
        Some(entry.commit.as_str())
    } else {
        let severity = if mode.strict_tags || mode.strict_git {
            Severity::Error
        } else {
            Severity::Warn
        };
        findings.push(Finding::new(
            "O13",
            "baseline-matches-tag",
            severity,
            &rel_file,
            format!(
                "neither git tag {:?} nor commit {:?} is reachable; skipping tag integrity check",
                entry.tag, entry.commit
            ),
        ));
        None
    };

    if let Some(rev) = git_target {
        let spec = format!("{rev}:{OPENAPI_REL}");
        #[expect(
            clippy::disallowed_methods,
            reason = "runtime-free CLI guard invokes local read-only `git show` for O13 integrity verification"
        )]
        let output = Command::new("git")
            .current_dir(root)
            .args(["show", &spec])
            .output()
            .map_err(|source| GuardError::Io {
                path: root.join(".git"),
                source,
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            findings.push(Finding::new(
                "O13",
                "baseline-matches-tag",
                Severity::Error,
                &rel_file,
                format!("git show {spec} failed: {}", stderr.trim()),
            ));
            return Ok(Some(parsed_baseline));
        }
        let git_yaml = String::from_utf8(output.stdout).map_err(|e| {
            GuardError::YamlParse(format!("non-UTF-8 output from git show {spec}: {e}"))
        })?;
        let git_digest = if git_yaml == current_yaml {
            match current_digest_cache {
                Some(cached) => cached.clone(),
                None => {
                    let json = serde_json::to_string(current_value)
                        .map_err(|e| GuardError::JsonParse(e.to_string()))?;
                    let d = sw_digest::digest::<Schema>(&json)
                        .map_err(|e| GuardError::Canonical(e.to_string()))?
                        .to_string();
                    *current_digest_cache = Some(d.clone());
                    d
                }
            }
        } else {
            let (_git_canon, d) = canonicalize_openapi_yaml(&git_yaml)?;
            d
        };
        if git_digest != entry.digest {
            findings.push(Finding::new(
                "O13",
                "baseline-matches-tag",
                Severity::Error,
                &rel_file,
                format!(
                    "baseline digest ({}) does not match canonicalised {spec} ({git_digest})",
                    entry.digest
                ),
            ));
        }
    }

    Ok(Some(parsed_baseline))
}

fn git_ref_exists(root: &Path, rev: &str) -> bool {
    #[expect(
        clippy::disallowed_methods,
        reason = "runtime-free CLI guard invokes local read-only `git rev-parse` for O13 integrity verification"
    )]
    Command::new("git")
        .current_dir(root)
        .args(["rev-parse", "--verify", "--quiet", rev])
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}
