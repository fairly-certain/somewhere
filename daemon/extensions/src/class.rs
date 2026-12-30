//! The operator's raise of a provider bundle's class (provider-kinds-k4.md, decision 6):
//! `module.class.v1`, a person's Decision for one bundle Generation. A bundle kind is
//! evidence-only until a person raises it: the kernel reads an authoritative class's unknown
//! answer as a broken promise and waits (sw_kernel::class), so the raise is the strongest
//! thing a bundle can be given.
//!
//! An authoritative raise needs a passing `sw provider conform` report of that Generation,
//! recorded in `install.json` as `conformance` and kept beside it as `conformance.json`:
//! nothing failed or skipped, and its executable the installed one. Its chain begins
//! [`CHAIN_HEAD`], then the supervisors the person names. The effect writes `class.json`
//! beside `install.json`: the class, the chain, the Generation, the report and the Operation.
//! It acts at the daemon's next start: the provider factory reads `class.json` and uses it only
//! when its Generation is the bundle's, so a new build is evidence-only again. A lower raise to
//! `evidence_only` takes the same path and needs no report.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::Digest as _;
use sw_kernel::{
    Chain, Code, EffectCall, EffectError, EffectFuture, Execute, ProviderClass, Reason, Receipt,
};

use crate::installed::Installed;

/// The capability. It is not under `kernel.module.*`, which the default policy denies to
/// people: the raise is a person's.
pub const CAPABILITY: &str = "module.class.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): the extension host's own capability, which it defines and registers; no registry row gives it

/// The record beside `install.json`.
pub const CLASS: &str = "class.json";

/// The report `sw provider install` keeps beside `install.json`.
pub const CONFORMANCE: &str = "conformance.json";

/// The first link of every bundle kind's chain.
pub const CHAIN_HEAD: &str = "forged extension host";

/// The reasons a raise is refused with.
pub const GENERATION: Reason = Reason::new("SW_MODULE_CLASS_GENERATION");
pub const REPORT: Reason = Reason::new("SW_MODULE_CLASS_REPORT");
pub const CHAIN: Reason = Reason::new("SW_MODULE_CLASS_CHAIN");
pub const UNKNOWN: Reason = Reason::new("SW_MODULE_UNKNOWN");
pub const WRITE: Reason = Reason::new("SW_MODULE_CLASS_WRITE");

/// `class.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recorded {
    /// `authoritative` or `evidence_only`.
    pub class: String,
    pub generation: String,
    pub chain: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<String>,
    /// The Operation whose Decision raised it.
    pub operation: String,
}

/// Writable directory outside the immutable generation payload dir holding per-generation
/// `class.json` approval records (`<bundle_root>/.classes/`).
pub const CLASSES_DIR: &str = ".classes";

fn bundle_root_of(dir: &Path) -> &Path {
    if dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(crate::installed::is_digest_dir_name)
        && let Some(parent) = dir.parent()
    {
        if parent.file_name().and_then(|n| n.to_str()) == Some("generations")
            && let Some(grand) = parent.parent()
        {
            return grand;
        }
        return parent;
    }
    dir
}

fn sidecar_path(dir: &Path, generation: &str) -> Option<std::path::PathBuf> {
    let hex = generation.strip_prefix("sha256:").unwrap_or(generation);
    crate::installed::valid_sha256(hex).then(|| {
        bundle_root_of(dir)
            .join(CLASSES_DIR)
            .join(format!("{hex}.json"))
    })
}

fn latest_sidecar_path(dir: &Path) -> std::path::PathBuf {
    bundle_root_of(dir).join(CLASSES_DIR).join("latest.json")
}

/// The class `class.json` gives the Generation `generation`, and why: evidence only with no
/// record, with another Generation's, or with one that does not read.
///
/// Checks the writable sidecar `<bundle_root>/.classes/<sha256>.json` outside the immutable
/// payload directory first, falling back to legacy in-dir `class.json` and `.classes/latest.json`.
pub fn class_of(dir: &Path, generation: &str) -> (ProviderClass, String) {
    let hex = generation.strip_prefix("sha256:").unwrap_or(generation);
    let sidecar = sidecar_path(dir, generation).and_then(|p| std::fs::read_to_string(p).ok());
    let direct = std::fs::read_to_string(dir.join(CLASS)).ok();
    let nested = crate::installed::valid_sha256(hex)
        .then(|| std::fs::read_to_string(dir.join(hex).join(CLASS)).ok())
        .flatten();
    let latest = std::fs::read_to_string(latest_sidecar_path(dir)).ok();
    let text = match (sidecar, direct, nested, latest) {
        (Some(s), _, _, _) => s,
        (None, Some(d), Some(n), _) => {
            let direct_matches =
                serde_json::from_str::<Recorded>(&d).is_ok_and(|r| r.generation == generation);
            if direct_matches { d } else { n }
        }
        (None, Some(d), None, _) => d,
        (None, None, Some(n), _) => n,
        (None, None, None, Some(l)) => l,
        (None, None, None, None) => {
            return (
                ProviderClass::EvidenceOnly,
                "evidence only: no person has raised it".into(),
            );
        }
    };
    let recorded: Recorded = match serde_json::from_str(&text) {
        Ok(recorded) => recorded,
        Err(e) => {
            return (
                ProviderClass::EvidenceOnly,
                format!("evidence only: {CLASS} does not read: {e}"),
            );
        }
    };
    if recorded.generation != generation {
        return (
            ProviderClass::EvidenceOnly,
            format!(
                "evidence only: {} raised Generation {}, and this is {generation}",
                recorded.operation, recorded.generation
            ),
        );
    }
    if recorded.class != "authoritative" {
        return (
            ProviderClass::EvidenceOnly,
            format!("evidence only, as {} set it", recorded.operation),
        );
    }
    match Chain::new(recorded.chain) {
        Ok(chain) => {
            let why = format!("authoritative on {chain}, raised by {}", recorded.operation);
            (ProviderClass::Authoritative { chain }, why)
        }
        Err(e) => (ProviderClass::EvidenceOnly, format!("evidence only: {e}")),
    }
}

fn refuse(reason: Reason, message: impl Into<String>) -> EffectError {
    EffectError::new(Code::Failed, reason, message)
}

/// The handler: the installed bundles it may raise, by bundle ID.
#[derive(Debug)]
pub(crate) struct Raise {
    pub(crate) installed: BTreeMap<String, Installed>,
}

impl Raise {
    pub(crate) fn new(installed: &[Installed]) -> Arc<Raise> {
        Arc::new(Raise {
            installed: installed
                .iter()
                .filter(|i| i.manifest.provider().is_some())
                .map(|i| (i.manifest.id().to_owned(), i.clone()))
                .collect(),
        })
    }

    fn raise(&self, arguments: &Value, operation: String) -> Result<Recorded, EffectError> {
        let text = |name: &str| arguments[name].as_str().unwrap_or_default().to_owned();
        let bundle = text("bundle");
        let installed = self.installed.get(&bundle).ok_or_else(|| {
            refuse(
                UNKNOWN,
                format!("no provider bundle {bundle} is installed; nothing changed"),
            )
        })?;
        let generation = text("generation");
        if generation != installed.generation.to_string() {
            return Err(refuse(
                GENERATION,
                format!(
                    "{bundle}'s installed Generation is {}, not {generation}; a raise holds for one build only, and nothing changed",
                    installed.generation
                ),
            ));
        }
        let class = text("class");
        let mut recorded = Recorded {
            class: class.clone(),
            generation,
            chain: Vec::new(),
            report: None,
            operation,
        };
        if class == "authoritative" {
            let report = text("report");
            check_report(installed, &report)?;
            let named: Vec<String> = arguments["chain"]
                .as_array()
                .map(|c| {
                    c.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let mut chain = vec![CHAIN_HEAD.to_owned()];
            chain.extend(named.into_iter().filter(|l| l != CHAIN_HEAD));
            if chain.len() < 2 {
                return Err(refuse(
                    CHAIN,
                    format!(
                        "the raise of {bundle} names no supervisor of its own after {CHAIN_HEAD}; nothing changed"
                    ),
                ));
            }
            Chain::new(chain.clone()).map_err(|e| refuse(CHAIN, e.to_string()))?;
            recorded.chain = chain;
            recorded.report = Some(report);
        }
        write(&installed.dir, &recorded)?;
        Ok(recorded)
    }
}

/// Strictly verifies a conformance report JSON payload against the expected bundle generation,
/// executable SHA-256, and optional bundle ID. Fails closed on missing/malformed JSON,
/// `passed != true` when present, missing/nonzero `failed` or `skipped` counts, empty `passed`
/// count, any individual check outcome other than `"pass"` (or `"not declared"` for `lines`),
/// or any generation/executable/bundle mismatch.
pub fn verify_conformance_report(
    bytes: &[u8],
    expected_generation: &str,
    expected_executable_sha256: &str,
    expected_bundle: Option<&str>,
) -> Result<(), String> {
    let parsed: Value = serde_json::from_slice(bytes)
        .map_err(|e| format!("{CONFORMANCE} is not valid JSON: {e}"))?;
    let Some(obj) = parsed.as_object() else {
        return Err(format!("{CONFORMANCE} is not a JSON object"));
    };
    if let Some(want_bundle) = expected_bundle
        && let Some(got_bundle) = obj.get("bundle")
        && got_bundle.as_str() != Some(want_bundle)
    {
        return Err(format!(
            "the report names bundle {got_bundle}, not {want_bundle}"
        ));
    }
    if obj.get("executable_sha256").and_then(Value::as_str) != Some(expected_executable_sha256) {
        return Err(format!(
            "the report ran the executable {}, not the installed {expected_executable_sha256}",
            obj.get("executable_sha256").unwrap_or(&Value::Null)
        ));
    }
    if obj.get("generation").and_then(Value::as_str) != Some(expected_generation) {
        return Err(format!(
            "the report ran Generation {}, not the installed {expected_generation}",
            obj.get("generation").unwrap_or(&Value::Null)
        ));
    }
    if let Some(passed_flag) = obj.get("passed")
        && passed_flag.as_bool() != Some(true)
    {
        return Err(format!(
            "the report has passed={passed_flag}, expected true"
        ));
    }
    let Some(counts) = obj.get("counts").and_then(Value::as_object) else {
        return Err("the report is missing counts object".into());
    };
    let failed = counts.get("failed").and_then(Value::as_u64);
    let skipped = counts.get("skipped").and_then(Value::as_u64);
    if failed != Some(0) || skipped != Some(0) {
        return Err(format!(
            "the report has {} failed and {} skipped",
            failed.map_or("an unknown number".into(), |n| n.to_string()),
            skipped.map_or("an unknown number".into(), |n| n.to_string())
        ));
    }
    let passed = counts.get("passed").and_then(Value::as_u64);
    if !matches!(passed, Some(n) if n > 0) {
        return Err(format!(
            "the report has passed={passed:?}, expected at least 1 passing check"
        ));
    }
    let mut saw_concrete = false;
    let mut tallied_passed: u64 = 0;
    let mut tallied_undeclared: u64 = 0;
    if let Some(lines) = obj.get("lines") {
        let Some(lines) = lines.as_array() else {
            return Err("the report lines field is not an array".into());
        };
        if lines.is_empty() {
            return Err("the report lines array is empty".into());
        }
        saw_concrete = true;
        for line in lines {
            let Some(parts) = line.get("parts").and_then(Value::as_array) else {
                return Err("a report line is missing its parts array".into());
            };
            if parts.is_empty() {
                return Err("a report line has an empty parts array".into());
            }
            for part in parts {
                match part.get("outcome").and_then(Value::as_str) {
                    Some("pass") => tallied_passed = tallied_passed.saturating_add(1),
                    Some("not declared") => {
                        tallied_undeclared = tallied_undeclared.saturating_add(1);
                    }
                    other => {
                        return Err(format!(
                            "the report contains non-passing part outcome {other:?}"
                        ));
                    }
                }
            }
        }
        if let Some(expected_nd) = counts.get("not_declared")
            && expected_nd.as_u64() != Some(tallied_undeclared)
        {
            return Err(format!(
                "the report counts.not_declared={expected_nd} does not match lines ({tallied_undeclared})"
            ));
        }
    }
    for key in ["checks", "results"] {
        if let Some(items) = obj.get(key) {
            let Some(items) = items.as_array() else {
                return Err(format!("the report {key} field is not an array"));
            };
            if items.is_empty() {
                return Err(format!("the report {key} array is empty"));
            }
            saw_concrete = true;
            for item in items {
                verify_check_item(key, item)?;
                tallied_passed = tallied_passed.saturating_add(1);
            }
        }
    }
    if !saw_concrete {
        return Err(
            "the report is summary-only: requires at least one non-empty lines, checks, or results section"
                .into(),
        );
    }
    let Some(expected_passed) = passed else {
        return Err("the report is missing counts.passed".into());
    };
    if tallied_passed == 0 || tallied_passed != expected_passed {
        return Err(format!(
            "the report counts.passed={expected_passed} does not match tallied concrete passing checks ({tallied_passed})"
        ));
    }
    Ok(())
}

fn verify_check_item(section: &str, item: &Value) -> Result<(), String> {
    if let Some(ok) = item.as_bool() {
        return if ok {
            Ok(())
        } else {
            Err(format!("the report {section} contains false entry"))
        };
    }
    let Some(obj) = item.as_object() else {
        return Err(format!(
            "the report {section} contains non-object entry {item}"
        ));
    };
    let mut saw_status = false;
    for key in ["result", "outcome", "status"] {
        if let Some(val) = obj.get(key) {
            saw_status = true;
            if val.as_str() != Some("pass") {
                return Err(format!(
                    "the report {section} contains non-passing {key}={val}"
                ));
            }
        }
    }
    for key in ["passed", "ok"] {
        if let Some(val) = obj.get(key) {
            saw_status = true;
            if val.as_bool() != Some(true) {
                return Err(format!(
                    "the report {section} contains non-passing {key}={val}"
                ));
            }
        }
    }
    if !saw_status {
        return Err(format!(
            "the report {section} entry is missing a pass status"
        ));
    }
    Ok(())
}

/// Checks that `report` is the digest of the passing conformance report of `installed`'s
/// Generation that its install record names.
fn check_report(installed: &Installed, report: &str) -> Result<(), EffectError> {
    let bundle = installed.manifest.id();
    let refused = |why: String| {
        refuse(
            REPORT,
            format!(
                "{bundle} is not raised: {why}; run sw provider conform on this build and install it again; nothing changed"
            ),
        )
    };
    if installed.conformance.as_deref() != Some(report) || report.is_empty() {
        return Err(refused(format!(
            "its install record names the conformance report {}, not {report:?}",
            installed.conformance.as_deref().unwrap_or("none")
        )));
    }
    let bytes = std::fs::read(installed.dir.join(CONFORMANCE))
        .map_err(|e| refused(format!("{CONFORMANCE}: {e}")))?;
    let digest: String = sha2::Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if format!("sha256:{digest}") != report {
        return Err(refused(format!(
            "{CONFORMANCE} has the digest sha256:{digest}"
        )));
    }
    verify_conformance_report(
        &bytes,
        &installed.generation.to_string(),
        &installed.executable_sha256,
        Some(bundle),
    )
    .map_err(refused)
}

/// Writes the class promotion record into `<bundle_root>/.classes/<sha256>.json` (outside
/// the immutable generation payload directory) through a synced temporary file and atomic rename.
fn write(dir: &Path, recorded: &Recorded) -> Result<(), EffectError> {
    let text = serde_json::to_string_pretty(recorded).map_err(|e| refuse(WRITE, e.to_string()))?;
    let target = sidecar_path(dir, &recorded.generation).unwrap_or_else(|| dir.join(CLASS));
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| refuse(WRITE, format!("{}: {e}", parent.display())))?;
    }
    crate::state_file::replace(&target, text.as_bytes())
        .map_err(|e| refuse(WRITE, format!("{}: {e}", target.display())))?;
    let latest = latest_sidecar_path(dir);
    if latest != target
        && let Err(e) = crate::state_file::replace(&latest, text.as_bytes())
    {
        tracing::warn!(
            path = %latest.display(),
            generation = %recorded.generation,
            error = %e,
            "class promotion committed to generation sidecar, but fallback latest.json write failed"
        );
    }
    Ok(())
}

impl Execute for Raise {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let recorded = self.raise(call.arguments, call.attempt.operation.to_string())?;
            let bundle = call.arguments["bundle"].as_str().unwrap_or_default();
            let mut output = Map::new();
            output.insert("bundle".into(), json!(bundle));
            output.insert("generation".into(), json!(recorded.generation));
            output.insert("class".into(), json!(recorded.class));
            output.insert("chain".into(), json!(recorded.chain));
            output.insert("takes_effect".into(), json!("at the daemon's next start"));
            Ok(Receipt {
                provider: "extensions".into(),
                native: json!(recorded),
                output,
                summary: format!(
                    "{bundle}'s Generation {} is {} from the daemon's next start.",
                    recorded.generation, recorded.class
                ),
                resource_generation: None,
            })
        })
    }
}

/// The capability's declaration over `installed`, the bundles it may raise.
pub(crate) fn declaration(
    installed: &[Installed],
) -> Result<sw_kernel::CapabilityDecl, crate::ExtensionError> {
    let schema = |text: &str| {
        sw_kernel::SchemaDoc::parse(text).map_err(|e| crate::ExtensionError::Manifest {
            reason: "SW_MANIFEST_SCHEMA",
            message: format!("{CAPABILITY}: {e}"),
        })
    };
    let input = schema(
        r#"{"type":"object","additionalProperties":false,"required":["bundle","generation","class"],"properties":{"bundle":{"type":"string","minLength":1,"description":"The installed provider bundle's ID, as the modules View names it."},"generation":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$","description":"The bundle Generation the raise holds for: the modules View's digest of the installed build."},"class":{"type":"string","enum":["authoritative","evidence_only"],"description":"authoritative, which the kernel holds to every lookup, or evidence_only."},"chain":{"type":"array","items":{"type":"string","minLength":1},"description":"The supervisors after swd extension host that adopt what the kind runs by a stable identity across a restart; one at least for authoritative."},"report":{"type":"string","description":"The digest of the passing sw provider conform report of this Generation, as its install record names it; required for authoritative."}}}"#,
    )?;
    let output = schema(
        r#"{"type":"object","properties":{"bundle":{"type":"string"},"generation":{"type":"string"},"class":{"type":"string"},"chain":{"type":"array","items":{"type":"string"}},"takes_effect":{"type":"string"}}}"#,
    )?;
    let name = sw_kernel::CapabilityName::new(CAPABILITY).map_err(|e| {
        crate::ExtensionError::Manifest {
            reason: "SW_MANIFEST_CAPABILITY_ID",
            message: e.to_string(),
        }
    })?;
    let mut decl = sw_kernel::CapabilityDecl::new(
        name,
        input,
        output,
        sw_kernel::Effect::IdempotentWrite(Raise::new(installed)),
        "extensions",
    );
    decl.describe = sw_kernel::describe::Describe {
        summary: "Raise or lower an installed provider bundle's class for one build: authoritative, which the kernel holds to every lookup, or evidence only.".into(),
        use_when: Some("A person has read a passing sw provider conform report of the installed build and takes the risk that the bundle's lookups are honest.".into()),
        avoid_when: Some("An agent run asks for it: it is refused. Use the modules View to read a bundle's class instead.".into()),
        prerequisites: vec![sw_kernel::describe::Prerequisite {
            name: "a passing conformance report of the installed build".into(),
            detail: Some("sw provider conform, then sw provider install, records it".into()),
        }],
        example: Some(json!({"bundle": "acme-cloud", "generation": format!("sha256:{}", "0".repeat(64)), "class": "evidence_only"})),
        arguments: sw_kernel::describe::arguments(&[
            ("bundle", "The installed provider bundle's ID."),
            ("generation", "The bundle Generation the raise holds for."),
            ("class", "authoritative or evidence_only."),
            ("chain", "The supervisors after swd extension host, for authoritative."),
            ("report", "The conformance report's digest, for authoritative."),
        ]),
        cli: None,
    };
    Ok(decl)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// The Docker kind's bundle installed in a temporary directory with a conformance report
    /// of `failed` failures for the executable `ran`.
    fn installed(failed: u64, ran: &str) -> (tempfile::TempDir, Installed, String) {
        let dir = tempfile::tempdir().expect("a directory");
        let from =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../providers/compute/docker/bundle");
        for name in [crate::installed::MANIFEST, crate::installed::SCHEMAS] {
            std::fs::copy(from.join(name), dir.path().join(name)).expect("copy");
        }
        let executable = dir.path().join("sw-kind-docker");
        std::fs::write(&executable, "#!/bin/sh\n").expect("the executable");
        std::fs::set_permissions(
            &executable,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .expect("chmod");
        let manifest = std::fs::read_to_string(dir.path().join(crate::installed::MANIFEST))
            .expect("the manifest");
        let digest = sw_digest::digest::<sw_digest::Bundle>(&manifest).expect("a digest");
        let generation = crate::installed::generation(&digest, SHA).expect("a Generation");
        let parts: Vec<Value> = (0..51)
            .map(|i| json!({"part": format!("p{i}"), "outcome": "pass"}))
            .collect();
        let report = json!({
            "generation": generation.to_string(),
            "executable_sha256": ran,
            "counts": {"passed": 51, "failed": failed, "skipped": 0},
            "lines": [{"line": "core", "parts": parts}]
        })
        .to_string();
        std::fs::write(dir.path().join(CONFORMANCE), &report).expect("the report");
        let digest: String = sha2::Sha256::digest(report.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let digest = format!("sha256:{digest}");
        std::fs::write(
            dir.path().join(crate::installed::INSTALL),
            json!({"executable": "sw-kind-docker", "executable_sha256": SHA, "trust": "trusted", "conformance": digest})
                .to_string(),
        )
        .expect("install.json");
        let installed = crate::installed::read(dir.path()).expect("the bundle loads");
        (dir, installed, digest)
    }

    fn arguments(installed: &Installed, report: &str) -> Value {
        json!({
            "bundle": installed.manifest.id(),
            "generation": installed.generation.to_string(),
            "class": "authoritative",
            "chain": ["dockerd"],
            "report": report,
        })
    }

    fn reason(result: Result<Recorded, EffectError>) -> String {
        result.expect_err("refused").reason.to_string()
    }

    #[test]
    fn a_raise_needs_a_passing_report_of_the_installed_build() {
        let (dir, bundle, report) = installed(0, SHA);
        let raise = Raise::new(std::slice::from_ref(&bundle));
        // No report, or one the install record does not name.
        let mut none = arguments(&bundle, "");
        assert_eq!(
            reason(raise.raise(&none, "op_1".into())),
            "SW_MODULE_CLASS_REPORT"
        );
        none["report"] = json!(format!("sha256:{}", "f".repeat(64)));
        assert_eq!(
            reason(raise.raise(&none, "op_1".into())),
            "SW_MODULE_CLASS_REPORT"
        );
        // Another Generation.
        let mut other = arguments(&bundle, &report);
        other["generation"] = json!(format!("sha256:{}", "e".repeat(64)));
        assert_eq!(
            reason(raise.raise(&other, "op_1".into())),
            "SW_MODULE_CLASS_GENERATION"
        );
        // A chain of nothing but the host.
        let mut bare = arguments(&bundle, &report);
        bare["chain"] = json!([]);
        assert_eq!(
            reason(raise.raise(&bare, "op_1".into())),
            "SW_MODULE_CLASS_CHAIN"
        );
        assert!(!dir.path().join(CLASS).exists(), "nothing was written");

        // The raise: class.json for this Generation, read authoritative on its chain.
        let recorded = raise
            .raise(&arguments(&bundle, &report), "op_raise".into())
            .expect("raised");
        assert_eq!(recorded.chain, ["forged extension host", "dockerd"]);
        let (class, why) = class_of(dir.path(), &bundle.generation.to_string());
        assert_eq!(class.name(), "authoritative", "{why}");
        assert!(why.contains("op_raise"), "{why}");
        // Another build of the bundle is evidence only again.
        let (class, why) = class_of(dir.path(), &format!("sha256:{}", "d".repeat(64)));
        assert_eq!(class, ProviderClass::EvidenceOnly);
        assert!(why.contains("raised Generation"), "{why}");
        // The lower raise needs no report.
        let lower = json!({"bundle": bundle.manifest.id(), "generation": bundle.generation.to_string(), "class": "evidence_only"});
        raise.raise(&lower, "op_lower".into()).expect("lowered");
        assert_eq!(
            class_of(dir.path(), &bundle.generation.to_string()).0,
            ProviderClass::EvidenceOnly
        );
    }

    #[test]
    fn a_report_that_failed_or_ran_another_build_does_not_raise() {
        let (_dir, bundle, report) = installed(2, SHA);
        let raise = Raise::new(std::slice::from_ref(&bundle));
        let refused = raise
            .raise(&arguments(&bundle, &report), "op_1".into())
            .expect_err("refused");
        assert!(refused.message.contains("2 failed"), "{}", refused.message);
        let (_dir, bundle, report) = installed(0, &SHA.replace('0', "9"));
        let raise = Raise::new(std::slice::from_ref(&bundle));
        let refused = raise
            .raise(&arguments(&bundle, &report), "op_1".into())
            .expect_err("refused");
        assert!(
            refused.message.contains("ran the executable"),
            "{}",
            refused.message
        );
    }

    #[test]
    fn class_promotion_succeeds_when_generation_payload_files_are_read_only() {
        use std::os::unix::fs::PermissionsExt;

        let (dir, bundle, report) = installed(0, SHA);
        let gen_hex = crate::installed::digest_dir_name(&bundle.generation);
        let root = tempfile::tempdir().expect("bundle root");
        let gen_dir = root.path().join(&gen_hex);
        std::fs::create_dir_all(&gen_dir).expect("mkdir gen");
        for entry in std::fs::read_dir(dir.path()).expect("readdir") {
            let entry = entry.expect("entry");
            let dst = gen_dir.join(entry.file_name());
            std::fs::copy(entry.path(), &dst).expect("copy");
            let mode = if entry.file_name() == "sw-kind-docker" {
                0o555
            } else {
                0o444
            };
            std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(mode)).expect("chmod");
        }
        // Make the generation directory itself read-only too so any write inside it fails EACCES!
        std::fs::set_permissions(&gen_dir, std::fs::Permissions::from_mode(0o555))
            .expect("chmod gen dir");

        // Direct overwrite of the read-only payload file must fail with PermissionDenied.
        let overwrite = std::fs::write(gen_dir.join("sw-kind-docker"), b"tampered");
        assert!(
            overwrite
                .as_ref()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied),
            "expected EACCES on direct payload overwrite, got {overwrite:?}"
        );

        let ro_bundle = crate::installed::read(&gen_dir).expect("read read-only bundle");
        let raise = Raise::new(std::slice::from_ref(&ro_bundle));
        let recorded = raise
            .raise(&arguments(&ro_bundle, &report), "op_ro_raise".into())
            .expect("class promotion must write outside immutable payload dir");
        assert_eq!(recorded.class, "authoritative");
        let (class, why) = class_of(&gen_dir, &ro_bundle.generation.to_string());
        assert_eq!(class.name(), "authoritative", "{why}");

        // Restore write permission so TempDir drops cleanly.
        let _ = std::fs::set_permissions(&gen_dir, std::fs::Permissions::from_mode(0o755));
    }

    #[test]
    fn verify_conformance_report_enforces_strict_fail_closed_parity() {
        let generation = format!("sha256:{}", "1".repeat(64));
        let ok = json!({
            "bundle": "sw-kind-docker",
            "generation": generation,
            "executable_sha256": SHA,
            "counts": {"passed": 2, "failed": 0, "skipped": 0, "not_declared": 1},
            "lines": [{"line": "l1", "parts": [{"part": "p1", "outcome": "pass"}, {"part": "p2", "outcome": "not declared"}]}],
            "checks": [{"name": "c1", "result": "pass"}]
        });
        assert!(
            verify_conformance_report(
                ok.to_string().as_bytes(),
                &generation,
                SHA,
                Some("sw-kind-docker")
            )
            .is_ok()
        );
        let ok_results = json!({
            "bundle": "sw-kind-docker",
            "generation": generation,
            "executable_sha256": SHA,
            "counts": {"passed": 2, "failed": 0, "skipped": 0},
            "results": [{"name": "r1", "outcome": "pass", "passed": true}, true]
        });
        assert!(
            verify_conformance_report(
                ok_results.to_string().as_bytes(),
                &generation,
                SHA,
                Some("sw-kind-docker")
            )
            .is_ok()
        );

        let one_line = json!([{"line": "l1", "parts": [{"part": "p1", "outcome": "pass"}]}]);
        let cases = [
            ("malformed json", b"{bad".to_vec()),
            (
                "summary only rejected",
                json!({"generation": generation, "executable_sha256": SHA, "counts": {"passed": 1, "failed": 0, "skipped": 0}})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "empty lines rejected",
                json!({"generation": generation, "executable_sha256": SHA, "counts": {"passed": 1, "failed": 0, "skipped": 0}, "lines": []})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "empty parts rejected",
                json!({"generation": generation, "executable_sha256": SHA, "counts": {"passed": 1, "failed": 0, "skipped": 0}, "lines": [{"line": "l1", "parts": []}]})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "empty checks rejected",
                json!({"generation": generation, "executable_sha256": SHA, "counts": {"passed": 1, "failed": 0, "skipped": 0}, "checks": []})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "empty results rejected",
                json!({"generation": generation, "executable_sha256": SHA, "counts": {"passed": 1, "failed": 0, "skipped": 0}, "results": []})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "mismatched tallied passed count",
                json!({"generation": generation, "executable_sha256": SHA, "counts": {"passed": 3, "failed": 0, "skipped": 0}, "lines": one_line})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "mismatched not_declared count",
                json!({"generation": generation, "executable_sha256": SHA, "counts": {"passed": 1, "failed": 0, "skipped": 0, "not_declared": 2}, "lines": one_line})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "only not declared parts rejected",
                json!({"generation": generation, "executable_sha256": SHA, "counts": {"passed": 1, "failed": 0, "skipped": 0}, "lines": [{"line": "l1", "parts": [{"part": "p1", "outcome": "not declared"}]}]})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "failing results entry",
                json!({"generation": generation, "executable_sha256": SHA, "counts": {"passed": 1, "failed": 0, "skipped": 0}, "results": [{"name": "r1", "outcome": "fail"}]})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "false boolean results entry",
                json!({"generation": generation, "executable_sha256": SHA, "counts": {"passed": 1, "failed": 0, "skipped": 0}, "results": [false]})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "conflicting status keys on check object",
                json!({"generation": generation, "executable_sha256": SHA, "counts": {"passed": 1, "failed": 0, "skipped": 0}, "checks": [{"name": "c1", "result": "pass", "status": "fail"}]})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "conflicting string and bool status keys",
                json!({"generation": generation, "executable_sha256": SHA, "counts": {"passed": 1, "failed": 0, "skipped": 0}, "checks": [{"name": "c1", "outcome": "pass", "passed": false}]})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "missing status key on check object",
                json!({"generation": generation, "executable_sha256": SHA, "counts": {"passed": 1, "failed": 0, "skipped": 0}, "checks": [{"name": "c1"}]})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "passed false",
                json!({"generation": generation, "executable_sha256": SHA, "passed": false, "counts": {"passed": 1, "failed": 0, "skipped": 0}, "lines": one_line})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "missing counts",
                json!({"generation": generation, "executable_sha256": SHA, "passed": true, "lines": one_line})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "nonzero skipped",
                json!({"generation": generation, "executable_sha256": SHA, "counts": {"passed": 1, "failed": 0, "skipped": 1}, "lines": one_line})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "zero passed",
                json!({"generation": generation, "executable_sha256": SHA, "counts": {"passed": 0, "failed": 0, "skipped": 0}, "lines": one_line})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "non-passing line part",
                json!({"generation": generation, "executable_sha256": SHA, "counts": {"passed": 1, "failed": 0, "skipped": 0}, "lines": [{"line": "l1", "parts": [{"part": "p1", "outcome": "skip"}]}]})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "non-passing check entry",
                json!({"generation": generation, "executable_sha256": SHA, "counts": {"passed": 1, "failed": 0, "skipped": 0}, "checks": [{"name": "c1", "result": "fail"}]})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "bundle mismatch",
                json!({"bundle": "other", "generation": generation, "executable_sha256": SHA, "counts": {"passed": 1, "failed": 0, "skipped": 0}, "lines": one_line})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "sha mismatch",
                json!({"generation": generation, "executable_sha256": "9".repeat(64), "counts": {"passed": 1, "failed": 0, "skipped": 0}, "lines": one_line})
                    .to_string()
                    .into_bytes(),
            ),
        ];
        for (label, bytes) in cases {
            let err = verify_conformance_report(&bytes, &generation, SHA, Some("sw-kind-docker"))
                .expect_err(label);
            assert!(!err.is_empty(), "{label}");
        }
    }

    #[test]
    fn write_succeeds_when_secondary_latest_sidecar_fails() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hex = "a".repeat(64);
        let gen_dir = dir.path().join("bundle").join(&hex);
        std::fs::create_dir_all(&gen_dir).expect("mkdir gen");
        // Block the secondary fallback `latest.json` with a directory so writing it fails.
        let latest = latest_sidecar_path(&gen_dir);
        std::fs::create_dir_all(&latest).expect("block latest.json with dir");

        let recorded = Recorded {
            generation: format!("sha256:{hex}"),
            class: "authoritative".into(),
            chain: vec!["systemd".into()],
            operation: "op-1".into(),
            report: Some(format!("sha256:{}", "b".repeat(64))),
        };
        write(&gen_dir, &recorded).expect("authoritative sidecar commit must succeed");
        let (class, why) = class_of(&gen_dir, &recorded.generation);
        assert!(
            matches!(class, ProviderClass::Authoritative { .. }),
            "expected authoritative class, got {class:?} ({why})"
        );
    }
}
