//! `sw provider conform`: parses `conform.yaml`, resolves `sw-conform`, writes the `Plan`
//! JSON, pipes credentials over stdin, executes `sw-conform <plan.json>`, persists the
//! conformance report (with deterministic canonical `report_sha256` and optional `conformance.sig`),
//! and renders the report summary.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::ArgMatches;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;
use sw_client_cli_core::process::{CommandSpec, look_path};

use crate::helpers::{random_hex_nonce, write_line, write_structured};
use crate::provider::sign::{
    CONFORMANCE_FILE, CONFORMANCE_NAMESPACE, CONFORMANCE_SIGNATURE, bundle_executable, sha256_hex,
};

const DEFAULT_REPORT_NAME: &str = "conformance-report.json";

/// Parsed `conform.yaml` manifest beside a provider bundle.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct ConformYaml {
    #[serde(default)]
    pub(crate) bundle: Option<PathBuf>,
    #[serde(default)]
    pub(crate) executable: Option<PathBuf>,
    #[serde(default)]
    pub(crate) configuration: Option<Value>,
    #[serde(default)]
    pub(crate) spec: Option<Value>,
    #[serde(default)]
    pub(crate) seeded: Option<String>,
    #[serde(default)]
    pub(crate) no_partial: Option<String>,
    #[serde(default)]
    pub(crate) roots: Option<PathBuf>,
    #[serde(default)]
    pub(crate) report: Option<PathBuf>,
    #[serde(default)]
    pub(crate) broker: Option<PathBuf>,
    #[serde(default)]
    pub(crate) untrusted: bool,
    /// Map of broker destination name -> environment variable holding the credential.
    #[serde(default)]
    pub(crate) credentials: BTreeMap<String, String>,
    /// Legacy alias for `credentials`.
    #[serde(default)]
    pub(crate) credentials_env: BTreeMap<String, String>,
}

/// JSON plan written for `sw-conform <plan.json>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ConformPlan {
    pub(crate) bundle: PathBuf,
    pub(crate) executable: PathBuf,
    #[serde(default)]
    pub(crate) configuration: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) spec: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) seeded: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) no_partial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) roots: Option<PathBuf>,
    pub(crate) report: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) broker: Option<PathBuf>,
    #[serde(default)]
    pub(crate) untrusted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConformReportCounts {
    #[serde(default)]
    lines: usize,
    #[serde(default)]
    parts: usize,
    #[serde(default)]
    passed: usize,
    #[serde(default)]
    failed: usize,
    #[serde(default)]
    skipped: usize,
    #[serde(default)]
    not_declared: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConformReportSummary {
    bundle: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    generation: String,
    #[serde(default)]
    executable_sha256: String,
    #[serde(default)]
    seconds: f64,
    #[serde(default)]
    restarts: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    report_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    report_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    conformance_sig: Option<String>,
    counts: ConformReportCounts,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn resolve_relative(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

/// Computes the deterministic canonical SHA-256 digest of a conformance report JSON object
/// (excluding any volatile `report_sha256` field itself).
pub(crate) fn canonical_report_sha256(report_text: &str) -> Option<String> {
    let mut value: Value = serde_json::from_str(report_text).ok()?;
    if let Some(obj) = value.as_object_mut() {
        obj.remove("report_sha256");
    }
    let canonical = sw_digest::canonicalize(&value.to_string()).ok()?;
    Some(format!("sha256:{}", sha256_hex(canonical.as_bytes())))
}

/// Resolves the `sw-conform` runner binary:
/// 1. `SOMEWHERE_CONFORM` override (errors loudly if set to a missing file).
/// 2. Sibling `sw-conform` beside the current executable.
/// 3. `sw-conform` on `PATH`.
pub(crate) fn resolve_conform_binary() -> CliResult<PathBuf> {
    if let Ok(explicit) = std::env::var("SOMEWHERE_CONFORM")
        && !explicit.trim().is_empty()
    {
        let path = PathBuf::from(explicit.trim());
        if path.is_file() {
            return Ok(path);
        }
        return Err(CliError::new(
            "SW_CONFORM_NOT_FOUND",
            format!(
                "SOMEWHERE_CONFORM points to missing file {}",
                path.display()
            ),
        ));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("sw-conform");
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    if let Some(found) = look_path("sw-conform") {
        return Ok(found);
    }
    Err(CliError::new(
        "SW_CONFORM_NOT_FOUND",
        "could not locate sw-conform (set SOMEWHERE_CONFORM, place it beside somewhere, or add it to PATH)",
    ))
}

fn merge_credential_maps(
    primary: &BTreeMap<String, String>,
    legacy: &BTreeMap<String, String>,
) -> CliResult<BTreeMap<String, String>> {
    let mut merged = primary.clone();
    for (dest, env_name) in legacy {
        if let Some(existing) = merged.get(dest)
            && existing != env_name
        {
            return Err(CliError::new(
                "SW_CONFORM_FAILED",
                format!(
                    "conform.yaml destination {dest:?} conflicts between credentials ({existing:?}) and credentials_env ({env_name:?})"
                ),
            ));
        }
        merged.insert(dest.clone(), env_name.clone());
    }
    Ok(merged)
}

/// Parses `conform.yaml` in `dir` into a `ConformPlan` and credential stdin payload.
#[cfg(test)]
pub(crate) fn build_plan_from_yaml(
    dir: &Path,
    default_report: &Path,
) -> CliResult<(ConformPlan, BTreeMap<String, String>)> {
    build_plan_with_env(dir, default_report, None, |name| std::env::var(name).ok())
}

pub(crate) fn build_plan_with_report(
    dir: &Path,
    default_report: &Path,
    report_override: Option<&Path>,
) -> CliResult<(ConformPlan, BTreeMap<String, String>)> {
    build_plan_with_env(dir, default_report, report_override, |name| {
        std::env::var(name).ok()
    })
}

pub(crate) fn build_plan_with_env(
    dir: &Path,
    default_report: &Path,
    report_override: Option<&Path>,
    lookup_env: impl Fn(&str) -> Option<String>,
) -> CliResult<(ConformPlan, BTreeMap<String, String>)> {
    let conform_file = dir.join("conform.yaml");
    if !conform_file.is_file() {
        return Err(CliError::new(
            "SW_CONFORM_FAILED",
            format!("no conform.yaml found in {}", dir.display()),
        ));
    }
    let text = std::fs::read_to_string(&conform_file).map_err(|e| {
        CliError::new(
            "SW_CONFORM_FAILED",
            format!("read {}: {e}", conform_file.display()),
        )
    })?;
    let cfg: ConformYaml = serde_saphyr::from_str(&text).map_err(|e| {
        CliError::new(
            "SW_CONFORM_FAILED",
            format!("parse {}: {e}", conform_file.display()),
        )
    })?;
    let bundle = cfg
        .bundle
        .as_deref()
        .map(|p| resolve_relative(dir, p))
        .unwrap_or_else(|| dir.to_path_buf());
    let executable = match cfg.executable.as_deref() {
        Some(p) => resolve_relative(dir, p),
        None => bundle_executable(&bundle)?,
    };
    let report = match report_override {
        Some(p) => p.to_path_buf(),
        None => cfg
            .report
            .as_deref()
            .map(|p| resolve_relative(dir, p))
            .unwrap_or_else(|| default_report.to_path_buf()),
    };
    let roots = cfg.roots.as_deref().map(|p| resolve_relative(dir, p));
    let broker = cfg.broker.as_deref().map(|p| resolve_relative(dir, p));

    let cred_specs = merge_credential_maps(&cfg.credentials, &cfg.credentials_env)?;
    let mut credentials = BTreeMap::new();
    for (dest, env_name) in &cred_specs {
        let val = lookup_env(env_name).ok_or_else(|| {
            CliError::new(
                "SW_CONFORM_CREDENTIAL_MISSING",
                format!("conform.yaml destination {dest:?} requires env var {env_name:?}"),
            )
        })?;
        credentials.insert(dest.clone(), val);
    }

    let plan = ConformPlan {
        bundle,
        executable,
        configuration: cfg
            .configuration
            .unwrap_or(Value::Object(Default::default())),
        spec: cfg.spec,
        seeded: cfg.seeded,
        no_partial: cfg.no_partial,
        roots,
        report,
        broker,
        untrusted: cfg.untrusted,
    };
    Ok((plan, credentials))
}

fn sign_conformance_report(
    ctx: &mut CliCtx<'_>,
    report_path: &Path,
    key: &str,
) -> CliResult<PathBuf> {
    let report_bytes = std::fs::read(report_path).map_err(|e| {
        CliError::new(
            "SW_CONFORM_SIGN_FAILED",
            format!("read {}: {e}", report_path.display()),
        )
    })?;
    let work =
        TempDirGuard(std::env::temp_dir().join(format!("sw-conf-sign-{}", random_hex_nonce(16))));
    let staged = work.0.join(CONFORMANCE_FILE);
    write_atomic(&staged, &report_bytes, 0o600, 0o700)?;

    let spec = CommandSpec::new("ssh-keygen")
        .args(["-q", "-Y", "sign", "-f", key, "-n", CONFORMANCE_NAMESPACE])
        .arg(staged.as_os_str());
    let out = ctx.runner.run(&spec)?;
    if !out.success {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(CliError::new(
            "SW_CONFORM_SIGN_FAILED",
            format!("ssh-keygen -Y sign exited {}: {detail}", out.code),
        ));
    }
    let sig_src = work.0.join(format!("{CONFORMANCE_FILE}.sig"));
    let sig_bytes = std::fs::read(&sig_src).map_err(|e| {
        CliError::new(
            "SW_CONFORM_SIGN_FAILED",
            format!("read signature {}: {e}", sig_src.display()),
        )
    })?;
    let sig_dst = report_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join(CONFORMANCE_SIGNATURE))
        .unwrap_or_else(|| PathBuf::from(CONFORMANCE_SIGNATURE));
    write_atomic(&sig_dst, &sig_bytes, 0o600, 0o750)?;
    Ok(sig_dst)
}

pub(crate) fn cmd_conform(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let runner_bin = resolve_conform_binary()?;
    run_conform_with_bin(ctx, sub, &runner_bin)
}

pub(crate) fn run_conform_with_bin(
    ctx: &mut CliCtx<'_>,
    sub: &ArgMatches,
    runner_bin: &Path,
) -> CliResult<()> {
    let dir = sub
        .get_one::<String>("directory")
        .map(String::as_str)
        .unwrap_or(".");
    let dir_path = Path::new(dir);
    let report_override = sub.get_one::<String>("report").map(Path::new);
    let sign_key = sub
        .get_one::<String>("sign-key")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty());

    let work =
        TempDirGuard(std::env::temp_dir().join(format!("sw-conform-{}", random_hex_nonce(16))));
    let default_report = dir_path.join(DEFAULT_REPORT_NAME);
    let (plan, credentials) = build_plan_with_report(dir_path, &default_report, report_override)?;

    let plan_bytes = serde_json::to_vec_pretty(&plan)
        .map_err(|e| CliError::new("SW_CONFORM_FAILED", format!("serialize plan: {e}")))?;
    let plan_path = work.0.join("plan.json");
    write_atomic(&plan_path, &plan_bytes, 0o600, 0o700)?;

    let creds_bytes = serde_json::to_vec(&credentials)
        .map_err(|e| CliError::new("SW_CONFORM_FAILED", format!("serialize credentials: {e}")))?;
    let spec = CommandSpec::new(runner_bin.to_string_lossy().into_owned())
        .arg(plan_path.as_os_str())
        .stdin(creds_bytes);
    let output = ctx.runner.run(&spec)?;

    let report_text = std::fs::read_to_string(&plan.report).ok();
    let mut parsed_report: Option<ConformReportSummary> = report_text
        .as_deref()
        .and_then(|t| serde_json::from_str(t).ok());

    if let Some(report) = &mut parsed_report {
        if report.report_sha256.is_none() {
            report.report_sha256 = report_text.as_deref().and_then(canonical_report_sha256);
        }
        report.report_path = Some(plan.report.display().to_string());
        let passed = report.counts.failed == 0 && report.counts.skipped == 0 && output.success;
        if passed && let Some(key) = sign_key {
            let sig_path = sign_conformance_report(ctx, &plan.report, key)?;
            report.conformance_sig = Some(sig_path.display().to_string());
        }
        if ctx.opts.format.is_structured() {
            write_structured(ctx, report)?;
        } else {
            let digest_note = report
                .report_sha256
                .as_deref()
                .map(|d| format!(", {d}"))
                .unwrap_or_default();
            write_line(
                &mut *ctx.io.stdout,
                format!(
                    "{} {}: {} lines, {} passed, {} failed, {} skipped ({:.1}s, {} restarts{digest_note})\nreport: {}",
                    report.bundle,
                    report.version,
                    report.counts.lines,
                    report.counts.passed,
                    report.counts.failed,
                    report.counts.skipped,
                    report.seconds,
                    report.restarts,
                    plan.report.display()
                ),
            )?;
        }
        if report.counts.failed > 0 || report.counts.skipped > 0 {
            return Err(CliError::new(
                "SW_CONFORM_FAILED",
                format!(
                    "conformance failed for {}: {} failed, {} skipped",
                    report.bundle, report.counts.failed, report.counts.skipped
                ),
            ));
        }
    }

    if !output.success {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(CliError::new(
            "SW_CONFORM_FAILED",
            format!("sw-conform exited {}: {detail}", output.code),
        ));
    }

    if parsed_report.is_none() {
        return Err(CliError::new(
            "SW_CONFORM_FAILED",
            format!(
                "sw-conform exited 0 without writing report {}",
                plan.report.display()
            ),
        ));
    }
    Ok(())
}
