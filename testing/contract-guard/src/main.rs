//! CLI entrypoint for `sw-contract-guard`.
//!
//! Usage: `sw-contract-guard [ROOT] [--format text|json] [--only <rule>] [--strict-tags] [--strict-git]`
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use sw_contract_guard::{Options, OutputFormat, Severity};

fn main() -> ExitCode {
    match execute(std::env::args().skip(1)) {
        Ok(code) => code,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "error: {msg}");
            ExitCode::from(2)
        }
    }
}

fn execute(args: impl IntoIterator<Item = String>) -> Result<ExitCode, String> {
    let mut root: Option<PathBuf> = None;
    let mut format = OutputFormat::Text;
    let mut only: Option<String> = None;
    let mut strict_tags = false;
    let mut strict_git = false;

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                let _ = writeln!(
                    io::stdout(),
                    "usage: sw-contract-guard [ROOT] [--format text|json] [--only <rule>] [--strict-tags] [--strict-git]"
                );
                return Ok(ExitCode::SUCCESS);
            }
            "--format" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--format requires text or json".to_owned())?;
                format = match value.as_str() {
                    "text" => OutputFormat::Text,
                    "json" => OutputFormat::Json,
                    other => return Err(format!("unknown --format value {other:?}")),
                };
            }
            "--only" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--only requires a rule id or slug".to_owned())?;
                only = Some(value);
            }
            "--strict-tags" => strict_tags = true,
            "--strict-git" => strict_git = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown flag {flag:?}"));
            }
            pos => {
                if root.is_some() {
                    return Err(format!("unexpected extra positional argument {pos:?}"));
                }
                root = Some(PathBuf::from(pos));
            }
        }
    }

    let options = Options {
        root: root.unwrap_or_else(|| PathBuf::from(".")),
        only,
        strict_tags,
        strict_git,
    };

    let report = sw_contract_guard::run(&options).map_err(|e| e.to_string())?;
    if options.only.is_some() && report.checked_rules.is_empty() {
        return Err(format!(
            "unknown rule filter {:?}",
            options.only.unwrap_or_default()
        ));
    }

    let mut out = io::stdout().lock();
    match format {
        OutputFormat::Json => {
            let json = serde_json::to_string_pretty(&report)
                .map_err(|e| format!("serialising report: {e}"))?;
            writeln!(out, "{json}").map_err(|e| format!("writing stdout: {e}"))?;
        }
        OutputFormat::Text => {
            for rule in &report.checked_rules {
                let rule_findings: Vec<_> =
                    report.findings.iter().filter(|f| &f.rule == rule).collect();
                if rule_findings.is_empty() {
                    writeln!(out, "ok[{rule}]").map_err(|e| format!("writing stdout: {e}"))?;
                } else {
                    for finding in rule_findings {
                        if finding.severity == Severity::Note {
                            writeln!(
                                out,
                                "ok[{}] ({}): {}: {}",
                                finding.rule, finding.slug, finding.location, finding.message
                            )
                            .map_err(|e| format!("writing stdout: {e}"))?;
                        } else {
                            writeln!(out, "{}", finding.format_text())
                                .map_err(|e| format!("writing stdout: {e}"))?;
                        }
                    }
                }
            }
        }
    }

    if report.passed() {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}
