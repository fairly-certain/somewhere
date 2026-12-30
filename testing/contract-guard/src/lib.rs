//! Fast source-level contract, schema, and wire drift guard (`sw-contract-guard`).
//!
//! Runs with zero `swd` or family builds against committed repository artifacts:
//! - OpenAPI structural breaking-change rules (`O1`–`O13`) under the locked two-tier pre-1.0 policy
//!   (additive enum values permitted under `O5b`, enum removals hard-fail under `O5a`).
//! - Shared intent-type checks (`C1`–`C4`) binding `core/intent-types` and `families/*/src`.
//! - Schema golden digest format, `additionalProperties: false`, three-way parity, and bless-mode guard (`C5`).
//! - Transitive `boundary.toml` closure check ensuring `sw-intent-types` only depends on `sw-ident`
//!   and `sw-client-*` crates cannot reach kernel, core, compose, policy, extensions, federation,
//!   transport, family, or provider crates (`C6`).
//! - Per-file non-test `json!` macro ratchet across client crates (`C7`).
//!
//! Structural comparison cannot prove semantic equivalence (e.g. a field keeping its name and type
//! while changing meaning). Keep semantic reviews alongside this guard.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod boundary_closure;
pub mod bp2;
mod bp2_ast;
mod bp2_manifest;
pub mod intent_types;
mod intent_types_ast;
pub mod json_args;
pub mod model;
pub mod openapi;
mod openapi_diff;
pub mod schemas;

use std::path::PathBuf;

pub use model::{BaselineEntry, Finding, Options, OutputFormat, Report, Severity};
pub use openapi::canonicalize_openapi_yaml;

/// Operational error while loading or parsing inputs for `sw-contract-guard`.
#[derive(Debug, thiserror::Error)]
pub enum GuardError {
    /// Reading a repository file or invoking git failed.
    #[error("{path}: {source}")]
    Io {
        /// Path associated with the I/O failure.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// Parsing OpenAPI YAML failed.
    #[error("yaml parse error: {0}")]
    YamlParse(String),
    /// Parsing JSON failed.
    #[error("json parse error: {0}")]
    JsonParse(String),
    /// Canonicalising JSON via `sw-digest` failed.
    #[error("canonical json error: {0}")]
    Canonical(String),
    /// Parsing `boundary.toml` failed.
    #[error("toml parse error: {0}")]
    TomlParse(String),
}

/// Runs all enabled guard rules against `options.root`.
pub fn run(options: &Options) -> Result<Report, GuardError> {
    let mut checked_rules: Vec<String> = Vec::new();
    checked_rules.extend(openapi::RULES.iter().map(|s| (*s).to_owned()));
    checked_rules.extend(intent_types::RULES.iter().map(|s| (*s).to_owned()));
    checked_rules.extend(schemas::RULES.iter().map(|s| (*s).to_owned()));
    checked_rules.extend(boundary_closure::RULES.iter().map(|s| (*s).to_owned()));
    checked_rules.extend(json_args::RULES.iter().map(|s| (*s).to_owned()));
    checked_rules.extend(bp2::RULES.iter().map(|s| (*s).to_owned()));

    let mut findings = Vec::new();
    findings.extend(openapi::check(
        &options.root,
        options.strict_tags,
        options.strict_git,
    )?);
    findings.extend(intent_types::check(&options.root)?);
    findings.extend(schemas::check(&options.root)?);
    findings.extend(boundary_closure::check(&options.root)?);
    findings.extend(json_args::check(&options.root)?);
    findings.extend(bp2::check(&options.root)?);

    let report = Report {
        checked_rules,
        findings,
    };

    if let Some(only) = &options.only {
        Ok(report.filtered(only))
    } else {
        Ok(report)
    }
}
