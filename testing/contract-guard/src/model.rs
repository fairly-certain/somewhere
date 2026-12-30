//! Data types for `sw-contract-guard` findings, reports, and CLI options.

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Severity of a guard finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Check passed (informational, e.g. additive enum permitted under O5b).
    Note,
    /// Advisory warning (does not fail the exit status).
    Warn,
    /// Hard failure (exits with status 1).
    Error,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Note => f.write_str("note"),
            Self::Warn => f.write_str("warn"),
            Self::Error => f.write_str("error"),
        }
    }
}

/// One finding emitted by a guard rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Rule identifier (e.g. `O1`, `O5a`, `O5b`, `O10`, `O11`, `O12`, `O13`, `C5`, `C6`).
    pub rule: String,
    /// Slug naming the invariant (e.g. `no-removed-path`).
    pub slug: String,
    /// Severity of the finding.
    pub severity: Severity,
    /// Repository-relative path or JSON pointer where the finding applies.
    pub location: String,
    /// Human-readable diagnostic message.
    pub message: String,
}

impl Finding {
    /// Constructs a finding.
    pub fn new(
        rule: impl Into<String>,
        slug: impl Into<String>,
        severity: Severity,
        location: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            rule: rule.into(),
            slug: slug.into(),
            severity,
            location: location.into(),
            message: message.into(),
        }
    }

    /// Formats a finding as a single text line.
    pub fn format_text(&self) -> String {
        format!(
            "{}[{}] ({}): {}: {}",
            self.severity, self.rule, self.slug, self.location, self.message
        )
    }
}

/// Output format for the CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputFormat {
    /// Human-readable line-oriented output.
    #[default]
    Text,
    /// Structured JSON report.
    Json,
}

/// Execution options for [`crate::run`].
#[derive(Debug, Clone)]
pub struct Options {
    /// Repository root containing `contract/`, `boundary.toml`, and `families/`.
    pub root: PathBuf,
    /// Optional rule filter (`O1`..`O13`, `O5a`, `O5b`, `C5`, `C6`, or rule slug).
    pub only: Option<String>,
    /// When true, missing git tags for O13 fail loudly instead of warning.
    pub strict_tags: bool,
    /// When true, O13 fails loudly if neither the git tag nor commit is reachable.
    pub strict_git: bool,
}

impl Options {
    /// Default options for a repository root.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            only: None,
            strict_tags: false,
            strict_git: false,
        }
    }
}

/// Complete result of running the guard suite.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    /// Rules that executed (in order).
    pub checked_rules: Vec<String>,
    /// Findings emitted (errors, warnings, and notes).
    pub findings: Vec<Finding>,
}

impl Report {
    /// Returns true if no finding has [`Severity::Error`].
    pub fn passed(&self) -> bool {
        !self.findings.iter().any(|f| f.severity == Severity::Error)
    }

    /// Count of [`Severity::Error`] findings.
    pub fn error_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .count()
    }

    /// Filters findings and checked rules to match an optional `--only` selector.
    pub fn filtered(&self, only: &str) -> Self {
        let needle = only.trim().to_ascii_lowercase();
        let matches = |rule: &str, slug: &str| {
            let r = rule.to_ascii_lowercase();
            let s = slug.to_ascii_lowercase();
            if r == needle || s == needle {
                return true;
            }
            if needle == "c5-baseline" && r == "c5" {
                return true;
            }
            if needle == "o5" && (r == "o5a" || r == "o5b") {
                return true;
            }
            false
        };
        let checked_rules = self
            .checked_rules
            .iter()
            .filter(|r| {
                let rl = r.to_ascii_lowercase();
                rl == needle
                    || (needle == "c5-baseline" && rl == "c5")
                    || (needle == "o5" && (rl == "o5a" || rl == "o5b"))
            })
            .cloned()
            .collect();
        let findings = self
            .findings
            .iter()
            .filter(|f| matches(&f.rule, &f.slug))
            .cloned()
            .collect();
        Self {
            checked_rules,
            findings,
        }
    }
}

/// One entry in `contract/baseline/index.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    /// Integer `ContractVersion` represented by this baseline.
    pub version: i64,
    /// Relative filename inside `contract/baseline/` (e.g. `openapi-v9.json`).
    pub file: String,
    /// `sha256:<64 hex>` digest of the canonical JSON bytes.
    pub digest: String,
    /// Short or full git commit hash this baseline was cut from.
    pub commit: String,
    /// Git tag name associated with this baseline.
    pub tag: String,
}
