//! Reviewed register lint exception list embedded from `tools/internal/register/exceptions.json`.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::RegisterError;
use crate::git::Repo;

/// Repository path of the compiled exception list.
pub const EXCEPTIONS_FILE: &str = "tools/internal/register/exceptions.json";

/// Reviewed ceiling of register exceptions (Epoch 0 starts at 0).
pub const MAX_EXCEPTIONS: usize = 0;

/// Only claim an exception entry may make.
pub const VERIFIED: &str = "index equals generated";

const EXCEPTIONS_JSON: &str = include_str!("../../../internal/register/exceptions.json");

fn full_sha_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-f]{40}$").expect("valid regex"))
}

/// One reviewed commit exempt from the trailer and index-only commit rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    /// Full 40-character lowercase SHA-1 commit hash.
    pub commit: String,
    /// Human-readable rationale.
    pub reason: String,
    /// Claimed verification string (must equal [`VERIFIED`]).
    pub verified: String,
}

/// Returns the reviewed exception list compiled into the binary.
pub fn exceptions() -> Result<Vec<Exception>, RegisterError> {
    parse_exceptions(EXCEPTIONS_JSON.as_bytes())
}

/// Parses and validates an exception list against [`MAX_EXCEPTIONS`].
pub fn parse_exceptions(data: &[u8]) -> Result<Vec<Exception>, RegisterError> {
    parse_exceptions_with_ceiling(data, MAX_EXCEPTIONS)
}

pub(crate) fn parse_exceptions_with_ceiling(
    data: &[u8],
    ceiling: usize,
) -> Result<Vec<Exception>, RegisterError> {
    let list: Vec<Exception> = serde_json::from_slice(data)
        .map_err(|e| RegisterError::Message(format!("{EXCEPTIONS_FILE}: {e}")))?;
    if list.len() > ceiling {
        return Err(RegisterError::Message(format!(
            "{EXCEPTIONS_FILE}: {} entries, above the ceiling of {ceiling}; a new exception needs the owner's approval and a change to MaxExceptions",
            list.len()
        )));
    }
    let mut seen = BTreeSet::new();
    for (idx, entry) in list.iter().enumerate() {
        let pos = idx + 1;
        if !full_sha_re().is_match(&entry.commit) {
            return Err(RegisterError::Message(format!(
                "{EXCEPTIONS_FILE}: entry {pos}: commit {:?} is not a full 40-character lowercase SHA-1; a short one can become ambiguous",
                entry.commit
            )));
        }
        let short: String = entry.commit.chars().take(9).collect();
        if entry.reason.trim().is_empty() {
            return Err(RegisterError::Message(format!(
                "{EXCEPTIONS_FILE}: entry {pos} ({short}): no reason"
            )));
        }
        if entry.verified != VERIFIED {
            return Err(RegisterError::Message(format!(
                "{EXCEPTIONS_FILE}: entry {pos} ({short}): verified is {:?}; the only claim is {VERIFIED:?}",
                entry.verified
            )));
        }
        if !seen.insert(entry.commit.as_str()) {
            return Err(RegisterError::Message(format!(
                "{EXCEPTIONS_FILE}: entry {pos}: {} is listed twice",
                entry.commit
            )));
        }
    }
    Ok(list)
}

pub(crate) fn stale_exceptions(repo: &Repo, list: &[Exception]) -> Vec<String> {
    let mut out = Vec::new();
    for entry in list {
        if repo
            .git(&["merge-base", "--is-ancestor", &entry.commit, "HEAD"])
            .is_err()
        {
            out.push(format!(
                "{EXCEPTIONS_FILE}: {} is not an ancestor of HEAD, so the exception is stale; remove it",
                entry.commit
            ));
        }
    }
    out
}
