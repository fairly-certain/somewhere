//! Repository manifest parsing and bare git mirror state machine & sync
//! (`runtime/internal/repository` and `runtime/internal/gitmirror`).

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::fs;
use crate::process::{CommandRunner, CommandSpec};

/// One entry in the shared repository manifest (`repository.Entry`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoEntry {
    pub path: String,
    pub gitlab_path: String,
    pub seed_path: String,
}

/// Ordered, duplicate-free repository inventory (`repository.Manifest`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepoManifest {
    entries: Vec<RepoEntry>,
}

impl RepoManifest {
    /// Parses a whitespace-delimited manifest (`path gitlab_path seed_path`).
    pub fn parse(data: &str) -> CoreResult<Self> {
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        for (idx, raw) in data.lines().enumerate() {
            let line_no = idx + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() != 3 {
                return Err(CoreError::invalid(
                    "SW_REPOSITORY_MANIFEST_INVALID",
                    format!(
                        "manifest line {line_no} must contain path, GitLab path, and seed path"
                    ),
                ));
            }
            let entry = RepoEntry {
                path: fields[0].to_owned(),
                gitlab_path: fields[1].to_owned(),
                seed_path: fields[2].to_owned(),
            };
            validate_relative(&entry.path, false)?;
            validate_relative(&entry.gitlab_path, false)?;
            validate_relative(&entry.seed_path, true)?;
            if !seen.insert(entry.path.clone()) {
                return Err(CoreError::invalid(
                    "SW_REPOSITORY_MANIFEST_INVALID",
                    format!("duplicate repository path {:?}", entry.path),
                ));
            }
            entries.push(entry);
        }
        Ok(Self { entries })
    }

    pub fn entries(&self) -> &[RepoEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn find(&self, path: &str) -> Option<&RepoEntry> {
        self.entries.iter().find(|e| e.path == path)
    }

    /// Resolves a repository by exact manifest path or unique directory basename.
    pub fn resolve(&self, value: &str) -> CoreResult<&RepoEntry> {
        let trimmed = value.trim();
        if let Some(entry) = self.find(trimmed) {
            return Ok(entry);
        }
        let matches: Vec<&RepoEntry> = self
            .entries
            .iter()
            .filter(|e| {
                Path::new(&e.path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case(trimmed))
            })
            .collect();
        match matches.as_slice() {
            [only] => Ok(*only),
            [] => Err(CoreError::invalid(
                "SW_REPOSITORY_REFERENCE_INVALID",
                format!("repository or alias {trimmed:?} is not in the manifest"),
            )),
            many => {
                let paths: Vec<&str> = many.iter().map(|e| e.path.as_str()).collect();
                Err(CoreError::invalid(
                    "SW_REPOSITORY_REFERENCE_AMBIGUOUS",
                    format!("repository alias {trimmed:?} matches: {}", paths.join(", ")),
                ))
            }
        }
    }
}

fn validate_relative(value: &str, allow_parent: bool) -> CoreResult<()> {
    if value.is_empty() || Path::new(value).is_absolute() {
        return Err(CoreError::invalid(
            "SW_REPOSITORY_MANIFEST_INVALID",
            format!("path must be clean and relative: {value:?}"),
        ));
    }
    let mut depth = if allow_parent { 1isize } else { 0isize };
    for comp in Path::new(value).components() {
        match comp {
            Component::Normal(_) => depth += 1,
            Component::ParentDir if allow_parent => {
                depth -= 1;
                if depth < 0 {
                    return Err(CoreError::invalid(
                        "SW_REPOSITORY_MANIFEST_INVALID",
                        format!("seed path escapes apps root: {value:?}"),
                    ));
                }
            }
            _ => {
                return Err(CoreError::invalid(
                    "SW_REPOSITORY_MANIFEST_INVALID",
                    format!("path contains forbidden component: {value:?}"),
                ));
            }
        }
    }
    Ok(())
}

/// Mirror lifecycle state (`gitmirror.State`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MirrorState {
    Absent,
    Cloning,
    Current,
    Stale,
    Failed,
}

/// Mirror lifecycle event (`gitmirror.Event`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MirrorEvent {
    CloneStarted,
    Fetched,
    AttemptFailed,
    Aged,
    Lost,
}

/// Transitions mirror state according to `gitmirror.Next`.
pub fn next_mirror_state(from: MirrorState, event: MirrorEvent) -> CoreResult<MirrorState> {
    let next = match (from, event) {
        (
            MirrorState::Absent | MirrorState::Cloning | MirrorState::Failed,
            MirrorEvent::CloneStarted,
        ) => MirrorState::Cloning,
        (
            MirrorState::Cloning | MirrorState::Current | MirrorState::Stale | MirrorState::Failed,
            MirrorEvent::Fetched,
        ) => MirrorState::Current,
        (_, MirrorEvent::AttemptFailed) => MirrorState::Failed,
        (MirrorState::Current | MirrorState::Stale, MirrorEvent::Aged) => MirrorState::Stale,
        (MirrorState::Current | MirrorState::Stale, MirrorEvent::Lost) => MirrorState::Absent,
        _ => {
            return Err(CoreError::invalid(
                "SW_MIRROR_TRANSITION_INVALID",
                format!("mirror state {from:?} has no transition on {event:?}"),
            ));
        }
    };
    Ok(next)
}

/// Computes the bare mirror directory path for `repo_path` under `root`.
pub fn mirror_dir(root: &Path, repo_path: &str) -> CoreResult<PathBuf> {
    validate_relative(repo_path, false)?;
    Ok(root.join(format!("{repo_path}.git")))
}

/// Validates a Git ref name (rejects empty, control chars, `..`, trailing `.lock`, leading `-`).
pub fn validate_git_ref(ref_name: &str) -> CoreResult<()> {
    if ref_name.is_empty()
        || ref_name.starts_with('-')
        || ref_name.starts_with('/')
        || ref_name.ends_with('/')
        || ref_name.ends_with(".lock")
        || ref_name.contains("..")
        || ref_name.contains("//")
        || ref_name.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || ref_name.contains(['~', '^', ':', '?', '*', '[', '\\'])
    {
        return Err(CoreError::invalid(
            "SW_GIT_REF_INVALID",
            format!("invalid git ref name: {ref_name:?}"),
        ));
    }
    Ok(())
}

/// Clones or fetches a bare Git mirror using `runner`.
pub fn sync_bare_mirror(
    runner: &dyn CommandRunner,
    remote_url: &str,
    dest: &Path,
) -> CoreResult<MirrorState> {
    if dest.join("HEAD").is_file() {
        let spec = CommandSpec::new("git")
            .arg("-C")
            .arg(dest)
            .args(["fetch", "--prune", "origin"]);
        let out = runner.run(&spec)?;
        if !out.success {
            return Err(CoreError::process(
                "SW_GIT_FETCH_FAILED",
                format!(
                    "git fetch failed for {}: {}",
                    dest.display(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            ));
        }
        return Ok(MirrorState::Current);
    }
    if let Some(parent) = dest.parent() {
        fs::ensure_dir(parent, 0o700)?;
    }
    let spec = CommandSpec::new("git")
        .args(["clone", "--mirror", remote_url])
        .arg(dest);
    let out = runner.run(&spec)?;
    if !out.success {
        return Err(CoreError::process(
            "SW_GIT_CLONE_FAILED",
            format!(
                "git clone --mirror failed for {remote_url}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    Ok(MirrorState::Current)
}
