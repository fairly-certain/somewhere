//! Bare Git mirror storage, durable record I/O, and direct `git` execution for
//! `gitlab.mirror.refresh.v1`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use sw_compute::{Clock, ProcessRequest, ProcessRunner};

/// Resolves the Git mirror SSH base URL from explicit config or Context `integrations`.
/// Returns `None` when unconfigured (no organisation-specific default).
pub(super) fn resolve_gitlab_ssh_base(
    _context: Option<&str>,
    explicit: &str,
    integrations: Option<&sw_config::ContextIntegrationsConfig>,
) -> Option<String> {
    if !explicit.trim().is_empty() {
        return Some(explicit.trim().trim_end_matches('/').to_owned());
    }
    if let Some(url) = integrations
        .and_then(|i| i.gitlab_ssh_base_url.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(url.trim_end_matches('/').to_owned());
    }
    None
}
const DEFAULT_STALE_AFTER: SignedDuration = SignedDuration::from_hours(1);
const CLONE_TIMEOUT: SignedDuration = SignedDuration::from_hours(1);
const FETCH_TIMEOUT: SignedDuration = SignedDuration::from_mins(30);
const COMMAND_TIMEOUT: SignedDuration = SignedDuration::from_mins(2);
const OUTPUT_CAP: usize = 16 << 20;

/// Default empty repository manifest (populated by workload packs when configured).
pub(super) const MANIFEST: &str = "";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Entry {
    pub(super) path: String,
    pub(super) gitlab_path: String,
}

/// Parses `repos.txt` into manifest entries in file order.
pub(super) fn parse_manifest(text: &str) -> Result<Vec<Entry>, String> {
    let mut entries = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let (Some(path), Some(gitlab_path), Some(_seed), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(format!(
                "manifest line {} must contain path, GitLab path, and seed path",
                idx + 1
            ));
        };
        entries.push(Entry {
            path: path.to_owned(),
            gitlab_path: gitlab_path.to_owned(),
        });
    }
    Ok(entries)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum State {
    Absent,
    Cloning,
    Current,
    Stale,
    Failed,
}

/// Stored per-mirror metadata matching `cli/internal/gitmirror/store.go`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Record {
    pub(super) path: String,
    pub(super) gitlab_path: String,
    pub(super) state: State,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(super) default_branch: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(super) head: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) heads: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) fetched_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) attempted_at: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(super) error: String,
}

/// One repository's row folded into the `mirrors` View.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Outcome {
    pub(super) path: String,
    pub(super) gitlab_path: String,
    pub(super) previous: State,
    pub(super) state: State,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(super) default_branch: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(super) head: String,
    pub(super) moved: bool,
    pub(super) changed_refs: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) fetched_at: Option<String>,
    pub(super) seconds: f64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(super) error: String,
}

pub(super) struct Store {
    pub(super) runner: Arc<dyn ProcessRunner>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) root: PathBuf,
    pub(super) records: PathBuf,
    pub(super) base: Option<String>,
}

impl Store {
    fn mirror_path(&self, entry: &Entry) -> PathBuf {
        self.root.join(format!("{}.git", entry.gitlab_path))
    }

    fn record_path(&self, entry: &Entry) -> PathBuf {
        self.records.join(format!("{}.json", entry.gitlab_path))
    }

    fn url(&self, entry: &Entry) -> Result<String, String> {
        let Some(base) = &self.base else {
            return Err(
                "no gitlab.ssh_base_url or context integrations.gitlab_ssh_base_url configured"
                    .into(),
            );
        };
        Ok(format!("{base}/{}.git", entry.gitlab_path))
    }

    pub(super) fn read_record(&self, entry: &Entry) -> Record {
        let empty = Record {
            path: entry.path.clone(),
            gitlab_path: entry.gitlab_path.clone(),
            state: State::Absent,
            default_branch: String::new(),
            head: String::new(),
            heads: BTreeMap::new(),
            fetched_at: None,
            attempted_at: None,
            error: String::new(),
        };
        let Ok(bytes) = std::fs::read(self.record_path(entry)) else {
            return empty;
        };
        let Ok(mut record) = serde_json::from_slice::<Record>(&bytes) else {
            return Record {
                state: State::Failed,
                error: format!("mirror record {} is unreadable", entry.gitlab_path),
                ..empty
            };
        };
        if record.path != entry.path || record.gitlab_path != entry.gitlab_path {
            return Record {
                state: State::Failed,
                error: format!(
                    "mirror record {} names another repository",
                    entry.gitlab_path
                ),
                ..empty
            };
        }
        if record.state == State::Current
            && let Some(ts) = record
                .fetched_at
                .as_deref()
                .and_then(|s| s.parse::<Timestamp>().ok())
            && self.clock.now().duration_since(ts) > DEFAULT_STALE_AFTER
        {
            record.state = State::Stale;
        }
        record
    }

    pub(super) fn write_record(&self, entry: &Entry, record: &Record) -> Result<(), String> {
        let path = self.record_path(entry);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create record dir: {e}"))?;
        }
        let mut bytes =
            serde_json::to_vec_pretty(record).map_err(|e| format!("encode mirror record: {e}"))?;
        bytes.push(b'\n');
        sw_store::durable::replace(&path, &bytes)
            .map_err(|e| format!("write mirror record {}: {e}", path.display()))
    }

    async fn git(
        &self,
        timeout: SignedDuration,
        dir: Option<&Path>,
        args: &[&str],
    ) -> Result<String, String> {
        let mut argv: Vec<String> = Vec::with_capacity(args.len() + 16);
        if let Some(dir) = dir {
            argv.push("-C".into());
            argv.push(dir.display().to_string());
        }
        for opt in [
            "core.hooksPath=/dev/null",
            "core.fsmonitor=false",
            "core.sshCommand=ssh -o BatchMode=yes",
            "protocol.ext.allow=never",
            "protocol.file.allow=always",
            "fetch.fsckObjects=true",
            "transfer.fsckObjects=true",
        ] {
            argv.push("-c".into());
            argv.push(opt.into());
        }
        argv.extend(args.iter().map(|s| (*s).to_owned()));
        let output = self
            .runner
            .run(ProcessRequest {
                program: PathBuf::from("git"),
                args: argv,
                stdin: None,
                timeout,
                output_cap: OUTPUT_CAP,
            })
            .await
            .map_err(|e| format!("git {}: {e}", args.first().copied().unwrap_or("")))?;
        if output.status != 0 {
            let op = args.first().copied().unwrap_or("command");
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = last_git_line(&stderr);
            return Err(if detail.is_empty() {
                format!("git {op} failed with status {}", output.status)
            } else {
                format!("git {op} failed with status {}: {detail}", output.status)
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    pub(super) async fn fetch_one(&self, entry: &Entry, record: &mut Record) -> Result<(), String> {
        let final_dir = self.mirror_path(entry);
        let exists = final_dir.join("HEAD").is_file();
        let mut timeout = FETCH_TIMEOUT;
        let work_dir = if exists {
            final_dir.clone()
        } else {
            record.state = State::Cloning;
            record.heads.clear();
            record.head.clear();
            record.default_branch.clear();
            record.fetched_at = None;
            self.write_record(entry, record)?;
            let partial = PathBuf::from(format!("{}.partial", final_dir.display()));
            if partial.exists() {
                std::fs::remove_dir_all(&partial)
                    .map_err(|e| format!("remove partial mirror: {e}"))?;
            }
            if let Some(parent) = partial.parent() {
                std::fs::create_dir_all(parent).map_err(|e| format!("create mirror dir: {e}"))?;
            }
            let partial_str = partial.display().to_string();
            self.git(
                COMMAND_TIMEOUT,
                None,
                &["init", "--quiet", "--bare", "--template=", &partial_str],
            )
            .await?;
            let url = self.url(entry)?;
            let configs: &[&[&str]] = &[
                &["config", "remote.origin.url", &url],
                &[
                    "config",
                    "remote.origin.fetch",
                    "+refs/heads/*:refs/heads/*",
                ],
                &[
                    "config",
                    "--add",
                    "remote.origin.fetch",
                    "+refs/tags/*:refs/tags/*",
                ],
                &["config", "remote.origin.mirror", "true"],
                &["config", "uploadpack.allowReachableSHA1InWant", "true"],
                &["config", "uploadpack.allowFilter", "true"],
            ];
            for cfg in configs {
                self.git(COMMAND_TIMEOUT, Some(&partial), cfg).await?;
            }
            timeout = CLONE_TIMEOUT;
            partial
        };

        let advertisement = self
            .git(
                COMMAND_TIMEOUT,
                Some(&work_dir),
                &["ls-remote", "--symref", "origin", "HEAD"],
            )
            .await?;
        let branch = parse_default_branch(&advertisement)
            .ok_or_else(|| "GitLab advertised no default branch".to_owned())?;
        let ref_name = format!("refs/heads/{branch}");
        self.git(
            COMMAND_TIMEOUT,
            Some(&work_dir),
            &["check-ref-format", &ref_name],
        )
        .await
        .map_err(|_| "GitLab advertised an invalid default branch".to_owned())?;

        self.git(
            timeout,
            Some(&work_dir),
            &[
                "fetch",
                "--quiet",
                "--prune",
                "--no-write-fetch-head",
                "--no-recurse-submodules",
                "origin",
            ],
        )
        .await?;

        let commit_spec = format!("{ref_name}^{{commit}}");
        let head = self
            .git(
                COMMAND_TIMEOUT,
                Some(&work_dir),
                &["rev-parse", "--verify", "--quiet", &commit_spec],
            )
            .await
            .map_err(|_| format!("default branch {branch} is missing after the fetch"))?;
        self.git(
            COMMAND_TIMEOUT,
            Some(&work_dir),
            &["symbolic-ref", "HEAD", &ref_name],
        )
        .await?;
        let listing = self
            .git(
                COMMAND_TIMEOUT,
                Some(&work_dir),
                &[
                    "for-each-ref",
                    "--format=%(objectname) %(refname:strip=2)",
                    "refs/heads",
                ],
            )
            .await?;
        let heads = parse_branch_heads(&listing);

        if !exists {
            #[expect(
                clippy::disallowed_methods,
                reason = "debt(files): renames a fetched bare mirror directory into place"
            )]
            std::fs::rename(&work_dir, &final_dir)
                .map_err(|e| format!("move mirror into place: {e}"))?;
        }
        record.state = State::Current;
        record.default_branch = branch;
        record.head = head;
        record.heads = heads;
        record.fetched_at = Some(self.clock.now().to_string());
        record.error.clear();
        Ok(())
    }
}

fn parse_default_branch(advertisement: &str) -> Option<String> {
    for line in advertisement.lines() {
        if let Some(branch) = line
            .strip_prefix("ref: refs/heads/")
            .and_then(|rest| rest.strip_suffix("\tHEAD"))
            && !branch.is_empty()
        {
            return Some(branch.to_owned());
        }
    }
    None
}

fn parse_branch_heads(listing: &str) -> BTreeMap<String, String> {
    let mut heads = BTreeMap::new();
    for line in listing.lines() {
        if let Some((commit, name)) = line.split_once(' ')
            && !commit.is_empty()
            && !name.is_empty()
        {
            heads.insert(name.to_owned(), commit.to_owned());
        }
    }
    heads
}

pub(super) fn count_changed_refs(
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
) -> usize {
    let added_or_moved = after
        .iter()
        .filter(|(name, commit)| before.get(*name) != Some(*commit))
        .count();
    let removed = before
        .keys()
        .filter(|name| !after.contains_key(*name))
        .count();
    added_or_moved + removed
}

fn last_git_line(stderr: &str) -> String {
    let lines: Vec<&str> = stderr.trim().lines().collect();
    for raw in &lines {
        let line = raw.trim();
        let body = line.strip_prefix("remote:").unwrap_or(line).trim();
        if body.is_empty() || body.starts_with("===") {
            continue;
        }
        if line.starts_with("fatal:") || line.starts_with("error:") || line.starts_with("remote:") {
            return line.to_owned();
        }
    }
    lines
        .last()
        .map(|l| l.trim().to_owned())
        .unwrap_or_default()
}
