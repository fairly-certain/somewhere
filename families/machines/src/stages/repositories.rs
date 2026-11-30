//! `Stage::Repositories` and its lookup:
//! - On `Refresh`: fetches and fast-forwards git repositories under `$HOME/workspace` or
//!   `$HOME/stack` on their requested or default branch.
//! - On `PhasedSeed` create/provision: pushes the provisioning bundle, runs
//!   `provision-apple.sh prepare`, copies the host's trusted Git SSH host key, selects
//!   each manifest repository via `apple-repository.sh`, and records `provision-steps.json`.
//! - Lookup reads `provision-steps.json` and verifies each repository's checked-out branch
//!   and commit via `git rev-parse`.

use std::collections::BTreeMap;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_compute::{Executor, OperationContext, ProcessRequest, ProviderError, reason};

use crate::stages::guest_io;
use crate::stages::profile::{GuestProfile, ProvisionFlow, RepoEntry, manifest_entries};
use crate::stages::services::provision_environment;
use crate::stages::{LifecycleKind, LifecycleRequest, Stage, StageLookup, StageReport};

const PROVISION_STEPS_PATH: &str = ".config/somewhere/provision-steps.json";
const STEP_REPOSITORIES: &str = "repositories";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct ProvisionSteps {
    pub(crate) branch: String,
    #[serde(default)]
    pub(crate) steps: BTreeMap<String, String>,
}

impl ProvisionSteps {
    pub(crate) fn done(&self, step: &str, branch: &str) -> bool {
        self.branch == branch && self.steps.get(step).is_some_and(|v| !v.is_empty())
    }

    pub(crate) fn clear(&mut self, branch: &str) {
        self.branch = branch.to_owned();
        self.steps.clear();
    }

    pub(crate) fn mark(&mut self, step: &str, at: String) {
        self.steps.insert(step.to_owned(), at);
    }
}

pub(crate) async fn read_provision_steps(
    executor: &dyn Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    machine: &str,
    branch: &str,
) -> ProvisionSteps {
    let remote = format!("{}/{PROVISION_STEPS_PATH}", profile.guest_home());
    let Ok(Some(bytes)) = guest_io::read_file(executor, op, machine, &remote).await else {
        return ProvisionSteps {
            branch: branch.to_owned(),
            steps: BTreeMap::new(),
        };
    };
    match serde_json::from_slice::<ProvisionSteps>(&bytes) {
        Ok(record) if record.branch == branch => record,
        _ => ProvisionSteps {
            branch: branch.to_owned(),
            steps: BTreeMap::new(),
        },
    }
}

pub(crate) async fn write_provision_steps(
    executor: &dyn Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    machine: &str,
    record: &ProvisionSteps,
) -> Result<(), ProviderError> {
    let mut bytes = serde_json::to_vec_pretty(record).map_err(|e| ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: format!("encode provision steps: {e}"),
    })?;
    bytes.push(b'\n');
    let remote = format!("{}/{PROVISION_STEPS_PATH}", profile.guest_home());
    guest_io::push_file(executor, op, machine, &remote, 0o600, bytes, false).await
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct RepoSelection {
    pub(crate) path: String,
    pub(crate) requested: String,
    pub(crate) selected: String,
    pub(crate) commit: String,
    pub(crate) source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) ref_source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) fallback_reason: String,
}

fn gitlab_host_and_port(ssh_base: &str) -> Result<(String, String), ProviderError> {
    let rest = ssh_base
        .strip_prefix("ssh://")
        .ok_or_else(|| ProviderError::Failed {
            reason: reason::SW_PROVIDER_CONFIGURATION,
            message: format!("GitLab SSH base URL {ssh_base:?} must start with ssh://"),
        })?;
    let authority = rest.split('/').next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = match host_port.split_once(':') {
        Some((h, p)) => (h.to_owned(), p.to_owned()),
        None => (host_port.to_owned(), "22".to_owned()),
    };
    if host.is_empty() {
        return Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_CONFIGURATION,
            message: format!("GitLab SSH base URL {ssh_base:?} names no host"),
        });
    }
    Ok((host, port))
}

async fn push_gitlab_host_key(
    executor: &dyn Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    machine: &str,
) -> Result<(), ProviderError> {
    let Some(base_url) = profile.gitlab_ssh_base_url.as_deref() else {
        return Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_CONFIGURATION,
            message: "GitLab SSH base URL is not configured".into(),
        });
    };
    let Some(process) = &profile.process else {
        return Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_CONFIGURATION,
            message: "no host process runner to extract GitLab SSH host key".into(),
        });
    };
    let (host, port) = gitlab_host_and_port(base_url)?;
    let lookup = if port == "22" {
        host.clone()
    } else {
        format!("[{host}]:{port}")
    };
    let known_hosts_host = profile.home_dir.join(".ssh/known_hosts");
    let out = process
        .run(ProcessRequest {
            program: std::path::PathBuf::from("ssh-keygen"),
            args: vec![
                "-F".into(),
                lookup,
                "-f".into(),
                known_hosts_host.display().to_string(),
            ],
            stdin: None,
            timeout: SignedDuration::from_secs(15),
            output_cap: 64 * 1024,
        })
        .await
        .map_err(|e| ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("ssh-keygen -F failed: {e}"),
        })?;
    if out.status != 0 {
        return Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: "host has no trusted GitLab SSH host key in ~/.ssh/known_hosts".into(),
        });
    }
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout)
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if lines.is_empty() {
        return Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: "no trusted GitLab SSH host key could be extracted".into(),
        });
    }
    let guest_known = format!("{}/.ssh/known_hosts.gitlab", profile.guest_home());
    let content = format!("{}\n", lines.join("\n"));
    guest_io::push_file(
        executor,
        op,
        machine,
        &guest_known,
        0o600,
        content.into_bytes(),
        false,
    )
    .await?;
    let config_path = format!("{}/.ssh/config", profile.guest_home());
    if !guest_io::guest_test(executor, op, machine, "-e", &config_path).await? {
        let cfg = format!(
            "Host {host}\n  UserKnownHostsFile {guest_known}\n  StrictHostKeyChecking yes\n"
        );
        guest_io::push_file(
            executor,
            op,
            machine,
            &config_path,
            0o600,
            cfg.into_bytes(),
            false,
        )
        .await?;
    }
    Ok(())
}

async fn provision_seed_repository(
    executor: &dyn Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    machine: &str,
    entry: &RepoEntry,
    branch: &str,
    offline: bool,
) -> Result<RepoSelection, ProviderError> {
    let base = profile
        .gitlab_ssh_base_url
        .as_deref()
        .map(|s| s.trim_end_matches('/'))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProviderError::Failed {
            reason: reason::SW_PROVIDER_CONFIGURATION,
            message: "GitLab SSH base URL is not configured".into(),
        })?;
    let url = format!("{base}/{}.git", entry.gitlab_path);
    let mode = if offline { "offline" } else { "online" };
    let script = format!("{}/guest/apple-repository.sh", profile.guest_bundle_dir());
    let out = guest_io::run_checked(
        executor,
        op,
        machine,
        vec![
            "bash".into(),
            script,
            entry.path.clone(),
            url,
            branch.to_owned(),
            mode.to_owned(),
        ],
        BTreeMap::new(),
        None,
        false,
        SignedDuration::from_mins(5),
        &format!("provision repository {}", entry.path),
    )
    .await?;
    let line = String::from_utf8_lossy(&out.stdout);
    let fields: Vec<&str> = line.trim().split('\t').collect();
    if fields.len() != 7 || fields[0] != entry.path || fields[1] != branch || fields[4] != mode {
        return Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!(
                "repository {} returned invalid branch report: {}",
                entry.path,
                line.trim()
            ),
        });
    }
    let fallback_reason = fields[6].strip_prefix('-').unwrap_or(fields[6]).to_owned();
    Ok(RepoSelection {
        path: entry.path.clone(),
        requested: branch.to_owned(),
        selected: fields[2].to_owned(),
        commit: fields[3].to_owned(),
        source: fields[4].to_owned(),
        ref_source: fields[5].to_owned(),
        fallback_reason,
    })
}

/// Runs `Stage::Repositories`.
pub(crate) async fn run_repositories(
    executor: &dyn Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    request: &LifecycleRequest,
) -> Result<StageReport, ProviderError> {
    let mut result = Map::new();
    result.insert("machine".into(), json!(request.machine));
    if request.operation == LifecycleKind::Refresh {
        let branch = GuestProfile::branch_of(request);
        let refresh_script = r#"set -eu
branch="$1"
for root in "$HOME/workspace" "$HOME/stack"; do
  [ -d "$root" ] || continue
  find "$root" -maxdepth 4 -name .git -not -path '*/node_modules/*' | while IFS= read -r gitdir; do
    repo=$(dirname "$gitdir")
    git -C "$repo" fetch --prune origin >/dev/null 2>&1 || true
    git -C "$repo" checkout -q "$branch" 2>/dev/null \
      || git -C "$repo" checkout -q -t "origin/$branch" 2>/dev/null \
      || true
    cur=$(git -C "$repo" rev-parse --abbrev-ref HEAD 2>/dev/null || true)
    if [ -n "$cur" ] && [ "$cur" != "HEAD" ]; then
      git -C "$repo" merge -q --ff-only "origin/$cur" >/dev/null 2>&1 || true
    fi
  done
done"#;
        guest_io::run_checked(
            executor,
            op,
            &request.machine,
            vec![
                "sh".into(),
                "-c".into(),
                refresh_script.into(),
                "refresh-repos".into(),
                branch.clone(),
            ],
            BTreeMap::new(),
            None,
            false,
            SignedDuration::from_mins(20),
            &format!("refresh repositories in {}", request.machine),
        )
        .await?;
        result.insert("branch".into(), json!(branch));
        return Ok(StageReport {
            stage: Stage::Repositories,
            ran: true,
            result,
        });
    }
    if profile.flow != ProvisionFlow::PhasedSeed {
        return Ok(StageReport {
            stage: Stage::Repositories,
            ran: false,
            result,
        });
    }
    let branch = GuestProfile::branch_of(request);
    guest_io::push_bundle(executor, op, &request.machine, &profile.guest_bundle_dir()).await?;
    let script = format!("{}/guest/provision-apple.sh", profile.guest_bundle_dir());
    let env = provision_environment(profile, request, &branch);
    guest_io::run_checked(
        executor,
        op,
        &request.machine,
        vec!["bash".into(), script, "prepare".into(), branch.clone()],
        env,
        None,
        false,
        SignedDuration::from_mins(10),
        &format!("prepare guest {}", request.machine),
    )
    .await?;
    if let Err(e) = push_gitlab_host_key(executor, profile, op, &request.machine).await
        && !request.offline
    {
        return Err(e);
    }
    let mut steps = read_provision_steps(executor, profile, op, &request.machine, &branch).await;
    if request.resume && steps.done(STEP_REPOSITORIES, &branch) {
        result.insert("resumed".into(), json!([STEP_REPOSITORIES]));
        return Ok(StageReport {
            stage: Stage::Repositories,
            ran: true,
            result,
        });
    }
    let mut selections: Vec<RepoSelection> = Vec::new();
    for entry in manifest_entries() {
        let selected = provision_seed_repository(
            executor,
            profile,
            op,
            &request.machine,
            &entry,
            &branch,
            request.offline,
        )
        .await?;
        selections.push(selected);
    }
    steps.mark(STEP_REPOSITORIES, profile.clock.now().to_string());
    let _ = write_provision_steps(executor, profile, op, &request.machine, &steps).await;
    result.insert("repositories".into(), json!(selections));
    Ok(StageReport {
        stage: Stage::Repositories,
        ran: true,
        result,
    })
}

/// Reconcile lookup for `Stage::Repositories`.
pub(crate) async fn lookup_repositories(
    executor: &dyn Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    request: &LifecycleRequest,
) -> Result<StageLookup, ProviderError> {
    if request.operation == LifecycleKind::Refresh || profile.flow != ProvisionFlow::PhasedSeed {
        return Ok(StageLookup::Absent {
            read: format!("{} repositories stage must run", request.machine),
        });
    }
    let branch = GuestProfile::branch_of(request);
    let steps = read_provision_steps(executor, profile, op, &request.machine, &branch).await;
    if !steps.done(STEP_REPOSITORIES, &branch) {
        return Ok(StageLookup::Absent {
            read: format!(
                "{} has no recorded repositories step for branch {branch}",
                request.machine
            ),
        });
    }
    let guest_stack = format!("{}/stack", profile.guest_home());
    let mut selections: Vec<Value> = Vec::new();
    for entry in manifest_entries() {
        let repo_path = format!("{guest_stack}/{}", entry.path);
        let out = guest_io::run_raw(
            executor,
            op,
            &request.machine,
            vec![
                "git".into(),
                "-C".into(),
                repo_path,
                "rev-parse".into(),
                "HEAD".into(),
                "--abbrev-ref".into(),
                "HEAD".into(),
            ],
            BTreeMap::new(),
            None,
            false,
            SignedDuration::from_secs(15),
        )
        .await?;
        if out.status != 0 {
            return Ok(StageLookup::Absent {
                read: format!(
                    "cannot read checkout of {} in {}",
                    entry.path, request.machine
                ),
            });
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let parts: Vec<&str> = text.split_whitespace().collect();
        if parts.len() != 2 {
            return Ok(StageLookup::Absent {
                read: format!("unexpected git rev-parse output for {}", entry.path),
            });
        }
        selections.push(json!(RepoSelection {
            path: entry.path,
            requested: branch.clone(),
            selected: parts[1].to_owned(),
            commit: parts[0].to_owned(),
            source: "checkout".into(),
            ref_source: String::new(),
            fallback_reason: String::new(),
        }));
    }
    let mut result = Map::new();
    result.insert("machine".into(), json!(request.machine));
    result.insert("branch".into(), json!(branch));
    result.insert("repositories".into(), Value::Array(selections));
    Ok(StageLookup::InPlace {
        report: StageReport {
            stage: Stage::Repositories,
            ran: true,
            result,
        },
    })
}
