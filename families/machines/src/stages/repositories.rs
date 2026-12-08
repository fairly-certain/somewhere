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

/// POSIX shell script that refreshes every git repository under `$HOME/workspace` and
/// `$HOME/stack` using the host's local Git mirror when reachable and an ephemeral SSH
/// `ControlMaster` socket with bounded parallel workers otherwise.
///
/// When the host mirror is reachable and the target branch is a default branch (`master` or
/// `main`), no upstream SSH connection is needed so every repository runs in parallel right away
/// (`xargs -P 12`). Otherwise the first repository runs serially to warm the SSH `ControlMaster`
/// connection without a thundering herd and the remaining repositories run in parallel (`xargs -P 8`,
/// falling back to serial execution when `xargs -P` is unavailable). The `EXIT` trap tears down any
/// live mux masters before removing the temporary directory so the background `ControlPersist` helper
/// never holds guest stdout/stderr open.
pub(crate) const REFRESH_REPOSITORIES_SCRIPT: &str = r#"set -eu
branch="$1"
mux_base="${TMPDIR:-/tmp}"
if [ "${#mux_base}" -gt 40 ]; then
  mux_base="/tmp"
fi
mux_dir=$(mktemp -d "$mux_base/swr.XXXXXX")
list_file=$(mktemp "${TMPDIR:-/tmp}/sw-refresh-repos.XXXXXX")
cleanup() {
  if command -v ssh >/dev/null 2>&1; then
    for s in "$mux_dir"/*; do
      [ -S "$s" ] && ssh -S "$s" -O exit _ </dev/null >/dev/null 2>&1 || true
    done
  fi
  rm -rf "$mux_dir" "$list_file"
}
trap cleanup EXIT

if [ -z "${SOMEWHERE_HOST_ALIAS:-}" ] && [ -r "$HOME/.config/somewhere/machine.env" ]; then
  host_line=$(grep -m1 '^SOMEWHERE_HOST_ALIAS=' "$HOME/.config/somewhere/machine.env" 2>/dev/null || true)
  host_val="${host_line#SOMEWHERE_HOST_ALIAS=}"
  host_val="${host_val#\"}"
  host_val="${host_val%\"}"
  host_val="${host_val#\'}"
  host_val="${host_val%\'}"
  if [ -n "$host_val" ]; then
    SOMEWHERE_HOST_ALIAS="$host_val"
  fi
fi

if [ -z "${GIT_SSH_COMMAND:-}" ] && command -v ssh >/dev/null 2>&1; then
  export GIT_SSH_COMMAND="ssh -o ControlMaster=auto -o ControlPersist=30s -o ControlPath=$mux_dir/%C"
fi

case "${SOMEWHERE_GIT_MIRROR:-}" in
  off) mirror_base="" ;;
  "") mirror_base="git://${SOMEWHERE_HOST_ALIAS:-host.somewhere.internal}" ;;
  *) mirror_base="${SOMEWHERE_GIT_MIRROR%/}" ;;
esac

for root in "$HOME/workspace" "$HOME/stack"; do
  [ -d "$root" ] || continue
  find "$root" -maxdepth 4 -name .git -not -path '*/node_modules/*' >>"$list_file" 2>/dev/null || true
done

[ -s "$list_file" ] || exit 0

origin_rel() {
  u="$1"
  case "$u" in
    ssh://*/*|http://*/*|https://*/*|git://*/*)
      r="${u#*://}"
      r="${r#*/}"
      ;;
    *:*/*)
      r="${u#*:}"
      ;;
    *) return 1 ;;
  esac
  r="${r#/}"
  case "$r" in
    *.git) printf '%s' "$r" ;;
    *) printf '%s.git' "$r" ;;
  esac
}

first_gitdir=""
IFS= read -r first_gitdir <"$list_file" || true

mirror_ok=0
if [ -n "$mirror_base" ]; then
  probed=0
  while IFS= read -r probe_gitdir; do
    [ -n "$probe_gitdir" ] || continue
    probe_url=$(git -C "$(dirname "$probe_gitdir")" remote get-url origin 2>/dev/null || true)
    if probe_rel=$(origin_rel "$probe_url" 2>/dev/null) && [ -n "$probe_rel" ]; then
      probed=$((probed + 1))
      if command -v timeout >/dev/null 2>&1; then
        if timeout 2 git ls-remote "$mirror_base/$probe_rel" HEAD </dev/null >/dev/null 2>&1; then
          mirror_ok=1
          break
        fi
      else
        if git ls-remote "$mirror_base/$probe_rel" HEAD </dev/null >/dev/null 2>&1; then
          mirror_ok=1
          break
        fi
      fi
      [ "$probed" -ge 3 ] && break
    fi
  done <"$list_file"
fi

worker='
  branch="$1"
  mirror_ok="$2"
  mirror_base="$3"
  shift 3
  origin_rel() {
    u="$1"
    case "$u" in
      ssh://*/*|http://*/*|https://*/*|git://*/*) r="${u#*://}"; r="${r#*/}" ;;
      *:*/*) r="${u#*:}" ;;
      *) return 1 ;;
    esac
    r="${r#/}"
    case "$r" in *.git) printf "%s" "$r" ;; *) printf "%s.git" "$r" ;; esac
  }
  for gitdir in "$@"; do
    repo=$(dirname "$gitdir")
    cur=$(git -C "$repo" rev-parse --abbrev-ref HEAD 2>/dev/null || true)
    fetched_mirror=0
    if [ "$mirror_ok" = 1 ]; then
      url=$(git -C "$repo" remote get-url origin 2>/dev/null || true)
      if rel=$(origin_rel "$url" 2>/dev/null) && [ -n "$rel" ]; then
        defaults="master main"
        if [ "$cur" = main ]; then
          defaults="main master"
        fi
        for d in $defaults; do
          if git -C "$repo" fetch -q --no-tags "$mirror_base/$rel" "+refs/heads/$d:refs/remotes/origin/$d" </dev/null >/dev/null 2>&1; then
            fetched_mirror=1
            break
          fi
        done
        if [ "$fetched_mirror" = 1 ] && [ "$branch" != master ] && [ "$branch" != main ]; then
          git -C "$repo" fetch -q --no-tags "$mirror_base/$rel" "+refs/heads/$branch:refs/remotes/origin/$branch" </dev/null >/dev/null 2>&1 || true
          want=$(git -C "$repo" ls-remote origin "refs/heads/$branch" </dev/null 2>/dev/null | cut -f1)
          have=$(git -C "$repo" rev-parse -q --verify "refs/remotes/origin/$branch" 2>/dev/null || true)
          if [ -n "$want" ] && [ "$want" != "$have" ]; then
            git -C "$repo" fetch -q --no-tags origin "+refs/heads/$branch:refs/remotes/origin/$branch" </dev/null >/dev/null 2>&1 || true
          fi
        fi
      fi
    fi
    if [ "$fetched_mirror" = 0 ]; then
      git -C "$repo" fetch --no-tags --prune origin </dev/null >/dev/null 2>&1 || true
    fi
    if [ "$cur" != "$branch" ]; then
      if git -C "$repo" checkout -q "$branch" </dev/null >/dev/null 2>&1 \
        || git -C "$repo" checkout -q -t "origin/$branch" </dev/null >/dev/null 2>&1; then
        cur="$branch"
      fi
    fi
    if [ -n "$cur" ] && [ "$cur" != "HEAD" ]; then
      head_oid=$(git -C "$repo" rev-parse -q --verify HEAD 2>/dev/null || true)
      remote_oid=$(git -C "$repo" rev-parse -q --verify "refs/remotes/origin/$cur" 2>/dev/null || true)
      if [ -n "$remote_oid" ] && [ "$head_oid" != "$remote_oid" ]; then
        git -C "$repo" merge -q --ff-only "origin/$cur" </dev/null >/dev/null 2>&1 || true
      fi
    fi
  done
'

# Mirror-only default-branch refreshes need no SSH ControlMaster warmup; fan out every repo at once.
if [ "$mirror_ok" = 1 ] && { [ "$branch" = master ] || [ "$branch" = main ]; }; then
  if printf 'a\0' | xargs -0 -P 2 -n 1 true >/dev/null 2>&1; then
    tr '\n' '\0' <"$list_file" | xargs -0 -P 12 -n 1 sh -c "$worker" _ "$branch" "$mirror_ok" "$mirror_base"
  else
    while IFS= read -r gitdir; do
      [ -n "$gitdir" ] || continue
      sh -c "$worker" _ "$branch" "$mirror_ok" "$mirror_base" "$gitdir"
    done <"$list_file"
  fi
  exit 0
fi

if [ -n "$first_gitdir" ]; then
  sh -c "$worker" _ "$branch" "$mirror_ok" "$mirror_base" "$first_gitdir"
fi

total_count=$(wc -l <"$list_file" | tr -d ' \t\n')
[ "${total_count:-0}" -gt 1 ] || exit 0

if printf 'a\0' | xargs -0 -P 2 -n 1 true >/dev/null 2>&1; then
  tail -n +2 "$list_file" | tr '\n' '\0' | xargs -0 -P 8 -n 1 sh -c "$worker" _ "$branch" "$mirror_ok" "$mirror_base"
else
  tail -n +2 "$list_file" | while IFS= read -r gitdir; do
    [ -n "$gitdir" ] || continue
    sh -c "$worker" _ "$branch" "$mirror_ok" "$mirror_base" "$gitdir"
  done
fi"#;

/// Environment passed into `REFRESH_REPOSITORIES_SCRIPT` so the guest reaches the host Git mirror
/// directly instead of falling back to an unresolved default hostname and fetching over VPN SSH.
pub(crate) fn refresh_environment(profile: &GuestProfile) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    if let Some(alias) = profile.host_alias.as_deref()
        && !alias.is_empty()
    {
        env.insert("SOMEWHERE_HOST_ALIAS".into(), alias.to_owned());
    }
    if let Some(mirror) = profile.provision_env.get("SOMEWHERE_GIT_MIRROR") {
        env.insert("SOMEWHERE_GIT_MIRROR".into(), mirror.clone());
    }
    env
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
        let env = refresh_environment(profile);
        guest_io::run_checked(
            executor,
            op,
            &request.machine,
            vec![
                "sh".into(),
                "-c".into(),
                REFRESH_REPOSITORIES_SCRIPT.into(),
                "refresh-repos".into(),
                branch.clone(),
            ],
            env,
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

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;

    use super::REFRESH_REPOSITORIES_SCRIPT;

    fn run_git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} in {} failed: {}",
            args,
            dir.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    #[test]
    fn refresh_repositories_script_updates_multiple_repos_and_cleans_up() {
        let root = tempfile::tempdir().expect("tempdir");
        let home = root.path().join("home");
        let tmp = root.path().join("tmp");
        let stack = home.join("stack");
        std::fs::create_dir_all(&stack).expect("create stack dir");
        std::fs::create_dir_all(&tmp).expect("create tmp dir");

        let mut expected_heads = Vec::new();
        for idx in 0..4 {
            let name = format!("repo-{idx}");
            let bare = root.path().join(format!("{name}.git"));
            let seed = root.path().join(format!("{name}-seed"));
            let clone = stack.join(&name);

            std::fs::create_dir_all(&bare).expect("create bare");
            run_git(&bare, &["init", "--bare", "-b", "main"]);

            std::fs::create_dir_all(&seed).expect("create seed");
            run_git(&seed, &["init", "-b", "main"]);
            run_git(
                &seed,
                &["remote", "add", "origin", bare.to_str().expect("utf8")],
            );
            std::fs::write(seed.join("file.txt"), format!("v1-{idx}\n")).expect("write v1");
            run_git(&seed, &["add", "file.txt"]);
            run_git(&seed, &["commit", "-m", "v1"]);
            run_git(&seed, &["push", "-u", "origin", "main"]);

            // Clone into guest stack at v1.
            run_git(&stack, &["clone", bare.to_str().expect("utf8"), &name]);

            // Advance origin on main, and add the ticket branch on repo-2.
            if idx == 2 {
                run_git(&seed, &["checkout", "-b", "INT-1234"]);
                std::fs::write(seed.join("file.txt"), "ticket-v2\n").expect("write ticket");
                run_git(&seed, &["add", "file.txt"]);
                run_git(&seed, &["commit", "-m", "ticket"]);
                run_git(&seed, &["push", "-u", "origin", "INT-1234"]);
                let head = run_git(&seed, &["rev-parse", "HEAD"]);
                expected_heads.push((clone, "INT-1234".to_owned(), head));
            } else {
                std::fs::write(seed.join("file.txt"), format!("v2-{idx}\n")).expect("write v2");
                run_git(&seed, &["add", "file.txt"]);
                run_git(&seed, &["commit", "-m", "v2"]);
                run_git(&seed, &["push", "origin", "main"]);
                let head = run_git(&seed, &["rev-parse", "HEAD"]);
                expected_heads.push((clone, "main".to_owned(), head));
            }
        }

        let status = Command::new("sh")
            .args([
                "-c",
                REFRESH_REPOSITORIES_SCRIPT,
                "refresh-repos",
                "INT-1234",
            ])
            .env("HOME", &home)
            .env("TMPDIR", &tmp)
            .status()
            .expect("run refresh script");
        assert!(status.success(), "refresh script exited with {status}");

        for (clone, want_branch, want_head) in expected_heads {
            assert_eq!(
                run_git(&clone, &["rev-parse", "--abbrev-ref", "HEAD"]),
                want_branch,
                "branch mismatch in {}",
                clone.display()
            );
            assert_eq!(
                run_git(&clone, &["rev-parse", "HEAD"]),
                want_head,
                "HEAD mismatch in {}",
                clone.display()
            );
        }

        let leftovers: Vec<_> = std::fs::read_dir(&tmp)
            .expect("read tmp")
            .filter_map(Result::ok)
            .collect();
        assert!(
            leftovers.is_empty(),
            "expected no temp files left behind, found {leftovers:?}"
        );
    }

    #[test]
    fn refresh_environment_forwards_host_alias_and_git_mirror() {
        let clock = std::sync::Arc::new(sw_compute::ManualClock::new(jiff::Timestamp::UNIX_EPOCH));
        let mut profile = super::GuestProfile {
            flow: super::ProvisionFlow::SingleScript,
            backend_label: "firecracker".into(),
            guest_user: "dev".into(),
            home_dir: std::path::PathBuf::from("/tmp"),
            env_file: std::path::PathBuf::from("/tmp/.env"),
            gitlab_ssh_base_url: None,
            host_alias: Some("172.30.240.1".into()),
            base_image: None,
            seeds_dir: None,
            sw_version: "dev".into(),
            sw_commit: "abc".into(),
            base_refresh_program: None,
            config_path: None,
            process: None,
            clock,
            provision_env: std::collections::BTreeMap::from([
                ("SOMEWHERE_GIT_MIRROR".into(), "git://172.30.240.1".into()),
                ("UNRELATED".into(), "ignored".into()),
            ]),
            url_domain: None,
        };
        let env = super::refresh_environment(&profile);
        assert_eq!(
            env.get("SOMEWHERE_HOST_ALIAS").map(String::as_str),
            Some("172.30.240.1")
        );
        assert_eq!(
            env.get("SOMEWHERE_GIT_MIRROR").map(String::as_str),
            Some("git://172.30.240.1")
        );
        assert!(!env.contains_key("UNRELATED"));

        profile.host_alias = Some(String::new());
        profile.provision_env.clear();
        assert!(super::refresh_environment(&profile).is_empty());
    }
}
