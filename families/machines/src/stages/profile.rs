//! Per-instance staged guest provisioning profile supplied by the composition root. The family
//! never inspects provider kind names; the root tells it which stage flow, guest user, host
//! paths and base refresh strategy an instance uses.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use sw_compute::{Action, Clock, ProcessRunner, ProviderError, ProviderRefusal, reason};

use crate::provisioning::Step;
use crate::stages::{LifecycleKind, LifecycleRequest, Stage};

/// Default repository manifest when no workload pack overrides it.
const REPOS_TXT: &str = "";

/// One repository entry from a workload repository manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RepoEntry {
    pub(crate) path: String,
    pub(crate) gitlab_path: String,
}

/// Parses the embedded managed guest repository manifest.
pub(crate) fn manifest_entries() -> Vec<RepoEntry> {
    REPOS_TXT
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            let mut parts = trimmed.split_whitespace();
            let path = parts.next()?.to_owned();
            let gitlab_path = parts.next()?.to_owned();
            Some(RepoEntry { path, gitlab_path })
        })
        .collect()
}

/// Which stage flow a managed guest instance executes after creating/starting a machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvisionFlow {
    /// Single-script guest provisioning: `database -> credentials -> companion -> services`.
    /// Base refresh delegates to `base_refresh_program` (the host runtime's base builder).
    SingleScript,
    /// Phased seed-disk provisioning: `credentials -> companion -> repositories -> build -> stack`.
    /// Base refresh runs on a disposable maintenance machine over the instance's verbs.
    PhasedSeed,
}

impl ProvisionFlow {
    pub(crate) fn provision_stages(self) -> &'static [Stage] {
        match self {
            ProvisionFlow::SingleScript => &[
                Stage::Credentials,
                Stage::Companion,
                Stage::Database,
                Stage::Services,
            ],
            ProvisionFlow::PhasedSeed => &[
                Stage::Credentials,
                Stage::Companion,
                Stage::Repositories,
                Stage::Build,
                Stage::Stack,
            ],
        }
    }

    pub(crate) fn is_base(self, machine: &str) -> bool {
        match self {
            ProvisionFlow::SingleScript => machine == "base",
            ProvisionFlow::PhasedSeed => machine == "base",
        }
    }

    pub(crate) fn default_seed(self) -> Option<&'static str> {
        match self {
            ProvisionFlow::SingleScript => None,
            ProvisionFlow::PhasedSeed => Some("base"),
        }
    }
}

/// Configuration for running staged guest provisioning stages on one instance over its verbs.
#[derive(Clone)]
pub struct GuestProfile {
    pub flow: ProvisionFlow,
    /// Value passed as `SOMEWHERE_BACKEND` and stored in `provenance.json`'s `backend` field.
    pub backend_label: String,
    /// Default Linux user inside guests (e.g. `"dev"` or host `$USER`).
    pub guest_user: String,
    /// Host home directory holding credentials, `~/.ssh/known_hosts`, and `~/.local/bin/forge`.
    pub home_dir: PathBuf,
    /// Host `.env` file pushed into guests (default `<home>/Development/somewhere/.env`).
    pub env_file: PathBuf,
    /// Optional GitLab SSH base URL (e.g. `ssh://git@gitlab.example.com:2222`).
    pub gitlab_ssh_base_url: Option<String>,
    /// Optional host bridge alias for `SOMEWHERE_HOST_ALIAS` / `SOMEWHERE_SOCKS_PROXY`.
    pub host_alias: Option<String>,
    /// Optional base OCI image reference recorded in `provenance.json`.
    pub base_image: Option<String>,
    /// Optional host directory holding stored seed disks for `PhasedSeed` base refresh.
    pub seeds_dir: Option<PathBuf>,
    /// Version and commit stamped into `provenance.json`.
    pub sw_version: String,
    pub sw_commit: String,
    /// Sibling runtime executable invoked for `SingleScript` `Stage::Base` (decision 7).
    pub base_refresh_program: Option<PathBuf>,
    /// Daemon config file passed as `--config` to `base_refresh_program`.
    pub config_path: Option<PathBuf>,
    /// Host process runner for `ssh-keygen -F` and `base_refresh_program`.
    pub process: Option<Arc<dyn ProcessRunner>>,
    /// Clock for timestamps and database retry waits.
    pub clock: Arc<dyn Clock>,
    /// Additional `FORGE_*` environment variables passed into guest provisioning scripts.
    pub provision_env: BTreeMap<String, String>,
    /// URL host suffix (e.g. `"somewhere.local"` or host suffix) for `SOMEWHERE_URL_HOST`.
    pub url_domain: Option<String>,
}

impl std::fmt::Debug for GuestProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestProfile")
            .field("flow", &self.flow)
            .field("backend_label", &self.backend_label)
            .field("guest_user", &self.guest_user)
            .field("home_dir", &self.home_dir)
            .finish_non_exhaustive()
    }
}

/// Validates a branch name against unsafe shell or Git metacharacters.
pub(crate) fn safe_branch(branch: &str) -> bool {
    if branch.is_empty() || branch.starts_with('-') || branch.contains("..") {
        return false;
    }
    branch
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
}

/// Resolves a named resource profile (`standard` or `solver`) to `(cpus, memory_mib)`.
pub(crate) fn resource_profile_sizing(name: &str) -> Option<(u32, u32)> {
    match name {
        "standard" => Some((8, 12_288)),
        "solver" => Some((16, 24_576)),
        _ => None,
    }
}

fn refuse_request(
    action: Action,
    machine: &str,
    constraint: &str,
    message: impl Into<String>,
) -> ProviderError {
    ProviderRefusal::new(reason::SW_PROVIDER_ACTION_UNSUPPORTED, message)
        .action(action)
        .resource(machine)
        .constraint(constraint)
        .into()
}

impl GuestProfile {
    /// Pure step plan for `request` on an instance configured with this profile.
    pub(crate) fn plan(
        &self,
        request: &LifecycleRequest,
        reverts: bool,
    ) -> Result<Vec<Step>, ProviderError> {
        let machine = request.machine.as_str();
        if let Some(branch) = request.branch.as_deref()
            && !branch.is_empty()
            && !safe_branch(branch)
        {
            return Err(refuse_request(
                Action::named(request.operation.as_str()),
                machine,
                "branch: safe git branch name",
                format!(
                    "branch {branch:?} contains characters unsafe for Git or shell provisioning"
                ),
            ));
        }
        match request.operation {
            LifecycleKind::Create => {
                if request.repair {
                    return Err(refuse_request(
                        Action::CREATE,
                        machine,
                        "repair: provision only",
                        "repair applies to provisioning an existing machine; create it, then provision it with repair",
                    ));
                }
                if self.flow == ProvisionFlow::PhasedSeed && request.refresh_db {
                    return Err(refuse_request(
                        Action::CREATE,
                        machine,
                        "refresh_db: unsupported on seed-based instances",
                        "seed-based tickets copy the local database from their seed; refresh_db is not supported",
                    ));
                }
                if self.flow == ProvisionFlow::SingleScript
                    && (request.seed.is_some() || request.offline)
                {
                    return Err(refuse_request(
                        Action::CREATE,
                        machine,
                        "seed/offline: seed-based instances only",
                        "seed and offline are supported only on seed-based instances",
                    ));
                }
                if let Some(rp) = request.resource_profile.as_deref()
                    && resource_profile_sizing(rp).is_none()
                {
                    return Err(refuse_request(
                        Action::CREATE,
                        machine,
                        "resource_profile: standard or solver",
                        format!("unknown resource_profile {rp:?}; choose standard or solver"),
                    ));
                }
                if request.from.is_some() {
                    return Ok(vec![Step::Stage(Stage::Machine), Step::Start]);
                }
                let mut steps = vec![Step::Stage(Stage::Machine), Step::Start];
                steps.extend(
                    self.flow
                        .provision_stages()
                        .iter()
                        .copied()
                        .map(Step::Stage),
                );
                Ok(steps)
            }
            LifecycleKind::Provision => {
                if self.flow == ProvisionFlow::PhasedSeed && request.refresh_db {
                    return Err(refuse_request(
                        Action::named("provision"),
                        machine,
                        "refresh_db: unsupported on seed-based instances",
                        "seed-based tickets copy the local database from their seed; refresh_db is not supported",
                    ));
                }
                if self.flow == ProvisionFlow::SingleScript
                    && (request.seed.is_some() || request.offline)
                {
                    return Err(refuse_request(
                        Action::named("provision"),
                        machine,
                        "seed/offline: seed-based instances only",
                        "seed and offline are supported only on seed-based instances",
                    ));
                }
                if self.flow.is_base(machine) {
                    return Err(refuse_request(
                        Action::named("provision"),
                        machine,
                        "machine: ticket machine",
                        format!("{machine} is the base and cannot be provisioned as a ticket"),
                    ));
                }
                Ok(self
                    .flow
                    .provision_stages()
                    .iter()
                    .copied()
                    .map(Step::Stage)
                    .collect())
            }
            LifecycleKind::Refresh => {
                if self.flow.is_base(machine) {
                    return Ok(vec![Step::Stage(Stage::Base)]);
                }
                if request.refresh_db {
                    if self.flow == ProvisionFlow::PhasedSeed {
                        return Err(refuse_request(
                            Action::named("refresh"),
                            machine,
                            "refresh_db: unsupported on seed-based instances",
                            "seed-based tickets copy the local database from their seed; refresh_db is not supported",
                        ));
                    }
                    if reverts {
                        return Ok(vec![
                            Step::Stop,
                            Step::Checkpoint,
                            Step::Start,
                            Step::Stage(Stage::Repositories),
                        ]);
                    }
                }
                Ok(vec![Step::Stage(Stage::Repositories)])
            }
        }
    }

    /// Branch normalised for provisioning (`master` when omitted).
    pub(crate) fn branch_of(request: &LifecycleRequest) -> String {
        let raw = request.branch.as_deref().unwrap_or("").trim();
        if raw.is_empty() {
            "master".to_owned()
        } else {
            raw.to_owned()
        }
    }

    /// Guest home path `/home/<guest_user>`.
    pub(crate) fn guest_home(&self) -> String {
        format!("/home/{}", self.guest_user)
    }

    /// Guest provisioning bundle path `/home/<guest_user>/.cache/somewhere/provision`.
    pub(crate) fn guest_bundle_dir(&self) -> String {
        format!("{}/.cache/somewhere/provision", self.guest_home())
    }
}
