//! `Stage::Services`, `Stage::Build`, `Stage::Stack`, and provenance stamping/lookup
//! (port of `cli/internal/machine/provisioning.go`, `provenance.go`, and `apple_dependencies.go`).

use std::collections::BTreeMap;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Map, json};
use sw_compute::{Executor, OperationContext, ProviderError, reason};

use crate::stages::bundle;
use crate::stages::database::validate_database;
use crate::stages::guest_io;
use crate::stages::profile::{GuestProfile, ProvisionFlow};
use crate::stages::{LifecycleRequest, Stage, StageLookup, StageReport};

const PROVENANCE_GUEST_PATH: &str = ".config/somewhere/provenance.json";
const PROVENANCE_SCHEMA: u32 = 2;
pub(super) const INHERITED_RECIPE: &str = "stack/.forge-base-inputs/provision/guest";
const RECIPE_ABSENT: i32 = 44;

/// A stock base may contain `provision.sh` too. An external pack installs the worker alongside it.
/// Check readable ancestors before interpreting a missing worker as absence. Hash the recipe
/// contents so the guest stamp reconciles against the same source used by the Services stage.
const INSPECT_INHERITED_RECIPE: &str = r#"set -eu -o pipefail
for directory in . stack stack/.forge-base-inputs "${1%/guest}" "$1"; do
  if [ ! -e "$directory" ] && [ ! -L "$directory" ]; then exit 44; fi
  [ -d "$directory" ] && [ -x "$directory" ] || exit 1
done
worker="$1/workload-guest"
if [ ! -e "$worker" ] && [ ! -L "$worker" ]; then exit 44; fi
script="$1/provision.sh"
[ -f "$worker" ] && [ -x "$worker" ] && [ ! -L "$worker" ] || exit 1
[ -f "$script" ] && [ -r "$script" ] && [ ! -L "$script" ] || exit 1
cd -- "${1%/guest}"
find . -type f ! -name '*.md' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum -z | sha256sum || exit 1"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProvenanceStamp {
    schema: u32,
    backend: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    image: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    seed: String,
    bundle_sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    branch: String,
    sw_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    sw_commit: String,
    provisioned_at: String,
}

/// Builds the `SOMEWHERE_*` environment variables read by `provision.sh` and `provision-apple.sh`.
pub(crate) fn provision_environment(
    profile: &GuestProfile,
    request: &LifecycleRequest,
    branch: &str,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let url_host = match profile.url_domain.as_deref() {
        Some(domain) if !domain.is_empty() => format!("{}.{domain}", request.machine),
        _ => format!("{}.local", request.machine),
    };
    let db_mode = if request.refresh_db {
        "refresh"
    } else {
        "reuse"
    };
    env.insert("SOMEWHERE_BRANCH".into(), branch.to_owned());
    env.insert("SOMEWHERE_BACKEND".into(), profile.backend_label.clone());
    env.insert("SOMEWHERE_GUEST_USER".into(), profile.guest_user.clone());
    env.insert("SOMEWHERE_URL_HOST".into(), url_host);
    env.insert("SOMEWHERE_SSH_HOST".into(), request.machine.clone());
    env.insert("SOMEWHERE_DB_SETUP_MODE".into(), db_mode.to_owned());
    env.insert("SOMEWHERE_HOST_HOME".into(), String::new());
    if let Some(alias) = profile.host_alias.as_deref()
        && !alias.is_empty()
    {
        env.insert("SOMEWHERE_HOST_ALIAS".into(), alias.to_owned());
        env.insert("SOMEWHERE_SOCKS_PROXY".into(), format!("{alias}:1080"));
    }
    if request.no_credentials {
        env.insert("SOMEWHERE_NO_CREDENTIALS".into(), "1".into());
    }
    for (k, v) in &profile.provision_env {
        env.insert(k.clone(), v.clone());
    }
    env
}

async fn stamp_provenance(
    executor: &dyn Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    request: &LifecycleRequest,
    branch: &str,
    bundle_sha256: String,
) -> String {
    let stamp = ProvenanceStamp {
        schema: PROVENANCE_SCHEMA,
        backend: profile.backend_label.clone(),
        image: profile.base_image.clone().unwrap_or_default(),
        seed: request.seed.clone().unwrap_or_default(),
        bundle_sha256,
        branch: branch.to_owned(),
        sw_version: profile.sw_version.clone(),
        sw_commit: profile.sw_commit.clone(),
        provisioned_at: profile.clock.now().to_string(),
    };
    let Ok(mut bytes) = serde_json::to_vec_pretty(&stamp) else {
        return "not recorded: encoding error".into();
    };
    bytes.push(b'\n');
    let remote = format!("{}/{PROVENANCE_GUEST_PATH}", profile.guest_home());
    match guest_io::push_file(executor, op, &request.machine, &remote, 0o644, bytes, false).await {
        Ok(()) => "recorded".into(),
        Err(e) => format!("not recorded: {e}"),
    }
}

async fn inherited_recipe_digest(
    executor: &dyn Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    machine: &str,
) -> Result<Option<String>, ProviderError> {
    if profile.flow != ProvisionFlow::SingleScript || profile.backend_label != "firecracker" {
        return Ok(None);
    }
    // The executor starts in the actual guest user's home, including on bases whose user is custom.
    let out = guest_io::run_raw(
        executor,
        op,
        machine,
        vec![
            "bash".into(),
            "-c".into(),
            INSPECT_INHERITED_RECIPE.into(),
            "_".into(),
            INHERITED_RECIPE.into(),
        ],
        BTreeMap::new(),
        None,
        false,
        SignedDuration::from_secs(30),
    )
    .await?;
    match out.status {
        RECIPE_ABSENT if out.stderr.is_empty() => Ok(None),
        0 => {
            let digest = String::from_utf8_lossy(&out.stdout);
            let value = digest.split_ascii_whitespace().next().unwrap_or_default();
            if value.len() == 64
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            {
                Ok(Some(value.to_owned()))
            } else {
                Err(ProviderError::Failed {
                    reason: reason::SW_PROVIDER_READ_FAILED,
                    message: format!(
                        "inherited provisioning recipe in {machine} returned an invalid digest"
                    ),
                })
            }
        }
        code => Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: format!(
                "cannot inspect inherited provisioning recipe in {machine} (exit {code})"
            ),
        }),
    }
}

/// Runs `Stage::Services` with an inherited recipe when available and writes the guest provenance.
pub(crate) async fn run_services(
    executor: &dyn Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    request: &LifecycleRequest,
) -> Result<StageReport, ProviderError> {
    if request.no_credentials {
        let mut result = Map::new();
        result.insert("machine".into(), json!(request.machine));
        result.insert("action".into(), json!("created-without-credentials"));
        return Ok(StageReport {
            stage: Stage::Services,
            ran: false,
            result,
        });
    }
    let branch = GuestProfile::branch_of(request);
    let phase = if request.repair { "repair" } else { "ticket" };
    let (script, bundle_sha256) =
        match inherited_recipe_digest(executor, profile, op, &request.machine).await? {
            Some(digest) => (format!("{INHERITED_RECIPE}/provision.sh"), digest),
            None => {
                let directory = profile.guest_bundle_dir();
                guest_io::push_bundle(executor, op, &request.machine, &directory).await?;
                (
                    format!("{directory}/guest/provision.sh"),
                    bundle::bundle_digest(),
                )
            }
        };
    let env = provision_environment(profile, request, &branch);
    guest_io::run_checked(
        executor,
        op,
        &request.machine,
        vec!["bash".into(), script, phase.into(), branch.clone()],
        env,
        None,
        false,
        SignedDuration::from_mins(90),
        &format!("provision services in {}", request.machine),
    )
    .await?;
    let provenance = stamp_provenance(executor, profile, op, request, &branch, bundle_sha256).await;
    let mut result = Map::new();
    result.insert("machine".into(), json!(request.machine));
    result.insert("branch".into(), json!(branch));
    result.insert("provisioned".into(), json!(true));
    result.insert("provenance".into(), json!(provenance));
    Ok(StageReport {
        stage: Stage::Services,
        ran: true,
        result,
    })
}

/// Runs `Stage::Build`: validates optional database readiness and invokes any workspace-supplied
/// build hook (`$HOME/workspace/.somewhere/build.sh` or `$HOME/stack/workload-build.sh`) with
/// `SOMEWHERE_*` environment variables.
pub(crate) async fn run_build(
    executor: &dyn Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    request: &LifecycleRequest,
) -> Result<StageReport, ProviderError> {
    let mut result = Map::new();
    result.insert("machine".into(), json!(request.machine));
    if request.no_credentials {
        return Ok(StageReport {
            stage: Stage::Build,
            ran: false,
            result,
        });
    }
    let db_status = validate_database(executor, profile, op, &request.machine).await?;
    result.insert("database".into(), json!(db_status));
    let branch = GuestProfile::branch_of(request);
    let env = provision_environment(profile, request, &branch);
    let hook_cmd = concat!(
        "if [ -x \"$HOME/workspace/.somewhere/build.sh\" ]; then exec \"$HOME/workspace/.somewhere/build.sh\"; ",
        "elif [ -x \"$HOME/stack/workload-build.sh\" ]; then exec \"$HOME/stack/workload-build.sh\"; ",
        "fi"
    );
    guest_io::run_checked(
        executor,
        op,
        &request.machine,
        vec!["sh".into(), "-c".into(), hook_cmd.into()],
        env,
        None,
        false,
        SignedDuration::from_mins(45),
        &format!("workspace build hook in {}", request.machine),
    )
    .await?;
    Ok(StageReport {
        stage: Stage::Build,
        ran: true,
        result,
    })
}

/// Runs `Stage::Stack`: activates service units via `provision-apple.sh activate` and writes
/// the provenance stamp.
pub(crate) async fn run_stack(
    executor: &dyn Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    request: &LifecycleRequest,
) -> Result<StageReport, ProviderError> {
    let mut result = Map::new();
    result.insert("machine".into(), json!(request.machine));
    if request.no_credentials {
        result.insert("action".into(), json!("created-without-credentials"));
        return Ok(StageReport {
            stage: Stage::Stack,
            ran: false,
            result,
        });
    }
    let branch = GuestProfile::branch_of(request);
    let script = format!("{}/guest/provision-apple.sh", profile.guest_bundle_dir());
    let env = provision_environment(profile, request, &branch);
    guest_io::run_checked(
        executor,
        op,
        &request.machine,
        vec!["bash".into(), script, "activate".into(), branch.clone()],
        env,
        None,
        false,
        SignedDuration::from_mins(30),
        &format!("activate service units in {}", request.machine),
    )
    .await?;
    let provenance = stamp_provenance(
        executor,
        profile,
        op,
        request,
        &branch,
        bundle::bundle_digest(),
    )
    .await;
    result.insert("branch".into(), json!(branch));
    result.insert("provisioned".into(), json!(true));
    result.insert("provenance".into(), json!(provenance));
    Ok(StageReport {
        stage: Stage::Stack,
        ran: true,
        result,
    })
}

/// Reconcile lookup for `Stage::Services` and `Stage::Stack`: checks whether the guest's
/// `provenance.json` matches the requested branch and the current recipe digest.
pub(crate) async fn lookup_provenance(
    executor: &dyn Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    request: &LifecycleRequest,
    stage: Stage,
) -> Result<StageLookup, ProviderError> {
    if request.no_credentials {
        let mut result = Map::new();
        result.insert("machine".into(), json!(request.machine));
        result.insert("action".into(), json!("created-without-credentials"));
        return Ok(StageLookup::InPlace {
            report: StageReport {
                stage,
                ran: false,
                result,
            },
        });
    }
    let branch = GuestProfile::branch_of(request);
    let remote = format!("{}/{PROVENANCE_GUEST_PATH}", profile.guest_home());
    let Some(bytes) = guest_io::read_file(executor, op, &request.machine, &remote).await? else {
        return Ok(StageLookup::Absent {
            read: format!("{} has no provenance stamp at {remote}", request.machine),
        });
    };
    let stamp: ProvenanceStamp =
        serde_json::from_slice(&bytes).map_err(|e| ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: format!("invalid provenance stamp in {}: {e}", request.machine),
        })?;
    let want_bundle = if stage == Stage::Services {
        inherited_recipe_digest(executor, profile, op, &request.machine)
            .await?
            .unwrap_or_else(bundle::bundle_digest)
    } else {
        bundle::bundle_digest()
    };
    if stamp.branch == branch && stamp.bundle_sha256 == want_bundle {
        let mut result = Map::new();
        result.insert("machine".into(), json!(request.machine));
        result.insert("branch".into(), json!(branch));
        result.insert("provisioned".into(), json!(true));
        result.insert("provenance".into(), json!("recorded"));
        Ok(StageLookup::InPlace {
            report: StageReport {
                stage,
                ran: true,
                result,
            },
        })
    } else {
        Ok(StageLookup::Absent {
            read: format!(
                "{} provenance stamp is for branch {:?} bundle {} (want {:?} / {})",
                request.machine, stamp.branch, stamp.bundle_sha256, branch, want_bundle
            ),
        })
    }
}
