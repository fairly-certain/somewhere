//! `aws.sync.v1`: copies the verified AWS session into one running ticket machine, or with
//! `all` into every one; stopped machines and bases/seeds are never woken. The daemon reads
//! and verifies the session itself, then merges only the selected profile directly into each
//! running guest via its provider instance's [`Executor`](sw_compute::Executor), with the
//! credentials travelling on standard input only (Phase P3 of `provisioning-on-verbs.md`).
//!
//! It is an idempotent write, not a reconcilable one: no guest records which Operation
//! merged its profile, so there is no receipt to look up, and merging the current session
//! again leaves a guest as one merge does.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compute::{
    Executor, InstanceId, Inventory, InventoryQuery, MachineState, OperationContext, RunReply,
    RunRequest,
};
use sw_kernel_types::{CapabilityName, EffectCall};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Unreadable, Verb};

use crate::Family;
use crate::aws::Credentials;
use crate::failure::AccountsFailure;
use crate::output::Machine;

/// How long one sync may run: a guest merge per running machine.
pub const SYNC_TIMEOUT: SignedDuration = SignedDuration::from_mins(10);

/// How long one guest merge command may run.
const MERGE_TIMEOUT: SignedDuration = SignedDuration::from_secs(30);

/// Atomically merges only the selected profile into `~/.aws/credentials` inside a guest,
/// preserving other profiles, refusing symlinks, and writing with mode `0600`. Secrets
/// travel on standard input only; failures discard Python's exception text so no credential
/// can leak into stderr. Matches `cli/internal/awsauth/profile.go`.
const MERGE_PROFILE: &str = r#"import configparser,json,os,pathlib,sys,tempfile
temporary=None
try:
 profile=sys.argv[1]; values=json.load(sys.stdin)
 directory=pathlib.Path.home()/'.aws'; directory.mkdir(mode=0o700,exist_ok=True)
 destination=directory/'credentials'
 if destination.is_symlink(): raise ValueError()
 c=configparser.RawConfigParser()
 if destination.exists():
  with destination.open() as f: c.read_file(f)
 if c.has_section(profile) and dict(c[profile])=={k:v for k,v in values.items() if v} and destination.stat().st_mode & 0o777==0o600:
  sys.exit(0)
 c[profile]={k:v for k,v in values.items() if v}
 fd,temporary=tempfile.mkstemp(prefix='.credentials.forge-',dir=directory)
 with os.fdopen(fd,'w') as f:
  os.fchmod(f.fileno(),0o600); c.write(f); f.flush(); os.fsync(f.fileno())
 os.replace(temporary,destination); temporary=None
except Exception:
 sys.exit(1)
finally:
 if temporary: os.unlink(temporary)
"#;

/// One provider instance whose running machines can receive an AWS session merge.
#[derive(Clone)]
pub(crate) struct SyncInstance {
    pub(crate) id: InstanceId,
    pub(crate) inventory: Arc<dyn Inventory>,
    pub(crate) executor: Arc<dyn Executor>,
}

impl std::fmt::Debug for SyncInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncInstance")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The arguments: one machine, or all, and whether it is a dry run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct Target {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub machine: String,
    #[serde(default)]
    pub all: bool,
    #[serde(default)]
    pub dry_run: bool,
}

/// Checks the arguments: one machine or all, never both or neither.
pub(crate) fn target(target: Target) -> Result<Target, AccountsFailure> {
    if target.all != target.machine.is_empty() {
        return Err(AccountsFailure::OneMachineOrAll);
    }
    Ok(target)
}

/// Whether `name` is a protected base or seed that must never receive AWS credentials.
fn is_protected(name: &str) -> bool {
    matches!(name, "base")
}

/// Normalizes a bare ticket number (e.g. `"9313"`) to `"int-9313"`, keeping any other name
/// as written.
fn normalize_machine_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        format!("int-{trimmed}")
    } else {
        trimmed.to_owned()
    }
}

/// Splits an optional `"<instance>/<name>"` reference into `(Option<instance>, name)`.
fn split_target(raw: &str) -> (Option<&str>, String) {
    match raw.split_once('/') {
        Some((instance, name)) if !instance.is_empty() && !name.is_empty() => {
            (Some(instance), normalize_machine_name(name))
        }
        _ => (None, normalize_machine_name(raw)),
    }
}

/// `aws.sync.v1`.
pub(crate) struct AwsSync {
    pub(crate) family: Arc<Family>,
    pub(crate) instances: Vec<SyncInstance>,
}

struct MergeJob<'a> {
    op_ctx: &'a OperationContext,
    profile: &'a str,
    credentials: &'a Credentials,
    dry_run: bool,
}

impl AwsSync {
    async fn merge_one(
        &self,
        instance: &SyncInstance,
        job: &MergeJob<'_>,
        machine: &str,
        state: &MachineState,
    ) -> Value {
        let profile = job.profile;
        if *state != MachineState::Running {
            return json!({
                "machine": machine,
                "profile": profile,
                "state": "skipped",
                "message": "stopped; run sw machine wake, then sw aws sync",
            });
        }
        if job.dry_run {
            return json!({
                "machine": machine,
                "profile": profile,
                "state": "would-sync",
                "message": "source validated; guest unchanged",
            });
        }
        let Ok(payload) = serde_json::to_vec(job.credentials) else {
            return json!({
                "machine": machine,
                "profile": profile,
                "state": "failed",
                "message": format!("cannot merge the selected AWS profile in {machine}; check Python 3 and the private credentials file"),
            });
        };
        let mut request = RunRequest::home(
            machine,
            ["python3", "-c", MERGE_PROFILE, profile],
            MERGE_TIMEOUT,
        );
        request.stdin = Some(payload);
        match instance.executor.run(job.op_ctx, request).await {
            Ok(RunReply::NotRunning { .. }) => json!({
                "machine": machine,
                "profile": profile,
                "state": "skipped",
                "message": "stopped; run sw machine wake, then sw aws sync",
            }),
            Ok(RunReply::Ran(session)) => match session.output().await {
                Ok(output) if output.succeeded() => json!({
                    "machine": machine,
                    "profile": profile,
                    "state": "synced",
                    "message": "selected temporary profile merged privately",
                }),
                _ => json!({
                    "machine": machine,
                    "profile": profile,
                    "state": "failed",
                    "message": format!("cannot merge the selected AWS profile in {machine}; check Python 3 and the private credentials file"),
                }),
            },
            Err(_) => json!({
                "machine": machine,
                "profile": profile,
                "state": "failed",
                "message": format!("cannot merge the selected AWS profile in {machine}; check Python 3 and the private credentials file"),
            }),
        }
    }
}

impl Verb for AwsSync {
    const NAME: &'static str = "aws.sync.v1";
    type Input = Target;
    type Output = Machine;
    type Class = IdempotentWrite;
    type Failure = AccountsFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Copy the AWS session into running ticket machines; stopped machines are never woken.",
            "A machine's AWS calls fail on credentials while the aws View shows a valid session.",
        )
        .prerequisite(
            "a valid AWS session",
            Some("sw://views/aws shows the session valid; aws.login.v1 renews it."),
        )
        .example(json!({"machine": "int-9313"}))
        .arguments(&[
            (
                "machine",
                "The running machine to copy the session into, such as int-9313.",
            ),
            (
                "all",
                "Copy it into every running ticket machine instead of one.",
            ),
            ("dry_run", "Report what would be copied without copying it."),
        ])
    }

    /// Arguments that do not read are refused with the shape of the sync's arguments,
    /// whatever serde found, so no value they held is echoed.
    fn unreadable(_: Unreadable) -> AccountsFailure {
        AccountsFailure::SyncArguments
    }

    async fn run(
        &self,
        args: Target,
        call: EffectCall<'_>,
    ) -> Result<Ran<Machine>, AccountsFailure> {
        let target = target(args)?;
        let family = &self.family;
        let reach = &family.reach;
        let session = reach
            .aws
            .session(reach.runner.as_ref(), reach.web.as_ref(), reach.clock.now())
            .await;
        let Some(usable) = &session.usable else {
            return Err(AccountsFailure::SessionInvalid(session.state.message()));
        };
        if self.instances.is_empty() {
            return Err(AccountsFailure::SyncUnavailable);
        }
        let capability = CapabilityName::new(Self::NAME)
            .map_err(|e| AccountsFailure::SyncFailed(e.to_string()))?;
        let op_ctx = OperationContext::new(*call.attempt, call.daemon.clone(), capability, None);
        let job = MergeJob {
            op_ctx: &op_ctx,
            profile: session.profile.as_str(),
            credentials: usable.credentials(),
            dry_run: target.dry_run,
        };
        let mut machines = Vec::new();

        if target.all {
            let mut entries = Vec::new();
            for instance in &self.instances {
                let page = instance
                    .inventory
                    .observe(InventoryQuery::default())
                    .await
                    .map_err(|e| AccountsFailure::SyncFailed(e.to_string()))?;
                for resource in page.resources {
                    if is_protected(&resource.name) {
                        continue;
                    }
                    entries.push((instance, resource.name, resource.state));
                }
            }
            entries.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.id.cmp(&b.0.id)));
            for (instance, name, state) in entries {
                machines.push(self.merge_one(instance, &job, &name, &state).await);
            }
            if machines.is_empty() {
                return Err(AccountsFailure::SyncFailed(
                    "no machine was synchronized".into(),
                ));
            }
        } else {
            let (want_instance, want_name) = split_target(&target.machine);
            if is_protected(&want_name) {
                return Err(AccountsFailure::SyncFailed(
                    "AWS credentials must not be installed in a base or seed".into(),
                ));
            }
            let mut matched = None;
            for instance in &self.instances {
                if let Some(id) = want_instance
                    && instance.id.as_str() != id
                {
                    continue;
                }
                let page = instance
                    .inventory
                    .observe(InventoryQuery {
                        names: vec![want_name.clone()],
                        ..InventoryQuery::default()
                    })
                    .await
                    .map_err(|e| AccountsFailure::SyncFailed(e.to_string()))?;
                if let Some(resource) = page.find(&want_name) {
                    matched = Some((instance, resource.name.clone(), resource.state.clone()));
                    break;
                }
            }
            let Some((instance, name, state)) = matched else {
                return Err(AccountsFailure::SyncFailed(format!(
                    "no machine {}",
                    target.machine
                )));
            };
            machines.push(self.merge_one(instance, &job, &name, &state).await);
        }

        let synced = machines
            .iter()
            .filter(|m| m["state"] == "synced" || m["state"] == "would-sync")
            .count();
        let failures = machines.iter().filter(|m| m["state"] == "failed").count();
        let output = Machine {
            machine: json!({"contract_version": reach.contract_version, "machines": machines}),
        };
        let native = json!({"profile": session.profile, "synced": synced, "failed": failures, "dry_run": target.dry_run});
        let summary = format!("Synced the AWS session to {synced} machines; {failures} failed.");
        Ok(Ran::new(output, native, summary))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sync_names_one_machine_or_all() {
        let read = |arguments: Value| {
            serde_json::from_value::<Target>(arguments)
                .map_err(|_| AccountsFailure::SyncArguments)
                .and_then(target)
        };
        assert!(read(json!({"machine": "int-9313"})).is_ok());
        assert!(read(json!({"all": true, "dry_run": true})).is_ok());
        assert!(read(json!({})).is_err());
        assert!(read(json!({"machine": "int-9313", "all": true})).is_err());
        assert!(read(json!({"machines": "x"})).is_err());
    }

    #[test]
    fn target_reference_normalizes_bare_ticket_numbers() {
        assert_eq!(split_target("9313"), (None, "int-9313".into()));
        assert_eq!(split_target("int-9313"), (None, "int-9313".into()));
        assert_eq!(
            split_target("local/9313"),
            (Some("local"), "int-9313".into())
        );
        assert!(is_protected("base"));
        assert!(is_protected("base"));
        assert!(!is_protected("int-9313"));
    }
}
