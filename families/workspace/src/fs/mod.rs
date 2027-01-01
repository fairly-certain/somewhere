//! The typed file verbs (fast-agent-workspace-plan.md, section 4.4): batched reads, code
//! search and listings, all-or-nothing structured edits and warm command steps in a running
//! machine, over its instance's [`WorkspaceFs`]: the kind's native channel where it has one,
//! as Firecracker's warm protocol v2 session, else the executor fallback.
//!
//! - `workspace.read.v1`, `workspace.search.v1`, `workspace.list.v1`, `workspace.outline.v1`
//!   and `workspace.capsule.v1` are repeatable reads
//!   that take no Lease. A transport may serve them outside any Operation through
//!   [`fast::FastReads`] once the policy allows the call.
//! - `workspace.patch.v1` is a writer step under the workspace's `exclusive_write` Lease. The
//!   pre-edit bytes the patch returns become the step's shadow snapshot, so
//!   `workspace.revert.v1` restores any patch step with no `git status` around it.
//! - `workspace.run.v1` runs one command or ordered steps without a login shell. It takes the
//!   workspace's writer Lease only when the call asks for `exclusive_write`.
//!
//! None of them starts a machine: one that is not running is refused with its state.

mod ansi;
mod args;
mod capsule;
mod eval;
pub(crate) mod fast;
mod out;
mod outline;
mod patch;
pub(crate) mod prefetch;
mod read;
pub(crate) mod revert;
mod run;

use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::Value;
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::{GuestPath, MachineState, RunDir, WorkspaceFs, WorkspaceFsReply};
use sw_kernel_types::{
    DeriveLease, LeaseDecl, LeaseOn, MachineNames, Mode as LeaseMode, ResourceAt, ResourceKind,
};
use sw_verb::{Options, complete, declare};

use crate::failure::WorkspaceFailure;
use crate::{Instances, LEASE, RegisterError};

pub(crate) use capsule::Capsule;
pub(crate) use eval::Eval;
pub(crate) use outline::Outline;
pub(crate) use patch::Patch;
pub(crate) use read::{List, Read, Search};
pub(crate) use run::Run;

/// How long one read, search or listing may take.
pub(crate) const READ_TIMEOUT: SignedDuration = SignedDuration::from_secs(30);
/// How long one patch batch may take.
pub(crate) const PATCH_TIMEOUT: SignedDuration = SignedDuration::from_mins(1);

/// The guest user's stack checkout, under the home, as crate::git names it.
const STACK: &str = "stack";

/// Where one call's paths are: the machine, and the repository under `~/stack` or the
/// directory under the home they are relative to.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct Scope {
    pub(crate) machine: String,
    #[serde(default)]
    pub(crate) instance: Option<String>,
    #[serde(default)]
    pub(crate) repository: Option<String>,
    #[serde(default)]
    pub(crate) repositories: Vec<String>,
    #[serde(default)]
    pub(crate) root: Option<String>,
}

impl Scope {
    /// The directory the call's paths are relative to: `~/stack/<repository>`, the root
    /// under the home, or the home itself.
    pub(crate) fn dir(&self) -> Result<RunDir, WorkspaceFailure> {
        if self.machine.trim().is_empty() {
            return Err(WorkspaceFailure::Arguments(
                "the arguments need a machine".into(),
            ));
        }
        let under = |path: String| {
            GuestPath::new(path)
                .map(RunDir::UnderHome)
                .map_err(|e| WorkspaceFailure::Arguments(e.to_string()))
        };
        if self.repository.is_some() && self.root.is_some() {
            return Err(WorkspaceFailure::Arguments(
                "name the repository or the root, not both".into(),
            ));
        }
        match (self.checkout(), self.home_root()) {
            (Some(repository), _) => {
                GuestPath::new(repository.clone())
                    .map_err(|e| WorkspaceFailure::Arguments(e.to_string()))?;
                under(format!("{STACK}/{repository}"))
            }
            (None, Some(root)) if root.is_empty() => Ok(RunDir::Home),
            (None, Some(root)) => under(root),
            (None, None) => Ok(RunDir::Home),
        }
    }

    /// The repository under `~/stack` the scope is, however it is spelled: the repository
    /// named, or a root `~/stack/<repository>`, so both spellings are one checkout, one label
    /// and one writer Lease. None for any other root.
    fn checkout(&self) -> Option<String> {
        match &self.repository {
            Some(repository) => Some(spelled(repository)),
            None => self
                .home_root()?
                .strip_prefix(&format!("{STACK}/"))
                .map(spelled)
                .filter(|repository| !repository.is_empty()),
        }
    }

    /// The root as a path under the home, empty for the home itself; none when unnamed. An
    /// absolute root stays absolute, so [`Scope::dir`] refuses it rather than reading it as a
    /// path under the home.
    fn home_root(&self) -> Option<String> {
        let root = self.root.as_deref()?.trim();
        let root = match root.strip_prefix('~') {
            Some(rest) => rest.trim_start_matches('/'),
            None => root,
        };
        let root = root.trim_end_matches('/');
        Some(if root == "." {
            String::new()
        } else {
            root.to_owned()
        })
    }

    /// What a step's snapshot names the scope by: the repository, or `~/<root>` for a
    /// directory under the home, `~` for the home itself.
    pub(crate) fn label(&self) -> String {
        match (self.checkout(), self.home_root()) {
            (Some(repository), _) => repository,
            (None, Some(root)) if !root.is_empty() => format!("~/{root}"),
            (None, _) => "~".into(),
        }
    }

    /// The workspace identity on the same resolved machine as the effect, for Lease
    /// derivation.
    pub(crate) fn workspace_on(
        &self,
        names: &dyn MachineNames,
        instances: &crate::Instances,
    ) -> Option<String> {
        let machine =
            crate::resolve::machine(instances, &self.machine, self.instance.as_deref(), names)?;
        match self.checkout() {
            Some(repository) => {
                let mut set: Vec<String> = self.repositories.iter().map(|r| spelled(r)).collect();
                set.push(repository);
                set.sort();
                set.dedup();
                Some(format!("ws:{machine}#{}", set.join(",")))
            }
            None => Some(format!("ws:{machine}#{}", self.label())),
        }
    }
}

/// A repository as one spelling: no surrounding space, no leading `./` and no trailing `/`.
pub(crate) fn spelled(repository: &str) -> String {
    let repository = repository.trim();
    repository
        .strip_prefix("./")
        .unwrap_or(repository)
        .trim_end_matches('/')
        .to_owned()
}

/// The scope and the run/eval opt-in, read leniently from a call's arguments for its Lease:
/// a member the verb does not take is refused by its own decode, not here.
#[derive(Debug, Deserialize)]
struct Leased {
    #[serde(flatten)]
    scope: Scope,
    #[serde(default)]
    exclusive_write: bool,
    #[serde(default)]
    write: bool,
}

/// The workspace's writer Lease, derived from the arguments, waiting for a held one. `always`
/// takes it for every call, as a patch does; otherwise only for a call that asks for
/// `exclusive_write` (a run) or `write` (an eval script).
fn writer_lease(always: bool, instances: &Instances) -> LeaseDecl {
    let instances = instances.clone();
    LeaseDecl::on(
        ResourceKind::Workspace,
        LeaseMode::ExclusiveWrite,
        LeaseOn::Derived(DeriveLease(Arc::new(move |arguments: &Value, names| {
            let leased: Leased = serde_json::from_value(arguments.clone()).ok()?;
            leased.scope.dir().ok()?;
            (always || leased.exclusive_write || leased.write)
                .then(|| leased.scope.workspace_on(names, &instances))
                .flatten()
        }))),
        LEASE,
    )
    .naming("the workspace's one writer")
    .waiting()
}

/// A machine reached through its instance's workspace calls.
pub(crate) struct Reached {
    pub(crate) fs: Arc<dyn WorkspaceFs>,
    /// Batches of reads in one guest command, when `fs` is the executor fallback.
    pub(crate) prefetch: Option<prefetch::Prefetch>,
    /// The machine as its instance lists it.
    pub(crate) name: String,
    /// The machine as the call named it.
    pub(crate) machine: String,
}

impl Instances {
    /// The workspace calls of the machine `scope` names, as [`Instances::repo`] finds its
    /// instance.
    pub(crate) fn fs(&self, scope: &Scope) -> Result<Reached, WorkspaceFailure> {
        let (reach, name) = self.reach(&scope.machine, scope.instance.as_deref())?;
        let fs = reach
            .fs
            .clone()
            .ok_or_else(|| WorkspaceFailure::Unreachable {
                machine: scope.machine.clone(),
            })?;
        Ok(Reached {
            fs,
            prefetch: reach.prefetch.clone(),
            name: name.to_owned(),
            machine: scope.machine.clone(),
        })
    }
}

impl Reached {
    /// The workspace calls to serve `wanted`, and the loads `speculate` picks, through: one
    /// guest command answering them all over the executor fallback, else the calls as they are.
    /// Only reads, listings, stats and searches are ever answered so; patches and warm
    /// commands go through [`Reached::fs`].
    pub(crate) async fn prefetched(
        &self,
        op: &sw_compute::OperationContext,
        wanted: &[prefetch::Wanted],
        speculate: Option<&prefetch::Speculate>,
    ) -> Result<Arc<dyn WorkspaceFs>, WorkspaceFailure> {
        match &self.prefetch {
            None => Ok(self.fs.clone()),
            Some(prefetch) => running(
                &self.machine,
                prefetch
                    .fetch(op, &self.name, READ_TIMEOUT, wanted, speculate)
                    .await?,
            ),
        }
    }
}

impl Instances {
    /// Whether the instance `scope` names reaches the machine's checkouts, as an edit step
    /// needs; false for one it does not name.
    pub(crate) fn checks_out(&self, scope: &Scope) -> bool {
        self.reach(&scope.machine, scope.instance.as_deref())
            .is_ok_and(|(reach, _)| reach.checkouts.is_some())
    }
}

/// The reply of a call that ran, or the refusal of a machine that is not running.
pub(crate) fn running<T>(machine: &str, reply: WorkspaceFsReply<T>) -> Result<T, WorkspaceFailure> {
    match reply {
        WorkspaceFsReply::Ok(value) => Ok(value),
        WorkspaceFsReply::NotRunning(state) => Err(at_rest(machine, &state)),
    }
}

fn at_rest(machine: &str, state: &MachineState) -> WorkspaceFailure {
    WorkspaceFailure::AtRest {
        machine: machine.to_owned(),
        state: state.to_string(),
    }
}

/// Derives the kernel Decision resource for `workspace.run.v1`:
/// - When `secrets` is non-empty, derives `secret:<sorted-bindings>` so a saved approval on
///   `/machine` never bypasses approval for consuming secret bindings.
/// - Otherwise returns the canonical machine name.
fn run_decision_resource(
    instances: &Instances,
    arguments: &Value,
    names: &dyn MachineNames,
) -> Option<String> {
    if let Some(obj) = arguments.get("secrets").and_then(Value::as_object)
        && !obj.is_empty()
    {
        let mut bindings: Vec<&str> = obj
            .values()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !bindings.is_empty() {
            bindings.sort_unstable();
            bindings.dedup();
            return Some(format!("secret:{}", bindings.join("+")));
        }
    }
    crate::resolve::decision(instances, arguments, names)
}

/// Registers the file verbs on `host`.
pub(crate) fn register(
    composer: &mut Composer,
    host: &str,
    instances: &Instances,
    secrets: Option<Arc<dyn sw_compute::SecretReader>>,
) -> Result<(), RegisterError> {
    let selectors = instances.selectors();
    let reads = |o: &mut Options| {
        o.bind_machine = Some(instances.binding());
        o.admits = Some(selectors.clone());
        o.resource = Some(crate::resolve::resource(instances));
        o.timeout = READ_TIMEOUT + SignedDuration::from_secs(5);
    };
    let read = Read {
        instances: instances.clone(),
    };
    composer.capability(complete(declare(read, host).options(reads))?);
    let search = Search {
        instances: instances.clone(),
    };
    composer.capability(complete(declare(search, host).options(reads))?);
    let list = List {
        instances: instances.clone(),
    };
    composer.capability(complete(declare(list, host).options(reads))?);
    let outline = Outline {
        instances: instances.clone(),
    };
    composer.capability(complete(declare(outline, host).options(reads))?);
    let capsule = Capsule {
        instances: instances.clone(),
    };
    composer.capability(complete(declare(capsule, host).options(reads))?);
    let patch = Patch {
        instances: instances.clone(),
    };
    composer.capability(complete(declare(patch, host).options(|o| {
        o.bind_machine = Some(instances.binding());
        o.admits = Some(selectors.clone());
        o.leases = vec![writer_lease(true, instances)];
        o.resource = Some(crate::resolve::resource(instances));
        o.timeout = PATCH_TIMEOUT + SignedDuration::from_mins(6);
    }))?);
    let run = Run {
        instances: instances.clone(),
        secrets,
    };
    composer.capability(complete(declare(run, host).options(|o| {
        o.bind_machine = Some(instances.binding());
        o.admits = Some(selectors.clone());
        o.leases = vec![writer_lease(false, instances)];
        let decision_instances = instances.clone();
        o.resource = Some(ResourceAt::Derived(DeriveLease(Arc::new(
            move |arguments, names| run_decision_resource(&decision_instances, arguments, names),
        ))));
        o.timeout = crate::COMMAND_TIMEOUT + SignedDuration::from_mins(5);
    }))?);
    let eval = Eval {
        instances: instances.clone(),
    };
    composer.capability(complete(declare(eval, host).options(|o| {
        o.bind_machine = Some(instances.binding());
        o.admits = Some(selectors.clone());
        o.leases = vec![writer_lease(false, instances)];
        o.resource = Some(crate::resolve::resource(instances));
        o.timeout = SignedDuration::from_mins(3);
    }))?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use sw_kernel_types::{AsWritten, MachineNames};

    use super::*;

    fn world() -> Instances {
        crate::resolve::instances(
            &[
                ("local", "test"),
                ("boat", "boat"),
                ("boat-android-emu", "boat"),
                ("fc-a", "firecracker"),
                ("fc-b", "firecracker"),
            ],
            Some("local"),
        )
    }

    fn scope(repository: Option<&str>, root: Option<&str>) -> Scope {
        Scope {
            machine: "int-1".into(),
            instance: Some("local".into()),
            repository: repository.map(str::to_owned),
            repositories: vec!["web".into()],
            root: root.map(str::to_owned),
        }
    }

    #[test]
    fn a_scope_names_its_directory_and_workspace() {
        let r = scope(Some("app"), None);
        assert_eq!(
            r.dir().ok(),
            Some(RunDir::UnderHome(GuestPath::new("stack/app").unwrap()))
        );
        assert_eq!(
            r.workspace_on(&AsWritten, &world()).expect("scope"),
            "ws:local/int-1#app,web"
        );
        assert_eq!(r.label(), "app");
        let home = scope(None, Some("~"));
        assert_eq!(home.dir().ok(), Some(RunDir::Home));
        assert_eq!(
            home.workspace_on(&AsWritten, &world()).expect("scope"),
            "ws:local/int-1#~"
        );
        let under = scope(None, Some("~/work/x/"));
        assert_eq!(
            under.dir().ok(),
            Some(RunDir::UnderHome(GuestPath::new("work/x").unwrap()))
        );
        assert_eq!(under.label(), "~/work/x");
        assert!(scope(Some("app"), Some("x")).dir().is_err());
        assert!(scope(Some("../etc"), None).dir().is_err());
        assert!(scope(None, Some("a/../../etc")).dir().is_err());
        assert!(
            scope(None, Some("/tmp/x")).dir().is_err(),
            "an absolute root is refused, not read under the home"
        );
        assert_eq!(scope(None, Some("work")).label(), "~/work");
    }

    #[test]
    fn every_spelling_of_one_checkout_derives_one_writer_lease() {
        let instances = world();
        let patch = writer_lease(true, &instances);
        let lease = |args: serde_json::Value| patch.resource_in(&args, &AsWritten);
        let edits = serde_json::json!([]);
        let by_repository = lease(serde_json::json!({"machine": "local/int-1",
            "repository": "app", "edits": edits}));
        assert_eq!(by_repository.as_deref(), Some("ws:local/int-1#app"));
        for root in ["stack/app", "~/stack/app", "~/stack/app/", "stack/app/"] {
            assert_eq!(
                lease(serde_json::json!({"machine": "local/int-1", "root": root, "edits": edits})),
                by_repository,
                "{root}"
            );
            // H4: workspace.sync.v1 derives the exact same writer Lease as workspace.patch.v1.
            let sync = crate::sync_verbs::sync_writer_lease(&instances);
            assert_eq!(
                sync.resource_in(
                    &serde_json::json!({"machine": "local/int-1", "guest_root": root}),
                    &AsWritten
                ),
                by_repository,
                "sync lease for {root}"
            );
            assert_eq!(
                sync.resource_in(
                    &serde_json::json!({"machine": "int-1", "instance": "local", "guest_root": root}),
                    &AsWritten
                ),
                by_repository,
                "sync bare+instance lease for {root}"
            );
        }
        assert_eq!(
            lease(
                serde_json::json!({"machine": "local/int-1", "repository": "./app/",
                "edits": edits})
            ),
            by_repository
        );
        // A set is one set whichever member names each repository and in whatever order.
        let set = lease(
            serde_json::json!({"machine": "local/int-1", "repository": "web",
            "repositories": ["app/", "web"], "edits": edits}),
        );
        assert_eq!(set.as_deref(), Some("ws:local/int-1#app,web"));
        assert_eq!(
            lease(
                serde_json::json!({"machine": "local/int-1", "root": "~/stack/app",
                "repositories": ["web"], "edits": edits})
            ),
            set
        );
        // Any other root is its own directory, and the stack itself is not a repository.
        assert_eq!(
            lease(
                serde_json::json!({"machine": "local/int-1", "root": "~/stack",
                "edits": edits})
            )
            .as_deref(),
            Some("ws:local/int-1#~/stack")
        );
    }

    #[test]
    fn the_writer_lease_is_the_edit_workspace_and_optional_for_a_run() {
        let instances = world();
        let args = serde_json::json!({"machine": "int-1", "instance": "local",
            "repository": "app", "repositories": ["web"], "edits": []});
        let patch = writer_lease(true, &instances);
        assert_eq!(
            patch.resource_in(&args, &AsWritten).as_deref(),
            Some("ws:local/int-1#app,web")
        );
        let run = writer_lease(false, &instances);
        assert_eq!(run.resource_in(&args, &AsWritten), None);
        let mut asked = args.clone();
        asked["exclusive_write"] = serde_json::json!(true);
        assert_eq!(
            run.resource_in(&asked, &AsWritten).as_deref(),
            Some("ws:local/int-1#app,web")
        );
        let mut eval_write = args;
        eval_write["write"] = serde_json::json!(true);
        assert_eq!(
            run.resource_in(&eval_write, &AsWritten).as_deref(),
            Some("ws:local/int-1#app,web")
        );
    }

    #[test]
    fn workspace_run_derives_secret_resource_only_when_secrets_are_requested() {
        let instances = world();
        let plain = serde_json::json!({"machine": "local/int-1", "command": ["echo", "ok"]});
        assert_eq!(
            run_decision_resource(&instances, &plain, &AsWritten).as_deref(),
            Some("local/int-1")
        );
        let with_secrets = serde_json::json!({
            "machine": "local/int-1",
            "command": ["env"],
            "secrets": { "B": "z-token", "A": "a-otp" }
        });
        assert_eq!(
            run_decision_resource(&instances, &with_secrets, &AsWritten).as_deref(),
            Some("secret:a-otp+z-token")
        );
    }

    #[test]
    fn explicit_instance_and_legacy_kind_derive_on_the_effect_machine_not_the_view() {
        struct Contradictory;
        impl MachineNames for Contradictory {
            fn machine(&self, _: &str) -> String {
                "wrong/name".into()
            }
        }
        let instances = world();
        let args = serde_json::json!({"machine": "boat/dup",
            "instance": "boat-android-emu", "repository": "app", "edits": []});
        assert_eq!(
            writer_lease(true, &instances)
                .resource_in(&args, &Contradictory)
                .as_deref(),
            Some("ws:boat-android-emu/dup#app")
        );
        assert_eq!(
            run_decision_resource(&instances, &args, &Contradictory).as_deref(),
            Some("boat-android-emu/dup")
        );
        let mut secret = args.clone();
        secret["secrets"] = serde_json::json!({"TOKEN": "z-token"});
        assert_eq!(
            run_decision_resource(&instances, &secret, &Contradictory).as_deref(),
            Some("secret:z-token"),
            "secret policy stays ahead of the machine resource"
        );
    }

    #[test]
    fn ambiguous_kind_derives_no_writer_lease() {
        let instances = world();
        let args = serde_json::json!({"machine": "firecracker/dup", "repository": "app",
            "edits": []});
        assert_eq!(
            writer_lease(true, &instances).resource_in(&args, &AsWritten),
            None
        );
    }
}
