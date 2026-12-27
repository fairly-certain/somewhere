//! The workspace family (rust-r2.md, commit 21; core-and-federation.md, "Concurrent
//! workspace access"; scenario S4). A workspace is one machine's checkout of a set of
//! repositories, `ws:<machine>#<repositories>`, whose Generation the kernel keeps as the
//! number of writer steps committed to it (sw_kernel_types::workspace). The machine is named
//! through the `machines` View, so `int-7961` and `firecracker/int-7961` are one workspace.
//!
//! - `workspace.edit.v1` is a writer step: one command in a repository under the
//!   workspace's `exclusive_write` Lease, a second writer waiting on the first one's release
//!   rather than refused. The paths whose state the command moved are the step's touched
//!   paths; their state and content before it are its shadow snapshot, which the kernel
//!   retains with the step's entry.
//! - `workspace.revert.v1` restores the paths one edit's or patch's step touched to their
//!   content before it, and nothing else, as a writer step of its own with its own Decision.
//!   It is registered wherever an edit or a patch is, and reverts a root's patch as it does a
//!   repository's. It is refused, with nothing written, when a later step changed the same
//!   paths, a later step has no snapshot, the step's snapshot is incomplete, or the paths
//!   changed outside Forge since.
//! - `workspace.combine.v1` is declared as the separate Operation that combines another
//!   workspace's edits; it is refused `capability-unsupported` until a merge exists, as Go
//!   refused it.
//! - `workspace.read.v1`, `workspace.search.v1`, `workspace.list.v1`, `workspace.patch.v1`
//!   and `workspace.run.v1` are the typed file verbs over the instance's workspace calls
//!   (crate::fs); a patch is a writer step whose snapshot `workspace.revert.v1` restores.
//!
//! The family reaches a machine's checkout through the [`Checkout`] the composition root gives
//! its instance, when it gives one (the harness's fakes), and otherwise by running git through
//! the instance's executor under the step's attempt (crate::git). `Checkout` is the family's:
//! no provider kind fills it. A step's command is non-replayable, as the
//! capabilities declare, so the kernel never runs one again on a lookup's say-so (F147).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod arguments;
pub mod checkout;
mod failure;
pub mod git_observer;
mod output;
pub use failure::reason::HINTS;
pub use git_observer::{
    DEFAULT_WORKSPACE_ROOTS, GIT_OBSERVE, GIT_POLL, GIT_PROBE_SCRIPT, ParsedProbe, ProbeDiagnostic,
    match_issue_key, parse_probe, parse_probe_detailed, resolve_workspace_roots, vocabulary,
};
mod fs;
mod git;
mod step;
pub mod sync_verbs;
mod verbs;

pub use fs::fast::{FastAnswer, FastReads, SERVED as FAST_READS};

pub use checkout::{Checkout, Contents, PathState, Reached, ReadAt, TreeState, Writes};

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use jiff::SignedDuration;
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::{
    Executor, FileTransfer, GuestCas, GuestPath, InstanceId, OperationContext, ProviderKind,
    WorkspaceFs,
};
use sw_kernel_types::{
    ArgumentsCheck, DeriveLease, EffectCall, InvalidCapability, LeaseDecl, LeaseOn, Mode,
    RegistryError, ResourceKind, SourceRefused,
};
use sw_verb::{Invalid, Options, Verb, complete, declare};

use crate::arguments::Request;
use crate::failure::WorkspaceFailure;
use crate::step::Repo;
use crate::verbs::{Combine, Edit, Revert};

/// The family's capabilities.
pub const EDIT: &str = <Edit as Verb>::NAME;
pub const REVERT: &str = <Revert as Verb>::NAME;
pub const COMBINE: &str = <Combine as Verb>::NAME;
pub const READ: &str = <fs::Read as Verb>::NAME;
pub const SEARCH: &str = <fs::Search as Verb>::NAME;
pub const LIST: &str = <fs::List as Verb>::NAME;
pub const OUTLINE: &str = <fs::Outline as Verb>::NAME;
pub const CAPSULE: &str = <fs::Capsule as Verb>::NAME;
pub const PATCH: &str = <fs::Patch as Verb>::NAME;
pub const RUN: &str = <fs::Run as Verb>::NAME;
pub const EVAL: &str = <fs::Eval as Verb>::NAME;
pub const SYNC_PLAN: &str = sync_verbs::SYNC_PLAN;
pub const SYNC: &str = sync_verbs::SYNC;

/// How long a workspace writer's Lease lasts without its holder acting again: a waiting
/// writer fences a holder only once this has passed.
pub const LEASE: SignedDuration = SignedDuration::from_mins(30);

/// How long one step's command may run.
pub(crate) const COMMAND_TIMEOUT: SignedDuration = SignedDuration::from_mins(20);

/// Why the family could not register.
#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    #[error(transparent)]
    Name(#[from] InvalidCapability),
    #[error(transparent)]
    Schema(#[from] RegistryError),
}

impl From<Invalid> for RegisterError {
    fn from(invalid: Invalid) -> Self {
        match invalid {
            Invalid::Name(e) => RegisterError::Name(e),
            Invalid::Registry(e) => RegisterError::Schema(e),
        }
    }
}

/// How the family reaches an instance's checkouts.
#[derive(Clone)]
enum Checkouts {
    /// The composition root gave the instance a checkout of its own.
    Kept(Arc<dyn Checkout>),
    /// The family runs git in the machine through the instance's executor.
    Git(Arc<dyn Executor>),
}

impl Checkouts {
    /// The checkout one step reaches, under the step's attempt.
    fn under(&self, op: OperationContext) -> Arc<dyn Checkout> {
        match self {
            Checkouts::Kept(checkout) => checkout.clone(),
            Checkouts::Git(executor) => Arc::new(git::GitCheckout {
                executor: executor.clone(),
                op,
            }),
        }
    }
}

/// One instance whose machines the family reaches: their checkouts, their workspace calls,
/// or both.
#[derive(Clone)]
struct Reach {
    id: InstanceId,
    kind: ProviderKind,
    checkouts: Option<Checkouts>,
    fs: Option<Arc<dyn WorkspaceFs>>,
    file_transfer: Option<Arc<dyn FileTransfer>>,
    guest_cas: Option<Arc<dyn GuestCas>>,
    /// Batches of reads in one guest command, when `fs` is the executor fallback.
    prefetch: Option<fs::prefetch::Prefetch>,
}

/// The instances the family reaches, and the host's own.
#[derive(Clone)]
struct Instances {
    all: Vec<Reach>,
    host: Option<InstanceId>,
}

impl Instances {
    /// The checkout of the machine `request` names, under the attempt of the step `call`,
    /// and the name its instance lists: the `instance` argument, else the instance the name
    /// is qualified with by ID or kind, else the host's own.
    fn repo(&self, call: &EffectCall<'_>, request: &Request) -> Result<Repo, WorkspaceFailure> {
        let (reach, name) = self.reach(&request.machine, request.instance.as_deref())?;
        let checkouts = reach
            .checkouts
            .as_ref()
            .ok_or_else(|| WorkspaceFailure::Unreachable {
                machine: request.machine.clone(),
            })?;
        let repository = GuestPath::new(request.repository.clone())
            .map_err(|e| WorkspaceFailure::Arguments(e.to_string()))?;
        Ok(Repo {
            checkout: checkouts.under(OperationContext::of(call, None)),
            machine: name.to_owned(),
            repository,
        })
    }

    /// The instance a machine is on and its name there: the `instance` argument, else the
    /// instance the name is qualified with by ID or kind, else the host's own.
    fn reach<'a>(
        &self,
        machine: &'a str,
        instance: Option<&'a str>,
    ) -> Result<(&Reach, &'a str), WorkspaceFailure> {
        let (qualifier, name) = match machine.rsplit_once('/') {
            Some((q, n)) => (Some(q), n),
            None => (None, machine),
        };
        agreeing(&self.named(), machine, instance)?;
        let wanted = instance.or(qualifier);
        let reach = match wanted {
            Some(q) => self
                .all
                .iter()
                .find(|r| r.id.as_str() == q)
                .or_else(|| self.all.iter().find(|r| r.kind.as_str() == q)),
            None => self
                .host
                .as_ref()
                .and_then(|h| self.all.iter().find(|r| &r.id == h)),
        }
        .ok_or_else(|| WorkspaceFailure::Unreachable {
            machine: machine.to_owned(),
        })?;
        Ok((reach, name))
    }
}

impl Instances {
    /// Each instance the family reaches, by its ID and its kind.
    fn named(&self) -> Vec<(String, String)> {
        self.all
            .iter()
            .map(|r| (r.id.as_str().to_owned(), r.kind.as_str().to_owned()))
            .collect()
    }

    /// The check admission and a preview make of every workspace capability's arguments,
    /// before any policy is read, Lease derived or provider called: a machine qualified by
    /// one instance with an `instance` argument naming another is refused, so the policy's
    /// resource, the writer Lease and the instance the call reaches are one machine.
    fn selectors(&self) -> ArgumentsCheck {
        let named = self.named();
        ArgumentsCheck(Arc::new(move |arguments| {
            let text = |member: &str| arguments.get(member).and_then(serde_json::Value::as_str);
            let Some(machine) = text("machine") else {
                return Ok(());
            };
            agreeing(&named, machine, text("instance")).map_err(|failure| {
                SourceRefused::new(failure::reason::SW_WORKSPACE_ARGUMENTS, failure.to_string())
            })
        }))
    }
}

/// Refuses `machine` qualified as `<q>/<name>` beside an `instance` that names an instance
/// `q` is neither the ID nor the kind of: the two would reach different machines. An
/// instance this daemon does not have is left to the reach, which refuses it unreachable.
fn agreeing(
    named: &[(String, String)],
    machine: &str,
    instance: Option<&str>,
) -> Result<(), WorkspaceFailure> {
    let (Some(instance), Some((qualifier, _))) = (instance, machine.rsplit_once('/')) else {
        return Ok(());
    };
    let Some((id, kind)) = named
        .iter()
        .find(|(id, _)| id == instance)
        .or_else(|| named.iter().find(|(_, kind)| kind == instance))
    else {
        return Ok(());
    };
    if qualifier == id || qualifier == kind {
        return Ok(());
    }
    Err(WorkspaceFailure::Arguments(format!(
        "the machine {machine} is qualified by {qualifier}, but the instance argument names {instance} ({kind}); name the instance once, or name the same one in both"
    )))
}

/// The workspace Lease the effect was handed: its resource is the workspace ID the kernel
/// resolved, and the Generation it is bound to.
fn writer(call: &EffectCall<'_>) -> Result<(String, u64), WorkspaceFailure> {
    call.leases
        .iter()
        .find(|l| l.resource.kind == ResourceKind::Workspace && l.mode == Mode::ExclusiveWrite)
        .map(|l| (l.resource.id.clone(), l.resource.generation))
        .ok_or(WorkspaceFailure::NoWriterLease)
}

/// The workspace's writer Lease, derived from the arguments with the machine named through
/// the `machines` View; it waits for a held one.
fn writer_lease() -> LeaseDecl {
    LeaseDecl::on(
        ResourceKind::Workspace,
        Mode::ExclusiveWrite,
        LeaseOn::Derived(DeriveLease(Arc::new(|arguments, names| {
            Request::of(arguments).ok().map(|r| r.workspace(names))
        }))),
        LEASE,
    )
    .naming("the workspace's one writer")
    .waiting()
}

/// The writer Lease for `workspace.revert.v1`, which defaults to the guest home directory
/// (`ws:<machine>#~`) when both `repository` and `root` are omitted.
fn revert_writer_lease() -> LeaseDecl {
    LeaseDecl::on(
        ResourceKind::Workspace,
        Mode::ExclusiveWrite,
        LeaseOn::Derived(DeriveLease(Arc::new(|arguments, names| {
            Request::of_revert(arguments)
                .ok()
                .map(|r| r.workspace(names))
        }))),
        LEASE,
    )
    .naming("the workspace's one writer")
    .waiting()
}

/// What the composition root tells the family.
#[derive(Clone, Default)]
pub struct Settings {
    /// The instances whose machines host managed guests, with the stack's checkouts under
    /// `~/stack`, which the family reaches by running git through the instance's executor.
    /// The composition root names them: today Firecracker's and Apple's, as before K1's
    /// phase 4. Widening it to an instance composed from its verbs waits for managed guest
    /// provisioning over the verbs, the track's last proof.
    pub managed_guests: BTreeSet<InstanceId>,
    /// The checkout the composition root gives an instance of its own, which the family
    /// reaches instead of running git: today the harness's, over its fakes' files.
    pub checkouts: BTreeMap<InstanceId, Arc<dyn Checkout>>,
    /// The workspace calls the composition root gives an instance in place of its own
    /// (`Instance::workspace_fs`): today the tests', over files in memory.
    pub workspace_fs: BTreeMap<InstanceId, Arc<dyn WorkspaceFs>>,
    /// Shared claim type registry into which the Git observer registers its vocabulary.
    pub claim_types: Option<sw_claims::ClaimTypeRegistry>,
    /// Guest workspace root directory scanned by `workspace.git.observe.v1` and
    /// `workspace.git.poll.v1`.
    pub workspace_root: Option<String>,
    /// Whether the daemon follows the 30 s recurring `workspace.git.poll.v1` schedule.
    pub follow_git: bool,
    /// Optional host secret reader used by `workspace.run.v1` to resolve named bindings into
    /// ephemeral step environment variables (scrubbing resolved bytes from returned output).
    pub secrets: Option<Arc<dyn sw_compute::SecretReader>>,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("managed_guests", &self.managed_guests)
            .field("checkouts", &self.checkouts.keys().collect::<Vec<_>>())
            .field(
                "workspace_fs",
                &self.workspace_fs.keys().collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// Registers the family as [`register_with_fast_reads`] does, keeping no fast path.
pub fn register(composer: &mut Composer, settings: &Settings) -> Result<(), RegisterError> {
    register_with_fast_reads(composer, settings).map(drop)
}

/// Registers the family. Its writer steps go over every instance the composer holds that
/// the composition root gave a checkout, or that hosts managed guests and runs a command;
/// its file verbs, and the revert of a patch, over every instance with workspace calls, its
/// kind's or the executor fallback's. The host's own instance is `local` when one is so named, else the first. It
/// answers the fast path for the file verbs' reads when it registered them.
pub fn register_with_fast_reads(
    composer: &mut Composer,
    settings: &Settings,
) -> Result<Option<FastReads>, RegisterError> {
    if let Some(reg) = &settings.claim_types {
        for ty in git_observer::vocabulary() {
            let _ = reg.register_type(ty);
        }
    }
    let non_enroll: BTreeSet<InstanceId> = composer
        .instances()
        .filter(|i| {
            !(i.constraints.allocation == sw_compute::Allocation::Enroll
                && i.constraints.isolation == sw_compute::Isolation::Process)
        })
        .map(|i| i.id.clone())
        .collect();
    let git_targets: Vec<git_observer::GitTarget> = composer
        .instances()
        .filter_map(|i| {
            let executor = i.executor.as_ref()?.clone();
            Some(git_observer::GitTarget {
                id: i.id.clone(),
                kind: i.kind.clone(),
                executor,
                enroll: !non_enroll.contains(&i.id),
            })
        })
        .collect();
    let all: Vec<Reach> = composer
        .instances()
        .filter_map(|i| {
            let guest = settings.managed_guests.contains(&i.id);
            let checkouts = match (settings.checkouts.get(&i.id), &i.executor) {
                (Some(kept), _) => Some(Checkouts::Kept(kept.clone())),
                (None, Some(executor)) if guest => Some(Checkouts::Git(executor.clone())),
                (None, _) => None,
            };
            let given = settings
                .workspace_fs
                .get(&i.id)
                .cloned()
                .or_else(|| i.workspace_fs.clone());
            // Only the executor fallback runs a command per file: a kind's own channel and
            // the root's calls are left as they are.
            let prefetch = match (&given, &i.executor) {
                (None, Some(executor)) => Some(fs::prefetch::Prefetch::new(executor.clone())),
                _ => None,
            };
            let fs = given.or_else(|| i.workspace_fs());
            let file_transfer = i.file_transfer();
            let guest_cas = i.guest_cas.clone();
            (checkouts.is_some() || fs.is_some() || file_transfer.is_some()).then(|| Reach {
                id: i.id.clone(),
                kind: i.kind.clone(),
                checkouts,
                fs,
                file_transfer,
                guest_cas,
                prefetch,
            })
        })
        .collect();
    let roots = git_observer::resolve_workspace_roots(settings.workspace_root.as_deref());
    // The host's own instance: `local`, else the first non-Enroll instance, falling back to
    // Enroll only when no non-Enroll instance exists.
    let pick = |rs: Vec<&Reach>| {
        rs.iter()
            .find(|r| r.id.as_str() == "local")
            .or_else(|| rs.iter().find(|r| non_enroll.contains(&r.id)))
            .or(rs.first())
            .map(|r| r.id.clone())
    };
    let checkout_host = pick(all.iter().filter(|r| r.checkouts.is_some()).collect());
    let Some(host) = checkout_host
        .clone()
        .or_else(|| pick(all.iter().filter(|r| r.fs.is_some()).collect()))
    else {
        let default_git = git_targets
            .iter()
            .find(|t| t.id.as_str() == "local")
            .or_else(|| git_targets.iter().find(|t| non_enroll.contains(&t.id)))
            .or_else(|| git_targets.first());
        if let Some(first_git) = default_git {
            let host = first_git.id.as_str().to_owned();
            git_observer::register_observer(
                composer,
                &host,
                git_targets,
                roots,
                settings.follow_git,
                settings.claim_types.as_ref(),
            )?;
        }
        return Ok(None);
    };
    let instances = Instances {
        all,
        host: Some(host.clone()),
    };
    // The writer's Lease on the workspace, held across the step's command.
    let selectors = instances.selectors();
    let step = |o: &mut Options| {
        o.admits = Some(selectors.clone());
        o.leases = vec![writer_lease()];
        o.resource = Some("/machine".into());
        o.timeout = COMMAND_TIMEOUT + SignedDuration::from_mins(5);
    };
    if checkout_host.is_some() {
        composer.capability(complete(declare(Combine, host.as_str()).options(step))?);
        let edit = Edit {
            instances: instances.clone(),
        };
        composer.capability(complete(declare(edit, host.as_str()).options(step))?);
    }
    let file_verbs = instances.all.iter().any(|r| r.fs.is_some());
    // A revert restores an edit's step through a checkout and a patch's through the
    // workspace calls, so every instance with either reaches it.
    if checkout_host.is_some() || file_verbs {
        let revert = Revert {
            instances: instances.clone(),
        };
        composer.capability(complete(declare(revert, host.as_str()).options(|o| {
            step(o);
            o.leases = vec![revert_writer_lease()];
            o.reads_snapshots = true;
        }))?);
    }
    let sync_capable = instances
        .all
        .iter()
        .any(|r| r.file_transfer.is_some() || r.guest_cas.is_some());
    if sync_capable {
        sync_verbs::register(composer, host.as_str(), &instances)?;
    }
    let fast = if file_verbs {
        fs::register(
            composer,
            host.as_str(),
            &instances,
            settings.secrets.clone(),
        )?;
        Some(FastReads::new(instances))
    } else {
        None
    };
    git_observer::register_observer(
        composer,
        host.as_str(),
        git_targets,
        roots,
        settings.follow_git,
        settings.claim_types.as_ref(),
    )?;
    Ok(fast)
}

#[cfg(test)]
mod tests {
    use super::agreeing;

    #[test]
    fn a_qualifier_and_an_instance_agree_or_are_refused() {
        let named = vec![
            ("local".to_owned(), "firecracker".to_owned()),
            ("fc2".to_owned(), "firecracker".to_owned()),
            ("mac".to_owned(), "apple".to_owned()),
        ];
        let ok =
            |machine: &str, instance: Option<&str>| agreeing(&named, machine, instance).is_ok();
        assert!(ok("local/int-1", Some("local")), "the same ID");
        assert!(ok("firecracker/int-1", Some("fc2")), "the instance's kind");
        assert!(ok("int-1", Some("mac")), "a bare name takes the instance");
        assert!(ok("mac/int-1", None), "a qualifier alone");
        assert!(
            ok("x/int-1", Some("nowhere")),
            "an unknown instance is the reach's to refuse"
        );
        assert!(!ok("mac/int-1", Some("local")), "another instance's ID");
        assert!(!ok("apple/int-1", Some("fc2")), "another instance's kind");
        assert!(
            !ok("elsewhere/int-1", Some("local")),
            "a qualifier no instance has"
        );
    }

    #[test]
    fn implicit_default_host_excludes_enroll_instances_when_non_enroll_exists() {
        use std::collections::BTreeSet;
        use std::sync::Arc;
        use sw_compute::{
            Allocation, Constraints, Executor, Factory, Instance, InstanceId, Isolation,
            LookupContext, OperationContext, Persistence, ProviderError, ProviderKind, RunReply,
            RunRequest,
        };
        use sw_kernel_types::{Disposition, EffectFuture, Observation, ProviderClass, SchemaDoc};

        #[derive(Debug)]
        struct NoopExec;
        impl Executor for NoopExec {
            fn run<'a>(
                &'a self,
                _: &'a OperationContext,
                _: RunRequest,
            ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
                Box::pin(async {
                    Err(ProviderError::Failed {
                        reason: sw_compute::reason::SW_PROVIDER_FAILED,
                        message: "noop".into(),
                    })
                })
            }
            fn reconcile<'a>(
                &'a self,
                _: &'a LookupContext,
                _: &'a RunRequest,
            ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
                Box::pin(async {
                    Ok(Disposition::Unknown {
                        observation: Observation {
                            provider: "noop".into(),
                            native: serde_json::json!({}),
                        },
                    })
                })
            }
        }

        let make = |id: &str, kind: &str, alloc: Allocation| {
            let mut inst = Instance::new(
                InstanceId::new(id).expect("id"),
                &Factory {
                    kind: ProviderKind::new(kind).expect("kind"),
                    schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
                    verbs: BTreeSet::new(),
                    class: ProviderClass::EvidenceOnly,
                    constraints: Constraints {
                        architectures: vec!["amd64".into()],
                        isolation: Isolation::Process,
                        persistence: Persistence::Persistent,
                        max_memory_mib: None,
                        allocation: alloc,
                        hosts: Vec::new(),
                        channel: false,
                    },
                    build: Arc::new(|_, _, _| unreachable!()),
                },
            );
            inst.executor = Some(Arc::new(NoopExec));
            inst
        };

        // Enroll instance sorts alphabetically before non-Enroll instance.
        let mut composer = sw_core::Composer::new();
        composer.instance(make("alpha-hostdir", "hostdir", Allocation::Enroll));
        composer.instance(make("zeta-vm", "firecracker", Allocation::Allocate));
        let settings = super::Settings {
            managed_guests: BTreeSet::from([InstanceId::new("zeta-vm").expect("id")]),
            ..super::Settings::default()
        };
        super::register(&mut composer, &settings).expect("register");
        let comp = composer.compose(1).expect("compose");
        let read_decl = comp
            .registry
            .get(&sw_kernel_types::CapabilityName::new(super::READ).expect("cap"))
            .expect("workspace.read.v1 registered");
        assert_eq!(read_decl.provider, "zeta-vm");

        // When only Enroll exists, falls back to the Enroll instance.
        let mut enroll_only = sw_core::Composer::new();
        enroll_only.instance(make("alpha-hostdir", "hostdir", Allocation::Enroll));
        super::register(&mut enroll_only, &super::Settings::default()).expect("register");
        let comp_only = enroll_only.compose(1).expect("compose");
        let read_only = comp_only
            .registry
            .get(&sw_kernel_types::CapabilityName::new(super::READ).expect("cap"))
            .expect("workspace.read.v1 registered");
        assert_eq!(read_only.provider, "alpha-hostdir");
    }
}
