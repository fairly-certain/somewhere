//! A small world for the kernel's driver interface: fake handlers that answer at once and
//! keep their own ledger of what ran, a manual clock, and a real store file that a crash
//! drops and a restart reopens. The scenario runner of commit 10 replaces this harness.

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Attempt, CapabilityDecl, CapabilityName, ChildSpec, Code, Composite, Delegation, Disposition,
    Effect, EffectCall, EffectError, EffectFuture, EffectRequest, Execute, Intent, IntentKey,
    Kernel, KernelConfig, KernelError, LeaseDecl, Mode, Observation, OperationId, ProviderClass,
    Receipt, Reconcilable, Recovery, Registry, RegistryBuilder, ResourceKind, RngIds, SchemaDoc,
    Submitted, WaitPolicy, WhenBusy, reason,
};

pub(crate) const RULES: &str =
    include_str!("../../../../docs/proposals/forge/core-platform/fixtures/policy-rules.yaml");

/// What a fake effect answers when it runs.
#[derive(Debug, Clone)]
pub(crate) enum Behaviour {
    Succeed,
    Fail,
    /// The effect happens and its answer is lost on the way back: the call answers that
    /// its outcome is unknown.
    LoseAnswer,
}

/// A fake handler with its own truth ledger: every attempt it ran or was asked about.
#[derive(Debug)]
pub(crate) struct Fake {
    pub(crate) provider: String,
    pub(crate) runs: Mutex<Vec<Attempt>>,
    pub(crate) reconciles: Mutex<Vec<Attempt>>,
    pub(crate) behaviour: Mutex<Behaviour>,
    pub(crate) dispositions: Mutex<VecDeque<Disposition>>,
    /// The class the handler declares for every attempt.
    pub(crate) class: Mutex<ProviderClass>,
    /// Lookups fail, as an unreachable runtime daemon does, while this is set.
    pub(crate) unreachable: Mutex<bool>,
    /// The daemon identity each run and lookup presented, in order (F58).
    pub(crate) presented: Mutex<Vec<sw_kernel::DaemonIdentity>>,
    /// The delegation each effect execution received on `EffectCall::delegation`.
    pub(crate) delegations: Mutex<Vec<Option<Delegation>>>,
}

impl Fake {
    pub(crate) fn new(provider: &str) -> Arc<Fake> {
        Arc::new(Fake {
            provider: provider.into(),
            runs: Mutex::new(Vec::new()),
            reconciles: Mutex::new(Vec::new()),
            behaviour: Mutex::new(Behaviour::Succeed),
            dispositions: Mutex::new(VecDeque::new()),
            class: Mutex::new(ProviderClass::EvidenceOnly),
            unreachable: Mutex::new(false),
            presented: Mutex::new(Vec::new()),
            delegations: Mutex::new(Vec::new()),
        })
    }

    pub(crate) fn delegations(&self) -> Vec<Option<Delegation>> {
        self.delegations.lock().expect("ledger").clone()
    }

    pub(crate) fn presented(&self) -> Vec<sw_kernel::DaemonIdentity> {
        self.presented.lock().expect("ledger").clone()
    }

    pub(crate) fn runs(&self) -> Vec<Attempt> {
        self.runs.lock().expect("ledger").clone()
    }

    pub(crate) fn reconciles(&self) -> Vec<Attempt> {
        self.reconciles.lock().expect("ledger").clone()
    }

    pub(crate) fn fail(&self) {
        *self.behaviour.lock().expect("behaviour") = Behaviour::Fail;
    }

    pub(crate) fn lose_answers(&self) {
        *self.behaviour.lock().expect("behaviour") = Behaviour::LoseAnswer;
    }

    /// Declares the handler authoritative, over a one-link chain.
    pub(crate) fn authoritative(&self) {
        *self.class.lock().expect("class") = ProviderClass::Authoritative {
            chain: sw_kernel::Chain::new([self.provider.clone()]).expect("a chain"),
        };
    }

    /// Makes every lookup fail, or answer again.
    pub(crate) fn unreachable(&self, unreachable: bool) {
        *self.unreachable.lock().expect("unreachable") = unreachable;
    }

    pub(crate) fn answer(&self, disposition: Disposition) {
        self.dispositions
            .lock()
            .expect("dispositions")
            .push_back(disposition);
    }

    fn receipt(&self, call: &EffectCall<'_>) -> Receipt {
        let machine = call
            .arguments
            .get("machine")
            .and_then(Value::as_str)
            .unwrap_or("none");
        let name = machine.rsplit('/').next().unwrap_or(machine);
        let mut output = serde_json::Map::new();
        output.insert(
            "machine".into(),
            json!({"changed": true, "state": "running"}),
        );
        Receipt {
            provider: self.provider.clone(),
            native: json!({"container": name, "status": "running"}),
            output,
            summary: format!("{name} is running."),
            resource_generation: call
                .arguments
                .get("resource_generation")
                .and_then(Value::as_u64)
                .map(|g| g + 1),
        }
    }

    pub(crate) fn observation(&self) -> Observation {
        Observation {
            provider: self.provider.clone(),
            native: json!({"seen": true}),
        }
    }
}

impl Execute for Fake {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        self.runs.lock().expect("ledger").push(*call.attempt);
        self.presented
            .lock()
            .expect("ledger")
            .push(call.daemon.clone());
        self.delegations
            .lock()
            .expect("ledger")
            .push(call.delegation.cloned());
        let answer = match *self.behaviour.lock().expect("behaviour") {
            Behaviour::Succeed => Ok(self.receipt(&call)),
            Behaviour::Fail => Err(EffectError {
                code: Code::Failed,
                reason: reason::SW_EFFECT_FAILED,
                message: "the provider refused".into(),
                chain: vec!["exit status 1".into()],
                retryable: false,
            }),
            Behaviour::LoseAnswer => Err(EffectError {
                code: Code::OutcomeUnknown,
                reason: reason::SW_OUTCOME_UNKNOWN,
                message: "the answer was lost".into(),
                chain: Vec::new(),
                retryable: false,
            }),
        };
        Box::pin(async move { answer })
    }
}

impl Reconcilable for Fake {
    fn reconcile<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        self.reconciles.lock().expect("ledger").push(*call.attempt);
        self.presented
            .lock()
            .expect("ledger")
            .push(call.daemon.clone());
        self.delegations
            .lock()
            .expect("ledger")
            .push(call.delegation.cloned());
        if *self.unreachable.lock().expect("unreachable") {
            return Box::pin(async {
                Err(EffectError {
                    code: Code::Failed,
                    reason: reason::SW_EFFECT_FAILED,
                    message: "the runtime daemon's socket refused the connection".into(),
                    chain: Vec::new(),
                    retryable: true,
                })
            });
        }
        let answer = self
            .dispositions
            .lock()
            .expect("dispositions")
            .pop_front()
            .unwrap_or(Disposition::Unknown {
                observation: self.observation(),
            });
        Box::pin(async move { Ok(answer) })
    }

    fn class(&self, _arguments: &Value) -> ProviderClass {
        self.class.lock().expect("class").clone()
    }
}

/// Polls a fake effect, which completes at once.
pub(crate) fn block_on<T>(mut future: EffectFuture<'_, T>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("a fake effect completes at once"),
    }
}

/// Ships the fake's interrupted history with a reconcilable write: with no answer queued
/// the fake cannot say, so the hook answers unknown (durability design, "Preserve meaning
/// through an upgrade"). The fake answers each lookup from what a test queues, so it has no
/// history whose effect ran, and says so (F47).
pub(crate) fn interrupted(mut decl: CapabilityDecl) -> CapabilityDecl {
    decl.recovery
        .histories
        .push(sw_kernel::InterruptedHistory::own(
            decl.recovery.semantic,
            json!({"machine": "apple/int-0000"}),
            sw_kernel::DispositionKind::Unknown,
        ));
    decl.recovery.cannot_perform = Some(sw_kernel::CannotPerform::ScriptedLookups);
    decl
}

pub(crate) fn name(text: &str) -> CapabilityName {
    CapabilityName::new(text).expect("capability name")
}

pub(crate) fn key(text: &str) -> IntentKey {
    IntentKey::new(text).expect("key")
}

const MACHINE_INPUT: &str = r#"{"type":"object","required":["machine"],"properties":{"machine":{"type":"string"},"resource_generation":{"type":"integer"}}}"#;
const MACHINE_OUTPUT: &str = r#"{"type":"object","properties":{"machine":{"type":"object"}}}"#;

/// A fake GitLab source: the pipelines it reports, and how many times it was read.
#[derive(Debug, Default)]
pub(crate) struct Pipelines {
    pub(crate) rows: Mutex<Vec<Value>>,
    pub(crate) reads: Mutex<u32>,
    pub(crate) down: Mutex<bool>,
    /// The reason each read is refused with, while set.
    pub(crate) refusing: Mutex<Option<sw_kernel::Reason>>,
}

impl Pipelines {
    pub(crate) fn set(&self, rows: Vec<Value>) {
        *self.rows.lock().expect("pipelines") = rows;
    }

    pub(crate) fn reads(&self) -> u32 {
        *self.reads.lock().expect("reads")
    }
}

impl Execute for Pipelines {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        *self.reads.lock().expect("reads") += 1;
        let refusing = self.refusing.lock().expect("refusing").clone();
        let answer = if let Some(reason) = refusing {
            Err(EffectError::new(
                Code::Failed,
                reason,
                "GitLab refused the read",
            ))
        } else if *self.down.lock().expect("down") {
            Err(EffectError {
                code: Code::Failed,
                reason: reason::SW_EFFECT_FAILED,
                message: "GitLab did not answer".into(),
                chain: vec![],
                retryable: true,
            })
        } else {
            let rows = self.rows.lock().expect("pipelines").clone();
            let mut output = serde_json::Map::new();
            output.insert("pipelines".into(), Value::Array(rows.clone()));
            Ok(Receipt {
                provider: "gitlab".into(),
                native: json!({"count": rows.len()}),
                output,
                summary: format!("{} pipelines.", rows.len()),
                resource_generation: None,
            })
        };
        Box::pin(async move { answer })
    }
}

/// An account the fake pipelines read's source refuses, as a family refuses an instance it
/// does not have.
pub(crate) const UNKNOWN_ACCOUNT: &str = "gitlab/unknown.test";

/// The schedule of the fake pipelines read: every 60 s with up to 10 s of jitter, while
/// failing every 20 s, on the account's bucket of 120 tokens refilled at 600 an hour.
pub(crate) fn pipelines_schedule() -> sw_kernel::Recurrence {
    sw_kernel::Recurrence {
        interval: SignedDuration::from_secs(60),
        jitter: SignedDuration::from_secs(10),
        while_failing: Some(sw_kernel::WhileFailing {
            interval: SignedDuration::from_secs(20),
            holds: None,
        }),
        source: Arc::new(|arguments: &Value| {
            let account = arguments
                .get("account")
                .and_then(Value::as_str)
                .ok_or_else(|| sw_kernel::SourceRefused::arguments("no account"))?;
            if account == UNKNOWN_ACCOUNT {
                return Err(sw_kernel::SourceRefused::new(
                    sw_kernel::Reason::new("SW_GITLAB_ACCOUNT_UNKNOWN"),
                    format!("no GitLab account is named {account}"),
                ));
            }
            Ok(account.to_owned())
        }),
        budget: sw_kernel::SourceBudget {
            capacity: 120,
            refill: sw_kernel::Rate {
                tokens_per_hour: 600.0,
            },
        },
    }
}

/// What the next build changes, against the tests' daemon.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum NextBuild {
    /// Nothing: the tests' daemon, every capability at semantic revision zero.
    This,
    /// `machine.start.v1` with the same shapes at semantic revision one, resuming the
    /// earlier revision `resumes` names through a history of it, or none.
    Bumped {
        resumes: Option<sw_digest::Digest<sw_digest::Recovery>>,
    },
    /// The recurring pipelines read with another output schema, which moves its recovery
    /// revision.
    ReadChanged,
    /// The same machine kind served by the supplied instance IDs after an upgrade.
    MachineInstances(&'static [&'static str]),
    UnrelatedInstance,
}

/// The fake providers, shared across restarts: their ledgers are the provider's world.
#[derive(Debug, Clone)]
pub(crate) struct Fakes {
    pub(crate) pipelines: Arc<Pipelines>,
    pub(crate) apple: Arc<Fake>,
    pub(crate) build: Arc<Fake>,
    pub(crate) notify: Arc<Fake>,
    pub(crate) provision: Arc<Fake>,
    pub(crate) approvals: Arc<Approvals>,
    /// The restart limit `machine.start.v1` declares in the next registry built, lowered
    /// from the default as a stage's is.
    pub(crate) start_limit: Arc<Mutex<Option<std::num::NonZeroU8>>>,
}

/// The saved approvals a test daemon keeps, in memory and shared across its restarts.
#[derive(Debug, Default)]
pub(crate) struct Approvals {
    pub(crate) saved: std::sync::Mutex<Vec<sw_kernel::policy::SavedPattern>>,
}

impl sw_kernel::approval::ApprovalStore for Approvals {
    fn save<'a>(
        &'a self,
        pattern: &'a sw_kernel::policy::SavedPattern,
    ) -> sw_kernel::EffectFuture<'a, Result<sw_kernel::approval::Stored, sw_kernel::EffectError>>
    {
        Box::pin(async move {
            let mut saved = self.saved.lock().expect("approvals");
            let added = !saved.contains(pattern);
            if added {
                saved.push(pattern.clone());
            }
            Ok(sw_kernel::approval::Stored {
                source: "memory".into(),
                added,
            })
        })
    }
}

impl Fakes {
    pub(crate) fn new() -> Self {
        Fakes {
            pipelines: Arc::new(Pipelines::default()),
            apple: Fake::new("apple"),
            build: Fake::new("builder"),
            notify: Fake::new("mailer"),
            provision: Fake::new("provisioner"),
            approvals: Arc::new(Approvals::default()),
            start_limit: Arc::default(),
        }
    }

    pub(crate) fn registry(&self) -> Registry {
        self.registry_as(&NextBuild::This)
    }

    /// The registry of the build `build` names.
    pub(crate) fn registry_as(&self, build: &NextBuild) -> Registry {
        let read_changed = *build == NextBuild::ReadChanged;
        let input = || SchemaDoc::parse(MACHINE_INPUT).expect("schema");
        let output = || SchemaDoc::parse(MACHINE_OUTPUT).expect("schema");
        let machine_lease = || {
            LeaseDecl::member(
                ResourceKind::Resource,
                Mode::ExclusiveWrite,
                "/machine",
                SignedDuration::from_mins(10),
            )
        };
        let mut builder = RegistryBuilder::new(27);
        if *build == NextBuild::UnrelatedInstance {
            builder.machine_instance("builder", "boat");
        }
        if let NextBuild::MachineInstances(instances) = build {
            for id in *instances {
                builder.machine_instance(id, "apple");
            }
        }
        let mut start = CapabilityDecl::new(
            name("machine.start.v1"),
            input(),
            output(),
            Effect::ReconcilableWrite(self.apple.clone()),
            "apple",
        );
        start.leases = vec![machine_lease()];
        start.resource = Some("/machine".into());
        start.publishes = vec!["machines".into(), "operation".into()];
        start.recovery_budget = SignedDuration::from_mins(2);
        if let Some(limit) = *self.start_limit.lock().expect("limit") {
            start.restart_limit = sw_kernel::RestartLimit::lowered(limit);
        }
        let mut start = interrupted(start);
        if let NextBuild::Bumped { resumes } = build {
            // A change of meaning under the same shapes: the semantic revision moves, and
            // the history of the revision before it becomes an earlier build's or goes.
            start.recovery.semantic = 1;
            start.recovery.histories = vec![sw_kernel::InterruptedHistory::own(
                1,
                json!({"machine": "apple/int-0000"}),
                sw_kernel::DispositionKind::Unknown,
            )];
            if let Some(earlier) = resumes {
                start
                    .recovery
                    .histories
                    .push(sw_kernel::InterruptedHistory::earlier(
                        *earlier,
                        json!({"machine": "apple/int-0000"}),
                        sw_kernel::DispositionKind::Unknown,
                    ));
            }
        }
        builder.register(start).expect("start");

        let mut delete = CapabilityDecl::new(
            name("machine.delete.v1"),
            input(),
            output(),
            Effect::ReconcilableWrite(self.apple.clone()),
            "apple",
        );
        delete.leases = vec![machine_lease()];
        delete.resource = Some("/machine".into());
        builder.register(interrupted(delete)).expect("delete");

        // The same writes under the machine's owner (ownership design, decision 1): a wake
        // and a sleep that act under it, a removal that releases it, and an adoption that
        // accounts for a machine this daemon never started.
        for (capability, releases, adopts) in [
            ("machine.wake.v1", false, false),
            ("machine.sleep.v1", false, false),
            ("machine.remove.v1", true, false),
            ("machine.adopt.v1", false, true),
        ] {
            let effect = if adopts {
                Effect::IdempotentWrite(self.apple.clone())
            } else {
                Effect::ReconcilableWrite(self.apple.clone())
            };
            let mut decl =
                CapabilityDecl::new(name(capability), input(), output(), effect, "apple");
            decl.leases = vec![machine_lease().owned().waiting()];
            decl.resource = Some("/machine".into());
            decl.recovery_budget = SignedDuration::from_mins(2);
            decl.releases = releases;
            decl.adopts = adopts;
            let decl = if adopts { decl } else { interrupted(decl) };
            builder.register(decl).expect(capability);
        }

        // A capture of the machine inside the checkpoint boundary: the pause is its sub-Lease
        // under the machine's owner, and its success seals the cursor it covers.
        let mut checkpoint = CapabilityDecl::new(
            name("machine.checkpoint.v1"),
            input(),
            output(),
            Effect::ReconcilableWrite(self.apple.clone()),
            "apple",
        );
        checkpoint.leases = vec![machine_lease().owned()];
        checkpoint.resource = Some("/machine".into());
        checkpoint.recovery_budget = SignedDuration::from_mins(2);
        checkpoint.checkpoint = true;
        builder
            .register(interrupted(checkpoint))
            .expect("checkpoint");

        // Track D's pin: a revert names a checkpoint and pins it while it is not settled, and
        // a retire is refused while anything pins the checkpoint it names.
        let mut revert = CapabilityDecl::new(
            name("machine.revert.v1"),
            input(),
            output(),
            Effect::IdempotentWrite(self.apple.clone()),
            "apple",
        );
        revert.resource = Some("/machine".into());
        revert.pins = Some(sw_kernel::Pin::Holds("/checkpoint".into()));
        builder.register(revert).expect("revert");
        let mut retire = CapabilityDecl::new(
            name("machine.checkpoint.retire.v1"),
            input(),
            output(),
            Effect::ReconcilableWrite(self.apple.clone()),
            "apple",
        );
        retire.resource = Some("/machine".into());
        retire.pins = Some(sw_kernel::Pin::Retires("/checkpoint".into()));
        builder.register(interrupted(retire)).expect("retire");

        let mut create = CapabilityDecl::new(
            name("machine.create.v1"),
            input(),
            output(),
            Effect::IdempotentWrite(self.apple.clone()),
            "apple",
        );
        // The delete reverses the create on the machine its arguments name.
        create.compensation = Some(sw_kernel::Compensation {
            capability: name("machine.delete.v1"),
            reverse: Arc::new(|undone: &sw_kernel::Undone<'_>| {
                Ok(sw_kernel::Reverse::With(undone.arguments.clone()))
            }),
        });
        create.resource = Some("/machine".into());
        builder.register(create).expect("create");

        let mut build = CapabilityDecl::new(
            name("build.run.v1"),
            input(),
            output(),
            Effect::RepeatableRead(self.build.clone()),
            "builder",
        );
        build.resource = Some("/machine".into());
        builder.register(build).expect("build");
        // The same read declared interruptible: a cancel stops it in flight.
        let mut follow = CapabilityDecl::new(
            name("build.follow.v1"),
            input(),
            output(),
            Effect::RepeatableRead(self.build.clone()),
            "builder",
        );
        follow.resource = Some("/machine".into());
        follow.interruptible = true;
        builder.register(follow).expect("follow");

        let mut notify = CapabilityDecl::new(
            name("notify.send.v1"),
            input(),
            output(),
            Effect::NonReplayable(self.notify.clone()),
            "mailer",
        );
        notify.resource = Some("/machine".into());
        builder.register(notify).expect("notify");

        // Writes that hold what they act on and may end unknown (F192). Two non-replayable
        // writes on the machine: one holds its Lease itself, as `workspace.edit.v1` holds its
        // checkout, and one acts under the machine's owner. Two reconcilable writes that hold
        // a Lease no owner holds, shaped as `vpn.rule.change.v1` (a fixed name in owner mode)
        // and `machine.stage.retire.v1` (a named workflow, exclusive). And a deploy shaped as
        // `qa.deploy.v1`: a non-replayable composite that holds its namespace and submits
        // through a non-replayable child that holds nothing.
        // An idempotent write that holds the machine itself, whose lost answer releases it:
        // it is safe to run again.
        let mut tag = CapabilityDecl::new(
            name("machine.tag.v1"),
            input(),
            output(),
            Effect::IdempotentWrite(self.apple.clone()),
            "apple",
        );
        tag.leases = vec![machine_lease().waiting()];
        tag.resource = Some("/machine".into());
        builder.register(tag).expect("tag");
        for (capability, owned) in [("notify.leased.v1", false), ("machine.mark.v1", true)] {
            let mut decl = CapabilityDecl::new(
                name(capability),
                input(),
                output(),
                Effect::NonReplayable(self.notify.clone()),
                "mailer",
            );
            decl.leases = vec![if owned {
                machine_lease().owned().waiting()
            } else {
                machine_lease().waiting()
            }];
            decl.resource = Some("/machine".into());
            builder.register(decl).expect(capability);
        }
        for (capability, lease) in [
            (
                "rules.change.v1",
                LeaseDecl::fixed(
                    ResourceKind::Workflow,
                    Mode::Owner,
                    "vpn-rules",
                    SignedDuration::from_mins(10),
                ),
            ),
            (
                "stage.retire.v1",
                LeaseDecl::member(
                    ResourceKind::Workflow,
                    Mode::ExclusiveWrite,
                    "/machine",
                    SignedDuration::from_mins(10),
                )
                .waiting(),
            ),
        ] {
            let mut decl = CapabilityDecl::new(
                name(capability),
                input(),
                output(),
                Effect::ReconcilableWrite(self.apple.clone()),
                "apple",
            );
            decl.leases = vec![lease];
            decl.recovery_budget = SignedDuration::from_mins(2);
            builder.register(interrupted(decl)).expect(capability);
        }
        let mut submit = CapabilityDecl::new(
            name("deploy.submit.v1"),
            input(),
            output(),
            Effect::NonReplayable(self.notify.clone()),
            "mailer",
        );
        submit.resource = Some("/machine".into());
        builder.register(submit).expect("deploy submit");
        let mut deploy = CapabilityDecl::new(
            name("deploy.v1"),
            input(),
            output(),
            Effect::NonReplayable(self.provision.clone()),
            "provisioner",
        );
        deploy.leases = vec![LeaseDecl::member(
            ResourceKind::Workflow,
            Mode::Owner,
            "/machine",
            SignedDuration::from_mins(150),
        )];
        deploy.composite = Some(Composite {
            plan: Arc::new(|arguments: &Value, _: &[sw_kernel::Dispatched]| {
                vec![ChildSpec {
                    key: Some(key("submit")),
                    capability: name("deploy.submit.v1"),
                    arguments: json!({"machine": arguments.get("machine").cloned().unwrap_or(Value::Null)}),
                    background: false,
                    after: Vec::new(),
                    authority: None,
                }]
                .into()
            }),
            policy: WaitPolicy::FailFast,
            cleanup: None,
        });
        builder.register(deploy).expect("deploy");
        // An idempotent composite that lets every child finish, holding a workflow Lease: a
        // read and a non-replayable send.
        let mut fan = CapabilityDecl::new(
            name("fan.v1"),
            input(),
            output(),
            Effect::IdempotentWrite(self.provision.clone()),
            "provisioner",
        );
        fan.leases = vec![LeaseDecl::member(
            ResourceKind::Workflow,
            Mode::ExclusiveWrite,
            "/machine",
            SignedDuration::from_mins(10),
        )];
        fan.composite = Some(Composite {
            plan: Arc::new(|arguments: &Value, _: &[sw_kernel::Dispatched]| {
                let machine =
                    json!({"machine": arguments.get("machine").cloned().unwrap_or(Value::Null)});
                let child = |k: &str, capability: &str| ChildSpec {
                    key: Some(key(k)),
                    capability: name(capability),
                    arguments: machine.clone(),
                    background: false,
                    after: Vec::new(),
                    authority: None,
                };
                vec![
                    child("read", "build.run.v1"),
                    child("send", "notify.send.v1"),
                ]
                .into()
            }),
            policy: WaitPolicy::AllSettled,
            cleanup: None,
        });
        builder.register(fan).expect("fan");

        let mut provision = CapabilityDecl::new(
            name("machine.provision.v1"),
            input(),
            output(),
            Effect::IdempotentWrite(self.provision.clone()),
            "provisioner",
        );
        provision.when_busy = WhenBusy::Steer;
        provision.resource = Some("/machine".into());
        provision.composite = Some(Composite {
            plan: Arc::new(|arguments: &Value, _: &[sw_kernel::Dispatched]| {
                let machine = arguments.get("machine").cloned().unwrap_or(Value::Null);
                let background = arguments
                    .get("background")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                vec![
                    ChildSpec {
                        key: None,
                        capability: CapabilityName::new("machine.start.v1").expect("name"),
                        arguments: json!({"machine": machine}),
                        background: false,
                        after: Vec::new(),
                        authority: None,
                    },
                    ChildSpec {
                        key: None,
                        capability: CapabilityName::new("build.run.v1").expect("name"),
                        arguments: json!({"machine": machine}),
                        background,
                        after: Vec::new(),
                        authority: None,
                    },
                ]
                .into()
            }),
            policy: WaitPolicy::FailFast,
            cleanup: None,
        });
        builder.register(provision).expect("provision");

        // A staged composite: it prepares first, then builds and starts, and the start
        // waits on the build.
        let mut stage = CapabilityDecl::new(
            name("machine.stage.v1"),
            input(),
            output(),
            Effect::IdempotentWrite(self.provision.clone()),
            "provisioner",
        );
        stage.resource = Some("/machine".into());
        stage.composite = Some(Composite {
            plan: Arc::new(|arguments: &Value, dispatched: &[sw_kernel::Dispatched]| {
                let machine =
                    json!({"machine": arguments.get("machine").cloned().unwrap_or(Value::Null)});
                let child = |k: &str, capability: &str, after: Vec<IntentKey>| ChildSpec {
                    key: Some(key(k)),
                    capability: name(capability),
                    arguments: machine.clone(),
                    background: false,
                    after,
                    authority: None,
                };
                let prepared = dispatched.iter().any(|d| {
                    d.key.as_str() == "prepare"
                        && d.settled == Some(sw_kernel::TerminalKind::Succeeded)
                });
                let mut plan = vec![child("prepare", "build.run.v1", Vec::new())];
                if prepared {
                    plan.push(child("build", "build.run.v1", Vec::new()));
                    plan.push(child("start", "machine.start.v1", vec![key("build")]));
                }
                plan.into()
            }),
            policy: WaitPolicy::FailFast,
            cleanup: None,
        });
        builder.register(stage).expect("stage");

        // A suite that steers over its selection: it compiles, then tests, and each step
        // reads the selection the suite holds when it dispatches the step.
        let mut suite = CapabilityDecl::new(
            name("suite.run.v1"),
            input(),
            output(),
            Effect::IdempotentWrite(self.provision.clone()),
            "provisioner",
        );
        suite.when_busy = WhenBusy::Steer;
        suite.steerable = vec!["selection".into()];
        suite.composite = Some(Composite {
            plan: Arc::new(|arguments: &Value, dispatched: &[sw_kernel::Dispatched]| {
                let step = |k: &str| ChildSpec {
                    key: Some(key(k)),
                    capability: name("build.run.v1"),
                    arguments: json!({
                        "machine": arguments.get("machine").cloned().unwrap_or(Value::Null),
                        "selection": arguments.get("selection").cloned().unwrap_or(Value::Null),
                    }),
                    background: false,
                    after: Vec::new(),
                    authority: None,
                };
                let compiled = dispatched.iter().any(|d| {
                    d.key.as_str() == "compile"
                        && d.settled == Some(sw_kernel::TerminalKind::Succeeded)
                });
                let mut plan = vec![step("compile")];
                if compiled {
                    plan.push(step("test"));
                }
                sw_kernel::Planned {
                    children: plan,
                    stages: Some(2),
                    ..sw_kernel::Planned::default()
                }
            }),
            policy: WaitPolicy::FailFast,
            cleanup: None,
        });
        builder.register(suite).expect("suite");

        let mut queued = CapabilityDecl::new(
            name("workspace.edit.v1"),
            input(),
            output(),
            Effect::IdempotentWrite(self.build.clone()),
            "builder",
        );
        queued.when_busy = WhenBusy::Queue;
        builder.register(queued).expect("edit");
        let mut pipelines = CapabilityDecl::new(
            name("gitlab.pipelines.observe.v1"),
            SchemaDoc::parse(r#"{"type":"object","required":["account"],"properties":{"account":{"type":"string"}}}"#)
                .expect("schema"),
            SchemaDoc::parse(if read_changed {
                r#"{"type":"object","properties":{"pipelines":{"type":"array"},"cursor":{"type":"string"}}}"#
            } else {
                r#"{"type":"object","properties":{"pipelines":{"type":"array"}}}"#
            })
            .expect("schema"),
            Effect::RepeatableRead(self.pipelines.clone()),
            "gitlab",
        )
        .recurring(pipelines_schedule());
        pipelines.publishes = vec!["notifications".into(), "operation".into()];
        pipelines.triggered_by = vec![name("machine.start.v1")];
        builder.register(pipelines).expect("pipelines");
        builder
            .approvals(self.approvals.clone())
            .expect("approvals");
        builder.build().expect("registry")
    }
}

/// The shipped default, `policy-rules.yaml` as the user layer, a ceiling for agent runs
/// and a saved approval that lets the person write.
pub(crate) fn policy() -> Policy {
    let ceiling = Layer::parse(
        "machines",
        "layer: ceiling\nversion: 1\nstatements:\n  - {id: machines, when: {action: 'machine.*'}, effect: allow}\n",
    )
    .expect("ceiling");
    Policy {
        layers: vec![
            Layer::shipped("test").expect("default"),
            Layer::parse("user", RULES).expect("user"),
        ],
        ceilings: BTreeMap::from([
            ("machines".to_owned(), ceiling),
            (
                "reads".to_owned(),
                Layer::parse(
                    "reads",
                    "layer: ceiling\nversion: 1\nstatements:\n  - {id: reads, when: {action: 'gitlab.*'}, effect: allow}\n",
                )
                .expect("ceiling"),
            ),
            (
                "runs".to_owned(),
                Layer::parse(
                    "runs",
                    "layer: ceiling\nversion: 1\nstatements:\n  - {id: own-tools, when: {action: 'run.claude-run-1.*', resources: ['log:int-9313/*']}, effect: allow}\n",
                )
                .expect("ceiling"),
            ),
            (
                "delegating".to_owned(),
                Layer::parse(
                    "delegating",
                    "layer: ceiling\nversion: 1\nstatements:\n  - {id: machines, when: {action: 'machine.*'}, effect: allow}\n  - {id: grant, when: {action: 'kernel.delegation.grant.v1'}, effect: allow}\n",
                )
                .expect("ceiling"),
            ),
        ]),
        saved: Saved::new(
            "approvals",
            vec![
                SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                },
                SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "*".into(),
                    resources: vec!["*".into()],
                    context: "work".parse().expect("ctx"),
                },
            ],
        )
        .expect("saved"),
        evaluator: sw_digest::digest("{}").expect("fold"),
    }
}

/// The world: one daemon's store, a manual clock and the providers' ledgers.
pub(crate) struct World {
    _dir: tempfile::TempDir,
    pub(crate) path: PathBuf,
    pub(crate) kernel: Option<Kernel>,
    pub(crate) now: Timestamp,
    pub(crate) fakes: Fakes,
    pub(crate) seed: u64,
    pub(crate) config: fn() -> KernelConfig,
    /// Effects the world holds instead of running, by capability.
    pub(crate) hold: Vec<String>,
    pub(crate) held: Vec<EffectRequest>,
    /// The delegations the person granted the agent run, by expiry.
    pub(crate) grants: Vec<Delegation>,
}

/// The `granted_by` an agent Intent names before the world grants its delegation.
pub(crate) const UNGRANTED: &str = "dec_01JBQ9D1F3H5K7M9P1R3T5V7X9";

impl World {
    pub(crate) fn new() -> World {
        World::with_config(KernelConfig::default)
    }

    pub(crate) fn with_config(config: fn() -> KernelConfig) -> World {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("swd.db");
        let mut world = World {
            _dir: dir,
            path,
            kernel: None,
            now: "2026-11-03T15:00:00Z".parse().expect("time"),
            fakes: Fakes::new(),
            seed: 1,
            config,
            hold: Vec::new(),
            held: Vec::new(),
            grants: Vec::new(),
        };
        world.open();
        world
    }

    /// The delegation the person grants `agent:claude/run-1` at `ceiling` until `expires`,
    /// answering the grant's ask once: the run presents it on its Intents.
    pub(crate) fn delegate(&mut self, ceiling: &str, expires: Timestamp) -> Delegation {
        if let Some(granted) = self
            .grants
            .iter()
            .find(|d| d.ceiling == ceiling && d.expires == expires)
        {
            return granted.clone();
        }
        let grant = person(
            sw_kernel::delegation::GRANT,
            &format!("grant-{}", self.grants.len() + 1),
            serde_json::json!({"run": "agent:claude/run-1", "ceiling": ceiling, "expires": expires}),
        );
        let submitted = self.submit(grant).expect("the grant");
        let operation = operation_of(&submitted);
        if let Submitted::Asked { .. } = submitted {
            let now = self.now;
            self.kernel()
                .deliver(
                    operation,
                    sw_kernel::OperationIntent::Answer {
                        key: key("attempt-1"),
                        reply: Some(sw_kernel::Reply::Once),
                        code: None,
                    },
                    &"example@mac".parse().expect("person"),
                    now,
                )
                .expect("the grant's answer");
        }
        self.drive();
        let now = self.now;
        let granted = self.kernel().grant(operation, now).expect("a grant");
        assert!(granted.at.holds(), "{:?}", granted.at);
        self.grants.push(granted.delegation.clone());
        granted.delegation
    }

    /// Opens the store, as a daemon start does.
    pub(crate) fn open(&mut self) -> Recovery {
        self.seed += 1;
        let (kernel, recovery) = Kernel::open(
            &self.path,
            self.fakes.registry(),
            policy(),
            (self.config)(),
            Box::new(RngIds::seeded(self.seed)),
            self.now,
        )
        .expect("open");
        self.kernel = Some(kernel);
        recovery
    }

    /// Opens the store as the build `build` names: its start, or its refusal.
    pub(crate) fn open_as(&mut self, build: &NextBuild) -> Result<Recovery, KernelError> {
        self.seed += 1;
        let (kernel, recovery) = Kernel::open(
            &self.path,
            self.fakes.registry_as(build),
            policy(),
            (self.config)(),
            Box::new(RngIds::seeded(self.seed)),
            self.now,
        )?;
        self.kernel = Some(kernel);
        Ok(recovery)
    }

    /// Drops the kernel without anything written, as a crash leaves it.
    pub(crate) fn crash(&mut self) {
        self.kernel = None;
        self.held.clear();
    }

    pub(crate) fn kernel(&mut self) -> &mut Kernel {
        self.kernel.as_mut().expect("an open kernel")
    }

    pub(crate) fn advance(&mut self, seconds: i64) {
        self.now += SignedDuration::from_secs(seconds);
    }

    pub(crate) fn submit(&mut self, mut intent: Intent) -> Result<Submitted, KernelError> {
        let now = self.now;
        if let Some(delegation) = intent.delegation.clone()
            && delegation.granted_by.to_string() == UNGRANTED
            && delegation.expires > now
        {
            intent.delegation = Some(self.delegate(&delegation.ceiling, delegation.expires));
        }
        self.kernel().submit(intent, now)
    }

    /// Steps until nothing is ready, running every effect not held.
    pub(crate) fn drive(&mut self) {
        for _ in 0..64 {
            let now = self.now;
            let step = crate::support::checked_step(self.kernel(), now);
            let idle = step.effects.is_empty() && step.published.is_empty();
            for request in step.effects {
                if self.hold.contains(&request.capability.to_string()) {
                    self.held.push(request);
                    continue;
                }
                let done = block_on(request.run());
                self.kernel().effect_done(done, now).expect("effect done");
            }
            if idle || step.exit {
                return;
            }
        }
        panic!("the kernel never went idle");
    }

    /// Runs one held effect and returns it to the kernel.
    pub(crate) fn release(&mut self, index: usize) -> Result<(), KernelError> {
        let request = self.held.remove(index);
        let done = block_on(request.run());
        let now = self.now;
        self.kernel().effect_done(done, now)
    }

    pub(crate) fn operation(&mut self, id: OperationId) -> sw_kernel::Operation {
        self.kernel().operation(id).cloned().expect("a record")
    }

    pub(crate) fn state(&mut self, id: OperationId) -> &'static str {
        self.operation(id).state.as_str()
    }
}

/// A person's root Intent.
pub(crate) fn person(capability: &str, k: &str, arguments: Value) -> Intent {
    Intent {
        principal: "example@mac".parse().expect("principal"),
        delegation: None,
        parent: None,
        key: key(k),
        capability: name(capability),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

/// An agent run's root Intent under a delegation for the person.
pub(crate) fn agent(capability: &str, k: &str, arguments: Value, expires: Timestamp) -> Intent {
    Intent {
        principal: "agent:claude/run-1".parse().expect("principal"),
        delegation: Some(Delegation {
            for_person: "example@mac".parse().expect("person"),
            ceiling: "machines".into(),
            expires,
            granted_by: UNGRANTED.parse().expect("decision"),
            proxy: None,
            compute_allowance: None,
        }),
        ..person(capability, k, arguments)
    }
}

/// The operation a submission named.
pub(crate) fn operation_of(submitted: &Submitted) -> OperationId {
    match submitted {
        Submitted::Accepted { operation, .. }
        | Submitted::Existing { operation }
        | Submitted::Asked { operation, .. }
        | Submitted::Delivered { operation } => *operation,
    }
}

/// Delivers as the Operation's own principal, the deliverer the kernel's statements allow.
pub(crate) trait DeliverAsOwner {
    fn deliver_as_owner(
        &mut self,
        to: sw_kernel::OperationId,
        intent: sw_kernel::OperationIntent,
        now: Timestamp,
    ) -> Result<Submitted, KernelError>;
}

impl DeliverAsOwner for Kernel {
    fn deliver_as_owner(
        &mut self,
        to: sw_kernel::OperationId,
        intent: sw_kernel::OperationIntent,
        now: Timestamp,
    ) -> Result<Submitted, KernelError> {
        let by = self
            .operation(to)
            .map(|r| r.principal.clone())
            .unwrap_or_else(|| sw_kernel::Principal::Person("example@mac".into()));
        self.deliver(to, intent, &by, now)
    }
}

/// One kernel step at `now`. With the `faults` feature, which builds the kernel's rest reads,
/// it is checked against what the kernel said before it:
///
/// - the step appends [`Kernel::owed`] first, in one write, so its first wakes are exactly
///   the owed ones;
/// - any wake after them is of a kind the kernel never owes, told by an event its cause
///   appends directly, such as an owner's release later in the step or a restored daemon's
///   establishment: so none of the kinds it does owe can be left out of what was owed;
/// - a world [`Kernel::restless`] finds at rest, every Operation the kernel holds read,
///   steps idle: no effect, no entry, no interrupt;
/// - an idle step leaves nothing owed.
pub(crate) fn checked_step(kernel: &mut Kernel, now: Timestamp) -> sw_kernel::Step {
    #[cfg(feature = "faults")]
    let before = (
        kernel.owed(now),
        kernel.restless(now),
        kernel.wake_index().clone(),
        kernel.operations().map(|o| o.last.seq).max(),
    );
    let step = kernel.step(now).expect("step");
    #[cfg(feature = "faults")]
    rest_checks(kernel, now, &step, before);
    step
}

#[cfg(feature = "faults")]
fn rest_checks(
    kernel: &Kernel,
    now: Timestamp,
    step: &sw_kernel::Step,
    (owed, restless, index, last): (
        std::collections::BTreeSet<sw_kernel::Wake>,
        Vec<sw_kernel::Restless>,
        sw_kernel::WakeIndex,
        Option<sw_kernel::Seq>,
    ),
) {
    use sw_kernel::{Admitted, Body, WaitSubject, Wake};
    // The step's own entries: what it publishes also holds what an answer or a delivery
    // committed since the step before.
    let appended: Vec<&sw_kernel::Entry> = step
        .published
        .iter()
        .map(|(_, e)| e)
        .filter(|e| last.is_none_or(|last| e.seq > last))
        .collect();
    let woke: Vec<Wake> = appended
        .iter()
        .filter_map(|e| match &e.body {
            Body::Admitted(Admitted::Event { subject, failed }) => Some(Wake {
                operation: e.operation,
                subject: subject.clone(),
                failed: *failed,
            }),
            _ => None,
        })
        .collect();
    let (first, beyond) = woke.split_at(owed.len().min(woke.len()));
    assert_eq!(
        first
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>(),
        owed,
        "the step's first wakes are the ones the kernel owed"
    );
    // A wake after the owed ones is of a kind the wake index never owes: the index owes
    // a due time, a fence, and a settlement, a released Lease or a read's result that
    // happened before the step (WakeIndex::pending). Every other subject, such as an
    // owner's release or a restored daemon's establishment, is told by an event its cause
    // appends to the waiter directly, in the same write.
    for wake in beyond {
        assert!(
            !matches!(
                wake.subject,
                WaitSubject::Time(_)
                    | WaitSubject::LeaseFenced(_)
                    | WaitSubject::OperationSettled(_)
                    | WaitSubject::LeaseReleased(_)
                    | WaitSubject::OperationRead(_)
            ) && index.happened(&wake.subject).is_none(),
            "the step woke {wake:?} after the {owed:?} it owed, on a subject the kernel owes"
        );
    }
    if restless.is_empty() {
        assert!(
            step.effects.is_empty() && appended.is_empty() && step.interrupts.is_empty(),
            "the kernel said the world was at rest, yet the step moved it: {:?} {:?}",
            step.effects
                .iter()
                .map(|r| &r.capability)
                .collect::<Vec<_>>(),
            step.published
                .iter()
                .map(|(_, e)| e.kind())
                .collect::<Vec<_>>()
        );
    }
    if step.effects.is_empty() && step.published.is_empty() {
        let left = kernel.owed(now);
        assert!(left.is_empty(), "an idle step left {left:?} owed");
    }
}
