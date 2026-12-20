//! The invocation pipeline as a typestate (kernel.md, "The invocation pipeline"). Every
//! Intent passes Admit, Decide, Pin, Acquire, Record, Execute, Publish and Settle in this
//! order. Each stage consumes the previous stage's token, every token has private fields,
//! and only this module makes one, so no other module can reorder a guard, skip a stage, or
//! record an Operation that was never decided. An ask records the Operation waiting on
//! input, and the reply resumes at Pin through [`Resumed::pin`], the only other way to reach
//! [`Pinned`]. Recovery rebuilds [`Recorded`] tokens from the journal in [`recovery`], the
//! only other constructor.
//!
//! Stages 1 to 5 run in one `Txn<Full>`: the charge, the Decision, the Leases and the
//! acceptance commit together, and a refusal at any of them rolls all of them back.

mod arguments;
mod borrow;
mod borrow_settle;
pub(crate) mod hydrate;

use arguments::{brief, compact_journal_arguments, spill, take_live_arguments};
pub(crate) use arguments::{compact_arguments, hydrate_arguments, merge};
pub(crate) use borrow::{
    LeasePlan, OwnerPlan, Planned, WaitTarget, check_host_invoke_lease, is_fenced_for_completion,
};
pub(crate) use borrow_settle::{
    BORROWER_WAIT_PURPOSE, acquire_after_wait, child_unknown_conclusion,
    conclude_or_defer_for_children, has_unknown_descendant, has_unresolved_unknown_borrower,
    live_children_of, retried_write, scoped_borrowed_advances, step_crashed_waiting_on_children,
    step_pending_conclusion, upgrade_if_unknown_descendant,
};
pub(crate) use hydrate::hydrate_result_output;

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::Timestamp;
use serde_json::Value;
use sw_digest::{Digest, Payload};
use sw_store::{Full, Txn};

use crate::attempt::{Attempt, AttemptNo, RestartCount, RestartLimit};
use crate::bucket::BucketKey;
use crate::context::ContextId;
use crate::cursor::Cursor;
use crate::effect::Receipt;
use crate::effect::{EffectRequest, RequestKind};
use crate::entry::{
    Accepted, Admitted as Admitted_, Applied, Body, DispositionKind, EffectBegun, EntryRef,
    IntentRecorded, NewEntry, ObservedAttempt, ReceiptRecorded, ResultError, ResultRecorded,
};
use crate::error::{Code, Refusal};
use crate::generation::Generations;
use crate::id::{DecisionId, LeaseId, OperationId};
use crate::intent::{Intent, Scope};
use crate::kernel::{Abort, Core};
use crate::lease::{Held, LeaseRequest, Mode, Presented, ResourceRef};
use crate::operation::Operation;
use crate::policy::{self, Ask, Decision, Effect, IntentRef, Lender, Question};
use crate::principal::IntentKey;
use crate::reason;
use crate::registry::CapabilityDecl;
use crate::state::TerminalKind;
use crate::state::{Reply, WaitPolicy, WaitSubject};

/// An Intent past Admit: its capability, payload digest and charge.
#[derive(Debug)]
#[must_use]
pub(crate) struct Admitted {
    intent: Intent,
    decl: Arc<CapabilityDecl>,
    digest: Digest<Payload>,
    background: bool,
    cause: Option<crate::CausalLineage>,
}

/// What Admit answers: the Operation a key already names, or a new admission.
#[derive(Debug)]
pub(crate) enum Admission {
    Existing(OperationId),
    New(Box<Admitted>),
}

/// An admission with its Decision.
#[derive(Debug)]
#[must_use]
pub(crate) struct Decided {
    admitted: Admitted,
    decision: Decision,
}

/// An admission whose Decision asked a person.
#[derive(Debug)]
#[must_use]
pub(crate) struct Asked {
    decided: Decided,
    ask: Ask,
}

/// What Decide answers.
#[derive(Debug)]
pub(crate) enum Decide {
    Allow(Box<Decided>),
    Ask(Box<Asked>),
    Deny(Box<Refusal>),
}

/// Where a Pin came from: a fresh Decision, or a reply that resumed an asked Operation.
#[derive(Debug)]
enum Origin {
    Fresh(Box<Decided>),
    Resumed(Box<Resumed>),
}

/// A pinned admission: the Generation tuple it read.
#[derive(Debug)]
#[must_use]
pub(crate) struct Pinned {
    origin: Origin,
    pinned: Generations,
    operation: OperationId,
}

/// A pinned admission holding its Leases with their fences.
#[derive(Debug)]
#[must_use]
pub(crate) struct Acquired {
    pinned: Pinned,
    leases: Vec<Held>,
    /// Unfenced ancestor Leases borrowed by this child Operation (never released on settle).
    borrowed: Vec<LeaseId>,
    /// The owner one of the Leases is a sub-Lease under.
    owner: Option<OperationId>,
}

/// An Operation the log holds and that is ready to run.
#[derive(Debug)]
#[must_use]
pub(crate) struct Recorded {
    pub(crate) operation: OperationId,
    pub(crate) cursor: Option<Cursor>,
}

/// An asked Operation a person's reply resumes at Pin.
#[derive(Debug)]
#[must_use]
pub(crate) struct Resumed {
    record: Operation,
    decl: Arc<CapabilityDecl>,
    key: IntentKey,
    subject: WaitSubject,
    reply: Reply,
}

/// An effect handed to the driver, awaiting its answer.
#[derive(Debug)]
#[must_use]
pub(crate) struct Running {
    pub(crate) request: EffectRequest,
}

fn refuse(code: Code, reason: crate::Reason, message: impl Into<String>) -> Abort {
    Abort::Refused(Box::new(Refusal::new(code, reason, message)))
}

/// Stage 1, Admit with optional causal lineage, enforcing `hops <= MAX_CAUSAL_HOPS` (2).
pub(crate) fn admit_with_cause(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    mut intent: Intent,
    background: bool,
    cause: Option<crate::CausalLineage>,
    now: Timestamp,
) -> Result<Admission, Abort> {
    crate::observability::check_cause(cause)?;
    if core.is_giving_way() {
        return Err(Abort::Refused(Box::new(
            Refusal::new(
                Code::AuthorityUnavailable,
                reason::SW_DAEMON_GIVING_WAY,
                "the daemon is giving way and admits nothing new",
            )
            .retryable(),
        )));
    }
    let Some(decl) = core.decl_of_in(&intent.context, &intent.capability, &intent.principal) else {
        return Err(Abort::Refused(Box::new(
            Refusal::new(
                Code::UnknownCapability,
                reason::SW_CAPABILITY_UNKNOWN,
                format!("no capability is named {}", intent.capability),
            )
            .with_hint("Read the registry View for the capabilities this daemon serves."),
        )));
    };
    if let Some(redact) = &decl.redact {
        (redact.0)(&mut intent.arguments);
    }
    let digest = intent
        .payload_digest()
        .map_err(|e| refuse(Code::Failed, reason::SW_ARGUMENTS_INVALID, e.to_string()))?;
    let scope = Scope::of(&intent);
    if let Some(existing) =
        crate::retention::check_existing_intent(core, tx, &scope, &intent.key, digest, now)?
    {
        return Ok(Admission::Existing(existing));
    }
    if intent.expires.is_some_and(|at| at <= now) {
        return Err(refuse(
            Code::Failed,
            reason::SW_INTENT_EXPIRED,
            "the Intent expired before it arrived",
        ));
    }
    if let Some(delegation) = &intent.delegation
        && delegation.expires <= now
    {
        return Err(refuse(
            Code::DelegationExpired,
            reason::SW_DELEGATION_EXPIRED,
            format!("the delegation for {} expired", delegation.for_person),
        ));
    }
    if intent.capability.as_str() == crate::delegation::GRANT {
        crate::delegation::admit(core, &intent, now).map_err(|r| Abort::Refused(Box::new(r)))?;
    }
    if crate::bundle::Change::of(intent.capability.as_str()).is_some() {
        // Include uncommitted live Operations staged earlier in the same transaction
        // (for example earlier items in a `submit_batch` group-commit transaction).
        // Savepoint-rolled-back items are already truncated from `core.pending`.
        let mut pending_ops: BTreeMap<OperationId, Operation> = BTreeMap::new();
        for (_, entry) in &core.pending {
            let op_id = entry.operation;
            if pending_ops.contains_key(&op_id) {
                continue;
            }
            let mut journal: Vec<crate::entry::Entry> =
                core.journals.get(&op_id).cloned().unwrap_or_default();
            journal.extend(
                core.pending
                    .iter()
                    .filter(|(_, e)| e.operation == op_id)
                    .map(|(_, e)| e.clone()),
            );
            if let Ok(record) = crate::operation::fold(&journal) {
                pending_ops.insert(op_id, record);
            }
        }
        crate::bundle::admit(
            &core.modules,
            &core.registry,
            core.records
                .values()
                .filter(|r| !pending_ops.contains_key(&r.id))
                .chain(pending_ops.values()),
            &intent,
        )
        .map_err(|r| Abort::Refused(Box::new(r)))?;
    }
    if intent.parent.is_none()
        && let Some(refusal) = core.modules.withheld_for(&intent)
    {
        return Err(Abort::Refused(Box::new(refusal)));
    }
    // A remote child names its composite at the daemon that carried it, which this log
    // does not hold; the proxy it came under names that parent (crate::proxy).
    if let Some(parent) = intent.parent {
        if core.records.get(&parent).is_none_or(Operation::settled)
            && (core.has_operation_in_tx(tx, parent)?
                || !crate::proxy::remote_child(&intent, core.daemon))
        {
            return Err(refuse(
                Code::Failed,
                reason::SW_OPERATION_UNKNOWN,
                format!("{parent} is not a live Operation"),
            ));
        }
        if let Some(parent_op) = core.records.get(&parent) {
            if intent.principal != parent_op.principal
                && !crate::proxy::carrier_for_parent(
                    &intent,
                    core.daemon,
                    parent_op.id,
                    &parent_op.principal,
                )
            {
                return Err(refuse(
                    Code::DecisionDenied,
                    reason::SW_DECISION_DENIED,
                    format!(
                        "child Intent principal {} does not match parent {parent} principal {}",
                        intent.principal, parent_op.principal
                    ),
                ));
            }
            if intent.context.is_default() {
                intent.context = parent_op.context.clone();
            } else if intent.context != parent_op.context {
                return Err(refuse(
                    Code::Failed,
                    reason::SW_ARGUMENTS_INVALID,
                    format!(
                        "child Intent context {} does not match parent {parent} context {}",
                        intent.context, parent_op.context
                    ),
                ));
            }
        }
    }
    crate::composite::admit_child_only(core, tx, &decl, intent.parent)?;
    crate::preview::checked(&decl, &intent.arguments).map_err(|r| Abort::Refused(Box::new(r)))?;
    // A recurring read whose arguments name no source it can read, such as an instance the
    // daemon does not have, is refused here with the family's reason: admitted, it would
    // fail every read alike.
    if let Some(schedule) = &decl.schedule {
        schedule
            .recorded_in(&intent.arguments, &intent.context)
            .map_err(|refused| refuse(Code::Failed, refused.reason, refused.message))?;
    }
    if let Some(budget) = core.config.admission {
        let key = BucketKey::new(
            intent
                .context
                .scoped(&format!("principal:{}", intent.principal)),
        );
        core.buckets
            .define(tx, &key, budget.capacity, budget.refill, now)?;
        core.buckets
            .take(tx, &key, now, 1)?
            .map_err(|e| Abort::Refused(Box::new(e.into())))?;
    }
    Ok(Admission::New(Box::new(Admitted {
        intent,
        decl,
        digest,
        background,
        cause,
    })))
}

/// The resources a question names: the one the capability's pointer finds in the
/// arguments, named as its owned Lease names it when it declares one, so the resource fold,
/// the precondition, the Decision and the owner all read one identity for the resource's
/// whole life whatever spelling the caller sent (finding F44).
pub(crate) fn resources(
    core: &Core,
    decl: &CapabilityDecl,
    arguments: &Value,
    context: &ContextId,
) -> Vec<String> {
    resources_in(&machine_names(&core.views), decl, arguments, context)
}

/// How the kernel names machines now: through its `machines` View.
pub(crate) fn machine_names(views: &crate::kernel::Views) -> crate::workspace::ViewMachines<'_> {
    crate::workspace::ViewMachines(
        views
            .get(crate::workspace::MACHINES_VIEW)
            .map(|folded| &folded.default),
    )
}

/// [`resources`] with the machines named by `machines`.
pub(crate) fn resources_in(
    machines: &dyn crate::registry::MachineNames,
    decl: &CapabilityDecl,
    arguments: &Value,
    context: &ContextId,
) -> Vec<String> {
    let owned = decl
        .resource
        .as_ref()
        .and_then(|_| decl.leases.iter().find(|l| l.owned))
        .and_then(|lease| lease.resource_in_context(arguments, machines, context));
    owned
        .or_else(|| {
            decl.resource
                .as_ref()
                .and_then(|at| at.find(arguments, machines))
        })
        .into_iter()
        .chain(decl.fixed_resources.iter().cloned())
        .collect()
}

impl Admitted {
    /// Stage 2, Decide: the Decision over the question, with the modules' facts and, for a
    /// child the kernel dispatched from an approved composite's plan, its `lender`.
    pub(crate) fn decide(self, core: &mut Core, lender: Option<&Lender>, now: Timestamp) -> Decide {
        let id: DecisionId = core.new_id(now);
        let question = Question {
            principal: self.intent.principal.clone(),
            delegation: self.intent.delegation.clone(),
            action: self.intent.capability.to_string(),
            effect_class: Some(self.decl.class()),
            resources: resources(
                core,
                &self.decl,
                &self.intent.arguments,
                &self.intent.context,
            ),
            destination: None,
            facts: Default::default(),
            intent: Some(IntentRef {
                parent: self.intent.parent,
                key: self.intent.key.clone(),
            }),
            context: self.intent.context.clone(),
        };
        let modules = crate::preview::collect_policy_facts(
            core,
            &self.decl,
            &self.intent.arguments,
            &question,
        );
        let decision = policy::evaluate_lent(&question, &modules, &core.policy, lender, id, now);
        match decision.outcome {
            Effect::Allow => Decide::Allow(Box::new(Decided {
                admitted: self,
                decision,
            })),
            Effect::Ask => match decision.ask.clone() {
                Some(ask) => Decide::Ask(Box::new(Asked {
                    decided: Decided {
                        admitted: self,
                        decision,
                    },
                    ask,
                })),
                None => Decide::Deny(Box::new(denied(&decision, &core.policy))),
            },
            Effect::Deny | Effect::None => Decide::Deny(Box::new(denied(&decision, &core.policy))),
        }
    }

    /// Stage 2 for an Intent the kernel submits in consequence of one a person sent, such
    /// as the save an always reply asks for: the question names no effect class, the
    /// kernel's own statement is read before the policy's layers with the kernel's facts,
    /// and anything but allow refuses it.
    pub(crate) fn decide_as_kernel(
        self,
        core: &mut Core,
        now: Timestamp,
    ) -> Result<Decided, Abort> {
        let id: DecisionId = core.new_id(now);
        let question = Question {
            principal: self.intent.principal.clone(),
            delegation: self.intent.delegation.clone(),
            action: self.intent.capability.to_string(),
            effect_class: None,
            resources: Vec::new(),
            destination: None,
            facts: Default::default(),
            intent: Some(IntentRef {
                parent: self.intent.parent,
                key: self.intent.key.clone(),
            }),
            context: self.intent.context.clone(),
        };
        let mut policy = core.policy.clone();
        policy.layers.insert(0, core.approvals.clone());
        let decision = policy::evaluate(&question, &[crate::approval::facts()], &policy, id, now);
        if decision.outcome != Effect::Allow {
            return Err(Abort::Refused(Box::new(denied(&decision, &policy))));
        }
        Ok(Decided {
            admitted: self,
            decision,
        })
    }
}

fn denied(decision: &Decision, policy: &crate::policy::Policy) -> Refusal {
    let ceiling = decision
        .trace
        .ceiling_check
        .clone()
        .map(|check| crate::delegation::CeilingAt::of(check, policy));
    match ceiling {
        Some(crate::delegation::CeilingAt::Unknown { ceiling }) => Refusal::new(
            Code::DecisionDenied,
            reason::SW_CEILING_UNKNOWN,
            format!("the delegation names the ceiling {ceiling}, which this daemon does not hold"),
        )
        .with_hint(format!(
            "A ceiling is the rule file ceilings/{ceiling}.yaml beside config.toml, read when swd starts."
        )),
        Some(crate::delegation::CeilingAt::Outside { ceiling, detail }) => Refusal::new(
            Code::DecisionDenied,
            reason::SW_DECISION_CEILING,
            format!("the question is outside the delegation's ceiling {ceiling}: {detail}."),
        )
        .with_hint("Nothing ran. Ask the person the run acts for to do it, or to grant a wider ceiling with sw agent grant."),
        Some(crate::delegation::CeilingAt::Within) | None => Refusal::new(
            Code::DecisionDenied,
            reason::SW_DECISION_DENIED,
            match &decision.denied_for {
                Some(resource) => format!(
                    "policy refused {} on {resource}",
                    decision.trace.question.action
                ),
                None => format!("policy refused {}", decision.trace.question.action),
            },
        ),
    }
}

/// The tuple an admission pins now: the registry, the schemas and the recovery revision
/// beside them, the daemon epoch, the policy and the resource's Generation, read from the
/// daemon's own resource fold. A revision that cannot be derived pins none, which no build
/// resumes, so the Operation is blocked visibly rather than resumed on a guess. A
/// resource the fold has not observed keeps the caller's `resource_generation`, as the
/// scenario worlds name a machine before any read of it.
pub(crate) fn current(
    core: &Core,
    decl: &CapabilityDecl,
    arguments: &Value,
    context: &ContextId,
    policy: Option<Digest<sw_digest::Policy>>,
) -> Generations {
    let resource = resources(core, decl, arguments, context)
        .first()
        .and_then(|r| core.resources.generation(r))
        .or_else(|| arguments.get("resource_generation").and_then(Value::as_u64));
    let run_registry = decl.run.as_ref().and_then(|run| {
        crate::delegation::run_decl(core, run, &decl.name).map(|(_, generation)| generation)
    });
    Generations {
        registry: Some(core.registry_generation()),
        run_registry,
        bundle: core.modules.digest_of(context, &decl.name, &core.registry),
        schema_in: Some(decl.input.digest()),
        schema_out: Some(decl.output.digest()),
        recovery: crate::revision::revision(decl, arguments).ok(),
        resource,
        daemon_epoch: Some(core.epoch),
        policy,
        configuration: core.config.configuration,
        contract: core.config.contract,
        ..Generations::default()
    }
}

/// A caller's `resource_generation` checked against the resource fold: the precondition
/// every write on a named resource carries, so a write on a resource that changed since the
/// caller read it is refused and nothing runs.
fn resource_precondition(
    core: &Core,
    decl: &CapabilityDecl,
    arguments: &Value,
    context: &ContextId,
) -> Result<(), Abort> {
    for name in resources(core, decl, arguments, context) {
        core.resources.precondition(&name, arguments)?;
    }
    Ok(())
}

impl Decided {
    /// Stage 3, Pin: the Generation tuple, and every precondition against it.
    pub(crate) fn pin(self, core: &mut Core, now: Timestamp) -> Result<Pinned, Abort> {
        let intent = &self.admitted.intent;
        let pinned = current(
            core,
            &self.admitted.decl,
            &intent.arguments,
            &intent.context,
            Some(self.decision.generation),
        );
        pinned
            .check(&intent.preconditions)
            .map_err(|stale| Abort::Refused(Box::new(Refusal::stale(stale))))?;
        resource_precondition(
            core,
            &self.admitted.decl,
            &intent.arguments,
            &intent.context,
        )?;
        Ok(Pinned {
            origin: Origin::Fresh(Box::new(self)),
            pinned,
            operation: core.new_id(now),
        })
    }
}

impl Resumed {
    /// The reply resumes the asked Operation at Pin.
    pub(crate) fn pin(self, core: &Core) -> Result<Pinned, Abort> {
        // The policy the asking Decision read is the one the reply answers.
        let policy = self
            .record
            .decisions
            .first()
            .and_then(|d| core.decision_policy.get(d).copied());
        let mut pinned = current(
            core,
            &self.decl,
            &self.record.arguments,
            &self.record.context,
            None,
        );
        pinned.policy = policy;
        resource_precondition(
            core,
            &self.decl,
            &self.record.arguments,
            &self.record.context,
        )?;
        let operation = self.record.id;
        Ok(Pinned {
            origin: Origin::Resumed(Box::new(self)),
            pinned,
            operation,
        })
    }
}

impl Asked {
    /// Stage 5 for an ask: the Operation is recorded waiting on its first attempt, with
    /// the ask the Decision raised, and nothing is pinned until the reply.
    pub(crate) fn record_waiting(
        self,
        core: &mut Core,
        tx: &mut Txn<'_, Full>,
        now: Timestamp,
    ) -> Result<(Recorded, Ask), Abort> {
        let Decided { admitted, decision } = self.decided;
        let operation = core.new_id(now);
        let subject = WaitSubject::Attempt(operation, AttemptNo::FIRST);
        // The wait keeps the ask as the Decision raised it, with the pattern an always
        // reply saves.
        let mut ask_value = serde_json::to_value(&self.ask).unwrap_or(Value::Null);
        if let (Some(members), Some(offered)) = (ask_value.as_object_mut(), &self.ask.offered) {
            members.insert(
                "offered".into(),
                serde_json::to_value(offered).unwrap_or(Value::Null),
            );
        }
        let entries = vec![
            accepted(
                &admitted,
                &decision,
                Generations::default(),
                Vec::new(),
                operation,
                now,
            )?,
            intent_recorded(core, tx, &admitted, &[], None, operation, now)?,
            NewEntry::new(
                operation,
                now,
                Body::Admitted(Admitted_::Wait {
                    subjects: vec![subject],
                    policy: WaitPolicy::Any,
                    until: None,
                    ask: Some(ask_value),
                    interaction: None,
                    deadline: None,
                    purpose: None,
                }),
            )?,
        ];
        core.record_decision(tx, &decision, operation)?;
        let cursor = core.append(tx, entries)?;
        Ok((
            Recorded {
                operation,
                cursor: cursor.get(1).copied(),
            },
            self.ask,
        ))
    }
}

fn accepted(
    admitted: &Admitted,
    decision: &Decision,
    pinned: Generations,
    borrowed_leases: Vec<LeaseId>,
    operation: OperationId,
    now: Timestamp,
) -> Result<NewEntry, Abort> {
    let intent = &admitted.intent;
    Ok(NewEntry::new(
        operation,
        now,
        Body::Accepted(Box::new(Accepted {
            decision: decision.id,
            pinned,
            principal: intent.principal.clone(),
            delegation: intent.delegation.clone(),
            key: intent.key.clone(),
            capability: intent.capability.clone(),
            payload_digest: admitted.digest,
            context: intent.context.clone(),
            cause_cursor: admitted.cause.map(|c| c.cause_cursor),
            hops: admitted.cause.map(|c| c.hops),
            borrowed_leases,
        })),
    )?)
}

fn intent_recorded(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    admitted: &Admitted,
    leases: &[Held],
    owner: Option<OperationId>,
    operation: OperationId,
    now: Timestamp,
) -> Result<NewEntry, Abort> {
    let intent = &admitted.intent;
    let decl = &admitted.decl;
    // The Intent's expiry never exceeds its delegation's.
    let expires = match (intent.expires, &intent.delegation) {
        (Some(at), Some(d)) => Some(at.min(d.expires)),
        (None, Some(d)) => Some(d.expires),
        (at, None) => at,
    };
    let arguments = compact_journal_arguments(
        core,
        tx,
        operation,
        &intent.arguments,
        decl,
        crate::entry::EntryKind::Intent,
        now,
    )?;
    Ok(NewEntry::new(
        operation,
        now,
        Body::Intent(IntentRecorded {
            effect: decl.class(),
            arguments,
            parent: intent.parent,
            expires,
            leases: leases.iter().map(|h| h.lease).collect(),
            restart_limit: (decl.restart_limit != RestartLimit::default())
                .then_some(decl.restart_limit),
            retention: decl.retention,
            background: admitted.background,
            // Admit checked that the arguments name the schedule's source.
            schedule: decl
                .schedule
                .as_ref()
                .and_then(|r| r.recorded_in(&intent.arguments, &intent.context).ok()),
            owner,
        }),
    )?)
}

impl Pinned {
    /// Stage 4, Acquire: every Lease the capability declares, each bound to the resource
    /// Generation pinned, or to a workspace's own Generation. A resource another Operation
    /// holds refuses the whole admission, unless an unfenced ancestor holds it (borrowing
    /// that ancestor's Lease) or its declaration waits.
    pub(crate) fn acquire(
        self,
        core: &mut Core,
        tx: &mut Txn<'_, Full>,
        now: Timestamp,
    ) -> Result<Taken, Abort> {
        let (decl, arguments, context, parent, principal) = match &self.origin {
            Origin::Fresh(d) => (
                &d.admitted.decl,
                &d.admitted.intent.arguments,
                &d.admitted.intent.context,
                d.admitted.intent.parent,
                &d.admitted.intent.principal,
            ),
            Origin::Resumed(r) => (
                &r.decl,
                &r.record.arguments,
                &r.record.context,
                r.record.parent,
                &r.record.principal,
            ),
        };
        let plan = plan_leases(
            core,
            tx,
            decl,
            arguments,
            context,
            self.pinned.resource,
            self.operation,
            principal,
            parent,
            now,
        )
        .map_err(|r| Abort::Refused(Box::new(r)))?;
        match plan {
            LeasePlan::Free { requests, borrowed } => {
                let (leases, owner) = take(core, tx, requests, now)?;
                Ok(Taken::Acquired(Acquired {
                    pinned: self,
                    leases,
                    borrowed,
                    owner,
                }))
            }
            LeasePlan::Wait(held) => Ok(Taken::Waits(LeaseWaits { pinned: self, held })),
        }
    }
}

/// The Leases `decl` declares for `arguments`, held by `holder`: each resource named
/// through the `machines` View, bound to its pinned Generation or a workspace's own, and
/// checked against the table at `now`. A held resource whose declaration does not wait is
/// the refusal; a declaration that names nothing for these arguments takes no Lease.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_leases(
    core: &Core,
    conn: &rusqlite::Connection,
    decl: &CapabilityDecl,
    arguments: &Value,
    context: &ContextId,
    pinned_resource: Option<u64>,
    holder: OperationId,
    borrower_principal: &crate::principal::Principal,
    parent: Option<OperationId>,
    now: Timestamp,
) -> Result<LeasePlan, Refusal> {
    let machines = crate::workspace::ViewMachines(
        core.views
            .get(crate::workspace::MACHINES_VIEW)
            .map(|folded| &folded.default),
    );
    let ancestor_chain = borrow::ancestors(core, conn, parent);
    let borrower = borrow::Borrower::new(holder, borrower_principal, &ancestor_chain);
    let mut requests = Vec::new();
    let mut borrowed = Vec::new();
    for lease in &decl.leases {
        let Some(resource) =
            borrow::resource_for_lease(core, lease, arguments, &machines, context, pinned_resource)
        else {
            continue;
        };
        let mut owner = OwnerPlan::None;
        let mut under = None;
        if lease.mode != Mode::CompatibleRead {
            match borrow::plan_exclusive_lease(core, decl, lease, &resource, &borrower, now)? {
                borrow::ExclusiveOutcome::Take { owner: o, under: u } => {
                    owner = o;
                    under = u;
                }
                borrow::ExclusiveOutcome::Borrowed(lease_id) => {
                    if !borrowed.contains(&lease_id) {
                        borrowed.push(lease_id);
                    }
                    continue;
                }
                borrow::ExclusiveOutcome::Wait(lease) => {
                    return Ok(LeasePlan::Wait(WaitTarget::Lease(lease)));
                }
                borrow::ExclusiveOutcome::WaitBorrower(sibling) => {
                    return Ok(LeasePlan::Wait(WaitTarget::Borrower(sibling)));
                }
            }
        }
        requests.push(Planned {
            request: LeaseRequest {
                resource,
                holder,
                mode: lease.mode,
                ttl: lease.ttl,
                under,
            },
            owner,
        });
    }
    Ok(LeasePlan::Free { requests, borrowed })
}

/// Takes every Lease the plan names, in order, creating a resource's owner first when an
/// owned Lease finds none, and answers them with the owner a sub-Lease is under.
fn take(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    plan: Vec<Planned>,
    now: Timestamp,
) -> Result<(Vec<Held>, Option<OperationId>), Abort> {
    let mut leases = Vec::new();
    let mut owner = None;
    for Planned {
        mut request,
        owner: plan,
    } in plan
    {
        match plan {
            OwnerPlan::None => {}
            OwnerPlan::Under(o) => owner = Some(o),
            OwnerPlan::Create => {
                let (o, held) = crate::owner::create(core, tx, &request.resource, now)?;
                request.under = Some(held.lease);
                owner = Some(o);
            }
        }
        let id: LeaseId = core.new_id(now);
        let held = core
            .leases
            .acquire(tx, id, request, now)?
            .map_err(|e| Abort::Refused(Box::new(e.into())))?;
        leases.push(held);
    }
    Ok((leases, owner))
}

/// What Acquire answers: the Leases taken, or a held resource to wait for.
#[derive(Debug)]
pub(crate) enum Taken {
    Acquired(Acquired),
    Waits(LeaseWaits),
}

/// A pinned admission whose declared resource is held and whose declaration waits.
#[derive(Debug)]
#[must_use]
pub(crate) struct LeaseWaits {
    pinned: Pinned,
    held: WaitTarget,
}

impl Taken {
    /// Stage 5, Record, for either: the Operation holding its Leases, or recorded waiting
    /// on the holder's release.
    pub(crate) fn record(
        self,
        core: &mut Core,
        tx: &mut Txn<'_, Full>,
        now: Timestamp,
    ) -> Result<Recorded, Abort> {
        match self {
            Taken::Acquired(acquired) => acquired.record(core, tx, now),
            Taken::Waits(waits) => waits.record(core, tx, now),
        }
    }
}

impl LeaseWaits {
    /// Records the Operation accepted with its pinned tuple and no Lease, or a resumed one
    /// answered with none, then its wait on the holder's release (or sibling borrower's
    /// settlement), in the acceptance write.
    fn record(
        self,
        core: &mut Core,
        tx: &mut Txn<'_, Full>,
        now: Timestamp,
    ) -> Result<Recorded, Abort> {
        let LeaseWaits { pinned, held } = self;
        let recorded = Acquired {
            pinned,
            leases: Vec::new(),
            borrowed: Vec::new(),
            owner: None,
        }
        .record(core, tx, now)?;
        match held {
            WaitTarget::Lease(lease) => {
                let wait = crate::pipeline_settle::lease_wait(recorded.operation, lease, now)?;
                core.append(tx, vec![wait])?;
                core.leases.wait(tx, lease, recorded.operation)?;
            }
            WaitTarget::Borrower(sibling) => {
                let wait = borrow_settle::borrower_wait(recorded.operation, sibling, now)?;
                core.append(tx, vec![wait])?;
            }
        }
        Ok(recorded)
    }
}

pub(crate) fn take_leases(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    requests: Vec<Planned>,
    now: Timestamp,
) -> Result<(Vec<Held>, Option<OperationId>), Abort> {
    take(core, tx, requests, now)
}

impl Acquired {
    /// Stage 5, Record: acceptance and intent in one write, or for a resumed Operation the
    /// answer with the tuple and Leases it now holds.
    pub(crate) fn record(
        self,
        core: &mut Core,
        tx: &mut Txn<'_, Full>,
        now: Timestamp,
    ) -> Result<Recorded, Abort> {
        let Acquired {
            pinned,
            leases,
            borrowed,
            owner,
        } = self;
        let Pinned {
            origin,
            pinned,
            operation,
        } = pinned;
        match origin {
            Origin::Fresh(decided) => {
                let Decided { admitted, decision } = *decided;
                let entries = vec![
                    accepted(&admitted, &decision, pinned, borrowed, operation, now)?,
                    intent_recorded(core, tx, &admitted, &leases, owner, operation, now)?,
                ];
                core.record_decision(tx, &decision, operation)?;
                let cursors = core.append(tx, entries)?;
                Ok(Recorded {
                    operation,
                    cursor: cursors.get(1).copied(),
                })
            }
            Origin::Resumed(resumed) => {
                let entry = NewEntry::new(
                    resumed.record.id,
                    now,
                    Body::Admitted(Admitted_::Answer {
                        key: resumed.key,
                        subject: resumed.subject,
                        reply: Some(resumed.reply),
                        pinned: Some(Box::new(pinned)),
                        leases: leases.iter().map(|h| h.lease).collect(),
                        borrowed_leases: borrowed,
                        owner,
                    }),
                )?;
                let cursors = core.append(tx, vec![entry])?;
                Ok(Recorded {
                    operation: resumed.record.id,
                    cursor: cursors.first().copied(),
                })
            }
        }
    }
}

/// The reply to an ask, resuming its Operation at Pin.
pub(crate) fn resume(
    record: &Operation,
    decl: Arc<CapabilityDecl>,
    key: IntentKey,
    subject: WaitSubject,
    reply: Reply,
) -> Resumed {
    Resumed {
        record: record.clone(),
        decl,
        key,
        subject,
        reply,
    }
}

/// How Execute begins: a run, which writes `effect_begun` with its restart count and
/// presents an attempt; a reconciliation, which writes nothing and asks the provider
/// about an attempt; or the continuation of a run a person's wait paused, which writes
/// nothing and hands the handler what became of its interaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Begin {
    Run {
        restart: RestartCount,
        attempt: RestartCount,
    },
    Reconcile {
        attempt: RestartCount,
    },
    Continue,
}

impl Recorded {
    /// Stage 6, Execute: the busy claim, the fences checked, any steer or queue applied at
    /// this boundary, `effect_begun` committed, and only then the request for the driver.
    /// A fence that is no longer current is the refusal the caller records.
    pub(crate) fn execute(
        self,
        core: &mut Core,
        tx: &mut Txn<'_, Full>,
        begin: Begin,
        now: Timestamp,
    ) -> Result<Result<Running, Refusal>, Abort> {
        let Some(record) = core.records.get(&self.operation).cloned() else {
            return Err(refuse(
                Code::Failed,
                reason::SW_OPERATION_UNKNOWN,
                format!("{} is not in the log", self.operation),
            ));
        };
        let Some(decl) = core.decl_for(&record) else {
            return Err(refuse(
                Code::StaleGeneration,
                reason::SW_RECOVERY_BLOCKED,
                format!("no handler for the pinned capability {}", record.capability),
            ));
        };
        let busy = ResourceRef::busy(record.id);
        let fence = match core.leases.holder(busy.kind, &busy.id) {
            Some(claim) => claim.fence,
            None => {
                let id: LeaseId = core.new_id(now);
                let request = LeaseRequest {
                    resource: busy,
                    holder: record.id,
                    mode: Mode::Busy,
                    ttl: core.config.busy_ttl,
                    under: None,
                };
                core.leases
                    .acquire(tx, id, request, now)?
                    .map_err(|e| Abort::Refused(Box::new(e.into())))?
                    .fence
            }
        };
        let fences: Vec<Presented> = match core
            .leases
            .presented_for(record.id, &record.borrowed_leases)
        {
            Ok(fences) => fences,
            Err(stale) => return Ok(Err(stale.into())),
        };
        if let Err(stale) = core.leases.check(&fences) {
            return Ok(Err(stale.into()));
        }
        // Each run presents the Operation's Leases, which renews them: a holder that keeps
        // acting keeps its Lease.
        core.leases.renew_held(tx, record.id, now)?;
        let workspaces = &core.workspaces;
        let lease_ids = borrow::all_lease_ids(&record.leases, &record.borrowed_leases);
        let leases = core.leases.bindings(&lease_ids, |resource| {
            (resource.kind == crate::lease::ResourceKind::Workspace)
                .then(|| workspaces.generation(&resource.id))
        });
        let steps = crate::workspace::handed(core, tx, &leases, decl.reads_snapshots)?;
        let mut arguments = take_live_arguments(core, tx, record.id, &record.arguments)?;
        let (kind, attempt) = match begin {
            Begin::Run { restart, attempt } => {
                let mut entries = Vec::new();
                for pending in &record.pending {
                    merge(&mut arguments, &pending.arguments);
                    let stored = compact_journal_arguments(
                        core,
                        tx,
                        record.id,
                        &arguments,
                        &decl,
                        crate::entry::EntryKind::Admitted,
                        now,
                    )?;
                    let applied = if pending.queue {
                        Admitted_::Queue {
                            key: pending.key.clone(),
                            arguments: stored,
                            applied: Some(Applied::Idle),
                        }
                    } else {
                        Admitted_::Steer {
                            key: pending.key.clone(),
                            arguments: stored,
                            applied: Some(Applied::Boundary),
                        }
                    };
                    entries.push(NewEntry::new(record.id, now, Body::Admitted(applied))?);
                }
                // A steer may have named another instance.
                let instance = decl.instance_in(&arguments);
                entries.push(NewEntry::new(
                    record.id,
                    now,
                    Body::EffectBegun(EffectBegun {
                        provider: instance.clone(),
                        worker: crate::writer::worker(core.daemon, core.epoch, &decl, &instance),
                        restart,
                    }),
                )?);
                core.append(tx, entries)?;
                (RequestKind::Run, attempt)
            }
            Begin::Reconcile { attempt } => (RequestKind::Reconcile, attempt),
            Begin::Continue => (RequestKind::Run, record.restarts),
        };
        let instance = decl.instance_in(&arguments);
        // The handler learns what became of its interaction, and takes the one-time code
        // the answer delivered, once: the kernel keeps no copy.
        let interaction = record.interaction.as_ref().map(|state| {
            let code = core
                .answers
                .remove(&record.id)
                .filter(|(attempt, _)| *attempt == state.attempt)
                .map(|(_, code)| code);
            crate::interaction::InteractionReply {
                attempt: state.attempt,
                request: state.raised.request.clone(),
                answered: state.is_answered(),
                code,
            }
        });
        let request = EffectRequest {
            attempt: Attempt {
                operation: record.id,
                restart: attempt,
                fence,
            },
            daemon: core.identity(),
            capability: record.capability.clone(),
            class: decl.class(),
            provider: instance,
            bulkhead: decl.bulkhead_in(&arguments),
            kind,
            arguments,
            fences,
            effect: decl.effect.clone(),
            interaction,
            children: decl.composite.as_ref().map_or_else(
                || Ok(Vec::new()),
                |_| crate::composite::outcomes(core, tx, &record),
            )?,
            key: record.key.clone(),
            accepted: record.accepted_at,
            leases,
            steps,
            missing: core.modules.missing_for(&record, &core.registry),
            delegation: record.delegation.clone(),
            context: record.context.clone(),
            timeout: decl.timeout,
            budget: None,
        };
        Ok(Ok(Running { request }))
    }
}

/// The child Intent a composite dispatches at `index`, under the parent's principal and Context.
pub(crate) fn child_intent(
    parent: &Operation,
    spec: &crate::registry::ChildSpec,
    index: usize,
    now: Timestamp,
) -> Result<Intent, Abort> {
    let key = match &spec.key {
        Some(key) => key.clone(),
        None => IntentKey::new(format!("step-{}", index + 1))
            .map_err(|e| refuse(Code::Failed, reason::SW_INTENT_KEY, e.to_string()))?,
    };
    Ok(Intent {
        principal: parent.principal.clone(),
        delegation: parent.delegation.clone(),
        parent: Some(parent.id),
        key,
        capability: spec.capability.clone(),
        arguments: spec.arguments.clone(),
        // A child keeps its parent's receipt period, unless that has passed: no client
        // retries a child by key, and a long composite still dispatches its next stage.
        expires: parent.expires.filter(|at| *at > now),
        preconditions: Vec::new(),
        context: parent.context.clone(),
    })
}

pub(crate) use crate::retention::ResourceDisposition;

/// How an Operation ends: the terminal state, the error of a failure, the receipt that
/// came back, the entry before a failure and whether the resource stays owned.
#[derive(Debug, Clone)]
pub(crate) struct Conclusion {
    pub(crate) state: TerminalKind,
    pub(crate) error: Option<ResultError>,
    /// The receipt to record, with the reconciliation's answer when a lookup gave it.
    pub(crate) receipt: Option<(Receipt, Option<Reconciled>)>,
    pub(crate) last_entry: Option<EntryRef>,
    /// An unknown outcome keeps the resource's Leases with the Operation.
    pub(crate) resource: ResourceDisposition,
    /// The result's output and summary when no receipt states them: a person's work
    /// checked and found done, an abandon's consequence, or a composite's cleanup.
    pub(crate) stated: Option<crate::interaction::Checked>,
    /// Artifacts the result lists before any the receipt retains: a step's snapshot.
    pub(crate) artifacts: Vec<crate::entry::ArtifactRef>,
    /// Workspace named by an `EffectOutcome::Stepped` commit, for unambiguous borrowed-Lease
    /// generation advancement.
    pub(crate) stepped_workspace: Option<String>,
}

/// A reconciliation's answer, as its receipt records it.
#[derive(Debug, Clone)]
pub(crate) struct Reconciled {
    pub(crate) disposition: DispositionKind,
    pub(crate) observation: ObservedAttempt,
}

impl Conclusion {
    pub(crate) fn base(state: TerminalKind) -> Self {
        Self {
            state,
            error: None,
            receipt: None,
            last_entry: None,
            resource: ResourceDisposition::Release,
            stated: None,
            artifacts: Vec::new(),
            stepped_workspace: None,
        }
    }

    pub(crate) fn succeeded(receipt: Receipt, reconciled: Option<Reconciled>) -> Self {
        Self {
            receipt: Some((receipt, reconciled)),
            ..Self::base(TerminalKind::Succeeded)
        }
    }

    /// A person's work checked and found done: succeeded, with no receipt.
    pub(crate) fn checked(checked: crate::interaction::Checked) -> Self {
        Self {
            stated: Some(checked),
            ..Self::base(TerminalKind::Succeeded)
        }
    }
}

/// An Operation whose result is recorded and published, which Settle ends.
#[derive(Debug)]
#[must_use]
pub(crate) struct Published {
    pub(crate) operation: OperationId,
    pub(crate) resource: ResourceDisposition,
    pub(crate) resource_generation: Option<u64>,
    pub(crate) stepped_workspace: Option<String>,
    pub(crate) state: TerminalKind,
    pub(crate) answered: crate::owner::Answered,
}

/// Stage 7, Publish: the receipt and the result, written before anyone is told, and the
/// Views it is folded into.
pub(crate) fn publish(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    operation: OperationId,
    conclusion: Conclusion,
    now: Timestamp,
) -> Result<Published, Abort> {
    let decl = core.records.get(&operation).and_then(|r| core.decl_for(r));
    let views = decl
        .as_ref()
        .map_or_else(|| vec!["operation".to_owned()], |d| d.publishes.clone());
    let keeps_evidence = decl.as_ref().is_some_and(|d| d.evidence);
    let bulk = decl.as_ref().map(|d| d.bulk.clone()).unwrap_or_default();
    let mut entries = Vec::new();
    let mut output = serde_json::Map::new();
    let mut summary = String::new();
    let mut resource_generation = None;
    let mut artifacts = conclusion.artifacts;
    let mut sealed = None;
    let answered = crate::owner::Answered::Recorded(
        conclusion
            .receipt
            .as_ref()
            .and_then(|(_, reconciled)| reconciled.as_ref().map(|r| r.disposition)),
    );
    if let Some((receipt, reconciled)) = conclusion.receipt {
        // Larger data than an entry carries is retained as an artifact and referenced.
        let native = retained(core, tx, operation, receipt.native, &mut artifacts, now)?;
        // A checkpoint's success is its seal, in the same transaction (crate::checkpoint).
        if conclusion.state == TerminalKind::Succeeded
            && decl.as_ref().is_some_and(|d| d.checkpoint)
            && let Some(record) = core.records.get(&operation)
        {
            sealed = crate::checkpoint::seal(core, tx, record, native.clone())?;
        }
        let (disposition, observation) = match reconciled {
            Some(r) => (Some(r.disposition), Some(r.observation)),
            None => (None, None),
        };
        entries.push(crate::pipeline_settle::bounded_receipt_entry(
            core,
            tx,
            operation,
            now,
            ReceiptRecorded {
                provider: receipt.provider,
                native,
                disposition,
                observation,
            },
            &mut artifacts,
        )?);
        output = receipt.output;
        summary = receipt.summary;
        resource_generation = receipt.resource_generation;
    } else if let Some(checked) = conclusion.stated {
        output = checked.output;
        summary = checked.summary;
    }
    redact_result_for_journal(core, operation, decl.as_deref(), &mut output);
    let mut spilled = false;
    for member in &bulk {
        spilled |= spill(
            core,
            tx,
            operation,
            member,
            &mut output,
            &mut artifacts,
            now,
        )?;
    }
    // An output whose bulk text was spilled is sized for its entry: it stays inline up to
    // three quarters of the entry, where any other output is retained past half.
    let inline = if spilled {
        crate::entry::MAX_PAYLOAD * 3 / 4
    } else {
        crate::entry::MAX_PAYLOAD / 2
    };
    let mut output_artifact = None;
    let large = Value::Object(output.clone()).to_string().len() > inline;
    if keeps_evidence && conclusion.state == TerminalKind::Succeeded {
        // A read that keeps its evidence retains its whole document, whatever its size, as
        // the first artifact its result lists; the rows a View folds from it point into it.
        // A document too large for the entry leaves its result its brief members: the read
        // record, verdict and names a caller reads first, as Go's result carried them.
        let whole = Value::Object(if large {
            let whole = std::mem::take(&mut output);
            output = brief(&whole);
            whole
        } else {
            output.clone()
        });
        let reference = crate::revocation::retain_evidence(core, tx, operation, now, &whole)?;
        artifacts.insert(0, reference);
    } else if large {
        let whole = Value::Object(std::mem::take(&mut output));
        output_artifact = Some(crate::pipeline_settle::retain_output_object(
            core,
            tx,
            operation,
            whole,
            &mut artifacts,
            now,
        )?);
    }
    if summary.is_empty()
        && let Some(error) = &conclusion.error
    {
        summary.clone_from(&error.message);
    }
    crate::observability::attach_flight_recorder(
        core,
        tx,
        operation,
        conclusion.state,
        &mut artifacts,
        now,
    )?;
    let result = ResultRecorded {
        state: conclusion.state,
        summary,
        artifacts,
        error: conclusion.error,
        last_entry: conclusion.last_entry,
        sealed,
        output_artifact,
        diagnostic_artifact: None,
        output,
    };
    // An unknown outcome keeps what the Operation holds, whichever terminal state the
    // result carries it in (F192).
    let (result_entry, result) = crate::pipeline_settle::bounded_result_entry(
        core,
        tx,
        operation,
        now,
        result,
        keeps_evidence,
    )?;
    let resource = ResourceDisposition::from_keep(
        conclusion.resource.is_keep()
            || core
                .records
                .get(&operation)
                .is_some_and(|r| result.outcome_unknown_of(r.effect)),
    );
    entries.push(result_entry);
    entries.push(NewEntry::new(
        operation,
        now,
        Body::Published(crate::entry::Published { views }),
    )?);
    core.append(tx, entries)?;
    Ok(Published {
        operation,
        resource,
        resource_generation,
        stepped_workspace: conclusion.stepped_workspace,
        state: conclusion.state,
        answered,
    })
}

use crate::pipeline_settle::{redact_result_for_journal, retained};

/// Recovery's constructor: a recorded Operation rebuilt from its journal.
pub(crate) mod recovery {
    use super::*;

    /// The token for an Operation the journal holds as accepted, or interrupted, so the
    /// kernel can execute it again.
    pub(crate) fn recorded(record: &Operation) -> Recorded {
        Recorded {
            operation: record.id,
            cursor: None,
        }
    }

    /// The token for an Operation whose result the journal holds but whose settlement it
    /// does not: a completing parent, or a crash between the two.
    pub(crate) fn published(record: &Operation) -> Published {
        let resource = ResourceDisposition::from_keep(record.outcome_unknown());
        Published {
            operation: record.id,
            resource,
            resource_generation: None,
            stepped_workspace: None,
            state: record
                .result
                .as_ref()
                .map_or(TerminalKind::Failed, |r| r.state),
            answered: crate::owner::Answered::OnRecord,
        }
    }
}
