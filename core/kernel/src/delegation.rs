//! Delegated runs (kernel.md, Intent and Decision; fixtures decisions 15, 21 and 24;
//! agents.md). A person grants an agent run a ceiling until an expiry with
//! `kernel.delegation.grant.v1`, decided by the policy like any write. The grant Operation
//! holds the delegation while it lasts: its first Decision is the delegation's `granted_by`,
//! which the run presents on every Intent and read, and the kernel checks what it presents
//! against the grant before anything is admitted. The kernel runs the grant itself; no
//! handler holds it.
//!
//! The state machines here, each an enum whose transitions are named:
//!
//! - [`GrantAt`], a grant's lifecycle. `Granted` is accepted and decided, or waiting on the
//!   person's answer: nothing is delegated yet. [`hold`] takes it to `Active` by recording
//!   its run begun and a wait on its expiry. While `Active`, a run whose admission bucket is
//!   empty reads `Exhausted` until the bucket refills: its Intents are refused
//!   `budget-exceeded`, its reads are not. [`expire`] takes an `Active` grant whose expiry
//!   passed to `Expired`, and [`revoke`] takes any live grant the person cancels to
//!   `Revoked`; both end what still waits under the run, and the run's own capabilities go
//!   with it. A grant that settled any other way, refused or abandoned, is `Revoked` too.
//! - [`CeilingAt`], where a run's question stands against its ceiling, read before any
//!   policy layer: `Within`, `Outside` with the statement that did not cover it, or
//!   `Unknown` for a ceiling the policy does not hold. A run that creates another run may
//!   grant only its own ceiling, expiring no later: a ceiling only narrows.
//!
//! The run-scoped registry (capabilities.md, "Registration and discovery"): a run may
//! register a capability of its own, recorded on its grant, in the run's own registry
//! Generation. It is visible only to that run, non-replayable with unknown effects, and gone
//! with the grant: an invocation after the run ended finds no capability by that name.
//!
//! The readings picked where the plan is open, and where Go reads it otherwise:
//!
//! - The grant waits on its expiry and nothing else. Go also raises a renewal ask fifteen
//!   minutes before the expiry when Operations still wait under the run; no gate needs it,
//!   so it is not built, and a grant ends at its expiry.
//! - What still waits under the run when its grant ends is abandoned with the consequence
//!   named, so it fails `SW_OPERATION_ABANDONED`, settling as any failure does. Go fails
//!   it with `delegation-expired`.
//! - `Exhausted` is read from the run's admission bucket, 30 Intents refilled at 300 an hour
//!   (Go's hypotheses, half a person's), when the grant is checked. It is not journaled: a
//!   bucket refills with time.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_digest::{Digest, Payload};
use sw_store::{Full, Txn};

use crate::bucket::{BucketKey, Rate};
use crate::effect::{Effect, EffectCall, EffectFuture, Execute, Receipt};
use crate::entry::{Admitted, Body, EffectBegun, EntryKind, NewEntry};
use crate::error::{Code, EffectError, Refusal};
use crate::id::{DecisionId, OperationId};
use crate::intent::Intent;
use crate::kernel::{Abort, Core, kernel_key};
use crate::operation::Operation;
use crate::pipeline::Conclusion;
use crate::policy::CeilingCheck;
use crate::principal::{CapabilityName, ComputeAllowance, Delegation, Principal};
use crate::reason;
use crate::registry::{CapabilityDecl, RegistryError, SchemaDoc};
use crate::state::{OperationState, Terminal, TerminalKind, WaitPolicy, WaitSubject};

mod allowance;
mod end;
pub use allowance::{GRANT_INPUT, GrantArguments};
pub(crate) use allowance::{GRANT_OUTPUT, admit_intent_delegation};
pub(crate) use end::step_order;

/// The capability that grants a delegation.
pub const GRANT: &str = "kernel.delegation.grant.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name; forge-names is generated from the kernel, so the kernel takes no constant from it

/// An agent run's admission bucket, Go's hypotheses: 30 Intents, refilled at 300 an hour.
pub const RUN_CAPACITY: u32 = 30;
/// How fast an agent run's admission bucket refills.
pub const RUN_REFILL: Rate = Rate {
    tokens_per_hour: 300.0,
};

/// How a grant ended before its expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revocation {
    /// The person cancelled it.
    Cancelled,
    /// Its Decision was refused, or it was abandoned or failed: it never held, or stopped.
    Ended,
}

/// Where a grant stands. Each variant is one state of its lifecycle; the transitions are
/// [`hold`], [`expire`] and [`revoke`], and `Exhausted` is read from the run's bucket.
#[derive(Debug, Clone, PartialEq)]
pub enum GrantAt {
    /// Accepted and decided, or waiting on the person's answer: nothing is delegated yet.
    Granted,
    /// In force until its expiry.
    Active { expires: Timestamp },
    /// In force, with the run's admission bucket empty until `refills`: its Intents are
    /// refused until then.
    Exhausted {
        expires: Timestamp,
        refills: Timestamp,
    },
    /// Its expiry passed: what waited under the run ended, and the run's own capabilities
    /// went with it.
    Expired { at: Timestamp },
    /// The person ended it before its expiry.
    Revoked { how: Revocation },
}

impl GrantAt {
    /// Whether the run may act under it now.
    pub fn holds(&self) -> bool {
        matches!(self, GrantAt::Active { .. } | GrantAt::Exhausted { .. })
    }

    /// The grant's state from its record: whether its hold began and the clock.
    fn of(record: &Operation, held: bool, expires: Timestamp, now: Timestamp) -> GrantAt {
        match record.state {
            OperationState::Settled(Terminal::Succeeded) => GrantAt::Expired { at: expires },
            OperationState::Settled(Terminal::Cancelled) => GrantAt::Revoked {
                how: Revocation::Cancelled,
            },
            OperationState::Settled(_) => GrantAt::Revoked {
                how: Revocation::Ended,
            },
            OperationState::Live(_) if record.cancel_requested => GrantAt::Revoked {
                how: Revocation::Cancelled,
            },
            OperationState::Live(_) if record.result.is_some() => match record.result.as_ref() {
                Some(r) if r.state == TerminalKind::Succeeded => GrantAt::Expired { at: expires },
                _ => GrantAt::Revoked {
                    how: Revocation::Ended,
                },
            },
            OperationState::Live(_) if !held => GrantAt::Granted,
            OperationState::Live(_) if now >= expires => GrantAt::Expired { at: expires },
            OperationState::Live(_) => GrantAt::Active { expires },
        }
    }
}

/// A delegation as its grant Operation holds it.
#[derive(Debug, Clone, PartialEq)]
pub struct Grant {
    pub operation: OperationId,
    pub run: Principal,
    /// The block the run presents: the person, the ceiling, the expiry and the Decision
    /// that granted it.
    pub delegation: Delegation,
    /// Who sent the grant: the person, or the run that created this one.
    pub granter: Principal,
    pub at: GrantAt,
}

/// Where a run's question stands against its ceiling, read before any policy layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CeilingAt {
    Within,
    /// No statement of the ceiling allows or asks it: what did not match.
    Outside {
        ceiling: String,
        detail: String,
    },
    /// The policy holds no ceiling by that name.
    Unknown {
        ceiling: String,
    },
}

impl CeilingAt {
    pub(crate) fn of(check: CeilingCheck, policy: &crate::policy::Policy) -> CeilingAt {
        if check.within {
            CeilingAt::Within
        } else if check.ceiling != crate::proxy::PROXY_CEILING
            && !policy.ceilings.contains_key(&check.ceiling)
        {
            CeilingAt::Unknown {
                ceiling: check.ceiling,
            }
        } else {
            CeilingAt::Outside {
                ceiling: check.ceiling,
                detail: check.detail,
            }
        }
    }
}

/// The grant's handler, which never runs: the kernel holds a grant itself.
struct KernelHeld;

impl Execute for KernelHeld {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Err(EffectError {
                code: Code::Failed,
                reason: reason::SW_CAPABILITY_KERNEL,
                message: "the kernel holds a grant itself; no handler runs it".into(),
                chain: Vec::new(),
                retryable: false,
            })
        })
    }
}

/// The grant's declaration: an idempotent write whose Decision is asked about the run.
pub(crate) fn capability() -> Result<CapabilityDecl, RegistryError> {
    let name = CapabilityName::new(GRANT).map_err(|e| RegistryError::Schema(e.to_string()))?;
    let mut decl = CapabilityDecl::new(
        name,
        SchemaDoc::parse(GRANT_INPUT)?,
        SchemaDoc::parse(GRANT_OUTPUT)?,
        Effect::IdempotentWrite(Arc::new(KernelHeld)),
        "kernel",
    );
    decl.resource = Some("/run".into());
    decl.describe = crate::describe::Describe {
        summary: "Delegate a ceiling to an agent run until an expiry.".into(),
        use_when: Some(
            "A person delegates a ceiling to an agent run before the run acts for them.".into(),
        ),
        avoid_when: Some("The run already holds a grant in force: one run has one ceiling.".into()),
        example: Some(json!({
            "run": "agent:claude/session-3f9a",
            "ceiling": "own-ticket",
            "expires": "2026-11-08T12:00:00Z",
        })),
        arguments: crate::describe::arguments(&[
            (
                "run",
                "The agent run the person delegates to, agent:<harness>/<run>.",
            ),
            (
                "ceiling",
                "The ceiling's name: the rule file ceilings/<name>.yaml beside forge.yaml.",
            ),
            (
                "expires",
                "When the delegation ends, RFC 3339 in UTC, such as 2026-11-08T12:00:00Z.",
            ),
            (
                "compute_allowance",
                "Optional compute guardrails (allow_billing_models, payg_max_usd_per_run, max_concurrent_sandboxes, default_lease_minutes, require_residency).",
            ),
        ]),
        ..Default::default()
    };
    Ok(decl)
}

/// Whether the grant's hold began: its journal records the kernel's run of it.
fn held(core: &Core, id: OperationId) -> bool {
    core.journal_of(id)
        .iter()
        .any(|e| e.kind() == EntryKind::EffectBegun)
}

/// The run's admission bucket.
fn bucket(run: &Principal) -> BucketKey {
    BucketKey::new(format!("principal:{run}"))
}

/// The grant `record` folds to, with the run's bucket read at `now`. None for an Operation
/// that is not a grant, or whose arguments no longer read as one.
pub(crate) fn grant(core: &Core, record: &Operation, now: Timestamp) -> Option<Grant> {
    if record.capability.as_str() != GRANT {
        return None;
    }
    let arguments = GrantArguments::parse(&record.arguments).ok()?;
    let granted_by = *record.decisions.first()?;
    let for_person = record
        .delegation
        .as_ref()
        .map_or_else(|| record.principal.clone(), |d| d.for_person.clone());
    let mut at = GrantAt::of(record, held(core, record.id), arguments.expires, now);
    if let GrantAt::Active { expires } = at
        && let Some(b) = core.buckets.row(&bucket(&arguments.run), now)
        && b.tokens < 1.0
    {
        let missing = 1.0 - b.tokens;
        let seconds = (missing / b.refill.tokens_per_hour * 3600.0).ceil();
        let refills = jiff::SignedDuration::try_from_secs_f64(seconds)
            .ok()
            .and_then(|d| now.checked_add(d).ok())
            .unwrap_or(expires);
        at = GrantAt::Exhausted { expires, refills };
    }
    let parent_allowance = record
        .delegation
        .as_ref()
        .and_then(|d| d.compute_allowance.as_ref());
    Some(Grant {
        operation: record.id,
        run: arguments.run,
        delegation: Delegation {
            for_person,
            ceiling: arguments.ceiling,
            expires: arguments.expires,
            granted_by,
            proxy: None,
            compute_allowance: ComputeAllowance::resolve(
                arguments.compute_allowance,
                parent_allowance,
            ),
        },
        granter: record.principal.clone(),
        at,
    })
}

/// Every grant the log holds, newest first.
fn grants(core: &Core, now: Timestamp) -> impl Iterator<Item = Grant> + '_ {
    core.records
        .values()
        .rev()
        .filter_map(move |record| grant(core, record, now))
}

/// The grant whose Decision `granted_by` is.
pub(crate) fn by_decision(
    core: &Core,
    granted_by: DecisionId,
    now: Timestamp,
) -> Result<Grant, Refusal> {
    grants(core, now)
        .find(|g| g.delegation.granted_by == granted_by)
        .ok_or_else(|| {
            Refusal::new(
                Code::DecisionDenied,
                reason::SW_DELEGATION_UNKNOWN,
                format!(
                    "no grant in this log was granted by {granted_by}; the person grants one with sw agent grant"
                ),
            )
        })
}

/// The grant in force for `run`, if any.
pub(crate) fn holding(core: &Core, run: &Principal, now: Timestamp) -> Option<Grant> {
    grants(core, now).find(|g| &g.run == run && g.at.holds())
}

/// The refusal a grant that does not hold answers.
fn not_holding(grant: &Grant) -> Refusal {
    match &grant.at {
        GrantAt::Granted => Refusal::new(
            Code::DecisionDenied,
            reason::SW_DELEGATION_INACTIVE,
            format!(
                "the grant {} for {} does not hold yet: its Decision waits on {}",
                grant.operation, grant.run, grant.delegation.for_person
            ),
        )
        .with_hint("Answer the grant's ask in the decisions View, then retry the same call with the same key."),
        GrantAt::Expired { at } => Refusal::new(
            Code::DelegationExpired,
            reason::SW_DELEGATION_EXPIRED,
            format!("{}'s delegation expired at {at}", grant.run),
        )
        .with_hint("The person it acts for grants a new one with sw agent grant."),
        GrantAt::Revoked { how } => Refusal::new(
            Code::DecisionDenied,
            reason::SW_DELEGATION_REVOKED,
            format!(
                "{} revoked {}'s delegation ({how})",
                grant.delegation.for_person, grant.run
            ),
        )
        .with_hint("The person it acts for grants a new one with sw agent grant."),
        GrantAt::Exhausted { refills, .. } => Refusal::new(
            Code::BudgetExceeded,
            reason::SW_DELEGATION_EXHAUSTED,
            format!(
                "{} has used its {RUN_CAPACITY} Intents; the next is admitted at {refills}",
                grant.run
            ),
        )
        .retryable()
        .with_hint("Retry the same call with the same key then; Views may still be read, which the bucket does not charge."),
        GrantAt::Active { .. } => Refusal::new(
            Code::Failed,
            reason::SW_DELEGATION_UNKNOWN,
            "the grant holds",
        ),
    }
}

impl fmt::Display for Revocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Revocation::Cancelled => "cancelled",
            Revocation::Ended => "refused or ended",
        })
    }
}

/// What a run may do under the delegation it presents: read only, or also send Intents,
/// which its admission bucket charges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acting {
    Reading,
    Sending,
}

/// Checks the delegation a run presents (Go's `CheckDelegation`): its `granted_by` names a
/// grant in this log of the same ceiling to the same run for the same person, whose expiry
/// the presented one does not pass, and which holds now. A read is admitted while the run's
/// bucket is empty; an Intent is not.
pub(crate) fn check(
    core: &Core,
    principal: &Principal,
    presented: &Delegation,
    acting: Acting,
    now: Timestamp,
) -> Result<Grant, Refusal> {
    if presented.expires <= now {
        return Err(Refusal::new(
            Code::DelegationExpired,
            reason::SW_DELEGATION_EXPIRED,
            format!("{principal}'s delegation expired at {}", presented.expires),
        )
        .with_hint("The person it acts for grants a new one with sw agent grant."));
    }
    let grant = by_decision(core, presented.granted_by, now)?;
    if &grant.run != principal
        || grant.delegation.ceiling != presented.ceiling
        || grant.delegation.for_person != presented.for_person
        || presented
            .compute_allowance
            .as_ref()
            .is_some_and(|ca| Some(ca) != grant.delegation.compute_allowance.as_ref())
    {
        return Err(Refusal::new(
            Code::DecisionDenied,
            reason::SW_DELEGATION_MISMATCH,
            format!(
                "{} granted {} the ceiling {} for {}, not {principal} the ceiling {} for {}",
                presented.granted_by,
                grant.run,
                grant.delegation.ceiling,
                grant.delegation.for_person,
                presented.ceiling,
                presented.for_person
            ),
        ));
    }
    if presented.expires > grant.delegation.expires {
        return Err(Refusal::new(
            Code::DecisionDenied,
            reason::SW_DELEGATION_MISMATCH,
            format!(
                "{principal}'s delegation is presented until {}, past its grant's {}",
                presented.expires, grant.delegation.expires
            ),
        ));
    }
    match (&grant.at, acting) {
        (GrantAt::Active { .. }, _) | (GrantAt::Exhausted { .. }, Acting::Reading) => Ok(grant),
        _ => Err(not_holding(&grant)),
    }
}

/// Admits a new grant: its arguments read, its ceiling is one the policy holds, its expiry
/// is ahead and its run holds no other grant. A run granting another run grants its own
/// ceiling, for the same person, expiring no later: a ceiling only narrows.
pub(crate) fn admit(core: &Core, intent: &Intent, now: Timestamp) -> Result<(), Refusal> {
    let arguments = GrantArguments::parse(&intent.arguments).map_err(|why| {
        Refusal::new(
            Code::Failed,
            reason::SW_INTENT_ARGUMENTS,
            format!("{GRANT}: {why}"),
        )
    })?;
    let known = core
        .policy
        .ceilings
        .get(&arguments.ceiling)
        .is_some_and(|l| l.name() == crate::policy::LayerName::Ceiling);
    if !known {
        return Err(Refusal::new(
            Code::Failed,
            reason::SW_CEILING_UNKNOWN,
            format!("no ceiling is named {}", arguments.ceiling),
        )
        .with_hint(format!(
            "A ceiling is a rule file of layer ceiling at ceilings/{}.yaml beside forge.yaml, read when forged starts.",
            arguments.ceiling
        )));
    }
    if arguments.expires <= now {
        return Err(Refusal::new(
            Code::Failed,
            reason::SW_INTENT_ARGUMENTS,
            format!("the grant's expiry {} has passed", arguments.expires),
        ));
    }
    if let Principal::Agent { .. } = intent.principal {
        let denied = |message: String| {
            Refusal::new(Code::DecisionDenied, reason::SW_DECISION_DENIED, message)
        };
        let Some(own) = &intent.delegation else {
            return Err(denied(format!(
                "{} grants nothing without a delegation of its own",
                intent.principal
            )));
        };
        if arguments.run == intent.principal {
            return Err(denied(
                "a run never widens or extends its own delegation".into(),
            ));
        }
        if arguments.ceiling != own.ceiling || arguments.expires > own.expires {
            return Err(denied(format!(
                "{} may create a run only at its own ceiling {}, expiring by {}",
                intent.principal, own.ceiling, own.expires
            )));
        }
        if let (Some(parent), Some(child)) = (&own.compute_allowance, &arguments.compute_allowance)
        {
            parent.allows_child(child).map_err(denied)?;
        }
    }
    if let Some(held) = holding(core, &arguments.run, now) {
        return Err(Refusal::new(
            Code::Failed,
            reason::SW_DELEGATION_HELD,
            format!(
                "{} already holds the grant {} until {}; one run has one ceiling",
                arguments.run, held.operation, held.delegation.expires
            ),
        ));
    }
    Ok(())
}

/// Charges a delegated run's Intent to its admission bucket, which is defined full the first
/// time the run sends one.
pub(crate) fn charge(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    run: &Principal,
    now: Timestamp,
) -> Result<(), Abort> {
    let key = bucket(run);
    core.buckets
        .define(tx, &key, RUN_CAPACITY, RUN_REFILL, now)?;
    core.buckets.take(tx, &key, now, 1)?.map_err(|e| {
        let refusal: Refusal = e.into();
        Abort::Refused(Box::new(Refusal {
            reason: reason::SW_DELEGATION_EXHAUSTED,
            hint: Some(format!(
                "{run} has used its {RUN_CAPACITY} Intents; they refill at {} an hour. Views may still be read.",
                RUN_REFILL.tokens_per_hour
            )),
            ..refusal
        }))
    })
}

/// One step of a live grant, by where it stands, or a hold on a delegated Operation whose
/// live grant has already ended and settles on the next step. Answers false when the
/// ordinary step should handle `record`.
pub(crate) fn step(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    now: Timestamp,
) -> Result<bool, Abort> {
    if record.capability.as_str() != GRANT {
        return Ok(end::ending(core, record, now));
    }
    let asked = record
        .waiting
        .as_ref()
        .is_some_and(|w| w.ask.is_some() || w.interaction.is_some());
    if asked || record.result.is_some() {
        return Ok(false);
    }
    let Some(grant) = grant(core, record, now) else {
        return Ok(false);
    };
    match grant.at {
        GrantAt::Granted => hold(core, tx, record, &grant, now)?,
        GrantAt::Expired { .. } => expire(core, tx, &grant, now)?,
        GrantAt::Revoked { .. } => revoke(core, tx, &grant, now)?,
        GrantAt::Active { .. } | GrantAt::Exhausted { .. } => {}
    }
    Ok(true)
}

/// `Granted → Active`: the kernel's run of the grant begins and waits on its expiry.
fn hold(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    grant: &Grant,
    now: Timestamp,
) -> Result<(), Abort> {
    let begun = NewEntry::new(
        record.id,
        now,
        Body::EffectBegun(EffectBegun {
            provider: "kernel".into(),
            worker: format!("{}/{}", core.daemon, core.epoch),
            restart: record.restarts,
        }),
    )?;
    let wait = NewEntry::new(
        record.id,
        now,
        Body::Admitted(Admitted::Wait {
            subjects: vec![WaitSubject::Time(grant.delegation.expires)],
            policy: WaitPolicy::Any,
            until: Some(grant.delegation.expires),
            ask: None,
            interaction: None,
            deadline: None,
            purpose: None,
        }),
    )?;
    core.append(tx, vec![begun, wait])?;
    Ok(())
}

/// The result a grant ends with: the delegation it held and the run.
fn output(grant: &Grant) -> Map<String, Value> {
    let mut output = Map::new();
    output.insert("run".into(), json!(grant.run.to_string()));
    output.insert("delegation".into(), json!(grant.delegation));
    output
}

/// `Active → Expired`: live Operations under the run end, and the grant succeeds.
fn expire(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    grant: &Grant,
    now: Timestamp,
) -> Result<(), Abort> {
    let consequence = format!(
        "{}'s delegation for {} expired at {} while this was in flight.",
        grant.run, grant.delegation.for_person, grant.delegation.expires
    );
    let ended = end_delegated(core, tx, grant, &consequence, now)?;
    let mut summary = format!(
        "{}'s delegation expired at {}.",
        grant.run, grant.delegation.expires
    );
    if !ended.is_empty() {
        summary.push_str(&format!(
            " {} Operations still in flight ended: {}.",
            ended.len(),
            names(&ended)
        ));
    }
    core.conclude(
        tx,
        grant.operation,
        Conclusion::checked(crate::interaction::Checked {
            output: output(grant),
            summary,
        }),
        now,
    )
}

/// `Granted | Active | Exhausted → Revoked`: the person cancelled the grant. What still
/// waits under the run ends, and the grant ends cancelled.
fn revoke(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    grant: &Grant,
    now: Timestamp,
) -> Result<(), Abort> {
    revoked(core, tx, grant, now)?;
    let mut conclusion = Conclusion::failed(
        TerminalKind::Cancelled,
        Code::Failed,
        reason::SW_CANCELLED,
        format!(
            "{} revoked {}'s delegation",
            grant.delegation.for_person, grant.run
        ),
    );
    conclusion.stated = Some(crate::interaction::Checked {
        output: output(grant),
        summary: format!(
            "{} revoked {}'s delegation before {}.",
            grant.delegation.for_person, grant.run, grant.delegation.expires
        ),
    });
    core.conclude(tx, grant.operation, conclusion, now)
}

/// What a cancel delivered to a grant ends with it: every live Operation under its run.
pub(crate) fn revoked(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    grant: &Grant,
    now: Timestamp,
) -> Result<Vec<OperationId>, Abort> {
    let consequence = format!(
        "{} revoked {}'s delegation while this was in flight.",
        grant.delegation.for_person, grant.run
    );
    end_delegated(core, tx, grant, &consequence, now)
}

/// The grant a cancel delivered to `record` revokes, if it is a grant.
pub(crate) fn of_cancelled(core: &Core, record: &Operation, now: Timestamp) -> Option<Grant> {
    grant(core, record, now)
}

fn names(ids: &[OperationId]) -> String {
    ids.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Ends every live Operation under the grant's run: roots first, leaving out a non-background
/// child whose live parent is under the run too and ends it bottom-up. Operations with no
/// effect in flight are abandoned at once; one whose effect is in flight is marked
/// cancel-requested and interrupted when interruptible so it ends when that effect answers.
fn end_delegated(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    grant: &Grant,
    consequence: &str,
    now: Timestamp,
) -> Result<Vec<OperationId>, Abort> {
    let live: Vec<Operation> = core
        .records
        .values()
        .filter(|r| {
            r.principal == grant.run
                && r.id != grant.operation
                && r.schedule.is_none()
                && !r.settled()
                && r.result.is_none()
        })
        .filter(|r| {
            r.background
                || r.parent
                    .and_then(|p| core.records.get(&p))
                    .is_none_or(|p| p.principal != grant.run || p.settled() || p.result.is_some())
        })
        .cloned()
        .collect();
    let key = kernel_key(&format!("delegation-ended-{}", grant.operation))?;
    let mut ended = Vec::new();
    for record in live {
        end::end_live(core, tx, &record, &key, consequence, now)?;
        ended.push(record.id);
    }
    // A recurring read the run started reads until it is cancelled; it must not outlive the
    // run, so it is cancelled with the reason in its result. A person's own recurring read
    // keeps running: only a run's grant ends this way.
    let recurring: Vec<Operation> = core
        .records
        .values()
        .filter(|r| {
            r.principal == grant.run
                && r.schedule.is_some()
                && !r.settled()
                && !ended.contains(&r.id)
        })
        .cloned()
        .collect();
    let conclusion = Conclusion::failed(
        TerminalKind::Cancelled,
        Code::Failed,
        reason::SW_CANCELLED,
        format!(
            "{}'s delegation ended, and a recurring read its run started ends with it: {consequence}",
            grant.run
        ),
    );
    for record in recurring {
        // As a cancel delivered to it: the cancel admitted, keyed by the grant that ended,
        // then the read ends cancelled. A read whose effect is in flight ends when that
        // effect answers, as any cancel-requested read does.
        if !record.cancel_requested {
            let entry = NewEntry::new(
                record.id,
                now,
                Body::Admitted(Admitted::Cancel { key: key.clone() }),
            )?;
            core.append(tx, vec![entry])?;
        }
        core.interrupt(&record);
        if !end::is_in_flight(core, record.id) {
            core.abort(tx, record.id, &conclusion, Some(&key), now)?;
        }
        ended.push(record.id);
    }
    Ok(ended)
}

/// A capability a run registers for itself: its name, in the run's own namespace, what it
/// says it does, the resources every invocation's Decision reads (the logs it reads, and
/// `net:<host>` for each network destination it asks for) and its input schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunManifest {
    pub capability: CapabilityName,
    pub summary: String,
    pub resources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<Value>,
}

/// Runs a run's own capabilities: the guest extension runtime, or a fake of it. The
/// composition root gives the kernel one; a kernel without one refuses every registration.
pub trait RunHost: Send + Sync + fmt::Debug + 'static {
    /// The handler that runs `manifest`'s capability for `run`.
    fn handler(&self, run: &Principal, manifest: &RunManifest) -> Arc<dyn Execute>;
}

/// One run's own registry: the grant it lives on, its Generation, one per registration,
/// and its capabilities.
#[derive(Debug, Clone)]
pub(crate) struct RunRegistry {
    pub(crate) grant: OperationId,
    pub(crate) generation: u64,
    pub(crate) decls: BTreeMap<CapabilityName, Arc<CapabilityDecl>>,
}

/// The namespace a run's own capabilities live in: `run.<harness>-<run>.`.
pub fn namespace(run: &Principal) -> Option<String> {
    match run {
        Principal::Agent { harness, run } => Some(format!("run.{harness}-{run}.")),
        Principal::Person(_) | Principal::Daemon(_) => None,
    }
}

/// A run's capability as a declaration: non-replayable with unknown effects, its Decision
/// reading the resources its manifest names on every invocation.
fn declare(
    host: &dyn RunHost,
    run: &Principal,
    manifest: &RunManifest,
) -> Result<CapabilityDecl, RegistryError> {
    let input = match &manifest.input {
        Some(schema) => SchemaDoc::parse(&schema.to_string())?,
        None => SchemaDoc::parse(&format!(
            r#"{{"type":"object","$id":"sw:{}/in"}}"#,
            manifest.capability
        ))?,
    };
    let output = SchemaDoc::parse(&format!(
        r#"{{"type":"object","$id":"sw:{}/out"}}"#,
        manifest.capability
    ))?;
    let mut decl = CapabilityDecl::new(
        manifest.capability.clone(),
        input,
        output,
        Effect::NonReplayable(host.handler(run, manifest)),
        format!("run:{run}"),
    );
    decl.fixed_resources.clone_from(&manifest.resources);
    decl.describe = crate::describe::Describe {
        summary: manifest.summary.clone(),
        ..crate::describe::Describe::default()
    };
    decl.run = Some(run.clone());
    Ok(decl)
}

/// Takes one committed entry of a grant into the run registries: a registration adds the
/// capability while the grant lives, and the grant's settlement removes the run's registry.
pub(crate) fn absorb(core: &mut Core, record: &Operation, body: &Body) {
    if record.capability.as_str() != GRANT {
        return;
    }
    if let Body::Settled(_) = body {
        core.runs.retain(|_, registry| registry.grant != record.id);
    } else if !record.settled()
        && let Body::Admitted(Admitted::Register { run, manifest }) = body
    {
        let Some(host) = core.config.run_host.clone() else {
            return;
        };
        let Ok(decl) = declare(host.as_ref(), run, manifest) else {
            return;
        };
        let registry = core.runs.entry(run.clone()).or_insert(RunRegistry {
            grant: record.id,
            generation: 0,
            decls: BTreeMap::new(),
        });
        if registry.grant != record.id {
            // A new grant for the run: the earlier one's capabilities went with it.
            registry.grant = record.id;
            registry.decls.clear();
        }
        registry.generation += 1;
        registry.decls.insert(decl.name.clone(), Arc::new(decl));
    }
}

/// Registers `manifest`'s capability for `run` on its grant in force: refused for a run
/// that holds no grant, a name outside the run's namespace or one the run or the shared
/// registry already has, and on a kernel with no run host. Answers the run's registry
/// Generation after it.
pub(crate) fn register(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    run: &Principal,
    manifest: RunManifest,
    now: Timestamp,
) -> Result<u64, Abort> {
    let refuse = |message: String| {
        Abort::Refused(Box::new(Refusal::new(
            Code::Failed,
            reason::SW_RUN_CAPABILITY,
            message,
        )))
    };
    let Some(host) = core.config.run_host.clone() else {
        return Err(refuse(
            "this daemon has no runtime for a run's own capabilities".into(),
        ));
    };
    let Some(grant) = holding(core, run, now) else {
        return Err(Abort::Refused(Box::new(Refusal::new(
            Code::DecisionDenied,
            reason::SW_DELEGATION_INACTIVE,
            format!("{run} holds no grant in force, so it registers nothing"),
        ))));
    };
    if namespace(run).is_none_or(|n| !manifest.capability.as_str().starts_with(&n)) {
        return Err(refuse(format!(
            "{run}'s own capabilities are named {}<name>.v<N>, not {}",
            namespace(run).unwrap_or_default(),
            manifest.capability
        )));
    }
    if core.registry.get(&manifest.capability).is_some()
        || core.runs.get(run).is_some_and(|r| {
            r.grant == grant.operation && r.decls.contains_key(&manifest.capability)
        })
    {
        return Err(refuse(format!(
            "{} is registered already",
            manifest.capability
        )));
    }
    declare(host.as_ref(), run, &manifest).map_err(|e| refuse(e.to_string()))?;
    crate::revocation::admit_run_registration(core, tx, run, &grant, manifest, now)
}

/// A run's own capability by name, while its grant lives, and the run's registry
/// Generation.
pub(crate) fn run_decl(
    core: &Core,
    principal: &Principal,
    capability: &CapabilityName,
) -> Option<(Arc<CapabilityDecl>, u64)> {
    let registry = core.runs.get(principal)?;
    registry
        .decls
        .get(capability)
        .map(|decl| (decl.clone(), registry.generation))
}

/// Records one read a delegated run made on the grant that delegated to it: the View, the
/// digest of its arguments, the bytes it was answered and the cursor it was read at. A
/// person's read carries no delegation and is not recorded.
pub(crate) fn record_read(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    read: &Read,
    now: Timestamp,
) -> Result<(), Abort> {
    let grant = check(core, &read.run, &read.delegation, read.acting, now)?;
    if read.acting == Acting::Sending && read.delegation.proxy.is_none() {
        charge(core, tx, &read.run, now)?;
    }
    let entry = NewEntry::new(
        grant.operation,
        now,
        Body::Admitted(Admitted::Read {
            view: read.view.clone(),
            arguments_digest: read.arguments_digest,
            bytes: read.bytes,
            cursor: read.cursor,
        }),
    )?;
    core.append(tx, vec![entry])?;
    Ok(())
}

/// One read a delegated run made, as the transport answered it.
#[derive(Debug, Clone, PartialEq)]
pub struct Read {
    pub run: Principal,
    pub delegation: Delegation,
    /// `Reading` for a View, which the run's admission bucket does not charge; `Sending` for
    /// a read served outside any Operation in place of its Intent, which the bucket charges
    /// as it would the Intent, and which an empty bucket refuses.
    pub acting: Acting,
    pub view: String,
    pub arguments_digest: Digest<Payload>,
    pub bytes: u64,
    pub cursor: crate::cursor::Cursor,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_grants_arguments_name_an_agent_run_and_a_ceiling() {
        let good = json!({"run": "agent:claude/run-77", "ceiling": "own", "expires": "2026-11-08T12:00:00Z"});
        assert!(GrantArguments::parse(&good).is_ok());
        let person =
            json!({"run": "example@mac", "ceiling": "own", "expires": "2026-11-08T12:00:00Z"});
        assert!(GrantArguments::parse(&person).is_err());
        let blank = json!({"run": "agent:claude/run-77", "ceiling": " ", "expires": "2026-11-08T12:00:00Z"});
        assert!(GrantArguments::parse(&blank).is_err());
        let extra = json!({"run": "agent:claude/run-77", "ceiling": "own", "expires": "2026-11-08T12:00:00Z", "more": 1});
        assert!(GrantArguments::parse(&extra).is_err());
    }

    #[test]
    fn a_runs_namespace_names_its_harness_and_run() {
        let run: Principal = "agent:claude/run-77".parse().unwrap();
        assert_eq!(namespace(&run).as_deref(), Some("run.claude-run-77."));
        assert_eq!(namespace(&"example@mac".parse().unwrap()), None);
    }

    #[test]
    fn the_grant_schema_is_the_one_go_writes() {
        let schema = SchemaDoc::parse(GRANT_INPUT).unwrap();
        assert_eq!(
            schema.value()["required"],
            json!(["run", "ceiling", "expires"])
        );
        let with_ca = json!({
            "run": "agent:claude/run-77",
            "ceiling": "own",
            "expires": "2026-11-08T12:00:00Z",
            "compute_allowance": {
                "allow_billing_models": ["local_free", "included_pool"],
                "payg_max_usd_per_run": 0.0,
                "max_concurrent_sandboxes": 4,
                "default_lease_minutes": 15,
                "require_residency": "eu"
            }
        });
        assert!(schema.check(&with_ca).is_ok());
        assert!(GrantArguments::parse(&with_ca).is_ok());

        let bad_model = json!({
            "run": "agent:claude/run-77",
            "ceiling": "own",
            "expires": "2026-11-08T12:00:00Z",
            "compute_allowance": { "allow_billing_models": ["freebie"] }
        });
        assert!(GrantArguments::parse(&bad_model).is_err());
    }
}
