//! Resource owners (ownership design, decision 1): an Operation is owned, not parented. A
//! resource that owned work acts on has one owner Operation, `kernel.resource.own.v1`, keyed
//! `owner/<kind>/<id>` among the daemon's own root Intents. It holds the resource's Lease in
//! owner mode from its creation until the resource is released, and waits on
//! `resource:<id>:released`, so it never runs and never completes. Owned Operations keep
//! their own Intent identity and journal and act under the owner through a sub-Lease, one
//! exclusive at a time; releasing a sub-Lease, whatever the Operation's outcome, leaves the
//! owner's Lease in place.
//!
//! - **Creation.** The kernel creates the owner in the transaction that admits the first
//!   owned Operation on the resource ([`create`]), so an owned Intent is never accepted
//!   without its owner. A live resource the daemon never wrote is unaccounted work, and no
//!   owned write but an adoption may create its owner.
//! - **Generations.** The owner's input is `{kind, id}` and nothing else, frozen by a digest
//!   test. It is one of the kernel's own Operations, so it re-pins at every epoch and the
//!   `generations` View and the install check leave it out (crate::lifetime).
//! - **Release.** A capability that ends its resource declares `releases`. When one settles
//!   `succeeded` with its effect completed, or absent and run again, the kernel appends the
//!   owner's wake in the same transaction ([`release`]); the owner then settles `succeeded`
//!   and its Lease goes. One that ends unknown wakes nothing, so the resource stays owned.
//! - **Resolution.** A person resolves an unknown with `kernel.resource.resolve.v1`, an
//!   Intent on the owner naming the evidence ([`resolve`]). [`Resolution`] names the three
//!   actions: release with evidence of absence ends the owner; observe again and retry
//!   under the original attempt reopen the unknown Operation, which asks its provider about
//!   its own attempt again or runs its effect again under it (decision 30). There is no
//!   force-success.
//!
//! Where an owner stands is [`OwnerAt`], read from the Lease table and the owner's record.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_digest::Payload;
use sw_store::{Full, Txn};

use crate::entry::{Accepted, Admitted, Body, IntentRecorded, NewEntry, ResultRecorded};
use crate::error::{Code, Refusal};
use crate::id::{LeaseId, OperationId};
use crate::intent::Scope;
use crate::kernel::{Abort, Core, kernel_key};
use crate::lease::{Held, LeaseRequest, Mode, ResourceKind, ResourceRef};
use crate::operation::Operation;
use crate::pipeline::Conclusion;
use crate::policy::{self, Question};
use crate::principal::{CapabilityName, IntentKey, Principal};
use crate::reason;
use crate::state::{EffectClass, Retention, TerminalKind, WaitPolicy, WaitSubject};

/// The owner capability.
pub const OWN: &str = "kernel.resource.own.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name, which no registry row gives

/// The owner's input schema, frozen: a change is a reviewed change to the digest test.
pub const OWN_INPUT: &str = r#"{"type":"object","required":["kind","id"],"additionalProperties":false,"properties":{"kind":{"type":"string"},"id":{"type":"string"}}}"#;

/// The resolution Intent a person delivers to an owner.
pub const RESOLVE: &str = "kernel.resource.resolve.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name; forge-names is generated from the kernel, so the kernel takes no constant from it

/// How long an owner Lease lasts between renewals: never fenced by expiry, so this only
/// dates it.
const OWNER_TTL: jiff::SignedDuration = jiff::SignedDuration::from_hours(24);

/// A person's resolution of an owned Operation that ended unknown: one action the owner
/// supports. There is no force-success. Each is a transition of the unknown Operation:
///
/// | Resolution | The unknown Operation | The owner |
/// | --- | --- | --- |
/// | `release_with_absence` | Stays `outcome_unknown`, settled | Releases the resource |
/// | `observe_again` | Reopens; its next step asks the provider about its own attempt, and the recovery table acts on the answer | Keeps the resource |
/// | `retry_under_original_attempt` | Reopens; its next step runs the effect again under its own attempt, so a provider that keys by attempt does it at most once | Keeps the resource |
///
/// A reopened Operation takes its sub-Lease under the owner again first, so it takes turns
/// with any other owned work, and ends with a result of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resolution {
    /// The person has evidence the resource is gone, such as the runtime's listing and
    /// journal: the owner releases it.
    ReleaseWithAbsence,
    /// The provider may answer now what it could not: ask it about the unknown
    /// Operation's attempt again, with a fresh recovery budget.
    ObserveAgain,
    /// The person has evidence the effect did not happen: run it again under the unknown
    /// Operation's own attempt identity, which a provider that keys by attempt deduplicates.
    RetryUnderOriginalAttempt,
}

impl Resolution {
    /// Every resolution, in the order a person is offered them.
    pub const ALL: [Resolution; 3] = [
        Resolution::ObserveAgain,
        Resolution::RetryUnderOriginalAttempt,
        Resolution::ReleaseWithAbsence,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Resolution::ReleaseWithAbsence => "release_with_absence",
            Resolution::ObserveAgain => "observe_again",
            Resolution::RetryUnderOriginalAttempt => "retry_under_original_attempt",
        }
    }

    /// Whether it reopens the unknown Operation rather than ending the owner.
    pub fn reopens(self) -> bool {
        match self {
            Resolution::ReleaseWithAbsence => false,
            Resolution::ObserveAgain | Resolution::RetryUnderOriginalAttempt => true,
        }
    }

    /// The resolutions an Operation that ended unknown supports: a reconcilable write's
    /// hook can be asked again and its attempt reaches the provider, so it supports all
    /// three; any other effect supports release alone.
    pub fn supported(effect: EffectClass) -> &'static [Resolution] {
        match effect {
            EffectClass::ReconcilableWrite => &Resolution::ALL,
            EffectClass::RepeatableRead
            | EffectClass::IdempotentWrite
            | EffectClass::NonReplayable => &[Resolution::ReleaseWithAbsence],
        }
    }
}

/// Where a resource's owner stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnerAt {
    /// No owner holds the resource.
    Unowned,
    /// An owner holds it and waits: owned work acts under its Lease through a sub-Lease.
    Holding { owner: OperationId, lease: LeaseId },
    /// The owner's release has happened and it settles at its next step: work on the
    /// resource waits for its Lease's release, then takes a new owner.
    Releasing { owner: OperationId, lease: LeaseId },
}

impl OwnerAt {
    /// Where the owner of resource `id` of `kind` stands. An owner Lease is the one Lease
    /// in owner mode on a resource of kind `resource`: no capability may declare one
    /// (crate::registry).
    pub(crate) fn of(core: &Core, kind: ResourceKind, id: &str) -> OwnerAt {
        let Some(lease) = core
            .leases
            .holder(kind, id)
            .filter(|l| l.mode == Mode::Owner && kind == ResourceKind::Resource)
        else {
            return OwnerAt::Unowned;
        };
        let (owner, lease) = (lease.holder, lease.id);
        let is_releasing = if core.pending.iter().any(|(_, e)| e.operation == owner) {
            let mut journal: Vec<crate::entry::Entry> = core
                .records
                .journal(&owner)
                .map(<[crate::entry::Entry]>::to_vec)
                .unwrap_or_default();
            journal.extend(
                core.pending
                    .iter()
                    .filter(|(_, e)| e.operation == owner)
                    .map(|(_, e)| e.clone()),
            );
            crate::operation::fold(&journal)
                .ok()
                .is_some_and(|folded| released_now(&folded))
        } else {
            core.records.get(&owner).is_some_and(released_now)
        };
        if is_releasing {
            OwnerAt::Releasing { owner, lease }
        } else {
            OwnerAt::Holding { owner, lease }
        }
    }
}

/// The refusal of an owned write on live work this daemon never started: nothing ran, and
/// the person adopts the resource first.
pub(crate) fn unaccounted(id: &str, capability: &CapabilityName) -> Refusal {
    Refusal::new(
        Code::Failed,
        reason::SW_RESOURCE_UNACCOUNTED,
        format!(
            "{id} is live work this daemon never started, so {capability} is not run on it until it is accounted for"
        ),
    )
}

/// Whether an owner's release has happened and it has not settled: it waits on its release
/// alone, so once that wait woke, nothing else is left for it.
pub(crate) fn released_now(record: &Operation) -> bool {
    record.result.is_none()
        && record
            .waiting
            .as_ref()
            .is_none_or(crate::operation::Waiting::woken)
}

/// The wait subject an owner of `id` waits on.
pub(crate) fn released(id: &str) -> WaitSubject {
    WaitSubject::ResourceReleased(id.to_owned())
}

/// Whether `record` is an owner Operation.
pub(crate) fn is_owner(record: &Operation) -> bool {
    record.capability.as_str() == OWN
}

/// Creates the owner of `resource` in the transaction under way, holding its Lease in owner
/// mode, and answers it with the Lease, under which the owned Operation takes its sub-Lease.
pub(crate) fn create(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    resource: &ResourceRef,
    now: Timestamp,
) -> Result<(OperationId, Held), Abort> {
    let daemon = Principal::Daemon(core.daemon);
    let question = Question {
        principal: daemon.clone(),
        delegation: None,
        action: OWN.into(),
        effect_class: None,
        resources: vec![resource.id.clone()],
        destination: None,
        facts: Default::default(),
        intent: None,
        context: Default::default(),
    };
    let decision_id = core.new_id(now);
    let decision = policy::evaluate(&question, &[], &core.policy, decision_id, now);
    let operation: OperationId = core.new_id(now);
    let lease_id: LeaseId = core.new_id(now);
    let held = core
        .leases
        .acquire(
            tx,
            lease_id,
            LeaseRequest {
                resource: resource.clone(),
                holder: operation,
                mode: Mode::Owner,
                ttl: OWNER_TTL,
                under: None,
            },
            now,
        )?
        .map_err(|e| Abort::Refused(Box::new(e.into())))?;
    let kind = serde_json::to_value(resource.kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    let arguments = json!({"kind": kind, "id": resource.id});
    let payload = json!({"capability": OWN, "arguments": arguments});
    let payload_digest = sw_digest::digest::<Payload>(&payload.to_string())
        .map_err(|e| crate::kernel::malformed(e.to_string()))?;
    let pinned = crate::lifetime::kernel_generations(core, Some(decision.generation));
    let key = key(core, tx, &kind, &resource.id)?;
    core.record_decision(tx, &decision, operation)?;
    let entries = vec![
        NewEntry::new(
            operation,
            now,
            Body::Accepted(Box::new(Accepted {
                decision: decision.id,
                pinned,
                principal: daemon,
                delegation: None,
                key,
                capability: CapabilityName::new(OWN)
                    .map_err(|e| crate::kernel::malformed(e.to_string()))?,
                payload_digest,
                context: Default::default(),
                cause_cursor: None,
                hops: None,
                borrowed_leases: Vec::new(),
            })),
        )?,
        NewEntry::new(
            operation,
            now,
            Body::Intent(IntentRecorded {
                effect: EffectClass::NonReplayable,
                arguments,
                parent: None,
                expires: None,
                leases: vec![held.lease],
                restart_limit: None,
                retention: Retention::Full,
                background: false,
                schedule: None,
                owner: None,
            }),
        )?,
        NewEntry::new(
            operation,
            now,
            Body::Admitted(Admitted::Wait {
                subjects: vec![released(&resource.id)],
                policy: WaitPolicy::Any,
                until: None,
                ask: None,
                interaction: None,
                deadline: None,
                purpose: Some(format!("owns {}", resource.id)),
            }),
        )?,
    ];
    #[cfg(feature = "faults")]
    let entries = if core.config.faults.planted.second_owner {
        let mut doubled = entries.clone();
        let second: OperationId = core.new_id(now);
        let key = kernel_key(&format!("owner/{kind}/{}/planted", resource.id))?;
        for entry in &entries {
            let mut body = entry.body.clone();
            if let Body::Accepted(accepted) = &mut body {
                accepted.key = key.clone();
            }
            if let Body::Intent(intent) = &mut body {
                intent.leases.clear();
            }
            doubled.push(NewEntry::new(second, now, body)?);
        }
        doubled
    } else {
        entries
    };
    core.append(tx, entries)?;
    Ok((operation, held))
}

/// The owner's key: `owner/<kind>/<id>`, or, for a resource whose earlier owner released
/// it, the first `owner/<kind>/<id>/<n>` no Operation holds.
fn key(core: &Core, tx: &Txn<'_, Full>, kind: &str, id: &str) -> Result<IntentKey, Abort> {
    let scope = Scope::root(Principal::Daemon(core.daemon));
    let base = format!("owner/{kind}/{id}");
    let mut candidate = kernel_key(&base)?;
    let mut n = 1u32;
    while core.has_key_in_tx(tx, &scope, &candidate)? {
        n += 1;
        candidate = kernel_key(&format!("{base}/{n}"))?;
    }
    Ok(candidate)
}

/// One step of an owner: once its release happened, it settles `succeeded` and its Lease
/// goes; until then it waits.
pub(crate) fn step(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    now: Timestamp,
) -> Result<(), Abort> {
    if !released_now(record) {
        return Ok(());
    }
    let id = record
        .arguments
        .get("id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let mut output = serde_json::Map::new();
    output.insert("released".into(), json!(id));
    core.conclude(
        tx,
        record.id,
        Conclusion::checked(crate::interaction::Checked {
            output,
            summary: format!("{id} was released, and nothing owns it now."),
        }),
        now,
    )
}

/// Wakes the owner of a releasing Operation that settled: the resource is gone, so its
/// owner settles at its next step. Answers the entry to append, if the Operation releases.
pub(crate) fn release(
    core: &Core,
    record: &Operation,
    now: Timestamp,
) -> Result<Option<NewEntry>, Abort> {
    let Some(owner) = record.owner else {
        return Ok(None);
    };
    let Some(id) = core
        .records
        .get(&owner)
        .and_then(|o| o.arguments.get("id"))
        .and_then(serde_json::Value::as_str)
    else {
        return Ok(None);
    };
    Ok(Some(NewEntry::new(
        owner,
        now,
        Body::Admitted(Admitted::Event {
            subject: released(id),
            failed: false,
        }),
    )?))
}

/// Whether an owned Operation that settles with `state` leaves its owner nothing to hold:
/// it failed or was cancelled, and every other Operation the owner owns settled without
/// succeeding and without an unknown outcome. A write that failed on a name nothing runs
/// under, such as a create refused before its machine existed, then releases the owner it
/// created, so no owner is left holding a resource no work ever touched.
pub(crate) fn abandoned(core: &Core, record: &Operation, state: TerminalKind) -> bool {
    if !matches!(state, TerminalKind::Failed | TerminalKind::Cancelled) {
        return false;
    }
    let Some(owner) = record.owner else {
        return false;
    };
    owned(core, owner)
        .into_iter()
        .filter(|r| r.id != record.id)
        .all(|r| {
            r.result.as_ref().is_some_and(|result| {
                r.settled() && result.state != TerminalKind::Succeeded && !r.outcome_unknown()
            })
        })
}

/// The Operations `owner` owns, in the order the log admitted them.
pub(crate) fn owned(core: &Core, owner: OperationId) -> Vec<&Operation> {
    let mut owned: Vec<&Operation> = core
        .records
        .values()
        .filter(|r| r.owner == Some(owner))
        .collect();
    owned.sort_by_key(|r| r.cursor);
    owned
}

/// A resolution as a person asks for it: its key, the action and the evidence.
#[derive(Debug, Clone)]
pub(crate) struct Asked {
    pub(crate) key: IntentKey,
    pub(crate) resolution: Resolution,
    pub(crate) evidence: String,
    /// The unknown Operation a reopening resolution acts on; the latest one when none.
    pub(crate) operation: Option<OperationId>,
}

/// The owned Operations of `owner` that ended unknown and stand so: settled
/// `outcome_unknown`, not reopened since. The ownership ledger lists them.
pub(crate) fn unknowns(core: &Core, owner: OperationId) -> Vec<&Operation> {
    owned(core, owner)
        .into_iter()
        .filter(|r| r.settled() && r.outcome_unknown())
        .collect()
}

/// Delivers a person's resolution to an owner: the evidence and its author, recorded on the
/// owner, with for a release the owner's wake, and for observe again or retry the unknown
/// Operation's reopening, in one transaction. An owner none of whose owned Operations
/// stands unknown has nothing to resolve.
pub(crate) fn resolve(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    asked: Asked,
    by: &Principal,
    now: Timestamp,
) -> Result<(), Abort> {
    let Asked {
        key,
        resolution,
        evidence,
        operation,
    } = asked;
    let refuse = |message: String| -> Abort {
        Refusal::new(Code::Failed, reason::SW_OPERATION_STATE, message).into()
    };
    if !is_owner(record) {
        let kept = kept(core, record);
        if kept.is_empty() {
            return Err(refuse(format!(
                "{} is not a resource's owner and keeps no Lease of an unknown outcome; deliver {RESOLVE} to the owner the Operation's record names, or to the unknown the ownership View lists",
                record.id
            )));
        }
        let asked = Asked {
            key,
            resolution,
            evidence,
            operation,
        };
        return release_kept(core, tx, record, asked, kept, by, now);
    }
    if record.settled() {
        return Err(refuse(format!(
            "{} has settled: nothing owns the resource now",
            record.id
        )));
    }
    let unknowns = unknowns(core, record.id);
    let target = match operation {
        Some(named) => unknowns.iter().find(|r| r.id == named).copied(),
        None => unknowns.last().copied(),
    };
    let Some(target) = target else {
        return Err(refuse(match operation {
            Some(named) => format!(
                "{named} is not an Operation {} owns that stands unknown, so there is nothing to resolve",
                record.id
            ),
            None => format!(
                "no Operation {} owns stands unknown, so there is nothing to resolve",
                record.id
            ),
        }));
    };
    if !Resolution::supported(target.effect).contains(&resolution) {
        return Err(Refusal::new(
            Code::Failed,
            reason::SW_INTENT_ARGUMENTS,
            format!(
                "{} ({}) is not a reconcilable write: its provider cannot be asked about it again, so only release_with_absence resolves it",
                target.id, target.capability
            ),
        )
        .into());
    }
    if evidence.trim().is_empty() {
        return Err(Refusal::new(
            Code::Failed,
            reason::SW_INTENT_ARGUMENTS,
            "a resolution names its evidence",
        )
        .into());
    }
    let target = target.id;
    let id = record
        .arguments
        .get("id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let mut entries = vec![NewEntry::new(
        record.id,
        now,
        Body::Admitted(Admitted::Resolve {
            key,
            resolution,
            evidence,
            author: by.clone(),
            operation: Some(target),
        }),
    )?];
    match resolution {
        Resolution::ReleaseWithAbsence => entries.push(NewEntry::new(
            record.id,
            now,
            Body::Admitted(Admitted::Event {
                subject: released(&id),
                failed: false,
            }),
        )?),
        Resolution::ObserveAgain | Resolution::RetryUnderOriginalAttempt => {
            entries.push(NewEntry::new(
                target,
                now,
                Body::Admitted(Admitted::Reopen {
                    resolution,
                    owner: record.id,
                }),
            )?);
        }
    }
    core.append(tx, entries)?;
    Ok(())
}

/// Who delivers `intent`, when it is a resolution: a resolution is a person's, whether it is
/// delivered to an owner, the daemon's own Operation, or to an unknown no owner holds, which
/// its own asker may be (F192). `None` for any other Intent, or one not from a person.
pub(crate) fn resolver(
    intent: &crate::intent::OperationIntent,
    by: &Principal,
) -> Option<&'static str> {
    let resolve = matches!(intent, crate::intent::OperationIntent::Resolve { .. });
    (resolve && matches!(by, Principal::Person(_))).then_some("person")
}

impl ResultRecorded {
    /// Whether an Operation of `effect` that recorded this result ended with its outcome
    /// unknown, so it keeps what it holds until a person resolves it (F192): as
    /// [`Self::outcome_unknown`] says, or `failed` with the code `outcome-unknown` from a
    /// write that is not run again, such as an interrupted or lost non-replayable write, or
    /// from a parent that took its child's unknown (`SW_CHILD_FAILED`). An idempotent
    /// write or a read whose answer was lost may run again, so it keeps nothing.
    pub fn outcome_unknown_of(&self, effect: EffectClass) -> bool {
        let unrepeatable = matches!(
            effect,
            EffectClass::NonReplayable | EffectClass::ReconcilableWrite
        );
        self.outcome_unknown()
            || self.state == TerminalKind::Failed
                && self.error.as_ref().is_some_and(|e| {
                    e.code == Code::OutcomeUnknown
                        && (unrepeatable || e.reason == reason::SW_CHILD_FAILED)
                })
    }
}

/// Whether `record` settled unknown with no owner, so it keeps its own Leases (F192): an
/// owner itself never does.
pub(crate) fn keeps_its_own(record: &Operation) -> bool {
    !is_owner(record) && record.owner.is_none() && record.settled() && record.outcome_unknown()
}

/// The Leases a settled Operation no owner holds kept with its unknown outcome (F192): its
/// own, not a busy claim nor a sub-Lease. Only a person's release frees them.
pub(crate) fn kept(core: &Core, record: &Operation) -> Vec<LeaseId> {
    if !keeps_its_own(record) {
        return Vec::new();
    }
    core.leases
        .all()
        .filter(|l| l.holder == record.id && l.mode != Mode::Busy && l.under.is_none())
        .map(|l| l.id)
        .collect()
}

/// A person's release of the Leases `record`, settled unknown with no owner, kept: the
/// evidence and its author recorded on it, each Lease released, and each Operation waiting
/// for one woken, in one transaction. With no owner to reopen it under, release with
/// evidence of absence is the one resolution.
fn release_kept(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    asked: Asked,
    kept: Vec<LeaseId>,
    by: &Principal,
    now: Timestamp,
) -> Result<(), Abort> {
    let Asked {
        key,
        resolution,
        evidence,
        operation,
    } = asked;
    if let Some(named) = operation.filter(|named| *named != record.id) {
        return Err(Refusal::new(
            Code::Failed,
            reason::SW_OPERATION_STATE,
            format!(
                "{} resolves only its own unknown, not {named}; deliver {RESOLVE} to the Operation the ownership View names",
                record.id
            ),
        )
        .into());
    }
    if resolution != Resolution::ReleaseWithAbsence {
        return Err(Refusal::new(
            Code::Failed,
            reason::SW_INTENT_ARGUMENTS,
            format!(
                "{} ({}) has no owner to reopen it under, so only release_with_absence resolves it",
                record.id, record.capability
            ),
        )
        .into());
    }
    if evidence.trim().is_empty() {
        return Err(Refusal::new(
            Code::Failed,
            reason::SW_INTENT_ARGUMENTS,
            "a resolution names its evidence",
        )
        .into());
    }
    let mut entries = vec![NewEntry::new(
        record.id,
        now,
        Body::Admitted(Admitted::Resolve {
            key,
            resolution,
            evidence,
            author: by.clone(),
            operation: Some(record.id),
        }),
    )?];
    for lease in kept {
        core.leases
            .release(tx, lease, record.id)?
            .map_err(|e| Abort::Refused(Box::new(e.into())))?;
        let subject = WaitSubject::LeaseReleased(lease);
        for waiter in core.wake.waiting_on(&subject) {
            entries.push(NewEntry::new(
                waiter,
                now,
                Body::Admitted(Admitted::Event {
                    subject: subject.clone(),
                    failed: false,
                }),
            )?);
        }
    }
    core.append(tx, entries)?;
    Ok(())
}

/// Which answer a settling result rests on: the one its own publication recorded, read
/// in the same transaction before memory holds it, or the record's last, for a result the
/// journal already holds. A reopened Operation's record still holds the unknown answer of
/// its first run until the transaction commits, so a publication names its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answered {
    /// This publication's receipt and its lookup's disposition, none for a plain run.
    Recorded(Option<crate::entry::DispositionKind>),
    /// The record's last receipt.
    OnRecord,
}

/// Whether an Operation that settled with `state` releases its resource: it succeeded,
/// and if a lookup answered for it, the answer was completed or a proven absence it ran
/// again after.
pub(crate) fn releases(record: &Operation, state: TerminalKind, answered: Answered) -> bool {
    if state != TerminalKind::Succeeded {
        return false;
    }
    let disposition = match answered {
        Answered::Recorded(disposition) => disposition,
        Answered::OnRecord => record.receipts.last().and_then(|r| r.disposition),
    };
    matches!(
        disposition,
        None | Some(crate::entry::DispositionKind::Completed)
            | Some(crate::entry::DispositionKind::Absent)
    )
}
