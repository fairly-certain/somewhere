//! Restore as a controlled ownership transfer (durability design, section 5, "Restoration
//! is a controlled ownership transfer"). [`crate::Kernel::restore`] opens a copy of a store
//! that this build reads whole, in a separate directory, as a new incarnation: a new daemon
//! identity and the next authority epoch. Operation and resource identities are kept.
//!
//! - **Fence.** Every Lease the copy held takes the next fence of its resource
//!   ([`crate::LeaseTable::reissue`]), so no fence counter from the backup is current
//!   authority, and an effect presenting one is refused.
//! - **Transfer.** The restore accepts the daemon's own `kernel.daemon.restore.v1`, keyed
//!   `restore-<epoch>`, which waits on `establish:<daemon>`. Until it settles the daemon is
//!   [`Authority::Transferring`]: it admits no new Intent, dispatches no effect, recovers
//!   nothing and runs no schedule, so it cannot write. Its Views read as ever.
//! - **Establish.** A person delivers `kernel.daemon.establish.v1` to the transfer with the
//!   evidence that the old owner is stopped or decommissioned and its access revoked. Local
//!   locking cannot fence another host, so this evidence is what establishes exclusive
//!   ownership. The transfer then settles and the daemon is [`Authority::Exclusive`].
//! - **Reconcile.** A backup can predate effects its original made, even of an Operation
//!   with no `effect_begun`. Once established, every open write the copy holds is treated as
//!   interrupted: a reconcilable write asks its provider before running, a non-replayable
//!   one ends unknown and keeps its resources, and an idempotent one runs again. The
//!   transaction that settles the transfer journals this as a `resume` on each open write
//!   ([`Recovery`]), so a crash before the recovery cannot lose it (F59).
//!
//! The earlier incarnations' own Operations stay the daemon's own: an owner keeps its
//! resource and steps as before. Their recurring reads and schedules end at the restore,
//! since the new incarnation reads under its own identity.

use jiff::Timestamp;
use serde_json::json;
use sw_digest::Payload;
use sw_store::{Full, Txn};

use crate::entry::{Accepted, Admitted, Body, IntentRecorded, NewEntry};
use crate::error::{Code, Refusal};
use crate::id::{DaemonId, OperationId};
use crate::kernel::{Abort, Core, kernel_key};
use crate::operation::Operation;
use crate::pipeline::Conclusion;
use crate::policy::{self, Question};
use crate::principal::{CapabilityName, IntentKey, Principal};
use crate::reason;
use crate::state::{EffectClass, Retention, TerminalKind, WaitPolicy, WaitSubject};

/// The transfer capability: the daemon's own Operation a restore accepts.
pub const RESTORE: &str = "kernel.daemon.restore.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name, which no registry row gives

/// The transfer's input schema, frozen: a change is a reviewed change to the digest test.
pub const RESTORE_INPUT: &str = r#"{"type":"object","required":["from","epoch"],"additionalProperties":false,"properties":{"from":{"type":"string"},"epoch":{"type":"integer"}}}"#;

/// The Operation Intent a person delivers to the transfer to establish exclusive ownership.
pub const ESTABLISH: &str = "kernel.daemon.establish.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name; forge-names is generated from the kernel, so the kernel takes no constant from it

/// Whether this daemon may write. The transitions:
///
/// - `open` of a store with no live transfer is `Exclusive`.
/// - `restore` accepts the transfer: `Transferring`.
/// - A reopen while the transfer is live stays `Transferring`: a crash never establishes.
/// - The person's establishment settles the transfer: `Transferring` to `Exclusive`, and
///   every open write is reconciled before it may run again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authority {
    /// The daemon holds exclusive ownership of what its store records.
    Exclusive,
    /// A restored daemon before a person established exclusive ownership: it reads and
    /// writes nothing but the transfer.
    Transferring {
        /// The daemon identity the copy was taken from.
        from: DaemonId,
        transfer: OperationId,
    },
}

impl Authority {
    /// Where this daemon stands: transferring while a transfer it accepted is live.
    pub(crate) fn of(core: &Core) -> Authority {
        let me = Principal::Daemon(core.daemon);
        core.records
            .values()
            .filter(|r| is_transfer(r) && r.principal == me && r.result.is_none())
            .max_by_key(|r| r.cursor)
            .and_then(|r| {
                let from = r.arguments.get("from")?.as_str()?.parse().ok()?;
                Some(Authority::Transferring {
                    from,
                    transfer: r.id,
                })
            })
            .unwrap_or(Authority::Exclusive)
    }

    /// The refusal of anything but the transfer's establishment while it is live.
    pub(crate) fn refusal(self, what: &str) -> Option<Refusal> {
        let Authority::Transferring { from, transfer } = self else {
            return None;
        };
        Some(
            Refusal::new(
                Code::Failed,
                reason::SW_RESTORE_UNESTABLISHED,
                format!(
                    "this daemon was restored from {from} and holds no exclusive ownership yet, so {what} is refused; deliver {ESTABLISH} to {transfer} once {from} is stopped"
                ),
            )
            .with_hint(format!(
                "Nothing ran. Stop or decommission {from} and revoke its access, then deliver {ESTABLISH} to {transfer} with that evidence, and send the call again with the same key."
            )),
        )
    }
}

/// Whether `record` is a restore's transfer.
pub(crate) fn is_transfer(record: &Operation) -> bool {
    record.capability.as_str() == RESTORE
}

/// Begins a restored incarnation in the transaction that opens its epoch: re-issues every
/// fence, ends the earlier incarnations' reads and schedules and any transfer they left
/// live, and accepts this incarnation's transfer, waiting on its establishment.
pub(crate) fn begin(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    from: DaemonId,
    now: Timestamp,
) -> Result<OperationId, Abort> {
    core.leases.reissue(tx)?;
    let me = Principal::Daemon(core.daemon);
    let superseded: Vec<OperationId> = core
        .records
        .values()
        .filter(|r| !r.settled() && r.principal != me && core.own(&r.principal))
        .filter(|r| {
            r.schedule.is_some()
                || is_transfer(r)
                || matches!(
                    r.capability.as_str(),
                    crate::own::HEARTBEAT | crate::compact::CAPABILITY
                )
        })
        .map(|r| r.id)
        .collect();
    for op in superseded {
        let ended = Conclusion::failed(
            TerminalKind::Cancelled,
            Code::Failed,
            reason::SW_OPERATION_ABANDONED,
            "a restore began a new incarnation, which runs its own reads and transfer",
        );
        core.abort(tx, op, &ended, None, now)?;
    }
    accept(core, tx, from, now)
}

/// Accepts the transfer, waiting on `establish:<daemon>`.
fn accept(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    from: DaemonId,
    now: Timestamp,
) -> Result<OperationId, Abort> {
    let daemon = Principal::Daemon(core.daemon);
    let question = Question {
        principal: daemon.clone(),
        delegation: None,
        action: RESTORE.into(),
        effect_class: None,
        resources: Vec::new(),
        destination: None,
        facts: Default::default(),
        intent: None,
        context: Default::default(),
    };
    let decision_id = core.new_id(now);
    let decision = policy::evaluate(&question, &[], &core.policy, decision_id, now);
    let operation: OperationId = core.new_id(now);
    let arguments = json!({"from": from.to_string(), "epoch": core.epoch.get()});
    let payload = json!({"capability": RESTORE, "arguments": arguments});
    let payload_digest = sw_digest::digest::<Payload>(&payload.to_string())
        .map_err(|e| crate::kernel::malformed(e.to_string()))?;
    let pinned = crate::lifetime::kernel_generations(core, Some(decision.generation));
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
                key: kernel_key(&format!("restore-{}", core.epoch))?,
                capability: CapabilityName::new(RESTORE)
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
                leases: Vec::new(),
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
                subjects: vec![established(core.daemon)?],
                policy: WaitPolicy::Any,
                until: None,
                ask: None,
                interaction: None,
                deadline: None,
                purpose: Some(format!(
                    "waits for a person to establish exclusive ownership: evidence that {from} is stopped and its access revoked"
                )),
            }),
        )?,
    ];
    core.append(tx, entries)?;
    Ok(operation)
}

/// The subject a transfer of `daemon` waits on.
fn established(daemon: DaemonId) -> Result<WaitSubject, Abort> {
    format!("establish:{daemon}")
        .parse()
        .map_err(|e: crate::state::ParseSubjectError| crate::kernel::malformed(e.to_string()))
}

/// Delivers a person's establishment to the transfer: the evidence and its author, and the
/// transfer's wake, in one transaction.
pub(crate) fn establish(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    key: IntentKey,
    evidence: String,
    by: &Principal,
    now: Timestamp,
) -> Result<(), Abort> {
    let refuse = |message: String| -> Abort {
        Refusal::new(Code::Failed, reason::SW_OPERATION_STATE, message).into()
    };
    if !is_transfer(record) {
        return Err(refuse(format!(
            "{} is not a restore's transfer; deliver {ESTABLISH} to the {RESTORE} Operation a refusal names",
            record.id
        )));
    }
    if record.result.is_some() {
        return Err(refuse(format!(
            "{} has settled: exclusive ownership is established or the transfer was superseded",
            record.id
        )));
    }
    if evidence.trim().is_empty() {
        return Err(Refusal::new(
            Code::Failed,
            reason::SW_INTENT_ARGUMENTS,
            "an establishment names its evidence: how the old owner was stopped and its access revoked",
        )
        .into());
    }
    let entries = vec![
        NewEntry::new(
            record.id,
            now,
            Body::Admitted(Admitted::Establish {
                key,
                evidence,
                author: by.clone(),
            }),
        )?,
        NewEntry::new(
            record.id,
            now,
            Body::Admitted(Admitted::Event {
                subject: established(core.daemon)?,
                failed: false,
            }),
        )?,
    ];
    core.append(tx, entries)?;
    Ok(())
}

/// One step of a transfer: once established, it settles `succeeded`; until then it waits.
pub(crate) fn step(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    now: Timestamp,
) -> Result<(), Abort> {
    let woken = record
        .waiting
        .as_ref()
        .is_none_or(crate::operation::Waiting::woken);
    if record.result.is_some() || !woken {
        return Ok(());
    }
    let from = record
        .arguments
        .get("from")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let mut output = serde_json::Map::new();
    output.insert("from".into(), json!(from));
    output.insert("daemon".into(), json!(core.daemon.to_string()));
    // The reconciliation the establishment owes is journalled with it: a crash after this
    // transaction finds each open write resumed, and recovers it before it may run.
    let owed = open_writes(core)
        .into_iter()
        .filter_map(|op| core.records.get(&op))
        .map(|r| {
            NewEntry::new(
                r.id,
                now,
                Body::Admitted(Admitted::Resume {
                    restart: r.restarts,
                }),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    core.conclude(
        tx,
        record.id,
        Conclusion::checked(crate::interaction::Checked {
            output,
            summary: format!(
                "{} holds exclusive ownership of what its store records; {from} is fenced.",
                core.daemon
            ),
        }),
        now,
    )?;
    core.append(tx, owed)?;
    Ok(())
}

/// Where a write stands against a recovery a resume entry owes it. A `resume` on a write
/// that is not a composite says its next step recovers it as interrupted, by its effect
/// class, before it may run. The restore's establishment writes one on every open write of
/// the copy, in the transaction that establishes ownership. The transitions:
///
/// - `Settled` to `Owed` when a resume is appended.
/// - `Owed` to `Settled` when the write's `effect_begun`, a `receipt` or its `result` follows
///   it: recovery ran the write again, a lookup answered, or the write ended.
///
/// A composite's `resume` counts its lost scheduling instead (crate::composite), so a
/// composite owes nothing by this rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Recovery {
    /// Nothing is owed: no resume is newer than the write's last effect, answer or result.
    Settled,
    /// A resume is the newest of them: the write recovers as interrupted before it runs.
    Owed,
}

impl Recovery {
    /// Where `record` stands, read from its journal.
    pub(crate) fn of(core: &Core, record: &Operation) -> Recovery {
        let composite = core.decl_for(record).is_none_or(|d| d.composite.is_some());
        if composite || record.settled() || record.result.is_some() {
            return Recovery::Settled;
        }
        let newest = core.records.journal(&record.id).and_then(|journal| {
            journal.iter().rev().find(|e| {
                matches!(
                    e.body,
                    Body::EffectBegun(_)
                        | Body::Receipt(_)
                        | Body::Result(_)
                        | Body::Admitted(Admitted::Resume { .. })
                )
            })
        });
        match newest.map(|e| &e.body) {
            Some(Body::Admitted(Admitted::Resume { .. })) => Recovery::Owed,
            _ => Recovery::Settled,
        }
    }
}

/// The open writes a restored copy holds, which recovery treats as interrupted once
/// exclusive ownership is established: each may have been dispatched by the original after
/// the backup, whether or not its `effect_begun` is in the copy.
pub(crate) fn open_writes(core: &Core) -> Vec<OperationId> {
    core.records
        .values()
        .filter(|r| !r.settled() && r.result.is_none() && r.effect != EffectClass::RepeatableRead)
        .filter(|r| !(core.own(&r.principal) && r.capability.as_str().starts_with("kernel.")))
        .filter(|r| {
            core.decl_for(r)
                .is_some_and(|d| d.composite.is_none() && d.class() == r.effect)
        })
        .map(|r| r.id)
        .collect()
}
