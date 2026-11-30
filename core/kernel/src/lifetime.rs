//! The daemon's lifetime Operation and its epochs (kernel.md, Intent: give-way; Generation:
//! the kernel's own Operations). Each epoch has its own lifetime Operation: a clean exit,
//! including give-way, ends it `succeeded`, and after a crash the next epoch ends it
//! `failed` with reason process loss. Nothing reruns it, so it counts no restart. The
//! kernel's own long-lived Operations re-pin at the start of every epoch, so a change to the
//! kernel's own schemas never pins the fleet; their input schemas are frozen by a digest
//! test.

use jiff::Timestamp;
use serde_json::json;
use sw_digest::{Digest, Payload, Policy as PolicyKind};
use sw_store::{Full, Txn};

use crate::entry::{Accepted, Admitted, Body, IntentRecorded, NewEntry};
use crate::error::{Code, Refusal};
use crate::generation::Generations;
use crate::id::{DecisionId, OperationId};
use crate::kernel::{Abort, Core, kernel_key};
use crate::pipeline::Conclusion;
use crate::policy::{self, Question};
use crate::principal::{CapabilityName, Principal};
use crate::reason;
use crate::state::{EffectClass, Retention, TerminalKind, WaitPolicy, WaitSubject};

/// The lifetime capability.
pub const LIFETIME: &str = "kernel.daemon.lifetime.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name, which no registry row gives

/// The lifetime's input schema, frozen: a change is a reviewed change to the digest test.
pub const LIFETIME_INPUT: &str = r#"{"type":"object","required":["epoch","build"],"additionalProperties":false,"properties":{"epoch":{"type":"integer"},"build":{"type":"string"}}}"#;

/// The compaction's input schema, frozen likewise.
pub const COMPACTION_INPUT: &str = r#"{"type":"object","required":["daemon"],"additionalProperties":false,"properties":{"daemon":{"type":"string"}}}"#;

/// The Generations a kernel-owned Operation pins in this epoch: the registry, the epoch,
/// the build and protocol revisions, and the policy.
pub(crate) fn kernel_generations(core: &Core, policy: Option<Digest<PolicyKind>>) -> Generations {
    Generations {
        registry: Some(core.registry_generation()),
        daemon_epoch: Some(core.epoch),
        build: Some(core.config.build.clone()),
        protocol: core.config.protocol.clone(),
        policy,
        configuration: core.config.configuration,
        contract: core.config.contract,
        ..Generations::default()
    }
}

fn refusal(e: impl std::fmt::Display) -> Abort {
    Refusal::new(Code::Failed, reason::SW_ENTRY_UNKNOWN, e.to_string()).into()
}

/// Begins the epoch: ends every earlier lifetime the crash left live, accepts this
/// epoch's lifetime waiting on its give-way, and re-pins the kernel's own live
/// Operations and the recurring reads the daemon follows as itself (kernel.md,
/// Generation). It returns the new lifetime, the lifetimes ended and the Operations
/// re-pinned.
pub(crate) fn begin(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    now: Timestamp,
) -> Result<(OperationId, Vec<OperationId>, Vec<OperationId>), Abort> {
    let lost: Vec<OperationId> = core
        .records
        .values()
        .filter(|r| r.capability.as_str() == LIFETIME && !r.settled() && r.result.is_none())
        .map(|r| r.id)
        .collect();
    for op in &lost {
        core.conclude_lifetime(
            tx,
            *op,
            Conclusion::failed(
                TerminalKind::Failed,
                Code::Failed,
                reason::SW_PROCESS_LOSS,
                "the daemon's process ended without giving way",
            ),
            now,
        )?;
    }

    let daemon = Principal::Daemon(core.daemon);
    let question = Question {
        principal: daemon.clone(),
        delegation: None,
        action: LIFETIME.into(),
        effect_class: None,
        resources: Vec::new(),
        destination: None,
        facts: Default::default(),
        intent: None,
        context: Default::default(),
    };
    let decision_id: DecisionId = core.new_id(now);
    let decision = policy::evaluate(&question, &[], &core.policy, decision_id, now);
    let operation: OperationId = core.new_id(now);
    let arguments = json!({"epoch": core.epoch.get(), "build": core.config.build});
    let payload = json!({"capability": LIFETIME, "arguments": arguments});
    let payload_digest = sw_digest::digest::<Payload>(&payload.to_string()).map_err(refusal)?;
    let pinned = kernel_generations(core, Some(decision.generation));
    let give_way: WaitSubject = format!("give-way:{}", core.daemon)
        .parse()
        .map_err(refusal)?;
    core.record_decision(tx, &decision, operation)?;
    let mut entries = vec![
        NewEntry::new(
            operation,
            now,
            Body::Accepted(Box::new(Accepted {
                decision: decision.id,
                pinned: pinned.clone(),
                principal: daemon.clone(),
                delegation: None,
                key: kernel_key(&format!("lifetime-{}", core.epoch))?,
                capability: CapabilityName::new(LIFETIME).map_err(refusal)?,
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
                subjects: vec![give_way],
                policy: WaitPolicy::Any,
                until: None,
                ask: None,
                interaction: None,
                deadline: None,
                purpose: None,
            }),
        )?,
    ];
    let repinned: Vec<OperationId> = core
        .records
        .values()
        .filter(|r| {
            core.own(&r.principal)
                && r.capability.as_str().starts_with("kernel.")
                && r.capability.as_str() != LIFETIME
                && !r.settled()
        })
        .map(|r| r.id)
        .collect();
    for op in &repinned {
        entries.push(NewEntry::new(
            *op,
            now,
            Body::Admitted(Admitted::Repin {
                epoch: core.epoch,
                pinned: Box::new(pinned.clone()),
            }),
        )?);
    }
    let reads = recurring_reads(core, &daemon);
    for (op, pinned) in &reads {
        entries.push(NewEntry::new(
            *op,
            now,
            Body::Admitted(Admitted::Repin {
                epoch: core.epoch,
                pinned: Box::new(pinned.clone()),
            }),
        )?);
    }
    core.append(tx, entries)?;
    let repinned = repinned
        .into_iter()
        .chain(reads.into_iter().map(|(op, _)| op))
        .collect();
    Ok((operation, lost, repinned))
}

/// The recurring reads the daemon follows as itself that this build still registers as a
/// read taking their arguments, each with the tuple its capability pins now. A read's
/// interrupted work is to read again, so no recovery revision of it needs resuming: it
/// re-pins at every epoch as the kernel's own long-lived Operations do, and a later build's
/// change to the read reaches it at that build's first epoch rather than abandoning it.
/// One this build cannot run as a read stays as it is, for [`crate::generations`] to
/// abandon.
fn recurring_reads(core: &Core, daemon: &Principal) -> Vec<(OperationId, Generations)> {
    core.records
        .values()
        .filter(|r| {
            &r.principal == daemon
                && !r.capability.as_str().starts_with("kernel.")
                && r.schedule.is_some()
                && !r.settled()
        })
        .filter_map(|r| {
            let decl = core.registry.get(&r.capability)?;
            let reads = decl.class() == EffectClass::RepeatableRead && decl.schedule.is_some();
            if !reads || decl.input.check(&r.arguments).is_err() {
                return None;
            }
            let pinned =
                crate::pipeline::current(core, decl, &r.arguments, &r.context, r.pinned.policy);
            Some((r.id, pinned))
        })
        .collect()
}

impl Core {
    /// Ends a lifetime: its result and settlement in the same transaction.
    fn conclude_lifetime(
        &mut self,
        tx: &mut Txn<'_, Full>,
        operation: OperationId,
        conclusion: Conclusion,
        now: Timestamp,
    ) -> Result<(), Abort> {
        let published = crate::pipeline::publish(self, tx, operation, conclusion, now)?;
        published.settle(self, tx, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The kernel's own Operations re-pin every epoch instead of pinning the fleet, so
    /// their input schemas are frozen here. Changing one is a reviewed change to this test.
    #[test]
    fn the_kernels_own_input_schemas_are_frozen() {
        for (schema, frozen) in [
            (
                LIFETIME_INPUT,
                "sha256:08952dc0fcf1bf5cdc0d131055cba1f61b2f0244ffea43110fbafde5355902d4",
            ),
            (
                COMPACTION_INPUT,
                "sha256:f1bf24e4429d77243255ed38d8302d6d94dbe2bc4de56a0e5e853d9d429281ba",
            ),
            (
                crate::owner::OWN_INPUT,
                "sha256:418955fb869a206eb9cfbd0785a3c62dbb13d1684d5189a7d0ea6a0f3e944400",
            ),
            (
                crate::restore::RESTORE_INPUT,
                "sha256:95049ec83688a6274ce116fd4784cbcd268e63995ac720e3eac85a2eb54d5160",
            ),
            (
                crate::own::HEARTBEAT_INPUT,
                "sha256:f1bf24e4429d77243255ed38d8302d6d94dbe2bc4de56a0e5e853d9d429281ba",
            ),
        ] {
            let digest = sw_digest::digest::<sw_digest::Schema>(schema).unwrap();
            assert_eq!(digest.to_string(), frozen, "{schema}");
        }
        let compaction = crate::registry::SchemaDoc::parse(COMPACTION_INPUT).unwrap();
        let daemon = json!({"daemon": "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9"});
        assert!(compaction.check(&daemon).is_ok());
        let heartbeat = crate::registry::SchemaDoc::parse(crate::own::HEARTBEAT_INPUT).unwrap();
        assert!(heartbeat.check(&daemon).is_ok());
        let lifetime = crate::registry::SchemaDoc::parse(LIFETIME_INPUT).unwrap();
        assert!(lifetime.check(&json!({"epoch": 1, "build": "dev"})).is_ok());
    }
}
