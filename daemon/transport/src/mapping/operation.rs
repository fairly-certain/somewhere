//! Direct typed conversion from kernel `OperationRead` to wire `sw_contract::Operation`.

use std::num::NonZeroU64;

use serde_json::{Map, Value, json};
use sw_contract as wire;
use sw_core::{DaemonInfo, OperationRead};
use sw_kernel::{
    CapabilityName, Cursor, EffectClass, ResultRecorded, Retention, WaitKind, WaitPolicy,
    WaitSubject,
};

use super::{contract_version, de_err, parse_wire};

fn map_effect(effect: EffectClass) -> wire::EffectClass {
    match effect {
        EffectClass::RepeatableRead => wire::EffectClass::RepeatableRead,
        EffectClass::IdempotentWrite => wire::EffectClass::IdempotentWrite,
        EffectClass::ReconcilableWrite => wire::EffectClass::ReconcilableWrite,
        EffectClass::NonReplayable => wire::EffectClass::NonReplayable,
    }
}

fn map_state(state: &sw_kernel::OperationState) -> Result<wire::OperationState, serde_json::Error> {
    match state.as_str() {
        "accepted" => Ok(wire::OperationState::Accepted),
        "running" => Ok(wire::OperationState::Running),
        "waiting" => Ok(wire::OperationState::Waiting),
        "completing" => Ok(wire::OperationState::Completing),
        "succeeded" => Ok(wire::OperationState::Succeeded),
        "failed" => Ok(wire::OperationState::Failed),
        "cancelled" => Ok(wire::OperationState::Cancelled),
        "faulted" => Ok(wire::OperationState::Faulted),
        "outcome_unknown" => Ok(wire::OperationState::OutcomeUnknown),
        other => Err(de_err(format!("unknown operation state {other:?}"))),
    }
}

fn map_wait_kind(kind: WaitKind) -> wire::WaitingOn {
    match kind {
        WaitKind::Children => wire::WaitingOn::Children,
        WaitKind::Lease => wire::WaitingOn::Lease,
        WaitKind::Input => wire::WaitingOn::Input,
        WaitKind::Time => wire::WaitingOn::Time,
        WaitKind::Authority => wire::WaitingOn::Authority,
        WaitKind::Event => wire::WaitingOn::Event,
    }
}

fn map_wait_policy(policy: WaitPolicy) -> wire::WaitingPolicy {
    match policy {
        WaitPolicy::Any => wire::WaitingPolicy::Any,
        WaitPolicy::FailFast => wire::WaitingPolicy::FailFast,
        WaitPolicy::AllSettled => wire::WaitingPolicy::AllSettled,
    }
}

fn map_retention(retention: Retention) -> wire::OperationRetention {
    match retention {
        Retention::Full => wire::OperationRetention::Full,
        Retention::LatestOnly => wire::OperationRetention::LatestOnly,
    }
}

fn map_generations(
    pinned: &sw_kernel::Generations,
) -> Result<wire::Generations, serde_json::Error> {
    let opt_digest = |d: Option<String>| -> Result<Option<wire::Digest>, serde_json::Error> {
        d.map(|s| parse_wire(&s)).transpose()
    };
    let opt_i64 = |n: Option<u64>| n.map(i64::try_from).transpose().map_err(de_err);
    Ok(wire::Generations {
        build: pinned.build.clone(),
        bundle: pinned.bundle.map(|d| d.to_string()),
        configuration: opt_i64(pinned.configuration)?,
        contract: pinned
            .contract
            .map(|c| wire::ContractVersion::try_from(i64::from(c)))
            .transpose()
            .map_err(de_err)?,
        daemon_epoch: opt_i64(pinned.daemon_epoch.map(sw_kernel::Epoch::get))?,
        model: pinned.model.clone(),
        policy: opt_digest(pinned.policy.map(|d| d.to_string()))?,
        projection: opt_digest(pinned.projection.map(|d| d.to_string()))?,
        prompt: opt_digest(pinned.prompt.map(|d| d.to_string()))?,
        protocol: pinned
            .protocol
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        recovery: opt_digest(pinned.recovery.map(|d| d.to_string()))?,
        registry: opt_i64(pinned.registry)?,
        resource: opt_i64(pinned.resource)?,
        run_registry: opt_i64(pinned.run_registry)?,
        schema_in: opt_digest(pinned.schema_in.map(|d| d.to_string()))?,
        schema_out: opt_digest(pinned.schema_out.map(|d| d.to_string()))?,
    })
}

/// Reserved JSON key holding `ResultRecorded.output` entries whose names collide with
/// `ResultRecorded`'s own envelope fields (or with this key itself), matching
/// `core/kernel/src/entry/result.rs`.
const RESERVED_OUTPUT_KEY: &str = "_output";

fn is_reserved_result_key(key: &str) -> bool {
    matches!(
        key,
        "state"
            | "summary"
            | "artifacts"
            | "error"
            | "last_entry"
            | "sealed"
            | "output_artifact"
            | "diagnostic_artifact"
            | RESERVED_OUTPUT_KEY
    )
}

pub(super) fn result_to_map(
    result: &ResultRecorded,
    include_envelope: bool,
) -> Result<Map<String, Value>, serde_json::Error> {
    let mut members = Map::new();
    if include_envelope {
        members.insert("state".into(), json!(result.state));
        members.insert("artifacts".into(), serde_json::to_value(&result.artifacts)?);
    } else if !result.artifacts.is_empty() {
        members.insert("artifacts".into(), serde_json::to_value(&result.artifacts)?);
    }
    if !result.summary.is_empty() {
        members.insert("summary".into(), Value::String(result.summary.clone()));
    }
    if let Some(error) = &result.error {
        members.insert("error".into(), serde_json::to_value(error)?);
    }
    if let Some(last_entry) = &result.last_entry {
        members.insert("last_entry".into(), serde_json::to_value(last_entry)?);
    }
    if let Some(sealed) = &result.sealed {
        members.insert("sealed".into(), serde_json::to_value(sealed)?);
    }
    if let Some(output_artifact) = &result.output_artifact {
        members.insert(
            "output_artifact".into(),
            Value::String(output_artifact.to_string()),
        );
    }
    if let Some(diagnostic_artifact) = &result.diagnostic_artifact {
        members.insert(
            "diagnostic_artifact".into(),
            Value::String(diagnostic_artifact.to_string()),
        );
    }
    let mut reserved = Map::new();
    for (key, value) in &result.output {
        if is_reserved_result_key(key) {
            reserved.insert(key.clone(), value.clone());
        } else {
            members.insert(key.clone(), value.clone());
        }
    }
    if !reserved.is_empty() {
        members.insert(RESERVED_OUTPUT_KEY.into(), Value::Object(reserved));
    }
    Ok(members)
}

pub(super) fn value_as_map(
    value: &Value,
    label: &str,
) -> Result<Map<String, Value>, serde_json::Error> {
    match value {
        Value::Object(map) => Ok(map.clone()),
        other => Err(de_err(format!(
            "{label} must be a JSON object, got {other}"
        ))),
    }
}

pub(super) fn while_failing_seconds(
    value: Option<u32>,
) -> Result<Option<NonZeroU64>, serde_json::Error> {
    value
        .map(|s| {
            NonZeroU64::new(u64::from(s))
                .ok_or_else(|| de_err("schedule while_failing_seconds must be non-zero"))
        })
        .transpose()
}

/// One Operation as the contract's `Operation`. `effect_of` names a child's effect class.
pub fn operation(
    read: &OperationRead,
    info: &DaemonInfo,
    effect_of: &dyn Fn(&CapabilityName) -> Option<EffectClass>,
) -> Result<wire::Operation, serde_json::Error> {
    let r = &read.record;
    let epoch = r.pinned.daemon_epoch.unwrap_or(info.epoch);
    let epoch_nz =
        NonZeroU64::new(epoch.get()).ok_or_else(|| de_err("authority epoch must be non-zero"))?;
    let authority = wire::Authority {
        daemon: parse_wire(&info.id.to_string())?,
        epoch: epoch_nz,
    };
    let intent = wire::IntentRef {
        key: parse_wire(r.key.as_str())?,
        principal: Some(r.principal.to_string()),
        parent: r
            .parent
            .map(|parent| parse_wire(&parent.to_string()))
            .transpose()?,
    };
    let (waiting, interaction) = if let Some(waiting) = &r.waiting {
        // An interaction's deadline and check instants carry their purpose, as Go's do.
        // A recurring read's wait names why it reads next, and that a trigger only
        // schedules an early read.
        let next_read = r.schedule.as_ref().and_then(|s| s.cause);
        let purpose = |subject: &WaitSubject| match (subject, waiting.deadline) {
            (WaitSubject::Time(at), Some(deadline)) if *at == deadline => Some("attempt expiry"),
            (WaitSubject::Time(_), Some(_)) => Some("check"),
            (WaitSubject::Time(_), None)
                if r.capability.as_str() == sw_kernel::delegation::GRANT =>
            {
                Some("delegation expiry")
            }
            (WaitSubject::Time(_), None) => next_read.map(|c| c.purpose()),
            (WaitSubject::OperationTrigger(_), _) => Some("trigger; schedules an early read"),
            // Why a handler waits on an event, such as a requirement that is not ready.
            (WaitSubject::External(_), _) => waiting.purpose.as_deref(),
            _ => None,
        };
        let subjects = waiting
            .subjects
            .iter()
            .map(|s| wire::WaitingSubjectsItem {
                subject: s.subject.to_string(),
                satisfied: s.satisfied,
                purpose: purpose(&s.subject).map(str::to_owned),
            })
            .collect();
        let on = waiting
            .subjects
            .first()
            .map(|first| map_wait_kind(first.subject.kind()));
        let interaction = waiting
            .interaction
            .as_ref()
            .map(|i| serde_json::from_value(serde_json::to_value(i)?))
            .transpose()?;
        (
            Some(wire::Waiting {
                on,
                subjects,
                policy: map_wait_policy(waiting.policy),
                until: waiting.until,
            }),
            interaction,
        )
    } else {
        (None, None)
    };
    let children = r
        .children
        .iter()
        .map(|c| {
            Ok(wire::ChildRef {
                authority: None,
                background: c.background,
                capability: parse_wire(c.capability.as_str())?,
                effect: map_effect(effect_of(&c.capability).unwrap_or(EffectClass::RepeatableRead)),
                id: c.id.map(|id| parse_wire(&id.to_string())).transpose()?,
                key: c.key.to_string(),
                state: None,
                waiting: None,
            })
        })
        .collect::<Result<Vec<_>, serde_json::Error>>()?;
    let leases = r
        .leases
        .iter()
        .map(|lease| parse_wire(&lease.to_string()))
        .collect::<Result<Vec<_>, serde_json::Error>>()?;
    let decisions = read
        .decisions
        .iter()
        .map(|decision| parse_wire(&decision.to_string()))
        .collect::<Result<Vec<_>, serde_json::Error>>()?;
    let schedule = r
        .schedule
        .as_ref()
        .map(|schedule| -> Result<wire::Schedule, serde_json::Error> {
            let interval_seconds =
                NonZeroU64::new(u64::from(schedule.recorded.interval_seconds))
                    .ok_or_else(|| de_err("schedule interval_seconds must be non-zero"))?;
            Ok(wire::Schedule {
                budget: schedule.recorded.budget.as_str().to_owned(),
                budget_state: None,
                delayed_seconds: Some(u64::from(schedule.delayed_seconds)),
                interval_seconds,
                jitter_seconds: u64::from(schedule.recorded.jitter_seconds),
                next_at: schedule.next_at,
                while_failing_seconds: while_failing_seconds(
                    schedule.recorded.while_failing_seconds,
                )?,
            })
        })
        .transpose()?;
    let retained = if r.retention == Retention::LatestOnly && r.runs > 0 {
        // The previous distinct read as its result entry holds it.
        let previous = r
            .previous
            .and_then(|seq| read.journal.iter().find(|e| e.seq == seq))
            .and_then(|e| match &e.body {
                sw_kernel::Body::Result(result) => result_to_map(result, true).ok(),
                _ => None,
            });
        Some(wire::Retained {
            runs: i64::try_from(r.runs).map_err(de_err)?,
            changes: i64::try_from(r.changes).map_err(de_err)?,
            previous,
        })
    } else {
        None
    };
    let delegation = r
        .delegation
        .as_ref()
        // The kernel writes a delegation as the contract does, a proxy's members flat beside
        // the grant's.
        .map(|d| serde_json::from_value(serde_json::to_value(d)?))
        .transpose()?;
    let result = r
        .result
        .as_ref()
        .map(|res| result_to_map(res, false))
        .transpose()?
        .unwrap_or_default();
    let restart_limit = NonZeroU64::new(u64::from(r.restart_limit.get()))
        .ok_or_else(|| de_err("restart_limit must be non-zero"))?;
    let cursor = Cursor {
        authority: info.id,
        epoch,
        seq: r.cursor,
    };
    Ok(wire::Operation {
        accepted_at: r.accepted_at,
        arguments: value_as_map(&r.arguments, "operation arguments")?,
        authority,
        cancel_requested: r.cancel_requested,
        capability: parse_wire(r.capability.as_str())?,
        children,
        compensation: r
            .compensation
            .map(|compensation| parse_wire(&compensation.to_string()))
            .transpose()?,
        contract_version: contract_version()?,
        cursor: parse_wire(&cursor.to_string())?,
        decisions,
        delegation,
        effect: map_effect(r.effect),
        id: parse_wire(&r.id.to_string())?,
        intent,
        interaction,
        leases,
        owner: r
            .owner
            .map(|owner| parse_wire(&owner.to_string()))
            .transpose()?,
        pinned: Some(map_generations(&r.pinned)?),
        progress: None,
        restart_limit,
        restarts: u64::from(r.restarts.get()),
        result,
        retained,
        retention: Some(map_retention(r.retention)),
        schedule,
        state: map_state(&r.state)?,
        waiting,
    })
}
