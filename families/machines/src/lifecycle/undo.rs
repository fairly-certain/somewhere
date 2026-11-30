//! What a create left, and a lifecycle's undo and cleanup (commit 10): a create's
//! compensation deletes the machine it made, a refresh's reverts to the checkpoint it took,
//! and a cancelled create stops the machine its machine stage booted. Moved from
//! `lifecycle.rs` unchanged.

use serde_json::{Map, Value, json};
use sw_kernel_types::{
    CLEANUP_KEY, Cancelled, CapabilityName, ChildOutcome, ChildSpec, Cleanup, Reverse,
    TerminalKind, Undone,
};

use super::{ParentArguments, stage_row};
use crate::provisioning::Step;
use crate::stages::Stage;

/// What a create left behind, from how it and its stages ended: the one decision its undo
/// and its cancelled cleanup both read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Left {
    /// A dry run, or a create whose machine stage recorded no machine.
    Nothing,
    /// The finished machine of a create that succeeded.
    Finished,
    /// A machine the create's machine stage booted before the create ended unfinished.
    /// `stopped` says its cleanup stopped it.
    Incomplete { stopped: bool },
}

impl Left {
    pub(crate) fn of(dry_run: bool, succeeded: bool, children: &[ChildOutcome]) -> Left {
        let made = children.iter().any(|c| {
            c.key.as_str() == Stage::Machine.as_str()
                && c.output
                    .get("stage")
                    .and_then(|s| s.get("ran"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
        });
        if dry_run {
            Left::Nothing
        } else if succeeded {
            Left::Finished
        } else if made {
            Left::Incomplete {
                stopped: children
                    .iter()
                    .any(|c| c.key.as_str() == CLEANUP_KEY && c.state == TerminalKind::Succeeded),
            }
        } else {
            Left::Nothing
        }
    }
}

/// `machine.create.v1`'s compensation: the delete of the machine it made, the one its
/// arguments name, so a create cancelled or failed after its machine stage booted the
/// machine is undone too. An incomplete machine its cleanup stopped holds only what the
/// create put there and the destruction analysis cannot read a stopped guest, so its
/// delete is forced; one that may still run is not.
pub(super) fn reverse_create(undone: &Undone<'_>) -> Result<Reverse, String> {
    let parent: ParentArguments =
        serde_json::from_value(undone.arguments.clone()).map_err(|e| e.to_string())?;
    let succeeded = undone.state == TerminalKind::Succeeded;
    let force = match Left::of(parent.dry_run, succeeded, undone.children) {
        Left::Nothing if parent.dry_run => {
            return Ok(Reverse::NoEffect(format!(
                "the create of {} was a dry run",
                parent.machine
            )));
        }
        Left::Nothing => {
            return Ok(Reverse::NoEffect(format!(
                "the create of {} ended {} before its machine stage recorded a machine",
                parent.machine,
                undone.state.as_str()
            )));
        }
        Left::Finished => false,
        Left::Incomplete { stopped } => stopped,
    };
    let mut arguments = Map::new();
    arguments.insert("machine".into(), json!(parent.machine));
    if let Some(instance) = &parent.instance {
        arguments.insert("instance".into(), json!(instance));
    }
    if force {
        arguments.insert("force".into(), json!(true));
    }
    arguments.insert("compensates".into(), json!(undone.operation.to_string()));
    Ok(Reverse::With(Value::Object(arguments)))
}

/// `machine.refresh.v1`'s compensation: a revert to the checkpoint a `refresh_db` refresh
/// took before any stage changed the machine's disk. A refresh that took none has nothing to
/// put back. The capture is of the disk only, so the database recovers as after a crash.
pub(super) fn reverse_refresh(undone: &Undone<'_>) -> Result<Reverse, String> {
    let parent: ParentArguments =
        serde_json::from_value(undone.arguments.clone()).map_err(|e| e.to_string())?;
    let Some(checkpoint) = undone
        .children
        .iter()
        .find(|c| c.key.as_str() == Step::CHECKPOINT_KEY && c.state == TerminalKind::Succeeded)
    else {
        return Ok(Reverse::NoEffect(format!(
            "the refresh of {} took no checkpoint, so there is nothing to revert to",
            parent.machine
        )));
    };
    let mut arguments = Map::new();
    arguments.insert("machine".into(), json!(parent.machine));
    if let Some(instance) = &parent.instance {
        arguments.insert("instance".into(), json!(instance));
    }
    arguments.insert("checkpoint".into(), json!(checkpoint.operation.to_string()));
    arguments.insert("compensates".into(), json!(undone.operation.to_string()));
    Ok(Reverse::With(Value::Object(arguments)))
}

/// A cancelled create's cleanup (core-and-federation.md, "Placement and composition"): when
/// its machine stage booted the machine, a `machine.stop.v1` child stops it, and once that
/// has settled the create's cancelled result names the machine, the stage the cancel
/// reached and the state the stop left, says the machine is incomplete and offers the undo
/// that deletes it. It never deletes the machine itself: the person may want what is in it.
pub(super) fn cleanup_create(cancelled: &Cancelled<'_>) -> Cleanup {
    let Ok(parent) = serde_json::from_value::<ParentArguments>(cancelled.arguments.clone()) else {
        return Cleanup::Nothing;
    };
    if Left::of(parent.dry_run, false, cancelled.children) == Left::Nothing {
        return Cleanup::Nothing;
    }
    let Some(stop) = cancelled
        .children
        .iter()
        .find(|c| c.key.as_str() == CLEANUP_KEY)
    else {
        let mut arguments = Map::new();
        arguments.insert("machine".into(), json!(parent.machine));
        if let Some(instance) = &parent.instance {
            arguments.insert("instance".into(), json!(instance));
        }
        return match CapabilityName::new(crate::STOP) {
            Ok(capability) => Cleanup::Child(ChildSpec {
                key: None,
                capability,
                arguments: Value::Object(arguments),
                background: false,
                after: Vec::new(),
                authority: None,
            }),
            Err(_) => Cleanup::Nothing,
        };
    };
    let stages: Vec<&ChildOutcome> = cancelled
        .children
        .iter()
        .filter(|c| c.key.as_str() != CLEANUP_KEY)
        .collect();
    let reached = stages
        .iter()
        .find(|c| c.state != TerminalKind::Succeeded)
        .map(|c| c.key.to_string());
    let bare = parent
        .machine
        .rsplit('/')
        .next()
        .unwrap_or(&parent.machine)
        .to_owned();
    let stopped = stop.state == TerminalKind::Succeeded;
    let mut summary = match &reached {
        Some(stage) => format!("Cancelled in the {stage} stage"),
        None => "Cancelled".to_owned(),
    };
    if stopped {
        summary.push_str(&format!(
            ". {bare} is stopped and incomplete; undo deletes it."
        ));
    } else {
        summary.push_str(&format!(
            ". {bare} is incomplete and may still be running: its stop ({}) ended {}. Stop it with sw machine stop, or undo to delete it.",
            stop.operation,
            stop.state.as_str()
        ));
    }
    let branch = parent
        .options
        .get("branch")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let cleanup = json!({
        "machine": parent.machine,
        "operation": stop.operation.to_string(),
        "state": if stopped { "stopped" } else { stop.state.as_str() },
        "incomplete": true,
        "actions": [{
            "kind": "operation",
            "title": format!("Undo: delete {bare}"),
            "capability": sw_names::KERNEL_OPERATION_UNDO_V1,
            "operation": cancelled.operation.to_string(),
        }],
    });
    let mut output = Map::new();
    output.insert(
        "machine".into(),
        json!({
            "result": {"machine": parent.machine, "branch": branch, "action": "cancelled"},
            "stages": stages.iter().map(|c| stage_row(c)).collect::<Vec<_>>(),
            "cleanup": cleanup,
        }),
    );
    Cleanup::Done { output, summary }
}
