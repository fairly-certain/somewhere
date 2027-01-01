//! Post-step operation activity dispatch to registered [`ActivitySink`] observers.
//!
//! Runs on the driver thread right after each kernel step commits, notifying sinks whenever an
//! Operation's effect begins or settles so families (such as `families/machines`) can track
//! `last_activity_at` without cross-family crate edges (boundary.toml Rule 5).

use std::sync::Arc;

use serde_json::Value;
use sw_compose::{ActivityPhase, ActivitySink, OperationActivity};
use sw_kernel::{Body, Cursor, Entry, Kernel, TerminalKind};

/// Emits [`OperationActivity`] events to `sinks` for any `EffectBegun` or `Settled` entries
/// published by the step that just committed.
pub(crate) fn emit(
    kernel: &Kernel,
    sinks: &[Arc<dyn ActivitySink>],
    published: &[(Cursor, Entry)],
) {
    if sinks.is_empty() {
        return;
    }
    for (_, entry) in published {
        let phase = match &entry.body {
            Body::EffectBegun(_) => ActivityPhase::Begun,
            Body::Settled(_) => {
                let terminal = kernel
                    .operation(entry.operation)
                    .and_then(|op| op.result.as_ref())
                    .map_or(TerminalKind::Succeeded, |r| r.state);
                ActivityPhase::Settled(terminal)
            }
            Body::Accepted(_)
            | Body::Intent(_)
            | Body::Admitted(_)
            | Body::Receipt(_)
            | Body::Result(_)
            | Body::Published(_)
            | Body::Note(_)
            | Body::Resnapshot(_) => continue,
        };
        let Some(record) = kernel.operation(entry.operation) else {
            continue;
        };
        let event = OperationActivity {
            operation: entry.operation,
            capability: record.capability.clone(),
            target_machine: target_machine_from(&record.arguments),
            phase,
            at: entry.at,
        };
        for sink in sinks {
            sink.on_operation_activity(&event);
        }
    }
}

/// Extracts the target machine identifier from an Operation's arguments, if any.
pub(crate) fn target_machine_from(arguments: &Value) -> Option<String> {
    let obj = arguments.as_object()?;
    let instance = obj
        .get("instance")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    for key in ["machine", "target"] {
        if let Some(val) = obj
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if let Some(id) = instance {
                let name = val.split_once('/').map_or(val, |(_, bare)| bare);
                return Some(format!("{id}/{name}"));
            }
            return Some(val.to_owned());
        }
    }
    if let Some(name) = obj
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        if let Some(provider) = instance.or_else(|| {
            obj.get("provider")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        }) {
            return Some(format!("{provider}/{name}"));
        }
        return Some(name.to_owned());
    }
    if let Some(ws) = arguments
        .pointer("/workspace/machine")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return Some(ws.to_owned());
    }
    obj.get("workspace")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn extracts_target_machine_from_common_argument_shapes() {
        assert_eq!(
            target_machine_from(&json!({"machine": "boat/dev-1"})),
            Some("boat/dev-1".into())
        );
        assert_eq!(
            target_machine_from(&json!({"target": "exe/box-2"})),
            Some("exe/box-2".into())
        );
        assert_eq!(
            target_machine_from(&json!({"provider": "boat", "name": "dev-3"})),
            Some("boat/dev-3".into())
        );
        assert_eq!(
            target_machine_from(&json!({"name": "dev-4"})),
            Some("dev-4".into())
        );
        assert_eq!(
            target_machine_from(&json!({"workspace": {"machine": "firecracker/ws-1"}})),
            Some("firecracker/ws-1".into())
        );
        for machine in ["dev-1", "boat/dev-1", "boat-android-emu/dev-1"] {
            assert_eq!(
                target_machine_from(&json!({"machine":machine, "instance":"boat-android-emu"}))
                    .as_deref(),
                Some("boat-android-emu/dev-1")
            );
        }
        assert_eq!(target_machine_from(&json!({})), None);
    }
}
