//! Machine activity tracking helpers wired through [`sw_core::ActivitySink`].
//!
//! Keeps activity classification and thread-safe `last_activity_at` recording in a small
//! sibling module outside `serve.rs` (Rule 12) with zero cross-family imports (Rule 5).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use sw_core::{ActivitySink, Composer, OperationActivity};
use sw_family_machines::idle::ActivitySource;

/// Machine lifecycle/exec/transfer capabilities whose activity keeps a machine active.
const MACHINE_ACTIVITY_CAPABILITIES: &[&str] = &[
    sw_names::MACHINE_CREATE_V1,
    sw_names::MACHINE_START_V1,
    sw_names::MACHINE_STOP_V1,
    sw_names::MACHINE_DELETE_V1,
    sw_names::MACHINE_EXEC_V1,
    sw_names::MACHINE_FORWARD_V1,
];

/// Whether `capability` counts as machine/workspace user activity for `last_activity_at`.
pub fn is_machine_activity_capability(capability: &str) -> bool {
    MACHINE_ACTIVITY_CAPABILITIES.contains(&capability)
        || capability
            .strip_prefix("machine.")
            .and_then(|rest| rest.strip_suffix(".v1"))
            == Some("cp")
        || (capability.starts_with("workspace.") && capability.ends_with(".v1"))
}

/// Thread-safe in-memory tracker of each machine's newest observed operation activity instant.
#[derive(Debug, Default)]
pub struct MachineActivityTracker {
    last_by_machine: Mutex<BTreeMap<String, Timestamp>>,
}

impl MachineActivityTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the newest recorded activity instant for `machine`, if any.
    pub fn last_activity_at(&self, machine: &str) -> Option<Timestamp> {
        self.last_by_machine
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(machine)
            .copied()
    }

    /// Returns the newest recorded activity instant for `machine` on `instance`, checking the
    /// qualified name as given, `<instance>/<bare>`, and the bare machine name.
    pub fn last_activity_for(&self, instance: &str, machine: &str) -> Option<Timestamp> {
        let bare = machine.split_once('/').map_or(machine, |(_, name)| name);
        let instance_qualified = format!("{instance}/{bare}");
        let map = self
            .last_by_machine
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        [
            map.get(machine).copied(),
            map.get(&instance_qualified).copied(),
            map.get(bare).copied(),
        ]
        .into_iter()
        .flatten()
        .max()
    }

    /// Returns a snapshot of every tracked machine's newest activity instant.
    pub fn snapshot(&self) -> BTreeMap<String, Timestamp> {
        self.last_by_machine
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// Registers a [`MachineActivityTracker`] on `composer` as an [`ActivitySink`] and returns it so
/// it can also be handed to `sw_family_machines` as an [`ActivitySource`].
pub fn attach(composer: &mut Composer) -> Arc<MachineActivityTracker> {
    let tracker = Arc::new(MachineActivityTracker::new());
    composer.activity_sink(tracker.clone());
    tracker
}

impl ActivitySource for MachineActivityTracker {
    fn last_activity_at(&self, instance: &str, machine: &str) -> Option<Timestamp> {
        self.last_activity_for(instance, machine)
    }
}

impl ActivitySink for MachineActivityTracker {
    fn on_operation_activity(&self, event: &OperationActivity) {
        if !is_machine_activity_capability(event.capability.as_str()) {
            return;
        }
        let Some(machine) = event.target_machine.as_deref() else {
            return;
        };
        let mut map = self
            .last_by_machine
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = map.entry(machine.to_owned()).or_insert(event.at);
        if event.at > *entry {
            *entry = event.at;
        }
    }
}

#[cfg(test)]
mod tests {
    use sw_core::ActivityPhase;
    use sw_kernel::{CapabilityName, OperationId, TerminalKind};

    use super::*;

    #[test]
    fn tracker_records_machine_and_workspace_capabilities_and_ignores_others() {
        let tracker = MachineActivityTracker::new();
        let t1: Timestamp = "2026-11-26T10:00:00Z".parse().unwrap();
        let t2: Timestamp = "2026-11-26T10:05:00Z".parse().unwrap();
        let op = OperationId::from_parts(t1, 1);

        tracker.on_operation_activity(&OperationActivity {
            operation: op,
            capability: CapabilityName::new("inventory.observe.v1").unwrap(),
            target_machine: Some("boat/m1".into()),
            phase: ActivityPhase::Settled(TerminalKind::Succeeded),
            at: t1,
        });
        assert_eq!(tracker.last_activity_at("boat/m1"), None);

        tracker.on_operation_activity(&OperationActivity {
            operation: op,
            capability: CapabilityName::new("machine.exec.v1").unwrap(),
            target_machine: Some("boat/m1".into()),
            phase: ActivityPhase::Begun,
            at: t1,
        });
        assert_eq!(tracker.last_activity_at("boat/m1"), Some(t1));

        tracker.on_operation_activity(&OperationActivity {
            operation: op,
            capability: CapabilityName::new("workspace.edit.v1").unwrap(),
            target_machine: Some("boat/m1".into()),
            phase: ActivityPhase::Settled(TerminalKind::Succeeded),
            at: t2,
        });
        assert_eq!(tracker.last_activity_at("boat/m1"), Some(t2));
        assert_eq!(
            ActivitySource::last_activity_at(&tracker, "boat", "boat/m1"),
            Some(t2)
        );
        assert_eq!(
            ActivitySource::last_activity_at(&tracker, "boat", "fake/m1"),
            Some(t2)
        );
    }

    #[test]
    fn last_activity_for_matches_instance_qualified_and_bare_keys() {
        let tracker = MachineActivityTracker::new();
        let t1: Timestamp = "2026-11-26T10:00:00Z".parse().unwrap();
        let t2: Timestamp = "2026-11-26T10:10:00Z".parse().unwrap();
        let op = OperationId::from_parts(t1, 2);

        tracker.on_operation_activity(&OperationActivity {
            operation: op,
            capability: CapabilityName::new("machine.cp.v1").unwrap(),
            target_machine: Some("dev-2".into()),
            phase: ActivityPhase::Begun,
            at: t1,
        });
        assert_eq!(tracker.last_activity_for("boat-eu", "boat/dev-2"), Some(t1));

        tracker.on_operation_activity(&OperationActivity {
            operation: op,
            capability: CapabilityName::new("machine.forward.v1").unwrap(),
            target_machine: Some("boat-eu/dev-2".into()),
            phase: ActivityPhase::Begun,
            at: t2,
        });
        assert_eq!(tracker.last_activity_for("boat-eu", "boat/dev-2"), Some(t2));
    }
}
