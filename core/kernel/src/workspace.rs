//! Workspaces (core-and-federation.md, "Concurrent workspace access"; scenario S4): a
//! resource whose Generation the kernel keeps itself, the number of writer steps committed
//! to it, folded from the log's `step` entries so a rebuild reads the same number.
//!
//! A writer holds the workspace's `exclusive_write` Lease. Its effect answers
//! [`crate::effect::EffectOutcome::Stepped`] with the step it made: the paths it touched and
//! the shadow snapshot of them. The kernel commits the step in the transaction that records
//! the receipt and the result, so a step is in the log exactly when its result is: it
//! retains the snapshot as an artifact, appends the `step` entry naming the Generation the
//! workspace moved to, and binds the writer's own Lease to that Generation. Every
//! compatible reader bound to the earlier Generation is then invalidated, which its result
//! reports (crate::lease::Binding). A handler never reaches the kernel, so the steps
//! already committed to the workspaces an Operation holds are handed to its effect
//! ([`CommittedStep`]), with each snapshot's document when the capability reads them.

use std::collections::BTreeMap;

use serde_json::Value;

pub use sw_kernel_types::workspace::{
    CommittedStep, HINTS, MAX_HANDED, MAX_TOUCHED, SW_WORKSPACE_GENERATION,
    SW_WORKSPACE_NOT_WRITER, SnapshotRef, StepRecord, WorkspaceStep,
};

use crate::entry::{Admitted, Body, Entry};
use crate::error::{Code, Refusal};
use crate::id::OperationId;
use crate::lease::{LeaseTable, Mode, ResourceKind};

/// Each workspace's committed steps, folded from the log.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Workspaces {
    steps: BTreeMap<String, Vec<StepRecord>>,
}

impl Workspaces {
    /// Folds one entry.
    pub(crate) fn apply(&mut self, entry: &Entry) {
        if let Body::Admitted(Admitted::Step {
            key,
            workspace,
            generation,
            touched,
            touched_count,
            snapshot,
        }) = &entry.body
        {
            self.steps
                .entry(workspace.clone())
                .or_default()
                .push(StepRecord {
                    operation: entry.operation,
                    key: key.clone(),
                    generation: *generation,
                    touched: touched.clone(),
                    touched_count: *touched_count,
                    snapshot: snapshot.clone(),
                });
        }
    }

    /// The workspace's Generation: how many writer steps were committed to it.
    pub(crate) fn generation(&self, workspace: &str) -> u64 {
        self.steps
            .get(workspace)
            .and_then(|s| s.iter().map(|s| s.generation).max())
            .unwrap_or(0)
    }

    /// Every step committed to the workspace, in log order.
    pub(crate) fn steps(&self, workspace: &str) -> &[StepRecord] {
        self.steps.get(workspace).map_or(&[], Vec::as_slice)
    }

    /// Every snapshot artifact referenced by committed steps across all workspaces.
    pub(crate) fn snapshot_refs(&self) -> std::collections::BTreeSet<crate::id::EvidenceId> {
        self.steps
            .values()
            .flatten()
            .filter_map(|step| step.snapshot.as_ref().map(|s| s.reference))
            .collect()
    }
}

/// Where a writer's step stands against the kernel's state when its effect answers: the
/// one place the commit is decided. `Commits` names the writer's Lease and the Generation
/// the workspace moves to; the other two are refusals the Operation fails with.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum StepAt {
    Commits {
        lease: crate::id::LeaseId,
        generation: u64,
    },
    NotWriter,
    OtherGeneration {
        expected: u64,
        named: u64,
    },
}

impl StepAt {
    /// Decides the step `operation`'s effect made, accepting either an owned workspace
    /// `ExclusiveWrite` Lease or a borrowed unfenced ancestor workspace `ExclusiveWrite` Lease.
    pub(crate) fn of(
        leases: &LeaseTable,
        workspaces: &Workspaces,
        operation: OperationId,
        borrowed: &[crate::id::LeaseId],
        step: &WorkspaceStep,
    ) -> StepAt {
        let writer = leases
            .all()
            .find(|l| {
                l.holder == operation
                    && l.mode == Mode::ExclusiveWrite
                    && l.resource.kind == ResourceKind::Workspace
                    && l.resource.id == step.workspace
                    && !l.fenced
            })
            .or_else(|| {
                borrowed.iter().find_map(|id| {
                    leases.find(*id).filter(|l| {
                        l.mode == Mode::ExclusiveWrite
                            && l.resource.kind == ResourceKind::Workspace
                            && l.resource.id == step.workspace
                            && !l.fenced
                    })
                })
            });
        let Some(writer) = writer else {
            return StepAt::NotWriter;
        };
        let expected = workspaces.generation(&step.workspace) + 1;
        if step.generation != expected {
            return StepAt::OtherGeneration {
                expected,
                named: step.generation,
            };
        }
        StepAt::Commits {
            lease: writer.id,
            generation: expected,
        }
    }
}

/// Commits a writer's step in the transaction that records its result: the snapshot
/// retained as an artifact, the `step` entry naming the Generation the workspace moves to,
/// and the writer's Lease bound to it. Answers the snapshot's reference, which the result
/// lists, or the refusal the Operation fails with.
pub(crate) fn commit(
    core: &mut crate::kernel::Core,
    tx: &mut sw_store::Txn<'_, sw_store::Full>,
    operation: OperationId,
    step: WorkspaceStep,
    now: jiff::Timestamp,
) -> Result<Result<crate::entry::ArtifactRef, Refusal>, crate::kernel::Abort> {
    let workspace = step.workspace.clone();
    let borrowed = core
        .records
        .get(&operation)
        .map_or(&[][..], |r| r.borrowed_leases.as_slice());
    let (lease, generation) = match StepAt::of(
        &core.leases,
        &core.workspaces,
        operation,
        borrowed,
        &step,
    ) {
        StepAt::Commits { lease, generation } => (lease, generation),
        StepAt::NotWriter => {
            return Ok(Err(Refusal::new(
                Code::LeaseHeld,
                SW_WORKSPACE_NOT_WRITER,
                format!("{operation} holds no writer Lease on workspace {workspace}"),
            )));
        }
        StepAt::OtherGeneration { expected, named } => {
            return Ok(Err(Refusal::new(
                Code::StaleGeneration,
                SW_WORKSPACE_GENERATION,
                format!(
                    "the step names Generation {named} of {workspace}, which its commit moves to {expected}"
                ),
            )));
        }
    };
    let id = core.new_id(now);
    let retained = core.writer.retain(tx, id, operation, now, &step.snapshot)?;
    let (touched, touched_count) = listed(&step.touched);
    let entry = crate::entry::NewEntry::new(
        operation,
        now,
        Body::Admitted(Admitted::Step {
            key: step.key,
            workspace,
            generation,
            touched,
            touched_count,
            snapshot: Some(SnapshotRef {
                reference: retained.reference,
                operation,
                content: retained.content,
            }),
        }),
    )?;
    core.append(tx, vec![entry])?;
    core.leases.advance(tx, lease, generation)?;
    Ok(Ok(retained))
}

/// The steps committed to each workspace `leases` hold, in log order, each with its
/// snapshot's document when `snapshots` is set and the effect's share of [`MAX_HANDED`]
/// lasts. A snapshot past the share is handed without its document, which a revert reads
/// as a broken chain.
pub(crate) fn handed(
    core: &crate::kernel::Core,
    tx: &mut sw_store::Txn<'_, sw_store::Full>,
    leases: &[crate::lease::LeaseBinding],
    snapshots: bool,
) -> Result<Vec<CommittedStep>, sw_store::StoreError> {
    let mut workspaces: Vec<&str> = leases
        .iter()
        .filter(|l| l.resource.kind == ResourceKind::Workspace)
        .map(|l| l.resource.id.as_str())
        .collect();
    workspaces.sort_unstable();
    workspaces.dedup();
    let mut out = Vec::new();
    let mut budget = MAX_HANDED;
    for workspace in workspaces {
        for step in core.workspaces.steps(workspace) {
            let snapshot = match (&step.snapshot, snapshots) {
                (Some(reference), true) => {
                    let body: Option<Vec<u8>> = tx
                        .query_row(
                            "SELECT body FROM artifacts WHERE ref = ?1",
                            [reference.reference.to_string()],
                            |row| row.get(0),
                        )
                        .ok();
                    body.filter(|b| b.len() <= budget).and_then(|b| {
                        budget -= b.len();
                        serde_json::from_slice(&b).ok()
                    })
                }
                _ => None,
            };
            out.push(CommittedStep {
                workspace: workspace.to_owned(),
                step: step.clone(),
                snapshot,
            });
        }
    }
    Ok(out)
}

/// The View machine names resolve through.
pub const MACHINES_VIEW: &str = "machines";

/// Machine names resolved through the kernel's folded `machines` View, as forge-core's
/// target resolution reads it: a row is named by its current `machine`
/// (`<kind>/<name>`) or its key, a name qualified by the row's instance names it too, and a
/// bare name one row alone ends with names that row. Any other name is kept as written.
pub(crate) struct ViewMachines<'a>(pub(crate) Option<&'a crate::fold::KeyedLatest<String, Value>>);

impl crate::registry::MachineNames for ViewMachines<'_> {
    fn machine(&self, name: &str) -> String {
        let Some(view) = self.0 else {
            return name.to_owned();
        };
        let text =
            |row: &Value, member: &str| row.get(member).and_then(Value::as_str).map(str::to_owned);
        let mut bare = Vec::new();
        for (key, latest) in view.values() {
            let row = &latest.current;
            let machine = text(row, "machine").unwrap_or_else(|| key.clone());
            if machine == name || key == name {
                return machine;
            }
            let unqualified = machine.rsplit('/').next().unwrap_or(&machine).to_owned();
            let instance = text(row, "provider_instance").or_else(|| text(row, "instance"));
            if let (Some(instance), Some((qualifier, rest))) = (instance, name.split_once('/'))
                && qualifier == instance
                && rest == unqualified
            {
                return machine;
            }
            if !name.contains('/') && unqualified == name && !bare.contains(&machine) {
                bare.push(machine);
            }
        }
        match bare.as_slice() {
            [one] => one.clone(),
            _ => name.to_owned(),
        }
    }
}

/// The paths a step entry lists and how many it touched.
pub(crate) fn listed(touched: &[String]) -> (Vec<String>, u32) {
    let mut sorted = touched.to_vec();
    sorted.sort();
    sorted.dedup();
    let count = u32::try_from(sorted.len()).unwrap_or(u32::MAX);
    sorted.truncate(MAX_TOUCHED);
    (sorted, count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fold::{FoldSpec, KeyedLatest};
    use crate::registry::{LeaseDecl, MachineNames};
    use serde_json::json;

    fn machines(rows: Vec<Value>) -> KeyedLatest<String, Value> {
        let spec = FoldSpec {
            view: MACHINES_VIEW.into(),
            key: "/resource".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        };
        let at: jiff::Timestamp = "2026-11-08T09:00:00Z".parse().unwrap();
        let mut fold = KeyedLatest::new(spec.spec());
        fold.apply(spec.read("local", at, at, &rows).unwrap());
        fold
    }

    #[test]
    fn a_bare_a_qualified_and_an_instance_name_are_one_machine_lease() {
        let fold = machines(vec![
            json!({"resource": "res_fc_int-7961", "machine": "firecracker/int-7961", "provider_instance": "local"}),
            json!({"resource": "res_fc_int-7536", "machine": "firecracker/int-7536", "provider_instance": "local"}),
            json!({"resource": "res_ap_int-7536", "machine": "apple/int-7536", "provider_instance": "apple"}),
        ]);
        let names = ViewMachines(Some(&fold));
        for written in [
            "int-7961",
            "firecracker/int-7961",
            "local/int-7961",
            "res_fc_int-7961",
        ] {
            assert_eq!(names.machine(written), "firecracker/int-7961", "{written}");
        }
        assert_eq!(
            names.machine("int-7536"),
            "int-7536",
            "a bare name two machines share is kept as written"
        );
        assert_eq!(names.machine("apple/int-7536"), "apple/int-7536");
        assert_eq!(
            names.machine("int-0000"),
            "int-0000",
            "an unknown name is kept"
        );
        assert_eq!(ViewMachines(None).machine("int-7961"), "int-7961");

        let lease = LeaseDecl::machine(
            crate::lease::Mode::ExclusiveWrite,
            "/machine",
            jiff::SignedDuration::from_mins(10),
        );
        let of = |m: &str| lease.resource_in(&json!({"machine": m}), &names);
        assert_eq!(of("int-7961"), of("firecracker/int-7961"));
        assert_eq!(
            lease.resource_in(&json!({}), &names),
            None,
            "no member, no Lease"
        );
    }

    #[test]
    fn a_step_lists_at_most_its_limit_and_counts_every_path() {
        let touched: Vec<String> = (0..40).rev().map(|i| format!("src/{i:02}.java")).collect();
        let (listed, count) = listed(&touched);
        assert_eq!(count, 40);
        assert_eq!(listed.len(), MAX_TOUCHED);
        assert_eq!(listed[0], "src/00.java", "sorted");
    }
}
