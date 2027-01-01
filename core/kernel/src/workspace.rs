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
    names: std::sync::Arc<crate::lease::WorkspaceNames>,
}

impl Workspaces {
    /// Rejoin only a single unbroken chain. Diverging histories from a
    /// rollback must never be handed to the other writer as one workspace.
    pub(crate) fn bind(
        &mut self,
        store: &mut sw_store::Store,
        leases: &mut LeaseTable,
    ) -> Result<(), sw_store::StoreError> {
        let mut names = leases.workspace_names(store, self.steps.keys())?;
        let mut divergent = Vec::new();
        for (old, new) in &names.renamed {
            let Some(mut history) = self.steps.remove(old) else {
                continue;
            };
            if let Some(current) = self.steps.get_mut(new) {
                if history
                    .last()
                    .zip(current.first())
                    .is_some_and(|(last, first)| {
                        last.generation.checked_add(1) != Some(first.generation)
                    })
                {
                    names.blocked.extend([old.clone(), new.clone()]);
                    divergent.push(old.clone());
                    self.steps.insert(old.clone(), history);
                    continue;
                }
                history.append(current);
            }
            self.steps.insert(new.clone(), history);
        }
        for old in divergent {
            names.renamed.remove(&old);
        }
        self.names = std::sync::Arc::new(names);
        leases.workspace_names = self.names.clone();
        Ok(())
    }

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
                .entry(self.names.canonical(workspace).to_owned())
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
            .get(self.names.canonical(workspace))
            .and_then(|s| s.iter().map(|s| s.generation).max())
            .unwrap_or(0)
    }

    /// Every step committed to the workspace, in log order.
    pub(crate) fn steps(&self, workspace: &str) -> &[StepRecord] {
        self.steps
            .get(self.names.canonical(workspace))
            .map_or(&[], Vec::as_slice)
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
    core.leases.record_workspace(tx, lease, &workspace)?;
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

/// A bare name, kind alias or resource ID denotes a machine only when it has one
/// owner. Snapshots written before instance-qualified rows still name the kind in
/// `machine`, so prefer the explicit provider_instance even when the spelling matches.
pub(crate) struct ViewMachines<'a>(
    pub(crate) Option<&'a crate::fold::KeyedLatest<String, Value>>,
    pub(crate) &'a BTreeMap<String, String>,
);

impl crate::registry::MachineNames for ViewMachines<'_> {
    fn machine(&self, name: &str) -> String {
        self.unique_machine(name)
            .unwrap_or_else(|_| name.to_owned())
    }

    fn unique_machine(&self, name: &str) -> Result<String, String> {
        let Some(view) = self.0 else {
            return Ok(name.to_owned());
        };
        let (qualifier, requested) = name
            .split_once('/')
            .map_or((None, name), |(q, n)| (Some(q), n));
        if qualifier.is_some_and(|q| self.1.contains_key(q)) {
            return Ok(name.to_owned());
        }
        let mut found = None;
        let mut candidates = Vec::new();
        for (key, latest) in view.values() {
            let row = &latest.current;
            let machine = row.get("machine").and_then(Value::as_str).unwrap_or(key);
            let (prefix, bare) = machine
                .split_once('/')
                .map_or((None, machine), |(p, n)| (Some(p), n));
            let instance = row
                .get("provider_instance")
                .or_else(|| row.get("instance"))
                .and_then(Value::as_str)
                .or(prefix);
            // Restored snapshots can contain an instance omitted by this configuration.
            if !self.1.is_empty() && instance.is_some_and(|id| !self.1.contains_key(id)) {
                continue;
            }
            if qualifier.is_some() && qualifier == instance {
                return Ok(name.to_owned());
            }
            let public_key = row
                .pointer("/resource/id")
                .and_then(Value::as_str)
                .unwrap_or(key);
            if name != public_key {
                if requested != bare {
                    continue;
                }
                let kind = instance
                    .and_then(|id| self.1.get(id).map(String::as_str))
                    .or_else(|| {
                        row.get("fleet")
                            .and_then(|fleet| fleet.get("provider"))
                            .or_else(|| row.get("provider"))
                            .and_then(Value::as_str)
                    })
                    .or(prefix);
                if qualifier.is_some() && qualifier != kind {
                    continue;
                }
            }
            let candidate = (instance, bare);
            if let Some(other) = found
                && other != candidate
            {
                if candidates.is_empty() {
                    candidates.push(other);
                }
                candidates.push(candidate);
            }
            found = Some(candidate);
        }
        let spelling = |(instance, bare): (Option<&str>, &str)| match instance {
            Some(id) => format!("{id}/{bare}"),
            None => bare.to_owned(),
        };
        if !candidates.is_empty() {
            let mut owners: Vec<_> = candidates.into_iter().map(spelling).collect();
            owners.sort_unstable();
            owners.dedup();
            return Err(format!(
                "choose an instance for {name}: {}",
                owners.join(", ")
            ));
        }
        Ok(found.map_or_else(|| name.to_owned(), spelling))
    }
}

#[cfg(test)]
mod owner_tests;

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

    static EMPTY: BTreeMap<String, String> = BTreeMap::new();

    pub(super) fn machines(rows: Vec<Value>) -> KeyedLatest<String, Value> {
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
            json!({"resource": "res_fc_int-7961", "machine": "local/int-7961", "provider_instance": "local", "fleet": {"provider": "firecracker"}}),
            json!({"resource": "res_fc_int-7536", "machine": "local/int-7536", "provider_instance": "local", "fleet": {"provider": "firecracker"}}),
            json!({"resource": "res_ap_int-7536", "machine": "apple/int-7536", "provider_instance": "apple", "fleet": {"provider": "apple"}}),
        ]);
        let names = ViewMachines(Some(&fold), &EMPTY);
        for written in [
            "int-7961",
            "firecracker/int-7961",
            "local/int-7961",
            "res_fc_int-7961",
        ] {
            assert_eq!(names.machine(written), "local/int-7961", "{written}");
        }
        assert_eq!(
            names.machine("int-7536"),
            "int-7536",
            "a bare name two machines share is kept as written"
        );
        assert_eq!(names.machine("apple/int-7536"), "apple/int-7536");
        assert_eq!(
            names.machine("firecracker/int-7536"),
            "local/int-7536",
            "a kind qualifier names the one row of that kind"
        );
        assert_eq!(
            names.machine("int-0000"),
            "int-0000",
            "an unknown name is kept"
        );
        assert_eq!(ViewMachines(None, &EMPTY).machine("int-7961"), "int-7961");

        let lease = LeaseDecl::machine(
            crate::lease::Mode::ExclusiveWrite,
            "/machine",
            jiff::SignedDuration::from_mins(10),
        );
        let of = |m: &str| lease.resource_in(&json!({"machine": m}), &names);
        assert_eq!(of("int-7961"), of("local/int-7961"));
        assert_eq!(
            of("int-7961"),
            of("firecracker/int-7961"),
            "a kind-qualified name is the same machine's Lease"
        );
        assert_eq!(
            lease.resource_in(&json!({}), &names),
            None,
            "no member, no Lease"
        );
    }

    #[test]
    fn colliding_resource_ids_keep_their_own_slots_and_write_fences() {
        let spec = FoldSpec {
            view: MACHINES_VIEW.into(),
            key: "/resource/id".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        };
        let mut view = KeyedLatest::new(spec.spec());
        let at = jiff::Timestamp::UNIX_EPOCH;
        let observe = |view: &KeyedLatest<String, Value>, id: &str, state: &str| {
            let row = json!({"provider_instance":id, "machine":format!("{id}/box"),
                "resource":{"id":"r1"},"observed":state});
            crate::views::read_rows(&spec, view, id, at, &[row]).unwrap()
        };
        view.apply(observe(&view, "boat", "running"));
        assert_eq!(view.get(&"r1".to_owned()).unwrap().source, "boat");
        let write = observe(&view, "boat-android-emu", "stopped");
        let key = write.rows[0].0.clone();
        assert_ne!(key, "r1");
        view.update(write, crate::cursor::Seq::new(9));
        assert_eq!(ViewMachines(Some(&view), &EMPTY).machine("r1"), "r1");
        assert_eq!(view.values().count(), 2);
        // Once the first sibling disappears, an older poll cannot move the
        // survivor into the vacant slot and bypass its write fence.
        view.apply(spec.read("boat", at, at, &[]).unwrap());
        let old = observe(&view, "boat-android-emu", "running");
        assert_eq!(old.rows[0].0, key);
        assert!(crate::views::written_after(
            &spec,
            &view,
            &old.rows[0].1,
            crate::Seq::new(8)
        ));
        view.apply_since(old, Some(crate::cursor::Seq::new(8)));
        assert_eq!(view.values().count(), 1);
        assert_eq!(view.get(&key).unwrap().current["observed"], "stopped");
        assert_eq!(
            ViewMachines(Some(&view), &EMPTY).machine("r1"),
            "boat-android-emu/box"
        );
        view.apply(observe(&view, "boat", "running"));
        assert_eq!(view.values().count(), 2);
        assert_eq!(view.get(&key).unwrap().current["observed"], "stopped");
    }

    #[test]
    fn legacy_kind_rows_and_empty_exact_instances_preserve_the_owner() {
        let mut view = machines(vec![json!({
            "machine": "boat/box", "provider_instance": "boat-android-emu", "resource": "r1"
        })]);
        let mut configured = BTreeMap::from([("boat-android-emu".to_owned(), "boat".to_owned())]);
        let at = jiff::Timestamp::UNIX_EPOCH;
        let mut failed = crate::fold::FoldSpec {
            view: MACHINES_VIEW.into(),
            key: "/resource".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .read("boat", at, at, &[])
        .unwrap();
        failed.status = crate::fold::CoverageStatus::Unavailable;
        failed.complete = false;
        view.apply(failed);
        assert_eq!(
            ViewMachines(Some(&view), &configured).machine("boat/box"),
            "boat-android-emu/box",
            "a failed poll cannot invent an instance"
        );
        configured.insert("boat".to_owned(), "boat".to_owned());
        let names = ViewMachines(Some(&view), &configured);
        assert_eq!(
            names.machine("boat/box"),
            "boat/box",
            "the instance wins before its first successful poll"
        );
        let cold = machines(vec![
            json!({"machine":"boat-android-emu/box","provider_instance":"boat-android-emu","resource":"r1","fleet":{"provider":"boat"}}),
        ]);
        assert_eq!(
            ViewMachines(Some(&cold), &configured).machine("boat/box"),
            "boat/box",
            "even when only the sibling was ever listed"
        );
        for alias in ["box", "r1", "boat-android-emu/box"] {
            assert_eq!(names.machine(alias), "boat-android-emu/box");
        }
    }

    #[test]
    fn view_names_match_unique_owners() {
        use proptest::test_runner::{Config, RngSeed, TestCaseResult, TestRunner};

        // This is a pure projection of a fixed snapshot. Check every possible
        // four-instance world, plus generated orderings of the same observations.
        fn check(flags: [u8; 4], order: [u8; 4]) -> TestCaseResult {
            let mut rows = vec![];
            let mut owners = vec![];
            for ((id, flag), priority) in ["a", "b", "c", "d"].into_iter().zip(flags).zip(order) {
                if flag == 0 {
                    continue;
                }
                let name = if flag == 1 { "other" } else { "box" };
                if name == "box" {
                    owners.push(id);
                }
                let prefix = if flag == 2 { "shared" } else { id };
                rows.push((
                    priority,
                    json!({"resource":format!("id-{id}"),"machine":format!("{prefix}/{name}"),
                    "provider_instance":id,"fleet":{"provider":"shared"}}),
                ));
            }
            rows.sort_by_key(|(priority, _)| *priority);
            let fold = machines(rows.into_iter().map(|(_, row)| row).collect());
            let names = ViewMachines(Some(&fold), &EMPTY);
            for alias in ["box", "shared/box", "a/box", "b/box"] {
                let expected = match (alias, owners.as_slice()) {
                    ("box" | "shared/box", [owner]) => format!("{owner}/box"),
                    _ => alias.to_owned(),
                };
                proptest::prop_assert_eq!(names.machine(alias), expected);
            }
            Ok(())
        }
        for state in 0..=u8::MAX {
            let flags = std::array::from_fn(|i| (state >> (i * 2)) & 3);
            for order in [[0, 1, 2, 3], [3, 2, 1, 0]] {
                check(flags, order)
                    .unwrap_or_else(|e| panic!("world {flags:?} order {order:?}: {e}"));
            }
        }
        let seed = 12_345_678;
        let mut runner = TestRunner::new(Config {
            cases: 1000,
            rng_seed: RngSeed::Fixed(seed),
            failure_persistence: None,
            ..Config::default()
        });
        let worlds = (
            proptest::array::uniform4(0u8..4),
            proptest::array::uniform4(0..=u8::MAX),
        );
        runner
            .run(&worlds, |(flags, order)| check(flags, order))
            .unwrap_or_else(|e| {
                panic!(
                    "seed {seed}, cargo test -p sw-kernel --lib view_names_match_unique_owners: {e}"
                )
            });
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
