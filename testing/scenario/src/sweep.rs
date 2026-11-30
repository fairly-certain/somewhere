//! The crash sweep (rust-workspace.md, "The sweep"; quality-loop.md, Q2). A counting run
//! records every journal boundary's signature: daemon alias, capability, Intent key and
//! entry kind. Then, for each distinct signature, the scenario runs again with the daemon
//! killed at the first boundary with that signature. The world restarts it at its next
//! epoch, as the init system restarts a failed `forged`, a client action the kill
//! interrupted is retried by key, and every invariant is checked after every step and at
//! rest. Step expectations are not checked, and a planned fault the kill made inapplicable
//! counts as diverged, not failed.
//!
//! A kill lands after the transaction that committed its entry, so the signatures of one
//! transaction share a kill point: the sweep runs once per distinct kill point and reports
//! both counts.
//!
//! A file whose every step is blocked is not swept: the report says so and lists its
//! steps, as Go's does. A swept file's report lists the steps the runner leaves out, live
//! or blocked, with their reasons.
//!
//! The power-loss sweep (finding F80) runs the same kill points with [`Fault::PowerLoss`]:
//! each kill is also a power loss under the killed daemon's host, so its store keeps only
//! what SQLite synced (`forge-power-loss`). Every run of either sweep also checks that an
//! acknowledged record survives: every root Intent a client was answered for is still held
//! by its authority ([`ACKNOWLEDGED`]), and that every checkpoint export a daemon reported
//! written still verifies ([`EXPORTS`]).
//!
//! The export cut sweep (F156) cuts the power between a checkpoint export's file writes:
//! before each sync and rename the export reports to the power-loss model
//! ([`Scenario::sweep_export_cuts`]).

use std::collections::BTreeSet;
use std::path::Path;

use sw_kernel::Seq;
use sw_kernel::faults::Planted;
pub use sw_power_loss::{Call, CallKind, FileKind, Loss};
use sw_provider_fake::Attempts;

use crate::load::{Runnable, Scenario};
use crate::run::StepReport;
use crate::world::{KillStore, Signature, World, WorldError, action};

/// The name of the check that an acknowledged record survives a kill.
pub const ACKNOWLEDGED: &str = "acknowledged_record_survives";

/// The name of the check that a client's key is answered with one Operation.
pub const ANSWERED_ONCE: &str = "a_key_is_answered_with_one_operation";

/// The name of the check that every checkpoint export a daemon reported written still
/// verifies, and that every export has succeeded at rest (crate::exports).
pub const EXPORTS: &str = "export_reported_done_verifies";

/// How the store commits a `Full` transaction in a sweep.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Commits {
    /// As the store does: under `synchronous=FULL`.
    #[default]
    Synced,
    /// The planted bug: under `synchronous=NORMAL`, so a power loss may take an
    /// acknowledged acceptance (`sw_store::faults`).
    Unsynced,
}

/// Whether a checkpoint export syncs the capture its instance wrote.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CaptureSync {
    /// As the export does (F161).
    #[default]
    Synced,
    /// The planted bug: the capture's sync is skipped, as before F161 with a kind that does
    /// not sync it (`sw_store::faults::skip_file_syncs_named`).
    Skipped,
}

/// What a sweep plants: bugs in every kernel, whether every fake provider keys its
/// writes by attempt, how the store commits, and whether an export syncs its capture. A
/// sweep with attempts forgotten proves that the kernel's lookup, and not the provider's
/// promise, keeps a rerun to one effect.
#[derive(Debug, Clone, Copy, Default)]
pub struct Plant {
    pub kernel: Planted,
    pub attempts: Attempts,
    pub commits: Commits,
    pub capture: CaptureSync,
}

/// Where a run's numbered power cut falls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CutBefore {
    /// Before a changing store call: inside a commit or a checkpoint.
    Store(usize),
    /// Before an event a checkpoint export reported: between its file writes.
    Export(usize),
}

/// What the sweep does at each kill point.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Fault {
    /// The daemon's process is killed. The operating system keeps every write it made.
    #[default]
    ProcessKill,
    /// The daemon's process dies with its host's power: its store keeps what `loss` says
    /// stable storage held.
    PowerLoss(Loss),
}

/// One kill after which an invariant failed or the run could not go on.
#[derive(Debug, Clone)]
pub struct SweepFailure {
    /// The boundary's position in the counting run.
    pub index: usize,
    pub signature: Signature,
    pub problems: Vec<String>,
}

/// What a sweep over one scenario found.
#[derive(Debug, Clone, Default)]
pub struct SweepReport {
    pub scenario: String,
    /// Boundaries the counting run passed.
    pub passed: usize,
    /// Distinct signatures, each killed at its first occurrence.
    pub boundaries: usize,
    /// Distinct kill points: committed transactions the kills fell after.
    pub kill_points: usize,
    pub failures: Vec<SweepFailure>,
    /// Steps whose planned fault or restart no longer applied after a kill.
    pub diverged: usize,
    /// What failed in the counting run, with no kill.
    pub baseline: Vec<String>,
    /// Whether every step is blocked, so nothing was swept.
    pub blocked: bool,
    /// The steps the runner does not execute, live or blocked, each with its reason.
    pub unrun: Vec<StepReport>,
    /// Unsynced store changes the power losses dropped, over every kill point: zero under a
    /// process kill.
    pub lost_writes: usize,
    /// Power losses after which the store reopened through SQLite's recovery from a WAL the
    /// dying connection never checkpointed: zero under a process kill.
    pub hot_wals: usize,
}

/// One run under the sweep: what failed, and how many planned steps diverged.
#[derive(Default)]
struct Swept {
    problems: Vec<String>,
    diverged: usize,
    passed: Vec<(Signature, (String, Seq))>,
    lost_writes: usize,
    hot_wals: usize,
    /// Every changing store call the run made, under power loss.
    calls: Vec<Call>,
    /// Every event the exports folder reported, under power loss.
    export_events: Vec<sw_power_loss::tree::TreeEvent>,
    /// What the power losses put back in the exports folder.
    export_losses: usize,
    cut: CutRun,
}

impl Scenario {
    /// Sweeps the scenario with a process kill at each kill point ([`Scenario::sweep_under`]).
    pub fn sweep(&self, dir: &Path, plant: Plant) -> Result<SweepReport, WorldError> {
        self.sweep_under(dir, plant, Fault::ProcessKill)
    }

    /// Sweeps the scenario with each run's stores in a new folder under `dir`, with what
    /// `plant` names planted in every kernel, fake provider and store, and `fault` at each
    /// kill point. A blocked file is reported blocked, and a file whose vocabulary the runner
    /// lacks is refused. A run the world cannot go on with after its kill counts as a
    /// failure at that kill point.
    pub fn sweep_under(
        &self,
        dir: &Path,
        plant: Plant,
        fault: Fault,
    ) -> Result<SweepReport, WorldError> {
        let mut report = SweepReport {
            scenario: self.scenario.clone(),
            unrun: self.unrun(),
            ..SweepReport::default()
        };
        match self.runnable() {
            Runnable::Runs => {}
            Runnable::Blocked => {
                report.blocked = true;
                return Ok(report);
            }
            Runnable::Lacks(lack) => {
                return Err(action(format!(
                    "{} is not runnable yet: it needs {lack}",
                    self.scenario
                )));
            }
        }
        // A run without a kill that the world cannot carry through is reported, with its full
        // text, as the scenario's baseline problem, never as an error that ends the whole sweep
        // and leaves nothing to read (F153).
        let counting = match self.swept(&dir.join("count"), None, None, plant, fault) {
            Ok(counting) => counting,
            Err(e) => {
                report.baseline = vec![format!("the run without a kill stopped: {e}")];
                return Ok(report);
            }
        };
        report.passed = counting.passed.len();
        report.baseline = counting.problems;
        let mut signatures = BTreeSet::new();
        let mut points = BTreeSet::new();
        for (index, (signature, point)) in counting.passed.iter().enumerate() {
            if !signatures.insert(signature.clone()) {
                continue;
            }
            report.boundaries += 1;
            if !points.insert(point.clone()) {
                // An earlier signature of the same transaction killed here already.
                continue;
            }
            let run = self
                .swept(
                    &dir.join(format!("kill-{index}")),
                    Some(index),
                    None,
                    plant,
                    fault,
                )
                .unwrap_or_else(|e| Swept {
                    problems: vec![format!("the run stopped: {e}")],
                    ..Swept::default()
                });
            report.diverged += run.diverged;
            report.lost_writes += run.lost_writes;
            report.hot_wals += run.hot_wals;
            if !run.problems.is_empty() {
                report.failures.push(SweepFailure {
                    index,
                    signature: signature.clone(),
                    problems: run.problems,
                });
            }
        }
        report.kill_points = points.len();
        Ok(report)
    }

    /// One run: killed at journal boundary `at`, or with the power cut before a store call or
    /// an export's event (power loss only), or neither to count.
    fn swept(
        &self,
        dir: &Path,
        at: Option<usize>,
        cut: Option<CutBefore>,
        plant: Plant,
        fault: Fault,
    ) -> Result<Swept, WorldError> {
        std::fs::create_dir_all(dir)
            .map_err(|e| crate::world::action(format!("{}: {e}", dir.display())))?;
        let power = |e: sw_power_loss::PowerLossError| action(format!("power loss: {e}"));
        // The store files must be followed from their creation, before the world opens them.
        let (_enrolled, kill_store) = match fault {
            Fault::ProcessKill => (None, KillStore::Kept),
            Fault::PowerLoss(loss) => {
                sw_power_loss::install().map_err(power)?;
                // The store's durable files, such as each daemon's identity, report their syncs
                // to the same model, so a power loss holds them to what was synced as well.
                sw_store::faults::observe(sw_store::faults::Observer {
                    file_synced: sw_power_loss::file_synced,
                    renamed: sw_power_loss::renamed,
                    folder_synced: sw_power_loss::folder_synced,
                });
                let enrolled = sw_power_loss::enroll(dir).map_err(power)?;
                (Some(enrolled), KillStore::PowerLoss(loss))
            }
        };
        if let Some(CutBefore::Store(cut)) = cut {
            sw_power_loss::arm(dir, cut).map_err(power)?;
        }
        let _planted = (plant.commits == Commits::Unsynced)
            .then(|| sw_store::faults::commit_full_unsynced(dir));
        let _capture = (plant.capture == CaptureSync::Skipped).then(|| {
            sw_store::faults::skip_file_syncs_named(
                dir,
                std::ffi::OsStr::new(sw_family_machines::export::CAPTURE),
            )
        });
        let mut world = World::swept(self, dir, plant.kernel, at, kill_store)?;
        if let Some(CutBefore::Export(cut)) = cut {
            world.arm_export_cut(cut)?;
        }
        for node in &world.nodes {
            node.fake.key_attempts(plant.attempts);
        }
        let mut problems = Vec::new();
        let mut diverged = 0;
        for step in &self.steps {
            if let Err(error) = world.step(step) {
                // A cut that fell outside a kernel call left its store cut: the host lost
                // power, so the daemon stops and its store is restored before anything else.
                world.recover_cut()?;
                let cut_fired = match cut {
                    None => false,
                    Some(CutBefore::Store(_)) => matches!(
                        sw_power_loss::cut_at(dir),
                        Ok(sw_power_loss::CutAt::Fired(_))
                    ),
                    Some(CutBefore::Export(_)) => matches!(
                        world.export_events(),
                        Ok((_, sw_power_loss::CutAt::Fired(_)))
                    ),
                };
                if (world.sweep_fired() || cut_fired) && error.planned() {
                    // The file's fault or restart was written for the path without the kill.
                    diverged += 1;
                } else {
                    // A daemon the run stopped is restarted, as the init system restarts
                    // it, and the step's action is retried once, by the same keys.
                    let mut recovered = false;
                    for index in 0..world.nodes.len() {
                        let node = &world.nodes[index];
                        if node.kernel.is_none() && !node.suspended {
                            world.open(index)?;
                            recovered = true;
                        }
                    }
                    let again = if recovered {
                        world.step(step).err()
                    } else {
                        Some(error)
                    };
                    if let Some(error) = again {
                        problems.push(format!("step {:?}: {error}", step.name));
                        break;
                    }
                }
            }
            world.record_holders();
            problems.extend(
                world
                    .invariants()
                    .iter()
                    .map(|p| format!("step {:?}: invariants: {p}", step.name)),
            );
            problems.extend(
                acknowledged(&world)
                    .iter()
                    .map(|p| format!("step {:?}: {ACKNOWLEDGED}: {p}", step.name)),
            );
            problems.extend(
                crate::exports::reported_done_verifies(&world, false)
                    .iter()
                    .map(|p| format!("step {:?}: {EXPORTS}: {p}", step.name)),
            );
        }
        if let Err(e) = world.run() {
            problems.push(format!("at rest: {e}"));
        }
        problems.extend(
            world
                .invariants()
                .iter()
                .map(|p| format!("at rest: invariants: {p}")),
        );
        problems.extend(
            acknowledged(&world)
                .iter()
                .map(|p| format!("at rest: {ACKNOWLEDGED}: {p}")),
        );
        problems.extend(
            answered_once(&world)
                .iter()
                .map(|p| format!("at rest: {ANSWERED_ONCE}: {p}")),
        );
        problems.extend(
            crate::exports::reported_done_verifies(&world, true)
                .iter()
                .map(|p| format!("at rest: {EXPORTS}: {p}")),
        );
        let (passed, lost_writes, hot_wals, export_losses) = {
            let mut armed = world.armed();
            let passed = armed.sweep.take().map(|s| s.passed).unwrap_or_default();
            (
                passed,
                armed.lost_writes,
                armed.hot_wals,
                armed.export_losses,
            )
        };
        let calls = match fault {
            Fault::ProcessKill => Vec::new(),
            Fault::PowerLoss(_) => sw_power_loss::calls(dir).map_err(power)?,
        };
        let (export_events, export_cut) = world.export_events()?;
        let cut_at = match cut {
            None => None,
            Some(CutBefore::Store(_)) => Some(sw_power_loss::cut_at(dir).map_err(power)?),
            Some(CutBefore::Export(_)) => Some(export_cut),
        };
        let cut = match cut_at {
            None => CutRun::NotArmed,
            Some(sw_power_loss::CutAt::Fired(_)) => CutRun::Fired,
            Some(_) => CutRun::NeverReached,
        };
        drop(world);
        let _ = std::fs::remove_dir_all(dir);
        Ok(Swept {
            problems,
            diverged,
            passed,
            lost_writes,
            hot_wals,
            calls,
            export_events,
            export_losses,
            cut,
        })
    }

    /// The cut-point sweep (F80, second part): the power is cut before a chosen store call,
    /// inside a commit or a checkpoint, where SQLite has written and not yet synced. A counting
    /// run numbers every write, truncate and sync the stores make. `choose` picks the call
    /// indices to cut before, and each runs once with the power cut there, `loss` deciding what
    /// survives, the daemon restarted over what is left and the client retrying by key.
    pub fn sweep_cuts(
        &self,
        dir: &Path,
        plant: Plant,
        loss: Loss,
        choose: &dyn Fn(&[Call]) -> Vec<usize>,
    ) -> Result<CutReport, WorldError> {
        let mut report = CutReport {
            scenario: self.scenario.clone(),
            ..CutReport::default()
        };
        match self.runnable() {
            Runnable::Runs => {}
            Runnable::Blocked => return Ok(report),
            Runnable::Lacks(lack) => {
                return Err(action(format!(
                    "{} is not runnable yet: it needs {lack}",
                    self.scenario
                )));
            }
        }
        let fault = Fault::PowerLoss(loss);
        let counting = match self.swept(&dir.join("count"), None, None, plant, fault) {
            Ok(counting) => counting,
            Err(e) => {
                report.baseline = vec![format!("the run without a cut stopped: {e}")];
                return Ok(report);
            }
        };
        report.baseline = counting.problems;
        report.calls = counting.calls.len();
        report.syncs = counting
            .calls
            .iter()
            .filter(|c| c.kind == CallKind::Sync)
            .count();
        for index in choose(&counting.calls) {
            let Some(call) = counting.calls.get(index) else {
                continue;
            };
            let run = self
                .swept(
                    &dir.join(format!("cut-{index}")),
                    None,
                    Some(CutBefore::Store(index)),
                    plant,
                    fault,
                )
                .unwrap_or_else(|e| Swept {
                    problems: vec![format!("the run stopped: {e}")],
                    cut: CutRun::Fired,
                    ..Swept::default()
                });
            match run.cut {
                CutRun::Fired => report.cut_points += 1,
                // The run took another path before the call, so it never came.
                CutRun::NeverReached | CutRun::NotArmed => {
                    report.unreached += 1;
                    continue;
                }
            }
            report.diverged += run.diverged;
            report.lost_writes += run.lost_writes;
            report.hot_wals += run.hot_wals;
            if !run.problems.is_empty() {
                report.failures.push(CutFailure {
                    index,
                    call: call.clone(),
                    problems: run.problems,
                });
            }
        }
        Ok(report)
    }

    /// The export cut sweep (F156): the power is cut between a checkpoint export's file writes,
    /// before each sync or rename the export reported to the power-loss model in a counting
    /// run. Each runs once with the power cut there, `Loss::Unsynced` for the stores, the export's
    /// daemon restarted over what is left and its Operation run again. Every invariant,
    /// `acknowledged_record_survives` and `export_reported_done_verifies` must hold: the folder
    /// holds whole exports or names no export at all, and an earlier export stays whole. A file
    /// that writes no export reports no event and runs only its counting run.
    pub fn sweep_export_cuts(
        &self,
        dir: &Path,
        plant: Plant,
    ) -> Result<ExportCutReport, WorldError> {
        let mut report = ExportCutReport {
            scenario: self.scenario.clone(),
            ..ExportCutReport::default()
        };
        match self.runnable() {
            Runnable::Runs => {}
            Runnable::Blocked => return Ok(report),
            Runnable::Lacks(lack) => {
                return Err(action(format!(
                    "{} is not runnable yet: it needs {lack}",
                    self.scenario
                )));
            }
        }
        let fault = Fault::PowerLoss(Loss::Unsynced);
        let counting = match self.swept(&dir.join("count"), None, None, plant, fault) {
            Ok(counting) => counting,
            Err(e) => {
                report.baseline = vec![format!("the run without a cut stopped: {e}")];
                return Ok(report);
            }
        };
        report.baseline = counting.problems;
        report.events = counting.export_events.len();
        for (index, event) in counting.export_events.iter().enumerate() {
            let run = self
                .swept(
                    &dir.join(format!("export-cut-{index}")),
                    None,
                    Some(CutBefore::Export(index)),
                    plant,
                    fault,
                )
                .unwrap_or_else(|e| Swept {
                    problems: vec![format!("the run stopped: {e}")],
                    cut: CutRun::Fired,
                    ..Swept::default()
                });
            match run.cut {
                CutRun::Fired => report.cut_points += 1,
                CutRun::NeverReached | CutRun::NotArmed => {
                    report.unreached += 1;
                    continue;
                }
            }
            report.diverged += run.diverged;
            report.lost_entries += run.export_losses;
            if !run.problems.is_empty() {
                report.failures.push(ExportCutFailure {
                    index,
                    event: event.clone(),
                    problems: run.problems,
                });
            }
        }
        Ok(report)
    }
}

/// One export cut after which an invariant failed or the run could not go on.
#[derive(Debug, Clone)]
pub struct ExportCutFailure {
    /// The event's position in the counting run.
    pub index: usize,
    pub event: sw_power_loss::tree::TreeEvent,
    pub problems: Vec<String>,
}

/// What an export cut sweep over one scenario found.
#[derive(Debug, Clone, Default)]
pub struct ExportCutReport {
    pub scenario: String,
    /// Events the exports folder reported in the counting run: its syncs and renames.
    pub events: usize,
    /// Cuts that fired.
    pub cut_points: usize,
    /// Events a run never reached, because an earlier divergence changed its path.
    pub unreached: usize,
    pub failures: Vec<ExportCutFailure>,
    pub diverged: usize,
    /// What the cuts put back in the exports folder: renames undone, names removed, and
    /// files reverted or left empty.
    pub lost_entries: usize,
    /// What failed in the counting run, with no cut.
    pub baseline: Vec<String>,
}

/// The calls the gate cuts before, chosen where unsynced writes exist or a checkpoint
/// changes phase, per store:
///
/// - every sync: the commit's frames, or the checkpoint's pages, are written and not synced;
/// - every call on a rollback journal, made while a new store is created;
/// - every truncate, of the WAL or the database;
/// - the first database write after another kind of call: a checkpoint starts copying pages
///   from the WAL, which was synced;
/// - the first WAL write after a database sync or a truncate: the WAL restarts over pages the
///   checkpoint synced.
///
/// A write in the middle of a commit's frames is not chosen: the cut before the commit's
/// sync loses those frames and more, and [`Loss::Reordered`] keeps any subset of them.
pub fn cut_points(calls: &[Call]) -> Vec<usize> {
    let mut last: std::collections::BTreeMap<&Path, (FileKind, CallKind)> =
        std::collections::BTreeMap::new();
    let mut chosen = Vec::new();
    for (index, call) in calls.iter().enumerate() {
        let previous = last.insert(&call.database, (call.file, call.kind));
        let pick = match (call.file, call.kind) {
            (_, CallKind::Sync | CallKind::Truncate) | (FileKind::Journal, _) => true,
            (FileKind::Database, CallKind::Write) => {
                previous != Some((FileKind::Database, CallKind::Write))
            }
            (FileKind::Wal, CallKind::Write) => matches!(
                previous,
                Some((FileKind::Database, CallKind::Sync) | (_, CallKind::Truncate))
            ),
        };
        if pick {
            chosen.push(index);
        }
    }
    chosen
}

/// Whether a run's numbered cut happened.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum CutRun {
    #[default]
    NotArmed,
    Fired,
    NeverReached,
}

/// One cut after which an invariant failed or the run could not go on.
#[derive(Debug, Clone)]
pub struct CutFailure {
    /// The call's position in the counting run.
    pub index: usize,
    pub call: Call,
    pub problems: Vec<String>,
}

/// What a cut-point sweep over one scenario found.
#[derive(Debug, Clone, Default)]
pub struct CutReport {
    pub scenario: String,
    /// Changing store calls in the counting run, and how many of them were syncs.
    pub calls: usize,
    pub syncs: usize,
    /// Cuts that fired.
    pub cut_points: usize,
    /// Chosen calls a run never reached, because an earlier divergence changed its path.
    pub unreached: usize,
    pub failures: Vec<CutFailure>,
    pub diverged: usize,
    /// Unsynced store changes the cuts dropped.
    pub lost_writes: usize,
    pub hot_wals: usize,
    /// What failed in the counting run, with no cut.
    pub baseline: Vec<String>,
}

/// `a_key_is_answered_with_one_operation`: every answer one daemon gave to a client's root
/// Intent under one key names the same Operation. After a power loss took an acceptance
/// before its sync, the client was never answered, and its retry under the same key is
/// accepted once: as the only Operation it is ever answered with.
fn answered_once(world: &World) -> Vec<String> {
    let mut answered: std::collections::BTreeMap<_, BTreeSet<_>> =
        std::collections::BTreeMap::new();
    for post in &world.posts {
        let operation = match post.answer {
            crate::statechart::Answer::New(op) | crate::statechart::Answer::Existing(op) => op,
            crate::statechart::Answer::Refused(_) | crate::statechart::Answer::Lost => continue,
        };
        answered
            .entry((post.daemon.clone(), post.client.clone(), post.key.clone()))
            .or_default()
            .insert(operation);
    }
    answered
        .into_iter()
        .filter(|(_, operations)| operations.len() > 1)
        .map(|((daemon, client, key), operations)| {
            format!("{daemon}: client {client} was answered {operations:?} for key {key}")
        })
        .collect()
}

/// `acknowledged_record_survives`: every Operation a daemon named in an answer to a model
/// client's root Intent is still held by that daemon whenever it runs: as a record, or as an
/// Operation it refuses because a newer build wrote to it (S10). Every answer counts, not
/// only the client's latest, since a retry after a lost record is answered with a new
/// Operation. A client acts on an answer, so losing the record behind one breaks the promise
/// that Forge never loses work it accepted, whatever the kill did to the process or its
/// storage.
fn acknowledged(world: &World) -> Vec<String> {
    let mut answered = BTreeSet::new();
    for post in &world.posts {
        let operation = match post.answer {
            crate::statechart::Answer::New(op) | crate::statechart::Answer::Existing(op) => op,
            crate::statechart::Answer::Refused(_) | crate::statechart::Answer::Lost => continue,
        };
        answered.insert((
            post.daemon.clone(),
            operation,
            post.client.clone(),
            post.key.clone(),
        ));
    }
    let mut problems = Vec::new();
    for (daemon, operation, client, key) in answered {
        let Some(kernel) = world
            .nodes
            .iter()
            .find(|n| n.alias == daemon)
            .and_then(|n| n.kernel.as_ref())
        else {
            continue;
        };
        if kernel.operation(operation).is_none() && kernel.unreadable(operation).is_none() {
            problems.push(format!(
                "{daemon}: client {client} was answered {operation} for key {key}, which the daemon no longer holds"
            ));
        }
    }
    problems
}
