//! S10's vocabulary (rust-r2.md, commit 4): two builds of one daemon. A daemon names its
//! build and its store; `give_way` reaches the older build mid-effect at a boundary, it
//! finishes the phase and exits, and the newer build starts at the next epoch;
//! `write_newer_entry` writes a kind this build does not know; `check_install` is the
//! install check; and the `refusal`, `lifetimes`, `operations` and `view` expectations read
//! what they did.
//!
//! The loader keeps each member's body as a value. A body that parses as the typed form
//! here runs; any other form, such as another file's richer `view`, stays a lack by name.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use sw_kernel::{
    Body, Budget, Code, EntryKind, Intent, IntentKey, KernelError, OperationIntent, Principal,
    Refusal, ViewRequest,
};

use crate::load::{StateName, SubmitSpec, Unexecuted};
use crate::world::{Down, World, WorldError, action};

/// The typed form of a member the loader kept as a value, when it has that form.
pub fn typed<T: DeserializeOwned>(value: &Unexecuted) -> Option<T> {
    serde_json::from_value(value.0.clone()).ok()
}

/// `give_way`: the installer's give-way reaches `id` at a boundary, a client's `probe`
/// arrives while it gives way, and `build` starts once it exits.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GiveWaySpec {
    pub id: String,
    pub build: String,
    pub at: GiveWayPoint,
    pub probe: Option<SubmitSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GiveWayPoint {
    pub key: String,
    pub after_entry: EntryKind,
}

/// `write_newer_entry`: an entry of a kind a newer build wrote, then a restart as `restart_as`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewerEntry {
    pub id: String,
    pub key: String,
    pub kind: String,
    #[serde(default)]
    pub payload: Map<String, Value>,
    pub restart_as: String,
}

/// `check_install`: the install check over a daemon's store, by the build that is this
/// daemon's registry less `drop` and with the registrations `add` names put in (S14).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckInstall {
    pub id: String,
    #[serde(default)]
    pub drop: Vec<String>,
    #[serde(default)]
    pub add: Vec<String>,
}

/// The `refusal` expectation: the step's last refusal.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefusalExpect {
    pub code: Code,
    pub reason: Option<String>,
    /// Text the refusal's message contains.
    pub names: Option<String>,
    /// The `when_busy` a `when-busy-rejected` refusal names as declared.
    pub when_busy: Option<sw_kernel::WhenBusy>,
    /// What a `no-compensation` refusal names: the capability and the effect that remains.
    pub undo: Option<UndoExpect>,
}

/// The `undo` detail a `no-compensation` refusal carries.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UndoExpect {
    pub capability: String,
    pub remaining_effect: String,
}

/// One daemon epoch's lifetime Operation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LifetimeExpect {
    pub id: String,
    pub epoch: u64,
    pub state: StateName,
    pub build: String,
}

/// One Operation by key, or its child by key: its state and restarts, the reason and
/// message of its error, the Leases it and its children hold, what it pinned, or the entry
/// kind this build refused.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationsExpect {
    pub key: String,
    pub child: Option<String>,
    pub state: Option<StateName>,
    pub restarts: Option<u32>,
    pub reason: Option<String>,
    pub message: Option<String>,
    pub leases: Option<usize>,
    pub pinned: Option<crate::generations::PinnedExpect>,
    pub refused: Option<String>,
    pub refused_kind: Option<String>,
    /// The Operation recorded a Decision of its own (S6).
    pub own_decision: Option<bool>,
    /// Each subject it waits on, by prefix, in order (S6).
    pub waiting_on: Option<Vec<String>>,
    /// Text its wait's purpose holds (S6).
    pub purpose_contains: Option<String>,
}

/// A View's rows and the Operations whose entries its fold skipped.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewExpect {
    pub daemon: Option<String>,
    pub name: String,
    /// The budget the View is read within; no limit when absent.
    pub budget: Option<Budget>,
    #[serde(default)]
    pub rows: Vec<RowCount>,
    #[serde(default)]
    pub skipped: Vec<String>,
    /// Each source's coverage: its status, freshness, completeness and a detail substring.
    #[serde(default)]
    pub coverage: BTreeMap<String, CoverageExpect>,
    #[serde(default)]
    pub contradictions: Vec<ContradictionExpect>,
    /// Fields that must not be contradicted.
    #[serde(default)]
    pub no_contradiction: Vec<String>,
    pub omissions: Option<OmissionsExpect>,
    /// Every row's evidence reference reads, through the `evidence` View, the artifact of
    /// the Operation and content it names, and selects the row's value when it has one.
    #[serde(default)]
    pub evidence_resolves: bool,
}

/// One source's coverage in a View.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageExpect {
    pub status: Option<sw_kernel::CoverageStatus>,
    pub freshness: Option<sw_kernel::Freshness>,
    pub complete: Option<bool>,
    pub detail: Option<String>,
}

/// A contradiction a View reports: its field, cause, values by meaning and a detail
/// substring.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContradictionExpect {
    pub field: String,
    pub cause: Option<String>,
    pub values: Option<serde_json::Map<String, serde_json::Value>>,
    pub detail: Option<String>,
}

/// What a View's budget cut: the rows, and whether a continuation was given.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OmissionsExpect {
    pub rows: Option<usize>,
    pub continuation: Option<bool>,
}

/// Rows of a View: those whose members at the dotted paths of `where` equal its values,
/// all rows when it names none; `count` of them, at least one when absent with a `where`;
/// and each selected row's members at the paths of `has` equal to its values, where
/// `present` is any value but null and null is a missing member too.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RowCount {
    #[serde(default, rename = "where")]
    pub matching: serde_json::Map<String, serde_json::Value>,
    pub count: Option<usize>,
    #[serde(default)]
    pub has: serde_json::Map<String, serde_json::Value>,
    /// The value each selected row's evidence reference selects in its retained artifact,
    /// read through the `evidence` View.
    pub selects: Option<serde_json::Value>,
}

/// The member of `row` at a dotted `path`.
pub(crate) fn at_path<'a>(row: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    path.split('.').try_fold(row, |value, part| value.get(part))
}

/// Whether the member at `path` is `want`: `present` is any value but null, and null is a
/// missing member too.
pub(crate) fn member_is(row: &serde_json::Value, path: &str, want: &serde_json::Value) -> bool {
    let got = at_path(row, path).filter(|v| !v.is_null());
    match want {
        serde_json::Value::String(s) if s == "present" => got.is_some(),
        serde_json::Value::Null => got.is_none(),
        want => got == Some(want),
    }
}

/// A give-way armed at a boundary.
#[derive(Debug, Clone)]
pub(crate) struct GiveWayArm {
    pub(crate) spec: GiveWaySpec,
}

impl World {
    /// Arms `spec`'s give-way at its boundary.
    pub(crate) fn arm_give_way(&mut self, spec: GiveWaySpec) {
        self.armed().give_ways.push(GiveWayArm { spec });
    }

    /// Delivers every give-way whose boundary daemon `index` passed: the installer's
    /// give-way to its lifetime, then the probe, whose refusal the step records.
    pub(crate) fn give_ways_fired(&mut self, index: usize) -> Result<(), WorldError> {
        let alias = self.nodes[index].alias.clone();
        let fired: Vec<GiveWayArm> = {
            let mut armed = self.armed();
            let (mine, others) = std::mem::take(&mut armed.fired_give_ways)
                .into_iter()
                .partition(|g| g.spec.id == alias);
            armed.fired_give_ways = others;
            mine
        };
        for arm in fired {
            let installer: Principal = match &arm.spec.probe {
                Some(probe) => probe.principal.parse(),
                None => self
                    .principals
                    .first()
                    .map(String::as_str)
                    .unwrap_or("installer@host")
                    .parse(),
            }
            .map_err(|e| action(format!("the installer: {e}")))?;
            let key = IntentKey::new(format!("give-way-{}", arm.spec.build.replace(' ', "-")))
                .map_err(|e| action(e.to_string()))?;
            let lifetime = self.nodes[index]
                .kernel
                .as_ref()
                .map(sw_kernel::Kernel::lifetime)
                .ok_or_else(|| action(format!("{alias} is not running to give way")))?;
            self.nodes[index].next_build = Some(arm.spec.build.clone());
            let delivered = self.call(index, |k, now| {
                k.deliver(lifetime, OperationIntent::GiveWay { key }, &installer, now)
            })?;
            if delivered.is_none() {
                return Ok(());
            }
            if let Some(probe) = &arm.spec.probe {
                let intent = Intent {
                    principal: probe
                        .principal
                        .parse()
                        .map_err(|e: sw_kernel::InvalidPrincipal| action(e.to_string()))?,
                    delegation: None,
                    parent: None,
                    key: IntentKey::new(probe.key.clone()).map_err(|e| action(e.to_string()))?,
                    capability: sw_kernel::CapabilityName::new(probe.capability.clone())
                        .map_err(|e| action(e.to_string()))?,
                    arguments: Value::Object(probe.arguments.clone()),
                    expires: None,
                    preconditions: Vec::new(),
                    context: Default::default(),
                };
                let answer = self.call(index, |k, now| match k.submit(intent, now) {
                    Ok(_) => Ok(None),
                    Err(KernelError::Refused(refusal)) => Ok(Some(refusal)),
                    Err(other) => Err(other),
                })?;
                if let Some(Some(refusal)) = answer {
                    self.refusals.push(refusal);
                }
            }
        }
        Ok(())
    }

    /// Daemon `index` gave way and exited cleanly; the init system starts the build the
    /// installer named at the next epoch.
    pub(crate) fn exited(&mut self, index: usize) -> Result<(), WorldError> {
        let node = &mut self.nodes[index];
        node.kernel = None;
        node.workers.clear();
        node.lost.clear();
        if let Some(build) = node.next_build.take() {
            node.build = build;
        }
        self.open(index)?;
        Ok(())
    }

    /// `write_newer_entry`: stops the daemon, writes the entry into its store as a newer
    /// build would, and starts it again as `restart_as`.
    pub(crate) fn write_newer_entry(&mut self, spec: &NewerEntry) -> Result<(), WorldError> {
        let index = self.node(&spec.id)?;
        let (_, operation) = self
            .by_key(&spec.key)
            .into_iter()
            .find(|(i, _)| *i == index)
            .ok_or_else(|| action(format!("{} holds no Operation {}", spec.id, spec.key)))?;
        let epoch = self.nodes[index]
            .kernel
            .as_ref()
            .map(|k| k.daemon().1.get())
            .ok_or_else(|| action(format!("{} is not running", spec.id)))?;
        self.nodes[index].crash(Down::Planned);
        let path = self.nodes[index].path.clone();
        sw_kernel::faults::write_entry(
            &path,
            operation,
            epoch,
            &spec.kind,
            &spec.payload,
            self.now,
        )
        .map_err(|e| WorldError::Kernel {
            daemon: spec.id.clone(),
            source: Box::new(e),
        })?;
        self.nodes[index].build = spec.restart_as.clone();
        self.open(index)?;
        Ok(())
    }

    /// `check_install`: the install check over the daemon's store, as `forged --check-store`
    /// of the build `spec` describes runs it. Its refusal is the step's; a check that passes
    /// is the step's acceptance.
    pub(crate) fn check_install(&mut self, spec: &CheckInstall) -> Result<(), WorldError> {
        let index = self.node(&spec.id)?;
        let mut add = self.nodes[index].registrations.clone();
        add.extend(spec.add.iter().cloned());
        let build = crate::capabilities::Build {
            drop: spec.drop.clone(),
            add,
        };
        if self.install_check(index, &build)? {
            self.answered = Some(crate::load::IntentOutcome::New);
        }
        Ok(())
    }

    /// The install check of `build` over daemon `index`'s store: whether it passed. A
    /// refusal is recorded as the step's.
    pub(crate) fn install_check(
        &mut self,
        index: usize,
        build: &crate::capabilities::Build,
    ) -> Result<bool, WorldError> {
        let registry = crate::capabilities::registry(
            &self.nodes[index].fake,
            &self.nodes[index].outside,
            &self.scenario.setup.capabilities,
            build,
        )?;
        match sw_kernel::inspect::check_store(&self.nodes[index].path, &registry) {
            Ok(_) => Ok(true),
            Err(KernelError::Refused(refusal)) => {
                self.refusals.push(refusal);
                Ok(false)
            }
            Err(other) => Err(WorldError::Kernel {
                daemon: self.nodes[index].alias.clone(),
                source: Box::new(other),
            }),
        }
    }

    /// The key an Operation was accepted under on daemon `index`.
    fn key_of(&self, index: usize, operation: sw_kernel::OperationId) -> Option<String> {
        self.entries(index).into_iter().find_map(|e| match &e.body {
            Body::Accepted(accepted) if e.operation == operation => Some(accepted.key.to_string()),
            _ => None,
        })
    }

    pub(crate) fn expect_refusal(&self, want: &RefusalExpect) -> Result<(), String> {
        let got: Option<&Refusal> = self.refusals.last();
        let Some(got) = got else {
            return Err(format!("no refusal, want {}", want.code));
        };
        let mut problems = Vec::new();
        if got.code != want.code {
            problems.push(format!("code {}, want {}", got.code, want.code));
        }
        if let Some(reason) = &want.reason
            && got.reason.as_str() != reason
        {
            problems.push(format!("reason {}, want {reason}", got.reason));
        }
        if let Some(names) = &want.names
            && !got.message.contains(names.as_str())
        {
            problems.push(format!("{:?} does not name {names:?}", got.message));
        }
        if let Some(undo) = &want.undo {
            let got_undo = got
                .undo()
                .map(|u| (u.capability.to_string(), u.remaining_effect.clone()));
            if got_undo != Some((undo.capability.clone(), undo.remaining_effect.clone())) {
                problems.push(format!("undo {got_undo:?}, want {undo:?}"));
            }
        }
        if let Some(when_busy) = want.when_busy
            && got.when_busy().map(|w| w.declared) != Some(when_busy)
        {
            problems.push(format!(
                "when_busy {:?}, want {when_busy:?}",
                got.when_busy()
            ));
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }

    pub(crate) fn expect_lifetimes(&self, wants: &[LifetimeExpect]) -> Result<(), String> {
        let mut problems = Vec::new();
        for want in wants {
            let index = self.node(&want.id).map_err(|e| e.to_string())?;
            let Some(kernel) = self.nodes[index].kernel.as_ref() else {
                problems.push(format!("{} is not running", want.id));
                continue;
            };
            let lifetimes: Vec<sw_kernel::Operation> = self
                .entries(index)
                .into_iter()
                .filter(|e| matches!(&e.body, Body::Accepted(a) if a.capability.as_str() == sw_kernel::LIFETIME))
                .filter_map(|e| kernel.operation(e.operation).cloned())
                .collect();
            let found = lifetimes
                .iter()
                .find(|r| r.pinned.daemon_epoch.map(sw_kernel::Epoch::get) == Some(want.epoch));
            match found {
                None => problems.push(format!(
                    "{} has no lifetime at epoch {}",
                    want.id, want.epoch
                )),
                Some(record) => {
                    // The Rust lifetime waits on its own give-way subject for the epoch's
                    // life; the files call that running, as the Go lifetime is.
                    let state = match &record.waiting {
                        Some(w)
                            if !record.settled()
                                && w.subjects
                                    .iter()
                                    .all(|s| s.subject.to_string().starts_with("give-way:")) =>
                        {
                            "running"
                        }
                        _ => record.state.as_str(),
                    };
                    if state != want.state.as_str() {
                        problems.push(format!(
                            "epoch {}'s lifetime is {state}, want {}",
                            want.epoch, want.state
                        ));
                    }
                    if record.pinned.build.as_deref() != Some(want.build.as_str()) {
                        problems.push(format!(
                            "epoch {}'s lifetime pins build {:?}, want {}",
                            want.epoch, record.pinned.build, want.build
                        ));
                    }
                }
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }

    pub(crate) fn expect_operations(&self, wants: &[OperationsExpect]) -> Result<(), String> {
        let mut problems = Vec::new();
        for want in wants {
            if let Some(child) = &want.child {
                let path = format!("{}/{child}", want.key);
                match self.find(&path) {
                    Ok((_, record)) => self.record_problems(&path, &record, want, &mut problems),
                    Err(e) => problems.push(e.to_string()),
                }
                continue;
            }
            let found = self.by_key(&want.key);
            let [(index, id)] = found.as_slice() else {
                problems.push(format!(
                    "{} Operations have key {}, want one",
                    found.len(),
                    want.key
                ));
                continue;
            };
            let Some(kernel) = self.nodes[*index].kernel.as_ref() else {
                problems.push(format!("{}'s daemon is not running", want.key));
                continue;
            };
            if let Some(reason) = &want.refused {
                match kernel.unreadable(*id) {
                    Some(unreadable) if unreadable.reason.as_str() == reason => {}
                    other => problems.push(format!(
                        "{} is {:?}, want it refused with {reason}",
                        want.key,
                        other.map(|u| u.reason.clone())
                    )),
                }
            }
            if let Some(kind) = &want.refused_kind {
                let entries = sw_kernel::inspect::unreadable_entries(&self.nodes[*index].path)
                    .map_err(|e| e.to_string())?;
                if !entries
                    .iter()
                    .any(|u| u.operation == Some(*id) && &u.kind == kind)
                {
                    problems.push(format!("{} has no unreadable {kind} entry", want.key));
                }
            }
            if want.refused.is_none() && want.refused_kind.is_none() {
                match kernel.operation(*id) {
                    Some(record) => self.record_problems(&want.key, record, want, &mut problems),
                    None => problems.push(format!("{} has no record this build reads", want.key)),
                }
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }

    pub(crate) fn expect_view(&mut self, want: &ViewExpect) -> Result<(), String> {
        let index = match &want.daemon {
            Some(alias) => self.node(alias).map_err(|e| e.to_string())?,
            None if self.nodes.len() == 1 => 0,
            None => return Err("the view expectation names no daemon".into()),
        };
        let kernel = self.nodes[index]
            .kernel
            .as_ref()
            .ok_or_else(|| format!("{} is not running", self.nodes[index].alias))?;
        let page = kernel
            .view(
                ViewRequest {
                    view: want.name.clone(),
                    budget: want.budget.unwrap_or_default(),
                    ..ViewRequest::default()
                },
                self.now,
            )
            .map_err(|e| e.to_string())?;
        let mut problems = self.expect_packet(index, want, &page);
        for rows in &want.rows {
            let selected: Vec<&serde_json::Value> = page
                .rows
                .iter()
                .filter(|row| rows.matching.iter().all(|(p, v)| member_is(row, p, v)))
                .collect();
            match rows.count {
                Some(count) if selected.len() != count => problems.push(format!(
                    "{} has {} rows where {:?}, want {count}",
                    want.name,
                    selected.len(),
                    rows.matching
                )),
                None if selected.is_empty() => problems.push(format!(
                    "{} has no row where {:?}",
                    want.name, rows.matching
                )),
                _ => {}
            }
            for row in &selected {
                for (path, value) in &rows.has {
                    if !member_is(row, path, value) {
                        problems.push(format!(
                            "{} row {} has {path} {:?}, want {value}",
                            want.name,
                            row.get("subject")
                                .or_else(|| row.get("key"))
                                .unwrap_or(&serde_json::Value::Null),
                            at_path(row, path)
                        ));
                    }
                }
            }
        }
        if !want.skipped.is_empty() {
            let unreadable = sw_kernel::inspect::unreadable_entries(&self.nodes[index].path)
                .map_err(|e| e.to_string())?;
            let skipped: BTreeSet<String> = page
                .skipped
                .iter()
                .filter_map(|seq| unreadable.iter().find(|u| u.seq == *seq))
                .filter_map(|u| u.operation)
                .filter_map(|op| self.key_of(index, op))
                .collect();
            let wanted: BTreeSet<String> = want.skipped.iter().cloned().collect();
            if skipped != wanted {
                problems.push(format!(
                    "{} skipped {skipped:?}, want {wanted:?}",
                    want.name
                ));
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }
}
