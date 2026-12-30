//! The wake index (kernel.md, "One mechanism per noun"): one table of (subject, waiting
//! Operation, policy), indexed by subject and, for `time:` subjects, by instant. It is a
//! fold of the log: an admitted `wait` entry adds a waiter, and whatever happens to a
//! subject wakes its waiters the same way, by appending an admitted entry naming the
//! subject. Recovery rebuilds it from the log, and the rebuild equals the index kept
//! incrementally.
//!
//! What happened is part of the fold too: every settlement and every released Lease the
//! log holds. A waiter is told by the step after its subject happened, in its own
//! transaction, so a wait stored after its subject happened still wakes, and a process
//! that stops between a settlement and the wakes it owes delivers them after its restart
//! (rust-workspace.md, "Built in R1 commit 10").
//!
//! A `time:` subject is due on the wall clock the kernel is handed, never on a monotonic
//! timer, which stops while the host sleeps ([`Due`]; durability design, section 4). One
//! that fell due while no daemon ran or the host slept is [`Due::Overdue`]: it fires once,
//! when the daemon next steps, however long ago its instant passed. Due is
//! authority-monotonic: once its wake is in the log the subject is satisfied and leaves the
//! index, so a wall clock set back past its instant cannot fire it again.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use jiff::{SignedDuration, Timestamp};

use crate::entry::{Admitted, Body, Entry, NewEntry, TooLarge};
use crate::id::OperationId;
use crate::state::{TerminalKind, WaitPolicy, WaitSubject};

/// One Operation's wait: its subjects and policy, which have happened, and whether any
/// settled as a failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wait {
    pub subjects: Vec<WaitSubject>,
    pub policy: WaitPolicy,
    pub satisfied: BTreeSet<WaitSubject>,
    // ast-grep-ignore: no-new-state-flag -- debt(flag): with satisfied, one subject enum: Pending, Satisfied, Failed
    pub failed: bool,
}

impl Wait {
    fn woken(&self) -> bool {
        let all = self.subjects.iter().all(|s| self.satisfied.contains(s));
        match self.policy {
            WaitPolicy::Any => !self.satisfied.is_empty(),
            WaitPolicy::AllSettled => all,
            WaitPolicy::FailFast => all || self.failed,
        }
    }
}

/// A waiter whose subject happened: the kernel wakes it by appending an admitted `event`
/// entry naming the subject.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Wake {
    pub operation: OperationId,
    pub subject: WaitSubject,
    // ast-grep-ignore: no-new-state-flag -- ok(flag): the outcome of one event, alone
    pub failed: bool,
}

impl Wake {
    /// The admitted entry that wakes the waiter.
    pub fn entry(&self, now: Timestamp) -> Result<NewEntry, TooLarge> {
        NewEntry::new(
            self.operation,
            now,
            Body::Admitted(Admitted::Event {
                subject: self.subject.clone(),
                failed: self.failed,
            }),
        )
    }
}

/// Where a `time:` subject stands against the wall clock: the due rule. Its transitions are
/// the clock's, read at each step:
///
/// - `Ahead` to `OnTime`: the clock reaches the instant while the daemon runs. The driver
///   reads the wall clock at least every 15 s, so a wake it serves is at most that late.
/// - `Ahead` to `Overdue`: the instant passes while no daemon runs, or while the host
///   sleeps, and the next step reads a clock more than [`Due::OVERDUE_AFTER`] past it.
/// - `OnTime` or `Overdue` to gone: the step appends its wake. The subject is satisfied
///   and leaves the index, so it fires once. A recurring read schedules its next read from
///   the instant it read, so the intervals it missed are owed no reads.
///
/// No transition leads back to `Ahead`: a clock set back finds the fired subject gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    /// Its instant is still to come.
    Ahead,
    /// Its instant came while a daemon ran to see it.
    OnTime,
    /// Its instant passed more than [`Due::OVERDUE_AFTER`] ago: no daemon ran then, or the
    /// host slept through it. It fires once now.
    Overdue { late: SignedDuration },
}

impl Due {
    /// How late a wake is before it counts as overdue: twice the longest the driver waits
    /// before it reads the wall clock again, so a wake a running daemon serves never is.
    pub const OVERDUE_AFTER: SignedDuration = SignedDuration::from_secs(30);

    /// How a subject due at `at` stands at `now`.
    pub fn of(at: Timestamp, now: Timestamp) -> Due {
        if at > now {
            return Due::Ahead;
        }
        let late = now.duration_since(at);
        if late > Due::OVERDUE_AFTER {
            Due::Overdue { late }
        } else {
            Due::OnTime
        }
    }
}

/// A wake the step finds overdue: the waiting Operation, the instant it fell due and how
/// late it fires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Overdue {
    pub operation: OperationId,
    pub at: Timestamp,
    pub late: SignedDuration,
}

/// The index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WakeIndex {
    waits: BTreeMap<OperationId, Wait>,
    by_subject: HashMap<WaitSubject, BTreeSet<OperationId>>,
    by_time: BTreeMap<Timestamp, BTreeSet<OperationId>>,
    /// Ask deadlines parsed once when an `Admitted::Wait { ask: Some(..), .. }` is applied,
    /// indexed by deadline instant so `Kernel::next_wake()` does not scan `core.records`.
    by_ask_deadline: BTreeMap<Timestamp, BTreeSet<OperationId>>,
    ask_deadline_by_op: HashMap<OperationId, Timestamp>,
    /// Subjects that happened, with whether they failed.
    happened: BTreeMap<WaitSubject, bool>,
    /// Leases released by each settled Operation, so `prune_settled` can drop them once evicted.
    released_by: HashMap<OperationId, Vec<crate::id::LeaseId>>,
    /// Subjects kept alive in `happened` past their Operation's eviction because a live waiter
    /// still references them; pruned once the last waiter leaves `by_subject`.
    deferred_prune: BTreeSet<WaitSubject>,
    /// Number of `LeaseReleased` subjects ever pruned (or scheduled for deferred pruning)
    /// due to settled-op eviction. Zero means no `LeaseReleased` subject has ever left
    /// `happened`, so cache misses never need a SQLite fallback scan.
    pruned_leases: usize,
    /// Operations whose result names a failure and that have not settled yet.
    failing: BTreeSet<OperationId>,
    /// Waiters on `operation:<id>:read` whose read recorded a result after they began to
    /// wait. A read's next result happens once per waiter, never for a later wait.
    reads: BTreeSet<Wake>,
}

impl WakeIndex {
    /// The index folded from `entries` in log order.
    pub fn fold<'a>(entries: impl IntoIterator<Item = &'a Entry>) -> WakeIndex {
        let mut index = WakeIndex::default();
        for entry in entries {
            index.apply(entry);
        }
        index
    }

    /// Folds one entry.
    pub fn apply(&mut self, entry: &Entry) {
        match &entry.body {
            Body::Admitted(Admitted::Wait {
                subjects,
                policy,
                ask,
                ..
            }) => {
                self.remove(entry.operation);
                let ask_deadline = ask
                    .as_ref()
                    .and_then(|a| a.get("deadline"))
                    .and_then(serde_json::Value::as_str)
                    .and_then(|d| d.parse::<Timestamp>().ok());
                self.add(
                    entry.operation,
                    Wait {
                        subjects: subjects.clone(),
                        policy: *policy,
                        satisfied: BTreeSet::new(),
                        failed: false,
                    },
                );
                if let Some(deadline) = ask_deadline {
                    self.ask_deadline_by_op.insert(entry.operation, deadline);
                    self.by_ask_deadline
                        .entry(deadline)
                        .or_default()
                        .insert(entry.operation);
                }
            }
            Body::Admitted(Admitted::NextRead { at, cause, .. }) => {
                if *cause != crate::schedule::ReadCause::BudgetEmpty {
                    let subject = WaitSubject::OperationRead(entry.operation);
                    if let Some(waiters) = self.by_subject.get(&subject) {
                        for &waiter in waiters {
                            self.reads.insert(Wake {
                                operation: waiter,
                                subject: subject.clone(),
                                failed: false,
                            });
                        }
                    }
                }
                self.remove(entry.operation);
                self.add(
                    entry.operation,
                    Wait {
                        subjects: vec![
                            WaitSubject::Time(*at),
                            WaitSubject::OperationTrigger(entry.operation),
                        ],
                        policy: WaitPolicy::Any,
                        satisfied: BTreeSet::new(),
                        failed: false,
                    },
                );
            }
            Body::Admitted(admitted) => {
                let failed = matches!(admitted, Admitted::Event { failed: true, .. });
                if let Some(subject) = admitted.satisfies() {
                    self.satisfy(entry.operation, subject, failed);
                }
            }
            // A wait ends when its Operation runs again or settles.
            Body::EffectBegun(_) => self.remove(entry.operation),
            Body::Settled(settled) => {
                self.remove(entry.operation);
                let failed = self.failing.remove(&entry.operation);
                let settled_subject = WaitSubject::OperationSettled(entry.operation);
                self.deferred_prune.remove(&settled_subject);
                self.happened.insert(settled_subject, failed);
                if !settled.leases_released.is_empty() {
                    let tracked = self.released_by.entry(entry.operation).or_default();
                    for lease in &settled.leases_released {
                        let lease_subject = WaitSubject::LeaseReleased(*lease);
                        self.deferred_prune.remove(&lease_subject);
                        self.happened.insert(lease_subject, false);
                        if !tracked.contains(lease) {
                            tracked.push(*lease);
                        }
                    }
                }
            }
            Body::Result(result) => {
                let subject = WaitSubject::OperationRead(entry.operation);
                if let Some(waiters) = self.by_subject.get(&subject) {
                    for &waiter in waiters {
                        self.reads.insert(Wake {
                            operation: waiter,
                            subject: subject.clone(),
                            failed: false,
                        });
                    }
                }
                if result.state == TerminalKind::Succeeded {
                    self.failing.remove(&entry.operation);
                } else {
                    self.failing.insert(entry.operation);
                }
            }
            Body::Accepted(_)
            | Body::Intent(_)
            | Body::Receipt(_)
            | Body::Published(_)
            | Body::Note(_)
            | Body::Resnapshot(_) => {}
        }
    }

    fn add(&mut self, operation: OperationId, wait: Wait) {
        for subject in &wait.subjects {
            self.by_subject
                .entry(subject.clone())
                .or_default()
                .insert(operation);
            if let Some(at) = subject.instant() {
                self.by_time.entry(at).or_default().insert(operation);
            }
        }
        self.waits.insert(operation, wait);
    }

    fn remove(&mut self, operation: OperationId) {
        self.reads.retain(|w| w.operation != operation);
        if let Some(deadline) = self.ask_deadline_by_op.remove(&operation)
            && let Some(waiters) = self.by_ask_deadline.get_mut(&deadline)
        {
            waiters.remove(&operation);
            if waiters.is_empty() {
                self.by_ask_deadline.remove(&deadline);
            }
        }
        let Some(wait) = self.waits.remove(&operation) else {
            return;
        };
        for subject in &wait.subjects {
            if let Some(waiters) = self.by_subject.get_mut(subject) {
                waiters.remove(&operation);
                if waiters.is_empty() {
                    self.by_subject.remove(subject);
                    if self.deferred_prune.remove(subject) {
                        self.happened.remove(subject);
                    }
                }
            }
            if let Some(at) = subject.instant()
                && let Some(waiters) = self.by_time.get_mut(&at)
            {
                waiters.remove(&operation);
                if waiters.is_empty() {
                    self.by_time.remove(&at);
                }
            }
        }
    }

    /// Drops `operation` from `subject`'s row and its instant's, leaving its wait as it is:
    /// the state `crate::faults::forget_wait_row` plants.
    #[cfg(feature = "faults")]
    pub(crate) fn forget_row(&mut self, operation: OperationId, subject: &WaitSubject) {
        if let Some(waiters) = self.by_subject.get_mut(subject) {
            waiters.remove(&operation);
        }
        if let Some(at) = subject.instant()
            && let Some(waiters) = self.by_time.get_mut(&at)
        {
            waiters.remove(&operation);
        }
    }

    /// Records that `subject` happened to `operation`'s wait; a wait whose policy is then
    /// satisfied leaves the index.
    fn satisfy(&mut self, operation: OperationId, subject: &WaitSubject, failed: bool) {
        let Some(wait) = self.waits.get_mut(&operation) else {
            return;
        };
        if !wait.subjects.contains(subject) {
            return;
        }
        wait.satisfied.insert(subject.clone());
        wait.failed |= failed;
        self.reads
            .retain(|w| !(w.operation == operation && &w.subject == subject));
        if wait.woken() {
            self.remove(operation);
        } else if let Some(at) = subject.instant()
            && let Some(waiters) = self.by_time.get_mut(&at)
        {
            // Keep `next_wake()` and `due()` in agreement: a satisfied `time:` subject
            // inside an unwoken multi-subject wait must not linger in `by_time`.
            waiters.remove(&operation);
            if waiters.is_empty() {
                self.by_time.remove(&at);
            }
        }
    }

    /// Every waiter whose subject happened and that has not been told, as the wakes to
    /// append, in Operation order.
    pub fn pending(&self) -> Vec<Wake> {
        self.waits
            .iter()
            .flat_map(|(&operation, wait)| {
                wait.subjects
                    .iter()
                    .filter(|s| !wait.satisfied.contains(*s))
                    .filter_map(move |s| {
                        self.happened.get(s).map(|&failed| Wake {
                            operation,
                            subject: s.clone(),
                            failed,
                        })
                    })
            })
            .chain(self.reads.iter().cloned())
            .collect()
    }

    /// Whether [`Self::pending`] would return at least one wake, without allocating.
    pub(crate) fn has_pending(&self) -> bool {
        !self.reads.is_empty()
            || self.waits.values().any(|wait| {
                wait.subjects
                    .iter()
                    .any(|s| !wait.satisfied.contains(s) && self.happened.contains_key(s))
            })
    }

    /// The Operations whose wait names `subject` and has not been told of it.
    pub fn waiting_on(&self, subject: &WaitSubject) -> Vec<OperationId> {
        self.by_subject
            .get(subject)
            .map(|waiters| waiters.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Whether `subject` happened, and whether it failed.
    pub fn happened(&self, subject: &WaitSubject) -> Option<bool> {
        self.happened.get(subject).copied()
    }

    /// Hydrates a previously evicted historical subject back into `happened` for a late
    /// waiter and marks it in `deferred_prune` so it is pruned again once the waiter leaves.
    pub(crate) fn hydrate_evicted_happened(&mut self, subject: WaitSubject, failed: bool) {
        if !self.happened.contains_key(&subject) {
            self.happened.insert(subject.clone(), failed);
            if self.by_subject.contains_key(&subject) {
                self.deferred_prune.insert(subject);
            }
        }
    }

    /// Whether any `LeaseReleased` subject has ever been evicted from `happened`.
    pub(crate) fn has_pruned_leases(&self) -> bool {
        self.pruned_leases > 0
    }

    /// Prunes settled-history entries for an evicted Operation from `happened`.
    /// Any subject still referenced by a live waiter in `by_subject` is deferred until the
    /// last waiter leaves so late/unprocessed wakes are never dropped.
    pub(crate) fn prune_settled(&mut self, operation: OperationId) {
        let settled_subject = WaitSubject::OperationSettled(operation);
        if self.by_subject.contains_key(&settled_subject) {
            self.deferred_prune.insert(settled_subject);
        } else {
            self.happened.remove(&settled_subject);
            self.deferred_prune.remove(&settled_subject);
        }
        if let Some(leases) = self.released_by.remove(&operation) {
            for lease in leases {
                let lease_subject = WaitSubject::LeaseReleased(lease);
                self.pruned_leases = self.pruned_leases.saturating_add(1);
                if self.by_subject.contains_key(&lease_subject) {
                    self.deferred_prune.insert(lease_subject);
                } else {
                    self.happened.remove(&lease_subject);
                    self.deferred_prune.remove(&lease_subject);
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn happened_len(&self) -> usize {
        self.happened.len()
    }

    #[cfg(test)]
    pub(crate) fn released_by_len(&self) -> usize {
        self.released_by.len()
    }

    #[cfg(test)]
    pub(crate) fn deferred_prune_len(&self) -> usize {
        self.deferred_prune.len()
    }

    #[cfg(test)]
    pub(crate) fn waits_len(&self) -> usize {
        self.waits.len()
    }

    #[cfg(test)]
    pub(crate) fn by_subject_len(&self) -> usize {
        self.by_subject.len()
    }

    #[cfg(test)]
    pub(crate) fn by_time_len(&self) -> usize {
        self.by_time.len()
    }

    #[cfg(test)]
    pub(crate) fn by_ask_deadline_len(&self) -> usize {
        self.by_ask_deadline.len()
    }

    /// The `time:` subjects due at `now`, earliest first.
    pub fn due(&self, now: Timestamp) -> impl Iterator<Item = Wake> + '_ {
        self.by_time
            .range(..=now)
            .flat_map(|(at, operations)| {
                operations.iter().map(move |&operation| Wake {
                    operation,
                    subject: WaitSubject::Time(*at),
                    failed: false,
                })
            })
            .filter(|wake| {
                self.waits
                    .get(&wake.operation)
                    .is_some_and(|w| !w.satisfied.contains(&wake.subject))
            })
    }

    /// The `time:` subjects due at `now` that are [`Due::Overdue`], earliest first: the
    /// work a daemon that was down or asleep finds owed when it next steps.
    pub fn overdue(&self, now: Timestamp) -> Vec<Overdue> {
        self.due(now)
            .filter_map(|wake| {
                let WaitSubject::Time(at) = wake.subject else {
                    return None;
                };
                match Due::of(at, now) {
                    Due::Overdue { late } => Some(Overdue {
                        operation: wake.operation,
                        at,
                        late,
                    }),
                    Due::Ahead | Due::OnTime => None,
                }
            })
            .collect()
    }

    /// The earliest stored wake instant.
    pub fn next_wake(&self) -> Option<Timestamp> {
        self.by_time.keys().next().copied()
    }

    /// The stored ask deadline for `operation`, if it waits on one with a valid deadline.
    pub(crate) fn ask_deadline(&self, operation: OperationId) -> Option<Timestamp> {
        self.ask_deadline_by_op.get(&operation).copied()
    }

    /// The earliest stored ask deadline for which `keep` accepts the waiting Operation.
    pub(crate) fn next_ask_deadline(
        &self,
        mut keep: impl FnMut(OperationId) -> bool,
    ) -> Option<Timestamp> {
        for (&at, ops) in &self.by_ask_deadline {
            if ops.iter().copied().any(&mut keep) {
                return Some(at);
            }
        }
        None
    }

    /// An Operation's wait, if it waits.
    pub fn wait(&self, operation: OperationId) -> Option<&Wait> {
        self.waits.get(&operation)
    }

    /// Every waiting Operation.
    pub fn waiting(&self) -> impl Iterator<Item = OperationId> + '_ {
        self.waits.keys().copied()
    }

    /// Whether every subject a waiter waits on is indexed by subject, and every `time:`
    /// subject by instant: the invariant the scenario runner checks.
    pub fn indexes_every_subject(&self) -> bool {
        self.waits.keys().all(|op| self.indexes_subjects_of(*op))
    }

    /// Whether every subject `op` waits on, if it waits, is indexed by subject, and every
    /// unsatisfied `time:` subject by instant: [`WakeIndex::indexes_every_subject`] for one waiter.
    pub(crate) fn indexes_subjects_of(&self, op: OperationId) -> bool {
        self.waits.get(&op).is_none_or(|wait| {
            wait.subjects.iter().all(|s| {
                self.by_subject.get(s).is_some_and(|w| w.contains(&op))
                    && (wait.satisfied.contains(s)
                        || s.instant().is_none_or(|at| {
                            self.by_time.get(&at).is_some_and(|w| w.contains(&op))
                        }))
            })
        })
    }
}

/// Parses `capability:<capability>:<resource>:settled` from an external wait subject.
fn capability_resource_settled(subject: &WaitSubject) -> Option<(&str, &str)> {
    let WaitSubject::External(ext) = subject else {
        return None;
    };
    let rest = ext.as_str().strip_prefix("capability:")?;
    let body = rest.strip_suffix(":settled")?;
    let (capability, resource) = body.split_once(':')?;
    if capability.is_empty() || resource.is_empty() {
        return None;
    }
    Some((capability, resource))
}

/// Wakes every Operation waiting on `capability:<capability>:<resource>:settled` for a
/// resource of `operation` when `operation` settles `succeeded`, in the same transaction as
/// its settlement.
pub(crate) fn settled_resource_wakes(
    core: &crate::kernel::Core,
    operation: OperationId,
    state: TerminalKind,
    now: Timestamp,
) -> Result<Vec<NewEntry>, TooLarge> {
    if state != TerminalKind::Succeeded {
        return Ok(Vec::new());
    }
    let Some(record) = core.records.get(&operation) else {
        return Ok(Vec::new());
    };
    let Some(decl) = core.decl_for(record) else {
        return Ok(Vec::new());
    };
    let mut seen = BTreeSet::new();
    let mut entries = Vec::new();
    for resource in crate::pipeline::resources(core, &decl, &record.arguments, &record.context) {
        let Ok(subject) =
            format!("capability:{}:{resource}:settled", record.capability).parse::<WaitSubject>()
        else {
            continue;
        };
        for waiter in core.wake.waiting_on(&subject) {
            if waiter != operation
                && !core.pending_for(waiter)
                && seen.insert((waiter, subject.clone()))
            {
                entries.push(NewEntry::new(
                    waiter,
                    now,
                    Body::Admitted(Admitted::Event {
                        subject: subject.clone(),
                        failed: false,
                    }),
                )?);
            }
        }
    }
    Ok(entries)
}

/// The wait entry for a handler's [`crate::interaction::Await`], plus an immediate event
/// when the handler waits on `capability:<capability>:<resource>:settled` or
/// `WaitSubject::OperationRead(read_id)` and the awaited event already happened after this
/// step began (`begun`).
pub(crate) fn await_entries(
    core: &crate::kernel::Core,
    operation: OperationId,
    wait: crate::interaction::Await,
    begun: Option<crate::cursor::Seq>,
    now: Timestamp,
) -> Result<Vec<NewEntry>, TooLarge> {
    let already = begun.is_some_and(|seq| {
        settled_resource_since(core, &wait.on, seq) || operation_read_since(core, &wait.on, seq)
    });
    let subject = wait.on.clone();
    let mut entries = vec![NewEntry::new(
        operation,
        now,
        Body::Admitted(Admitted::Wait {
            subjects: vec![wait.on, WaitSubject::Time(wait.until)],
            policy: WaitPolicy::Any,
            until: Some(wait.until),
            ask: None,
            interaction: None,
            deadline: None,
            purpose: wait.purpose,
        }),
    )?];
    if already {
        entries.push(NewEntry::new(
            operation,
            now,
            Body::Admitted(Admitted::Event {
                subject,
                failed: false,
            }),
        )?);
    }
    Ok(entries)
}

fn operation_read_since(
    core: &crate::kernel::Core,
    subject: &WaitSubject,
    since: crate::cursor::Seq,
) -> bool {
    let WaitSubject::OperationRead(read_id) = subject else {
        return false;
    };
    if core.records.journal(read_id).is_some_and(|journal| {
        journal.iter().any(|entry| {
            entry.seq > since
                && match &entry.body {
                    Body::Result(_) => true,
                    Body::Admitted(Admitted::NextRead { cause, .. }) => {
                        *cause != crate::schedule::ReadCause::BudgetEmpty
                    }
                    Body::Accepted(_)
                    | Body::Intent(_)
                    | Body::Admitted(_)
                    | Body::EffectBegun(_)
                    | Body::Receipt(_)
                    | Body::Published(_)
                    | Body::Settled(_)
                    | Body::Note(_)
                    | Body::Resnapshot(_) => false,
                }
        })
    }) {
        return true;
    }
    core.operation_of(*read_id)
        .is_some_and(|r| (r.result.is_some() || r.settled()) && r.last.seq > since)
}

fn settled_resource_since(
    core: &crate::kernel::Core,
    subject: &WaitSubject,
    since: crate::cursor::Seq,
) -> bool {
    let Some((capability, resource)) = capability_resource_settled(subject) else {
        return false;
    };
    core.records.values().any(|record| {
        record.state == crate::state::OperationState::Settled(crate::state::Terminal::Succeeded)
            && record.capability.as_str() == capability
            && record.last.seq > since
            && core.decl_for(record).is_some_and(|decl| {
                crate::pipeline::resources(core, &decl, &record.arguments, &record.context)
                    .iter()
                    .any(|res| res == resource)
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cursor::Seq;
    use crate::id::{IdSource, RngIds};
    use proptest::prelude::*;

    fn at(minutes: i64) -> Timestamp {
        "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap()
            + jiff::SignedDuration::from_mins(minutes)
    }

    fn entry(seq: u64, operation: OperationId, body: Body) -> Entry {
        Entry {
            seq: Seq::new(seq),
            operation,
            at: at(0),
            body,
        }
    }

    fn wait(subjects: Vec<WaitSubject>, policy: WaitPolicy) -> Body {
        Body::Admitted(Admitted::Wait {
            subjects,
            policy,
            until: None,
            ask: None,
            interaction: None,
            deadline: None,
            purpose: None,
        })
    }

    fn event(subject: WaitSubject, failed: bool) -> Body {
        Body::Admitted(Admitted::Event { subject, failed })
    }

    #[test]
    fn a_time_subject_is_due_at_its_instant_and_an_event_wakes_its_waiter() {
        let mut ids = RngIds::seeded(3);
        let parent = OperationId::from_parts(at(0), ids.random());
        let child = OperationId::from_parts(at(0), ids.random());
        let settled = WaitSubject::OperationSettled(child);
        let poll = WaitSubject::Time(at(10));
        let mut index = WakeIndex::default();
        index.apply(&entry(
            1,
            parent,
            wait(vec![settled.clone(), poll.clone()], WaitPolicy::Any),
        ));
        assert_eq!(index.next_wake(), Some(at(10)));
        assert!(index.due(at(9)).next().is_none());
        let due: Vec<Wake> = index.due(at(10)).collect();
        assert_eq!(due[0].subject, poll);
        assert!(index.pending().is_empty(), "nothing happened yet");
        index.apply(&entry(
            2,
            child,
            Body::Settled(crate::entry::Settled {
                leases_released: vec![],
                resource_generation: None,
            }),
        ));
        assert_eq!(index.happened(&settled), Some(false));
        let pending = index.pending();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].operation, parent);
        let wake = pending[0].entry(at(5)).unwrap();
        index.apply(&wake.at_seq(Seq::new(3)));
        assert!(
            index.wait(parent).is_none(),
            "any wakes on the first subject"
        );
        assert_eq!(index.next_wake(), None);
        assert!(index.pending().is_empty(), "a waiter is told once");
    }

    #[test]
    fn a_time_subject_is_due_on_the_wall_clock_overdue_past_its_bound_and_fires_once() {
        let mut ids = RngIds::seeded(11);
        let waiter = OperationId::from_parts(at(0), ids.random());
        assert_eq!(Due::of(at(10), at(9)), Due::Ahead);
        assert_eq!(Due::of(at(10), at(10)), Due::OnTime);
        assert_eq!(
            Due::of(at(10), at(10) + Due::OVERDUE_AFTER),
            Due::OnTime,
            "a wake at the bound is on time"
        );
        assert_eq!(
            Due::of(at(10), at(70)),
            Due::Overdue {
                late: SignedDuration::from_hours(1)
            }
        );

        // The host sleeps from minute 1 to minute 70 over a wait due at minute 10.
        let subject = WaitSubject::Time(at(10));
        let mut index = WakeIndex::default();
        index.apply(&entry(
            1,
            waiter,
            wait(vec![subject.clone()], WaitPolicy::Any),
        ));
        assert!(index.overdue(at(1)).is_empty());
        let overdue = index.overdue(at(70));
        assert_eq!(
            overdue,
            vec![Overdue {
                operation: waiter,
                at: at(10),
                late: SignedDuration::from_hours(1)
            }]
        );
        let due: Vec<Wake> = index.due(at(70)).collect();
        assert_eq!(due.len(), 1, "one wake, however late");
        index.apply(&due[0].entry(at(70)).unwrap().at_seq(Seq::new(2)));

        // The wall clock is set back past the instant, then runs on: the wait fired once.
        for now in [at(5), at(10), at(70), at(500)] {
            assert!(index.due(now).next().is_none(), "fired again at {now}");
        }
        assert_eq!(index.next_wake(), None);
    }

    #[test]
    fn a_read_subject_wakes_only_the_waiters_before_the_reads_next_result() {
        let mut ids = RngIds::seeded(7);
        let waiter = OperationId::from_parts(at(0), ids.random());
        let late = OperationId::from_parts(at(0), ids.random());
        let read = OperationId::from_parts(at(0), ids.random());
        let result = || {
            Body::Result(crate::entry::ResultRecorded {
                state: TerminalKind::Succeeded,
                summary: String::new(),
                artifacts: Vec::new(),
                error: None,
                last_entry: None,
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output: Default::default(),
            })
        };
        let subject = WaitSubject::OperationRead(read);
        let mut index = WakeIndex::default();
        index.apply(&entry(1, read, result()));
        index.apply(&entry(
            2,
            waiter,
            wait(
                vec![subject.clone(), WaitSubject::Time(at(10))],
                WaitPolicy::Any,
            ),
        ));
        assert!(
            index.pending().is_empty(),
            "a read before the wait is not its next result"
        );
        index.apply(&entry(3, read, result()));
        index.apply(&entry(
            4,
            late,
            wait(vec![subject.clone()], WaitPolicy::Any),
        ));
        let pending = index.pending();
        assert_eq!(pending.len(), 1, "{pending:?}");
        assert_eq!(
            (pending[0].operation, &pending[0].subject),
            (waiter, &subject)
        );
        let wake = pending[0].entry(at(5)).unwrap();
        index.apply(&wake.at_seq(Seq::new(5)));
        assert!(index.wait(waiter).is_none());
        assert!(index.pending().is_empty(), "a waiter is told once");
        assert!(
            index.wait(late).is_some(),
            "the later waiter waits for the next read"
        );
        let entries = [
            entry(1, read, result()),
            entry(
                2,
                waiter,
                wait(
                    vec![subject.clone(), WaitSubject::Time(at(10))],
                    WaitPolicy::Any,
                ),
            ),
            entry(3, read, result()),
            entry(4, late, wait(vec![subject], WaitPolicy::Any)),
            wake.at_seq(Seq::new(5)),
        ];
        assert_eq!(
            WakeIndex::fold(&entries),
            index,
            "the rebuild equals the index kept"
        );
    }

    #[test]
    fn a_wait_stored_after_its_subject_happened_is_still_woken() {
        let mut ids = RngIds::seeded(5);
        let waiter = OperationId::from_parts(at(0), ids.random());
        let child = OperationId::from_parts(at(0), ids.random());
        let mut index = WakeIndex::default();
        index.apply(&entry(
            1,
            child,
            Body::Result(crate::entry::ResultRecorded {
                state: TerminalKind::Failed,
                summary: String::new(),
                artifacts: Vec::new(),
                error: None,
                last_entry: None,
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output: Default::default(),
            }),
        ));
        index.apply(&entry(
            2,
            child,
            Body::Settled(crate::entry::Settled {
                leases_released: vec![],
                resource_generation: None,
            }),
        ));
        index.apply(&entry(
            3,
            waiter,
            wait(
                vec![WaitSubject::OperationSettled(child)],
                WaitPolicy::FailFast,
            ),
        ));
        let pending = index.pending();
        assert_eq!(pending.len(), 1);
        assert!(pending[0].failed, "the settlement was a failure");
    }

    #[test]
    fn fail_fast_wakes_on_the_first_failure_and_all_settled_waits_for_every_subject() {
        let mut ids = RngIds::seeded(4);
        let parent = OperationId::from_parts(at(0), ids.random());
        let a = WaitSubject::OperationSettled(OperationId::from_parts(at(0), ids.random()));
        let b = WaitSubject::OperationSettled(OperationId::from_parts(at(0), ids.random()));
        for (policy, failed, woken) in [
            (WaitPolicy::FailFast, true, true),
            (WaitPolicy::FailFast, false, false),
            (WaitPolicy::AllSettled, true, false),
        ] {
            let mut index = WakeIndex::default();
            index.apply(&entry(1, parent, wait(vec![a.clone(), b.clone()], policy)));
            index.apply(&entry(2, parent, event(a.clone(), failed)));
            assert_eq!(index.wait(parent).is_none(), woken, "{policy:?} {failed}");
        }
    }

    #[test]
    fn capability_resource_settled_parses_only_valid_capability_settled_subjects() {
        let valid: WaitSubject = "capability:pool.return.v1:op_01JBQB3C4D5E6F7G8H9J0K1M2N:settled"
            .parse()
            .expect("valid external subject");
        assert_eq!(
            capability_resource_settled(&valid),
            Some(("pool.return.v1", "op_01JBQB3C4D5E6F7G8H9J0K1M2N"))
        );

        let with_colon: WaitSubject = "capability:machine.stop.v1:docker:eval-1:settled"
            .parse()
            .expect("valid external subject with colon in resource");
        assert_eq!(
            capability_resource_settled(&with_colon),
            Some(("machine.stop.v1", "docker:eval-1"))
        );

        for ignored in [
            "capability:pool.return.v1:ready",
            "capability:pool.return.v1:settled",
            "capability::op_1:settled",
            "capability:pool.return.v1::settled",
            "event:pool.return.v1:op_1:settled",
        ] {
            let subject: WaitSubject = ignored.parse().expect("valid external subject");
            assert_eq!(capability_resource_settled(&subject), None, "{ignored}");
        }
        assert_eq!(capability_resource_settled(&WaitSubject::Time(at(0))), None);
    }

    #[test]
    fn await_entries_emits_immediate_event_when_operation_read_finished_after_begun() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wake-op-read.sqlite");
        let now = at(0);
        let schema = crate::schema::SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();
        let cap_a = crate::principal::CapabilityName::new("test.read.a.v1").unwrap();
        let cap_b = crate::principal::CapabilityName::new("test.read.b.v1").unwrap();
        struct Noop;
        impl crate::effect::Execute for Noop {
            fn execute<'a>(
                &'a self,
                _call: crate::effect::EffectCall<'a>,
            ) -> crate::effect::EffectFuture<'a, Result<crate::effect::Receipt, crate::EffectError>>
            {
                Box::pin(async {
                    Ok(crate::effect::Receipt {
                        provider: "test".into(),
                        native: serde_json::json!({}),
                        output: serde_json::Map::new(),
                        summary: "ok".into(),
                        resource_generation: None,
                    })
                })
            }
        }
        let mut reg = crate::registry::RegistryBuilder::new(1);
        for cap in [&cap_a, &cap_b] {
            reg.register(crate::registry::CapabilityDecl::new(
                cap.clone(),
                schema.clone(),
                schema.clone(),
                crate::effect::Effect::RepeatableRead(std::sync::Arc::new(Noop)),
                "test",
            ))
            .unwrap();
        }
        let policy = crate::policy::Policy {
            layers: vec![
                crate::policy::Layer::parse(
                    "user",
                    "layer: user\nversion: 1\nstatements:\n  - {id: allow, when: {action: '*'}, effect: allow}\n",
                )
                .unwrap(),
            ],
            ceilings: std::collections::BTreeMap::new(),
            saved: crate::policy::Saved::new("saved", Vec::new()).unwrap(),
            evaluator: sw_digest::digest("{}").unwrap(),
        };
        let (mut kernel, _) = crate::kernel::Kernel::open(
            &path,
            reg.build().unwrap(),
            policy,
            crate::kernel::KernelConfig::default(),
            Box::new(RngIds::seeded(33)),
            now,
        )
        .unwrap();

        let status_op = kernel
            .submit(
                crate::intent::Intent {
                    principal: "example@mac".parse().unwrap(),
                    delegation: None,
                    parent: None,
                    key: crate::principal::IntentKey::new("status-read").unwrap(),
                    capability: cap_a,
                    arguments: serde_json::json!({}),
                    expires: None,
                    preconditions: Vec::new(),
                    context: Default::default(),
                },
                now,
            )
            .unwrap()
            .operation();
        let dep_op = kernel
            .submit(
                crate::intent::Intent {
                    principal: "example@mac".parse().unwrap(),
                    delegation: None,
                    parent: None,
                    key: crate::principal::IntentKey::new("dep-read").unwrap(),
                    capability: cap_b,
                    arguments: serde_json::json!({}),
                    expires: None,
                    preconditions: Vec::new(),
                    context: Default::default(),
                },
                now,
            )
            .unwrap()
            .operation();

        // Both operations begin; dep_op records EffectBegun at `begun_seq`.
        let step = kernel.step(now).unwrap();
        let status_req = step
            .effects
            .iter()
            .find(|e| e.attempt.operation == status_op)
            .cloned()
            .expect("status effect");
        let begun_seq = crate::views::began(kernel.journal(dep_op));
        assert!(begun_seq.is_some());

        // status_op completes and commits Body::Result at seq' > begun_seq BEFORE dep_op awaits.
        kernel
            .effect_done(
                crate::effect::EffectDone {
                    attempt: status_req.attempt,
                    outcome: crate::effect::EffectOutcome::Ran(Ok(crate::effect::Receipt {
                        provider: "test".into(),
                        native: serde_json::json!({}),
                        output: serde_json::Map::new(),
                        summary: "done".into(),
                        resource_generation: None,
                    })),
                },
                now,
            )
            .unwrap();

        // Now dep_op returns Await { on: OperationRead(status_op) }: await_entries MUST emit
        // both Admitted::Wait AND an immediate Admitted::Event so dep_op does not sleep 5m!
        let entries = await_entries(
            &kernel.core,
            dep_op,
            crate::interaction::Await {
                on: WaitSubject::OperationRead(status_op),
                until: at(5),
                purpose: None,
            },
            begun_seq,
            now,
        )
        .unwrap();
        assert_eq!(
            entries.len(),
            2,
            "expected Wait + immediate Event: {entries:?}"
        );
        assert!(matches!(
            &entries[1].body,
            Body::Admitted(Admitted::Event {
                subject,
                failed: false
            }) if *subject == WaitSubject::OperationRead(status_op)
        ));
    }

    #[test]
    fn has_pending_tracks_pending_wakes_without_dropping_history() {
        let mut ids = RngIds::seeded(42);
        let op1 = OperationId::from_parts(at(0), ids.random());
        let op2 = OperationId::from_parts(at(0), ids.random());
        let waiter = OperationId::from_parts(at(0), ids.random());
        let late_waiter = OperationId::from_parts(at(0), ids.random());
        let mut index = WakeIndex::default();
        assert!(!index.has_pending());
        index.apply(&entry(
            1,
            op1,
            Body::Settled(crate::entry::Settled {
                leases_released: vec![],
                resource_generation: None,
            }),
        ));
        index.apply(&entry(
            2,
            op2,
            Body::Settled(crate::entry::Settled {
                leases_released: vec![],
                resource_generation: None,
            }),
        ));
        assert!(!index.has_pending());
        index.apply(&entry(
            3,
            waiter,
            wait(vec![WaitSubject::OperationSettled(op2)], WaitPolicy::Any),
        ));
        assert!(index.has_pending());
        assert_eq!(index.pending().len(), 1);
        index.satisfy(waiter, &WaitSubject::OperationSettled(op2), false);
        assert!(!index.has_pending());
        // Historical settlements remain intact for late waiters.
        assert_eq!(
            index.happened(&WaitSubject::OperationSettled(op1)),
            Some(false)
        );
        assert_eq!(
            index.happened(&WaitSubject::OperationSettled(op2)),
            Some(false)
        );
        index.apply(&entry(
            4,
            late_waiter,
            wait(vec![WaitSubject::OperationSettled(op1)], WaitPolicy::Any),
        ));
        assert!(index.has_pending());
        assert_eq!(index.pending().len(), 1);
    }

    #[test]
    fn satisfied_time_subject_in_multi_subject_wait_does_not_linger_in_next_wake() {
        let mut ids = RngIds::seeded(17);
        let waiter = OperationId::from_parts(at(0), ids.random());
        let other = OperationId::from_parts(at(0), ids.random());
        let time_subject = WaitSubject::Time(at(5));
        let settled_subject = WaitSubject::OperationSettled(other);
        let later_time = WaitSubject::Time(at(20));

        for policy in [WaitPolicy::AllSettled, WaitPolicy::FailFast] {
            let mut index = WakeIndex::default();
            let log = [
                entry(
                    1,
                    waiter,
                    wait(
                        vec![
                            time_subject.clone(),
                            settled_subject.clone(),
                            later_time.clone(),
                        ],
                        policy,
                    ),
                ),
                entry(2, waiter, event(time_subject.clone(), false)),
            ];
            index.apply(&log[0]);
            assert_eq!(index.next_wake(), Some(at(5)));
            index.apply(&log[1]);

            assert!(index.wait(waiter).is_some(), "still waiting on {policy:?}");
            assert!(
                index.due(at(10)).next().is_none(),
                "time wake already satisfied"
            );
            assert_eq!(
                index.next_wake(),
                Some(at(20)),
                "satisfied time subject must leave by_time so next_wake() and due() agree"
            );
            assert!(index.indexes_every_subject());
            assert_eq!(WakeIndex::fold(&log), index);
        }

        // With no remaining time subject, next_wake() must become None (never <= now).
        let mut index = WakeIndex::default();
        let log = [
            entry(
                1,
                waiter,
                wait(
                    vec![time_subject.clone(), settled_subject],
                    WaitPolicy::AllSettled,
                ),
            ),
            entry(2, waiter, event(time_subject, false)),
        ];
        index.apply(&log[0]);
        index.apply(&log[1]);
        assert!(index.wait(waiter).is_some());
        assert!(index.due(at(10)).next().is_none());
        assert_eq!(index.next_wake(), None);
        assert!(index.indexes_every_subject());
        assert_eq!(WakeIndex::fold(&log), index);
    }

    #[test]
    fn ask_deadline_index_tracks_wait_replacement_and_removal() {
        let mut ids = RngIds::seeded(23);
        let op1 = OperationId::from_parts(at(0), ids.random());
        let op2 = OperationId::from_parts(at(0), ids.random());
        let ask_wait = |deadline: Timestamp, attempt: u32| {
            let attempt =
                crate::attempt::AttemptNo::new(std::num::NonZeroU32::new(attempt).unwrap());
            Body::Admitted(Admitted::Wait {
                subjects: vec![WaitSubject::Attempt(op1, attempt)],
                policy: WaitPolicy::Any,
                until: None,
                ask: Some(serde_json::json!({ "deadline": deadline })),
                interaction: None,
                deadline: None,
                purpose: None,
            })
        };
        let mut index = WakeIndex::default();
        index.apply(&entry(1, op1, ask_wait(at(10), 1)));
        index.apply(&entry(2, op2, ask_wait(at(20), 1)));
        assert_eq!(index.ask_deadline(op1), Some(at(10)));
        assert_eq!(index.ask_deadline(op2), Some(at(20)));
        assert_eq!(index.next_ask_deadline(|_| true), Some(at(10)));
        assert_eq!(index.next_ask_deadline(|op| op != op1), Some(at(20)));

        // Replacing op1's wait updates its deadline in place.
        index.apply(&entry(3, op1, ask_wait(at(30), 2)));
        assert_eq!(index.ask_deadline(op1), Some(at(30)));
        assert_eq!(index.next_ask_deadline(|_| true), Some(at(20)));

        // Settling op2 removes its deadline.
        index.apply(&entry(
            4,
            op2,
            Body::Settled(crate::entry::Settled {
                leases_released: vec![],
                resource_generation: None,
            }),
        ));
        assert_eq!(index.ask_deadline(op2), None);
        assert_eq!(index.next_ask_deadline(|_| true), Some(at(30)));
    }

    // ast-grep-ignore: proptest-names-an-invariant -- debt(invariant): indexes_every_subject is the invariant every_wait_subject_indexed; to name it
    proptest! {
        #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

        /// The index rebuilt from the log equals the index kept entry by entry, and it
        /// always indexes every subject a waiter waits on.
        #[test]
        fn the_rebuild_equals_the_incremental_index(
            script in prop::collection::vec((0..4usize, 0..4u8, prop::collection::vec(0..6usize, 1..3), any::<bool>()), 1..40)
        ) {
            let mut ids = RngIds::seeded(9);
            let ops: Vec<OperationId> = (0..4).map(|_| OperationId::from_parts(at(0), ids.random())).collect();
            let subjects: Vec<WaitSubject> = (0..6)
                .map(|i| if i < 3 { WaitSubject::OperationSettled(ops[i]) } else { WaitSubject::Time(at(i as i64)) })
                .collect();
            let mut incremental = WakeIndex::default();
            let mut log = Vec::new();
            for (n, (op, kind, picks, failed)) in script.into_iter().enumerate() {
                let operation = ops[op];
                let chosen: Vec<WaitSubject> = picks.iter().map(|&i| subjects[i].clone()).collect();
                let body = match kind {
                    0 => wait(chosen, if failed { WaitPolicy::FailFast } else { WaitPolicy::Any }),
                    1 => event(chosen[0].clone(), failed),
                    2 => wait(chosen, WaitPolicy::AllSettled),
                    _ => Body::Settled(crate::entry::Settled { leases_released: vec![], resource_generation: None }),
                };
                let e = entry(n as u64 + 1, operation, body);
                incremental.apply(&e);
                log.push(e);
                prop_assert!(incremental.indexes_every_subject());
                if let Some(t) = incremental.next_wake() {
                    prop_assert!(incremental.due(t).next().is_some());
                }
            }
            prop_assert_eq!(WakeIndex::fold(&log), incremental);
        }
    }

    #[test]
    fn prune_settled_defers_while_waiter_lives_then_cleans_happened() {
        let mut ids = RngIds::seeded(77);
        let settled_op = OperationId::from_parts(at(0), ids.random());
        let waiter = OperationId::from_parts(at(0), ids.random());
        let lease = crate::id::LeaseId::from_parts(at(0), ids.random());
        let settled_subject = WaitSubject::OperationSettled(settled_op);
        let lease_subject = WaitSubject::LeaseReleased(lease);

        let mut index = WakeIndex::default();
        index.apply(&entry(
            1,
            waiter,
            wait(
                vec![settled_subject.clone(), lease_subject.clone()],
                WaitPolicy::AllSettled,
            ),
        ));
        index.apply(&entry(
            2,
            settled_op,
            Body::Settled(crate::entry::Settled {
                leases_released: vec![lease],
                resource_generation: None,
            }),
        ));

        // Evicting settled_op while waiter still references both subjects defers pruning.
        index.prune_settled(settled_op);
        assert_eq!(index.happened(&settled_subject), Some(false));
        assert_eq!(index.happened(&lease_subject), Some(false));
        assert_eq!(index.deferred_prune_len(), 2);

        // Waking the waiter drains both subjects from happened and deferred_prune.
        index.apply(&entry(3, waiter, event(settled_subject.clone(), false)));
        index.apply(&entry(4, waiter, event(lease_subject.clone(), false)));
        assert_eq!(index.happened_len(), 0);
        assert_eq!(index.released_by_len(), 0);
        assert_eq!(index.deferred_prune_len(), 0);
    }

    #[test]
    fn prune_settled_cleans_all_lease_generations_after_reopen() {
        let mut ids = RngIds::seeded(43);
        let op = OperationId::from_parts(at(0), ids.random());
        let lease_a = crate::id::LeaseId::from_parts(at(0), ids.random());
        let lease_b = crate::id::LeaseId::from_parts(at(0), ids.random());
        let mut index = WakeIndex::default();

        index.apply(&entry(
            1,
            op,
            Body::Settled(crate::entry::Settled {
                resource_generation: None,
                leases_released: vec![lease_a],
            }),
        ));
        index.apply(&entry(
            2,
            op,
            Body::Settled(crate::entry::Settled {
                resource_generation: None,
                leases_released: vec![lease_b],
            }),
        ));
        assert_eq!(
            index.happened(&WaitSubject::LeaseReleased(lease_a)),
            Some(false)
        );
        assert_eq!(
            index.happened(&WaitSubject::LeaseReleased(lease_b)),
            Some(false)
        );

        index.prune_settled(op);
        assert_eq!(index.happened(&WaitSubject::OperationSettled(op)), None);
        assert_eq!(index.happened(&WaitSubject::LeaseReleased(lease_a)), None);
        assert_eq!(index.happened(&WaitSubject::LeaseReleased(lease_b)), None);
        assert_eq!(index.happened_len(), 0);
        assert_eq!(index.released_by_len(), 0);
    }
}
