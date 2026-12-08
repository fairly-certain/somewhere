//! The five statechart models' safety rules as checks over journals (rust-r2.md, "The
//! statechart rules against the Rust daemon"; the models and their `.cfg` files are in
//! `spec/`). TLC proves the models in `make statecharts`;
//! these checks hold the daemon to the same rules.
//!
//! Every rule a model's `.cfg` names is one [`Rule`], 46 in all: ten for ClientIntent,
//! twelve for CoreLifetime, seven for ObservationFlow, ten for OperationFlow and seven for
//! TicketFlow. [`Rule::check`] matches every rule to its predicate, so a rule without one
//! does not compile, and a test reads the `.cfg` files, so a model rule without a [`Rule`]
//! fails the build.
//!
//! A predicate reads what a run leaves:
//!
//! - **The journals**, each daemon's log with every entry's epoch, as the export View and
//!   `forged`'s store hold them. Every rule of OperationFlow, CoreLifetime and TicketFlow
//!   reads only these, and so do the journal parts of the others. They run over every
//!   scenario run, every sweep run, the property world, and the stores the gates leave.
//! - **The client ledger**, where a rule is about clients: every root Intent a model client
//!   posted, with what it had persisted and why it posted, and each client's records.
//!   Only the scenario world has model clients.
//! - **The View pages**, where a rule is about what a View shows: each keyed-latest View's
//!   page after every check, with the page before it and whether its fold replaces a
//!   source's rows on a complete read. Only the scenario world reads pages.
//!
//! The models are abstractions: one request, one source, one ticket, two epochs, a restart
//! limit of one. Each predicate states the rule over every Operation, source, ticket and
//! epoch a journal holds, with the bounds the kernel declares in place of the model's.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use jiff::Timestamp;
use serde_json::Value;
use sw_kernel::{
    Admitted, Body, CoverageStatus, EffectClass, Entry, Epoch, IntentKey, Logged, OperationId,
    Principal, ReadCause, Reply, Seq, TerminalKind, ViewPage, WaitSubject, fold,
};

mod client;
mod lifetime;
mod observation;
mod operation;
mod ticket;

/// The five models, each with its `.cfg` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Model {
    ClientIntent,
    CoreLifetime,
    ObservationFlow,
    OperationFlow,
    TicketFlow,
}

impl Model {
    pub const ALL: [Model; 5] = [
        Model::ClientIntent,
        Model::CoreLifetime,
        Model::ObservationFlow,
        Model::OperationFlow,
        Model::TicketFlow,
    ];

    /// The module's name, which is its `.tla` and `.cfg` file's name.
    pub fn name(self) -> &'static str {
        match self {
            Model::ClientIntent => "ClientIntent",
            Model::CoreLifetime => "CoreLifetime",
            Model::ObservationFlow => "ObservationFlow",
            Model::OperationFlow => "OperationFlow",
            Model::TicketFlow => "TicketFlow",
        }
    }
}

macro_rules! rules {
    ($($model:ident { $($rule:ident),+ $(,)? })+) => {
        /// One safety rule a model's `.cfg` names, by that name.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Rule {
            $($($rule,)+)+
        }

        impl Rule {
            /// Every rule, model by model in the `.cfg` files' order.
            pub const ALL: &'static [Rule] = &[$($(Rule::$rule,)+)+];

            /// The rule's name in its model's `.cfg`.
            pub fn name(self) -> &'static str {
                match self {
                    $($(Rule::$rule => stringify!($rule),)+)+
                }
            }

            /// The model whose `.cfg` names the rule.
            pub fn model(self) -> Model {
                match self {
                    $($(Rule::$rule => Model::$model,)+)+
                }
            }
        }
    };
}

rules! {
    ClientIntent {
        PersistBeforePost,
        PostToRecordedDaemon,
        ReconcileNeverPosts,
        DraftNeverSentByReconcile,
        OneOperationForSameKey,
        AcceptanceNamesOperation,
        AbsenceNeedsCurrentReceipt,
        UnknownIsNotRefused,
        OtherDaemonReceivesNoPost,
        BoundedExplicitRetry,
    }
    CoreLifetime {
        RegistryBeforeRuntime,
        RuntimeOwnsStore,
        RecoveryMetadataBeforeServing,
        NewEpochAdvances,
        NoRootAdmissionDuringHandover,
        CleanHandoverWaitsForWrites,
        CleanHandoverInterruptsReads,
        CleanLifetimeSucceeds,
        ExitReleasesStore,
        ObservationIsReattached,
        LostWriteRemainsRecorded,
        EarlierLifetimeEnds,
    }
    ObservationFlow {
        UnavailableIsNotEmpty,
        FailedReadKeepsRows,
        CompleteReadReplacesRows,
        FirstReadingDoesNotNotify,
        NotificationNeedsChange,
        SourceBudgetRespected,
        TriggerDoesNotClaimRead,
    }
    OperationFlow {
        AuthorityBeforeEffects,
        IntentBeforeEffects,
        RunningHoldsLease,
        AsksBlockEffects,
        PublicationHasResult,
        SettledReleasesLease,
        UnknownKeepsLease,
        ParentWaitsForChild,
        RetryBound,
        ReconcilableOutcomeStands,
        KnownEffectClass,
        TimedOutReadNeverRecovers,
    }
    TicketFlow {
        OrderedStages,
        WorkflowOwnsProvisioning,
        CompleteBeforeVerification,
        UseNeedsVerification,
        CancellationPreservesMachine,
        SuccessfulCleanupStops,
        DeletionIsExplicit,
    }
}

impl Rule {
    /// The rule a `.cfg` names, if any.
    pub fn from_name(name: &str) -> Option<Rule> {
        Rule::ALL.iter().copied().find(|r| r.name() == name)
    }

    /// Checks the rule over `input`, adding what breaks it to `out`, and answers how many
    /// Operations, entries, posts or rows it was checked against. The match names every
    /// rule, so each has its predicate.
    pub fn check(self, input: &Input<'_>, out: &mut Vec<Violation>) -> usize {
        let mut v = Out {
            rule: self,
            out,
            seen: 0,
        };
        match self {
            Rule::PersistBeforePost => client::persist_before_post(input, &mut v),
            Rule::PostToRecordedDaemon => client::post_to_recorded_daemon(input, &mut v),
            Rule::ReconcileNeverPosts => client::reconcile_never_posts(input, &mut v),
            Rule::DraftNeverSentByReconcile => client::draft_never_sent(input, &mut v),
            Rule::OneOperationForSameKey => client::one_operation_for_same_key(input, &mut v),
            Rule::AcceptanceNamesOperation => client::acceptance_names_operation(input, &mut v),
            Rule::AbsenceNeedsCurrentReceipt => {
                client::absence_needs_current_receipt(input, &mut v)
            }
            Rule::UnknownIsNotRefused => client::unknown_is_not_refused(input, &mut v),
            Rule::OtherDaemonReceivesNoPost => client::other_daemon_receives_no_post(input, &mut v),
            Rule::BoundedExplicitRetry => client::bounded_explicit_retry(input, &mut v),
            Rule::RegistryBeforeRuntime => lifetime::registry_before_runtime(input, &mut v),
            Rule::RuntimeOwnsStore => lifetime::runtime_owns_store(input, &mut v),
            Rule::RecoveryMetadataBeforeServing => lifetime::recovery_before_serving(input, &mut v),
            Rule::NewEpochAdvances => lifetime::new_epoch_advances(input, &mut v),
            Rule::NoRootAdmissionDuringHandover => {
                lifetime::no_root_admission_in_handover(input, &mut v)
            }
            Rule::CleanHandoverWaitsForWrites => lifetime::clean_handover_waits(input, &mut v),
            Rule::CleanHandoverInterruptsReads => {
                lifetime::clean_handover_interrupts(input, &mut v)
            }
            Rule::CleanLifetimeSucceeds => lifetime::clean_lifetime_succeeds(input, &mut v),
            Rule::ExitReleasesStore => lifetime::exit_releases_store(input, &mut v),
            Rule::ObservationIsReattached => lifetime::observation_is_reattached(input, &mut v),
            Rule::LostWriteRemainsRecorded => lifetime::lost_write_remains(input, &mut v),
            Rule::EarlierLifetimeEnds => lifetime::earlier_lifetime_ends(input, &mut v),
            Rule::UnavailableIsNotEmpty => observation::unavailable_is_not_empty(input, &mut v),
            Rule::FailedReadKeepsRows => observation::failed_read_keeps_rows(input, &mut v),
            Rule::CompleteReadReplacesRows => observation::complete_read_replaces(input, &mut v),
            Rule::FirstReadingDoesNotNotify => observation::first_reading_quiet(input, &mut v),
            Rule::NotificationNeedsChange => observation::notification_needs_change(input, &mut v),
            Rule::SourceBudgetRespected => observation::source_budget_respected(input, &mut v),
            Rule::TriggerDoesNotClaimRead => observation::trigger_does_not_claim(input, &mut v),
            Rule::AuthorityBeforeEffects => operation::authority_before_effects(input, &mut v),
            Rule::IntentBeforeEffects => operation::intent_before_effects(input, &mut v),
            Rule::RunningHoldsLease => operation::running_holds_lease(input, &mut v),
            Rule::AsksBlockEffects => operation::asks_block_effects(input, &mut v),
            Rule::PublicationHasResult => operation::publication_has_result(input, &mut v),
            Rule::SettledReleasesLease => operation::settled_releases_lease(input, &mut v),
            Rule::UnknownKeepsLease => operation::unknown_keeps_lease(input, &mut v),
            Rule::ParentWaitsForChild => operation::parent_waits_for_child(input, &mut v),
            Rule::RetryBound => operation::retry_bound(input, &mut v),
            Rule::ReconcilableOutcomeStands => {
                operation::reconcilable_outcome_stands(input, &mut v)
            }
            Rule::KnownEffectClass => operation::known_effect_class(input, &mut v),
            Rule::TimedOutReadNeverRecovers => {
                operation::timed_out_read_never_recovers(input, &mut v)
            }
            Rule::OrderedStages => ticket::ordered_stages(input, &mut v),
            Rule::WorkflowOwnsProvisioning => ticket::workflow_owns_provisioning(input, &mut v),
            Rule::CompleteBeforeVerification => ticket::complete_before_verification(input, &mut v),
            Rule::UseNeedsVerification => ticket::use_needs_verification(input, &mut v),
            Rule::CancellationPreservesMachine => ticket::cancellation_preserves(input, &mut v),
            Rule::SuccessfulCleanupStops => ticket::successful_cleanup_stops(input, &mut v),
            Rule::DeletionIsExplicit => ticket::deletion_is_explicit(input, &mut v),
        }
        v.seen
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.model().name(), self.name())
    }
}

/// A journal, page or ledger entry that breaks a rule: the rule's name, the daemon, the
/// Operation and the entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub rule: Rule,
    pub daemon: String,
    pub operation: Option<OperationId>,
    pub seq: Option<Seq>,
    pub detail: String,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} on {}", self.rule, self.daemon)?;
        if let Some(op) = self.operation {
            write!(f, ", {op}")?;
        }
        if let Some(seq) = self.seq {
            write!(f, " at entry {seq}")?;
        }
        write!(f, ": {}", self.detail)
    }
}

/// Where a predicate writes what it found, under its rule, and counts what it examined.
struct Out<'a> {
    rule: Rule,
    out: &'a mut Vec<Violation>,
    seen: usize,
}

impl Out<'_> {
    /// One more Operation, entry, post or row the rule was checked against.
    fn saw(&mut self) {
        self.seen += 1;
    }

    fn fail(
        &mut self,
        daemon: &str,
        operation: Option<OperationId>,
        seq: Option<Seq>,
        detail: impl Into<String>,
    ) {
        self.out.push(Violation {
            rule: self.rule,
            daemon: daemon.to_owned(),
            operation,
            seq,
            detail: detail.into(),
        });
    }
}

/// One daemon's log: every readable entry in log order with the epoch that wrote it.
#[derive(Debug, Clone, Default)]
pub struct Log {
    pub daemon: String,
    pub entries: Vec<(Epoch, Entry)>,
    /// Operations with an entry this build cannot read, such as S10's newer entry: their
    /// journals are not whole, so no rule reads them.
    pub unreadable: BTreeSet<OperationId>,
}

impl Log {
    /// The log as a reader returns it.
    pub fn new(daemon: impl Into<String>, logged: Vec<Logged>) -> Log {
        let mut log = Log {
            daemon: daemon.into(),
            ..Log::default()
        };
        for l in logged {
            match l.entry {
                Ok(entry) => log.entries.push((l.cursor.epoch, entry)),
                Err(unreadable) => {
                    if let Some(op) = unreadable.operation {
                        log.unreadable.insert(op);
                    }
                }
            }
        }
        log
    }
}

/// Why a model client posted a root Intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// The client's submission of a key it persisted.
    Submit,
    /// The one retry by key after a kill interrupted the submission.
    SubmitRetry,
    /// An explicit retry by key the person or the scenario asked for.
    Retry,
    /// None of these: a root Intent of a client's key that reached a daemon while the
    /// client looked up, reported its state or restarted.
    Unasked,
}

/// What a post was answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    New(OperationId),
    Existing(OperationId),
    Refused(String),
    /// No answer: a kill stopped the daemon.
    Lost,
}

/// One root Intent of a model client's key that reached a daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Post {
    pub client: String,
    pub principal: Principal,
    pub key: IntentKey,
    /// The daemon it reached.
    pub daemon: String,
    /// The authority the client persisted for the key before the post, if it had.
    pub authority: Option<String>,
    /// The client held the key only as an unsent draft.
    pub draft: bool,
    pub cause: Cause,
    pub at: Timestamp,
    pub expires: Option<Timestamp>,
    /// The epoch the daemon was serving.
    pub epoch: Option<Epoch>,
    pub answer: Answer,
}

/// One root Intent a model client persisted, as it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub client: String,
    pub principal: Principal,
    pub key: IntentKey,
    pub authority: String,
    /// The Operation the client heard of.
    pub operation: Option<OperationId>,
    /// The client must reconcile: its retry was answered that the receipt expired.
    pub reconcile: bool,
    pub expires: Option<Timestamp>,
}

/// What the model clients did and hold.
#[derive(Debug, Clone, Default)]
pub struct Clients {
    pub posts: Vec<Post>,
    pub records: Vec<Record>,
    /// Keys a client wrote as drafts, never persisted by any client.
    pub drafts: Vec<(Principal, IntentKey)>,
}

/// One keyed-latest View's page as a check reads it, with the page the check before read.
#[derive(Debug, Clone)]
pub struct Page {
    pub daemon: String,
    pub previous: Option<ViewPage>,
    pub current: ViewPage,
    /// Whether the View's fold replaces a source's rows on a checked, complete read.
    pub replaces: bool,
}

/// What the checks read.
#[derive(Debug, Clone, Default)]
pub struct Input<'a> {
    pub logs: &'a [Log],
    pub clients: Option<&'a Clients>,
    pub pages: &'a [Page],
}

/// Every rule over `input`.
pub fn check(input: &Input<'_>) -> Vec<Violation> {
    checked(input).0
}

/// Every rule over `input`, with how many Operations, entries, posts or rows each rule was
/// checked against: a rule a run never reaches holds over nothing there.
pub fn checked(input: &Input<'_>) -> (Vec<Violation>, BTreeMap<Rule, usize>) {
    let mut out = Vec::new();
    let mut seen = BTreeMap::new();
    for rule in Rule::ALL {
        seen.insert(*rule, rule.check(input, &mut out));
    }
    (out, seen)
}

/// One Operation's entries in log order, each with its epoch, and its fold when it reads.
struct Journal<'a> {
    id: OperationId,
    entries: Vec<(Epoch, &'a Entry)>,
    record: Option<sw_kernel::Operation>,
}

impl<'a> Journal<'a> {
    fn accepted(&self) -> Option<&'a sw_kernel::Accepted> {
        self.entries.iter().find_map(|(_, e)| match &e.body {
            Body::Accepted(a) => Some(a.as_ref()),
            _ => None,
        })
    }

    fn intent(&self) -> Option<&'a sw_kernel::IntentRecorded> {
        self.entries.iter().find_map(|(_, e)| match &e.body {
            Body::Intent(i) => Some(i),
            _ => None,
        })
    }

    fn capability(&self) -> &'a str {
        self.accepted().map_or("", |a| a.capability.as_str())
    }

    fn first(&self, kind: sw_kernel::EntryKind) -> Option<(Epoch, &'a Entry)> {
        self.entries
            .iter()
            .find(|(_, e)| e.kind() == kind)
            .map(|(epoch, e)| (*epoch, *e))
    }

    fn result(&self) -> Option<(Epoch, &'a Entry, &'a sw_kernel::ResultRecorded)> {
        self.entries
            .iter()
            .rev()
            .find_map(|(epoch, e)| match &e.body {
                Body::Result(r) => Some((*epoch, *e, r)),
                _ => None,
            })
    }

    fn settled(&self) -> Option<&'a Entry> {
        self.first(sw_kernel::EntryKind::Settled).map(|(_, e)| e)
    }

    fn children(&self) -> Vec<&'a sw_kernel::ChildRef> {
        let mut out: Vec<&sw_kernel::ChildRef> = Vec::new();
        for (_, e) in &self.entries {
            if let Body::Admitted(Admitted::Child { child }) = &e.body
                && child.id.is_some()
                && !out.iter().any(|c| c.id == child.id)
            {
                out.push(child);
            }
        }
        out
    }

    /// The fold of the entries before `seq`.
    fn before(&self, seq: Seq) -> Option<sw_kernel::Operation> {
        let entries: Vec<Entry> = self
            .entries
            .iter()
            .filter(|(_, e)| e.seq < seq)
            .map(|(_, e)| (*e).clone())
            .collect();
        fold(&entries).ok()
    }
}

/// A log's journals by Operation, in order of their first entry.
struct Journals<'a> {
    daemon: &'a str,
    unreadable: &'a BTreeSet<OperationId>,
    order: Vec<OperationId>,
    by_id: BTreeMap<OperationId, Journal<'a>>,
}

impl<'a> Journals<'a> {
    fn of(log: &'a Log) -> Journals<'a> {
        let mut by_id: BTreeMap<OperationId, Journal<'a>> = BTreeMap::new();
        let mut order = Vec::new();
        for (epoch, entry) in &log.entries {
            if log.unreadable.contains(&entry.operation) {
                continue;
            }
            by_id
                .entry(entry.operation)
                .or_insert_with(|| {
                    order.push(entry.operation);
                    Journal {
                        id: entry.operation,
                        entries: Vec::new(),
                        record: None,
                    }
                })
                .entries
                .push((*epoch, entry));
        }
        for journal in by_id.values_mut() {
            let entries: Vec<Entry> = journal.entries.iter().map(|(_, e)| (*e).clone()).collect();
            journal.record = fold(&entries).ok();
        }
        Journals {
            daemon: &log.daemon,
            unreadable: &log.unreadable,
            order,
            by_id,
        }
    }

    fn iter(&self) -> impl Iterator<Item = &Journal<'a>> {
        self.order.iter().filter_map(|id| self.by_id.get(id))
    }

    fn get(&self, id: OperationId) -> Option<&Journal<'a>> {
        self.by_id.get(&id)
    }

    /// The daemon's lifetimes in the order they were accepted.
    fn lifetimes(&self) -> Vec<&Journal<'a>> {
        self.iter()
            .filter(|j| j.capability() == sw_kernel::LIFETIME)
            .collect()
    }
}

fn all<'a>(input: &'a Input<'_>) -> Vec<Journals<'a>> {
    input.logs.iter().map(Journals::of).collect()
}

/// Whether the journal is a recurring read of a source: an observation the kernel schedules.
/// The kernel's own compaction recurs too, but it writes and reads no source.
fn recurring_read(j: &Journal<'_>) -> bool {
    j.intent()
        .is_some_and(|i| i.schedule.is_some() && i.effect == EffectClass::RepeatableRead)
}

/// Whether a reply lets the Operation run.
fn allows(reply: Option<Reply>) -> bool {
    reply != Some(Reply::Reject)
}
