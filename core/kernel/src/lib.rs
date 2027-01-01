//! The Forge kernel ([kernel.md]): six nouns, Operation, Intent, Generation, Lease,
//! Decision and View, and the mechanisms behind them, as one synchronous state machine. It
//! owns the one log writer, never awaits, never calls a provider and never reads a clock:
//! time and random bits are arguments, so the scenario runner's manual clock and `forged`'s
//! system clock drive the same code.
//!
//! The types carry the kernel's rules (rust-workspace.md, "How the types carry the kernel's
//! rules"): identities and positions are newtypes, a fence has no public constructor, the
//! states, effect classes, wait subjects and dispositions are enums the compiler matches
//! exhaustively, and an Operation record is a pure fold of its journal.
//!
//! One thread owns the [`Kernel`]: it is `Send` but not `Sync`.
//!
//! ```compile_fail
//! fn shared<T: Sync>() {}
//! shared::<sw_kernel::Kernel>();
//! ```
//!
//! A fence is made only by the Lease table, so no other crate can compute one:
//!
//! ```compile_fail
//! let fence = sw_kernel::Fence(7);
//! ```
//!
//! [kernel.md]: ../../docs/proposals/forge/core-platform/kernel.md
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]
// The core crates' extra lints in code that is not a test (boundary.toml, [extra_lints]).
#![cfg_attr(
    not(test),
    deny(
        clippy::wildcard_enum_match_arm,
        clippy::expect_used,
        clippy::indexing_slicing
    )
)]

pub mod approval;
mod ask;
mod bucket;
pub mod bundle;
mod bundle_view;
mod catalogue;
pub mod checkpoint;
mod claims_fold;
mod compact;
mod composite;
mod consumer_cursor;
pub mod delegation;
pub mod describe;
mod describe_cache;
mod entry;
mod error;
mod evidence_bound;
pub mod export;
#[cfg(feature = "faults")]
pub mod faults;
#[cfg(any(test, feature = "fuzz"))]
pub use sw_kernel_types::fuzz;
mod generations;
pub mod inspect;
mod intent;
pub mod invariant;
mod kernel;
mod lease;
pub mod ledger;
mod lend;
mod lifetime;
mod log;
pub mod notify;
mod observability;
mod operation;
#[cfg(any(test, feature = "faults"))]
mod owed;
pub mod own;
pub mod owner;
mod pipeline;
mod pipeline_settle;
mod preview;
pub mod proxy;
mod records;
mod registry;
pub mod replica;
pub mod restore;
pub mod resume;
mod retention;
mod revocation;
pub mod schedule;
mod snapshot;
mod undo;
mod views;
mod views_operations;
mod views_operations_newest;
mod views_runtime;
mod wake;
pub mod workspace;
mod writer;

pub use sw_kernel_types::{
    BULK_INLINE, context, evidence, next, packet, reason, revision, schema, third_party,
};
pub(crate) use sw_kernel_types::{
    attempt, awake, cursor, effect, fold, generation, id, interaction, principal, reconcile,
    resource, state, wire,
};
pub use sw_policy as policy;

#[cfg(test)]
mod composite_hydration_tests;
#[cfg(test)]
mod journal_tests;
#[cfg(test)]
mod snapshot_migration_tests;
#[cfg(test)]
mod view_context_tests;
#[cfg(test)]
mod wave7a_migration_tests;

pub use ask::remote_row as remote_decision_row;
pub use bucket::Buckets;
pub use bundle::{Builtin, Bundle, BundleSource, Host, ModuleHandlers, Offered, ready_subject};
pub use catalogue::{CATALOGUE, HISTORY, catalogue_json};
pub use compact::{
    ArtifactRetention, CAPABILITY as COMPACT_CAPABILITY, CompactError, Deleted, Plan, StoreReclaim,
    plan, reclaim_store_offline,
};
pub use consumer_cursor::ConsumerCursor;
pub use entry::{
    Accepted, Admitted, Applied, ArtifactRef, Body, ChildRef, EffectBegun, Entry, EntryKind,
    EntryRef, IntentRecorded, MAX_PAYLOAD, NewEntry, Note, ObservedAttempt, Published,
    ReceiptRecorded, Replaced, Resnapshot, ResultError, ResultRecorded, RetainedBase, Settled,
    TooLarge, Unreadable,
};
pub use error::KernelError;
pub use intent::{Intent, OperationIntent, Scope};
pub use kernel::{
    AdmissionBudget, Completeness, FactSource, Kernel, KernelConfig, Opened, Recovery, Step,
    Submitted, ViewDecl, ViewRequest, ViewUpdate, mark_restore,
};
pub use lease::LeaseTable;
pub use lifetime::{COMPACTION_INPUT, LIFETIME, LIFETIME_INPUT};
pub use log::{LogReader, Logged, Resume, Tail};
pub use notify::{
    Clause, MAX_NOTIFICATION_ROWS, NotificationRule, Predicate, Refetch, RuleSource, Side,
};
pub use operation::{Acquisition, Operation, Pending, Progress, SubjectState, Waiting, fold};
#[cfg(any(test, feature = "faults"))]
pub use owed::Restless;
pub use own::{HEARTBEAT, HEARTBEAT_INPUT, Health, OwnSchedules};
pub use owner::{OWN, OWN_INPUT, RESOLVE, Resolution};
pub use pipeline::hydrate::{HydratedOutput, MAX_HYDRATE_BYTES};
pub use registry::{COMPOSED, Registry, RegistryBuilder};
pub use schedule::{
    FAILING_SCHEDULE_THRESHOLD, FailingSchedule, MAX_FAILING_BACKOFF_SECS, ScheduleState,
};
pub use sw_kernel_types::{
    AbsenceBasis, Action, AdaptiveDelay, ArgumentsCheck, ArgumentsFacts, ArgumentsRedact,
    AsWritten, Attempt, AttemptBudget, AttemptNo, Await, Binding, Bucket, BucketKey, Budget,
    BudgetClock, CLEANUP_KEY, Cancelled, CannotPerform, CapabilityDecl, CapabilityName,
    CausalLineage, Chain, Checked, ChildOutcome, ChildPlan, ChildSpec, Cleanup, CleanupPlan,
    ClockGap, Code, Compensation, Composite, ComputeAllowance, ContextId, ContextIdError,
    Continuation, Contradiction, Coverage, CoverageStatus, Cursor, Cut, DEFAULT_RING_BYTES,
    DEFAULT_RING_EVENTS, DaemonId, DaemonIdentity, DecisionId, Delegation, DeriveFn, DeriveLease,
    Dispatched, Disposition, DispositionKind, DynamicFeed, Effect, EffectCall, EffectClass,
    EffectDone, EffectError, EffectFuture, EffectOutcome, EffectRequest, EmptyChain, EmptyRevision,
    Epoch, EvidenceId, EvidenceRef, Execute, Exhausted, ExternalSubject, Fence, Fenced,
    FlightEvent, FlightRecorder, FlightRecorderSource, FoldSpec, FollowUp, FollowUpDecl, Freshness,
    GenerationMismatch, GenerationValue, Generations, Held, HeldRow, HeldView, HistoryOf, Id,
    IdSource, IndexedRows, IntentKey, Interacted, Interaction, InteractionKind, InteractionReply,
    InteractionRequest, InteractionState, InteractionStatus, InterruptedHistory, Interruption,
    InvalidCapability, InvalidKey, InvalidPrincipal, KeyedLatest, Latest, LatestRow, Lease,
    LeaseAt, LeaseBinding, LeaseDecl, LeaseError, LeaseId, LeaseOn, LeaseRequest, LeaseScope, Live,
    MAX_CAUSAL_HOPS, MAX_FLIGHT_EVIDENCE_BYTES, MachineBinding, MachineNames, Mode, NoKey,
    Observation, Observed, Omissions, OperationId, OperationState, Packed, Packet, PacketDecl,
    PacketQuery, PacketRow, ParseContinuationError, ParseCursorError, ParseIdError,
    ParseSubjectError, Pin, Place, Planned, Precondition, Prefix, Presented, Principal,
    ProviderClass, ProviderRevision, Proxied, ProxyScope, QualifiedBulkhead, Rate, ReadAsPending,
    ReadCause, ReadEvidence, Reason, Receipt, Reconcilable, RecordedClockGap, RecoveryDecl,
    Recurrence, Refusal, RefusalDetail, RegistryError, Reply, RequestKind, ResourceAt,
    ResourceKind, ResourceRecord, ResourceRef, ResourceRows, RestartCount, RestartLimit, Retention,
    Reverse, ReverseFn, RngIds, RowPin, Said, Schedule, SchemaDoc, ScopedBudgetFuture, Secret,
    SecretPath, Seq, SizedRow, SourceBudget, SourceRead, SourceRefused, Spec, Subject, Terminal,
    TerminalKind, TriggerScope, Under, UndoRefused, Undone, ViewArgument, ViewPage, ViewPartition,
    WaitEvidence, WaitGuard, WaitKind, WaitPolicy, WaitSubject, WhenBusy, WhenBusyRefused,
    WhileFailing, canonical_value_len, current_attempt_budget, cut, cut_prefix,
    enter_wait_if_active, fault_signature, redact_sensitive, row_is_unknown, with_attempt_budget,
};
pub use sw_store::{Gauge, Headroom, Volume};
pub use undo::Reversal;
pub use views::BUILTIN_VIEWS;
pub use wake::{Due, Overdue, Wait, Wake, WakeIndex};
