//! The Forge kernel's pure vocabulary, contract, effect, lease and capability declaration
//! types: runtime-free and store-free. `forge-kernel` re-exports everything here beside its
//! state machine, so providers, compute, bundles and the verb standard depend on these types
//! alone and never rebuild when the kernel's runtime changes.
//!
//! A fence is made only by the Lease table, so no other crate can compute one:
//!
//! ```compile_fail
//! let fence = sw_kernel_types::Fence(7);
//! ```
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

pub mod attempt;
pub mod awake;
mod bucket;
pub mod budget;
pub mod checkpoint;
pub mod class;
pub mod context;
pub mod cursor;
pub mod describe;
pub mod effect;
mod error;
pub mod evidence;
#[cfg(feature = "faults")]
pub mod faults;
pub mod flight;
pub mod fold;
mod fold_partition;
#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz;
pub mod generation;
pub mod id;
pub mod intent;
pub mod interaction;
pub mod lease;
pub mod ledger;
pub mod next;
pub mod notify;
pub mod packet;
pub mod principal;
pub mod reason;
pub mod reconcile;
mod registry;
pub mod resource;
pub mod revision;
pub mod schedule;
pub mod schema;
pub mod state;
pub mod third_party;
mod undo;
pub mod view;
pub mod wire;
pub mod workspace;

/// The most bytes of a bulk text member a result carries inline: its head and tail
/// together, when the whole is retained as an artifact (fixtures decision 25).
pub const BULK_INLINE: usize = 2048;

pub use attempt::{Attempt, AttemptNo, Fence, RestartCount, RestartLimit};
pub use awake::{ClockGap, RecordedClockGap};
pub use bucket::{Bucket, BucketKey, Exhausted, Rate};
pub use budget::{
    AttemptBudget, BudgetClock, ScopedBudgetFuture, WaitEvidence, WaitGuard,
    current_attempt_budget, enter_wait_if_active, with_attempt_budget,
};
pub use class::{Chain, EmptyChain, ProviderClass};
pub use context::{ContextId, ContextIdError};
pub use cursor::{Cursor, Epoch, ParseCursorError, Seq};
pub use effect::{
    AbsenceBasis, ChildOutcome, DaemonIdentity, Disposition, DispositionKind, Effect, EffectCall,
    EffectDone, EffectFuture, EffectOutcome, EffectRequest, EmptyRevision, Execute, Observation,
    ProviderRevision, ReadAsPending, Receipt, Reconcilable, RequestKind,
};
pub use error::{Action, Code, EffectError, Refusal, RefusalDetail, UndoRefused, WhenBusyRefused};
pub use evidence::{Contradiction, EvidenceRef, Observed, ReadEvidence, Said};
pub use flight::{
    CausalLineage, DEFAULT_RING_BYTES, DEFAULT_RING_EVENTS, FlightEvent, FlightRecorder,
    FlightRecorderSource, MAX_CAUSAL_HOPS, MAX_FLIGHT_EVIDENCE_BYTES, fault_signature,
    redact_sensitive,
};
pub use fold::{
    Budget, Continuation, Coverage, CoverageStatus, Cut, FoldSpec, Freshness, IndexedRows,
    KeyedLatest, Latest, LatestRow, NoKey, Omissions, ParseContinuationError, RowPin, SizedRow,
    SourceRead, Spec, ViewPage, canonical_value_len, cut, cut_prefix, row_is_unknown,
};
pub use generation::{GenerationMismatch, GenerationValue, Generations, Precondition, Subject};
pub use id::{
    DaemonId, DecisionId, EvidenceId, Id, IdSource, LeaseId, OperationId, ParseIdError, Prefix,
    RngIds,
};
pub use intent::{Intent, Scope};
pub use interaction::{
    Await, Checked, Interacted, Interaction, InteractionKind, InteractionReply, InteractionRequest,
    InteractionState, InteractionStatus, Place, Secret, SecretPath,
};
pub use lease::{
    Binding, Fenced, Held, Lease, LeaseAt, LeaseBinding, LeaseError, LeaseRequest, LeaseScope,
    LeaseState, LeaseStore, Mode, Presented, ResourceKind, ResourceRef, Under,
};
pub use notify::{Clause, NotificationRule, Predicate, Refetch, RuleSource, Side};
pub use packet::{
    HeldRow, HeldView, Packed, Packet, PacketDecl, PacketQuery, PacketRow, ViewArgument,
};
pub use principal::{
    CapabilityName, ComputeAllowance, Delegation, IntentKey, InvalidCapability, InvalidKey,
    InvalidPrincipal, Principal, Proxied, ProxyScope,
};
pub use reason::Reason;
pub use registry::{
    ArgumentsCheck, ArgumentsCheckFn, ArgumentsFacts, ArgumentsFactsFn, ArgumentsRedact,
    ArgumentsRedactFn, AsWritten, CLEANUP_KEY, Cancelled, CapabilityDecl, ChildOnly, ChildPlan,
    ChildPlanBuilder, ChildSpec, Cleanup, CleanupPlan, Composite, DeriveFn, DeriveLease,
    Dispatched, FollowUp, FollowUpDecl, LeaseDecl, LeaseOn, MachineBinding, MachineBindingFn,
    MachineNames, Pin, Planned, QualifiedBulkhead, RegistryError, ResourceAt, TriggerScope,
    find_dispatched,
};
pub use resource::{ResourceRecord, ResourceRows};
pub use revision::{CannotPerform, HistoryOf, InterruptedHistory, Interruption, RecoveryDecl};
pub use schedule::{
    AdaptiveDelay, ReadCause, Recurrence, Schedule, SourceBudget, SourceRefused, WhileFailing,
};
pub use schema::SchemaDoc;
pub use state::{
    EffectClass, ExternalSubject, Live, OperationState, ParseSubjectError, Reply, Retention,
    Terminal, TerminalKind, WaitKind, WaitPolicy, WaitSubject, WhenBusy,
};
pub use undo::{Compensation, Reverse, ReverseFn, Undone};
pub use view::{Completeness, DynamicFeed, ViewDecl, ViewPartition, ViewRequest, ViewUpdate};
