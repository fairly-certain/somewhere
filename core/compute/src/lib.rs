//! The provider-neutral seam between core and the providers (core-and-federation.md,
//! "Compute as instances of the nouns" and "Provider addition"; rust-r2.md, "forge-compute").
//!
//! - **Identities.** A provider instance is a kind and a configured ID. A resource has a
//!   provider-shaped ID, a name, a Generation the provider moves on every change of identity
//!   or state, and the instance that owns it.
//! - **No universal provider.** An instance serves the consumer traits it implements:
//!   [`Inventory`], [`Allocator`], [`Lifecycle`], [`Executor`], which runs a command in a
//!   running machine and never starts one, [`WorkspaceFs`], its typed file and command calls,
//!   and [`Captures`], and reports on the host it runs
//!   on through [`HostReport`] and its readiness checklist through [`Ready`].
//!   Each call returns the kernel's boxed [`EffectFuture`](sw_kernel_types::EffectFuture), so
//!   the driver polls it on its runtime and the scenario world on its manual clock. A write takes an
//!   [`OperationContext`] carrying the kernel's [`Attempt`](sw_kernel_types::Attempt) and its
//!   [`AttemptKey`]. Its reconcile read takes a [`LookupContext`], which has no deadline, and
//!   the request the write took. It answers the kernel's typed
//!   [`Disposition`](sw_kernel_types::Disposition), so an absence without its proof cannot be
//!   built.
//! - **Factories.** A [`Factory`] holds the kind, its configuration schema, the [`Verb`]s it
//!   serves and its constraints, and builds an [`Instance`] from a configuration
//!   and the narrow [`Deps`]: a process runner, an HTTP client for Unix sockets, a secret
//!   reader and a clock, each a trait. A provider reads the environment, the clock or the
//!   filesystem only through them.
//! - **No org-specific product.** The crate names nothing of any managed product: its stages, lifecycle
//!   request, guest paths and busy probe live in the families (provider-kinds.md), and the
//!   boundary check fails when one returns.
//! - **Faults.** The deterministic fake and the conformance suite (`forge-conformance`) share
//!   the fault points in [`faults`]; a provider that can take them exposes [`Faults`] on its
//!   instance.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod allowance;
mod ansi;
pub mod cas_sync;
mod cas_sync_fallback;
pub mod cas_sync_plan;
mod daily_spend;
mod deps;
mod economics;
pub mod emulators;
mod error;
mod factory;
pub mod faults;
pub mod file_transfer;
mod file_transfer_fallback;
mod file_transfer_fallback_scripts;
pub mod guest_cas;
mod identity;
pub mod nofollow;
pub mod offload_artifacts;
mod onetime;
mod pressure;
mod preview;
mod ready;
pub mod rendezvous;
mod rendezvous_gcs;
mod rendezvous_s3;
pub mod rendezvous_sigv4;
mod run;
pub mod secrets;
mod traits;
pub mod transfer;
pub mod workspace_fs;
mod workspace_fs_fallback;

pub use allowance::{
    AT_REST_STATES, AllowanceError, DEFAULT_LEASE_MINUTES, EffectiveAllowance,
    PersonAllowancePolicy, count_active_sandbox_rows, daily_spend_from_placements_rows,
    effective_allowance, estimated_payg_run_usd_checked, intersect_policies, is_active_sandbox_row,
    sum_daily_spend_micro_usd, usd_to_micro_usd_cap_checked, usd_to_micro_usd_ceil_checked,
    utc_date_string,
};
pub use ansi::strip_ansi;
pub use cas_sync::{
    CasSyncReport, LocalTreeSource, stat_files_bounded, sync_tree_negotiated,
    sync_tree_via_file_transfer, sync_tree_via_guest_cas,
};
pub use cas_sync_plan::{CasSyncBaseline, CasSyncPlan, check_tree_path_collisions, plan_cas_sync};
pub use daily_spend::{DailySpendTracker, ReserveError};
pub use deps::{
    Clock, Deps, HttpRequest, HttpResponse, HttpStream, HttpUpgrade, ManualClock, ProcessError,
    ProcessOutput, ProcessRequest, ProcessRunner, SecretReader, SystemClock, Transfer, UnixHttp,
};
pub use economics::{
    Allowance, BillingModel, DataJurisdiction, DataLocality, DataResidency, Economics,
    EconomicsSource, LocalFreeEconomics, PriceTier, ProviderEconomics, QuotaWindow, Quotas,
};
pub use error::{ProviderError, ProviderRefusal, reason};
pub use factory::{
    Builder, Cost, Factory, Instance, InstanceConfig, InstanceRegistry, PlacementTerms,
    RegistryError,
};
pub use faults::{Fault, FaultKind, Faults};
pub use file_transfer::{
    AbortStagedRequest, CommitStagedReply, CommitStagedRequest, DownloadFileReply,
    DownloadFileRequest, DownloadRangeReply, DownloadRangeRequest, FileTransfer, FileTransferReply,
    MAX_STAGE_ID_LEN, MAX_TRANSFER_CHUNK_BYTES, StageWriteReply, StageWriteRequest,
    TransferEntryKind, TransferFuture, TransferStatReply, TransferStatRequest, UploadFileRequest,
    download_file_streaming, normalize_sha256_hex, sha256_hex, validate_stage_id,
    validate_transfer_mode, validate_transfer_path,
};
pub use file_transfer_fallback::ExecutorTransferFallback;
pub use guest_cas::{
    CasConflictPolicy, DEFAULT_CAS_CHUNK_BYTES, GuestCas, GuestCasApplyFile, GuestCasApplyReply,
    GuestCasApplyRequest, GuestCasConflict, GuestCasDeleteEntry, GuestCasManifestEntry,
    GuestCasManifestReply, GuestCasManifestRequest, GuestCasMissingReply, GuestCasMissingRequest,
    GuestCasPutReply, GuestCasPutRequest, MAX_CAS_CHUNK_BYTES,
};
pub use identity::{
    Action, Allocation, CloneSource, Constraints, IdleAction, InstanceId, InvalidIdentity,
    Isolation, LifecycleAction, MachineState, Persistence, Platform, Provenance, ProviderKind,
    ReapAction, Resource, ResourceGeneration, ResourceId, Spec, Standing,
};
pub use offload_artifacts::{
    OFFLOAD_ARTIFACT_ID_PREFIX, OffloadArtifactStore, OffloadArtifactWriter, OpenedOffloadArtifact,
    StoredOffloadArtifact, validate_offload_artifact_id,
};
pub use onetime::OneTime;
pub use pressure::{HostPressure, HostPressureSource, PressureBand};
pub use preview::{Preview, PreviewAccess};
pub use ready::{ReadinessReading, Ready};
pub use rendezvous::{
    CompletedPart, DEFAULT_RENDEZVOUS_CROSSOVER_BYTES, DEFAULT_RENDEZVOUS_PART_BYTES,
    MAX_RENDEZVOUS_PART_BYTES, MIN_RENDEZVOUS_PART_BYTES, RendezvousConfig, RendezvousCoordinator,
    RendezvousDownloadReceipt, RendezvousHttp, RendezvousHttpRequest, RendezvousHttpResponse,
    RendezvousProviderKind, RendezvousResumeState, RendezvousUploadReceipt,
    RendezvousUploadRequest, S3_MAX_MULTIPART_PARTS, S3_MIN_MULTIPART_PART_BYTES,
    check_rendezvous_policy,
};
pub use rendezvous_sigv4::RendezvousCredentials;
pub use run::{
    ExecChunk, ExecControl, ExecIo, ExecSession, ExecStream, GuestPath, InvalidGuestPath, RunDir,
    RunOutput, RunReply, RunRequest, Terminal, TerminalSize, TtyAttach,
};
pub use secrets::{
    REDACTED, ResolvedSecret, SecretBindingMeta, SecretBytes, SecretKind, SecretPolicy,
    SecretScrubber,
};
pub use traits::{
    AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, AttemptKey, CaptureId,
    CaptureReceipt, CaptureRequest, Captures, CheckLevel, CoverageScope, Executor, ExportedCapture,
    HostCapacity, HostCheck, HostReport, ImportedCapture, Inventory, InventoryPage, InventoryQuery,
    Lifecycle, LookupContext, OperationContext, PageCoverage, RestoreInto, TransitionReceipt,
    TransitionRequest, Verb, capture_of, resource_of,
};
pub use transfer::{
    ChunkRange, DEFAULT_BROKER_BUFFERED_LIMIT_BYTES, DEFAULT_EXEC_CHUNK_BYTES,
    EXEC_RESPONSE_ENVELOPE_RESERVE_BYTES, MIN_EXEC_CHUNK_BYTES, NetworkScope, PublishMode,
    RejectedRoute, TransferCapabilities, TransferDirection, TransferNegotiationRequest,
    TransferReceipt, TransferResumeBitmap, TransferRouteCandidate, TransferRouteDecision,
    TransferRouteKind, TransferState, effective_exec_raw_chunk_bytes, negotiate_transfer_route,
    plan_chunks,
};
pub use workspace_fs::{WorkspaceFs, WorkspaceFsReply};
pub use workspace_fs_fallback::ExecutorFsFallback;
