//! Closed Bundle Protocol 2 method enum and derived string constants.
//!
//! Target BP2 shape:
//! - **14 mandatory compute methods:** `hello`, `probe`, `instance.configure`,
//!   `inventory.observe`, `allocator.apply`, `lifecycle.transition`, `lifecycle.adopt`,
//!   `executor.run`, `lookup`, `ready.check`, `economics.observe`, `cancel`, `ask`, `deps.http`.
//! - **1 stream primitive:** `stream.chunk` (carries stdout/stderr, stdin, and `deps.http` bodies
//!   with `eof: true` marking termination).
//! - **3 optional compute families:** `captures.*` (3), `transfer.*` (5), `preview.resolve` (1).
//! - **Role methods & host callbacks:** gated behind role declarations and never deserialised by
//!   compute providers.
//! - **Legacy Protocol 1:** `invoke` (capability bundles only).

use serde::{Deserialize, Serialize};

/// Every method spoken on the Bundle Protocol 2 pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Method {
    // --- Mandatory compute (14) ---
    #[serde(rename = "hello")]
    Hello,
    #[serde(rename = "probe")]
    Probe,
    #[serde(rename = "instance.configure")]
    InstanceConfigure,
    #[serde(rename = "inventory.observe")]
    InventoryObserve,
    #[serde(rename = "allocator.apply")]
    AllocatorApply,
    #[serde(rename = "lifecycle.transition")]
    LifecycleTransition,
    #[serde(rename = "lifecycle.adopt")]
    LifecycleAdopt,
    #[serde(rename = "executor.run")]
    ExecutorRun,
    #[serde(rename = "lookup")]
    Lookup,
    #[serde(rename = "ready.check")]
    ReadyCheck,
    #[serde(rename = "economics.observe")]
    EconomicsObserve,
    #[serde(rename = "cancel")]
    Cancel,
    #[serde(rename = "ask")]
    Ask,
    #[serde(rename = "deps.http")]
    DepsHttp,

    // --- Single stream primitive (1) ---
    #[serde(rename = "stream.chunk")]
    StreamChunk,

    // --- Optional compute families (3 families, 9 methods) ---
    #[serde(rename = "captures.apply")]
    CapturesApply,
    #[serde(rename = "captures.export")]
    CapturesExport,
    #[serde(rename = "captures.import")]
    CapturesImport,
    #[serde(rename = "transfer.stat")]
    TransferStat,
    #[serde(rename = "transfer.download_range")]
    TransferDownloadRange,
    #[serde(rename = "transfer.stage_write_range")]
    TransferStageWriteRange,
    #[serde(rename = "transfer.commit_staged")]
    TransferCommitStaged,
    #[serde(rename = "transfer.abort_staged")]
    TransferAbortStaged,
    #[serde(rename = "preview.resolve")]
    PreviewResolve,

    // --- Legacy Protocol 1 capability bundle ---
    #[serde(rename = "invoke")]
    Invoke,

    // --- Role methods (declared behind role manifests, never compute) ---
    #[serde(rename = "ticket.resolve")]
    TicketResolve,
    #[serde(rename = "ticket.read")]
    TicketRead,
    #[serde(rename = "ticket.search")]
    TicketSearch,
    #[serde(rename = "ticket.link")]
    TicketLink,
    #[serde(rename = "ticket.lookup")]
    TicketLookup,
    #[serde(rename = "code.resolve")]
    CodeResolve,
    #[serde(rename = "code.branch")]
    CodeBranch,
    #[serde(rename = "code.propose")]
    CodePropose,
    #[serde(rename = "code.changes")]
    CodeChanges,
    #[serde(rename = "code.pipelines")]
    CodePipelines,
    #[serde(rename = "code.lookup")]
    CodeLookup,
    #[serde(rename = "registry.resolve")]
    RegistryResolve,
    #[serde(rename = "registry.observe")]
    RegistryObserve,
    #[serde(rename = "registry.publish")]
    RegistryPublish,
    #[serde(rename = "registry.publish.part")]
    RegistryPublishPart,
    #[serde(rename = "registry.lookup")]
    RegistryLookup,
    #[serde(rename = "ingress.inspect")]
    IngressInspect,
    #[serde(rename = "ingress.expose")]
    IngressExpose,
    #[serde(rename = "ingress.verify")]
    IngressVerify,
    #[serde(rename = "ingress.revoke")]
    IngressRevoke,
    #[serde(rename = "ingress.lookup")]
    IngressLookup,

    // --- Host callbacks (observer/hook bundles only) ---
    #[serde(rename = "host.view")]
    HostView,
    #[serde(rename = "host.invoke")]
    HostInvoke,
    #[serde(rename = "host.cursor.read")]
    HostCursorRead,
    #[serde(rename = "host.cursor.ack")]
    HostCursorAck,
}

impl Method {
    /// The 14 mandatory compute methods.
    pub const MANDATORY_COMPUTE: &'static [Method] = &[
        Method::Hello,
        Method::Probe,
        Method::InstanceConfigure,
        Method::InventoryObserve,
        Method::AllocatorApply,
        Method::LifecycleTransition,
        Method::LifecycleAdopt,
        Method::ExecutorRun,
        Method::Lookup,
        Method::ReadyCheck,
        Method::EconomicsObserve,
        Method::Cancel,
        Method::Ask,
        Method::DepsHttp,
    ];

    /// The 3 optional compute families (captures, transfer, preview).
    pub const OPTIONAL_COMPUTE_FAMILIES: &'static [&'static str] =
        &["captures", "transfer", "preview"];

    /// Every method defined in Bundle Protocol 2.
    pub const ALL: &'static [Method] = &[
        Method::Hello,
        Method::Probe,
        Method::InstanceConfigure,
        Method::InventoryObserve,
        Method::AllocatorApply,
        Method::LifecycleTransition,
        Method::LifecycleAdopt,
        Method::ExecutorRun,
        Method::Lookup,
        Method::ReadyCheck,
        Method::EconomicsObserve,
        Method::Cancel,
        Method::Ask,
        Method::DepsHttp,
        Method::StreamChunk,
        Method::CapturesApply,
        Method::CapturesExport,
        Method::CapturesImport,
        Method::TransferStat,
        Method::TransferDownloadRange,
        Method::TransferStageWriteRange,
        Method::TransferCommitStaged,
        Method::TransferAbortStaged,
        Method::PreviewResolve,
        Method::Invoke,
        Method::TicketResolve,
        Method::TicketRead,
        Method::TicketSearch,
        Method::TicketLink,
        Method::TicketLookup,
        Method::CodeResolve,
        Method::CodeBranch,
        Method::CodePropose,
        Method::CodeChanges,
        Method::CodePipelines,
        Method::CodeLookup,
        Method::RegistryResolve,
        Method::RegistryObserve,
        Method::RegistryPublish,
        Method::RegistryPublishPart,
        Method::RegistryLookup,
        Method::IngressInspect,
        Method::IngressExpose,
        Method::IngressVerify,
        Method::IngressRevoke,
        Method::IngressLookup,
        Method::HostView,
        Method::HostInvoke,
        Method::HostCursorRead,
        Method::HostCursorAck,
    ];

    /// The exact JSON-RPC wire method name.
    pub const fn name(self) -> &'static str {
        match self {
            Method::Hello => "hello",
            Method::Probe => "probe",
            Method::InstanceConfigure => "instance.configure",
            Method::InventoryObserve => "inventory.observe",
            Method::AllocatorApply => "allocator.apply",
            Method::LifecycleTransition => "lifecycle.transition",
            Method::LifecycleAdopt => "lifecycle.adopt",
            Method::ExecutorRun => "executor.run",
            Method::Lookup => "lookup",
            Method::ReadyCheck => "ready.check",
            Method::EconomicsObserve => "economics.observe",
            Method::Cancel => "cancel",
            Method::Ask => "ask",
            Method::DepsHttp => "deps.http",
            Method::StreamChunk => "stream.chunk",
            Method::CapturesApply => "captures.apply",
            Method::CapturesExport => "captures.export",
            Method::CapturesImport => "captures.import",
            Method::TransferStat => "transfer.stat",
            Method::TransferDownloadRange => "transfer.download_range",
            Method::TransferStageWriteRange => "transfer.stage_write_range",
            Method::TransferCommitStaged => "transfer.commit_staged",
            Method::TransferAbortStaged => "transfer.abort_staged",
            Method::PreviewResolve => "preview.resolve",
            Method::Invoke => "invoke",
            Method::TicketResolve => "ticket.resolve",
            Method::TicketRead => "ticket.read",
            Method::TicketSearch => "ticket.search",
            Method::TicketLink => "ticket.link",
            Method::TicketLookup => "ticket.lookup",
            Method::CodeResolve => "code.resolve",
            Method::CodeBranch => "code.branch",
            Method::CodePropose => "code.propose",
            Method::CodeChanges => "code.changes",
            Method::CodePipelines => "code.pipelines",
            Method::CodeLookup => "code.lookup",
            Method::RegistryResolve => "registry.resolve",
            Method::RegistryObserve => "registry.observe",
            Method::RegistryPublish => "registry.publish",
            Method::RegistryPublishPart => "registry.publish.part",
            Method::RegistryLookup => "registry.lookup",
            Method::IngressInspect => "ingress.inspect",
            Method::IngressExpose => "ingress.expose",
            Method::IngressVerify => "ingress.verify",
            Method::IngressRevoke => "ingress.revoke",
            Method::IngressLookup => "ingress.lookup",
            Method::HostView => "host.view",
            Method::HostInvoke => "host.invoke",
            Method::HostCursorRead => "host.cursor.read",
            Method::HostCursorAck => "host.cursor.ack",
        }
    }

    /// Parses a JSON-RPC method name into the closed [`Method`] enum.
    pub fn of(name: &str) -> Option<Method> {
        Self::ALL.iter().copied().find(|m| m.name() == name)
    }

    pub const fn is_mandatory_compute(self) -> bool {
        matches!(
            self,
            Method::Hello
                | Method::Probe
                | Method::InstanceConfigure
                | Method::InventoryObserve
                | Method::AllocatorApply
                | Method::LifecycleTransition
                | Method::LifecycleAdopt
                | Method::ExecutorRun
                | Method::Lookup
                | Method::ReadyCheck
                | Method::EconomicsObserve
                | Method::Cancel
                | Method::Ask
                | Method::DepsHttp
        )
    }

    pub const fn is_stream(self) -> bool {
        matches!(self, Method::StreamChunk)
    }

    pub const fn optional_family(self) -> Option<&'static str> {
        match self {
            Method::CapturesApply | Method::CapturesExport | Method::CapturesImport => {
                Some("captures")
            }
            Method::TransferStat
            | Method::TransferDownloadRange
            | Method::TransferStageWriteRange
            | Method::TransferCommitStaged
            | Method::TransferAbortStaged => Some("transfer"),
            Method::PreviewResolve => Some("preview"),
            _ => None,
        }
    }

    pub const fn is_optional_compute(self) -> bool {
        self.optional_family().is_some()
    }

    pub const fn is_role(self) -> bool {
        matches!(
            self,
            Method::TicketResolve
                | Method::TicketRead
                | Method::TicketSearch
                | Method::TicketLink
                | Method::TicketLookup
                | Method::CodeResolve
                | Method::CodeBranch
                | Method::CodePropose
                | Method::CodeChanges
                | Method::CodePipelines
                | Method::CodeLookup
                | Method::RegistryResolve
                | Method::RegistryObserve
                | Method::RegistryPublish
                | Method::RegistryPublishPart
                | Method::RegistryLookup
                | Method::IngressInspect
                | Method::IngressExpose
                | Method::IngressVerify
                | Method::IngressRevoke
                | Method::IngressLookup
        )
    }

    pub const fn is_host_callback(self) -> bool {
        matches!(
            self,
            Method::HostView | Method::HostInvoke | Method::HostCursorRead | Method::HostCursorAck
        )
    }
}

/// String constants derived directly from [`Method`].
#[allow(clippy::module_inception)]
pub mod method {
    use super::Method;
    pub use crate::host_wire::method::*;
    pub use crate::role_wire::method::*;

    pub const CONFIGURE: &str = Method::InstanceConfigure.name();
    pub const INVENTORY: &str = Method::InventoryObserve.name();
    pub const ALLOCATE: &str = Method::AllocatorApply.name();
    pub const TRANSITION: &str = Method::LifecycleTransition.name();
    pub const ADOPT: &str = Method::LifecycleAdopt.name();
    pub const RUN: &str = Method::ExecutorRun.name();
    pub const CAPTURE: &str = Method::CapturesApply.name();
    pub const EXPORT: &str = Method::CapturesExport.name();
    pub const IMPORT: &str = Method::CapturesImport.name();
    pub const LOOKUP: &str = Method::Lookup.name();
    pub const READY: &str = Method::ReadyCheck.name();
    pub const ECONOMICS: &str = Method::EconomicsObserve.name();
    pub const PREVIEW: &str = Method::PreviewResolve.name();
    pub const TRANSFER_STAT: &str = Method::TransferStat.name();
    pub const TRANSFER_DOWNLOAD_RANGE: &str = Method::TransferDownloadRange.name();
    pub const TRANSFER_STAGE_WRITE: &str = Method::TransferStageWriteRange.name();
    pub const TRANSFER_COMMIT_STAGED: &str = Method::TransferCommitStaged.name();
    pub const TRANSFER_ABORT_STAGED: &str = Method::TransferAbortStaged.name();
    pub const CANCEL: &str = Method::Cancel.name();
    pub const HTTP: &str = Method::DepsHttp.name();
    pub const STREAM_CHUNK: &str = Method::StreamChunk.name();
}
