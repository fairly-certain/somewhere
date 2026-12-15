#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]
#![doc = include_str!("../GUIDE.md")]

mod adapt;
mod describe;
pub mod manifest;
mod net;
mod net_broker;
pub mod network;
pub mod roles;
mod types;

use std::future::Future;
use std::path::Path;
use std::process::ExitCode;

pub use adapt::{factory, factory_with_exports};
pub use describe::{Credential, Describe, Destination};
pub use manifest::Package;
pub use net::{Net, Request, UnixClient};
pub use net_broker::StreamResponse;
pub use network::{
    GuestRunner, NetworkDescribe, NetworkEstablishRequest, NetworkKind, NetworkLookupResult,
    NetworkReleaseRequest, NetworkRole, NetworkVerb, NetworkVerifyRequest, OwnedResource,
    ServiceTarget, VerifyRow, network_manifest,
};
pub use roles::{
    ArtifactLocation, BranchReceipt, BranchRequest, ChangeRequest, CodeDescribe, CodeKind,
    CodeLookupResult, CodeRole, CodeVerb, DynArtifactRegistry, DynCodeHost, DynTicketSource,
    PipelineRun, ProposeRequest, PublishRequest, PublishedVersion, RegistryDescribe, RegistryKind,
    RegistryLookupResult, RegistryRole, RegistryVerb, RepositoryRef, TicketDescribe, TicketKind,
    TicketLink, TicketLookupResult, TicketRecord, TicketRef, TicketRole, TicketSearchQuery,
    TicketVerb, code_manifest, registry_manifest, ticket_manifest,
};
pub use sw_bundle::{Narrowing, Resources, Sealed};
pub use sw_compute::{
    Action, Allocation, AllocationReceipt, CaptureId, CaptureReceipt, Clock, Constraints,
    CoverageScope, ExportedCapture, Factory, HttpResponse, ImportedCapture, InstanceId, Isolation,
    LifecycleAction, MachineState, PageCoverage, Persistence, Platform, ProcessError,
    ProviderError, ProviderRefusal, ReadinessReading, Resource, ResourceGeneration, ResourceId,
    RestoreInto, RunDir, RunRequest, Spec, Standing, TransitionReceipt, TtyAttach, Verb, reason,
};
pub use sw_kernel_types::{AbsenceBasis, CoverageStatus, Reason};
pub use types::{
    Allocate, Attempted, CaptureRef, Captured, Delete, Done, Effect, Found, Gone, Lookup, Made,
    Moved, Output, Ran, Read, Restore, Setup, Target,
};
pub use {jiff, schemars, serde, serde_json};

/// A failure, before or after an effect, in K1's vocabulary.
pub type Error = ProviderError;
/// A refusal before any effect.
pub type Refusal = ProviderRefusal;
/// A listing's query: every resource when its names are empty.
pub type Query = sw_compute::InventoryQuery;
/// One listing: the resources and the coverage of the read.
pub type Page = sw_compute::InventoryPage;
/// One readiness step as its check read it.
pub type Reading = ReadinessReading;

/// Why the SDK could not describe a kind.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SdkError {
    #[error("the kind's name: {0}")]
    Name(String),
    #[error("the configuration's JSON Schema: {0}")]
    Schema(String),
    #[error("the provider role: {0}")]
    Role(String),
}

/// The refusal a verb's default answers: the kind does not implement it.
pub fn unimplemented(action: Action, method: &str) -> Error {
    ProviderRefusal::new(
        reason::SW_PROVIDER_ACTION_UNSUPPORTED,
        format!("the kind leaves {method} at the SDK's default, which refuses before any effect"),
    )
    .action(action)
    .into()
}

/// One provider kind. See the crate's guide.
///
/// Every verb method has a default that refuses `SW_PROVIDER_ACTION_UNSUPPORTED` before
/// any effect. The SDK serves a verb only when [`Kind::VERBS`] declares it, so a verb left
/// out is never served, and a verb declared and left at its default fails conformance.
pub trait Kind: Sized + Send + Sync + 'static {
    /// The instance configuration. Its JSON Schema is the manifest's configuration schema.
    type Config: serde::de::DeserializeOwned + schemars::JsonSchema + Send;
    /// The provider kind, such as `acme-cloud`.
    const NAME: &'static str;
    /// The verbs this kind serves, paired as K1 pairs them: allocate with delete, start with
    /// stop, and capture with restore. Inventory is always served.
    const VERBS: &'static [Verb];
    /// Whether the provider serves native `FileTransfer` RPCs (`transfer.*`).
    const FILE_TRANSFER: bool = false;
    /// Whether interactive runs return a bidirectional guest terminal attachment.
    const TTY_ATTACH: bool = false;
    /// Constraints, narrowing, destinations, readiness steps and the call limit.
    fn describe() -> Describe;

    /// The instance `config` describes, or why the configuration is refused.
    fn configure(config: Self::Config, setup: Setup) -> Result<Self, Refusal>;

    /// One read of the instance's machines. A read that failed is unavailable coverage,
    /// never an empty, complete page.
    fn list(&self, cx: &Read, query: Query) -> impl Future<Output = Result<Page, Error>> + Send;

    /// Every write's lookup: what happened to the attempt `cx` names, read from the
    /// provider by the attempt's key, never from memory.
    fn lookup(
        &self,
        cx: &Lookup,
        attempted: Attempted,
    ) -> impl Future<Output = Result<Found, Error>> + Send;

    fn allocate(
        &self,
        cx: &Effect,
        request: Allocate,
    ) -> impl Future<Output = Result<Made, Error>> + Send {
        let _ = (cx, request);
        async { Err(unimplemented(Action::CREATE, "allocate")) }
    }

    fn delete(
        &self,
        cx: &Effect,
        target: Delete,
    ) -> impl Future<Output = Result<Gone, Error>> + Send {
        let _ = (cx, target);
        async { Err(unimplemented(Action::DELETE, "delete")) }
    }

    fn start(
        &self,
        cx: &Effect,
        target: Target,
    ) -> impl Future<Output = Result<Moved, Error>> + Send {
        let _ = (cx, target);
        async { Err(unimplemented(Action::START, "start")) }
    }

    fn stop(
        &self,
        cx: &Effect,
        target: Target,
    ) -> impl Future<Output = Result<Moved, Error>> + Send {
        let _ = (cx, target);
        async { Err(unimplemented(Action::STOP, "stop")) }
    }

    /// Runs one command in a running machine, writing its output to `output` as it comes.
    fn run(
        &self,
        cx: &Effect,
        request: RunRequest,
        output: Output,
    ) -> impl Future<Output = Result<Ran, Error>> + Send {
        let _ = (cx, request, output);
        async { Err(unimplemented(Action::EXEC, "run")) }
    }

    fn capture(
        &self,
        cx: &Effect,
        target: Target,
    ) -> impl Future<Output = Result<Captured, Error>> + Send {
        let _ = (cx, target);
        async { Err(unimplemented(Action::CHECKPOINT, "capture")) }
    }

    fn restore(
        &self,
        cx: &Effect,
        request: Restore,
    ) -> impl Future<Output = Result<Captured, Error>> + Send {
        let _ = (cx, request);
        async { Err(unimplemented(Action::RESTORE, "restore")) }
    }

    fn retire(
        &self,
        cx: &Effect,
        capture: CaptureRef,
    ) -> impl Future<Output = Result<Captured, Error>> + Send {
        let _ = (cx, capture);
        async { Err(unimplemented(Action::RETIRE, "retire")) }
    }

    /// Makes `resource` the daemon's in `cx`, for a kind that fences by owner. The default
    /// has nothing to move.
    fn adopt(&self, cx: &Effect, resource: &str) -> impl Future<Output = Result<(), Error>> + Send {
        let _ = (cx, resource);
        async { Ok(()) }
    }

    /// Reads one readiness step that [`Describe::ready`] names.
    fn check(&self, step: &str) -> impl Future<Output = Result<Reading, Error>> + Send {
        let step = step.to_owned();
        async move {
            Ok(Reading {
                holds: false,
                detail: format!("the kind leaves the check of {step} at the SDK's default"),
                fix: None,
            })
        }
    }
}

/// A capture's bytes out of an instance and back in, for a kind whose files travel through
/// a Unix socket's transfers. Only such a kind implements it, through
/// `sw_sdk::main!(MyKind, exports)`.
pub trait Exports: Kind {
    /// Writes the bytes of `capture`, as a seal keeps it, to `into`, a file that does not
    /// exist yet.
    fn export(
        &self,
        cx: &Effect,
        capture: &serde_json::Value,
        into: &Path,
    ) -> impl Future<Output = Result<ExportedCapture, Error>> + Send;

    /// Loads the bytes at `from`, which an export of the same kind wrote.
    fn import(
        &self,
        cx: &Effect,
        from: &Path,
    ) -> impl Future<Output = Result<ImportedCapture, Error>> + Send;
}

/// The executable's `main` for `K`: with no argument it serves the provider protocol on its
/// pipes, and with `manifest <directory>` it writes the bundle's manifest there.
pub fn run<K: Kind>(package: Package) -> ExitCode {
    sw_bundle::main(factory::<K>(), manifest::role::<K>(&package))
}

/// [`run`] for a kind that also exports and imports captures.
pub fn run_with_exports<K: Exports>(package: Package) -> ExitCode {
    sw_bundle::main(factory_with_exports::<K>(), manifest::role::<K>(&package))
}

/// [`run`] using a pre-built compute [`Factory`] paired with `K`'s manifest role.
pub fn run_with_factory<K: Kind, E: std::fmt::Display>(
    factory: Result<Factory, E>,
    package: Package,
) -> ExitCode {
    sw_bundle::main(factory, manifest::role::<K>(&package))
}

/// The kind's executable: `sw_sdk::main!(MyKind);` is its whole `src/main.rs` besides the
/// kind, and `sw_sdk::main!(MyKind, exports);` serves [`Exports`] too.
#[macro_export]
macro_rules! main {
    ($kind:ty) => {
        fn main() -> ::std::process::ExitCode {
            $crate::run::<$kind>($crate::main!(@package))
        }
    };
    ($kind:ty, exports) => {
        fn main() -> ::std::process::ExitCode {
            $crate::run_with_exports::<$kind>($crate::main!(@package))
        }
    };
    (@package) => {
        $crate::Package {
            bundle: env!("CARGO_BIN_NAME"),
            version: env!("CARGO_PKG_VERSION"),
            authors: env!("CARGO_PKG_AUTHORS"),
        }
    };
}
