//! The SDK's adapter: one [`Kind`] becomes an [`Instance`] of K1's five traits. The same
//! factory runs in the kind's process, where [`sw_bundle::serve`] serves it, and in the
//! kind's own tests, which need no pipe.
//!
//! | K1 trait | Served when `VERBS` holds | Each method |
//! | --- | --- | --- |
//! | `Inventory` | always | `observe` calls `list` |
//! | `Allocator` | `Allocate` and `Delete` | `plan` checks a create against the narrowed constraints, `apply` calls `allocate` or `delete`, `reconcile` calls `lookup` |
//! | `Lifecycle` | `Start` and `Stop` | `transition` calls `start` or `stop`, `reconcile` calls `lookup`, `adopt` calls `adopt` |
//! | `Executor` | `Run` | `run` streams what `run` writes to its `Output`; `reconcile` calls `lookup` and reads an absence as unknown |
//! | `Captures` | `Capture` and `Restore` | `plan` as the allocator's, `apply` calls `capture`, `restore` or `retire`, `sealed` reads the role's rule, `export` and `import` only through [`Exports`] |
//! | `Ready` | `describe().ready` is not empty | `steps` from it, `check` calls `check` for a step it names |

use std::collections::BTreeSet;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use serde_json::{Value, json};
use sw_bundle::Provider;
use sw_compute::{
    AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, CaptureId, CaptureReceipt,
    CaptureRequest, Captures, Clock, Constraints, Deps, ExecChunk, ExecSession, ExecStream,
    Executor, ExportedCapture, Factory, ImportedCapture, Instance, InstanceConfig, InstanceId,
    Inventory, InventoryPage, InventoryQuery, Lifecycle, LifecycleAction, LookupContext,
    OperationContext, ProviderKind, ReadinessReading, Ready, RestoreInto, RunReply, RunRequest,
    Spec, TransitionReceipt, TransitionRequest, Verb, reason,
};
use sw_kernel_types::{AbsenceBasis, Disposition, EffectFuture, Observation, ProviderClass};

use crate::manifest::{Package, role_of, schema};
use crate::net::Net;
use crate::types::{
    Allocate, Attempted, CaptureRef, Delete, Effect, Found, Lookup, Output, Ran, Read, Restore,
    Setup, Target,
};
use crate::{Describe, Error, Exports, Kind, Refusal, SdkError};

type ExportFn<K> = for<'a> fn(
    &'a K,
    Effect,
    &'a Value,
    &'a Path,
) -> EffectFuture<'a, Result<ExportedCapture, Error>>;
type ImportFn<K> =
    for<'a> fn(&'a K, Effect, &'a Path) -> EffectFuture<'a, Result<ImportedCapture, Error>>;

/// How a kind that implements [`Exports`] reaches its exports.
struct Routes<K> {
    export: ExportFn<K>,
    import: ImportFn<K>,
}

impl<K> Clone for Routes<K> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K> Copy for Routes<K> {}

fn export_of<'a, K: Exports>(
    kind: &'a K,
    cx: Effect,
    capture: &'a Value,
    into: &'a Path,
) -> EffectFuture<'a, Result<ExportedCapture, Error>> {
    Box::pin(async move { kind.export(&cx, capture, into).await })
}

fn import_of<'a, K: Exports>(
    kind: &'a K,
    cx: Effect,
    from: &'a Path,
) -> EffectFuture<'a, Result<ImportedCapture, Error>> {
    Box::pin(async move { kind.import(&cx, from).await })
}

/// What every instance of the kind shares.
struct Shared<K> {
    provider: Provider,
    describe: Describe,
    routes: Option<Routes<K>>,
}

/// The kind's [`Factory`]: the five traits over `K`.
pub fn factory<K: Kind>() -> Result<Factory, SdkError> {
    build_factory::<K>(None)
}

/// [`factory`] for a kind that also exports and imports captures.
pub fn factory_with_exports<K: Exports>() -> Result<Factory, SdkError> {
    build_factory::<K>(Some(Routes {
        export: export_of::<K>,
        import: import_of::<K>,
    }))
}

fn build_factory<K: Kind>(routes: Option<Routes<K>>) -> Result<Factory, SdkError> {
    let kind = ProviderKind::new(K::NAME).map_err(|e| SdkError::Name(e.to_string()))?;
    let schema = schema::<K>()?;
    let describe = K::describe();
    let mut verbs: BTreeSet<Verb> = K::VERBS.iter().copied().collect();
    verbs.insert(Verb::Inventory);
    let bare = Factory {
        kind,
        schema,
        verbs,
        constraints: describe.constraints.clone(),
        class: ProviderClass::EvidenceOnly,
        build: Arc::new(|_, config, _| {
            Err(configuration(
                &config.id,
                "the kind's factory is still being built",
            ))
        }),
    };
    let role = role_of(
        &describe,
        &Package {
            bundle: K::NAME,
            version: "0",
            authors: "",
        },
        K::FILE_TRANSFER,
        K::TTY_ATTACH,
    );
    let (manifest, _) = sw_bundle::role::manifest(&bare, &role);
    let provider = Provider::read(K::NAME, &manifest["provider"], bare.schema.clone())
        .map_err(|e| SdkError::Role(e.to_string()))?;
    let shared = Arc::new(Shared {
        provider,
        describe,
        routes,
    });
    Ok(Factory {
        build: Arc::new(move |factory, config, deps| build::<K>(&shared, factory, config, deps)),
        ..bare
    })
}

fn configuration(id: &InstanceId, problem: impl std::fmt::Display) -> Error {
    Refusal::new(
        reason::SW_PROVIDER_CONFIGURATION,
        format!("the {id} instance's configuration: {problem}"),
    )
    .into()
}

fn build<K: Kind>(
    shared: &Arc<Shared<K>>,
    factory: &Factory,
    config: &InstanceConfig,
    deps: &Deps,
) -> Result<Instance, Error> {
    let constraints = shared
        .provider
        .narrowed(&config.configuration)
        .map_err(|e| configuration(&config.id, e))?;
    let typed: K::Config = serde_json::from_value(config.configuration.clone())
        .map_err(|e| configuration(&config.id, e))?;
    let net = Net::new(
        &shared.describe.destinations,
        &config.configuration,
        deps.http.clone(),
        sw_bundle::serve::broker(),
    );
    let setup = Setup {
        instance: config.id.clone(),
        clock: deps.clock.clone(),
        net,
    };
    let kind = Arc::new(K::configure(typed, setup)?);
    let adapter = Arc::new(Adapter {
        kind,
        id: config.id.clone(),
        clock: deps.clock.clone(),
        constraints: constraints.clone(),
        shared: shared.clone(),
    });
    let verbs = &factory.verbs;
    let mut instance = Instance::new(config.id.clone(), factory);
    instance.constraints = constraints;
    instance.inventory = Some(adapter.clone());
    if verbs.contains(&Verb::Allocate) {
        instance.allocator = Some(adapter.clone());
    }
    if verbs.contains(&Verb::Start) {
        instance.lifecycle = Some(adapter.clone());
    }
    if verbs.contains(&Verb::Run) {
        instance.executor = Some(adapter.clone());
    }
    if verbs.contains(&Verb::Capture) {
        instance.captures = Some(adapter.clone());
    }
    if !shared.describe.ready.is_empty() {
        instance.ready = Some(adapter);
    }
    Ok(instance)
}

/// One instance of `K` as K1's traits.
struct Adapter<K> {
    kind: Arc<K>,
    id: InstanceId,
    clock: Arc<dyn Clock>,
    constraints: Constraints,
    shared: Arc<Shared<K>>,
}

impl<K: Kind> Adapter<K> {
    fn observation(&self, native: Value) -> Observation {
        Observation {
            provider: self.id.to_string(),
            native,
        }
    }

    /// K1's disposition of what the kind found.
    fn disposition(&self, attempted: &'static str, found: Found) -> Disposition {
        match found {
            Found::Completed(done) => {
                let outcome = done.receipt(&self.id);
                let observation = self.observation(json!({
                    "lookup": attempted, "found": "completed", "native": outcome.native,
                }));
                Disposition::Completed {
                    outcome,
                    observation,
                }
            }
            Found::Pending { retry } => Disposition::Pending {
                observation: self.observation(json!({"lookup": attempted, "found": "pending"})),
                retry,
            },
            Found::Absent { proof, basis } => {
                let observation = self.observation(json!({
                    "lookup": attempted, "found": "absent", "proof": proof,
                }));
                match basis {
                    AbsenceBasis::AttemptRecord => Disposition::absent(observation, proof),
                    AbsenceBasis::ConvergingState => {
                        Disposition::absent_from_state(observation, proof)
                    }
                }
            }
            Found::Unknown { why } => Disposition::Unknown {
                observation: self.observation(json!({
                    "lookup": attempted, "found": "unknown", "why": why,
                })),
            },
        }
    }

    async fn look(&self, at: &LookupContext, attempted: Attempted) -> Result<Disposition, Error> {
        let name = attempted.name();
        let found = self
            .kind
            .lookup(&Lookup::new(at.clone()), attempted)
            .await?;
        Ok(self.disposition(name, found))
    }

    /// Refuses a spec outside the narrowed constraints before any effect.
    fn refuses(&self, action: sw_compute::Action, spec: &Spec) -> Result<(), Error> {
        match self.constraints.refuses(spec) {
            Some(constraint) => Err(Refusal::new(
                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                format!("{} cannot make {spec:?}", self.id),
            )
            .action(action)
            .constraint(constraint)
            .into()),
            None => Ok(()),
        }
    }
}

impl<K: Kind> Inventory for Adapter<K> {
    fn observe(&self, query: InventoryQuery) -> EffectFuture<'_, Result<InventoryPage, Error>> {
        Box::pin(async move {
            let cx = Read {
                instance: self.id.clone(),
                clock: self.clock.clone(),
            };
            self.kind.list(&cx, query).await
        })
    }
}

fn allocation(request: &AllocationRequest) -> Attempted {
    match request.clone() {
        AllocationRequest::Create {
            name,
            spec,
            purpose,
            ..
        } => Attempted::Allocate(Allocate {
            name,
            spec,
            purpose,
        }),
        AllocationRequest::Delete { id, generation } => {
            Attempted::Delete(Delete { id, generation })
        }
    }
}

impl<K: Kind> Allocator for Adapter<K> {
    fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, Error> {
        if let AllocationRequest::Create { spec, .. } = &request {
            self.refuses(sw_compute::Action::CREATE, spec)?;
        }
        Ok(AllocationPlan {
            request,
            detail: json!({"instance": self.id}),
        })
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        plan: AllocationPlan,
    ) -> EffectFuture<'a, Result<AllocationReceipt, Error>> {
        Box::pin(async move {
            let cx = Effect::new(op.clone());
            match plan.request {
                AllocationRequest::Create {
                    name,
                    spec,
                    purpose,
                    ..
                } => {
                    let request = Allocate {
                        name,
                        spec,
                        purpose,
                    };
                    self.kind.allocate(&cx, request).await
                }
                AllocationRequest::Delete { id, generation } => {
                    self.kind.delete(&cx, Delete { id, generation }).await
                }
            }
        })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, Error>> {
        Box::pin(self.look(at, allocation(request)))
    }
}

fn target(request: &TransitionRequest) -> Target {
    Target {
        resource: request.resource.clone(),
        generation: request.generation,
        force: request.force,
    }
}

impl<K: Kind> Lifecycle for Adapter<K> {
    fn transition<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, Error>> {
        Box::pin(async move {
            let cx = Effect::new(op.clone());
            match request.action {
                LifecycleAction::Start => self.kind.start(&cx, target(&request)).await,
                LifecycleAction::Stop => self.kind.stop(&cx, target(&request)).await,
            }
        })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, Error>> {
        let attempted = match request.action {
            LifecycleAction::Start => Attempted::Start(target(request)),
            LifecycleAction::Stop => Attempted::Stop(target(request)),
        };
        Box::pin(self.look(at, attempted))
    }

    fn adopt<'a>(
        &'a self,
        op: &'a OperationContext,
        resource: &'a str,
    ) -> EffectFuture<'a, Result<(), Error>> {
        Box::pin(async move { self.kind.adopt(&Effect::new(op.clone()), resource).await })
    }
}

type Running = Pin<Box<dyn Future<Output = Result<Ran, Error>> + Send>>;

/// A command's output as the kind writes it: each poll of the stream drives the kind's run
/// until a chunk is ready, so no runtime is needed to run it.
struct Stream {
    output: Output,
    running: Option<Running>,
}

impl Stream {
    fn poll_chunk(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Result<ExecChunk, Error>>> {
        loop {
            if let Some(chunk) = self.output.lock().pop() {
                return Poll::Ready(Some(Ok(chunk)));
            }
            let Some(running) = self.running.as_mut() else {
                return Poll::Ready(None);
            };
            match running.as_mut().poll(cx) {
                Poll::Ready(Ok(Ran::Exited(status))) => {
                    self.running = None;
                    self.output.lock().chunks.push_back(ExecChunk::Exit(status));
                }
                Poll::Ready(Ok(Ran::Attach(_))) => {
                    self.running = None;
                    return Poll::Ready(Some(Err(Error::Failed {
                        reason: reason::SW_PROVIDER_FAILED,
                        message: "the kind wrote output and then returned a PTY attach descriptor"
                            .into(),
                    })));
                }
                Poll::Ready(Ok(Ran::NotRunning { state })) => {
                    self.running = None;
                    return Poll::Ready(Some(Err(Error::Failed {
                        reason: reason::SW_PROVIDER_FAILED,
                        message: format!(
                            "the kind wrote output and then answered that the machine is {state}"
                        ),
                    })));
                }
                Poll::Ready(Err(error)) => {
                    self.running = None;
                    return Poll::Ready(Some(Err(error)));
                }
                Poll::Pending if self.output.has_output() => {}
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl ExecStream for Stream {
    fn next(&mut self) -> EffectFuture<'_, Option<Result<ExecChunk, Error>>> {
        Box::pin(std::future::poll_fn(move |cx| self.poll_chunk(cx)))
    }
}

impl<K: Kind> Executor for Adapter<K> {
    fn run<'a>(
        &'a self,
        op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, Error>> {
        let kind = self.kind.clone();
        let cx = Effect::new(op.clone());
        let output = Output::default();
        let writer = output.clone();
        let mut running: Running = Box::pin(async move { kind.run(&cx, request, writer).await });
        Box::pin(async move {
            // The answer is the session once the command has written something or ended.
            let ended = std::future::poll_fn(|cx| match running.as_mut().poll(cx) {
                Poll::Ready(ran) => Poll::Ready(Some(ran)),
                Poll::Pending if output.has_output() => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            })
            .await;
            let running = match ended {
                Some(Ok(Ran::NotRunning { state })) => return Ok(RunReply::NotRunning { state }),
                Some(Ok(Ran::Attach(attach))) => {
                    return Ok(RunReply::Ran(ExecSession::attach_tty(attach)));
                }
                Some(Ok(Ran::Exited(status))) => {
                    output.lock().chunks.push_back(ExecChunk::Exit(status));
                    None
                }
                Some(Err(error)) => return Err(error),
                None => Some(running),
            };
            Ok(RunReply::Ran(ExecSession {
                stream: Box::new(Stream { output, running }),
                control: None,
                attach: None,
            }))
        })
    }

    /// A run leaves nothing in a machine's state to read, so an absence the kind found is
    /// read as unknown: the kernel never runs a command again on a lookup's say-so.
    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, Error>> {
        Box::pin(async move {
            Ok(
                match self.look(at, Attempted::Run(request.clone())).await? {
                    Disposition::Absent { observation, .. } => Disposition::Unknown { observation },
                    other => other,
                },
            )
        })
    }
}

fn capture_attempt(request: &CaptureRequest) -> Attempted {
    match request.clone() {
        CaptureRequest::Capture {
            resource,
            generation,
        } => Attempted::Capture(Target {
            resource,
            generation,
            force: false,
        }),
        CaptureRequest::Restore { capture, into } => Attempted::Restore(Restore { capture, into }),
        CaptureRequest::Retire { capture, resource } => {
            Attempted::Retire(CaptureRef { capture, resource })
        }
    }
}

impl<K: Kind> Captures for Adapter<K> {
    fn plan(&self, request: &CaptureRequest) -> Result<(), Error> {
        if let CaptureRequest::Restore {
            into: RestoreInto::New { spec, .. },
            ..
        } = request
        {
            self.refuses(sw_compute::Action::RESTORE, spec)?;
        }
        Ok(())
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CaptureRequest,
    ) -> EffectFuture<'a, Result<CaptureReceipt, Error>> {
        Box::pin(async move {
            let cx = Effect::new(op.clone());
            match request {
                CaptureRequest::Capture {
                    resource,
                    generation,
                } => {
                    let target = Target {
                        resource,
                        generation,
                        force: false,
                    };
                    self.kind.capture(&cx, target).await
                }
                CaptureRequest::Restore { capture, into } => {
                    self.kind.restore(&cx, Restore { capture, into }).await
                }
                CaptureRequest::Retire { capture, resource } => {
                    self.kind
                        .retire(&cx, CaptureRef { capture, resource })
                        .await
                }
            }
        })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a CaptureRequest,
    ) -> EffectFuture<'a, Result<Disposition, Error>> {
        Box::pin(self.look(at, capture_attempt(request)))
    }

    fn sealed(&self, capture: &Value) -> Option<CaptureId> {
        self.shared.provider.sealed(capture)
    }

    fn export<'a>(
        &'a self,
        op: &'a OperationContext,
        capture: &'a Value,
        into: &'a Path,
    ) -> EffectFuture<'a, Result<ExportedCapture, Error>> {
        match self.shared.routes {
            Some(routes) => (routes.export)(&self.kind, Effect::new(op.clone()), capture, into),
            None => Box::pin(async { Err(no_exports(sw_compute::Action::named("export"))) }),
        }
    }

    fn import<'a>(
        &'a self,
        op: &'a OperationContext,
        from: &'a Path,
    ) -> EffectFuture<'a, Result<ImportedCapture, Error>> {
        match self.shared.routes {
            Some(routes) => (routes.import)(&self.kind, Effect::new(op.clone()), from),
            None => Box::pin(async { Err(no_exports(sw_compute::Action::named("import"))) }),
        }
    }
}

fn no_exports(action: sw_compute::Action) -> Error {
    Refusal::new(
        reason::SW_PROVIDER_ACTION_UNSUPPORTED,
        "the kind moves no capture's bytes out of its instance or back in",
    )
    .action(action)
    .into()
}

impl<K: Kind> Ready for Adapter<K> {
    fn steps(&self) -> Vec<String> {
        self.shared.describe.ready.clone()
    }

    fn check<'a>(&'a self, step: &'a str) -> EffectFuture<'a, Result<ReadinessReading, Error>> {
        Box::pin(async move {
            if !self.shared.describe.ready.iter().any(|s| s == step) {
                return Err(Refusal::new(
                    reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!("the {} kind has no readiness step {step}", K::NAME),
                )
                .into());
            }
            self.kind.check(step).await
        })
    }
}
