//! The typed entry points: a cloneable handle with one method per thing a client asks. Each
//! sends one input to the driver and awaits its answer on a one-shot channel. A full queue
//! is a typed refusal, never a wait without end.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use serde_json::Value;
use sw_compute::InstanceId;
use sw_kernel::delegation::{Acting, Grant, Read};
use sw_kernel::describe::Describe;
use sw_kernel::export::Tree;
use sw_kernel::{
    Attempt, Budget, CapabilityName, Code, DaemonId, DecisionId, Delegation, EffectClass,
    EffectDone, Entry, Intent, IntentKey, Operation, OperationId, OperationIntent, Principal,
    Refusal, Registry, Scope, Submitted, ViewPage, ViewRequest, reason as kernel_reason,
};
use tokio::sync::oneshot;

use crate::error::{CoreError, reason};
use crate::feed::Feed;
use crate::output::{OutputReader, OutputSource};
use crate::plan::Planner;
use crate::steps::{StepTimes, Steps};
use crate::target::{Target, resolve};

pub use sw_compose::DaemonInfo;

/// One Operation as the log holds it: its record, its journal and every Decision recorded
/// against it.
#[derive(Debug, Clone, PartialEq)]
pub struct OperationRead {
    pub record: Operation,
    pub journal: Vec<Entry>,
    pub decisions: Vec<DecisionId>,
}

/// What the driver carries now: the daemon View's `load`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Load {
    /// Client inputs sent and not yet taken.
    pub queue_depth: usize,
    /// Effects off the step loop, by effect class.
    pub in_flight: BTreeMap<String, usize>,
    pub steps: Steps,
    /// The newest steps' durations, which [`Daemon::load`] reads `steps` from.
    pub(crate) times: StepTimes,
}

/// What a submission or a delivery answered, with the Operation it names as the log held it
/// at that moment, before the driver stepped again.
#[derive(Debug, Clone, PartialEq)]
pub struct Answered {
    pub submitted: Submitted,
    pub read: Option<Box<OperationRead>>,
}

/// A capability's schemas, as the registry froze them.
#[derive(Debug, Clone, PartialEq)]
pub struct SchemaRead {
    pub capability: CapabilityName,
    pub class: EffectClass,
    pub input: Value,
    pub output: Value,
}

type Reply<T> = oneshot::Sender<T>;

/// A call the driver makes into the kernel it owns, at the driver's clock.
pub(crate) type KernelCall = Box<dyn FnOnce(&mut sw_kernel::Kernel, Timestamp) + Send>;

/// What the driver takes.
pub(crate) enum Input {
    Submit {
        intent: Box<Intent>,
        cause: Option<sw_kernel::CausalLineage>,
        reply: Reply<Result<Answered, CoreError>>,
    },
    Deliver {
        to: OperationId,
        intent: OperationIntent,
        by: Principal,
        reply: Reply<Result<Answered, CoreError>>,
    },
    ByKey {
        scope: Scope,
        key: IntentKey,
        reply: Reply<Option<OperationId>>,
    },
    Operation {
        id: OperationId,
        reply: Reply<Result<Option<Box<OperationRead>>, CoreError>>,
    },
    View {
        request: Box<ViewRequest>,
        reply: Reply<Result<ViewPage, CoreError>>,
    },
    /// One call into the kernel on the driver's thread, which answers through the reply it
    /// captured: the delegation checks, a run's reads and registrations, the export and
    /// Describe.
    Call(KernelCall),
    /// An effect's answer from its worker.
    Effect(Box<EffectDone>),
    /// A worker the runtime dropped without an answer.
    Lost(Attempt),
    /// The manual clock moved.
    Tick,
    Stop,
}

impl Input {
    /// Whether a client sent it, so it counts against the queue.
    pub(crate) fn is_client(&self) -> bool {
        matches!(
            self,
            Input::Submit { .. }
                | Input::Deliver { .. }
                | Input::ByKey { .. }
                | Input::Operation { .. }
                | Input::View { .. }
                | Input::Call(_)
        )
    }
}

pub(crate) struct Shared {
    pub(crate) tx: Sender<Input>,
    pub(crate) stopped: AtomicBool,
    pub(crate) queued: AtomicUsize,
    pub(crate) capacity: usize,
    pub(crate) info: DaemonInfo,
    pub(crate) registry: Registry,
    pub(crate) load: Mutex<Load>,
    pub(crate) clock: Arc<dyn sw_compute::Clock>,
    pub(crate) feed: Feed,
    pub(crate) outputs: BTreeMap<InstanceId, Arc<dyn OutputReader>>,
    pub(crate) planner: Option<Arc<dyn Planner>>,
    pub(crate) bundles: Option<Arc<dyn sw_kernel::BundleSource>>,
    pub(crate) hints: Arc<sw_kernel::next::Hints>,
    pub(crate) catalogue: Option<Arc<dyn crate::Catalogue>>,
    pub(crate) views: Vec<sw_kernel::ViewDecl>,
    pub(crate) paged_views: Mutex<crate::catalogue::PagedCache>,
    pub(crate) view_flight: Arc<crate::singleflight::Singleflight>,
}

/// The typed entry points. Clones share one driver.
#[derive(Clone)]
pub struct Daemon {
    pub(crate) shared: Arc<Shared>,
}

impl std::fmt::Debug for Daemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Daemon")
            .field("info", &self.shared.info)
            .field("queued", &self.shared.queued.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Daemon {
    /// Sends a client's input, or refuses `busy` when the queue is full.
    fn ask<T>(
        &self,
        input: impl FnOnce(Reply<T>) -> Input,
    ) -> Result<oneshot::Receiver<T>, CoreError> {
        let shared = &self.shared;
        let before = shared.queued.fetch_add(1, Ordering::AcqRel);
        if before >= shared.capacity {
            shared.queued.fetch_sub(1, Ordering::AcqRel);
            return Err(CoreError::busy());
        }
        let (reply, answer) = oneshot::channel();
        if shared.tx.send(input(reply)).is_err() {
            shared.queued.fetch_sub(1, Ordering::AcqRel);
            return Err(CoreError::stopped());
        }
        Ok(answer)
    }

    async fn answer<T>(receiver: oneshot::Receiver<T>) -> Result<T, CoreError> {
        receiver.await.map_err(|_| CoreError::stopped())
    }

    /// Submits an Intent: admitted, decided, pinned, acquired and recorded in one
    /// transaction, or refused with nothing run.
    pub async fn submit(&self, intent: Intent) -> Result<Submitted, CoreError> {
        Ok(self.submit_read(intent).await?.submitted)
    }

    /// Submits an Intent and answers with the Operation it names as accepted.
    pub async fn submit_read(&self, intent: Intent) -> Result<Answered, CoreError> {
        let intent = Box::new(intent);
        let receiver = self.ask(|reply| Input::Submit {
            intent,
            cause: None,
            reply,
        })?;
        Self::answer(receiver).await?
    }

    /// Submits an Intent carrying causal lineage `(cause_cursor, hops <= 2)`.
    pub async fn submit_with_cause(
        &self,
        intent: Intent,
        cause: sw_kernel::CausalLineage,
    ) -> Result<Submitted, CoreError> {
        let intent = Box::new(intent);
        let receiver = self.ask(|reply| Input::Submit {
            intent,
            cause: Some(cause),
            reply,
        })?;
        Ok(Self::answer(receiver).await??.submitted)
    }

    /// Live recurring schedules at or above the consecutive-failure threshold.
    pub async fn failing_schedules(&self) -> Result<Vec<sw_kernel::FailingSchedule>, CoreError> {
        self.call(|kernel, _| kernel.failing_schedules()).await
    }

    /// Evicts settled kernel caches down to at most `keep` records and clears paged catalogue
    /// caches without disturbing live or pinned Operations (Tier 0 soft-RSS shedding).
    pub async fn shed_settled_caches(&self, keep: usize) -> Result<usize, CoreError> {
        self.shared
            .paged_views
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.call(move |kernel, _| kernel.shed_settled_caches(keep))
            .await
    }

    /// Total concurrent View reads coalesced by singleflight since daemon start.
    pub fn singleflight_coalesced(&self) -> usize {
        self.shared.view_flight.coalesced_hits()
    }

    /// Delivers an Operation Intent from `by`, the principal the transport authenticated:
    /// cancel, steer, queue, answer, undo, abandon or give-way. The kernel decides it and
    /// records the Decision.
    pub async fn deliver(
        &self,
        to: OperationId,
        intent: OperationIntent,
        by: Principal,
    ) -> Result<Submitted, CoreError> {
        Ok(self.deliver_read(to, intent, by).await?.submitted)
    }

    /// Delivers an Operation Intent and answers with the Operation as delivered to.
    pub async fn deliver_read(
        &self,
        to: OperationId,
        intent: OperationIntent,
        by: Principal,
    ) -> Result<Answered, CoreError> {
        let receiver = self.ask(|reply| Input::Deliver {
            to,
            intent,
            by,
            reply,
        })?;
        Self::answer(receiver).await?
    }

    /// The Operation a key names under its scope.
    pub async fn by_key(
        &self,
        scope: Scope,
        key: IntentKey,
    ) -> Result<Option<OperationId>, CoreError> {
        let receiver = self.ask(|reply| Input::ByKey { scope, key, reply })?;
        Self::answer(receiver).await
    }

    /// One Operation's record and journal. An Operation a newer build wrote an entry for is
    /// refused, `stale-generation` with `SW_ENTRY_UNKNOWN`, rather than shown half read.
    pub async fn operation(&self, id: OperationId) -> Result<Option<OperationRead>, CoreError> {
        let receiver = self.ask(|reply| Input::Operation { id, reply })?;
        Ok(Self::answer(receiver).await??.map(|read| *read))
    }

    /// The last sealed checkpoint of `resource`, as its owner names it
    /// (sw_kernel::checkpoint): what a revert names when it names no checkpoint.
    pub async fn checkpoint(
        &self,
        resource: &str,
    ) -> Result<Option<sw_kernel::checkpoint::Sealed>, CoreError> {
        let resource = resource.to_owned();
        self.call(move |kernel, _| kernel.checkpoint(&resource).cloned())
            .await
    }

    /// One View page of this daemon's own fold, which its own decisions read. Concurrent
    /// identical reads at the same log sequence coalesce via singleflight (F36 / F37).
    pub async fn view(&self, request: ViewRequest) -> Result<ViewPage, CoreError> {
        if self.shared.stopped.load(Ordering::Acquire) {
            return Err(CoreError::stopped());
        }
        let seq = self
            .shared
            .feed
            .newest()
            .map_or(sw_kernel::Seq::ZERO, |c| c.seq);
        if let Some(key) = crate::singleflight::SnapshotKey::of(&request, seq) {
            return self
                .shared
                .view_flight
                .execute(key, || self.view_direct(request))
                .await;
        }
        self.view_direct(request).await
    }

    async fn view_direct(&self, request: ViewRequest) -> Result<ViewPage, CoreError> {
        let receiver = self.ask(|reply| Input::View {
            request: Box::new(request),
            reply,
        })?;
        Self::answer(receiver).await?
    }

    /// One View page as a client reads it: a catalogue View holds every replicated
    /// authority's rows beside this daemon's own, labelled with their owners
    /// ([`crate::catalogue`]); any other View is [`Daemon::view`]'s page.
    pub async fn catalogue_view(&self, request: ViewRequest) -> Result<ViewPage, CoreError> {
        let Some(catalogue) = self.shared.catalogue.clone() else {
            return self.view(request).await;
        };
        let now = self.now();
        let (budget, offset) = (request.budget, request.offset);
        let cache_key = (request.view.clone(), request.arguments.clone());
        if offset > 0
            && let Some(page) = self
                .shared
                .paged_views
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .slice_continuation(&cache_key, budget, offset, now)
        {
            return Ok(page);
        }
        let Some(part) = catalogue.sized_part(self, &request.view, now).await else {
            return self.view(request).await;
        };
        let unbounded = Budget {
            rows: None,
            bytes: None,
        };
        let whole = match self
            .view(ViewRequest {
                budget: unbounded,
                offset: 0,
                ..request
            })
            .await
        {
            Ok(page) => page,
            // A daemon that runs no machine of its own folds no such View: the catalogue's
            // rows are the whole of it.
            Err(CoreError::Refused(refusal))
                if refusal.reason == kernel_reason::SW_VIEW_UNKNOWN =>
            {
                let Some(fold) = &part.fold else {
                    return Err(CoreError::Refused(refusal));
                };
                let info = &self.shared.info;
                let at = sw_kernel::Cursor {
                    authority: info.id,
                    epoch: info.epoch,
                    seq: sw_kernel::Seq::ZERO,
                };
                sw_kernel::KeyedLatest::<String, Value>::new(fold.spec())
                    .view(fold, at, unbounded, 0, now)
                    .map_err(|e| CoreError::Failed {
                        reason: kernel_reason::SW_VIEW_UNKNOWN.to_string(),
                        message: e.to_string(),
                    })?
            }
            Err(other) => return Err(other),
        };
        Ok(self
            .shared
            .paged_views
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .merge_and_cache(cache_key, whole, part, budget, offset, now))
    }

    /// The keyed-latest View `name` as the composition registered it.
    pub fn fold_decl(&self, name: &str) -> Option<&sw_kernel::ViewDecl> {
        self.shared.views.iter().find(|d| d.fold.view == name)
    }

    /// A read-only reader of the log, for reads off the driver's thread such as a
    /// replication page.
    pub async fn log_reader(&self) -> Result<sw_kernel::LogReader, CoreError> {
        self.call(|kernel, _| kernel.reader())
            .await?
            .map_err(crate::error::from_kernel)
    }

    /// The bounded snapshot of `views` at the newest position, with the open journals of the
    /// capabilities in `permit` and the journals of every Operation `carried_for` carried
    /// here under a proxy (sw_kernel::replica).
    pub async fn replication_snapshot(
        &self,
        views: Vec<String>,
        permit: std::collections::BTreeSet<CapabilityName>,
        carried_for: Option<DaemonId>,
    ) -> Result<sw_kernel::replica::Snapshot, CoreError> {
        self.call(move |kernel, _| kernel.replication_snapshot(&views, &permit, carried_for))
            .await
    }

    /// Runs `call` on the driver's thread against the kernel and answers what it returns.
    pub(crate) async fn call<T: Send + 'static>(
        &self,
        call: impl FnOnce(&mut sw_kernel::Kernel, Timestamp) -> T + Send + 'static,
    ) -> Result<T, CoreError> {
        let receiver = self.ask(|reply: Reply<T>| {
            Input::Call(Box::new(move |kernel, now| {
                let _ = reply.send(call(kernel, now));
            }))
        })?;
        Self::answer(receiver).await
    }

    /// Checks the delegation a run presents against the grant it names, for an Intent or a
    /// read.
    pub async fn check_delegation(
        &self,
        principal: Principal,
        delegation: Delegation,
        acting: Acting,
    ) -> Result<Grant, CoreError> {
        self.call(move |kernel, now| kernel.check_delegation(&principal, &delegation, acting, now))
            .await?
            .map_err(|e| self.refused(e))
    }

    /// The grant `granted_by` names, as it stands now.
    pub async fn grant(&self, granted_by: DecisionId) -> Result<Grant, CoreError> {
        self.call(move |kernel, now| kernel.grant_by_decision(granted_by, now))
            .await?
            .map_err(|e| self.refused(e))
    }

    /// Records a delegated run's read on its grant.
    pub async fn record_read(&self, read: Read) -> Result<(), CoreError> {
        self.call(move |kernel, now| kernel.record_read(&read, now))
            .await?
            .map_err(|e| self.refused(crate::error::from_kernel(e)))
    }

    /// The export View of the tree under `operation`.
    pub async fn export(&self, operation: OperationId) -> Result<Tree, CoreError> {
        self.call(move |kernel, _| kernel.export(operation))
            .await?
            .map_err(|e| self.refused(e))
    }

    /// The root Operations `principal` started after the log position `after`, in the order
    /// they were accepted, with every grant that delegated to it: the trees an agent run's
    /// export is made of.
    pub async fn roots(
        &self,
        principal: Principal,
        after: sw_kernel::Seq,
    ) -> Result<Vec<OperationId>, CoreError> {
        self.call(move |kernel, _| {
            let mut roots: Vec<(sw_kernel::Seq, OperationId)> = kernel
                .operations()
                .filter(|op| op.parent.is_none() && op.cursor > after)
                .filter(|op| {
                    op.principal == principal
                        || (op.capability.as_str() == sw_kernel::delegation::GRANT
                            && op.arguments.get("run").and_then(Value::as_str)
                                == Some(principal.to_string().as_str()))
                })
                .map(|op| (op.cursor, op.id))
                .collect();
            roots.sort();
            roots.into_iter().map(|(_, id)| id).collect()
        })
        .await
    }

    /// What a call retried with no key reaches (Kernel::retried).
    pub async fn retried(
        &self,
        principal: Principal,
        capability: CapabilityName,
        arguments: Value,
    ) -> Result<(Option<IntentKey>, Option<OperationId>), CoreError> {
        self.call(move |kernel, _| kernel.retried(&principal, &capability, &arguments))
            .await
    }

    /// The name of every View the daemon serves.
    pub async fn views(&self) -> Result<Vec<String>, CoreError> {
        self.call(|kernel, _| kernel.view_names()).await
    }

    /// The arguments each View that requires any cannot be read without.
    pub async fn view_arguments(
        &self,
    ) -> Result<Vec<(String, Vec<sw_kernel::ViewArgument>)>, CoreError> {
        self.call(|kernel, _| kernel.view_arguments()).await
    }

    /// The next action of each reason this daemon can answer with (sw_kernel::next).
    pub fn hints(&self) -> &sw_kernel::next::Hints {
        &self.shared.hints
    }

    /// A refusal with its reason's next action when the site that raised it named none.
    pub(crate) fn refused(&self, error: impl Into<CoreError>) -> CoreError {
        match error.into() {
            CoreError::Refused(refusal) => {
                CoreError::Refused(Box::new(self.shared.hints.complete(&refusal)))
            }
            failed => failed,
        }
    }

    /// What `capability` is, as `principal` may see it.
    pub async fn describe(
        &self,
        principal: Principal,
        capability: String,
    ) -> Result<Option<Describe>, CoreError> {
        self.call(move |kernel, _| kernel.describe(&principal, &capability))
            .await
    }

    /// The frozen registry.
    pub fn registry(&self) -> &Registry {
        &self.shared.registry
    }

    /// A capability's schemas, from the frozen registry.
    pub fn schema(&self, capability: &CapabilityName) -> Option<SchemaRead> {
        self.shared.registry.get(capability).map(|decl| SchemaRead {
            capability: decl.name.clone(),
            class: decl.class(),
            input: decl.input.value().clone(),
            output: decl.output.value().clone(),
        })
    }

    /// A placement plan for `requirements`, computed now by the registered planner from
    /// this daemon's Views: it reserves and records nothing. Without a planner it is refused
    /// as an unknown capability.
    pub async fn plan_placement(&self, requirements: Value) -> Result<Value, CoreError> {
        let Some(planner) = self.shared.planner.clone() else {
            return Err(Refusal::new(
                Code::UnknownCapability,
                kernel_reason::SW_CAPABILITY_UNKNOWN,
                "no placement.plan.v1 capability is registered on this daemon",
            )
            .into());
        };
        Ok(planner.plan(&self.family_handle(), requirements).await?)
    }

    /// The capability whose input or output schema has `digest`, and that schema: a
    /// registered capability's or a kernel Operation Intent's.
    pub fn schema_by_digest(&self, digest: &str) -> Option<Value> {
        self.shared
            .registry
            .decls()
            .find_map(|decl| {
                [&decl.input, &decl.output]
                    .into_iter()
                    .find(|schema| schema.digest().to_string() == digest)
                    .map(|schema| schema.value().clone())
            })
            .or_else(|| sw_kernel::describe::kernel_schema_by_digest(digest))
            .or_else(|| self.bundle_schema(digest))
    }

    /// A schema document a Generation this daemon can load names, by its digest.
    fn bundle_schema(&self, digest: &str) -> Option<Value> {
        let source = self.shared.bundles.as_ref()?;
        source.offered().iter().find_map(|offered| {
            source
                .bundle(&offered.digest)?
                .decls
                .iter()
                .find_map(|decl| {
                    [&decl.input, &decl.output]
                        .into_iter()
                        .find(|schema| schema.digest().to_string() == digest)
                        .map(|schema| schema.value().clone())
                })
        })
    }

    /// A capability's input schema digest, which an Intent names.
    pub fn schema_digest(&self, capability: &CapabilityName) -> Option<String> {
        self.shared
            .registry
            .get(capability)
            .map(|decl| decl.input.digest().to_string())
    }

    /// Every entry committed this epoch, newest last, for the event streams.
    pub fn feed(&self) -> &Feed {
        &self.shared.feed
    }

    /// Resolves `machine` through the catalogue's `machines` View, by its key or, when one
    /// row alone ends with it, by its bare name, to the raw output reader of its instance, or
    /// to the catalogue's relay of its owner's output when another daemon owns it.
    pub async fn output(&self, machine: &str) -> Result<OutputSource, CoreError> {
        self.output_of(machine, Relay::Owners).await
    }

    /// Resolves `machine` as [`Daemon::output`] does among this daemon's own machines
    /// only: a peer's read of a machine this daemon runs, which is never relayed again.
    pub async fn own_output(&self, machine: &str) -> Result<OutputSource, CoreError> {
        self.output_of(machine, Relay::Never).await
    }

    async fn output_of(&self, machine: &str, relay: Relay) -> Result<OutputSource, CoreError> {
        let request = ViewRequest {
            view: "machines".into(),
            operation: None,
            budget: Budget {
                rows: None,
                bytes: None,
            },
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        };
        let page = match relay {
            Relay::Owners => self.catalogue_view(request).await?,
            Relay::Never => self.view(request).await?,
        };
        let name = qualified(&page, machine);
        let unread = |detail: String| {
            Refusal::new(
                Code::CapabilityUnsupported,
                reason::SW_OUTPUT_UNREAD,
                detail,
            )
            .with_hint("Raw output is not available on this instance: read the machine's facts with facts.observe.v1 or run a diagnosis capability through its family.")
        };
        // A row without an instance is on the one instance whose output is read.
        let host = match self.shared.outputs.keys().next() {
            Some(first) if self.shared.outputs.len() == 1 => first.clone(),
            _ => InstanceId::new("local").map_err(|e| unread(e.to_string()))?,
        };
        let me = self.shared.info.id;
        match resolve(&page, &name, None, &host, me)? {
            Target::Local { name, instance, .. } => {
                let reader = self.shared.outputs.get(&instance).cloned().ok_or_else(|| {
                    unread(format!(
                        "no reader of raw output is registered for the {instance} instance"
                    ))
                })?;
                Ok(OutputSource::new(name, instance, me, reader))
            }
            Target::Remote { name, owner } => {
                let remote = |detail: String| {
                    Refusal::new(Code::AuthorityUnavailable, reason::SW_TARGET_REMOTE, detail)
                };
                let catalogue = match (relay, &self.shared.catalogue) {
                    (Relay::Owners, Some(catalogue)) => catalogue,
                    _ => {
                        return Err(remote(format!(
                            "{name} belongs to {owner}, and this daemon reads only its own machines' output"
                        ))
                        .into());
                    }
                };
                let reader = catalogue.relay(&owner)?;
                Ok(OutputSource::new(
                    name,
                    InstanceId::new("relay").map_err(|e| unread(e.to_string()))?,
                    owner
                        .parse()
                        .map_err(|e| remote(format!("{owner} is not a daemon ID: {e}")))?,
                    reader,
                ))
            }
        }
    }

    /// The daemon's clock.
    pub fn now(&self) -> Timestamp {
        self.shared.clock.now()
    }

    /// What the driver carries now.
    pub fn load(&self) -> Load {
        let mut load = self
            .shared
            .load
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        load.queue_depth = self.queued();
        load.steps = load.times.steps();
        load
    }

    /// Who this daemon is, for this epoch.
    pub fn info(&self) -> &DaemonInfo {
        &self.shared.info
    }

    /// Tells the driver the manual clock moved.
    pub fn tick(&self) {
        // A stopped driver needs no tick.
        let _ = self.shared.tx.send(Input::Tick);
    }

    /// Stops the driver after the inputs already sent.
    pub fn stop(&self) {
        let _ = self.shared.tx.send(Input::Stop);
    }

    /// Client inputs sent and not yet taken.
    pub fn queued(&self) -> usize {
        self.shared.queued.load(Ordering::Acquire)
    }
}

/// Whether a read of a machine's output may be relayed from the daemon that owns it: a
/// client's may, a peer's never, so relays are not chained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Relay {
    Owners,
    Never,
}

/// `name` as a `machines` row's key: itself when a row has it, or the one key ending with
/// `/name`.
pub(crate) fn qualified(page: &ViewPage, name: &str) -> String {
    let keys = || page.rows.iter().filter_map(crate::target::machine_of);
    if keys().any(|key| key == name) {
        return name.to_owned();
    }
    let suffix = format!("/{name}");
    let mut ending = keys().filter(|key| key.ends_with(&suffix));
    match (ending.next(), ending.next()) {
        (Some(only), None) => only.to_owned(),
        _ => name.to_owned(),
    }
}
