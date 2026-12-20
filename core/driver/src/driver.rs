//! The driver (rust-workspace.md, "The kernel's interface to its driver"; rust-r2.md, "Why
//! the driver loop is in core"): one thread owns the [`Kernel`]. It takes inputs from the
//! channel, or sleeps until the kernel's next wake or the next effect's deadline. It spawns
//! each effect on the runtime under a semaphore per effect class and provider instance, so a
//! stuck provider fills its own bulkhead and nothing else, and gives a worker up as lost at
//! its capability's timeout. A panicking effect is a `JoinError`, returned as
//! `SW_EFFECT_PANICKED`. A worker the runtime drops is `effect_lost`. The driver never
//! awaits a provider and never reads a View on a provider's behalf.
//!
//! The kernel decides due on the wall clock (`sw_kernel::Due`). The channel's timeout runs
//! on the monotonic clock, which stops while the host sleeps, so the driver never waits more
//! than [`RECHECK`] before it reads the wall clock again: a host that slept through a wake
//! finds it due within that bound of waking, not one whole wait later. Across each wait it
//! compares the two clocks ([`Gap`]); time the host slept counts toward no effect's timeout.
//!
//! An effect's answer the store cannot commit, as on a full volume, is held
//! ([`crate::held`]) and offered again at each round, at least every [`RECHECK`] (F159).

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use jiff::Timestamp;
use sw_compute::{Clock, InstanceId};
use sw_kernel::policy::Policy;
use sw_kernel::{
    Attempt, AttemptBudget, Code, EffectClass, EffectDone, EffectRequest, IdSource, Kernel,
    KernelConfig, KernelError, OperationId, Recovery, Registry, WaitEvidence,
};
use sw_kernel::{Refusal, Submitted};
use tokio::runtime::Handle;
use tokio::sync::Semaphore;
use tokio::task::AbortHandle;

use crate::compose::Composition;
use crate::daemon::{Answered, Daemon, DaemonInfo, Input, Load, OperationRead, Shared};
use crate::error::{CoreError, reason};
use crate::feed::Feed;
use crate::held::{Answer, Held};
use crate::observability::{Gap, log_expired, record_step_load};
use crate::output::OutputReader;
use crate::plan::Planner;

/// How the driver bounds its work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverConfig {
    /// Client inputs queued before a new one is refused `busy`.
    pub queue: usize,
    /// Effects that run at once per effect class and provider instance.
    pub bulkhead: usize,
}

impl Default for DriverConfig {
    fn default() -> Self {
        Self {
            queue: 1024,
            bulkhead: 4,
        }
    }
}

/// How the driver ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exit {
    /// The daemon gave way: its lifetime settled, and the process exits cleanly.
    GaveWay,
    /// It was told to stop.
    Stopped,
    /// The kernel failed, such as its store.
    Failed(String),
}

/// A running driver: the entry points, what opening the store found, and the thread.
#[derive(Debug)]
pub struct Started {
    pub daemon: Daemon,
    pub recovery: Recovery,
    pub thread: JoinHandle<Exit>,
}

/// What opening needs beside the composition.
pub struct Open<'a> {
    pub path: &'a Path,
    pub policy: Policy,
    pub kernel: KernelConfig,
    pub ids: Box<dyn IdSource>,
    pub clock: Arc<dyn Clock>,
    pub runtime: Handle,
    pub driver: DriverConfig,
}

impl std::fmt::Debug for Open<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Open")
            .field("path", &self.path)
            .field("driver", &self.driver)
            .finish_non_exhaustive()
    }
}

/// Opens the store with the composition's registry and Views, begins an epoch and starts
/// the driver on its own thread.
pub fn open(composition: &Composition, open: Open<'_>) -> Result<Started, CoreError> {
    begin(composition, open, Kernel::open)
}

/// Opens the copy of a store at `open.path` as a restored daemon's new incarnation
/// ([`Kernel::restore`]) and starts the driver: it writes nothing until a person delivers
/// `kernel.daemon.establish.v1` to its transfer, which [`Started::recovery`] names.
pub fn restore(composition: &Composition, open: Open<'_>) -> Result<Started, CoreError> {
    begin(composition, open, Kernel::restore)
}

/// How a store is entered: [`Kernel::open`] or [`Kernel::restore`].
type Enter = fn(
    &Path,
    Registry,
    Policy,
    KernelConfig,
    Box<dyn IdSource>,
    Timestamp,
) -> Result<(Kernel, Recovery), KernelError>;

fn begin(composition: &Composition, open: Open<'_>, enter: Enter) -> Result<Started, CoreError> {
    let mut config = open.kernel;
    config.views.extend(composition.views.iter().cloned());
    config.bundle_views.extend(composition.bundle_views.clone());
    config
        .notifications
        .extend(composition.notifications.iter().cloned());
    config
        .bundle_notifications
        .extend(composition.bundle_notifications.clone());
    config.packets.extend(composition.packets.iter().cloned());
    for (reason, persistence) in composition.classes.iter() {
        config.classes.add(&[sw_kernel::reason::Class {
            reason: reason.clone(),
            persistence,
        }]);
    }
    let build = config.build.clone();
    let protocol = config.protocol.clone();
    let now = open.clock.now();
    let (kernel, recovery) = enter(
        open.path,
        composition.registry.clone(),
        open.policy,
        config,
        open.ids,
        now,
    )
    .map_err(crate::error::from_kernel)?;
    let info = DaemonInfo {
        id: recovery.daemon,
        epoch: recovery.epoch,
        lifetime: recovery.lifetime,
        build,
        started: now,
        protocol,
    };
    let (daemon, thread) = start(
        kernel,
        composition.registry.clone(),
        info,
        open.clock,
        open.runtime,
        open.driver,
        Seams {
            outputs: composition.outputs.clone(),
            planner: composition.planner.clone(),
            bundles: composition.bundles.clone(),
            hints: composition.hints.clone(),
            catalogue: composition.catalogue.clone(),
            views: composition.views.clone(),
            activity_sinks: composition.activity_sinks.clone(),
        },
    )?;
    composition.slot.fill(&daemon);
    composition.family_slot.fill(&daemon.family_handle());
    Ok(Started {
        daemon,
        recovery,
        thread,
    })
}

/// What families hand the entry points beside the registry: the raw output readers by
/// instance and the placement planner.
#[derive(Debug, Clone, Default)]
pub struct Seams {
    pub outputs: BTreeMap<InstanceId, Arc<dyn OutputReader>>,
    pub planner: Option<Arc<dyn Planner>>,
    /// The bundles the kernel loads from, whose schema documents a client fetches by digest.
    pub bundles: Option<Arc<dyn sw_kernel::BundleSource>>,
    /// The next action of each reason the daemon can answer with.
    pub hints: Arc<sw_kernel::next::Hints>,
    /// The other authorities' rows and output.
    pub catalogue: Option<Arc<dyn crate::Catalogue>>,
    /// The keyed-latest Views the composition registered, which a replica folds again.
    pub views: Vec<sw_kernel::ViewDecl>,
    /// Post-step operation activity observers notified when Operations begin or settle.
    pub activity_sinks: Vec<Arc<dyn sw_compose::ActivitySink>>,
}

/// Starts the driver over an opened kernel, with the families' seams.
pub fn start(
    kernel: Kernel,
    registry: Registry,
    info: DaemonInfo,
    clock: Arc<dyn Clock>,
    runtime: Handle,
    config: DriverConfig,
    seams: Seams,
) -> Result<(Daemon, JoinHandle<Exit>), CoreError> {
    let (tx, rx) = mpsc::channel();
    let shared = Arc::new(Shared {
        tx: tx.clone(),
        stopped: AtomicBool::new(false),
        queued: AtomicUsize::new(0),
        capacity: config.queue,
        info,
        registry,
        load: Mutex::new(Load::default()),
        clock: clock.clone(),
        feed: Feed::new(Feed::CAPACITY),
        outputs: seams.outputs,
        planner: seams.planner,
        bundles: seams.bundles,
        hints: seams.hints,
        catalogue: seams.catalogue,
        views: seams.views,
        paged_views: Mutex::default(),
        view_flight: Arc::default(),
    });
    let driver = Driver {
        kernel,
        clock,
        runtime,
        config,
        rx,
        tx,
        shared: shared.clone(),
        bulkheads: HashMap::new(),
        running: BTreeMap::new(),
        held: Held::default(),
        read: None,
        activity_sinks: seams.activity_sinks,
        observer: crate::observability::StepObserver::default(),
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(spawn): the driver thread, joined by its handle"
    )]
    let thread = std::thread::Builder::new()
        .name("forge-driver".into())
        .spawn(move || driver.run())
        .map_err(|e| CoreError::Failed {
            reason: reason::SW_DAEMON_STOPPED.to_string(),
            message: format!("the driver thread did not start: {e}"),
        })?;
    Ok((Daemon { shared }, thread))
}

/// The longest the driver waits on its channel before it reads the wall clock again.
const RECHECK: Duration = Duration::from_secs(15);

/// An effect handed to the runtime.
struct Running {
    attempt: Attempt,
    class: EffectClass,
    deadline: Timestamp,
    budget: Arc<AttemptBudget>,
    abort: AbortHandle,
}

struct Driver {
    kernel: Kernel,
    clock: Arc<dyn Clock>,
    runtime: Handle,
    config: DriverConfig,
    rx: Receiver<Input>,
    tx: Sender<Input>,
    shared: Arc<Shared>,
    bulkheads: HashMap<(EffectClass, String), Arc<Semaphore>>,
    running: BTreeMap<OperationId, Running>,
    /// Answers the store could not commit, one per Operation at most, offered again each
    /// round until it commits them.
    held: Held,
    /// The wall clock and the host's awake time ([`Clock::awake`]) as the driver last read
    /// them.
    read: Option<(Timestamp, Duration)>,
    activity_sinks: Vec<Arc<dyn sw_compose::ActivitySink>>,
    observer: crate::observability::StepObserver,
}

/// The shortest wait when a wake is already due, so a wake the kernel keeps reporting
/// cannot spin the thread.
const SPIN_GUARD: Duration = Duration::from_millis(10);

/// The most steps one round takes before it waits for an input.
const STEPS_PER_ROUND: usize = 10_000;

/// Maximum queued inputs drained per loop iteration so read bursts cannot starve deadline or
/// lease-expiry sweeps.
const MAX_INPUT_DRAIN: usize = 64;

struct PendingSubmit {
    intent: sw_kernel::Intent,
    cause: Option<sw_kernel::CausalLineage>,
    reply: tokio::sync::oneshot::Sender<Result<Answered, CoreError>>,
}

fn clone_core_error(error: &CoreError) -> CoreError {
    match error {
        CoreError::Refused(refusal) => CoreError::Refused(refusal.clone()),
        CoreError::Failed { reason, message } => CoreError::Failed {
            reason: reason.clone(),
            message: message.clone(),
        },
    }
}

impl Driver {
    /// Runs the loop, then closes the feed so every event stream ends.
    fn run(mut self) -> Exit {
        let exit = self.steps();
        self.shared.stopped.store(true, Ordering::Release);
        self.shared.feed.close();
        exit
    }

    fn steps(&mut self) -> Exit {
        let mut need_advance = true;
        loop {
            if need_advance {
                let now = self.now();
                self.held.offer_all(&mut self.kernel, now);
                self.expire(now);
                match self.advance(now) {
                    Ok(true) => return Exit::GaveWay,
                    Ok(false) => {}
                    Err(error) => {
                        tracing::error!(%error, "the kernel failed; the driver stops");
                        return Exit::Failed(error.to_string());
                    }
                }
            }
            let first = match self.wait() {
                Ok(input) => input,
                Err(RecvTimeoutError::Timeout) => {
                    need_advance = true;
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => return Exit::Stopped,
            };
            let mut pending_submits = Vec::new();
            need_advance = false;
            if let Some(exit) = self.take_input(first, &mut pending_submits, &mut need_advance) {
                return exit;
            }
            for _ in 0..MAX_INPUT_DRAIN {
                let Ok(input) = self.rx.try_recv() else {
                    break;
                };
                if let Some(exit) = self.take_input(input, &mut pending_submits, &mut need_advance)
                {
                    return exit;
                }
            }
            need_advance |= self.flush_submits(&mut pending_submits);
            if !need_advance {
                let now = self.clock.now();
                need_advance = !self.held.is_empty()
                    || self.kernel.next_wake().is_some_and(|w| w <= now)
                    || self.running.values().any(|r| r.deadline <= now);
            }
        }
    }

    /// Buffers contiguous `Input::Submit` items and flushes them in FIFO order before any
    /// non-Submit input executes. Returns `Some(Exit::Stopped)` when `Input::Stop` arrives.
    fn take_input(
        &mut self,
        input: Input,
        pending_submits: &mut Vec<PendingSubmit>,
        need_advance: &mut bool,
    ) -> Option<Exit> {
        match input {
            Input::Submit {
                intent,
                cause,
                reply,
            } => {
                self.shared.queued.fetch_sub(1, Ordering::AcqRel);
                pending_submits.push(PendingSubmit {
                    intent: *intent,
                    cause,
                    reply,
                });
                None
            }
            other @ (Input::Deliver { .. }
            | Input::ByKey { .. }
            | Input::Operation { .. }
            | Input::View { .. }
            | Input::Call(_)
            | Input::ReadCall(_)
            | Input::Effect(_)
            | Input::Lost(_)
            | Input::Tick
            | Input::Stop) => {
                *need_advance |= self.flush_submits(pending_submits);
                let (keep_going, mutated) = self.handle(other);
                *need_advance |= mutated;
                (!keep_going).then_some(Exit::Stopped)
            }
        }
    }

    /// Commits any contiguous queued `Input::Submit` burst in one group-commit transaction,
    /// answering callers only after SQLite commits durably. Returns whether any accepted item
    /// requires `advance()`.
    fn flush_submits(&mut self, batch: &mut Vec<PendingSubmit>) -> bool {
        if batch.is_empty() {
            return false;
        }
        let drained = std::mem::take(batch);
        let now = self.now();
        let (intents, replies): (Vec<_>, Vec<_>) = drained
            .into_iter()
            .map(|p| ((p.intent, p.cause), p.reply))
            .unzip();
        match self.kernel.submit_batch(intents, now) {
            Ok(results) => {
                let mut mutated = false;
                for (reply, res) in replies.into_iter().zip(results) {
                    if matches!(
                        res,
                        Ok(Submitted::Accepted { .. }
                            | Submitted::Asked { .. }
                            | Submitted::Delivered { .. })
                    ) {
                        mutated = true;
                    }
                    let answered = res.map(|s| self.answered(s)).map_err(|e| self.refused(e));
                    let _ = reply.send(answered);
                }
                mutated
            }
            Err(error) => {
                let failed = crate::error::from_kernel(error);
                for reply in replies {
                    let _ = reply.send(Err(clone_core_error(&failed)));
                }
                false
            }
        }
    }

    /// Steps the kernel until a step does nothing, spawning every effect it hands out.
    /// True when the daemon gave way.
    fn advance(&mut self, now: Timestamp) -> Result<bool, KernelError> {
        for _ in 0..STEPS_PER_ROUND {
            #[expect(
                clippy::disallowed_methods,
                reason = "debt(time): the driver times each kernel step on the host's monotonic clock"
            )]
            let began = std::time::Instant::now();
            let step = self.kernel.step(now)?;
            record_step_load(
                &self.shared.load,
                began.elapsed(),
                self.running.values().map(|r| r.class),
            );
            let progressed = !step.effects.is_empty()
                || !step.published.is_empty()
                || !step.interrupts.is_empty();
            crate::activity::emit(&self.kernel, &self.activity_sinks, &step.published);
            self.observer.emit(&self.kernel, &step.published);
            self.shared.feed.publish(step.published);
            if let Some(latest) = step.overdue.iter().map(|o| o.late).max() {
                tracing::info!(
                    wakes = step.overdue.len(),
                    latest_seconds = latest.as_secs(),
                    "daemon.overdue: the wakes that fell due while no daemon ran or the host slept fire once"
                );
            }
            for attempt in step.interrupts {
                self.interrupt(attempt);
            }
            for request in step.effects {
                self.spawn(request, now);
            }
            if step.exit {
                return Ok(true);
            }
            if !progressed {
                break;
            }
        }
        Ok(false)
    }

    /// The wall clock now, after acting on how it moved since the last read ([`Gap`]). A
    /// manual clock's awake time moves with it, so it shows a gap only when a test puts the
    /// host to sleep (`ManualClock::doze`).
    fn now(&mut self) -> Timestamp {
        let now = self.clock.now();
        let awake = self.clock.awake();
        if let Some((wall, was_awake)) = self.read.replace((now, awake)) {
            match Gap::of(now.duration_since(wall), awake.saturating_sub(was_awake)) {
                Gap::Steady => {}
                Gap::Slept { span } => {
                    self.kernel
                        .clock_moved_at(sw_kernel::ClockGap::Slept(span), now);
                    for running in self.running.values_mut() {
                        running.deadline = running
                            .deadline
                            .checked_add(span)
                            .unwrap_or(running.deadline);
                        running.budget.extend_for_sleep(span);
                    }
                    tracing::info!(
                        seconds = span.as_secs(),
                        "daemon.woke: the wall clock ran ahead of the process; due wakes fire once and effect timeouts move by the span"
                    );
                }
                Gap::WoundBack { span } => {
                    self.kernel
                        .clock_moved_at(sw_kernel::ClockGap::WoundBack(span), now);
                    tracing::warn!(
                        seconds = span.as_secs(),
                        "daemon.clock: the wall clock went back; wakes already fired stay fired"
                    );
                }
            }
        }
        now
    }

    /// Waits for an input, or until the next wake or effect deadline on the wall clock,
    /// reading it again at least every [`RECHECK`]. A manual clock moves only with an
    /// input, so the driver waits for one.
    fn wait(&mut self) -> Result<Input, RecvTimeoutError> {
        if self.clock.manual() {
            return self.rx.recv().map_err(|_| RecvTimeoutError::Disconnected);
        }
        loop {
            let now = self.now();
            let deadline = self.running.values().map(|r| r.deadline).min();
            // A held answer is offered again within one recheck.
            let held = (!self.held.is_empty())
                .then(|| now.checked_add(RECHECK).ok())
                .flatten();
            let wake = [self.kernel.next_wake(), deadline, held]
                .into_iter()
                .flatten()
                .min();
            let span = match wake {
                // A wake the kernel keeps reporting cannot spin the thread.
                Some(at) if at <= now => return self.rx.recv_timeout(SPIN_GUARD),
                Some(at) => Duration::try_from(at.duration_since(now))
                    .unwrap_or(SPIN_GUARD)
                    .min(RECHECK),
                None => RECHECK,
            };
            match self.rx.recv_timeout(span) {
                // Not due on the wall clock yet: read it again.
                Err(RecvTimeoutError::Timeout) if wake.is_none_or(|at| self.clock.now() < at) => {}
                answer => return answer,
            }
        }
    }

    /// Takes one input; returns `(keep_going, may_need_advance)`.
    fn handle(&mut self, input: Input) -> (bool, bool) {
        if input.is_client() {
            self.shared.queued.fetch_sub(1, Ordering::AcqRel);
        }
        let mutated = input.may_mutate();
        let now = self.now();
        match input {
            Input::Submit {
                intent,
                cause,
                reply,
            } => {
                let mut single = vec![PendingSubmit {
                    intent: *intent,
                    cause,
                    reply,
                }];
                let _ = self.flush_submits(&mut single);
            }
            Input::Deliver {
                to,
                intent,
                by,
                reply,
            } => {
                let res = self.kernel.deliver(to, intent, &by, now);
                let _ = reply.send(self.answer_submitted(res));
            }
            Input::ByKey { scope, key, reply } => {
                let _ = reply.send(self.kernel.by_key(&scope, &key));
            }
            Input::Operation { id, reply } => {
                let answer = match self.kernel.unreadable(id) {
                    Some(unreadable) => Err(self.refused(Refusal::new(
                        Code::StaleGeneration,
                        unreadable.reason.clone(),
                        format!("this build cannot read {id}: {}", unreadable.detail),
                    ))),
                    None => Ok(self.read(id)),
                };
                let _ = reply.send(answer);
            }
            Input::View { request, reply } => {
                let _ = reply.send(self.kernel.read(*request, now).map_err(|e| self.refused(e)));
            }
            Input::Call(call) => call(&mut self.kernel, now),
            Input::ReadCall(call) => call(&self.kernel, now),
            Input::Effect(done) => self.done(*done, now),
            Input::Lost(attempt) => self.lost(attempt),
            Input::Tick => {}
            Input::Stop => return (false, false),
        }
        (true, mutated)
    }

    /// A kernel error as an answer: a refusal with its reason's next action when the site
    /// that raised it named none (sw_kernel::next).
    fn refused(&self, error: impl Into<CoreError>) -> CoreError {
        match error.into() {
            CoreError::Refused(refusal) => {
                CoreError::Refused(Box::new(self.shared.hints.complete(&refusal)))
            }
            failed => failed,
        }
    }

    /// One Operation as the log holds it now, with any live ephemeral result output merged in RAM.
    fn read(&self, id: OperationId) -> Option<Box<OperationRead>> {
        crate::records::read_operation(&self.kernel, id)
    }

    fn answer_submitted(
        &self,
        res: Result<Submitted, sw_kernel::KernelError>,
    ) -> Result<Answered, CoreError> {
        res.map(|s| self.answered(s))
            .map_err(|e| self.refused(crate::error::from_kernel(e)))
    }

    /// An answer with the Operation it names, read before the next step.
    fn answered(&self, submitted: Submitted) -> Answered {
        let id = match &submitted {
            Submitted::Accepted { operation, .. }
            | Submitted::Existing { operation }
            | Submitted::Asked { operation, .. }
            | Submitted::Delivered { operation } => *operation,
        };
        Answered {
            read: self.read(id),
            submitted,
        }
    }

    /// Hands `request` to the runtime under its bulkhead, with the timeout pinned on
    /// `EffectRequest.timeout` (covering both static and dynamically loaded capabilities).
    fn spawn(&mut self, mut request: EffectRequest, now: Timestamp) {
        let timeout = request.timeout;
        let deadline = now.checked_add(timeout).unwrap_or(now);
        let clock = Arc::clone(&self.clock);
        let budget = AttemptBudget::with_clock(now, timeout, Arc::new(move || clock.now()));
        request.budget = Some(Arc::clone(&budget));
        let permits = self
            .bulkheads
            .entry((request.class, request.bulkhead.clone()))
            .or_insert_with(|| Arc::new(Semaphore::new(self.config.bulkhead)))
            .clone();
        let attempt = request.attempt;
        let kind = request.kind;
        let class = request.class;
        let bulkhead = request.bulkhead.clone();
        let capability = request.capability.to_string();
        let task_budget = Arc::clone(&budget);
        let future = request.start();
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(spawn): an effect's task under its bulkhead"
        )]
        let effect = self.runtime.spawn(async move {
            // A closed semaphore is never closed here; without a permit the effect still
            // runs rather than hangs. Bulkhead wait is charged against the same attempt
            // deadline and recorded as pre-abort wait evidence.
            let _permit = {
                let _wait = task_budget.enter_wait(WaitEvidence {
                    bundle: bulkhead,
                    role: "driver".into(),
                    method: capability,
                    stage: "bulkhead".into(),
                    started_at: now,
                });
                permits.acquire_owned().await.ok()
            };
            future.await
        });
        let abort = effect.abort_handle();
        let tx = self.tx.clone();
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(spawn): the task that feeds an effect's result back to the driver"
        )]
        self.runtime.spawn(async move {
            let input = match effect.await {
                Ok(done) => Input::Effect(Box::new(done)),
                Err(error) if error.is_panic() => Input::Effect(Box::new(
                    crate::observability::panicked(attempt, kind, &error.to_string()),
                )),
                Err(_) => Input::Lost(attempt),
            };
            // The driver outlives every worker it spawned until it stops.
            let _ = tx.send(input);
        });
        self.running.insert(
            attempt.operation,
            Running {
                attempt,
                class,
                deadline,
                budget,
                abort,
            },
        );
    }

    /// Gives up every worker past its deadline: the kernel fences its busy claim and
    /// recovers the Operation by its effect class.
    fn expire(&mut self, now: Timestamp) {
        let expired: Vec<OperationId> = self
            .running
            .iter()
            .filter(|(_, r)| r.deadline <= now)
            .map(|(op, _)| *op)
            .collect();
        for op in expired {
            if let Some(running) = self.running.remove(&op) {
                let wait = running.budget.wait_waited_awake(now);
                let waited = running.budget.timeout();
                let wait_evidence = wait.as_ref().map(|(ev, _)| ev.clone());
                running.abort.abort();
                log_expired(op, wait.as_ref());
                self.held.offer(
                    &mut self.kernel,
                    Answer::TimedOut {
                        attempt: running.attempt,
                        waited,
                        wait_evidence,
                    },
                    now,
                );
            }
        }
    }

    /// Stops an effect a cancel reached: its future is dropped, which is a provider call's
    /// cancellation, and the kernel takes it as lost, so the Operation ends cancelled.
    fn interrupt(&mut self, attempt: Attempt) {
        if self
            .running
            .get(&attempt.operation)
            .is_some_and(|r| r.attempt == attempt)
            && let Some(running) = self.running.remove(&attempt.operation)
        {
            running.abort.abort();
            tracing::info!(operation = %attempt.operation, "a cancel stopped the effect in flight");
            let now = self.clock.now();
            self.held
                .offer(&mut self.kernel, Answer::Lost(attempt), now);
        }
    }

    fn done(&mut self, done: EffectDone, now: Timestamp) {
        if self
            .running
            .get(&done.attempt.operation)
            .is_some_and(|r| r.attempt == done.attempt)
        {
            self.running.remove(&done.attempt.operation);
        }
        self.held.offer(&mut self.kernel, Answer::Done(done), now);
    }

    fn lost(&mut self, attempt: Attempt) {
        if self
            .running
            .get(&attempt.operation)
            .is_some_and(|r| r.attempt == attempt)
        {
            self.running.remove(&attempt.operation);
            let now = self.clock.now();
            self.held
                .offer(&mut self.kernel, Answer::Lost(attempt), now);
        }
    }
}

#[cfg(test)]
#[path = "submit_batch_tests.rs"]
mod submit_batch_tests;

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;

    use super::*;

    #[test]
    fn the_gap_names_a_sleep_and_a_clock_set_back_and_tolerates_drift() {
        let secs = SignedDuration::from_secs;
        let ran = Duration::from_secs;
        assert_eq!(Gap::of(secs(15), ran(15)), Gap::Steady);
        assert_eq!(Gap::of(secs(16), ran(15)), Gap::Steady, "a second of drift");
        assert_eq!(
            Gap::of(secs(3615), ran(15)),
            Gap::Slept { span: secs(3600) },
            "an hour asleep inside a 15 s wait"
        );
        assert_eq!(
            Gap::of(secs(-45), ran(15)),
            Gap::WoundBack { span: secs(60) }
        );
    }

    #[test]
    fn read_only_inputs_still_sweep_expired_contested_lease_promptly() {
        use serde_json::json;
        use sw_compute::ManualClock;
        use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
        use sw_kernel::{
            CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute,
            FoldSpec, Intent, IntentKey, Principal, Receipt, RngIds, SchemaDoc,
        };

        struct PendingExec;
        impl Execute for PendingExec {
            fn execute<'a>(
                &'a self,
                _: EffectCall<'a>,
            ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
                Box::pin(std::future::pending())
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let start_at: Timestamp = "2026-12-20T12:00:00Z".parse().expect("ts");
        let clock = Arc::new(ManualClock::new(start_at));
        let policy = Policy {
            layers: vec![
                Layer::parse(
                    "user",
                    "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: '*'}, effect: allow}\n",
                )
                .expect("layer"),
            ],
            ceilings: BTreeMap::new(),
            saved: Saved::new(
                "approvals",
                vec![SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                }],
            )
            .expect("saved"),
            evaluator: FoldSpec {
                view: "evaluator".into(),
                key: "/k".into(),
                replace: false,
                stale_seconds: None,
                unavailable_seconds: None,
            }
            .digest()
            .expect("digest"),
        };
        let mut composer = crate::Composer::new();
        composer.adapter("t");
        let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
        let mut cap = CapabilityDecl::new(
            CapabilityName::new("t.write.v1").expect("cap"),
            any.clone(),
            any,
            Effect::IdempotentWrite(Arc::new(PendingExec)),
            "t",
        );
        let mut lease = sw_kernel::LeaseDecl::member(
            sw_kernel::ResourceKind::Workspace,
            sw_kernel::Mode::ExclusiveWrite,
            "/machine",
            SignedDuration::from_secs(10),
        );
        lease.waits = true;
        cap.leases = vec![lease];
        composer.capability(cap);
        let registry = composer.compose(1).expect("compose").registry;
        let (kernel, recovery) = Kernel::open(
            &dir.path().join("driver-lease.db"),
            registry.clone(),
            policy,
            KernelConfig::default(),
            Box::new(RngIds::seeded(7)),
            start_at,
        )
        .expect("open");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        let info = DaemonInfo {
            id: recovery.daemon,
            epoch: recovery.epoch,
            lifetime: recovery.lifetime,
            build: "test".into(),
            started: start_at,
            protocol: BTreeMap::new(),
        };
        let (daemon, thread) = start(
            kernel,
            registry,
            info,
            clock.clone(),
            rt.handle().clone(),
            DriverConfig::default(),
            Seams::default(),
        )
        .expect("start");

        let make_intent = |key: &str| Intent {
            principal: "p1@host".parse::<Principal>().expect("principal"),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("key"),
            capability: CapabilityName::new("t.write.v1").expect("cap"),
            arguments: json!({"machine": "m1"}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        };
        rt.block_on(async {
            let _first = daemon.submit(make_intent("holder")).await.expect("holder");
            let _second = daemon.submit(make_intent("waiter")).await.expect("waiter");

            let (lease_id, lease_expiry) = daemon
                .call(|k, _| {
                    k.leases()
                        .all()
                        .find(|l| !matches!(l.mode, sw_kernel::Mode::Owner | sw_kernel::Mode::Busy))
                        .map(|l| (l.id, l.expires))
                })
                .await
                .expect("call")
                .expect("holder lease must exist");

            // Subscribe to kernel cursor advances BEFORE setting the clock so we prove
            // deterministically that ONLY the read-only input triggers `advance()` (never
            // relying on the subsequent `daemon.call` entering the same input drain).
            let mut changes = daemon.feed().changes();
            let before = *changes.borrow_and_update();

            // Advance the manual clock past lease expiry and send ONLY a read-only input.
            let past = lease_expiry + SignedDuration::from_secs(1);
            clock.set(past);
            let _ = daemon
                .operation(OperationId::from_parts(start_at, 999))
                .await;

            // The read-only input triggers next_wake() check which sees the expired contested
            // lease, runs advance(), and commits the fence event without any mutating input.
            changes.changed().await.expect("feed open");
            assert_ne!(*changes.borrow(), before);

            let fenced = daemon
                .call(move |k, _| k.leases().find(lease_id).map(|l| l.fenced))
                .await
                .expect("call");
            assert_ne!(
                fenced,
                Some(false),
                "expired contested lease must be fenced or released after a read-only input"
            );
        });
        daemon.stop();
        let _ = thread.join();
    }
}
