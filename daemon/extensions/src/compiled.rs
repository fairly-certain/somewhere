//! Compiled bundles: a checked manifest and the code behind each capability it provides,
//! linked into this build, with an optional start hook that acquires what the module holds
//! while it runs and gives back what releases it.
//!
//! A compiled handler runs as a task of its own, bounded by its manifest's
//! `timeout_seconds` in wall-clock time. One that answers within it is the Operation's
//! result. One still running at the timeout fails the Operation `SW_EXTENSION_TIMEOUT`
//! at once and is aborted: a handler that awaits ends at its next await, as a Go handler
//! that honours its context does. One that blocks without awaiting, as a wedged handler
//! does, cannot be aborted; it is left running, detached, its worker released so the next
//! invocation runs. At most [`DETACHED_PER_CAPABILITY`] detached runs of one capability go
//! on; past them an invocation is refused `SW_EXTENSION_BUSY` with nothing run. A
//! detached run's late answer is discarded and reported as a late completion.

use std::collections::BTreeMap;
use std::fmt;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use jiff::Timestamp;
use serde_json::{Map, Value};
use sw_kernel::{Await, CapabilityName, Code, EffectError, OperationId, reason};

use crate::manifest::Manifest;

/// How many runs of one capability may go on detached past their timeout.
pub const DETACHED_PER_CAPABILITY: usize = 2;

/// How long an aborted run has to end before it is counted detached.
const ABORT_GRACE: Duration = Duration::from_millis(100);

/// One run of a compiled capability, owned by its task.
#[derive(Debug, Clone)]
pub struct Call {
    pub operation: OperationId,
    pub key: String,
    pub capability: CapabilityName,
    pub arguments: Value,
    pub accepted: Timestamp,
    pub now: Timestamp,
    /// The bundle's requirements that are not ready.
    pub missing: Vec<CapabilityName>,
}

/// What a compiled handler answers: a result, or a wait on a subject until an instant.
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    Done {
        output: Map<String, Value>,
        summary: String,
    },
    Await(Await),
}

/// A future a compiled handler answers with.
pub type Running = Pin<Box<dyn Future<Output = Result<Answer, EffectError>> + Send>>;

/// The code behind one compiled capability.
pub trait CompiledHandler: Send + Sync + fmt::Debug {
    fn run(&self, call: Call) -> Running;
}

/// What a start hook acquired: dropping it releases it.
pub type Held = Box<dyn Send + Sync>;

/// A compiled bundle's start hook: acquires what the module holds while it runs.
pub trait StartHook: Send + Sync + fmt::Debug {
    fn start(&self) -> Result<Held, String>;
}

/// A compiled bundle: its manifest, each capability's handler, its start hook, and where
/// late answers of detached runs are reported.
#[derive(Debug, Clone)]
pub struct Compiled {
    pub manifest: Manifest,
    pub handlers: BTreeMap<String, Arc<dyn CompiledHandler>>,
    pub start: Option<Arc<dyn StartHook>>,
    pub late: Arc<Late>,
}

/// The Operations whose detached run answered after its timeout, in the order they did.
#[derive(Debug, Default)]
pub struct Late(Mutex<Vec<OperationId>>);

impl Late {
    pub fn heard(&self) -> Vec<OperationId> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn push(&self, operation: OperationId) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(operation);
    }
}

/// One compiled capability's runs: its handler, its timeout and how many of its runs go on
/// detached.
#[derive(Debug)]
pub(crate) struct Runs {
    handler: Arc<dyn CompiledHandler>,
    timeout: Duration,
    detached: Arc<AtomicUsize>,
    late: Arc<Late>,
    bundle: String,
    watchers: Mutex<tokio::task::JoinSet<()>>,
}

impl Runs {
    pub(crate) fn new(
        handler: Arc<dyn CompiledHandler>,
        timeout_seconds: u64,
        late: Arc<Late>,
        bundle: String,
    ) -> Self {
        Self {
            handler,
            timeout: Duration::from_secs(timeout_seconds.max(1)),
            detached: Arc::default(),
            late,
            bundle,
            watchers: Mutex::new(tokio::task::JoinSet::new()),
        }
    }

    /// Runs `call` within the timeout.
    pub(crate) async fn run(&self, call: Call) -> Result<Answer, EffectError> {
        if self.detached.load(Ordering::SeqCst) >= DETACHED_PER_CAPABILITY {
            return Err(EffectError::new(
                Code::Failed,
                reason::Reason::new("SW_EXTENSION_BUSY"),
                format!(
                    "{} has {DETACHED_PER_CAPABILITY} runs past their timeout still going; nothing ran",
                    self.bundle
                ),
            ));
        }
        let operation = call.operation;
        let capability = call.capability.clone();
        let mut running = tokio::task::JoinSet::new();
        running.spawn(self.handler.run(call));
        match tokio::time::timeout(self.timeout, running.join_next()).await {
            Ok(Some(Ok(answer))) => answer,
            Ok(Some(Err(joined))) => Err(EffectError::new(
                Code::Failed,
                reason::Reason::new("SW_EFFECT_PANICKED"),
                format!("{capability}'s handler ended without an answer: {joined}"),
            )),
            Ok(None) => Err(EffectError::new(
                Code::Failed,
                reason::Reason::new("SW_EFFECT_PANICKED"),
                format!("{capability}'s handler ended without an answer"),
            )),
            Err(_) => {
                // A handler that awaits ends at its next await once aborted; one that does
                // not end within a moment ignores its cancellation and goes on detached.
                running.abort_all();
                if tokio::time::timeout(ABORT_GRACE, running.join_next())
                    .await
                    .is_err()
                {
                    let detached = self.detached.clone();
                    let late = self.late.clone();
                    detached.fetch_add(1, Ordering::SeqCst);
                    let mut watchers = self.watchers.lock().unwrap_or_else(PoisonError::into_inner);
                    while watchers.try_join_next().is_some() {}
                    watchers.spawn(async move {
                        let answered = matches!(running.join_next().await, Some(Ok(_)));
                        detached.fetch_sub(1, Ordering::SeqCst);
                        if answered {
                            late.push(operation);
                            tracing::warn!(%operation, "a detached run answered after its timeout; its answer is discarded");
                        }
                    });
                }
                Err(EffectError::new(
                    Code::Failed,
                    reason::Reason::new("SW_EXTENSION_TIMEOUT"),
                    format!(
                        "{capability} of {} ran past its {} s timeout",
                        self.bundle,
                        self.timeout.as_secs()
                    ),
                ))
            }
        }
    }
}
