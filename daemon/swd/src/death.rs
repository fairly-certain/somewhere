//! The live kill gate's death (durability delivery, "the failure campaign"): `forged-harness`
//! dies as a process loss does, by SIGKILL to itself, with no destructor run and nothing more
//! written or answered. `harness-world.json` arms one [`Death`] and asks for every boundary to
//! be recorded, so a dry run enumerates the boundaries the gate then kills at, rather than a
//! sleep that hopes to land on one. Only the `harness` feature builds this module.

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use sw_compute::{
    AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, CaptureReceipt,
    CaptureRequest, Captures, Deps, ExportedCapture, Factory, HttpRequest, HttpResponse,
    ImportedCapture, Instance, Lifecycle, LookupContext, OperationContext, ProcessError,
    ProviderError, TransitionReceipt, TransitionRequest, UnixHttp,
};
use sw_family_machines::Program;
use sw_family_machines::stages::{
    Deleted, LifecycleRequest, Provisioner, Stage, StageLookup, StageReport,
};
use sw_kernel::faults::{Boundary, FaultAction, FaultHook};
use sw_kernel::{Disposition, EffectFuture};

/// Where the process dies.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "at", rename_all = "snake_case", deny_unknown_fields)]
pub enum Death {
    /// At the `nth` journal boundary, counted from one, that an Operation of one of
    /// `capabilities` reaches in this process.
    Boundary { capabilities: Vec<String>, nth: u32 },
    /// Once the provider has answered an effect of `capability`, as an Operation context names
    /// it, and before the kernel records the receipt: an allocation, a transition, a capture
    /// or a restore, or a stage or deletion of a kind's own program. Only a provider instance
    /// the harness wraps reaches it: the docker kind's and the firecracker kind's.
    Answer { capability: String },
    /// Once the engine or runtime has answered the first request whose method is `method` and
    /// whose path holds `path`, inside one provider call: for a Docker create, after the
    /// container is made and before its answer is recorded. Only the kinds the harness wraps
    /// reach it.
    EngineAnswer { method: String, path: String },
    /// While the first request whose method is `method` and whose path holds `path` is in
    /// flight, `after_ms` after it was sent: the client vanishes with the request open. Only
    /// the kinds the harness wraps reach it.
    InFlight {
        method: String,
        path: String,
        after_ms: u64,
    },
    /// Not the daemon: once the engine has answered the first request whose method is
    /// `method` and whose path holds `path`, the provider bundle's process is killed with its
    /// whole group, as a crash of the process is, and the daemon lives (K2 phase 3). Only a
    /// kind served by a provider bundle reaches it.
    Process { method: String, path: String },
}

/// A request the harness's docker or firecracker kind sends over its Unix socket and whose
/// answer it drops once, as a connection that closed before the answer: the process lives on.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Lose {
    pub method: String,
    pub path: String,
}

impl Lose {
    fn matches(&self, request: &HttpRequest) -> bool {
        request.method == self.method && request.path.contains(&self.path)
    }
}

/// The client the harness's docker and firecracker kinds reach their socket through: the
/// composition root's, with the armed death after an answer and the armed lost answer. For
/// the docker kind it serves the bundle's process's `deps.http`.
#[derive(Debug)]
struct DyingHttp {
    inner: Arc<dyn UnixHttp>,
    die: Option<Lose>,
    /// The request the process dies during, and how long after sending it.
    in_flight: Option<(Lose, u64)>,
    lose: Option<Lose>,
    lost: AtomicBool,
    /// The request after whose answer the bundle's process is killed, once, and the session
    /// that ends it.
    process: Option<(Lose, sw_bundle::Session)>,
    killed: AtomicBool,
}

impl UnixHttp for DyingHttp {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        Box::pin(async move {
            let dies = self.die.as_ref().is_some_and(|d| d.matches(&request));
            let loses = self.lose.as_ref().is_some_and(|l| l.matches(&request))
                && !self.lost.swap(true, Ordering::SeqCst);
            let what = format!("{} {}", request.method, request.path);
            #[expect(
                clippy::disallowed_methods,
                reason = "debt(time): the harness's in-flight death waits its delay on tokio's timer"
            )]
            if let Some((_, after_ms)) =
                self.in_flight.as_ref().filter(|(d, _)| d.matches(&request))
            {
                let answer = self.inner.request(request);
                tokio::select! {
                    _ = answer => die(&format!("{what} was answered within {after_ms} ms, before the in-flight death")),
                    () = tokio::time::sleep(std::time::Duration::from_millis(*after_ms)) => {
                        die(&format!("{what} in flight for {after_ms} ms"))
                    }
                }
            }
            let kills = self
                .process
                .as_ref()
                .filter(|(p, _)| p.matches(&request))
                .map(|(_, session)| session.clone());
            let answer = self.inner.request(request).await;
            if dies {
                die(&format!("the engine answered {what}"));
            }
            if let Some(session) = kills
                && !self.killed.swap(true, Ordering::SeqCst)
            {
                let ended = session.end_process();
                tracing::warn!(request = %what, ended, "harness.process");
            }
            if loses {
                tracing::warn!(request = %what, "harness.lose");
                return Err(ProcessError::Io {
                    program: "the provider's socket".into(),
                    message: format!("{what}: the connection closed before the answer (harness)"),
                });
            }
            answer
        })
    }
}

/// One boundary as the dry run records it.
#[derive(Debug, Clone, Serialize)]
struct Recorded<'a> {
    operation: String,
    capability: &'a str,
    key: &'a str,
    after: String,
    seq: u64,
    transaction: u64,
}

/// The exit of a process the gate killed: no return.
pub fn die(why: &str) -> ! {
    tracing::warn!(why, "harness.die");
    #[allow(unsafe_code)]
    // SAFETY: kill(2) with this process's own ID and SIGKILL takes no pointer and ends the
    // process at once; nothing after it runs.
    unsafe {
        libc::kill(libc::getpid(), libc::SIGKILL);
    }
    // SIGKILL cannot be caught; this is never reached.
    std::process::abort()
}

/// The kernel's hook for the gate: records every boundary when asked and dies at the armed
/// one.
#[derive(Debug)]
pub struct BoundaryHook {
    pub death: Option<Death>,
    pub record: Option<PathBuf>,
    pub reached: u32,
}

impl FaultHook for BoundaryHook {
    fn at(&mut self, boundary: &Boundary) -> FaultAction {
        let capability = boundary.capability.as_str();
        if let Some(path) = &self.record {
            let line = Recorded {
                operation: boundary.operation.to_string(),
                capability,
                key: boundary.key.as_str(),
                after: boundary.after.to_string(),
                seq: boundary.seq.get(),
                transaction: boundary.transaction.get(),
            };
            if let Ok(mut text) = serde_json::to_vec(&line) {
                text.push(b'\n');
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt(files): the harness appends each death to its record"
                )]
                let written = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .and_then(|mut f| f.write_all(&text).and_then(|()| f.sync_data()));
                if let Err(error) = written {
                    tracing::error!(%error, "the harness could not record a boundary");
                }
            }
        }
        if let Some(Death::Boundary { capabilities, nth }) = &self.death
            && capabilities.iter().any(|c| c == capability)
        {
            self.reached += 1;
            if self.reached == *nth {
                die(&format!(
                    "boundary {nth} of {capabilities:?}: {capability} after {} at {}",
                    boundary.after,
                    boundary.seq.get()
                ));
            }
        }
        FaultAction::Continue
    }
}

/// The kernel's hooks in turn: the first that kills wins.
pub struct Hooks(pub Vec<Box<dyn FaultHook>>);

impl std::fmt::Debug for Hooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Hooks").field(&self.0.len()).finish()
    }
}

impl FaultHook for Hooks {
    fn at(&mut self, boundary: &Boundary) -> FaultAction {
        for hook in &mut self.0 {
            if hook.at(boundary) == FaultAction::Kill {
                return FaultAction::Kill;
            }
        }
        FaultAction::Continue
    }
}

/// Dies once an answered effect of the armed capability returns.
fn answered<T>(capability: &str, op: &OperationContext, answer: &Result<T, ProviderError>) {
    if answer.is_ok() && op.capability.as_str() == capability {
        die(&format!(
            "the provider answered {capability} under {} and its receipt is not recorded",
            op.attempt.operation
        ));
    }
}

/// A lifecycle program that dies after the armed capability's answer.
struct DyingProvisioner {
    inner: Arc<dyn Provisioner>,
    capability: String,
}

impl Provisioner for DyingProvisioner {
    fn plan(&self, request: &LifecycleRequest) -> Result<Vec<Stage>, ProviderError> {
        self.inner.plan(request)
    }

    fn run_stage<'a>(
        &'a self,
        op: &'a OperationContext,
        request: &'a LifecycleRequest,
        stage: Stage,
    ) -> EffectFuture<'a, Result<StageReport, ProviderError>> {
        Box::pin(async move {
            let answer = self.inner.run_stage(op, request, stage).await;
            answered(&self.capability, op, &answer);
            answer
        })
    }

    fn lookup_stage<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a LifecycleRequest,
        stage: Stage,
    ) -> EffectFuture<'a, Result<StageLookup, ProviderError>> {
        self.inner.lookup_stage(at, request, stage)
    }

    fn delete<'a>(
        &'a self,
        op: &'a OperationContext,
        machine: &'a str,
        force: bool,
    ) -> EffectFuture<'a, Result<Deleted, ProviderError>> {
        Box::pin(async move {
            let answer = self.inner.delete(op, machine, force).await;
            answered(&self.capability, op, &answer);
            answer
        })
    }

    fn absent<'a>(&'a self, machine: &'a str) -> EffectFuture<'a, Result<bool, ProviderError>> {
        self.inner.absent(machine)
    }
}

/// An allocator that dies after the armed capability's answer of a create or a delete: on an
/// instance whose lifecycle the machines family composes from its verbs, a create's machine
/// stage and a delete reach the provider here.
struct DyingAllocator {
    inner: Arc<dyn Allocator>,
    capability: String,
}

impl Allocator for DyingAllocator {
    fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        self.inner.plan(request)
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        plan: AllocationPlan,
    ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>> {
        Box::pin(async move {
            let answer = self.inner.apply(op, plan).await;
            answered(&self.capability, op, &answer);
            answer
        })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        self.inner.reconcile(at, request)
    }
}

/// A lifecycle that dies after the armed capability's answer.
struct DyingLifecycle {
    inner: Arc<dyn Lifecycle>,
    capability: String,
}

impl Lifecycle for DyingLifecycle {
    fn supports_force_stop(&self) -> bool {
        self.inner.supports_force_stop()
    }

    fn transition<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        Box::pin(async move {
            let answer = self.inner.transition(op, request).await;
            answered(&self.capability, op, &answer);
            answer
        })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        self.inner.reconcile(at, request)
    }
}

/// Capture verbs that die after the armed capability's answer of a capture or a restore.
struct DyingCaptures {
    inner: Arc<dyn Captures>,
    capability: String,
}

impl Captures for DyingCaptures {
    fn plan(&self, request: &CaptureRequest) -> Result<(), ProviderError> {
        self.inner.plan(request)
    }

    fn sealed(&self, capture: &serde_json::Value) -> Option<sw_compute::CaptureId> {
        self.inner.sealed(capture)
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CaptureRequest,
    ) -> EffectFuture<'a, Result<CaptureReceipt, ProviderError>> {
        Box::pin(async move {
            let answer = self.inner.apply(op, request).await;
            answered(&self.capability, op, &answer);
            answer
        })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a CaptureRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        self.inner.reconcile(at, request)
    }

    fn export<'a>(
        &'a self,
        op: &'a OperationContext,
        capture: &'a serde_json::Value,
        into: &'a std::path::Path,
    ) -> EffectFuture<'a, Result<ExportedCapture, ProviderError>> {
        self.inner.export(op, capture, into)
    }

    fn import<'a>(
        &'a self,
        op: &'a OperationContext,
        from: &'a std::path::Path,
    ) -> EffectFuture<'a, Result<ImportedCapture, ProviderError>> {
        self.inner.import(op, from)
    }
}

/// `factory` with the world's armed death and lost answer: the kinds the harness wraps, the
/// compiled-in firecracker kind and the docker kind's bundle with its `session`, whichever
/// form each takes. Its instances die after the provider's answer of an effect, or after one
/// socket answer, drop one socket answer, or have their bundle's process killed after one,
/// as the world says.
pub fn dying(
    mut factory: Factory,
    death: Option<&Death>,
    lose: Option<&Lose>,
    session: Option<sw_bundle::Session>,
) -> Factory {
    let build = factory.build.clone();
    let answered = match death {
        Some(Death::Answer { capability }) => Some(capability.clone()),
        _ => None,
    };
    let engine = match death {
        Some(Death::EngineAnswer { method, path }) => Some(Lose {
            method: method.clone(),
            path: path.clone(),
        }),
        _ => None,
    };
    let in_flight = match death {
        Some(Death::InFlight {
            method,
            path,
            after_ms,
        }) => Some((
            Lose {
                method: method.clone(),
                path: path.clone(),
            },
            *after_ms,
        )),
        _ => None,
    };
    let process = match (death, session) {
        (Some(Death::Process { method, path }), Some(session)) => Some((
            Lose {
                method: method.clone(),
                path: path.clone(),
            },
            session,
        )),
        _ => None,
    };
    let lose = lose.cloned();
    factory.build = Arc::new(move |factory, config, deps| {
        let deps = Deps {
            http: deps.http.clone().map(|inner| {
                Arc::new(DyingHttp {
                    inner,
                    die: engine.clone(),
                    in_flight: in_flight.clone(),
                    lose: lose.clone(),
                    lost: AtomicBool::new(false),
                    process: process.clone(),
                    killed: AtomicBool::new(false),
                }) as Arc<dyn UnixHttp>
            }),
            ..deps.clone()
        };
        let mut instance: Instance = build(factory, config, &deps)?;
        if let Some(capability) = &answered {
            instance.allocator = instance.allocator.take().map(|inner| {
                Arc::new(DyingAllocator {
                    inner,
                    capability: capability.clone(),
                }) as Arc<dyn Allocator>
            });
            instance.lifecycle = instance.lifecycle.take().map(|inner| {
                Arc::new(DyingLifecycle {
                    inner,
                    capability: capability.clone(),
                }) as Arc<dyn Lifecycle>
            });
            instance.captures = instance.captures.take().map(|inner| {
                Arc::new(DyingCaptures {
                    inner,
                    capability: capability.clone(),
                }) as Arc<dyn Captures>
            });
        }
        Ok(instance)
    });
    factory
}

/// `program` with the world's armed death after an answer: its stages and deletions die
/// after the provider answered the armed capability, as the program the Firecracker kind
/// brought did before K1's phase 5, when the dying factory wrapped it.
pub fn dying_program(death: Option<&Death>, program: Program) -> Program {
    match death {
        Some(Death::Answer { capability }) => Program {
            provisioner: Arc::new(DyingProvisioner {
                inner: program.provisioner,
                capability: capability.clone(),
            }),
            ready: program.ready,
        },
        _ => program,
    }
}
