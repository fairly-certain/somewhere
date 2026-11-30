//! The four consumer traits over the fake's state. Each call is a future the driver polls:
//! it asks for its work on the first poll and answers once the provider has performed it,
//! or once a fault point lets it go.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::{
    Action, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, CoverageScope,
    ExecChunk, ExecSession, ExecStream, Executor, FaultKind, InstanceId, Inventory, InventoryPage,
    InventoryQuery, Lifecycle, LookupContext, OperationContext, PageCoverage, Preview,
    PreviewAccess, ProviderError, ProviderRefusal, RunReply, RunRequest, TransitionReceipt,
    TransitionRequest, reason,
};
use sw_kernel_types::{CoverageStatus, Disposition, EffectFuture, Observation, Receipt};

use crate::Fake;
use crate::state::{Asked, Family, Performed, Request, State, failed};

/// One poll of a provider call against the provider's state.
type PollFn<T> = Box<dyn FnMut(&mut State) -> Poll<T> + Send>;

/// A provider call the driver polls.
struct Polled<T> {
    fake: Fake,
    poll: PollFn<T>,
}

impl<T> Future for Polled<T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<T> {
        let this = self.get_mut();
        let mut state = this.fake.lock();
        (this.poll)(&mut state)
    }
}

pub(crate) fn polled<T: 'static>(fake: &Fake, poll: PollFn<T>) -> EffectFuture<'static, T> {
    Box::pin(Polled {
        fake: fake.clone(),
        poll,
    })
}

fn past_deadline(state: &State, op: &OperationContext) -> bool {
    op.deadline.is_some_and(|d| state.now >= d)
}

/// Polls the work an asked call made: its answer, or what a fault point makes of it.
pub(crate) fn resolve<T>(
    state: &mut State,
    op: &OperationContext,
    family: Family,
    asked: &Asked,
    action: &Action,
    extract: fn(Performed, bool) -> Result<T, ProviderError>,
) -> Poll<Result<T, ProviderError>> {
    let key = (op.attempt.operation, family);
    match asked {
        Asked::HangBefore => {
            state.sync();
            if past_deadline(state, op) {
                Poll::Ready(Err(ProviderError::refused(
                    reason::SW_PROVIDER_TIMEOUT,
                    action.clone(),
                    format!(
                        "{action} under {} did not begin before its deadline",
                        op.attempt.operation
                    ),
                )))
            } else {
                Poll::Pending
            }
        }
        Asked::HangAfter => {
            let performed = state.answer(key).is_some();
            if performed && past_deadline(state, op) {
                Poll::Ready(Err(ProviderError::OutcomeUnknown {
                    action: action.clone(),
                    operation: op.attempt.operation,
                    cause: "its deadline passed after the effect began".into(),
                }))
            } else {
                Poll::Pending
            }
        }
        Asked::LoseAnswer => match state.answer(key) {
            Some(_) => Poll::Ready(Err(ProviderError::OutcomeUnknown {
                action: action.clone(),
                operation: op.attempt.operation,
                cause: "the answer was lost".into(),
            })),
            None => Poll::Pending,
        },
        Asked::Work { repeated } => match state.answer(key) {
            Some(Ok(performed)) => Poll::Ready(extract(performed, *repeated)),
            Some(Err(error)) => Poll::Ready(Err(error)),
            None => Poll::Pending,
        },
    }
}

/// The reconcile read of `at`'s work in `family`: the kernel's typed answer. The fake keeps
/// its work by attempt, as a provider with a record of attempts does, so the attempt alone finds
/// it and the request adds nothing.
pub(crate) fn reconcile(
    fake: &Fake,
    at: &LookupContext,
    family: Family,
) -> EffectFuture<'static, Result<Disposition, ProviderError>> {
    let key = (at.attempt.operation, family);
    let attempt_key = at.key.as_str().to_owned();
    polled(
        fake,
        Box::new(move |state| {
            state.sync();
            if state.delayed() {
                return Poll::Pending;
            }
            state.tick();
            if state.unreachable() {
                return Poll::Ready(Err(failed(&format!(
                    "{} cannot be reached to look the attempt up",
                    state.name
                ))));
            }
            let observation = |native: Value| Observation {
                provider: state.name.clone(),
                native,
            };
            let instance = InstanceId::new(state.name.clone());
            if let Some(left) = state.unsaid.get_mut(&key.0)
                && *left > 0
            {
                // The provider cannot say what became of the attempt, as the Apple tools
                // cannot after a lost answer.
                *left -= 1;
                return Poll::Ready(Ok(Disposition::Unknown {
                    observation: observation(json!({"cannot_say": true})),
                }));
            }
            if state.lookups == crate::state::Lookups::ByListing {
                // A listing shows what landed, and an empty one proves nothing: the request
                // may still commit, so the absence names no revision.
                return Poll::Ready(Ok(
                    match state.work.get(&key).and_then(|w| w.answer.as_ref()) {
                        Some(Ok(performed)) => {
                            let outcome =
                                receipt_of(performed, instance.as_ref().ok(), &state.name);
                            Disposition::Completed {
                                observation: observation(outcome.native.clone()),
                                outcome,
                            }
                        }
                        _ => Disposition::absent(observation(json!({"listed": false})), ""),
                    },
                ));
            }
            Poll::Ready(Ok(match state.work.get(&key) {
                Some(work) => match &work.answer {
                    Some(Ok(performed)) => {
                        let outcome = receipt_of(performed, instance.as_ref().ok(), &state.name);
                        Disposition::Completed {
                            observation: observation(outcome.native.clone()),
                            outcome,
                        }
                    }
                    Some(Err(error)) => Disposition::Unknown {
                        observation: observation(json!({"error": error.to_string()})),
                    },
                    None => Disposition::Pending {
                        observation: observation(json!({"in_progress": true})),
                        retry: work
                            .ready
                            .duration_since(state.now)
                            .max(SignedDuration::from_secs(1)),
                    },
                },
                None => {
                    if family == Family::Allocation
                        && let Some(found) = state.resources.values().find(|r| {
                            r.metadata.get("sw.attempt").map(String::as_str)
                                == Some(attempt_key.as_str())
                        })
                    {
                        let receipt = AllocationReceipt {
                            action: Action::CREATE,
                            resource: found.clone(),
                            repeated: true,
                            native: json!({"lookup": "metadata", "attempt": attempt_key}),
                        };
                        let outcome = receipt_of(
                            &Performed::Allocation(receipt),
                            instance.as_ref().ok(),
                            &state.name,
                        );
                        return Poll::Ready(Ok(Disposition::Completed {
                            observation: observation(outcome.native.clone()),
                            outcome,
                        }));
                    }
                    Disposition::absent(
                        observation(json!({"found": false})),
                        format!("{}@{}", state.name, state.ledger.effects().len()),
                    )
                }
            }))
        }),
    )
}

/// The kernel's receipt for performed work.
fn receipt_of(performed: &Performed, instance: Option<&InstanceId>, name: &str) -> Receipt {
    match (performed, instance) {
        (Performed::Transition(t), Some(id)) => t.receipt(id),
        (Performed::Allocation(a), Some(id)) => a.receipt(id),
        (Performed::Capture(c), Some(id)) => c.receipt(id),
        (Performed::Transition(t), None) => bare(name, t.native.clone()),
        (Performed::Allocation(a), None) => bare(name, a.native.clone()),
        (Performed::Capture(c), None) => bare(name, c.native.clone()),
        (Performed::Exec(native), _) => bare(name, native.clone()),
        (Performed::Export(bytes), _) => bare(name, json!({"exported": bytes.len()})),
        (Performed::Import(from), _) => bare(name, json!({"from": from})),
    }
}

fn bare(name: &str, native: Value) -> Receipt {
    Receipt {
        provider: name.to_owned(),
        native,
        output: Default::default(),
        summary: String::new(),
        resource_generation: None,
    }
}

impl Inventory for Fake {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        polled(
            self,
            Box::new(move |state| {
                state.sync();
                if let Err(refused) = state.credentials(Action::INVENTORY) {
                    return Poll::Ready(Err(refused));
                }
                if state.hang_listing {
                    return Poll::Pending;
                }
                let failing = state
                    .faults
                    .iter()
                    .position(|f| f.action == Action::INVENTORY && f.kind == FaultKind::FailRead)
                    .map(|i| {
                        let resource = state.faults[i].resource.clone();
                        state.faults[i].times = state.faults[i].times.saturating_sub(1);
                        if state.faults[i].times == 0 {
                            state.faults.remove(i);
                        }
                        resource
                    });
                let wanted =
                    |name: &str| query.names.is_empty() || query.names.iter().any(|n| n == name);
                let page = match failing {
                    Some(None) => InventoryPage {
                        resources: Vec::new(),
                        coverage: vec![PageCoverage {
                            scope: CoverageScope::Inventory,
                            status: CoverageStatus::Unavailable,
                            complete: false,
                            detail: Some("the listing failed".into()),
                        }],
                        ..InventoryPage::default()
                    },
                    Some(Some(broken)) => InventoryPage {
                        resources: state
                            .resources
                            .values()
                            .filter(|r| r.name != broken && wanted(&r.name))
                            .cloned()
                            .collect(),
                        coverage: vec![
                            PageCoverage {
                                scope: CoverageScope::Inventory,
                                status: CoverageStatus::Checked,
                                complete: true,
                                detail: None,
                            },
                            PageCoverage {
                                scope: CoverageScope::Resource(broken.clone()),
                                status: CoverageStatus::Unavailable,
                                complete: false,
                                detail: Some(format!("reading {broken} failed")),
                            },
                        ],
                        ..InventoryPage::default()
                    },
                    None => {
                        let mut resources: Vec<_> = state
                            .resources
                            .values()
                            .filter(|r| wanted(&r.name))
                            .cloned()
                            .collect();
                        for stale in state.sim.drain_stale_deleted() {
                            if wanted(&stale.name) && !resources.iter().any(|r| r.id == stale.id) {
                                resources.push(stale);
                            }
                        }
                        InventoryPage {
                            resources,
                            coverage: vec![PageCoverage {
                                scope: CoverageScope::Inventory,
                                status: CoverageStatus::Checked,
                                complete: true,
                                detail: None,
                            }],
                            ..InventoryPage::default()
                        }
                    }
                };
                Poll::Ready(Ok(page))
            }),
        )
    }
}

impl Allocator for Fake {
    fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        if let AllocationRequest::Create { spec, .. } = &request
            && let Some(constraint) = crate::factory()
                .ok()
                .and_then(|f| f.constraints.refuses(spec))
        {
            return Err(ProviderError::from(
                ProviderRefusal::new(
                    reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!("{} cannot create {spec:?}", self.name()),
                )
                .action(Action::CREATE)
                .constraint(constraint),
            ));
        }
        Ok(AllocationPlan {
            detail: json!({"instance": self.name()}),
            request,
        })
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        plan: AllocationPlan,
    ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>> {
        let op = op.clone();
        let action = plan.request.action();
        let mut asked: Option<Asked> = None;
        polled(
            self,
            Box::new(move |state| {
                if asked.is_none() {
                    if let Err(refused) = state.credentials(action.clone()) {
                        return Poll::Ready(Err(refused));
                    }
                    match state.ask(
                        op.attempt,
                        &op.capability,
                        Request::Allocation(plan.request.clone()),
                    ) {
                        Ok(a) => asked = Some(a),
                        Err(refused) => return Poll::Ready(Err(refused)),
                    }
                }
                let Some(how) = &asked else {
                    return Poll::Pending;
                };
                resolve(
                    state,
                    &op,
                    Family::Allocation,
                    how,
                    &action,
                    |performed, repeated| match performed {
                        Performed::Allocation(mut receipt) => {
                            receipt.repeated = repeated;
                            Ok(receipt)
                        }
                        _ => Err(failed("the allocation's work answered another kind")),
                    },
                )
            }),
        )
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        _request: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        reconcile(self, at, Family::Allocation)
    }
}

impl Lifecycle for Fake {
    fn transition<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let op = op.clone();
        let action = request.action.action();
        let mut asked: Option<Asked> = None;
        polled(
            self,
            Box::new(move |state| {
                if asked.is_none() {
                    if let Err(refused) = state.credentials(action.clone()) {
                        return Poll::Ready(Err(refused));
                    }
                    match state.ask(
                        op.attempt,
                        &op.capability,
                        Request::Transition(request.clone()),
                    ) {
                        Ok(a) => asked = Some(a),
                        Err(refused) => return Poll::Ready(Err(refused)),
                    }
                }
                let Some(how) = &asked else {
                    return Poll::Pending;
                };
                resolve(
                    state,
                    &op,
                    Family::Transition,
                    how,
                    &action,
                    |performed, repeated| match performed {
                        Performed::Transition(mut receipt) => {
                            receipt.repeated = repeated;
                            Ok(receipt)
                        }
                        _ => Err(failed("the transition's work answered another kind")),
                    },
                )
            }),
        )
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        _request: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        reconcile(self, at, Family::Transition)
    }
}

/// What a command is to the fake: one of its own programs, whose work it performs as a
/// provider's and records under the attempt, as the scenario world's truth ledger counts it,
/// or a command its guest answers from the instance's configuration.
enum Program {
    /// `build` reads a result, `workload` writes, `preview` publishes. Each runs on the
    /// resource the request names, a machine or a workspace of the scenario world.
    Recorded(String),
    /// Any other command, answered by the guest of a listed machine.
    Answered,
}

impl Program {
    fn of(argv: &[String]) -> Self {
        match argv {
            [verb] if ["build", "workload", "preview"].contains(&verb.as_str()) => {
                Program::Recorded(verb.clone())
            }
            _ => Program::Answered,
        }
    }
}

impl Executor for Fake {
    fn run<'a>(
        &'a self,
        op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        let verb = match Program::of(&request.argv) {
            Program::Recorded(verb) => verb,
            Program::Answered => {
                let answer = self.answer(&request);
                return Box::pin(std::future::ready(answer));
            }
        };
        let op = op.clone();
        let resource = request.machine;
        let fake = self.clone();
        polled(
            self,
            Box::new(move |state| {
                if let Err(refused) = state.credentials(Action::EXEC) {
                    return Poll::Ready(Err(refused));
                }
                let asked = match state.ask(
                    op.attempt,
                    &op.capability,
                    Request::Exec {
                        verb: verb.clone(),
                        resource: resource.clone(),
                    },
                ) {
                    Ok(asked) => asked,
                    Err(refused) => return Poll::Ready(Err(refused)),
                };
                Poll::Ready(Ok(RunReply::Ran(ExecSession {
                    stream: Box::new(Stream {
                        fake: fake.clone(),
                        op: op.clone(),
                        asked,
                        sent: 0,
                    }),
                    control: None,
                    attach: None,
                })))
            }),
        )
    }

    /// Unknown. The fake records its own programs' work under the attempt, but a command its
    /// guest answers leaves no record, and a run's lookup never answers absent from what the
    /// fake holds.
    fn reconcile<'a>(
        &'a self,
        _at: &'a LookupContext,
        request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let observation = Observation {
            provider: self.name(),
            native: json!({"machine": request.machine, "run": "no record of runs by key"}),
        };
        Box::pin(std::future::ready(Ok(Disposition::Unknown { observation })))
    }
}

/// A session's output: the command's answer once performed, then its exit.
struct Stream {
    fake: Fake,
    op: OperationContext,
    asked: Asked,
    sent: u8,
}

impl ExecStream for Stream {
    fn next(&mut self) -> EffectFuture<'_, Option<Result<ExecChunk, ProviderError>>> {
        let op = self.op.clone();
        let asked = self.asked.clone();
        let sent = self.sent;
        self.sent = sent.saturating_add(1);
        polled(
            &self.fake,
            Box::new(move |state| {
                if sent >= 2 {
                    return Poll::Ready(None);
                }
                let answer = resolve(
                    state,
                    &op,
                    Family::Exec,
                    &asked,
                    &Action::EXEC,
                    |performed, _| match performed {
                        Performed::Exec(native) => Ok(native),
                        _ => Err(failed("the command's work answered another kind")),
                    },
                );
                match answer {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(native)) if sent == 0 => {
                        Poll::Ready(Some(Ok(ExecChunk::Stdout(native.to_string().into_bytes()))))
                    }
                    Poll::Ready(Ok(_)) => Poll::Ready(Some(Ok(ExecChunk::Exit(0)))),
                    Poll::Ready(Err(error)) if sent == 0 => Poll::Ready(Some(Err(error))),
                    Poll::Ready(Err(_)) => Poll::Ready(None),
                }
            }),
        )
    }
}

impl Preview for Fake {
    fn resolve<'a>(
        &'a self,
        machine: &'a str,
        port: u16,
    ) -> EffectFuture<'a, Result<PreviewAccess, ProviderError>> {
        let machine = machine.to_owned();
        polled(
            self,
            Box::new(move |state| {
                state.sync();
                let action = Action::new("preview");
                if let Err(refused) = state.credentials(action.clone()) {
                    return Poll::Ready(Err(refused));
                }
                let name = machine.rsplit('/').next().unwrap_or(&machine);
                let Some(resource) = state.resources.get(name) else {
                    return Poll::Ready(Err(ProviderError::from(
                        ProviderRefusal::new(
                            reason::SW_PROVIDER_TARGET_ABSENT,
                            format!("the fake lists no machine {machine}"),
                        )
                        .action(action)
                        .resource(machine.clone()),
                    )));
                };
                let host_label: String = resource
                    .name
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' {
                            c.to_ascii_lowercase()
                        } else {
                            '-'
                        }
                    })
                    .collect();
                Poll::Ready(Ok(PreviewAccess {
                    url: format!("https://{host_label}.fake.preview.test:{port}"),
                    token_protected: false,
                    launch_url: None,
                    headers: std::collections::BTreeMap::new(),
                }))
            }),
        )
    }
}
