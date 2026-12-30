//! Native Rust reference compute provider bundle for `sw-conform` integration tests.
//!
//! Serves the full BP2 contract (`inventory`, `allocate`, `delete`, `start`, `stop`, `run`,
//! `lookup`, `economics`) over stdio via `sw_bundle::main` with zero TypeScript/Bun dependency.
#![cfg_attr(
    not(test),
    allow(
        clippy::disallowed_methods,
        reason = "reference test binary executes requested commands and uses sha2 for account_scope"
    )
)]
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

#[path = "sw_reference_provider/state.rs"]
mod reference_state;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::{ExitCode, Stdio};
use std::sync::{Arc, Mutex, PoisonError};

use reference_state::{State, obs, open_state, resolve_state_dir, role, save_state, sha256_hex};
use serde_json::{Value, json};
use sw_compute::{
    Action, Allocation, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator,
    BillingModel, Constraints, CoverageScope, Economics, EconomicsSource, ExecChunk, ExecSession,
    Executor, Factory, Instance, InstanceId, Inventory, InventoryPage, InventoryQuery, Isolation,
    Lifecycle, LifecycleAction, LookupContext, MachineState, OperationContext, PageCoverage,
    Persistence, Platform, ProviderEconomics, ProviderError, ProviderKind, ProviderRefusal,
    Resource, ResourceGeneration, ResourceId, RunReply, RunRequest, TransitionReceipt,
    TransitionRequest, Verb, reason,
};
use sw_kernel_types::{CoverageStatus, Disposition, EffectFuture, ProviderClass, SchemaDoc};
use tokio::io::AsyncWriteExt as _;

struct ReferenceProvider {
    id: InstanceId,
    account_scope: String,
    state: Arc<Mutex<State>>,
    state_path: Option<PathBuf>,
}

impl ReferenceProvider {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn persist(&self, state: &State) -> Result<(), ProviderError> {
        if let Some(path) = &self.state_path {
            save_state(path, state).map_err(|message| ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message,
            })?;
        }
        Ok(())
    }

    fn find(state: &State, target: &str) -> Option<Resource> {
        state
            .machines
            .get(target)
            .or_else(|| state.machines.values().find(|m| m.id.0 == target))
            .cloned()
    }
}

impl Inventory for ReferenceProvider {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let state = self.lock();
        let resources: Vec<Resource> = state
            .machines
            .values()
            .filter(|m| query.names.is_empty() || query.names.iter().any(|n| n == &m.name))
            .cloned()
            .collect();
        let page = InventoryPage {
            resources,
            coverage: vec![PageCoverage {
                scope: CoverageScope::Inventory,
                status: CoverageStatus::Checked,
                complete: true,
                detail: None,
            }],
            etag: None,
            not_modified: false,
        };
        Box::pin(std::future::ready(Ok(page)))
    }
}

impl Allocator for ReferenceProvider {
    fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        Ok(AllocationPlan {
            detail: json!({"kind": "reference"}),
            request,
        })
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        plan: AllocationPlan,
    ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>> {
        let key = op.key.as_str().to_owned();
        let result = (|| {
            let mut st = self.lock();
            match plan.request {
                AllocationRequest::Create {
                    name,
                    spec,
                    metadata,
                    ttl_seconds,
                    reap_action,
                    lease_until,
                    ..
                } => {
                    if let Some((prev_name, prev_receipt)) = st.attempts.get(&key) {
                        if let Some(req_name) = &name
                            && req_name != prev_name
                        {
                            return Err(ProviderError::from(
                                ProviderRefusal::new(
                                    reason::SW_PROVIDER_KEY_CONFLICT,
                                    format!("attempt already allocated {prev_name}"),
                                )
                                .action(Action::CREATE),
                            ));
                        }
                        let mut repeated = prev_receipt.clone();
                        repeated.repeated = true;
                        return Ok(repeated);
                    }
                    st.seq += 1;
                    let m_name = name.unwrap_or_else(|| format!("ref-{}", st.seq));
                    if st.machines.contains_key(&m_name) {
                        return Err(ProviderError::from(
                            ProviderRefusal::new(
                                reason::SW_PROVIDER_RESOURCE_EXISTS,
                                format!("machine {m_name} already exists"),
                            )
                            .action(Action::CREATE)
                            .resource(m_name),
                        ));
                    }
                    st.generation += 1;
                    let id_str = format!("ref_{}", st.seq);
                    let mut meta = metadata;
                    meta.insert("sw.managed".into(), "true".into());
                    meta.insert("sw.attempt".into(), key.clone());
                    meta.insert("sw.account_scope".into(), self.account_scope.clone());
                    meta.insert("sw.instance".into(), self.id.to_string());
                    if let Some(ttl) = ttl_seconds {
                        meta.insert("sw.ttl_seconds".into(), ttl.to_string());
                    }
                    if let Some(act) = reap_action {
                        meta.insert("sw.reap_action".into(), act.as_str().to_owned());
                    }
                    if let Some(until) = lease_until {
                        meta.insert("sw.lease_until".into(), until.to_string());
                    }
                    let resource = Resource {
                        id: ResourceId(id_str.clone()),
                        name: m_name.clone(),
                        external_id: None,
                        generation: ResourceGeneration(st.generation),
                        state: MachineState::Stopped,
                        platform: Platform {
                            os: "linux".into(),
                            arch: spec.arch.unwrap_or_else(|| "amd64".into()),
                        },
                        memory_mib: None,
                        actions: BTreeSet::from([LifecycleAction::Start, LifecycleAction::Stop]),
                        idle_since: None,
                        provenance: None,
                        channel: None,
                        address: None,
                        metadata: meta,
                    };
                    st.machines.insert(m_name.clone(), resource.clone());
                    let receipt = AllocationReceipt {
                        action: Action::CREATE,
                        resource,
                        repeated: false,
                        native: json!({"id": id_str, "ttl_seconds": ttl_seconds}),
                    };
                    st.attempts.insert(key, (m_name, receipt.clone()));
                    self.persist(&st)?;
                    Ok(receipt)
                }
                AllocationRequest::Delete { id, generation } => {
                    if let Some((_, prev_receipt)) = st.attempts.get(&key) {
                        let mut repeated = prev_receipt.clone();
                        repeated.repeated = true;
                        return Ok(repeated);
                    }
                    let Some(m) = st.machines.values().find(|r| r.id == id).cloned() else {
                        return Err(ProviderError::from(
                            ProviderRefusal::new(
                                reason::SW_PROVIDER_TARGET_ABSENT,
                                format!("no resource {}", id.0),
                            )
                            .action(Action::DELETE)
                            .resource(id.0),
                        ));
                    };
                    if m.generation != generation {
                        return Err(ProviderError::from(
                            ProviderRefusal::new(
                                reason::SW_PROVIDER_TARGET_CHANGED,
                                format!("{} generation changed", m.name),
                            )
                            .action(Action::DELETE)
                            .resource(m.name),
                        ));
                    }
                    if m.state == MachineState::Running {
                        return Err(ProviderError::from(
                            ProviderRefusal::new(
                                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                                format!("cannot delete {} while running", m.name),
                            )
                            .action(Action::DELETE)
                            .resource(m.name)
                            .constraint("state=running"),
                        ));
                    }
                    st.machines.remove(&m.name);
                    st.tombstones.insert(id.0.clone(), m.clone());
                    let receipt = AllocationReceipt {
                        action: Action::DELETE,
                        resource: m.clone(),
                        repeated: false,
                        native: json!({"deleted": id.0}),
                    };
                    st.attempts.insert(key, (m.name, receipt.clone()));
                    self.persist(&st)?;
                    Ok(receipt)
                }
            }
        })();
        Box::pin(std::future::ready(result))
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let key = at.key.as_str();
        let st = self.lock();
        let disp = if let Some((_, receipt)) = st.attempts.get(key) {
            Disposition::Completed {
                outcome: receipt.receipt(&self.id),
                observation: obs(&self.id, json!({"found": true, "key": key})),
            }
        } else {
            match request {
                AllocationRequest::Create { name, .. } => {
                    let found = name
                        .as_deref()
                        .and_then(|n| st.machines.get(n))
                        .filter(|m| m.metadata.get("sw.attempt").map(String::as_str) == Some(key));
                    match found {
                        Some(m) => {
                            let r = AllocationReceipt {
                                action: Action::CREATE,
                                resource: m.clone(),
                                repeated: true,
                                native: json!({"id": m.id.0}),
                            };
                            Disposition::Completed {
                                outcome: r.receipt(&self.id),
                                observation: obs(&self.id, json!({"found": true})),
                            }
                        }
                        None => Disposition::absent(
                            obs(&self.id, json!({"listed": true})),
                            format!("no machine carries sw.attempt={key}"),
                        ),
                    }
                }
                AllocationRequest::Delete { id, .. } => {
                    if st.machines.values().any(|m| m.id == *id) {
                        Disposition::absent(
                            obs(&self.id, json!({"still_present": id.0})),
                            format!("resource {} still present", id.0),
                        )
                    } else if let Some(gone) = st.tombstones.get(&id.0) {
                        let r = AllocationReceipt {
                            action: Action::DELETE,
                            resource: gone.clone(),
                            repeated: true,
                            native: json!({"deleted": id.0}),
                        };
                        Disposition::Completed {
                            outcome: r.receipt(&self.id),
                            observation: obs(&self.id, json!({"deleted": true})),
                        }
                    } else {
                        Disposition::absent(
                            obs(&self.id, json!({"listed": true})),
                            format!("resource {} absent", id.0),
                        )
                    }
                }
            }
        };
        Box::pin(std::future::ready(Ok(disp)))
    }
}

impl Lifecycle for ReferenceProvider {
    fn transition<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let mut st = self.lock();
        let verb = match request.action {
            LifecycleAction::Start => Action::START,
            LifecycleAction::Stop => Action::STOP,
        };
        let Some(mut m) = Self::find(&st, &request.resource) else {
            return Box::pin(std::future::ready(Err(ProviderError::from(
                ProviderRefusal::new(
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    format!("no machine {}", request.resource),
                )
                .action(verb)
                .resource(request.resource),
            ))));
        };
        if let Some(expected) = request.generation
            && m.generation != expected
        {
            return Box::pin(std::future::ready(Err(ProviderError::from(
                ProviderRefusal::new(
                    reason::SW_PROVIDER_TARGET_CHANGED,
                    format!("{} generation changed", m.name),
                )
                .action(verb)
                .resource(m.name),
            ))));
        }
        let desired = match request.action {
            LifecycleAction::Start => MachineState::Running,
            LifecycleAction::Stop => MachineState::Stopped,
        };
        if m.state == desired {
            return Box::pin(std::future::ready(Ok(TransitionReceipt {
                action: request.action,
                resource: m,
                changed: false,
                repeated: true,
                native: json!({"state": desired}),
            })));
        }
        st.generation += 1;
        m.state = desired.clone();
        m.generation = ResourceGeneration(st.generation);
        st.machines.insert(m.name.clone(), m.clone());
        if let Err(err) = self.persist(&st) {
            return Box::pin(std::future::ready(Err(err)));
        }
        Box::pin(std::future::ready(Ok(TransitionReceipt {
            action: request.action,
            resource: m,
            changed: true,
            repeated: false,
            native: json!({"state": desired}),
        })))
    }

    fn reconcile<'a>(
        &'a self,
        _at: &'a LookupContext,
        request: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let st = self.lock();
        let disp = match Self::find(&st, &request.resource) {
            Some(m) => {
                let desired = match request.action {
                    LifecycleAction::Start => MachineState::Running,
                    LifecycleAction::Stop => MachineState::Stopped,
                };
                if m.state == desired {
                    let r = TransitionReceipt {
                        action: request.action,
                        resource: m,
                        changed: false,
                        repeated: true,
                        native: json!({"state": desired}),
                    };
                    Disposition::Completed {
                        outcome: r.receipt(&self.id),
                        observation: obs(&self.id, json!({"matched": true})),
                    }
                } else {
                    Disposition::absent(
                        obs(&self.id, json!({"state": m.state})),
                        "state does not match requested transition",
                    )
                }
            }
            None => Disposition::absent(
                obs(&self.id, json!({"listed": true})),
                "target machine absent",
            ),
        };
        Box::pin(std::future::ready(Ok(disp)))
    }
}

impl Executor for ReferenceProvider {
    fn run<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        let target_state = {
            let st = self.lock();
            Self::find(&st, &request.machine).map(|m| m.state)
        };
        let Some(state) = target_state else {
            return Box::pin(std::future::ready(Err(ProviderError::from(
                ProviderRefusal::new(
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    format!("no machine {}", request.machine),
                )
                .action(Action::EXEC)
                .resource(request.machine),
            ))));
        };
        if state != MachineState::Running {
            return Box::pin(std::future::ready(Ok(RunReply::NotRunning { state })));
        }
        Box::pin(async move {
            let Some((prog, args)) = request.argv.split_first() else {
                return Err(ProviderError::Failed {
                    reason: reason::SW_PROVIDER_FAILED,
                    message: "empty argv".into(),
                });
            };
            let mut cmd = tokio::process::Command::new(prog);
            cmd.args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn().map_err(|e| ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: format!("spawn {prog}: {e}"),
            })?;
            if let Some(bytes) = request.stdin
                && let Some(mut stdin) = child.stdin.take()
            {
                tokio::spawn(async move {
                    let _ = stdin.write_all(&bytes).await;
                    let _ = stdin.shutdown().await;
                });
            }
            let out = child
                .wait_with_output()
                .await
                .map_err(|e| ProviderError::Failed {
                    reason: reason::SW_PROVIDER_FAILED,
                    message: format!("wait {prog}: {e}"),
                })?;
            let mut chunks = Vec::new();
            if !out.stdout.is_empty() {
                chunks.push(ExecChunk::Stdout(out.stdout));
            }
            if !out.stderr.is_empty() {
                chunks.push(ExecChunk::Stderr(out.stderr));
            }
            chunks.push(ExecChunk::Exit(out.status.code().unwrap_or(1)));
            Ok(RunReply::Ran(ExecSession::replay(chunks)))
        })
    }

    fn reconcile<'a>(
        &'a self,
        _at: &'a LookupContext,
        _request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(std::future::ready(Ok(Disposition::Unknown {
            observation: obs(&self.id, json!({"synthetic": true})),
        })))
    }
}

impl Economics for ReferenceProvider {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        Box::pin(std::future::ready(Ok(ProviderEconomics {
            currency: "USD".into(),
            billing_model: BillingModel::Payg,
            source: EconomicsSource::ProviderDefault,
            as_of: None,
            observed_at: None,
            tiers: Vec::new(),
            allowance: None,
            quotas: None,
            data_locality: None,
            notes: None,
            account_scope: Some(self.account_scope.clone()),
            server_ttl_exempt: false,
        })))
    }
}

fn factory() -> Factory {
    Factory {
        kind: ProviderKind::new("reference").expect("kind"),
        schema: SchemaDoc::parse(
            r#"{"type":"object","additionalProperties":false,"properties":{"account_id":{"type":"string"},"state_dir":{"type":"string"}}}"#,
        )
        .expect("schema"),
        verbs: BTreeSet::from([
            Verb::Inventory,
            Verb::Allocate,
            Verb::Delete,
            Verb::Start,
            Verb::Stop,
            Verb::Run,
        ]),
        constraints: Constraints {
            architectures: vec!["amd64".into(), "arm64".into()],
            isolation: Isolation::Container,
            persistence: Persistence::Persistent,
            max_memory_mib: Some(4096),
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        class: ProviderClass::EvidenceOnly,
        build: Arc::new(|factory, config, _deps| {
            let account = config
                .configuration
                .get("account_id")
                .and_then(Value::as_str)
                .unwrap_or("reference-default");
            let state_dir = resolve_state_dir(
                config.configuration.get("state_dir").and_then(Value::as_str),
            );
            let (state, state_path) =
                open_state(config.id.as_str(), state_dir.as_deref()).map_err(|message| {
                    ProviderError::Failed {
                        reason: reason::SW_PROVIDER_FAILED,
                        message,
                    }
                })?;
            let provider = Arc::new(ReferenceProvider {
                id: config.id.clone(),
                account_scope: sha256_hex(&format!("reference:{account}")),
                state,
                state_path,
            });
            let mut instance = Instance::new(config.id.clone(), factory);
            instance.inventory = Some(provider.clone());
            instance.allocator = Some(provider.clone());
            instance.lifecycle = Some(provider.clone());
            instance.executor = Some(provider.clone());
            instance.economics = Some(provider);
            Ok(instance)
        }),
    }
}

fn main() -> ExitCode {
    sw_bundle::main(Ok::<_, String>(factory()), role())
}
