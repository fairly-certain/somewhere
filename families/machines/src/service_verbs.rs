//! GWR-1 portable 4-argv service ownership verbs (`machine.service.{ensure,inspect,stop,ready}.v1`)
//! with [F191] context-scoped fenced slot Leases and `serves` provenance claims.

mod ensure;
mod ready;
pub mod script;
mod stop;
pub mod types;

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::{Executor, OperationContext, RunOutput, RunReply, RunRequest};
use sw_kernel_types::{
    CannotPerform, ContextId, DeriveLease, DispositionKind, EffectCall, EffectError, LeaseDecl,
    LeaseOn, Mode, ResourceKind,
};
use sw_verb::{
    AfterEffect, Described, Plain, Ran, Recovery, RepeatableRead, Verb, complete, declare,
};

use crate::RegisterError;
use crate::handlers::{Instances, Served, refused};
use crate::reason;
use crate::verb::{Failure, ran};

pub use script::SERVICE_ACTUATOR_SCRIPT;
pub use types::{
    ExitReceipt, ServiceEnsureInput, ServiceEnsureOutput, ServiceInspectInput,
    ServiceInspectOutput, ServiceReadyInput, ServiceReadyOutput, ServiceStopInput,
    ServiceStopOutput, SupervisionCapabilities,
};

use ensure::ServiceEnsure;
use ready::ServiceReady;
use stop::ServiceStop;
use types::ActuatorPayload;

/// Capability names for the GWR-1 4-argv service actuator.
pub const ENSURE: &str = ServiceEnsure::NAME;
pub const INSPECT: &str = ServiceInspect::NAME;
pub const STOP: &str = ServiceStop::NAME;
pub const READY: &str = ServiceReady::NAME;

const SLOT_LEASE_TTL: SignedDuration = SignedDuration::from_mins(5);
const ACTUATOR_TIMEOUT: SignedDuration = SignedDuration::from_secs(60);
pub(super) const MAX_EVIDENCE_BYTES: usize = 4096;
pub(super) const SERVICE_NEVER_DIRECTLY: &str =
    "Never directly: plan.apply.v1 dispatches service slot lifecycle and readiness steps.";

fn is_valid_slot_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates a service slot identifier (`[a-zA-Z0-9._-]`, 1..=64 bytes, no traversal).
pub(super) fn validate_slot(slot: &str) -> Result<(), EffectError> {
    if !is_valid_slot_ident(slot) {
        return Err(refused(
            reason::SW_MACHINE_NAME_INVALID,
            format!(
                "invalid service slot {slot:?}: must be 1..=64 ASCII bytes matching [a-zA-Z0-9._-]"
            ),
        ));
    }
    Ok(())
}

/// Validates an optional `force_backend` override (`systemd` or `setsid`).
pub(super) fn validate_force_backend(force_backend: Option<&str>) -> Result<(), EffectError> {
    match force_backend {
        None | Some("systemd" | "setsid") => Ok(()),
        Some(other) => Err(refused(
            reason::SW_SERVICE_SPEC_INVALID,
            format!("invalid force_backend {other:?}: must be \"systemd\" or \"setsid\""),
        )),
    }
}

/// Derives an injective guest-side slot key from `(context, slot)`.
///
/// `validate_slot` restricts `slot` to `[a-zA-Z0-9._-]` (never containing `:`), and `ContextId`
/// is restricted to `[a-z0-9-]` (never containing `:`), so returning `slot` for `default` and
/// `ctx:<context>:<slot>` for non-default Contexts is 100% injective and valid for POSIX paths
/// and systemd user unit names.
pub fn slot_key(context: &ContextId, slot: &str) -> String {
    if context.is_default() {
        slot.to_owned()
    } else {
        format!("ctx:{}:{slot}", context.as_str())
    }
}

fn is_valid_context_ident(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && !s.bytes().any(|b| matches!(b, b'/' | b':' | b'\0'))
}

/// Derives an injective slot key from `(context, machine, slot, isolation)`.
/// Non-`Process` isolations reuse [`slot_key`]; `Isolation::Process` scopes by `machine`
/// (`host:<machine>:<slot>` or `ctx:<context>:host:<machine>:<slot>`) so machines sharing a host
/// never collide on state dirs, logs, systemd units, or `serves` claim subjects.
pub fn scoped_slot_key(
    context: &ContextId,
    machine: &str,
    slot: &str,
    isolation: sw_compute::Isolation,
) -> Result<String, EffectError> {
    if !context.is_default() && !is_valid_context_ident(context.as_str()) {
        return Err(refused(
            reason::SW_MACHINE_NAME_INVALID,
            format!("invalid context identifier {:?}", context.as_str()),
        ));
    }
    validate_slot(slot)?;
    if isolation != sw_compute::Isolation::Process {
        return Ok(slot_key(context, slot));
    }
    if !is_valid_slot_ident(machine) {
        return Err(refused(
            reason::SW_MACHINE_NAME_INVALID,
            format!(
                "invalid machine name {machine:?} for process-scoped slot key: must be 1..=64 ASCII bytes matching [a-zA-Z0-9._-] and not '.' or '..'"
            ),
        ));
    }
    if context.is_default() {
        Ok(format!("host:{machine}:{slot}"))
    } else {
        Ok(format!("ctx:{}:host:{machine}:{slot}", context.as_str()))
    }
}

/// Computes a deterministic `launch_key` digest from the effective launch specification.
pub fn compute_launch_key(input: &ServiceEnsureInput) -> String {
    let spec = json!({
        "argv": input.argv,
        "cwd": input.cwd,
        "env": input.env,
        "port": input.port,
        "memory_max_bytes": input.memory_max_bytes,
        "ready_argv": input.ready_argv,
    });
    let canonical = serde_json::to_string(&spec).unwrap_or_default();
    sw_digest::digest::<sw_digest::Payload>(&canonical)
        .map(|d| d.to_string())
        .unwrap_or_else(|_| format!("launch:{}", input.slot))
}

/// Resolves the effective monotonic fence for this call: bounded by the kernel's slot Lease
/// fence when present, or falling back to `input_fence` / `call.attempt.fence`.
pub(super) fn effective_fence(call: &EffectCall<'_>, input_fence: Option<u64>) -> u64 {
    let lease_fence = call
        .fences
        .iter()
        .find(|p| p.resource.id.contains("slot:"))
        .or_else(|| call.fences.first())
        .map(|p| p.fence.get());
    match (lease_fence, input_fence) {
        (Some(lf), Some(req)) => req.min(lf),
        (Some(lf), None) => lf,
        (None, Some(req)) => req,
        (None, None) => call.attempt.fence.get(),
    }
}

pub(super) fn clip_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Builds the [F191] context-scoped fenced slot Lease on `(machine, slot)`.
pub(crate) fn slot_lease(instances: &Arc<Instances>, ttl: SignedDuration) -> LeaseDecl {
    let instances = instances.clone();
    LeaseDecl::on(
        ResourceKind::Resource,
        Mode::ExclusiveWrite,
        LeaseOn::Derived(DeriveLease(Arc::new(move |arguments, machines| {
            let machine = arguments
                .get("machine")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())?;
            let slot = arguments
                .get("slot")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())?;
            let viewed = machines.machine(machine);
            let canonical = if viewed != machine {
                viewed
            } else {
                let instance = arguments.get("instance").and_then(Value::as_str);
                instances.canonical(machine, instance).unwrap_or(viewed)
            };
            Some(format!("slot:{canonical}#{slot}"))
        }))),
        ttl,
    )
    .naming("the service slot's exclusive writer")
    .context_scoped()
    .waiting()
}

pub(super) fn resolve_executor(
    instances: &Instances,
    machine: &str,
    instance: Option<&str>,
    verb: &str,
) -> Result<(sw_compute::InstanceId, Served, String, Arc<dyn Executor>), EffectError> {
    let (id, served, name) = instances.target(machine, instance)?;
    let executor = served.executor.clone().ok_or_else(|| {
        refused(
            reason::SW_MACHINE_GUEST_UNREACHABLE,
            format!("the {id} instance has no executor for {verb}"),
        )
    })?;
    Ok((id, served.clone(), name.name, executor))
}

pub(super) async fn run_actuator(
    executor: &dyn Executor,
    op: &OperationContext,
    bare_machine: &str,
    qualified_machine: &str,
    env: BTreeMap<String, String>,
    extra_argv: &[String],
) -> Result<RunOutput, Failure> {
    let mut argv = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        SERVICE_ACTUATOR_SCRIPT.to_owned(),
        "sw-svc".to_owned(),
    ];
    argv.extend(extra_argv.iter().cloned());
    let mut req = RunRequest::home(bare_machine, argv, ACTUATOR_TIMEOUT);
    req.env = env;
    match executor.run(op, req).await? {
        RunReply::Ran(session) => Ok(session.output().await?),
        RunReply::NotRunning { state } => Err(refused(
            reason::SW_MACHINE_NOT_RUNNING,
            format!(
                "{qualified_machine} is {state:?}, not running; start it with machine.start.v1 first"
            ),
        )
        .into()),
    }
}

pub(super) fn parse_actuator_error(out: &RunOutput, payload: Option<&ActuatorPayload>) -> Failure {
    if let Some(p) = payload {
        let detail = p.detail.clone().unwrap_or_default();
        match p.error.as_deref() {
            Some("port_conflict") => {
                let (port, pid) = (p.port.unwrap_or(0), p.foreign_pid.unwrap_or(0));
                let msg = if detail.is_empty() {
                    format!(
                        "port {port} is held by foreign unowned process {pid}; refusing SIGKILL"
                    )
                } else {
                    detail
                };
                return refused(reason::SW_SERVICE_PORT_CONFLICT, msg).into();
            }
            Some("stale_fence") => {
                return refused(
                    reason::SW_SERVICE_STALE_FENCE,
                    if detail.is_empty() {
                        format!(
                            "presented fence {:?} is older than recorded fence {:?}",
                            p.fence, p.recorded_fence
                        )
                    } else {
                        detail
                    },
                )
                .into();
            }
            Some("memory_ceiling_unsupported") => {
                return refused(
                    reason::SW_SERVICE_CAPABILITY_UNSUPPORTED,
                    if detail.is_empty() {
                        "mandatory memory_max_bytes requires systemd supervision".into()
                    } else {
                        detail
                    },
                )
                .into();
            }
            Some("invalid_backend") => {
                return refused(
                    reason::SW_SERVICE_SPEC_INVALID,
                    if detail.is_empty() {
                        "invalid force_backend (expected systemd or setsid)".into()
                    } else {
                        detail
                    },
                )
                .into();
            }
            Some("stop_failed") => {
                return Failure::Refused(EffectError {
                    code: sw_kernel_types::Code::Failed,
                    reason: reason::SW_SERVICE_STOP_FAILED,
                    message: if detail.is_empty() {
                        "service remained active, enabled, or listening after stop".into()
                    } else {
                        detail
                    },
                    chain: Vec::new(),
                    retryable: true,
                });
            }
            _ => {}
        }
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let msg = if !stderr.is_empty() {
        stderr
    } else if !stdout.is_empty() {
        stdout
    } else {
        format!("service actuator exited {}", out.status)
    };
    Failure::Refused(EffectError {
        code: sw_kernel_types::Code::Failed,
        reason: reason::SW_SERVICE_ACTUATOR_FAILED,
        message: clip_utf8(&msg, 1024),
        chain: Vec::new(),
        retryable: true,
    })
}

fn unknown_inspect(qualified: &str, slot: &str) -> ServiceInspectOutput {
    ServiceInspectOutput {
        machine: qualified.to_owned(),
        slot: slot.to_owned(),
        state: "unknown".into(),
        alive: false,
        invocation_id: None,
        launch_key: None,
        request_id: None,
        boot_id: None,
        fence: None,
        pid: None,
        pgid: None,
        start_time: None,
        supervision_backend: "unknown".into(),
        capabilities: SupervisionCapabilities::default(),
        boot_enabled: None,
        exit_receipt: None,
    }
}

fn parse_inspect_output(qualified: &str, slot: &str, out: &RunOutput) -> ServiceInspectOutput {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let trimmed = stdout.trim();
    if !out.succeeded() || trimmed.is_empty() {
        return unknown_inspect(qualified, slot);
    }
    let Ok(payload) = serde_json::from_str::<ActuatorPayload>(trimmed) else {
        return unknown_inspect(qualified, slot);
    };
    let backend = payload
        .supervision_backend
        .unwrap_or_else(|| "unknown".into());
    let capabilities = payload
        .capabilities
        .unwrap_or_else(|| SupervisionCapabilities::for_backend(&backend));
    let alive = payload.alive.unwrap_or(false);
    let state = payload
        .state
        .unwrap_or_else(|| if alive { "running" } else { "unknown" }.into());
    ServiceInspectOutput {
        machine: qualified.to_owned(),
        slot: slot.to_owned(),
        state,
        alive,
        invocation_id: payload.invocation_id.filter(|s| !s.is_empty()),
        launch_key: payload.launch_key.filter(|s| !s.is_empty()),
        request_id: payload.request_id.filter(|s| !s.is_empty()),
        boot_id: payload.boot_id.filter(|s| !s.is_empty()),
        fence: payload.fence,
        pid: payload.pid.filter(|&p| p > 0),
        pgid: payload.pgid.filter(|&p| p > 0),
        start_time: payload.start_time.filter(|s| !s.is_empty()),
        supervision_backend: backend,
        capabilities,
        boot_enabled: payload.boot_enabled,
        exit_receipt: payload.exit_receipt,
    }
}

pub(super) async fn run_inspect_raw(
    executor: &dyn Executor,
    op: &OperationContext,
    bare: &str,
    qualified: &str,
    guest_slot_key: &str,
    state_dir: Option<&str>,
    force_backend: Option<&str>,
) -> Result<RunOutput, Failure> {
    let mut env = BTreeMap::new();
    env.insert("SOMEWHERE_SVC_ACTION".into(), "inspect".into());
    env.insert("SOMEWHERE_SVC_SLOT".into(), guest_slot_key.to_owned());
    if let Some(dir) = state_dir {
        env.insert("SOMEWHERE_SVC_STATE_DIR".into(), dir.to_owned());
    }
    if let Some(backend) = force_backend {
        env.insert("SOMEWHERE_SVC_FORCE_BACKEND".into(), backend.to_owned());
    }
    run_actuator(executor, op, bare, qualified, env, &[]).await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_inspect_probe(
    executor: &dyn Executor,
    op: &OperationContext,
    bare: &str,
    qualified: &str,
    logical_slot: &str,
    guest_slot_key: &str,
    state_dir: Option<&str>,
    force_backend: Option<&str>,
) -> Result<ServiceInspectOutput, Failure> {
    let out = run_inspect_raw(
        executor,
        op,
        bare,
        qualified,
        guest_slot_key,
        state_dir,
        force_backend,
    )
    .await?;
    Ok(parse_inspect_output(qualified, logical_slot, &out))
}

struct ServiceInspect {
    instances: Arc<Instances>,
}

impl Verb for ServiceInspect {
    const NAME: &'static str = "machine.service.inspect.v1";
    type Input = ServiceInspectInput;
    type Output = ServiceInspectOutput;
    type Class = RepeatableRead;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Inspect a managed service slot's live ownership handle, boot ID, fence, and supervision backend.",
            SERVICE_NEVER_DIRECTLY,
        )
        .prerequisite(
            "machine running",
            Some("Start the target machine with machine.start.v1 before inspecting a service slot."),
        )
        .arguments(&[
            ("machine", "Machine name (`provider/name` or bare name)."),
            ("instance", "Optional provider instance ID."),
            ("slot", "Service slot name."),
            ("state_dir", "Optional runtime state directory override."),
            ("force_backend", "Optional supervision backend override (`systemd` or `setsid`)."),
        ])
        .example(json!({"machine": "local/int-2", "slot": "web"}))
    }

    async fn run(
        &self,
        input: ServiceInspectInput,
        call: EffectCall<'_>,
    ) -> Result<Ran<ServiceInspectOutput>, Failure> {
        validate_slot(&input.slot)?;
        validate_force_backend(input.force_backend.as_deref())?;
        let (id, served, bare, executor) = resolve_executor(
            &self.instances,
            &input.machine,
            input.instance.as_deref(),
            INSPECT,
        )?;
        let qualified = format!("{}/{}", served.kind, bare);
        let op = OperationContext::of(&call, None);
        let key = scoped_slot_key(call.context, &bare, &input.slot, served.isolation)?;
        let inspected = run_inspect_probe(
            &*executor,
            &op,
            &bare,
            &qualified,
            &input.slot,
            &key,
            input.state_dir.as_deref(),
            input.force_backend.as_deref(),
        )
        .await?;
        let summary = format!(
            "Service slot {} on {qualified} is {} (alive={}, backend={}).",
            input.slot, inspected.state, inspected.alive, inspected.supervision_backend
        );
        let native = json!({
            "slot": input.slot,
            "state": inspected.state,
            "alive": inspected.alive,
            "supervision_backend": inspected.supervision_backend,
        });
        ran(inspected, native, summary, None, id.as_str())
    }
}

/// Registers `machine.service.{ensure,inspect,stop,ready}.v1` over instances with an `Executor`.
pub(crate) fn register(
    composer: &mut Composer,
    instances: &Arc<Instances>,
) -> Result<(), RegisterError> {
    let host = instances.host.as_str();

    let inspect = ServiceInspect {
        instances: instances.clone(),
    };
    composer.capability(complete(declare(inspect, host).options(|o| {
        o.bulkhead = Some(crate::bulkheads(instances));
        o.resource = Some(crate::handlers::machine_resource(instances));
        o.timeout = ACTUATOR_TIMEOUT;
        o.publishes = vec!["operation".into()];
    }))?);

    let ensure = ServiceEnsure {
        instances: instances.clone(),
    };
    let ensure_recovery = Recovery::from_arguments(
        0,
        json!({
            "machine": "int-2",
            "slot": "web",
            "argv": ["sh", "-c", "sleep 1"]
        }),
        DispositionKind::Unknown,
        AfterEffect::CannotPerform(CannotPerform::ScriptedLookups),
    );
    composer.capability(complete(
        declare(ensure, host)
            .options(|o| {
                o.bulkhead = Some(crate::bulkheads(instances));
                o.leases = vec![slot_lease(instances, SLOT_LEASE_TTL)];
                o.resource = Some(crate::handlers::machine_resource(instances));
                o.timeout = ACTUATOR_TIMEOUT + SignedDuration::from_secs(30);
                o.publishes = vec!["claims".into(), "operation".into()];
            })
            .recovery(ensure_recovery),
    )?);

    let stop = ServiceStop {
        instances: instances.clone(),
    };
    let stop_recovery = Recovery::from_arguments(
        0,
        json!({
            "machine": "int-2",
            "slot": "web"
        }),
        DispositionKind::Unknown,
        AfterEffect::CannotPerform(CannotPerform::ScriptedLookups),
    );
    composer.capability(complete(
        declare(stop, host)
            .options(|o| {
                o.bulkhead = Some(crate::bulkheads(instances));
                o.leases = vec![slot_lease(instances, SLOT_LEASE_TTL)];
                o.resource = Some(crate::handlers::machine_resource(instances));
                o.timeout = ACTUATOR_TIMEOUT + SignedDuration::from_secs(30);
                o.publishes = vec!["claims".into(), "operation".into()];
            })
            .recovery(stop_recovery),
    )?);

    let ready = ServiceReady {
        instances: instances.clone(),
    };
    composer.capability(complete(declare(ready, host).options(|o| {
        o.bulkhead = Some(crate::bulkheads(instances));
        o.resource = Some(crate::handlers::machine_resource(instances));
        o.timeout = ACTUATOR_TIMEOUT;
        o.publishes = vec![sw_conditions::CONDITIONS_VIEW.into(), "operation".into()];
    }))?);
    let ready_cap = sw_kernel_types::CapabilityName::new(READY)?;
    if composer.folds(sw_conditions::CONDITIONS_VIEW) {
        composer.update(
            sw_conditions::CONDITIONS_VIEW,
            sw_kernel_types::ViewUpdate {
                capability: ready_cap,
                rows: "/conditions".into(),
                whole: false,
            },
        );
    } else {
        composer.fold(sw_conditions::conditions_view(ready_cap));
    }

    Ok(())
}
