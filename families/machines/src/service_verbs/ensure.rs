//! `machine.service.ensure.v1` verb and crash-recovery reconciliation.

use std::sync::Arc;

use serde_json::{Value, json};
use sw_compute::OperationContext;
use sw_kernel_types::{EffectCall, Observation, ProviderClass};
use sw_verb::{Described, Plain, Ran, ReconcilableWrite, Reconcile, Reconciled, Verb};

use crate::handlers::{Instances, refused};
use crate::reason;
use crate::verb::{Failure, ran};

use super::types::{
    ActuatorPayload, ServiceEnsureInput, ServiceEnsureOutput, SupervisionCapabilities,
};
use super::{
    ENSURE, compute_launch_key, effective_fence, parse_actuator_error, resolve_executor,
    run_actuator, run_inspect_probe, scoped_slot_key, validate_slot,
};

fn is_posix_env_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
        && !key.starts_with("SOMEWHERE_SVC_")
}

#[allow(clippy::too_many_arguments)]
fn serves_claim(
    instance_id: &str,
    instance_qualified: &str,
    guest_slot_key: &str,
    context: &str,
    ensure_operation: &str,
    out: &ServiceEnsureOutput,
    port: Option<u16>,
    ready_argv: Option<&[String]>,
    cwd: Option<&str>,
    now: jiff::Timestamp,
) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("state".into(), json!("running"));
    obj.insert("instance".into(), json!(instance_id));
    obj.insert("ensure_operation".into(), json!(ensure_operation));
    obj.insert("invocation_id".into(), json!(out.invocation_id));
    obj.insert("launch_key".into(), json!(out.launch_key));
    obj.insert("boot_id".into(), json!(out.boot_id));
    obj.insert("fence".into(), json!(out.fence));
    obj.insert("supervision_backend".into(), json!(out.supervision_backend));
    if context != "default" {
        obj.insert("context".into(), json!(context));
    }
    if let Some(p) = port {
        obj.insert("port".into(), json!(p));
    }
    if let Some(ra) = ready_argv
        && serde_json::to_string(ra).is_ok_and(|s| s.len() <= 512)
    {
        obj.insert("ready_argv".into(), json!(ra));
    }
    if let Some(c) = cwd.filter(|s| !s.is_empty()) {
        obj.insert("cwd".into(), json!(c));
    }
    json!({
        "subject": format!("{instance_qualified}/slot/{guest_slot_key}"),
        "resource": instance_qualified,
        "type": "serves",
        "cardinality": "one",
        "object": {
            "kind": "value",
            "value": Value::Object(obj),
        },
        "observed_at": now,
    })
}

pub(super) struct ServiceEnsure {
    pub(super) instances: Arc<Instances>,
}

impl Verb for ServiceEnsure {
    const NAME: &'static str = "machine.service.ensure.v1";
    type Input = sw_intent_types::machines::MachineServiceEnsure;
    type Output = ServiceEnsureOutput;
    type Class = ReconcilableWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Ensure a managed service slot is running the declared argv under a fenced slot Lease.",
            super::SERVICE_NEVER_DIRECTLY,
        )
        .prerequisite(
            "machine running",
            Some("Start the target machine with machine.start.v1 before ensuring a service slot."),
        )
        .arguments(&[
            ("machine", "Machine name (`provider/name` or bare name)."),
            ("instance", "Optional provider instance ID."),
            ("slot", "Service slot name."),
            ("argv", "Executable and arguments to supervise."),
            ("cwd", "Optional working directory inside the guest."),
            ("env", "Explicit resolved environment variables."),
            ("port", "Optional TCP port checked for foreign unowned listeners."),
            ("request_id", "Idempotency request identifier (defaults to operation intent key)."),
            ("launch_key", "Effective launch specification fingerprint (auto-computed when omitted)."),
            ("fence", "Optional fence ceiling <= slot Lease fence."),
            ("memory_max_bytes", "Optional memory ceiling in bytes."),
            ("memory_max_mandatory", "Refuse to start if the guest backend cannot enforce memory_max_bytes."),
            ("state_dir", "Optional runtime state directory override."),
            ("force_backend", "Optional supervision backend override (`systemd` or `setsid`)."),
            ("ready_argv", "Optional approved readiness probe executable and arguments executed by machine.service.ready.v1."),
        ])
        .example(json!({
            "machine": "local/int-2",
            "slot": "web",
            "argv": ["sh", "-c", "sleep 60"],
            "port": 5173
        }))
    }

    async fn run(
        &self,
        input: ServiceEnsureInput,
        call: EffectCall<'_>,
    ) -> Result<Ran<ServiceEnsureOutput>, Failure> {
        validate_slot(&input.slot)?;
        super::validate_force_backend(input.force_backend.as_deref())?;
        if input.argv.is_empty() || input.argv[0].trim().is_empty() {
            return Err(refused(
                reason::SW_MACHINE_NAME_INVALID,
                "service ensure requires a non-empty argv".into(),
            )
            .into());
        }
        if let Some(ready_argv) = &input.ready_argv
            && (ready_argv.is_empty() || ready_argv[0].trim().is_empty())
        {
            return Err(refused(
                reason::SW_MACHINE_NAME_INVALID,
                "service ensure ready_argv, when supplied, must be non-empty".into(),
            )
            .into());
        }
        let (id, served, bare, executor) = resolve_executor(
            &self.instances,
            &input.machine,
            input.instance.as_deref(),
            ENSURE,
        )?;
        let qualified = crate::row::canonical_ref(id.as_str(), &bare);
        let guest_slot_key = scoped_slot_key(call.context, &bare, &input.slot, served.isolation)?;
        let op = OperationContext::of(&call, None);
        let fence = effective_fence(&call, input.fence);
        let request_id = input
            .request_id
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| call.key.as_str().to_owned());
        let launch_key = input
            .launch_key
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| compute_launch_key(&input));
        let new_invocation_id = format!(
            "inv_{}_{}",
            call.attempt.operation,
            call.attempt.restart.get()
        );

        let mut env = input.env.clone();
        env.entry("PATH".into()).or_insert_with(|| {
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()
        });
        let env_keys: Vec<String> = env
            .keys()
            .filter(|k| is_posix_env_key(k))
            .cloned()
            .collect();
        env.insert("SOMEWHERE_SVC_ACTION".into(), "ensure".into());
        env.insert("SOMEWHERE_SVC_SLOT".into(), guest_slot_key.clone());
        env.insert("SOMEWHERE_SVC_ENV_KEYS".into(), env_keys.join(" "));
        env.insert("SOMEWHERE_SVC_REQUEST_ID".into(), request_id.clone());
        env.insert("SOMEWHERE_SVC_LAUNCH_KEY".into(), launch_key.clone());
        env.insert("SOMEWHERE_SVC_FENCE".into(), fence.to_string());
        env.insert("SOMEWHERE_SVC_NEW_INVOCATION_ID".into(), new_invocation_id);
        if let Some(ready_argv) = &input.ready_argv
            && let Ok(encoded) = serde_json::to_string(ready_argv)
        {
            env.insert("SOMEWHERE_SVC_READY_ARGV_JSON".into(), encoded);
        }
        if let Some(port) = input.port {
            env.insert("SOMEWHERE_SVC_PORT".into(), port.to_string());
        }
        if let Some(cwd) = &input.cwd {
            env.insert("SOMEWHERE_SVC_CWD".into(), cwd.clone());
        }
        if let Some(mem) = input.memory_max_bytes {
            env.insert("SOMEWHERE_SVC_MEMORY_MAX_BYTES".into(), mem.to_string());
        }
        if input.memory_max_mandatory {
            env.insert("SOMEWHERE_SVC_MEMORY_MAX_MANDATORY".into(), "1".into());
        }
        if let Some(dir) = &input.state_dir {
            env.insert("SOMEWHERE_SVC_STATE_DIR".into(), dir.clone());
        }
        if let Some(backend) = &input.force_backend {
            env.insert("SOMEWHERE_SVC_FORCE_BACKEND".into(), backend.clone());
        }

        let out = run_actuator(&*executor, &op, &bare, &qualified, env, &input.argv).await?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let parsed = serde_json::from_str::<ActuatorPayload>(stdout.trim()).ok();
        if !out.succeeded() || parsed.as_ref().and_then(|p| p.ok) != Some(true) {
            return Err(parse_actuator_error(&out, parsed.as_ref()));
        }
        let payload = parsed.ok_or_else(|| parse_actuator_error(&out, None))?;
        let backend = payload
            .supervision_backend
            .unwrap_or_else(|| "setsid".into());
        let capabilities = payload
            .capabilities
            .unwrap_or_else(|| SupervisionCapabilities::for_backend(&backend));
        let mut output = ServiceEnsureOutput {
            machine: qualified.clone(),
            slot: input.slot.clone(),
            action: payload.action.unwrap_or_else(|| "started".into()),
            invocation_id: payload.invocation_id.unwrap_or_default(),
            launch_key: payload.launch_key.unwrap_or(launch_key),
            request_id: payload.request_id.unwrap_or(request_id),
            boot_id: payload.boot_id.unwrap_or_else(|| "unknown-boot".into()),
            fence: payload.fence.unwrap_or(fence),
            alive: payload.alive.unwrap_or(true),
            supervision_backend: backend,
            capabilities,
            pid: payload.pid.filter(|&p| p > 0),
            pgid: payload.pgid.filter(|&p| p > 0),
            start_time: payload.start_time.filter(|s| !s.is_empty()),
            replaced_invocation_id: payload.replaced_invocation_id.filter(|s| !s.is_empty()),
            claims: Vec::new(),
        };
        let ensure_op = call.attempt.operation.to_string();
        let instance_qualified = format!("{id}/{bare}");
        output.claims.push(serves_claim(
            id.as_str(),
            &instance_qualified,
            &guest_slot_key,
            call.context.as_str(),
            &ensure_op,
            &output,
            input.port,
            input.ready_argv.as_deref(),
            input.cwd.as_deref(),
            call.accepted,
        ));

        let summary = format!(
            "Service slot {} on {qualified} {} (invocation={}, backend={}).",
            input.slot, output.action, output.invocation_id, output.supervision_backend
        );
        let native = json!({
            "slot": input.slot,
            "action": output.action,
            "invocation_id": output.invocation_id,
            "launch_key": output.launch_key,
            "fence": output.fence,
        });
        ran(output, native, summary, None, id.as_str())
    }
}

impl Reconcile for ServiceEnsure {
    async fn reconcile(
        &self,
        input: ServiceEnsureInput,
        call: EffectCall<'_>,
    ) -> Result<Reconciled<ServiceEnsureOutput>, Failure> {
        validate_slot(&input.slot)?;
        super::validate_force_backend(input.force_backend.as_deref())?;
        let (id, served, bare, executor) = resolve_executor(
            &self.instances,
            &input.machine,
            input.instance.as_deref(),
            ENSURE,
        )?;
        let qualified = crate::row::canonical_ref(id.as_str(), &bare);
        let op = OperationContext::of(&call, None);
        let fence = effective_fence(&call, input.fence);
        let expected_req = input
            .request_id
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| call.key.as_str().to_owned());
        let expected_lkey = input
            .launch_key
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| compute_launch_key(&input));

        let guest_slot_key = scoped_slot_key(call.context, &bare, &input.slot, served.isolation)?;
        let inspected = match run_inspect_probe(
            &*executor,
            &op,
            &bare,
            &qualified,
            &input.slot,
            &guest_slot_key,
            input.state_dir.as_deref(),
            input.force_backend.as_deref(),
        )
        .await
        {
            Ok(i) => i,
            Err(_) => {
                return Ok(Reconciled::unknown(Observation {
                    provider: id.to_string(),
                    native: json!({"slot": input.slot, "state": "unreachable"}),
                }));
            }
        };

        let observation = Observation {
            provider: id.to_string(),
            native: json!({
                "slot": input.slot,
                "state": inspected.state,
                "alive": inspected.alive,
                "invocation_id": inspected.invocation_id,
                "launch_key": inspected.launch_key,
                "request_id": inspected.request_id,
                "fence": inspected.fence,
            }),
        };

        if inspected.state == "unknown" {
            return Ok(Reconciled::unknown(observation));
        }

        let matched = inspected.alive
            && (inspected.request_id.as_deref() == Some(expected_req.as_str())
                || (inspected.launch_key.as_deref() == Some(expected_lkey.as_str())
                    && inspected.fence.unwrap_or(0) >= fence));
        if matched {
            let mut output = ServiceEnsureOutput {
                machine: qualified.clone(),
                slot: input.slot.clone(),
                action: "replayed".into(),
                invocation_id: inspected.invocation_id.unwrap_or_default(),
                launch_key: inspected.launch_key.unwrap_or(expected_lkey),
                request_id: inspected.request_id.unwrap_or(expected_req),
                boot_id: inspected.boot_id.unwrap_or_else(|| "unknown-boot".into()),
                fence: inspected.fence.unwrap_or(fence),
                alive: true,
                supervision_backend: inspected.supervision_backend,
                capabilities: inspected.capabilities,
                pid: inspected.pid,
                pgid: inspected.pgid,
                start_time: inspected.start_time,
                replaced_invocation_id: None,
                claims: Vec::new(),
            };
            let instance_qualified = format!("{id}/{bare}");
            output.claims.push(serves_claim(
                id.as_str(),
                &instance_qualified,
                &guest_slot_key,
                call.context.as_str(),
                &call.attempt.operation.to_string(),
                &output,
                input.port,
                input.ready_argv.as_deref(),
                input.cwd.as_deref(),
                call.accepted,
            ));
            let summary = format!(
                "Reconciled running service slot {} on {qualified} (invocation={}).",
                input.slot, output.invocation_id
            );
            let native = observation.native.clone();
            return Ok(Reconciled::Completed {
                ran: ran(output, native, summary, None, id.as_str())?,
                observation,
            });
        }

        let revision = format!(
            "slot:{}:boot:{}:state:{}:inv:{}",
            input.slot,
            inspected.boot_id.as_deref().unwrap_or("unknown"),
            inspected.state,
            inspected.invocation_id.as_deref().unwrap_or("none")
        );
        Ok(Reconciled::absent_from_state(observation, revision))
    }

    fn provider_class(&self, arguments: &Value) -> ProviderClass {
        self.instances.class_of(arguments)
    }
}
