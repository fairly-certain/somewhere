//! `machine.service.stop.v1`: fenced, invocation-verified stop that disables boot auto-start,
//! leaves newer replacements untouched on stale fence or stale `expected_invocation`, and
//! reports foreign port conflicts without sending `SIGKILL`.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Value, json};
use sw_compute::OperationContext;
use sw_kernel_types::{EffectCall, Observation, ProviderClass};
use sw_verb::{Described, Plain, Ran, ReconcilableWrite, Reconcile, Reconciled, Verb};

use crate::handlers::Instances;
use crate::service_verbs::types::{
    ActuatorPayload, ServiceStopInput, ServiceStopOutput, SupervisionCapabilities,
};
use crate::service_verbs::{
    STOP, effective_fence, parse_actuator_error, resolve_executor, run_actuator, run_inspect_probe,
    scoped_slot_key, validate_slot,
};
use crate::verb::{Failure, ran};

fn stopped_serves_claim(
    instance_id: &str,
    instance_qualified: &str,
    guest_slot_key: &str,
    context: &str,
    fence: u64,
    now: jiff::Timestamp,
) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("state".into(), json!("stopped"));
    obj.insert("instance".into(), json!(instance_id));
    obj.insert("fence".into(), json!(fence));
    if context != "default" {
        obj.insert("context".into(), json!(context));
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

pub(super) struct ServiceStop {
    pub(super) instances: Arc<Instances>,
}

impl Verb for ServiceStop {
    const NAME: &'static str = "machine.service.stop.v1";
    type Input = sw_intent_types::machines::MachineServiceStop;
    type Output = ServiceStopOutput;
    type Class = ReconcilableWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Stop an owned service invocation under a fenced slot Lease without signaling foreign processes.",
            super::SERVICE_NEVER_DIRECTLY,
        )
        .prerequisite(
            "machine running",
            Some("Start the target machine with machine.start.v1 before stopping a service slot."),
        )
        .arguments(&[
            ("machine", "Machine name (`provider/name` or bare name)."),
            ("instance", "Optional provider instance ID."),
            ("slot", "Service slot name."),
            (
                "expected_invocation",
                "Optional invocation_id guard; skips stop if a newer invocation owns the slot.",
            ),
            ("fence", "Optional fence ceiling <= slot Lease fence."),
            (
                "port",
                "Optional TCP port checked for foreign unowned listeners (reports conflict, never SIGKILL).",
            ),
            (
                "grace_seconds",
                "Grace period in seconds between SIGTERM and SIGKILL on the owned process group.",
            ),
            ("state_dir", "Optional runtime state directory override."),
            (
                "force_backend",
                "Optional supervision backend override (`systemd` or `setsid`).",
            ),
        ])
        .example(json!({"machine": "local/int-2", "slot": "web"}))
    }

    async fn run(
        &self,
        input: ServiceStopInput,
        call: EffectCall<'_>,
    ) -> Result<Ran<ServiceStopOutput>, Failure> {
        validate_slot(&input.slot)?;
        super::validate_force_backend(input.force_backend.as_deref())?;
        let (id, served, bare, executor) = resolve_executor(
            &self.instances,
            &input.machine,
            input.instance.as_deref(),
            STOP,
        )?;
        let qualified = crate::row::canonical_ref(id.as_str(), &bare);
        let guest_slot_key = scoped_slot_key(call.context, &bare, &input.slot, served.isolation)?;
        let op = OperationContext::of(&call, None);
        let fence = effective_fence(&call, input.fence);

        let mut env = BTreeMap::new();
        env.insert("SOMEWHERE_SVC_ACTION".into(), "stop".into());
        env.insert("SOMEWHERE_SVC_SLOT".into(), guest_slot_key.clone());
        env.insert("SOMEWHERE_SVC_FENCE".into(), fence.to_string());
        if let Some(exp) = &input.expected_invocation {
            env.insert("SOMEWHERE_SVC_EXPECTED_INVOCATION".into(), exp.clone());
        }
        if let Some(port) = input.port {
            env.insert("SOMEWHERE_SVC_PORT".into(), port.to_string());
        }
        if let Some(grace) = input.grace_seconds {
            env.insert(
                "SOMEWHERE_SVC_GRACE_SECONDS".into(),
                grace.clamp(1, 30).to_string(),
            );
        }
        if let Some(dir) = &input.state_dir {
            env.insert("SOMEWHERE_SVC_STATE_DIR".into(), dir.clone());
        }
        if let Some(backend) = &input.force_backend {
            env.insert("SOMEWHERE_SVC_FORCE_BACKEND".into(), backend.clone());
        }

        let out = run_actuator(&*executor, &op, &bare, &qualified, env, &[]).await?;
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
        let mut output = ServiceStopOutput {
            machine: qualified.clone(),
            slot: input.slot.clone(),
            stopped: payload.stopped.unwrap_or(false),
            outcome: payload.outcome.unwrap_or_else(|| "stopped".into()),
            stopped_invocation_id: payload.stopped_invocation_id.filter(|s| !s.is_empty()),
            current_invocation_id: payload.current_invocation_id.filter(|s| !s.is_empty()),
            fence: payload.fence.unwrap_or(fence),
            supervision_backend: backend,
            capabilities,
            boot_disabled: payload.boot_disabled.unwrap_or(false),
            claims: Vec::new(),
        };
        if output.stopped || matches!(output.outcome.as_str(), "already_stopped" | "absent") {
            let instance_qualified = format!("{id}/{bare}");
            output.claims.push(stopped_serves_claim(
                id.as_str(),
                &instance_qualified,
                &guest_slot_key,
                call.context.as_str(),
                output.fence,
                call.accepted,
            ));
        }
        let summary = format!(
            "Stop on service slot {} ({qualified}): outcome={}, stopped={}.",
            input.slot, output.outcome, output.stopped
        );
        let native = json!({
            "slot": input.slot,
            "outcome": output.outcome,
            "stopped": output.stopped,
            "fence": output.fence,
        });
        ran(output, native, summary, None, id.as_str())
    }
}

impl Reconcile for ServiceStop {
    async fn reconcile(
        &self,
        input: ServiceStopInput,
        call: EffectCall<'_>,
    ) -> Result<Reconciled<ServiceStopOutput>, Failure> {
        validate_slot(&input.slot)?;
        super::validate_force_backend(input.force_backend.as_deref())?;
        let (id, served, bare, executor) = resolve_executor(
            &self.instances,
            &input.machine,
            input.instance.as_deref(),
            STOP,
        )?;
        let qualified = crate::row::canonical_ref(id.as_str(), &bare);
        let op = OperationContext::of(&call, None);
        let fence = effective_fence(&call, input.fence);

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
                "fence": inspected.fence,
            }),
        };

        if inspected.state == "unknown" {
            return Ok(Reconciled::unknown(observation));
        }

        let boot_disabled_ok =
            if inspected.supervision_backend == "systemd" && inspected.state != "absent" {
                inspected.boot_enabled == Some(false)
            } else {
                inspected.boot_enabled != Some(true)
            };

        if !inspected.alive && boot_disabled_ok {
            let outcome = if inspected.state == "absent" {
                "absent"
            } else {
                "stopped"
            };
            let mut output = ServiceStopOutput {
                machine: qualified.clone(),
                slot: input.slot.clone(),
                stopped: outcome == "stopped",
                outcome: outcome.into(),
                stopped_invocation_id: inspected.invocation_id,
                current_invocation_id: None,
                fence,
                supervision_backend: inspected.supervision_backend,
                capabilities: inspected.capabilities,
                boot_disabled: true,
                claims: Vec::new(),
            };
            if output.stopped || matches!(output.outcome.as_str(), "already_stopped" | "absent") {
                let instance_qualified = format!("{id}/{bare}");
                output.claims.push(stopped_serves_claim(
                    id.as_str(),
                    &instance_qualified,
                    &guest_slot_key,
                    call.context.as_str(),
                    output.fence,
                    call.accepted,
                ));
            }
            let summary = format!(
                "Reconciled stopped service slot {} on {qualified} ({outcome}).",
                input.slot
            );
            let native = observation.native.clone();
            return Ok(Reconciled::Completed {
                ran: ran(output, native, summary, None, id.as_str())?,
                observation,
            });
        }

        if let Some(rec_fence) = inspected.fence
            && rec_fence > fence
        {
            let output = ServiceStopOutput {
                machine: qualified.clone(),
                slot: input.slot.clone(),
                stopped: false,
                outcome: "stale_fence".into(),
                stopped_invocation_id: None,
                current_invocation_id: inspected.invocation_id,
                fence,
                supervision_backend: inspected.supervision_backend,
                capabilities: inspected.capabilities,
                boot_disabled: false,
                claims: Vec::new(),
            };
            let summary = format!(
                "Reconciled stale-fence stop on service slot {} ({qualified}); newer owner preserved.",
                input.slot
            );
            let native = observation.native.clone();
            return Ok(Reconciled::Completed {
                ran: ran(output, native, summary, None, id.as_str())?,
                observation,
            });
        }

        if let Some(exp) = &input.expected_invocation
            && inspected.invocation_id.as_deref() != Some(exp.as_str())
        {
            let output = ServiceStopOutput {
                machine: qualified.clone(),
                slot: input.slot.clone(),
                stopped: false,
                outcome: "stale_invocation".into(),
                stopped_invocation_id: None,
                current_invocation_id: inspected.invocation_id,
                fence,
                supervision_backend: inspected.supervision_backend,
                capabilities: inspected.capabilities,
                boot_disabled: false,
                claims: Vec::new(),
            };
            let summary = format!(
                "Reconciled stale-invocation stop on service slot {} ({qualified}); newer owner preserved.",
                input.slot
            );
            let native = observation.native.clone();
            return Ok(Reconciled::Completed {
                ran: ran(output, native, summary, None, id.as_str())?,
                observation,
            });
        }

        let revision = format!(
            "slot:{}:still_alive:{}",
            input.slot,
            inspected.invocation_id.as_deref().unwrap_or("unknown")
        );
        Ok(Reconciled::absent_from_state(observation, revision))
    }

    fn provider_class(&self, arguments: &Value) -> ProviderClass {
        self.instances.class_of(arguments)
    }
}
