//! `machine.service.ready.v1`: runs a service's declared semantic readiness argv with explicit
//! env and deadline (never conflated with ownership `inspect`/`lookup`) and emits a checked
//! `ready.v1` `ConditionRow`.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::{OperationContext, RunReply, RunRequest};
use sw_conditions::{
    Condition, ConditionEvidence, ConditionObserver, ConditionRow, DEFAULT_SCOPE, Holds, READY_V1,
};
use sw_kernel_types::{Budget, EffectCall, OperationId, ViewRequest};
use sw_verb::{Described, Plain, Ran, RepeatableRead, Verb};

use crate::handlers::{Instances, refused};
use crate::reason;
use crate::service_verbs::types::{ServiceReadyInput, ServiceReadyOutput};
use crate::service_verbs::{
    ENSURE, MAX_EVIDENCE_BYTES, READY, SERVICE_NEVER_DIRECTLY, STOP, clip_utf8, resolve_executor,
    scoped_slot_key, validate_slot,
};
use crate::verb::{Failure, ran};

pub(super) struct ServiceReady {
    pub(super) instances: Arc<Instances>,
}

impl Verb for ServiceReady {
    const NAME: &'static str = "machine.service.ready.v1";
    type Input = sw_intent_types::machines::MachineServiceReady;
    type Output = ServiceReadyOutput;
    type Class = RepeatableRead;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Run a service's approved readiness probe and emit a checked ready.v1 ConditionRow.",
            SERVICE_NEVER_DIRECTLY,
        )
        .prerequisite(
            "service slot ensured with ready_argv",
            Some("Start the service with machine.service.ensure.v1 declaring ready_argv before checking readiness."),
        )
        .arguments(&[
            ("machine", "Machine name (`provider/name` or bare name)."),
            ("instance", "Optional provider instance ID."),
            ("slot", "Service slot name."),
            ("argv", "Optional readiness probe argv; when provided, must match the ready_argv approved by machine.service.ensure.v1."),
            ("timeout_seconds", "Optional probe timeout in seconds (default 30, clamped to 1..=55)."),
            ("scope", "Optional condition scope (default \"default\")."),
        ])
        .example(json!({
            "machine": "local/int-2",
            "slot": "web"
        }))
    }

    async fn run(
        &self,
        input: ServiceReadyInput,
        call: EffectCall<'_>,
    ) -> Result<Ran<ServiceReadyOutput>, Failure> {
        validate_slot(&input.slot)?;
        let (id, served, bare, executor) = resolve_executor(
            &self.instances,
            &input.machine,
            input.instance.as_deref(),
            READY,
        )?;
        let qualified = crate::row::canonical_ref(id.as_str(), &bare);
        let guest_slot_key = scoped_slot_key(call.context, &bare, &input.slot, served.isolation)?;
        let op = OperationContext::of(&call, None);

        // Security gate: machine.service.ready.v1 is a RepeatableRead (auto-allowed without a
        // Decision), so it NEVER trusts guest files or caller-supplied cwd/env/state_dir. It reads
        // the host daemon-owned, context-partitioned `claims` View for the latest `serves` claim
        // authored by `machine.service.ensure.v1` or `machine.service.stop.v1`.
        let Some(daemon) = self.instances.daemon.get() else {
            return Err(refused(
                reason::SW_SERVICE_ACTUATOR_FAILED,
                "daemon handle unavailable for service readiness approval lookup".into(),
            )
            .into());
        };
        let instance_qualified = format!("{id}/{bare}");
        let expected_subject = format!("{instance_qualified}/slot/{guest_slot_key}");
        let mut offset = 0usize;
        let mut latest_serves: Option<(u64, Option<jiff::Timestamp>, bool, Value)> = None;
        loop {
            let page = daemon
                .view(ViewRequest {
                    view: "claims".into(),
                    operation: None,
                    budget: Budget {
                        rows: Some(256),
                        bytes: None,
                    },
                    offset,
                    principal: None,
                    delegation: None,
                    arguments: BTreeMap::new(),
                    context: call.context.clone(),
                })
                .await
                .map_err(|e| {
                    refused(
                        reason::SW_SERVICE_ACTUATOR_FAILED,
                        format!(
                            "failed to read daemon claims view for service slot {:?}: {e}",
                            input.slot
                        ),
                    )
                })?;
            let batch_len = page.rows.len();
            for row in page.rows {
                let current = row.get("current").unwrap_or(&row);
                if current.get("ended_at").is_some_and(|v| !v.is_null()) {
                    continue;
                }
                if current.get("subject").and_then(Value::as_str) != Some(expected_subject.as_str())
                    || current.get("type").and_then(Value::as_str) != Some("serves")
                {
                    continue;
                }
                let writer_kind = current.pointer("/writer/kind").and_then(Value::as_str);
                let writer_cap = current
                    .pointer("/writer/capability")
                    .and_then(Value::as_str);
                if writer_kind != Some("observer") || !matches!(writer_cap, Some(ENSURE | STOP)) {
                    continue;
                }
                let Some(val) = current.pointer("/object/value").filter(|v| v.is_object()) else {
                    continue;
                };
                if val.get("instance").and_then(Value::as_str) != Some(id.as_str()) {
                    continue;
                }
                let fence = val.get("fence").and_then(Value::as_u64).unwrap_or(0);
                let observed_ts = current
                    .get("observed_at")
                    .or_else(|| row.get("observed_at"))
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<jiff::Timestamp>().ok());
                let is_stopped = val.get("state").and_then(Value::as_str) == Some("stopped");
                let candidate_rank = (fence, observed_ts, is_stopped);
                let replace = match &latest_serves {
                    None => true,
                    Some((prev_f, prev_obs, prev_stop, _)) => {
                        candidate_rank > (*prev_f, *prev_obs, *prev_stop)
                    }
                };
                if replace {
                    latest_serves = Some((fence, observed_ts, is_stopped, val.clone()));
                }
            }
            if page.omissions.continuation.is_none() || batch_len == 0 {
                break;
            }
            offset += batch_len;
        }

        let Some((_, _, _, claim_val)) = latest_serves else {
            return Err(refused(
                reason::SW_SERVICE_ACTUATOR_FAILED,
                format!(
                    "no daemon-recorded serves claim exists for service slot {:?}; start the service with machine.service.ensure.v1 first",
                    input.slot
                ),
            )
            .into());
        };
        if claim_val.get("state").and_then(Value::as_str) != Some("running") {
            return Err(refused(
                reason::SW_SERVICE_ACTUATOR_FAILED,
                format!(
                    "service slot {:?} is not running in the daemon claims view; start it with machine.service.ensure.v1 first",
                    input.slot
                ),
            )
            .into());
        }
        let ensure_op_id = claim_val
            .get("ensure_operation")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<OperationId>().ok())
            .ok_or_else(|| {
                refused(
                    reason::SW_SERVICE_ACTUATOR_FAILED,
                    format!(
                        "serves claim for service slot {:?} is missing a valid ensure_operation reference",
                        input.slot
                    ),
                )
            })?;
        let ensure_summary = daemon
            .operation(ensure_op_id)
            .await
            .map_err(|e| {
                refused(
                    reason::SW_SERVICE_ACTUATOR_FAILED,
                    format!(
                        "failed to read ensure_operation {ensure_op_id} for service slot {:?}: {e}",
                        input.slot
                    ),
                )
            })?
            .ok_or_else(|| {
                refused(
                    reason::SW_SERVICE_ACTUATOR_FAILED,
                    format!(
                        "ensure_operation {ensure_op_id} for service slot {:?} could not be resolved; refusing to run readiness probe with stripped environment",
                        input.slot
                    ),
                )
            })?;
        if ensure_summary
            .arguments
            .get("_arguments_artifact")
            .is_some()
        {
            return Err(refused(
                reason::SW_SERVICE_SPEC_INVALID,
                "ensure operation arguments artifact could not be hydrated".into(),
            )
            .into());
        }
        let approved_argv: Vec<String> = claim_val
            .get("ready_argv")
            .or_else(|| ensure_summary.arguments.get("ready_argv"))
            .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
            .filter(|a| !a.is_empty() && !a[0].trim().is_empty())
            .ok_or_else(|| {
                refused(
                    reason::SW_SERVICE_ACTUATOR_FAILED,
                    format!(
                        "service slot {:?} has no readiness command approved by machine.service.ensure.v1",
                        input.slot
                    ),
                )
            })?;
        if !input.argv.is_empty() && input.argv != approved_argv {
            return Err(refused(
                reason::SW_SERVICE_ACTUATOR_FAILED,
                "ready argv does not match the readiness command approved by machine.service.ensure.v1"
                    .into(),
            )
            .into());
        }

        let approved_cwd = claim_val
            .get("cwd")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let mut env = BTreeMap::new();
        if let Some(env_obj) = ensure_summary
            .arguments
            .get("env")
            .and_then(Value::as_object)
        {
            for (k, v) in env_obj {
                if let Some(s) = v.as_str() {
                    env.insert(k.clone(), s.to_owned());
                }
            }
        }
        env.entry("PATH".into()).or_insert_with(|| {
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()
        });

        let total_secs = i64::from(input.timeout_seconds.unwrap_or(30).clamp(1, 55));
        let total_timeout = SignedDuration::from_secs(total_secs);
        let retry_enabled = total_secs > 1;
        let clock = self.instances.clock();
        let deadline = clock.now().checked_add(total_timeout).ok();
        let argv = if let Some(cwd) = approved_cwd {
            let mut wrapped = vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "cd \"$1\" && shift && exec \"$@\"".to_owned(),
                "sw-ready".to_owned(),
                cwd.to_owned(),
            ];
            wrapped.extend(approved_argv.iter().cloned());
            wrapped
        } else {
            approved_argv
        };
        let mut attempt: u32 = 0;
        let max_manual_attempts = input.timeout_seconds.unwrap_or(3).clamp(1, 5);
        let (out, parsed, holds, status, raw_evidence) = loop {
            let attempt_timeout = if retry_enabled && !clock.manual() {
                deadline
                    .map(|d| d.duration_since(clock.now()))
                    .unwrap_or(total_timeout)
                    .max(SignedDuration::from_secs(1))
                    .min(total_timeout)
            } else {
                total_timeout
            };
            let mut req = RunRequest::home(&bare, argv.clone(), attempt_timeout);
            req.env = env.clone();
            let out = match executor.run(&op, req).await? {
                RunReply::Ran(session) => session.output().await?,
                RunReply::NotRunning { state } => {
                    return Err(refused(
                        reason::SW_MACHINE_NOT_RUNNING,
                        format!(
                            "{qualified} is {state:?}, not running; start it with machine.start.v1 first"
                        ),
                    )
                    .into());
                }
            };

            let stdout_raw = String::from_utf8_lossy(&out.stdout);
            let stderr_raw = String::from_utf8_lossy(&out.stderr);
            let stdout_trimmed = stdout_raw.trim();
            let parsed = (!stdout_trimmed.is_empty() && stdout_trimmed.len() <= MAX_EVIDENCE_BYTES)
                .then(|| serde_json::from_str::<Value>(stdout_trimmed).ok())
                .flatten();

            let (holds, status) = if let Some(val) = &parsed {
                if let Some(st) = val.get("status").and_then(Value::as_str)
                    && matches!(st, "incomplete" | "unverified")
                {
                    (false, st.to_owned())
                } else if let Some(b) = val
                    .get("ok")
                    .or_else(|| val.get("ready"))
                    .or_else(|| val.get("holds"))
                    .and_then(Value::as_bool)
                {
                    if b && out.succeeded() {
                        (true, "ready".into())
                    } else {
                        (false, "not_ready".into())
                    }
                } else if out.succeeded() {
                    (true, "ready".into())
                } else {
                    (false, "not_ready".into())
                }
            } else if out.succeeded() {
                (true, "ready".into())
            } else {
                (false, "not_ready".into())
            };

            let raw_evidence = if !stdout_trimmed.is_empty() {
                stdout_trimmed.to_owned()
            } else if !stderr_raw.trim().is_empty() {
                stderr_raw.trim().to_owned()
            } else {
                format!("ready probe exited {}", out.status)
            };

            attempt = attempt.saturating_add(1);
            if holds || !retry_enabled {
                break (out, parsed, holds, status, raw_evidence);
            }
            if clock.manual() {
                if attempt >= max_manual_attempts {
                    break (out, parsed, holds, status, raw_evidence);
                }
                continue;
            }
            let remaining = deadline
                .map(|d| d.duration_since(clock.now()))
                .unwrap_or(SignedDuration::ZERO);
            if remaining <= SignedDuration::ZERO || attempt >= 250 {
                break (out, parsed, holds, status, raw_evidence);
            }
            clock
                .sleep(remaining.min(SignedDuration::from_millis(200)))
                .await;
        };
        let evidence = clip_utf8(&raw_evidence, MAX_EVIDENCE_BYTES);
        let scope = input
            .scope
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_SCOPE);
        let cond = Condition::new(
            READY_V1,
            BTreeMap::from([
                ("machine".into(), json!(qualified)),
                ("check".into(), json!(input.slot)),
            ]),
            scope,
        )
        .map_err(|e| refused(reason::SW_MACHINE_NAME_INVALID, e.to_string()))?;
        let stale_at = call.accepted.checked_add(SignedDuration::from_mins(5)).ok();
        let row = ConditionRow {
            scope: scope.to_owned(),
            condition: cond,
            holds: if holds { Holds::True } else { Holds::False },
            observer: ConditionObserver {
                daemon: call.daemon.id.to_string(),
                operation: call.attempt.operation.to_string(),
                kind: "service-ready".into(),
                instance: id.to_string(),
            },
            observed_generation: 0,
            at: call.accepted,
            stale_at,
            evidence: vec![ConditionEvidence {
                kind: "service-ready-argv".into(),
                selector: "stdout".into(),
                summary: evidence.clone(),
            }],
            access: None,
        };

        let summary = format!(
            "Service slot {} readiness on {qualified}: {status} (holds={holds}, exit={}).",
            input.slot, out.status
        );
        let native = json!({
            "slot": input.slot,
            "holds": holds,
            "status": status,
            "exit_code": out.status,
        });
        let output = ServiceReadyOutput {
            machine: qualified,
            slot: input.slot,
            holds,
            status,
            exit_code: out.status,
            parsed,
            evidence,
            conditions: vec![row],
        };
        ran(output, native, summary, None, id.as_str())
    }
}
