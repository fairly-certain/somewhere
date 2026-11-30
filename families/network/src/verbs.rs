//! `network.verify.v1` capability folding checked `reach.v1` condition rows into the
//! `conditions` View (facts-and-offers.md, F3).

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_bundle::network_role::{GuestRunner, ServiceTarget};
use sw_conditions::{
    Condition, ConditionEvidence, ConditionObserver, ConditionRow, DEFAULT_SCOPE, Holds, REACH_V1,
};
use sw_kernel_types::{Code, EffectCall, EffectError};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, Plain, Ran, RepeatableRead, Unreadable, Verb};

use crate::ConfiguredNetwork;

pub mod reason {
    sw_verb::reasons! {
        /// The network verification input did not match the capability schema.
        SW_NETWORK_INPUT_INVALID: permanent =>
            "Check the guest and services fields against sw://views/registry?capability=network.verify.v1 and call network.verify.v1 again.",
        /// The named network path instance is not configured.
        SW_NETWORK_INSTANCE_UNKNOWN: permanent =>
            "List configured network paths or omit `path` to use the default configured network path, then retry network.verify.v1.",
        /// Verification could not reach the guest runner to execute probes inside the guest.
        SW_NETWORK_GUEST_RUNNER_MISSING: transient =>
            "Ensure the target machine is running and reachable over compute's run verb, then retry network.verify.v1.",
        /// Network verification failed while running a probe inside the guest.
        SW_NETWORK_VERIFY_FAILED: transient =>
            "Read the operation evidence for the failing guest probe and verify the guest's connectivity, then retry network.verify.v1.",
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum NetworkFailure {
    #[error("invalid network input: {0}")]
    Invalid(String),
    #[error("network path {0:?} is not configured")]
    UnknownPath(String),
    #[error("no guest command runner is configured for network verification")]
    NoGuestRunner,
    #[error("network verification failed: {0}")]
    VerifyFailed(String),
}

impl From<Unreadable> for NetworkFailure {
    fn from(error: Unreadable) -> Self {
        Self::Invalid(error.to_string())
    }
}

impl From<NetworkFailure> for EffectError {
    fn from(err: NetworkFailure) -> Self {
        let (reason_code, retryable) = match &err {
            NetworkFailure::Invalid(_) => (reason::SW_NETWORK_INPUT_INVALID, false),
            NetworkFailure::UnknownPath(_) => (reason::SW_NETWORK_INSTANCE_UNKNOWN, false),
            NetworkFailure::NoGuestRunner => (reason::SW_NETWORK_GUEST_RUNNER_MISSING, true),
            NetworkFailure::VerifyFailed(_) => (reason::SW_NETWORK_VERIFY_FAILED, true),
        };
        EffectError {
            code: Code::Failed,
            reason: reason_code,
            message: err.to_string(),
            chain: Vec::new(),
            retryable,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct VerifyServiceArg {
    pub service: String,
    pub host: String,
    pub port: u16,
    pub protocol: String,
    pub dns: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub(crate) struct VerifyInput {
    pub guest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_generation: Option<u64>,
    pub services: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub(crate) struct VerifyOutput {
    pub guest: String,
    pub path: String,
    pub all_hold: bool,
    pub conditions: Vec<Value>,
    pub condition_subjects: Vec<String>,
}

pub(crate) struct Verify {
    pub paths: BTreeMap<String, ConfiguredNetwork>,
    pub guest_runner: Option<Arc<dyn GuestRunner>>,
}

impl Verb for Verify {
    const NAME: &'static str = "network.verify.v1";
    type Input = VerifyInput;
    type Output = VerifyOutput;
    type Class = RepeatableRead;
    type Failure = NetworkFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Verify guest reachability and fold reach.v1 rows into conditions View.",
            "Call after establishing a network path or refreshing stale evidence.",
        )
        .prerequisite("running guest", None)
        .arguments(&[
            ("guest", "Guest ID."),
            ("path", "Network path ID."),
            ("scope", "Scope."),
            ("resource_generation", "Generation."),
            ("services", "Endpoints to probe."),
        ])
        .example(json!({"guest": "res_1", "services": [{"service": "code", "host": "code.internal", "port": 443, "protocol": "https", "dns": "private"}]}))
    }

    async fn run(
        &self,
        input: VerifyInput,
        call: EffectCall<'_>,
    ) -> Result<Ran<VerifyOutput>, NetworkFailure> {
        let (path_id, path) = if let Some(named) = &input.path {
            let found = self
                .paths
                .get(named)
                .ok_or_else(|| NetworkFailure::UnknownPath(named.clone()))?;
            (named.clone(), found)
        } else {
            self.paths
                .iter()
                .next()
                .map(|(k, v)| (k.clone(), v))
                .ok_or_else(|| NetworkFailure::UnknownPath("default".into()))?
        };
        let runner = self
            .guest_runner
            .as_ref()
            .ok_or(NetworkFailure::NoGuestRunner)?;
        let scope = input
            .scope
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_SCOPE);
        let mut targets = Vec::with_capacity(input.services.len());
        for raw in &input.services {
            let s: VerifyServiceArg = serde_json::from_value(raw.clone())
                .map_err(|e| NetworkFailure::Invalid(format!("service target: {e}")))?;
            targets.push(ServiceTarget {
                service: s.service,
                host: s.host,
                port: s.port,
                protocol: s.protocol,
                dns: s.dns,
            });
        }

        let rows = path
            .verify(&input.guest, scope, &targets, runner.as_ref())
            .await
            .map_err(|e| NetworkFailure::VerifyFailed(e.to_string()))?;

        let desc = path.describe();
        let stale_at = call
            .accepted
            .checked_add(SignedDuration::from_mins(10))
            .ok();
        let mut conditions = Vec::with_capacity(rows.len());
        let mut all_hold = true;
        for row in &rows {
            if !row.holds {
                all_hold = false;
            }
            let cond = Condition::new(
                REACH_V1,
                BTreeMap::from([
                    ("from".into(), json!(input.guest)),
                    ("service".into(), json!(row.service)),
                    ("protocol".into(), json!(row.protocol)),
                    ("dns".into(), json!(row.dns)),
                ]),
                scope,
            )
            .map_err(|e| NetworkFailure::VerifyFailed(e.to_string()))?;
            let cond_row = ConditionRow {
                scope: scope.to_owned(),
                condition: cond,
                holds: if row.holds { Holds::True } else { Holds::False },
                observer: ConditionObserver {
                    daemon: "local".into(),
                    operation: call.attempt.operation.to_string(),
                    kind: desc.kind.clone(),
                    instance: path_id.clone(),
                },
                observed_generation: input.resource_generation.unwrap_or(0),
                at: call.accepted,
                stale_at,
                evidence: vec![ConditionEvidence {
                    kind: "guest-command".into(),
                    selector: "stdout".into(),
                    summary: row.evidence.clone(),
                }],
                access: None,
            };
            if let Ok(val) = serde_json::to_value(cond_row) {
                conditions.push(val);
            }
        }

        let summary = format!(
            "Verified {} service(s) on {} via {} (all_hold={all_hold}).",
            rows.len(),
            input.guest,
            path_id
        );
        Ok(Ran::new(
            VerifyOutput {
                guest: input.guest.clone(),
                path: path_id.clone(),
                all_hold,
                conditions,
                condition_subjects: vec![input.guest],
            },
            json!({"path": path_id, "all_hold": all_hold}),
            summary,
        ))
    }
}
