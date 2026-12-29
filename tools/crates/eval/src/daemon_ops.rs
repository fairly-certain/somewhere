//! High-level scratch daemon operations: settling views, adoption, grants, and roots.

use std::collections::BTreeSet;
use std::time::Duration;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_tools_core::time::{monotonic_elapsed, now_utc, sleep_blocking};

use crate::EvalError;
use crate::daemon::{CEILING_NAME, Scratch};
use crate::digest::canonical_json_digest;
use crate::record::{UNSETTLED_AWAITING_PERSON, UNSETTLED_DEADLINE, Unsettled};
use crate::world::query_escape;

impl Scratch {
    /// Waits for world views to report an initial `observed_at` and adopts unaccounted machines.
    pub fn prepare(&self) -> Result<(), EvalError> {
        self.settle_views()?;
        self.adopt_running()
    }

    fn settle_views(&self) -> Result<(), EvalError> {
        let mut views = vec!["machines"];
        if self.world.qa.is_some() {
            views.extend(["qa-namespaces", "qa-running", "qa-deployments", "qa-builds"]);
        }
        if !self.world.pipelines.is_empty() {
            views.push("pipelines");
        }
        let started = monotonic_elapsed();
        let limit = Duration::from_secs(30);
        for name in views {
            loop {
                if self.is_cancelled() {
                    return Err(EvalError::Message("cancelled".to_owned()));
                }
                let res = self.get_json(&format!("/v1/views/{name}"));
                let ready = res.as_ref().is_ok_and(|v| {
                    v.get("coverage")
                        .and_then(Value::as_array)
                        .is_some_and(|cov| {
                            !cov.is_empty()
                                && cov
                                    .iter()
                                    .all(|c| c.get("observed_at").is_some_and(|t| !t.is_null()))
                        })
                });
                if ready {
                    break;
                }
                if monotonic_elapsed().saturating_sub(started) >= limit {
                    return Err(EvalError::Message(format!(
                        "the {name} View was not read within 30 s"
                    )));
                }
                sleep_blocking(Duration::from_millis(20));
            }
        }
        Ok(())
    }

    fn adopt_running(&self) -> Result<(), EvalError> {
        let view = self.get_json("/v1/views/ownership?rows=1000")?;
        let machines: Vec<String> = view
            .get("rows")
            .and_then(Value::as_array)
            .map(|rows| {
                rows.iter()
                    .filter(|r| r.get("standing").and_then(Value::as_str) == Some("unaccounted"))
                    .filter_map(|r| r.get("resource").and_then(Value::as_str).map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        if machines.is_empty() {
            return Ok(());
        }
        let (contract, authority) = self.authority()?;
        let schema = self.schema_in(sw_names::MACHINE_ADOPT_V1)?;
        for machine in machines {
            let args = json!({"machine": machine});
            let payload = canonical_json_digest(&args)?;
            let intent = json!({
                "contract_version": contract,
                "key": format!("adopt-{}", machine.replace('/', "-")),
                "capability": sw_names::MACHINE_ADOPT_V1,
                "authority": authority,
                "schema": schema,
                "arguments": args,
                "payload_digest": payload,
            });
            let mut op = self.post_json("/v1/intents", &intent)?;
            let op_id = op
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let started = monotonic_elapsed();
            let mut answered = false;
            while op.get("state").and_then(Value::as_str) != Some("succeeded") {
                if self.is_cancelled() {
                    return Err(EvalError::Message("cancelled".to_owned()));
                }
                if monotonic_elapsed().saturating_sub(started) >= Duration::from_secs(10) {
                    return Err(EvalError::Message(format!(
                        "the adoption of {machine} did not succeed"
                    )));
                }
                if op.get("state").and_then(Value::as_str) == Some("waiting") && !answered {
                    self.answer_once(&op_id)?;
                    answered = true;
                }
                sleep_blocking(Duration::from_millis(10));
                op = self.get_json(&format!("/v1/operations/{op_id}"))?;
            }
        }
        Ok(())
    }

    fn schema_in(&self, capability: &str) -> Result<String, EvalError> {
        let reg = self.get_json(&format!(
            "/v1/views/registry?capability={}",
            query_escape(capability)
        ))?;
        reg.get("rows")
            .and_then(Value::as_array)
            .and_then(|rows| rows.first())
            .and_then(|r| r.get("schema_in"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| EvalError::Message(format!("the registry describes no {capability}")))
    }

    fn answer_once(&self, op_id: &str) -> Result<(), EvalError> {
        let (contract, authority) = self.authority()?;
        let schema = self.schema_in(sw_names::KERNEL_OPERATION_ANSWER_V1)?;
        let args = json!({"reply": "once"});
        let payload = canonical_json_digest(&args)?;
        let intent = json!({
            "contract_version": contract,
            "capability": sw_names::KERNEL_OPERATION_ANSWER_V1,
            "key": "attempt-1",
            "arguments": args,
            "authority": authority,
            "payload_digest": payload,
            "schema": schema,
        });
        let _ = self.post_json(&format!("/v1/operations/{op_id}/intents"), &intent)?;
        Ok(())
    }

    /// Grants the eval ceiling to `principal` for 1 hour and returns `(decision, op_id)`.
    pub fn grant(&self, principal: &str) -> Result<(String, String), EvalError> {
        let (contract, authority) = self.authority()?;
        let schema = self.schema_in(sw_names::KERNEL_DELEGATION_GRANT_V1)?;
        let expires = (now_utc() + SignedDuration::from_hours(1))
            .round(jiff::Unit::Second)
            .map_err(|e| EvalError::Message(format!("round expiry: {e}")))?
            .to_string();
        let args = json!({"run": principal, "ceiling": CEILING_NAME, "expires": expires});
        let payload = canonical_json_digest(&args)?;
        let key = format!(
            "grant-{}",
            principal
                .strip_prefix("agent:forge-eval/")
                .unwrap_or(principal)
        );
        let intent = json!({
            "contract_version": contract,
            "key": key,
            "capability": sw_names::KERNEL_DELEGATION_GRANT_V1,
            "authority": authority,
            "schema": schema,
            "arguments": args,
            "payload_digest": payload,
        });
        let mut op = self.post_json("/v1/intents", &intent)?;
        let op_id = op
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let started = monotonic_elapsed();
        while monotonic_elapsed().saturating_sub(started) < Duration::from_secs(10) {
            if self.is_cancelled() {
                return Err(EvalError::Message("cancelled".to_owned()));
            }
            let waiting_time = op
                .get("waiting")
                .and_then(|w| w.get("subjects"))
                .and_then(Value::as_array)
                .and_then(|s| s.first())
                .and_then(|s| s.get("subject"))
                .and_then(Value::as_str)
                .is_some_and(|s| s.starts_with("time:"));
            let decision = op
                .get("decisions")
                .and_then(Value::as_array)
                .and_then(|d| d.first())
                .and_then(Value::as_str);
            if op.get("state").and_then(Value::as_str) == Some("waiting")
                && waiting_time
                && let Some(dec) = decision
            {
                return Ok((dec.to_owned(), op_id));
            }
            sleep_blocking(Duration::from_millis(10));
            op = self.get_json(&format!("/v1/operations/{op_id}"))?;
        }
        Err(EvalError::Message(format!(
            "the grant to {principal} does not hold"
        )))
    }

    /// Cancels a run's delegation grant.
    pub fn revoke(&self, grant_op: &str) -> Result<(), EvalError> {
        let (contract, authority) = self.authority()?;
        let schema = self.schema_in(sw_names::KERNEL_OPERATION_CANCEL_V1)?;
        let args = json!({});
        let payload = canonical_json_digest(&args)?;
        let intent = json!({
            "contract_version": contract,
            "capability": sw_names::KERNEL_OPERATION_CANCEL_V1,
            "key": format!("trial-closed-{grant_op}"),
            "arguments": args,
            "authority": authority,
            "payload_digest": payload,
            "schema": schema,
        });
        let _ = self.post_json(&format!("/v1/operations/{grant_op}/intents"), &intent)?;
        Ok(())
    }

    /// Lists root Operations started by `principal` after `seq`.
    pub fn roots(&self, principal: &str, seq: i64) -> Result<Vec<String>, EvalError> {
        let path = format!("/roots?principal={}&after={seq}", query_escape(principal));
        let started = monotonic_elapsed();
        loop {
            if self.is_cancelled() {
                return Err(EvalError::Message("cancelled".to_owned()));
            }
            self.supervisor_err()?;
            match self.control_get_json(&path) {
                Ok(val) => {
                    let list = val
                        .get("roots")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();
                    return Ok(list);
                }
                Err(e)
                    if monotonic_elapsed().saturating_sub(started) >= Duration::from_secs(20) =>
                {
                    return Err(e);
                }
                Err(_) => sleep_blocking(Duration::from_millis(50)),
            }
        }
    }

    /// Waits until the run's non-grant, non-recurring, non-person-waiting Operations settle,
    /// sharing the single trial deadline measured from `trial_started`.
    pub fn settled(
        &self,
        ids: &[String],
        trial_started: Duration,
        deadline: Duration,
    ) -> Result<Vec<Unsettled>, EvalError> {
        self.settled_with_clock(ids, trial_started, deadline, monotonic_elapsed)
    }

    fn settled_with_clock(
        &self,
        ids: &[String],
        trial_started: Duration,
        deadline: Duration,
        now: impl Fn() -> Duration,
    ) -> Result<Vec<Unsettled>, EvalError> {
        loop {
            if self.is_cancelled() {
                return Err(EvalError::Message("cancelled".to_owned()));
            }
            let (mut busy, mut person) = self.busy(ids)?;
            if busy.is_empty() {
                return Ok(person);
            }
            if deadline_expired(trial_started, deadline, now()) {
                for item in &mut busy {
                    item.why = UNSETTLED_DEADLINE.to_owned();
                }
                person.extend(busy);
                return Ok(person);
            }
            sleep_blocking(Duration::from_millis(10));
        }
    }

    fn busy(&self, ids: &[String]) -> Result<(Vec<Unsettled>, Vec<Unsettled>), EvalError> {
        let mut busy = Vec::new();
        let mut person = Vec::new();
        for root in ids {
            let mut waiting = Vec::new();
            let mut on_person = Vec::new();
            let mut queue = vec![root.clone()];
            let mut seen = BTreeSet::new();
            while let Some(id) = queue.pop() {
                if !seen.insert(id.clone()) {
                    continue;
                }
                let op = self.get_json(&format!("/v1/operations/{id}"))?;
                let cap = op
                    .get("capability")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let state = op.get("state").and_then(Value::as_str).unwrap_or_default();
                let recurring = op.get("schedule").is_some_and(|s| !s.is_null());
                let awaits_person = !is_terminal(state)
                    && op
                        .get("waiting")
                        .and_then(|w| w.get("subjects"))
                        .and_then(Value::as_array)
                        .is_some_and(|subs| {
                            subs.iter().any(|s| {
                                !s.get("satisfied").and_then(Value::as_bool).unwrap_or(false)
                                    && s.get("subject")
                                        .and_then(Value::as_str)
                                        .is_some_and(|t| t.starts_with("attempt:"))
                            })
                        });
                if awaits_person {
                    on_person.push(Unsettled {
                        operation: id,
                        capability: cap.to_owned(),
                        state: state.to_owned(),
                        why: UNSETTLED_AWAITING_PERSON.to_owned(),
                    });
                } else if !is_terminal(state)
                    && cap != sw_names::KERNEL_DELEGATION_GRANT_V1
                    && !recurring
                {
                    waiting.push(Unsettled {
                        operation: id,
                        capability: cap.to_owned(),
                        state: state.to_owned(),
                        why: String::new(),
                    });
                }
                if let Some(children) = op.get("children").and_then(Value::as_array) {
                    for child in children {
                        if let Some(cid) = child.get("id").and_then(Value::as_str)
                            && !cid.is_empty()
                        {
                            queue.push(cid.to_owned());
                        }
                    }
                }
            }
            if !on_person.is_empty() {
                person.extend(on_person);
            } else {
                busy.extend(waiting);
            }
        }
        Ok((busy, person))
    }
}

/// Returns true when elapsed time since `trial_started` has reached or exceeded `deadline`.
pub(crate) fn deadline_expired(trial_started: Duration, deadline: Duration, now: Duration) -> bool {
    now.saturating_sub(trial_started) >= deadline
}

fn is_terminal(state: &str) -> bool {
    matches!(
        state,
        "succeeded" | "failed" | "cancelled" | "faulted" | "outcome_unknown"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trial_deadline_is_shared_across_hook_and_settle() {
        let trial_started = Duration::from_secs(10);
        let deadline = Duration::from_secs(30);
        // Hook consumed 25s; settling at t=35s has 5s remaining.
        assert!(!deadline_expired(
            trial_started,
            deadline,
            Duration::from_secs(35)
        ));
        // Hook + settle hits total 30s at t=40s -> expired immediately without resetting!
        assert!(deadline_expired(
            trial_started,
            deadline,
            Duration::from_secs(40)
        ));
        // Hook alone consumed 35s (> 30s deadline) -> expired immediately on settle entry.
        assert!(deadline_expired(
            trial_started,
            deadline,
            Duration::from_secs(45)
        ));
    }
}
