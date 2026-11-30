//! The notification rules the composition root declares itself (capabilities.md,
//! "Observations and notifications"): `operation-settled`, a person's root write that ended
//! in a way the person did not just see, and `readiness-failed`, a step of the daemon's own
//! readiness checklist that held and no longer does. A family adds the rules over its own reads, as
//! QA's `pipeline-finished` will (rust-r2.md, commit 13); every rule goes through the
//! kernel's one router into the `notifications` View.

use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Map, Value, json};
use sw_kernel::{
    CapabilityName, Clause, InvalidCapability, NotificationRule, Predicate, Refetch, RuleSource,
    Side,
};

/// The rule's ID.
pub const OPERATION_SETTLED: &str = "operation-settled";

/// How soon after it could run a person's write may succeed without an alert: one the
/// person just started and watched, which a banner only repeats. A hypothesis from the Go
/// daemon, kept.
const QUICK_SECONDS: f64 = 30.0;

/// How long a settled Operation's row stays in the View.
const RETAIN: SignedDuration = SignedDuration::from_hours(24);

/// Maximum notification rows retained in memory alongside the 24 h TTL (F202).
pub const MAX_ROWS: usize = sw_kernel::MAX_NOTIFICATION_ROWS;

/// `operation-settled`: its subject is folded at acceptance and at settlement, so the
/// settlement has a previous value and may alert; a restart folds both again with the same
/// alert time. It alerts on a person's write, not a read, that ended other than by the
/// person's own rejection or cancel: at once when it did not succeed, and on success only
/// when it ran 30 s or more after it could run.
pub fn operation_settled() -> NotificationRule {
    NotificationRule {
        id: OPERATION_SETTLED.into(),
        source: RuleSource::Operations,
        key: "operation:{id}".into(),
        rows: String::new(),
        alert_when: Predicate(vec![
            Clause::Exists(Side::Previous),
            Clause::is_in(
                Side::Previous,
                "state",
                &["accepted", "running", "waiting", "completing"],
            ),
            Clause::is_in(
                Side::Current,
                "state",
                &[
                    "succeeded",
                    "failed",
                    "cancelled",
                    "faulted",
                    "outcome_unknown",
                ],
            ),
            Clause::not(Side::Current, "effect", "repeatable_read"),
            Clause::is_in(Side::Current, "principal_kind", &["person"]),
            Clause::not(Side::Current, "ended_by", "rejection"),
            Clause::not(Side::Current, "ended_by", "cancel"),
            Clause::Any(vec![
                Clause::not(Side::Current, "state", "succeeded"),
                Clause::AtLeast {
                    side: Side::Current,
                    field: "duration_seconds".into(),
                    number: QUICK_SECONDS,
                },
            ]),
        ]),
        keep: vec!["ended_by".into(), "duration_seconds".into()],
        show: vec!["capability".into(), "machine".into(), "summary".into()],
        refetch: Some(Refetch {
            view: "operation".into(),
            arguments: Map::from_iter([("operation".to_owned(), json!("{id}"))]),
        }),
        message: Some(Arc::new(|f: &Map<String, Value>| {
            let text = |name: &str| f.get(name).and_then(Value::as_str).unwrap_or_default();
            if !text("summary").is_empty() {
                return text("summary").to_owned();
            }
            let target = if text("machine").is_empty() {
                String::new()
            } else {
                format!(" of {}", text("machine"))
            };
            format!("{}{target} ended {}.", text("capability"), text("state"))
        })),
        retain: Some(RETAIN),
    }
}

/// Declares the composition root's own rules.
pub fn register(composer: &mut sw_core::Composer) -> Result<(), crate::SwdError> {
    composer.notify(operation_settled());
    composer.notify(readiness_failed().map_err(|e| {
        crate::SwdError::Failed(format!("the readiness-failed notification rule: {e}"))
    })?);
    Ok(())
}

/// The `readiness-failed` rule's ID.
pub const READINESS_FAILED: &str = "readiness-failed";

/// `readiness-failed`: a step of `readiness.check.daemon.v1` that held on the last read and
/// does not hold now alerts once, until it holds and fails again. A step read for the first
/// time never alerts, as no first fold does. The checklist is read every 300 s, and every
/// 60 s while a step does not hold, so nobody has to read `sw readiness daemon` to learn
/// that a host service unit went stale (26 November 2026) or the disk filled.
pub fn readiness_failed() -> Result<NotificationRule, InvalidCapability> {
    Ok(NotificationRule {
        id: READINESS_FAILED.into(),
        source: RuleSource::Capability(CapabilityName::new(crate::readiness::CHECK)?),
        key: "readiness:{key}".into(),
        rows: "/steps".into(),
        alert_when: Predicate(vec![
            Clause::Exists(Side::Previous),
            Clause::is_in(Side::Previous, "holds", &["true"]),
            Clause::is_in(Side::Current, "holds", &["false"]),
        ]),
        keep: vec!["step".into(), "detail".into()],
        show: vec!["step".into(), "detail".into()],
        refetch: Some(Refetch {
            view: sw_family_machines::readiness::VIEW.into(),
            arguments: Map::from_iter([("subject".to_owned(), json!(crate::readiness::SUBJECT))]),
        }),
        message: Some(Arc::new(|f: &Map<String, Value>| {
            let text = |name: &str| f.get(name).and_then(Value::as_str).unwrap_or_default();
            format!(
                "The daemon's {} step no longer holds: {}",
                text("step"),
                text("detail")
            )
        })),
        retain: Some(RETAIN),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(holds: bool) -> Map<String, Value> {
        json!({"key": "daemon#host services", "step": "host services", "holds": holds, "detail": "stale"})
            .as_object()
            .cloned()
            .unwrap_or_default()
    }

    #[test]
    fn a_step_that_stops_holding_alerts_and_no_other_change_does() {
        let rule = readiness_failed().expect("the rule");
        let alerts = |previous: Option<bool>, current: bool| {
            let previous = previous.map(step);
            rule.alert_when
                .0
                .iter()
                .all(|c| c.holds(previous.as_ref(), &step(current)))
        };
        assert!(alerts(Some(true), false), "a step that stopped holding");
        assert!(
            !alerts(Some(false), false),
            "a step that still does not hold"
        );
        assert!(!alerts(Some(false), true), "a step that holds again");
        assert!(!alerts(None, false), "a step read for the first time");
        let message = rule.message.as_ref().expect("a message")(&step(false));
        assert_eq!(
            message,
            "The daemon's host services step no longer holds: stale"
        );
    }

    #[test]
    fn notification_rule_has_ttl_and_count_cap() {
        assert_eq!(MAX_ROWS, 1_024);
        assert_eq!(operation_settled().retain, Some(RETAIN));
    }
}
