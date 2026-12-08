//! Failing-schedule and memory-pressure readiness row builders (Phase 1 & Phase 2).

use serde_json::{Map, Value, json};
use sw_kernel::FailingSchedule;

use crate::memory::{MemoryMonitor, MemorySnapshot};

use super::SUBJECT;

/// Applies live Tier 0 soft-RSS memory pressure onto `steps` when `monitor` is attached.
pub(crate) fn apply_memory_pressure(
    steps: &mut Vec<Value>,
    monitor: Option<&MemoryMonitor>,
    now: jiff::Timestamp,
) {
    let Some(memory) = monitor else {
        return;
    };
    let snap = memory.snapshot();
    let key = format!("{SUBJECT}#memory pressure");
    steps.retain(|s| s.get("key").and_then(Value::as_str) != Some(key.as_str()));
    if snap.under_pressure || snap.shed_count > 0 {
        let mut row = memory_pressure_row(steps.len(), &snap);
        if let Some(obj) = row.as_object_mut() {
            obj.insert("checked_at".into(), json!(now));
            obj.insert("freshness".into(), json!("current"));
        }
        steps.push(row);
    }
}

/// Marks `step` as held below the store's floor: stale, with how long ago its check read it.
pub(crate) fn held(step: &mut Value, now: jiff::Timestamp) {
    let Some(step) = step.as_object_mut() else {
        return;
    };
    let age = step
        .get("checked_at")
        .and_then(Value::as_str)
        .and_then(|at| at.parse::<jiff::Timestamp>().ok())
        .map(|at| {
            jiff::SignedDuration::from_secs(
                now.duration_since(at)
                    .max(jiff::SignedDuration::ZERO)
                    .as_secs(),
            )
        });
    let detail = step.get("detail").and_then(Value::as_str).unwrap_or("");
    let held = match age {
        Some(age) => format!(
            "Held below the store's floor, last read {age:#} ago, and read again once there is room: {detail}"
        ),
        None => {
            format!("Held below the store's floor, and read again once there is room: {detail}")
        }
    };
    step.insert("detail".into(), json!(held));
    step.insert("freshness".into(), json!("stale"));
}

/// Computes the summary `"schedules"` step reading `(holds, detail)` given whether schedules
/// are enabled and any live schedules past the consecutive-failure threshold.
pub(crate) fn schedules_reading(enabled: bool, failing: &[FailingSchedule]) -> (bool, String) {
    if !enabled {
        return (
            false,
            "forged runs with --no-schedules: no heartbeat, compaction or observation runs.".into(),
        );
    }
    if failing.is_empty() {
        return (
            true,
            "The heartbeat, the log's compaction and the observations run on their schedules."
                .into(),
        );
    }
    let names: Vec<&str> = failing.iter().map(|s| s.capability.as_str()).collect();
    (
        false,
        format!(
            "{} recurring schedule(s) failed {}+ times consecutively: {}.",
            failing.len(),
            sw_kernel::FAILING_SCHEDULE_THRESHOLD,
            names.join(", ")
        ),
    )
}

/// Emits one structured readiness row per failing schedule (`key: daemon#schedule:<capability>`).
pub(crate) fn failing_schedule_rows(failing: &[FailingSchedule], base_order: usize) -> Vec<Value> {
    failing
        .iter()
        .enumerate()
        .map(|(offset, sched)| {
            let step = format!("schedule:{}", sched.capability);
            let reason_str = sched
                .last_reason
                .as_ref()
                .map(|r| r.as_str())
                .unwrap_or("unknown");
            let mut row = Map::new();
            row.insert("key".into(), json!(format!("{SUBJECT}#{step}")));
            row.insert("subject".into(), json!(SUBJECT));
            row.insert("step".into(), json!(step));
            row.insert("order".into(), json!(base_order + offset));
            row.insert("holds".into(), json!(false));
            row.insert(
                "detail".into(),
                json!(format!(
                    "{} failed {} times consecutively (last reason: {reason_str}).",
                    sched.capability, sched.consecutive_failures
                )),
            );
            row.insert("fix".into(), Value::Null);
            row.insert("operation".into(), json!(sched.operation.to_string()));
            row.insert("capability".into(), json!(sched.capability.as_str()));
            row.insert(
                "consecutive_failures".into(),
                json!(sched.consecutive_failures),
            );
            if let Some(reason) = &sched.last_reason {
                row.insert("last_reason".into(), json!(reason.as_str()));
            }
            if let Some(at) = sched.last_failure_at {
                row.insert("last_failure_at".into(), json!(at));
            }
            if let Some(next_at) = sched.next_at {
                row.insert("next_at".into(), json!(next_at));
            }
            Value::Object(row)
        })
        .collect()
}

/// Structured readiness row for Tier 0 soft-RSS memory pressure.
pub(crate) fn memory_pressure_row(order: usize, snap: &MemorySnapshot) -> Value {
    let rss_mib = snap.rss_bytes / (1024 * 1024);
    let limit_mib = snap.soft_limit_bytes / (1024 * 1024);
    let holds = !snap.under_pressure;
    let detail = if holds {
        format!(
            "Resident memory ({rss_mib} MiB) is within the {limit_mib} MiB soft high-water mark (sheds: {}).",
            snap.shed_count
        )
    } else {
        format!(
            "Resident memory ({rss_mib} MiB) crossed the {limit_mib} MiB soft high-water mark; evicted {} settled record(s) (sheds: {}).",
            snap.last_evicted, snap.shed_count
        )
    };
    json!({
        "key": format!("{SUBJECT}#memory pressure"),
        "subject": SUBJECT,
        "step": "memory pressure",
        "order": order,
        "holds": holds,
        "detail": detail,
        "fix": Value::Null,
        "under_pressure": snap.under_pressure,
        "rss_bytes": snap.rss_bytes,
        "soft_limit_bytes": snap.soft_limit_bytes,
        "shed_count": snap.shed_count,
        "last_evicted": snap.last_evicted,
    })
}

/// The command that shows the store's volume and its free space.
pub(super) fn volume_fix(dir: &std::path::Path) -> Value {
    let command = format!("df -h {}", dir.display());
    json!({"kind": "copy", "title": format!("Copy {command}"), "args": [command]})
}

/// What a systemd user service enabled at login covers, by whether the user lingers.
pub(super) fn systemd_boundary(lingering: bool) -> String {
    if lingering {
        "swd.service is enabled and lingering is on: systemd starts swd at boot and runs it while you are logged out.".into()
    } else {
        "swd.service is enabled: systemd starts swd at login and stops it at logout. Work that falls due while you are logged out runs once at your next login; lingering, which this check never turns on, would run it from boot.".into()
    }
}

/// Whether systemd keeps this user's manager running without a login: the file
/// `loginctl enable-linger` writes.
pub(super) fn lingering() -> bool {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .is_ok_and(|user| {
            std::path::Path::new("/var/lib/systemd/linger")
                .join(user)
                .exists()
        })
}

/// Whether a launchd agent's plist starts the job when launchd loads it, at login.
pub(super) fn runs_at_load(plist: &str) -> bool {
    plist
        .split("<key>RunAtLoad</key>")
        .nth(1)
        .is_some_and(|rest| rest.trim_start().starts_with("<true/>"))
}

/// Whether `launchctl print-disabled` lists the daemon's agent as disabled.
pub(super) fn launchd_disabled(listing: &str) -> bool {
    listing.lines().any(|line| {
        line.contains("\"dev.fairlycertain.somewhere.swd\"")
            && (line.contains("=> disabled") || line.contains("=> true"))
    })
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use sw_kernel::{CapabilityName, OperationId, reason};

    use super::*;

    #[test]
    fn failing_schedules_surface_in_readiness_and_clear_on_recovery() {
        let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
        let failing = vec![FailingSchedule {
            operation: op,
            capability: CapabilityName::new("gitlab.pipelines.observe.v1").unwrap(),
            consecutive_failures: 3,
            last_reason: Some(reason::SW_EFFECT_FAILED),
            last_failure_at: Some(Timestamp::UNIX_EPOCH),
            next_at: Some(Timestamp::from_second(60).unwrap()),
        }];
        let (holds, detail) = schedules_reading(true, &failing);
        assert!(!holds);
        assert!(detail.contains("gitlab.pipelines.observe.v1"));

        let rows = failing_schedule_rows(&failing, 20);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0]["key"],
            json!("daemon#schedule:gitlab.pipelines.observe.v1")
        );
        assert_eq!(rows[0]["holds"], json!(false));
        assert_eq!(rows[0]["consecutive_failures"], json!(3));
        assert_eq!(rows[0]["last_reason"], json!("SW_EFFECT_FAILED"));
        assert!(rows[0].get("next_at").is_some());

        // Recovery clears failing schedules.
        let (holds_ok, _) = schedules_reading(true, &[]);
        assert!(holds_ok);
        assert!(failing_schedule_rows(&[], 20).is_empty());
    }

    #[test]
    fn whole_daemon_readiness_update_evicts_recovered_schedule_rows_without_touching_machines() {
        use sw_kernel::{FoldSpec, KeyedLatest, Seq};

        let spec = FoldSpec {
            view: "readiness".into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        };
        let mut fold: KeyedLatest<String, Value> = KeyedLatest::new(spec.spec());
        let t0: Timestamp = "2026-12-04T10:35:05Z".parse().unwrap();
        let t1: Timestamp = "2026-12-04T10:40:00Z".parse().unwrap();

        // Machine readiness row under provider source "boat".
        let machine_rows = vec![json!({
            "key": "machine:boat#api",
            "subject": "machine:boat",
            "step": "api",
            "order": 0,
            "holds": true,
            "detail": "boat.dev API reachable",
            "fix": null,
        })];
        let machine_read = spec.read("boat", t0, t0, &machine_rows).unwrap();
        fold.apply_since(machine_read, None);

        // Initial daemon check reports a failing schedule row under source "daemon".
        let op: OperationId = "op_01M909J58Z4PRDET87ATG3C745".parse().unwrap();
        let failing = vec![FailingSchedule {
            operation: op,
            capability: CapabilityName::new("inventory.poll.v1").unwrap(),
            consecutive_failures: 7,
            last_reason: Some(sw_kernel::Reason::new("SW_EXTENSION_NOT_RUNNING")),
            last_failure_at: Some(t0),
            next_at: Some(t1),
        }];
        let mut daemon_failing = vec![json!({
            "key": "daemon#schedules",
            "subject": "daemon",
            "step": "schedules",
            "order": 7,
            "holds": false,
            "detail": "1 recurring schedule(s) failed 3+ times consecutively: inventory.poll.v1.",
            "fix": null,
        })];
        daemon_failing.extend(failing_schedule_rows(&failing, 12));
        let daemon_read_fail = spec.read("daemon", t0, t0, &daemon_failing).unwrap();
        fold.replace(daemon_read_fail, Seq::new(10), Some(Seq::new(9)));
        assert!(
            fold.get(&"daemon#schedule:inventory.poll.v1".to_owned())
                .is_some()
        );
        assert!(fold.get(&"machine:boat#api".to_owned()).is_some());

        // Subsequent whole daemon check after recovery omits the failing schedule row:
        // it must be evicted while machine:boat#api stays intact.
        let daemon_ok = vec![json!({
            "key": "daemon#schedules",
            "subject": "daemon",
            "step": "schedules",
            "order": 7,
            "holds": true,
            "detail": "The heartbeat, the log's compaction and the observations run on their schedules.",
            "fix": null,
        })];
        let daemon_read_ok = spec.read("daemon", t1, t1, &daemon_ok).unwrap();
        fold.replace(daemon_read_ok, Seq::new(20), Some(Seq::new(19)));
        assert!(
            fold.get(&"daemon#schedule:inventory.poll.v1".to_owned())
                .is_none(),
            "recovered schedule row must be evicted on whole daemon update"
        );
        assert_eq!(
            fold.get(&"daemon#schedules".to_owned()).unwrap().current["holds"],
            json!(true)
        );
        assert!(
            fold.get(&"machine:boat#api".to_owned()).is_some(),
            "machine readiness rows from other sources must remain intact"
        );
    }
}
