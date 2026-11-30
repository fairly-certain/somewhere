//! Recurring Operations: the schedule with jitter and a shorter interval while failing, the
//! source budget, the trigger, the notifications router, and the kernel's own heartbeat and
//! compaction with the View snapshots that keep a compacted log's Views whole.

use serde_json::{Value, json};
use sw_kernel::{
    Body, BucketKey, Budget, Clause, KernelConfig, NotificationRule, OperationIntent, OwnSchedules,
    Predicate, ReadCause, RestartCount, RuleSource, Side, Submitted, ViewRequest,
};

use crate::support::{World, key, name, operation_of, person};

const PIPELINES: &str = "gitlab.pipelines.observe.v1";

fn pipeline(id: u32, status: &str) -> Value {
    json!({"project": "development/frontend/frontend", "pipeline": id, "ref": "INT-9313", "status": status})
}

fn rules() -> Vec<NotificationRule> {
    vec![NotificationRule {
        id: "pipeline-finished".into(),
        source: RuleSource::Capability(name(PIPELINES)),
        key: "gitlab:{project}:pipeline:{pipeline}".into(),
        rows: "/pipelines".into(),
        alert_when: Predicate(vec![
            Clause::Exists(Side::Previous),
            Clause::is_in(Side::Previous, "status", &["created", "pending", "running"]),
            Clause::is_in(
                Side::Current,
                "status",
                &["success", "failed", "canceled", "skipped"],
            ),
        ]),
        keep: vec!["ref".into()],
        show: Vec::new(),
        refetch: None,
        message: None,
        retain: None,
    }]
}

fn notified() -> KernelConfig {
    KernelConfig {
        notifications: rules(),
        ..KernelConfig::default()
    }
}

fn scheduled() -> KernelConfig {
    KernelConfig {
        notifications: rules(),
        own: OwnSchedules::ALL,
        ..KernelConfig::default()
    }
}

fn notifications(w: &mut World) -> Vec<Value> {
    let now = w.now;
    w.kernel()
        .view(
            ViewRequest {
                view: "notifications".into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            },
            now,
        )
        .expect("notifications")
        .rows
}

fn alerts(w: &mut World) -> Vec<(String, String)> {
    notifications(w)
        .into_iter()
        .filter(|r| r["alert"] == true)
        .map(|r| {
            (
                r["subject"].as_str().unwrap_or_default().to_owned(),
                r["alerted_at"].to_string(),
            )
        })
        .collect()
}

/// Moves the clock to the next stored instant at or before `seconds` from now, running the
/// kernel at each, then to the end.
fn advance(w: &mut World, seconds: i64) {
    let end = w.now + jiff::SignedDuration::from_secs(seconds);
    loop {
        w.drive();
        match w.kernel().next_wake() {
            Some(at) if at <= end && at > w.now => w.now = at,
            _ => break,
        }
    }
    w.now = end;
    w.drive();
}

#[test]
fn a_recurring_read_reads_on_its_schedule_and_alerts_once_per_subject() {
    let mut w = World::with_config(notified);
    w.fakes.pipelines.set(vec![pipeline(418223, "running")]);
    let op = operation_of(
        &w.submit(person(
            PIPELINES,
            "pipelines-example",
            json!({"account": "gitlab/gitlab.test"}),
        ))
        .expect("submit"),
    );
    w.drive();
    let first = w.operation(op);
    assert_eq!(first.state.as_str(), "waiting");
    assert_eq!((first.runs, first.changes), (1, 0));
    let schedule = first.schedule.clone().expect("a schedule");
    assert_eq!(
        schedule.recorded.budget,
        BucketKey::new("source:gitlab/gitlab.test")
    );
    assert_eq!(schedule.cause, Some(ReadCause::Scheduled));
    let next = schedule.next_at.expect("next read");
    let wait = next.duration_since(w.now).as_secs();
    assert!((60..=70).contains(&wait), "next read in {wait} s");
    let rows = notifications(&mut w);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["reason"], "first fold");
    assert_eq!(rows[0]["previous"], Value::Null);

    // The pipeline finishes between two reads: the next read alerts once.
    w.fakes.pipelines.set(vec![
        pipeline(418223, "success"),
        pipeline(418240, "running"),
    ]);
    advance(&mut w, 70);
    let second = w.operation(op);
    assert_eq!((second.runs, second.changes), (2, 1));
    let told = alerts(&mut w);
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(told[0].0.ends_with(":418223"));

    // A trigger schedules an early read, which finds no change; the same key again is the
    // same trigger.
    let reads = w.fakes.pipelines.reads();
    let now = w.now;
    let trigger = OperationIntent::Trigger {
        key: key("webhook-forged"),
    };
    let by = "example@mac".parse().expect("principal");
    let answer = w
        .kernel()
        .deliver(op, trigger.clone(), &by, now)
        .expect("trigger");
    assert!(matches!(answer, Submitted::Delivered { .. }));
    w.drive();
    assert_eq!(w.fakes.pipelines.reads(), reads + 1);
    let again = w
        .kernel()
        .deliver(op, trigger, &by, now)
        .expect("trigger again");
    assert!(matches!(again, Submitted::Existing { .. }));
    let third = w.operation(op);
    assert_eq!((third.runs, third.changes), (3, 1));
    assert_eq!(
        alerts(&mut w),
        told,
        "a read that finds no change tells nothing new"
    );

    // A trigger to an Operation that does not recur is refused.
    let lifetime = w.kernel().lifetime();
    let refused = w
        .kernel()
        .deliver(
            lifetime,
            OperationIntent::Trigger { key: key("t") },
            &by,
            now,
        )
        .expect_err("not recurring");
    assert!(
        refused.to_string().contains("not a recurring Operation"),
        "{refused}"
    );

    // A restart folds the same reads again: nothing alerts again.
    w.crash();
    w.open();
    assert_eq!(alerts(&mut w), told);
    advance(&mut w, 75);
    assert_eq!(alerts(&mut w), told);
    assert_eq!(w.operation(op).runs, 4);
}

// `exhaust_budget` is the faults feature's: the workspace's tests enable it through the
// crates that depend on it, and a check of this crate alone, as the pre-commit hook makes,
// leaves this test out rather than failing to compile.
#[cfg(feature = "faults")]
#[test]
fn an_empty_source_budget_delays_the_read_and_says_how_long() {
    let mut w = World::with_config(notified);
    w.fakes.pipelines.set(vec![pipeline(1, "running")]);
    let op = operation_of(
        &w.submit(person(
            PIPELINES,
            "p",
            json!({"account": "gitlab/gitlab.test"}),
        ))
        .expect("submit"),
    );
    w.drive();
    let next = w
        .operation(op)
        .schedule
        .and_then(|s| s.next_at)
        .expect("next");
    w.now = next - jiff::SignedDuration::from_millis(1);
    w.drive();
    let now = w.now;
    w.kernel()
        .exhaust_budget(&BucketKey::new("source:gitlab/gitlab.test"), now)
        .expect("exhaust");
    let reads = w.fakes.pipelines.reads();
    w.now = next;
    w.drive();
    assert_eq!(w.fakes.pipelines.reads(), reads, "no token, no read");
    let delayed = w.operation(op).schedule.expect("schedule");
    assert_eq!(delayed.cause, Some(ReadCause::BudgetEmpty));
    assert!(delayed.delayed_seconds > 0);
    advance(&mut w, 10);
    assert_eq!(
        w.fakes.pipelines.reads(),
        reads + 1,
        "it reads once the bucket refills"
    );
    assert_eq!(
        w.operation(op).schedule.and_then(|s| s.cause),
        Some(ReadCause::Scheduled)
    );
}

// The warm eval run of 8 November 2026: a `providers.observe.v1` read whose first read the
// empty budget delayed was admitted again and again and never read, since every token that
// came back went to an older Operation on the same source whose read a trigger made due
// after it. A read the budget delayed is first in line for the next token.
#[cfg(feature = "faults")]
#[test]
fn a_read_the_empty_budget_delayed_takes_the_next_token_before_reads_due_after_it() {
    let mut w = World::with_config(notified);
    w.fakes.pipelines.set(vec![pipeline(1, "running")]);
    let account = json!({"account": "gitlab/gitlab.test"});
    let older = operation_of(
        &w.submit(person(PIPELINES, "older", account.clone()))
            .expect("older"),
    );
    w.drive();
    assert_eq!(w.operation(older).runs, 1);
    let now = w.now;
    w.kernel()
        .exhaust_budget(&BucketKey::new("source:gitlab/gitlab.test"), now)
        .expect("exhaust");
    let newer = operation_of(
        &w.submit(person(PIPELINES, "newer", account))
            .expect("newer"),
    );
    w.drive();
    let delayed = w.operation(newer);
    assert_eq!(delayed.runs, 0, "no token, no first read");
    assert_eq!(
        delayed.schedule.as_ref().and_then(|s| s.cause),
        Some(ReadCause::BudgetEmpty)
    );
    // The daemon restarts, as the warm run's did: the place in line folds from the log.
    w.crash();
    w.open();
    // Each time a token comes back, a trigger makes the older read due, after the newer
    // one's.
    let by = "example@mac".parse().expect("principal");
    for i in 0..5 {
        if w.operation(newer).runs > 0 {
            break;
        }
        let at = w
            .operation(newer)
            .schedule
            .and_then(|s| s.next_at)
            .expect("the delayed read's instant");
        w.now = at;
        let now = w.now;
        w.kernel()
            .deliver(
                older,
                OperationIntent::Trigger {
                    key: key(&format!("fixed-{i}")),
                },
                &by,
                now,
            )
            .expect("trigger");
        w.drive();
    }
    let older_runs = w.operation(older).runs;
    assert_eq!(
        w.operation(newer).runs,
        1,
        "the read the budget delayed took the first token that came back, not the triggered \
         read, which read {older_runs} times"
    );
    assert_eq!(
        w.operation(older).schedule.and_then(|s| s.cause),
        Some(ReadCause::BudgetEmpty),
        "the triggered read waits behind it"
    );
    // A trigger to a read the budget delayed finds the read already due: nothing is
    // recorded.
    let now = w.now;
    let again = w
        .kernel()
        .deliver(
            older,
            OperationIntent::Trigger {
                key: key("fixed-again"),
            },
            &by,
            now,
        )
        .expect("trigger");
    assert!(matches!(again, Submitted::Existing { .. }), "{again:?}");
    advance(&mut w, 10);
    assert_eq!(w.operation(older).runs, 2, "then the triggered read runs");
}

// Three first reads the empty budget delayed, as the warm run's three `providers.observe.v1`
// calls were, read in the order they fell due, one per token, while a trigger makes an
// older Operation's read due at every token.
#[cfg(feature = "faults")]
#[test]
fn reads_the_empty_budget_delayed_read_in_the_order_they_fell_due() {
    let mut w = World::with_config(notified);
    w.fakes.pipelines.set(vec![pipeline(1, "running")]);
    let account = json!({"account": "gitlab/gitlab.test"});
    let older = operation_of(
        &w.submit(person(PIPELINES, "older", account.clone()))
            .expect("older"),
    );
    w.drive();
    let now = w.now;
    w.kernel()
        .exhaust_budget(&BucketKey::new("source:gitlab/gitlab.test"), now)
        .expect("exhaust");
    let mut calls = Vec::new();
    for i in 0..3 {
        calls.push(operation_of(
            &w.submit(person(PIPELINES, &format!("call-{i}"), account.clone()))
                .expect("call"),
        ));
        w.drive();
        w.now += jiff::SignedDuration::from_secs(1);
    }
    let by = "example@mac".parse().expect("principal");
    let mut order = Vec::new();
    for i in 0..12 {
        if order.len() == calls.len() {
            break;
        }
        let at = calls
            .iter()
            .filter(|c| !order.contains(*c))
            .filter_map(|c| w.operation(*c).schedule.and_then(|s| s.next_at))
            .min()
            .expect("a delayed read's instant");
        w.now = w.now.max(at);
        let now = w.now;
        let _ = w
            .kernel()
            .deliver(
                older,
                OperationIntent::Trigger {
                    key: key(&format!("fixed-{i}")),
                },
                &by,
                now,
            )
            .expect("trigger");
        w.drive();
        for c in &calls {
            if w.operation(*c).runs > 0 && !order.contains(c) {
                order.push(*c);
            }
        }
    }
    assert_eq!(order, calls, "each delayed read took a token in turn");
}

#[test]
fn a_failing_read_reads_at_its_shorter_interval_until_one_holds() {
    let mut w = World::with_config(notified);
    *w.fakes.pipelines.down.lock().expect("down") = true;
    let op = operation_of(
        &w.submit(person(
            PIPELINES,
            "p",
            json!({"account": "gitlab/gitlab.test"}),
        ))
        .expect("submit"),
    );
    w.drive();
    let record = w.operation(op);
    assert_eq!(record.state.as_str(), "waiting", "a failed read is a read");
    let schedule = record.schedule.expect("schedule");
    assert_eq!(schedule.cause, Some(ReadCause::WhileFailing));
    let wait = schedule
        .next_at
        .expect("next")
        .duration_since(w.now)
        .as_secs();
    assert!(
        (20..=23).contains(&wait),
        "while failing it reads in {wait} s"
    );
    *w.fakes.pipelines.down.lock().expect("down") = false;
    advance(&mut w, 25);
    let schedule = w.operation(op).schedule.expect("schedule");
    assert_eq!(schedule.cause, Some(ReadCause::Scheduled));
}

/// The fake read's own reasons, classified as a family classifies its reasons.
fn classified() -> KernelConfig {
    let mut config = notified();
    config.classes.add(&[
        sw_kernel::reason::permanent(sw_kernel::Reason::new("SW_GITLAB_PROJECT_UNKNOWN")),
        sw_kernel::reason::transient(sw_kernel::Reason::new("SW_GITLAB_UNAVAILABLE")),
    ]);
    config
}

// machine-wake-readiness on MCP, warm (the post-fix Mistral baseline, 2026-11-08): a
// readiness read naming a machine where an instance belongs was admitted as a recurring
// Operation, every read was refused SW_MACHINE_INSTANCE_UNKNOWN, and the kernel read
// again every 60 s with no way to settle. A read refused for a reason that will not change
// ends the Operation failed with it; one refused for a reason that may pass reads again.
#[test]
fn a_read_refused_for_a_permanent_reason_ends_failed_and_a_transient_one_reads_again() {
    let mut w = World::with_config(classified);
    *w.fakes.pipelines.refusing.lock().expect("refusing") =
        Some(sw_kernel::Reason::new("SW_GITLAB_UNAVAILABLE"));
    let transient = operation_of(
        &w.submit(person(
            PIPELINES,
            "transient",
            json!({"account": "gitlab/gitlab.test"}),
        ))
        .expect("submit"),
    );
    w.drive();
    assert_eq!(
        w.state(transient),
        "waiting",
        "a transient refusal is a read"
    );
    let record = w.operation(transient);
    let error = record.result.and_then(|r| r.error).expect("an error");
    assert_eq!(error.persistence, sw_kernel::reason::Persistence::Transient);
    let reads = w.fakes.pipelines.reads();
    advance(&mut w, 25);
    assert_eq!(
        w.fakes.pipelines.reads(),
        reads + 1,
        "it read again while failing"
    );

    *w.fakes.pipelines.refusing.lock().expect("refusing") =
        Some(sw_kernel::Reason::new("SW_GITLAB_PROJECT_UNKNOWN"));
    let permanent = operation_of(
        &w.submit(person(
            PIPELINES,
            "permanent",
            json!({"account": "gitlab/gitlab.test"}),
        ))
        .expect("submit"),
    );
    w.drive();
    assert_eq!(
        w.state(permanent),
        "failed",
        "a permanent refusal ends the read"
    );
    let record = w.operation(permanent);
    assert!(record.waiting.is_none(), "no next read is scheduled");
    let error = record.result.and_then(|r| r.error).expect("an error");
    assert_eq!(error.reason.as_str(), "SW_GITLAB_PROJECT_UNKNOWN");
    assert_eq!(error.persistence, sw_kernel::reason::Persistence::Permanent);
    // The transient read already failed with the project unknown too, at its own next
    // read, and ended: every read is accounted for and nothing reads on.
    advance(&mut w, 600);
    assert_eq!(w.state(transient), "failed");
    let reads = w.fakes.pipelines.reads();
    advance(&mut w, 600);
    assert_eq!(
        w.fakes.pipelines.reads(),
        reads,
        "an ended read reads no more"
    );

    // The result entry holds the persistence, so the journal folds to the same end after
    // a restart and nothing reads again.
    w.crash();
    w.open();
    advance(&mut w, 600);
    assert_eq!(w.state(permanent), "failed");
    assert_eq!(w.fakes.pipelines.reads(), reads);
}

// The same mistake refused before an Operation exists: a recurring read whose arguments
// name a source the family does not have is refused at admission with the family's reason.
#[test]
fn a_recurring_read_naming_no_source_it_can_read_is_refused_before_an_operation_exists() {
    let mut w = World::with_config(classified);
    let refused = w
        .submit(person(
            PIPELINES,
            "unknown",
            json!({"account": crate::support::UNKNOWN_ACCOUNT}),
        ))
        .expect_err("refused");
    match refused {
        sw_kernel::KernelError::Refused(r) => {
            assert_eq!(r.reason.as_str(), "SW_GITLAB_ACCOUNT_UNKNOWN");
            assert!(
                r.message.contains(crate::support::UNKNOWN_ACCOUNT),
                "{}",
                r.message
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(w.fakes.pipelines.reads(), 0);
}

#[test]
fn a_cancel_ends_a_recurring_read_and_a_fixing_write_triggers_it() {
    let mut w = World::with_config(notified);
    let op = operation_of(
        &w.submit(person(
            PIPELINES,
            "p",
            json!({"account": "gitlab/gitlab.test"}),
        ))
        .expect("submit"),
    );
    w.drive();
    let reads = w.fakes.pipelines.reads();
    // A start, which the read declares it is triggered by, reads it again at once.
    w.submit(person(
        "machine.start.v1",
        "wake",
        json!({"machine": "apple/int-9313"}),
    ))
    .expect("start");
    w.drive();
    assert_eq!(w.fakes.pipelines.reads(), reads + 1);
    let now = w.now;
    let by = "example@mac".parse().expect("principal");
    w.kernel()
        .deliver(op, OperationIntent::Cancel { key: key("stop") }, &by, now)
        .expect("cancel");
    w.drive();
    assert_eq!(w.state(op), "cancelled");
    advance(&mut w, 600);
    assert_eq!(
        w.fakes.pipelines.reads(),
        reads + 1,
        "a cancelled read reads no more"
    );
}

// A read in flight when a fixing write settles may have read the source before the write
// changed it. The trigger used to find the read `Reading` and record nothing, so the stale
// read stood until the next scheduled read: the work VPN's checklist showed a step setup
// had just fixed as missing for a minute (the gate
// TestTheVPNSetupChecklistsStepsRunThroughTheGatesAgainstAFakeGateway, 2026-11-08).
#[test]
fn a_fixing_write_that_settles_during_a_read_reads_again_once_that_read_concludes() {
    let mut w = World::with_config(notified);
    w.fakes.pipelines.set(vec![pipeline(418223, "running")]);
    let op = operation_of(
        &w.submit(person(
            PIPELINES,
            "p",
            json!({"account": "gitlab/gitlab.test"}),
        ))
        .expect("submit"),
    );
    w.drive();
    let reads = w.fakes.pipelines.reads();
    // The first start triggers a read, which the world holds in flight.
    w.hold.push(PIPELINES.into());
    w.submit(person(
        "machine.start.v1",
        "wake",
        json!({"machine": "apple/int-9313"}),
    ))
    .expect("start");
    w.drive();
    assert_eq!(w.held.len(), 1, "the triggered read is in flight");
    // A second start settles while that read is in flight.
    w.submit(person(
        "machine.start.v1",
        "wake-2",
        json!({"machine": "apple/int-9314"}),
    ))
    .expect("start");
    w.drive();
    assert_eq!(w.held.len(), 1, "one read at a time");
    // The held read concludes; the trigger it overlapped makes the next read due at once,
    // with the clock standing still.
    w.hold.clear();
    w.release(0).expect("the held read concludes");
    w.drive();
    assert_eq!(
        w.fakes.pipelines.reads(),
        reads + 2,
        "the read in flight, then one after the write that settled during it"
    );
    // That read concluded with no trigger since it began: the next waits its interval.
    let schedule = w.operation(op).schedule.expect("a schedule");
    assert_eq!(schedule.cause, Some(ReadCause::Scheduled));
    advance(&mut w, 59);
    assert_eq!(w.fakes.pipelines.reads(), reads + 2);
}

#[test]
fn the_heartbeat_and_compaction_keep_the_log_short_and_the_views_whole() {
    let mut w = World::with_config(scheduled);
    w.fakes.pipelines.set(vec![pipeline(418223, "running")]);
    let op = operation_of(
        &w.submit(person(
            PIPELINES,
            "p",
            json!({"account": "gitlab/gitlab.test"}),
        ))
        .expect("submit"),
    );
    w.drive();
    assert!(
        w.kernel().heartbeat().is_some(),
        "the first heartbeat runs at once"
    );
    w.fakes.pipelines.set(vec![
        pipeline(418223, "success"),
        pipeline(418240, "running"),
    ]);
    advance(&mut w, 70);
    let told = alerts(&mut w);
    assert_eq!(told.len(), 1);
    let before = w.operation(op);
    let entries = w.kernel().journal(op).len();
    // Ten minutes of reads, then the compaction.
    advance(&mut w, 11 * 60);
    let after = w.operation(op);
    assert!(after.runs > before.runs);
    assert!(
        w.kernel().journal(op).len() <= entries + 8,
        "compaction kept {} entries of {} reads",
        w.kernel().journal(op).len(),
        after.runs
    );
    assert_eq!(after.changes, before.changes);
    assert_eq!(alerts(&mut w), told);
    assert!(
        w.kernel()
            .views_differing_from_the_log()
            .expect("rebuild")
            .is_empty(),
        "a View rebuilt from the compacted log equals the View"
    );
    // A restart rebuilds from the snapshot: the alert keeps its time.
    w.crash();
    w.open();
    assert_eq!(alerts(&mut w), told);
    advance(&mut w, 70);
    assert_eq!(alerts(&mut w), told);
}

/// F197: a read whose worker was given up at its timeout runs again one restart up, and the
/// compaction after it keeps the newer run under a resnapshot at that count. The kernel's
/// memory drops the entries the compaction deleted before it takes the resnapshot, so the
/// journal it folds is the one the store holds: never the deleted runs, begun at the lower
/// count, under a resnapshot at the higher one, which a debug kernel's
/// `intent_entry_before_effect_begun` refuses as "an effect begun with the wrong restart
/// count" and a release kernel holds unreadable until the Operation's next entry.
#[test]
fn a_compaction_after_a_given_up_read_keeps_the_record_readable() {
    let mut w = World::with_config(scheduled);
    w.fakes.pipelines.set(vec![pipeline(418223, "running")]);
    let op = operation_of(
        &w.submit(person(
            PIPELINES,
            "p",
            json!({"account": "gitlab/gitlab.test"}),
        ))
        .expect("submit"),
    );
    w.drive();
    advance(&mut w, 70);
    // The next read hangs past its timeout: the driver gives its worker up.
    w.hold = vec![PIPELINES.into()];
    advance(&mut w, 70);
    let given_up = w.held.remove(0);
    assert_eq!(given_up.attempt.restart, RestartCount::ZERO);
    w.kernel()
        .effect_lost(given_up.attempt)
        .expect("the loss is taken");
    w.hold.clear();
    w.drive();
    assert_eq!(w.operation(op).restarts, RestartCount::new(1));
    // Ten minutes of reads, then the compaction.
    advance(&mut w, 11 * 60);
    let journal = w.kernel().journal(op).to_vec();
    assert!(
        journal.iter().any(|e| matches!(
            &e.body,
            Body::Resnapshot(r) if r.restarts == RestartCount::new(1)
        )),
        "the compaction ran and kept the count"
    );
    assert!(
        w.kernel().unreadable(op).is_none(),
        "the record stays readable"
    );
    assert_eq!(w.operation(op).restarts, RestartCount::new(1));
    assert!(
        w.kernel()
            .views_differing_from_the_log()
            .expect("rebuild")
            .is_empty()
    );
}

/// One step at the world's clock, its effects run, and the overdue wakes it fired.
fn step_once(w: &mut World) -> Vec<sw_kernel::Overdue> {
    let now = w.now;
    let step = w.kernel().step(now).expect("step");
    for request in step.effects {
        let done = crate::support::block_on(request.run());
        w.kernel().effect_done(done, now).expect("effect done");
    }
    step.overdue
}

/// The next read `op` waits for.
fn next_read(w: &mut World, op: sw_kernel::OperationId) -> jiff::Timestamp {
    w.operation(op)
        .schedule
        .and_then(|s| s.next_at)
        .expect("a next read")
}

/// The unattended recovery package's sleep case (durability delivery, "Laptop sleeps through
/// a due time"): a recurring read due every 60 s, and a wall clock that jumps an hour while
/// the host sleeps. The read is due on wake, once, not one interval later and not once per
/// missed interval; its next read is scheduled from the read it made. A wall clock then set
/// back fires nothing again.
#[test]
fn a_host_that_sleeps_through_several_intervals_reads_once_on_wake() {
    let mut w = World::with_config(notified);
    w.fakes.pipelines.set(vec![pipeline(1, "running")]);
    let op = operation_of(
        &w.submit(person(
            PIPELINES,
            "p",
            json!({"account": "gitlab/gitlab.test"}),
        ))
        .expect("submit"),
    );
    w.drive();
    assert_eq!(w.fakes.pipelines.reads(), 1);
    let due = next_read(&mut w, op);

    // The host sleeps for an hour: about sixty intervals.
    w.now = due + jiff::SignedDuration::from_hours(1);
    let overdue = step_once(&mut w);
    assert_eq!(overdue.len(), 1, "{overdue:?}");
    assert_eq!((overdue[0].operation, overdue[0].at), (op, due));
    assert_eq!(overdue[0].late, jiff::SignedDuration::from_hours(1));
    w.drive();
    assert_eq!(w.fakes.pipelines.reads(), 2, "one read on wake, not sixty");
    let woke = w.now;
    let next = next_read(&mut w, op);
    let wait = next.duration_since(woke).as_secs();
    assert!((60..=70).contains(&wait), "the next read in {wait} s");

    // The wall clock is corrected back past the instant it read at: nothing reads again.
    w.now = due;
    w.drive();
    assert_eq!(
        w.fakes.pipelines.reads(),
        2,
        "a clock set back fires nothing"
    );
    w.now = woke + jiff::SignedDuration::from_secs(30);
    w.drive();
    assert_eq!(w.fakes.pipelines.reads(), 2);
    w.now = next;
    let overdue = step_once(&mut w);
    assert!(overdue.is_empty(), "a read on time is not overdue");
    w.drive();
    assert_eq!(w.fakes.pipelines.reads(), 3, "and on time again");
}

/// The process-death case (durability delivery, "Kill daemon with clients closed and a due
/// wait"): the daemon dies with a read due, nothing connects, and the next start finds it
/// due. The rebuilt wake index fires it once on the first step after open, with no client.
#[test]
fn a_start_after_a_crash_serves_the_overdue_wait_once_without_a_client() {
    let mut w = World::with_config(notified);
    w.fakes.pipelines.set(vec![pipeline(1, "running")]);
    let op = operation_of(
        &w.submit(person(
            PIPELINES,
            "p",
            json!({"account": "gitlab/gitlab.test"}),
        ))
        .expect("submit"),
    );
    w.drive();
    let due = next_read(&mut w, op);
    w.crash();
    w.now = due + jiff::SignedDuration::from_mins(20);
    w.open();
    let overdue = step_once(&mut w);
    assert_eq!(overdue.len(), 1, "{overdue:?}");
    assert_eq!(overdue[0].operation, op);
    w.drive();
    assert_eq!(w.fakes.pipelines.reads(), 2, "one read after the start");
    assert_eq!(w.state(op), "waiting");
}

/// The free bytes [`Measured`] reports; only the headroom test below sets it.
static FREE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(FLOOR * 4);

const FLOOR: u64 = 1 << 20;

/// A volume whose free space the test sets.
#[derive(Debug)]
struct Measured;

impl sw_kernel::Volume for Measured {
    fn free(&self, _path: &std::path::Path) -> std::io::Result<u64> {
        Ok(FREE.load(std::sync::atomic::Ordering::SeqCst))
    }
}

fn measured() -> KernelConfig {
    KernelConfig {
        headroom: Some(sw_kernel::Gauge {
            floor: FLOOR,
            volume: std::sync::Arc::new(Measured),
        }),
        ..notified()
    }
}

fn free(bytes: u64) {
    FREE.store(bytes, std::sync::atomic::Ordering::SeqCst);
}

/// The unattended recovery package's full disk (durability delivery, "Journal commit fails
/// or disk fills"): below the store's floor a new Intent is refused with a named reason and
/// a recurring read waits, while a retry of an admitted key is answered. Once space is
/// freed the read that waited reads once. A start below the floor opens and says so.
#[test]
fn below_the_stores_floor_new_work_is_refused_and_a_due_read_waits_for_room() {
    free(FLOOR * 4);
    let mut w = World::with_config(measured);
    w.fakes.pipelines.set(vec![pipeline(1, "running")]);
    let read = person(PIPELINES, "p", json!({"account": "gitlab/gitlab.test"}));
    let op = operation_of(&w.submit(read.clone()).expect("submit"));
    w.drive();
    assert_eq!(w.fakes.pipelines.reads(), 1);

    free(FLOOR - 1);
    let refused = w
        .submit(person(
            PIPELINES,
            "q",
            json!({"account": "gitlab/gitlab.test"}),
        ))
        .expect_err("refused below the floor");
    let sw_kernel::KernelError::Refused(refusal) = refused else {
        panic!("{refused}");
    };
    assert_eq!(refusal.reason, sw_kernel::reason::SW_STORE_HEADROOM);
    assert_eq!(
        (refusal.code, refusal.retryable),
        (sw_kernel::Code::AuthorityUnavailable, true),
        "a transient refusal, as giving way is"
    );
    assert!(
        refusal.message.contains("below the 1 MiB floor"),
        "{}",
        refusal.message
    );
    assert_eq!(
        w.submit(read).expect("a retry is answered"),
        Submitted::Existing { operation: op }
    );

    let due = next_read(&mut w, op);
    w.now = due + jiff::SignedDuration::from_hours(1);
    w.drive();
    assert_eq!(w.fakes.pipelines.reads(), 1, "no read below the floor");
    // F54: the held read shows waiting on the store's floor, not running, with its next
    // action, though nothing about it was written.
    let row = |w: &mut World| {
        let now = w.now;
        w.kernel()
            .view(
                sw_kernel::ViewRequest {
                    view: "operation".into(),
                    operation: Some(op),
                    ..sw_kernel::ViewRequest::default()
                },
                now,
            )
            .expect("the operation View")
            .rows[0]
            .clone()
    };
    let held = row(&mut w);
    assert_eq!(held["state"], "waiting", "{held}");
    assert_eq!(held["waiting"]["subjects"][0]["subject"], "store:headroom");
    let purpose = held["waiting"]["subjects"][0]["purpose"]
        .as_str()
        .expect("a purpose");
    assert!(
        purpose.contains("SW_STORE_HEADROOM") && purpose.contains("sw readiness daemon"),
        "{purpose}"
    );

    free(FLOOR);
    w.advance(5);
    w.drive();
    assert_eq!(w.fakes.pipelines.reads(), 2, "one read once there is room");
    let next = next_read(&mut w, op).duration_since(w.now).as_secs();
    assert!((60..=70).contains(&next), "the next read in {next} s");

    w.crash();
    free(FLOOR / 2);
    let recovery = w.open();
    assert_eq!(
        recovery.headroom,
        sw_kernel::Headroom::Low {
            free: FLOOR / 2,
            floor: FLOOR
        }
    );
    free(FLOOR * 4);
}

/// An eternal recurring read (such as a daemon readiness or provider observer) must not
/// fault after 5 lifetime daemon restarts when healthy reads complete between those
/// restarts; it still faults at `restart_limit` when 5 consecutive crashes interrupt the
/// same read without a completion.
#[test]
fn a_recurring_read_survives_lifetime_restarts_across_completed_reads_and_still_faults_on_consecutive_crashes()
 {
    let mut w = World::with_config(scheduled);
    w.fakes.pipelines.set(vec![pipeline(1, "running")]);
    let op = operation_of(
        &w.submit(person(
            PIPELINES,
            "p",
            json!({"account": "gitlab/gitlab.test"}),
        ))
        .expect("submit"),
    );
    w.drive();
    assert_eq!(w.state(op), "waiting");

    // Helper: advance kernel steps until an effect actually starts (waking a wait takes one
    // step, beginning the due read takes the next).
    let begin_read = |w: &mut World| -> bool {
        let now = w.now;
        for _ in 0..4 {
            let step = w.kernel().step(now).expect("step");
            if !step.effects.is_empty() {
                return true;
            }
        }
        false
    };

    // 7 interruptions separated by healthy completions (past the default restart_limit=5).
    for cycle in 1..=7 {
        let due = next_read(&mut w, op);
        w.now = due;
        assert!(
            begin_read(&mut w),
            "cycle {cycle}: recurring read should begin"
        );
        // Simulate daemon process loss while the read effect is in flight.
        w.crash();
        w.open();
        w.drive();
        assert_eq!(
            w.state(op),
            "waiting",
            "cycle {cycle}: recurring read should recover and keep running"
        );
    }
    assert!(
        w.operation(op).restarts.get() >= 7,
        "cumulative lifetime restarts should be recorded monotonically"
    );

    // Now crash 5 consecutive times during the SAME read without letting any read finish:
    // the poison-pill protection still faults the Operation at restart_limit=5.
    let due = next_read(&mut w, op);
    w.now = due;
    for crash_no in 1..=7 {
        let started = begin_read(&mut w);
        if w.state(op) == "faulted" {
            break;
        }
        assert!(
            started,
            "crash {crash_no}: read should start before simulated process loss"
        );
        w.crash();
        w.open();
    }
    assert_eq!(w.state(op), "faulted");
    assert_eq!(
        w.operation(op)
            .result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .map(|e| e.code),
        Some(sw_kernel::Code::RestartLimit)
    );
}

#[test]
fn notifications_view_order_argument_through_kernel_view() {
    let mut w = World::with_config(notified);
    w.fakes.pipelines.set(vec![pipeline(101, "running")]);
    let _op = operation_of(
        &w.submit(person(
            PIPELINES,
            "pipelines-order",
            json!({"account": "gitlab/gitlab.test"}),
        ))
        .expect("submit"),
    );
    w.drive();

    // Add a second pipeline on the next read, then finish the first one on a third read.
    w.fakes
        .pipelines
        .set(vec![pipeline(101, "running"), pipeline(102, "running")]);
    advance(&mut w, 70);

    let read = |w: &mut World, order: Option<&str>| {
        let now = w.now;
        let mut arguments = std::collections::BTreeMap::new();
        if let Some(order) = order {
            arguments.insert("order".into(), order.into());
        }
        w.kernel().view(
            ViewRequest {
                view: "notifications".into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments,
                context: Default::default(),
            },
            now,
        )
    };

    let subjects = |page: &sw_kernel::ViewPage| -> Vec<String> {
        page.rows
            .iter()
            .map(|r| r["subject"].as_str().unwrap_or_default().to_owned())
            .collect()
    };

    let default_page = read(&mut w, None).expect("default notifications");
    let oldest_page = read(&mut w, Some("oldest")).expect("oldest notifications");
    let newest_page = read(&mut w, Some("newest")).expect("newest notifications");

    assert_eq!(
        subjects(&default_page),
        vec![
            "gitlab:development/frontend/frontend:pipeline:101",
            "gitlab:development/frontend/frontend:pipeline:102",
        ]
    );
    assert_eq!(subjects(&oldest_page), subjects(&default_page));
    assert_eq!(default_page.arguments, None);
    assert_eq!(oldest_page.arguments, Some(json!({"order": "oldest"})));
    assert_eq!(
        subjects(&newest_page),
        vec![
            "gitlab:development/frontend/frontend:pipeline:102",
            "gitlab:development/frontend/frontend:pipeline:101",
        ]
    );
    assert_eq!(newest_page.arguments, Some(json!({"order": "newest"})));

    // Pipeline 101 finishes after 102 was seen: newest now puts 101's alert first.
    w.fakes
        .pipelines
        .set(vec![pipeline(101, "success"), pipeline(102, "running")]);
    advance(&mut w, 70);
    let newest_after_finish = read(&mut w, Some("newest")).expect("newest after finish");
    assert_eq!(
        subjects(&newest_after_finish),
        vec![
            "gitlab:development/frontend/frontend:pipeline:101",
            "gitlab:development/frontend/frontend:pipeline:102",
        ]
    );
    assert_eq!(newest_after_finish.rows[0]["alert"], true);

    // Invalid order is cleanly refused.
    let refused = read(&mut w, Some("descending")).expect_err("invalid order refused");
    assert_eq!(refused.code, sw_kernel::Code::Failed);
    assert_eq!(refused.reason, sw_kernel::reason::SW_ARGUMENTS_INVALID);
}
