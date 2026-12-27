//! The predicate's text and evaluation, and the router's first fold, alert, quiet repeat,
//! ordering, and packet projection.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};

use super::*;
use crate::context::ContextId;
use crate::cursor::Cursor;
use crate::entry::ResultRecorded;
use crate::error::{Code, Refusal};
use crate::fold::{Budget, KeyedLatest, ViewPage};
use crate::principal::CapabilityName;
use crate::reason;
use crate::state::TerminalKind;

impl Router {
    pub(crate) fn result(
        &mut self,
        operation: crate::id::OperationId,
        capability: &CapabilityName,
        result: &ResultRecorded,
        rows: &dyn Fn(&str) -> Vec<Value>,
        at: Timestamp,
    ) {
        self.result_in_context(
            operation,
            &ContextId::default(),
            capability,
            result,
            rows,
            at,
        );
    }

    fn view(
        &self,
        cursor: Cursor,
        budget: Budget,
        offset: usize,
        arguments: &BTreeMap<String, String>,
        now: Timestamp,
    ) -> Result<ViewPage, Refusal> {
        self.view_in_context(
            cursor,
            budget,
            offset,
            arguments,
            &ContextId::default(),
            now,
        )
    }

    fn packet_held(
        &self,
        cursor: Cursor,
        now: Timestamp,
    ) -> Result<(KeyedLatest<String, Value>, Vec<crate::fold::Coverage>), Refusal> {
        self.packet_held_in_context(cursor, &ContextId::default(), now)
    }
}

pub(super) fn fields(value: Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

pub(super) fn finished() -> Predicate {
    Predicate(vec![
        Clause::Exists(Side::Previous),
        Clause::is_in(Side::Previous, "status", &["created", "pending", "running"]),
        Clause::is_in(Side::Current, "status", &["success", "failed"]),
    ])
}

#[test]
fn a_predicate_prints_the_fixtures_alert_when_and_a_first_fold_never_alerts() {
    assert_eq!(
        finished().to_string(),
        "previous != nil and previous.status in [created, pending, running] and current.status in [success, failed]"
    );
    let running = fields(json!({"status": "running"}));
    let success = fields(json!({"status": "success"}));
    assert!(finished().alerts(Some(&running), &success));
    assert!(
        !finished().alerts(None, &success),
        "a first fold never alerts"
    );
    assert!(!finished().alerts(Some(&success), &success));
    let quick = Predicate(vec![
        Clause::not(Side::Current, "ended_by", "cancel"),
        Clause::Any(vec![
            Clause::not(Side::Current, "state", "succeeded"),
            Clause::AtLeast {
                side: Side::Current,
                field: "duration_seconds".into(),
                number: 30.0,
            },
        ]),
    ]);
    assert_eq!(
        quick.to_string(),
        "current.ended_by != cancel and (current.state != succeeded or current.duration_seconds >= 30)"
    );
    let previous = fields(json!({"state": "running"}));
    let slow = fields(json!({"state": "succeeded", "duration_seconds": 45, "ended_by": "run"}));
    let fast = fields(json!({"state": "succeeded", "duration_seconds": 3, "ended_by": "run"}));
    let cancelled = fields(json!({"state": "cancelled", "ended_by": "cancel"}));
    assert!(quick.alerts(Some(&previous), &slow));
    assert!(!quick.alerts(Some(&previous), &fast));
    assert!(!quick.alerts(Some(&previous), &cancelled));
}

#[test]
fn the_router_alerts_once_per_subject_and_keeps_its_alert_time() {
    let mut router = Router::new(vec![NotificationRule {
        id: "pipeline-finished".into(),
        source: RuleSource::Capability(CapabilityName::new("gitlab.pipelines.observe.v1").unwrap()),
        key: "gitlab:{project}:pipeline:{pipeline}".into(),
        rows: "/pipelines".into(),
        alert_when: finished(),
        keep: vec!["ref".into()],
        show: Vec::new(),
        refetch: None,
        message: Some(Arc::new(|f| {
            format!("{} ended {}.", f["pipeline"], text(&f["status"]))
        })),
        retain: None,
    }])
    .unwrap();
    let op: crate::id::OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
    let capability = CapabilityName::new("gitlab.pipelines.observe.v1").unwrap();
    let at = |s: i64| {
        "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_secs(s)
    };
    let read = |status: &str| ResultRecorded {
        state: TerminalKind::Succeeded,
        summary: String::new(),
        artifacts: vec![],
        error: None,
        last_entry: None,
        sealed: None,
        output_artifact: None,
        diagnostic_artifact: None,
        output: fields(
            json!({"pipelines": [{"project": "p", "pipeline": 4, "ref": "INT-1", "status": status, "url": status}]}),
        ),
    };
    let rows = |result: &ResultRecorded| {
        let output = Value::Object(result.output.clone());
        move |pointer: &str| {
            output
                .pointer(pointer)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
        }
    };
    let cursor = Cursor {
        authority: "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap(),
        epoch: crate::cursor::Epoch::FIRST,
        seq: crate::cursor::Seq::new(1),
    };
    for (s, status) in [(0, "running"), (60, "success"), (120, "success")] {
        let result = read(status);
        router.result(op, &capability, &result, &rows(&result), at(s));
    }
    let page = router
        .view(cursor, Budget::default(), 0, &BTreeMap::new(), at(130))
        .unwrap();
    assert_eq!(page.rows.len(), 1);
    let row = &page.rows[0];
    assert_eq!(row["alert"], true);
    assert_eq!(
        row["alerted_at"],
        json!(at(60)),
        "the alert keeps the time it first changed"
    );
    assert_eq!(row["previous"]["status"], "running");
    assert_eq!(row["message"], "4 ended success.");
    assert_eq!(row["refetch"]["view"], "operation");
    assert!(
        row["current"].get("url").is_none(),
        "a field no rule reads is not kept"
    );
    assert_eq!(page.arguments, None);
}

pub(super) fn pipeline_router(retain: Option<SignedDuration>) -> Router {
    Router::new(vec![NotificationRule {
        id: "pipeline-finished".into(),
        source: RuleSource::Capability(CapabilityName::new("gitlab.pipelines.observe.v1").unwrap()),
        key: "gitlab:{project}:pipeline:{pipeline}".into(),
        rows: "/pipelines".into(),
        alert_when: finished(),
        keep: vec!["ref".into()],
        show: Vec::new(),
        refetch: None,
        message: None,
        retain,
    }])
    .unwrap()
}

pub(super) fn test_cursor() -> Cursor {
    Cursor {
        authority: "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap(),
        epoch: crate::cursor::Epoch::FIRST,
        seq: crate::cursor::Seq::new(1),
    }
}

fn fold_pipelines(router: &mut Router, items: &[(u32, &str)], at: Timestamp) {
    let op: crate::id::OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
    let capability = CapabilityName::new("gitlab.pipelines.observe.v1").unwrap();
    let pipelines: Vec<Value> = items
        .iter()
        .map(|(id, status)| json!({"project": "p", "pipeline": id, "ref": "INT-1", "status": status}))
        .collect();
    let result = ResultRecorded {
        state: TerminalKind::Succeeded,
        summary: String::new(),
        artifacts: vec![],
        error: None,
        last_entry: None,
        sealed: None,
        output_artifact: None,
        diagnostic_artifact: None,
        output: fields(json!({"pipelines": pipelines})),
    };
    let output = Value::Object(result.output.clone());
    let rows = move |pointer: &str| {
        output
            .pointer(pointer)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    router.result(op, &capability, &result, &rows, at);
}

fn subjects(page: &ViewPage) -> Vec<String> {
    page.rows
        .iter()
        .map(|row| row["subject"].as_str().unwrap_or_default().to_owned())
        .collect()
}

#[test]
fn notifications_view_supports_oldest_and_newest_order() {
    let mut router = pipeline_router(None);
    let at = |s: i64| {
        "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_secs(s)
    };
    let cursor = test_cursor();

    // Empty view works for omitted, oldest, and newest.
    for args in [
        BTreeMap::new(),
        BTreeMap::from([("order".into(), "oldest".into())]),
        BTreeMap::from([("order".into(), "newest".into())]),
    ] {
        let page = router
            .view(cursor, Budget::default(), 0, &args, at(0))
            .unwrap();
        assert!(page.rows.is_empty());
    }

    // Three subjects seen at distinct times: 1 (t=0), 2 (t=10), 3 (t=20).
    fold_pipelines(&mut router, &[(1, "running")], at(0));
    fold_pipelines(&mut router, &[(1, "running"), (2, "running")], at(10));
    fold_pipelines(
        &mut router,
        &[(1, "running"), (2, "running"), (3, "running")],
        at(20),
    );

    let default_page = router
        .view(cursor, Budget::default(), 0, &BTreeMap::new(), at(25))
        .unwrap();
    let oldest_page = router
        .view(
            cursor,
            Budget::default(),
            0,
            &BTreeMap::from([("order".into(), "oldest".into())]),
            at(25),
        )
        .unwrap();
    let newest_page = router
        .view(
            cursor,
            Budget::default(),
            0,
            &BTreeMap::from([("order".into(), "newest".into())]),
            at(25),
        )
        .unwrap();

    assert_eq!(
        subjects(&default_page),
        vec![
            "gitlab:p:pipeline:1",
            "gitlab:p:pipeline:2",
            "gitlab:p:pipeline:3",
        ]
    );
    assert_eq!(default_page.arguments, None);
    assert_eq!(subjects(&oldest_page), subjects(&default_page));
    assert_eq!(oldest_page.arguments, Some(json!({"order": "oldest"})));
    assert_eq!(
        subjects(&newest_page),
        vec![
            "gitlab:p:pipeline:3",
            "gitlab:p:pipeline:2",
            "gitlab:p:pipeline:1",
        ]
    );
    assert_eq!(newest_page.arguments, Some(json!({"order": "newest"})));

    // Subject 1 changes/alerts at t=40 (after 2 and 3): `newest` orders by latest change time
    // while `oldest` keeps first-seen order for backwards compatibility.
    fold_pipelines(
        &mut router,
        &[(1, "success"), (2, "running"), (3, "running")],
        at(40),
    );
    // An identical re-read at t=50 updates `observed_at` but not `changed_at`, so `newest`
    // stays stable.
    fold_pipelines(
        &mut router,
        &[(1, "success"), (2, "running"), (3, "running")],
        at(50),
    );

    let newest_after_alert = router
        .view(
            cursor,
            Budget::default(),
            0,
            &BTreeMap::from([("order".into(), "newest".into())]),
            at(55),
        )
        .unwrap();
    assert_eq!(
        subjects(&newest_after_alert),
        vec![
            "gitlab:p:pipeline:1",
            "gitlab:p:pipeline:3",
            "gitlab:p:pipeline:2",
        ],
        "newest places the most recently changed/alerted subject first"
    );
    let oldest_after_alert = router
        .view(
            cursor,
            Budget::default(),
            0,
            &BTreeMap::from([("order".into(), "oldest".into())]),
            at(55),
        )
        .unwrap();
    assert_eq!(
        subjects(&oldest_after_alert),
        vec![
            "gitlab:p:pipeline:1",
            "gitlab:p:pipeline:2",
            "gitlab:p:pipeline:3",
        ],
        "oldest preserves existing first-seen order"
    );
}

#[test]
fn notifications_newest_breaks_equal_timestamp_ties_and_paginates_in_order() {
    let mut router = pipeline_router(None);
    let at = |s: i64| {
        "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_secs(s)
    };
    let cursor = test_cursor();

    // All three seen in one read at the same timestamp.
    fold_pipelines(
        &mut router,
        &[(10, "running"), (20, "running"), (30, "running")],
        at(0),
    );
    let newest_args = BTreeMap::from([("order".into(), "newest".into())]);
    let all_newest = router
        .view(cursor, Budget::default(), 0, &newest_args, at(5))
        .unwrap();
    assert_eq!(
        subjects(&all_newest),
        vec![
            "gitlab:p:pipeline:30",
            "gitlab:p:pipeline:20",
            "gitlab:p:pipeline:10",
        ]
    );

    // Budget pagination follows the requested newest-first order across pages.
    let budget = Budget {
        rows: Some(1),
        bytes: None,
    };
    let page0 = router.view(cursor, budget, 0, &newest_args, at(5)).unwrap();
    assert_eq!(subjects(&page0), vec!["gitlab:p:pipeline:30"]);
    let next0 = page0.omissions.continuation.expect("page 1 continuation");
    assert_eq!(next0.offset, 1);

    let page1 = router
        .view(cursor, budget, next0.offset, &newest_args, at(5))
        .unwrap();
    assert_eq!(subjects(&page1), vec!["gitlab:p:pipeline:20"]);
    let next1 = page1.omissions.continuation.expect("page 2 continuation");
    assert_eq!(next1.offset, 2);

    let page2 = router
        .view(cursor, budget, next1.offset, &newest_args, at(5))
        .unwrap();
    assert_eq!(subjects(&page2), vec!["gitlab:p:pipeline:10"]);
    assert_eq!(page2.omissions.continuation, None);
}

#[test]
fn notifications_view_refuses_invalid_order_values() {
    let router = pipeline_router(None);
    let at = "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap();
    let cursor = test_cursor();

    for bad in ["", "asc", "desc", "latest", "NEWEST", "oldest ", " newest"] {
        let args = BTreeMap::from([("order".into(), bad.into())]);
        let refusal = router
            .view(cursor, Budget::default(), 0, &args, at)
            .expect_err(&format!("invalid order {bad:?} must be refused"));
        assert_eq!(refusal.code, Code::Failed);
        assert_eq!(refusal.reason, reason::SW_ARGUMENTS_INVALID);
        assert!(
            refusal.message.contains("oldest") && refusal.message.contains("newest"),
            "refusal message should name valid orders: {}",
            refusal.message
        );
        let hint = refusal.hint.as_deref().expect("refusal carries a hint");
        assert!(
            hint.contains("sw://views/notifications?order=newest"),
            "hint should show valid notifications order usage: {hint}"
        );
    }
}

#[test]
fn packet_held_keeps_all_active_notifications_without_budget_truncation() {
    let mut router = pipeline_router(None);
    let at = |s: i64| {
        "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_secs(s)
    };
    let cursor = test_cursor();
    let initial: Vec<(u32, &str)> = (1..=64).map(|id| (id, "running")).collect();
    let finished_all: Vec<(u32, &str)> = (1..=64).map(|id| (id, "success")).collect();
    fold_pipelines(&mut router, &initial, at(0));
    fold_pipelines(&mut router, &finished_all, at(30));

    let (fold, coverage) = router.packet_held(cursor, at(40)).unwrap();
    let held = held_view(&fold, &coverage, at(40));
    assert_eq!(held.rows.len(), 64);
    assert!(held.rows.iter().all(|r| r.latest.current["alert"] == true));
}
