use std::collections::BTreeSet;

use serde_json::json;
use sw_kernel::{Coverage, CoverageStatus, Freshness};

use super::*;

fn assert_copy_and_dedup_contract(issues: &[IssueRow]) {
    let mut seen_details = BTreeSet::new();
    for issue in issues {
        for forbidden in ["host: schedule:", "readiness:", ".v1", "SW_", "forged"] {
            assert!(
                !issue.title.contains(forbidden),
                "issue title contains forbidden token {forbidden:?}: {:?}",
                issue
            );
        }
        let norm_detail = issue.detail.trim().to_ascii_lowercase();
        assert!(
            seen_details.insert(norm_detail.clone()),
            "duplicate normalized detail {norm_detail:?} across issues: {issues:?}"
        );
    }
}

#[test]
fn single_fault_mac_apple_container_collapses_to_one_actionable_issue() {
    let input = IssuesInput {
        local_daemon_id: "dmn_mac".into(),
        machines_coverage: vec![Coverage {
            source: "local".into(),
            status: CoverageStatus::Unavailable,
            freshness: Freshness::Stale,
            complete: false,
            observed_at: None,
            received_at: None,
            detail: Some("the local instance's inventory is incomplete: machine listing: exit status 1: Error: apiserver is not running. Run `container system start`.".into()),
        }],
        providers_rows: vec![json!({
            "owner": "dmn_mac",
            "reachable": true,
            "current": {
                "instance": "local",
                "kind": "apple",
                "health": "unavailable",
                "detail": "the local instance's inventory is incomplete: machine listing: exit status 1: Error: apiserver is not running. Run `container system start`."
            }
        })],
        readiness_rows: vec![
            json!({
                "subject": "daemon",
                "step": "schedules",
                "holds": false,
                "detail": "1 recurring schedule(s) failed 3+ times consecutively: inventory.poll.v1 (local)."
            }),
            json!({
                "subject": "daemon",
                "step": "schedule:inventory.poll.v1:local",
                "instance": "local",
                "holds": false,
                "last_reason": "SW_PROVIDER_READ_FAILED",
                "last_message": "apiserver is not running",
                "detail": "inventory.poll.v1 failed 7 times consecutively (last reason: SW_PROVIDER_READ_FAILED)."
            }),
        ],
        ..IssuesInput::default()
    };

    let issues = derive_issues(&input);
    assert_copy_and_dedup_contract(&issues);
    assert_eq!(issues.len(), 1, "expected exact len == 1, got {issues:?}");
    let issue = &issues[0];
    assert_eq!(issue.id, "provider:local:local:health");
    assert_eq!(issue.instance.as_deref(), Some("local"));
    assert_eq!(issue.title, "Local macOS containers are off");
    assert_eq!(issue.remediation.as_deref(), Some("start_apple_container"));
    assert_eq!(issue.hint.as_deref(), Some("container system start"));
    assert!(
        issue
            .technical_detail
            .as_deref()
            .is_some_and(|d| d.contains("apiserver is not running")),
        "expected preserved technical_detail: {issue:?}"
    );
}

#[test]
fn single_fault_linux_modal_404_collapses_to_one_issue() {
    let input = IssuesInput {
        local_daemon_id: "dmn_linux".into(),
        providers_rows: vec![json!({
            "owner": "dmn_linux",
            "reachable": true,
            "current": {
                "instance": "modal",
                "kind": "modal",
                "health": "unavailable",
                "detail": "Modal bridge returned HTTP 404: modal upstream target not found"
            }
        })],
        readiness_rows: vec![
            // Intentionally put schedule row BEFORE machine:modal:api to prove order independence.
            json!({
                "subject": "daemon",
                "step": "schedule:inventory.poll.v1:modal",
                "instance": "modal",
                "holds": false,
                "last_reason": "SW_PROVIDER_READ_FAILED",
                "last_message": "Modal bridge returned HTTP 404",
                "detail": "inventory.poll.v1 failed 5 times consecutively (last reason: SW_PROVIDER_READ_FAILED)."
            }),
            json!({
                "subject": "machine:modal",
                "step": "api",
                "holds": false,
                "detail": "Modal bridge returned HTTP 404"
            }),
            json!({
                "subject": "daemon",
                "step": "schedules",
                "holds": false,
                "detail": "1 recurring schedule(s) failed 3+ times consecutively: inventory.poll.v1 (modal)."
            }),
        ],
        ..IssuesInput::default()
    };

    let issues = derive_issues(&input);
    assert_copy_and_dedup_contract(&issues);
    assert_eq!(issues.len(), 1, "expected exact len == 1, got {issues:?}");
    let issue = &issues[0];
    assert_eq!(issue.id, "provider:local:modal:health");
    assert_eq!(issue.instance.as_deref(), Some("modal"));
    assert_eq!(issue.title, "Modal provider endpoint unreachable (404)");
    assert_eq!(issue.remediation.as_deref(), Some("open_compute"));
    assert!(
        issue
            .technical_detail
            .as_deref()
            .is_some_and(|d| d.contains("HTTP 404")),
        "expected preserved technical_detail: {issue:?}"
    );
}

#[test]
fn cross_host_isolation_scopes_peer_local_apple_provider_to_peer_host() {
    let mut input = IssuesInput {
        local_daemon_id: "dmn_linux".into(),
        machines_coverage: vec![
            Coverage {
                source: "local".into(),
                status: CoverageStatus::Checked,
                freshness: Freshness::Current,
                complete: true,
                observed_at: None,
                received_at: None,
                detail: None,
            },
            Coverage {
                source: "dmn_mac/local".into(),
                status: CoverageStatus::Unavailable,
                freshness: Freshness::Stale,
                complete: false,
                observed_at: None,
                received_at: None,
                detail: Some("apiserver is not running. Run `container system start`.".into()),
            },
        ],
        providers_rows: vec![
            json!({
                "owner": "dmn_linux",
                "reachable": true,
                "current": {
                    "instance": "local",
                    "kind": "firecracker",
                    "health": "healthy"
                }
            }),
            json!({
                "owner": "dmn_mac",
                "reachable": true,
                "current": {
                    "instance": "local",
                    "kind": "apple",
                    "health": "unavailable",
                    "detail": "apiserver is not running. Run `container system start`."
                }
            }),
        ],
        ..IssuesInput::default()
    };
    input
        .peer_names
        .insert("dmn_mac".into(), "michels-macbook-pro".into());

    let issues = derive_issues(&input);
    assert_copy_and_dedup_contract(&issues);
    assert_eq!(issues.len(), 1, "expected exact len == 1, got {issues:?}");
    let issue = &issues[0];
    assert!(
        issue.id.contains("dmn_mac"),
        "expected owner-scoped id containing dmn_mac, got {}",
        issue.id
    );
    assert_eq!(issue.host.as_deref(), Some("michels-macbook-pro"));
    assert!(
        issue.title.contains("michels-macbook-pro"),
        "expected title to name peer host, got {:?}",
        issue.title
    );
    assert_eq!(
        issue.remediation, None,
        "must never offer local Mac start remediation on Linux"
    );
}

#[test]
fn independent_schedule_failure_surfaces_with_human_title_and_technical_detail() {
    let input = IssuesInput {
        local_daemon_id: "dmn_linux".into(),
        readiness_rows: vec![
            json!({
                "subject": "daemon",
                "step": "schedules",
                "holds": false,
                "detail": "1 recurring schedule(s) failed 3+ times consecutively: tickets.poll.v1."
            }),
            json!({
                "subject": "daemon",
                "step": "schedule:tickets.poll.v1",
                "holds": false,
                "last_reason": "SW_EFFECT_FAILED",
                "last_message": "ticket API timed out",
                "detail": "tickets.poll.v1 failed 4 times consecutively (last reason: SW_EFFECT_FAILED)."
            }),
        ],
        ..IssuesInput::default()
    };

    let issues = derive_issues(&input);
    assert_copy_and_dedup_contract(&issues);
    assert_eq!(issues.len(), 1, "expected exact len == 1, got {issues:?}");
    let issue = &issues[0];
    assert_eq!(issue.title, "Background ticket sync is failing");
    assert_eq!(issue.detail, "ticket API timed out");
    assert!(
        issue
            .technical_detail
            .as_deref()
            .is_some_and(|d| d.contains("tickets.poll.v1") && d.contains("SW_EFFECT_FAILED")),
        "expected technical_detail with capability & reason: {issue:?}"
    );
}

#[test]
fn machine_readiness_without_provider_row_and_legacy_inventory_schedule_collapse() {
    let input = IssuesInput {
        local_daemon_id: "dmn_linux".into(),
        readiness_rows: vec![
            json!({
                "subject": "machine:modal",
                "step": "api",
                "holds": false,
                "detail": "connection refused"
            }),
            json!({
                "subject": "daemon",
                "step": "schedule:inventory.poll.v1",
                "holds": false,
                "last_reason": "SW_PROVIDER_READ_FAILED",
                "detail": "inventory.poll.v1 failed 3 times consecutively (last reason: SW_PROVIDER_READ_FAILED)."
            }),
            json!({
                "subject": "daemon",
                "step": "schedules",
                "holds": false,
                "detail": "forged runs with --no-schedules: no heartbeat, compaction or observation runs."
            }),
            json!({
                "subject": "daemon",
                "step": "tailscale",
                "holds": false,
                "detail": "Tailscale needs login"
            }),
        ],
        ..IssuesInput::default()
    };

    let issues = derive_issues(&input);
    assert_copy_and_dedup_contract(&issues);
    assert_eq!(issues.len(), 3, "got {issues:?}");

    let modal = issues
        .iter()
        .find(|i| i.id == "readiness:machine:modal:api")
        .expect("modal readiness issue");
    assert_eq!(modal.title, "Modal provider health check failed");
    assert_eq!(modal.instance.as_deref(), Some("modal"));
    assert_eq!(modal.remediation.as_deref(), Some("open_compute"));

    let tailscale = issues
        .iter()
        .find(|i| i.id == "readiness:daemon:tailscale")
        .expect("tailscale issue");
    assert_eq!(tailscale.remediation.as_deref(), Some("reauth_tailscale"));

    // --no-schedules must remain visible (unlike the failing-schedules rollup).
    assert!(issues.iter().any(|i| i.id == "readiness:daemon:schedules"));
}
