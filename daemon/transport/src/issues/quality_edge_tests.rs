//! Regression tests for Astra review edge cases in the `issues` View projection.

use std::collections::BTreeMap;

use serde_json::json;
use sw_kernel::{ContextId, Coverage, CoverageStatus, Freshness};

use super::*;

#[test]
fn context_scoped_failing_schedules_are_isolated_and_do_not_collide() {
    let all_rows = vec![
        json!({
            "subject": "daemon",
            "step": "schedule:tickets.poll.v1:modal@ctx-a",
            "instance": "modal",
            "context": "ctx-a",
            "holds": false,
            "last_reason": "SW_EFFECT_FAILED",
            "last_message": "ctx-a secret error",
            "detail": "tickets.poll.v1 failed 3 times consecutively (last reason: SW_EFFECT_FAILED)."
        }),
        json!({
            "subject": "daemon",
            "step": "schedule:tickets.poll.v1:modal@ctx-b",
            "instance": "modal",
            "context": "ctx-b",
            "holds": false,
            "last_reason": "SW_EFFECT_FAILED",
            "last_message": "ctx-b secret error",
            "detail": "tickets.poll.v1 failed 4 times consecutively (last reason: SW_EFFECT_FAILED)."
        }),
    ];

    // Context B view sees only Context B's schedule row (never Context A's).
    let mut ctx_b_rows = all_rows.clone();
    let ctx_b: ContextId = "ctx-b".parse().unwrap();
    crate::views::filter_rows_for_context(&mut ctx_b_rows, &ctx_b);
    let ctx_b_issues = derive_issues(&IssuesInput {
        readiness_rows: ctx_b_rows,
        ..IssuesInput::default()
    });
    assert_eq!(ctx_b_issues.len(), 1);
    assert_eq!(ctx_b_issues[0].context.as_deref(), Some("ctx-b"));
    assert!(ctx_b_issues[0].detail.contains("ctx-b secret error"));
    assert!(!ctx_b_issues[0].detail.contains("ctx-a secret error"));

    // Context A view sees only Context A's schedule row.
    let mut ctx_a_rows = all_rows.clone();
    let ctx_a: ContextId = "ctx-a".parse().unwrap();
    crate::views::filter_rows_for_context(&mut ctx_a_rows, &ctx_a);
    let ctx_a_issues = derive_issues(&IssuesInput {
        readiness_rows: ctx_a_rows,
        ..IssuesInput::default()
    });
    assert_eq!(ctx_a_issues.len(), 1);
    assert_eq!(ctx_a_issues[0].context.as_deref(), Some("ctx-a"));
    assert!(ctx_a_issues[0].detail.contains("ctx-a secret error"));

    // all_contexts sees both without collision.
    let all_issues = derive_issues(&IssuesInput {
        readiness_rows: all_rows,
        ..IssuesInput::default()
    });
    assert_eq!(all_issues.len(), 2, "got {all_issues:?}");
    let contexts: Vec<Option<&str>> = all_issues.iter().map(|i| i.context.as_deref()).collect();
    assert!(contexts.contains(&Some("ctx-a")));
    assert!(contexts.contains(&Some("ctx-b")));
}

#[test]
fn non_availability_readiness_step_and_distinct_steps_are_never_collapsed() {
    let input = IssuesInput {
        local_daemon_id: "dmn_linux".into(),
        providers_rows: vec![json!({
            "owner": "dmn_linux",
            "reachable": true,
            "current": {
                "instance": "local",
                "kind": "docker",
                "health": "unavailable",
                "detail": "stale inventory read"
            }
        })],
        readiness_rows: vec![
            json!({
                "subject": "machine:local",
                "step": "image",
                "holds": false,
                "detail": "missing guest image",
                "fix": {"kind": "copy", "args": ["docker pull ghcr.io/example/guest:latest"]}
            }),
            json!({
                "subject": "machine:local",
                "step": "kvm",
                "holds": false,
                "detail": "/dev/kvm not accessible"
            }),
            json!({
                "subject": "machine:modal",
                "step": "image",
                "holds": false,
                "detail": "missing modal snapshot"
            }),
            json!({
                "subject": "daemon",
                "step": "schedule:inventory.poll.v1:modal",
                "instance": "modal",
                "holds": false,
                "last_reason": "SW_PROVIDER_READ_FAILED",
                "detail": "inventory.poll.v1 failed 3 times consecutively."
            }),
        ],
        ..IssuesInput::default()
    };

    let issues = derive_issues(&input);
    assert!(
        issues.iter().any(|i| i.id == "provider:local:local:health"),
        "provider issue must remain: {issues:?}"
    );
    let img = issues
        .iter()
        .find(|i| i.id == "readiness:machine:local:image")
        .expect("missing docker image readiness issue must be preserved");
    assert_eq!(
        img.hint.as_deref(),
        Some("docker pull ghcr.io/example/guest:latest")
    );
    assert_eq!(img.remediation, None);
    assert!(
        issues.iter().any(|i| i.id == "readiness:machine:local:kvm"),
        "second distinct readiness step must not be suppressed: {issues:?}"
    );
    assert!(
        issues
            .iter()
            .any(|i| i.id == "readiness:daemon:schedule:inventory.poll.v1:modal"),
        "non-availability readiness step must not suppress inventory schedule: {issues:?}"
    );
}

#[test]
fn ambiguous_instanceless_inventory_schedule_is_preserved_when_multiple_local_providers_exist() {
    let input = IssuesInput {
        local_daemon_id: "dmn_linux".into(),
        providers_rows: vec![
            json!({
                "owner": "dmn_linux",
                "reachable": true,
                "current": {"instance": "boat", "kind": "boat", "health": "healthy"}
            }),
            json!({
                "owner": "dmn_linux",
                "reachable": true,
                "current": {
                    "instance": "modal",
                    "kind": "modal",
                    "health": "unavailable",
                    "detail": "Modal bridge returned HTTP 500: boom"
                }
            }),
        ],
        readiness_rows: vec![json!({
            "subject": "daemon",
            "step": "schedule:inventory.poll.v1",
            "holds": false,
            "last_reason": "SW_PROVIDER_READ_FAILED",
            "detail": "inventory.poll.v1 failed 3 times consecutively (last reason: SW_PROVIDER_READ_FAILED)."
        })],
        ..IssuesInput::default()
    };

    let issues = derive_issues(&input);
    assert!(
        issues
            .iter()
            .any(|i| i.id == "readiness:daemon:schedule:inventory.poll.v1"),
        "ambiguous instance-less inventory.poll.v1 must remain visible with 2 local providers: {issues:?}"
    );

    // Explicitly naming the failing provider collapses it cleanly.
    let named_input = IssuesInput {
        local_daemon_id: "dmn_linux".into(),
        providers_rows: input.providers_rows,
        readiness_rows: vec![json!({
            "subject": "daemon",
            "step": "schedule:inventory.poll.v1",
            "holds": false,
            "last_reason": "SW_PROVIDER_READ_FAILED",
            "last_message": "modal request failed",
            "detail": "inventory.poll.v1 failed 3 times consecutively."
        })],
        ..IssuesInput::default()
    };
    let named_issues = derive_issues(&named_input);
    assert!(
        !named_issues
            .iter()
            .any(|i| i.id == "readiness:daemon:schedule:inventory.poll.v1"),
        "instance-less poll naming failing provider should collapse: {named_issues:?}"
    );
}

#[test]
fn modal_401_500_and_404_are_diagnosed_precisely() {
    let derive = |detail: &str| {
        derive_issues(&IssuesInput {
            local_daemon_id: "dmn_linux".into(),
            providers_rows: vec![json!({
                "owner": "dmn_linux",
                "reachable": true,
                "current": {
                    "instance": "modal",
                    "kind": "modal",
                    "health": "unavailable",
                    "detail": detail,
                }
            })],
            ..IssuesInput::default()
        })
    };

    let auth = derive("Modal bridge rejected MODAL_BRIDGE_TOKEN (401)");
    assert_eq!(auth[0].title, "Modal authentication failed");
    assert!(auth[0].detail.contains("MODAL_BRIDGE_TOKEN"));
    assert!(auth[0].detail.contains("401"));

    let server = derive("Modal bridge returned HTTP 500: internal error");
    assert_eq!(server[0].title, "Modal provider unavailable");
    assert!(server[0].detail.contains("HTTP 500"));

    let not_found = derive("Modal bridge returned HTTP 404: upstream target not found");
    assert_eq!(
        not_found[0].title,
        "Modal provider endpoint unreachable (404)"
    );
}

#[test]
fn apple_container_diagnosis_requires_compatible_identity_and_stopped_evidence() {
    let derive = |inst: &str, kind: &str, detail: &str| {
        derive_issues(&IssuesInput {
            local_daemon_id: "dmn_mac".into(),
            providers_rows: vec![json!({
                "owner": "dmn_mac",
                "reachable": true,
                "current": {
                    "instance": inst,
                    "kind": kind,
                    "health": "unknown",
                    "detail": detail,
                }
            })],
            ..IssuesInput::default()
        })
    };

    let unknown = derive("local", "apple", "No inventory read yet");
    assert_ne!(
        unknown[0].remediation.as_deref(),
        Some("start_apple_container")
    );
    assert_ne!(unknown[0].title, "Local macOS containers are off");

    let perm = derive(
        "local",
        "apple",
        "permission denied accessing container socket",
    );
    assert_ne!(
        perm[0].remediation.as_deref(),
        Some("start_apple_container")
    );

    let non_apple = derive("modal", "modal", "apiserver is not running");
    assert_ne!(
        non_apple[0].remediation.as_deref(),
        Some("start_apple_container")
    );
}

#[test]
fn local_coverage_only_apple_stopped_has_no_host_and_apple_remediation() {
    let issues = derive_issues(&IssuesInput {
        local_daemon_id: "dmn_mac".into(),
        machines_coverage: vec![Coverage {
            source: "local".into(),
            status: CoverageStatus::Unavailable,
            freshness: Freshness::Stale,
            complete: false,
            observed_at: None,
            received_at: None,
            detail: Some("apiserver is not running. Run `container system start`.".into()),
        }],
        ..IssuesInput::default()
    });
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].host, None);
    assert_eq!(
        issues[0].remediation.as_deref(),
        Some("start_apple_container")
    );
}

#[test]
fn tailscale_remediation_only_applies_to_auth_failures_not_lan_route_conflicts() {
    let issues = derive_issues(&IssuesInput {
        readiness_rows: vec![json!({
            "subject": "daemon",
            "step": "tailscale",
            "holds": false,
            "detail": "Default LAN route goes through Tailscale (tailscale0) without an active exit node; local traffic may be hijacked.",
            "fix": {"kind": "settings", "title": "Disable Tailscale route acceptance", "args": ["tailscale set --accept-routes=false"]}
        })],
        ..IssuesInput::default()
    });
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].remediation, None);
    assert_eq!(
        issues[0].hint.as_deref(),
        Some("tailscale set --accept-routes=false")
    );

    let auth_issues = derive_issues(&IssuesInput {
        readiness_rows: vec![json!({
            "subject": "daemon",
            "step": "tailscale",
            "holds": false,
            "detail": "Tailscale node key expired at 2026-12-01T00:00:00Z.",
            "fix": {"kind": "settings", "title": "Re-authenticate Tailscale", "args": ["tailscale up --force-reauth"]}
        })],
        ..IssuesInput::default()
    });
    assert_eq!(
        auth_issues[0].remediation.as_deref(),
        Some("reauth_tailscale")
    );
}

#[test]
fn machine_query_filter_matches_both_merged_provider_and_unmerged_readiness_issues() {
    let mut merged = derive_issues(&IssuesInput {
        local_daemon_id: "dmn_linux".into(),
        providers_rows: vec![
            json!({
                "owner": "dmn_linux",
                "reachable": true,
                "current": {"instance": "modal", "kind": "modal", "health": "unavailable", "detail": "HTTP 500"}
            }),
            json!({
                "owner": "dmn_linux",
                "reachable": true,
                "current": {"instance": "boat", "kind": "boat", "health": "unavailable", "detail": "timeout"}
            }),
        ],
        readiness_rows: vec![json!({
            "subject": "machine:modal",
            "step": "image",
            "holds": false,
            "detail": "missing image"
        })],
        ..IssuesInput::default()
    });
    let mut args = BTreeMap::new();
    args.insert("machine".into(), "machine:modal".into());
    apply_query_filters(&mut merged, &args);
    let ids: Vec<&str> = merged.iter().map(|i| i.id.as_str()).collect();
    assert!(ids.contains(&"provider:local:modal:health"), "got {ids:?}");
    assert!(
        ids.contains(&"readiness:machine:modal:image"),
        "got {ids:?}"
    );
    assert!(!ids.contains(&"provider:local:boat:health"), "got {ids:?}");
}

#[test]
fn distinct_availability_readiness_steps_without_provider_row_are_preserved_and_collapse_schedule()
{
    let issues = derive_issues(&IssuesInput {
        local_daemon_id: "dmn_linux".into(),
        readiness_rows: vec![
            json!({
                "subject": "machine:local",
                "step": "api",
                "holds": false,
                "detail": "local API socket unreachable"
            }),
            json!({
                "subject": "machine:local",
                "step": "connectivity",
                "holds": false,
                "detail": "local loopback bridge timed out"
            }),
            json!({
                "subject": "daemon",
                "step": "schedule:inventory.poll.v1:local",
                "instance": "local",
                "holds": false,
                "last_reason": "SW_PROVIDER_READ_FAILED",
                "detail": "inventory.poll.v1 failed 3 times consecutively."
            }),
        ],
        ..IssuesInput::default()
    });
    let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
    assert!(
        ids.contains(&"readiness:machine:local:api"),
        "first availability step must remain: {ids:?}"
    );
    assert!(
        ids.contains(&"readiness:machine:local:connectivity"),
        "second distinct availability step must not be dropped: {ids:?}"
    );
    assert!(
        !ids.contains(&"readiness:daemon:schedule:inventory.poll.v1:local"),
        "inventory schedule for covered instance must still collapse: {ids:?}"
    );
}

#[test]
fn instanceless_inventory_schedule_mentioning_multiple_providers_does_not_collapse() {
    let providers = vec![
        json!({
            "owner": "dmn_linux",
            "reachable": true,
            "current": {
                "instance": "local",
                "kind": "docker",
                "health": "unavailable",
                "detail": "docker daemon unreachable"
            }
        }),
        json!({
            "owner": "dmn_linux",
            "reachable": true,
            "current": {"instance": "modal", "kind": "modal", "health": "healthy"}
        }),
    ];
    let ambiguous = derive_issues(&IssuesInput {
        local_daemon_id: "dmn_linux".into(),
        providers_rows: providers.clone(),
        readiness_rows: vec![json!({
            "subject": "daemon",
            "step": "schedule:inventory.poll.v1",
            "holds": false,
            "last_reason": "SW_PROVIDER_READ_FAILED",
            "last_message": "local and modal both failed",
            "detail": "inventory.poll.v1 failed 3 times consecutively."
        })],
        ..IssuesInput::default()
    });
    assert!(
        ambiguous
            .iter()
            .any(|i| i.id == "readiness:daemon:schedule:inventory.poll.v1"),
        "multi-provider mention must NOT collapse: {ambiguous:?}"
    );

    let unambiguous = derive_issues(&IssuesInput {
        local_daemon_id: "dmn_linux".into(),
        providers_rows: providers,
        readiness_rows: vec![json!({
            "subject": "daemon",
            "step": "schedule:inventory.poll.v1",
            "holds": false,
            "last_reason": "SW_PROVIDER_READ_FAILED",
            "last_message": "local request timed out",
            "detail": "inventory.poll.v1 failed 3 times consecutively."
        })],
        ..IssuesInput::default()
    });
    assert!(
        !unambiguous
            .iter()
            .any(|i| i.id == "readiness:daemon:schedule:inventory.poll.v1"),
        "unambiguous single failing provider mention should collapse: {unambiguous:?}"
    );
}

#[test]
fn endpoint_404_requires_404_status_and_respects_conflicting_http_status() {
    let derive = |detail: &str| {
        derive_issues(&IssuesInput {
            local_daemon_id: "dmn_linux".into(),
            providers_rows: vec![json!({
                "owner": "dmn_linux",
                "reachable": true,
                "current": {
                    "instance": "modal",
                    "kind": "modal",
                    "health": "unavailable",
                    "detail": detail,
                }
            })],
            ..IssuesInput::default()
        })
    };

    let err_500_invalid = derive("HTTP 500: modal-http: invalid function call");
    assert_eq!(err_500_invalid[0].title, "Modal provider unavailable");
    assert!(err_500_invalid[0].detail.contains("HTTP 500"));

    let err_500_upstream = derive("HTTP 500: upstream target not found");
    assert_eq!(err_500_upstream[0].title, "Modal provider unavailable");
    assert!(err_500_upstream[0].detail.contains("HTTP 500"));

    let err_404 = derive("HTTP 404: modal-http: invalid function call");
    assert_eq!(
        err_404[0].title,
        "Modal provider endpoint unreachable (404)"
    );
}

#[test]
fn apple_container_stopped_rejects_generic_unavailable_and_matches_concrete_signals() {
    let derive = |detail: &str| {
        derive_issues(&IssuesInput {
            local_daemon_id: "dmn_mac".into(),
            providers_rows: vec![json!({
                "owner": "dmn_mac",
                "reachable": true,
                "current": {
                    "instance": "local",
                    "kind": "apple",
                    "health": "unavailable",
                    "detail": detail,
                }
            })],
            ..IssuesInput::default()
        })
    };

    let generic =
        derive("Apple container service is unavailable; inspect `container system status`");
    assert_ne!(
        generic[0].remediation.as_deref(),
        Some("start_apple_container")
    );
    assert_ne!(generic[0].title, "Local macOS containers are off");
    assert!(
        generic[0]
            .detail
            .contains("inspect `container system status`"),
        "expected preserved inspect guidance: {:?}",
        generic[0]
    );

    let start_hint =
        derive("Ensure container system service has been started with `container system start`");
    assert_eq!(start_hint[0].title, "Local macOS containers are off");
    assert_eq!(
        start_hint[0].remediation.as_deref(),
        Some("start_apple_container")
    );

    let launchd = derive("apiserver is not running and not registered with launchd");
    assert_eq!(launchd[0].title, "Local macOS containers are off");
    assert_eq!(
        launchd[0].remediation.as_deref(),
        Some("start_apple_container")
    );
}
