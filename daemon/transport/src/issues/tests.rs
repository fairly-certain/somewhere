use serde_json::json;
use sw_kernel::{Coverage, CoverageStatus, Freshness};

use super::*;

#[test]
fn derives_deduplicates_and_suppresses_issues_deterministically() {
    let mut input = IssuesInput {
        local_daemon_id: "dmn_local".into(),
        machines_coverage: vec![
            Coverage {
                source: "dmn_peer_dead".into(),
                status: CoverageStatus::Unavailable,
                freshness: Freshness::Stale,
                complete: false,
                observed_at: None,
                received_at: None,
                detail: Some("No heartbeat for 180 s; showing last known rows.".into()),
            },
            Coverage {
                source: "firecracker".into(),
                status: CoverageStatus::Checked,
                freshness: Freshness::Current,
                complete: true,
                observed_at: None,
                received_at: None,
                detail: None,
            },
        ],
        machines_rows: vec![
            json!({
                "source": "dmn_peer_dead/apple",
                "owner": "dmn_peer_dead",
                "reachable": false,
                "current": {
                    "host": "mac-studio",
                    "machine": "peer-vm",
                    "provider_instance": "apple",
                    "observed": "running",
                    "guest_update_available": true,
                    "fleet": {"name": "peer-vm", "stuck": true}
                }
            }),
            json!({
                "source": "firecracker",
                "owner": "dmn_local",
                "reachable": true,
                "current": {
                    "host": "workstation",
                    "machine": "stuck-vm",
                    "provider_instance": "firecracker",
                    "observed": "starting",
                    "guest_update_available": true,
                    "fleet": {"name": "stuck-vm", "stuck": true, "stuck_for": "5m"}
                }
            }),
            json!({
                "source": "firecracker",
                "owner": "dmn_local",
                "reachable": true,
                "current": {
                    "host": "workstation",
                    "machine": "orphan-vm",
                    "provider_instance": "firecracker",
                    "observed": "running",
                    "fleet": {"name": "orphan-vm", "unaccounted": true}
                }
            }),
        ],
        hosts_rows: vec![json!({
            "source": "firecracker",
            "current": {
                "name": "workstation",
                "backend": "firecracker",
                "warning": "1 machine stuck in a transitional state"
            }
        })],
        notifications_rows: vec![json!({
            "alert": true,
            "rule": "untracked",
            "subject": "firecracker/orphan-vm",
            "reason": "SW_UNTRACKED_CLOUD_RESOURCES",
            "message": "Untracked VM firecracker/orphan-vm running"
        })],
        readiness_rows: vec![
            json!({
                "subject": "daemon",
                "step": "tailnet",
                "holds": false,
                "detail": "swd runs without --tailnet: it serves no peer route, so it enrolls no peer."
            }),
            json!({
                "subject": "daemon",
                "step": "clock sync",
                "holds": false,
                "detail": "System clock offset is 2.400s (chrony), exceeding the 1.0s tolerance.",
                "fix": {"kind": "settings", "title": "Resync clock", "args": ["sudo timedatectl set-ntp true"]}
            }),
            json!({
                "subject": "daemon",
                "step": "disk headroom",
                "holds": false,
                "detail": "120 MiB free on the store's volume, below its 256 MiB floor.",
                "fix": {"kind": "settings", "args": ["df -h /state"]}
            }),
        ],
        ..IssuesInput::default()
    };
    input
        .peer_names
        .insert("dmn_peer_dead".into(), "mac-studio".into());

    let issues = derive_issues(&input);
    let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();

    assert_eq!(issues[0].severity, SEVERITY_CRITICAL);
    assert_eq!(issues[0].category, CATEGORY_ALERT);
    assert_eq!(issues[1].severity, SEVERITY_CRITICAL);
    assert_eq!(issues[1].id, "readiness:daemon:disk headroom");

    assert!(ids.contains(&"host:dmn_peer_dead:error"));
    assert!(ids.contains(&"machine:workstation@firecracker:firecracker/stuck-vm:stuck"));
    assert!(ids.contains(&"readiness:daemon:clock sync"));

    assert!(!ids.iter().any(|id| id.contains("peer-vm")));
    assert!(!ids.iter().any(|id| id.contains("guest-update")));
    assert!(!ids.iter().any(|id| id.contains("unaccounted")));
    assert!(!ids.iter().any(|id| id.ends_with(":warning")));
    assert!(!ids.iter().any(|id| id.contains("tailnet")));
}

#[test]
fn machine_issues_preserve_owning_context_label() {
    let input = IssuesInput {
        local_daemon_id: "dmn_local".into(),
        machines_rows: vec![json!({
            "source": "firecracker",
            "owner": "dmn_local",
            "reachable": true,
            "current": {
                "host": "workstation",
                "machine": "int-9758",
                "provider_instance": "firecracker",
                "context": "vsware",
                "observed": "running",
                "guest_update_available": true,
                "fleet": {"name": "int-9758"}
            }
        })],
        ..IssuesInput::default()
    };
    let issues = derive_issues(&input);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].context.as_deref(), Some("vsware"));
    assert_eq!(issues[0].machine.as_deref(), Some("firecracker/int-9758"));
}

#[test]
fn healthy_fleet_produces_zero_issues() {
    let input = IssuesInput {
        local_daemon_id: "dmn_local".into(),
        machines_coverage: vec![Coverage {
            source: "firecracker".into(),
            status: CoverageStatus::Checked,
            freshness: Freshness::Current,
            complete: true,
            observed_at: None,
            received_at: None,
            detail: None,
        }],
        machines_rows: vec![json!({
            "source": "firecracker",
            "owner": "dmn_local",
            "reachable": true,
            "current": {
                "host": "workstation",
                "machine": "dev-1",
                "provider_instance": "firecracker",
                "observed": "running",
                "fleet": {"name": "dev-1", "version_status": "current"}
            }
        })],
        readiness_rows: vec![json!({
            "subject": "daemon",
            "step": "clock sync",
            "holds": true,
            "detail": "System clock synchronized via chrony."
        })],
        ..IssuesInput::default()
    };
    assert!(derive_issues(&input).is_empty());
}

#[test]
fn peer_owned_cloud_resource_suppresses_local_unaccounted_and_never_leaks_to_remote_rows() {
    let mut input = IssuesInput {
        local_daemon_id: "dmn_mac".into(),
        machines_rows: vec![
            // Mac observes boat/ml-lab-base locally via shared Boat account (unaccounted on Mac).
            json!({
                "source": "boat",
                "owner": "dmn_mac",
                "reachable": true,
                "current": {
                    "host": "macbook",
                    "machine": "boat/ml-lab-base",
                    "provider_instance": "boat",
                    "external_id": "bx_242xz64c",
                    "resource": {"id": "bx_242xz64c", "generation": 1},
                    "observed": "running",
                    "fleet": {"name": "ml-lab-base", "provider": "boat"}
                }
            }),
            // Linux peer replicates the same cloud sandbox that Linux owns.
            json!({
                "source": "dmn_linux/boat",
                "owner": "dmn_linux",
                "reachable": true,
                "current": {
                    "host": "actuallymaybe-linux",
                    "machine": "boat/ml-lab-base",
                    "provider_instance": "boat",
                    "external_id": "bx_242xz64c",
                    "resource": {"id": "bx_242xz64c", "generation": 1},
                    "observed": "running",
                    "fleet": {"name": "ml-lab-base", "provider": "boat"}
                }
            }),
            // A genuinely unowned local cloud sandbox nobody owns must still warn.
            json!({
                "source": "boat",
                "owner": "dmn_mac",
                "reachable": true,
                "current": {
                    "host": "macbook",
                    "machine": "boat/rogue-box",
                    "provider_instance": "boat",
                    "external_id": "bx_rogue",
                    "resource": {"id": "bx_rogue", "generation": 1},
                    "observed": "running",
                    "fleet": {"name": "rogue-box", "provider": "boat"}
                }
            }),
        ],
        notifications_rows: vec![json!({
            "alert": true,
            "rule": "untracked",
            "subject": "boat/ml-lab-base",
            "reason": "SW_UNTRACKED_CLOUD_RESOURCES",
            "message": "Untracked boat/ml-lab-base running"
        })],
        ..IssuesInput::default()
    };
    input.ownership_unaccounted.insert("bx_242xz64c".into());
    input.ownership_unaccounted.insert("bx_rogue".into());
    input.peer_owned.insert("boat/ml-lab-base".into());

    let issues = derive_issues(&input);
    let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
    assert!(
        !ids.iter().any(|id| id.contains("ml-lab-base")),
        "peer-owned boat/ml-lab-base must not trigger unaccounted or untracked alert: {issues:?}"
    );
    assert!(
        ids.iter()
            .any(|id| id.contains("boat/rogue-box:unaccounted")),
        "genuinely unowned boat/rogue-box must still raise unaccounted warning: {issues:?}"
    );
}

#[test]
fn failed_module_rows_emit_remediation_issues_with_context_scoping() {
    let input = IssuesInput {
        modules_rows: vec![
            json!({
                "bundle": "vsware",
                "state": "failed",
                "context": "vsware",
                "reason": "SW_EXTENSION_DIGEST",
                "detail": "executable digest mismatch"
            }),
            json!({
                "bundle": "third-party",
                "state": "failed",
                "reason": "SW_EXTENSION_SIGNATURE",
                "detail": "signature verification failed"
            }),
            json!({
                "bundle": "healthy-pack",
                "state": "ready"
            }),
        ],
        ..IssuesInput::default()
    };
    let issues = derive_issues(&input);
    assert_eq!(
        issues.len(),
        2,
        "only failed modules emit issues: {issues:?}"
    );
    let vs = issues
        .iter()
        .find(|i| i.id == "module:vsware:vsware:start-failed")
        .expect("context-scoped vsware issue");
    assert_eq!(vs.category, CATEGORY_MODULE);
    assert_eq!(vs.context.as_deref(), Some("vsware"));
    assert!(
        vs.hint
            .as_deref()
            .is_some_and(|h| h.contains("sw admin bundle update vsware")),
        "unexpected hint: {:?}",
        vs.hint
    );
    let tp = issues
        .iter()
        .find(|i| i.id == "module:third-party:start-failed")
        .expect("default-context signature issue");
    assert!(tp.context.is_none());
    assert!(
        tp.hint
            .as_deref()
            .is_some_and(|h| h.contains("sw admin bundle install")),
        "unexpected hint: {:?}",
        tp.hint
    );
}

#[test]
fn syncing_and_replication_blocked_peers_do_not_emit_tailscale_hint() {
    let mut input = IssuesInput {
        local_daemon_id: "dmn_local".into(),
        machines_coverage: vec![
            Coverage {
                source: "dmn_peer_syncing".into(),
                status: CoverageStatus::Unavailable,
                freshness: Freshness::Stale,
                complete: false,
                observed_at: None,
                received_at: None,
                detail: Some("Syncing catalogue (100/5000); showing last known rows.".into()),
            },
            Coverage {
                source: "dmn_peer_blocked".into(),
                status: CoverageStatus::Unavailable,
                freshness: Freshness::Stale,
                complete: false,
                observed_at: None,
                received_at: None,
                detail: Some(
                    "Replication blocked (SW_REPLICA_GENERATION): entry 1 at 125; showing last known rows."
                        .into(),
                ),
            },
        ],
        ..IssuesInput::default()
    };
    input
        .peer_names
        .insert("dmn_peer_syncing".into(), "linux-a".into());
    input
        .peer_names
        .insert("dmn_peer_blocked".into(), "linux-b".into());

    let issues = derive_issues(&input);
    let syncing = issues
        .iter()
        .find(|i| i.id == "host:dmn_peer_syncing:error")
        .expect("syncing issue");
    assert_eq!(syncing.title, "linux-a: syncing catalogue");
    assert!(
        !syncing
            .hint
            .as_deref()
            .unwrap_or_default()
            .contains("Tailscale"),
        "syncing peer must not emit Tailscale hint: {:?}",
        syncing.hint
    );

    let blocked = issues
        .iter()
        .find(|i| i.id == "host:dmn_peer_blocked:error")
        .expect("blocked issue");
    assert_eq!(blocked.title, "linux-b: replication blocked");
    assert!(
        !blocked
            .hint
            .as_deref()
            .unwrap_or_default()
            .contains("Tailscale"),
        "replication-blocked peer must not emit Tailscale hint: {:?}",
        blocked.hint
    );
}

#[test]
fn bridge_outdated_humanizes_cleanly_for_modal_and_readiness() {
    let input = IssuesInput {
        local_daemon_id: "dmn_local".into(),
        providers_rows: vec![json!({
            "owner": "dmn_local",
            "reachable": true,
            "current": {
                "instance": "modal",
                "kind": "modal",
                "health": "unavailable",
                "detail": "SW_BRIDGE_OUTDATED: Modal bridge API v1 is too old; run modal deploy providers/modal/bridge/app.py from somewhere-providers"
            }
        })],
        readiness_rows: vec![json!({
            "subject": "machine:cloud-x",
            "step": "api",
            "holds": false,
            "detail": "SW_BRIDGE_OUTDATED: cloud-x bridge protocol mismatch"
        })],
        ..IssuesInput::default()
    };

    let issues = derive_issues(&input);
    let modal = issues
        .iter()
        .find(|i| i.instance.as_deref() == Some("modal"))
        .expect("modal bridge outdated issue");
    assert_eq!(modal.title, "Modal bridge needs an upgrade");
    assert_eq!(
        modal.hint.as_deref(),
        Some("modal deploy providers/modal/bridge/app.py")
    );
    assert!(
        modal
            .detail
            .contains("modal deploy providers/modal/bridge/app.py"),
        "{modal:?}"
    );
    assert!(
        !modal.title.contains("SW_"),
        "title must stay humanized: {modal:?}"
    );
    assert!(
        modal
            .technical_detail
            .as_deref()
            .is_some_and(|d| d.contains("SW_BRIDGE_OUTDATED")),
        "technical_detail must preserve raw code: {modal:?}"
    );

    let cloud = issues
        .iter()
        .find(|i| i.instance.as_deref() == Some("cloud-x"))
        .expect("cloud-x bridge outdated readiness issue");
    assert_eq!(cloud.title, "Cloud-x bridge needs an upgrade");
    assert_eq!(cloud.hint.as_deref(), Some("sw provider list --refresh"));
}
