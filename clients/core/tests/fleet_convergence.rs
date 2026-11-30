//! Stage 7 client-core tests: N-1/N+1 `PeerClaim` v2 & `updates` View decoding,
//! `FleetConvergenceTree::build`, snooze filtering & expiry, decision intent builders,
//! and `RiskTierAutonomy` config.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sw_client_core::core::{ViewPage, parse_rfc3339};
use sw_client_core::{
    FleetConvergenceTree, PeerClaimV2, PeerNodeRole, PeerRow, RiskTierAutonomy,
    RiskTierAutonomyConfig, UpdateChannel, UpdateState, UpdatesConvergenceSnapshot,
    approve_intent_body, deny_intent_body, snooze_intent_body,
};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_repo_json(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

fn page_of(name: &str, cursor: Option<&str>, body: Value) -> ViewPage {
    ViewPage {
        name: name.to_owned(),
        body: body.to_string(),
        cursor: cursor.map(str::to_owned),
        fold: Some(
            "sha256:0000000000000000000000000000000000000000000000000000000000000001".into(),
        ),
        continuation: None,
        cached: false,
        age_ms: 0,
    }
}

#[test]
fn peer_claim_v2_and_peer_rows_decode_across_n_minus_1_n_and_n_plus_1() {
    // N: contract/samples/peer-claim-v2.json
    let claim_json = read_repo_json("contract/samples/peer-claim-v2.json");
    let claim: PeerClaimV2 = serde_json::from_str(&claim_json).expect("decode peer-claim-v2");
    assert_eq!(claim.daemon, "dmn_00000000000000000000000001");
    assert_eq!(claim.node_role, Some(PeerNodeRole::Server));
    let rel = claim.release.as_ref().expect("release");
    assert_eq!(rel.version, "v0.44.0-canary.42.abcdef1");
    assert_eq!(rel.channel, Some(UpdateChannel::Canary));
    assert_eq!(claim.protocols.as_ref().and_then(|p| p.guest), Some(2));
    assert_eq!(claim.contexts, vec!["default", "cloud"]);
    assert_eq!(claim.bundles.len(), 1);
    assert_eq!(claim.bundles[0].name, "forge-provider-hetzner");
    assert_eq!(
        claim.update_status.as_ref().map(|u| &u.state),
        Some(&UpdateState::UpToDate)
    );

    // N-1: v8-view-peers.json (lacks node_role, release, protocols, contexts, bundles, update_status)
    let v7_raw: Value =
        serde_json::from_str(&read_repo_json("contract/compat/v8-view-peers.json")).unwrap();
    let v7_row: PeerRow = serde_json::from_value(v7_raw["rows"][0].clone()).expect("decode v8 row");
    assert_eq!(v7_row.daemon, "dmn_00000000000000000000000001");
    assert!(v7_row.is_self);
    assert_eq!(v7_row.node_role, None);
    assert_eq!(v7_row.release, None);
    assert!(v7_row.contexts.is_empty());
    assert!(v7_row.bundles.is_empty());
    assert_eq!(v7_row.update_status, None);

    // N: v9-view-peers-v2.json
    let v8_raw: Value =
        serde_json::from_str(&read_repo_json("contract/compat/v9-view-peers-v2.json")).unwrap();
    let v8_row: PeerRow = serde_json::from_value(v8_raw["rows"][0].clone()).expect("decode v9 row");
    assert_eq!(v8_row.node_role, Some(PeerNodeRole::Server));
    assert_eq!(v8_row.bundles[0].version, "1.2.0");

    // N+1: v10-view-peers-extra.json + unknown enum variants + null optional collections
    let v9_raw: Value =
        serde_json::from_str(&read_repo_json("contract/compat/v10-view-peers-extra.json")).unwrap();
    let v9_row: PeerRow =
        serde_json::from_value(v9_raw["rows"][0].clone()).expect("decode v10 row");
    assert_eq!(v9_row.node_role, Some(PeerNodeRole::Server));
    assert_eq!(
        v9_row.update_status.as_ref().map(|u| &u.state),
        Some(&UpdateState::Unknown("converged".into()))
    );
    assert_eq!(
        v9_row.update_status.as_ref().map(|u| u.quarantined.clone()),
        Some(vec!["v0.44.1".to_owned()])
    );

    let future_claim: PeerClaimV2 = serde_json::from_value(json!({
        "daemon": "dmn_00000000000000000000000002",
        "epoch": 3,
        "build": "v0.99.0",
        "node_role": "edge_relay",
        "contexts": null,
        "bundles": [{"name": "ok", "version": "1.0.0"}, "not-an-object"],
        "release": {"version": "v0.99.0", "channel": "nightly_v9", "extra_sig": "abc"},
        "update_status": {"state": "draining_wave_9", "quarantined": null},
        "future_field": {"nested": true}
    }))
    .expect("decode future PeerClaimV2");
    assert_eq!(
        future_claim.node_role,
        Some(PeerNodeRole::Unknown("edge_relay".into()))
    );
    assert_eq!(
        future_claim
            .release
            .as_ref()
            .and_then(|r| r.channel.clone()),
        Some(UpdateChannel::Unknown("nightly_v9".into()))
    );
    assert_eq!(future_claim.bundles.len(), 1);
    assert!(future_claim.contexts.is_empty());
    assert_eq!(
        future_claim.update_status.as_ref().map(|u| &u.state),
        Some(&UpdateState::Unknown("draining_wave_9".into()))
    );
}

#[test]
fn updates_quarantine_and_snooze_rows_decode_leniently() {
    let page = page_of(
        "updates",
        Some("dmn_1:1:20"),
        json!({
            "view": "updates",
            "rows": [
                {
                    "key": "quarantine:v0.44.1",
                    "current": {
                        "key": "quarantine:v0.44.1",
                        "kind": "quarantine",
                        "version": "v0.44.1",
                        "manifest_digest": "sha256:aaaa",
                        "quarantined": true,
                        "reason": "gateway failure",
                        "updated_at": "2026-11-27T01:00:00Z",
                        "future_field": 123
                    }
                },
                {
                    "key": "snooze:op_01",
                    "kind": "snooze",
                    "operation": "op_01",
                    "until": "2026-11-27T02:00:00Z",
                    "snoozed_at": "2026-11-27T01:00:00Z",
                    "snoozed_by": "dmn_1",
                    "reason": "review after lunch"
                },
                {
                    "key": "future:row",
                    "kind": "wave_telemetry_v9",
                    "payload": [1, 2]
                }
            ]
        }),
    );

    let snap = UpdatesConvergenceSnapshot::from_view_page(&page).expect("decode updates");
    assert_eq!(snap.quarantines.len(), 1);
    assert_eq!(snap.quarantines[0].version, "v0.44.1");
    assert!(snap.quarantines[0].quarantined);
    assert_eq!(snap.snoozes.len(), 1);
    assert_eq!(snap.snoozes[0].operation, "op_01");
    assert_eq!(snap.ignored_rows, 1);

    let before_expiry = parse_rfc3339("2026-11-27T01:30:00Z").unwrap();
    let at_expiry = parse_rfc3339("2026-11-27T02:00:00Z").unwrap();
    assert!(snap.snoozes[0].is_active(before_expiry));
    assert!(!snap.snoozes[0].is_active(at_expiry));
}

#[test]
fn convergence_tree_combines_views_and_filters_active_snoozes_until_expiry() {
    let cursor = "dmn_srv:1:42";
    let peers = page_of(
        "peers",
        Some(cursor),
        json!({
            "view": "peers",
            "rows": [
                {
                    "daemon": "dmn_srv",
                    "epoch": 2,
                    "node": "n_srv",
                    "display_name": "Control Server",
                    "self": true,
                    "node_role": "server",
                    "release": {"version": "v0.44.0", "channel": "stable"},
                    "contexts": ["default", "cloud"],
                    "bundles": [{"name": "hetzner", "version": "1.2.0", "trust": "trusted"}],
                    "update_status": {"state": "up_to_date"}
                },
                {
                    "daemon": "dmn_ws",
                    "epoch": 1,
                    "node": "n_ws",
                    "display_name": "Workstation",
                    "node_role": "workstation",
                    "release": {"version": "v0.43.0", "channel": "beta"}
                }
            ]
        }),
    );
    let updates = page_of(
        "updates",
        Some(cursor),
        json!({
            "view": "updates",
            "rows": [
                {
                    "key": "host",
                    "kind": "release",
                    "channel": "stable",
                    "current_version": "v0.44.0",
                    "available_version": "v0.45.0",
                    "update_available": true,
                    "state": "available",
                    "checked_at": "2026-11-27T01:00:00Z"
                },
                {
                    "key": "client:mac-1",
                    "kind": "client",
                    "client_id": "mac-1",
                    "client_kind": "mac-app",
                    "version": "v0.44.0",
                    "platform": "darwin-arm64",
                    "update_driver": "sparkle",
                    "compatible": true,
                    "reload_requested": false,
                    "last_seen": "2026-11-27T01:00:00Z"
                },
                {
                    "key": "quarantine:v0.44.1",
                    "kind": "quarantine",
                    "version": "v0.44.1",
                    "quarantined": true,
                    "reason": "broken gateway",
                    "updated_at": "2026-11-27T01:00:00Z"
                },
                {
                    "key": "quarantine:v0.44.0",
                    "kind": "quarantine",
                    "version": "v0.44.0",
                    "quarantined": false,
                    "reason": "lifted",
                    "updated_at": "2026-11-27T01:01:00Z"
                },
                {
                    "key": "snooze:op_snoozed",
                    "kind": "snooze",
                    "operation": "op_snoozed",
                    "until": "2026-11-27T02:00:00Z",
                    "snoozed_at": "2026-11-27T01:00:00Z",
                    "reason": "wait for canary"
                }
            ]
        }),
    );
    let machines = page_of(
        "machines",
        Some(cursor),
        json!({
            "view": "machines",
            "rows": [
                {
                    "key": "res_fc_1",
                    "owner": "dmn_srv",
                    "current": {
                        "host": "srv-1",
                        "machine": "firecracker/int-1001",
                        "observed": "running",
                        "guestd_version": "0.43.0",
                        "guest_update_available": true,
                        "fleet": {"name": "int-1001", "provider": "firecracker", "state": "running"}
                    }
                }
            ]
        }),
    );
    let decisions = page_of(
        "decisions",
        Some(cursor),
        json!({
            "view": "decisions",
            "rows": [
                {
                    "operation": "op_snoozed",
                    "tree_root": "op_snoozed",
                    "action": "fleet.converge.v1",
                    "summary": "Converge fleet to v0.45.0",
                    "answer_key": "attempt-1",
                    "replies": ["once", "reject"]
                },
                {
                    "operation": "op_pending",
                    "tree_root": "op_pending",
                    "action": "host.upgrade.v1",
                    "summary": "Upgrade workstation",
                    "answer_key": "attempt-1",
                    "replies": ["once", "always", "reject"]
                }
            ]
        }),
    );

    let now_active = parse_rfc3339("2026-11-27T01:30:00Z").unwrap();
    let tree = FleetConvergenceTree::build(
        Some(cursor),
        &peers,
        &updates,
        &machines,
        &decisions,
        now_active,
    )
    .expect("build convergence tree");

    assert_eq!(tree.cursor.as_deref(), Some(cursor));
    assert_eq!(tree.peers.len(), 2);
    assert_eq!(tree.peers[0].sandboxes.len(), 1);
    assert_eq!(
        tree.peers[0].sandboxes[0].guestd_version.as_deref(),
        Some("0.43.0")
    );
    assert_eq!(
        tree.peers[0].sandboxes[0].guest_update_available,
        Some(true)
    );
    assert_eq!(tree.sandboxes.len(), 1);
    assert_eq!(tree.clients.len(), 1);
    assert_eq!(tree.quarantines.len(), 1);
    assert_eq!(tree.quarantines[0].version, "v0.44.1");

    // Active snooze stays visible in `snoozes`, while `op_snoozed` is filtered from `decisions`.
    assert_eq!(tree.snoozes.len(), 1);
    assert_eq!(tree.snoozes[0].operation, "op_snoozed");
    assert_eq!(tree.snoozed_decision_count, 1);
    assert_eq!(tree.decisions.len(), 1);
    assert_eq!(tree.decisions[0].operation, "op_pending");

    // After snooze expires, `snoozes` clears and `op_snoozed` re-appears in `decisions`.
    let after_expiry = parse_rfc3339("2026-11-27T02:05:00Z").unwrap();
    let expired_tree = FleetConvergenceTree::build(
        Some(cursor),
        &peers,
        &updates,
        &machines,
        &decisions,
        after_expiry,
    )
    .expect("build expired tree");
    assert!(expired_tree.snoozes.is_empty());
    assert_eq!(expired_tree.snoozed_decision_count, 0);
    assert_eq!(expired_tree.decisions.len(), 2);
}

#[test]
fn decision_intent_builders_and_risk_tier_autonomy_config() {
    let approve_once = approve_intent_body("op_123", "attempt-1", false);
    assert_eq!(
        approve_once["capability"],
        sw_names::KERNEL_OPERATION_ANSWER_V1
    );
    assert_eq!(approve_once["operation"], "op_123");
    assert_eq!(approve_once["key"], "attempt-1");
    assert_eq!(approve_once["arguments"]["reply"], "once");

    let approve_always = approve_intent_body("op_123", "attempt-2", true);
    assert_eq!(approve_always["arguments"]["reply"], "always");

    let deny = deny_intent_body("op_123", "attempt-1");
    assert_eq!(deny["capability"], sw_names::KERNEL_OPERATION_ANSWER_V1);
    assert_eq!(deny["arguments"]["reply"], "reject");

    let snooze = snooze_intent_body("op_123", Some(3600), Some("wait for green build"));
    assert_eq!(snooze["capability"], sw_names::UPDATES_DECISION_SNOOZE_V1);
    assert_eq!(snooze["arguments"]["operation"], "op_123");
    assert_eq!(snooze["arguments"]["duration_seconds"], 3600);
    assert_eq!(snooze["arguments"]["reason"], "wait for green build");

    assert!(RiskTierAutonomy::Advisory.requires_approval("canary"));
    assert!(RiskTierAutonomy::CanaryAuto.allows_auto_wave("canary"));
    assert!(RiskTierAutonomy::CanaryAuto.requires_approval("gateways"));
    assert!(RiskTierAutonomy::ScopedAuto.allows_auto_wave("sandboxes"));

    let unknown_tier: RiskTierAutonomy = serde_json::from_str(r#""future_tier""#).unwrap();
    assert_eq!(unknown_tier, RiskTierAutonomy::Advisory);

    let cfg: RiskTierAutonomyConfig = serde_json::from_value(json!({
        "tier": "scoped_auto",
        "allowed_contexts": ["cloud"],
        "allowed_channels": ["canary", "beta"],
        "max_batch_size": 4
    }))
    .unwrap();
    assert!(cfg.allows("sandboxes", Some("cloud"), Some(&UpdateChannel::Canary)));
    assert!(!cfg.allows("sandboxes", Some("prod"), Some(&UpdateChannel::Canary)));
    assert!(!cfg.allows("sandboxes", Some("cloud"), Some(&UpdateChannel::Stable)));
}
