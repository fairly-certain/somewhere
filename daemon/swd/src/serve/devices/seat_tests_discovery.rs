//! Federated controller discovery, direct-route projection, remote privacy boundary, and
//! zero-trust `seat_access_requests` upgrade tests.

use serde_json::json;
use sw_compute::Clock as _;
use sw_federation::{Peer, PeerSeatBackend as _};
use sw_transport::DeviceSeats as _;
use sw_transport::seat_wire::{SeatAdminOp, SeatCapabilities};

use super::seat_store::{ACCESS_REQUEST_DEFAULT_TTL_S, SeatAccessRequest};
use super::seat_tests::{controller, coordinator, device_grant};
use super::status::Snapshot;
use crate::serve::devices_agent::peer_status_row;

#[tokio::test]
async fn seat_status_and_seats_enforce_discovery_and_remote_privacy_boundary() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, clock) = coordinator(dir.path());
    let coord = coord.with_seat_socket(dir.path().join("missing.sock"));
    coord.attach(sw_transport::SeatAttachment::IrohEndpoint(
        "iroh_local_ep".into(),
    ));

    let (_, spki_me, key_me) = controller(81);
    let (_, spki_other, key_other) = controller(82);
    let (_, spki_pending, key_pending) = controller(83);

    // Grant key_me on two seats with different contexts so deduplication keeps highest lease expiry.
    let mut g_org = device_grant(&key_me, SeatCapabilities::VIEW_AND_INPUT, "org");
    g_org.principal_spki_b64 = Some(spki_me.clone());
    g_org.target_seat = Some("machine:dev".into());
    coord
        .seat_admin_impl(SeatAdminOp::Grant(g_org))
        .await
        .expect("org grant");
    let mut g_personal = device_grant(&key_me, SeatCapabilities::VIEW_AND_INPUT, "personal");
    g_personal.principal_spki_b64 = Some(spki_me.clone());
    g_personal.target_seat = Some("host".into());
    g_personal.label = Some("My iPad".into());
    coord
        .seat_admin_impl(SeatAdminOp::Grant(g_personal))
        .await
        .expect("personal grant");

    // Record a pending access request on local host.
    let now = clock.now().as_second();
    coord
        .seat
        .store
        .upsert_access_request(
            SeatAccessRequest {
                controller_key_id: key_pending,
                controller_spki_b64: spki_pending.clone(),
                label: "Pending Phone".into(),
                requested_by_daemon: "dmn_peer_a".into(),
                requested_by_label: "Peer A".into(),
                requested_at_unix_s: now,
                expires_at_unix_s: now + ACCESS_REQUEST_DEFAULT_TTL_S,
                controller_signed: false,
                verification_code: sw_transport::seat_crypto::controller_short_code(&spki_pending)
                    .unwrap_or_default(),
            },
            now,
        )
        .expect("pending");

    // PeerSeatBackend::seat_status() returns known_controllers (deduped) + direct_route even when agent is unavailable.
    let status_summary = coord.seat_status().await.expect("seat_status");
    assert_eq!(status_summary["agent_running"], json!(false));
    let controllers = status_summary["known_controllers"]
        .as_array()
        .expect("known_controllers");
    assert_eq!(controllers.len(), 1, "deduplicated by controller_key_id");
    assert_eq!(controllers[0]["controller_key_id"], json!(key_me));
    assert_eq!(controllers[0]["label"], json!("My iPad"));
    assert_eq!(
        controllers[0]["lease_expires_at_unix_s"],
        json!(now + super::seat_model::PERSONAL_INACTIVITY_TTL_S)
    );
    assert_eq!(
        status_summary["direct_route"]["iroh_endpoint_id"],
        json!("iroh_local_ep")
    );
    assert_eq!(
        status_summary["direct_route"]["daemon_id"],
        json!(coord.own_daemon_id_str())
    );

    let make_peer = |daemon: &str, name: &str| -> Peer {
        serde_json::from_value(json!({
            "daemon": daemon,
            "epoch": 1,
            "node": format!("tailscale:n_{daemon}"),
            "display_name": name,
            "address": null,
            "roles": ["authority"],
            "this": false,
            "enrolled_at": "2026-01-01T00:00:00Z"
        }))
        .expect("peer")
    };
    let granted_row = peer_status_row(
        "dmn_granted",
        "Granted Linux",
        "left",
        Ok(Ok(json!({
            "os": "linux",
            "readiness": "ready",
            "known_controllers": [
                {
                    "controller_key_id": key_me,
                    "controller_spki_b64": spki_me,
                    "label": "My iPad",
                    "lease_expires_at_unix_s": now + 1000,
                },
                {
                    "controller_key_id": key_other,
                    "controller_spki_b64": spki_other,
                    "label": "Someone Else's Phone",
                    "lease_expires_at_unix_s": now + 1000,
                },
            ],
            "direct_route": {
                "daemon_id": "dmn_granted",
                "swd_tls_spki_sha256": "aaaa",
                "tailnet_addrs": ["100.64.1.20:7443"],
                "iroh_endpoint_id": "iroh_granted",
                "relay_descriptor": { "urls": [] },
            },
        }))),
    );
    let ungranted_row = peer_status_row(
        "dmn_ungranted",
        "Ungranted Mac",
        "right",
        Ok(Ok(json!({
            "os": "macos",
            "readiness": "ready",
            "known_controllers": [
                {
                    "controller_key_id": key_other,
                    "controller_spki_b64": spki_other,
                    "label": "Someone Else's Phone",
                    "lease_expires_at_unix_s": now + 1000,
                },
            ],
            "direct_route": {
                "daemon_id": "dmn_ungranted",
                "swd_tls_spki_sha256": "bbbb",
                "tailnet_addrs": ["100.64.1.30:7443"],
                "iroh_endpoint_id": "iroh_ungranted",
                "relay_descriptor": { "urls": [] },
            },
        }))),
    );
    let make_snapshot = || Snapshot {
        local: Ok(json!({
            "protocol_version": 2,
            "os": "macos",
            "form_factor": "laptop",
            "roles": ["host"],
            "readiness": "ready",
        })),
        peers: vec![
            (
                make_peer("dmn_granted", "Granted Linux"),
                granted_row.clone(),
            ),
            (
                make_peer("dmn_ungranted", "Ungranted Mac"),
                ungranted_row.clone(),
            ),
        ],
        peers_error: None,
        tailscale: None,
    };

    // 1. Local desktop socket (caller_device_key == None): sees known_controllers, direct_route, and pending_access_requests.
    let local_view = coord.render_seats(make_snapshot(), None).await;
    assert!(local_view["local"]["direct_route"].is_object());
    assert!(local_view["local"].get("caller_granted").is_none());
    assert_eq!(
        local_view["pending_access_requests"]
            .as_array()
            .expect("pending")
            .len(),
        1
    );
    let local_peers = local_view["peers"].as_array().expect("peers");
    assert_eq!(
        local_peers[0]["known_controllers"]
            .as_array()
            .expect("kc")
            .len(),
        2
    );
    assert!(local_peers[0]["direct_route"].is_object());
    assert!(local_peers[1]["direct_route"].is_object());

    // 2. Enrolled remote mobile client (caller_device_key == Some(key_me)):
    //    - NO known_controllers anywhere (zero leak of key_other or its label)
    //    - NO pending_access_requests
    //    - caller_granted set on local (true), peer 0 (true), peer 1 (false)
    //    - direct_route kept ONLY on local and granted peer 0; removed from ungranted peer 1
    let remote_view = coord
        .render_seats(make_snapshot(), Some(key_me.clone()))
        .await;
    assert!(remote_view.get("pending_access_requests").is_none());
    assert_eq!(remote_view["local"]["caller_granted"], json!(true));
    assert!(remote_view["local"]["direct_route"].is_object());
    let remote_peers = remote_view["peers"].as_array().expect("peers");
    assert_eq!(remote_peers[0]["caller_granted"], json!(true));
    assert!(remote_peers[0].get("known_controllers").is_none());
    assert_eq!(
        remote_peers[0]["direct_route"]["daemon_id"],
        json!("dmn_granted")
    );
    assert_eq!(remote_peers[1]["caller_granted"], json!(false));
    assert!(remote_peers[1].get("known_controllers").is_none());
    assert!(remote_peers[1].get("direct_route").is_none());
    let remote_text = remote_view.to_string();
    assert!(!remote_text.contains(&key_other), "sibling key leaked");
    assert!(
        !remote_text.contains("Someone Else's Phone"),
        "sibling label leaked"
    );
    assert!(
        !remote_text.contains("iroh_ungranted"),
        "ungranted direct_route leaked"
    );
    assert!(
        !remote_text.contains("Pending Phone"),
        "pending_access_requests leaked"
    );

    // 3. Remote client without a local grant gets local.caller_granted == false.
    let ungranted_local = coord.render_seats(make_snapshot(), Some(key_other)).await;
    assert_eq!(ungranted_local["local"]["caller_granted"], json!(false));
    assert!(ungranted_local["local"]["direct_route"].is_object());
    assert_eq!(ungranted_local["peers"][0]["caller_granted"], json!(true));
    assert_eq!(ungranted_local["peers"][1]["caller_granted"], json!(true));
    assert!(ungranted_local["peers"][1]["direct_route"].is_object());
}

#[test]
fn existing_seat_grants_db_upgrades_with_access_requests_table_without_losing_grants() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("swd.seat-grants.db");
    let (mut raw_store, _) =
        sw_store::Store::open(&db_path, &super::seat_store::CATALOGUE).expect("open raw");
    raw_store
        .full(|tx| {
            tx.execute(
                "INSERT INTO seat_grants (grant_id, principal_kind, principal_id, principal_spki_b64, label, target_seat, capabilities, presence, context_kind, created_at_unix_s, last_authenticated_unix_s, inactivity_ttl_s, hard_expires_at_unix_s, revoked_at_unix_s)
                 VALUES ('sgr_existing', 'daemon', 'dmn_old', NULL, 'Old Peer', 'host', '{\"view\":true,\"input\":true,\"clipboard_read\":false,\"clipboard_write\":false,\"diagnostics_stress\":false}', 'standing_unattended', 'personal', 100, 100, 7776000, NULL, NULL)",
                [],
            )
            .map_err(sw_store::StoreError::Statement)?;
            Ok(())
        })
        .expect("insert existing grant");
    drop(raw_store);

    let (coord, clock) = coordinator(dir.path());
    let grants = coord.seat.store.list().expect("list");
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].grant_id, "sgr_existing");
    let now = clock.now().as_second();
    assert!(
        coord
            .seat
            .store
            .list_access_requests(now)
            .expect("empty requests")
            .is_empty()
    );
    assert!(
        coord
            .seat
            .store
            .list_pending_enrolments()
            .expect("empty pending enrolments")
            .is_empty()
    );
}

#[tokio::test]
async fn finding5_ephemeral_expiry_cached_expiry_and_peer_cache_invalidation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, clock) = coordinator(dir.path());
    let now = clock.now().as_second();
    let (_, spki_eph, key_eph) = controller(91);
    let (_, spki_mix, key_mix) = controller(92);

    // (a) Ephemeral / hard-capped grants advertise the earlier hard expiry (min(sliding, hard)).
    let mut eph = device_grant(&key_eph, SeatCapabilities::VIEW_AND_INPUT, "personal");
    eph.principal_spki_b64 = Some(spki_eph.clone());
    eph.presence = Some("ephemeral".into());
    eph.ttl_s = Some(600);
    coord
        .seat_admin_impl(SeatAdminOp::Grant(eph))
        .await
        .expect("ephemeral grant");

    let known = coord.known_controllers_json();
    let entry_eph = known
        .iter()
        .find(|e| e["controller_key_id"] == json!(key_eph))
        .expect("eph entry");
    assert_eq!(
        entry_eph["lease_expires_at_unix_s"],
        json!(now + 600),
        "ephemeral grant must advertise its hard expiry, not the 90-day sliding lease"
    );

    // Deduplication keeps the highest EFFECTIVE expiry: an org standing grant (30d effective)
    // beats a personal ephemeral grant (300s hard cap despite 90d sliding lease).
    let mut mix_eph = device_grant(&key_mix, SeatCapabilities::VIEW_AND_INPUT, "personal");
    mix_eph.principal_spki_b64 = Some(spki_mix.clone());
    mix_eph.presence = Some("ephemeral".into());
    mix_eph.ttl_s = Some(300);
    mix_eph.target_seat = Some("host".into());
    mix_eph.label = Some("Short Ephemeral".into());
    coord
        .seat_admin_impl(SeatAdminOp::Grant(mix_eph))
        .await
        .expect("mix eph");

    let mut mix_org = device_grant(&key_mix, SeatCapabilities::VIEW_AND_INPUT, "org");
    mix_org.principal_spki_b64 = Some(spki_mix);
    mix_org.target_seat = Some("machine:dev".into());
    mix_org.label = Some("Org Standing".into());
    coord
        .seat_admin_impl(SeatAdminOp::Grant(mix_org))
        .await
        .expect("mix org");

    let known = coord.known_controllers_json();
    let entry_mix = known
        .iter()
        .find(|e| e["controller_key_id"] == json!(key_mix))
        .expect("mix entry");
    assert_eq!(
        entry_mix["lease_expires_at_unix_s"],
        json!(now + super::seat_model::ORG_INACTIVITY_TTL_S)
    );
    assert_eq!(entry_mix["label"], json!("Org Standing"));

    // (b) caller_granted becomes false (and direct_route is removed) once now > lease_expires_at_unix_s
    //     even if the peer row is still in cache.
    let peer: Peer = serde_json::from_value(json!({
        "daemon": "dmn_cached",
        "epoch": 1,
        "node": "tailscale:n_cached",
        "display_name": "Cached Peer",
        "address": null,
        "roles": ["authority"],
        "this": false,
        "enrolled_at": "2026-01-01T00:00:00Z"
    }))
    .expect("peer");
    let cached_row = peer_status_row(
        "dmn_cached",
        "Cached Peer",
        "left",
        Ok(Ok(json!({
            "os": "linux",
            "readiness": "ready",
            "known_controllers": [{
                "controller_key_id": key_eph,
                "controller_spki_b64": spki_eph,
                "label": "Short Lease",
                "lease_expires_at_unix_s": now + 3,
            }],
            "direct_route": {
                "daemon_id": "dmn_cached",
                "swd_tls_spki_sha256": "cccc",
                "tailnet_addrs": ["100.64.1.40:7443"],
                "iroh_endpoint_id": "iroh_cached",
                "relay_descriptor": { "urls": [] },
            },
        }))),
    );
    let make_snap = || Snapshot {
        local: Ok(json!({
            "protocol_version": 2,
            "os": "macos",
            "form_factor": "laptop",
            "roles": ["host"],
            "readiness": "ready",
        })),
        peers: vec![(peer.clone(), cached_row.clone())],
        peers_error: None,
        tailscale: None,
    };

    // At now, lease_expires_at_unix_s (now + 3) >= now -> caller_granted is true.
    let before_exp = coord.render_seats(make_snap(), Some(key_eph.clone())).await;
    assert_eq!(before_exp["peers"][0]["caller_granted"], json!(true));
    assert!(before_exp["peers"][0]["direct_route"].is_object());

    // Advance clock 4 seconds (within the 6-second PEER_STATUS_CACHE_TTL): lease expired!
    clock.advance(jiff::SignedDuration::from_secs(4));
    let after_exp = coord.render_seats(make_snap(), Some(key_eph.clone())).await;
    assert_eq!(after_exp["peers"][0]["caller_granted"], json!(false));
    assert!(
        after_exp["peers"][0].get("direct_route").is_none(),
        "expired cached grant must not expose direct_route"
    );

    // (c) seat_grant, seat_revoke, and seat_lockdown invalidate local peer_cache immediately.
    let seed_cache = || {
        coord.seed_peer_cache_for_test("dmn_cached", cached_row.clone());
    };

    seed_cache();
    assert!(!crate::serve::devices_agent::locked(&coord.peer_cache).is_empty());
    let mut g = device_grant(&key_eph, SeatCapabilities::FULL, "personal");
    g.principal_spki_b64 = Some(spki_eph);
    coord
        .seat_admin_impl(SeatAdminOp::Grant(g))
        .await
        .expect("grant invalidates cache");
    assert!(
        crate::serve::devices_agent::locked(&coord.peer_cache).is_empty(),
        "seat_grant must invalidate peer_cache"
    );

    seed_cache();
    coord
        .seat_admin_impl(SeatAdminOp::Revoke(
            sw_transport::seat_wire::SeatRevokeRequest {
                principal_id: Some(key_eph),
                ..sw_transport::seat_wire::SeatRevokeRequest::default()
            },
        ))
        .await
        .expect("revoke invalidates cache");
    assert!(
        crate::serve::devices_agent::locked(&coord.peer_cache).is_empty(),
        "seat_revoke must invalidate peer_cache"
    );

    seed_cache();
    coord
        .seat_admin_impl(SeatAdminOp::Lockdown {
            locked: true,
            controller_key_id: None,
        })
        .await
        .expect("lockdown invalidates cache");
    assert!(
        crate::serve::devices_agent::locked(&coord.peer_cache).is_empty(),
        "seat_lockdown must invalidate peer_cache"
    );
}

#[tokio::test]
async fn finding5_older_probe_never_overwrites_invalidated_or_newer_refresh_cache() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, _) = coordinator(dir.path());

    // 1. A slow probe started BEFORE invalidate_all_peer_cache must NOT re-populate the cache.
    let pre_invalidation_epoch = coord.current_peer_cache_epoch();
    let pre_invalidation_seq = coord.next_peer_probe_seq();

    coord.invalidate_all_peer_cache();
    assert_ne!(
        coord.current_peer_cache_epoch(),
        pre_invalidation_epoch,
        "invalidate_all_peer_cache must bump peer_cache_epoch"
    );

    let wrote_stale = coord.store_peer_cache_if_fresh(
        "dmn_peer".into(),
        pre_invalidation_epoch,
        pre_invalidation_seq,
        json!({ "daemon": "dmn_peer", "known_controllers": [] }),
    );
    assert!(
        !wrote_stale,
        "probe started before invalidation must be discarded"
    );
    assert!(
        crate::serve::devices_agent::locked(&coord.peer_cache).is_empty(),
        "invalidated cache must remain empty"
    );

    // 2. Within the same epoch, an older probe finishing after a newer refresh=1 probe
    //    must NOT overwrite the newer cached entry.
    let epoch = coord.current_peer_cache_epoch();
    let older_seq = coord.next_peer_probe_seq();
    let newer_seq = coord.next_peer_probe_seq();

    let fresh_val = json!({ "daemon": "dmn_peer", "version": "fresh_refresh" });
    let stale_val = json!({ "daemon": "dmn_peer", "version": "older_concurrent_probe" });

    assert!(coord.store_peer_cache_if_fresh(
        "dmn_peer".into(),
        epoch,
        newer_seq,
        fresh_val.clone(),
    ));
    assert!(
        !coord.store_peer_cache_if_fresh("dmn_peer".into(), epoch, older_seq, stale_val),
        "older concurrent probe must not overwrite newer refresh result"
    );
    {
        let cache = crate::serve::devices_agent::locked(&coord.peer_cache);
        let (_, _, _, stored) = cache.get("dmn_peer").expect("cached entry");
        assert_eq!(stored, &fresh_val);
    }

    // 3. A subsequent invalidate_peer_cache bumps the global epoch and clears all entries
    //    (including other peers like peer_a) so an in-flight refresh of peer_a whose cache write
    //    is rejected cannot leave an older cached row behind.
    assert!(coord.store_peer_cache_if_fresh(
        "dmn_peer_a".into(),
        epoch,
        newer_seq,
        json!({ "daemon": "dmn_peer_a", "version": "stale_a" }),
    ));
    let inflight_seq = coord.next_peer_probe_seq();
    coord.invalidate_peer_cache("dmn_peer_b");
    assert!(!coord.store_peer_cache_if_fresh(
        "dmn_peer_a".into(),
        epoch,
        inflight_seq,
        json!({ "daemon": "dmn_peer_a", "version": "inflight_refresh_a" }),
    ));
    assert!(
        crate::serve::devices_agent::locked(&coord.peer_cache).is_empty(),
        "advancing the global epoch must clear other cached peers so stale rows never persist"
    );
}

#[test]
fn peer_status_row_recomputes_verification_code_and_drops_mismatched_spki() {
    let (_, spki_ok, key_ok) = controller(191);
    let (_, spki_bad, _) = controller(192);
    let expected_code =
        sw_transport::seat_crypto::controller_short_code(&spki_ok).expect("short code");
    let row = peer_status_row(
        "dmn_peer",
        "Peer",
        "left",
        Ok(Ok(json!({
            "os": "linux",
            "readiness": "ready",
            "known_controllers": [
                {
                    "controller_key_id": key_ok,
                    "controller_spki_b64": spki_ok,
                    "label": "Valid",
                    "lease_expires_at_unix_s": 2_000_000_000,
                    "verification_code": "FAKE-CODE-0000",
                },
                {
                    "controller_key_id": key_ok,
                    "controller_spki_b64": spki_bad,
                    "label": "Mismatched SPKI",
                    "lease_expires_at_unix_s": 2_000_000_000,
                    "verification_code": "FAKE-EVIL-9999",
                },
                {
                    "controller_key_id": "p256:bad",
                    "controller_spki_b64": "!!!not-base64!!!",
                    "label": "Corrupt",
                    "lease_expires_at_unix_s": 2_000_000_000,
                }
            ]
        }))),
    );
    let controllers = row["known_controllers"].as_array().expect("array");
    assert_eq!(controllers.len(), 1);
    assert_eq!(controllers[0]["label"], json!("Valid"));
    assert_eq!(controllers[0]["verification_code"], json!(expected_code));
}
