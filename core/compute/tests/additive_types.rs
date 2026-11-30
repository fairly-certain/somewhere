//! Backward-compatible defaults and round-trip serialization for additive compute types
//! (`Resource::metadata`, `IdleAction`, `ReapAction`, `AllocationRequest::Create` TTL/reap/lease
//! fields, `InventoryQuery::if_none_match`, `InventoryPage::{etag, not_modified}`,
//! `ProviderEconomics::{account_scope, server_ttl_exempt}`, and `PlacementTerms::idle_action`).

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde_json::json;
use sw_compute::{
    AllocationRequest, BillingModel, EconomicsSource, HostPressure, IdleAction, InventoryPage,
    InventoryQuery, MachineState, PlacementTerms, Platform, PressureBand, ProviderEconomics,
    ReapAction, Resource, ResourceGeneration, ResourceId, Spec,
};

#[test]
fn idle_and_reap_actions_default_parse_and_round_trip() {
    assert_eq!(IdleAction::default(), IdleAction::Stop);
    assert_eq!(ReapAction::default(), ReapAction::Stop);
    assert!(IdleAction::Stop.is_default());
    assert!(!IdleAction::Delete.is_default());

    for (val, word) in [(IdleAction::Stop, "stop"), (IdleAction::Delete, "delete")] {
        assert_eq!(val.as_str(), word);
        assert_eq!(val.to_string(), word);
        assert_eq!(IdleAction::parse(word), Some(val));
        let encoded = serde_json::to_value(val).expect("encode idle action");
        assert_eq!(encoded, json!(word));
        let decoded: IdleAction = serde_json::from_value(encoded).expect("decode idle action");
        assert_eq!(decoded, val);
    }
    assert_eq!(IdleAction::parse("hibernate"), None);

    for (val, word) in [(ReapAction::Stop, "stop"), (ReapAction::Delete, "delete")] {
        assert_eq!(val.as_str(), word);
        assert_eq!(val.to_string(), word);
        assert_eq!(ReapAction::parse(word), Some(val));
        let encoded = serde_json::to_value(val).expect("encode reap action");
        assert_eq!(encoded, json!(word));
        let decoded: ReapAction = serde_json::from_value(encoded).expect("decode reap action");
        assert_eq!(decoded, val);
    }
    assert_eq!(ReapAction::parse("destroy"), None);
}

#[test]
fn resource_metadata_omits_empty_and_preserves_populated() {
    let legacy = json!({
        "id": "res_1",
        "name": "m1",
        "generation": 1,
        "state": "running",
        "platform": { "os": "linux", "arch": "amd64" },
        "actions": []
    });
    let mut resource: Resource = serde_json::from_value(legacy).expect("legacy resource");
    assert!(resource.metadata.is_empty());
    let serialized = serde_json::to_value(&resource).expect("serialize empty");
    assert!(serialized.get("metadata").is_none());

    resource.metadata = BTreeMap::from([
        ("forge.owner".to_owned(), "agent-1".to_owned()),
        ("forge.ttl".to_owned(), "3600".to_owned()),
    ]);
    let populated = serde_json::to_value(&resource).expect("serialize populated");
    assert_eq!(populated["metadata"]["forge.owner"], "agent-1");
    let decoded: Resource = serde_json::from_value(populated).expect("round-trip resource");
    assert_eq!(decoded, resource);
}

#[test]
fn allocation_request_create_additive_fields_are_backward_compatible() {
    let legacy = json!({
        "create": {
            "name": "m1",
            "spec": {}
        }
    });
    let decoded: AllocationRequest = serde_json::from_value(legacy).expect("legacy create");
    match &decoded {
        AllocationRequest::Create {
            metadata,
            ttl_seconds,
            reap_action,
            lease_until,
            ..
        } => {
            assert!(metadata.is_empty());
            assert_eq!(*ttl_seconds, None);
            assert_eq!(*reap_action, None);
            assert_eq!(*lease_until, None);
        }
        other => panic!("unexpected variant: {other:?}"),
    }
    let minimal = serde_json::to_value(&decoded).expect("serialize minimal");
    assert!(minimal["create"].get("metadata").is_none());
    assert!(minimal["create"].get("ttl_seconds").is_none());
    assert!(minimal["create"].get("reap_action").is_none());
    assert!(minimal["create"].get("lease_until").is_none());

    let lease: Timestamp = "2026-11-26T20:00:00Z".parse().expect("timestamp");
    let full = AllocationRequest::Create {
        name: Some("dev-1".into()),
        spec: Spec::default(),
        purpose: Some("ticket".into()),
        metadata: BTreeMap::from([("ticket".into(), "INT-9999".into())]),
        ttl_seconds: Some(1800),
        reap_action: Some(ReapAction::Delete),
        lease_until: Some(lease),
    };
    let encoded = serde_json::to_value(&full).expect("encode full");
    assert_eq!(encoded["create"]["metadata"]["ticket"], "INT-9999");
    assert_eq!(encoded["create"]["ttl_seconds"], 1800);
    assert_eq!(encoded["create"]["reap_action"], "delete");
    assert_eq!(encoded["create"]["lease_until"], "2026-11-26T20:00:00Z");
    let back: AllocationRequest = serde_json::from_value(encoded).expect("round-trip full");
    assert_eq!(back, full);
}

#[test]
fn inventory_query_and_page_conditional_etag_fields_are_backward_compatible() {
    let legacy_query: InventoryQuery =
        serde_json::from_value(json!({"names": []})).expect("legacy query");
    assert_eq!(legacy_query.if_none_match, None);
    let encoded_empty = serde_json::to_value(&legacy_query).expect("encode empty query");
    assert!(encoded_empty.get("if_none_match").is_none());

    let query = InventoryQuery {
        names: vec!["m1".into()],
        if_none_match: Some("\"v42\"".into()),
    };
    let encoded = serde_json::to_value(&query).expect("encode query");
    assert_eq!(encoded["if_none_match"], "\"v42\"");
    let back: InventoryQuery = serde_json::from_value(encoded).expect("round-trip query");
    assert_eq!(back, query);

    let legacy_page: InventoryPage =
        serde_json::from_value(json!({"resources": [], "coverage": []})).expect("legacy page");
    assert_eq!(legacy_page.etag, None);
    assert!(!legacy_page.not_modified);
    let encoded_page = serde_json::to_value(&legacy_page).expect("encode legacy page");
    assert!(encoded_page.get("etag").is_none());
    assert!(encoded_page.get("not_modified").is_none());

    let page = InventoryPage {
        resources: vec![Resource {
            id: ResourceId("r1".into()),
            name: "m1".into(),
            external_id: None,
            generation: ResourceGeneration(1),
            state: MachineState::Running,
            platform: Platform::default(),
            memory_mib: None,
            actions: BTreeSet::new(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: BTreeMap::new(),
        }],
        coverage: Vec::new(),
        etag: Some("\"v43\"".into()),
        not_modified: true,
    };
    let encoded_full = serde_json::to_value(&page).expect("encode full page");
    assert_eq!(encoded_full["etag"], "\"v43\"");
    assert_eq!(encoded_full["not_modified"], true);
    let decoded_full: InventoryPage =
        serde_json::from_value(encoded_full).expect("round-trip page");
    assert_eq!(decoded_full, page);
}

#[test]
fn provider_economics_and_placement_terms_additive_fields_are_backward_compatible() {
    let local = ProviderEconomics::local_free(None);
    assert!(local.server_ttl_exempt);
    assert_eq!(local.account_scope, None);

    let legacy_econ: ProviderEconomics = serde_json::from_value(json!({
        "currency": "USD",
        "billing_model": "payg",
        "source": "provider_default"
    }))
    .expect("legacy economics");
    assert_eq!(legacy_econ.account_scope, None);
    assert!(!legacy_econ.server_ttl_exempt);
    let encoded_legacy = serde_json::to_value(&legacy_econ).expect("encode legacy econ");
    assert!(encoded_legacy.get("account_scope").is_none());
    assert!(encoded_legacy.get("server_ttl_exempt").is_none());

    let econ = ProviderEconomics {
        currency: "USD".into(),
        billing_model: BillingModel::IncludedPool,
        source: EconomicsSource::Api,
        as_of: None,
        observed_at: None,
        tiers: Vec::new(),
        allowance: None,
        quotas: None,
        data_locality: None,
        notes: None,
        account_scope: Some("sha256:abc123".into()),
        server_ttl_exempt: true,
    };
    let encoded = serde_json::to_value(&econ).expect("encode econ");
    assert_eq!(encoded["account_scope"], "sha256:abc123");
    assert_eq!(encoded["server_ttl_exempt"], true);
    let back: ProviderEconomics = serde_json::from_value(encoded).expect("round-trip econ");
    assert_eq!(back, econ);

    let default_terms = PlacementTerms::default();
    assert_eq!(default_terms.idle_action, IdleAction::Stop);
    let encoded_default = serde_json::to_value(&default_terms).expect("encode default terms");
    assert!(encoded_default.get("idle_action").is_none());

    let legacy_terms: PlacementTerms =
        serde_json::from_value(json!({"capacity_mib": 8192})).expect("legacy terms");
    assert_eq!(legacy_terms.idle_action, IdleAction::Stop);

    let delete_terms = PlacementTerms {
        capacity_mib: Some(4096),
        cost: None,
        data_locality: None,
        idle_action: IdleAction::Delete,
        tags: vec!["rust".into(), "go".into()],
        catalog_only: true,
    };
    let encoded_delete = serde_json::to_value(&delete_terms).expect("encode delete terms");
    assert_eq!(encoded_delete["idle_action"], "delete");
    assert_eq!(encoded_delete["tags"], json!(["rust", "go"]));
    assert_eq!(encoded_delete["catalog_only"], true);
    let decoded_delete: PlacementTerms =
        serde_json::from_value(encoded_delete).expect("round-trip delete terms");
    assert_eq!(decoded_delete, delete_terms);

    let pressure = HostPressure {
        cpu_load_ratio: 0.88,
        mem_available_mib: 11240,
        mem_total_mib: 65536,
        active_heavy_jobs: 2,
        band: PressureBand::Saturated,
        observed_at: Timestamp::UNIX_EPOCH,
    };
    let encoded_pressure = serde_json::to_value(&pressure).expect("encode host pressure");
    assert_eq!(encoded_pressure["band"], "saturated");
    let decoded_pressure: HostPressure =
        serde_json::from_value(encoded_pressure).expect("round-trip host pressure");
    assert_eq!(decoded_pressure, pressure);
}
