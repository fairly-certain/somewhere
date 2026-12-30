//! Golden N-1 / N / N+1 bundle manifest compatibility tests against `contract/compat/index.json`.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;
use sw_extensions::ExtensionError;
use sw_extensions::manifest::{Manifest, SUPPORTED_HOST_FEATURES};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[derive(Debug, Deserialize)]
struct CompatIndex {
    fixtures: Vec<CompatEntry>,
}

#[derive(Debug, Deserialize)]
struct CompatEntry {
    file: String,
    schema: String,
    #[serde(default)]
    expect_warnings: Option<bool>,
    #[serde(default)]
    expect_error_reason: Option<String>,
}

fn load_all_schemas() -> BTreeMap<String, Value> {
    let mut schemas = BTreeMap::new();
    for rel in [
        "tools/cmd/sw-testconn/schemas.json",
        "providers/compute/docker/bundle/schemas.json",
    ] {
        let path = root().join(rel);
        let text = std::fs::read_to_string(&path).expect("read schemas.json");
        let map: BTreeMap<String, Value> = serde_json::from_str(&text).expect("parse schemas.json");
        schemas.extend(map);
    }
    schemas
}

#[test]
fn golden_bundle_manifest_compat_fixtures() {
    let index_path = root().join("contract/compat/index.json");
    let index: CompatIndex = serde_json::from_str(
        &std::fs::read_to_string(&index_path).expect("read contract/compat/index.json"),
    )
    .expect("parse contract/compat/index.json");
    let schemas = load_all_schemas();

    let manifests: Vec<_> = index
        .fixtures
        .into_iter()
        .filter(|e| e.schema == "BundleManifest")
        .collect();
    assert!(
        manifests.len() >= 4,
        "expected v7, v8, v9-extra, v9-unsupported manifests; got {}",
        manifests.len()
    );

    for entry in manifests {
        let text = std::fs::read_to_string(root().join("contract/compat").join(&entry.file))
            .expect("read manifest fixture");
        let res = Manifest::read(&text, &schemas);

        if let Some(expected_reason) = entry.expect_error_reason.as_deref() {
            let err = res.expect_err(&format!("{} should be refused", entry.file));
            match err {
                ExtensionError::Manifest { reason, .. } => {
                    assert_eq!(reason, expected_reason, "{}", entry.file);
                }
                other => panic!("{}: unexpected error variant {other:?}", entry.file),
            }
            continue;
        }

        let manifest = res.unwrap_or_else(|e| panic!("{} should load: {e}", entry.file));
        if entry.expect_warnings == Some(true) {
            assert!(
                !manifest.warnings.is_empty(),
                "{} should record unknown-field warnings",
                entry.file
            );
            assert!(
                manifest
                    .warnings
                    .iter()
                    .any(|w| w == "future_capability_tier"),
                "{}: missing top-level warning in {:?}",
                entry.file,
                manifest.warnings
            );
            assert!(
                manifest.warnings.iter().any(|w| w.starts_with("limits.")),
                "{}: missing nested limits.* warning in {:?}",
                entry.file,
                manifest.warnings
            );
            assert!(
                manifest.warnings.iter().any(|w| w.starts_with("provider.")),
                "{}: missing nested provider.* warning in {:?}",
                entry.file,
                manifest.warnings
            );
        } else {
            assert!(
                manifest.warnings.is_empty(),
                "{} should have no warnings, got {:?}",
                entry.file,
                manifest.warnings
            );
        }
    }
}

#[test]
fn installed_docker_role_requires_an_explicit_terminal_attachment() {
    let schemas = load_all_schemas();
    for (file, supported) in [
        ("providers/compute/docker/bundle/manifest.json", true),
        ("contract/compat/v9-bundle-manifest.json", false),
    ] {
        let text = std::fs::read_to_string(root().join(file)).expect("read Docker manifest");
        let loaded = Manifest::read(&text, &schemas).expect("load Docker manifest");
        assert_eq!(
            loaded.provider().expect("Docker role").tty_attach,
            supported,
            "{file}"
        );
    }
}

#[test]
fn empty_and_unknown_required_host_features_are_refused() {
    let schemas = load_all_schemas();
    let base: Value = serde_json::from_str(
        &std::fs::read_to_string(root().join("contract/compat/v9-bundle-manifest.json"))
            .expect("read v8 manifest"),
    )
    .expect("parse v8 manifest");

    // Every advertised host feature is accepted.
    let mut all_supported = base.clone();
    all_supported["required_host_features"] = serde_json::json!(SUPPORTED_HOST_FEATURES);
    Manifest::read(&all_supported.to_string(), &schemas)
        .expect("all SUPPORTED_HOST_FEATURES must be accepted");

    // Empty string feature and mixed supported+unsupported features are refused.
    for features in [
        vec![""],
        vec!["provider_role", ""],
        vec!["broker_destinations", "unknown_v10_feature"],
    ] {
        let mut candidate = base.clone();
        candidate["required_host_features"] = serde_json::json!(features);
        let err = Manifest::read(&candidate.to_string(), &schemas)
            .expect_err("empty or unknown required_host_features must fail");
        match err {
            ExtensionError::Manifest { reason, .. } => {
                assert_eq!(reason, "SW_MANIFEST_FEATURE_UNSUPPORTED");
            }
            other => panic!("unexpected error variant {other:?}"),
        }
    }
}

#[test]
fn duplicate_and_nested_unknown_fields_are_sorted_deduped_and_required_fields_still_enforced() {
    let schemas = load_all_schemas();
    let mut manifest: Value = serde_json::from_str(
        &std::fs::read_to_string(root().join("contract/compat/v9-bundle-manifest.json"))
            .expect("read v8 manifest"),
    )
    .expect("parse v8 manifest");

    // Inject unknown optional fields at top-level, limits, destinations, provider, and network_role.
    manifest["z_extra_top"] = serde_json::json!("hello");
    manifest["a_extra_top"] = serde_json::json!(123);
    manifest["limits"]["future_burst"] = serde_json::json!(4);
    manifest["destinations"] = serde_json::json!([
        {
            "name": "api",
            "base": "https://api.example.test",
            "account": "API_TOKEN",
            "credential": "bearer",
            "future_retry_policy": "exponential"
        },
        {
            "name": "logs",
            "base": "https://logs.example.test",
            "account": "LOGS_TOKEN",
            "credential": "bearer",
            "future_retry_policy": "linear"
        }
    ]);
    manifest["network_role"] = serde_json::json!({
        "kind": "routed",
        "verbs": ["verify"],
        "class": "evidence_only",
        "carries": {
            "protocols": ["tcp"],
            "dns": ["internal.test"],
            "future_mtu": 1420
        },
        "owns": ["route"],
        "offers": [],
        "future_topology": "mesh"
    });

    let loaded = Manifest::read(&manifest.to_string(), &schemas)
        .expect("unknown optional nested fields should warn, not fail");
    assert!(
        loaded.warnings.windows(2).all(|w| w[0] < w[1]),
        "warnings must be sorted and deduped: {:?}",
        loaded.warnings
    );
    for expected in [
        "a_extra_top",
        "destinations.0.future_retry_policy",
        "destinations.1.future_retry_policy",
        "limits.?.future_burst",
        "network_role.?.carries.future_mtu",
        "network_role.?.future_topology",
        "z_extra_top",
    ] {
        assert!(
            loaded.warnings.iter().any(|w| w == expected),
            "expected warning {expected:?} in {:?}",
            loaded.warnings
        );
    }

    // Duplicate JSON object keys are still refused by RFC 8785 canonical digesting.
    let dup_text = r#"{"bundle":"sw-kind-docker","configuration":"sha256:739a99a6413aa72fcdaf094b4de995839ffca2c4d9ff2e73dba817f233c499c3","devices":[],"host":"subprocess","host_protocol":{"max":2,"min":2},"limits":{"in_flight":16,"future_k":1,"future_k":2},"network":[],"optional":[],"permissions":[],"platforms":["any"],"provider":{"class":"evidence_only","constraints":{"allocation":"allocate","architectures":["amd64"],"hosts":["linux/amd64"],"isolation":"container","persistence":"persistent"},"kind":"docker","ready":[],"sealed":{"pattern":"^sha256:[0-9a-f]{64}$","pointers":["/image"]},"sockets":[],"verbs":["inventory"]},"provides":[],"publisher":"forge","requires":[],"secrets":[],"version":"0.2.0"}"#;
    let dup_err = Manifest::read(dup_text, &schemas)
        .expect_err("duplicate JSON keys must still fail RFC 8785 JCS check");
    match dup_err {
        ExtensionError::Manifest { reason, .. } => {
            assert_eq!(reason, "SW_MANIFEST_INCOMPLETE");
        }
        other => panic!("unexpected error variant {other:?}"),
    }

    // Missing required field alongside unknown optional fields must still be refused.
    let mut missing_required = manifest;
    missing_required["limits"] = serde_json::json!({"future_burst": 4});
    let err = Manifest::read(&missing_required.to_string(), &schemas)
        .expect_err("missing limits.in_flight must still be refused");
    match err {
        ExtensionError::Manifest { reason, .. } => {
            assert_eq!(reason, "SW_MANIFEST_INCOMPLETE");
        }
        other => panic!("unexpected error variant {other:?}"),
    }
}

#[test]
fn bp2_corpus_manifests_decode_with_zero_ignored_fields() {
    let text = std::fs::read_to_string(root().join("contract/bp2/manifest.json"))
        .expect("read contract/bp2/manifest.json");
    let corpus: Value = serde_json::from_str(&text).expect("parse contract/bp2/manifest.json");
    let schemas: BTreeMap<String, Value> =
        serde_json::from_value(corpus["schemas"].clone()).expect("corpus schemas");
    let manifests = corpus["manifests"].as_object().expect("manifests map");
    for role in [
        "compute",
        "network",
        "ingress",
        "ingress_actuator",
        "ticket",
        "code",
        "registry",
    ] {
        let doc = manifests
            .get(role)
            .unwrap_or_else(|| panic!("missing role {role} in contract/bp2/manifest.json"));
        let loaded = Manifest::read(&doc.to_string(), &schemas)
            .unwrap_or_else(|e| panic!("BP2 manifest {role} failed to load: {e}"));
        assert!(
            loaded.warnings.is_empty(),
            "BP2 manifest {role} had ignored fields: {:?}",
            loaded.warnings
        );
    }
}
