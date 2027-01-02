//! Fail-closed runtime `[destinations.<name>].base` override resolution for bundle-declared
//! broker destinations.

use std::collections::BTreeMap;

use serde_json::Value;
use sw_config::DestinationOverride;
use sw_family_access::{Destination, Destinations};

/// Extracts configured destination base overrides from `config.destinations`. Values are
/// passed through verbatim so empty or malformed entries fail closed during destination
/// declaration.
pub(crate) fn extract_overrides(
    configured: BTreeMap<String, DestinationOverride>,
) -> BTreeMap<String, String> {
    configured
        .into_iter()
        .map(|(name, entry)| (name, entry.base))
        .collect()
}

/// Parses bundle-declared destinations and applies any configured runtime `base` overrides
/// fail-closed before constructing [`Destinations`].
pub(crate) fn apply_destination_overrides(
    destinations: &[Value],
    overrides: &BTreeMap<String, String>,
) -> Result<Destinations, String> {
    let mut list = Vec::with_capacity(destinations.len());
    for raw in destinations {
        let mut dest: Destination =
            serde_json::from_value(raw.clone()).map_err(|e| e.to_string())?;
        if let Some(override_base) = overrides.get(&dest.name) {
            dest = dest
                .with_runtime_base(override_base)
                .map_err(|e| e.to_string())?;
        }
        list.push(dest);
    }
    Destinations::new(list).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;
    use sw_compute::{ProcessError, SecretReader};
    use sw_extensions::Brokering as _;
    use sw_family_access::{Access, Answer, Ask, GrantRow};
    use sw_kernel::EffectFuture;

    use super::*;
    use crate::access::{AccessFile, Brokered};

    #[derive(Debug)]
    struct TestSecret;

    impl SecretReader for TestSecret {
        fn secret<'a>(&'a self, _name: &'a str) -> EffectFuture<'a, Result<Vec<u8>, ProcessError>> {
            Box::pin(async { Ok(b"tok".to_vec()) })
        }
    }

    fn at() -> jiff::Timestamp {
        "2026-12-27T14:00:00Z".parse().expect("timestamp")
    }

    fn make_brokered(
        state: &std::path::Path,
        overrides: BTreeMap<String, DestinationOverride>,
    ) -> Brokered {
        let access = Arc::new(Access::new(
            Destinations::default(),
            Arc::new(TestSecret),
            Arc::new(at),
        ));
        access.load(&[]);
        Brokered::new(
            access,
            &AccessFile::default(),
            state,
            Arc::new(sw_compute::SystemClock),
        )
        .with_destination_overrides(overrides)
    }

    #[tokio::test]
    async fn declare_applies_validated_runtime_base_override() {
        let dir = tempfile::tempdir().expect("tempdir");
        let overrides = BTreeMap::from([(
            "modal".into(),
            DestinationOverride {
                base: "https://micheal-93373--forge-modal-bridge-api.us-east.modal.run/".into(),
            },
        )]);
        let brokered = make_brokered(dir.path(), overrides);
        let principal = "bundle:modal@deadbeef";
        let manifest_dest = json!({
            "name": "modal",
            "base": "https://placeholder.modal.run",
            "account": "MODAL_TOKEN",
            "credential": "bearer",
            "allowed_hosts": ["*.modal.run"],
            "configurable_base": true
        });
        brokered
            .declare(principal, "deadbeef", &[manifest_dest])
            .expect("valid override applies");
        brokered.access.opened(principal, "b1");
        brokered.access.apply(GrantRow {
            key: GrantRow::key_of(principal, "modal"),
            kind: "grant".into(),
            principal: principal.into(),
            destination: "modal".into(),
            state: "active".into(),
            methods: vec!["GET".into(), "POST".into()],
            paths: vec!["/".into()],
            channel: Some("deadbeef".into()),
            operation: "op_1".into(),
            at: at(),
        });
        let answer = brokered
            .access
            .decide(&Ask {
                principal: principal.into(),
                epoch: "b1".into(),
                destination: "modal".into(),
                method: "GET".into(),
                path: "/health".into(),
            })
            .await;
        assert_eq!(
            answer,
            Answer::Allow {
                base: "https://micheal-93373--forge-modal-bridge-api.us-east.modal.run".into(),
                header: Some(("Authorization".into(), "Bearer tok".into())),
                rewrite_path: None,
            }
        );
    }

    #[test]
    fn declare_fails_closed_for_disallowed_or_locked_overrides() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Disallowed host fails closed.
        let evil = make_brokered(
            dir.path(),
            BTreeMap::from([(
                "modal".into(),
                DestinationOverride {
                    base: "https://evil.example.com".into(),
                },
            )]),
        );
        let err = evil
            .declare(
                "bundle:modal@1",
                "1",
                &[json!({
                    "name": "modal",
                    "base": "https://placeholder.modal.run",
                    "account": "MODAL_TOKEN",
                    "credential": "bearer",
                    "allowed_hosts": ["*.modal.run"],
                    "configurable_base": true
                })],
            )
            .expect_err("disallowed host must fail closed");
        assert!(err.contains("evil.example.com"), "{err}");

        // Non-configurable destination fails closed when host configures an override.
        let locked = make_brokered(
            dir.path(),
            BTreeMap::from([(
                "github".into(),
                DestinationOverride {
                    base: "https://api.github.com".into(),
                },
            )]),
        );
        let err = locked
            .declare(
                "bundle:gh@1",
                "1",
                &[json!({
                    "name": "github",
                    "base": "https://api.github.com",
                    "account": "GH_TOKEN",
                    "credential": "bearer"
                })],
            )
            .expect_err("non-configurable destination must refuse override");
        assert!(err.contains("configurable_base"), "{err}");

        // Empty override string fails closed rather than silently falling back.
        let empty = make_brokered(
            dir.path(),
            BTreeMap::from([(
                "modal".into(),
                DestinationOverride {
                    base: String::new(),
                },
            )]),
        );
        assert!(
            empty
                .declare(
                    "bundle:modal@2",
                    "2",
                    &[json!({
                        "name": "modal",
                        "base": "https://placeholder.modal.run",
                        "account": "MODAL_TOKEN",
                        "credential": "bearer",
                        "allowed_hosts": ["*.modal.run"],
                        "configurable_base": true
                    })],
                )
                .is_err()
        );
    }

    #[test]
    fn unrelated_override_does_not_affect_other_destinations() {
        let overrides = extract_overrides(BTreeMap::from([(
            "modal".into(),
            DestinationOverride {
                base: "https://a.modal.run".into(),
            },
        )]));
        let result = apply_destination_overrides(
            &[json!({
                "name": "github",
                "base": "https://api.github.com",
                "account": "GH_TOKEN",
                "credential": "bearer"
            })],
            &overrides,
        )
        .expect("unrelated override ignored");
        assert_eq!(
            result.get("github").expect("github").base,
            "https://api.github.com"
        );
    }

    fn test_manifest_with_destination(
        bundle: &str,
        destination: Value,
    ) -> sw_extensions::manifest::Manifest {
        let obj = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": false,
            "required": [],
            "properties": {},
        });
        let err_schema = json!({"type": "object"});
        let obj_digest = sw_digest::digest::<sw_digest::Schema>(&obj.to_string())
            .expect("schema digest")
            .to_string();
        let err_digest = sw_digest::digest::<sw_digest::Schema>(&err_schema.to_string())
            .expect("error schema digest")
            .to_string();
        let text = json!({
            "bundle": bundle,
            "version": "0.1.0",
            "publisher": "forge",
            "host_protocol": {"min": 1, "max": 2},
            "platforms": ["any"],
            "host": "compiled",
            "provides": [{
                "capability": format!("test.{bundle}.v1"),
                "summary": "Exercises destination override resolution.",
                "schema_in": obj_digest,
                "schema_out": obj_digest,
                "error_schema": err_digest,
                "max_result_bytes": 4096,
                "effect": "repeatable_read",
                "when_busy": "reject",
                "cancellation": ["before_effect", "waiting", "during_effect"],
                "concurrency": "none",
                "timeout_seconds": 1,
                "leases": [],
                "callers": ["tool"],
                "presentation": {"renderer": null, "form": "schema"},
                "selection": {"use_when": "A unit test exercises Manifest::read to Brokered::declare."},
                "prerequisites": [],
                "examples": [{"arguments": {}}],
            }],
            "requires": [],
            "optional": [],
            "configuration": obj_digest,
            "permissions": [],
            "network": [],
            "secrets": [],
            "devices": [],
            "destinations": [destination],
        })
        .to_string();
        let schemas = BTreeMap::from([(obj_digest, obj), (err_digest, err_schema)]);
        sw_extensions::manifest::Manifest::read(&text, &schemas).expect("manifest reads cleanly")
    }

    #[tokio::test]
    async fn manifest_read_through_modules_grant_wire_path_applies_modal_override() {
        let dir = tempfile::tempdir().expect("tempdir");
        let manifest = test_manifest_with_destination(
            "sw-kind-modal",
            json!({
                "name": "modal",
                "base": "https://forge-modal-bridge.modal.run",
                "allowed_hosts": ["*.modal.run"],
                "configurable_base": true,
                "account": "MODAL_BRIDGE_TOKEN",
                "credential": "bearer"
            }),
        );
        // Exact Modules::grant wire path: serde_json::to_value over manifest.manifest.destinations.
        let wire_destinations: Vec<Value> = manifest
            .manifest
            .destinations
            .iter()
            .map(|d| serde_json::to_value(d).expect("serialize BundleDestination"))
            .collect();

        let overrides = BTreeMap::from([(
            "modal".into(),
            DestinationOverride {
                base: "https://micheal-93373--forge-modal-bridge-api.us-east.modal.run".into(),
            },
        )]);
        let brokered = make_brokered(dir.path(), overrides);
        let principal = "bundle:sw-kind-modal@abc123";
        brokered
            .declare(principal, "abc123", &wire_destinations)
            .expect("manifest destination override declares cleanly");
        brokered.access.opened(principal, "b1");
        brokered.access.apply(GrantRow {
            key: GrantRow::key_of(principal, "modal"),
            kind: "grant".into(),
            principal: principal.into(),
            destination: "modal".into(),
            state: "active".into(),
            methods: vec!["GET".into(), "POST".into()],
            paths: vec!["/".into()],
            channel: Some("abc123".into()),
            operation: "op_modal".into(),
            at: at(),
        });
        let answer = brokered
            .access
            .decide(&Ask {
                principal: principal.into(),
                epoch: "b1".into(),
                destination: "modal".into(),
                method: "GET".into(),
                path: "/v1/health".into(),
            })
            .await;
        assert_eq!(
            answer,
            Answer::Allow {
                base: "https://micheal-93373--forge-modal-bridge-api.us-east.modal.run".into(),
                header: Some(("Authorization".into(), "Bearer tok".into())),
                rewrite_path: None,
            }
        );
    }

    #[tokio::test]
    async fn legacy_manifest_without_override_fields_works_and_refuses_override() {
        let dir = tempfile::tempdir().expect("tempdir");
        let manifest = test_manifest_with_destination(
            "sw-kind-legacy",
            json!({
                "name": "legacy",
                "base": "https://api.example.com",
                "account": "LEGACY_TOKEN",
                "credential": "bearer"
            }),
        );
        let wire_destinations: Vec<Value> = manifest
            .manifest
            .destinations
            .iter()
            .map(|d| serde_json::to_value(d).expect("serialize legacy BundleDestination"))
            .collect();
        // Absent configurable_base must be omitted, never serialized as null.
        assert!(wire_destinations[0].get("configurable_base").is_none());
        assert!(wire_destinations[0].get("allowed_hosts").is_none());

        // Without an override, legacy destination declares and routes normally.
        let unoverridden = make_brokered(dir.path(), BTreeMap::new());
        let principal = "bundle:sw-kind-legacy@def456";
        unoverridden
            .declare(principal, "def456", &wire_destinations)
            .expect("legacy manifest declares cleanly");
        unoverridden.access.opened(principal, "b1");
        unoverridden.access.apply(GrantRow {
            key: GrantRow::key_of(principal, "legacy"),
            kind: "grant".into(),
            principal: principal.into(),
            destination: "legacy".into(),
            state: "active".into(),
            methods: vec!["GET".into()],
            paths: vec!["/".into()],
            channel: Some("def456".into()),
            operation: "op_legacy".into(),
            at: at(),
        });
        assert_eq!(
            unoverridden
                .access
                .decide(&Ask {
                    principal: principal.into(),
                    epoch: "b1".into(),
                    destination: "legacy".into(),
                    method: "GET".into(),
                    path: "/ping".into(),
                })
                .await,
            Answer::Allow {
                base: "https://api.example.com".into(),
                header: Some(("Authorization".into(), "Bearer tok".into())),
                rewrite_path: None,
            }
        );

        // With a host override targeting the legacy destination, declare fails closed.
        let overridden = make_brokered(
            dir.path(),
            BTreeMap::from([(
                "legacy".into(),
                DestinationOverride {
                    base: "https://other.example.com".into(),
                },
            )]),
        );
        let err = overridden
            .declare(principal, "def456", &wire_destinations)
            .expect_err("legacy destination must refuse runtime override");
        assert!(err.contains("configurable_base"), "{err}");
    }

    #[tokio::test]
    async fn manifest_with_credential_none_and_account_none_declares_and_routes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let manifest = test_manifest_with_destination(
            "sw-kind-boat",
            json!({
                "name": "boat-transfer",
                "base": "https://on.boat.dev",
                "allowed_hosts": ["*.on.boat.dev"],
                "account": "none",
                "credential": "none",
                "methods": ["GET", "PUT"],
                "paths": ["/file-transfer"]
            }),
        );
        let wire_destinations: Vec<Value> = manifest
            .manifest
            .destinations
            .iter()
            .map(|d| serde_json::to_value(d).expect("serialize BundleDestination"))
            .collect();
        let brokered = make_brokered(dir.path(), BTreeMap::new());
        let principal = "bundle:sw-kind-boat@abc123";
        brokered
            .declare(principal, "abc123", &wire_destinations)
            .expect("manifest with credential=none and account=none declares cleanly");
        brokered.access.opened(principal, "b1");
        brokered.access.apply(GrantRow {
            key: GrantRow::key_of(principal, "boat-transfer"),
            kind: "grant".into(),
            principal: principal.into(),
            destination: "boat-transfer".into(),
            state: "active".into(),
            methods: vec!["GET".into(), "PUT".into()],
            paths: vec!["/file-transfer".into()],
            channel: Some("abc123".into()),
            operation: "op_boat".into(),
            at: at(),
        });
        assert_eq!(
            brokered
                .access
                .decide(&Ask {
                    principal: principal.into(),
                    epoch: "b1".into(),
                    destination: "boat-transfer".into(),
                    method: "PUT".into(),
                    path: "/@box-node-a30972dc49b49f75.on.boat.dev/file-transfer?op=upload&sig=abc"
                        .into(),
                })
                .await,
            Answer::Allow {
                base: "https://box-node-a30972dc49b49f75.on.boat.dev".into(),
                header: None,
                rewrite_path: Some("/file-transfer?op=upload&sig=abc".into()),
            }
        );
    }
}
