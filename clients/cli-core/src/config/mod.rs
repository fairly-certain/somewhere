//! CLI configuration types, field table, resolution, validation, schema, and atomic editing.

mod fields;
mod fields_core;
mod fields_host;
mod instances;
mod report;
mod resolve;
mod types;
mod types_ext;
mod validate;
mod validate_dynamic;
mod write;
mod writer;

pub use fields::{
    APPLIES_NEXT_RUN, APPLIES_NEXT_RUN_AND_DAEMON, APPLIES_REPROVISION, APPLIES_SERVICE_RESTART,
    Field, FieldKind, Scope, default_config, default_value, field_table, fields, is_section, keys,
    lookup,
};
pub use instances::{
    DEFAULT_DOCKER_WORKSPACE_IMAGE, bootstrap_instance_if_unconfigured, has_configured_provider,
    instance_config_values, instance_kind, upsert_context_gcp_integration,
    upsert_gcp_provider_setup, upsert_instance, upsert_instance_with_config,
};
pub use report::{Setting, describe, explain, nearest, reference_markdown, schema, unknown_key};
pub use resolve::{
    EnvLookup, Options, Resolved, SOURCE_DEFAULT, SOURCE_DERIVED, SOURCE_ENVIRONMENT, SOURCE_FILE,
    Source, expand_path, load, parse_document_value, resolve,
};
pub use types::{
    AWS, Accounts, Apple, Concurrency, Config, Dashboard, Database, Extensions, Firecracker,
    FirecrackerBase, Fleet, Gateway, GitLab, Machines, Network, Paths, Ports, Toolchain,
    UntrustedCeilings, Updates, VPN, VPNPool,
};
pub use types_ext::{
    BundleDesiredConfig, BundleRegistryConfig, ContextConfig, ContextIntegrationsConfig,
    ContextVpnConfig, DestinationOverride,
};
pub use validate::{
    pinned_apple_image, valid_dev_signer_fingerprints, valid_synthetic_prefix, validate,
};
pub use validate_dynamic::{
    valid_context_name, valid_destination_base, valid_gcp_account, valid_gcp_config_dir,
};
pub use write::{
    ACTIVE_CONTEXT_FILE, active_context_path, clear_active_context, config_dir, discover_blueprint,
    discover_workspace_config, edit, global_path, read_active_context, select_imported_base,
    set_vpn_placement, write_active_context,
};
pub use writer::{
    SkippedKey, WriterRecord, read_writer, record_writer, retired_key_reason, this_build,
    writer_path,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use super::*;
    use crate::role::Role;

    #[test]
    fn reference_markdown_matches_docs_cli_config_byte_for_byte() {
        let doc_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/cli/config.md");
        let body = std::fs::read_to_string(&doc_path).expect("read docs/cli/config.md");
        let begin = "<!-- settings:begin -->\n";
        let end = "<!-- settings:end -->\n";
        let start = body.find(begin).expect("settings:begin marker") + begin.len();
        let stop = body.find(end).expect("settings:end marker");
        assert_eq!(
            reference_markdown(),
            &body[start..stop],
            "reference_markdown() drifted from docs/cli/config.md"
        );
    }

    #[test]
    fn schema_lists_every_key_and_marks_sensitive_write_only() {
        let bytes = schema().expect("schema");
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(
            parsed["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        assert_eq!(
            parsed["$id"],
            "https://fairlycertain.dev/schemas/somewhere-config.json"
        );
        assert_eq!(parsed["additionalProperties"], false);
        let text = String::from_utf8(bytes).expect("utf8");
        for field in fields() {
            let seg = field.key.rsplit_once('.').map_or(field.key, |(_, t)| t);
            assert!(
                text.contains(&format!("\"{seg}\": {{")),
                "missing {} in schema",
                field.key
            );
        }
        let db = &parsed["properties"]["database"];
        let pw = &db["properties"]["local_password"];
        assert!(pw.get("default").is_none());
        assert_eq!(pw["writeOnly"], true);
        assert_eq!(db["additionalProperties"], false);
    }

    #[test]
    fn nearest_suggests_typos() {
        assert_eq!(
            nearest("machines.idle_timout", 3)[0],
            "machines.idle_timeout"
        );
        assert_eq!(nearest("fleet.locl_name", 3)[0], "fleet.local_name");
        assert!(nearest("zzzzzzzzzzzzzzzzzzzz", 3).is_empty());
    }

    #[test]
    fn resolve_tracks_provenance_skips_retired_and_respects_guest_role() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            "editor = \"zed\"\n[fleet]\nlocal_name = \"box\"\nhosts = [\"old\"]\n",
        )
        .expect("write");
        let env_map = BTreeMap::from([
            ("SOMEWHERE_EDITOR".to_owned(), "cursor".to_owned()),
            ("SOMEWHERE_DB_HOST".to_owned(), "db.internal".to_owned()),
        ]);
        let lookup_fn = |k: &str| env_map.get(k).cloned();
        let resolved = resolve(&Options {
            explicit_path: None,
            global_path: Some(&cfg_path),
            home_dir: Some(dir.path()),
            role: Some(Role::Guest),
            lookup_env: Some(&lookup_fn),
        })
        .expect("resolve");
        // Host-only SOMEWHERE_EDITOR must be ignored in Guest role.
        assert_eq!(resolved.config.editor, "zed");
        assert_eq!(resolved.sources["editor"].kind, SOURCE_FILE);
        // Scope::Both env var applies in Guest role.
        assert_eq!(resolved.config.database.host, "db.internal");
        assert_eq!(resolved.sources["database.host"].kind, SOURCE_ENVIRONMENT);
        // Retired key skipped with SW_CONFIG_KEY_RETIRED.
        assert_eq!(resolved.unknown.len(), 1);
        assert_eq!(resolved.unknown[0].key, "fleet.hosts");
        assert_eq!(resolved.unknown[0].to_error().code, "SW_CONFIG_KEY_RETIRED");
        // Sensitive field redacted in describe/explain.
        let pw = explain(&resolved, "database.local_password").expect("explain");
        assert!(pw.value.is_none());
        assert_eq!(pw.set, Some(true));
        assert_eq!(pw.display(), "(set, hidden)");
    }

    #[test]
    fn resolve_skips_foreign_writer_unknown_key_and_rejects_typos() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("config.yaml");
        std::fs::write(&cfg_path, "future_key: 1\n").expect("write");
        let err = resolve(&Options {
            explicit_path: None,
            global_path: Some(&cfg_path),
            home_dir: Some(dir.path()),
            role: Some(Role::Host),
            lookup_env: Some(&|_| None),
        })
        .expect_err("unknown typo key must fail");
        assert_eq!(err.code, "SW_CONFIG_KEY_UNKNOWN");

        let sidecar = WriterRecord {
            written_by: "9.9.9 abcdef".to_owned(),
            keys: BTreeMap::from([("future_key".to_owned(), "9.9.9 abcdef".to_owned())]),
        };
        std::fs::write(
            writer_path(&cfg_path),
            serde_json::to_vec(&sidecar).expect("json"),
        )
        .expect("write sidecar");
        let resolved = resolve(&Options {
            explicit_path: None,
            global_path: Some(&cfg_path),
            home_dir: Some(dir.path()),
            role: Some(Role::Host),
            lookup_env: Some(&|_| None),
        })
        .expect("foreign key should be skipped");
        assert_eq!(resolved.unknown.len(), 1);
        assert_eq!(resolved.unknown[0].to_error().code, "SW_CONFIG_KEY_UNKNOWN");
    }

    #[test]
    fn edit_and_instance_helpers_work_atomically_and_write_sidecar() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("config.toml");
        assert!(bootstrap_instance_if_unconfigured(&cfg_path, "local", "docker").expect("boot"));
        assert!(!bootstrap_instance_if_unconfigured(&cfg_path, "other", "docker").expect("skip"));
        assert_eq!(
            instance_kind(&cfg_path, "local").expect("kind").as_deref(),
            Some("docker")
        );
        assert!(writer_path(&cfg_path).is_file());
        set_vpn_placement(&cfg_path, "native").expect("vpn");
        upsert_gcp_provider_setup(
            &cfg_path,
            "work",
            "dev@example.com",
            "~/.config/gcloud-work",
            "gcp-work",
            "my-proj",
            "europe-west1-b",
        )
        .expect("gcp setup");
        assert_eq!(
            instance_kind(&cfg_path, "gcp-work")
                .expect("gcp")
                .as_deref(),
            Some("gcp")
        );
        let conflict = upsert_gcp_provider_setup(
            &cfg_path,
            "other",
            "dev@example.com",
            "",
            "gcp-work",
            "my-proj",
            "europe-west1-b",
        )
        .expect_err("cross-context conflict");
        assert_eq!(conflict.code, "SW_PROVIDER_INSTANCE_CONFLICT");

        let g1 = "0123456789abcdef0123456789abcdef";
        let g2 = "fedcba9876543210fedcba9876543210";
        edit(&cfg_path, |root| {
            root.insert(
                "firecracker".to_owned(),
                serde_json::json!({"imported_base_generations": [g1]}),
            );
            Ok(())
        })
        .expect("seed base");
        select_imported_base(&cfg_path, g1, g2).expect("select base");
        let loaded = load(&Options {
            explicit_path: None,
            global_path: Some(&cfg_path),
            home_dir: Some(dir.path()),
            role: Some(Role::Host),
            lookup_env: Some(&|_| None),
        })
        .expect("load");
        assert_eq!(loaded.vpn.placement, "native");
        assert_eq!(loaded.firecracker.imported_base_generations, vec![g2, g1]);
    }

    #[test]
    fn validators_match_edge_cases() {
        assert!(pinned_apple_image("local/base:2026-10-15"));
        assert!(!pinned_apple_image("local/base:latest"));
        assert!(valid_synthetic_prefix("198.18.0.0/16"));
        assert!(!valid_synthetic_prefix("10.0.0.0/16"));
        assert!(!valid_synthetic_prefix("198.18.1.0/16"));
        assert!(valid_destination_base("https://api.example.com/v1").is_ok());
        assert!(valid_destination_base("https://1.2.3.4/").is_err());
        assert!(valid_destination_base("https://api.example.com/../x").is_err());
        assert!(!valid_dev_signer_fingerprints(&["SHA256:bad".to_owned()]));
        let good_fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(valid_dev_signer_fingerprints(&[good_fp.to_owned()]));
    }
}
