//! Unit tests for `provider rollback`, `provider lock`, and `provider search`.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use serde_json::json;
use sw_client_cli_core::context::{CliCtx, CliIo, DaemonPaths, GlobalOptions};
use sw_client_cli_core::output::Format;
use sw_client_cli_core::process::ExecRunner;

use super::*;
use crate::test_mock::SchemaMockDaemon;

#[test]
fn provider_rollback_submits_kernel_module_upgrade_v1() {
    let dir = tempfile::tempdir().expect("tempdir");
    let upgrade_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:kernel.module.upgrade.v1/in",
        "type": "object",
        "additionalProperties": false,
        "required": ["bundle"],
        "properties": {
            "bundle": { "type": "string" },
            "action": { "type": "string", "enum": ["upgrade", "rollback"] },
            "target_generation": { "type": "string" },
            "drain_timeout_ms": { "type": "integer" }
        }
    });
    let mock = SchemaMockDaemon::start(
        dir.path(),
        &[(sw_names::KERNEL_MODULE_UPGRADE_V1, upgrade_schema)],
        json!([]),
    );
    let target_gen = format!("sha256:{}", "a".repeat(64));

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    {
        let mut stdin = std::io::empty();
        let mut ctx = CliCtx {
            opts: GlobalOptions {
                config_path: Some(dir.path().join("config.toml")),
                format: Format::Json,
                output: "json".to_owned(),
                ..GlobalOptions::default()
            },
            daemon: mock.paths.clone(),
            runner: Arc::new(ExecRunner),
            io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        let matches = rollback_command().get_matches_from([
            "rollback",
            "acme-cloud",
            "--target-generation",
            &target_gen,
            "--drain-timeout",
            "15s",
            "--no-wait",
        ]);
        cmd_rollback(&mut ctx, &matches).expect("rollback submit");
    }

    let submitted = mock.submitted.lock().expect("lock").clone();
    assert_eq!(submitted.len(), 1);
    assert_eq!(
        submitted[0]["capability"],
        sw_names::KERNEL_MODULE_UPGRADE_V1
    );
    assert_eq!(submitted[0]["arguments"]["action"], "rollback");
    assert_eq!(submitted[0]["arguments"]["bundle"], "acme-cloud");
    assert_eq!(submitted[0]["arguments"]["target_generation"], target_gen);
    assert_eq!(submitted[0]["arguments"]["drain_timeout_ms"], 15_000);

    // Invalid target generation is rejected before hitting the daemon.
    let mut stdin2 = std::io::empty();
    let mut ctx2 = CliCtx {
        opts: GlobalOptions {
            config_path: Some(dir.path().join("config.toml")),
            format: Format::Json,
            output: "json".to_owned(),
            ..GlobalOptions::default()
        },
        daemon: mock.paths.clone(),
        runner: Arc::new(ExecRunner),
        io: CliIo::new(&mut stdin2, &mut stdout, &mut stderr),
        cancel: Arc::new(AtomicBool::new(false)),
    };
    let bad = rollback_command().get_matches_from([
        "rollback",
        "acme-cloud",
        "--target-generation",
        "not-a-digest",
        "--no-wait",
    ]);
    assert_eq!(
        cmd_rollback(&mut ctx2, &bad).expect_err("bad gen").code,
        "SW_USAGE"
    );
    assert_eq!(mock.submitted.lock().expect("lock").len(), 1);

    mock.stop();
}

#[test]
fn provider_lock_scans_bundles_and_writes_canonical_lockfile() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_path = dir.path().join("config.toml");
    let state_dir = dir.path().join("state");
    let gen_dir = state_dir
        .join("bundles")
        .join("acme-cloud")
        .join("deadbeef");
    std::fs::create_dir_all(&gen_dir).expect("mkdir gen");
    std::fs::write(
        state_dir
            .join("bundles")
            .join("acme-cloud")
            .join(".current"),
        "deadbeef\n",
    )
    .expect("write .current");

    let exe_bytes = b"#!/bin/sh\necho hi\n";
    let exe_sha = sha256_hex(exe_bytes);
    std::fs::write(gen_dir.join("acme-kind"), exe_bytes).expect("write exe");
    std::fs::write(
        gen_dir.join("manifest.json"),
        r#"{"bundle":"acme-cloud","version":"0.2.0"}"#,
    )
    .expect("manifest");
    std::fs::write(gen_dir.join("schemas.json"), r#"{"ok":true}"#).expect("schemas");
    std::fs::write(
        gen_dir.join("install.json"),
        json!({
            "executable": "acme-kind",
            "executable_sha256": exe_sha,
            "trust": "untrusted",
            "signer": "acme@example.com",
        })
        .to_string(),
    )
    .expect("install");

    let mut stdin = std::io::empty();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut ctx = CliCtx {
        opts: GlobalOptions {
            config_path: Some(cfg_path.clone()),
            format: Format::Json,
            output: "json".to_owned(),
            ..GlobalOptions::default()
        },
        daemon: DaemonPaths {
            socket: dir.path().join("sw.sock"),
            store: state_dir.join("client.sqlite"),
            intents: state_dir.join("intents"),
            state_dir,
            context_name: "default".to_owned(),
            explicit_context: None,
        },
        runner: Arc::new(ExecRunner),
        io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
        cancel: Arc::new(AtomicBool::new(false)),
    };
    cmd_lock(&mut ctx).expect("cmd_lock");
    let report: Value = serde_json::from_slice(&stdout).expect("report json");
    assert_eq!(report["bundles"], 1);
    let lock_path = sw_config::bundles_lock::path_beside(&cfg_path);
    let lock = BundlesLock::read(&lock_path).expect("read written lock");
    let entry = lock.bundles.get("acme-cloud").expect("acme-cloud locked");
    assert_eq!(entry.version, "0.2.0");
    assert_eq!(entry.executable_sha256, exe_sha);
    assert_eq!(entry.signer.as_deref(), Some("acme@example.com"));
}

#[test]
fn provider_search_refuses_without_configured_registry() {
    let mut stdin = std::io::empty();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut ctx = CliCtx {
        opts: GlobalOptions::default(),
        daemon: DaemonPaths::default(),
        runner: Arc::new(ExecRunner),
        io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
        cancel: Arc::new(AtomicBool::new(false)),
    };
    let matches = search_command().get_matches_from(["search", "docker"]);
    assert_eq!(
        cmd_search(&mut ctx, &matches)
            .expect_err("no registry")
            .code,
        "SW_BUNDLE_REGISTRY_UNKNOWN"
    );
}
