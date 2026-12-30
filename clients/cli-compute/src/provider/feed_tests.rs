//! Unit tests for the signed Blood provider release feed, upgrade, and rollback flow.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use serde_json::Value;
use sw_client_cli_core::context::{CliCtx, CliIo, GlobalOptions};
use sw_client_cli_core::output::Format;
use sw_client_cli_core::process::{CommandRunner, CommandSpec, ExecRunner};

use super::conform_tests::{FakeSshKeygenRunner, test_ctx, write_bundle};
use crate::provider::feed::{
    DEFAULT_BLOOD_PROVIDER_FEED, blood_bundle_release_urls, blood_provider_feed_with_env,
    first_party_bundle_id, is_first_party_blood_provider, parse_sha256sums_for,
};
use crate::provider::install::{cmd_install_with_feed, cmd_update_with_feed};
use crate::provider::manage::install_command;
use crate::provider::registry::{cmd_rollback, rollback_command, update_command};
use crate::provider::sign::{BUNDLE_SIGNERS, is_lower_hex_64, sha256_hex};
use crate::test_mock::SchemaMockDaemon;

fn write_feed_archive(
    feed_dir: &std::path::Path,
    src_bundle_dir: &std::path::Path,
    bundle_id: &str,
    runner: &dyn CommandRunner,
) -> (String, String) {
    let goos = sw_client_cli_core::version::go_os();
    let goarch = sw_client_cli_core::version::go_arch();
    let archive_name = format!("{bundle_id}_{goos}_{goarch}.tar.gz");
    let archive_path = feed_dir.join(&archive_name);
    let tar_spec = CommandSpec::new("tar")
        .args(["-C"])
        .arg(src_bundle_dir.as_os_str())
        .args(["-czf"])
        .arg(archive_path.as_os_str())
        .args([
            "manifest.json",
            "schemas.json",
            &format!("{bundle_id}-kind"),
        ]);
    let out = runner.run(&tar_spec).expect("pack tar.gz");
    assert!(
        out.success,
        "tar failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bytes = std::fs::read(&archive_path).expect("read archive");
    let sha = sha256_hex(&bytes);
    std::fs::write(
        feed_dir.join(format!("{archive_name}.sig")),
        b"-----BEGIN SSH SIGNATURE-----\nfake-feed-sig\n-----END SSH SIGNATURE-----\n",
    )
    .expect("write sig");
    std::fs::write(
        feed_dir.join("SHA256SUMS"),
        format!("{sha}  {archive_name}\n"),
    )
    .expect("write SHA256SUMS");
    (archive_name, sha)
}

#[test]
fn blood_provider_feed_defaults_override_and_checksums_parser() {
    assert_eq!(
        DEFAULT_BLOOD_PROVIDER_FEED,
        "https://github.com/fairly-certain/somewhere-providers/releases/latest/download"
    );
    assert_eq!(
        blood_provider_feed_with_env(|_| None),
        DEFAULT_BLOOD_PROVIDER_FEED
    );
    assert_eq!(
        blood_provider_feed_with_env(|_| Some("  https://mirror.example/providers/  ".to_owned())),
        "https://mirror.example/providers"
    );
    assert!(is_first_party_blood_provider("boat"));
    assert!(is_first_party_blood_provider("sw-kind-daytona"));
    assert!(!is_first_party_blood_provider("custom-third-party"));
    assert_eq!(first_party_bundle_id("modal"), "sw-kind-modal");
    assert_eq!(first_party_bundle_id("sw-kind-modal"), "sw-kind-modal");

    let urls = blood_bundle_release_urls(
        DEFAULT_BLOOD_PROVIDER_FEED,
        "sw-kind-boat",
        "linux",
        "amd64",
    );
    assert_eq!(urls.archive_name, "sw-kind-boat_linux_amd64.tar.gz");
    assert_eq!(
        urls.archive_url,
        "https://github.com/fairly-certain/somewhere-providers/releases/latest/download/sw-kind-boat_linux_amd64.tar.gz"
    );
    assert_eq!(
        urls.sig_url,
        "https://github.com/fairly-certain/somewhere-providers/releases/latest/download/sw-kind-boat_linux_amd64.tar.gz.sig"
    );
    assert_eq!(
        urls.checksums_url,
        "https://github.com/fairly-certain/somewhere-providers/releases/latest/download/SHA256SUMS"
    );

    let valid_sha = "a".repeat(64);
    let sums = format!(
        "# comment\n{valid_sha}  ./sw-kind-boat_linux_amd64.tar.gz\nnot-a-sha  sw-kind-modal_linux_amd64.tar.gz\n"
    );
    assert_eq!(
        parse_sha256sums_for(&sums, "sw-kind-boat_linux_amd64.tar.gz").as_deref(),
        Some(valid_sha.as_str())
    );
    assert_eq!(
        parse_sha256sums_for(&sums, "sw-kind-modal_linux_amd64.tar.gz"),
        None
    );
}

#[test]
fn signed_blood_feed_install_upgrade_v2_and_rollback_v1() {
    let dir = tempfile::tempdir().expect("tempdir");
    let feed_v1 = dir.path().join("feed-v1");
    let feed_v2 = dir.path().join("feed-v2");
    let src_v1 = dir.path().join("src-v1");
    let src_v2 = dir.path().join("src-v2");
    std::fs::create_dir_all(&feed_v1).expect("mkdir feed_v1");
    std::fs::create_dir_all(&feed_v2).expect("mkdir feed_v2");
    write_bundle(&src_v1, "sw-kind-boat", "0.1.0");
    let sha_v2 = write_bundle(&src_v2, "sw-kind-boat", "0.2.0");

    std::fs::write(
        dir.path().join(BUNDLE_SIGNERS),
        "release@somewhere.dev namespaces=\"sw-bundle\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n",
    )
    .expect("bundle-signers");

    let runner = Arc::new(FakeSshKeygenRunner {
        calls: Mutex::new(Vec::new()),
        verify_ok: true,
    });
    let (archive_v1, _) = write_feed_archive(&feed_v1, &src_v1, "sw-kind-boat", runner.as_ref());
    let _ = write_feed_archive(&feed_v2, &src_v2, "sw-kind-boat", runner.as_ref());

    // 1. Fresh install from signed local Blood feed (`boat` -> `sw-kind-boat`).
    let mut stdin1 = std::io::empty();
    let mut stdout1 = Vec::new();
    let mut stderr1 = Vec::new();
    let mut ctx1 = test_ctx(
        dir.path(),
        runner.clone(),
        &mut stdin1,
        &mut stdout1,
        &mut stderr1,
    );
    let m1 = install_command().get_matches_from(["install", "boat"]);
    cmd_install_with_feed(&mut ctx1, &m1, feed_v1.to_str().expect("feed_v1 str"))
        .expect("install v1 from signed feed");
    let out1: Value = serde_json::from_slice(&stdout1).expect("install v1 json");
    let slot_v1 = out1["current_slot"]
        .as_str()
        .expect("current_slot v1")
        .to_owned();
    let gen_v1 = out1["generation"]
        .as_str()
        .expect("generation v1")
        .to_owned();
    assert!(is_lower_hex_64(&slot_v1), "slot must be 64 lowercase hex");
    assert_eq!(out1["bundle"], "sw-kind-boat");
    assert_eq!(out1["version"], "0.1.0");
    assert_eq!(out1["signer"], "release@somewhere.dev");

    // 2. Tampered SHA256SUMS fails closed without mutating .current or .previous.
    let bad_feed = dir.path().join("feed-bad");
    std::fs::create_dir_all(&bad_feed).expect("mkdir feed-bad");
    std::fs::copy(feed_v2.join(&archive_v1), bad_feed.join(&archive_v1)).expect("copy archive");
    std::fs::copy(
        feed_v2.join(format!("{archive_v1}.sig")),
        bad_feed.join(format!("{archive_v1}.sig")),
    )
    .expect("copy sig");
    std::fs::write(
        bad_feed.join("SHA256SUMS"),
        format!("{}  {archive_v1}\n", "0".repeat(64)),
    )
    .expect("bad SHA256SUMS");
    let mut stdin_bad = std::io::empty();
    let mut stdout_bad = Vec::new();
    let mut stderr_bad = Vec::new();
    let mut ctx_bad = test_ctx(
        dir.path(),
        runner.clone(),
        &mut stdin_bad,
        &mut stdout_bad,
        &mut stderr_bad,
    );
    let m_bad = update_command().get_matches_from(["update", "boat", "--offline"]);
    assert_eq!(
        cmd_update_with_feed(&mut ctx_bad, &m_bad, bad_feed.to_str().expect("bad feed"))
            .expect_err("bad sha256")
            .code,
        "SW_MODULE_UPGRADE_DIGEST_MISMATCH"
    );

    // 3. Invalid SSHSIG fails closed without mutating .current or .previous.
    let bad_sig_runner = Arc::new(FakeSshKeygenRunner {
        calls: Mutex::new(Vec::new()),
        verify_ok: false,
    });
    let mut stdin_sig = std::io::empty();
    let mut stdout_sig = Vec::new();
    let mut stderr_sig = Vec::new();
    let mut ctx_sig = test_ctx(
        dir.path(),
        bad_sig_runner,
        &mut stdin_sig,
        &mut stdout_sig,
        &mut stderr_sig,
    );
    assert_eq!(
        cmd_update_with_feed(&mut ctx_sig, &m_bad, feed_v2.to_str().expect("feed_v2"))
            .expect_err("bad sig")
            .code,
        "SW_EXTENSION_SIGNATURE"
    );

    let bundle_root = dir.path().join("state/bundles/sw-kind-boat");
    assert_eq!(
        std::fs::read_to_string(bundle_root.join(".current"))
            .expect("read .current")
            .trim(),
        slot_v1
    );
    assert!(!bundle_root.join(".previous").exists());

    // 4. Upgrade v1 -> v2 from signed local Blood feed (`file://` URL).
    let file_feed_v2 = format!("file://{}", feed_v2.display());
    let mut stdin2 = std::io::empty();
    let mut stdout2 = Vec::new();
    let mut stderr2 = Vec::new();
    let mut ctx2 = test_ctx(
        dir.path(),
        runner.clone(),
        &mut stdin2,
        &mut stdout2,
        &mut stderr2,
    );
    let m2 = update_command().get_matches_from(["update", "boat", "--offline"]);
    cmd_update_with_feed(&mut ctx2, &m2, &file_feed_v2).expect("upgrade v2");
    let out2: Value = serde_json::from_slice(&stdout2).expect("upgrade v2 json");
    let slot_v2 = out2["current_slot"]
        .as_str()
        .expect("current_slot v2")
        .to_owned();
    assert!(
        is_lower_hex_64(&slot_v2),
        "v2 slot must be 64 lowercase hex"
    );
    assert_eq!(out2["executable_sha256"], sha_v2);
    assert_eq!(out2["previous_slot"], slot_v1);
    assert!(bundle_root.join(".previous").is_dir());

    // 5. Rollback v2 -> v1 offline with --target-generation pin.
    let mut stdin3 = std::io::empty();
    let mut stdout3 = Vec::new();
    let mut stderr3 = Vec::new();
    let mut ctx3 = test_ctx(dir.path(), runner, &mut stdin3, &mut stdout3, &mut stderr3);
    let m3 = rollback_command().get_matches_from([
        "rollback",
        "boat",
        "--offline",
        "--target-generation",
        &gen_v1,
    ]);
    cmd_rollback(&mut ctx3, &m3).expect("rollback v1");
    let out3: Value = serde_json::from_slice(&stdout3).expect("rollback json");
    assert_eq!(out3["status"], "rolled_back");
    assert_eq!(out3["version"], "0.1.0");
    assert_eq!(out3["current_slot"], slot_v1);
    assert_eq!(out3["previous_slot"], slot_v2);
    assert_eq!(
        std::fs::read_to_string(bundle_root.join(".current"))
            .expect("read .current")
            .trim(),
        slot_v1
    );
}

#[test]
fn online_update_first_party_provider_defaults_to_blood_feed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let upgrade_schema: Value = serde_json::from_str(
        r#"{
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:kernel.module.upgrade.v1/in",
        "type": "object",
        "additionalProperties": false,
        "required": ["bundle"],
        "properties": {
            "bundle": { "type": "string" },
            "action": { "type": "string", "enum": ["upgrade", "rollback"] },
            "registry": { "type": "string" },
            "reference": { "type": "string" },
            "version": { "type": "string" },
            "digest": { "type": "string" },
            "promote_authoritative": { "type": "boolean" }
        }
    }"#,
    )
    .expect("schema json");
    let mock = SchemaMockDaemon::start(
        dir.path(),
        &[(sw_names::KERNEL_MODULE_UPGRADE_V1, upgrade_schema)],
        Value::Array(Vec::new()),
    );
    let mut stdin = std::io::empty();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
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
    let matches = update_command().get_matches_from(["update", "boat"]);
    cmd_update_with_feed(&mut ctx, &matches, DEFAULT_BLOOD_PROVIDER_FEED)
        .expect("online update boat via default feed");
    let submitted = mock.submitted.lock().expect("lock").clone();
    assert_eq!(submitted.len(), 1);
    let args = &submitted[0]["arguments"];
    assert_eq!(args["action"], "upgrade");
    assert_eq!(args["bundle"], "sw-kind-boat");
    assert_eq!(args["registry"], DEFAULT_BLOOD_PROVIDER_FEED);
    let expected_ref = format!(
        "{DEFAULT_BLOOD_PROVIDER_FEED}/sw-kind-boat_{}_{}.tar.gz",
        sw_client_cli_core::version::go_os(),
        sw_client_cli_core::version::go_arch()
    );
    assert_eq!(args["reference"], expected_ref);

    // Unknown non-first-party bundle without --registry/--ref still fails closed.
    let mut stdin2 = std::io::empty();
    let mut stdout2 = Vec::new();
    let mut stderr2 = Vec::new();
    let mut ctx2 = CliCtx {
        opts: GlobalOptions {
            config_path: Some(dir.path().join("config.toml")),
            format: Format::Json,
            output: "json".to_owned(),
            ..GlobalOptions::default()
        },
        daemon: mock.paths.clone(),
        runner: Arc::new(ExecRunner),
        io: CliIo::new(&mut stdin2, &mut stdout2, &mut stderr2),
        cancel: Arc::new(AtomicBool::new(false)),
    };
    let bad = update_command().get_matches_from(["update", "custom-vendor"]);
    assert_eq!(
        cmd_update_with_feed(&mut ctx2, &bad, DEFAULT_BLOOD_PROVIDER_FEED)
            .expect_err("unknown bundle needs registry or ref")
            .code,
        "SW_BUNDLE_REGISTRY_UNKNOWN"
    );

    mock.stop();
}
