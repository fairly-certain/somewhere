//! Unit tests for `provider conform`, `provider install`, and `provider update`.

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use serde_json::Value;
use sw_client_cli_core::context::{CliCtx, CliIo, DaemonPaths, GlobalOptions};
use sw_client_cli_core::error::CliResult;
use sw_client_cli_core::output::Format;
use sw_client_cli_core::process::{CommandOutput, CommandRunner, CommandSpec, ExecRunner};

use crate::provider::conform::{
    build_plan_from_yaml, build_plan_with_env, canonical_report_sha256, run_conform_with_bin,
};
use crate::provider::install::{cmd_install, cmd_update};
use crate::provider::manage::{conform_command, install_command};
use crate::provider::registry::update_command;
use crate::provider::sign::{
    BUNDLE_NAMESPACE, BUNDLE_SIGNATURE, BUNDLE_SIGNERS, CONFORMANCE_FILE, CONFORMANCE_NAMESPACE,
    CONFORMANCE_SIGNATURE, is_sha256_prefixed, sha256_hex,
};
use crate::test_mock::SchemaMockDaemon;

#[derive(Debug, Default)]
pub(super) struct FakeSshKeygenRunner {
    pub(super) calls: Mutex<Vec<CommandSpec>>,
    pub(super) verify_ok: bool,
}

impl CommandRunner for FakeSshKeygenRunner {
    fn run(&self, spec: &CommandSpec) -> CliResult<CommandOutput> {
        self.calls.lock().expect("lock").push(spec.clone());
        let args: Vec<String> = spec
            .args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        if args.windows(2).any(|w| w == ["-Y", "sign"]) {
            let target = PathBuf::from(args.last().expect("target path"));
            let sig = target.with_extension("json.sig");
            std::fs::write(
                &sig,
                b"-----BEGIN SSH SIGNATURE-----\nfake\n-----END SSH SIGNATURE-----\n",
            )
            .expect("write fake sig");
            return Ok(CommandOutput {
                code: 0,
                success: true,
                stdout: Vec::new(),
                stderr: Vec::new(),
            });
        }
        if args.windows(2).any(|w| w == ["-Y", "verify"]) {
            let ok = self.verify_ok;
            return Ok(CommandOutput {
                code: i32::from(!ok),
                success: ok,
                stdout: Vec::new(),
                stderr: if ok {
                    Vec::new()
                } else {
                    b"signature verification failed".to_vec()
                },
            });
        }
        ExecRunner.run(spec)
    }

    fn run_interactive(&self, _spec: &CommandSpec) -> CliResult<i32> {
        Ok(0)
    }
}

pub(super) fn test_ctx<'a>(
    dir: &std::path::Path,
    runner: Arc<dyn CommandRunner>,
    stdin: &'a mut dyn std::io::Read,
    stdout: &'a mut dyn std::io::Write,
    stderr: &'a mut dyn std::io::Write,
) -> CliCtx<'a> {
    let state_dir = dir.join("state");
    CliCtx {
        opts: GlobalOptions {
            config_path: Some(dir.join("config.toml")),
            format: Format::Json,
            output: "json".to_owned(),
            ..GlobalOptions::default()
        },
        daemon: DaemonPaths {
            socket: dir.join("sw.sock"),
            store: state_dir.join("client.sqlite"),
            intents: state_dir.join("intents"),
            state_dir,
            context_name: "default".to_owned(),
            explicit_context: None,
        },
        runner,
        io: CliIo::new(stdin, stdout, stderr),
        cancel: Arc::new(AtomicBool::new(false)),
    }
}

pub(super) fn write_bundle(dir: &std::path::Path, bundle_id: &str, version: &str) -> String {
    std::fs::create_dir_all(dir).expect("mkdir bundle");
    let exe = dir.join(format!("{bundle_id}-kind"));
    let bytes = format!("#!/bin/sh\necho {bundle_id}:{version}\n").into_bytes();
    let sha = sha256_hex(&bytes);
    std::fs::write(&exe, &bytes).expect("write exe");
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::write(
        dir.join("manifest.json"),
        format!(
            r#"{{"bundle":"{bundle_id}","version":"{version}","publisher":"acme","host_protocol":{{"min":1,"max":2}},"provider":{{"kind":"acme"}}}}"#
        ),
    )
    .expect("manifest");
    std::fs::write(dir.join("schemas.json"), r#"{"ok":true}"#).expect("schemas");
    sha
}

fn write_fake_conform_script(path: &std::path::Path, failed: usize) {
    let script = format!(
        "#!/bin/sh\nPLAN=\"$1\"\nREPORT=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[\"report\"])' \"$PLAN\")\nmkdir -p \"$(dirname \"$REPORT\")\"\ncat > \"$REPORT\" <<'EOF'\n{{\"bundle\":\"acme-cloud\",\"version\":\"0.1.0\",\"generation\":\"sha256:aaa\",\"executable_sha256\":\"bbb\",\"seconds\":0.1,\"restarts\":0,\"counts\":{{\"lines\":1,\"parts\":1,\"passed\":{},\"failed\":{failed},\"skipped\":0,\"not_declared\":0}}}}\nEOF\nexit {}\n",
        usize::from(failed == 0),
        usize::from(failed > 0)
    );
    std::fs::write(path, script).expect("write fake conform");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

#[test]
fn conform_fails_when_manifest_missing_and_builds_valid_plan() {
    let dir = tempfile::tempdir().expect("tempdir");
    let err = build_plan_from_yaml(dir.path(), &dir.path().join("report.json"))
        .expect_err("missing conform.yaml");
    assert_eq!(err.code, "SW_CONFORM_FAILED");

    write_bundle(dir.path(), "acme-cloud", "0.1.0");
    std::fs::write(
        dir.path().join("conform.yaml"),
        "configuration:\n  account_id: test\nseeded: s1\n",
    )
    .expect("conform.yaml");
    let (plan, creds) = build_plan_from_yaml(dir.path(), &dir.path().join("r.json")).expect("plan");
    assert_eq!(plan.bundle, dir.path());
    assert_eq!(plan.executable, dir.path().join("acme-cloud-kind"));
    assert_eq!(plan.seeded.as_deref(), Some("s1"));
    assert!(creds.is_empty());
}

#[test]
fn conform_parses_boat_credentials_yaml_and_detects_conflicts() {
    let dir = tempfile::tempdir().expect("tempdir");
    write_bundle(dir.path(), "boat", "0.1.0");
    std::fs::write(
        dir.path().join("conform.yaml"),
        "configuration:\n  size: default\n  ttl_seconds: 7200\n\ncredentials:\n  boat: BOAT_API_KEY\n",
    )
    .expect("conform.yaml");
    let (_plan, creds) =
        build_plan_with_env(dir.path(), &dir.path().join("report.json"), None, |name| {
            (name == "BOAT_API_KEY").then(|| "secret-boat-token".to_owned())
        })
        .expect("parse boat yaml");
    assert_eq!(
        creds.get("boat").map(String::as_str),
        Some("secret-boat-token")
    );

    // Missing env var fails loudly.
    let missing = build_plan_with_env(dir.path(), &dir.path().join("report.json"), None, |_| None)
        .expect_err("missing env var");
    assert_eq!(missing.code, "SW_CONFORM_CREDENTIAL_MISSING");

    // Conflicting credentials vs credentials_env fails loudly.
    std::fs::write(
        dir.path().join("conform.yaml"),
        "configuration: {}\ncredentials:\n  boat: BOAT_API_KEY\ncredentials_env:\n  boat: OTHER_VAR\n",
    )
    .expect("conflict yaml");
    let err = build_plan_with_env(dir.path(), &dir.path().join("report.json"), None, |_| {
        Some("tok".to_owned())
    })
    .expect_err("conflict should fail");
    assert_eq!(err.code, "SW_CONFORM_FAILED");
}

#[test]
fn conform_persists_report_emits_canonical_digest_and_signs_when_requested() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundle = dir.path().join("bundle");
    write_bundle(&bundle, "acme-cloud", "0.1.0");
    std::fs::write(bundle.join("conform.yaml"), "configuration: {}\n").expect("conform.yaml");

    let pass_bin = dir.path().join("sw-conform-pass");
    write_fake_conform_script(&pass_bin, 0);
    let custom_report = dir.path().join("out/my-report.json");
    let runner = Arc::new(FakeSshKeygenRunner {
        calls: Mutex::new(Vec::new()),
        verify_ok: true,
    });
    let mut stdin = std::io::empty();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut ctx = test_ctx(
        dir.path(),
        runner.clone(),
        &mut stdin,
        &mut stdout,
        &mut stderr,
    );
    let matches = conform_command().get_matches_from([
        "conform",
        bundle.to_str().unwrap(),
        "--report",
        custom_report.to_str().unwrap(),
        "--sign-key",
        "/tmp/fake-key",
    ]);
    run_conform_with_bin(&mut ctx, &matches, &pass_bin).expect("passing conform");
    assert!(custom_report.is_file(), "custom report must persist");
    let sig_path = custom_report.parent().unwrap().join(CONFORMANCE_SIGNATURE);
    assert!(sig_path.is_file(), "conformance.sig must be written");

    let summary: Value = serde_json::from_slice(&stdout).expect("json report");
    assert_eq!(summary["counts"]["passed"], 1);
    assert_eq!(summary["counts"]["failed"], 0);
    let digest = summary["report_sha256"].as_str().expect("report_sha256");
    assert!(is_sha256_prefixed(digest));
    let expected =
        canonical_report_sha256(&std::fs::read_to_string(&custom_report).unwrap()).unwrap();
    assert_eq!(digest, expected);
    assert_eq!(
        summary["report_path"].as_str(),
        Some(custom_report.to_str().unwrap())
    );
    assert_eq!(
        summary["conformance_sig"].as_str(),
        Some(sig_path.to_str().unwrap())
    );
    let calls = runner.calls.lock().expect("lock");
    let sign_call = calls.iter().find(|c| c.program == "ssh-keygen").unwrap();
    let sign_args: Vec<String> = sign_call
        .args
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    assert!(
        sign_args
            .windows(2)
            .any(|w| w == ["-n", CONFORMANCE_NAMESPACE])
    );

    // Default report persists under <bundle>/conformance-report.json.
    let fail_bin = dir.path().join("sw-conform-fail");
    write_fake_conform_script(&fail_bin, 1);
    let mut stdin2 = std::io::empty();
    let mut stdout2 = Vec::new();
    let mut stderr2 = Vec::new();
    let mut ctx2 = test_ctx(
        dir.path(),
        Arc::new(ExecRunner),
        &mut stdin2,
        &mut stdout2,
        &mut stderr2,
    );
    let m_default = conform_command().get_matches_from(["conform", bundle.to_str().unwrap()]);
    let err = run_conform_with_bin(&mut ctx2, &m_default, &fail_bin).expect_err("failing conform");
    assert_eq!(err.code, "SW_CONFORM_FAILED");
    assert!(bundle.join("conformance-report.json").is_file());
}

#[test]
fn install_uses_full_64_hex_dir_exact_schema_and_refuses_allow_destinations() {
    let dir = tempfile::tempdir().expect("tempdir");
    let v1 = dir.path().join("v1");
    let sha1 = write_bundle(&v1, "acme-cloud", "0.1.0");
    std::fs::write(v1.join(CONFORMANCE_FILE), b"{\"passed\":true}").expect("conformance.json");
    std::fs::write(v1.join(CONFORMANCE_SIGNATURE), b"fake-conf-sig").expect("conformance.sig");

    // --allow-destinations fails loudly without mutating disk.
    let mut stdin0 = std::io::empty();
    let mut stdout0 = Vec::new();
    let mut stderr0 = Vec::new();
    let mut ctx0 = test_ctx(
        dir.path(),
        Arc::new(ExecRunner),
        &mut stdin0,
        &mut stdout0,
        &mut stderr0,
    );
    let bad = install_command().get_matches_from([
        "install",
        v1.to_str().unwrap(),
        "--allow-destinations",
    ]);
    assert_eq!(
        cmd_install(&mut ctx0, &bad).expect_err("allow-dest").code,
        "SW_POLICY_UNSUPPORTED"
    );
    assert!(!dir.path().join("state/bundles").exists());

    // Normal install creates full 64-char hex dir and exact install.json schema.
    let mut stdin = std::io::empty();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut ctx = test_ctx(
        dir.path(),
        Arc::new(ExecRunner),
        &mut stdin,
        &mut stdout,
        &mut stderr,
    );
    let m1 = install_command().get_matches_from(["install", v1.to_str().unwrap()]);
    cmd_install(&mut ctx, &m1).expect("install v1");
    let out1: Value = serde_json::from_slice(&stdout).expect("install json");
    assert_eq!(out1["executable_sha256"], sha1);
    assert!(out1.get("allow_destinations").is_none());

    let bundle_root = dir.path().join("state/bundles/acme-cloud");
    let slot1 = std::fs::read_to_string(bundle_root.join(".current"))
        .expect(".current")
        .trim()
        .to_owned();
    assert_eq!(slot1.len(), 64, "generation dir must be full 64 hex chars");
    assert!(
        slot1
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );

    let install_json: Value = serde_json::from_slice(
        &std::fs::read(bundle_root.join(&slot1).join("install.json")).unwrap(),
    )
    .unwrap();
    let keys: std::collections::BTreeSet<&str> = install_json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let expected_keys: std::collections::BTreeSet<&str> =
        ["executable", "executable_sha256", "trust", "conformance"]
            .into_iter()
            .collect();
    assert_eq!(
        keys, expected_keys,
        "unexpected install.json keys: {install_json}"
    );
    assert!(bundle_root.join(&slot1).join(CONFORMANCE_FILE).is_file());
    assert!(
        bundle_root
            .join(&slot1)
            .join(CONFORMANCE_SIGNATURE)
            .is_file()
    );
}

#[test]
fn install_untrusted_verifies_signature_and_records_signer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let v1 = dir.path().join("v1");
    write_bundle(&v1, "acme-cloud", "0.1.0");

    // Missing bundle.sig refused without mutation.
    let mut stdin0 = std::io::empty();
    let mut stdout0 = Vec::new();
    let mut stderr0 = Vec::new();
    let mut ctx0 = test_ctx(
        dir.path(),
        Arc::new(ExecRunner),
        &mut stdin0,
        &mut stdout0,
        &mut stderr0,
    );
    let m = install_command().get_matches_from(["install", v1.to_str().unwrap(), "--untrusted"]);
    assert_eq!(
        cmd_install(&mut ctx0, &m).expect_err("unsigned").code,
        "SW_EXTENSION_SIGNATURE"
    );

    // Add trusted signer and fake bundle.sig.
    std::fs::write(
        dir.path().join(BUNDLE_SIGNERS),
        "acme@example.com namespaces=\"sw-bundle\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n",
    )
    .expect("bundle-signers");
    std::fs::write(v1.join(BUNDLE_SIGNATURE), b"fake-bundle-sig").expect("bundle.sig");

    let runner = Arc::new(FakeSshKeygenRunner {
        calls: Mutex::new(Vec::new()),
        verify_ok: true,
    });
    let mut stdin = std::io::empty();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut ctx = test_ctx(
        dir.path(),
        runner.clone(),
        &mut stdin,
        &mut stdout,
        &mut stderr,
    );
    cmd_install(&mut ctx, &m).expect("signed untrusted install");

    let calls = runner.calls.lock().expect("lock");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].program, "ssh-keygen");
    let args: Vec<String> = calls[0]
        .args
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    assert!(args.windows(2).any(|w| w == ["-n", BUNDLE_NAMESPACE]));
    assert!(args.windows(2).any(|w| w == ["-I", "acme@example.com"]));
    assert!(calls[0].stdin_bytes.is_some());

    let bundle_root = dir.path().join("state/bundles/acme-cloud");
    let slot = std::fs::read_to_string(bundle_root.join(".current"))
        .unwrap()
        .trim()
        .to_owned();
    let install_json: Value = serde_json::from_slice(
        &std::fs::read(bundle_root.join(&slot).join("install.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(install_json["trust"], "untrusted");
    assert_eq!(install_json["signer"], "acme@example.com");
    assert!(bundle_root.join(&slot).join(BUNDLE_SIGNATURE).is_file());
}

#[test]
fn offline_update_validates_before_mutating_and_preserves_previous_as_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let v1 = dir.path().join("v1");
    let v2 = dir.path().join("v2");
    let other = dir.path().join("other");
    write_bundle(&v1, "acme-cloud", "0.1.0");
    let sha2 = write_bundle(&v2, "acme-cloud", "0.2.0");
    write_bundle(&other, "other-cloud", "9.9.9");

    let mut stdin = std::io::empty();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut ctx = test_ctx(
        dir.path(),
        Arc::new(ExecRunner),
        &mut stdin,
        &mut stdout,
        &mut stderr,
    );
    let m1 = install_command().get_matches_from(["install", v1.to_str().unwrap()]);
    cmd_install(&mut ctx, &m1).expect("install v1");
    let bundle_root = dir.path().join("state/bundles/acme-cloud");
    let slot1 = std::fs::read_to_string(bundle_root.join(".current"))
        .unwrap()
        .trim()
        .to_owned();

    // Updating acme-cloud with other-cloud MUST fail with ZERO filesystem mutation.
    let mut stdin_bad = std::io::empty();
    let mut stdout_bad = Vec::new();
    let mut stderr_bad = Vec::new();
    let mut ctx_bad = test_ctx(
        dir.path(),
        Arc::new(ExecRunner),
        &mut stdin_bad,
        &mut stdout_bad,
        &mut stderr_bad,
    );
    let m_bad = update_command().get_matches_from([
        "update",
        "acme-cloud",
        "--ref",
        other.to_str().unwrap(),
        "--offline",
    ]);
    assert_eq!(
        cmd_update(&mut ctx_bad, &m_bad).expect_err("mismatch").code,
        "SW_BUNDLE_INVALID"
    );
    assert!(
        !dir.path().join("state/bundles/other-cloud").exists(),
        "mismatched bundle must not be staged"
    );
    assert_eq!(
        std::fs::read_to_string(bundle_root.join(".current"))
            .unwrap()
            .trim(),
        slot1
    );
    assert!(!bundle_root.join(".previous").exists());

    // Updating v1 -> v2 preserves .previous as a full directory containing v1's manifest.json.
    let mut stdin2 = std::io::empty();
    let mut stdout2 = Vec::new();
    let mut stderr2 = Vec::new();
    let mut ctx2 = test_ctx(
        dir.path(),
        Arc::new(ExecRunner),
        &mut stdin2,
        &mut stdout2,
        &mut stderr2,
    );
    let m2 = update_command().get_matches_from([
        "update",
        "acme-cloud",
        "--ref",
        v2.to_str().unwrap(),
        "--offline",
    ]);
    cmd_update(&mut ctx2, &m2).expect("offline update v2");
    let out2: Value = serde_json::from_slice(&stdout2).expect("update json");
    assert_eq!(out2["executable_sha256"], sha2);
    assert_eq!(out2["previous_slot"], slot1);

    let prev = bundle_root.join(".previous");
    assert!(prev.is_dir(), ".previous must be a directory");
    let prev_manifest: Value =
        serde_json::from_slice(&std::fs::read(prev.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(prev_manifest["bundle"], "acme-cloud");
    assert_eq!(prev_manifest["version"], "0.1.0");
}

#[test]
fn online_update_forwards_upgrade_fields_without_target_generation() {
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
    let digest = format!("sha256:{}", "b".repeat(64));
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
    let matches = update_command().get_matches_from([
        "update",
        "acme-cloud",
        "--registry",
        "corp",
        "--ref",
        "oci://example.com/acme:0.2.0",
        "--version",
        "0.2.0",
        "--digest",
        &digest,
        "--promote",
    ]);
    cmd_update(&mut ctx, &matches).expect("online update");
    let submitted = mock.submitted.lock().expect("lock").clone();
    assert_eq!(submitted.len(), 1);
    let args = &submitted[0]["arguments"];
    assert_eq!(args["action"], "upgrade");
    assert_eq!(args["bundle"], "acme-cloud");
    assert_eq!(args["registry"], "corp");
    assert_eq!(args["reference"], "oci://example.com/acme:0.2.0");
    assert_eq!(args["version"], "0.2.0");
    assert_eq!(args["digest"], digest);
    assert_eq!(args["promote_authoritative"], true);
    assert!(
        args.get("target_generation").is_none(),
        "forward upgrade must not send rollback-only target_generation"
    );

    mock.stop();
}
