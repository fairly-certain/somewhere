//! Regression tests for Astra High findings #13-#16.

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use sw_client_cli_core::output::Format;
use sw_client_cli_core::process::{CommandOutput, CommandRunner, CommandSpec};
use tempfile::TempDir;

use crate::anti_rollback::RollbackOptions;
use crate::commands::{run_update, update_command};
use crate::layout::{
    bin_path, current_link, install_root, previous_link, read_dev_override,
    stage_and_commit_release,
};
use crate::links::atomic_symlink;
use crate::manifest::{
    CHANNEL_BETA, CHANNEL_CANARY, CHANNEL_STABLE, MANIFEST_FILENAME, MANIFEST_SIGNATURE_FILENAME,
    RELEASE_NAMESPACE,
};
use crate::manifest_binary::sha256_bytes_hex;
use crate::release_bundle::prepare_docker_bundle;
use crate::sshsig::sign_sshsig;
use crate::tests::{FakeClock, gen_ed25519, trust_roots_with, write_exec};
use crate::tests_astra::sample_manifest_with;
use crate::transaction::{TxInput, UpdaterOptions, run_host_transaction};
use crate::transaction_rollback::rollback;

#[derive(Debug)]
struct ScriptedDockerRunner {
    hello_digest_override: Option<String>,
    manifest_digest: String,
    saw_clean_env: AtomicBool,
}

impl CommandRunner for ScriptedDockerRunner {
    fn run(&self, spec: &CommandSpec) -> sw_client_cli_core::error::CliResult<CommandOutput> {
        let args: Vec<String> = spec
            .args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        if args.first().map(String::as_str) == Some("manifest") {
            let dir = Path::new(&args[1]);
            fs::write(dir.join("manifest.json"), r#"{"bundle":"sw-kind-docker"}"#)
                .expect("write manifest");
            fs::write(dir.join("schemas.json"), r#"{}"#).expect("write schemas");
            return Ok(CommandOutput {
                code: 0,
                success: true,
                stdout: Vec::new(),
                stderr: Vec::new(),
            });
        }
        if spec.env_clear {
            self.saw_clean_env.store(true, Ordering::Release);
        }
        let digest = self
            .hello_digest_override
            .as_deref()
            .unwrap_or(&self.manifest_digest);
        let reply = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"protocol\":1,\"bundle\":\"{digest}\",\"capabilities\":[]}}}}\n"
        );
        Ok(CommandOutput {
            code: 0,
            success: true,
            stdout: reply.into_bytes(),
            stderr: Vec::new(),
        })
    }

    fn run_interactive(&self, _spec: &CommandSpec) -> sw_client_cli_core::error::CliResult<i32> {
        Ok(0)
    }
}

#[test]
fn finding_13_legacy_rollback_propagates_and_restores_all_links() {
    let home = TempDir::new().expect("home");
    let root = install_root(home.path());
    let rel = root.join("releases/v2.0.0-0123456789ab");
    let legacy = root.join("versions/v1.0.0/linux-amd64/somewhere");
    write_exec(&rel.join("linux-amd64/somewhere"), b"sw2");
    write_exec(&legacy, b"sw1");
    atomic_symlink(&rel, &current_link(&root)).expect("cur");
    atomic_symlink(&legacy, &previous_link(&root)).expect("prev");
    atomic_symlink(
        &current_link(&root).join("linux-amd64/somewhere"),
        &bin_path(home.path(), "somewhere"),
    )
    .expect("active");

    let mut opts = UpdaterOptions::new(home.path(), "v2.0.0");
    opts.host_os = "linux".to_owned();
    opts.host_arch = "amd64".to_owned();
    let res = rollback(&opts, RollbackOptions::default()).expect("legacy rollback");
    assert_eq!(res.version, "v1.0.0");
    assert!(fs::symlink_metadata(current_link(&root)).is_err());
    assert_eq!(
        fs::read_link(bin_path(home.path(), "somewhere")).expect("active"),
        legacy
    );
    assert_eq!(fs::read_link(previous_link(&root)).expect("prev"), rel);
}

#[test]
fn finding_14_run_update_respects_config_channel_and_return_channel() {
    let home = TempDir::new().expect("home");
    let dist = TempDir::new().expect("dist");
    write_exec(&dist.path().join("linux-amd64/somewhere"), b"dev-bin");
    let free_ok = |_: &Path| Ok(1_u64 << 32);
    let mut opts = UpdaterOptions::new(home.path(), "dev");
    opts.host_os = "linux".to_owned();
    opts.host_arch = "amd64".to_owned();
    opts.skip_binary_verify = true;
    opts.clock = Some(FakeClock::new(1_796_083_200));
    opts.disk_available = Some(&free_ok);
    opts.default_channel = CHANNEL_CANARY.to_owned();
    opts.return_channel = CHANNEL_BETA.to_owned();
    opts.default_manifest_url = "https://mirror.example.test/".to_owned();

    let m = update_command()
        .try_get_matches_from(["update", "--from", dist.path().to_str().expect("utf8")])
        .expect("matches");
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_update(&m, &opts, Format::Json, &mut out, &mut err).expect("run_update");
    let lease = read_dev_override(home.path())
        .expect("read")
        .expect("lease");
    assert_eq!(lease.return_channel, CHANNEL_BETA);
}

#[test]
fn finding_15_prepare_docker_bundle_verifies_manifest_hello_and_quarantine() {
    let dir = TempDir::new().expect("dir");
    write_exec(&dir.path().join("sw-kind-docker"), b"docker-bin");
    let manifest_digest = format!(
        "sha256:{}",
        sha256_bytes_hex(br#"{"bundle":"sw-kind-docker"}"#)
    );
    let runner = ScriptedDockerRunner {
        hello_digest_override: None,
        manifest_digest: manifest_digest.clone(),
        saw_clean_env: AtomicBool::new(false),
    };
    let clk = FakeClock::new(1_796_083_200);
    prepare_docker_bundle(dir.path(), dir.path(), &runner, clk.as_ref(), false).expect("prepare");
    assert!(runner.saw_clean_env.load(Ordering::Acquire));
    let bundle = dir.path().join("bundles/sw-kind-docker");
    assert!(bundle.join("manifest.json").is_file());
    assert!(bundle.join("schemas.json").is_file());
    assert!(bundle.join("install.json").is_file());

    // Idempotent reuse passes when unchanged, fails when tampered.
    prepare_docker_bundle(dir.path(), dir.path(), &runner, clk.as_ref(), false).expect("reuse");
    fs::write(bundle.join("schemas.json"), b"tampered").expect("tamper");
    let err = prepare_docker_bundle(dir.path(), dir.path(), &runner, clk.as_ref(), false)
        .expect_err("tampered bundle");
    assert_eq!(err.code, "SW_UPDATE_BUNDLE_INVALID");

    // Wrong digest in hello fails with SW_EXTENSION_HELLO.
    let dir2 = TempDir::new().expect("dir2");
    write_exec(&dir2.path().join("sw-kind-docker"), b"docker-bin");
    let bad_runner = ScriptedDockerRunner {
        hello_digest_override: Some(format!("sha256:{}", "0".repeat(64))),
        manifest_digest,
        saw_clean_env: AtomicBool::new(false),
    };
    let err = prepare_docker_bundle(dir2.path(), dir2.path(), &bad_runner, clk.as_ref(), false)
        .expect_err("bad hello");
    assert_eq!(err.code, "SW_EXTENSION_HELLO");
}

#[test]
fn finding_16_reusing_staged_release_verifies_detached_signature() {
    let home = TempDir::new().expect("home");
    let src = TempDir::new().expect("src");
    let root = install_root(home.path());
    write_exec(&src.path().join("linux-amd64/somewhere"), b"bin-v1");
    let (manifest, canonical, digest, digest12) =
        sample_manifest_with(CHANNEL_STABLE, "v1.0.0", &[("somewhere", b"bin-v1")]);
    let (priv_pem, pub_openssh, _) = gen_ed25519();
    let sig = sign_sshsig(&priv_pem, RELEASE_NAMESPACE, &canonical).expect("sign");
    let dir_name = format!("v1.0.0-{digest12}");
    let rel_dir =
        stage_and_commit_release(&root, &dir_name, &canonical, &sig, &manifest, src.path())
            .expect("stage");

    stage_and_commit_release(&root, &dir_name, &canonical, &sig, &manifest, src.path())
        .expect("reuse ok");

    // Tampered signature fails closed.
    fs::write(rel_dir.join(MANIFEST_SIGNATURE_FILENAME), b"forged-sig").expect("tamper sig");
    let err = stage_and_commit_release(&root, &dir_name, &canonical, &sig, &manifest, src.path())
        .expect_err("tampered sig");
    assert_eq!(err.code, "SW_UPDATE_INSTALLED_MISMATCH");

    // Missing signature fails closed.
    fs::remove_file(rel_dir.join(MANIFEST_SIGNATURE_FILENAME)).expect("rm sig");
    let err = stage_and_commit_release(&root, &dir_name, &canonical, &sig, &manifest, src.path())
        .expect_err("missing sig");
    assert_eq!(err.code, "SW_UPDATE_SIGNATURE_MISSING");

    // Trust-root re-verification on reused release fails when signer is untrusted.
    fs::write(rel_dir.join(MANIFEST_SIGNATURE_FILENAME), &sig).expect("restore sig");
    let (_, other_pub, _) = gen_ed25519();
    let wrong_roots = trust_roots_with(&other_pub, RELEASE_NAMESPACE);
    let free_ok = |_: &Path| Ok(1_u64 << 32);
    let mut opts = UpdaterOptions::new(home.path(), "v0.9.0");
    opts.host_os = "linux".to_owned();
    opts.host_arch = "amd64".to_owned();
    opts.clock = Some(FakeClock::new(1_796_083_200));
    opts.disk_available = Some(&free_ok);
    opts.trust_roots = Some(&wrong_roots);
    let tx = TxInput {
        release_version: "v1.0.0".to_owned(),
        release_dir_name: dir_name.clone(),
        manifest: manifest.clone(),
        canonical_bytes: canonical.clone(),
        sig_bytes: sig.clone(),
        manifest_digest: digest.clone(),
        signer_principal: "release@example.test".to_owned(),
        source_dir: src.path().to_path_buf(),
        apply_daemon: false,
        stage_only: true,
        wait_for_drain: false,
        if_idle: false,
        return_channel: String::new(),
        allow_downgrade: false,
        signers_path: String::new(),
        allow_dev_signers: None,
        tx_start_ms: 0,
        from_digest: String::new(),
        health_gate_ms: 0,
    };
    let mut err_buf = Vec::new();
    let err = run_host_transaction(&opts, tx, &mut err_buf).expect_err("untrusted signer");
    assert_eq!(err.code, "SW_UPDATE_SIGNER_UNKNOWN");

    // Right trust roots accept it cleanly.
    let good_roots = trust_roots_with(&pub_openssh, RELEASE_NAMESPACE);
    opts.trust_roots = Some(&good_roots);
    let tx_ok = TxInput {
        release_version: "v1.0.0".to_owned(),
        release_dir_name: dir_name,
        manifest,
        canonical_bytes: canonical,
        sig_bytes: sig,
        manifest_digest: digest,
        signer_principal: "release@example.test".to_owned(),
        source_dir: src.path().to_path_buf(),
        apply_daemon: false,
        stage_only: true,
        wait_for_drain: false,
        if_idle: false,
        return_channel: String::new(),
        allow_downgrade: false,
        signers_path: String::new(),
        allow_dev_signers: None,
        tx_start_ms: 0,
        from_digest: String::new(),
        health_gate_ms: 0,
    };
    let _ = fs::read(rel_dir.join(MANIFEST_FILENAME)).expect("manifest exists");
    let ok = run_host_transaction(&opts, tx_ok, &mut err_buf).expect("trusted signer ok");
    assert!(ok.staged);
}
