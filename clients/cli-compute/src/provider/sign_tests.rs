//! Unit tests for `provider signer`, `provider sign`, `bundle_statement`, and `sha256_hex`.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use sw_client_cli_core::context::{CliCtx, CliIo, DaemonPaths, GlobalOptions};
use sw_client_cli_core::error::CliResult;
use sw_client_cli_core::output::Format;
use sw_client_cli_core::process::{CommandOutput, CommandRunner, CommandSpec, ExecRunner};

use super::*;

#[derive(Debug, Default)]
struct FakeKeygenRunner {
    calls: Mutex<Vec<CommandSpec>>,
}

impl CommandRunner for FakeKeygenRunner {
    fn run(&self, spec: &CommandSpec) -> CliResult<CommandOutput> {
        self.calls.lock().expect("lock").push(spec.clone());
        let stmt = PathBuf::from(spec.args.last().expect("statement path"));
        let sig = stmt.with_extension("json.sig");
        std::fs::write(
            &sig,
            b"-----BEGIN SSH SIGNATURE-----\nfake\n-----END SSH SIGNATURE-----\n",
        )
        .expect("write fake sig");
        Ok(CommandOutput {
            code: 0,
            success: true,
            stdout: Vec::new(),
            stderr: Vec::new(),
        })
    }

    fn run_interactive(&self, _spec: &CommandSpec) -> CliResult<i32> {
        Ok(0)
    }
}

fn run_signer(cfg_path: &Path, format: Format, args: &[&str]) -> (CliResult<()>, String) {
    let mut stdin = std::io::empty();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let opts = GlobalOptions {
        config_path: Some(cfg_path.to_path_buf()),
        format,
        output: format.as_str().to_owned(),
        ..GlobalOptions::default()
    };
    let mut ctx = CliCtx {
        opts,
        daemon: DaemonPaths::default(),
        runner: Arc::new(ExecRunner),
        io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
        cancel: Arc::new(AtomicBool::new(false)),
    };
    let matches = signer_command().get_matches_from(args);
    let res = cmd_signer(&mut ctx, &matches);
    (res, String::from_utf8_lossy(&stdout).into_owned())
}

#[test]
fn sha256_hex_matches_nist_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let multi = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    assert_eq!(
        sha256_hex(multi.as_bytes()),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn bundle_signers_add_list_remove_roundtrip() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = dir.path().join("config.toml");
    let pubkey = dir.path().join("acme.pub");
    std::fs::write(
        &pubkey,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey acme\n",
    )
    .expect("write pubkey");

    // Empty list
    let (res, out) = run_signer(&cfg, Format::Json, &["signer", "list"]);
    res.expect("empty list");
    assert_eq!(
        serde_json::from_str::<Value>(&out).expect("json"),
        json!([])
    );

    // Add valid signer
    let (res, _) = run_signer(
        &cfg,
        Format::Table,
        &[
            "signer",
            "add",
            "acme@example.com",
            pubkey.to_str().expect("utf8"),
        ],
    );
    res.expect("add signer");

    // Duplicate rejected
    let (res, _) = run_signer(
        &cfg,
        Format::Table,
        &[
            "signer",
            "add",
            "acme@example.com",
            pubkey.to_str().expect("utf8"),
        ],
    );
    assert_eq!(res.expect_err("dup").code, "SW_BUNDLE_SIGNER");

    // File format + permissions
    let signers_path = dir.path().join(BUNDLE_SIGNERS);
    let text = std::fs::read_to_string(&signers_path).expect("read signers");
    assert_eq!(
        text,
        "acme@example.com namespaces=\"sw-bundle\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&signers_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // List text and JSON
    let (res, out) = run_signer(&cfg, Format::Table, &["signer", "list"]);
    res.expect("list text");
    assert!(out.contains("acme@example.com\tssh-ed25519"));
    let (res, out) = run_signer(&cfg, Format::Json, &["signer", "list"]);
    res.expect("list json");
    let arr: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(arr[0]["principal"], "acme@example.com");
    assert_eq!(arr[0]["key_type"], "ssh-ed25519");

    // Remove and second remove
    let (res, _) = run_signer(
        &cfg,
        Format::Table,
        &["signer", "remove", "acme@example.com"],
    );
    res.expect("remove");
    let (res, _) = run_signer(
        &cfg,
        Format::Table,
        &["signer", "remove", "acme@example.com"],
    );
    assert_eq!(res.expect_err("missing").code, "SW_BUNDLE_SIGNER");

    // Bad principal and bad key rejected
    assert_eq!(
        signer_line("bad name", "ssh-ed25519 AAAA")
            .expect_err("space")
            .code,
        "SW_BUNDLE_SIGNER"
    );
    assert_eq!(
        signer_line("acme", "not-a-key").expect_err("bad key").code,
        "SW_BUNDLE_SIGNER"
    );
}

#[test]
fn bundle_statement_is_canonical_and_executable_check_rejects_bad_counts() {
    let manifest_a = r#"{"version":"0.3.1","bundle":"acme-cloud"}"#;
    let manifest_b = r#"{"bundle": "acme-cloud", "version": "0.3.1"}"#;
    let schemas_a = r#"{"b":2,"a":1}"#;
    let schemas_b = r#"{"a":1,"b":2}"#;
    let exe_sha = "a".repeat(64);
    let st_a = bundle_statement(manifest_a, schemas_a, &exe_sha).expect("stmt a");
    let st_b = bundle_statement(manifest_b, schemas_b, &exe_sha).expect("stmt b");
    assert_eq!(st_a, st_b);
    let text = String::from_utf8(st_a).expect("utf8");
    let parsed: Value = serde_json::from_str(&text).expect("json");
    let expected_platform = format!(
        "{}/{}",
        sw_client_cli_core::version::go_os(),
        sw_client_cli_core::version::go_arch()
    );
    assert_eq!(parsed["bundle"], "acme-cloud");
    assert_eq!(parsed["version"], "0.3.1");
    assert_eq!(parsed["platform"], expected_platform);
    assert_eq!(parsed["executable_sha256"], exe_sha);
    assert!(parsed["manifest"].as_str().is_some_and(is_sha256_prefixed));
    assert!(parsed["schemas"].as_str().is_some_and(is_sha256_prefixed));

    // Keys must be lexicographically sorted (RFC 8785)
    assert!(
        text.find("\"bundle\"").unwrap() < text.find("\"executable_sha256\"").unwrap()
            && text.find("\"executable_sha256\"").unwrap() < text.find("\"manifest\"").unwrap()
            && text.find("\"manifest\"").unwrap() < text.find("\"platform\"").unwrap()
            && text.find("\"platform\"").unwrap() < text.find("\"schemas\"").unwrap()
            && text.find("\"schemas\"").unwrap() < text.find("\"version\"").unwrap()
    );

    // Executable count validation
    let empty_dir = tempfile::tempdir().expect("empty");
    assert_eq!(
        bundle_executable(empty_dir.path())
            .expect_err("0 exes")
            .code,
        "SW_BUNDLE_EXECUTABLE"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let two_dir = tempfile::tempdir().expect("two");
        for name in ["a", "b"] {
            let p = two_dir.path().join(name);
            std::fs::write(&p, "#!/bin/sh\n").expect("write");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        assert_eq!(
            bundle_executable(two_dir.path()).expect_err("2 exes").code,
            "SW_BUNDLE_EXECUTABLE"
        );
    }
}

#[cfg(unix)]
#[test]
fn cmd_sign_invokes_ssh_keygen_and_writes_bundle_sig() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let exe = dir.path().join("acme-kind");
    std::fs::write(&exe, b"#!/bin/sh\nexit 0\n").expect("write exe");
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::write(
        dir.path().join("manifest.json"),
        r#"{"bundle":"acme-cloud","version":"0.1.0"}"#,
    )
    .expect("manifest");
    std::fs::write(dir.path().join("schemas.json"), r#"{}"#).expect("schemas");

    let runner = Arc::new(FakeKeygenRunner::default());
    let mut stdin = std::io::empty();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut ctx = CliCtx {
        opts: GlobalOptions {
            format: Format::Json,
            output: "json".to_owned(),
            ..GlobalOptions::default()
        },
        daemon: DaemonPaths::default(),
        runner: runner.clone(),
        io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
        cancel: Arc::new(AtomicBool::new(false)),
    };
    let matches = sign_command().get_matches_from([
        "sign",
        dir.path().to_str().expect("utf8"),
        "--key",
        "/tmp/fake-key",
    ]);
    cmd_sign(&mut ctx, &matches).expect("cmd_sign");

    let calls = runner.calls.lock().expect("lock");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].program, "ssh-keygen");
    let args: Vec<String> = calls[0]
        .args
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        &args[..6],
        ["-q", "-Y", "sign", "-f", "/tmp/fake-key", "-n"]
    );
    assert_eq!(args[6], BUNDLE_NAMESPACE);

    let sig_path = dir.path().join(BUNDLE_SIGNATURE);
    assert!(sig_path.is_file());
    let mode = std::fs::metadata(&sig_path)
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}
