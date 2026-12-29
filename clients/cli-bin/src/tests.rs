//! Unit and integration tests for the multicall `somewhere` / `sw` CLI binary.

use std::io::Cursor;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use serde_json::{Value, json};
use sw_client_cli_core::context::{CliIo, DaemonPaths};
use sw_client_cli_core::process::{CommandOutput, CommandRunner, CommandSpec};
use sw_client_cli_core::registry::{RegistryCache, RegistryEntry, save_cache};
use sw_client_cli_core::role::Role;
use sw_digest::{Schema, digest};

use crate::app::{AppDeps, build_root_command, run_app};

#[derive(Debug)]
struct StubRunner;

impl CommandRunner for StubRunner {
    fn run(&self, _spec: &CommandSpec) -> sw_client_cli_core::error::CliResult<CommandOutput> {
        Ok(CommandOutput {
            code: 0,
            success: true,
            stdout: Vec::new(),
            stderr: Vec::new(),
        })
    }

    fn run_interactive(&self, _spec: &CommandSpec) -> sw_client_cli_core::error::CliResult<i32> {
        Ok(0)
    }
}

fn make_deps(bin: &str, dir: &std::path::Path, mount_registry: bool) -> AppDeps {
    AppDeps {
        binary_name: bin.to_owned(),
        daemon: DaemonPaths {
            socket: dir.join("absent.sock"),
            store: dir.join("client.sqlite"),
            state_dir: dir.join("state"),
            intents: dir.join("intents"),
            context_name: "default".to_owned(),
            explicit_context: None,
        },
        role: Role::Host,
        runner: Arc::new(StubRunner),
        mount_registry,
        registry_cache_path: None,
        cancel: Arc::new(AtomicBool::new(false)),
        cwd: dir.to_path_buf(),
        home_dir: Some(dir.to_path_buf()),
        env_context: None,
        env_backend: None,
    }
}

fn invoke(deps: AppDeps, args: &[&str]) -> (i32, String, String) {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_app(
        deps,
        &owned,
        CliIo::new(&mut stdin, &mut stdout, &mut stderr),
    );
    (
        code,
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
    )
}

#[test]
fn root_command_tree_has_zero_clap_conflicts() {
    let sw = build_root_command("sw", Vec::new());
    sw.clone().debug_assert();
    let somewhere = build_root_command("somewhere", Vec::new());
    somewhere.debug_assert();

    // Verify key merged subcommands exist.
    let admin = sw.find_subcommand("admin").expect("admin");
    assert!(admin.find_subcommand("update").is_some());
    assert!(admin.find_subcommand("rollback").is_some());
    assert!(admin.find_subcommand("fleet").is_some());
    assert!(admin.find_subcommand("config").is_some());

    let dev = sw.find_subcommand("dev").expect("dev");
    assert!(dev.find_subcommand("push").is_some());
    assert!(dev.find_subcommand("reset").is_some());
    assert!(dev.find_subcommand("up").is_some());

    let internal = sw.find_subcommand("internal").expect("internal");
    assert!(internal.find_subcommand("host-role").is_some());
    assert!(internal.find_subcommand("names-generate").is_some());
    assert!(internal.find_subcommand("skills-generate").is_some());
    assert!(internal.find_subcommand("write-release-manifest").is_some());
    assert!(
        internal
            .find_subcommand("verify-release-manifest")
            .is_some()
    );
}

#[test]
fn multicall_version_and_help_match_contract() {
    let dir = tempfile::tempdir().expect("tempdir");

    let (code, out, err) = invoke(
        make_deps("somewhere", dir.path(), false),
        &["version", "-o", "json"],
    );
    assert_eq!(code, 0, "stderr: {err}");
    let v: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["product"], "somewhere");
    assert!(!v["version"].as_str().unwrap_or("").is_empty());
    assert!(matches!(v["os"].as_str(), Some("linux" | "darwin")));
    assert!(matches!(v["arch"].as_str(), Some("amd64" | "arm64")));

    let (code, out, _) = invoke(make_deps("sw", dir.path(), false), &["--help"]);
    assert_eq!(code, 0);
    assert!(out.contains("Usage: sw"));

    let (code, out, _) = invoke(make_deps("somewhere", dir.path(), false), &["--help"]);
    assert_eq!(code, 0);
    assert!(out.contains("Usage: somewhere"));
}

#[test]
fn completion_generates_scripts_and_rejects_unknown_shells() {
    let dir = tempfile::tempdir().expect("tempdir");
    for shell in ["bash", "zsh", "fish"] {
        let (code, out, err) = invoke(make_deps("sw", dir.path(), false), &["completion", shell]);
        assert_eq!(code, 0, "shell {shell} failed: {err}");
        assert!(!out.trim().is_empty(), "empty completion for {shell}");
    }

    let (code, out, err) = invoke(
        make_deps("sw", dir.path(), false),
        &["-o", "json", "completion", "powershell"],
    );
    assert_eq!(code, 1);
    assert!(err.contains("SW_COMPLETION_SHELL_INVALID"));
    let env: Value = serde_json::from_str(&out).expect("refusal json");
    assert_eq!(env["contract_version"], "v9");
    assert_eq!(env["error"]["code"], "SW_COMPLETION_SHELL_INVALID");
}

#[test]
fn unknown_command_suggests_close_match_and_emits_structured_refusal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (code, out, err) = invoke(
        make_deps("sw", dir.path(), false),
        &["-o", "json", "statuz"],
    );
    assert_eq!(code, 1);
    assert!(err.contains("SW_UNKNOWN_COMMAND"));
    assert!(err.contains("sw status"));
    let env: Value = serde_json::from_str(&out).expect("refusal json");
    assert_eq!(env["contract_version"], "v9");
    assert_eq!(env["error"]["code"], "SW_UNKNOWN_COMMAND");
}

#[test]
fn delegation_flag_outside_mcp_emits_actionable_hint() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (code, _out, err) = invoke(
        make_deps("sw", dir.path(), false),
        &["status", "--delegation", "dec_123"],
    );
    assert_eq!(code, 1);
    assert!(err.contains("unknown flag: --delegation"));
    assert!(err.contains("sw mcp"));
}

#[test]
fn cached_dynamic_registry_command_mounts_and_renders_help() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache_path: PathBuf = dir.path().join("registry.json");
    let schema = json!({
        "type": "object",
        "properties": {
            "region": { "type": "string", "description": "Target region" }
        },
        "required": ["region"]
    });
    let schema_digest = digest::<Schema>(&schema.to_string())
        .expect("digest")
        .to_string();
    let mut schemas = std::collections::BTreeMap::new();
    schemas.insert(schema_digest.clone(), schema);

    let cache = RegistryCache {
        context: "default".to_owned(),
        cursor: "dmn_1:1:1".to_owned(),
        entries: vec![RegistryEntry {
            capability: "widget.deploy.v1".to_owned(),
            summary: "Deploy a demo widget".to_owned(),
            effect: "write".to_owned(),
            use_when: None,
            avoid_when: None,
            schema_in: schema_digest,
            cli_path: vec!["widget".to_owned(), "deploy".to_owned()],
            positional: Vec::new(),
            columns: Vec::new(),
            schema: None,
        }],
        schemas,
    };
    save_cache(&cache_path, &cache).expect("save cache");

    let mut deps = make_deps("sw", dir.path(), true);
    deps.registry_cache_path = Some(cache_path.clone());
    let (code, out, err) = invoke(deps, &["widget", "deploy", "--help"]);
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("Deploy a demo widget"));
    assert!(out.contains("--region"));
}

#[test]
fn dynamic_leaf_mounts_under_static_group_and_compact_output_flag_preserves_refusal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache_path: PathBuf = dir.path().join("registry.json");
    let schema = json!({
        "type": "object",
        "properties": {
            "target": { "type": "string", "description": "Machine to verify" }
        }
    });
    let schema_digest = digest::<Schema>(&schema.to_string())
        .expect("digest")
        .to_string();
    let mut schemas = std::collections::BTreeMap::new();
    schemas.insert(schema_digest.clone(), schema);

    let cache = RegistryCache {
        context: "default".to_owned(),
        cursor: "dmn_1:1:2".to_owned(),
        entries: vec![RegistryEntry {
            capability: "network.verify.v1".to_owned(),
            summary: "Verify guest network reachability".to_owned(),
            effect: "repeatable_read".to_owned(),
            use_when: None,
            avoid_when: None,
            schema_in: schema_digest,
            cli_path: vec!["network".to_owned(), "verify".to_owned()],
            positional: Vec::new(),
            columns: Vec::new(),
            schema: None,
        }],
        schemas,
    };
    save_cache(&cache_path, &cache).expect("save cache");

    let mut deps = make_deps("sw", dir.path(), true);
    deps.registry_cache_path = Some(cache_path);
    let (code, out, err) = invoke(deps, &["network", "verify", "--help"]);
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("Verify guest network reachability"));
    assert!(out.contains("--target"));

    // Attached short flag `-ojson` must still emit a structured v9 refusal on parse errors.
    let (code, out, _err) = invoke(make_deps("sw", dir.path(), false), &["-ojson", "statuz"]);
    assert_eq!(code, 1);
    let env: Value = serde_json::from_str(&out).expect("refusal json");
    assert_eq!(env["contract_version"], "v9");
    assert_eq!(env["error"]["code"], "SW_UNKNOWN_COMMAND");
}

#[test]
fn static_top_level_names_match_full_root_command() {
    use std::collections::BTreeSet;
    let root = build_root_command("sw", Vec::new());
    let actual: BTreeSet<String> = crate::registry_mount::collect_static_names(&root)
        .into_iter()
        .collect();
    let expected: BTreeSet<String> = crate::fast_path::STATIC_TOP_LEVEL_NAMES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    assert_eq!(
        expected, actual,
        "STATIC_TOP_LEVEL_NAMES drifted from build_root_command"
    );
}

#[test]
fn version_fast_paths_and_lazy_single_command_help_match_contract() {
    let dir = tempfile::tempdir().expect("tempdir");
    let expected_ver = sw_client_cli_core::version::current().version;

    // --version and -V fast paths
    for flag in ["--version", "-V"] {
        let (code, out, err) = invoke(make_deps("sw", dir.path(), false), &[flag]);
        assert_eq!(code, 0, "flag {flag} stderr: {err}");
        assert_eq!(out, format!("sw {expected_ver}\n"));

        let (code, out, err) = invoke(make_deps("somewhere", dir.path(), false), &[flag]);
        assert_eq!(code, 0, "flag {flag} stderr: {err}");
        assert_eq!(out, format!("somewhere {expected_ver}\n"));
    }

    // version, version -o json, version -q, version --help
    let (code, out, err) = invoke(make_deps("sw", dir.path(), false), &["version"]);
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.starts_with(&format!("sw {expected_ver} (")));

    let (code, out, err) = invoke(
        make_deps("sw", dir.path(), false),
        &["version", "-o", "json"],
    );
    assert_eq!(code, 0, "stderr: {err}");
    let v: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["version"], expected_ver);

    let (code, out, err) = invoke(make_deps("sw", dir.path(), false), &["version", "-q"]);
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(out, format!("{expected_ver}\n"));

    let (code, _out, err) = invoke(
        make_deps("sw", dir.path(), false),
        &["version", "-o", "invalid"],
    );
    assert_eq!(code, 1);
    assert!(err.contains("SW_OUTPUT_INVALID"));

    let (code, out, err) = invoke(make_deps("sw", dir.path(), false), &["version", "--help"]);
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("Show Somewhere build and runtime identity"));

    let (code, _out, err) = invoke(make_deps("sw", dir.path(), false), &["version", "--bogus"]);
    assert_eq!(code, 1);
    assert!(err.contains("unknown flag: --bogus"));

    let (code, _out, err) = invoke(make_deps("sw", dir.path(), false), &["version", "extra"]);
    assert_eq!(code, 1);
    assert!(err.contains("SW_USAGE"));

    // Lazy single-command help paths
    for (args, needle) in [
        (&["status", "--help"][..], "Usage: sw status"),
        (&["ps", "--help"][..], "Usage: sw status"),
        (&["dev", "push", "--help"][..], "Usage: sw dev push"),
        (&["admin", "fleet", "--help"][..], "Usage: sw admin fleet"),
    ] {
        let (code, out, err) = invoke(make_deps("sw", dir.path(), false), args);
        assert_eq!(code, 0, "args {args:?} stderr: {err}");
        assert!(
            out.contains(needle),
            "expected {needle:?} in output for {args:?}, got:\n{out}"
        );
    }

    // Unknown command suggestions still work identically.
    let (code, _out, err) = invoke(make_deps("sw", dir.path(), false), &["statuz"]);
    assert_eq!(code, 1);
    assert!(err.contains("SW_UNKNOWN_COMMAND"));
    assert!(err.contains("sw status"));

    // Malformed version arguments delegate to clap and preserve SW_USAGE exit codes.
    for bad in [
        &["version", "-q", "-q"][..],
        &["version", "--context", "--help"][..],
        &["version", "--config", "--bogus"][..],
        &["version", "-o", "json", "-v", "-v"][..],
        &["version", "-o", "--help"][..],
    ] {
        let (code, _out, err) = invoke(make_deps("sw", dir.path(), false), bad);
        assert_eq!(code, 1, "expected exit 1 for {bad:?}, stderr: {err}");
        assert!(
            err.contains("SW_USAGE"),
            "expected SW_USAGE for {bad:?}, got: {err}"
        );
    }

    // Clustered short root help flags fall back to full root help (including visible commands).
    for args in [
        &["-qh", "status"][..],
        &["-vh", "status"][..],
        &["-qh", "machine"][..],
    ] {
        let (code, out, err) = invoke(make_deps("sw", dir.path(), false), args);
        assert_eq!(code, 0, "args {args:?} stderr: {err}");
        assert!(
            out.contains("provider") && out.contains("doctor"),
            "expected full root help for {args:?}, got:\n{out}"
        );
    }
}
