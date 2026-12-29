//! Unit and mock-daemon tests for `sw dev` state/gc and Phase 1 blocking fixes.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sw_client_cli_core::context::{CliCtx, CliIo, DaemonPaths, GlobalOptions};
use sw_client_cli_core::error::CliResult;
use sw_client_cli_core::output::Format;
use sw_client_cli_core::process::{CommandOutput, CommandRunner, CommandSpec};

use crate::dev_state::{
    DEV_SYNCED_KIND_FILE, DEV_SYNCED_KIND_SYMLINK, DevHashManifest, DevState,
    default_dev_machine_name, default_dev_repo_dir, dev_hash_manifest_path, dev_state_path,
    hash_dev_sync_entry, is_dev_sandbox_name, load_dev_hash_manifest, load_dev_state,
    parse_dev_state_bytes, save_dev_hash_manifest, save_dev_state, shell_quote_remote_path,
    split_target_provider,
};
use crate::legacy_commands;
use crate::tests::test_paths;

#[derive(Debug)]
pub(super) struct FakeGitRunner {
    pub repo_root: PathBuf,
    pub git_dir: PathBuf,
    pub head_sha: String,
    pub worktrees: Vec<PathBuf>,
}

impl CommandRunner for FakeGitRunner {
    fn run(&self, spec: &CommandSpec) -> CliResult<CommandOutput> {
        let args: Vec<String> = spec
            .args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let stdout = if args == ["rev-parse", "--show-toplevel", "--git-dir", "HEAD"] {
            format!(
                "{}\n{}\n{}\n",
                self.repo_root.display(),
                self.git_dir.display(),
                self.head_sha
            )
        } else if args == ["rev-parse", "--git-dir"] {
            let wt = spec.cwd.as_deref().unwrap_or(&self.repo_root);
            if wt == self.repo_root {
                format!("{}\n", self.git_dir.display())
            } else {
                format!("{}/.git\n", wt.display())
            }
        } else if args == ["worktree", "list", "--porcelain"] {
            let mut s = String::new();
            for wt in &self.worktrees {
                s.push_str(&format!("worktree {}\n", wt.display()));
            }
            s
        } else {
            String::new()
        };
        Ok(CommandOutput {
            code: 0,
            success: true,
            stdout: stdout.into_bytes(),
            stderr: Vec::new(),
        })
    }

    fn run_interactive(&self, _spec: &CommandSpec) -> CliResult<i32> {
        Ok(0)
    }
}

pub(super) fn run_with_runner(
    cmds: Vec<clap::Command>,
    argv: &[&str],
    paths: DaemonPaths,
    format: Format,
    runner: Arc<dyn CommandRunner>,
    stdin_bytes: &[u8],
    interactive_stdin: bool,
) -> (CliResult<bool>, String, String) {
    let root = clap::Command::new("sw").subcommands(cmds);
    let matches = root.try_get_matches_from(argv).expect("parse args");
    let (sub_name, sub_matches) = matches.subcommand().expect("subcommand");
    let mut stdin = std::io::Cursor::new(stdin_bytes);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let opts = GlobalOptions {
        format,
        output: format.as_str().to_owned(),
        non_interactive: !interactive_stdin,
        no_color: true,
        ..GlobalOptions::default()
    };
    let mut io = CliIo::new(&mut stdin, &mut stdout, &mut stderr);
    io.interactive_stdin = interactive_stdin;
    let mut ctx = CliCtx {
        opts,
        daemon: paths,
        runner,
        io,
        cancel: Arc::new(AtomicBool::new(false)),
    };
    let res = crate::dispatch(&mut ctx, sub_name, sub_matches);
    (
        res,
        String::from_utf8(stdout).expect("utf8 stdout"),
        String::from_utf8(stderr).expect("utf8 stderr"),
    )
}

pub(super) struct MockDaemon {
    pub paths: DaemonPaths,
    stop: Arc<AtomicBool>,
    captured: Arc<Mutex<Vec<(String, Value)>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

fn strict_schema_for_cap(cap: &str) -> Value {
    let props = match cap {
        sw_names::MACHINE_EXEC_V1 => json!({
            "machine": { "type": "string" },
            "argv": { "type": "array" },
            "dir": { "type": "string" },
            "stdin": { "type": "string" },
            "timeout_seconds": { "type": "integer" },
            "terminal": { "type": "object" },
            "stream": { "type": "boolean" },
            "instance": { "type": "string" }
        }),
        sw_names::WORKSPACE_SYNC_V1 => json!({
            "machine": { "type": "string" },
            "instance": { "type": "string" },
            "local_root": { "type": "string" },
            "guest_root": { "type": "string" },
            "conflict_policy": { "type": "string" },
            "allow_delete": { "type": "boolean" },
            "baseline": { "type": "object" },
            "chunk_size": { "type": "integer" }
        }),
        sw_names::WORKSPACE_PATCH_V1 => json!({
            "machine": { "type": "string" },
            "instance": { "type": "string" },
            "repository": { "type": "string" },
            "root": { "type": "string" },
            "repositories": { "type": "array" },
            "edits": { "type": "array" }
        }),
        sw_names::OFFLOAD_RUN_V1 => json!({
            "workload": { "type": "string" },
            "command": { "type": "array" },
            "cwd": { "type": "string" },
            "checkout_dir": { "type": "string" },
            "timeout_seconds": { "type": "integer" },
            "instance": { "type": "string" },
            "mode": { "type": "string" },
            "shards": { "type": "integer" },
            "allow_payg": { "type": "boolean" },
            "budget_per_hour": { "type": "number" },
            "keep": { "type": "boolean" }
        }),
        _ => json!({}),
    };
    json!({
        "$id": format!("sw:{cap}/in"),
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "additionalProperties": false,
        "properties": props,
        "type": "object"
    })
}

impl MockDaemon {
    pub(super) fn start(dir: &Path, sock_name: &str, machines: Vec<Value>) -> Self {
        let paths = test_paths(dir, sock_name);
        let listener = UnixListener::bind(&paths.socket).expect("bind");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let captured = Arc::new(Mutex::new(Vec::new()));
        let cap_srv = Arc::clone(&captured);
        let handle = std::thread::spawn(move || {
            let mut op_seq = 0u32;
            let mut ops: BTreeMap<String, Value> = BTreeMap::new();
            while !stop_srv.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                if stop_srv.load(Ordering::Acquire) {
                    break;
                }
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_owned();
                let target = parts.next().unwrap_or("/").to_owned();
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let t = line.trim_end_matches(['\r', '\n']);
                    if t.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = t.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut req_body = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut req_body);
                }
                let parsed: Value = serde_json::from_slice(&req_body).unwrap_or(Value::Null);
                let resp_body = if target.starts_with("/v1/daemon") {
                    serde_json::from_str(include_str!(
                        "../../../contract/samples/kernel-view-daemon.json"
                    ))
                    .expect("daemon fixture")
                } else if target.contains("/views/registry") {
                    let mut reg: Value = serde_json::from_str(include_str!(
                        "../../../contract/samples/kernel-view-registry.json"
                    ))
                    .expect("registry fixture");
                    let template = reg["rows"][0].clone();
                    let mut rows = Vec::new();
                    for cap in [
                        sw_names::MACHINE_EXEC_V1,
                        sw_names::WORKSPACE_SYNC_V1,
                        sw_names::WORKSPACE_PATCH_V1,
                        sw_names::OFFLOAD_RUN_V1,
                    ] {
                        let schema = strict_schema_for_cap(cap);
                        let schema_bytes = serde_json::to_vec(&schema).expect("schema json");
                        use sha2::{Digest as _, Sha256};
                        let digest = format!(
                            "sha256:{}",
                            crate::fs_sync::format_hex(&Sha256::digest(&schema_bytes))
                        );
                        let mut row = template.clone();
                        row["capability"] = json!(cap);
                        row["effect"] = json!("idempotent_write");
                        row["schema_in"] = json!(digest);
                        row["schema_out"] = json!(digest);
                        rows.push(row);
                    }
                    reg["arguments"] = json!({});
                    reg["rows"] = Value::Array(rows);
                    reg
                } else if target.starts_with("/v1/schemas/") {
                    let raw_digest = target
                        .trim_start_matches("/v1/schemas/")
                        .replace("%3A", ":")
                        .replace("%3a", ":");
                    let mut schema = strict_schema_for_cap(sw_names::MACHINE_EXEC_V1);
                    for cap in [
                        sw_names::MACHINE_EXEC_V1,
                        sw_names::WORKSPACE_SYNC_V1,
                        sw_names::WORKSPACE_PATCH_V1,
                        sw_names::OFFLOAD_RUN_V1,
                    ] {
                        let cand = strict_schema_for_cap(cap);
                        use sha2::{Digest as _, Sha256};
                        let d = format!(
                            "sha256:{}",
                            crate::fs_sync::format_hex(&Sha256::digest(
                                serde_json::to_vec(&cand).expect("schema")
                            ))
                        );
                        if d == raw_digest {
                            schema = cand;
                            break;
                        }
                    }
                    json!({
                        "contract_version": 9,
                        "digest": raw_digest,
                        "dialect": "https://json-schema.org/draft/2020-12/schema",
                        "schema": schema,
                        "limits": {
                            "max_bytes": 65536,
                            "max_depth": 32,
                            "max_validate_ms": 100,
                            "remote_refs": false
                        }
                    })
                } else if target.contains("/views/machines") {
                    json!({
                        "contract_version": 9, "view": "machines",
                        "cursor": "dmn_00000000000000000000000001:1:1",
                        "fold": "sha256:0000000000000000000000000000000000000000000000000000000000000001",
                        "arguments": {}, "budget": {"bytes": 16384},
                        "contradictions": [], "coverage": [],
                        "rows": machines, "omissions": {"rows": 0}
                    })
                } else if target.contains("/views/") {
                    json!({
                        "contract_version": 9, "view": "other",
                        "cursor": "dmn_00000000000000000000000001:1:1",
                        "fold": "sha256:0000000000000000000000000000000000000000000000000000000000000001",
                        "arguments": {}, "budget": {"bytes": 16384},
                        "contradictions": [], "coverage": [],
                        "rows": [], "omissions": {"rows": 0}
                    })
                } else if method == "POST" && target == "/v1/intents" {
                    op_seq += 1;
                    let op_id = format!("op_01M6GZ0NM81S1D9JQ8GS4GHR{op_seq:02}");
                    let cap = parsed
                        .get("capability")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let key = parsed
                        .get("key")
                        .and_then(Value::as_str)
                        .unwrap_or("cli-key")
                        .to_owned();
                    let args_val = parsed.get("arguments").cloned().unwrap_or(Value::Null);
                    cap_srv
                        .lock()
                        .expect("lock")
                        .push((cap.clone(), args_val.clone()));
                    let mut rec: Value = serde_json::from_str(include_str!(
                        "../../../contract/samples/kernel-operation-start-settled.json"
                    ))
                    .expect("op fixture");
                    rec["id"] = json!(op_id);
                    rec["capability"] = json!(cap);
                    rec["arguments"] = args_val;
                    rec["intent"]["key"] = json!(key);
                    rec["result"] = json!({ "status": 0, "stdout": "ok\n", "stderr": "" });
                    ops.insert(op_id.clone(), rec.clone());
                    let text = rec.to_string();
                    let resp = format!(
                        "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nSw-Intent-Outcome: new\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                        text.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    continue;
                } else if method == "GET" && target.starts_with("/v1/operations/") {
                    let id = target
                        .split('?')
                        .next()
                        .unwrap_or(&target)
                        .trim_start_matches("/v1/operations/");
                    ops.get(id).cloned().unwrap_or_else(
                        || json!({ "contract_version": 9, "id": id, "state": "succeeded" }),
                    )
                } else {
                    json!({})
                };
                let text = resp_body.to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                    text.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        Self {
            paths,
            stop,
            captured,
            handle: Some(handle),
        }
    }

    pub(super) fn captured_intents(&self) -> Vec<(String, Value)> {
        self.captured.lock().expect("lock").clone()
    }
}

impl Drop for MockDaemon {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = UnixStream::connect(&self.paths.socket);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn dev_state_env_json_roundtrip_and_shell_char_rejection() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env_path = dev_state_path(dir.path());
    let st = DevState {
        target: "boat-dev/rdev-demo".to_owned(),
        repo_dir: "~/workspace/demo".to_owned(),
        base_sha: "abc1234567".to_owned(),
        worktree_path: "/tmp/demo".to_owned(),
    };
    save_dev_state(&env_path, &st).expect("save env");
    let (loaded, bound) = load_dev_state(&env_path).expect("load env");
    assert!(bound);
    assert_eq!(loaded, st);

    let json_bytes = serde_json::to_vec(&st).expect("json");
    let (from_json, bound_j) = parse_dev_state_bytes(&env_path, &json_bytes).expect("parse json");
    assert!(bound_j);
    assert_eq!(from_json, st);

    assert_eq!(
        parse_dev_state_bytes(&env_path, b"BAD_LINE_NO_EQ\n")
            .expect_err("invalid line")
            .code,
        "SW_DEV_STATE_INVALID"
    );
    assert_eq!(
        parse_dev_state_bytes(&env_path, b"UNKNOWN_KEY='x'\n")
            .expect_err("unknown key")
            .code,
        "SW_DEV_STATE_INVALID"
    );
    for ch in ['\'', '$', '`', '\\', '\r', '\n'] {
        let bad = DevState {
            target: format!("boat/rdev{ch}x"),
            ..st.clone()
        };
        assert_eq!(
            save_dev_state(&env_path, &bad)
                .expect_err("must reject forbidden char")
                .code,
            "SW_DEV_STATE_INVALID"
        );
    }

    let mut manifest = DevHashManifest {
        version: 1,
        target: "boat-dev/rdev-demo".to_owned(),
        repo_dir: "~/workspace/demo".to_owned(),
        base_sha: "deadbeef".to_owned(),
        tracked_dirty: vec!["b.rs".to_owned(), "a.rs".to_owned(), "b.rs".to_owned()],
        ..DevHashManifest::default()
    };
    let mpath = dev_hash_manifest_path(dir.path());
    save_dev_hash_manifest(&mpath, &mut manifest).expect("save manifest");
    let got_m = load_dev_hash_manifest(&mpath).expect("load manifest");
    assert_eq!(got_m.tracked_dirty, vec!["a.rs", "b.rs"]);

    std::fs::write(dir.path().join("hello.txt"), "abc").expect("write");
    let entry = hash_dev_sync_entry(dir.path(), "hello.txt")
        .expect("hash")
        .expect("exists");
    assert_eq!(entry.kind, DEV_SYNCED_KIND_FILE);
    assert_eq!(
        entry.sha256,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("hello.txt", dir.path().join("link.txt")).expect("symlink");
        let sym = hash_dev_sync_entry(dir.path(), "link.txt")
            .expect("hash link")
            .expect("link exists");
        assert_eq!(sym.kind, DEV_SYNCED_KIND_SYMLINK);
        assert_eq!(sym.link, "hello.txt");
    }

    assert_eq!(
        default_dev_machine_name(Path::new("/a/My_Repo")),
        "rdev-my-repo"
    );
    assert_eq!(
        default_dev_repo_dir(Path::new("/a/My_Repo")),
        "~/workspace/my-repo"
    );
    assert_eq!(
        shell_quote_remote_path("~/work/a b"),
        "\"$HOME/\"'work/a b'"
    );
    assert_eq!(
        split_target_provider("boat-dev/rdev-x"),
        ("boat-dev", "rdev-x")
    );
    assert!(is_dev_sandbox_name("boat/rdev-abc"));
    assert!(is_dev_sandbox_name("fdev-xyz"));
    assert!(!is_dev_sandbox_name("boat/web-app"));
}

#[test]
fn dev_status_down_and_gc_dry_run_use_real_state_and_mock_daemon() {
    let dir = tempfile::tempdir().expect("tempdir");
    let git_dir = dir.path().join(".git");
    std::fs::create_dir_all(&git_dir).expect("mkdir .git");
    save_dev_state(
        &dev_state_path(&git_dir),
        &DevState {
            target: "boat-dev/rdev-kept".to_owned(),
            repo_dir: "~/workspace/demo".to_owned(),
            base_sha: "1234567890abcdef".to_owned(),
            worktree_path: dir.path().display().to_string(),
        },
    )
    .expect("save state");
    let runner: Arc<dyn CommandRunner> = Arc::new(FakeGitRunner {
        repo_root: dir.path().to_path_buf(),
        git_dir: git_dir.clone(),
        head_sha: "1234567890abcdef".to_owned(),
        worktrees: vec![dir.path().to_path_buf()],
    });

    // dev status (table + json)
    let (res, out, _) = run_with_runner(
        legacy_commands(),
        &["sw", "dev", "status"],
        test_paths(dir.path(), "absent.sock"),
        Format::Table,
        Arc::clone(&runner),
        &[],
        false,
    );
    assert!(res.is_ok(), "status failed: {res:?}");
    assert!(
        out.contains("target=boat-dev/rdev-kept repo_dir=~/workspace/demo base=1234567890abcdef")
    );

    // dev down --dry-run
    let (res, out, _) = run_with_runner(
        legacy_commands(),
        &["sw", "dev", "down", "--dry-run"],
        test_paths(dir.path(), "absent.sock"),
        Format::Table,
        Arc::clone(&runner),
        &[],
        false,
    );
    assert!(res.is_ok(), "down failed: {res:?}");
    assert!(out.contains("action=down target=boat-dev/rdev-kept"));

    // dev gc --dry-run against mock Unix socket
    let srv = MockDaemon::start(
        dir.path(),
        "gc.sock",
        vec![
            json!({"machine": "boat-dev/rdev-kept", "provider_instance": "boat-dev", "fleet": {"name": "rdev-kept", "provider": "boat-dev"}}),
            json!({"machine": "boat-dev/rdev-orphan", "provider_instance": "boat-dev", "fleet": {"name": "rdev-orphan", "provider": "boat-dev"}}),
            json!({"machine": "boat-dev/fdev-stale", "provider_instance": "boat-dev", "fleet": {"name": "fdev-stale", "provider": "boat-dev"}}),
            json!({"machine": "docker/my-app", "provider_instance": "docker", "fleet": {"name": "my-app", "provider": "docker"}}),
        ],
    );
    let (res, out, _) = run_with_runner(
        legacy_commands(),
        &["sw", "dev", "gc", "--dry-run"],
        srv.paths.clone(),
        Format::Json,
        runner,
        &[],
        false,
    );
    assert!(res.is_ok(), "gc failed: {res:?}");
    let doc: Value = serde_json::from_str(&out).expect("gc json");
    assert_eq!(doc["kept"].as_array().expect("kept").len(), 1);
    assert_eq!(doc["kept"][0]["target"], "boat-dev/rdev-kept");
    assert_eq!(doc["orphans"].as_array().expect("orphans").len(), 2);
}
