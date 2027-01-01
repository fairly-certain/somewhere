//! Mock daemon and fake git runner helpers for `sw dev` and workspace CLI tests.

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

use crate::tests::test_paths;

#[derive(Debug)]
pub(crate) struct FakeGitRunner {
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

pub(crate) fn run_with_runner(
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

pub(crate) struct MockDaemon {
    pub paths: DaemonPaths,
    stop: Arc<AtomicBool>,
    captured: Arc<Mutex<Vec<(String, Value)>>>,
    fail_cap: Arc<Mutex<Option<(String, usize)>>>,
    cap_results: Arc<Mutex<BTreeMap<String, Value>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

#[cfg(test)]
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
        sw_names::MACHINE_TRANSFER_V1 => json!({
            "machine": { "type": "string" },
            "instance": { "type": "string" },
            "direction": { "type": "string" },
            "local_path": { "type": "string" },
            "remote_path": { "type": "string" },
            "mode": { "type": "integer" },
            "network_scope": { "type": "string" },
            "publish_mode": { "type": "string" }
        }),
        sw_names::MACHINE_CREATE_V1 => json!({
            "machine": { "type": "string" },
            "instance": { "type": "string" },
            "memory_mib": { "type": "integer" },
            "no_credentials": { "type": "boolean" },
            "no_agent_credentials": { "type": "boolean" }
        }),
        sw_names::MACHINE_DELETE_V1 => json!({
            "machine": { "type": "string" },
            "instance": { "type": "string" },
            "force": { "type": "boolean" },
            "stop_first": { "type": "boolean" }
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
        sw_names::WORKSPACE_GIT_OBSERVE_V1 => json!({
            "machine": { "type": "string" },
            "roots": { "type": "array" }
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
    pub(crate) fn start(dir: &Path, sock_name: &str, machines: Vec<Value>) -> Self {
        let paths = test_paths(dir, sock_name);
        let listener = UnixListener::bind(&paths.socket).expect("bind");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let captured = Arc::new(Mutex::new(Vec::new()));
        let cap_srv = Arc::clone(&captured);
        let fail_cap: Arc<Mutex<Option<(String, usize)>>> = Arc::new(Mutex::new(None));
        let fail_srv = Arc::clone(&fail_cap);
        let cap_results: Arc<Mutex<BTreeMap<String, Value>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let cap_res_srv = Arc::clone(&cap_results);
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
                        sw_names::MACHINE_TRANSFER_V1,
                        sw_names::MACHINE_CREATE_V1,
                        sw_names::MACHINE_DELETE_V1,
                        sw_names::WORKSPACE_SYNC_V1,
                        sw_names::WORKSPACE_PATCH_V1,
                        sw_names::OFFLOAD_RUN_V1,
                        sw_names::WORKSPACE_GIT_OBSERVE_V1,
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
                        sw_names::MACHINE_TRANSFER_V1,
                        sw_names::MACHINE_CREATE_V1,
                        sw_names::MACHINE_DELETE_V1,
                        sw_names::WORKSPACE_SYNC_V1,
                        sw_names::WORKSPACE_PATCH_V1,
                        sw_names::OFFLOAD_RUN_V1,
                        sw_names::WORKSPACE_GIT_OBSERVE_V1,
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
                    let should_fail = {
                        let mut guard = fail_srv.lock().expect("lock");
                        match guard.as_mut() {
                            Some((target_cap, skip)) if *target_cap == cap => {
                                if *skip == 0 {
                                    true
                                } else {
                                    *skip -= 1;
                                    false
                                }
                            }
                            _ => false,
                        }
                    };
                    if should_fail {
                        let err_body = json!({
                            "contract_version": 9,
                            "error": {
                                "code": "failed",
                                "reason": "SW_MOCK_FAILED",
                                "message": format!("injected failure for {cap}")
                            }
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
                            err_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        continue;
                    }
                    let mut rec: Value = serde_json::from_str(include_str!(
                        "../../../contract/samples/kernel-operation-start-settled.json"
                    ))
                    .expect("op fixture");
                    rec["id"] = json!(op_id);
                    rec["capability"] = json!(cap);
                    rec["arguments"] = args_val;
                    rec["intent"]["key"] = json!(key);
                    rec["result"] = if let Some(custom) =
                        cap_res_srv.lock().expect("lock").get(&cap).cloned()
                    {
                        custom
                    } else {
                        json!({ "status": 0, "stdout": "ok\n", "stderr": "" })
                    };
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
            fail_cap,
            cap_results,
            handle: Some(handle),
        }
    }

    pub(crate) fn captured_intents(&self) -> Vec<(String, Value)> {
        self.captured.lock().expect("lock").clone()
    }

    pub(crate) fn fail_capability_after(&self, cap: &str, skip: usize) {
        *self.fail_cap.lock().expect("lock") = Some((cap.to_owned(), skip));
    }

    pub(crate) fn set_exec_result(&self, result: Value) {
        self.set_capability_result(sw_names::MACHINE_EXEC_V1, result);
    }

    pub(crate) fn set_capability_result(&self, cap: &str, result: Value) {
        self.cap_results
            .lock()
            .expect("lock")
            .insert(cap.to_owned(), result);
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
