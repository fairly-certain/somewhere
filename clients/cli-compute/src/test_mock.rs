//! Minimal `#[cfg(test)]` Unix HTTP mock daemon serving exact capability schemas so tests
//! can verify strict client-side schema validation and submitted intent payloads without
//! modifying `clients/core/src/fake.rs`.

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use serde_json::{Value, json};
use sw_client_cli_core::context::DaemonPaths;

pub(crate) struct SchemaMockDaemon {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    pub(crate) submitted: Arc<Mutex<Vec<Value>>>,
    pub(crate) paths: DaemonPaths,
}

#[cfg(test)]
impl SchemaMockDaemon {
    pub(crate) fn start(dir: &Path, schemas: &[(&str, Value)], machines_rows: Value) -> Self {
        Self::start_with_exec_result(dir, schemas, machines_rows, None)
    }

    pub(crate) fn start_with_exec_result(
        dir: &Path,
        schemas: &[(&str, Value)],
        machines_rows: Value,
        exec_result: Option<Value>,
    ) -> Self {
        Self::start_with_exec_evidence(dir, schemas, machines_rows, exec_result, None)
    }

    pub(crate) fn start_with_exec_evidence(
        dir: &Path,
        schemas: &[(&str, Value)],
        machines_rows: Value,
        exec_result: Option<Value>,
        stdout: Option<(&'static str, String)>,
    ) -> Self {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut daemon_doc: Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("contract/samples/kernel-view-daemon.json"))
                .expect("daemon sample"),
        )
        .expect("parse daemon");
        let daemon_id = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R1";
        let epoch = 1i64;
        daemon_doc["arguments"] = json!({"daemon": daemon_id});
        daemon_doc["cursor"] = json!(format!("{daemon_id}:{epoch}:1"));
        if let Some(row) = daemon_doc["rows"].get_mut(0) {
            row["key"] = json!(daemon_id);
            row["source"] = json!(daemon_id);
            row["current"]["daemon"] = json!(daemon_id);
            row["current"]["epoch"] = json!(epoch);
            row["current"]["build"] = json!("swd test-1");
            row["current"]["contract_version"] = json!(9);
        }
        let op_template: Value = serde_json::from_str(
            &std::fs::read_to_string(
                root.join("contract/samples/kernel-operation-start-accepted.json"),
            )
            .expect("op sample"),
        )
        .expect("parse op");
        let mut machines_doc: Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("contract/samples/kernel-view-machines.json"))
                .expect("machines sample"),
        )
        .expect("parse machines");
        machines_doc["rows"] = machines_rows;

        let mut schema_map = HashMap::new();
        let mut reg_rows = Vec::new();
        for (cap, schema) in schemas {
            let digest = sw_digest::digest::<sw_digest::Schema>(&schema.to_string())
                .expect("schema digest")
                .to_string();
            schema_map.insert(digest.clone(), schema.clone());
            reg_rows.push(json!({
                "availability": { "available": true, "decision": "allow", "supported": true },
                "bundle": "builtin@test",
                "bundle_digest": "sha256:c93fb3159b60e2ab03ffc69eea9fb16614a72ab2a86b14a782695abb6cdab08f",
                "capability": cap,
                "effect": "non_replayable",
                "generation": { "registry": 36 },
                "host": "compiled",
                "instance": "local",
                "leases": [],
                "max_result_bytes": 4096,
                "prerequisites": [],
                "restart_limit": 5,
                "schema_in": digest,
                "schema_out": digest,
                "selection": { "use_when": "test", "avoid_when": "none" },
                "summary": "test",
                "views_to_read_first": [],
                "visibility": "shared"
            }));
        }
        let mut reg_doc: Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("contract/samples/kernel-view-registry.json"))
                .expect("reg sample"),
        )
        .expect("parse reg");
        reg_doc["rows"] = Value::Array(reg_rows);

        let state_dir = dir.join("state");
        let sock_path = dir.join("sw.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock sock");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let submitted = Arc::new(Mutex::new(Vec::new()));
        let submitted_bg = submitted.clone();
        let sock_wake = sock_path.clone();

        let handle = std::thread::spawn(move || {
            let mut seq = 0usize;
            while !stop_bg.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let Some((method, target, body)) = read_http(&mut stream) else {
                    continue;
                };
                let path = target.split('?').next().unwrap_or(&target);
                let (status, headers, resp_body) = match (method.as_str(), path) {
                    ("GET", "/v1/daemon") => (200, vec![], daemon_doc.to_string()),
                    ("GET", "/v1/views/registry") => (200, vec![], reg_doc.to_string()),
                    ("GET", "/v1/views/machines") => (200, vec![], machines_doc.to_string()),
                    ("GET", "/v1/views/evidence") if stdout.is_some() => {
                        let (id, value) = stdout.as_ref().expect("retained stdout");
                        let query = target.split_once('?').expect("evidence query").1;
                        assert!(
                            query
                                .split('&')
                                .any(|kv| kv.strip_prefix("ref=") == Some(*id))
                        );
                        assert!(query.split('&').any(|kv| kv == "selector=%2Fstdout"));
                        (
                            200,
                            vec![],
                            json!({
                                "contract_version":9,
                                "cursor":format!("{daemon_id}:{epoch}:2"),
                                "rows":[{"selector":"/stdout","value":value}]
                            })
                            .to_string(),
                        )
                    }
                    ("GET", p) if p.starts_with("/v1/schemas/") => {
                        let raw = p.trim_start_matches("/v1/schemas/");
                        let decoded = raw.replace("%3A", ":").replace("%3a", ":");
                        match schema_map.get(&decoded) {
                            Some(s) => (
                                200,
                                vec![],
                                json!({
                                    "contract_version": 9,
                                    "digest": decoded,
                                    "dialect": "https://json-schema.org/draft/2020-12/schema",
                                    "schema": s,
                                    "limits": {
                                        "max_bytes": 65536,
                                        "max_depth": 32,
                                        "max_validate_ms": 100,
                                        "remote_refs": false
                                    }
                                })
                                .to_string(),
                            ),
                            None => (
                                404,
                                vec![],
                                json!({"error": {"code": "NOT_FOUND"}}).to_string(),
                            ),
                        }
                    }
                    ("POST", "/v1/intents") => {
                        let intent: Value = serde_json::from_slice(&body).expect("intent json");
                        seq += 1;
                        submitted_bg.lock().expect("lock").push(intent.clone());
                        let mut op = op_template.clone();
                        op["id"] = json!(format!("op_01M6GZ0NM81S1D9JQ8GS4G{seq:04}"));
                        op["capability"] = intent["capability"].clone();
                        op["arguments"] = intent["arguments"].clone();
                        op["intent"]["key"] = intent["key"].clone();
                        op["authority"] = json!({"daemon": daemon_id, "epoch": epoch});
                        if intent["capability"] == sw_names::MACHINE_EXEC_V1
                            && let Some(ref res_val) = exec_result
                        {
                            op["state"] = json!("succeeded");
                            op["terminal"] = json!(true);
                            op["result"] = res_val.clone();
                        }
                        (202, vec![("Sw-Intent-Outcome", "new")], op.to_string())
                    }
                    ("GET", p) if p.starts_with("/v1/operations/") => {
                        let id = p.trim_start_matches("/v1/operations/");
                        let mut op = op_template.clone();
                        op["id"] = json!(id);
                        op["authority"] = json!({"daemon":daemon_id,"epoch":epoch});
                        op["state"] = json!("succeeded");
                        op["terminal"] = json!(true);
                        if let Some(ref res_val) = exec_result {
                            op["result"] = res_val.clone();
                        }
                        (200, vec![], op.to_string())
                    }
                    _ => (
                        404,
                        vec![],
                        json!({"error": {"code": "UNKNOWN"}}).to_string(),
                    ),
                };
                write_http(&mut stream, status, &headers, resp_body.as_bytes());
            }
            let _ = std::fs::remove_file(&sock_wake);
        });

        Self {
            stop,
            handle: Some(handle),
            submitted,
            paths: DaemonPaths {
                socket: sock_path,
                store: state_dir.join("client.sqlite"),
                intents: state_dir.join("intents"),
                state_dir,
                context_name: "default".to_owned(),
                explicit_context: None,
            },
        }
    }

    pub(crate) fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = std::os::unix::net::UnixStream::connect(&self.paths.socket);
        if let Some(h) = self.handle.take() {
            h.join().expect("schema mock daemon");
        }
    }
}

impl Drop for SchemaMockDaemon {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = std::os::unix::net::UnixStream::connect(&self.paths.socket);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_http(stream: &mut std::os::unix::net::UnixStream) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().ok()?;
        }
    }
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Some((
        method,
        target,
        buf[header_end..header_end + content_len].to_vec(),
    ))
}

fn write_http(
    stream: &mut std::os::unix::net::UnixStream,
    status: u16,
    extra: &[(&str, &str)],
    body: &[u8],
) {
    let reason = if status == 202 {
        "Accepted"
    } else if status == 200 {
        "OK"
    } else {
        "Not Found"
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}
