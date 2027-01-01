//! Federation gate tests ported from Go:
//! - `tools/internal/gates/peers_test.go` (1 test)
//! - `tools/internal/gates/proxy_test.go` (3 tests)
//! - `tools/internal/gates/replication_test.go` (4 tests)
//! - `tools/internal/gates/children_test.go` (2 tests)
//! - `tools/internal/gates/convergence_test.go` (2 tests)

use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead as _, BufReader};
use std::path::Path;
use std::process::{Child, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sw_contract::{
    CONTRACT_VERSION, CoverageEntry, CoverageEntryStatus, ErrorCode, ErrorResponse, Operation,
    OperationState, OutputFrame, OutputFrameKind, ReplicationPage, ReplicationSnapshot, View,
};
use sw_gates::cli::{cli_binary, cli_env, ensure_gate_config, run_binary, run_cli};
use sw_gates::harness::{ENV_SWD_HARNESS, Harness, require_binary};
use sw_gates::pair::{FAKE_SUFFIX, FakeNode, Pair, PairSide};
use sw_gates::wait::{EventStream, wait_for, wait_for_every, wait_until};
use sw_names::{HOST_UPGRADE_V1, KERNEL_DELEGATION_PROXY_V1, MACHINE_START_V1};
use sw_tools_core::process::{CommandSpec, build_command, kill_group};
use sw_tools_core::time::{monotonic_elapsed, now_utc};
use tempfile::TempDir;

const APPROVALS_WITHOUT: &str = "\
- {principal: \"*@*\", action: \"kernel.daemon.enroll.v1\", resources: [\"*\"], scope: user}
- {principal: \"*@*\", action: \"kernel.daemon.revoke.v1\", resources: [\"*\"], scope: user}
";

const WORKFLOW_APPROVALS: &str = "\
- {principal: \"*@*\", action: \"kernel.daemon.enroll.v1\", resources: [\"*\"], scope: user}
- {principal: \"*@*\", action: \"kernel.daemon.revoke.v1\", resources: [\"*\"], scope: user}
- {principal: \"*@*\", action: \"machine.*\", resources: [\"*\"], scope: user}
- {principal: \"*@*\", action: \"workflow.*\", resources: [\"*\"], scope: user}
";

const LIVE_CONVERGENCE: &str =
    "updates:\n  experimental_convergence: true\n  live_convergence: true\n";
const SIMULATED_CONVERGENCE: &str = "updates:\n  experimental_convergence: true\n";

const CONVERGE_APPROVALS: &str = "\
- {principal: \"*@*\", action: \"kernel.daemon.enroll.v1\", resources: [\"*\"], scope: user}
- {principal: \"*@*\", action: \"kernel.daemon.revoke.v1\", resources: [\"*\"], scope: user}
- {principal: \"*@*\", action: \"machine.*\", resources: [\"*\"], scope: user}
- {principal: \"*@*\", action: \"host.upgrade.v1\", resources: [\"*\"], scope: user}
- {principal: \"*@*\", action: \"release.quarantine.v1\", resources: [\"*\"], scope: user}
";

const FAKE_UPDATER: &str = r#"#!/bin/sh
v=""; prev=""
for a in "$@"; do
  if [ "$prev" = "--version" ]; then v="$a"; fi
  prev="$a"
done
dir="$HOME/.local/share/somewhere/releases/$v-gate"
mkdir -p "$dir"
printf '{"channel":"stable","schema_version":2,"version":"%s"}' "$v" > "$dir/release-manifest.json"
printf '%s\n' "$*" >> "$HOME/updater-calls.log"
printf '{"version":"%s","active_path":"%s/.local/bin/sw","release_dir":"%s","staged":true}\n' "$v" "$HOME" "$dir"
"#;

#[derive(Debug, Deserialize)]
struct PeerRow {
    daemon: String,
    epoch: i64,
    node: String,
    #[serde(default)]
    roles: Vec<String>,
    #[serde(default)]
    address: String,
    #[serde(default, rename = "self")]
    is_self: bool,
    #[serde(default)]
    revoked_at: String,
    #[serde(default)]
    quarantined: Option<QuarantinedClaim>,
}

#[derive(Debug, Deserialize)]
struct QuarantinedClaim {
    claimed: String,
    held_by: String,
    presented: String,
}

#[derive(Debug, Deserialize)]
struct JournalEntry {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    intent: String,
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = kill_group(&mut child, Duration::from_secs(5));
        }
    }
}

fn canonical_json(value: &Value, out: &mut String) {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            out.push_str(&serde_json::to_string(value).expect("serialize JSON primitive"));
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical_json(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, (k, v)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).expect("serialize JSON key"));
                out.push(':');
                canonical_json(v, out);
            }
            out.push('}');
        }
    }
}

fn digest_of(value: &Value) -> String {
    let mut canonical = String::new();
    canonical_json(value, &mut canonical);
    let sum = Sha256::digest(canonical.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in sum {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    format!("sha256:{hex}")
}

fn temp_dir(prefix: &str) -> TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir()
        .unwrap_or_else(|e| panic!("tempdir {prefix}: {e}"))
}

fn daemon_id(h: &Harness) -> String {
    let view = h.daemon();
    assert_eq!(
        view.rows.len(),
        1,
        "the daemon View has rows {:?}",
        view.rows
    );
    let key = view.rows[0]
        .get("key")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(key.starts_with("dmn_"), "the daemon row's key is {key:?}");
    key.to_owned()
}

fn schema_in(h: &Harness, capability: &str) -> String {
    let bin = require_binary(ENV_SWD_HARNESS).unwrap_or_else(|| panic!("{ENV_SWD_HARNESS} unset"));
    let env = vec![("HOME".to_owned(), h.home.display().to_string())];
    let config_str = h.config.display().to_string();
    let out = run_binary(
        &bin,
        None,
        &env,
        &["--print-registry", "--config", &config_str],
        None,
        None,
    );
    assert!(out.success(), "--print-registry: {}", out.combined());
    let registry: Value = serde_json::from_str(&out.stdout)
        .unwrap_or_else(|e| panic!("--print-registry JSON: {e}\n{}", out.stdout));
    let rows = registry
        .get("rows")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("--print-registry missing rows: {}", out.stdout));
    for row in rows {
        if row.get("capability").and_then(Value::as_str) == Some(capability)
            && let Some(schema) = row.get("schema_in").and_then(Value::as_str)
        {
            return schema.to_owned();
        }
    }
    panic!("--print-registry lists no {capability}: {}", out.stdout);
}

fn pair_fake(name: &str) -> String {
    format!(
        "instances:\n  - id: fake\n    kind: fake\n    configuration:\n      resources:\n        - {{name: {name}}}\n"
    )
}

fn enrol_pair(p: &Pair) -> (String, String) {
    let id_a = daemon_id(&p.a);
    let id_b = daemon_id(&p.b);
    let intents = temp_dir("enrol-");
    for h in [&p.a, &p.b] {
        let r = run_cli(
            h,
            intents.path(),
            &[
                "daemon",
                "enroll",
                "--role",
                "authority",
                "--role",
                "catalogue",
            ],
        );
        assert!(r.success(), "forge daemon enroll: {}", r.combined());
    }
    let sides = [(&p.a, &p.tailnet.nodes[1]), (&p.b, &p.tailnet.nodes[0])];
    for (h, node) in sides {
        let peer_addr = format!("{}:{}", node.name, node.port);
        let r = run_cli(
            h,
            intents.path(),
            &[
                "daemon",
                "enroll",
                "--peer",
                &peer_addr,
                "--role",
                "authority",
                "--role",
                "catalogue",
            ],
        );
        assert!(
            r.success(),
            "forge daemon enroll --peer {peer_addr}: {}",
            r.combined()
        );
    }
    (id_a, id_b)
}

fn try_relay_pair(
    test_name: &str,
    mut a: PairSide,
    mut b: PairSide,
) -> Option<(Pair, String, String)> {
    a.config = format!("{}{}", pair_fake("int-9313"), a.config);
    b.config = format!(
        "instances:\n  - id: fake\n    kind: fake\n    configuration:\n      resources:\n        - {{name: int-9299}}\n        - {{name: int-9300}}\n{}",
        b.config
    );
    let p = Pair::try_start_sides(test_name, a, b)?;
    let (id_a, id_b) = enrol_pair(&p);
    wait_machine(
        &p.a,
        "fake/int-9299",
        Duration::from_secs(20),
        "replicated",
        |row, _| row.get("owner").and_then(Value::as_str) == Some(id_b.as_str()),
    );
    Some((p, id_a, id_b))
}

fn peers_of(h: &Harness) -> Vec<PeerRow> {
    let intents = temp_dir("peers-");
    let r = run_cli(h, intents.path(), &["daemon", "peers", "-o", "json"]);
    assert!(r.success(), "forge daemon peers: {}", r.combined());
    #[derive(Deserialize)]
    struct PeersView {
        #[serde(default)]
        rows: Vec<PeerRow>,
    }
    let view: PeersView = serde_json::from_str(&r.stdout)
        .unwrap_or_else(|e| panic!("forge daemon peers -o json: {e}\n{}", r.stdout));
    view.rows
}

fn daemon_rows(h: &Harness) -> BTreeMap<String, Value> {
    let (status, data) = h
        .do_request("GET", "/v1/views/daemon", None)
        .unwrap_or_else(|e| panic!("GET /v1/views/daemon: {e}"));
    assert_eq!(
        status,
        200,
        "GET /v1/views/daemon: {status} {}",
        String::from_utf8_lossy(&data)
    );
    let view: View = serde_json::from_slice(&data).expect("decode daemon View");
    let mut rows = BTreeMap::new();
    for row in view.rows {
        let value = Value::Object(row);
        if let Some(key) = value.get("key").and_then(Value::as_str) {
            rows.insert(key.to_owned(), value);
        }
    }
    rows
}

fn wait_row<F>(h: &Harness, daemon: &str, limit: Duration, what: &str, mut ok: F) -> Value
where
    F: FnMut(&Value) -> bool,
{
    let mut row = None;
    let found = wait_for_every(limit, Duration::from_millis(100), || {
        row = daemon_rows(h).get(daemon).cloned();
        row.as_ref().is_some_and(&mut ok)
    });
    if !found {
        let logged = std::fs::read_to_string(&h.log).unwrap_or_default();
        panic!(
            "the daemon View's row of {daemon} was not {what} within {limit:?}: {row:?}\nthe View: {:?}\nthe log:\n{logged}",
            daemon_rows(h)
        );
    }
    row.expect("row found")
}

fn catalogue(h: &Harness) -> View {
    let (status, data) = h
        .do_request("GET", "/v1/views/machines", None)
        .unwrap_or_else(|e| panic!("GET /v1/views/machines: {e}"));
    assert_eq!(
        status,
        200,
        "GET /v1/views/machines: {status} {}",
        String::from_utf8_lossy(&data)
    );
    serde_json::from_slice(&data).unwrap_or_else(|e| {
        panic!(
            "the machines View does not decode: {e}\n{}",
            String::from_utf8_lossy(&data)
        )
    })
}

fn machine_row(view: &View, machine: &str) -> Option<Value> {
    for row in &view.rows {
        let value = Value::Object(row.clone());
        if value.pointer("/current/machine").and_then(Value::as_str) == Some(machine) {
            return Some(value);
        }
    }
    None
}

fn source_coverage<'a>(view: &'a View, source: &str) -> Option<&'a CoverageEntry> {
    view.coverage.iter().find(|entry| entry.source == source)
}

fn wait_machine<F>(h: &Harness, machine: &str, limit: Duration, what: &str, mut ok: F) -> Value
where
    F: FnMut(&Value, &View) -> bool,
{
    let mut last_view = None;
    let mut last_row = None;
    let found = wait_for_every(limit, Duration::from_millis(100), || {
        let view = catalogue(h);
        let row = machine_row(&view, machine);
        let matched = row.as_ref().is_some_and(|r| ok(r, &view));
        last_view = Some(view);
        last_row = row;
        matched
    });
    if !found {
        let logged = std::fs::read_to_string(&h.log).unwrap_or_default();
        let coverage = last_view.map(|v| v.coverage).unwrap_or_default();
        panic!(
            "the machines View's row of {machine} was not {what} within {limit:?}: {last_row:?}\ncoverage: {coverage:?}\nthe log:\n{logged}"
        );
    }
    last_row.expect("machine row found")
}

fn within<F>(limit: Duration, what: &str, ok: F) -> Duration
where
    F: FnMut() -> bool,
{
    let started = monotonic_elapsed();
    wait_until(
        limit,
        ok,
        &format!("{what} did not happen within {limit:?}"),
    );
    monotonic_elapsed().saturating_sub(started)
}

fn operation_at(h: &Harness, id: &str) -> (u16, Option<Operation>) {
    let (status, data) = h
        .do_request("GET", &format!("/v1/operations/{id}"), None)
        .unwrap_or_else(|e| panic!("GET /v1/operations/{id}: {e}"));
    if status == 200 {
        let op: Operation = serde_json::from_slice(&data).unwrap_or_else(|e| {
            panic!(
                "GET /v1/operations/{id} does not decode: {e}\n{}",
                String::from_utf8_lossy(&data)
            )
        });
        (status, Some(op))
    } else {
        (status, None)
    }
}

fn wake(h: &Harness, authority: &str, key: &str, machine: &str) -> (u16, Vec<u8>) {
    let arguments = json!({"machine": machine});
    let digest = digest_of(&arguments);
    let body = json!({
        "contract_version": CONTRACT_VERSION,
        "key": key,
        "capability": MACHINE_START_V1,
        "schema": schema_in(h, MACHINE_START_V1),
        "authority": authority,
        "arguments": arguments,
        "payload_digest": digest,
    });
    h.do_request("POST", "/v1/intents", Some(&body))
        .unwrap_or_else(|e| panic!("POST /v1/intents wake {key}: {e}"))
}

fn relayed(p: &Pair, id_a: &str, id_b: &str, key: &str, machine: &str) -> Operation {
    let (status, data) = wake(&p.a, id_a, key, machine);
    let op: Operation = serde_json::from_slice(&data).unwrap_or_else(|e| {
        panic!(
            "the wake at A was not carried to B: {status} {e} {}",
            String::from_utf8_lossy(&data)
        )
    });
    assert!(
        status == 202 && op.authority.daemon.as_str() == id_b,
        "the wake at A was not carried to B: {status} {}",
        String::from_utf8_lossy(&data)
    );
    op
}

fn decision_rows(h: &Harness) -> Vec<Value> {
    let (status, data) = h
        .do_request("GET", "/v1/views/decisions", None)
        .unwrap_or_else(|e| panic!("GET /v1/views/decisions: {e}"));
    assert_eq!(
        status,
        200,
        "GET /v1/views/decisions: {status} {}",
        String::from_utf8_lossy(&data)
    );
    let view: Value = serde_json::from_slice(&data).unwrap_or_else(|e| {
        panic!(
            "the decisions View: {e}\n{}",
            String::from_utf8_lossy(&data)
        )
    });
    view.get("rows")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn own_ticket(machine: &str) -> String {
    format!(
        "layer: ceiling\nversion: 1\nstatements:\n  - {{id: own-ticket, when: {{action: \"machine.*\", resources: [\"{machine}\"]}}, effect: allow}}\n"
    )
}

fn granted(h: &Harness, run: &str) -> (String, String) {
    let intents = temp_dir("grant-");
    let r = run_cli(
        h,
        intents.path(),
        &[
            "agent",
            "grant",
            "--ceiling",
            "own-ticket",
            "--expires",
            "1h",
            "--run",
            run,
        ],
    );
    assert!(r.success(), "forge agent grant {run}: {}", r.combined());
    let parsed: Value = serde_json::from_str(&r.stdout)
        .unwrap_or_else(|e| panic!("forge agent grant JSON: {e}\n{}", r.stdout));
    let granted_by = parsed
        .pointer("/delegation/granted_by")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let expires = parsed
        .pointer("/delegation/expires")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    assert!(
        !granted_by.is_empty(),
        "forge agent grant {run}: {}",
        r.stdout
    );
    (granted_by, expires)
}

fn host_short() -> String {
    let output = run_binary(Path::new("hostname"), None, &[], &[], None, None);
    assert!(output.success(), "hostname: {}", output.combined());
    let name = output.stdout.trim();
    name.split('.').next().unwrap_or(name).to_ascii_lowercase()
}

fn run_wake(
    h: &Harness,
    authority: &str,
    run: &str,
    granted_by: &str,
    expires: &str,
    key: &str,
    machine: &str,
) -> (u16, Vec<u8>) {
    let arguments = json!({"machine": machine});
    let digest = digest_of(&arguments);
    let user = std::env::var("USER").unwrap_or_default();
    let body = json!({
        "contract_version": CONTRACT_VERSION,
        "key": key,
        "capability": MACHINE_START_V1,
        "schema": schema_in(h, MACHINE_START_V1),
        "authority": authority,
        "principal": run,
        "arguments": arguments,
        "payload_digest": digest,
        "delegation": {
            "for": format!("{user}@{}", host_short()),
            "ceiling": "own-ticket",
            "expires": expires,
            "granted_by": granted_by,
        },
    });
    h.do_request("POST", "/v1/intents", Some(&body))
        .unwrap_or_else(|e| panic!("POST /v1/intents run wake {key}: {e}"))
}

fn append_log(h: &Harness, machine: &str, component: &str, lines: &[&str]) {
    let body = json!({
        "machine": machine,
        "component": component,
        "lines": lines,
    });
    let (status, data) = h
        .control_do("POST", "/output", Some(&body))
        .unwrap_or_else(|e| panic!("POST /output: {e}"));
    assert_eq!(
        status,
        200,
        "the control socket appended no lines: {status} {}",
        String::from_utf8_lossy(&data)
    );
}

fn submit_workflow(
    h: &Harness,
    self_id: &str,
    key: &str,
    authority: &str,
    machine: &str,
) -> Operation {
    let arguments = json!({"authority": authority, "machine": machine});
    let digest = digest_of(&arguments);
    let body = json!({
        "contract_version": CONTRACT_VERSION,
        "key": key,
        "capability": "workflow.remote.v1",
        "schema": schema_in(h, "workflow.remote.v1"),
        "authority": self_id,
        "arguments": arguments,
        "payload_digest": digest,
    });
    let (status, data) = h
        .do_request("POST", "/v1/intents", Some(&body))
        .unwrap_or_else(|e| panic!("POST /v1/intents workflow.remote.v1: {e}"));
    assert_eq!(
        status,
        202,
        "workflow.remote.v1 at A: {status} {}",
        String::from_utf8_lossy(&data)
    );
    serde_json::from_slice(&data).unwrap_or_else(|e| {
        panic!(
            "workflow.remote.v1 decode: {e}\n{}",
            String::from_utf8_lossy(&data)
        )
    })
}

fn carrier(h: &Harness, parent: &str) -> Option<Operation> {
    let (_, op) = operation_at(h, parent);
    let op = op?;
    for child in &op.children {
        if child.key == "wake"
            && let Some(id) = child.id.as_ref()
            && let (_, Some(record)) = operation_at(h, id.as_str())
        {
            return Some(record);
        }
    }
    None
}

fn carried(h: &Harness, id: &str) -> bool {
    let mut stream: EventStream = match h.open_stream_with_timeout(
        &format!("/v1/operations/{id}/events"),
        Duration::from_secs(10),
        Duration::from_millis(800),
    ) {
        Ok(s) => s,
        Err(e) => panic!("open stream for {id}: {e}"),
    };
    let (tx, rx) = mpsc::channel();
    thread::scope(|scope| {
        let reader = scope.spawn(move || {
            while let Ok(Some(ev)) = stream.next_event() {
                if !ev.name.is_empty() && tx.send(ev.data).is_err() {
                    break;
                }
            }
        });
        let mut found = false;
        while let Ok(data) = rx.recv_timeout(Duration::from_millis(500)) {
            if let Ok(entry) = serde_json::from_str::<JournalEntry>(&data)
                && entry.kind == "admitted"
                && entry.intent == "proxied"
            {
                found = true;
                break;
            }
        }
        drop(rx);
        let _ = reader.join();
        found
    })
}

fn starts_at(h: &Harness) -> i64 {
    let (status, data) = h
        .control_do("GET", "/ledger?instance=fake", None)
        .unwrap_or_else(|e| panic!("GET /ledger: {e}"));
    assert_eq!(
        status,
        200,
        "the ledger: {status} {}",
        String::from_utf8_lossy(&data)
    );
    let parsed: Value = serde_json::from_slice(&data)
        .unwrap_or_else(|e| panic!("the ledger JSON: {e}\n{}", String::from_utf8_lossy(&data)));
    parsed
        .pointer("/effects/start")
        .and_then(Value::as_i64)
        .unwrap_or(0)
}

fn unsettled_str(state: &str) -> bool {
    matches!(state, "accepted" | "running" | "waiting" | "completing")
}

fn converge_pair(test_name: &str, peer_config: &str) -> Option<(Pair, String, String)> {
    let mut executables = BTreeMap::new();
    executables.insert(".local/bin/sw".to_owned(), FAKE_UPDATER.to_owned());
    let p = Pair::try_start_sides(
        test_name,
        PairSide {
            config: LIVE_CONVERGENCE.to_owned(),
            approvals: Some(CONVERGE_APPROVALS.to_owned()),
            ..PairSide::default()
        },
        PairSide {
            config: peer_config.to_owned(),
            approvals: Some(CONVERGE_APPROVALS.to_owned()),
            executables,
            ..PairSide::default()
        },
    )?;
    let (id_a, id_b) = enrol_pair(&p);
    wait_row(&p.a, &id_b, Duration::from_secs(20), "answering", |row| {
        row.get("reachable") == Some(&Value::Bool(true))
    });
    Some((p, id_a, id_b))
}

fn upgrade_peer(p: &Pair, id_a: &str, id_b: &str, key: &str) -> Value {
    let arguments = json!({
        "target_version": "v0.47.0",
        "host": id_b,
        "dry_run": true,
    });
    let digest = digest_of(&arguments);
    let body = json!({
        "contract_version": CONTRACT_VERSION,
        "key": key,
        "capability": HOST_UPGRADE_V1,
        "schema": schema_in(&p.a, HOST_UPGRADE_V1),
        "authority": id_a,
        "arguments": arguments,
        "payload_digest": digest,
    });
    let (status, data) =
        p.a.do_request("POST", "/v1/intents", Some(&body))
            .unwrap_or_else(|e| panic!("host.upgrade.v1 at A: {e}"));
    assert!(
        status == 202 || status == 200,
        "host.upgrade.v1 at A: {status} {}",
        String::from_utf8_lossy(&data)
    );
    let accepted: Operation = serde_json::from_slice(&data).unwrap_or_else(|e| {
        panic!(
            "host.upgrade.v1 at A answered {}: {e}",
            String::from_utf8_lossy(&data)
        )
    });
    let mut settled = Value::Null;
    within(
        Duration::from_secs(30),
        "host.upgrade.v1 settling at A",
        || {
            let Ok((st, raw)) = p.a.do_request(
                "GET",
                &format!("/v1/operations/{}", accepted.id.as_str()),
                None,
            ) else {
                return false;
            };
            if st != 200 {
                return false;
            }
            let Ok(parsed) = serde_json::from_slice::<Value>(&raw) else {
                return false;
            };
            let is_done = {
                let state = parsed.get("state").and_then(Value::as_str).unwrap_or("");
                !unsettled_str(state)
            };
            settled = parsed;
            is_done
        },
    );
    settled
}

// ---------------------------------------------------------------------------
// peers_test.go (1 test)
// ---------------------------------------------------------------------------

#[test]
fn test_pair_enrols_refuses_a_duplicate_identity_and_revokes() {
    let Some(p) = Pair::try_start("pair-enrol-duplicate-revoke") else {
        return;
    };
    let node_a = p.tailnet.nodes[0].clone();
    let node_b = p.tailnet.nodes[1].clone();
    let id_a = daemon_id(&p.a);
    let id_b = daemon_id(&p.b);
    let intents = temp_dir("peers-enrol-");

    for h in [&p.a, &p.b] {
        let r = run_cli(
            h,
            intents.path(),
            &[
                "daemon",
                "enroll",
                "--role",
                "authority",
                "--role",
                "catalogue",
            ],
        );
        assert!(
            r.success() && r.stdout.starts_with("Enrolled "),
            "forge daemon enroll: {}",
            r.combined()
        );
    }

    let enrol_b = run_cli(
        &p.a,
        intents.path(),
        &[
            "daemon",
            "enroll",
            "--peer",
            &format!("forge-b:{}", node_b.port),
            "--role",
            "authority",
            "--role",
            "catalogue",
        ],
    );
    assert!(
        enrol_b.success()
            && enrol_b.stdout.contains(&format!(
                "Enrolled {id_b}: epoch 1, tailscale:{}",
                node_b.id
            )),
        "A enrols B: {}",
        enrol_b.combined()
    );

    let enrol_a = run_cli(
        &p.b,
        intents.path(),
        &[
            "daemon",
            "enroll",
            "--peer",
            &format!("{}:{}", node_a.name, node_a.port),
            "--role",
            "authority",
            "--role",
            "catalogue",
        ],
    );
    assert!(
        enrol_a.success() && enrol_a.stdout.contains(&format!("tailscale:{}", node_a.id)),
        "B enrols A: {}",
        enrol_a.combined()
    );

    let listed = run_cli(&p.a, intents.path(), &["daemon", "peers"]);
    assert!(
        listed.success()
            && listed
                .stdout
                .contains(&format!("This daemon: {id_a}, enrolled"))
            && listed.stdout.contains(&id_b),
        "forge daemon peers on A: {}",
        listed.combined()
    );

    let rows = peers_of(&p.a);
    assert_eq!(
        rows.len(),
        2,
        "A's peers View holds {} rows, want itself and B: {rows:?}",
        rows.len()
    );
    for row in &rows {
        if row.daemon == id_a {
            assert!(row.is_self && row.node == node_a.id, "A's own row: {row:?}");
        } else if row.daemon == id_b {
            assert!(
                !row.is_self
                    && row.node == node_b.id
                    && row.epoch == 1
                    && row.address == node_b.name
                    && row.roles.len() == 2,
                "B's row on A: {row:?}"
            );
        } else {
            panic!("an unexpected row: {row:?}");
        }
    }

    for (h, peer) in [(&p.a, id_b.as_str()), (&p.b, id_a.as_str())] {
        wait_row(
            h,
            peer,
            Duration::from_secs(10),
            "answering with a current heartbeat",
            |row| {
                row.get("reachable") == Some(&Value::Bool(true))
                    && row.get("daemon_health").and_then(Value::as_str) == Some("ok")
                    && row.get("owner_freshness").and_then(Value::as_str) == Some("current")
                    && row.get("last_seen").is_some_and(|v| !v.is_null())
            },
        );
    }

    let own = daemon_rows(&p.a)
        .get(&id_a)
        .cloned()
        .expect("A's own daemon View row");
    assert!(
        own.get("daemon_health").and_then(Value::as_str) == Some("ok")
            && own.get("owner").and_then(Value::as_str) == Some(id_a.as_str())
            && own.get("last_seen").is_some_and(|v| !v.is_null()),
        "A's own daemon View row: {own:?}"
    );

    let client = p.tailnet.client().expect("tailnet client");
    let stranger = FakeNode {
        id: "nStranger1CNTRL".to_owned(),
        name: format!("forge-c.{FAKE_SUFFIX}"),
        login: "person@example.com".to_owned(),
        port: 0,
    };
    p.api_a.set_far(Some(stranger.clone()));
    let (status, body) = p
        .hello(&client, &node_a, &id_b)
        .unwrap_or_else(|e| panic!("duplicate claim hello: {e}"));
    assert_eq!(
        status,
        409,
        "a duplicate claim's hello: {status} {}",
        String::from_utf8_lossy(&body)
    );
    let refused: ErrorResponse = serde_json::from_slice(&body).expect("decode ErrorResponse");
    let identity = refused.error.identity.as_ref().unwrap_or_else(|| {
        panic!(
            "missing identity detail: {}",
            String::from_utf8_lossy(&body)
        )
    });
    assert!(
        refused.error.code == ErrorCode::DuplicateIdentity
            && refused.error.reason.as_deref() == Some("SW_IDENTITY_DUPLICATE")
            && identity.claimed.as_str() == id_b
            && identity.presented == "tailscale:nStranger1CNTRL"
            && identity.held_by == format!("tailscale:{}", node_b.id),
        "the duplicate claim's refusal: {}",
        String::from_utf8_lossy(&body)
    );

    p.api_a.set_far(Some(node_b.clone()));
    assert!(
        wait_for_every(Duration::from_secs(10), Duration::from_millis(100), || {
            let mut quarantined = 0usize;
            let mut held = 0usize;
            for row in peers_of(&p.a) {
                if row.daemon == id_b
                    && row.quarantined.as_ref().is_some_and(|q| {
                        q.claimed == id_b
                            && q.held_by == format!("tailscale:{}", node_b.id)
                            && q.presented == format!("tailscale:{}", stranger.id)
                    })
                    && row.node == stranger.id
                    && row.roles.is_empty()
                {
                    quarantined += 1;
                }
                if row.daemon == id_b
                    && row.quarantined.is_none()
                    && row.node == node_b.id
                    && row.revoked_at.is_empty()
                {
                    held += 1;
                }
            }
            quarantined == 1 && held == 1
        }),
        "A's peers View did not hold the quarantined claim beside B's row: {:?}",
        peers_of(&p.a)
    );

    wait_row(&p.a, &id_b, Duration::from_secs(10), "answering", |row| {
        row.get("reachable") == Some(&Value::Bool(true))
    });

    let revoked = run_cli(&p.a, intents.path(), &["daemon", "revoke", &id_b]);
    assert!(
        revoked.success() && revoked.stdout.starts_with(&format!("Revoked {id_b}")),
        "forge daemon revoke: {}",
        revoked.combined()
    );
    let again = run_cli(&p.a, intents.path(), &["daemon", "revoke", &id_b]);
    assert!(
        !again.success() && again.combined().contains("SW_REVOKE_DONE"),
        "a second revocation: {}",
        again.combined()
    );
    for row in peers_of(&p.a) {
        if row.daemon == id_b && row.quarantined.is_none() {
            assert!(
                !row.revoked_at.is_empty() && row.node == node_b.id,
                "B's row after its revocation: {row:?}"
            );
        }
    }
    wait_row(&p.a, &id_b, Duration::from_secs(5), "revoked", |row| {
        row.get("revoked") == Some(&Value::Bool(true))
    });
    let (status, body) = p
        .hello(&client, &node_a, &id_b)
        .unwrap_or_else(|e| panic!("revoked peer hello: {e}"));
    let body_text = String::from_utf8_lossy(&body);
    assert!(
        status == 409 && body_text.contains("SW_PEER_REVOKED"),
        "a revoked peer's hello: {status} {body_text}"
    );
    wait_row(&p.b, &id_a, Duration::from_secs(30), "unreachable", |row| {
        row.get("reachable") == Some(&Value::Bool(false))
    });
}

// ---------------------------------------------------------------------------
// proxy_test.go (3 tests)
// ---------------------------------------------------------------------------

/// A's replica keeps the journal after B has released the replicated bodies.
/// Only B can expand a spill. A must still serve the raw result if B goes away.
#[test]
fn test_a_reads_both_spilled_exec_streams_from_the_owner_after_replication() {
    let stdout = "€".repeat(1_000);
    let stderr = "err".repeat(900);
    let a = PairSide {
        config: pair_fake("here"),
        approvals: Some(WORKFLOW_APPROVALS.into()),
        ..PairSide::default()
    };
    let b = PairSide {
        config: format!(
            "instances:\n  - id: fake\n    kind: fake\n    configuration:\n      resources:\n        - {{name: there, state: running}}\n      guest:\n        - when: [emit]\n          stdout: '{stdout}'\n          stderr: '{stderr}'\n          status: 0\n"
        ),
        ..PairSide::default()
    };
    let Some(mut pair) = Pair::try_start_sides("relay-hydrate", a, b) else {
        return;
    };
    let (here, owner) = enrol_pair(&pair);
    wait_machine(
        &pair.a,
        "fake/there",
        Duration::from_secs(20),
        "replicated",
        |row, _| row["owner"].as_str() == Some(owner.as_str()),
    );
    let args = json!({"authority":owner, "machine":"fake/there", "argv":["emit"]});
    let body = json!({
        "contract_version": CONTRACT_VERSION, "key": "carry-spill",
        "capability": "workflow.remote.v1",
        "schema": schema_in(&pair.a, "workflow.remote.v1"),
        "authority": here, "arguments":args, "payload_digest": digest_of(&args),
    });
    let (status, data) = pair
        .a
        .do_request("POST", "/v1/intents", Some(&body))
        .expect("carry exec");
    assert_eq!(status, 202, "{}", String::from_utf8_lossy(&data));
    let workflow: Operation = serde_json::from_slice(&data).expect("workflow");
    let mut settled = None;
    within(Duration::from_secs(15), "the remote exec settling", || {
        settled = operation_at(&pair.a, workflow.id.as_str()).1;
        settled.as_ref().is_some_and(|op| {
            matches!(op.state, OperationState::Succeeded | OperationState::Failed)
        })
    });
    let outcome = serde_json::to_value(settled).expect("settled workflow");
    let child = &outcome["result"]["children"][0]["child"];
    assert_eq!(child["authority"], owner, "{outcome}");
    let id = child["operation"].as_str().expect("owner's operation id");
    let read = |query: &str| {
        let path = format!("/v1/operations/{id}{query}");
        let (status, bytes) = pair
            .a
            .do_request("GET", &path, None)
            .expect("read carried exec");
        assert_eq!(status, 200, "{path}: {}", String::from_utf8_lossy(&bytes));
        let answer: Value = serde_json::from_slice(&bytes).expect("operation");
        assert_eq!(answer["authority"]["daemon"], owner);
        assert_eq!(answer["id"], id);
        answer["result"].clone()
    };
    let raw = read("");
    assert!(
        raw["output_artifact"].is_string() || raw["stdout"].is_object(),
        "{raw}"
    );
    assert_eq!(read("?hydrate_max_bytes=1"), raw);
    let full = read("?hydrate_max_bytes=65536");
    assert_eq!(full["stdout"], stdout);
    assert_eq!(full["stderr"], stderr);
    assert_eq!(read(""), raw);
    pair.b.kill();
    assert_eq!(read("?hydrate_max_bytes=65536"), raw);
}

#[test]
fn test_a_relays_result_triggers_the_owners_replication() {
    let Some((p, id_a, id_b)) = try_relay_pair(
        "relay-triggers-repl",
        PairSide::default(),
        PairSide::default(),
    ) else {
        return;
    };
    let op = relayed(&p, &id_a, &id_b, "wake-relayed", "fake/int-9299");
    let started = monotonic_elapsed();
    let mut stream =
        p.a.open_stream_with_timeout(
            &format!("/v1/operations/{}/events", op.id.as_str()),
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .unwrap_or_else(|e| panic!("open events: {e}"));
    let first = stream
        .next_event()
        .unwrap_or_else(|e| panic!("read first frame: {e}"))
        .unwrap_or_else(|| panic!("empty event stream for {}", op.id.as_str()));
    let prefix = format!("{id_b}:");
    assert!(
        first.name == "accepted" && first.id.starts_with(&prefix),
        "the first frame of the carried wake at A: {first:?}"
    );
    eprintln!(
        "the carried wake's accepted entry streamed from A's replica {:?} after the relay",
        monotonic_elapsed().saturating_sub(started)
    );
    let mut settled_at = None;
    within(
        Duration::from_secs(10),
        "the carried wake settling at A",
        || {
            let (status, op_a) = operation_at(&p.a, op.id.as_str());
            let done = status == 200
                && op_a
                    .as_ref()
                    .is_some_and(|o| o.state == OperationState::Succeeded);
            settled_at = op_a;
            done
        },
    );
    let settled_at = settled_at.expect("settled operation at A");
    assert_eq!(
        settled_at.authority.daemon.as_str(),
        id_b,
        "A serves the wake with authority {}, not B",
        settled_at.authority.daemon.as_str()
    );
    let (_, at_b) = operation_at(&p.b, op.id.as_str());
    let data = serde_json::to_string(&at_b.expect("operation at B")).expect("encode op at B");
    assert!(
        data.contains("\"kind\":\"proxy\"") && data.contains(&format!("\"via\":\"{id_a}\"")),
        "B did not admit the wake under A's proxy: {data}"
    );
}

#[test]
fn test_a_relayed_operations_later_entries_reach_the_relaying_daemon_at_once() {
    let Some((p, id_a, id_b)) = try_relay_pair(
        "relay-later-entries",
        PairSide::default(),
        PairSide {
            approvals: Some(APPROVALS_WITHOUT.to_owned()),
            ..PairSide::default()
        },
    ) else {
        return;
    };
    let intents = temp_dir("relay-later-");
    let woke = run_cli(
        &p.a,
        intents.path(),
        &[
            "fleet",
            "wake",
            "int-9299",
            "--key",
            "wake-asked",
            "--no-wait",
        ],
    );
    assert!(
        woke.success()
            && woke
                .combined()
                .contains(&format!("{id_b} owns it and decided it")),
        "forge fleet wake on A: {}",
        woke.combined()
    );
    let mut row = None;
    let took = within(
        Duration::from_secs(2),
        "B's ask in A's decisions queue",
        || {
            for r in decision_rows(&p.a) {
                if r.get("authority").and_then(Value::as_str) == Some(id_b.as_str())
                    && r.get("action").and_then(Value::as_str) == Some(MACHINE_START_V1)
                {
                    row = Some(r);
                    return true;
                }
            }
            false
        },
    );
    let row = row.expect("ask row in A's queue");
    eprintln!(
        "B's ask reached A's decisions queue {took:?} after the wake: {:?}",
        row.get("summary")
    );
    let id = row
        .get("operation")
        .and_then(Value::as_str)
        .expect("ask operation ID")
        .to_owned();
    let save_pattern = row
        .get("save_pattern")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        row.get("answer_key").and_then(Value::as_str) == Some("attempt-1")
            && save_pattern.contains("login:person@example.com"),
        "A's row of B's ask: {row:?}"
    );

    let answered = monotonic_elapsed();
    let r = run_cli(
        &p.a,
        intents.path(),
        &["operation", "answer", &id, "--once"],
    );
    assert!(r.success(), "forge operation answer on A: {}", r.combined());
    within(
        Duration::from_secs(2),
        "the settlement at A after the answer",
        || {
            let (status, op) = operation_at(&p.a, &id);
            status == 200 && op.is_some_and(|o| o.state == OperationState::Succeeded)
        },
    );
    eprintln!(
        "the wake settled at A {:?} after the answer it carried to B",
        monotonic_elapsed().saturating_sub(answered)
    );
    for r in decision_rows(&p.a) {
        assert_ne!(
            r.get("operation").and_then(Value::as_str),
            Some(id.as_str()),
            "the answered ask is still in A's queue: {r:?}"
        );
    }
    let (_, at_b) = operation_at(&p.b, &id);
    assert_eq!(
        at_b.expect("op at B").state,
        OperationState::Succeeded,
        "at B the wake did not succeed"
    );

    let again = relayed(&p, &id_a, &id_b, "wake-asked-again", "fake/int-9299");
    within(
        Duration::from_secs(2),
        "the second ask in A's decisions queue",
        || {
            decision_rows(&p.a)
                .iter()
                .any(|r| r.get("operation").and_then(Value::as_str) == Some(again.id.as_str()))
        },
    );
    let answered = monotonic_elapsed();
    let intents_b = temp_dir("relay-answer-b-");
    let r = run_cli(
        &p.b,
        intents_b.path(),
        &["operation", "answer", again.id.as_str(), "--once"],
    );
    assert!(r.success(), "forge operation answer on B: {}", r.combined());
    within(
        Duration::from_secs(2),
        "B's settlement at A through its notice",
        || {
            let (status, op) = operation_at(&p.a, again.id.as_str());
            status == 200 && op.is_some_and(|o| o.state == OperationState::Succeeded)
        },
    );
    eprintln!(
        "B's notice brought the settlement of an answer given at B to A {:?} after it",
        monotonic_elapsed().saturating_sub(answered)
    );
    for r in decision_rows(&p.a) {
        assert_ne!(
            r.get("operation").and_then(Value::as_str),
            Some(again.id.as_str()),
            "the ask answered at B is still in A's queue: {r:?}"
        );
    }
}

#[test]
fn test_a_runs_intent_is_carried_only_under_a_grant_narrowed_to_its_ceiling() {
    let approvals = format!(
        "{APPROVALS_WITHOUT}- {{principal: \"*@*\", action: \"machine.*\", resources: [\"*\"], scope: user}}\n\
- {{principal: \"*@*\", action: \"kernel.delegation.grant.*\", resources: [\"*\"], scope: user}}\n\
- {{principal: \"agent:claude/*\", action: \"machine.*\", resources: [\"*\"], scope: user}}\n"
    );
    let mut files_a = BTreeMap::new();
    files_a.insert(
        ".config/somewhere/ceilings/own-ticket.yaml".to_owned(),
        own_ticket("fake/int-9299"),
    );
    let mut files_b = BTreeMap::new();
    files_b.insert(
        ".config/somewhere/ceilings/own-ticket.yaml".to_owned(),
        own_ticket("fake/*"),
    );
    let Some((p, id_a, id_b)) = try_relay_pair(
        "relay-run-grant-ceiling",
        PairSide {
            approvals: Some(approvals.clone()),
            files: files_a,
            ..PairSide::default()
        },
        PairSide {
            approvals: Some(approvals),
            files: files_b,
            ..PairSide::default()
        },
    ) else {
        return;
    };

    const RUN: &str = "agent:claude/run77";
    let later = now_utc()
        .checked_add(SignedDuration::from_secs(3600))
        .expect("future expiry")
        .to_string();
    let (status, data) = run_wake(
        &p.a,
        &id_a,
        RUN,
        "dec_01M6P17C88ZSDZED5SGBPVX9AW",
        &later,
        "run77-nogrant",
        "fake/int-9299",
    );
    let text = String::from_utf8_lossy(&data);
    assert!(
        status != 202 && text.contains("SW_PROXY_RUN_GRANT"),
        "a run with no grant: {status} {text}"
    );

    let (granted_by, expires) = granted(&p.a, RUN);
    let (status, data) = run_wake(
        &p.a,
        &id_a,
        RUN,
        &granted_by,
        &expires,
        "run77-outside",
        "fake/int-9300",
    );
    let text = String::from_utf8_lossy(&data);
    assert!(
        status != 202 && text.contains("SW_PROXY_RUN_CEILING") && text.contains("own-ticket"),
        "an Intent outside the grant's ceiling at A: {status} {text}"
    );
    let (b_status, _) =
        p.b.do_request("GET", "/v1/intents/run77-outside", None)
            .unwrap_or_else(|e| panic!("GET run77-outside on B: {e}"));
    assert_ne!(b_status, 200, "B holds the refused run's Intent");

    let (status, data) = run_wake(
        &p.a,
        &id_a,
        RUN,
        &granted_by,
        &expires,
        "run77-within",
        "fake/int-9299",
    );
    let op: Operation = serde_json::from_slice(&data).unwrap_or_else(|e| {
        panic!(
            "the run's wake within its grant: {status} {e} {}",
            String::from_utf8_lossy(&data)
        )
    });
    assert!(
        status == 202 && op.authority.daemon.as_str() == id_b,
        "the run's wake within its grant: {status} {}",
        String::from_utf8_lossy(&data)
    );
    let (_, at_b) = operation_at(&p.b, op.id.as_str());
    let at_b = at_b.expect("operation at B");
    assert_eq!(
        at_b.intent.principal.as_deref(),
        Some(RUN),
        "B admitted the run's wake as {:?}",
        at_b.intent.principal
    );
    let json_text = serde_json::to_string(&at_b).expect("encode op at B");
    for want in [
        "\"kind\":\"proxy\"".to_owned(),
        "\"ceiling\":\"own-ticket\"".to_owned(),
        format!("\"via\":\"{id_a}\""),
    ] {
        assert!(
            json_text.contains(&want),
            "B's record of the run's wake lacks {want}: {json_text}"
        );
    }
}

// ---------------------------------------------------------------------------
// replication_test.go (4 tests)
// ---------------------------------------------------------------------------

#[test]
fn test_pair_lists_both_hosts_machines_with_owner_and_last_seen_and_keeps_them_through_a_partition()
{
    let Some(p) = Pair::try_start_sides(
        "pair-repl-partition",
        PairSide {
            config: pair_fake("int-9313"),
            ..PairSide::default()
        },
        PairSide {
            config: pair_fake("int-9299"),
            ..PairSide::default()
        },
    ) else {
        return;
    };
    let (id_a, id_b) = enrol_pair(&p);
    let sides = [
        (&p.a, id_a.as_str(), id_b.as_str(), "fake/int-9299"),
        (&p.b, id_b.as_str(), id_a.as_str(), "fake/int-9313"),
    ];
    for (h, own, owner, other) in sides {
        let expected_source = format!("{owner}/fake");
        let row = wait_machine(
            h,
            other,
            Duration::from_secs(15),
            "replicated",
            |row, view| {
                let authority = source_coverage(view, owner);
                row.get("owner").and_then(Value::as_str) == Some(owner)
                    && row.get("origin").and_then(Value::as_str) == Some(owner)
                    && row.get("reachable") == Some(&Value::Bool(true))
                    && row.get("last_seen").is_some_and(|v| !v.is_null())
                    && row.get("owner_freshness").and_then(Value::as_str) == Some("current")
                    && row.get("source").and_then(Value::as_str) == Some(expected_source.as_str())
                    && authority.is_some_and(|a| a.status == CoverageEntryStatus::Checked)
                    && source_coverage(view, &expected_source).is_some()
            },
        );
        eprintln!(
            "{own}'s row of {other}: owner {:?}, last seen {:?}",
            row.get("owner"),
            row.get("last_seen")
        );
        let mut mine = "";
        let view = catalogue(h);
        for r in &view.rows {
            if r.get("owner").and_then(Value::as_str) == Some(own) {
                mine = r.get("source").and_then(Value::as_str).unwrap_or("");
            }
        }
        assert_eq!(
            mine, "fake",
            "{own}'s own row is labelled as its own with its own source: {mine:?}"
        );
    }

    for (h, other, host) in [(&p.a, "int-9299", "forge-b"), (&p.b, "int-9313", "forge-a")] {
        let intents = temp_dir("fleet-list-");
        let listed = run_cli(h, intents.path(), &["fleet"]);
        assert!(listed.success(), "forge fleet: {}", listed.combined());
        let line = listed
            .stdout
            .lines()
            .rfind(|l| l.contains(other))
            .unwrap_or("");
        assert!(
            listed.stdout.contains(&format!("{host}:"))
                && line.contains(host)
                && line.contains(" ago")
                && listed.stdout.contains("this daemon"),
            "forge fleet does not list {other} on {host} with its owner and when it was last seen:\n{}",
            listed.stdout
        );
        eprintln!("forge fleet:\n{}", listed.stdout);
    }

    p.api_b.set_far(None);
    wait_machine(
        &p.a,
        "fake/int-9299",
        Duration::from_secs(30),
        "kept and unreachable",
        |row, view| {
            let authority = source_coverage(view, &id_b);
            row.get("reachable") == Some(&Value::Bool(false))
                && row.get("freshness").and_then(Value::as_str) == Some("current")
                && row.get("owner").and_then(Value::as_str) == Some(id_b.as_str())
                && authority.is_some_and(|a| a.status != CoverageEntryStatus::Checked)
        },
    );

    let intents_b = temp_dir("wake-b-");
    let wake_b = run_cli(&p.b, intents_b.path(), &["fleet", "wake", "int-9299"]);
    assert!(
        wake_b.success(),
        "forge fleet wake on B: {}",
        wake_b.combined()
    );
    let view_a = catalogue(&p.a);
    let current = machine_row(&view_a, "fake/int-9299")
        .and_then(|r| r.get("current").cloned())
        .unwrap_or(Value::Null);
    assert_eq!(
        current.get("observed").and_then(Value::as_str),
        Some("stopped"),
        "A's row changed during the partition: {current:?}"
    );

    p.api_b.set_far(Some(p.tailnet.nodes[0].clone()));
    wait_machine(
        &p.a,
        "fake/int-9299",
        Duration::from_secs(40),
        "running and reachable again",
        |row, view| {
            let observed = row.pointer("/current/observed").and_then(Value::as_str);
            let authority = source_coverage(view, &id_b);
            row.get("reachable") == Some(&Value::Bool(true))
                && observed == Some("running")
                && authority.is_some_and(|a| a.status == CoverageEntryStatus::Checked)
        },
    );
}

#[test]
fn test_pair_answers_an_expired_cursor_with_gone_and_a_paged_snapshot() {
    let Some(p) = Pair::try_start_sides(
        "pair-expired-cursor-snapshot",
        PairSide {
            config: pair_fake("int-9313"),
            ..PairSide::default()
        },
        PairSide::default(),
    ) else {
        return;
    };
    let (id_a, id_b) = enrol_pair(&p);
    let node_a = p.tailnet.nodes[0].clone();
    let client = p.tailnet.client().expect("tailnet client");

    let (status, body) = p
        .peer(
            &client,
            &node_a,
            "/v1/peers/replicate?after=0&bytes=1",
            &id_b,
        )
        .unwrap_or_else(|e| panic!("replicate page: {e}"));
    assert_eq!(
        status,
        200,
        "a page: {status} {}",
        String::from_utf8_lossy(&body)
    );
    let page: ReplicationPage = serde_json::from_slice(&body).expect("decode ReplicationPage");
    assert!(
        page.origin.as_str() == id_a
            && page.frames.len() == 1
            && page.through > 0
            && page.through <= page.last,
        "a one-byte page holds one frame of A's log: {}",
        String::from_utf8_lossy(&body)
    );

    let (status, body) = p
        .peer(
            &client,
            &node_a,
            "/v1/peers/replicate?after=99999999",
            &id_b,
        )
        .unwrap_or_else(|e| panic!("expired cursor: {e}"));
    let body_text = String::from_utf8_lossy(&body);
    assert!(
        status == 410 && body_text.contains("SW_REPLICA_RESNAPSHOT"),
        "an expired cursor: {status} {body_text}"
    );

    let (status, body) = p
        .peer(
            &client,
            &node_a,
            "/v1/peers/snapshot?offset=0&bytes=1",
            &id_b,
        )
        .unwrap_or_else(|e| panic!("snapshot page 0: {e}"));
    assert_eq!(
        status,
        200,
        "a snapshot's first page: {status} {}",
        String::from_utf8_lossy(&body)
    );
    let first: ReplicationSnapshot =
        serde_json::from_slice(&body).expect("decode ReplicationSnapshot");
    let mut pages = 1usize;
    let mut parts = 0u64;
    let mut views = HashSet::new();
    let mut count = |s: &ReplicationSnapshot| {
        parts += s.views.len() as u64;
        for v in &s.views {
            views.insert(v.view.clone());
        }
        parts += s.frames.len() as u64;
    };
    count(&first);
    let mut next = first.next;
    while next != 0 {
        let path = format!("/v1/peers/snapshot?seq={}&offset={next}&bytes=1", first.seq);
        let (status, body) = p
            .peer(&client, &node_a, &path, &id_b)
            .unwrap_or_else(|e| panic!("snapshot page {pages}: {e}"));
        assert_eq!(
            status,
            200,
            "snapshot page {pages}: {status} {}",
            String::from_utf8_lossy(&body)
        );
        let snap: ReplicationSnapshot =
            serde_json::from_slice(&body).expect("decode snapshot page");
        assert!(
            snap.seq == first.seq && snap.offset == next,
            "a snapshot page names another position: {}",
            String::from_utf8_lossy(&body)
        );
        count(&snap);
        pages += 1;
        next = snap.next;
    }
    assert!(
        pages >= 2 && parts == first.total && views.contains("machines"),
        "the snapshot was {pages} pages of {parts} parts, of {}, with the Views {views:?}",
        first.total
    );
    eprintln!(
        "A's snapshot at {}: {parts} parts in {pages} one-byte pages",
        first.seq
    );

    let (status, body) = p
        .peer(
            &client,
            &node_a,
            &format!("/v1/peers/snapshot?seq={}&offset=1&bytes=1", first.seq),
            &id_b,
        )
        .unwrap_or_else(|e| panic!("gone snapshot: {e}"));
    assert_eq!(
        status,
        410,
        "a page of a snapshot no longer held: {status} {}",
        String::from_utf8_lossy(&body)
    );

    let (status, body) = p
        .peer(
            &client,
            &node_a,
            "/v1/peers/replicate?after=0",
            "dmn_01M6G4SN3EDVQ0Q013B4DMDYMX",
        )
        .unwrap_or_else(|e| panic!("unenrolled claim: {e}"));
    let body_text = String::from_utf8_lossy(&body);
    assert!(
        status == 409 && body_text.contains("SW_PEER_UNKNOWN"),
        "an unenrolled claim: {status} {body_text}"
    );
}

#[test]
fn test_startup_resnapshot_recovery_rebuilds_lost_catalogue() {
    let Some(mut p) = Pair::try_start_sides(
        "pair-startup-resnapshot",
        PairSide::default(),
        PairSide {
            config: pair_fake("int-9299"),
            ..PairSide::default()
        },
    ) else {
        return;
    };
    let (_, id_b) = enrol_pair(&p);
    wait_machine(
        &p.a,
        "fake/int-9299",
        Duration::from_secs(15),
        "replicated",
        |row, _| row.get("owner").and_then(Value::as_str) == Some(id_b.as_str()),
    );
    p.a.kill();
    let replicas_db = p.a.store.with_extension("replicas.db");
    for suffix in ["", "-wal", "-shm"] {
        let path = format!("{}{suffix}", replicas_db.display());
        let _ = std::fs::remove_file(path);
    }
    let started = monotonic_elapsed();
    p.a.restart();
    wait_machine(
        &p.a,
        "fake/int-9299",
        Duration::from_secs(20),
        "automatically resnapshotted on startup",
        |row, _| row.get("owner").and_then(Value::as_str) == Some(id_b.as_str()),
    );
    eprintln!(
        "automatic startup resnapshot of {id_b} took {:.3} s",
        monotonic_elapsed().saturating_sub(started).as_secs_f64()
    );
    let view = catalogue(&p.a);
    let row = machine_row(&view, "fake/int-9299");
    assert!(
        row.as_ref()
            .and_then(|r| r.get("owner"))
            .and_then(Value::as_str)
            == Some(id_b.as_str()),
        "A's startup resnapshot does not show B's rows: {row:?}"
    );
}

#[test]
fn test_forge_logs_follows_a_machine_on_the_other_host() {
    let Some(p) = Pair::try_start_sides(
        "pair-logs-remote",
        PairSide::default(),
        PairSide {
            config: pair_fake("int-9299"),
            ..PairSide::default()
        },
    ) else {
        return;
    };
    let (_, id_b) = enrol_pair(&p);
    let intents_b = temp_dir("logs-wake-b-");
    let r = run_cli(&p.b, intents_b.path(), &["fleet", "wake", "int-9299"]);
    assert!(r.success(), "forge fleet wake on B: {}", r.combined());
    append_log(
        &p.b,
        "fake/int-9299",
        "mis",
        &[
            "2026-11-07T09:00:00Z INFO mis started on B",
            "2026-11-07T09:00:01Z ERROR a failure on B",
        ],
    );
    wait_machine(
        &p.a,
        "fake/int-9299",
        Duration::from_secs(30),
        "replicated and running",
        |row, _| {
            row.get("owner").and_then(Value::as_str) == Some(id_b.as_str())
                && row.pointer("/current/observed").and_then(Value::as_str) == Some("running")
        },
    );

    let (status, body) =
        p.a.do_request("GET", "/v1/output/fake%2Fint-9299?components=mis", None)
            .unwrap_or_else(|e| panic!("GET /v1/output on A: {e}"));
    let body_text = String::from_utf8_lossy(&body);
    assert_eq!(status, 200, "GET /v1/output on A: {status} {body_text}");
    let lines: Vec<&str> = body_text.trim().lines().collect();
    assert!(!lines.is_empty(), "empty /v1/output response");
    let last: OutputFrame = serde_json::from_str(lines[lines.len() - 1])
        .unwrap_or_else(|e| panic!("decode cursor frame: {e}\n{body_text}"));
    assert!(
        last.kind == OutputFrameKind::Cursor
            && last.owner.as_ref().is_some_and(|o| o.as_str() == id_b),
        "the relayed stream's cursor frame does not name B: {body_text}"
    );
    for l in &lines {
        assert!(
            !l.starts_with("event:") && !l.starts_with("data:"),
            "an event frame in the relayed output:\n{body_text}"
        );
    }

    let home = temp_dir("logs-cli-home-");
    ensure_gate_config(home.path()).expect("ensure gate config");
    let bin = cli_binary().expect("build somewhere CLI");
    let env = cli_env(home.path(), &p.a.socket, None, None);
    let filtered = run_binary(
        &bin,
        None,
        &env,
        &[
            "--context",
            "default",
            "logs",
            "int-9299",
            "mis",
            "--filter",
            "error",
        ],
        None,
        None,
    );
    assert!(
        filtered.success(),
        "somewhere logs on A: {}",
        filtered.combined()
    );
    assert!(
        filtered.stdout.contains("a failure on B") && !filtered.stdout.contains("mis started"),
        "somewhere logs --filter error on A printed:\n{}",
        filtered.stdout
    );

    let mut spec = CommandSpec::new(bin.display().to_string()).args([
        "--context",
        "default",
        "logs",
        "fake/int-9299",
        "mis",
        "--follow",
        "-o",
        "json",
    ]);
    for (k, v) in env {
        spec = spec.env(k, v);
    }
    let mut cmd = build_command(&spec);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn somewhere logs --follow");
    let stdout = child.stdout.take().expect("stdout pipe");
    let stderr = child.stderr.take().expect("stderr pipe");
    let followed = Arc::new(Mutex::new(String::new()));
    let follow_errs = Arc::new(Mutex::new(String::new()));
    let out_buf = Arc::clone(&followed);
    let err_buf = Arc::clone(&follow_errs);
    let mut guard = ChildGuard(Some(child));
    thread::scope(|scope| {
        let out_thread = scope.spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            while let Ok(n) = reader.read_line(&mut line) {
                if n == 0 {
                    break;
                }
                if let Ok(mut g) = out_buf.lock() {
                    g.push_str(&line);
                }
                line.clear();
            }
        });
        let err_thread = scope.spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut line = String::new();
            while let Ok(n) = reader.read_line(&mut line) {
                if n == 0 {
                    break;
                }
                if let Ok(mut g) = err_buf.lock() {
                    g.push_str(&line);
                }
                line.clear();
            }
        });
        let wait_text = |text: &str| {
            if !wait_for(Duration::from_secs(15), || {
                followed.lock().is_ok_and(|s| s.contains(text))
            }) {
                let out_s = followed.lock().map(|s| s.clone()).unwrap_or_default();
                let err_s = follow_errs.lock().map(|s| s.clone()).unwrap_or_default();
                panic!("forge logs --follow on A never printed {text:?}:\n{out_s}\n{err_s}");
            }
        };
        wait_text("mis started on B");
        let appended = monotonic_elapsed();
        append_log(
            &p.b,
            "fake/int-9299",
            "mis",
            &["2026-11-07T09:00:02Z INFO a later line on B"],
        );
        wait_text("a later line on B");
        eprintln!(
            "forge logs --follow on A printed a line appended on B after {:?}",
            monotonic_elapsed().saturating_sub(appended)
        );
        if let Some(mut c) = guard.0.take() {
            let _ = kill_group(&mut c, Duration::from_secs(10));
        }
        let _ = out_thread.join();
        let _ = err_thread.join();
    });
}

// ---------------------------------------------------------------------------
// children_test.go (2 tests)
// ---------------------------------------------------------------------------

#[test]
fn test_the_workflow_owner_reattaches_its_remote_child_by_key_after_a_restart() {
    let Some((mut p, id_a, id_b)) = try_relay_pair(
        "remote-child-reattach",
        PairSide {
            approvals: Some(WORKFLOW_APPROVALS.to_owned()),
            ..PairSide::default()
        },
        PairSide::default(),
    ) else {
        return;
    };
    let parent = submit_workflow(&p.a, &id_a, "remote-9299", &id_b, "fake/int-9299");
    let mut child = None;
    within(
        Duration::from_secs(10),
        "the child carried to B",
        || match carrier(&p.a, parent.id.as_str()) {
            Some(record) => {
                let ok = carried(&p.a, record.id.as_str());
                child = Some(record);
                ok
            }
            None => false,
        },
    );
    let child = child.expect("carrier child record");
    assert_eq!(
        child.capability.as_str(),
        KERNEL_DELEGATION_PROXY_V1,
        "the composite's child at A is {}, not its proxy record",
        child.capability.as_str()
    );
    let issued = serde_json::to_string(&child.arguments).expect("encode child args");
    assert!(
        issued.contains(&format!("\"audience\":\"{id_b}\"")),
        "the proxy record does not carry the child to B: {issued}"
    );
    p.a.kill();
    wait_machine(
        &p.b,
        "fake/int-9299",
        Duration::from_secs(15),
        "running at B",
        |row, _| row.pointer("/current/observed").and_then(Value::as_str) == Some("running"),
    );
    p.a.restart();
    let mut done = None;
    let took = within(
        Duration::from_secs(30),
        "the composite completing after the restart",
        || {
            let (status, op) = operation_at(&p.a, parent.id.as_str());
            let finished = status == 200
                && op.as_ref().is_some_and(|o| {
                    matches!(o.state, OperationState::Succeeded | OperationState::Failed)
                });
            done = op;
            finished
        },
    );
    let done = done.expect("finished composite");
    assert_eq!(
        done.state,
        OperationState::Succeeded,
        "the composite after the restart: {}",
        serde_json::to_string(&done).unwrap_or_default()
    );
    eprintln!("the restarted owner completed the composite {took:?} after it started again");
    assert_eq!(
        starts_at(&p.b),
        1,
        "B ran the child's wake {} times",
        starts_at(&p.b)
    );
}

#[test]
fn test_a_hung_peer_leaves_the_dispatching_daemon_answering() {
    let Some((p, id_a, id_b)) = try_relay_pair(
        "hung-peer-responsive",
        PairSide {
            approvals: Some(WORKFLOW_APPROVALS.to_owned()),
            ..PairSide::default()
        },
        PairSide::default(),
    ) else {
        return;
    };
    let hold = |held: bool| -> i64 {
        let body = json!({"held": held});
        let (status, data) =
            p.b.control_do("POST", "/peers/hold", Some(&body))
                .unwrap_or_else(|e| panic!("hold B's peer routes: {e}"));
        assert_eq!(
            status,
            200,
            "hold B's peer routes: {status} {}",
            String::from_utf8_lossy(&data)
        );
        let parsed: Value = serde_json::from_slice(&data).expect("decode hold response");
        parsed.get("waiting").and_then(Value::as_i64).unwrap_or(0)
    };
    hold(true);
    let parent = submit_workflow(&p.a, &id_a, "remote-hung", &id_b, "fake/int-9299");
    within(Duration::from_secs(5), "A's carry reaching B", || {
        hold(true) > 0
    });

    let quick = |what: &str, f: &dyn Fn()| {
        let started = monotonic_elapsed();
        f();
        let took = monotonic_elapsed().saturating_sub(started);
        assert!(
            took <= Duration::from_secs(2),
            "{what} took {took:?} while B hung"
        );
    };

    let wake_id = Arc::new(Mutex::new(String::new()));
    let wake_id_ref = Arc::clone(&wake_id);
    quick("a wake of A's own machine", &|| {
        let (status, data) = wake(&p.a, &id_a, "wake-own-9313", "fake/int-9313");
        assert_eq!(
            status,
            202,
            "the wake of A's own machine: {status} {}",
            String::from_utf8_lossy(&data)
        );
        let op: Operation = serde_json::from_slice(&data).expect("decode wake op");
        if let Ok(mut g) = wake_id_ref.lock() {
            *g = op.id.as_str().to_owned();
        }
    });
    let wake_id = wake_id.lock().expect("lock wake id").clone();
    within(
        Duration::from_secs(2),
        "A's own wake settling while B hung",
        || {
            let (_, op) = operation_at(&p.a, &wake_id);
            op.is_some_and(|o| o.state == OperationState::Succeeded)
        },
    );
    quick("A's machines View", &|| {
        let _ = catalogue(&p.a);
    });
    quick("A's daemon View", &|| {
        let _ = p.a.daemon();
    });
    quick("a lookup by key at A", &|| {
        let (status, data) =
            p.a.do_request("GET", "/v1/intents/remote-hung", None)
                .unwrap_or_else(|e| panic!("GET /v1/intents/remote-hung: {e}"));
        assert_eq!(
            status,
            200,
            "GET /v1/intents/remote-hung: {status} {}",
            String::from_utf8_lossy(&data)
        );
    });
    quick("the composite's record", &|| {
        let (_, op) = operation_at(&p.a, parent.id.as_str());
        let op = op.expect("composite op");
        assert!(
            !matches!(op.state, OperationState::Succeeded | OperationState::Failed),
            "the composite ended {:?} while B hung",
            op.state
        );
        if let Some(child) = carrier(&p.a, parent.id.as_str()) {
            assert!(
                !carried(&p.a, child.id.as_str()),
                "the child was carried to B while B hung"
            );
        }
    });

    hold(false);
    let mut done = None;
    let took = within(
        Duration::from_secs(30),
        "the composite completing once B answered",
        || {
            let (status, op) = operation_at(&p.a, parent.id.as_str());
            let finished = status == 200
                && op.as_ref().is_some_and(|o| {
                    matches!(o.state, OperationState::Succeeded | OperationState::Failed)
                });
            done = op;
            finished
        },
    );
    let done = done.expect("finished composite");
    assert_eq!(
        done.state,
        OperationState::Succeeded,
        "the composite once B answered: {}",
        serde_json::to_string(&done).unwrap_or_default()
    );
    eprintln!("the composite completed {took:?} after B answered");
}

// ---------------------------------------------------------------------------
// convergence_test.go (2 tests)
// ---------------------------------------------------------------------------

#[test]
fn test_a_peer_host_upgrade_is_carried_as_the_person_and_counts_only_when_live() {
    let Some((p, id_a, id_b)) = converge_pair("converge-live", LIVE_CONVERGENCE) else {
        return;
    };
    let op = upgrade_peer(&p, &id_a, &id_b, "converge-peer-live");
    let data = serde_json::to_string(&op).expect("encode op");
    assert_eq!(
        op.get("state").and_then(Value::as_str),
        Some("succeeded"),
        "A's host.upgrade.v1 of B did not succeed: {data}"
    );
    let output = op.get("result").and_then(Value::as_object);
    let digest = output
        .and_then(|m| m.get("manifest_digest"))
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        output
            .and_then(|m| m.get("executor"))
            .and_then(Value::as_str)
            == Some("live")
            && digest.starts_with("sha256:")
            && digest.len() == 71,
        "A's output carries no live evidence: {data}"
    );
    assert_eq!(
        output.and_then(|m| m.get("host")).and_then(Value::as_str),
        Some(id_b.as_str()),
        "A's output names another host: {data}"
    );
    let calls = std::fs::read_to_string(p.b.home.join("updater-calls.log"))
        .unwrap_or_else(|e| panic!("B's updater calls: {e}"));
    assert!(
        calls.contains("--stage-only") && !calls.contains("sudo"),
        "B's updater calls: {calls}"
    );
    assert!(
        !p.a.home.join("updater-calls.log").exists(),
        "A ran an updater for B's upgrade"
    );
}

#[test]
fn test_a_simulated_peers_host_upgrade_is_refused() {
    let Some((p, id_a, id_b)) = converge_pair("converge-simulated", SIMULATED_CONVERGENCE) else {
        return;
    };
    let op = upgrade_peer(&p, &id_a, &id_b, "converge-peer-simulated");
    let data = serde_json::to_string(&op).expect("encode op");
    assert!(
        op.get("state").and_then(Value::as_str) == Some("failed")
            && data.contains("without live evidence"),
        "A accepted a simulated peer's upgrade: {data}"
    );
}
