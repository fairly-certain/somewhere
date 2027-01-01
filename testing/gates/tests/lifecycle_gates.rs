//! Lifecycle and undo gate integration tests against `swd-harness` and the Rust `somewhere` CLI.
//!
//! Ported from `tools/internal/gates/`:
//! - `lifecycle_test.go` (6 tests)
//! - `undo_test.go` (4 tests)

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use sw_client_core::json_digest;
use sw_contract::{
    CONTRACT_VERSION, Fleet, HostStatus, Operation, OperationState, OwnershipRow, OwnershipStanding,
};
use sw_gates::cli::{cli_binary, cli_env, run_binary, run_cli};
use sw_gates::harness::{ENV_SWD_HARNESS, Harness, Options, optimised_forged, require_binary};
use sw_gates::wait::wait_for_every;
use sw_names::{MACHINE_CREATE_V1, MACHINE_DELETE_V1, MACHINE_STOP_V1};
use tempfile::TempDir;

/// Configures the harness with one fake instance, `apple`, holding `int-9313` running.
const LIFECYCLE_CONFIG: &str = "\
fleet:
  local_name: gate
instances:
  - id: apple
    kind: fake
    configuration:
      resources:
        - {name: int-9313, state: running}
";

/// The Apple flow a provision runs, in order.
const STAGES: &[&str] = &["credentials", "companion", "repositories", "build", "stack"];

#[derive(Debug, Clone, Deserialize)]
struct JournalEntry {
    #[serde(default)]
    seq: i64,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    intent: String,
    #[serde(default)]
    applied: String,
    #[serde(default)]
    stage: String,
    #[serde(default)]
    child: Option<JournalChild>,
}

#[derive(Debug, Clone, Deserialize)]
struct JournalChild {
    #[serde(default)]
    key: String,
    #[serde(default)]
    id: Option<String>,
}

fn entries_of(out: &str) -> Vec<JournalEntry> {
    out.trim()
        .lines()
        .map(|line| {
            serde_json::from_str::<JournalEntry>(line)
                .unwrap_or_else(|e| panic!("not an entry ({e}): {line}"))
        })
        .collect()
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

fn digest_of(value: &Value) -> String {
    json_digest(value.to_string()).unwrap_or_else(|e| panic!("digest {value}: {e}"))
}

fn schema_in(h: &Harness, capability: &str) -> String {
    let binary =
        require_binary(ENV_SWD_HARNESS).unwrap_or_else(|| panic!("{ENV_SWD_HARNESS} is unset"));
    let env = vec![("HOME".to_owned(), h.home.display().to_string())];
    let config = h.config.display().to_string();
    let out = run_binary(
        &binary,
        None,
        &env,
        &["--print-registry", "--config", &config],
        None,
        None,
    );
    assert!(
        out.success(),
        "--print-registry: {:?}\n{}",
        out.err_message(),
        out.stderr
    );
    let parsed: Value = serde_json::from_str(&out.stdout)
        .unwrap_or_else(|e| panic!("--print-registry: {e}\n{}", out.stdout));
    let rows = parsed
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

fn operation_id(data: &[u8]) -> String {
    let op: Operation = serde_json::from_slice(data)
        .unwrap_or_else(|e| panic!("not an Operation: {e}\n{}", String::from_utf8_lossy(data)));
    op.id.to_string()
}

fn submit(h: &Harness, key: &str, capability: &str, arguments: Value) -> String {
    let digest = digest_of(&arguments);
    let body = json!({
        "contract_version": CONTRACT_VERSION,
        "key": key,
        "capability": capability,
        "schema": schema_in(h, capability),
        "authority": daemon_id(h),
        "arguments": arguments,
        "payload_digest": digest,
    });
    let (status, data) = h
        .do_request("POST", "/v1/intents", Some(&body))
        .unwrap_or_else(|e| panic!("submit {capability}: {e}"));
    assert_eq!(
        status,
        202,
        "submit {capability}: {status} {}",
        String::from_utf8_lossy(&data)
    );
    operation_id(&data)
}

fn operation_by_id(h: &Harness, id: &str) -> Operation {
    let (status, data) = h
        .do_request("GET", &format!("/v1/operations/{id}"), None)
        .unwrap_or_else(|e| panic!("GET /v1/operations/{id}: {e}"));
    assert_eq!(
        status,
        200,
        "GET /v1/operations/{id}: {status} {}",
        String::from_utf8_lossy(&data)
    );
    serde_json::from_slice(&data).unwrap_or_else(|e| {
        panic!(
            "GET /v1/operations/{id} decode: {e}\n{}",
            String::from_utf8_lossy(&data)
        )
    })
}

fn unsettled(state: OperationState) -> bool {
    matches!(
        state,
        OperationState::Accepted
            | OperationState::Running
            | OperationState::Waiting
            | OperationState::Completing
    )
}

fn settled(h: &Harness, id: &str) -> OperationState {
    let mut op = None;
    let ok = wait_for_every(Duration::from_secs(10), Duration::from_millis(10), || {
        let current = operation_by_id(h, id);
        let done = !unsettled(current.state);
        op = Some(current);
        done
    });
    let op = op.unwrap_or_else(|| panic!("{id} never read"));
    assert!(ok, "{id} never settled");
    op.state
}

fn by_key(h: &Harness, key: &str) -> Operation {
    let mut last_status = 0u16;
    let mut last_body = String::new();
    let mut last_err = String::new();
    let mut op = None;
    let ok = wait_for_every(
        Duration::from_secs(20),
        Duration::from_millis(20),
        || match h.do_request("GET", &format!("/v1/intents/{key}"), None) {
            Ok((status, data)) => {
                last_status = status;
                last_body = String::from_utf8_lossy(&data).into_owned();
                last_err.clear();
                if status == 200
                    && let Ok(parsed) = serde_json::from_slice::<Operation>(&data)
                    && !unsettled(parsed.state)
                {
                    op = Some(parsed);
                    return true;
                }
                false
            }
            Err(e) => {
                last_err = e;
                false
            }
        },
    );
    assert!(
        ok,
        "{key} did not settle: {last_status} {last_err} {last_body}"
    );
    op.unwrap_or_else(|| panic!("{key} settled without operation"))
}

fn waiting_on(h: &Harness, key: &str) -> Operation {
    let mut last_status = 0u16;
    let mut last_body = String::new();
    let mut last_err = String::new();
    let mut op = None;
    let ok = wait_for_every(
        Duration::from_secs(10),
        Duration::from_millis(20),
        || match h.do_request("GET", &format!("/v1/intents/{key}"), None) {
            Ok((status, data)) => {
                last_status = status;
                last_body = String::from_utf8_lossy(&data).into_owned();
                last_err.clear();
                if status == 200
                    && let Ok(parsed) = serde_json::from_slice::<Operation>(&data)
                    && parsed.state == OperationState::Waiting
                {
                    op = Some(parsed);
                    return true;
                }
                false
            }
            Err(e) => {
                last_err = e;
                false
            }
        },
    );
    assert!(
        ok,
        "{key} never waited: {last_status} {last_err} {last_body}"
    );
    op.unwrap_or_else(|| panic!("{key} waited without operation"))
}

fn child_id(op: &Operation, stage: &str) -> String {
    for child in &op.children {
        if child.key == stage
            && let Some(id) = &child.id
        {
            return id.to_string();
        }
    }
    String::new()
}

fn running_stage(h: &Harness, parent: &str, stage: &str) -> String {
    let mut id = String::new();
    let ok = wait_for_every(Duration::from_secs(10), Duration::from_millis(20), || {
        id = child_id(&operation_by_id(h, parent), stage);
        !id.is_empty() && operation_by_id(h, &id).state == OperationState::Running
    });
    assert!(
        ok,
        "the {stage} stage of {parent} never ran: {:?}",
        operation_by_id(h, parent)
    );
    id
}

fn ledger_effects(h: &Harness) -> HashMap<String, i64> {
    let (status, data) = h
        .control_do("GET", "/ledger?instance=apple", None)
        .unwrap_or_else(|e| panic!("the ledger: {e}"));
    assert_eq!(
        status,
        200,
        "the ledger: {status} {}",
        String::from_utf8_lossy(&data)
    );
    #[derive(Deserialize)]
    struct Ledger {
        #[serde(default)]
        effects: HashMap<String, i64>,
    }
    let ledger: Ledger = serde_json::from_slice(&data)
        .unwrap_or_else(|e| panic!("the ledger decode: {e}\n{}", String::from_utf8_lossy(&data)));
    ledger.effects
}

fn stage_runs(h: &Harness) -> HashMap<String, i64> {
    let mut runs = HashMap::new();
    for (action, n) in ledger_effects(h) {
        if let Some(stage) = action.strip_prefix("stage.") {
            runs.insert(stage.to_owned(), n);
        }
    }
    runs
}

fn fault(h: &Harness, kind: &str, stage: &str) {
    let body = json!({"instance": "apple", "kind": kind, "stage": stage});
    let (status, data) = h
        .control_do("POST", "/faults", Some(&body))
        .unwrap_or_else(|e| panic!("arm {kind} on {stage}: {e}"));
    assert_eq!(
        status,
        200,
        "arm {kind} on {stage}: {status} {}",
        String::from_utf8_lossy(&data)
    );
}

fn release(h: &Harness) {
    let (status, data) = h
        .control_do("DELETE", "/faults?instance=apple", None)
        .unwrap_or_else(|e| panic!("clear the faults: {e}"));
    assert_eq!(
        status,
        200,
        "clear the faults: {status} {}",
        String::from_utf8_lossy(&data)
    );
}

fn journal(h: &Harness, id: &str) -> Vec<JournalEntry> {
    let mut stream = h
        .open_stream_with_timeout(
            &format!("/v1/operations/{id}/events"),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap_or_else(|e| panic!("open events for {id}: {e}"));
    let mut out = String::new();
    loop {
        let ev = stream
            .next_event()
            .unwrap_or_else(|e| panic!("read event for {id}: {e}"))
            .unwrap_or_else(|| panic!("event stream for {id} ended before settled"));
        assert_ne!(
            ev.name, "resnapshot",
            "the journal of {id} was cut: {}",
            ev.data
        );
        out.push_str(&ev.data);
        out.push('\n');
        if let Ok(entry) = serde_json::from_str::<JournalEntry>(&ev.data)
            && entry.kind == "settled"
        {
            return entries_of(&out);
        }
    }
}

fn unaccounted(h: &Harness) -> Vec<String> {
    let (status, data) = h
        .do_request("GET", "/v1/views/ownership", None)
        .unwrap_or_else(|e| panic!("ownership View: {e}"));
    assert_eq!(
        status,
        200,
        "ownership View: {status} {}",
        String::from_utf8_lossy(&data)
    );
    #[derive(Deserialize)]
    struct OwnershipView {
        #[serde(default)]
        rows: Vec<OwnershipRow>,
    }
    let view: OwnershipView = serde_json::from_slice(&data)
        .unwrap_or_else(|e| panic!("ownership View: {e}\n{}", String::from_utf8_lossy(&data)));
    view.rows
        .into_iter()
        .filter(|row| row.standing == OwnershipStanding::Unaccounted)
        .map(|row| row.resource)
        .collect()
}

fn fleet_once_read(h: &Harness) -> Fleet {
    let intents = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let mut last_err = None;
    let mut last_out = String::new();
    let mut last_stderr = String::new();
    let mut fleet = None;
    let ok = wait_for_every(Duration::from_secs(10), Duration::from_millis(20), || {
        let r = run_cli(h, intents.path(), &["fleet", "-o", "json"]);
        last_err = r.err_message();
        last_out.clone_from(&r.stdout);
        last_stderr.clone_from(&r.stderr);
        if !r.success() {
            return false;
        }
        let parsed: Fleet = serde_json::from_str(&r.stdout)
            .unwrap_or_else(|e| panic!("parse fleet JSON: {e}\n{}", r.stdout));
        let read = !parsed.hosts.is_empty()
            && parsed
                .hosts
                .iter()
                .all(|host| host.status != HostStatus::Empty);
        if read {
            fleet = Some(parsed);
        }
        read
    });
    assert!(
        ok,
        "no read of the host arrived: {last_err:?}\n{last_out}\n{last_stderr}"
    );
    fleet.unwrap_or_else(|| panic!("fleet not populated"))
}

fn adopt_unaccounted(h: &Harness) {
    fleet_once_read(h);
    let intents = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    for machine in unaccounted(h) {
        let key = format!("adopt-{}", machine.replace('/', "-"));
        let r = run_cli(
            h,
            intents.path(),
            &["fleet", "adopt", &machine, "--key", &key],
        );
        assert!(
            r.success(),
            "adopt {machine}: {:?}\n{}\n{}",
            r.err_message(),
            r.stdout,
            r.stderr
        );
    }
}

fn machine_rows(h: &Harness) -> HashMap<String, String> {
    let (status, data) = h
        .do_request("GET", "/v1/views/machines", None)
        .unwrap_or_else(|e| panic!("the machines View: {e}"));
    assert_eq!(
        status,
        200,
        "the machines View: {status} {}",
        String::from_utf8_lossy(&data)
    );
    #[derive(Deserialize)]
    struct View {
        #[serde(default)]
        rows: Vec<Row>,
    }
    #[derive(Deserialize)]
    struct Row {
        observed_at: String,
        current: Current,
    }
    #[derive(Deserialize)]
    struct Current {
        machine: String,
    }
    let view: View = serde_json::from_slice(&data).unwrap_or_else(|e| {
        panic!(
            "the machines View decode: {e}\n{}",
            String::from_utf8_lossy(&data)
        )
    });
    view.rows
        .into_iter()
        .map(|row| (row.current.machine, row.observed_at))
        .collect()
}

fn run_forge(h: &Harness, intents: &Path, args: &[&str]) -> sw_gates::cli::CliOutput {
    run_cli(h, intents, args)
}

// ============================================================================
// Ported from tools/internal/gates/lifecycle_test.go (6 tests)
// ============================================================================

#[test]
fn test_the_clis_provision_runs_as_a_composite() {
    let Some(h) = Harness::try_start(
        "test_the_clis_provision_runs_as_a_composite",
        Options {
            config: LIFECYCLE_CONFIG.to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    adopt_unaccounted(&h);
    let intents = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));

    let r = run_forge(
        &h,
        intents.path(),
        &[
            "machine",
            "provision",
            "apple/int-9313",
            "--branch",
            "INT-9313",
            "-o",
            "jsonl",
        ],
    );
    assert!(
        r.success(),
        "provision: {:?}\n{}",
        r.err_message(),
        r.stderr
    );
    let mut progress = Vec::new();
    let mut children = Vec::new();
    for e in entries_of(&r.stdout) {
        if e.intent == "progress" {
            progress.push(e.stage);
        } else if e.intent == "child"
            && let Some(child) = e.child
            && child.id.is_some()
        {
            children.push(child.key);
        }
    }
    let mut want_progress: Vec<&str> = STAGES.to_vec();
    want_progress.push("done");
    let progress_refs: Vec<&str> = progress.iter().map(String::as_str).collect();
    let children_refs: Vec<&str> = children.iter().map(String::as_str).collect();
    assert!(
        progress_refs == want_progress && children_refs == STAGES,
        "progress {progress:?}, children {children:?}\n{}",
        r.stdout
    );

    let r = run_forge(
        &h,
        intents.path(),
        &[
            "machine",
            "provision",
            "apple/int-9313",
            "--branch",
            "INT-9314",
        ],
    );
    assert!(
        r.success()
            && r.stdout
                .contains("provisioned apple/int-9313 for branch INT-9314")
            && r.stderr.contains("→ build (4/5)"),
        "human provision: {:?}\n{}\n{}",
        r.err_message(),
        r.stdout,
        r.stderr
    );
    let runs = stage_runs(&h);
    for stage in STAGES {
        assert_eq!(
            runs.get(*stage).copied().unwrap_or(0),
            2,
            "{stage} ran {} times over two provisions",
            runs.get(*stage).copied().unwrap_or(0)
        );
    }
}

#[test]
fn test_a_provision_takes_a_steer_before_its_next_stage() {
    let Some(h) = Harness::try_start(
        "test_a_provision_takes_a_steer_before_its_next_stage",
        Options {
            config: LIFECYCLE_CONFIG.to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    adopt_unaccounted(&h);
    let intents = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    fault(&h, "hold_stage", "companion");

    let r = run_forge(
        &h,
        intents.path(),
        &[
            "machine",
            "provision",
            "apple/int-9313",
            "--branch",
            "INT-9299",
            "--key",
            "cli-provision-int-9299",
            "--no-wait",
            "-o",
            "json",
        ],
    );
    let parent: Operation = serde_json::from_str(&r.stdout)
        .unwrap_or_else(|e| panic!("provision: {e}\n{}\n{}", r.stdout, r.stderr));
    assert!(
        r.success(),
        "provision: {:?}\n{}\n{}",
        r.err_message(),
        r.stdout,
        r.stderr
    );
    let companion = running_stage(&h, &parent.id, "companion");

    for verb in ["steer", "queue"] {
        let r = run_forge(
            &h,
            intents.path(),
            &["operation", verb, &parent.id, r#"{"offline": true}"#],
        );
        assert!(
            r.success(),
            "{verb}: {:?}\n{}\n{}",
            r.err_message(),
            r.stdout,
            r.stderr
        );
    }
    let refused = run_forge(
        &h,
        intents.path(),
        &[
            "operation",
            "steer",
            &companion,
            r#"{"offline": true}"#,
            "-o",
            "json",
        ],
    );
    let compacted = serde_json::from_str::<Value>(&refused.stdout)
        .ok()
        .map(|v| v.to_string())
        .unwrap_or_default();
    assert!(
        refused
            .err_message()
            .is_some_and(|e| e.contains("SW_WHEN_BUSY_REJECTED"))
            && compacted.contains(r#""declared":"reject""#),
        "a steer of the companion stage: {:?}\n{}\n{}",
        refused.err_message(),
        refused.stdout,
        refused.stderr
    );

    let mut steered = None;
    let ok = wait_for_every(Duration::from_secs(10), Duration::from_millis(20), || {
        let current = operation_by_id(&h, &parent.id);
        let offline = current
            .arguments
            .get("offline")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        steered = Some(current);
        offline
    });
    let steered = steered.unwrap_or_else(|| panic!("parent never read"));
    assert!(
        ok,
        "the steer never applied while the companion ran: {steered:?}"
    );
    assert!(
        steered.state == OperationState::Waiting
            && operation_by_id(&h, &companion).state == OperationState::Running,
        "parent {}, companion {}",
        steered.state,
        operation_by_id(&h, &companion).state
    );

    release(&h);
    let op = by_key(&h, "cli-provision-int-9299");
    assert_eq!(
        op.state,
        OperationState::Succeeded,
        "the provision ended {} {:?}",
        op.state,
        op.result
    );

    let steers: Vec<JournalEntry> = journal(&h, &parent.id)
        .into_iter()
        .filter(|e| e.intent == "steer" || e.intent == "queue")
        .collect();
    let mut got: HashMap<String, Vec<String>> = HashMap::new();
    for e in &steers {
        got.entry(e.intent.clone())
            .or_default()
            .push(e.applied.clone());
    }
    let last = steers
        .last()
        .map(|e| format!("{}/{}", e.intent, e.applied))
        .unwrap_or_default();
    assert!(
        got.get("steer").map(Vec::as_slice) == Some(&[String::new(), "boundary".to_owned()][..])
            && got.get("queue").map(Vec::as_slice) == Some(&[String::new(), "idle".to_owned()][..])
            && last == "queue/idle",
        "the steer and queue entries {got:?}, last {last}"
    );

    let op = operation_by_id(&h, &parent.id);
    for (stage, want) in [
        ("credentials", false),
        ("companion", false),
        ("repositories", true),
        ("build", true),
        ("stack", true),
    ] {
        let child = operation_by_id(&h, &child_id(&op, stage));
        let offline = child
            .arguments
            .get("offline")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        assert_eq!(
            offline, want,
            "{stage} ran with offline {offline}: {:?}",
            child.arguments
        );
    }
    assert_eq!(
        stage_runs(&h).get("companion").copied().unwrap_or(0),
        1,
        "the companion ran multiple times"
    );
}

#[test]
fn test_a_cancel_of_a_provision_reaches_its_running_stage_first() {
    let Some(h) = Harness::try_start(
        "test_a_cancel_of_a_provision_reaches_its_running_stage_first",
        Options {
            config: LIFECYCLE_CONFIG.to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    adopt_unaccounted(&h);
    let intents = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    fault(&h, "hold_stage", "build");

    let r = run_forge(
        &h,
        intents.path(),
        &[
            "machine",
            "provision",
            "apple/int-9313",
            "--branch",
            "INT-9400",
            "--key",
            "cli-provision-int-9400",
            "--no-wait",
            "-o",
            "json",
        ],
    );
    let parent: Operation = serde_json::from_str(&r.stdout)
        .unwrap_or_else(|e| panic!("provision: {e}\n{}\n{}", r.stdout, r.stderr));
    assert!(
        r.success(),
        "provision: {:?}\n{}\n{}",
        r.err_message(),
        r.stdout,
        r.stderr
    );
    let build = running_stage(&h, &parent.id, "build");

    let cancelled = run_forge(
        &h,
        intents.path(),
        &["operation", "cancel", &parent.id, "--wait", "-o", "json"],
    );
    let op: Operation = serde_json::from_str(&cancelled.stdout).unwrap_or_else(|e| {
        panic!(
            "forge operation cancel: {e}\n{}\n{}",
            cancelled.stdout, cancelled.stderr
        )
    });
    assert!(
        cancelled.success() && op.state == OperationState::Cancelled,
        "forge operation cancel: {:?} {}\n{}\n{}",
        cancelled.err_message(),
        op.state,
        cancelled.stdout,
        cancelled.stderr
    );
    let stage = operation_by_id(&h, &build);
    assert_eq!(
        stage.state,
        OperationState::Cancelled,
        "the running build stage ended {}",
        stage.state
    );
    let stack = child_id(&operation_by_id(&h, &parent.id), "stack");
    assert!(
        stack.is_empty(),
        "the stack stage was dispatched after the cancel: {stack}"
    );
    let stage_journal = journal(&h, &build);
    let parent_journal = journal(&h, &parent.id);
    let at = |entries: &[JournalEntry], kind: &str, intent: &str| -> i64 {
        entries
            .iter()
            .find(|e| e.kind == kind && (intent.is_empty() || e.intent == intent))
            .map_or(0, |e| e.seq)
    };
    let stage_cancel = at(&stage_journal, "admitted", "cancel");
    let stage_settled = at(&stage_journal, "settled", "");
    let parent_cancel = at(&parent_journal, "admitted", "cancel");
    let parent_settled = at(&parent_journal, "settled", "");
    assert!(
        stage_cancel != 0
            && parent_cancel != 0
            && stage_settled != 0
            && parent_settled != 0
            && stage_cancel > parent_cancel
            && stage_settled < parent_settled,
        "the cancel did not run bottom-up: parent cancel {parent_cancel} settled {parent_settled}, stage cancel {stage_cancel} settled {stage_settled}"
    );
    let runs = stage_runs(&h);
    assert!(
        runs.get("build").copied().unwrap_or(0) == 0
            && runs.get("stack").copied().unwrap_or(0) == 0
            && runs.get("repositories").copied().unwrap_or(0) == 1,
        "the stages ran {runs:?}"
    );
    eprintln!(
        "parent cancel {parent_cancel}, stage cancel {stage_cancel}, stage settled {stage_settled}, parent settled {parent_settled}"
    );
}

#[test]
fn test_a_delete_removes_the_machine_a_create_made() {
    let Some(h) = Harness::try_start(
        "test_a_delete_removes_the_machine_a_create_made",
        Options {
            config: LIFECYCLE_CONFIG.to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    let intents = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let r = run_forge(
        &h,
        intents.path(),
        &[
            "machine",
            "create",
            "apple/int-9402",
            "--branch",
            "INT-9402",
            "--key",
            "create-int-9402",
        ],
    );
    assert!(r.success(), "create: {:?}\n{}", r.err_message(), r.stderr);
    let runs = stage_runs(&h);
    assert!(
        runs.get("machine").copied().unwrap_or(0) == 1
            && runs.get("stack").copied().unwrap_or(0) == 1,
        "the create ran {runs:?}"
    );
    let deleted = submit(
        &h,
        "delete-int-9402",
        MACHINE_DELETE_V1,
        json!({"machine": "apple/int-9402"}),
    );
    assert_eq!(
        settled(&h, &deleted),
        OperationState::Succeeded,
        "the delete did not succeed"
    );
    let again = submit(
        &h,
        "delete-int-9402-again",
        MACHINE_DELETE_V1,
        json!({"machine": "apple/int-9402"}),
    );
    assert_eq!(
        settled(&h, &again),
        OperationState::Failed,
        "a delete of the gone machine did not fail"
    );
    let effects = ledger_effects(&h);
    assert_eq!(
        effects.get("delete").copied().unwrap_or(0),
        1,
        "the ledger: {effects:?}"
    );
}

#[test]
fn test_a_delete_takes_its_machine_out_of_the_machines_view() {
    let config = "\
fleet:
  local_name: gate
instances:
  - id: apple
    kind: fake
    configuration:
      resources:
        - {name: int-9313, state: running}
        - {name: scratch-9480, state: stopped}
";
    let Some(h) = Harness::try_start(
        "test_a_delete_takes_its_machine_out_of_the_machines_view",
        Options {
            config: config.to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    fleet_once_read(&h);
    let rows = machine_rows(&h);
    assert!(
        rows.get("apple/scratch-9480")
            .is_some_and(|s| !s.is_empty())
            && rows.get("apple/int-9313").is_some_and(|s| !s.is_empty()),
        "the machines View before the delete: {rows:?}"
    );
    assert!(
        !rows.contains_key("fake/scratch-9480") && !rows.contains_key("fake/int-9313"),
        "kind aliases must not duplicate the apple inventory: {rows:?}"
    );
    let deleted = submit(
        &h,
        "delete-scratch-9480",
        MACHINE_DELETE_V1,
        json!({"machine": "apple/scratch-9480"}),
    );
    assert_eq!(
        settled(&h, &deleted),
        OperationState::Succeeded,
        "the delete did not succeed"
    );
    let rows = machine_rows(&h);
    assert!(
        !rows.contains_key("apple/scratch-9480"),
        "the machines View still lists the deleted machine: {rows:?}"
    );
    assert!(
        rows.get("apple/int-9313").is_some_and(|s| !s.is_empty()),
        "the delete took the other machine out of the View too: {rows:?}"
    );
}

#[test]
fn test_a_create_killed_between_stages_finishes_under_one_owner_once_a_read_lists_its_machine() {
    let Some(mut h) = Harness::try_start(
        "test_a_create_killed_between_stages_finishes_under_one_owner_once_a_read_lists_its_machine",
        Options {
            config: LIFECYCLE_CONFIG.to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    fault(&h, "hold_stage", "companion");
    let id = submit(
        &h,
        "create-int-9403",
        MACHINE_CREATE_V1,
        json!({"machine": "int-9403", "branch": "INT-9403"}),
    );
    running_stage(&h, &id, "companion");
    h.kill();
    h.restart();
    fleet_once_read(&h);
    release(&h);
    let state = settled(&h, &id);
    assert_eq!(
        state,
        OperationState::Succeeded,
        "the create ended {state}: {:?}",
        operation_by_id(&h, &id).result
    );
}

// ============================================================================
// Ported from tools/internal/gates/undo_test.go (4 tests)
// ============================================================================

#[test]
fn test_the_clis_undo_of_a_create_deletes_the_machine() {
    let Some(h) = Harness::try_start(
        "test_the_clis_undo_of_a_create_deletes_the_machine",
        Options {
            config: LIFECYCLE_CONFIG.to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    adopt_unaccounted(&h);
    let intents = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    fleet_once_read(&h);

    let r = run_forge(
        &h,
        intents.path(),
        &[
            "machine",
            "create",
            "int-9402",
            "--branch",
            "INT-9402",
            "--key",
            "create-int-9402",
        ],
    );
    assert!(r.success(), "create: {:?}\n{}", r.err_message(), r.stderr);
    let create = by_key(&h, "create-int-9402");
    assert_eq!(
        create.state,
        OperationState::Succeeded,
        "the create ended {}",
        create.state
    );
    let r = run_forge(
        &h,
        intents.path(),
        &["operation", "undo", &create.id, "--wait", "-o", "json"],
    );
    let reverse: Operation = serde_json::from_str(&r.stdout)
        .unwrap_or_else(|e| panic!("undo: {e}\n{}\n{}", r.stdout, r.stderr));
    assert!(
        r.success(),
        "undo: {:?}\n{}\n{}",
        r.err_message(),
        r.stdout,
        r.stderr
    );
    let deletes = ledger_effects(&h).get("delete").copied().unwrap_or(0);
    assert!(
        reverse.capability.as_str() == MACHINE_DELETE_V1
            && reverse.state == OperationState::Succeeded
            && deletes == 1,
        "the reverse is {} {} after {deletes} deletions",
        *reverse.capability,
        reverse.state
    );
    let after = operation_by_id(&h, &create.id);
    assert!(
        after.compensation.as_ref() == Some(&reverse.id)
            && after.state == OperationState::Succeeded,
        "the create records compensation {:?} and {}",
        after.compensation,
        after.state
    );
    let again = run_forge(
        &h,
        intents.path(),
        &["operation", "undo", &create.id, "-o", "json"],
    );
    assert!(
        again.success() && again.stdout.contains(reverse.id.as_str()),
        "a second undo: {:?}\n{}\n{}",
        again.err_message(),
        again.stdout,
        again.stderr
    );
    let deletes = ledger_effects(&h).get("delete").copied().unwrap_or(0);
    assert_eq!(
        deletes, 1,
        "a second undo deleted again: {deletes} deletions"
    );

    let r = run_forge(
        &h,
        intents.path(),
        &["fleet", "wake", "int-9313", "--key", "wake-int-9313"],
    );
    assert!(r.success(), "wake: {:?}\n{}", r.err_message(), r.stderr);
    let wake = by_key(&h, "wake-int-9313");
    let refused = run_forge(
        &h,
        intents.path(),
        &["operation", "undo", &wake.id, "-o", "json"],
    );
    let combined = format!("{}{}", refused.stdout, refused.stderr);
    assert!(
        !refused.success()
            && combined.contains("SW_UNDO_NO_COMPENSATION")
            && refused.stdout.contains(r#""remaining_effect""#),
        "undo of a wake: {:?}\n{}\n{}",
        refused.err_message(),
        refused.stdout,
        refused.stderr
    );
}

#[test]
fn test_the_clis_generations_list_and_abandon_a_waiting_create() {
    let Some(h) = Harness::try_start(
        "test_the_clis_generations_list_and_abandon_a_waiting_create",
        Options {
            config: LIFECYCLE_CONFIG.to_owned(),
            approvals: Some(String::new()),
            ..Options::default()
        },
    ) else {
        return;
    };
    let intents = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    fleet_once_read(&h);

    let r = run_forge(
        &h,
        intents.path(),
        &[
            "machine",
            "create",
            "int-9403",
            "--branch",
            "INT-9403",
            "--key",
            "create-int-9403",
            "--no-wait",
        ],
    );
    assert!(r.success(), "create: {:?}\n{}", r.err_message(), r.stderr);
    let create = waiting_on(&h, "create-int-9403");

    #[derive(Debug, Deserialize)]
    struct GenerationsView {
        current: CurrentGen,
        #[serde(default)]
        rows: Vec<GenerationRow>,
    }
    #[derive(Debug, Deserialize)]
    struct CurrentGen {
        registry: i64,
    }
    #[derive(Debug, Deserialize)]
    struct GenerationRow {
        capability: String,
        #[serde(default)]
        operations: Vec<GenOp>,
        #[serde(default)]
        migration: Option<Value>,
    }
    #[derive(Debug, Deserialize)]
    struct GenOp {
        id: String,
    }

    let r = run_forge(&h, intents.path(), &["generations", "-o", "json"]);
    let view: GenerationsView = serde_json::from_str(&r.stdout)
        .unwrap_or_else(|e| panic!("generations: {e}\n{}", r.stdout));
    assert!(
        r.success() && view.current.registry != 0 && view.rows.len() == 1,
        "generations: {:?}\n{}",
        r.err_message(),
        r.stdout
    );
    let row = &view.rows[0];
    assert!(
        row.capability == MACHINE_CREATE_V1
            && row.operations.len() == 1
            && row.operations[0].id == *create.id
            && row.migration.as_ref().is_none_or(Value::is_null),
        "the row: {row:?}"
    );
    let r = run_forge(&h, intents.path(), &["generations"]);
    assert!(
        r.success()
            && r.stdout.contains(MACHINE_CREATE_V1)
            && r.stdout.contains(create.id.as_str()),
        "the table: {:?}\n{}",
        r.err_message(),
        r.stdout
    );
    let r = run_forge(&h, intents.path(), &["operation", "abandon", &create.id]);
    assert!(!r.success(), "an abandon without a consequence was sent");
    let r = run_forge(
        &h,
        intents.path(),
        &[
            "operation",
            "abandon",
            &create.id,
            "--consequence",
            "Nobody approved int-9403; nothing was made.",
        ],
    );
    assert!(r.success(), "abandon: {:?}\n{}", r.err_message(), r.stderr);
    let after = operation_by_id(&h, &create.id);
    assert_eq!(
        after.state,
        OperationState::Failed,
        "the create is {}",
        after.state
    );
    let result = serde_json::to_string(&after.result).unwrap_or_default();
    assert!(
        result.contains("SW_OPERATION_ABANDONED") && result.contains("Nobody approved int-9403"),
        "the result: {result}"
    );
    let r = run_forge(&h, intents.path(), &["generations", "-o", "json"]);
    let view: GenerationsView = serde_json::from_str(&r.stdout)
        .unwrap_or_else(|e| panic!("after the abandon: {e}\n{}", r.stdout));
    assert!(
        r.success() && view.rows.is_empty(),
        "after the abandon: {:?}\n{}",
        r.err_message(),
        r.stdout
    );
    let runs = stage_runs(&h);
    assert_eq!(
        runs.get("machine").copied().unwrap_or(0),
        0,
        "an abandoned create ran its stages: {runs:?}"
    );
}

#[test]
fn test_the_clis_install_check_refuses_a_build_that_cannot_run_what_the_store_pins() {
    let Some((forged, _profile)) = optimised_forged() else {
        return;
    };
    let Some(h) = Harness::try_start(
        "test_the_clis_install_check_refuses_a_build_that_cannot_run_what_the_store_pins",
        Options {
            config: LIFECYCLE_CONFIG.to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    let intents = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    fault(&h, "hold_stage", "build");

    let r = run_forge(
        &h,
        intents.path(),
        &[
            "machine",
            "create",
            "apple/int-9405",
            "--branch",
            "INT-9405",
            "--key",
            "create-int-9405",
            "--no-wait",
            "-o",
            "json",
        ],
    );
    let create: Operation = serde_json::from_str(&r.stdout)
        .unwrap_or_else(|e| panic!("create: {e}\n{}\n{}", r.stdout, r.stderr));
    assert!(
        r.success(),
        "create: {:?}\n{}\n{}",
        r.err_message(),
        r.stdout,
        r.stderr
    );
    running_stage(&h, &create.id, "build");

    let bin = cli_binary().unwrap_or_else(|e| panic!("build somewhere CLI: {e}"));
    let env = cli_env(&h.home, &h.socket, Some(&h.store), Some(&h.state));
    let forged_str = forged.display().to_string();
    let check = run_binary(
        &bin,
        None,
        &env,
        &["daemon", "install", "--check-only", "--build", &forged_str],
        None,
        None,
    );
    let combined = format!("{}{}", check.stdout, check.stderr);
    let expected = format!(
        "{} pins machine.create.v1, which this build does not register",
        *create.id
    );
    assert!(
        !check.success()
            && combined.contains("SW_DAEMON_BUILD_PINNED")
            && combined.contains(&expected),
        "the install check: err={:?} output={combined}",
        check.err_message()
    );
    let r = run_forge(
        &h,
        intents.path(),
        &[
            "operation",
            "abandon",
            &create.id,
            "--consequence",
            "int-9405 stays half made; delete it by hand.",
        ],
    );
    assert!(r.success(), "abandon: {:?}\n{}", r.err_message(), r.stderr);

    let mut last_err = None;
    let mut last_combined = String::new();
    let ok = wait_for_every(Duration::from_secs(10), Duration::from_millis(50), || {
        let check = run_binary(
            &bin,
            None,
            &env,
            &["daemon", "install", "--check-only", "--build", &forged_str],
            None,
            None,
        );
        last_err = check.err_message();
        last_combined = format!("{}{}", check.stdout, check.stderr);
        check.success()
    });
    assert!(
        ok,
        "the install check after the abandon: err={last_err:?} output={last_combined}"
    );
}

#[test]
fn test_a_cancelled_create_stops_the_machine_it_booted_and_its_undo_deletes_it() {
    let Some(h) = Harness::try_start(
        "test_a_cancelled_create_stops_the_machine_it_booted_and_its_undo_deletes_it",
        Options {
            config: LIFECYCLE_CONFIG.to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    let intents = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    fault(&h, "hold_stage", "build");

    let r = run_forge(
        &h,
        intents.path(),
        &[
            "machine",
            "create",
            "apple/int-9404",
            "--branch",
            "INT-9404",
            "--key",
            "create-int-9404",
            "--no-wait",
            "-o",
            "json",
        ],
    );
    let create: Operation = serde_json::from_str(&r.stdout)
        .unwrap_or_else(|e| panic!("create: {e}\n{}\n{}", r.stdout, r.stderr));
    assert!(
        r.success(),
        "create: {:?}\n{}\n{}",
        r.err_message(),
        r.stdout,
        r.stderr
    );
    running_stage(&h, &create.id, "build");
    let cancelled = run_forge(
        &h,
        intents.path(),
        &["operation", "cancel", &create.id, "--wait", "-o", "json"],
    );
    let op: Operation = serde_json::from_str(&cancelled.stdout)
        .unwrap_or_else(|e| panic!("cancel: {e}\n{}\n{}", cancelled.stdout, cancelled.stderr));
    assert!(
        cancelled.success() && op.state == OperationState::Cancelled,
        "cancel: {:?} {}\n{}\n{}",
        cancelled.err_message(),
        op.state,
        cancelled.stdout,
        cancelled.stderr
    );
    let op = operation_by_id(&h, &create.id);
    #[derive(Deserialize)]
    struct CancelResult {
        #[serde(default)]
        summary: String,
        machine: CancelMachine,
    }
    #[derive(Deserialize)]
    struct CancelMachine {
        cleanup: CancelCleanup,
    }
    #[derive(Deserialize)]
    struct CancelCleanup {
        #[serde(default)]
        state: String,
        #[serde(default)]
        incomplete: bool,
    }
    let data = serde_json::to_string(&op.result).unwrap_or_default();
    let result: CancelResult = serde_json::from_str(&data)
        .unwrap_or_else(|e| panic!("the cancelled create's result ({e}): {data}"));
    assert!(
        result.summary
            == "Cancelled in the build stage. int-9404 is stopped and incomplete; undo deletes it."
            && result.machine.cleanup.state == "stopped"
            && result.machine.cleanup.incomplete,
        "the cancelled create's result: {data}"
    );
    let stop = operation_by_id(&h, &child_id(&op, "cleanup"));
    assert!(
        stop.capability.as_str() == MACHINE_STOP_V1 && stop.state == OperationState::Succeeded,
        "the cleanup is {} {}",
        *stop.capability,
        stop.state
    );
    let effects = ledger_effects(&h);
    assert!(
        effects.get("stop").copied().unwrap_or(0) == 1
            && effects.get("delete").copied().unwrap_or(0) == 0
            && effects.get("stage.build").copied().unwrap_or(0) == 0,
        "the cancel ran {effects:?}"
    );
    let undo = run_forge(
        &h,
        intents.path(),
        &["operation", "undo", &create.id, "--wait", "-o", "json"],
    );
    let reverse: Operation = serde_json::from_str(&undo.stdout)
        .unwrap_or_else(|e| panic!("undo: {e}\n{}\n{}", undo.stdout, undo.stderr));
    assert!(
        undo.success() && reverse.state == OperationState::Succeeded,
        "undo: {:?}\n{}\n{}",
        undo.err_message(),
        undo.stdout,
        undo.stderr
    );
    let arguments = serde_json::to_string(&reverse.arguments).unwrap_or_default();
    assert!(
        arguments.contains(r#""force":true"#)
            && arguments.contains(create.id.as_str())
            && ledger_effects(&h).get("delete").copied().unwrap_or(0) == 1,
        "the reverse ran with {arguments}"
    );
}
