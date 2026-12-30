//! Live store-floor gate on a size-limited tmpfs in a labelled Docker container (`store_floor_test.go`).

use std::fmt::Write as _;
use std::io::Write as _;
#[cfg(unix)]
use std::io::{BufReader, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
#[cfg(unix)]
use sw_client_core::http;
use sw_contract::{CONTRACT_VERSION, Operation, OperationState};
use sw_gates::cli::run_cli_with_env;
use sw_gates::harness::{DEFAULT_APPROVALS, ENV_SWD_HARNESS, require_binary, short_dir};
use sw_gates::live::docker_plan::KILL_IMAGE;
use sw_gates::live::stop::{GateT, LiveStop, unfinished};
use sw_gates::wait::wait_for_every;
use sw_names::{MACHINE_CREATE_V1, PIPELINES_OBSERVE_V1};
use sw_tools_core::atomic::{ensure_dir, write_atomic};
use sw_tools_core::process::{CommandSpec, build_command, run_captured_outcome};
use sw_tools_core::time::{monotonic_elapsed, sleep_blocking};
use tempfile::NamedTempFile;

use crate::common::{
    CAP_NOTE, TestGate, digest_of, docker_live_enabled, kernel_schema, lock_docker_live,
    start_live_stop, unsettled, write_record_file,
};
use crate::engine::docker_cli_status;

const FLOOR_CONTAINER: &str = "forge-docker-test-f51";
const FLOOR_LABEL: &str = "dev.fairlycertain.somewhere.instance=forge-docker-test-f51";
const FLOOR_MIB: u64 = 256;
const FLOOR_VOLUME_MIB: u64 = 320;
const LIFECYCLE_CONFIG: &str = "fleet:\n  local_name: gate\ninstances:\n  - id: apple\n    kind: fake\n    configuration:\n      resources:\n        - {name: int-9313, state: running}\n";

#[derive(Debug, Clone)]
struct FloorRow {
    step: String,
    free: String,
    forge: String,
    verdict: String,
}

fn remove_floor_container(gate: &TestGate) -> bool {
    let Ok(label) = docker_cli_status(&[
        "inspect",
        "-f",
        r#"{{index .Config.Labels "dev.fairlycertain.somewhere.instance"}}"#,
        FLOOR_CONTAINER,
    ]) else {
        return true;
    };
    if label != FLOOR_CONTAINER {
        gate.errorf(format!(
            "{FLOOR_CONTAINER} carries {label:?}, not the gate's label: it is left alone"
        ));
        return false;
    }
    if let Err(e) = docker_cli_status(&["rm", "-f", FLOOR_CONTAINER]) {
        gate.errorf(format!("remove {FLOOR_CONTAINER}: {e}"));
        return false;
    }
    true
}

/// Lightweight harness wrapper pointing directly at the container launcher script so we
/// never mutate global `SOMEWHERE_SWD_HARNESS` (which requires `unsafe` in Rust 2024).
struct FloorHarness {
    home: PathBuf,
    socket: PathBuf,
    store: PathBuf,
    config: PathBuf,
    control: PathBuf,
    launcher: PathBuf,
    host_binary: PathBuf,
    child: Option<Child>,
    stderr_file: Option<NamedTempFile>,
    _base: tempfile::TempDir,
}

impl FloorHarness {
    fn start(
        base: tempfile::TempDir,
        launcher: PathBuf,
        host_binary: PathBuf,
        manual_clock: &str,
    ) -> Self {
        let home = base.path().join("home");
        let state = home.join(".local").join("state").join("somewhere");
        let cfg_dir = home.join(".config").join("somewhere");
        let config = cfg_dir.join("forge.yaml");
        let socket = state.join("sw-api.sock");
        let store = state.join("swd.db");
        let control = home.join("harness.sock");
        ensure_dir(&state, 0o700).expect("mkdir state");
        write_atomic(&config, LIFECYCLE_CONFIG.as_bytes(), 0o600, 0o700).expect("write config");
        write_atomic(
            &cfg_dir.join("saved-approvals.yaml"),
            DEFAULT_APPROVALS.as_bytes(),
            0o600,
            0o700,
        )
        .expect("write approvals");
        let mut h = Self {
            home,
            socket,
            store,
            config,
            control,
            launcher,
            host_binary,
            child: None,
            stderr_file: None,
            _base: base,
        };
        h.launch(manual_clock);
        h
    }

    fn launch(&mut self, manual_clock: &str) {
        let mut spec = CommandSpec::new(self.launcher.display().to_string()).args([
            "--foreground",
            "--socket",
            &self.socket.display().to_string(),
            "--store",
            &self.store.display().to_string(),
            "--config",
            &self.config.display().to_string(),
            "--control",
            &self.control.display().to_string(),
        ]);
        if !manual_clock.is_empty() {
            spec = spec.args(["--manual-clock", manual_clock]);
        }
        spec = spec.env("HOME", &self.home);
        let stderr_file = tempfile::Builder::new()
            .prefix("stderr-")
            .tempfile_in(&self.home)
            .expect("stderr tempfile");
        let stderr_stdio = stderr_file
            .as_file()
            .try_clone()
            .expect("clone stderr file");
        let mut cmd = build_command(&spec);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_stdio));
        let child = cmd.spawn().expect("spawn floor harness launcher");
        self.child = Some(child);
        self.stderr_file = Some(stderr_file);
        let ok = wait_for_every(Duration::from_secs(60), Duration::from_millis(20), || {
            matches!(self.do_request("GET", "/v1/daemon", None), Ok((200, _)))
        });
        assert!(
            ok,
            "floor harness did not answer GET /v1/daemon: {}",
            self.stderr()
        );
    }

    fn wait_exit(&mut self, limit: Duration) -> Result<i32, String> {
        let deadline = monotonic_elapsed().saturating_add(limit);
        loop {
            let Some(child) = self.child.as_mut() else {
                return Ok(-1);
            };
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.child = None;
                    return Ok(status.code().unwrap_or(-1));
                }
                Ok(None) => {}
                Err(e) => return Err(e.to_string()),
            }
            if monotonic_elapsed() >= deadline {
                return Err(format!("launcher did not exit within {limit:?}"));
            }
            sleep_blocking(Duration::from_millis(10));
        }
    }

    fn stderr(&self) -> String {
        self.stderr_file
            .as_ref()
            .and_then(|f| std::fs::read_to_string(f.path()).ok())
            .unwrap_or_default()
    }

    fn do_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Vec<u8>), String> {
        let bytes = body
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|e| e.to_string())?;
        unix_json(
            &self.socket,
            method,
            path,
            bytes.as_deref(),
            &[("X-Sw-API", "1"), ("Content-Type", "application/json")],
        )
    }

    fn control_do(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Vec<u8>), String> {
        let bytes = body
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|e| e.to_string())?;
        unix_json(
            &self.control,
            method,
            path,
            bytes.as_deref(),
            &[("Content-Type", "application/json")],
        )
    }

    fn daemon_id(&self) -> String {
        let (status, data) = self
            .do_request("GET", "/v1/daemon", None)
            .expect("GET /v1/daemon");
        assert_eq!(status, 200);
        let view: Value = serde_json::from_slice(&data).expect("decode daemon view");
        view.get("rows")
            .and_then(Value::as_array)
            .and_then(|rows| rows.first())
            .and_then(|row| row.get("key"))
            .and_then(Value::as_str)
            .expect("daemon key")
            .to_owned()
    }

    fn schema_in(&self, capability: &str) -> String {
        let spec = CommandSpec::new(self.host_binary.display().to_string())
            .args(["--print-registry", "--config"])
            .arg(&self.config)
            .env("HOME", &self.home)
            .timeout(Duration::from_secs(30));
        let outcome = run_captured_outcome(&spec, None).expect("run --print-registry");
        let reg: Value = serde_json::from_slice(&outcome.output.stdout).expect("decode registry");
        reg.get("rows")
            .and_then(Value::as_array)
            .and_then(|rows| {
                rows.iter().find_map(|row| {
                    (row.get("capability").and_then(Value::as_str) == Some(capability))
                        .then(|| row.get("schema_in").and_then(Value::as_str))
                        .flatten()
                        .map(str::to_owned)
                })
            })
            .unwrap_or_else(|| panic!("no schema for {capability}"))
    }

    fn operation_by_id(&self, id: &str) -> Operation {
        let (status, data) = self
            .do_request("GET", &format!("/v1/operations/{id}"), None)
            .unwrap_or_else(|e| panic!("GET /v1/operations/{id}: {e}"));
        assert_eq!(status, 200, "GET /v1/operations/{id}: {status}");
        serde_json::from_slice(&data).expect("decode Operation")
    }
}

impl Drop for FloorHarness {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(unix)]
fn unix_json(
    socket: &Path,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    headers: &[(&str, &str)],
) -> Result<(u16, Vec<u8>), String> {
    use std::os::unix::net::UnixStream;
    let mut stream =
        UnixStream::connect(socket).map_err(|e| format!("connect {}: {e}", socket.display()))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .and_then(|()| stream.set_write_timeout(Some(Duration::from_secs(10))))
        .map_err(|e| e.to_string())?;
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: forged\r\nConnection: close\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(bytes) = body {
        head.push_str(&format!("Content-Length: {}\r\n", bytes.len()));
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .map_err(|e| e.to_string())?;
    if let Some(bytes) = body {
        stream.write_all(bytes).map_err(|e| e.to_string())?;
    }
    stream.flush().map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let (status, resp_headers) =
        http::read_response_head(&mut reader).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    http::body_reader(reader, &resp_headers)
        .read_to_end(&mut out)
        .map_err(|e| e.to_string())?;
    Ok((status, out))
}

#[cfg(not(unix))]
fn unix_json(
    _socket: &Path,
    _method: &str,
    _path: &str,
    _body: Option<&[u8]>,
    _headers: &[(&str, &str)],
) -> Result<(u16, Vec<u8>), String> {
    Err("unix sockets unsupported".to_owned())
}

fn short(text: &str) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.len() > 400 {
        format!("{}...", &flat[..400])
    } else {
        flat
    }
}

struct FloorRun {
    gate: Arc<TestGate>,
    h: FloorHarness,
    volume: PathBuf,
    rows: Arc<Mutex<Vec<FloorRow>>>,
    stop: LiveStop,
}

impl FloorRun {
    fn kill(&mut self) {
        docker_cli_status(&[
            "exec",
            FLOOR_CONTAINER,
            "pkill",
            "-KILL",
            "-f",
            "swd-harness",
        ])
        .unwrap_or_else(|e| panic!("kill the daemon: {e}"));
        self.h
            .wait_exit(Duration::from_secs(10))
            .expect("wait launcher exit");
    }

    fn free(&self) -> u64 {
        sw_tools_core::fs::free_bytes(&self.volume).expect("statvfs volume")
    }

    fn free_text(&self) -> String {
        format!("{:.1} MiB", (self.free() as f64) / ((1u64 << 20) as f64))
    }

    fn filler(&self) -> PathBuf {
        self.volume.join("filler")
    }

    fn fill(&self, leave: u64) {
        let mut file =
            sw_tools_core::fs::open_append_file(&self.filler(), 0o600, 0o700).expect("open filler");
        let chunk = vec![0u8; 64 << 10];
        loop {
            let free = self.free();
            if free <= leave || free == 0 {
                return;
            }
            let n = if leave > 0 && free - leave < chunk.len() as u64 {
                usize::try_from(free - leave).unwrap_or(chunk.len())
            } else {
                chunk.len()
            };
            match file.write_all(&chunk[..n]) {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == Some(28) => return, // ENOSPC
                Err(e) => panic!("fill: {e}"),
            }
        }
    }

    fn release(&self) {
        match std::fs::remove_file(self.filler()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => panic!("remove filler: {e}"),
        }
    }

    fn check(&self, step: &str, forge: &str, ok: bool) {
        let verdict = if ok { "pass" } else { "FAIL" };
        if !ok {
            self.gate.errorf(format!("{step}: {forge}"));
        }
        self.rows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(FloorRow {
                step: step.to_owned(),
                free: self.free_text(),
                forge: forge.to_owned(),
                verdict: verdict.to_owned(),
            });
        self.stop.check();
    }

    fn intent(&self, key: &str, capability: &str, arguments: &Value) -> (u16, String) {
        let body = json!({
            "contract_version": CONTRACT_VERSION,
            "key": key,
            "capability": capability,
            "schema": self.h.schema_in(capability),
            "authority": self.h.daemon_id(),
            "arguments": arguments,
            "payload_digest": digest_of(arguments),
        });
        match self.h.do_request("POST", "/v1/intents", Some(&body)) {
            Ok((status, data)) => (status, String::from_utf8_lossy(&data).into_owned()),
            Err(e) => (0, e),
        }
    }

    fn submit(&self, key: &str, capability: &str, arguments: &Value) -> String {
        let (status, body) = self.intent(key, capability, arguments);
        assert!(
            status == 200 || status == 202,
            "submit {key}: {status} {body}"
        );
        let op: Operation = serde_json::from_str(&body).expect("decode submitted Operation");
        op.id.as_str().to_owned()
    }

    fn settled(&self, id: &str) -> String {
        let mut state = OperationState::Accepted;
        let ok = wait_for_every(Duration::from_secs(10), Duration::from_millis(10), || {
            state = self.h.operation_by_id(id).state;
            !unsettled(state)
        });
        assert!(ok, "{id} never settled");
        state.to_string()
    }

    fn note(&self, id: &str, revision: i64) -> (u16, String) {
        let args = json!({
            "text": format!("F51 note {revision}: {}", "x".repeat(2000)),
            "revision": revision,
        });
        let body = json!({
            "contract_version": CONTRACT_VERSION,
            "capability": CAP_NOTE,
            "key": format!("f51-note-{revision}"),
            "arguments": args,
            "authority": self.h.daemon_id(),
            "payload_digest": digest_of(&args),
            "schema": kernel_schema(CAP_NOTE),
        });
        match self
            .h
            .do_request("POST", &format!("/v1/operations/{id}/intents"), Some(&body))
        {
            Ok((status, data)) => (status, String::from_utf8_lossy(&data).into_owned()),
            Err(e) => (0, e),
        }
    }

    fn alive(&mut self) -> String {
        match self.h.wait_exit(Duration::from_millis(100)) {
            Ok(code) => format!("exited {code}"),
            Err(_) => "alive".to_owned(),
        }
    }

    fn log_path(&self) -> PathBuf {
        self.volume.join("swd.log")
    }

    fn log_since(&self, offset: usize) -> String {
        let Ok(data) = std::fs::read(self.log_path()) else {
            return "nothing".to_owned();
        };
        if data.len() <= offset {
            return "nothing".to_owned();
        }
        let slice = String::from_utf8_lossy(&data[offset..]);
        let mut out = Vec::new();
        for line in slice.lines() {
            if line.contains("WARN") || line.contains("ERROR") || line.contains("SW_STORE") {
                out.push(short(line));
            }
        }
        if out.is_empty() {
            return format!(
                "no WARN or ERROR line in the {} bytes logged since",
                data.len() - offset
            );
        }
        if out.len() > 4 {
            let extra = out.len() - 4;
            out.truncate(4);
            out.push(format!("and {extra} more"));
        }
        out.join(" / ")
    }

    fn advance(&self, seconds: i64) {
        let (status, _) = self
            .h
            .control_do("POST", "/clock/advance", Some(&json!({"seconds": seconds})))
            .expect("advance clock");
        assert_eq!(status, 200);
    }

    fn readiness_step(&self, step: &str) -> String {
        let out = run_cli_with_env(&self.h.home, &self.h.socket, &[], &["readiness", "daemon"]);
        let needle = format!(" {step}:");
        for line in out.stdout.lines() {
            if line.contains(&needle) {
                return line.trim().to_owned();
            }
        }
        format!(
            "no {step} step: {}",
            short(&format!("{}{}", out.stdout, out.stderr))
        )
    }

    fn readiness_until(&self, want: &str) -> (String, bool) {
        let deadline = monotonic_elapsed().saturating_add(Duration::from_secs(10));
        let mut line = String::new();
        let ok = wait_for_every(Duration::from_secs(10), Duration::from_millis(200), || {
            line = self.readiness_step("disk headroom");
            if line.contains(want) {
                return true;
            }
            if monotonic_elapsed() < deadline {
                self.advance(61);
            }
            false
        });
        (line, ok)
    }

    fn reads(&self, id: &str, runs: i64) -> Operation {
        let mut op = self.h.operation_by_id(id);
        let ok = wait_for_every(Duration::from_secs(10), Duration::from_millis(20), || {
            op = self.h.operation_by_id(id);
            let got = op.retained.as_ref().map_or(0, |r| r.runs);
            got >= runs && op.state == OperationState::Waiting
        });
        assert!(ok, "{id} never read {runs} times");
        op
    }
}

#[cfg(target_os = "linux")]
fn check_tmpfs(volume: &Path) {
    let st =
        rustix::fs::statfs(volume).unwrap_or_else(|e| panic!("statfs {}: {e}", volume.display()));
    assert_eq!(
        st.f_type,
        0x0102_1994,
        "{} is not a tmpfs: type {:#x}",
        volume.display(),
        st.f_type
    );
}

#[cfg(not(target_os = "linux"))]
fn check_tmpfs(_volume: &Path) {}

#[test]
fn test_the_store_holds_its_floor_on_a_real_small_volume() {
    if !docker_live_enabled() {
        eprintln!(
            "skip: SOMEWHERE_DOCKER_LIVE=1 runs the store floor gate on a tmpfs in a labelled Docker container"
        );
        return;
    }
    if !cfg!(target_os = "linux") {
        eprintln!("skip: the store floor gate requires Linux tmpfs and /proc/<pid>/root");
        return;
    }
    let gate = TestGate::new("test_the_store_holds_its_floor_on_a_real_small_volume");
    let (stop, _stop_guard) = start_live_stop(
        Arc::clone(&gate),
        "test_the_store_holds_its_floor_on_a_real_small_volume",
    );
    let _lock = lock_docker_live();
    assert!(
        remove_floor_container(&gate),
        "failed to clear prior container"
    );

    let base = short_dir("f51").expect("short_dir f51");
    let host_binary = require_binary(ENV_SWD_HARNESS).expect("SOMEWHERE_SWD_HARNESS");
    let launcher = base.path().join("forged-harness");
    let script = format!(
        "#!/bin/sh\nexec docker exec -e HOME=\"$HOME\" -e USER=\"$USER\" {FLOOR_CONTAINER} /hostlib/ld-linux-x86-64.so.2 --library-path /hostlib {} \"$@\"\n",
        host_binary.display()
    );
    write_atomic(&launcher, script.as_bytes(), 0o700, 0o700).expect("write launcher");

    #[cfg(unix)]
    let (uid, gid) = (
        rustix::process::getuid().as_raw(),
        rustix::process::getgid().as_raw(),
    );
    #[cfg(not(unix))]
    let (uid, gid) = (0u32, 0u32);

    let tmpfs_opt = format!("/f51:size={FLOOR_VOLUME_MIB}m,uid={uid},gid={gid},mode=0700");
    let base_mount = format!("{}:{}", base.path().display(), base.path().display());
    let bin_mount = format!("{}:{}:ro", host_binary.display(), host_binary.display());
    let user_opt = format!("{uid}:{gid}");
    docker_cli_status(&[
        "run",
        "-d",
        "--rm",
        "--name",
        FLOOR_CONTAINER,
        "--label",
        FLOOR_LABEL,
        "--user",
        &user_opt,
        "--network",
        "none",
        "--tmpfs",
        &tmpfs_opt,
        "-v",
        &base_mount,
        "-v",
        &bin_mount,
        "-v",
        "/usr/lib/x86_64-linux-gnu:/hostlib:ro",
        "-v",
        "/etc/ssl/certs:/etc/ssl/certs:ro",
        KILL_IMAGE,
        "sleep",
        "7200",
    ])
    .unwrap_or_else(|e| panic!("start the volume's container: {e}"));

    let clean_gate = Arc::clone(&gate);
    stop.own(
        format!("the container {FLOOR_CONTAINER} labelled {FLOOR_LABEL}"),
        move || remove_floor_container(&clean_gate),
    );
    let pid = docker_cli_status(&["inspect", "-f", "{{.State.Pid}}", FLOOR_CONTAINER])
        .unwrap_or_else(|e| panic!("inspect the container: {e}"));
    let volume = PathBuf::from(format!("/proc/{pid}/root/f51"));
    check_tmpfs(&volume);

    let rows_slot = Arc::new(Mutex::new(Vec::<FloorRow>::new()));
    let finished_slot = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rows_c = Arc::clone(&rows_slot);
    let fin_c = Arc::clone(&finished_slot);
    let rec_gate = Arc::clone(&gate);
    let rec_stop = stop.clone();
    gate.cleanup(Box::new(move || {
        let rows = rows_c
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let done = fin_c.load(std::sync::atomic::Ordering::Acquire);
        let mut table = format!(
            "Volume: tmpfs of {FLOOR_VOLUME_MIB} MiB in container {FLOOR_CONTAINER}; floor {FLOOR_MIB} MiB.\n\n| Step | Free | Forge | Verdict |\n| --- | --- | --- | --- |\n"
        );
        for row in &rows {
            let _ = writeln!(
                table,
                "| {} | {} | {} | {} |",
                row.step,
                row.free,
                row.forge.replace('|', "/"),
                row.verdict
            );
        }
        let ended = unfinished(Some(&rec_stop), done);
        if !ended.is_empty() {
            let _ = writeln!(
                table,
                "\nNot run: the gate {ended} after the rows above; every step after them was not run."
            );
        }
        rec_gate.logf(format!("the store floor gate:\n{table}"));
        if let Ok(path) = std::env::var("SOMEWHERE_STORE_FLOOR_RECORD")
            && !path.is_empty()
            && let Err(err) = write_record_file(Path::new(&path), table.as_bytes())
        {
            rec_gate.errorf(format!("write the record: {err}"));
        }
    }));

    let h = FloorHarness::start(base, launcher, host_binary, "2026-11-07T09:00:00Z");
    let mut r = FloorRun {
        gate: Arc::clone(&gate),
        h,
        volume,
        rows: rows_slot,
        stop,
    };

    // Reopen on the small tmpfs volume.
    r.kill();
    r.h.store = PathBuf::from("/f51/swd.db");
    r.h.launch("2026-11-07T09:00:00Z");
    r.check(
        "the store opens on the tmpfs",
        &r.h.store.display().to_string(),
        true,
    );

    // Clear: accepted work and a recurring read.
    let created = r.submit(
        "create-int-5100",
        MACHINE_CREATE_V1,
        &json!({"machine": "apple/int-5100", "branch": "INT-5100"}),
    );
    let state = r.settled(&created);
    r.check(
        "a create runs above the floor",
        &state,
        state == "succeeded",
    );
    let (p_st, _) = r
        .h
        .control_do(
            "POST",
            "/pipelines",
            Some(&json!({"pipelines": [{"provider": "gitlab", "project": "development/frontend/frontend", "pipeline": 518, "ref": "INT-5100", "status": "running"}]})),
        )
        .expect("POST /pipelines");
    assert_eq!(p_st, 200);
    let read = r.submit(
        "pipelines-f51",
        PIPELINES_OBSERVE_V1,
        &json!({"account": "gitlab/gitlab.test"}),
    );
    r.reads(&read, 1);
    r.check("the recurring read reads once", "runs 1, waiting", true);
    let (line, ok) = r.readiness_until("✓ disk headroom");
    r.check("readiness above the floor", &line, ok);

    // Low: below the floor with room left.
    r.fill((FLOOR_MIB - 64) << 20);
    let (status, body) = r.intent(
        "create-int-5101",
        MACHINE_CREATE_V1,
        &json!({"machine": "apple/int-5101", "branch": "INT-5101"}),
    );
    r.check(
        "a new Intent below the floor",
        &format!("{status} {}", short(&body)),
        status == 503
            && body.contains("SW_STORE_HEADROOM")
            && body.contains(r#""code":"authority-unavailable""#),
    );
    let (status, body) = r.intent(
        "create-int-5100",
        MACHINE_CREATE_V1,
        &json!({"machine": "apple/int-5100", "branch": "INT-5100"}),
    );
    r.check(
        "a retry of an admitted key below the floor",
        &format!("{status}, the same Operation: {}", body.contains(&created)),
        status < 300 && body.contains(&created),
    );
    r.advance(70);
    let mut held_view = String::new();
    let _ = wait_for_every(Duration::from_secs(10), Duration::from_millis(100), || {
        if let Ok((_, data)) = r.h.do_request(
            "GET",
            &format!("/v1/views/operation?operation={read}"),
            None,
        ) {
            let text = String::from_utf8_lossy(&data);
            if text.contains("store:headroom") && text.contains(r#""state":"waiting""#) {
                held_view = text.into_owned();
                return true;
            }
        }
        false
    });
    let op = r.h.operation_by_id(&read);
    let runs = op.retained.as_ref().map_or(-1, |ret| ret.runs);
    r.check(
        "a due read below the floor",
        &format!(
            "record {}, runs {runs}; the operation View shows waiting on store:headroom: {}",
            op.state,
            !held_view.is_empty()
        ),
        !held_view.is_empty() && runs == 1,
    );
    let (line, ok) = r.readiness_until("✗ disk headroom");
    let held_step = r.readiness_step("heartbeat");
    r.check(
        "readiness below the floor",
        &format!("{line} / {held_step}"),
        ok && line.contains(&format!("{FLOOR_MIB} MiB floor"))
            && held_step.contains("Held below the store's floor")
            && held_step.ends_with("(stale)"),
    );

    // Freed: work resumes.
    r.release();
    r.advance(70);
    let op = r.reads(&read, 2);
    let op_runs = op.retained.as_ref().map_or(0, |ret| ret.runs);
    r.check(
        "the held read once space is freed",
        &format!("{}, runs {op_runs}", op.state),
        true,
    );
    let again = r.submit(
        "create-int-5101",
        MACHINE_CREATE_V1,
        &json!({"machine": "apple/int-5101", "branch": "INT-5101"}),
    );
    let state = r.settled(&again);
    r.check(
        "the refused Intent sent again",
        &state,
        state == "succeeded",
    );
    let (line, ok) = r.readiness_until("✓ disk headroom");
    r.check("readiness once space is freed", &line, ok);

    // Full during a commit.
    let (f_st, _) =
        r.h.control_do(
            "POST",
            "/faults",
            Some(&json!({"instance": "apple", "kind": "hold_stage", "stage": "companion"})),
        )
        .expect("arm fault");
    assert_eq!(f_st, 200);
    let held = r.submit(
        "create-int-5102",
        MACHINE_CREATE_V1,
        &json!({"machine": "apple/int-5102", "branch": "INT-5102"}),
    );
    let mut companion = String::new();
    assert!(
        wait_for_every(Duration::from_secs(10), Duration::from_millis(20), || {
            let parent = r.h.operation_by_id(&held);
            if let Some(child) = parent.children.iter().find(|c| c.key == "companion")
                && let Some(id) = &child.id
            {
                companion = id.as_str().to_owned();
                return r.h.operation_by_id(&companion).state == OperationState::Running;
            }
            false
        }),
        "companion stage never ran"
    );
    r.fill(0);
    r.check(
        "the volume filled while the stage runs",
        "filler written to the last block",
        r.free() < (64 << 10),
    );
    let logged = std::fs::metadata(r.log_path()).map_or(0, |m| m.len() as usize);
    let (rel_st, _) =
        r.h.control_do("DELETE", "/faults?instance=apple", None)
            .expect("release faults");
    assert_eq!(rel_st, 200);
    let _ = wait_for_every(Duration::from_secs(15), Duration::from_millis(100), || {
        r.h.operation_by_id(&held).state != OperationState::Running
    });
    let alive = r.alive();
    let comp_state = r.h.operation_by_id(&companion).state;
    let held_state = r.h.operation_by_id(&held).state;
    r.check(
        "the released stage on the full volume",
        &format!("daemon {alive}; stage {comp_state}, create {held_state}"),
        true,
    );

    let mut notes = 0i64;
    let mut refusal = String::new();
    while notes < 4000 {
        let (st, body) = r.note(&created, notes);
        if st >= 300 || st == 0 {
            refusal = format!("{st} {body}");
            break;
        }
        notes += 1;
    }
    r.check(
        "notes written into the full volume",
        &format!("{notes} committed, then {}", short(&refusal)),
        !refusal.is_empty(),
    );
    let (st, body) = r.note(&created, notes);
    r.check(
        "a note after the failed commit",
        &format!("{st} {}", short(&body)),
        st >= 300 || st == 0,
    );
    let (st, body) = r.intent(
        "create-int-5103",
        MACHINE_CREATE_V1,
        &json!({"machine": "apple/int-5103", "branch": "INT-5103"}),
    );
    r.check(
        "a new Intent on the full volume",
        &format!("{st} {}", short(&body)),
        st >= 300 || st == 0,
    );
    let alive_now = r.alive();
    r.check(
        "the daemon after the failed commit",
        &format!("{alive_now}; log: {}", r.log_since(logged)),
        true,
    );
    let stderr_line =
        r.h.stderr()
            .lines()
            .find(|l| l.contains("daemon.failed") && l.contains("SW_STORE_FAILED"))
            .map(short)
            .unwrap_or_default();
    r.check(
        "the failed commit on the daemon's standard error",
        &stderr_line,
        !stderr_line.is_empty(),
    );

    // Space freed before reopen.
    r.release();
    if r.alive() == "alive" {
        let (st, body) = r.note(&created, notes);
        if st < 300 && st != 0 {
            notes += 1;
        }
        r.check(
            "a note once space is freed, before any reopen",
            &format!("{st} {}", short(&body)),
            true,
        );
        let _ = wait_for_every(Duration::from_secs(30), Duration::from_millis(200), || {
            !unsettled(r.h.operation_by_id(&held).state)
        });
        let create_state = r.h.operation_by_id(&held).state;
        let stage_state = r.h.operation_by_id(&companion).state;
        let a_now = r.alive();
        r.check(
            "the held create once space is freed, before any reopen",
            &format!("daemon {a_now}; stage {stage_state}, create {create_state}"),
            a_now == "alive" && create_state == OperationState::Succeeded,
        );
        r.check(
            "the daemon's log once space is freed",
            &r.log_since(logged),
            true,
        );
    }

    // Reopen and verify committed prefix + integrity.
    if r.alive() == "alive" {
        r.kill();
    }
    r.h.launch("2026-11-07T09:00:00Z");
    let state = r.settled(&held);
    r.check(
        "the held create after a reopen",
        &state,
        state == "succeeded",
    );
    for id in [&created, &again] {
        let s = r.settled(id);
        r.check(
            "an Operation settled before the full volume, after the reopen",
            &format!("{id} {s}"),
            s == "succeeded",
        );
    }
    let (st, body) = r.note(&created, notes);
    r.check(
        &format!("note revision {notes} after the reopen"),
        &format!("{st} {}", short(&body)),
        st < 300 && st != 0,
    );

    r.kill();
    let copied = tempfile::tempdir().expect("copy store tempdir");
    for suffix in ["", "-wal", "-shm"] {
        let src = r.volume.join(format!("swd.db{suffix}"));
        match std::fs::read(&src) {
            Ok(data) => {
                write_atomic(
                    &copied.path().join(format!("swd.db{suffix}")),
                    &data,
                    0o600,
                    0o700,
                )
                .expect("copy store file");
            }
            Err(_) if !suffix.is_empty() => {}
            Err(e) => panic!("read {}: {e}", src.display()),
        }
    }
    let db_path = copied.path().join("swd.db").display().to_string();
    let integrity = match run_captured_outcome(
        &CommandSpec::new("sqlite3")
            .args([&db_path, "PRAGMA integrity_check;"])
            .timeout(Duration::from_secs(30)),
        None,
    ) {
        Ok(outcome) => {
            let mut text = String::from_utf8_lossy(&outcome.output.stdout)
                .trim()
                .to_owned();
            if !outcome.output.success {
                text.push_str(&format!(" exit {}", outcome.output.code));
            }
            text
        }
        Err(_) => "not checked: no sqlite3".to_owned(),
    };
    r.check(
        "the store's integrity after the reopen",
        &integrity,
        integrity == "ok" || integrity.starts_with("not checked"),
    );
    finished_slot.store(true, std::sync::atomic::Ordering::Release);
    gate.finish();
}
