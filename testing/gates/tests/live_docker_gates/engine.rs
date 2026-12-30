//! Docker Engine HTTP-over-Unix-socket client, event-log follower, orphan sweeper, and CLI helper.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::Path;
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
#[cfg(unix)]
use sw_client_core::http;
use sw_gates::live::docker_plan::{DOCKER_SOCKET, INSTANCE_LABEL, KILL_INSTANCE};
#[cfg(target_os = "linux")]
use sw_gates::live::docker_run::serves_kill_family;
use sw_gates::live::docker_run::{DockerEvent, DockerTruth, EventLog, kill_family, owned};
use sw_gates::live::stop::{GateT, LiveStop};
use sw_gates::wait::wait_for_every;
use sw_tools_core::process::{CommandSpec, run_captured_outcome};
#[cfg(target_os = "linux")]
use sw_tools_core::time::monotonic_elapsed;
use sw_tools_core::time::now_utc;
#[cfg(unix)]
use sw_tools_core::time::sleep_blocking;

use crate::common::{TestGate, url_encode};

#[derive(Debug, Clone, Default, Deserialize)]
pub(super) struct DockerContainer {
    #[serde(rename = "Id", default)]
    pub(super) id: String,
    #[serde(rename = "Names", default)]
    pub(super) names: Vec<String>,
    #[serde(rename = "State", default)]
    pub(super) state: String,
    #[serde(rename = "Labels", default)]
    pub(super) labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(super) struct DockerImage {
    #[serde(rename = "Id", default)]
    pub(super) id: String,
    #[serde(rename = "Labels", default)]
    pub(super) labels: BTreeMap<String, String>,
    #[serde(rename = "RepoTags", default)]
    pub(super) repo_tags: Vec<String>,
}

impl DockerImage {
    pub(super) fn tagged(&self) -> bool {
        self.repo_tags.iter().any(|tag| tag != "<none>:<none>")
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(super) struct DockerVolume {
    #[serde(rename = "Name", default)]
    pub(super) name: String,
    #[serde(rename = "Labels", default)]
    pub(super) labels: BTreeMap<String, String>,
}

/// Docker Engine client scoped to one provider instance label and name prefix.
#[derive(Clone)]
pub(super) struct Engine {
    pub(super) instance: String,
    pub(super) log: Option<Arc<EventLog>>,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("instance", &self.instance)
            .field("following", &self.log.is_some())
            .finish()
    }
}

impl Engine {
    pub(super) fn new() -> Self {
        Self {
            instance: KILL_INSTANCE.to_owned(),
            log: None,
        }
    }

    pub(super) fn scoped(&self, instance: impl Into<String>) -> Self {
        Self {
            instance: instance.into(),
            log: None,
        }
    }

    pub(super) fn prefix(&self) -> String {
        format!("{}-", self.instance)
    }

    pub(super) fn label_filter(labels: &[&str]) -> String {
        let text = serde_json::to_string(&json!({"label": labels})).expect("encode label filter");
        url_encode(&text)
    }

    pub(super) fn labelled(&self) -> String {
        let pair = format!("{INSTANCE_LABEL}={}", self.instance);
        Self::label_filter(&[&pair])
    }

    pub(super) fn do_req<T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
    ) -> Result<Option<T>, String> {
        let (status, body) = docker_http(
            method,
            &format!("/v1.56{path}"),
            None,
            Duration::from_secs(60),
        )?;
        if status == 404 {
            return Ok(None);
        }
        if status >= 300 {
            return Err(format!(
                "{method} {path}: {status} {}",
                String::from_utf8_lossy(&body)
            ));
        }
        if body.is_empty() {
            return Ok(None);
        }
        let decoded = serde_json::from_slice(&body).map_err(|e| format!("{method} {path}: {e}"))?;
        Ok(Some(decoded))
    }

    pub(super) fn do_unit(&self, method: &str, path: &str) -> Result<(), String> {
        let (status, body) = docker_http(
            method,
            &format!("/v1.56{path}"),
            None,
            Duration::from_secs(60),
        )?;
        if status == 404 || status < 300 {
            return Ok(());
        }
        Err(format!(
            "{method} {path}: {status} {}",
            String::from_utf8_lossy(&body)
        ))
    }

    pub(super) fn post_raw(&self, path: &str, body: &Value) -> Vec<u8> {
        let bytes = serde_json::to_vec(body).expect("encode POST body");
        let (status, answer) = docker_http(
            "POST",
            &format!("/v1.56{path}"),
            Some(&bytes),
            Duration::from_secs(60),
        )
        .unwrap_or_else(|e| panic!("POST {path}: {e}"));
        assert!(
            status < 300,
            "POST {path}: {status} {}",
            String::from_utf8_lossy(&answer)
        );
        answer
    }

    pub(super) fn exec_in(&self, machine: &str, argv: &[&str]) -> String {
        #[derive(Deserialize)]
        struct Created {
            #[serde(rename = "Id")]
            id: String,
        }
        let path = format!("/containers/{}{machine}/exec", self.prefix());
        let body = json!({
            "AttachStdout": true,
            "AttachStderr": true,
            "Cmd": argv,
        });
        let raw = self.post_raw(&path, &body);
        let created: Created = serde_json::from_slice(&raw).expect("decode exec Id");
        let start_path = format!("/exec/{}/start", created.id);
        let stream = self.post_raw(&start_path, &json!({"Detach": false, "Tty": false}));
        demux_docker_stream(&stream)
    }

    pub(super) fn container_state(&self, machine: &str) -> String {
        #[derive(Deserialize)]
        struct Inspect {
            #[serde(rename = "State")]
            state: State,
        }
        #[derive(Deserialize)]
        struct State {
            #[serde(rename = "Status", default)]
            status: String,
            #[serde(rename = "StartedAt", default)]
            started_at: String,
            #[serde(rename = "FinishedAt", default)]
            finished_at: String,
        }
        let path = format!("/containers/{}{machine}/json", self.prefix());
        let c: Inspect = self
            .do_req("GET", &path)
            .unwrap_or_else(|e| panic!("inspect {machine}: {e}"))
            .unwrap_or_else(|| panic!("container {machine} not found"));
        format!(
            "{} started {} finished {}",
            c.state.status, c.state.started_at, c.state.finished_at
        )
    }

    pub(super) fn version(&self) -> String {
        #[derive(Deserialize)]
        struct Ver {
            #[serde(rename = "Version", default)]
            version: String,
            #[serde(rename = "ApiVersion", default)]
            api_version: String,
        }
        let v: Ver = self
            .do_req("GET", "/version")
            .expect("GET /version")
            .expect("empty /version response");
        format!("Docker Engine {} (API {})", v.version, v.api_version)
    }

    pub(super) fn containers(&self) -> Vec<DockerContainer> {
        self.containers_by(&self.labelled())
    }

    pub(super) fn containers_by(&self, filter: &str) -> Vec<DockerContainer> {
        self.do_req(
            "GET",
            &format!("/containers/json?all=true&filters={filter}"),
        )
        .expect("list containers")
        .unwrap_or_default()
    }

    pub(super) fn images(&self) -> Vec<DockerImage> {
        self.images_by(&self.labelled())
    }

    pub(super) fn images_by(&self, filter: &str) -> Vec<DockerImage> {
        self.do_req("GET", &format!("/images/json?filters={filter}"))
            .expect("list images")
            .unwrap_or_default()
    }

    pub(super) fn volumes(&self) -> Vec<DockerVolume> {
        self.volumes_by(&self.labelled())
    }

    pub(super) fn volumes_by(&self, filter: &str) -> Vec<DockerVolume> {
        #[derive(Deserialize)]
        struct List {
            #[serde(rename = "Volumes", default)]
            volumes: Option<Vec<DockerVolume>>,
        }
        self.do_req::<List>("GET", &format!("/volumes?filters={filter}"))
            .expect("list volumes")
            .and_then(|l| l.volumes)
            .unwrap_or_default()
    }

    pub(super) fn left(&self) -> Vec<String> {
        self.left_by(&self.labelled(), |_| true)
    }

    pub(super) fn left_in_family(&self) -> Vec<String> {
        self.left_by(&Self::label_filter(&[INSTANCE_LABEL]), kill_family)
    }

    fn left_by(&self, filter: &str, ours: impl Fn(&str) -> bool) -> Vec<String> {
        let mut out = Vec::new();
        for c in self.containers_by(filter) {
            if c.labels.get(INSTANCE_LABEL).is_some_and(|inst| ours(inst)) {
                out.push(format!("container {}", c.names.join(",")));
            }
        }
        for i in self.images_by(filter) {
            if i.labels.get(INSTANCE_LABEL).is_some_and(|inst| ours(inst)) {
                out.push(format!("image {}", i.id));
            }
        }
        for v in self.volumes_by(filter) {
            if v.labels.get(INSTANCE_LABEL).is_some_and(|inst| ours(inst)) {
                out.push(format!("volume {}", v.name));
            }
        }
        out
    }

    pub(super) fn history(
        &self,
        from_ns: i64,
        until_ns: i64,
        filter: &str,
    ) -> Result<Vec<DockerEvent>, String> {
        let mut path = format!(
            "/v1.56/events?since={}.{:09}&until={}.{:09}",
            from_ns.div_euclid(1_000_000_000),
            from_ns.rem_euclid(1_000_000_000),
            until_ns.div_euclid(1_000_000_000),
            until_ns.rem_euclid(1_000_000_000),
        );
        if !filter.is_empty() {
            path.push_str("&filters=");
            path.push_str(filter);
        }
        let (status, body) = docker_http("GET", &path, None, Duration::from_secs(60))?;
        if status != 200 {
            return Err(format!(
                "GET /events: {status} {}",
                String::from_utf8_lossy(&body)
            ));
        }
        let mut out = Vec::new();
        let stream = serde_json::Deserializer::from_slice(&body).into_iter::<DockerEvent>();
        for item in stream {
            let ev = item.map_err(|e| format!("an engine event: {e}"))?;
            out.push(ev);
        }
        Ok(out)
    }

    pub(super) fn events(&self, since_ns: i64) -> (Vec<DockerEvent>, String) {
        if let Some(log) = &self.log {
            return log.since(since_ns);
        }
        let now_ns = i64::try_from(now_utc().as_nanosecond()).unwrap_or(i64::MAX);
        let events = self
            .history(
                since_ns,
                now_ns.saturating_add(1_000_000_000),
                &self.labelled(),
            )
            .expect("read Docker events");
        (events, String::new())
    }

    pub(super) fn truth_of(&self, machine: &str, since_ns: i64) -> DockerTruth {
        let name = format!("{}{machine}", self.prefix());
        let mut out = DockerTruth::default();
        for c in self.containers() {
            if c.names.iter().any(|n| n == &format!("/{name}")) {
                out.containers += 1;
                out.status = c.state;
            }
        }
        let (events, unjudged) = self.events(since_ns);
        out.unjudged = unjudged;
        for event in events {
            if event.kind == "container"
                && event.actor.attributes.get("name").map(String::as_str) == Some(name.as_str())
            {
                *out.actions.entry(event.action).or_insert(0) += 1;
            }
        }
        for i in self.images() {
            if i.labels
                .get("dev.fairlycertain.somewhere.resource")
                .map(String::as_str)
                == Some(machine)
                && i.labels
                    .get("dev.fairlycertain.somewhere.capture")
                    .is_some_and(|c| !c.is_empty())
            {
                out.captures += 1;
            }
        }
        out
    }

    pub(super) fn sweep(&self, gate: &TestGate) {
        let inst = self.instance.clone();
        self.sweep_by(gate, &self.labelled(), |s| s == inst);
    }

    pub(super) fn sweep_family(&self, gate: &TestGate) {
        self.sweep_by(gate, &Self::label_filter(&[INSTANCE_LABEL]), kill_family);
    }

    fn sweep_by(&self, gate: &TestGate, filter: &str, ours: impl Fn(&str) -> bool) {
        for c in self.containers_by(filter) {
            let inst = c.labels.get(INSTANCE_LABEL).map_or("", String::as_str);
            let names: Vec<&str> = c.names.iter().map(String::as_str).collect();
            if owned(&ours, inst, &names)
                && let Err(e) =
                    self.do_unit("DELETE", &format!("/containers/{}?force=true&v=true", c.id))
            {
                gate.errorf(format!("remove {:?}: {e}", c.names));
            }
        }
        for i in self.images_by(filter) {
            let inst = i.labels.get(INSTANCE_LABEL).map_or("", String::as_str);
            if ours(inst)
                && let Err(e) = self.do_unit("DELETE", &format!("/images/{}", i.id))
            {
                gate.errorf(format!("remove {}: {e}", i.id));
            }
        }
        for v in self.volumes_by(filter) {
            let inst = v.labels.get(INSTANCE_LABEL).map_or("", String::as_str);
            if owned(&ours, inst, &[v.name.as_str()])
                && let Err(e) = self.do_unit("DELETE", &format!("/volumes/{}", url_encode(&v.name)))
            {
                gate.errorf(format!("remove {}: {e}", v.name));
            }
        }
    }

    /// Starts following Docker events for `self.instance` while `body` runs.
    pub(super) fn with_follow<R>(&self, body: impl FnOnce(Arc<EventLog>) -> R) -> R {
        let start_ns = i64::try_from(now_utc().as_nanosecond()).unwrap_or(i64::MAX);
        let hist_engine = self.clone();
        let tail_engine = self.clone();
        let filter = self.labelled();
        let mut log = EventLog::new(
            self.instance.clone(),
            start_ns,
            Box::new(move |from, until| hist_engine.history(from, until, "")),
        );
        log.set_tail(Box::new(move |from, until| {
            tail_engine.history(from, until, &filter)
        }));
        let log = Arc::new(log);
        let cancel = Arc::new(AtomicBool::new(false));
        let started = Arc::new(AtomicBool::new(false));
        let filter_thread = self.labelled();
        std::thread::scope(|scope| {
            struct CancelOnDrop<'a>(&'a AtomicBool);
            impl Drop for CancelOnDrop<'_> {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Release);
                }
            }
            let log_t = Arc::clone(&log);
            let cancel_t = Arc::clone(&cancel);
            let started_t = Arc::clone(&started);
            let _cancel = CancelOnDrop(&cancel);
            scope.spawn(move || {
                follow_loop(&log_t, &cancel_t, &started_t, &filter_thread);
            });
            let ok = wait_for_every(Duration::from_secs(30), Duration::from_millis(50), || {
                started.load(Ordering::Acquire) || log.is_reading()
            });
            assert!(
                ok,
                "the engine's event stream for {} was not read within 30 s",
                self.instance
            );
            body(Arc::clone(&log))
        })
    }
}

#[cfg(unix)]
fn follow_loop(log: &EventLog, cancel: &AtomicBool, started: &AtomicBool, filter: &str) {
    use std::os::unix::net::UnixStream;
    while !cancel.load(Ordering::Acquire) {
        let from = log.newest();
        let path = format!(
            "/v1.56/events?since={}.{:09}&filters={filter}",
            from.div_euclid(1_000_000_000),
            from.rem_euclid(1_000_000_000),
        );
        let err = match UnixStream::connect(DOCKER_SOCKET) {
            Err(e) => e.to_string(),
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                let req =
                    format!("GET {path} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n");
                if let Err(e) = stream.write_all(req.as_bytes()) {
                    e.to_string()
                } else {
                    let mut reader = BufReader::new(stream);
                    match http::read_response_head(&mut reader) {
                        Err(e) => e.to_string(),
                        Ok((status, _)) if status != 200 => format!("GET /events: status {status}"),
                        Ok(_) => {
                            let at_ns =
                                i64::try_from(now_utc().as_nanosecond()).unwrap_or(i64::MAX);
                            log.resumed(at_ns);
                            started.store(true, Ordering::Release);
                            loop {
                                if cancel.load(Ordering::Acquire) {
                                    return;
                                }
                                let mut line = String::new();
                                match reader.read_line(&mut line) {
                                    Ok(0) => {
                                        break "the stream ended: EOF".to_owned();
                                    }
                                    Ok(_) => {
                                        let trimmed = line.trim();
                                        if trimmed.is_empty()
                                            || trimmed.chars().all(|c| c.is_ascii_hexdigit())
                                        {
                                            continue;
                                        }
                                        match serde_json::from_str::<DockerEvent>(trimmed) {
                                            Ok(ev) => log.add(ev),
                                            Err(e) => {
                                                break format!("the stream ended: {e}");
                                            }
                                        }
                                    }
                                    Err(e)
                                        if matches!(
                                            e.kind(),
                                            std::io::ErrorKind::TimedOut
                                                | std::io::ErrorKind::WouldBlock
                                        ) =>
                                    {
                                        continue;
                                    }
                                    Err(e) => {
                                        break format!("the stream ended: {e}");
                                    }
                                }
                            }
                        }
                    }
                }
            }
        };
        if cancel.load(Ordering::Acquire) {
            return;
        }
        log.broke(err);
        sleep_blocking(Duration::from_millis(100));
    }
}

#[cfg(not(unix))]
fn follow_loop(_log: &EventLog, _cancel: &AtomicBool, _started: &AtomicBool, _filter: &str) {}

fn demux_docker_stream(mut stream: &[u8]) -> String {
    let mut out = Vec::new();
    while stream.len() >= 8 {
        let size = usize::try_from(u32::from_be_bytes([
            stream[4], stream[5], stream[6], stream[7],
        ]))
        .unwrap_or(0);
        if stream.len() < 8 + size {
            break;
        }
        if stream[0] == 1 {
            out.extend_from_slice(&stream[8..8 + size]);
        }
        stream = &stream[8 + size..];
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Sends an HTTP/1.1 request to `/var/run/docker.sock`.
#[cfg(unix)]
pub(super) fn docker_http(
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    limit: Duration,
) -> Result<(u16, Vec<u8>), String> {
    use std::os::unix::net::UnixStream;
    let mut stream =
        UnixStream::connect(DOCKER_SOCKET).map_err(|e| format!("connect {DOCKER_SOCKET}: {e}"))?;
    stream
        .set_read_timeout(Some(limit))
        .and_then(|()| stream.set_write_timeout(Some(limit)))
        .map_err(|e| format!("set socket limits: {e}"))?;
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n");
    if let Some(bytes) = body {
        head.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            bytes.len()
        ));
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .map_err(|e| format!("{method} {path} write head: {e}"))?;
    if let Some(bytes) = body {
        stream
            .write_all(bytes)
            .map_err(|e| format!("{method} {path} write body: {e}"))?;
    }
    stream
        .flush()
        .map_err(|e| format!("{method} {path} flush: {e}"))?;
    let mut reader = BufReader::new(stream);
    let (status, headers) =
        http::read_response_head(&mut reader).map_err(|e| format!("{method} {path}: {e}"))?;
    let mut out = Vec::new();
    http::body_reader(reader, &headers)
        .read_to_end(&mut out)
        .map_err(|e| format!("{method} {path} read body: {e}"))?;
    Ok((status, out))
}

#[cfg(not(unix))]
pub(super) fn docker_http(
    _method: &str,
    _path: &str,
    _body: Option<&[u8]>,
    _limit: Duration,
) -> Result<(u16, Vec<u8>), String> {
    Err("Docker Unix socket is unsupported on this platform".to_owned())
}

/// Runs the `docker` CLI with a 5-minute bound, failing on non-zero exit.
pub(super) fn docker_cli(args: &[&str]) -> Vec<u8> {
    let spec = CommandSpec::new("docker")
        .args(args)
        .timeout(Duration::from_secs(300));
    let outcome = run_captured_outcome(&spec, None)
        .unwrap_or_else(|e| panic!("docker {}: {e}", args.join(" ")));
    assert!(
        outcome.output.success,
        "docker {} failed ({}): {}{}",
        args.join(" "),
        outcome.output.code,
        String::from_utf8_lossy(&outcome.output.stdout),
        String::from_utf8_lossy(&outcome.output.stderr),
    );
    outcome.output.stdout
}

/// Runs the `docker` CLI returning `(combined_output, err)`.
pub(super) fn docker_cli_status(args: &[&str]) -> Result<String, String> {
    let spec = CommandSpec::new("docker")
        .args(args)
        .timeout(Duration::from_secs(300));
    let outcome =
        run_captured_outcome(&spec, None).map_err(|e| format!("docker {}: {e}", args.join(" ")))?;
    let mut text = String::from_utf8_lossy(&outcome.output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&outcome.output.stderr));
    if outcome.output.success {
        Ok(text.trim().to_owned())
    } else {
        Err(format!("{text} (exit {})", outcome.output.code))
    }
}

/// Runs `docker exec` in container `name`, returning trimmed output.
pub(super) fn docker_exec_ok(name: &str, argv: &[&str]) -> String {
    let mut args = vec!["exec", name];
    args.extend_from_slice(argv);
    String::from_utf8_lossy(&docker_cli(&args))
        .trim()
        .to_owned()
}

/// Sweeps leftovers from earlier runs and registers ownership cleanup on `stop`.
pub(super) fn own_engine(gate: Arc<TestGate>, stop: &LiveStop, engine: Engine) {
    end_orphans(&gate);
    engine.sweep_family(&gate);
    let gate_cleanup = Arc::clone(&gate);
    stop.own(
        format!(
            "every container, image and volume labelled {KILL_INSTANCE} or {KILL_INSTANCE}-<scenario> and named with its instance's prefix"
        ),
        move || {
            engine.sweep_family(&gate_cleanup);
            let left = engine.left_in_family();
            if !left.is_empty() {
                gate_cleanup.errorf(format!("left on the engine: {left:?}"));
                return false;
            }
            true
        },
    );
}

/// Kills leftover `swd-harness` processes serving a kill-gate instance (Linux `/proc`).
pub(super) fn end_orphans(gate: &TestGate) {
    #[cfg(target_os = "linux")]
    {
        let Ok(binary) = std::env::var("SOMEWHERE_SWD_HARNESS") else {
            return;
        };
        if binary.is_empty() {
            return;
        }
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return;
        };
        let my_pid = std::process::id();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid_num) = name.to_str().and_then(|s| s.parse::<i32>().ok()) else {
                continue;
            };
            let Ok(raw) = std::fs::read(entry.path().join("cmdline")) else {
                continue;
            };
            let args: Vec<&str> = raw
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .filter_map(|s| std::str::from_utf8(s).ok())
                .collect();
            if args.first().copied() != Some(binary.as_str()) {
                continue;
            }
            if parent_of(pid_num) == my_pid {
                continue;
            }
            let mut config = "";
            for pair in args.windows(2) {
                if pair[0] == "--config" {
                    config = pair[1];
                }
            }
            let Ok(text) = std::fs::read_to_string(config) else {
                continue;
            };
            if !serves_kill_family(&text) {
                continue;
            }
            gate.logf(format!(
                "an earlier run left swd-harness {pid_num} serving a kill gate instance ({config}): killing it"
            ));
            if let Some(pid) = rustix::process::Pid::from_raw(pid_num)
                && let Err(e) = rustix::process::kill_process(pid, rustix::process::Signal::KILL)
            {
                gate.fatalf(format!("kill the leftover swd-harness {pid_num}: {e}"));
            }
            let proc_dir = entry.path();
            let _ = wait_for_every(Duration::from_secs(10), Duration::from_millis(50), || {
                !proc_dir.exists()
            });
        }
        remove_left_homes(gate);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = gate;
}

#[cfg(target_os = "linux")]
fn remove_left_homes(gate: &TestGate) {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("fg") {
            continue;
        }
        let home = entry.path();
        let cfg = home.join(".config").join("somewhere").join("forge.yaml");
        let Ok(text) = std::fs::read_to_string(&cfg) else {
            continue;
        };
        if !serves_kill_family(&text) {
            continue;
        }
        gate.logf(format!(
            "an earlier run left the daemon home {}: removing it",
            home.display()
        ));
        if let Err(e) = std::fs::remove_dir_all(&home) {
            gate.errorf(format!("remove the leftover home {}: {e}", home.display()));
        }
    }
}

#[cfg(target_os = "linux")]
fn parent_of(pid: i32) -> u32 {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return 0;
    };
    let Some(idx) = stat.rfind(')') else {
        return 0;
    };
    let fields: Vec<&str> = stat[idx + 1..].split_whitespace().collect();
    fields
        .get(1)
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0)
}

/// Lists `sw-kind-docker` bundle processes running from `home` (Linux `/proc`).
pub(super) fn bundles_left(home: &Path, within: Duration) -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        let home_str = home.display().to_string();
        let left = Mutex::new(Vec::new());
        let deadline = monotonic_elapsed().saturating_add(within);
        loop {
            let mut found = Vec::new();
            if let Ok(entries) = std::fs::read_dir("/proc") {
                for entry in entries.flatten() {
                    if !entry
                        .file_name()
                        .to_string_lossy()
                        .chars()
                        .all(|c| c.is_ascii_digit())
                    {
                        continue;
                    }
                    let Ok(raw) = std::fs::read(entry.path().join("cmdline")) else {
                        continue;
                    };
                    let text = String::from_utf8_lossy(&raw).replace('\0', " ");
                    if text.contains("sw-kind-docker") && text.contains(&home_str) {
                        found.push(format!("{} {text}", entry.file_name().to_string_lossy()));
                    }
                }
            }
            if found.is_empty() || monotonic_elapsed() >= deadline {
                *left
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = found;
                break;
            }
            sleep_blocking(Duration::from_millis(100));
        }
        left.into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (home, within);
        Vec::new()
    }
}
