//! Daemon probing, give-way, health gating, supervisor lifecycle, and `--if-idle` activity checks.

use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::process::CommandSpec;
use sw_client_cli_core::version::{self, VersionInfo};
use sw_client_core::http::{self, API_HEADER, HttpError};

use crate::transaction_ops::open_core;
use crate::transaction_types::UpdaterOptions;

/// Default health-gate poll interval (250 ms).
pub const DEFAULT_HEALTH_GATE_POLL_MS: u64 = 250;
/// Default bound waiting for an old daemon to finish giving way (3 minutes).
pub const DEFAULT_GIVE_WAY_WAIT_MS: u64 = 3 * 60 * 1_000;
/// Reason code emitted when daemon health gating fails.
pub const REASON_HEALTH_GATE_FAILED: &str = "SW_UPDATE_HEALTH_GATE_FAILED";

const DAEMON_API_CONTRACT_V8: u32 = 8;
const DAEMON_SYSTEMD_UNIT: &str = "swd.service";
const DAEMON_LAUNCHD_LABEL: &str = "dev.fairlycertain.somewhere.swd";
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Describes a live `swd` instance answering on the local Unix socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonRunning {
    /// Daemon authority ID.
    pub daemon: String,
    /// Build identifier reported by `swd` (`<version>-<commit>` etc.).
    pub build: String,
    /// Daemon installation epoch from the `daemon` View row.
    pub epoch: i64,
    /// Serving epoch parsed from the View `cursor`.
    pub serving_epoch: i64,
    /// Minimum API contract version supported (if reported).
    pub api_min: Option<u32>,
    /// Maximum API contract version supported (if reported).
    pub api_max: Option<u32>,
}

impl DaemonRunning {
    /// Reports whether this daemon speaks the v8 contract required for `give-way`.
    pub fn speaks_v8(&self) -> bool {
        match (self.api_min, self.api_max) {
            (Some(min), Some(max)) => {
                min <= DAEMON_API_CONTRACT_V8 && DAEMON_API_CONTRACT_V8 <= max
            }
            _ => false,
        }
    }

    /// Reports whether `self` succeeds `before` (new daemon ID or higher serving and row epoch).
    pub fn succeeds(&self, before: Option<&DaemonRunning>) -> bool {
        let Some(prev) = before else {
            return true;
        };
        if self.daemon != prev.daemon {
            return true;
        }
        self.serving_epoch > prev.serving_epoch && self.epoch > prev.epoch
    }
}

#[derive(Debug, Deserialize)]
struct DaemonViewBody {
    #[serde(default)]
    cursor: String,
    #[serde(default)]
    arguments: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    rows: Vec<DaemonViewLatest>,
}

#[derive(Debug, Deserialize)]
struct DaemonViewLatest {
    #[serde(default)]
    current: Value,
}

#[derive(Debug, Deserialize)]
struct DaemonViewRow {
    #[serde(default)]
    daemon: String,
    #[serde(default)]
    build: String,
    #[serde(default)]
    epoch: i64,
    #[serde(default)]
    api: Option<DaemonApiRange>,
}

#[derive(Debug, Deserialize)]
struct DaemonApiRange {
    min: u32,
    max: u32,
}

/// Probes the daemon answering on `opts.socket_path()`, using the test hook when supplied.
pub fn probe_daemon(opts: &UpdaterOptions<'_>) -> CliResult<Option<DaemonRunning>> {
    let socket = opts.socket_path();
    if let Some(ref hook) = opts.probe_daemon {
        return hook(&socket);
    }
    default_probe_daemon(&socket)
}

/// Sends `GET /v1/daemon` over `socket`, returning `Ok(None)` when no daemon listens.
pub fn default_probe_daemon(socket: &Path) -> CliResult<Option<DaemonRunning>> {
    if !socket.exists() {
        return Ok(None);
    }
    let resp = match http::request_with_headers(
        socket,
        "GET",
        "/v1/daemon",
        None,
        &[(API_HEADER, "1")],
        PROBE_TIMEOUT,
    ) {
        Ok(r) => r,
        Err(HttpError::Connect(_)) => return Ok(None),
        Err(e) => {
            return Err(CliError::new(
                REASON_HEALTH_GATE_FAILED,
                format!("daemon probe failed: {e}"),
            ));
        }
    };
    if resp.status != 200 {
        return Err(CliError::new(
            REASON_HEALTH_GATE_FAILED,
            format!("daemon returned HTTP {}", resp.status),
        ));
    }
    let view: DaemonViewBody = serde_json::from_slice(&resp.body).map_err(|e| {
        CliError::new(
            REASON_HEALTH_GATE_FAILED,
            format!("invalid daemon view: {e}"),
        )
    })?;
    let mut out = DaemonRunning {
        daemon: view.arguments.get("daemon").cloned().unwrap_or_default(),
        build: String::new(),
        epoch: 0,
        serving_epoch: parse_cursor_epoch(&view.cursor),
        api_min: None,
        api_max: None,
    };
    for latest in view.rows {
        if let Ok(row) = serde_json::from_value::<DaemonViewRow>(latest.current) {
            out.daemon = row.daemon;
            out.build = row.build;
            out.epoch = row.epoch;
            if let Some(api) = row.api {
                out.api_min = Some(api.min);
                out.api_max = Some(api.max);
            }
        }
    }
    if out.daemon.is_empty() {
        return Err(CliError::new(
            REASON_HEALTH_GATE_FAILED,
            "daemon view reported no daemon",
        ));
    }
    Ok(Some(out))
}

fn parse_cursor_epoch(cursor: &str) -> i64 {
    let mut parts = cursor.split(':');
    let _ = parts.next();
    let epoch = parts.next();
    let seq = parts.next();
    if seq.is_none() || parts.next().is_some() {
        return 0;
    }
    epoch.and_then(|s| s.parse::<i64>().ok()).unwrap_or(0)
}

/// Runs `staged_swd --version` through `opts.runner()` and returns `version::daemon_build(&info)`.
pub fn staged_daemon_build(opts: &UpdaterOptions<'_>, staged_swd: &Path) -> String {
    let Ok(res) = opts
        .runner()
        .run(&CommandSpec::new(staged_swd.display().to_string()).arg("--version"))
    else {
        return String::new();
    };
    if !res.success {
        return String::new();
    }
    let Ok(info) = serde_json::from_slice::<VersionInfo>(&res.stdout) else {
        return String::new();
    };
    if info.version.is_empty() {
        return String::new();
    }
    version::daemon_build(&info)
}

/// Reconciles init-system supervisors and asks a live daemon to give way (or stops pre-v8 daemons).
/// Returns whether the supervisor stopped the daemon directly.
pub fn reconcile_and_give_way(
    opts: &UpdaterOptions<'_>,
    apply_daemon: bool,
    before: Option<&DaemonRunning>,
) -> CliResult<bool> {
    let mut stopped = false;
    if let Some(ref reconcile) = opts.reconcile_supervisor {
        stopped = reconcile(apply_daemon)?;
    }
    if !stopped && let Some(prev) = before {
        if !prev.speaks_v8() {
            stop_daemon(opts)?;
            return Ok(true);
        }
        give_way_daemon(opts, &prev.daemon)?;
    }
    Ok(stopped)
}

/// Requests `give-way` from the running daemon identified by `daemon_id`.
pub fn give_way_daemon(opts: &UpdaterOptions<'_>, daemon_id: &str) -> CliResult<()> {
    let socket = opts.socket_path();
    if let Some(ref hook) = opts.give_way_daemon {
        return hook(&socket, daemon_id);
    }
    let core = open_core(opts)
        .ok_or_else(|| CliError::new(REASON_HEALTH_GATE_FAILED, "cannot open daemon client"))?;
    match core.give_way() {
        Ok(_) => Ok(()),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("SW_DAEMON_GIVING_WAY") {
                Ok(())
            } else {
                Err(CliError::new(
                    REASON_HEALTH_GATE_FAILED,
                    format!("daemon give-way failed: {msg}"),
                ))
            }
        }
    }
}

/// Stops the running daemon via the injected hook or init system (`systemctl` / `launchctl`).
pub fn stop_daemon(opts: &UpdaterOptions<'_>) -> CliResult<()> {
    if let Some(ref hook) = opts.stop_daemon {
        return hook();
    }
    let runner = opts.runner();
    match opts.host_os.as_str() {
        "linux" => {
            let res = runner.run(&CommandSpec::new("systemctl").args([
                "--user",
                "stop",
                DAEMON_SYSTEMD_UNIT,
            ]))?;
            if !res.success {
                let err = String::from_utf8_lossy(&res.stderr).trim().to_owned();
                return Err(CliError::new(
                    REASON_HEALTH_GATE_FAILED,
                    format!("stop {DAEMON_SYSTEMD_UNIT} failed: {err}"),
                ));
            }
            Ok(())
        }
        "darwin" => {
            let target = format!(
                "gui/{}/{DAEMON_LAUNCHD_LABEL}",
                rustix::process::getuid().as_raw()
            );
            let res = runner.run(&CommandSpec::new("launchctl").args(["kill", "TERM", &target]))?;
            if !res.success {
                let err = String::from_utf8_lossy(&res.stderr).trim().to_owned();
                return Err(CliError::new(
                    REASON_HEALTH_GATE_FAILED,
                    format!("stop {DAEMON_LAUNCHD_LABEL} failed: {err}"),
                ));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Restarts the previous daemon after rollback restores symlinks.
pub fn start_previous_daemon(opts: &UpdaterOptions<'_>) -> CliResult<()> {
    if let Some(ref hook) = opts.start_previous_daemon {
        return hook();
    }
    let runner = opts.runner();
    match opts.host_os.as_str() {
        "linux" => {
            let res = runner.run(&CommandSpec::new("systemctl").args([
                "--user",
                "start",
                DAEMON_SYSTEMD_UNIT,
            ]))?;
            if !res.success {
                let err = String::from_utf8_lossy(&res.stderr).trim().to_owned();
                return Err(CliError::new(
                    REASON_HEALTH_GATE_FAILED,
                    format!("start {DAEMON_SYSTEMD_UNIT} failed: {err}"),
                ));
            }
            Ok(())
        }
        "darwin" => {
            let target = format!(
                "gui/{}/{DAEMON_LAUNCHD_LABEL}",
                rustix::process::getuid().as_raw()
            );
            let res =
                runner.run(&CommandSpec::new("launchctl").args(["kickstart", "-k", &target]))?;
            if !res.success {
                let err = String::from_utf8_lossy(&res.stderr).trim().to_owned();
                return Err(CliError::new(
                    REASON_HEALTH_GATE_FAILED,
                    format!("start {DAEMON_LAUNCHD_LABEL} failed: {err}"),
                ));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Waits for the replacement daemon to report healthy with expected build/epoch succession.
pub fn wait_for_daemon_health(
    opts: &UpdaterOptions<'_>,
    before: Option<&DaemonRunning>,
    expected_build: &str,
) -> CliResult<()> {
    let clock = opts.clock();
    let timeout_ms = opts
        .health_gate_timeout_ms
        .unwrap_or(crate::transaction_types::DEFAULT_HEALTH_GATE_TIMEOUT_MS);
    let poll_ms = opts
        .health_gate_poll_ms
        .unwrap_or(DEFAULT_HEALTH_GATE_POLL_MS);
    let give_way_wait_ms = opts.give_way_wait_ms.unwrap_or(DEFAULT_GIVE_WAY_WAIT_MS);
    let start_ms = clock.now_ms();
    let mut deadline_ms = start_ms.saturating_add(i64::try_from(timeout_ms).unwrap_or(i64::MAX));
    let give_way_ends_ms =
        start_ms.saturating_add(i64::try_from(give_way_wait_ms).unwrap_or(i64::MAX));

    loop {
        let probe = probe_daemon(opts);
        if let Ok(Some(ref now)) = probe {
            if daemon_healthy(before, now, expected_build) {
                return Ok(());
            }
            if still_giving_way(before, now) {
                if clock.now_ms() >= give_way_ends_ms {
                    let epoch = before.map_or(0, |b| b.epoch);
                    return Err(CliError::new(
                        REASON_HEALTH_GATE_FAILED,
                        format!(
                            "the running swd (epoch {epoch}) was still giving way after {give_way_wait_ms}ms"
                        ),
                    ));
                }
                let next = clock
                    .now_ms()
                    .saturating_add(i64::try_from(timeout_ms).unwrap_or(i64::MAX));
                if next > deadline_ms {
                    deadline_ms = next;
                }
            }
        }
        if clock.now_ms() >= deadline_ms {
            return match probe {
                Err(e) => Err(CliError::new(
                    REASON_HEALTH_GATE_FAILED,
                    format!("updated swd failed health gate within {timeout_ms}ms"),
                )
                .with_cause(e)),
                _ => Err(CliError::new(
                    REASON_HEALTH_GATE_FAILED,
                    format!("updated swd did not report healthy within {timeout_ms}ms"),
                )),
            };
        }
        clock.sleep_ms(poll_ms);
    }
}

/// Reports whether `now` satisfies build identity and epoch succession relative to `before`.
pub fn daemon_healthy(
    before: Option<&DaemonRunning>,
    now: &DaemonRunning,
    expected_build: &str,
) -> bool {
    if !expected_build.is_empty() && !now.build.is_empty() && now.build != expected_build {
        return false;
    }
    now.succeeds(before)
}

fn still_giving_way(before: Option<&DaemonRunning>, now: &DaemonRunning) -> bool {
    before.is_some_and(|prev| now.daemon == prev.daemon && now.epoch == prev.epoch)
}

/// Returns `Some(reason)` when `--if-idle` must defer activation, or `None` when idle.
/// When `opts.idle_override` is `None`, queries `swd` on `opts.socket_path()` for in-flight
/// operations, interactive sessions, and active VPN sign-ins.
pub fn check_idle(opts: &UpdaterOptions<'_>) -> CliResult<Option<String>> {
    if let Some((busy, reason)) = &opts.idle_override {
        return Ok(busy.then(|| {
            if reason.is_empty() {
                "the host is busy".to_owned()
            } else {
                reason.clone()
            }
        }));
    }
    let socket = opts.socket_path();
    if !socket.exists() {
        return Ok(None);
    }
    match http::request_with_headers(
        &socket,
        "GET",
        "/v1/daemon",
        None,
        &[(API_HEADER, "1")],
        PROBE_TIMEOUT,
    ) {
        Ok(r) if r.status == 200 => {}
        Err(HttpError::Connect(_)) => return Ok(None),
        Ok(r) => {
            return Err(CliError::new(
                "SW_UPDATE_IDLE_CHECK_FAILED",
                format!(
                    "cannot tell whether swd is idle: daemon returned HTTP {}",
                    r.status
                ),
            ));
        }
        Err(e) => {
            return Err(CliError::new(
                "SW_UPDATE_IDLE_CHECK_FAILED",
                format!("cannot tell whether swd is idle: {e}"),
            ));
        }
    }

    if let Some(reason) = check_active_operations(&socket)? {
        return Ok(Some(reason));
    }
    if let Some(reason) = check_active_sessions(&socket)? {
        return Ok(Some(reason));
    }
    check_active_sign_in(&socket)
}

fn check_active_operations(socket: &Path) -> CliResult<Option<String>> {
    let Some(rows) = fetch_view_rows(
        socket,
        "/v1/views/operations?states=accepted,running,waiting,completing&rows=10",
        false,
    )?
    else {
        return Ok(None);
    };
    for row in rows {
        let state = row_field_str(&row, "state");
        if state.is_empty()
            || matches!(
                state.as_str(),
                "accepted" | "running" | "waiting" | "completing"
            )
        {
            let id = row_field_str(&row, "id");
            let cap = row_field_str(&row, "capability");
            let detail = match (id.is_empty(), cap.is_empty()) {
                (false, false) => format!("{id} ({cap})"),
                (false, true) => id,
                _ => "in-flight operation".to_owned(),
            };
            return Ok(Some(format!("active operation in flight: {detail}")));
        }
    }
    Ok(None)
}

fn check_active_sessions(socket: &Path) -> CliResult<Option<String>> {
    let Some(rows) = fetch_view_rows(socket, "/v1/views/sessions?rows=10", true)? else {
        return Ok(None);
    };
    for row in rows {
        let state = row_field_str(&row, "state").to_ascii_lowercase();
        let status = row_field_str(&row, "status").to_ascii_lowercase();
        let cur = if !state.is_empty() { state } else { status };
        if !matches!(
            cur.as_str(),
            "closed" | "ended" | "stopped" | "inactive" | "expired"
        ) {
            return Ok(Some("an interactive session is active".to_owned()));
        }
    }
    Ok(None)
}

fn check_active_sign_in(socket: &Path) -> CliResult<Option<String>> {
    let Some(rows) = fetch_view_rows(socket, "/v1/views/vpn?rows=50", true)? else {
        return Ok(None);
    };
    for row in rows {
        for key in ["state", "status"] {
            let val = row_field_str(&row, key).to_ascii_lowercase();
            if matches!(
                val.as_str(),
                "sign_in"
                    | "signin"
                    | "signing_in"
                    | "waiting_for_code"
                    | "awaiting_auth"
                    | "authenticating"
                    | "pending_auth"
            ) {
                return Ok(Some("a VPN sign-in is in progress".to_owned()));
            }
        }
    }
    Ok(None)
}

fn fetch_view_rows(
    socket: &Path,
    path: &str,
    allow_not_found: bool,
) -> CliResult<Option<Vec<Value>>> {
    let resp = http::request_with_headers(
        socket,
        "GET",
        path,
        None,
        &[(API_HEADER, "1")],
        PROBE_TIMEOUT,
    )
    .map_err(|e| {
        CliError::new(
            "SW_UPDATE_IDLE_CHECK_FAILED",
            format!("idle check failed querying {path}: {e}"),
        )
    })?;
    if allow_not_found && resp.status == 404 {
        return Ok(None);
    }
    if resp.status != 200 {
        return Err(CliError::new(
            "SW_UPDATE_IDLE_CHECK_FAILED",
            format!("idle check querying {path} returned HTTP {}", resp.status),
        ));
    }
    let body: Value = serde_json::from_slice(&resp.body).map_err(|e| {
        CliError::new(
            "SW_UPDATE_IDLE_CHECK_FAILED",
            format!("idle check received invalid JSON from {path}: {e}"),
        )
    })?;
    Ok(body.get("rows").and_then(Value::as_array).cloned())
}

fn row_field_str(row: &Value, key: &str) -> String {
    row.get(key)
        .and_then(Value::as_str)
        .or_else(|| {
            row.get("current")
                .and_then(|c| c.get(key))
                .and_then(Value::as_str)
        })
        .unwrap_or_default()
        .to_owned()
}
