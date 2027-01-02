//! Verified teardown and startup orphan reconciliation for managed host services
//! started by `families/machines/src/service_verbs/actuator.sh.inc`.
//!
//! Layout under `base_state_dir` (`SOMEWHERE_SVC_STATE_DIR`, else `$HOME/.local/state/forge-services`,
//! else `/tmp/forge-services-<uid>`):
//! - Slot dir for `Isolation::Process`: `host:<machine>:<slot>` or `ctx:<ctx>:host:<machine>:<slot>`.
//! - Handle file: `<slot_dir>/state.json`.
//! - Systemd unit: `sw-svc-<slot_key>.service` under `${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::time::Duration;

use serde::{Deserialize, Serialize};

const HANDLE_FILE: &str = "state.json";
#[cfg(any(target_os = "linux", target_os = "macos"))]
const TERM_WAIT: Duration = Duration::from_secs(2);
#[cfg(any(target_os = "linux", target_os = "macos"))]
const KILL_WAIT: Duration = Duration::from_secs(1);
#[cfg(target_os = "macos")]
const MACOS_POLL_INTERVAL: Duration = Duration::from_millis(25);

#[derive(Debug, Clone, Deserialize, Serialize)]
struct ManagedServiceHandle {
    #[serde(default)]
    invocation_id: String,
    #[serde(default)]
    launch_key: String,
    #[serde(default)]
    request_id: String,
    #[serde(default)]
    fence: u64,
    #[serde(default)]
    pid: u32,
    #[serde(default)]
    pgid: u32,
    #[serde(default)]
    group_owned: bool,
    #[serde(default)]
    start_time: String,
    #[serde(default)]
    boot_id: String,
    #[serde(default, alias = "backend")]
    supervision_backend: String,
    #[serde(default)]
    unit_name: String,
    #[serde(default)]
    state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ready_argv: Option<serde_json::Value>,
}

/// Resolves the managed service state directory matching `actuator.sh.inc`.
pub(crate) fn resolve_service_state_dir(override_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = override_dir {
        return Some(dir.to_path_buf());
    }
    if let Some(val) = std::env::var_os("SOMEWHERE_SVC_STATE_DIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(val));
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(home).join(".local/state/forge-services"));
    }
    let uid = rustix::process::getuid().as_raw();
    Some(PathBuf::from(format!("/tmp/forge-services-{uid}")))
}

/// Extracts `<machine>` from a host-scoped slot directory name:
/// - `host:<machine>:<slot>`
/// - `ctx:<ctx>:host:<machine>:<slot>`
pub(crate) fn extract_host_machine(slot_key: &str) -> Option<&str> {
    let rest = if let Some(after_ctx) = slot_key.strip_prefix("ctx:") {
        let (ctx, tail) = after_ctx.split_once(':')?;
        if !is_safe_segment(ctx) {
            return None;
        }
        tail.strip_prefix("host:")?
    } else {
        slot_key.strip_prefix("host:")?
    };
    let (machine, slot) = rest.split_once(':')?;
    if is_safe_segment(machine) && is_safe_segment(slot) && !slot.contains(':') {
        Some(machine)
    } else {
        None
    }
}

fn is_safe_segment(seg: &str) -> bool {
    !seg.is_empty() && !seg.contains('/') && !seg.contains('\\') && seg != "." && seg != ".."
}

/// Stops every verified live managed service belonging to `machine` under `base_dir`.
/// Returns an error if any verified live service cannot be stopped cleanly.
pub(crate) fn stop_managed_services_for(base_dir: &Path, machine: &str) -> Result<(), String> {
    if !base_dir.is_dir() {
        return Ok(());
    }
    let rd = std::fs::read_dir(base_dir)
        .map_err(|e| format!("read managed services dir {}: {e}", base_dir.display()))?;
    let mut slot_dirs: Vec<(String, PathBuf)> = rd
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            if extract_host_machine(&name) == Some(machine) {
                Some((name, entry.path()))
            } else {
                None
            }
        })
        .collect();
    slot_dirs.sort_by(|a, b| a.0.cmp(&b.0));

    let current_boot = read_boot_id();
    let mut errors = Vec::new();
    for (slot_key, slot_dir) in slot_dirs {
        if let Err(err) = stop_one_slot(&slot_key, &slot_dir, current_boot.as_deref()) {
            errors.push(format!("{slot_key}: {err}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "failed to stop managed services for {machine}: {}",
            errors.join("; ")
        ))
    }
}

/// Reconciles orphaned host-scoped managed services whose `<machine>` is not in `enrolled`.
/// Returns warning strings for any slot that could not be cleaned up.
pub(crate) fn reconcile_orphaned_services(
    base_dir: &Path,
    enrolled: &BTreeSet<String>,
) -> Vec<String> {
    if !base_dir.is_dir() {
        return Vec::new();
    }
    let rd = match std::fs::read_dir(base_dir) {
        Ok(rd) => rd,
        Err(e) => {
            return vec![format!(
                "read managed services dir {}: {e}",
                base_dir.display()
            )];
        }
    };
    let mut orphan_machines = BTreeSet::new();
    for entry in rd.filter_map(Result::ok) {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if let Some(machine) = extract_host_machine(&name)
            && !enrolled.contains(machine)
        {
            orphan_machines.insert(machine.to_owned());
        }
    }
    let mut warnings = Vec::new();
    for machine in orphan_machines {
        if let Err(err) = stop_managed_services_for(base_dir, &machine) {
            warnings.push(err);
        }
    }
    warnings
}

fn stop_one_slot(
    slot_key: &str,
    slot_dir: &Path,
    current_boot: Option<&str>,
) -> Result<(), String> {
    let handle_path = slot_dir.join(HANDLE_FILE);
    let bytes = match std::fs::read(&handle_path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("read {}: {e}", handle_path.display())),
    };
    let mut handle: ManagedServiceHandle = serde_json::from_slice(&bytes)
        .map_err(|e| format!("parse {}: {e}", handle_path.display()))?;
    if handle.state == "stopped" {
        return Ok(());
    }

    let expected_unit = format!("sw-svc-{slot_key}.service");
    if handle.supervision_backend == "systemd" {
        if handle.unit_name.starts_with("sw-svc-") && handle.unit_name == expected_unit {
            stop_systemd_unit(&handle.unit_name)?;
            remove_systemd_unit_file(&handle.unit_name)?;
        } else {
            return Err(format!(
                "refusing unexpected systemd unit name {:?} for slot {slot_key}",
                handle.unit_name
            ));
        }
    } else {
        stop_setsid_handle(&handle, current_boot)?;
    }

    handle.state = "stopped".to_owned();
    handle.pid = 0;
    handle.pgid = 0;
    let updated =
        serde_json::to_vec_pretty(&handle).map_err(|e| format!("serialize stopped handle: {e}"))?;
    sw_store::durable::replace(&handle_path, &updated)
        .map_err(|e| format!("persist stopped {}: {e}", handle_path.display()))?;
    Ok(())
}

fn run_systemctl(args: &[&str]) -> Result<std::process::Output, String> {
    #[expect(
        clippy::disallowed_methods,
        reason = "home(process): manage systemd user units during hostdir detach/reconcile"
    )]
    std::process::Command::new("systemctl")
        .args(args)
        .output()
        .map_err(|e| format!("run systemctl {}: {e}", args.join(" ")))
}

fn stop_systemd_unit(unit: &str) -> Result<(), String> {
    let stop_out = run_systemctl(&["--user", "stop", unit])?;
    let disable_out = run_systemctl(&["--user", "disable", unit])?;

    if !stop_out.status.success() || !disable_out.status.success() {
        let show = run_systemctl(&[
            "--user",
            "show",
            "-p",
            "LoadState",
            "-p",
            "ActiveState",
            unit,
        ])?;
        let text = String::from_utf8_lossy(&show.stdout);
        let load = field_value(&text, "LoadState=").unwrap_or("");
        let active = field_value(&text, "ActiveState=").unwrap_or("");
        let absent_or_inactive = show.status.success()
            && (load == "not-found"
                || (!active.is_empty()
                    && active != "active"
                    && active != "activating"
                    && active != "deactivating"));
        if !absent_or_inactive {
            let stop_err = String::from_utf8_lossy(&stop_out.stderr);
            let dis_err = String::from_utf8_lossy(&disable_out.stderr);
            return Err(format!(
                "systemctl stop/disable failed for {unit} (load={load:?}, active={active:?}): stop={}; disable={}",
                stop_err.trim(),
                dis_err.trim()
            ));
        }
    }
    Ok(())
}

fn remove_systemd_unit_file(unit: &str) -> Result<(), String> {
    let config_dir = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".config"))
        });
    let Some(base) = config_dir else {
        return Ok(());
    };
    let unit_path = base.join("systemd/user").join(unit);
    match std::fs::remove_file(&unit_path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("remove unit file {}: {e}", unit_path.display())),
    }
}

fn field_value<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|line| line.strip_prefix(prefix))
        .map(str::trim)
}

#[cfg(target_os = "linux")]
fn poll_pidfd(pidfd: &rustix::fd::OwnedFd, timeout: Duration) {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};

    let ts = Timespec {
        tv_sec: i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(timeout.subsec_nanos()),
    };
    let mut fds = [PollFd::new(pidfd, PollFlags::IN)];
    let _ = poll(&mut fds, Some(&ts));
}

#[cfg(target_os = "linux")]
fn stop_setsid_handle(
    handle: &ManagedServiceHandle,
    current_boot: Option<&str>,
) -> Result<(), String> {
    let Some(boot) = current_boot else {
        return Ok(());
    };
    if handle.boot_id.is_empty() || handle.boot_id != boot {
        return Ok(());
    }
    if handle.pid <= 1 || handle.start_time.is_empty() {
        return Ok(());
    }
    let Some(raw_pid) = i32::try_from(handle.pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    else {
        return Ok(());
    };
    let pidfd = rustix::process::pidfd_open(raw_pid, rustix::process::PidfdFlags::empty()).ok();
    if !is_owned_alive(handle.pid, &handle.start_time) {
        return Ok(());
    }

    let kill_group = handle.group_owned && handle.pgid > 1 && handle.pgid == handle.pid;
    signal_owned(
        handle.pid,
        handle.pgid,
        kill_group,
        rustix::process::Signal::TERM,
    );
    if let Some(fd) = pidfd.as_ref() {
        poll_pidfd(fd, TERM_WAIT);
    }
    if !is_owned_alive(handle.pid, &handle.start_time) {
        return Ok(());
    }

    signal_owned(
        handle.pid,
        handle.pgid,
        kill_group,
        rustix::process::Signal::KILL,
    );
    if let Some(fd) = pidfd.as_ref() {
        poll_pidfd(fd, KILL_WAIT);
    }
    if is_owned_alive(handle.pid, &handle.start_time) {
        Err(format!(
            "verified process pid={} (start_time={}) remained alive after SIGTERM and SIGKILL",
            handle.pid, handle.start_time
        ))
    } else {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn wait_for_exit_macos(pid: u32, expected_start_time: &str, timeout: Duration) {
    use rustix::event::{Timespec, poll};

    let step = MACOS_POLL_INTERVAL;
    let max_iters = timeout.as_millis().div_ceil(step.as_millis()).max(1);
    let ts = Timespec {
        tv_sec: i64::try_from(step.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(step.subsec_nanos()),
    };
    for _ in 0..max_iters {
        if !is_owned_alive(pid, expected_start_time) {
            return;
        }
        let _ = poll(&mut [], Some(&ts));
    }
}

#[cfg(target_os = "macos")]
fn stop_setsid_handle(
    handle: &ManagedServiceHandle,
    current_boot: Option<&str>,
) -> Result<(), String> {
    let Some(boot) = current_boot else {
        return Ok(());
    };
    if handle.boot_id.is_empty() || handle.boot_id != boot {
        return Ok(());
    }
    if handle.pid <= 1 || handle.start_time.is_empty() {
        return Ok(());
    }
    if !is_owned_alive(handle.pid, &handle.start_time) {
        return Ok(());
    }

    let kill_group = handle.group_owned && handle.pgid > 1 && handle.pgid == handle.pid;
    signal_owned(
        handle.pid,
        handle.pgid,
        kill_group,
        rustix::process::Signal::TERM,
    );
    wait_for_exit_macos(handle.pid, &handle.start_time, TERM_WAIT);
    if !is_owned_alive(handle.pid, &handle.start_time) {
        return Ok(());
    }

    signal_owned(
        handle.pid,
        handle.pgid,
        kill_group,
        rustix::process::Signal::KILL,
    );
    wait_for_exit_macos(handle.pid, &handle.start_time, KILL_WAIT);
    if is_owned_alive(handle.pid, &handle.start_time) {
        Err(format!(
            "verified process pid={} (start_time={}) remained alive after SIGTERM and SIGKILL",
            handle.pid, handle.start_time
        ))
    } else {
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn stop_setsid_handle(
    _handle: &ManagedServiceHandle,
    _current_boot: Option<&str>,
) -> Result<(), String> {
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn signal_owned(pid: u32, pgid: u32, kill_group: bool, signal: rustix::process::Signal) {
    if kill_group
        && let Some(raw) = i32::try_from(pgid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        && rustix::process::kill_process_group(raw, signal).is_ok()
    {
        return;
    }
    if let Some(raw) = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process(raw, signal);
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn read_boot_id() -> Option<String> {
    let raw = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

#[cfg(target_os = "macos")]
pub(crate) fn read_boot_id() -> Option<String> {
    #[expect(
        clippy::disallowed_methods,
        reason = "home(process): read kern.boottime via sysctl to guard against PID reuse across reboots"
    )]
    let out = std::process::Command::new("sysctl")
        .args(["-n", "kern.boottime"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8(out.stdout).ok()?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn read_boot_id() -> Option<String> {
    None
}

#[cfg(target_os = "macos")]
fn parse_macos_lstart_epoch(lstart: &str) -> Option<String> {
    let dt = jiff::civil::DateTime::strptime("%a %b %e %H:%M:%S %Y", lstart.trim()).ok()?;
    let ts = dt.to_zoned(jiff::tz::TimeZone::UTC).ok()?.timestamp();
    Some(ts.as_second().to_string())
}

#[cfg(target_os = "macos")]
pub(crate) fn read_proc_state_and_start_macos(pid: u32) -> Option<(String, String)> {
    #[expect(
        clippy::disallowed_methods,
        reason = "home(process): inspect process state and lstart via ps to verify PID ownership on macOS"
    )]
    let out = std::process::Command::new("ps")
        .env("LC_ALL", "C")
        .env("TZ", "UTC0")
        .args(["-o", "stat=,lstart=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let line = text.trim();
    let (state, rest) = line.split_once(char::is_whitespace)?;
    let epoch = parse_macos_lstart_epoch(rest)?;
    if state.is_empty() {
        return None;
    }
    Some((state.to_owned(), epoch))
}

#[cfg(target_os = "macos")]
fn is_owned_alive(pid: u32, expected_start_time: &str) -> bool {
    let Some(raw) = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    else {
        return false;
    };
    if rustix::process::test_kill_process(raw).is_err() {
        return false;
    }
    let Some((state, actual_start)) = read_proc_state_and_start_macos(pid) else {
        return false;
    };
    if state.starts_with('Z') || state.starts_with('X') {
        return false;
    }
    actual_start == expected_start_time.trim()
}

#[cfg(target_os = "linux")]
fn is_owned_alive(pid: u32, expected_start_time: &str) -> bool {
    let Some(raw) = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    else {
        return false;
    };
    if rustix::process::test_kill_process(raw).is_err() {
        return false;
    }
    let Some((state, actual_start)) = read_proc_stat_state_and_start(pid) else {
        return false;
    };
    if matches!(state.as_str(), "Z" | "X" | "x") {
        return false;
    }
    actual_start == expected_start_time
}

/// Reads `(state, start_time)` from `/proc/<pid>/stat` safely even if `comm` contains spaces or `)`.
/// Field 22 overall is index 19 (0-based) after the final `) `.
#[cfg(target_os = "linux")]
fn read_proc_stat_state_and_start(pid: u32) -> Option<(String, String)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, rest) = stat.rsplit_once(") ")?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.to_owned();
    let start_time = fields.nth(18)?.to_owned();
    Some((state, start_time))
}
