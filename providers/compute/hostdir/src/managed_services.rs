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
use std::time::Duration;

use serde::{Deserialize, Serialize};

const HANDLE_FILE: &str = "state.json";
const TERM_POLL_ITERS: usize = 100;
const TERM_POLL_INTERVAL: Duration = Duration::from_millis(20);
const KILL_POLL_ITERS: usize = 40;
const KILL_POLL_INTERVAL: Duration = Duration::from_millis(25);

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

fn stop_systemd_unit(unit: &str) -> Result<(), String> {
    #[expect(
        clippy::disallowed_methods,
        reason = "home(process): stop managed systemd user unit during hostdir detach/reconcile"
    )]
    let stop_out = std::process::Command::new("systemctl")
        .args(["--user", "stop", unit])
        .output()
        .map_err(|e| format!("run systemctl --user stop {unit}: {e}"))?;

    #[expect(
        clippy::disallowed_methods,
        reason = "home(process): disable managed systemd user unit during hostdir detach/reconcile"
    )]
    let disable_out = std::process::Command::new("systemctl")
        .args(["--user", "disable", unit])
        .output()
        .map_err(|e| format!("run systemctl --user disable {unit}: {e}"))?;

    if !stop_out.status.success() || !disable_out.status.success() {
        #[expect(
            clippy::disallowed_methods,
            reason = "home(process): verify whether systemd user unit is absent or inactive"
        )]
        let show = std::process::Command::new("systemctl")
            .args([
                "--user",
                "show",
                "-p",
                "LoadState",
                "-p",
                "ActiveState",
                unit,
            ])
            .output()
            .map_err(|e| format!("run systemctl --user show {unit}: {e}"))?;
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

    for _ in 0..TERM_POLL_ITERS {
        if !is_owned_alive(handle.pid, &handle.start_time) {
            return Ok(());
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "home(process): bounded TERM-to-KILL wait during managed service teardown"
        )]
        std::thread::sleep(TERM_POLL_INTERVAL);
    }

    if is_owned_alive(handle.pid, &handle.start_time) {
        signal_owned(
            handle.pid,
            handle.pgid,
            kill_group,
            rustix::process::Signal::KILL,
        );
        for _ in 0..KILL_POLL_ITERS {
            if !is_owned_alive(handle.pid, &handle.start_time) {
                return Ok(());
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "home(process): bounded post-KILL wait during managed service teardown"
            )]
            std::thread::sleep(KILL_POLL_INTERVAL);
        }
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

fn read_boot_id() -> Option<String> {
    let raw = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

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
fn read_proc_stat_state_and_start(pid: u32) -> Option<(String, String)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, rest) = stat.rsplit_once(") ")?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.to_owned();
    let start_time = fields.nth(18)?.to_owned();
    Some((state, start_time))
}
