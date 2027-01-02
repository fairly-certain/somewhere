//! `sw doctor` command: host, daemon, socket, config, role, provider, and readiness diagnostics.

use std::collections::HashMap;
#[cfg(any(target_os = "linux", test))]
use std::path::Path;
use std::path::PathBuf;

use clap::{ArgMatches, Command};
use serde::Serialize;
use serde_json::Value;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::table::HumanTable;

use crate::helpers::{
    emit_structured_or, is_view_unknown, open_daemon, read_view_unwrapped, writeln_out,
};

/// Single diagnostic check reported by `sw doctor`.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub subject: String,
    pub name: String,
    pub level: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

/// Full diagnostic report returned by `sw doctor`.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub role: String,
    pub socket: String,
    pub daemon_reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daemon_build: Option<String>,
    pub checks: Vec<DoctorCheck>,
    pub machines_count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inventory_error: Option<String>,
}

/// Builds the `sw doctor` clap command.
pub fn command() -> Command {
    Command::new("doctor").about(
        "Report Somewhere readiness, socket, config, role, provider, and version drift diagnostics",
    )
}

/// Returns the host init system name (`launchd` on macOS, `systemd` on Linux).
pub fn init_system_name() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "launchd"
    }
    #[cfg(target_os = "linux")]
    {
        "systemd"
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        "the init system"
    }
}

/// Executes `sw doctor`.
pub fn run(ctx: &mut CliCtx<'_>, _matches: &ArgMatches) -> CliResult<()> {
    let mut checks = Vec::new();
    let mut warnings = Vec::new();

    // 1. Local Docker socket check (zero-privilege runtime).
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let xdg = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let docker_host = std::env::var("DOCKER_HOST").ok();
    let rt = crate::init::resolve_docker_runtime(
        docker_host.as_deref(),
        xdg.as_deref(),
        home.as_deref(),
        cfg!(target_os = "macos"),
        crate::init::probe_docker_socket,
    );
    checks.push(DoctorCheck {
        subject: "runtime".to_owned(),
        name: "docker".to_owned(),
        level: if rt.available { "ok" } else { "warn" }.to_owned(),
        message: rt.detail,
        fix: (!rt.available).then(|| "Start Docker Desktop, rootless Docker, or Colima".to_owned()),
    });

    // 1b. Linux host virtualisation, GPU render node, and root sw-machined drift checks.
    #[cfg(target_os = "linux")]
    {
        checks.extend(linux_kvm_dri_checks());
        if let Some(drift) = crate::doctor_host::linux_machined_drift_check() {
            checks.push(drift);
        }
    }

    // 2. Config validation check.
    if let Some(cfg_path) = &ctx.opts.config_path {
        let level = if cfg_path.exists() { "ok" } else { "warn" };
        checks.push(DoctorCheck {
            subject: "config".to_owned(),
            name: "path".to_owned(),
            level: level.to_owned(),
            message: format!("{}", cfg_path.display()),
            fix: (!cfg_path.exists())
                .then(|| "Create the config file or remove --config".to_owned()),
        });
    }

    // 3. Daemon socket check.
    let sock_str = ctx.daemon.socket.display().to_string();
    if !ctx.daemon.socket.exists() {
        let err = CliError::new(
            "SW_DAEMON_NOT_INSTALLED",
            format!("swd is not installed: nothing listens on {sock_str}"),
        )
        .with_hint(format!(
            "Run `sw daemon install` first; {} will then start swd automatically on the first connection.",
            init_system_name()
        ));
        checks.push(DoctorCheck {
            subject: "daemon".to_owned(),
            name: "socket".to_owned(),
            level: "error".to_owned(),
            message: err.message.clone(),
            fix: err.hint.clone(),
        });
        let report = DoctorReport {
            role: ctx.opts.role.as_str().to_owned(),
            socket: sock_str,
            daemon_reachable: false,
            daemon_build: None,
            checks,
            machines_count: 0,
            warnings,
            inventory_error: Some(err.message.clone()),
        };
        if ctx.opts.format.is_structured() {
            let _ = emit_structured_or(ctx, &report, |_| Ok(()));
        } else {
            let _ = render_doctor_table(ctx, &report);
        }
        return Err(err);
    }

    let client = open_daemon(ctx)?;
    let (daemon_reachable, daemon_build) = match client.probe() {
        Ok(info) => (true, info.build),
        Err(e) => {
            warnings.push(format!("daemon probe failed: {}", e.message));
            (false, None)
        }
    };
    checks.push(DoctorCheck {
        subject: "daemon".to_owned(),
        name: "socket".to_owned(),
        level: if daemon_reachable { "ok" } else { "error" }.to_owned(),
        message: if daemon_reachable {
            format!(
                "reachable at {sock_str}{}",
                daemon_build
                    .as_deref()
                    .map(|b| format!(" ({b})"))
                    .unwrap_or_default()
            )
        } else {
            format!("socket exists at {sock_str} but daemon is not answering")
        },
        fix: (!daemon_reachable)
            .then(|| "Run `sw daemon status` or `sw daemon install`".to_owned()),
    });

    // 4. Readiness View checks.
    match read_view_unwrapped(&client, "readiness", &HashMap::new()) {
        Ok(rows) => checks.extend(readiness_checks(&rows)),
        Err(e) if !is_view_unknown(&e) => {
            warnings.push(format!("readiness view unavailable: {}", e.message));
        }
        _ => {}
    }

    // 5. Providers View summary.
    match read_view_unwrapped(&client, "providers", &HashMap::new()) {
        Ok(rows) => {
            for p in rows {
                let inst = p.get("instance").and_then(Value::as_str).unwrap_or("");
                if inst.is_empty() {
                    continue;
                }
                let health = p.get("health").and_then(Value::as_str).unwrap_or("unknown");
                checks.push(DoctorCheck {
                    subject: "provider".to_owned(),
                    name: inst.to_owned(),
                    level: if health == "ok" { "ok" } else { "warn" }.to_owned(),
                    message: format!("health={health}"),
                    fix: None,
                });
            }
        }
        Err(e) if !is_view_unknown(&e) => {
            warnings.push(format!("providers view unavailable: {}", e.message));
        }
        _ => {}
    }

    // 6. Machines View count.
    let (machines_count, inventory_error) =
        match read_view_unwrapped(&client, "machines", &HashMap::new()) {
            Ok(rows) => (rows.len(), None),
            Err(e) => (0, Some(e.message.clone())),
        };

    let report = DoctorReport {
        role: ctx.opts.role.as_str().to_owned(),
        socket: sock_str,
        daemon_reachable,
        daemon_build,
        checks,
        machines_count,
        warnings,
        inventory_error,
    };
    emit_structured_or(ctx, &report, |ctx| render_doctor_table(ctx, &report))
}

/// Turns readiness View rows into doctor checks, keeping each row's actionable fix.
fn readiness_checks(rows: &[Value]) -> Vec<DoctorCheck> {
    rows.iter()
        .map(|r| {
            let step = r.get("step").and_then(Value::as_str).unwrap_or("step");
            let holds = r.get("holds").and_then(Value::as_bool).unwrap_or(false);
            let detail = r.get("detail").and_then(Value::as_str).unwrap_or("");
            DoctorCheck {
                subject: "readiness".to_owned(),
                name: step.to_owned(),
                level: if holds { "ok" } else { "warn" }.to_owned(),
                message: detail.to_owned(),
                fix: readiness_fix(r.get("fix")),
            }
        })
        .collect()
}

/// Formats a readiness row's `fix` field as recovery guidance.
fn readiness_fix(value: Option<&Value>) -> Option<String> {
    let value = value?;
    if value.is_null() {
        return None;
    }
    let text = match value {
        Value::String(s) => s.clone(),
        Value::Object(_) => describe_fix_action(value),
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" "),
        _ => String::new(),
    };
    (!text.trim().is_empty()).then_some(text)
}

fn describe_fix_action(action: &Value) -> String {
    let kind = action.get("kind").and_then(Value::as_str).unwrap_or("");
    let title = action.get("title").and_then(Value::as_str).unwrap_or("");
    let args = action
        .get("args")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty());
    if kind == "copy"
        && let Some(arr) = args
        && let Some(first) = arr.first().and_then(Value::as_str)
    {
        return first.to_owned();
    }
    if kind == "operation"
        && let Some(cap) = action.get("capability").and_then(Value::as_str)
    {
        return format!("{title} ({cap})");
    }
    if kind == "interaction"
        && let Some(op) = action.get("operation").and_then(Value::as_str)
    {
        let attempt = action
            .get("arguments")
            .and_then(|a| a.get("attempt"))
            .and_then(Value::as_str)
            .unwrap_or("");
        return format!("{title} ({op} {attempt})");
    }
    if let Some(arr) = args {
        let joined = arr
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        return format!("{title}: {joined}");
    }
    title.to_owned()
}

#[cfg(any(target_os = "linux", test))]
/// Accessibility of a Linux device node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeviceAccess {
    Missing,
    NotReadWrite,
    ReadWrite,
}

#[cfg(any(target_os = "linux", test))]
/// Pure KVM/DRI assessment taking device paths, access states, and group names.
fn assess_kvm_dri(
    kvm_path: &Path,
    kvm_access: DeviceAccess,
    render_nodes: &[(PathBuf, DeviceAccess)],
    groups: &[String],
) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    let in_kvm_group = has_group(groups, "kvm");
    let in_render_group = has_group(groups, "render");

    let (kvm_level, kvm_message, kvm_fix) = match kvm_access {
        DeviceAccess::ReadWrite => (
            "ok",
            format!("{} is readable and writable", kvm_path.display()),
            None,
        ),
        DeviceAccess::Missing => (
            "warn",
            format!("{} is missing", kvm_path.display()),
            Some(
                "Enable VT-x/AMD-V in firmware and load KVM (`sudo modprobe kvm`), or use a KVM-enabled Linux host"
                    .to_owned(),
            ),
        ),
        DeviceAccess::NotReadWrite => (
            "warn",
            format!("{} exists but is not readable and writable", kvm_path.display()),
            Some(if in_kvm_group {
                "Adjust /dev/kvm permissions so your user can read and write it".to_owned()
            } else {
                "Add your user to the kvm group (`sudo usermod -aG kvm $USER`) and sign in again"
                    .to_owned()
            }),
        ),
    };
    checks.push(DoctorCheck {
        subject: "host".to_owned(),
        name: "kvm".to_owned(),
        level: kvm_level.to_owned(),
        message: kvm_message,
        fix: kvm_fix,
    });
    let (kvm_group_level, kvm_group_message, kvm_group_fix) = if in_kvm_group {
        ("ok", "user is in the kvm group".to_owned(), None)
    } else if kvm_access == DeviceAccess::ReadWrite {
        (
            "ok",
            format!(
                "user is not in the kvm group, but {} is readable and writable (for example via POSIX ACL)",
                kvm_path.display()
            ),
            None,
        )
    } else {
        (
            "warn",
            "user is not in the kvm group".to_owned(),
            Some(
                "Add your user to the kvm group (`sudo usermod -aG kvm $USER`) and sign in again"
                    .to_owned(),
            ),
        )
    };
    checks.push(DoctorCheck {
        subject: "host".to_owned(),
        name: "kvm group".to_owned(),
        level: kvm_group_level.to_owned(),
        message: kvm_group_message,
        fix: kvm_group_fix,
    });

    let accessible: Vec<String> = render_nodes
        .iter()
        .filter(|(_, access)| *access == DeviceAccess::ReadWrite)
        .map(|(path, _)| path.display().to_string())
        .collect();
    let (render_level, render_message, render_fix) = if !accessible.is_empty() {
        (
            "ok",
            format!("render node accessible: {}", accessible.join(", ")),
            None,
        )
    } else if render_nodes.is_empty() {
        (
            "warn",
            "/dev/dri/renderD* is missing".to_owned(),
            Some(
                "Load the GPU DRM driver (for example i915 or amdgpu) so /dev/dri/renderD* appears, and add your user to the render group"
                    .to_owned(),
            ),
        )
    } else {
        let paths = render_nodes
            .iter()
            .map(|(path, _)| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        (
            "warn",
            format!("render node exists but is not readable and writable: {paths}"),
            Some(if in_render_group {
                "Adjust /dev/dri/renderD* permissions so your user can read and write it".to_owned()
            } else {
                "Add your user to the render group (`sudo usermod -aG render $USER`) and sign in again"
                    .to_owned()
            }),
        )
    };
    checks.push(DoctorCheck {
        subject: "host".to_owned(),
        name: "dri".to_owned(),
        level: render_level.to_owned(),
        message: render_message,
        fix: render_fix,
    });
    checks.push(DoctorCheck {
        subject: "host".to_owned(),
        name: "render group".to_owned(),
        level: if in_render_group { "ok" } else { "warn" }.to_owned(),
        message: if in_render_group {
            "user is in the render group".to_owned()
        } else {
            "user is not in the render group".to_owned()
        },
        fix: (!in_render_group).then(|| {
            "Add your user to the render group (`sudo usermod -aG render $USER`) and sign in again"
                .to_owned()
        }),
    });

    checks
}

#[cfg(any(target_os = "linux", test))]
fn has_group(groups: &[String], name: &str) -> bool {
    groups.iter().any(|g| g == name)
}

#[cfg(any(target_os = "linux", test))]
fn access_bit(
    mode: u32,
    uid: u32,
    gids: &[u32],
    owner_uid: u32,
    owner_gid: u32,
    base_shift: u32,
) -> bool {
    if uid == 0 {
        return true;
    }
    if uid == owner_uid {
        return mode & (1 << (base_shift + 6)) != 0;
    }
    if gids.contains(&owner_gid) {
        return mode & (1 << (base_shift + 3)) != 0;
    }
    mode & (1 << base_shift) != 0
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_status_identity(text: &str) -> (Option<u32>, Vec<u32>) {
    let mut uid = None;
    let mut gids = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u32>().ok());
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            if let Some(gid) = rest
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u32>().ok())
            {
                gids.push(gid);
            }
        } else if let Some(rest) = line.strip_prefix("Groups:") {
            gids.extend(
                rest.split_whitespace()
                    .filter_map(|s| s.parse::<u32>().ok()),
            );
        }
    }
    (uid, gids)
}

#[cfg(any(target_os = "linux", test))]
fn parse_group_names(text: &str, gids: &[u32]) -> Vec<String> {
    let mut names = Vec::new();
    for line in text.lines() {
        let mut parts = line.split(':');
        let Some(name) = parts.next() else {
            continue;
        };
        let _password = parts.next();
        let Some(gid) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if !name.is_empty() && gids.contains(&gid) {
            names.push(name.to_owned());
        }
    }
    names
}

#[cfg(target_os = "linux")]
fn probe_device_access(path: &Path, uid: u32, gids: &[u32]) -> DeviceAccess {
    use std::os::unix::fs::MetadataExt;

    match sw_client_cli_core::fs::probe_rw_access(path) {
        Ok(()) => return DeviceAccess::ReadWrite,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return DeviceAccess::Missing,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            return DeviceAccess::NotReadWrite;
        }
        Err(_) => {}
    }
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(_) => return DeviceAccess::Missing,
    };
    let mode = meta.mode();
    let readable = access_bit(mode, uid, gids, meta.uid(), meta.gid(), 2);
    let writable = access_bit(mode, uid, gids, meta.uid(), meta.gid(), 1);
    if readable && writable {
        DeviceAccess::ReadWrite
    } else {
        DeviceAccess::NotReadWrite
    }
}

#[cfg(target_os = "linux")]
fn linux_kvm_dri_checks() -> Vec<DoctorCheck> {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let (uid, gids) = parse_proc_status_identity(&status);
    let uid = uid.unwrap_or(u32::MAX);
    let group_file = std::fs::read_to_string("/etc/group").unwrap_or_default();
    let groups = parse_group_names(&group_file, &gids);

    let kvm_path = Path::new("/dev/kvm");
    let kvm_access = probe_device_access(kvm_path, uid, &gids);

    let mut render_nodes = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/dev/dri") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("renderD") {
                let path = entry.path();
                let access = probe_device_access(&path, uid, &gids);
                render_nodes.push((path, access));
            }
        }
    }
    render_nodes.sort_by(|a, b| a.0.cmp(&b.0));
    assess_kvm_dri(kvm_path, kvm_access, &render_nodes, &groups)
}

fn render_doctor_table(ctx: &mut CliCtx<'_>, r: &DoctorReport) -> CliResult<()> {
    writeln_out(
        ctx,
        &format!(
            "role={} daemon={} machines={}",
            r.role,
            if r.daemon_reachable {
                "ok"
            } else {
                "unreachable"
            },
            r.machines_count
        ),
    )?;
    let mut table = HumanTable::new(ctx.opts.no_color, ["LEVEL", "SUBJECT", "NAME", "MESSAGE"]);
    for c in &r.checks {
        table.add_row([
            c.level.as_str(),
            c.subject.as_str(),
            c.name.as_str(),
            c.message.as_str(),
        ]);
    }
    table
        .render(ctx.io.stdout)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))?;
    for c in &r.checks {
        if let Some(fix) = &c.fix {
            writeln_out(ctx, &format!("  fix ({}:{}): {fix}", c.subject, c.name))?;
        }
    }
    for w in &r.warnings {
        writeln_out(ctx, &format!("warning: {w}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::from_str;

    #[test]
    fn readiness_checks_propagate_fix_fields() {
        let rows: Vec<Value> = from_str(
            r#"[
                {"step":"profile","holds":true,"detail":"in place","fix":null},
                {"step":"root helper","holds":false,"detail":"not running","fix":"sw daemon install"},
                {"step":"gpu","holds":false,"detail":"missing","fix":{"kind":"copy","title":"Install","args":["sudo apt install foo"]}},
                {"step":"pair","holds":false,"detail":"needs answer","fix":{"kind":"interaction","title":"Answer","operation":"op_123","arguments":{"attempt":"a-1"}}}
            ]"#,
        )
        .expect("valid readiness rows");
        let checks = readiness_checks(&rows);
        assert_eq!(checks.len(), 4);
        assert_eq!(checks[0].level, "ok");
        assert_eq!(checks[0].fix, None);
        assert_eq!(checks[1].level, "warn");
        assert_eq!(checks[1].fix.as_deref(), Some("sw daemon install"));
        assert_eq!(checks[2].fix.as_deref(), Some("sudo apt install foo"));
        assert_eq!(checks[3].fix.as_deref(), Some("Answer (op_123 a-1)"));
    }

    #[test]
    fn kvm_dri_checks_warn_when_missing_or_unwritable() {
        let checks = assess_kvm_dri(Path::new("/dev/kvm"), DeviceAccess::Missing, &[], &[]);
        let kvm = checks.iter().find(|c| c.name == "kvm").expect("kvm check");
        assert_eq!(kvm.level, "warn");
        assert!(kvm.message.contains("/dev/kvm"));
        assert!(kvm.fix.as_deref().unwrap_or("").contains("modprobe kvm"));
        let dri = checks.iter().find(|c| c.name == "dri").expect("dri check");
        assert_eq!(dri.level, "warn");
        assert!(dri.message.contains("renderD"));
        assert!(dri.fix.as_deref().unwrap_or("").contains("render group"));
        let kvm_group = checks
            .iter()
            .find(|c| c.name == "kvm group")
            .expect("kvm group check");
        assert_eq!(kvm_group.level, "warn");
        assert!(
            kvm_group
                .fix
                .as_deref()
                .unwrap_or("")
                .contains("usermod -aG kvm")
        );
    }

    #[test]
    fn kvm_dri_checks_pass_when_accessible_and_in_groups() {
        let render = vec![(
            PathBuf::from("/dev/dri/renderD128"),
            DeviceAccess::ReadWrite,
        )];
        let groups = vec!["kvm".to_owned(), "render".to_owned()];
        let checks = assess_kvm_dri(
            Path::new("/dev/kvm"),
            DeviceAccess::ReadWrite,
            &render,
            &groups,
        );
        assert!(checks.iter().all(|c| c.level == "ok" && c.fix.is_none()));
        assert!(
            checks
                .iter()
                .any(|c| c.name == "dri" && c.message.contains("renderD128"))
        );
    }

    #[test]
    fn kvm_group_is_ok_when_device_accessible_via_acl_without_group() {
        let render = vec![(
            PathBuf::from("/dev/dri/renderD128"),
            DeviceAccess::ReadWrite,
        )];
        let groups = vec!["render".to_owned()];
        let checks = assess_kvm_dri(
            Path::new("/dev/kvm"),
            DeviceAccess::ReadWrite,
            &render,
            &groups,
        );
        let kvm_group = checks
            .iter()
            .find(|c| c.name == "kvm group")
            .expect("kvm group check");
        assert_eq!(kvm_group.level, "ok");
        assert!(kvm_group.message.contains("POSIX ACL"));
        assert!(kvm_group.fix.is_none());
    }

    #[test]
    fn kvm_dri_checks_name_render_group_fix_for_unwritable_node() {
        let render = vec![(
            PathBuf::from("/dev/dri/renderD128"),
            DeviceAccess::NotReadWrite,
        )];
        let groups = vec!["kvm".to_owned()];
        let checks = assess_kvm_dri(
            Path::new("/dev/kvm"),
            DeviceAccess::ReadWrite,
            &render,
            &groups,
        );
        let dri = checks.iter().find(|c| c.name == "dri").expect("dri check");
        assert_eq!(dri.level, "warn");
        assert!(
            dri.fix
                .as_deref()
                .unwrap_or("")
                .contains("usermod -aG render")
        );
        let render_group = checks
            .iter()
            .find(|c| c.name == "render group")
            .expect("render group check");
        assert_eq!(render_group.level, "warn");
    }

    #[test]
    fn parses_proc_status_and_group_names() {
        let status = "Name:\tswd\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t27\t109\n";
        let (uid, gids) = parse_proc_status_identity(status);
        assert_eq!(uid, Some(1000));
        assert_eq!(gids, vec![1000, 27, 109]);
        let groups = "root:x:0:\nsudo:x:27:alice\nvideo:x:44:alice\nkvm:x:109:\nrender:x:110:\n";
        assert_eq!(parse_group_names(groups, &gids), vec!["sudo", "kvm"]);
    }

    #[test]
    fn access_bit_checks_owner_group_other_and_root() {
        assert!(access_bit(0o600, 0, &[], 1000, 1000, 2));
        assert!(access_bit(0o600, 1000, &[], 1000, 1000, 2));
        assert!(!access_bit(0o600, 1001, &[1000], 1000, 1000, 2));
        assert!(access_bit(0o640, 1001, &[1000], 1000, 1000, 2));
        assert!(!access_bit(0o640, 1001, &[2000], 1000, 1000, 2));
        assert!(access_bit(0o644, 1001, &[2000], 1000, 1000, 2));
        assert!(!access_bit(0o444, 1000, &[], 1000, 1000, 1));
        assert!(access_bit(0o200, 1000, &[], 1000, 1000, 1));
    }
}
