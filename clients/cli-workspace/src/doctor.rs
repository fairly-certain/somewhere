//! `sw doctor` command: host, daemon, socket, config, role, provider, and readiness diagnostics.

use std::collections::HashMap;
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
        Ok(rows) => {
            for r in rows {
                let step = r.get("step").and_then(Value::as_str).unwrap_or("step");
                let holds = r.get("holds").and_then(Value::as_bool).unwrap_or(false);
                let detail = r.get("detail").and_then(Value::as_str).unwrap_or("");
                checks.push(DoctorCheck {
                    subject: "readiness".to_owned(),
                    name: step.to_owned(),
                    level: if holds { "ok" } else { "warn" }.to_owned(),
                    message: detail.to_owned(),
                    fix: None,
                });
            }
        }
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
