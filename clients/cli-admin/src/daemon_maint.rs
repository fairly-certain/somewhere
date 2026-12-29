//! Daemon repair and offline store compaction (`sw daemon repair`, `sw daemon compact`).

use std::path::PathBuf;

use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;
use sw_client_cli_core::process::CommandSpec;

use crate::daemon_units::{
    DAEMON_SERVICE_UNIT, DAEMON_SOCKET_UNIT, DaemonPathsLayout, current_uid,
    is_systemd_bus_unavailable, launchd_service, render_launchd_plist, render_systemd_service_unit,
    render_systemd_socket_unit,
};
use crate::helpers::{emit_json_default, open_daemon, write_line};

pub(crate) fn cmd_uninstall(ctx: &mut CliCtx<'_>) -> CliResult<()> {
    let layout = DaemonPathsLayout::from_ctx(ctx)?;
    let mut removed = Vec::new();
    if layout.is_macos {
        let uid = current_uid(ctx)?;
        let service = launchd_service(uid);
        let _ = ctx
            .runner
            .run(&CommandSpec::new("launchctl").args(["bootout", &service]));
        let _ = std::fs::remove_file(&layout.fingerprint_path);
        if layout.plist_path.exists() {
            std::fs::remove_file(&layout.plist_path)
                .map_err(|e| CliError::new("SW_DAEMON_UNINSTALL_FAILED", e.to_string()))?;
            removed.push(layout.plist_path.display().to_string());
        }
    } else {
        let _ = ctx.runner.run(&CommandSpec::new("systemctl").args([
            "--user",
            "disable",
            "--now",
            DAEMON_SOCKET_UNIT,
            DAEMON_SERVICE_UNIT,
        ]));
        for name in [DAEMON_SOCKET_UNIT, DAEMON_SERVICE_UNIT] {
            let p = layout.unit_dir.join(name);
            if p.exists() {
                std::fs::remove_file(&p)
                    .map_err(|e| CliError::new("SW_DAEMON_UNINSTALL_FAILED", e.to_string()))?;
                removed.push(p.display().to_string());
            }
        }
        let reload = ctx
            .runner
            .run(&CommandSpec::new("systemctl").args(["--user", "daemon-reload"]))?;
        if !reload.success {
            let stderr = String::from_utf8_lossy(&reload.stderr).trim().to_owned();
            if is_systemd_bus_unavailable(&stderr) {
                let _ = write_line(
                    ctx.io.stderr,
                    "sw: systemd user bus is unavailable; removed unit files without daemon-reload",
                );
            } else {
                return Err(CliError::new(
                    "SW_DAEMON_UNINSTALL_FAILED",
                    format!("systemctl --user daemon-reload failed: {stderr}"),
                ));
            }
        }
    }
    emit_json_default(
        ctx,
        &json!({ "init_system": layout.init_system(), "removed": removed }),
    )
}

pub(crate) fn cmd_repair(ctx: &mut CliCtx<'_>, dry_run: bool) -> CliResult<()> {
    let layout = DaemonPathsLayout::from_ctx(ctx)?;
    let mut actions = Vec::new();
    let mut repaired = 0usize;
    let mut planned = 0usize;
    let mut unrepairable = 0usize;

    match std::fs::symlink_metadata(&layout.link) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let target_ok = layout.link.exists();
            actions.push(json!({
                "component": "symlink",
                "target": layout.link.display().to_string(),
                "status": if target_ok { "ok" } else { "unrepairable" },
                "detail": if target_ok { "points to existing binary" } else { "broken symlink target" },
            }));
            if !target_ok {
                unrepairable += 1;
            }
        }
        Ok(_) => {
            actions.push(json!({
                "component": "symlink",
                "target": layout.link.display().to_string(),
                "status": "skipped",
                "detail": "unmanaged regular file left untouched",
            }));
        }
        Err(_) => {
            actions.push(json!({
                "component": "symlink",
                "target": layout.link.display().to_string(),
                "status": "unrepairable",
                "detail": "missing; run `sw daemon install`",
            }));
            unrepairable += 1;
        }
    }

    let unit_checks: Vec<(PathBuf, String)> = if layout.is_macos {
        vec![(layout.plist_path.clone(), render_launchd_plist(&layout))]
    } else {
        vec![
            (
                layout.unit_dir.join(DAEMON_SOCKET_UNIT),
                render_systemd_socket_unit().to_owned(),
            ),
            (
                layout.unit_dir.join(DAEMON_SERVICE_UNIT),
                render_systemd_service_unit(&layout.home),
            ),
        ]
    };
    for (path, expected) in unit_checks {
        if path.is_file() {
            actions.push(json!({
                "component": "unit",
                "target": path.display().to_string(),
                "status": "ok",
            }));
        } else if dry_run {
            planned += 1;
            actions.push(json!({
                "component": "unit",
                "target": path.display().to_string(),
                "status": "planned",
                "action": "write_unit",
            }));
        } else {
            write_atomic(&path, expected.as_bytes(), 0o600, 0o755)?;
            repaired += 1;
            actions.push(json!({
                "component": "unit",
                "target": path.display().to_string(),
                "status": "repaired",
                "action": "write_unit",
            }));
        }
    }

    match open_daemon(ctx).and_then(|c| c.probe_with_err(ctx.io.stderr).map(|i| (c, i))) {
        Ok((client, info)) => {
            actions.push(json!({
                "component": "daemon",
                "target": layout.socket.display().to_string(),
                "status": "ok",
                "detail": format!("{} {}", info.id, info.build.unwrap_or_default()),
            }));
            if !dry_run
                && let Ok(results) = client.reconcile_intents()
                && !results.is_empty()
            {
                repaired += results.len();
                actions.push(json!({
                    "component": "intents",
                    "status": "repaired",
                    "detail": format!("reconciled {} intent(s)", results.len()),
                }));
            }
        }
        Err(e) => {
            unrepairable += 1;
            actions.push(json!({
                "component": "daemon",
                "target": layout.socket.display().to_string(),
                "status": "unrepairable",
                "detail": e.to_string(),
            }));
        }
    }

    emit_json_default(
        ctx,
        &json!({
            "init_system": layout.init_system(),
            "dry_run": dry_run,
            "repaired": repaired,
            "planned": planned,
            "unrepairable": unrepairable,
            "ok": unrepairable == 0,
            "actions": actions,
        }),
    )
}

pub(crate) fn cmd_compact(
    ctx: &mut CliCtx<'_>,
    max_age_days: Option<&str>,
    max_mb: Option<&str>,
) -> CliResult<()> {
    let age_val: i64 = match max_age_days {
        Some(s) => s.parse().map_err(|_| {
            CliError::new(
                "SW_DAEMON_COMPACT_ARGS",
                format!("invalid --artifact-max-age-days {s:?}"),
            )
        })?,
        None => -1,
    };
    let mb_val: i64 = match max_mb {
        Some(s) => s.parse().map_err(|_| {
            CliError::new(
                "SW_DAEMON_COMPACT_ARGS",
                format!("invalid --artifact-max-mb {s:?}"),
            )
        })?,
        None => -1,
    };
    if age_val < -1 {
        return Err(CliError::new(
            "SW_DAEMON_COMPACT_ARGS",
            format!("--artifact-max-age-days must be >= -1, got {age_val}"),
        ));
    }
    if mb_val < -1 {
        return Err(CliError::new(
            "SW_DAEMON_COMPACT_ARGS",
            format!("--artifact-max-mb must be >= -1, got {mb_val}"),
        ));
    }
    let layout = DaemonPathsLayout::from_ctx(ctx)?;
    if !layout.link.exists() {
        return Err(CliError::new(
            "SW_DAEMON_BUILD_MISSING",
            format!("no executable swd at {}", layout.link.display()),
        )
        .with_hint("Run `sw daemon install` first."));
    }
    if !layout.store.is_file() {
        return Err(CliError::new(
            "SW_STORE_MISSING",
            format!("no store database at {}", layout.store.display()),
        ));
    }
    let mut paused_units: Vec<&str> = Vec::new();
    if !layout.is_macos {
        for u in [DAEMON_SOCKET_UNIT, DAEMON_SERVICE_UNIT] {
            let st =
                ctx.runner
                    .run(&CommandSpec::new("systemctl").args(["--user", "is-active", u]))?;
            if String::from_utf8_lossy(&st.stdout).trim() == "active" {
                paused_units.push(u);
            }
        }
        if !paused_units.is_empty() {
            let stop = ctx.runner.run(&CommandSpec::new("systemctl").args([
                "--user",
                "stop",
                DAEMON_SOCKET_UNIT,
                DAEMON_SERVICE_UNIT,
            ]))?;
            if !stop.success {
                return Err(CliError::new(
                    "SW_DAEMON_COMPACT_FAILED",
                    format!(
                        "systemctl --user stop failed: {}",
                        String::from_utf8_lossy(&stop.stderr).trim()
                    ),
                ));
            }
        }
    }
    let mut args = vec![
        "--reclaim-store".to_owned(),
        "--store".to_owned(),
        layout.store.display().to_string(),
    ];
    if age_val >= 0 {
        args.push("--artifact-max-age-days".to_owned());
        args.push(age_val.to_string());
    }
    if mb_val >= 0 {
        args.push("--artifact-max-mb".to_owned());
        args.push(mb_val.to_string());
    }
    let reclaim = ctx
        .runner
        .run(&CommandSpec::new(layout.link.to_string_lossy().into_owned()).args(args));
    let mut restarted = false;
    if !paused_units.is_empty() {
        let mut start_args = vec!["--user", "start"];
        start_args.extend(paused_units.iter().copied());
        let start = ctx
            .runner
            .run(&CommandSpec::new("systemctl").args(start_args))?;
        restarted = start.success;
        if !start.success {
            return Err(CliError::new(
                "SW_DAEMON_COMPACT_RESTART_FAILED",
                format!(
                    "failed to restart swd after compaction: {}",
                    String::from_utf8_lossy(&start.stderr).trim()
                ),
            ));
        }
    }
    let out = reclaim?;
    if !out.success {
        return Err(CliError::new(
            "SW_DAEMON_COMPACT_FAILED",
            format!(
                "swd --reclaim-store failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    let mut val: Value = serde_json::from_slice(&out.stdout).map_err(|e| {
        CliError::new(
            "SW_DAEMON_COMPACT_FAILED",
            format!("swd --reclaim-store did not print valid JSON: {e}"),
        )
    })?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("restarted".to_owned(), json!(restarted));
    }
    emit_json_default(ctx, &val)
}
