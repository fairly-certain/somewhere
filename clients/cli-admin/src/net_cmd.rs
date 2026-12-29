//! `pool`, `vpn`, `gateway`, `network` (`setup`), `pipelines`, `agent`, and `uninstall`.
//! `ingress` lives in `ingress_cmd.rs`; `agent setup` lives in `agent_setup.rs`.
//! Preserves canonical `netd` control socket paths (`/var/run/somewhere/netd/control.sock` on macOS,
//! `/run/somewhere/netd/control.sock` on Linux).

use std::path::PathBuf;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::agent_setup;
use crate::daemon_units;
use crate::helpers::{
    delegation_arg, emit_json_default, emit_view, flag_bool, key_arg, no_wait_arg, observe_view,
    opt_str, parse_duration_str, refresh_arg, submit_and_emit, user_home, write_line,
};
pub(crate) use crate::ingress_cmd::{command as ingress_command, dispatch as dispatch_ingress};

/// Canonical root `sw-netd` control socket on macOS.
pub const NETD_ROOT_SOCKET_DARWIN: &str = "/var/run/somewhere/netd/control.sock";
/// Canonical root `sw-netd` control socket on Linux.
pub const NETD_ROOT_SOCKET_LINUX: &str = "/run/somewhere/netd/control.sock";

/// Returns candidate `sw-netd` control socket paths for `go_os` and optional `home`.
pub fn netd_socket_candidates(go_os: &str, home: Option<&str>) -> Vec<PathBuf> {
    let xdg = std::env::var("XDG_STATE_HOME").ok();
    netd_socket_candidates_with_xdg(go_os, home, xdg.as_deref())
}

fn netd_socket_candidates_with_xdg(
    go_os: &str,
    home: Option<&str>,
    xdg_state_home: Option<&str>,
) -> Vec<PathBuf> {
    let root = if go_os == "darwin" {
        NETD_ROOT_SOCKET_DARWIN
    } else {
        NETD_ROOT_SOCKET_LINUX
    };
    let mut out = vec![PathBuf::from(root)];
    if let Some(xdg) = xdg_state_home.filter(|s| !s.trim().is_empty()) {
        let p = PathBuf::from(xdg)
            .join("somewhere")
            .join("netd")
            .join("control.sock");
        if !out.contains(&p) {
            out.push(p);
        }
    }
    if let Some(h) = home.filter(|s| !s.is_empty()) {
        let p = PathBuf::from(h)
            .join(".local")
            .join("state")
            .join("somewhere")
            .join("netd")
            .join("control.sock");
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// Builds the `pool` command tree.
pub(crate) fn pool_command() -> Command {
    Command::new("pool")
        .about("Lend warm machines from a pool to agent runs, reset on return")
        .subcommand(Command::new("list").alias("ls"))
        .subcommand(
            Command::new("fill")
                .arg(Arg::new("pool").required(true))
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
        .subcommand(
            Command::new("borrow")
                .arg(Arg::new("pool").required(true))
                .arg(Arg::new("member").long("member"))
                .arg(delegation_arg())
                .arg(key_arg()),
        )
        .subcommand(
            Command::new("return")
                .arg(Arg::new("borrow").required(true))
                .arg(delegation_arg()),
        )
}

/// Dispatches `pool`.
pub(crate) fn dispatch_pool(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("fill", sub)) => {
            submit_and_emit(
                ctx,
                sw_names::POOL_FILL_V1,
                &json!({ "pool": opt_str(sub, "pool") }),
                opt_str(sub, "key"),
                flag_bool(sub, "no-wait"),
            )?;
            Ok(())
        }
        Some(("borrow", sub)) => {
            submit_and_emit(
                ctx,
                sw_names::POOL_BORROW_V1,
                &json!({
                    "pool": opt_str(sub, "pool"),
                    "member": opt_str(sub, "member"),
                }),
                opt_str(sub, "key"),
                false,
            )?;
            Ok(())
        }
        Some(("return", sub)) => {
            submit_and_emit(
                ctx,
                sw_names::POOL_RETURN_V1,
                &json!({ "borrow": opt_str(sub, "borrow") }),
                None,
                false,
            )?;
            Ok(())
        }
        _ => {
            let doc = observe_view(ctx, "pool", false, &[])?;
            emit_view(
                ctx,
                &doc,
                &[("POOL", "pool"), ("MEMBER", "machine"), ("STATE", "state")],
            )
        }
    }
}

/// Builds the `vpn` command tree.
pub(crate) fn vpn_command() -> Command {
    Command::new("vpn")
        .about("Manage VPN profiles, connections, setup, and the split-tunnel gateway")
        .subcommand(Command::new("status").arg(refresh_arg()))
        .subcommand(
            Command::new("connect")
                .arg(Arg::new("profile"))
                .arg(Arg::new("attempt").long("attempt")),
        )
        .subcommand(Command::new("disconnect").arg(Arg::new("profile")))
        .subcommand(Command::new("setup").arg(Arg::new("profile")))
        .subcommand(Command::new("discover").about("Scan local VPN client configs"))
        .subcommand(
            Command::new("import")
                .about("Import a VPN profile (.ovpn/.conf or discovered ID)")
                .arg(Arg::new("target").required(true))
                .arg(Arg::new("id").long("id"))
                .arg(Arg::new("driver").long("driver"))
                .arg(Arg::new("username").long("username"))
                .arg(Arg::new("mfa").long("mfa"))
                .arg(Arg::new("routing-mode").long("routing-mode"))
                .arg(
                    Arg::new("default")
                        .long("default")
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(
            Command::new("remove")
                .alias("rm")
                .about("Delete a VPN profile")
                .arg(Arg::new("profile").required(true)),
        )
        .subcommand(
            Command::new("switch-default")
                .about("Switch the default VPN profile")
                .arg(Arg::new("profile").required(true)),
        )
        .subcommand(
            Command::new("log")
                .about("Read logs for a VPN profile")
                .arg(Arg::new("profile").required(true)),
        )
        .subcommand(Command::new("profiles").arg(refresh_arg()))
        .subcommand(
            Command::new("gateway")
                .subcommand(Command::new("status"))
                .subcommand(Command::new("verify"))
                .subcommand(Command::new("reconcile"))
                .subcommand(Command::new("packs")),
        )
        .subcommand(Command::new("up").arg(Arg::new("profile")))
        .subcommand(Command::new("down").arg(Arg::new("profile")))
}

/// Dispatches `vpn`.
pub(crate) fn dispatch_vpn(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("connect", sub)) | Some(("up", sub)) => {
            let mut payload = json!({ "profile": opt_str(sub, "profile") });
            if let Some(a) = opt_str(sub, "attempt") {
                payload["attempt"] = json!(a);
            }
            submit_and_emit(ctx, sw_names::VPN_PROFILE_CONNECT_V1, &payload, None, false)?;
            Ok(())
        }
        Some(("disconnect", sub)) | Some(("down", sub)) => {
            submit_and_emit(
                ctx,
                sw_names::VPN_PROFILE_DISCONNECT_V1,
                &json!({ "profile": opt_str(sub, "profile") }),
                None,
                false,
            )?;
            Ok(())
        }
        Some(("discover", _)) => {
            submit_and_emit(
                ctx,
                sw_names::VPN_PROFILES_DISCOVER_V1,
                &json!({}),
                None,
                false,
            )?;
            Ok(())
        }
        Some(("import", sub)) => {
            let mut payload = json!({ "source": opt_str(sub, "target") });
            for (flag, key) in [
                ("id", "id"),
                ("driver", "driver"),
                ("username", "username"),
                ("mfa", "mfa_mode"),
                ("routing-mode", "routing_mode"),
            ] {
                if let Some(v) = opt_str(sub, flag) {
                    payload[key] = json!(v);
                }
            }
            if flag_bool(sub, "default") {
                payload["default"] = json!(true);
            }
            submit_and_emit(ctx, sw_names::VPN_PROFILE_UPSERT_V1, &payload, None, false)?;
            Ok(())
        }
        Some(("remove", sub)) => {
            submit_and_emit(
                ctx,
                sw_names::VPN_PROFILE_DELETE_V1,
                &json!({ "id": opt_str(sub, "profile") }),
                None,
                false,
            )?;
            Ok(())
        }
        Some(("switch-default", sub)) => {
            submit_and_emit(
                ctx,
                sw_names::VPN_PROFILE_SWITCH_DEFAULT_V1,
                &json!({ "id": opt_str(sub, "profile") }),
                None,
                false,
            )?;
            Ok(())
        }
        Some(("log", sub)) => {
            submit_and_emit(
                ctx,
                sw_names::VPN_PROFILE_LOG_V1,
                &json!({ "id": opt_str(sub, "profile") }),
                None,
                false,
            )?;
            Ok(())
        }
        Some(("setup", sub)) => {
            let candidates = netd_socket_candidates(
                sw_client_cli_core::version::go_os(),
                std::env::var("HOME").ok().as_deref(),
            );
            let probed: Vec<Value> = candidates
                .iter()
                .map(|p| json!({ "path": p.display().to_string(), "exists": p.exists() }))
                .collect();
            let active = candidates
                .iter()
                .find(|p| p.exists())
                .map(|p| p.display().to_string());
            emit_json_default(
                ctx,
                &json!({
                    "profile": opt_str(sub, "profile"),
                    "active_netd_socket": active,
                    "netd_sockets": probed,
                }),
            )
        }
        Some(("profiles", sub)) => {
            let doc = observe_view(ctx, "vpn", flag_bool(sub, "refresh"), &[])?;
            emit_view(ctx, &doc, &[("PROFILE", "profile"), ("STATE", "state")])
        }
        Some(("gateway", sub)) => match sub.subcommand() {
            Some(("verify", _)) => {
                submit_and_emit(
                    ctx,
                    sw_names::VPN_GATEWAY_VERIFY_V1,
                    &json!({}),
                    None,
                    false,
                )?;
                Ok(())
            }
            Some(("reconcile", _)) => {
                submit_and_emit(
                    ctx,
                    sw_names::VPN_GATEWAY_RECONCILE_V1,
                    &json!({}),
                    None,
                    false,
                )?;
                Ok(())
            }
            Some(("packs", _)) => {
                submit_and_emit(ctx, sw_names::VPN_PACKS_OBSERVE_V1, &json!({}), None, false)?;
                Ok(())
            }
            _ => {
                let doc = observe_view(ctx, "vpn", false, &[])?;
                emit_view(ctx, &doc, &[])
            }
        },
        _ => {
            let doc = observe_view(ctx, "vpn", false, &[])?;
            emit_view(ctx, &doc, &[])
        }
    }
}

/// Builds the `gateway` command tree.
pub(crate) fn gateway_command() -> Command {
    Command::new("gateway")
        .about("Manage the route from a Linux host and its machines to the private network")
        .subcommand_required(true)
        .subcommand(Command::new("status"))
        .subcommand(Command::new("start"))
        .subcommand(Command::new("stop"))
}

/// Dispatches `gateway <sub>`.
pub(crate) fn dispatch_gateway(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let cap = match matches.subcommand_name() {
        Some("start") => sw_names::GATEWAY_START_V1,
        Some("stop") => sw_names::GATEWAY_STOP_V1,
        Some("status") => sw_names::GATEWAY_STATUS_V1,
        _ => {
            return Err(CliError::new(
                "SW_USAGE",
                "choose gateway status, start, or stop",
            ));
        }
    };
    submit_and_emit(ctx, cap, &json!({}), None, false)?;
    Ok(())
}

/// Builds the `network` plumbing command (`setup` static subcommand).
pub(crate) fn network_command() -> Command {
    Command::new("network")
        .about("Connect devices and check network paths")
        .subcommand_required(true)
        .subcommand(
            Command::new("setup")
                .about("Connect another Somewhere device over Tailscale")
                .arg(Arg::new("peer").long("peer"))
                .arg(Arg::new("status").long("status").action(ArgAction::SetTrue))
                .arg(
                    Arg::new("request-access")
                        .long("request-access")
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("allow-catalogue")
                        .long("allow-catalogue")
                        .action(ArgAction::SetTrue),
                ),
        )
}

/// Dispatches `network setup`.
pub(crate) fn dispatch_network(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let Some(("setup", sub)) = matches.subcommand() else {
        return Err(CliError::new("SW_USAGE", "choose a network subcommand"));
    };
    let peer = opt_str(sub, "peer");
    let status_only = flag_bool(sub, "status");
    let request_access = flag_bool(sub, "request-access");
    let allow_catalogue = flag_bool(sub, "allow-catalogue");

    let client = crate::helpers::open_daemon(ctx)?;
    let raw = client
        .core()
        .host_tailscale_status_json()
        .map_err(sw_client_cli_core::daemon::core_err_to_cli)?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| CliError::new("SW_DAEMON_PROTOCOL", e.to_string()))?;
    let mut setup = val.get("network_setup").cloned().unwrap_or(val);
    if let Some(obj) = setup.as_object_mut() {
        obj.insert("status_only".to_owned(), json!(status_only));
        if let Some(p) = peer {
            obj.insert("requested_peer".to_owned(), json!(p));
        }
        if request_access {
            obj.insert("request_access".to_owned(), json!(true));
        }
        if allow_catalogue {
            obj.insert("allow_catalogue".to_owned(), json!(true));
        }
    }
    emit_json_default(ctx, &setup)
}

/// Builds the `pipelines` command.
pub(crate) fn pipelines_command() -> Command {
    Command::new("pipelines")
        .about("Inspect observed CI/CD pipelines")
        .arg(refresh_arg())
}

/// Dispatches `pipelines`.
pub(crate) fn dispatch_pipelines(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let doc = observe_view(ctx, "pipelines", flag_bool(matches, "refresh"), &[])?;
    emit_view(ctx, &doc, &[])
}

/// Builds the `agent` command tree.
pub(crate) fn agent_command() -> Command {
    Command::new("agent")
        .about("Configure global agent awareness and delegate ceilings to agent runs")
        .subcommand_required(true)
        .subcommand(
            Command::new("grant")
                .about("Delegate a ceiling to an agent run until an expiry")
                .arg(Arg::new("ceiling").long("ceiling").required(true))
                .arg(Arg::new("expires").long("expires").required(true))
                .arg(Arg::new("run").long("run"))
                .arg(Arg::new("harness").long("harness").default_value("claude")),
        )
        .subcommand(agent_setup::setup_command())
}

/// Dispatches `agent <sub>`.
pub(crate) fn dispatch_agent(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("grant", sub)) => {
            let ceiling = opt_str(sub, "ceiling").unwrap_or_default();
            let dur = parse_duration_str(opt_str(sub, "expires").unwrap_or("1h"))?;
            let harness = opt_str(sub, "harness").unwrap_or("claude");
            let run = opt_str(sub, "run").map(str::to_owned).unwrap_or_else(|| {
                format!(
                    "agent:{harness}/run-{}",
                    sw_client_cli_core::daemon::new_intent_key()
                )
            });
            submit_and_emit(
                ctx,
                sw_names::KERNEL_DELEGATION_GRANT_V1,
                &json!({ "run": run, "ceiling": ceiling, "expires_seconds": dur.as_secs() }),
                None,
                false,
            )?;
            Ok(())
        }
        Some(("setup", sub)) => agent_setup::dispatch_setup(ctx, sub),
        _ => Err(CliError::new("SW_USAGE", "choose agent grant or setup")),
    }
}

/// Builds the `uninstall` command.
pub(crate) fn uninstall_command() -> Command {
    Command::new("uninstall")
        .about("Remove Somewhere binaries and daemon unit, optionally purging state")
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("purge-state")
                .long("purge-state")
                .action(ArgAction::SetTrue),
        )
}

/// Dispatches `uninstall`.
pub(crate) fn dispatch_uninstall(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let dry_run = flag_bool(matches, "dry-run");
    let purge_state = flag_bool(matches, "purge-state");
    let home = user_home()?;
    let install_root = home.join(".local/share/somewhere");
    let state_dir = ctx.daemon.state_dir.clone();
    let config_dir = home.join(".config/somewhere");
    let bin_dir = home.join(".local/bin");
    let mut removed_units = Vec::new();
    let mut removed_links = Vec::new();
    let mut removed_dirs = Vec::new();

    if !dry_run {
        crate::daemon_maint::cmd_uninstall(ctx)?;
    } else {
        let unit_dir = home.join(".config/systemd/user");
        for u in [
            daemon_units::DAEMON_SOCKET_UNIT,
            daemon_units::DAEMON_SERVICE_UNIT,
            "sw-artifact-cache.service",
        ] {
            let p = unit_dir.join(u);
            if p.exists() {
                removed_units.push(p.display().to_string());
            }
        }
    }
    for name in [
        "somewhere",
        "sw",
        "swd",
        "sw-netd",
        "sw-broker",
        "sw-conform",
    ] {
        let link = bin_dir.join(name);
        if let Ok(meta) = std::fs::symlink_metadata(&link)
            && meta.file_type().is_symlink()
            && let Ok(target) = std::fs::read_link(&link)
            && target.starts_with(&install_root)
        {
            if !dry_run {
                std::fs::remove_file(&link)
                    .map_err(|e| CliError::new("SW_UNINSTALL_FAILED", e.to_string()))?;
            }
            removed_links.push(link.display().to_string());
        }
    }
    for dir in std::iter::once(&install_root).chain(
        purge_state
            .then_some([&state_dir, &config_dir])
            .into_iter()
            .flatten(),
    ) {
        if dir.is_dir() {
            if !dry_run {
                std::fs::remove_dir_all(dir)
                    .map_err(|e| CliError::new("SW_UNINSTALL_FAILED", e.to_string()))?;
            }
            removed_dirs.push(dir.display().to_string());
        }
    }
    let report = json!({
        "dry_run": dry_run,
        "purge_state": purge_state,
        "removed_units": removed_units,
        "removed_links": removed_links,
        "removed_dirs": removed_dirs,
    });
    if ctx.opts.format.is_structured() {
        return emit_json_default(ctx, &report);
    }
    write_line(
        ctx.io.stdout,
        &format!(
            "uninstall (dry_run={dry_run}, purge_state={purge_state}): {} links, {} dirs",
            removed_links.len(),
            removed_dirs.len()
        ),
    )
}
