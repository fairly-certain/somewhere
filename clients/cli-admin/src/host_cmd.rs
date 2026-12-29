//! `sw host` (`status`, `role`, `tailscale`, `runtime`, `diagnostics`, `resources`,
//! `setup`, `desktop`, `sync-agent-tools`, `mirror`, `artifacts`), plus `internal host-role`.

use std::path::Path;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::core_err_to_cli;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::role::{self, HostMarkerStatus, MARKER_PATH};

use crate::agent_setup::run_agent_setup;
use crate::helpers::{
    emit_json_default, emit_view, flag_bool, observe_view, open_daemon, opt_str, refresh_arg,
    submit_and_emit, user_home, write_line,
};
use crate::mcp_names::validate_mcp_profile;

/// Builds the `host` command tree.
pub(crate) fn command() -> Command {
    Command::new("host")
        .about("Host setup, role, Tailscale, runtime prerequisites, resources, and diagnostics")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(Command::new("status").about("Show host role, daemon, and runtime status"))
        .subcommand(
            Command::new("role")
                .about("Inspect or install /etc/somewhere/role")
                .subcommand_required(true)
                .subcommand(Command::new("show").about("Show detected role and marker state"))
                .subcommand(Command::new("install").about("Install the Linux host role marker")),
        )
        .subcommand(
            Command::new("tailscale")
                .about("Inspect Tailscale status or trigger interactive re-authentication")
                .subcommand_required(true)
                .subcommand(Command::new("status").about("Show host Tailscale status"))
                .subcommand(
                    Command::new("reauth")
                        .about("Trigger interactive Tailscale re-authentication")
                        .arg(Arg::new("open").long("open").action(ArgAction::SetTrue)),
                ),
        )
        .subcommand(
            Command::new("runtime")
                .about("Check or install host runtime prerequisites")
                .subcommand_required(true)
                .subcommand(Command::new("prerequisites").about("Check host prerequisites"))
                .subcommand(Command::new("install").about("Install host runtime"))
                .subcommand(Command::new("status").about("Show host runtime status")),
        )
        .subcommand(Command::new("diagnostics").about("Collect host diagnostics summary"))
        .subcommand(Command::new("resources").about("Read host memory pressure and resources"))
        .subcommand(
            Command::new("setup")
                .about("Run host setup check or apply")
                .arg(Arg::new("apply").long("apply").action(ArgAction::SetTrue))
                .arg(Arg::new("yes").long("yes").action(ArgAction::SetTrue)),
        )
        .subcommand(
            Command::new("desktop").about("Desktop integration").arg(
                Arg::new("install")
                    .long("install")
                    .action(ArgAction::SetTrue),
            ),
        )
        .subcommand(
            Command::new("sync-agent-tools")
                .about("Sync Somewhere skills and MCP config for local agent clients")
                .arg(
                    Arg::new("dry-run")
                        .long("dry-run")
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("mcp-profile")
                        .long("mcp-profile")
                        .default_value("coding"),
                ),
        )
        .subcommand(
            Command::new("mirror")
                .about("Manage the local Git mirror")
                .subcommand(Command::new("status").arg(refresh_arg()))
                .subcommand(
                    Command::new("serve")
                        .arg(Arg::new("remove").long("remove").action(ArgAction::SetTrue))
                        .arg(Arg::new("address").long("address")),
                ),
        )
        .subcommand(
            Command::new("artifacts")
                .about("Manage host base artifacts")
                .subcommand(
                    Command::new("status")
                        .arg(Arg::new("verify").long("verify").action(ArgAction::SetTrue))
                        .arg(
                            Arg::new("all-architectures")
                                .long("all-architectures")
                                .action(ArgAction::SetTrue),
                        ),
                )
                .subcommand(
                    Command::new("fetch")
                        .arg(Arg::new("parallel").long("parallel").default_value("4"))
                        .arg(
                            Arg::new("all-architectures")
                                .long("all-architectures")
                                .action(ArgAction::SetTrue),
                        ),
                )
                .subcommand(
                    Command::new("serve")
                        .arg(Arg::new("remove").long("remove").action(ArgAction::SetTrue))
                        .arg(Arg::new("address").long("address")),
                ),
        )
}

/// Builds `sw internal host-role`.
pub(crate) fn internal_host_role_cmd() -> Command {
    Command::new("host-role")
        .about("Inspect or publish /etc/somewhere/role as root")
        .hide(true)
        .arg(
            Arg::new("apply")
                .long("apply")
                .action(ArgAction::SetTrue)
                .help("Publish the fixed explicit host marker as root"),
        )
}

/// Dispatches `internal host-role`.
pub(crate) fn dispatch_internal_host_role(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let path = Path::new(MARKER_PATH);
    if flag_bool(sub, "apply") {
        role::install_host_marker(path)?;
        return write_line(
            ctx.io.stdout,
            &format!("Explicit host role is ready at {MARKER_PATH}"),
        );
    }
    let present = match role::inspect_host_marker(path)? {
        HostMarkerStatus::PresentHost => true,
        HostMarkerStatus::Absent => false,
        HostMarkerStatus::Guest => {
            return Err(CliError::new(
                "SW_ROLE_GUEST_REFUSED",
                format!("refusing to replace a guest or unknown role marker at {MARKER_PATH}"),
            ));
        }
        HostMarkerStatus::Invalid(reason) => {
            return Err(CliError::new("SW_ROLE_MARKER_INVALID", reason));
        }
    };
    write_line(
        ctx.io.stdout,
        &format!(
            "Host role marker: {MARKER_PATH} (present: {present}; installation preserves an existing valid host marker)"
        ),
    )
}

/// Dispatches `host <sub>`.
pub(crate) fn dispatch(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("status", _)) => {
            let (cur, src) = role::current_with_source();
            emit_json_default(
                ctx,
                &json!({
                    "role": cur.as_str(),
                    "role_source": src,
                    "os": sw_client_cli_core::version::go_os(),
                    "arch": sw_client_cli_core::version::go_arch(),
                    "socket": ctx.daemon.socket.display().to_string(),
                }),
            )
        }
        Some(("role", sub)) => match sub.subcommand() {
            Some(("show", _)) => {
                let (cur, src) = role::current_with_source();
                let marker = role::inspect_host_marker(Path::new(MARKER_PATH))?;
                emit_json_default(
                    ctx,
                    &json!({
                        "role": cur.as_str(),
                        "source": src,
                        "marker_path": MARKER_PATH,
                        "marker_status": format!("{marker:?}"),
                    }),
                )
            }
            Some(("install", _)) => {
                role::install_host_marker(Path::new(MARKER_PATH))?;
                write_line(
                    ctx.io.stdout,
                    &format!("Installed host role marker at {MARKER_PATH}"),
                )
            }
            _ => Err(CliError::new(
                "SW_USAGE",
                "choose host role show or install",
            )),
        },
        Some(("tailscale", sub)) => {
            let client = open_daemon(ctx)?;
            match sub.subcommand() {
                Some(("status", _)) => {
                    let raw = client
                        .core()?
                        .host_tailscale_status_json()
                        .map_err(core_err_to_cli)?;
                    let val: Value = serde_json::from_str(&raw)
                        .map_err(|e| CliError::new("SW_DAEMON_PROTOCOL", e.to_string()))?;
                    emit_json_default(ctx, &val)
                }
                Some(("reauth", _)) => {
                    let raw = client
                        .core()?
                        .host_tailscale_reauth()
                        .map_err(core_err_to_cli)?;
                    let val: Value = serde_json::from_str(&raw)
                        .map_err(|e| CliError::new("SW_DAEMON_PROTOCOL", e.to_string()))?;
                    emit_json_default(ctx, &val)
                }
                _ => Err(CliError::new(
                    "SW_USAGE",
                    "choose tailscale status or reauth",
                )),
            }
        }
        Some(("runtime", sub)) => match sub.subcommand() {
            Some(("prerequisites", _)) => emit_json_default(
                ctx,
                &json!({
                    "os": sw_client_cli_core::version::go_os(),
                    "script": "prerequisites-linux.sh",
                    "bytes": sw_client_cli_core::assets::HOST_PREREQUISITES_LINUX_SH.len()
                }),
            ),
            Some(("install", _)) => emit_json_default(
                ctx,
                &json!({
                    "os": sw_client_cli_core::version::go_os(),
                    "script": "install-runtime-linux.sh",
                    "bytes": sw_client_cli_core::assets::HOST_INSTALL_RUNTIME_LINUX_SH.len()
                }),
            ),
            Some(("status", _)) => {
                let doc = observe_view(ctx, "hosts", false, &[])?;
                emit_view(ctx, &doc, &[("HOST", "host"), ("STATE", "state")])
            }
            _ => Err(CliError::new(
                "SW_USAGE",
                "choose runtime prerequisites, install, or status",
            )),
        },
        Some(("diagnostics", _)) => {
            let (cur, src) = role::current_with_source();
            emit_json_default(
                ctx,
                &json!({
                    "role": cur.as_str(),
                    "role_source": src,
                    "os": sw_client_cli_core::version::go_os(),
                    "arch": sw_client_cli_core::version::go_arch(),
                    "socket": ctx.daemon.socket.display().to_string(),
                    "socket_exists": ctx.daemon.socket.exists(),
                    "store": ctx.daemon.store.display().to_string(),
                    "store_exists": ctx.daemon.store.exists(),
                }),
            )
        }
        Some(("resources", _)) => {
            let doc = observe_view(ctx, "hosts", false, &[])?;
            emit_view(ctx, &doc, &[("HOST", "host"), ("RESOURCES", "resources")])
        }
        Some(("setup", sub)) => {
            let cap = if flag_bool(sub, "apply") {
                sw_names::HOST_SETUP_APPLY_V1
            } else {
                sw_names::HOST_SETUP_CHECK_V1
            };
            submit_and_emit(ctx, cap, &json!({}), None, false)?;
            Ok(())
        }
        Some(("desktop", _)) => Err(CliError::new(
            "SW_HOST_UNSUPPORTED",
            "`sw host desktop` is not yet implemented in the Rust CLI",
        )),
        Some(("sync-agent-tools", sub)) => {
            let home = user_home()?;
            let profile = validate_mcp_profile(opt_str(sub, "mcp-profile").unwrap_or("coding"))?;
            let bin = std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "somewhere".to_owned());
            let report = run_agent_setup(
                &home,
                &bin,
                profile,
                None,
                true,
                true,
                flag_bool(sub, "dry-run"),
                false,
                None,
            )?;
            emit_json_default(ctx, &report)
        }
        Some(("mirror", sub)) => match sub.subcommand() {
            Some(("serve", s)) => {
                let mut payload = json!({ "remove": flag_bool(s, "remove") });
                if let Some(addr) = opt_str(s, "address") {
                    payload["address"] = json!(addr);
                }
                submit_and_emit(ctx, sw_names::MIRROR_SERVE_V1, &payload, None, false)?;
                Ok(())
            }
            Some(("status", s)) => {
                let doc = observe_view(ctx, "mirrors", flag_bool(s, "refresh"), &[])?;
                emit_view(ctx, &doc, &[("PATH", "path"), ("STATE", "state")])
            }
            _ => {
                let doc = observe_view(ctx, "mirrors", false, &[])?;
                emit_view(ctx, &doc, &[("PATH", "path"), ("STATE", "state")])
            }
        },
        Some(("artifacts", sub)) => match sub.subcommand() {
            Some(("fetch", s)) => {
                let parallel: u32 = opt_str(s, "parallel")
                    .unwrap_or("4")
                    .parse()
                    .map_err(|_| CliError::new("SW_INTENT_ARGUMENTS", "invalid --parallel"))?;
                submit_and_emit(
                    ctx,
                    sw_names::ARTIFACTS_FETCH_V1,
                    &json!({
                        "parallel": parallel,
                        "all_architectures": flag_bool(s, "all-architectures"),
                    }),
                    None,
                    false,
                )?;
                Ok(())
            }
            Some(("serve", s)) => {
                let mut payload = json!({ "remove": flag_bool(s, "remove") });
                if let Some(addr) = opt_str(s, "address") {
                    payload["address"] = json!(addr);
                }
                submit_and_emit(ctx, sw_names::ARTIFACTS_SERVE_V1, &payload, None, false)?;
                Ok(())
            }
            Some(("status", s)) => {
                submit_and_emit(
                    ctx,
                    sw_names::ARTIFACTS_STATUS_V1,
                    &json!({
                        "verify": flag_bool(s, "verify"),
                        "all_architectures": flag_bool(s, "all-architectures"),
                    }),
                    None,
                    false,
                )?;
                Ok(())
            }
            _ => {
                submit_and_emit(
                    ctx,
                    sw_names::ARTIFACTS_STATUS_V1,
                    &json!({ "verify": false, "all_architectures": false }),
                    None,
                    false,
                )?;
                Ok(())
            }
        },
        _ => Err(CliError::new("SW_USAGE", "choose a host subcommand")),
    }
}
