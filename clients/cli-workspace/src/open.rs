//! `sw open` command (alias `url`): resolve preview URL or bind a loopback port forward.

use std::collections::HashMap;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde::Serialize;
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::process::CommandSpec;

use crate::helpers::{
    emit_structured_or, extract_op_result, open_daemon, opt_str, read_view_unwrapped,
    resolve_workspace_machine, submit_and_follow_json, writeln_err, writeln_out,
};

/// Result emitted by `sw open`.
#[derive(Debug, Clone, Serialize)]
pub struct OpenResult {
    pub machine: String,
    pub port: u16,
    pub url: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub opened: bool,
}

/// Builds the `sw open` clap command.
pub fn command() -> Command {
    Command::new("open")
        .alias("url")
        .about("Print or open a workspace preview URL or bind a loopback port forward")
        .arg(Arg::new("target").help("Optional service name, port number, or machine name"))
        .arg(
            Arg::new("port")
                .long("port")
                .value_parser(clap::value_parser!(u16))
                .default_value("0")
                .help("Guest TCP port to open or forward"),
        )
        .arg(
            Arg::new("machine")
                .long("machine")
                .help("Target workspace/machine name"),
        )
        .arg(
            Arg::new("open")
                .long("open")
                .action(ArgAction::SetTrue)
                .help("Open the resolved URL in the default browser"),
        )
        .arg(
            Arg::new("forward")
                .long("forward")
                .action(ArgAction::SetTrue)
                .help("Bind a loopback port forward via machine.forward.v1"),
        )
        .arg(
            Arg::new("token")
                .long("token")
                .action(ArgAction::SetTrue)
                .help("Include short-lived preview token in stdout"),
        )
        .arg(
            Arg::new("listen-host")
                .long("listen-host")
                .default_value("127.0.0.1")
                .help("Loopback host for --forward"),
        )
        .arg(
            Arg::new("listen-port")
                .long("listen-port")
                .value_parser(clap::value_parser!(u16))
                .help("Local loopback port for --forward"),
        )
        .arg(
            Arg::new("host")
                .long("host")
                .help("Host owning the workspace when ambiguous"),
        )
        .arg(
            Arg::new("key")
                .long("key")
                .help("Explicit Intent key for --forward"),
        )
        .arg(
            Arg::new("no-wait")
                .long("no-wait")
                .action(ArgAction::SetTrue)
                .help("Return immediately once --forward is accepted"),
        )
}

/// Executes `sw open`.
pub fn run(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let mut target_machine = opt_str(matches, "machine").map(str::to_owned);
    let mut port = matches.get_one::<u16>("port").copied().unwrap_or(0);
    let mut named_service: Option<String> = None;

    if let Some(arg) = opt_str(matches, "target") {
        if let Ok(n) = arg.parse::<u16>()
            && n >= 1
        {
            port = n;
        } else if target_machine.is_some() {
            named_service = Some(arg.to_owned());
        } else {
            target_machine = Some(arg.to_owned());
        }
    }

    let open_browser = matches.get_flag("open");
    let forward = matches.get_flag("forward");
    let include_token = matches.get_flag("token");
    let listen_host = opt_str(matches, "listen-host").unwrap_or("127.0.0.1");
    let listen_port = matches.get_one::<u16>("listen-port").copied();
    let key = opt_str(matches, "key");
    let no_wait = matches.get_flag("no-wait");

    let client = open_daemon(ctx)?;
    if port == 0
        && let Some(svc) = named_service.as_deref()
        && let Some(ep_port) = lookup_endpoint_port(&client, target_machine.as_deref(), svc)
    {
        port = ep_port;
    }
    if port == 0 {
        if let Some(svc) = named_service {
            return Err(CliError::new(
                "SW_OPEN_SERVICE_UNKNOWN",
                format!(
                    "no service named {svc:?} is declared for {}",
                    target_machine.as_deref().unwrap_or("workspace")
                ),
            )
            .with_hint("Pass a TCP port number (e.g. `sw open 30000 --machine ...`)."));
        }
        port = 30000;
    }

    let m = resolve_workspace_machine(&client, target_machine.as_deref(), None)?;
    let m_id = &m.machine;

    if forward {
        let mut args = Value::Object(m.intent_args());
        args["guest_port"] = port.into();
        args["listen_host"] = listen_host.into();
        if let Some(lp) = listen_port {
            args["listen_port"] = lp.into();
        }
        if !no_wait && ctx.opts.format == sw_client_cli_core::output::Format::Table {
            let bind_port = listen_port.unwrap_or(port);
            writeln_err(
                ctx,
                &format!(
                    "Forwarding {listen_host}:{bind_port} -> {m_id}:{port}; press Ctrl-C to stop"
                ),
            )?;
        }
        let (op, _) = submit_and_follow_json(
            ctx,
            &client,
            sw_names::MACHINE_FORWARD_V1,
            &args,
            key,
            no_wait,
        )?;
        let res = json!({
            "machine": m_id,
            "guest_port": port,
            "listen_host": listen_host,
            "listen_port": listen_port.unwrap_or(port),
            "operation": op.id,
            "state": op.state,
        });
        return emit_structured_or(ctx, &res, |ctx| {
            writeln_out(ctx, &format!("Forward {} ({})", op.id, op.state))
        });
    }

    let mut url_args = Value::Object(m.intent_args());
    url_args["port"] = port.into();
    if include_token {
        url_args["token"] = true.into();
    }
    let url = match submit_and_follow_json(
        ctx,
        &client,
        sw_names::MACHINE_URL_V1,
        &url_args,
        key,
        false,
    ) {
        Ok((op, _)) => {
            let result = extract_op_result(&op);
            result
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned()
        }
        Err(_) => format!("http://localhost:{port}"),
    };
    let final_url = if url.is_empty() {
        format!("http://localhost:{port}")
    } else {
        url
    };

    let mut opened = false;
    if open_browser {
        launch_browser(ctx, &final_url)?;
        opened = true;
    }

    let out = OpenResult {
        machine: m.machine,
        port,
        url: final_url,
        opened,
    };
    emit_structured_or(ctx, &out, |ctx| writeln_out(ctx, &out.url))
}

fn lookup_endpoint_port(
    client: &sw_client_cli_core::daemon::DaemonClient,
    machine: Option<&str>,
    service: &str,
) -> Option<u16> {
    let rows = read_view_unwrapped(client, "endpoints", &HashMap::new()).ok()?;
    for row in rows {
        if row.get("service").and_then(Value::as_str) != Some(service) {
            continue;
        }
        if let Some(m) = machine
            && row.get("machine").and_then(Value::as_str) != Some(m)
        {
            continue;
        }
        if let Some(p) = row
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
            && p >= 1
        {
            return Some(p);
        }
    }
    None
}

/// Returns the platform browser opener executable name (`open` on macOS, `xdg-open` on Linux).
pub fn browser_opener_program() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "open"
    }
    #[cfg(target_os = "linux")]
    {
        "xdg-open"
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        "xdg-open"
    }
}

fn launch_browser(ctx: &CliCtx<'_>, url: &str) -> CliResult<()> {
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(CliError::new(
            "SW_OPEN_BROWSER_FAILED",
            format!("refusing to open non-http(s) URL {url:?}"),
        ));
    }
    let spec = CommandSpec::new(browser_opener_program()).arg(url);
    let out = ctx.runner.run(&spec)?;
    if !out.success {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(CliError::new(
            "SW_OPEN_BROWSER_FAILED",
            format!("cannot open URL in browser: {}", stderr.trim()),
        ));
    }
    Ok(())
}
