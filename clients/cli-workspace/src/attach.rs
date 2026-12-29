//! `sw attach` command: expose a local dev server port on `*.sw.localhost`.

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::is_valid_intent_key;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::helpers::{
    emit_structured_or, extract_op_result, open_daemon, opt_str, sanitize_machine_name,
    submit_and_follow_json, writeln_out,
};

/// Builds the `sw attach` clap command.
pub fn command() -> Command {
    Command::new("attach")
        .about("Expose a local dev server port on *.sw.localhost without taking over the process")
        .arg(
            Arg::new("port")
                .required(true)
                .help("Local loopback port (:port or port, 1024..=65535)"),
        )
        .arg(
            Arg::new("name")
                .long("name")
                .help("Target label (defaults to sanitized folder name)"),
        )
        .arg(Arg::new("service").long("service").default_value("web"))
        .arg(
            Arg::new("host-rewrite")
                .long("host-rewrite")
                .default_value("localhost"),
        )
        .arg(Arg::new("realm").long("realm"))
        .arg(
            Arg::new("no-enroll")
                .long("no-enroll")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("json").long("json").action(ArgAction::SetTrue))
        .arg(Arg::new("key").long("key"))
        .arg(
            Arg::new("no-wait")
                .long("no-wait")
                .action(ArgAction::SetTrue),
        )
}

/// Parses `:port` or `port` strictly within `1024..=65535`.
pub fn parse_attach_port(raw: &str) -> CliResult<u16> {
    let trimmed = raw.trim().trim_start_matches(':');
    let port = trimmed
        .parse::<u16>()
        .ok()
        .filter(|&p| p >= 1024)
        .ok_or_else(|| {
            CliError::new(
                "SW_INTENT_ARGUMENTS",
                format!("port {raw:?} must be an integer between 1024 and 65535"),
            )
        })?;
    Ok(port)
}

/// Derives `<key>-enroll` and `<key>-attach` Intent keys when a prefix is supplied.
pub fn derive_attach_keys(prefix: Option<&str>) -> CliResult<(Option<String>, Option<String>)> {
    let Some(raw) = prefix.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((None, None));
    };
    if !is_valid_intent_key(raw) {
        return Err(CliError::new(
            "SW_INTENT_KEY",
            "--key takes 1 to 128 letters, digits, dots, dashes and underscores, starting with a letter or digit",
        ));
    }
    let enroll = format!("{raw}-enroll");
    let attach = format!("{raw}-attach");
    if !is_valid_intent_key(&enroll) || !is_valid_intent_key(&attach) {
        return Err(CliError::new(
            "SW_INTENT_KEY",
            "--key prefix is too long (max 121 characters so -enroll and -attach suffixes fit)",
        ));
    }
    Ok((Some(enroll), Some(attach)))
}

/// Executes `sw attach`.
pub fn run(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let port_raw = matches
        .get_one::<String>("port")
        .map(String::as_str)
        .unwrap_or("");
    let port = parse_attach_port(port_raw)?;
    let service = opt_str(matches, "service").unwrap_or("web");
    let rewrite = opt_str(matches, "host-rewrite")
        .unwrap_or("localhost")
        .to_ascii_lowercase();
    if rewrite != "localhost" && rewrite != "preserve" {
        return Err(CliError::new(
            "SW_INTENT_ARGUMENTS",
            format!("invalid --host-rewrite {rewrite:?}: must be \"localhost\" or \"preserve\""),
        ));
    }
    let realm = opt_str(matches, "realm");
    let no_enroll = matches.get_flag("no-enroll");
    let no_wait = matches.get_flag("no-wait");
    let (enroll_key, attach_key) = derive_attach_keys(opt_str(matches, "key"))?;

    let cwd = std::env::current_dir().map_err(|e| {
        CliError::new(
            "SW_MACHINE_PATH_INVALID",
            format!("cannot determine cwd: {e}"),
        )
    })?;
    let target_name = opt_str(matches, "name")
        .map(str::to_owned)
        .unwrap_or_else(|| {
            let base = cwd.file_name().and_then(|s| s.to_str()).unwrap_or("app");
            sanitize_machine_name(base)
        });

    if matches.get_flag("json") {
        ctx.opts.format = sw_client_cli_core::output::Format::Json;
    }

    let client = open_daemon(ctx)?;
    let mut enrolled = false;
    if !no_enroll {
        let mut enroll_args = json!({
            "path": cwd.display().to_string(),
            "name": target_name,
        });
        if let Some(r) = realm {
            enroll_args["realm"] = json!(r);
        }
        let _ = submit_and_follow_json(
            ctx,
            &client,
            sw_names::MACHINE_ENROLL_V1,
            &enroll_args,
            enroll_key.as_deref(),
            false,
        )?;
        enrolled = true;
    }

    let mut attach_args = json!({
        "machine": target_name,
        "service": service,
        "port": port,
        "host_rewrite": rewrite,
    });
    if let Some(r) = realm {
        attach_args["realm"] = json!(r);
    }
    let (op, _) = submit_and_follow_json(
        ctx,
        &client,
        sw_names::INGRESS_ATTACH_V1,
        &attach_args,
        attach_key.as_deref(),
        no_wait,
    )?;
    let res = extract_op_result(&op);
    let url = res
        .get("local_url")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| format!("http://{service}--{target_name}.sw.localhost"));
    let payload = json!({
        "enrolled": enrolled,
        "machine": target_name,
        "service": service,
        "port": port,
        "local_url": url,
        "operation": op.id,
    });
    emit_structured_or(ctx, &payload, |ctx| {
        if enrolled {
            writeln_out(ctx, &format!("Enrolled {target_name} at {}", cwd.display()))?;
        }
        writeln_out(ctx, &format!("{url} -> 127.0.0.1:{port}"))
    })
}
