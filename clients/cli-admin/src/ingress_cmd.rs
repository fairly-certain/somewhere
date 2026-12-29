//! `sw ingress` (`status`, `list`, `listeners`, `share`, `revoke`, `shares`, `bind`, `unbind`,
//! `bindings`, `grant`, `grant-revoke`, `grants`, `persona`, `persona-clear`, `personas`,
//! `pin`, `unpin`). Mirrors `clients/cli/pkg/cli/ingress_*.go`.

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::json;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::helpers::{
    emit_view, flag_bool, key_arg, many_str, no_wait_arg, observe_view, opt_str, refresh_arg,
    submit_and_emit,
};

const DEFAULT_SHARE_PROVIDER: &str = "tailscale-serve";
const DEFAULT_SHARE_SCOPE: &str = "tailnet";
use crate::ingress_validate::{
    build_share_payload, non_empty, normalize_grant_methods, normalize_grant_paths,
    parse_optional_port, parse_ttl_bounds, split_csv_values, validate_share_scope,
};

/// Builds the `ingress` command tree.
pub(crate) fn command() -> Command {
    Command::new("ingress")
        .about("Manage ingress routes, pins, listeners, shares, bindings, grants, and personas")
        .subcommand(Command::new("status"))
        .subcommand(Command::new("list").alias("ls"))
        .subcommand(Command::new("listeners").arg(refresh_arg()))
        .subcommand(
            Command::new("share")
                .about("Expose a running machine's service over a time-bounded HTTPS share")
                .arg(Arg::new("machine").required(true))
                .arg(Arg::new("service"))
                .arg(Arg::new("port").long("port"))
                .arg(Arg::new("ttl").long("ttl").default_value("1h"))
                .arg(
                    Arg::new("provider")
                        .long("provider")
                        .default_value(DEFAULT_SHARE_PROVIDER),
                )
                .arg(
                    Arg::new("scope")
                        .long("scope")
                        .default_value(DEFAULT_SHARE_SCOPE),
                )
                .arg(
                    Arg::new("allow-dev-paths")
                        .long("allow-dev-paths")
                        .action(ArgAction::SetTrue),
                )
                .arg(Arg::new("fork").long("fork").action(ArgAction::SetTrue))
                .arg(Arg::new("fork-name").long("fork-name"))
                .arg(Arg::new("instance").long("instance"))
                .arg(
                    Arg::new("revoke-access")
                        .long("revoke-access")
                        .action(ArgAction::Append),
                )
                .arg(
                    Arg::new("keep-checkpoint")
                        .long("keep-checkpoint")
                        .action(ArgAction::SetTrue),
                )
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
        .subcommand(
            Command::new("revoke")
                .about("Revoke an active ingress share immediately")
                .arg(Arg::new("share-id").required(true))
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
        .subcommand(Command::new("shares").alias("ls-shares").arg(refresh_arg()))
        .subcommand(
            Command::new("bind")
                .about("Create or update a local ingress binding targeting a machine service")
                .arg(Arg::new("machine").required(true))
                .arg(Arg::new("service").required(true))
                .arg(Arg::new("consumer").long("consumer"))
                .arg(Arg::new("consumer-generation").long("consumer-generation"))
                .arg(Arg::new("mode").long("mode").default_value("pin"))
                .arg(Arg::new("port").long("port"))
                .arg(Arg::new("listen-port").long("listen-port"))
                .arg(Arg::new("ttl").long("ttl"))
                .arg(Arg::new("tap").long("tap").action(ArgAction::SetTrue))
                .arg(Arg::new("fixture-ref").long("fixture-ref"))
                .arg(Arg::new("wiretap-session").long("wiretap-session"))
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
        .subcommand(
            Command::new("unbind")
                .about("Remove a local ingress binding")
                .arg(Arg::new("binding-id").required(true))
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
        .subcommand(
            Command::new("bindings")
                .alias("ls-bindings")
                .arg(refresh_arg()),
        )
        .subcommand(
            Command::new("grant")
                .about("Issue a short-lived, scoped local browser grant for an agent run")
                .arg(Arg::new("machine").required(true))
                .arg(Arg::new("service"))
                .arg(Arg::new("agent").long("agent").required(true))
                .arg(Arg::new("port").long("port"))
                .arg(
                    Arg::new("methods")
                        .long("methods")
                        .action(ArgAction::Append),
                )
                .arg(Arg::new("paths").long("paths").action(ArgAction::Append))
                .arg(Arg::new("ttl").long("ttl").default_value("15m"))
                .arg(Arg::new("persona").long("persona"))
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
        .subcommand(
            Command::new("grant-revoke")
                .about("Revoke an active scoped agent browser grant immediately")
                .arg(Arg::new("grant-id").required(true))
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
        .subcommand(Command::new("grants").alias("ls-grants").arg(refresh_arg()))
        .subcommand(
            Command::new("persona")
                .about("Bind a configured dev SSO persona to a local machine's current Generation")
                .arg(Arg::new("machine").required(true))
                .arg(Arg::new("persona").required(true))
                .arg(Arg::new("ttl").long("ttl").default_value("4h"))
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
        .subcommand(
            Command::new("persona-clear")
                .about("Clear the active dev SSO persona binding on a local machine")
                .arg(Arg::new("machine").required(true))
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
        .subcommand(
            Command::new("personas")
                .alias("ls-personas")
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
        .subcommand(
            Command::new("pin")
                .arg(Arg::new("machine").required(true))
                .arg(Arg::new("port").long("port"))
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
        .subcommand(
            Command::new("unpin")
                .arg(Arg::new("port"))
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
}

/// Dispatches `ingress`.
pub(crate) fn dispatch(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("listeners", sub)) => {
            let doc = observe_view(ctx, "ingress-listeners", flag_bool(sub, "refresh"), &[])?;
            emit_view(ctx, &doc, &[])
        }
        Some(("share", sub)) => cmd_share(ctx, sub),
        Some(("revoke", sub)) => {
            let share_id = non_empty(opt_str(sub, "share-id"), "share_id")?;
            submit_and_emit(
                ctx,
                sw_names::INGRESS_REVOKE_V1,
                &json!({ "share_id": share_id }),
                opt_str(sub, "key"),
                flag_bool(sub, "no-wait"),
            )?;
            Ok(())
        }
        Some(("shares", sub)) => {
            let doc = observe_view(ctx, "shares", flag_bool(sub, "refresh"), &[])?;
            emit_view(
                ctx,
                &doc,
                &[
                    ("SHARE", "share_id"),
                    ("MACHINE", "machine"),
                    ("SERVICE", "service"),
                    ("URL", "url"),
                    ("EXPIRES", "expires_at"),
                ],
            )
        }
        Some(("bind", sub)) => cmd_bind(ctx, sub),
        Some(("unbind", sub)) => {
            let binding_id = non_empty(opt_str(sub, "binding-id"), "binding_id")?;
            submit_and_emit(
                ctx,
                sw_names::INGRESS_UNBIND_V1,
                &json!({ "binding_id": binding_id }),
                opt_str(sub, "key"),
                flag_bool(sub, "no-wait"),
            )?;
            Ok(())
        }
        Some(("bindings", sub)) => {
            let doc = observe_view(ctx, "bindings", flag_bool(sub, "refresh"), &[])?;
            emit_view(
                ctx,
                &doc,
                &[
                    ("BINDING", "binding_id"),
                    ("MACHINE", "machine"),
                    ("SERVICE", "service"),
                    ("LISTEN", "listen_url"),
                    ("MODE", "mode"),
                ],
            )
        }
        Some(("grant", sub)) => cmd_grant(ctx, sub),
        Some(("grant-revoke", sub)) => {
            let grant_id = non_empty(opt_str(sub, "grant-id"), "grant_id")?;
            submit_and_emit(
                ctx,
                sw_names::INGRESS_GRANT_REVOKE_V1,
                &json!({ "grant_id": grant_id }),
                opt_str(sub, "key"),
                flag_bool(sub, "no-wait"),
            )?;
            Ok(())
        }
        Some(("grants", sub)) => {
            let doc = observe_view(ctx, "grants", flag_bool(sub, "refresh"), &[])?;
            emit_view(
                ctx,
                &doc,
                &[
                    ("GRANT", "grant_id"),
                    ("MACHINE", "machine"),
                    ("AGENT", "agent_principal"),
                    ("EXPIRES", "expires_at"),
                ],
            )
        }
        Some(("persona", sub)) => {
            let machine = non_empty(opt_str(sub, "machine"), "machine")?;
            let persona = non_empty(opt_str(sub, "persona"), "persona")?;
            let ttl_seconds = parse_ttl_bounds(opt_str(sub, "ttl").unwrap_or("4h"), 60, 86_400)?;
            submit_and_emit(
                ctx,
                sw_names::INGRESS_PERSONA_SET_V1,
                &json!({
                    "machine": machine,
                    "persona": persona,
                    "ttl_seconds": ttl_seconds,
                }),
                opt_str(sub, "key"),
                flag_bool(sub, "no-wait"),
            )?;
            Ok(())
        }
        Some(("persona-clear", sub)) => {
            let machine = non_empty(opt_str(sub, "machine"), "machine")?;
            submit_and_emit(
                ctx,
                sw_names::INGRESS_PERSONA_CLEAR_V1,
                &json!({ "machine": machine }),
                opt_str(sub, "key"),
                flag_bool(sub, "no-wait"),
            )?;
            Ok(())
        }
        Some(("personas", sub)) => {
            submit_and_emit(
                ctx,
                sw_names::INGRESS_PERSONAS_OBSERVE_V1,
                &json!({}),
                opt_str(sub, "key"),
                flag_bool(sub, "no-wait"),
            )?;
            Ok(())
        }
        Some(("pin", sub)) => {
            let machine = non_empty(opt_str(sub, "machine"), "machine")?;
            let mut payload = json!({ "machine": machine });
            if let Some(port) = parse_optional_port(opt_str(sub, "port"), "port", false)? {
                payload["port"] = json!(port);
            }
            submit_and_emit(
                ctx,
                sw_names::INGRESS_PIN_V1,
                &payload,
                opt_str(sub, "key"),
                flag_bool(sub, "no-wait"),
            )?;
            Ok(())
        }
        Some(("unpin", sub)) => {
            let mut payload = json!({});
            if let Some(port) = parse_optional_port(opt_str(sub, "port"), "port", false)? {
                payload["port"] = json!(port);
            }
            submit_and_emit(
                ctx,
                sw_names::INGRESS_UNPIN_V1,
                &payload,
                opt_str(sub, "key"),
                flag_bool(sub, "no-wait"),
            )?;
            Ok(())
        }
        _ => {
            let doc = observe_view(ctx, "ingress", false, &[])?;
            emit_view(ctx, &doc, &[])
        }
    }
}

fn cmd_share(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let machine = non_empty(opt_str(sub, "machine"), "machine")?;
    let service = opt_str(sub, "service")
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let port = parse_optional_port(opt_str(sub, "port"), "port", false)?;
    let ttl_seconds = parse_ttl_bounds(opt_str(sub, "ttl").unwrap_or("1h"), 60, 86_400)?;
    let scope = validate_share_scope(opt_str(sub, "scope").unwrap_or(DEFAULT_SHARE_SCOPE))?;
    let provider = opt_str(sub, "provider")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_SHARE_PROVIDER);
    let allow_dev_paths = flag_bool(sub, "allow-dev-paths");
    let revoke_access = split_csv_values(&many_str(sub, "revoke-access"));
    let fork_name = opt_str(sub, "fork-name")
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let keep_checkpoint = flag_bool(sub, "keep-checkpoint");
    let use_fork = flag_bool(sub, "fork")
        || fork_name.is_some()
        || !revoke_access.is_empty()
        || keep_checkpoint;

    let mut payload = build_share_payload(
        machine,
        service,
        port,
        ttl_seconds,
        provider,
        scope,
        !allow_dev_paths,
    );
    let cap = if use_fork {
        let copy = fork_name
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{machine}-share"));
        if copy.eq_ignore_ascii_case(machine) {
            return Err(CliError::new(
                "SW_INTENT_ARGUMENTS",
                format!("--fork-name {copy:?} must differ from source machine {machine:?}"),
            ));
        }
        payload["copy"] = json!(copy);
        payload["keep_checkpoint"] = json!(keep_checkpoint);
        if let Some(inst) = opt_str(sub, "instance")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            payload["instance"] = json!(inst);
        }
        if !revoke_access.is_empty() {
            payload["revoke_destinations"] = json!(revoke_access);
        }
        sw_names::INGRESS_FORK_SHARE_V1
    } else {
        sw_names::INGRESS_SHARE_V1
    };

    submit_and_emit(
        ctx,
        cap,
        &payload,
        opt_str(sub, "key"),
        flag_bool(sub, "no-wait"),
    )?;
    Ok(())
}

fn cmd_bind(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let machine = non_empty(opt_str(sub, "machine"), "machine")?;
    let service = non_empty(opt_str(sub, "service"), "service")?;
    let mode = opt_str(sub, "mode")
        .unwrap_or("pin")
        .trim()
        .to_ascii_lowercase();
    if mode != "pin" && mode != "follow" {
        return Err(CliError::new(
            "SW_INTENT_ARGUMENTS",
            format!("invalid --mode {mode:?}: must be \"pin\" or \"follow\""),
        ));
    }
    let port = parse_optional_port(opt_str(sub, "port"), "port", false)?;
    let listen_port = parse_optional_port(opt_str(sub, "listen-port"), "listen-port", true)?;
    let mut payload = json!({
        "machine": machine,
        "service": service,
        "mode": mode,
        "tap": flag_bool(sub, "tap"),
    });
    if let Some(c) = opt_str(sub, "consumer")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        payload["consumer_scope"] = json!(c);
    }
    if let Some(cg) = opt_str(sub, "consumer-generation")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        payload["consumer_generation"] = json!(cg);
    }
    if let Some(p) = port {
        payload["port"] = json!(p);
    }
    if let Some(lp) = listen_port {
        payload["listen_port"] = json!(lp);
    }
    if let Some(ttl_raw) = opt_str(sub, "ttl").map(str::trim).filter(|s| !s.is_empty()) {
        payload["ttl_seconds"] = json!(parse_ttl_bounds(ttl_raw, 60, 86_400)?);
    }
    if let Some(fr) = opt_str(sub, "fixture-ref")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        payload["fixture_ref"] = json!(fr);
    }
    if let Some(ws) = opt_str(sub, "wiretap-session")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        payload["wiretap_session_id"] = json!(ws);
    }
    submit_and_emit(
        ctx,
        sw_names::INGRESS_BIND_V1,
        &payload,
        opt_str(sub, "key"),
        flag_bool(sub, "no-wait"),
    )?;
    Ok(())
}

fn cmd_grant(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let machine = non_empty(opt_str(sub, "machine"), "machine")?;
    let service = opt_str(sub, "service")
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let agent = non_empty(opt_str(sub, "agent"), "--agent")?;
    let port = parse_optional_port(opt_str(sub, "port"), "port", false)?;
    let ttl_seconds = parse_ttl_bounds(opt_str(sub, "ttl").unwrap_or("15m"), 60, 3_600)?;
    let methods = normalize_grant_methods(&split_csv_values(&many_str(sub, "methods")))?;
    let paths = normalize_grant_paths(&split_csv_values(&many_str(sub, "paths")))?;
    let mut payload = json!({
        "machine": machine,
        "agent_principal": agent,
        "methods": methods,
        "path_prefixes": paths,
        "ttl_seconds": ttl_seconds,
    });
    if let Some(s) = service {
        payload["service"] = json!(s);
    }
    if let Some(p) = port {
        payload["port"] = json!(p);
    }
    if let Some(persona) = opt_str(sub, "persona")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        payload["persona"] = json!(persona);
    }
    submit_and_emit(
        ctx,
        sw_names::INGRESS_GRANT_V1,
        &payload,
        opt_str(sub, "key"),
        flag_bool(sub, "no-wait"),
    )?;
    Ok(())
}
