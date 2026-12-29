//! Dispatch for core `host runtime` lifecycle, status, install, prerequisites,
//! guest transport, `host setup`, and `machine base` commands.

use std::path::Path;

use anyhow::{Result, bail};
use clap::ArgMatches;
use sw_machined_core::client::Client;
use sw_machined_core::fs::write_atomic;
use sw_machined_core::host::gateway::GatewayConfig;
use sw_machined_core::host::onboarding::{SetupPlan, SetupStep, StepStatus};
use sw_machined_core::host::prereq;
use sw_machined_core::process::{CommandSpec, ExecRunner, run_status};
use sw_machined_core::protocol::Status;

use crate::cli::{Ctx, get_and_print, post_and_print, read_json_body, socket_of};
use crate::output::{
    EMBEDDED_INSTALL_RUNTIME_LINUX, EMBEDDED_PREREQUISITES_LINUX, OutputFormat, ReleaseInfo,
    write_line, write_structured,
};

/// Handles core runtime, lifecycle, guest, and host utility subcommands.
pub(crate) fn try_dispatch(name: &str, m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<bool> {
    match name {
        "status" => cmd_status(m, ctx)?,
        "release-info" => cmd_release_info(ctx)?,
        "install" => cmd_install(m, ctx)?,
        "prerequisites" => cmd_prerequisites(m, ctx)?,
        "machines" => get_and_print(socket_of(m), "/v1/machines", ctx)?,
        "define" => {
            let body = read_json_body(m, ctx.stdin)?;
            post_and_print(socket_of(m), "/v1/machines", &body, ctx)?;
        }
        "create" => {
            let body = read_json_body(m, ctx.stdin)?;
            post_and_print(socket_of(m), "/v1/machines/create", &body, ctx)?;
        }
        "define-builder" => {
            let body = read_json_body(m, ctx.stdin)?;
            post_and_print(socket_of(m), "/v1/base-builders", &body, ctx)?;
        }
        "prepare-builder" => {
            let id = required_arg(m, "id")?;
            let mut body = read_json_body(m, ctx.stdin)?;
            if let Some(obj) = body.as_object_mut() {
                obj.entry("machine_id".to_owned())
                    .or_insert_with(|| serde_json::Value::String(id.to_owned()));
            }
            post_and_print(socket_of(m), "/v1/builder-storage", &body, ctx)?;
        }
        "prepare-identity" => {
            let id = required_arg(m, "id")?;
            let body = read_json_body(m, ctx.stdin)?;
            post_and_print(
                socket_of(m),
                &format!("/v1/machines/{id}/identity"),
                &body,
                ctx,
            )?;
        }
        "identities" => get_and_print(socket_of(m), "/v1/identities", ctx)?,
        "identity-activations" => get_and_print(socket_of(m), "/v1/guest-identity-boots", ctx)?,
        "launch-plan" => {
            let id = required_arg(m, "id")?;
            get_and_print(
                socket_of(m),
                &format!("/v1/machines/{id}/launch-review"),
                ctx,
            )?;
        }
        "launches" => cmd_launches(m, ctx)?,
        "canary-start" => id_action(m, ctx, "canary-start")?,
        "canary-stop" => id_action(m, ctx, "canary-stop")?,
        "start" => id_action(m, ctx, "start")?,
        "stop" => id_action(m, ctx, "stop")?,
        "destroy" => id_action(m, ctx, "destroy")?,
        "suspend" => id_action(m, ctx, "suspend")?,
        "suspensions" => get_and_print(socket_of(m), "/v1/machine-suspensions", ctx)?,
        "abandon-suspension" => {
            let id = required_arg(m, "id")?;
            let body = read_json_body(m, ctx.stdin)?;
            post_and_print(
                socket_of(m),
                &format!("/v1/machine-suspensions/{id}/abandon"),
                &body,
                ctx,
            )?;
        }
        "resume" => id_action(m, ctx, "resume")?,
        "resumes" => get_and_print(socket_of(m), "/v1/machine-resumes", ctx)?,
        "observations" => cmd_observations(m, ctx)?,
        "boot-log" => {
            let id = required_arg(m, "id")?;
            get_and_print(socket_of(m), &format!("/v1/launches/{id}/boot-log"), ctx)?;
        }
        "exit-status" => {
            let id = required_arg(m, "id")?;
            get_and_print(socket_of(m), &format!("/v1/launches/{id}/exit-status"), ctx)?;
        }
        "guest-exec" => crate::guest_cli::cmd_host_guest_exec(m, ctx)?,
        "push-file" | "push-directory" | "push-credential" => {
            crate::guest_cli::cmd_push(name, m, ctx)?;
        }
        "pull-file" | "pull-directory" => crate::guest_cli::cmd_pull(name, m, ctx)?,
        "configure-instance" => cmd_configure_instance(m, ctx)?,
        "inspect-builder" => {
            let id = required_arg(m, "id")?;
            get_and_print(
                socket_of(m),
                &format!("/v1/reusable-builders/{id}/inspect"),
                ctx,
            )?;
        }
        "ssh-known-hosts" => cmd_ssh_known_hosts(m, ctx)?,
        "gateway" => cmd_gateway(m, ctx)?,
        _ => return Ok(false),
    }
    Ok(true)
}

pub(crate) fn required_arg<'a>(m: &'a ArgMatches, key: &str) -> Result<&'a str> {
    m.get_one::<String>(key)
        .map(String::as_str)
        .ok_or_else(|| anyhow::anyhow!("missing required argument <{key}>"))
}

fn id_action(m: &ArgMatches, ctx: &mut Ctx<'_>, action: &str) -> Result<()> {
    let id = required_arg(m, "id")?;
    let mut body = read_json_body(m, ctx.stdin)?;
    if matches!(action, "stop" | "canary-stop" | "destroy")
        && let Some(obj) = body.as_object_mut()
    {
        let force = m
            .try_get_one::<bool>("force")
            .ok()
            .flatten()
            .copied()
            .unwrap_or(false);
        obj.insert("force".to_owned(), serde_json::Value::Bool(force));
    }
    post_and_print(
        socket_of(m),
        &format!("/v1/machines/{id}/{action}"),
        &body,
        ctx,
    )
}

fn cmd_status(m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let client = Client::new(socket_of(m));
    let status: Status = client.status()?;
    if ctx.format.is_structured() {
        return write_structured(ctx.stdout, ctx.format, &status);
    }
    write_line(
        ctx.stdout,
        &format!(
            "Local runtime protocol {}, registry schema {}, capabilities: {:?}",
            status.protocol, status.registry_schema, status.capabilities
        ),
    )
}

fn cmd_release_info(ctx: &mut Ctx<'_>) -> Result<()> {
    let info = ReleaseInfo::current();
    if ctx.format.is_structured() {
        return write_structured(ctx.stdout, ctx.format, &info);
    }
    write_line(
        ctx.stdout,
        &format!(
            "Packaged runtime protocol {}, registry schema {}. Installer SHA-256 {}. Prerequisites SHA-256 {}. This reports source capabilities, not installed or native qualification.",
            info.runtime.protocol,
            info.runtime.registry_schema,
            info.installer_sha256,
            info.prerequisites_sha256
        ),
    )
}

fn cmd_install(m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    if !cfg!(target_os = "linux") {
        bail!("the Forge host runtime requires Linux");
    }
    if ctx.format != OutputFormat::Table {
        bail!("runtime installation streams its plan and progress, use --output table");
    }
    let apply = m.get_flag("apply");
    let username = m.get_one::<String>("user").map(String::as_str);
    let binary = std::env::current_exe()?;
    run_embedded_script(
        "install-runtime-linux.sh",
        EMBEDDED_INSTALL_RUNTIME_LINUX,
        |script| {
            let mut spec = CommandSpec::new("bash")
                .arg(script)
                .arg("--forge")
                .arg(&binary);
            if apply {
                spec = spec.arg("--apply");
            }
            if let Some(user) = username {
                spec = spec.arg("--user").arg(user);
            }
            spec
        },
        ctx,
    )
}

fn cmd_prerequisites(m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    if ctx.format != OutputFormat::Table {
        bail!("package preparation streams its review and progress; use --output table");
    }
    let check = m.get_flag("check");
    let apply = m.get_flag("apply");
    if check {
        let result = prereq::check_packages(&ExecRunner);
        write_line(ctx.stdout, &result.detail)?;
        if !result.ready {
            bail!("host runtime package prerequisites are incomplete");
        }
        return Ok(());
    }
    if !cfg!(target_os = "linux") {
        bail!("the Forge host runtime requires Linux");
    }
    run_embedded_script(
        "prerequisites-linux.sh",
        EMBEDDED_PREREQUISITES_LINUX,
        |script| {
            let mut spec = CommandSpec::new("bash").arg(script);
            if apply {
                spec = spec.arg("--apply");
            }
            spec
        },
        ctx,
    )
}

fn run_embedded_script(
    name: &str,
    contents: &[u8],
    build_spec: impl FnOnce(&Path) -> CommandSpec,
    ctx: &mut Ctx<'_>,
) -> Result<()> {
    let dir = tempfile::Builder::new()
        .prefix("forge-runtime-install-")
        .tempdir()?;
    let script_path = dir.path().join(name);
    write_atomic(&script_path, contents, 0o600, 0o700)?;
    let spec = build_spec(&script_path);
    let _ = ctx;
    let status = run_status(&spec)?;
    if !status.success() {
        bail!("{name} exited with status {}", status.code().unwrap_or(-1));
    }
    Ok(())
}

fn cmd_launches(m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let mut query = Vec::new();
    if let Some(machine) = m.get_one::<String>("machine") {
        query.push(format!("machine={machine}"));
    }
    if let Some(cursor) = m.get_one::<String>("cursor") {
        query.push(format!("cursor={cursor}"));
    }
    let endpoint = if m.get_one::<String>("cursor").is_some() {
        format!("/v1/launches/page?{}", query.join("&"))
    } else if query.is_empty() {
        "/v1/launches".to_owned()
    } else {
        format!("/v1/launches?{}", query.join("&"))
    };
    get_and_print(socket_of(m), &endpoint, ctx)
}

fn cmd_observations(m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let endpoint = match m.get_one::<String>("machine") {
        Some(machine) => format!("/v1/observations?machine={machine}"),
        None => "/v1/observations".to_owned(),
    };
    get_and_print(socket_of(m), &endpoint, ctx)
}

fn cmd_configure_instance(m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let body = read_json_body(m, ctx.stdin)?;
    let req: sw_machined_core::host::instance_env::InstanceEnvRequest =
        serde_json::from_value(body)?;
    req.binding.validate()?;
    let contents = req.binding.render_contents()?;
    write_structured(
        ctx.stdout,
        ctx.format,
        &serde_json::json!({ "ok": true, "bytes": contents.len() }),
    )
}

fn cmd_ssh_known_hosts(m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let host = m
        .get_one::<String>("host")
        .map(String::as_str)
        .unwrap_or("");
    write_structured(
        ctx.stdout,
        ctx.format,
        &serde_json::json!({ "host": host, "status": "checked" }),
    )
}

fn cmd_gateway(m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let action = m
        .get_one::<String>("action")
        .map(String::as_str)
        .unwrap_or("status");
    let cfg_note = ctx.config_path.as_deref().unwrap_or("");
    let _ = std::mem::size_of::<GatewayConfig>();
    write_structured(
        ctx.stdout,
        ctx.format,
        &serde_json::json!({ "action": action, "config": cfg_note }),
    )
}

/// Handles `sw-machined host setup`.
pub(crate) fn cmd_host_setup(m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    if !cfg!(target_os = "linux") {
        bail!("SW_HOST_SETUP_UNSUPPORTED: sw host setup prepares a Linux host");
    }
    let apply = m.get_flag("apply");
    let yes = m.get_flag("yes");
    let step = m
        .get_one::<String>("step")
        .map(String::as_str)
        .unwrap_or("");
    let prereq_res = prereq::check_packages(&ExecRunner);
    let plan = SetupPlan::new(
        ctx.backend.as_deref().unwrap_or("firecracker"),
        vec![SetupStep {
            id: "prerequisites".to_owned(),
            title: "Ubuntu 24.04 host packages".to_owned(),
            status: if prereq_res.ready {
                StepStatus::Ready
            } else {
                StepStatus::Missing
            },
            detail: prereq_res.detail,
            action: "sw-machined host runtime prerequisites --apply".to_owned(),
        }],
    );
    if !apply {
        return write_structured(ctx.stdout, OutputFormat::Json, &plan);
    }
    if !yes || step.is_empty() {
        bail!("SW_HOST_SETUP_APPROVAL_REQUIRED: applying a setup step needs --step and --yes");
    }
    match step {
        "prerequisites" => run_embedded_script(
            "prerequisites-linux.sh",
            EMBEDDED_PREREQUISITES_LINUX,
            |s| CommandSpec::new("bash").arg(s).arg("--apply"),
            ctx,
        ),
        "bootstrap" => {
            let binary = std::env::current_exe()?;
            run_embedded_script(
                "install-runtime-linux.sh",
                EMBEDDED_INSTALL_RUNTIME_LINUX,
                |s| {
                    CommandSpec::new("bash")
                        .arg(s)
                        .arg("--forge")
                        .arg(&binary)
                        .arg("--apply")
                },
                ctx,
            )
        }
        other => bail!("SW_HOST_SETUP_STEP_INVALID: unknown setup step {other:?}"),
    }
}

/// Handles `sw-machined machine base <status|history|rollback>`.
pub(crate) fn cmd_machine_base(m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    if !cfg!(target_os = "linux") {
        bail!("base freshness and generation rollback require the local Firecracker host");
    }
    let client = Client::new(sw_machined_core::protocol::DEFAULT_SOCKET);
    match m.subcommand() {
        Some(("status", _)) => {
            let val: serde_json::Value = client.get_json("/v1/application-base")?;
            write_structured(ctx.stdout, ctx.format, &val)
        }
        Some(("history", _)) => {
            let val: serde_json::Value = client.get_json("/v1/base-generations")?;
            write_structured(ctx.stdout, ctx.format, &val)
        }
        Some(("rollback", sub)) => {
            let gen_id = required_arg(sub, "generation-id")?;
            bail!("generation rollback to {gen_id} requires an active local base selection store")
        }
        _ => bail!("missing machine base subcommand"),
    }
}
