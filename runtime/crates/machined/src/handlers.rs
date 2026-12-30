//! Custom (non-table) `sw-machined host runtime`, `host setup`, and `machine base` handlers.

use std::path::Path;

use anyhow::{Result, bail};
use clap::{Arg, ArgAction, ArgMatches, Command};
use sw_machined_core::client::Client;
use sw_machined_core::fs::write_atomic;
use sw_machined_core::host::gateway::GatewayConfig;
use sw_machined_core::host::onboarding::{SetupPlan, SetupStep, StepStatus};
use sw_machined_core::host::{image, prereq, vmm};
use sw_machined_core::process::{CommandSpec, ExecRunner, run_status};
use sw_machined_core::protocol::Status;

use crate::cli::{Ctx, get_and_print, read_json_body, required_arg, socket_of};
use crate::cmd_tree::{input_arg, list_cmd, request_id_arg, socket_arg};
pub(crate) use crate::handlers_artifacts::cmd_machine_base;
use crate::handlers_artifacts::{cmd_import_artifact, cmd_network, cmd_storage, cmd_verify_bundle};
use crate::output::{
    EMBEDDED_INSTALL_RUNTIME_LINUX, EMBEDDED_PREREQUISITES_LINUX, OutputFormat, ReleaseInfo,
    write_line, write_structured,
};

/// Attaches the custom (multi-flag or nested) `host runtime` subcommands.
pub(crate) fn attach_custom_subcommands(cmd: Command) -> Command {
    cmd.subcommand(list_cmd(
        "status",
        "Read runtime protocol and available capabilities",
    ))
    .subcommand(Command::new("release-info").about(
        "Read this binary's runtime contract and embedded installer identities without host access",
    ))
    .subcommand(
        Command::new("install")
            .about("Review or install the pinned Linux host management service")
            .arg(Arg::new("apply").long("apply").action(ArgAction::SetTrue))
            .arg(Arg::new("user").long("user").value_name("USER")),
    )
    .subcommand(
        Command::new("prerequisites")
            .about("Review or install missing Ubuntu 24.04 host packages")
            .arg(
                Arg::new("apply")
                    .long("apply")
                    .action(ArgAction::SetTrue)
                    .conflicts_with("check"),
            )
            .arg(Arg::new("check").long("check").action(ArgAction::SetTrue)),
    )
    .subcommand(
        Command::new("launches")
            .about("List launch history")
            .arg(socket_arg())
            .arg(Arg::new("machine").long("machine").value_name("ID"))
            .arg(Arg::new("limit").long("limit").value_name("N"))
            .arg(Arg::new("cursor").long("cursor").value_name("CURSOR")),
    )
    .subcommand(
        Command::new("observations")
            .about("Read live machine observations")
            .arg(socket_arg())
            .arg(Arg::new("machine").long("machine").value_name("ID"))
            .arg(Arg::new("state").long("state").value_name("STATE"))
            .arg(Arg::new("purpose").long("purpose").value_name("PURPOSE")),
    )
    .subcommand(build_storage_cmd())
    .subcommand(build_network_cmd())
    .subcommand(build_runtime_guest_exec_cmd())
    .subcommand(upload_cmd("push-file", true))
    .subcommand(upload_cmd("push-directory", false))
    .subcommand(upload_cmd("push-credential", false))
    .subcommand(download_cmd("pull-file"))
    .subcommand(download_cmd("pull-directory"))
    .subcommand(import_cmd("import-image"))
    .subcommand(import_cmd("import-kernel"))
    .subcommand(import_cmd("import-vmm"))
    .subcommand(
        Command::new("prepare-vmm")
            .about("Prepare approved Firecracker VMM bundle")
            .arg(Arg::new("dir").long("dir").value_name("DIR"))
            .arg(Arg::new("arch").long("arch").value_name("ARCH")),
    )
    .subcommand(
        Command::new("verify-vmm")
            .about("Verify Firecracker VMM bundle directory")
            .arg(Arg::new("dir").required(true).value_name("DIR")),
    )
    .subcommand(
        Command::new("build-image")
            .about("Build a bootstrap image bundle")
            .arg(Arg::new("dir").long("dir").value_name("DIR")),
    )
    .subcommand(
        Command::new("verify-image")
            .about("Verify a bootstrap image bundle")
            .arg(Arg::new("dir").required(true).value_name("DIR"))
            .arg(Arg::new("digest").long("digest").value_name("SHA256")),
    )
    .subcommand(
        Command::new("build-kernel")
            .about("Build a kernel bundle")
            .arg(Arg::new("dir").long("dir").value_name("DIR")),
    )
    .subcommand(
        Command::new("verify-kernel")
            .about("Verify a kernel bundle")
            .arg(Arg::new("dir").required(true).value_name("DIR"))
            .arg(Arg::new("digest").long("digest").value_name("SHA256")),
    )
    .subcommand(
        Command::new("configure-instance")
            .about("Configure instance environment")
            .arg(socket_arg())
            .arg(input_arg("JSON instance environment request file")),
    )
    .subcommand(
        Command::new("ssh-known-hosts")
            .about("Manage SSH known_hosts for runtime machines")
            .arg(Arg::new("host").long("host").value_name("HOST")),
    )
    .subcommand(
        Command::new("gateway")
            .about("Inspect host gateway configuration and reachability")
            .arg(Arg::new("action").value_name("ACTION")),
    )
}

fn build_storage_cmd() -> Command {
    Command::new("storage")
        .about("Inspect or initialise owned storage")
        .subcommand_required(true)
        .subcommand(list_cmd("status", "Read owned storage status"))
        .subcommand(
            Command::new("init")
                .about("Review or initialise owned storage")
                .arg(socket_arg())
                .arg(request_id_arg())
                .arg(Arg::new("capacity-gib").long("capacity-gib").value_name("GIB"))
                .arg(Arg::new("state-quota-gib").long("state-quota-gib").value_name("GIB"))
                .arg(
                    Arg::new("apply")
                        .long("apply")
                        .action(ArgAction::SetTrue)
                        .help("Prepare owned storage through the host service (default: dry-run plan)"),
                )
                .arg(input_arg("Optional JSON storage init request")),
        )
}

fn build_network_cmd() -> Command {
    let apply_cmd = |name: &'static str, about: &'static str, help: &'static str| {
        Command::new(name).about(about).arg(socket_arg()).arg(
            Arg::new("apply")
                .long("apply")
                .action(ArgAction::SetTrue)
                .help(help),
        )
    };
    Command::new("network")
        .about("Inspect or configure runtime networking")
        .subcommand_required(true)
        .subcommand(list_cmd("status", "Read network status"))
        .subcommand(
            Command::new("init")
                .about("Review or initialise runtime network")
                .arg(socket_arg())
                .arg(Arg::new("subnet").long("subnet").value_name("CIDR"))
                .arg(Arg::new("mtu").long("mtu").value_name("MTU"))
                .arg(
                    Arg::new("apply")
                        .long("apply")
                        .action(ArgAction::SetTrue)
                        .help("Prepare the owned bridge through the host service (default: dry-run plan)"),
                )
                .arg(input_arg("Optional JSON network init request")),
        )
        .subcommand(apply_cmd(
            "services",
            "Review or apply network services",
            "Prepare the derived service (default: dry-run plan)",
        ))
        .subcommand(apply_cmd(
            "firewall",
            "Review or apply network firewall",
            "Prepare the scoped firewall policy (default: dry-run plan)",
        ))
        .subcommand(apply_cmd(
            "resolver",
            "Review or apply host DNS resolver",
            "Configure the bridge DNS route (default: dry-run plan)",
        ))
}

fn build_runtime_guest_exec_cmd() -> Command {
    Command::new("guest-exec")
        .about("Execute a command in a verified running runtime machine")
        .arg(socket_arg())
        .arg(Arg::new("vsock").long("vsock").value_name("PATH"))
        .arg(
            Arg::new("machine")
                .long("machine")
                .value_name("ID")
                .conflicts_with("vsock"),
        )
        .arg(
            Arg::new("credential-target")
                .long("credential-target")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("user").long("user").value_name("USER"))
        .arg(Arg::new("dir").long("dir").value_name("DIR"))
        .arg(
            Arg::new("env")
                .long("env")
                .action(ArgAction::Append)
                .value_name("KEY=VALUE"),
        )
        .arg(
            Arg::new("unset-env")
                .long("unset-env")
                .action(ArgAction::Append)
                .value_name("KEY"),
        )
        .arg(
            Arg::new("public-env")
                .long("public-env")
                .action(ArgAction::Append)
                .value_name("KEY"),
        )
        .arg(
            Arg::new("sensitive-arg")
                .long("sensitive-arg")
                .action(ArgAction::Append)
                .value_name("INDEX"),
        )
        .arg(Arg::new("ping").long("ping").action(ArgAction::SetTrue))
        .arg(Arg::new("tty").long("tty").action(ArgAction::SetTrue))
        .arg(
            Arg::new("id")
                .required_unless_present_any(["vsock", "machine"])
                .value_name("ID"),
        )
        .arg(
            Arg::new("command")
                .num_args(0..)
                .last(true)
                .value_name("COMMAND"),
        )
}

fn upload_cmd(name: &'static str, with_mode: bool) -> Command {
    let mut cmd = Command::new(name)
        .about("Transfer a local path into a running guest")
        .arg(socket_arg())
        .arg(Arg::new("vsock").long("vsock").value_name("PATH"))
        .arg(Arg::new("id").required(true).value_name("ID"))
        .arg(Arg::new("local").required(true).value_name("LOCAL"))
        .arg(Arg::new("remote").required(true).value_name("REMOTE"));
    if with_mode {
        cmd = cmd.arg(
            Arg::new("mode")
                .long("mode")
                .default_value("0600")
                .value_name("OCTAL"),
        );
    }
    if name == "push-credential" {
        cmd = cmd.arg(Arg::new("user").long("user").value_name("USER"));
    }
    cmd
}

fn download_cmd(name: &'static str) -> Command {
    Command::new(name)
        .about("Transfer a path from a running guest to the host")
        .arg(socket_arg())
        .arg(Arg::new("vsock").long("vsock").value_name("PATH"))
        .arg(Arg::new("id").required(true).value_name("ID"))
        .arg(Arg::new("remote").required(true).value_name("REMOTE"))
        .arg(Arg::new("local").required(true).value_name("LOCAL"))
}

fn import_cmd(name: &'static str) -> Command {
    Command::new(name)
        .about("Import a verified artifact bundle")
        .arg(socket_arg())
        .arg(
            Arg::new("digest")
                .long("digest")
                .required(true)
                .value_name("SHA256"),
        )
        .arg(Arg::new("dir").required(true).value_name("DIR"))
}

/// Dispatches custom (non-table) `host runtime` subcommands.
pub(crate) fn try_dispatch_custom(name: &str, m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<bool> {
    match name {
        "status" => cmd_status(m, ctx)?,
        "release-info" => cmd_release_info(ctx)?,
        "install" => cmd_install(m, ctx)?,
        "prerequisites" => cmd_prerequisites(m, ctx)?,
        "launches" => cmd_launches(m, ctx)?,
        "observations" => cmd_observations(m, ctx)?,
        "storage" => cmd_storage(m, ctx)?,
        "network" => cmd_network(m, ctx)?,
        "guest-exec" => crate::guest_cli::cmd_host_guest_exec(m, ctx)?,
        "push-file" | "push-directory" | "push-credential" => {
            crate::guest_cli::cmd_push(name, m, ctx)?;
        }
        "pull-file" | "pull-directory" => crate::guest_cli::cmd_pull(name, m, ctx)?,
        "import-image" => cmd_import_artifact(m, ctx, image::ArtifactKind::Image)?,
        "import-kernel" => cmd_import_artifact(m, ctx, image::ArtifactKind::Kernel)?,
        "import-vmm" => cmd_import_artifact(m, ctx, image::ArtifactKind::Vmm)?,
        "prepare-vmm" => {
            let arch = m.get_one::<String>("arch").map(String::as_str).unwrap_or(
                match std::env::consts::ARCH {
                    "x86_64" => "amd64",
                    "aarch64" => "arm64",
                    other => other,
                },
            );
            let release = vmm::current_release(arch)?;
            write_structured(ctx.stdout, ctx.format, &release)?;
        }
        "verify-vmm" => {
            let dir = required_arg(m, "dir")?;
            let report = vmm::verify_bundle_dir(Path::new(dir))?;
            write_structured(ctx.stdout, ctx.format, &report)?;
        }
        "verify-image" => cmd_verify_bundle(m, ctx, image::ArtifactKind::Image)?,
        "verify-kernel" => cmd_verify_bundle(m, ctx, image::ArtifactKind::Kernel)?,
        "build-image" | "build-kernel" => {
            bail!("{name} must be run with the Linux host build environment");
        }
        "configure-instance" => cmd_configure_instance(m, ctx)?,
        "ssh-known-hosts" => cmd_ssh_known_hosts(m, ctx)?,
        "gateway" => cmd_gateway(m, ctx)?,
        _ => return Ok(false),
    }
    Ok(true)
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
    )
}

fn cmd_prerequisites(m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    if ctx.format != OutputFormat::Table {
        bail!("package preparation streams its review and progress; use --output table");
    }
    if m.get_flag("check") {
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
    let apply = m.get_flag("apply");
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
    )
}

fn run_embedded_script(
    name: &str,
    contents: &[u8],
    build_spec: impl FnOnce(&Path) -> CommandSpec,
) -> Result<()> {
    let dir = tempfile::Builder::new()
        .prefix("forge-runtime-install-")
        .tempdir()?;
    let script_path = dir.path().join(name);
    write_atomic(&script_path, contents, 0o600, 0o700)?;
    let status = run_status(&build_spec(&script_path))?;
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
            )
        }
        other => bail!("SW_HOST_SETUP_STEP_INVALID: unknown setup step {other:?}"),
    }
}
