//! Top-level `clap` command tree for `sw-machined`.

use clap::{Arg, ArgAction, Command};
use sw_machined_core::protocol::{DEFAULT_SOCKET, DEFAULT_STATE_DIR};

use crate::{cmd_tree_base, cmd_tree_runtime};

/// Shared `--socket` flag pointing at the local runtime Unix socket.
pub(crate) fn socket_arg() -> Arg {
    Arg::new("socket")
        .long("socket")
        .default_value(DEFAULT_SOCKET)
        .value_name("PATH")
        .help("Local runtime Unix socket")
}

/// Shared optional `--request-id` flag for idempotent mutating endpoints.
pub(crate) fn request_id_arg() -> Arg {
    Arg::new("request-id")
        .long("request-id")
        .value_name("ID")
        .help("Explicit idempotency request ID")
}

/// Shared `--input` JSON payload file/inline flag (defaults to stdin when `-`).
pub(crate) fn input_arg(help: &'static str) -> Arg {
    Arg::new("input")
        .long("input")
        .value_name("FILE")
        .help(help)
}

/// Builds a simple subcommand that accepts `--socket` and optional `--request-id`.
pub(crate) fn id_post_cmd(
    name: &'static str,
    about: &'static str,
    arg_name: &'static str,
) -> Command {
    Command::new(name)
        .about(about)
        .arg(socket_arg())
        .arg(request_id_arg())
        .arg(input_arg(
            "Optional JSON request body file (or - for stdin)",
        ))
        .arg(Arg::new(arg_name).required(true).value_name("ID"))
}

/// Builds a simple list subcommand that accepts `--socket`.
pub(crate) fn list_cmd(name: &'static str, about: &'static str) -> Command {
    Command::new(name).about(about).arg(socket_arg())
}

/// Builds the full `sw-machined` command hierarchy matching Go `runtimecli`.
pub(crate) fn build_root_command() -> Command {
    Command::new("sw-machined")
        .about("Forge Linux host runtime service and administration CLI")
        .disable_version_flag(true)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .arg(
            Arg::new("config")
                .long("config")
                .global(true)
                .value_name("PATH")
                .help("Explicit Forge configuration file"),
        )
        .arg(
            Arg::new("backend")
                .long("backend")
                .global(true)
                .value_name("PROVIDER")
                .help("Machine provider: apple or firecracker"),
        )
        .arg(
            Arg::new("output")
                .short('o')
                .long("output")
                .global(true)
                .default_value("table")
                .value_name("FORMAT")
                .help("Output format: table|json|yaml|quiet"),
        )
        .arg(
            Arg::new("verbose")
                .short('v')
                .long("verbose")
                .global(true)
                .action(ArgAction::SetTrue)
                .help("Show detailed progress and diagnostics"),
        )
        .arg(
            Arg::new("no-color")
                .long("no-color")
                .global(true)
                .action(ArgAction::SetTrue)
                .help("Disable terminal colour"),
        )
        .subcommand(Command::new("version").about("Show sw-machined build and runtime identity"))
        .subcommand(build_host_command())
        .subcommand(build_machine_command())
        .subcommand(build_internal_command())
}

fn build_host_command() -> Command {
    let mut runtime = Command::new("runtime")
        .about("Inspect and administer the local Forge host runtime")
        .subcommand_required(true)
        .arg_required_else_help(true);
    runtime = cmd_tree_runtime::attach_runtime_subcommands(runtime);
    runtime = cmd_tree_base::attach_base_subcommands(runtime);

    Command::new("host")
        .about("Linux host runtime commands")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(runtime)
        .subcommand(build_host_setup_command())
}

fn build_host_setup_command() -> Command {
    Command::new("setup")
        .about("Check Linux readiness; apply one explicitly approved, retryable setup step")
        .arg(Arg::new("step").long("step").value_name("STEP"))
        .arg(Arg::new("apply").long("apply").action(ArgAction::SetTrue))
        .arg(Arg::new("yes").long("yes").action(ArgAction::SetTrue))
        .arg(
            Arg::new("refresh-db")
                .long("refresh-db")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("capacity-gib")
                .long("capacity-gib")
                .value_name("GIB"),
        )
        .arg(
            Arg::new("state-quota-gib")
                .long("state-quota-gib")
                .value_name("GIB"),
        )
        .arg(Arg::new("subnet").long("subnet").value_name("CIDR"))
        .arg(Arg::new("mtu").long("mtu").value_name("MTU"))
        .arg(
            Arg::new("image-directory")
                .long("image-directory")
                .value_name("DIR"),
        )
        .arg(
            Arg::new("kernel-directory")
                .long("kernel-directory")
                .value_name("DIR"),
        )
        .arg(
            Arg::new("vmm-directory")
                .long("vmm-directory")
                .value_name("DIR"),
        )
}

fn build_machine_command() -> Command {
    Command::new("machine")
        .about("Runtime machine base inspection")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("base")
                .about("Inspect base freshness and select retained imported generations")
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommand(
                    Command::new("status")
                        .about("Read cached base evidence without starting a guest")
                        .arg(
                            Arg::new("check-remotes")
                                .long("check-remotes")
                                .action(ArgAction::SetTrue),
                        ),
                )
                .subcommand(
                    Command::new("history").about(
                        "List all admitted imported generations and retained refresh evidence",
                    ),
                )
                .subcommand(
                    Command::new("rollback")
                        .about("Select an admitted generation for future ticket clones")
                        .arg(
                            Arg::new("generation-id")
                                .required(true)
                                .value_name("GENERATION_ID"),
                        ),
                ),
        )
}

fn build_internal_command() -> Command {
    Command::new("internal")
        .hide(true)
        .subcommand_required(true)
        .subcommand(
            Command::new("machined")
                .hide(true)
                .about("Run the system Forge host runtime")
                .arg(
                    Arg::new("state-dir")
                        .long("state-dir")
                        .default_value(DEFAULT_STATE_DIR)
                        .value_name("DIR"),
                )
                .arg(socket_arg()),
        )
        .subcommand(
            Command::new("host-role")
                .hide(true)
                .about("Inspect or publish the explicit /etc/somewhere/role host marker")
                .arg(Arg::new("apply").long("apply").action(ArgAction::SetTrue)),
        )
        .subcommand(
            Command::new("vmm-launch")
                .hide(true)
                .arg(
                    Arg::new("state-dir")
                        .long("state-dir")
                        .default_value(DEFAULT_STATE_DIR)
                        .value_name("DIR"),
                )
                .arg(Arg::new("id").required(true).value_name("ID")),
        )
        .subcommand(Command::new("vmm-console").hide(true))
        .subcommand(
            Command::new("vmm-exit")
                .hide(true)
                .arg(
                    Arg::new("state-dir")
                        .long("state-dir")
                        .default_value(DEFAULT_STATE_DIR)
                        .value_name("DIR"),
                )
                .arg(Arg::new("id").required(true).value_name("ID")),
        )
        .subcommand(verify_bin_cmd("verify-release-binary"))
        .subcommand(verify_bin_cmd("verify-bootstrap-receiver"))
        .subcommand(verify_bin_cmd("verify-release-guest-agent"))
        .subcommand(build_internal_guest_exec_cmd())
        .subcommand(transfer_in_cmd("receive-file", "0600"))
        .subcommand(transfer_in_cmd("receive-directory", "0700"))
        .subcommand(transfer_out_cmd("send-file"))
        .subcommand(transfer_out_cmd("send-directory"))
        .subcommand(internal_json_cmd("materialize-base-inputs"))
        .subcommand(internal_json_cmd("provision-base-build"))
        .subcommand(internal_json_cmd("inspect-build-work"))
        .subcommand(internal_json_cmd("execute-public-base-build"))
        .subcommand(internal_json_cmd("provision-base-data"))
        .subcommand(internal_json_cmd("inspect-public-data-inputs"))
        .subcommand(internal_json_cmd("provision-public-base-data"))
        .subcommand(internal_json_cmd("execute-public-base-data"))
        .subcommand(internal_json_cmd("probe-application-clone"))
        .subcommand(internal_json_cmd("inspect-sealing-inputs"))
        .subcommand(internal_json_cmd("prepare-application-builder"))
        .subcommand(internal_json_cmd("verify-sealing-data"))
}

fn verify_bin_cmd(name: &'static str) -> Command {
    Command::new(name)
        .hide(true)
        .arg(Arg::new("platform").long("platform").value_name("PLATFORM"))
        .arg(Arg::new("path").required(true).value_name("PATH"))
}

fn transfer_in_cmd(name: &'static str, default_mode: &'static str) -> Command {
    Command::new(name)
        .hide(true)
        .arg(
            Arg::new("size")
                .long("size")
                .default_value("-1")
                .value_name("BYTES"),
        )
        .arg(
            Arg::new("sha256")
                .long("sha256")
                .default_value("")
                .value_name("HEX"),
        )
        .arg(
            Arg::new("mode")
                .long("mode")
                .default_value(default_mode)
                .value_name("OCTAL"),
        )
        .arg(Arg::new("path").required(true).value_name("PATH"))
}

fn transfer_out_cmd(name: &'static str) -> Command {
    Command::new(name)
        .hide(true)
        .arg(Arg::new("path").required(true).value_name("PATH"))
}

fn internal_json_cmd(name: &'static str) -> Command {
    Command::new(name)
        .hide(true)
        .arg(Arg::new("manifest").long("manifest").value_name("FILE"))
        .arg(Arg::new("dir").long("dir").value_name("DIR"))
        .arg(Arg::new("companion").long("companion").value_name("PATH"))
        .arg(Arg::new("verify").long("verify").action(ArgAction::SetTrue))
        .arg(Arg::new("arg").num_args(0..).trailing_var_arg(true))
}

fn build_internal_guest_exec_cmd() -> Command {
    Command::new("guest-exec")
        .hide(true)
        .arg(
            Arg::new("vsock")
                .long("vsock")
                .value_name("PATH")
                .conflicts_with("machine"),
        )
        .arg(Arg::new("machine").long("machine").value_name("ID"))
        .arg(socket_arg())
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
            Arg::new("command")
                .num_args(0..)
                .last(true)
                .value_name("COMMAND"),
        )
}
