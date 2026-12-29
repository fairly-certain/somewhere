//! `sw-machined host runtime` subcommands for lifecycle, storage, network, guest, and artifacts.

use clap::{Arg, ArgAction, Command};

use crate::cmd_tree::{id_post_cmd, input_arg, list_cmd, request_id_arg, socket_arg};

/// Attaches core runtime, storage, network, lifecycle, cleanup, guest, and artifact commands.
pub(crate) fn attach_runtime_subcommands(cmd: Command) -> Command {
    let cmd = attach_core_and_lifecycle(cmd);
    let cmd = attach_storage_and_network(cmd);
    attach_cleanup_guest_artifacts(cmd)
}

fn attach_core_and_lifecycle(cmd: Command) -> Command {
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
    .subcommand(list_cmd("machines", "List defined runtime machines"))
    .subcommand(
        Command::new("define")
            .about("Define a runtime machine")
            .arg(socket_arg())
            .arg(request_id_arg())
            .arg(input_arg("JSON define request file (or - for stdin)")),
    )
    .subcommand(
        Command::new("create")
            .about("Create a runtime machine")
            .arg(socket_arg())
            .arg(request_id_arg())
            .arg(input_arg("JSON create request file (or - for stdin)")),
    )
    .subcommand(
        Command::new("define-builder")
            .about("Define a base builder machine")
            .arg(socket_arg())
            .arg(request_id_arg())
            .arg(input_arg(
                "JSON define-builder request file (or - for stdin)",
            )),
    )
    .subcommand(id_post_cmd(
        "prepare-builder",
        "Prepare a base builder machine",
        "id",
    ))
    .subcommand(id_post_cmd(
        "prepare-identity",
        "Prepare a host identity for a machine",
        "id",
    ))
    .subcommand(list_cmd("identities", "List host identities"))
    .subcommand(list_cmd(
        "identity-activations",
        "List guest identity activations",
    ))
    .subcommand(id_post_cmd(
        "launch-plan",
        "Review launch plan for a machine",
        "id",
    ))
    .subcommand(
        Command::new("launches")
            .about("List launch history")
            .arg(socket_arg())
            .arg(Arg::new("machine").long("machine").value_name("ID"))
            .arg(Arg::new("limit").long("limit").value_name("N"))
            .arg(Arg::new("cursor").long("cursor").value_name("CURSOR")),
    )
    .subcommand(id_post_cmd(
        "canary-start",
        "Start a bootstrap canary",
        "id",
    ))
    .subcommand(
        id_post_cmd("canary-stop", "Stop a bootstrap canary", "id").arg(
            Arg::new("force")
                .long("force")
                .action(ArgAction::SetTrue)
                .help("Force the owned unit to stop when graceful shutdown is unavailable"),
        ),
    )
    .subcommand(id_post_cmd("start", "Start a machine", "id"))
    .subcommand(
        id_post_cmd("stop", "Stop a machine", "id").arg(
            Arg::new("force")
                .long("force")
                .action(ArgAction::SetTrue)
                .help("Stop only the checked owned VM unit if guest shutdown is unavailable"),
        ),
    )
    .subcommand(
        id_post_cmd("destroy", "Destroy a machine", "id").arg(
            Arg::new("force")
                .long("force")
                .action(ArgAction::SetTrue)
                .help("Force checked VMM stops; preserve this policy on every retry"),
        ),
    )
    .subcommand(id_post_cmd("suspend", "Suspend a machine", "id"))
    .subcommand(list_cmd("suspensions", "List machine suspensions"))
    .subcommand(id_post_cmd(
        "abandon-suspension",
        "Abandon a machine suspension",
        "id",
    ))
    .subcommand(id_post_cmd("resume", "Resume a suspended machine", "id"))
    .subcommand(list_cmd("resumes", "List machine resumes"))
    .subcommand(
        Command::new("observations")
            .about("Read live machine observations")
            .arg(socket_arg())
            .arg(Arg::new("machine").long("machine").value_name("ID"))
            .arg(Arg::new("state").long("state").value_name("STATE"))
            .arg(Arg::new("purpose").long("purpose").value_name("PURPOSE")),
    )
    .subcommand(
        Command::new("boot-log")
            .about("Read a launch boot log")
            .arg(socket_arg())
            .arg(Arg::new("id").required(true).value_name("ATTEMPT_ID")),
    )
    .subcommand(
        Command::new("exit-status")
            .about("Read a launch exit status")
            .arg(socket_arg())
            .arg(Arg::new("id").required(true).value_name("ATTEMPT_ID")),
    )
}

fn attach_storage_and_network(cmd: Command) -> Command {
    cmd.subcommand(
        Command::new("builder-storage")
            .about("Prepare or inspect builder storage")
            .arg(socket_arg())
            .arg(request_id_arg())
            .arg(input_arg("Optional JSON builder storage request")),
    )
    .subcommand(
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
            ),
    )
    .subcommand(
        Command::new("persistent-storage")
            .about("Read persistent storage for a machine")
            .arg(socket_arg())
            .arg(Arg::new("id").required(true).value_name("ID")),
    )
    .subcommand(id_post_cmd("prepare-disk", "Prepare a machine root disk", "id"))
    .subcommand(list_cmd("disks", "List root disks"))
    .subcommand(id_post_cmd(
        "prepare-data-volume",
        "Prepare a machine data volume",
        "id",
    ))
    .subcommand(list_cmd("data-volumes", "List data volumes"))
    .subcommand(id_post_cmd(
        "publish-storage-layout",
        "Publish a machine storage layout",
        "id",
    ))
    .subcommand(list_cmd("storage-layouts", "List storage layouts"))
    .subcommand(
        Command::new("storage-head")
            .about("Read storage head for a machine")
            .arg(socket_arg())
            .arg(Arg::new("id").required(true).value_name("ID")),
    )
    .subcommand(id_post_cmd(
        "checkpoint-storage",
        "Create a disk generation checkpoint for a machine",
        "id",
    ))
    .subcommand(list_cmd("disk-generations", "List disk generations"))
    .subcommand(list_cmd(
        "generation-liveness",
        "Inspect disk generation liveness",
    ))
    .subcommand(id_post_cmd(
        "clone-disk-generation",
        "Clone a disk generation",
        "id",
    ))
    .subcommand(
        Command::new("review-generation-retirement")
            .about("Review retirement for a disk generation")
            .arg(socket_arg())
            .arg(Arg::new("id").required(true).value_name("ID")),
    )
    .subcommand(list_cmd(
        "generation-retirements",
        "List disk generation retirements",
    ))
    .subcommand(id_post_cmd(
        "retire-disk-generation",
        "Retire a disk generation",
        "id",
    ))
    .subcommand(id_post_cmd(
        "cancel-generation-retirement",
        "Cancel a disk generation retirement",
        "id",
    ))
    .subcommand(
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
            .subcommand(
                Command::new("services")
                    .about("Review or apply network services")
                    .arg(socket_arg())
                    .arg(
                        Arg::new("apply")
                            .long("apply")
                            .action(ArgAction::SetTrue)
                            .help("Prepare the derived service (default: dry-run plan)"),
                    ),
            )
            .subcommand(
                Command::new("firewall")
                    .about("Review or apply network firewall")
                    .arg(socket_arg())
                    .arg(
                        Arg::new("apply")
                            .long("apply")
                            .action(ArgAction::SetTrue)
                            .help("Prepare the scoped firewall policy (default: dry-run plan)"),
                    ),
            )
            .subcommand(
                Command::new("resolver")
                    .about("Review or apply host DNS resolver")
                    .arg(socket_arg())
                    .arg(
                        Arg::new("apply")
                            .long("apply")
                            .action(ArgAction::SetTrue)
                            .help("Configure the bridge DNS route (default: dry-run plan)"),
                    ),
            ),
    )
    .subcommand(id_post_cmd(
        "prepare-network",
        "Allocate a network lease for a machine",
        "id",
    ))
    .subcommand(list_cmd("root-checkpoints", "List root checkpoints"))
    .subcommand(id_post_cmd(
        "create-root-checkpoint",
        "Create a root checkpoint for a machine",
        "id",
    ))
    .subcommand(id_post_cmd(
        "restore-root",
        "Restore a machine root from a checkpoint",
        "id",
    ))
    .subcommand(list_cmd("root-restores", "List root restores"))
    .subcommand(id_post_cmd(
        "abandon-root-restore",
        "Abandon a root restore",
        "id",
    ))
    .subcommand(list_cmd("captures", "List machine captures"))
    .subcommand(id_post_cmd("capture", "Capture a machine", "id"))
    .subcommand(list_cmd("capture-restores", "List capture restores"))
    .subcommand(id_post_cmd(
        "restore-capture",
        "Restore a machine capture",
        "id",
    ))
    .subcommand(id_post_cmd(
        "retire-capture",
        "Retire a machine capture",
        "id",
    ))
}

fn attach_cleanup_guest_artifacts(cmd: Command) -> Command {
    cmd.subcommand(list_cmd(
        "destruction-reservations",
        "List machine destruction reservations",
    ))
    .subcommand(id_post_cmd(
        "reserve-destruction",
        "Reserve machine destruction",
        "id",
    ))
    .subcommand(id_post_cmd(
        "abandon-destruction",
        "Abandon a destruction reservation",
        "id",
    ))
    .subcommand(list_cmd("process-retirements", "List process retirements"))
    .subcommand(
        id_post_cmd(
            "retire-processes",
            "Retire processes for a destruction reservation",
            "id",
        )
        .arg(
            Arg::new("force")
                .long("force")
                .action(ArgAction::SetTrue)
                .help("Stop only matched owned units when graceful guest shutdown is unavailable"),
        ),
    )
    .subcommand(list_cmd("file-cleanups", "List file cleanups"))
    .subcommand(id_post_cmd(
        "cleanup-files",
        "Clean up files for a process retirement",
        "id",
    ))
    .subcommand(list_cmd("network-cleanups", "List network cleanups"))
    .subcommand(id_post_cmd(
        "cleanup-network",
        "Clean up network for a file cleanup",
        "id",
    ))
    .subcommand(list_cmd("storage-cleanups", "List storage cleanups"))
    .subcommand(id_post_cmd(
        "cleanup-storage",
        "Clean up storage for a network cleanup",
        "id",
    ))
    .subcommand(list_cmd("account-cleanups", "List account cleanups"))
    .subcommand(id_post_cmd(
        "cleanup-account",
        "Clean up account for a storage cleanup",
        "id",
    ))
    .subcommand(list_cmd("memory-cleanups", "List memory cleanups"))
    .subcommand(list_cmd("machine-retirements", "List machine retirements"))
    .subcommand(id_post_cmd(
        "retire-machine",
        "Retire a machine from an account cleanup",
        "id",
    ))
    .subcommand(build_runtime_guest_exec_cmd())
    .subcommand(upload_cmd("push-file", true))
    .subcommand(upload_cmd("push-directory", false))
    .subcommand(upload_cmd("push-credential", false))
    .subcommand(download_cmd("pull-file"))
    .subcommand(download_cmd("pull-directory"))
    .subcommand(list_cmd("artifacts", "List imported artifacts"))
    .subcommand(list_cmd("imports", "List artifact imports"))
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
    .subcommand(list_cmd("vmm-status", "Read approved VMM status"))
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
