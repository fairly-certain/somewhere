//! `sw-machined host runtime` subcommands for application bases, sealing, verification,
//! public base builds/data, refresh, and host utilities.

use clap::{Arg, Command};

use crate::cmd_tree::{id_post_cmd, input_arg, list_cmd, request_id_arg, socket_arg};

/// Attaches base, sealing, verification, public-base, and utility subcommands.
pub(crate) fn attach_base_subcommands(cmd: Command) -> Command {
    cmd.subcommand(list_cmd(
        "application-base",
        "Read current application base",
    ))
    .subcommand(list_cmd("application-bases", "List application bases"))
    .subcommand(body_post_cmd(
        "publish-application-base",
        "Publish an application base",
    ))
    .subcommand(id_post_cmd(
        "clone-application-base",
        "Clone a published application base",
        "id",
    ))
    .subcommand(list_cmd("builder-seals", "List builder seal reservations"))
    .subcommand(id_post_cmd(
        "reserve-builder-seal",
        "Reserve a builder seal",
        "id",
    ))
    .subcommand(id_post_cmd(
        "abandon-builder-seal",
        "Abandon a builder seal reservation",
        "id",
    ))
    .subcommand(id_post_cmd(
        "prepare-builder-seal",
        "Prepare a builder seal",
        "id",
    ))
    .subcommand(id_post_cmd(
        "prepare-application-builder-seal",
        "Prepare an application builder seal",
        "id",
    ))
    .subcommand(list_cmd(
        "builder-seal-captures",
        "List builder seal captures",
    ))
    .subcommand(id_post_cmd(
        "capture-builder-seal",
        "Capture a builder seal",
        "id",
    ))
    .subcommand(list_cmd("base-generations", "List base generations"))
    .subcommand(body_post_cmd(
        "admit-base-generation",
        "Admit a base generation",
    ))
    .subcommand(id_post_cmd(
        "create-verification-clone",
        "Create a verification clone for a base generation",
        "id",
    ))
    .subcommand(list_cmd("base-verifications", "List base verifications"))
    .subcommand(body_post_cmd(
        "plan-base-verification",
        "Plan a base verification",
    ))
    .subcommand(id_post_cmd(
        "abandon-base-verification",
        "Abandon a base verification",
        "id",
    ))
    .subcommand(list_cmd(
        "base-verification-boots",
        "List base verification boots",
    ))
    .subcommand(id_post_cmd(
        "boot-base-verification",
        "Boot a base verification",
        "id",
    ))
    .subcommand(id_post_cmd(
        "abandon-base-verification-boot",
        "Abandon a base verification boot",
        "id",
    ))
    .subcommand(list_cmd("base-inspections", "List base inspections"))
    .subcommand(id_post_cmd(
        "inspect-base-verification-boot",
        "Inspect a base verification boot",
        "id",
    ))
    .subcommand(list_cmd("base-probes", "List base probes"))
    .subcommand(list_cmd(
        "base-probe-challenges",
        "List base probe challenges",
    ))
    .subcommand(list_cmd(
        "base-verification-releases",
        "List base verification releases",
    ))
    .subcommand(id_post_cmd(
        "probe-base-verification-boot",
        "Probe a base verification boot",
        "id",
    ))
    .subcommand(id_post_cmd(
        "release-base-verification-boot",
        "Release a base verification boot",
        "id",
    ))
    .subcommand(list_cmd("base-campaigns", "List base campaigns"))
    .subcommand(body_post_cmd(
        "certify-base-campaign",
        "Certify a base campaign",
    ))
    .subcommand(body_post_cmd("prepare-base-build", "Prepare base build"))
    .subcommand(body_post_cmd(
        "provision-base-build",
        "Provision base build",
    ))
    .subcommand(body_post_cmd("review-base-build", "Review base build"))
    .subcommand(body_post_cmd(
        "prepare-public-base-build",
        "Prepare public base build",
    ))
    .subcommand(body_post_cmd(
        "provision-public-base-build",
        "Provision public base build",
    ))
    .subcommand(list_cmd("public-base-builds", "List public base builds"))
    .subcommand(body_post_cmd(
        "prepare-public-base-data",
        "Prepare public base data",
    ))
    .subcommand(body_post_cmd(
        "provision-public-base-data",
        "Provision public base data",
    ))
    .subcommand(list_cmd("public-base-data", "List public base data"))
    .subcommand(body_post_cmd(
        "prepare-public-base-seal-inputs",
        "Prepare public base seal inputs",
    ))
    .subcommand(body_post_cmd("provision-base-data", "Provision base data"))
    .subcommand(body_post_cmd(
        "refresh-application-base",
        "Refresh application base",
    ))
    .subcommand(
        Command::new("configure-instance")
            .about("Configure instance environment")
            .arg(socket_arg())
            .arg(input_arg("JSON instance environment request file")),
    )
    .subcommand(
        Command::new("inspect-builder")
            .about("Inspect a reusable builder machine")
            .arg(socket_arg())
            .arg(Arg::new("id").required(true).value_name("ID")),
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

fn body_post_cmd(name: &'static str, about: &'static str) -> Command {
    Command::new(name)
        .about(about)
        .arg(socket_arg())
        .arg(request_id_arg())
        .arg(input_arg(
            "Optional JSON request body file (or - for stdin)",
        ))
}
