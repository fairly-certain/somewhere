//! What each of the family's capabilities does, when to use it, one example and what each
//! argument means: the registry View's descriptor, which Describe, the MCP export and the
//! generated skills read (agent-interface-cost note, proposal 4). The meanings are the Go
//! registrations', kept short; no schema changes for them.

use serde_json::json;
use sw_kernel_types::describe::{Describe, Prerequisite, arguments};

use crate::describe_request::{machine_cli, machine_gen_args as gen_args, with_request};

const MACHINE: &str = "Its provider/name, as the machines View names it.";
const INSTANCE: &str = "The provider instance ID; the host's own when absent.";
const GENERATION: &str = "The machine's Generation as you read it; refused if it moved since.";

/// The request members every lifecycle capability takes, and what each means.
const REQUEST: &[(&str, &str)] = &[
    ("machine", MACHINE),
    ("instance", INSTANCE),
    (
        "branch",
        "The ticket branch, such as INT-9313; a repository without it takes its default branch.",
    ),
    (
        "from",
        "An existing machine to clone instead of the stored base disk.",
    ),
    (
        "seed",
        "The stored Apple base disk to copy; base when absent.",
    ),
    (
        "resource_profile",
        "The sizing preset: standard (8 CPU, 12 GiB) or solver (16 CPU, 24 GiB).",
    ),
    (
        "memory_mib",
        "Memory for a new machine in MiB, overriding its provider's default.",
    ),
    (
        "offline",
        "Use the seed's cached Git refs instead of GitLab; never claimed fresh.",
    ),
    (
        "no_credentials",
        "Push no credential copies into the guest.",
    ),
    (
        "no_agent_credentials",
        "Push Git credentials but no coding-agent logins.",
    ),
    ("refresh_db", "Refresh the local database contents."),
    (
        "resume",
        "Skip the steps a previous run of the same branch completed.",
    ),
    (
        "repair",
        "Reinstall what the machine's base lacks before provisioning the ticket.",
    ),
    (
        "lease_until",
        "Optional RFC 3339 or epoch-seconds lease expiry timestamp.",
    ),
    (
        "reap_action",
        "Action when lease_until expires: stop or delete.",
    ),
    (
        "metadata",
        "Optional key-value metadata tags attached to the created machine.",
    ),
];

/// What a stage's request members mean: its lifecycle's, which dispatches it. The MCP
/// export says a meaning its arguments share once, in the description.
const STAGE: &str = "As its lifecycle was asked.";

fn machine_gen_args() -> std::collections::BTreeMap<String, String> {
    gen_args(MACHINE, INSTANCE, GENERATION)
}

fn with(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
    with_request(REQUEST, extra)
}

const REPOSITORY: &str =
    "The repository's path under the guest's ~/stack, such as services/api or frontend.";
const COMPONENT: &str =
    "The component the guest's stack builds, such as api, web, a service or a library.";
const OFFLINE: &str = "Fail instead of downloading anything.";
const ONLY: &str = "Build only the named component, not its missing prerequisites.";
const STRIP_ANSI: &str = "True by default: strip ANSI escape codes and carriage-return progress redraws from stdout and stderr.";
const OMIT_STDERR_ON_SUCCESS: &str = "True by default: drop the stderr of a run that exits 0, keeping its stdout, so warnings from a passing run do not crowd the answer.";

fn running() -> Prerequisite {
    Prerequisite {
        name: "the machine is running".into(),
        detail: Some(
            "A stopped machine is reported stopped and left stopped; start it first if the person allows."
                .into(),
        ),
    }
}

fn sealed() -> Prerequisite {
    Prerequisite {
        name: "the machine has a sealed checkpoint".into(),
        detail: Some(
            "Read the ownership View for its last seal, or seal one with machine.checkpoint.v1 while it is stopped."
                .into(),
        ),
    }
}

fn listed() -> Prerequisite {
    Prerequisite {
        name: "the machine is in the machines View".into(),
        detail: Some(
            "Read sw://views/machines and name the machine exactly as its row does.".into(),
        ),
    }
}

/// The descriptor of `capability`, one of the family's.
pub(crate) fn of(capability: &str) -> Describe {
    let mut d = Describe::default();
    match capability {
        crate::INVENTORY => {
            d.summary = "Read one provider instance's machines into the machines View.".into();
            d.use_when =
                Some("The machines View is stale, or a machine changed outside Somewhere.".into());
            d.prerequisites = vec![Prerequisite {
                name: "provider instance configured".into(),
                detail: Some("Read sw://views/providers.".into()),
            }];
            d.example = Some(json!({"instance": "local"}));
            d.arguments = arguments(&[(
                "instance",
                "The provider instance to read, by ID; the host's own when absent.",
            )]);
        }
        crate::START => {
            d.summary = "Wake a stopped machine and wait until it runs.".into();
            d.use_when = Some("A ticket's machine is stopped and you need it running.".into());
            d.avoid_when = Some("It will not start: read why from the result; never recreate it to work around a failure.".into());
            d.prerequisites = vec![listed()];
            d.example = Some(json!({"machine": "apple/int-9313"}));
            d.arguments = machine_gen_args();
            d.cli = machine_cli("start");
        }
        crate::STOP => {
            d.summary = "Put a running machine to sleep; its disk and work are kept.".into();
            d.use_when = Some("A machine is idle or the person asks to free the host.".into());
            d.prerequisites = vec![listed()];
            d.example = Some(json!({"machine": "apple/int-9313"}));
            d.arguments = machine_gen_args();
            d.cli = machine_cli("stop");
        }
        crate::CHECKPOINT => {
            d.summary = "Capture a stopped machine's disks as a sealed checkpoint.".into();
            d.use_when = Some(
                "Before a risky change to a stopped machine, or to cover its uncommitted work."
                    .into(),
            );
            d.avoid_when = Some(
                "The machine runs: stop it first. Its instance may not take captures yet; the refusal says so and nothing is captured.".into(),
            );
            d.prerequisites = vec![listed()];
            d.example = Some(json!({"machine": "firecracker/int-9313"}));
            d.arguments = machine_gen_args();
            d.cli = machine_cli("checkpoint");
        }
        crate::revert::READ => {
            d.summary =
                "Read a sealed checkpoint and the capture its machine's instance restores from it."
                    .into();
            d.use_when = Some(
                "Before a revert, a fork or a retire, to see which checkpoint a machine would go back to."
                    .into(),
            );
            d.prerequisites = vec![listed(), sealed()];
            d.example = Some(json!({"machine": "docker/int-9313"}));
            d.arguments = arguments(&[
                ("machine", MACHINE),
                ("instance", INSTANCE),
                (
                    "checkpoint",
                    "The sealed machine.checkpoint.v1 Operation; the machine's last seal when absent.",
                ),
            ]);
        }
        crate::revert::REVERT => {
            d.summary =
                "Put a machine back to a sealed checkpoint in place, keeping its name.".into();
            d.use_when = Some(
                "A change to the machine went wrong and the person wants its disk as it was at a checkpoint."
                    .into(),
            );
            d.avoid_when = Some(
                "The work since the checkpoint must be kept: a revert replaces the machine's disk. The capture is of the disk only, so a database recovers as after a crash.".into(),
            );
            d.prerequisites = vec![listed(), sealed()];
            d.example = Some(json!({"machine": "docker/int-9313"}));
            d.arguments = arguments(&[
                ("machine", MACHINE),
                ("instance", INSTANCE),
                (
                    "checkpoint",
                    "The sealed machine.checkpoint.v1 Operation of this machine; its last seal when absent.",
                ),
                (
                    "start",
                    "Start the machine after the revert even if it was stopped before.",
                ),
                (
                    "compensates",
                    "The Operation an undo reverses; set by the kernel.",
                ),
            ]);
        }
        crate::revert::STAGE => {
            d.summary =
                "Restore a stopped machine in place from a capture: a revert's own step.".into();
            d.use_when = Some("Never directly: machine.revert.v1 dispatches it.".into());
            d.example = Some(
                json!({"machine": "docker/int-9313", "checkpoint": "op_01JBQB3C4D5E6F7G8H9J0K1M2N", "capture": "sha256:4f1c"}),
            );
            d.arguments = arguments(&[
                ("machine", MACHINE),
                ("instance", INSTANCE),
                ("checkpoint", "The sealed checkpoint the revert read."),
                ("capture", "The capture the checkpoint's seal names."),
            ]);
        }
        crate::retire::RETIRE => {
            d.summary =
                "Retire a sealed checkpoint: remove its capture so nothing restores from it again."
                    .into();
            d.use_when = Some(
                "A checkpoint is no longer wanted and its capture takes space on the host.".into(),
            );
            d.avoid_when = Some(
                "The checkpoint is the machine's last seal, or a revert, a fork or an export names it: the retire is refused SW_CHECKPOINT_PINNED and nothing is removed.".into(),
            );
            d.prerequisites = vec![Prerequisite {
                name: "a sealed checkpoint nothing pins".into(),
                detail: Some(
                    "Read the ownership View for the machine's seals: a newer seal stands, and no revert, fork or export names this one."
                        .into(),
                ),
            }];
            d.example = Some(json!({"checkpoint": "op_01JBQB3C4D5E6F7G8H9J0K1M2N"}));
            d.arguments = arguments(&[(
                "checkpoint",
                "The sealed machine.checkpoint.v1 Operation to retire.",
            )]);
        }
        crate::retire::STAGE => {
            d.summary =
                "Remove a checkpoint's capture from its instance: a retire's own step.".into();
            d.use_when = Some("Never directly: machine.checkpoint.retire.v1 dispatches it.".into());
            d.example = Some(
                json!({"checkpoint": "op_01JBQB3C4D5E6F7G8H9J0K1M2N", "machine": "docker/int-9313", "capture": "sha256:4f1c"}),
            );
            d.arguments = arguments(&[
                ("checkpoint", "The sealed checkpoint the retire read."),
                ("machine", MACHINE),
                ("instance", INSTANCE),
                ("capture", "The capture the checkpoint's seal names."),
            ]);
        }
        crate::fork::FORK => {
            d.summary = "Fork a stopped machine into copies from one checkpoint, each with its own identity.".into();
            d.use_when = Some(
                "Several copies of a machine's state are wanted at once, such as one per experiment or agent run."
                    .into(),
            );
            d.avoid_when = Some(
                "The machine hosts a managed guest: a copy would carry its credentials, so the fork is refused until brokered access serves it. The capture is of the disk only.".into(),
            );
            d.prerequisites = vec![
                listed(),
                Prerequisite {
                    name: "the source is stopped".into(),
                    detail: Some(
                        "A fork checkpoints the source first unless it names a sealed checkpoint; a running machine is not captured."
                            .into(),
                    ),
                },
            ];
            d.example =
                Some(json!({"machine": "docker/int-9313", "copies": ["int-9313-a", "int-9313-b"]}));
            d.arguments = arguments(&[
                ("machine", MACHINE),
                ("instance", INSTANCE),
                (
                    "copies",
                    "The new machines' names, each one the instance does not list.",
                ),
                (
                    "checkpoint",
                    "A sealed checkpoint of the machine to fork from; a new one when absent.",
                ),
                (
                    "keep",
                    "Keep the checkpoint the fork makes; it is retired once the copies stand when absent.",
                ),
            ]);
        }
        crate::fork::IDENTITY => {
            d.summary =
                "Give a running copy its own machine ID and SSH host keys: a fork's own step."
                    .into();
            d.use_when = Some("Never directly: machine.fork.v1 dispatches it.".into());
            d.example = Some(json!({"machine": "docker/int-9313-a"}));
            d.arguments = arguments(&[("machine", MACHINE), ("instance", INSTANCE)]);
        }
        crate::fork::UNDO => {
            d.summary = "Delete the copies a fork made: the fork's undo.".into();
            d.use_when = Some("Never directly: the undo of machine.fork.v1 dispatches it.".into());
            d.example = Some(json!({"copies": ["int-9313-a"], "instance": "docker"}));
            d.arguments = arguments(&[
                ("copies", "The copies the fork made."),
                ("instance", INSTANCE),
                (
                    "compensates",
                    "The fork this undo reverses; set by the kernel.",
                ),
            ]);
        }
        crate::ADOPT => {
            d.summary =
                "Take a machine this daemon never started into its account, as it is.".into();
            d.use_when = Some(
                "The ownership View lists the machine unaccounted, and the person says to adopt it."
                    .into(),
            );
            d.avoid_when = Some(
                "The person has not resolved it: unaccounted work is theirs to adopt. Adoption never starts or stops the machine.".into(),
            );
            d.prerequisites = vec![listed()];
            d.example = Some(json!({"machine": "apple/int-9313", "resource_generation": 14}));
            d.arguments = machine_gen_args();
            d.cli = machine_cli("adopt");
        }
        crate::lifecycle::CREATE => {
            d.summary =
                "Create a ticket machine for a branch and provision it, stage by stage.".into();
            d.use_when = Some("A ticket has no machine yet.".into());
            d.avoid_when = Some("The machine exists, including after a failed create: inspect its Operation and provision that machine to continue the authorised setup. Preserve its data and dirty repositories; never destroy and recreate it to recover a failed step.".into());
            d.prerequisites = vec![Prerequisite {
                name: "the name is free".into(),
                detail: Some("No row of the machines View names it.".into()),
            }];
            d.example = Some(json!({"machine": "apple/int-9313", "branch": "INT-9313"}));
            d.arguments = arguments(&with(&[(
                "dry_run",
                "Report the plan without changing anything.",
            )]));
        }
        crate::lifecycle::PROVISION => {
            d.summary = "Provision an existing machine for a branch: credentials, repositories, build and services.".into();
            d.use_when = Some(
                "A machine exists and must be brought up to date with a ticket branch, or an authorised setup failed partway through. Read the failed Operation and its evidence, inspect the machine's current state, restore ordinary stopped prerequisites and retry the failed step or provision the existing machine. Verify the required services' HTTP health before reporting readiness. A transport failure does not prove inherited data is missing; replacing data, changing a base or resolving dirty work needs the person's decision.".into(),
            );
            d.prerequisites = vec![listed()];
            d.example = Some(json!({"machine": "apple/int-9313", "branch": "INT-9313"}));
            d.arguments = arguments(&with(&[(
                "dry_run",
                "Validate the machine and branch without changing anything.",
            )]));
        }
        crate::lifecycle::REFRESH => {
            d.summary =
                "Move a machine's repositories to a branch or their default branches, or refresh a base."
                    .into();
            // Main's fixes of 7 November 2026 (f1746c76, fe860f19): the base audit is the
            // person's step, and dry_run is offered, not a step every refresh takes.
            d.use_when = Some(
                "The person asked to bring an existing machine's code to a branch: name the machine as its machines View row does; dry_run checks it without changing it. Or the person decided, after their own base audit, to prepare a replacement base."
                    .into(),
            );
            d.avoid_when = Some(
                "To recreate or reprovision a machine. Never audit, read or refresh a provider's base on your own: the base audit is the person's step at the host, and a ticket machine's refresh needs none. refresh_db unless the person decided to prepare fresh shared data."
                    .into(),
            );
            d.prerequisites = vec![
                listed(),
                Prerequisite {
                    name: "base audited, for a base only".into(),
                    detail: Some(
                        "A base refresh waits on the person's base audit at the host: every base repository clean on its default branch, or the person decided each one. It is the person's step, not an agent's: do not look for a base machine or read its facts, and a ticket machine's refresh skips it."
                            .into(),
                    ),
                },
            ];
            d.example = Some(json!({"machine": "apple/int-9313", "branch": "INT-9313"}));
            d.arguments = arguments(&with(&[(
                "dry_run",
                "Validate the machine without changing repositories.",
            )]));
        }
        crate::lifecycle::DELETE => {
            d.summary =
                "Delete a machine once nothing on it would be lost, or despite that with force."
                    .into();
            d.use_when = Some("The person asks to delete a named machine.".into());
            d.avoid_when =
                Some("A start failed: a failure is never a reason to delete; report it.".into());
            d.prerequisites = vec![listed()];
            d.example = Some(json!({"machine": "apple/int-9313"}));
            d.arguments = arguments(&[
                ("machine", MACHINE),
                ("instance", INSTANCE),
                (
                    "force",
                    "Delete even when the destruction analysis finds work that would be lost.",
                ),
                (
                    "compensates",
                    "The create Operation this delete reverses, which an undo names.",
                ),
            ]);
            d.cli = machine_cli("delete");
        }
        crate::readiness::CHECK => {
            d.summary =
                "Check whether a provider instance's readiness steps hold, changing nothing."
                    .into();
            d.use_when = Some(
                "A machine write fails for a host reason, or before first use of an instance."
                    .into(),
            );
            d.prerequisites = vec![Prerequisite {
                name: "provider instance configured".into(),
                detail: Some("Read sw://views/providers.".into()),
            }];
            d.example = Some(json!({"instance": "local"}));
            d.arguments = arguments(&[(
                "instance",
                "The provider instance whose checklist to read, by its ID as sw://views/providers lists it, such as local; never a machine's provider/name.",
            )]);
        }
        crate::idle::SWEEP => {
            d.summary =
                "Stop this host's machines idle past machines.idle_timeout, each by its own stop."
                    .into();
            d.use_when = Some("Never directly: the daemon runs it on its schedule.".into());
            d.example = Some(json!({"instance": "local"}));
            d.arguments = arguments(&[(
                "instance",
                "The provider instance whose idle machines to stop, by ID.",
            )]);
        }
        crate::facts::FACTS => {
            d.summary =
                "Read a running machine's checkout, toolchain, listeners, readiness, database and configuration."
                    .into();
            d.use_when = Some(
                "To check a repository's branch, head and changes, which the result names; or before diagnosing a machine, then read sw://views/facts?machine=<provider>/<name>.".into(),
            );
            d.avoid_when = Some(
                "Asking every group when one answers the question; it never starts a stopped machine."
                    .into(),
            );
            d.prerequisites = vec![running()];
            d.example = Some(json!({
                "machine": "apple/int-9313",
                "repo": "services/api",
                "fields": ["checkout", "toolchain"]
            }));
            d.arguments = arguments(&[
                ("machine", MACHINE),
                ("instance", INSTANCE),
                (
                    "repo",
                    "The repository whose checkout to read, its path under ~/stack such as services/api.",
                ),
                (
                    "fields",
                    "The groups to read: checkout, toolchain, listeners, readiness, database, configuration; every one when absent.",
                ),
            ]);
        }
        crate::diagnosis::NETWORK => {
            d.summary =
                "Diagnose why private services are unreachable: accounts, VPN tunnel, routes and DNS."
                    .into();
            d.use_when = Some(
                "A private service is unreachable from this host or a machine; then read sw://views/diagnosis?subject=network."
                    .into(),
            );
            d.avoid_when = Some(
                "Changing routes, DNS or the VPN while diagnosing; its recoveries are the person's to run."
                    .into(),
            );
            d.prerequisites = vec![Prerequisite {
                name: "daemon views available".into(),
                detail: None,
            }];
            d.example = Some(json!({}));
            d.arguments = arguments(&[
                (
                    "machine",
                    "The machine the symptom shows in, as the machines View names it; the host when absent.",
                ),
                ("instance", INSTANCE),
            ]);
        }
        crate::build::PLAN => {
            d.summary =
                "Read the plan a build of one component would run in a machine, running nothing."
                    .into();
            d.use_when = Some(
                "Before building a component, or to explain a build; then read sw://views/build-plan."
                    .into(),
            );
            d.prerequisites = vec![running()];
            d.example = Some(json!({"machine": "apple/int-9313", "component": "notification"}));
            d.arguments = arguments(&[
                ("machine", MACHINE),
                ("instance", INSTANCE),
                ("component", COMPONENT),
                ("offline", OFFLINE),
                ("only", ONLY),
            ]);
        }
        crate::build::RECORDS => {
            d.summary =
                "Read the newest record of each build a machine ran, with its failure kind and log tail."
                    .into();
            d.use_when = Some(
                "A build in a machine failed or seems slow; then read sw://views/build-record."
                    .into(),
            );
            d.avoid_when =
                Some("Rebuilding to find out why a build failed: the record says.".into());
            d.prerequisites = vec![running()];
            d.example = Some(json!({"machine": "apple/int-9313"}));
            d.arguments = arguments(&[("machine", MACHINE), ("instance", INSTANCE)]);
        }
        crate::build::RUN => {
            d.summary =
                "Build a component in a running machine and bind what was built and whether its inputs held."
                    .into();
            d.use_when =
                Some("A component must be built in a machine and the result reported.".into());
            d.avoid_when =
                Some("To learn why an earlier build failed: read build.records.observe.v1.".into());
            d.prerequisites = vec![running()];
            d.example = Some(json!({
                "machine": "apple/int-9313",
                "repository": "services/api",
                "component": "api"
            }));
            d.arguments = arguments(&[
                ("machine", MACHINE),
                ("instance", INSTANCE),
                (
                    "repository",
                    "The repository whose inputs to capture before and after, its path under ~/stack.",
                ),
                ("component", COMPONENT),
                ("offline", OFFLINE),
                ("only", ONLY),
                ("strip_ansi", STRIP_ANSI),
                ("omit_stderr_on_success", OMIT_STDERR_ON_SUCCESS),
            ]);
        }
        crate::build::TEST => {
            d.summary =
                "Run one package.json script in a machine's repository and bind the inputs it tested."
                    .into();
            d.use_when = Some(
                "A repository's tests or another script must run in a running machine.".into(),
            );
            d.avoid_when = Some(
                "Editing files or installing dependencies, which is workspace.edit.v1.".into(),
            );
            d.prerequisites = vec![running()];
            d.example = Some(json!({
                "machine": "apple/int-9313",
                "repository": "frontend",
                "script": "test"
            }));
            d.arguments = arguments(&[
                ("machine", MACHINE),
                ("instance", INSTANCE),
                ("repository", REPOSITORY),
                (
                    "script",
                    "The package.json script to run through the package manager its lock file names.",
                ),
                (
                    "args",
                    "Arguments passed to the script, such as [\"--run\"].",
                ),
                ("strip_ansi", STRIP_ANSI),
                ("omit_stderr_on_success", OMIT_STDERR_ON_SUCCESS),
            ]);
        }
        other => {
            if let Some(stage) = other
                .strip_prefix("machine.stage.")
                .and_then(|s| s.strip_suffix(".v1"))
            {
                d.summary =
                    format!("Run the {stage} stage of a machine's create, provision or refresh.");
                d.use_when = Some("Never directly: its lifecycle dispatches it.".into());
                d.example = Some(
                    json!({"machine": "apple/int-9313", "operation": "create", "branch": "INT-9313"}),
                );
                let mut stage: Vec<(&str, &str)> = REQUEST
                    .iter()
                    .map(|&(name, meaning)| (name, if name == "machine" { meaning } else { STAGE }))
                    .collect();
                stage.push(("operation", "The lifecycle the stage runs for."));
                d.arguments = arguments(&stage);
            }
        }
    }
    d
}
