//! Single declarative table of `sw-machined host runtime` verbs driving both `clap`
//! command construction and HTTP dispatch, making clap-vs-dispatch drift unrepresentable.

use anyhow::{Result, bail};
use clap::{Arg, ArgAction, ArgMatches, Command};

use crate::cli::{Ctx, get_and_print, post_and_print, read_json_body, required_arg, socket_of};
use crate::cmd_tree::{id_post_cmd, input_arg, list_cmd, request_id_arg, socket_arg};
use crate::handlers;

const DEFAULT_BODY_HELP: &str = "Optional JSON request body file (or - for stdin)";

/// Declarative shape of a `host runtime` subcommand.
#[derive(Clone, Copy)]
pub(crate) enum Shape {
    /// `GET path` with `--socket`.
    List { path: &'static str },
    /// `POST path` with `--socket`, `--request-id`, and `--input`.
    Body {
        path: &'static str,
        input_help: &'static str,
    },
    /// `GET path` with `--socket`, `--request-id`, and `--input` (preserves legacy CLI flags).
    BodyGet { path: &'static str },
    /// `GET /v1/{collection}/{id}/{suffix}` with `--socket` and required positional arg.
    IdGet {
        value_name: &'static str,
        collection: &'static str,
        suffix: &'static str,
    },
    /// `POST /v1/{collection}/{id}/{suffix}` with optional `--force` flag.
    IdPost {
        collection: &'static str,
        suffix: &'static str,
        force_help: Option<&'static str>,
    },
    /// `POST target` after optionally inserting `body_field = id` if absent.
    IdPostInject {
        target: &'static str,
        body_field: &'static str,
    },
}

/// One declarative `sw-machined host runtime <name>` verb entry.
#[derive(Clone, Copy)]
pub(crate) struct Verb {
    pub(crate) name: &'static str,
    pub(crate) about: &'static str,
    pub(crate) shape: Shape,
}

pub(crate) const fn list(name: &'static str, about: &'static str, path: &'static str) -> Verb {
    Verb {
        name,
        about,
        shape: Shape::List { path },
    }
}

pub(crate) const fn body(name: &'static str, about: &'static str, path: &'static str) -> Verb {
    Verb {
        name,
        about,
        shape: Shape::Body {
            path,
            input_help: DEFAULT_BODY_HELP,
        },
    }
}

const fn body_help(
    name: &'static str,
    about: &'static str,
    path: &'static str,
    input_help: &'static str,
) -> Verb {
    Verb {
        name,
        about,
        shape: Shape::Body { path, input_help },
    }
}

pub(crate) const fn body_get(name: &'static str, about: &'static str, path: &'static str) -> Verb {
    Verb {
        name,
        about,
        shape: Shape::BodyGet { path },
    }
}

pub(crate) const fn id_get(
    name: &'static str,
    about: &'static str,
    value_name: &'static str,
    collection: &'static str,
    suffix: &'static str,
) -> Verb {
    Verb {
        name,
        about,
        shape: Shape::IdGet {
            value_name,
            collection,
            suffix,
        },
    }
}

pub(crate) const fn id_post(
    name: &'static str,
    about: &'static str,
    collection: &'static str,
    suffix: &'static str,
) -> Verb {
    Verb {
        name,
        about,
        shape: Shape::IdPost {
            collection,
            suffix,
            force_help: None,
        },
    }
}

const fn id_post_force(
    name: &'static str,
    about: &'static str,
    collection: &'static str,
    suffix: &'static str,
    force_help: &'static str,
) -> Verb {
    Verb {
        name,
        about,
        shape: Shape::IdPost {
            collection,
            suffix,
            force_help: Some(force_help),
        },
    }
}

const fn id_post_inject(
    name: &'static str,
    about: &'static str,
    target: &'static str,
    body_field: &'static str,
) -> Verb {
    Verb {
        name,
        about,
        shape: Shape::IdPostInject { target, body_field },
    }
}

/// All declarative HTTP-backed `sw-machined host runtime` verbs.
pub(crate) const VERBS: &[Verb] = &[
    // Core & lifecycle
    list("machines", "List defined runtime machines", "/v1/machines"),
    body_help(
        "define",
        "Define a runtime machine",
        "/v1/machines",
        "JSON define request file (or - for stdin)",
    ),
    body_help(
        "create",
        "Create a runtime machine",
        "/v1/machines/create",
        "JSON create request file (or - for stdin)",
    ),
    body_help(
        "define-builder",
        "Define a base builder machine",
        "/v1/base-builders",
        "JSON define-builder request file (or - for stdin)",
    ),
    id_post_inject(
        "prepare-builder",
        "Prepare a base builder machine",
        "/v1/builder-storage",
        "machine_id",
    ),
    id_post(
        "prepare-identity",
        "Prepare a host identity for a machine",
        "machines",
        "identity",
    ),
    list("identities", "List host identities", "/v1/identities"),
    list(
        "identity-activations",
        "List guest identity activations",
        "/v1/guest-identity-boots",
    ),
    id_get(
        "launch-plan",
        "Review launch plan for a machine",
        "ID",
        "machines",
        "launch-review",
    ),
    id_post(
        "canary-start",
        "Start a bootstrap canary",
        "machines",
        "canary-start",
    ),
    id_post_force(
        "canary-stop",
        "Stop a bootstrap canary",
        "machines",
        "canary-stop",
        "Force the owned unit to stop when graceful shutdown is unavailable",
    ),
    id_post("start", "Start a machine", "machines", "start"),
    id_post_force(
        "stop",
        "Stop a machine",
        "machines",
        "stop",
        "Stop only the checked owned VM unit if guest shutdown is unavailable",
    ),
    id_post_force(
        "destroy",
        "Destroy a machine",
        "machines",
        "destroy",
        "Force checked VMM stops; preserve this policy on every retry",
    ),
    id_post("suspend", "Suspend a machine", "machines", "suspend"),
    list(
        "suspensions",
        "List machine suspensions",
        "/v1/machine-suspensions",
    ),
    id_post(
        "abandon-suspension",
        "Abandon a machine suspension",
        "machine-suspensions",
        "abandon",
    ),
    id_post("resume", "Resume a suspended machine", "machines", "resume"),
    list("resumes", "List machine resumes", "/v1/machine-resumes"),
    id_get(
        "boot-log",
        "Read a launch boot log",
        "ATTEMPT_ID",
        "launches",
        "boot-log",
    ),
    id_get(
        "exit-status",
        "Read a launch exit status",
        "ATTEMPT_ID",
        "launches",
        "exit-status",
    ),
    // Storage, disk generations, checkpoints, captures
    body_help(
        "builder-storage",
        "Prepare or inspect builder storage",
        "/v1/builder-storage",
        "Optional JSON builder storage request",
    ),
    id_get(
        "persistent-storage",
        "Read persistent storage for a machine",
        "ID",
        "machines",
        "persistent-storage",
    ),
    id_post(
        "prepare-disk",
        "Prepare a machine root disk",
        "machines",
        "root-disk",
    ),
    list("disks", "List root disks", "/v1/disks"),
    id_post(
        "prepare-data-volume",
        "Prepare a machine data volume",
        "machines",
        "data-volumes",
    ),
    list("data-volumes", "List data volumes", "/v1/data-volumes"),
    id_post(
        "publish-storage-layout",
        "Publish a machine storage layout",
        "machines",
        "storage-layouts",
    ),
    list(
        "storage-layouts",
        "List storage layouts",
        "/v1/storage-layouts",
    ),
    id_get(
        "storage-head",
        "Read storage head for a machine",
        "ID",
        "machines",
        "storage-head",
    ),
    id_post(
        "checkpoint-storage",
        "Create a disk generation checkpoint for a machine",
        "machines",
        "disk-generations",
    ),
    list(
        "disk-generations",
        "List disk generations",
        "/v1/disk-generations",
    ),
    list(
        "generation-liveness",
        "Inspect disk generation liveness",
        "/v1/disk-generation-liveness",
    ),
    id_post_inject(
        "clone-disk-generation",
        "Clone a disk generation",
        "/v1/generation-clones",
        "generation_id",
    ),
    id_get(
        "review-generation-retirement",
        "Review retirement for a disk generation",
        "ID",
        "disk-generations",
        "retirement-review",
    ),
    list(
        "generation-retirements",
        "List disk generation retirements",
        "/v1/generation-retirements",
    ),
    id_post(
        "retire-disk-generation",
        "Retire a disk generation",
        "disk-generations",
        "retirement",
    ),
    id_post(
        "cancel-generation-retirement",
        "Cancel a disk generation retirement",
        "generation-retirements",
        "cancel",
    ),
    id_post(
        "prepare-network",
        "Allocate a network lease for a machine",
        "machines",
        "network-lease",
    ),
    list(
        "root-checkpoints",
        "List root checkpoints",
        "/v1/root-checkpoints",
    ),
    id_post(
        "create-root-checkpoint",
        "Create a root checkpoint for a machine",
        "machines",
        "root-checkpoints",
    ),
    id_post(
        "restore-root",
        "Restore a machine root from a checkpoint",
        "machines",
        "root-restores",
    ),
    list("root-restores", "List root restores", "/v1/root-restores"),
    id_post(
        "abandon-root-restore",
        "Abandon a root restore",
        "root-restores",
        "abandon",
    ),
    list("captures", "List machine captures", "/v1/captures"),
    id_post("capture", "Capture a machine", "machines", "captures"),
    list(
        "capture-restores",
        "List capture restores",
        "/v1/capture-restores",
    ),
    id_post(
        "restore-capture",
        "Restore a machine capture",
        "captures",
        "restores",
    ),
    id_post(
        "retire-capture",
        "Retire a machine capture",
        "captures",
        "retirement",
    ),
    // Destruction & cleanup
    list(
        "destruction-reservations",
        "List machine destruction reservations",
        "/v1/machine-destruction-reservations",
    ),
    id_post(
        "reserve-destruction",
        "Reserve machine destruction",
        "machines",
        "destruction-reservations",
    ),
    id_post(
        "abandon-destruction",
        "Abandon a destruction reservation",
        "machine-destruction-reservations",
        "abandon",
    ),
    list(
        "process-retirements",
        "List process retirements",
        "/v1/machine-process-retirements",
    ),
    id_post_force(
        "retire-processes",
        "Retire processes for a destruction reservation",
        "machine-destruction-reservations",
        "retire-processes",
        "Stop only matched owned units when graceful guest shutdown is unavailable",
    ),
    list(
        "file-cleanups",
        "List file cleanups",
        "/v1/machine-file-cleanups",
    ),
    id_post(
        "cleanup-files",
        "Clean up files for a process retirement",
        "machine-process-retirements",
        "file-cleanup",
    ),
    list(
        "network-cleanups",
        "List network cleanups",
        "/v1/machine-network-cleanups",
    ),
    id_post(
        "cleanup-network",
        "Clean up network for a file cleanup",
        "machine-file-cleanups",
        "network-cleanup",
    ),
    list(
        "storage-cleanups",
        "List storage cleanups",
        "/v1/machine-storage-cleanups",
    ),
    id_post(
        "cleanup-storage",
        "Clean up storage for a network cleanup",
        "machine-network-cleanups",
        "storage-cleanup",
    ),
    list(
        "account-cleanups",
        "List account cleanups",
        "/v1/machine-account-cleanups",
    ),
    id_post(
        "cleanup-account",
        "Clean up account for a storage cleanup",
        "machine-storage-cleanups",
        "account-cleanup",
    ),
    list(
        "memory-cleanups",
        "List memory cleanups",
        "/v1/machine-memory-cleanups",
    ),
    list(
        "machine-retirements",
        "List machine retirements",
        "/v1/machine-retirements",
    ),
    id_post(
        "retire-machine",
        "Retire a machine from an account cleanup",
        "machine-account-cleanups",
        "retirement",
    ),
    // Artifacts & VMM status
    list("artifacts", "List imported artifacts", "/v1/artifacts"),
    list("imports", "List artifact imports", "/v1/artifacts/imports"),
    list("vmm-status", "Read approved VMM status", "/v1/runtime/vmm"),
];

/// Returns all declarative HTTP-backed verbs (core/storage + base/sealing/verification).
pub(crate) fn all_verbs() -> impl Iterator<Item = &'static Verb> {
    VERBS.iter().chain(crate::verbs_base::BASE_VERBS.iter())
}

/// Names of non-table `host runtime` subcommands handled by [`handlers`].
#[cfg(test)]
pub(crate) const CUSTOM_VERB_NAMES: &[&str] = &[
    "status",
    "release-info",
    "install",
    "prerequisites",
    "launches",
    "observations",
    "storage",
    "network",
    "guest-exec",
    "push-file",
    "push-directory",
    "push-credential",
    "pull-file",
    "pull-directory",
    "import-image",
    "import-kernel",
    "import-vmm",
    "prepare-vmm",
    "verify-vmm",
    "build-image",
    "verify-image",
    "build-kernel",
    "verify-kernel",
    "configure-instance",
    "ssh-known-hosts",
    "gateway",
];

/// Attaches all declarative [`VERBS`] and custom subcommands to `host runtime`.
pub(crate) fn attach_runtime_verbs(mut cmd: Command) -> Command {
    for verb in all_verbs() {
        cmd = cmd.subcommand(build_verb_command(verb));
    }
    handlers::attach_custom_subcommands(cmd)
}

fn build_verb_command(verb: &Verb) -> Command {
    match verb.shape {
        Shape::List { .. } => list_cmd(verb.name, verb.about),
        Shape::Body { input_help, .. } => Command::new(verb.name)
            .about(verb.about)
            .arg(socket_arg())
            .arg(request_id_arg())
            .arg(input_arg(input_help)),
        Shape::BodyGet { .. } => Command::new(verb.name)
            .about(verb.about)
            .arg(socket_arg())
            .arg(request_id_arg())
            .arg(input_arg(DEFAULT_BODY_HELP)),
        Shape::IdGet { value_name, .. } => Command::new(verb.name)
            .about(verb.about)
            .arg(socket_arg())
            .arg(Arg::new("id").required(true).value_name(value_name)),
        Shape::IdPost { force_help, .. } => {
            let cmd = id_post_cmd(verb.name, verb.about, "id");
            match force_help {
                Some(help) => cmd.arg(
                    Arg::new("force")
                        .long("force")
                        .action(ArgAction::SetTrue)
                        .help(help),
                ),
                None => cmd,
            }
        }
        Shape::IdPostInject { .. } => id_post_cmd(verb.name, verb.about, "id"),
    }
}

/// Dispatches any `sw-machined host runtime <name>` subcommand through [`VERBS`] or [`handlers`].
pub(crate) fn dispatch_runtime(name: &str, m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    if let Some(verb) = all_verbs().find(|v| v.name == name) {
        return dispatch_verb(verb, m, ctx);
    }
    if handlers::try_dispatch_custom(name, m, ctx)? {
        return Ok(());
    }
    bail!("unknown host runtime subcommand: {name}")
}

fn dispatch_verb(verb: &Verb, m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    match verb.shape {
        Shape::List { path } | Shape::BodyGet { path } => get_and_print(socket_of(m), path, ctx),
        Shape::Body { path, .. } => {
            let body = read_json_body(m, ctx.stdin)?;
            post_and_print(socket_of(m), path, &body, ctx)
        }
        Shape::IdGet {
            collection, suffix, ..
        } => {
            let id = required_arg(m, "id")?;
            get_and_print(
                socket_of(m),
                &format!("/v1/{collection}/{id}/{suffix}"),
                ctx,
            )
        }
        Shape::IdPost {
            collection,
            suffix,
            force_help,
        } => {
            let id = required_arg(m, "id")?;
            let mut body = read_json_body(m, ctx.stdin)?;
            if force_help.is_some()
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
                &format!("/v1/{collection}/{id}/{suffix}"),
                &body,
                ctx,
            )
        }
        Shape::IdPostInject { target, body_field } => {
            let id = required_arg(m, "id")?;
            let mut body = read_json_body(m, ctx.stdin)?;
            if let Some(obj) = body.as_object_mut() {
                obj.entry(body_field.to_owned())
                    .or_insert_with(|| serde_json::Value::String(id.to_owned()));
            }
            post_and_print(socket_of(m), target, &body, ctx)
        }
    }
}
