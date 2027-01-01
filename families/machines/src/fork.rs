//! Track D's fork (checkpoints-grants-pools.md, "D1 capabilities"): copies of a machine made
//! from one capture, each with its own identity.
//!
//! - **`machine.fork.v1`**, a composite that holds no Lease: the source's own checkpoint
//!   holds its sub-Lease, and each create makes its copy's owner. Its children are a
//!   `machine.checkpoint.v1` of the source unless the caller names a seal, the checkpoint
//!   read, one `machine.create.v1` with `from` for each copy, one
//!   `machine.stage.identity.v1` for each copy once its create succeeded, and the retire of
//!   its own checkpoint unless the caller keeps it or the instance's restore made the copies,
//!   whose storage the capture is the origin of. The copies are made one after another,
//!   so one child at a time is in flight and the journal is the same from run to run. A copy that fails does not undo the
//!   others: the fork waits for every child to settle, then fails naming the child, and its
//!   undo deletes each copy whose create succeeded.
//! - **`machine.stage.identity.v1`**, an idempotent write through the instance's executor:
//!   one command in the copy writes a new `/etc/machine-id`, new SSH host keys where the
//!   image has `sshd`'s keys, and a marker naming the Operation, and does nothing when the
//!   marker names it already: the kernel's rerun after a lost answer runs under the same
//!   Operation, so it finds the marker and leaves the identity the first run gave (F193). The engine gives each copy its own name, hostname and address.
//! - **`machine.fork.undo.v1`**, the fork's compensation: a forced delete of each copy.
//!
//! An instance that hosts managed guests is offered no fork until it serves D2's channel: a
//! copy would carry what the source's credentials stage wrote. A fork there is refused before
//! any effect.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::{OperationContext, RunReply, RunRequest};
use sw_kernel_types::{
    ChildOutcome, Code, Compensation, Composite, Dispatched, EffectCall, EffectError, Pin, Planned,
    Receipt, Reverse, TerminalKind, Undone, WaitPolicy,
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use crate::handlers::{Instances, refused};
use crate::revert::{CheckpointRead, READ, child, machine_arguments, succeeded};
use crate::verb::{Failure, Out, described, of_receipt};
use crate::{RegisterError, name, reason};

pub const FORK: &str = <Compose as sw_verb::Verb>::NAME;
pub const IDENTITY: &str = <Identity as sw_verb::Verb>::NAME;
pub const UNDO: &str = <UndoCompose as sw_verb::Verb>::NAME;

pub use crate::reason::SW_MACHINE_FORK_UNSERVED;

/// Where the identity stage keeps the Operation that last gave the guest its identity.
pub const MARKER: &str = "/etc/forge-identity";

const SHORT: SignedDuration = SignedDuration::from_mins(1);
const IDENTITY_TIMEOUT: SignedDuration = SignedDuration::from_mins(5);

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
struct ForkArguments {
    #[schemars(with = "String")]
    machine: crate::row::MachineRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    instance: Option<crate::row::WireInstanceId>,
    #[schemars(length(min = 1, max = 16))]
    copies: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    checkpoint: Option<String>,
    #[serde(default)]
    keep: bool,
}

/// The fork's output: its copies, its checkpoint and whether it kept it.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
struct Forked {
    #[schemars(schema_with = "sw_verb::schema::object")]
    fork: Value,
}

impl ForkArguments {
    /// The copies once each, in the order asked, without the source.
    fn copies(&self) -> Vec<&str> {
        let mut seen = std::collections::BTreeSet::new();
        self.copies
            .iter()
            .map(String::as_str)
            .filter(|c| *c != self.machine.as_str() && seen.insert(*c))
            .collect()
    }
}

/// The command that gives a copy its own identity under `key`, and prints it. It does nothing
/// but print when the guest's marker is `key` already.
fn identity_script(key: &str) -> String {
    format!(
        r#"set -e
S=; [ "$(id -u)" = 0 ] || S="sudo -n"
if [ "$(cat {MARKER} 2>/dev/null)" != "{key}" ]; then
  $S rm -f /etc/machine-id
  if command -v systemd-machine-id-setup >/dev/null 2>&1; then $S systemd-machine-id-setup >/dev/null; else head -c 16 /dev/urandom | od -An -tx1 | tr -d ' 
' | $S tee /etc/machine-id >/dev/null; fi
  if [ -d /etc/ssh ] && command -v ssh-keygen >/dev/null 2>&1; then $S sh -c 'rm -f /etc/ssh/ssh_host_*; ssh-keygen -A >/dev/null'; echo host-keys new; fi
  echo {key} | $S tee {MARKER} >/dev/null
fi
echo "machine-id $(cat /etc/machine-id)"
echo "hostname $(hostname 2>/dev/null || cat /etc/hostname 2>/dev/null || uname -n)""#
    )
}

/// `machine.stage.identity.v1`.
struct Identity {
    instances: Arc<Instances>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
struct IdentityArguments {
    #[schemars(with = "String")]
    machine: crate::row::MachineRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    instance: Option<crate::row::WireInstanceId>,
}

/// The identity stage's output: the copy's new identity.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
struct Identified {
    #[schemars(schema_with = "sw_verb::schema::object")]
    identity: Value,
}

impl Identity {
    async fn effect(
        &self,
        args: IdentityArguments,
        call: &EffectCall<'_>,
    ) -> Result<Receipt, EffectError> {
        let (id, served, named) = self
            .instances
            .target(&args.machine, args.instance.as_deref())?;
        let executor = served.executor.clone().ok_or_else(|| {
            refused(
                reason::SW_MACHINE_INSTANCE_UNKNOWN,
                format!(
                    "the {id} instance runs no command, so a copy cannot be given its own identity"
                ),
            )
        })?;
        let op = OperationContext::of(call, None);
        // The marker names the Operation, not its attempt: a rerun raises the restart, which
        // the attempt key digests, and must find the marker its first run wrote (F193).
        let request = RunRequest::home(
            named.name.clone(),
            [
                "sh".to_owned(),
                "-c".to_owned(),
                identity_script(&op.attempt.operation.to_string()),
            ],
            IDENTITY_TIMEOUT,
        );
        let output = match executor.run(&op, request).await? {
            RunReply::Ran(session) => session.output().await?,
            RunReply::NotRunning { state } => {
                return Err(refused(
                    crate::build::SW_MACHINE_NOT_RUNNING,
                    format!("{} is {state}, so its identity cannot be set", named.name),
                ));
            }
        };
        if !output.succeeded() {
            return Err(EffectError {
                code: Code::Failed,
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: format!(
                    "the identity command in {} exited {}: {}",
                    named.name,
                    output.status,
                    output.last_error_line()
                ),
                chain: Vec::new(),
                retryable: false,
            });
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let field = |name: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
                .map(str::to_owned)
        };
        let identity = json!({
            "machine": crate::row::canonical_ref(id.as_str(), &named.name),
            "machine_id": field("machine-id"),
            "hostname": field("hostname"),
            "host_keys_new": text.lines().any(|l| l == "host-keys new"),
            "attempt": op.key.as_str(),
        });
        let mut out = Map::new();
        out.insert("identity".into(), identity.clone());
        Ok(Receipt {
            provider: id.to_string(),
            native: identity,
            output: out,
            summary: format!(
                "{} has its own identity: machine ID {}.",
                named.name,
                field("machine-id").unwrap_or_default()
            ),
            resource_generation: None,
        })
    }
}

impl Verb for Identity {
    const NAME: &'static str = "machine.stage.identity.v1";
    type Input = IdentityArguments;
    type Output = Out<Identified>;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(crate::describe::of(Self::NAME))
    }

    async fn run(
        &self,
        args: IdentityArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<Identified>>, Failure> {
        of_receipt(self.effect(args, &call).await?, Out::new)
    }
}

/// The fork's children so far.
fn plan(instances: &Instances, arguments: &Value, dispatched: &[Dispatched]) -> Planned {
    let Ok(args) = serde_json::from_value::<ForkArguments>(arguments.clone()) else {
        return Planned::default();
    };
    // A copy of a machine that hosts a managed guest would carry its credentials: no child,
    // and the fork's own effect refuses it.
    let Ok((_, served, _)) = instances.target(&args.machine, args.instance.as_deref()) else {
        return Planned::default();
    };
    if served.guest.is_some() && !served.channel {
        return Planned::default();
    }
    let source = machine_arguments(&args.machine, args.instance.as_deref());
    let mut children = Vec::new();
    let checkpoint = match &args.checkpoint {
        Some(named) => Some(named.clone()),
        None => {
            children.push(child(
                "checkpoint",
                crate::CHECKPOINT,
                Value::Object(source.clone()),
            ));
            succeeded(dispatched, "checkpoint")
                .and_then(|d| d.operation)
                .map(|op| op.to_string())
        }
    };
    let Some(checkpoint) = checkpoint else {
        return children.into_iter().flatten().collect::<Vec<_>>().into();
    };
    let mut read = source.clone();
    read.insert("checkpoint".into(), json!(checkpoint));
    children.push(child("seal", READ, Value::Object(read)));
    let Some(found) = succeeded(dispatched, "seal").and_then(|d| CheckpointRead::of(&d.output))
    else {
        return children.into_iter().flatten().collect::<Vec<_>>().into();
    };
    // One copy after another: its create, then its identity once the create succeeded, then
    // the next copy. One child at a time keeps a fork's journal the same from run to run. A
    // copy that fails ends the fork once nothing else is in flight, and the copies before it
    // stand for the undo to delete.
    let copies = args.copies();
    let settled = |key: &str| {
        dispatched
            .iter()
            .find(|d| d.key.as_str() == key)
            .and_then(|d| d.settled)
    };
    let mut identities = 0;
    for copy in &copies {
        let create = format!("copy-{copy}");
        children.push(child(
            &create,
            crate::lifecycle::CREATE,
            json!({"machine": copy, "instance": found.instance, "from": found.capture}),
        ));
        match settled(&create) {
            None => break,
            Some(TerminalKind::Succeeded) => {
                let identity = format!("identity-{copy}");
                children.push(child(
                    &identity,
                    IDENTITY,
                    json!({"machine": copy, "instance": found.instance}),
                ));
                match settled(&identity) {
                    None => break,
                    Some(TerminalKind::Succeeded) => identities += 1,
                    Some(_) => {}
                }
            }
            Some(_) => {}
        }
    }
    // Where the instance's restore makes the copies, each copy's storage is a clone of the
    // capture, and the capture cannot be retired while a copy stands: the fork keeps it.
    let keep = args.keep
        || served
            .captures
            .as_ref()
            .is_some_and(|c| c.retains_capture_while_copied());
    if args.checkpoint.is_none() && !keep && identities == copies.len() {
        children.push(child(
            "retire",
            crate::retire::RETIRE,
            json!({"checkpoint": checkpoint}),
        ));
    }
    children.into_iter().flatten().collect::<Vec<_>>().into()
}

fn outcome<'a>(children: &'a [ChildOutcome], key: &str) -> Option<&'a ChildOutcome> {
    children.iter().find(|c| c.key.as_str() == key)
}

/// The fork's own effect: it composes its children's results, or refuses a fork its plan
/// named no child for.
struct Compose {
    instances: Arc<Instances>,
}

impl Compose {
    async fn effect(
        &self,
        args: ForkArguments,
        call: EffectCall<'_>,
    ) -> Result<Receipt, EffectError> {
        let (id, served, _) = self
            .instances
            .target(&args.machine, args.instance.as_deref())?;
        if served.guest.is_some() && !served.channel {
            return Err(refused(
                SW_MACHINE_FORK_UNSERVED,
                format!(
                    "{} hosts managed guests, and a copy would carry what its credentials stage wrote; a fork there waits for brokered access (D2)",
                    id
                ),
            ));
        }
        let read = outcome(call.children, "seal")
            .and_then(|c| CheckpointRead::of(&c.output))
            .ok_or_else(|| {
                refused(
                    crate::export::reason::SW_CHECKPOINT_UNSEALED,
                    "the fork's read found no checkpoint".into(),
                )
            })?;
        let copies: Vec<Value> = args
            .copies()
            .iter()
            .map(|copy| {
                let identity = outcome(call.children, &format!("identity-{copy}"))
                    .and_then(|c| c.output.get("identity"))
                    .cloned()
                    .unwrap_or(Value::Null);
                let state = outcome(call.children, &format!("copy-{copy}"))
                    .and_then(|c| c.output.get("machine"))
                    .and_then(|m| m.get("result"))
                    .and_then(|r| r.get("state"))
                    .cloned()
                    .unwrap_or(Value::Null);
                json!({"machine": copy, "state": state, "identity": identity})
            })
            .collect();
        let retired = outcome(call.children, "retire").is_some();
        let mut output = Map::new();
        output.insert(
            "fork".into(),
            json!({
                "machine": args.machine,
                "checkpoint": read.operation,
                "capture": read.capture,
                "copies": copies,
                "kept": !retired,
                "disk_only": true,
            }),
        );
        Ok(Receipt {
            provider: id.to_string(),
            native: json!({"children": call.children.len()}),
            output,
            summary: format!(
                "{} is forked into {} from checkpoint {}{}. {}",
                args.machine,
                args.copies().join(", "),
                read.operation,
                if retired {
                    ", which is retired"
                } else {
                    ", which is kept"
                },
                crate::revert::DISK_ONLY
            ),
            resource_generation: None,
        })
    }
}

impl Verb for Compose {
    const NAME: &'static str = "machine.fork.v1";
    type Input = ForkArguments;
    type Output = Out<Forked>;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(crate::describe::of(Self::NAME))
    }

    async fn run(
        &self,
        args: ForkArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<Forked>>, Failure> {
        of_receipt(self.effect(args, call).await?, Out::new)
    }
}

/// The fork's compensation: a forced delete of each copy whose create succeeded.
fn reverse_fork(undone: &Undone<'_>) -> Result<Reverse, String> {
    let args: ForkArguments =
        serde_json::from_value(undone.arguments.clone()).map_err(|e| e.to_string())?;
    let made: Vec<&str> = args
        .copies()
        .into_iter()
        .filter(|copy| {
            undone.children.iter().any(|c| {
                c.key.as_str() == format!("copy-{copy}") && c.state == TerminalKind::Succeeded
            })
        })
        .collect();
    if made.is_empty() {
        return Ok(Reverse::NoEffect(format!(
            "the fork of {} made no copy",
            args.machine
        )));
    }
    let instance = undone
        .children
        .iter()
        .find(|c| c.key.as_str() == "seal")
        .and_then(|c| CheckpointRead::of(&c.output))
        .map(|r| r.instance)
        .or_else(|| args.instance.as_deref().map(str::to_owned));
    let mut arguments = Map::new();
    arguments.insert("copies".into(), json!(made));
    if let Some(instance) = instance {
        arguments.insert("instance".into(), json!(instance));
    }
    arguments.insert("compensates".into(), json!(undone.operation.to_string()));
    Ok(Reverse::With(Value::Object(arguments)))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
struct UndoArguments {
    copies: Vec<String>,
    #[serde(default)]
    #[schemars(with = "String")]
    instance: Option<crate::row::WireInstanceId>,
    #[serde(default)]
    #[schemars(with = "String")]
    compensates: Option<String>,
}

/// The undo's output: the copies it deleted and the fork it reverses.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
struct Reversed {
    #[schemars(schema_with = "sw_verb::schema::object")]
    undo: Value,
}

/// The undo's children: a forced delete of each copy.
fn undo_plan(arguments: &Value, _: &[Dispatched]) -> Planned {
    let Ok(args) = serde_json::from_value::<UndoArguments>(arguments.clone()) else {
        return Planned::default();
    };
    args.copies
        .iter()
        .filter_map(|copy| {
            let mut delete = machine_arguments(copy, args.instance.as_deref());
            delete.insert("force".into(), json!(true));
            if let Some(compensates) = &args.compensates {
                delete.insert("compensates".into(), json!(compensates));
            }
            child(
                &format!("delete-{copy}"),
                crate::lifecycle::DELETE,
                Value::Object(delete),
            )
        })
        .collect::<Vec<_>>()
        .into()
}

struct UndoCompose;

impl Verb for UndoCompose {
    const NAME: &'static str = "machine.fork.undo.v1";
    type Input = UndoArguments;
    type Output = Out<Reversed>;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(crate::describe::of(Self::NAME))
    }

    /// The undo's own effect, once its deletes settled. Its receipt names the instance the
    /// arguments name, as written: the empty string when they name none, as the handler wrote
    /// it before it was a verb.
    async fn run(
        &self,
        args: UndoArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<Reversed>>, Failure> {
        let mut output = Map::new();
        output.insert(
            "undo".into(),
            json!({"deleted": args.copies, "compensates": args.compensates}),
        );
        Ok(Ran::new(
            Out::new(output),
            json!({"children": call.children.len()}),
            format!(
                "{} are deleted, reversing the fork.",
                args.copies.join(", ")
            ),
        )
        .provider_as_written(args.instance.as_deref().unwrap_or_default()))
    }
}

/// Registers the fork, its identity stage and its undo.
pub(crate) fn register(
    composer: &mut Composer,
    instances: &Arc<Instances>,
) -> Result<(), RegisterError> {
    let host = instances.host.as_str();
    let identity = Identity {
        instances: instances.clone(),
    };
    composer.capability(sw_verb::complete(
        sw_verb::declare(identity, host).options(|o| {
            o.bulkhead = Some(crate::bulkheads(instances));
            o.leases = vec![
                crate::handlers::machine_lease(instances, IDENTITY_TIMEOUT)
                    .owned()
                    .waiting(),
            ];
            o.bind_machine = Some(crate::resolve::machine_binding(instances));
            o.resource = Some("/machine".into());
            o.timeout = IDENTITY_TIMEOUT;
        }),
    )?);

    composer.capability(sw_verb::complete(
        sw_verb::declare(UndoCompose, host).options(|o| {
            o.timeout = SHORT;
            o.composite = Some(Composite {
                plan: Arc::new(undo_plan),
                policy: WaitPolicy::AllSettled,
                cleanup: None,
            });
        }),
    )?);

    let fork = Compose {
        instances: instances.clone(),
    };
    let compensation = Compensation {
        capability: name(UNDO)?,
        reverse: Arc::new(reverse_fork),
    };
    let planner = instances.clone();
    composer.capability(sw_verb::complete(sw_verb::declare(fork, host).options(
        |o| {
            crate::handlers::machine_resource(o, instances);
            o.timeout = SHORT;
            o.pins = Some(Pin::Holds("/checkpoint".into()));
            o.composite = Some(Composite {
                plan: Arc::new(move |arguments: &Value, dispatched: &[Dispatched]| {
                    plan(&planner, arguments, dispatched)
                }),
                // A copy that fails does not stop the others: the fork waits for every child.
                policy: WaitPolicy::AllSettled,
                cleanup: None,
            });
            o.compensation = Some(compensation);
        },
    ))?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_identity_command_names_its_attempt_and_prints_what_it_set() {
        let script = identity_script("0123abcd");
        assert!(script.contains("!= \"0123abcd\""), "{script}");
        assert!(script.contains("echo 0123abcd | $S tee /etc/forge-identity"));
        assert!(
            script.contains(r#"S="sudo -n""#),
            "a guest whose commands run as a user sets its identity through sudo"
        );
        assert!(script.contains("machine-id $(cat /etc/machine-id)"));
    }
}
