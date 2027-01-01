//! Every failure the machines family raises and every receipt it writes, as its handlers
//! answer today (development-loop-plan.md, "Phase 5"): for each case the code, the reason,
//! the message, the chain and the retry flag of a failure, or a receipt's provider, output,
//! native answer, summary and resource Generation. An output is the value a View folds and a
//! client reads, so a member that turns from null to absent shows here.
//!
//! The handlers are the registry's own, called as the kernel's driver calls them
//! ([`DirectCall`]: the call's provider is the declaration's instance for the arguments, else
//! its provider, the host `local`), first before the daemon opens and then with it open over
//! core's real driver, which seals the checkpoints the reads, the export and the revert need.
//! A receipt that names `fc` or `guest:..` names what its handler resolved, not the call's
//! provider. Operation and daemon IDs are written as placeholders, and the export's temporary
//! directory and its store snapshot's bytes too. The table is tests/failures.json;
//! `SOMEWHERE_SCHEMA_BLESS=1` rewrites it, and a conversion never does.
use crate::golden;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use golden::{Answer, Reply, Worlds};
use golden::{child, policy, ran};
use jiff::Timestamp;
use serde_json::{Value, json};
use sw_compute::ManualClock;
use sw_core::{Composition, Daemon, DriverConfig, Open, Started, driver};
use sw_kernel::{
    CapabilityName, ChildOutcome, Effect, EffectCall, EffectError, Intent, IntentKey, Interacted,
    KernelConfig, OperationId, OperationState, Principal, RngIds, Submitted, Terminal,
    TerminalKind,
};
use sw_verb::snapshot::DirectCall;

/// The Operation every direct call runs under.
fn op() -> OperationId {
    OperationId::from_parts(Timestamp::UNIX_EPOCH, 7)
}

/// The table: each case as the registry's handler answers it.
struct Table<'c> {
    composition: &'c Composition,
    rows: Vec<Value>,
    /// The provider every call runs on, when a scratch run changes it from the
    /// declaration's; never set in the committed table.
    provider: Option<String>,
}

impl Table<'_> {
    async fn call(
        &self,
        capability: &str,
        arguments: Value,
        children: &[ChildOutcome],
    ) -> (String, Result<Interacted, EffectError>) {
        let mut decl = (**self
            .composition
            .registry
            .get(&CapabilityName::new(capability).expect("a name"))
            .unwrap_or_else(|| panic!("{capability} is registered")))
        .clone();
        if let Some(provider) = &self.provider {
            decl.provider = provider.clone();
        }
        let direct = DirectCall::new(&decl, op(), arguments).expect("a call");
        let call = EffectCall {
            children,
            ..direct.call()
        };
        let answer = match &decl.effect {
            Effect::RepeatableRead(h) | Effect::IdempotentWrite(h) | Effect::NonReplayable(h) => {
                // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the handler's answer to a direct call
                tokio::time::timeout(Duration::from_secs(60), h.interact(call, None)).await
            }
            Effect::ReconcilableWrite(h) => {
                // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the handler's answer to a direct call
                tokio::time::timeout(Duration::from_secs(60), h.interact(call, None)).await
            }
        }
        .expect("the handler answers within a minute");
        (direct.provider().to_owned(), answer)
    }

    async fn with(
        &mut self,
        case: &str,
        capability: &str,
        arguments: Value,
        children: &[ChildOutcome],
    ) {
        let (on, answer) = self.call(capability, arguments.clone(), children).await;
        let row = match answer {
            Err(error) => {
                json!({"case": case, "capability": capability, "arguments": arguments, "error": error})
            }
            Ok(Interacted::Done(r)) => {
                json!({"case": case, "capability": capability, "arguments": arguments,
                "call_provider": on,
                "receipt": {
                    "provider": r.provider, "output": r.output, "native": r.native,
                    "summary": r.summary, "resource_generation": r.resource_generation,
                }})
            }
            Ok(other) => panic!("{case}: neither a failure nor a receipt, {other:?}"),
        };
        self.rows.push(row);
    }

    async fn case(&mut self, case: &str, capability: &str, arguments: Value) {
        self.with(case, capability, arguments, &[]).await;
    }

    fn last_failed(&self) -> bool {
        self.rows.last().is_some_and(|r| r.get("error").is_some())
    }

    async fn fail(&mut self, case: &str, capability: &str, arguments: Value) {
        self.case(case, capability, arguments).await;
        assert!(self.last_failed(), "{case}: no failure");
    }

    async fn got(&mut self, case: &str, capability: &str, arguments: Value) {
        self.case(case, capability, arguments).await;
        assert!(
            !self.last_failed(),
            "{case}: no receipt: {:?}",
            self.rows.last()
        );
    }
}

fn intent(key: &str, capability: &str, arguments: Value) -> Intent {
    Intent {
        principal: "example@gate".parse::<Principal>().expect("a principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("a key"),
        capability: CapabilityName::new(capability).expect("a name"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

/// Submits `intent` and waits for it to settle, answering its Operation, which must succeed.
async fn settled(daemon: &Daemon, intent: Intent) -> OperationId {
    ended(daemon, intent, true).await
}

/// Submits `intent` and waits for it to settle, answering its Operation.
async fn ended(daemon: &Daemon, intent: Intent, succeeds: bool) -> OperationId {
    let Submitted::Accepted { operation, .. } = daemon.submit(intent).await.expect("submitted")
    else {
        panic!("not accepted");
    };
    // The driver settles it on its own workers; this task only yields to them.
    for _ in 0..1_000_000 {
        let read = daemon
            .operation(operation)
            .await
            .expect("a read")
            .expect("recorded");
        if read.record.settled() {
            assert_eq!(
                read.record.state == OperationState::Settled(Terminal::Succeeded),
                succeeds,
                "{operation}: {:?}",
                read.record.state
            );
            return operation;
        }
        tokio::task::yield_now().await;
    }
    panic!("{operation} never settled");
}

/// Every Operation and daemon ID in `text` as a placeholder, numbered by first appearance,
/// with the direct calls' own Operation kept apart.
fn scrubbed(text: &str, dir: &str) -> String {
    let text = text.replace(dir, "<dir>");
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    seen.insert(op().to_string(), "<op direct>".into());
    seen.insert(
        OperationId::from_parts(Timestamp::UNIX_EPOCH, 11).to_string(),
        "<op child>".into(),
    );
    let mut out = String::new();
    let mut rest = text.as_str();
    while let Some(at) = rest.find(['o', 'd']) {
        let (head, tail) = rest.split_at(at);
        out.push_str(head);
        let prefix = if tail.starts_with("op_") {
            Some("op")
        } else if tail.starts_with("dmn_") {
            Some("dmn")
        } else {
            None
        };
        match prefix {
            Some(p) if tail.len() >= p.len() + 1 + 26 => {
                let id = &tail[..p.len() + 1 + 26];
                if id[p.len() + 1..].bytes().all(|b| b.is_ascii_alphanumeric()) {
                    let n = seen.len();
                    let name = seen
                        .entry(id.to_owned())
                        .or_insert_with(|| format!("<{p} {n}>"))
                        .clone();
                    out.push_str(&name);
                    rest = &tail[id.len()..];
                    continue;
                }
                out.push_str(&tail[..1]);
                rest = &tail[1..];
            }
            _ => {
                out.push_str(&tail[..1]);
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The guest document of a facts read.
fn facts_document() -> String {
    json!({
        "schema": "sw.session-facts/1",
        "identity": {"hostname": "int-8", "boot_id": "boot-1", "sw_version": "1.2.3"},
        "checkout": {"path": "/home/dev/stack/frontend", "present": true, "branch": "INT-8", "commit": "abc123", "changed": 2},
        "toolchain": [{"name": "java", "login_path": "/usr/bin/java", "process_path": "/usr/bin/java", "version": "21"}, {"name": "none"}],
        "components": [{"name": "mis", "port": 8080, "running": true, "source": {"state": "stale", "reasons": ["moved"]}}, {"name": "fe", "port": 30000, "running": false}],
        "database": {"mode": "slice", "ready": true, "tenant": "", "fetched": "2026-11-01"},
        "readiness": [{"component": "mis", "path": "/health", "status": 503, "ready": false}],
        "configuration": [{"name": "mis.aws_profile", "value": "photos"}, {"name": "aws.profile_present", "value": "false"}],
        "groups": ["identity", "checkout", "toolchain", "listeners", "readiness", "database", "configuration"]
    })
    .to_string()
}

fn exited(status: i32, stdout: &str, stderr: &str) -> Reply {
    Reply::Ran {
        status,
        stdout: stdout.into(),
        stderr: stderr.into(),
    }
}

/// The cases before the daemon opens.
async fn before_the_daemon(t: &mut Table<'_>, worlds: &Worlds) {
    // inventory.observe.v1
    let read = "inventory.observe.v1";
    t.fail("inventory, an unknown member", read, json!({"colour": 1}))
        .await;
    t.fail(
        "inventory poll, an unknown member",
        "inventory.poll.v1",
        json!({"colour": 1}),
    )
    .await;
    t.fail(
        "inventory, the instance not a string",
        read,
        json!({"instance": 7}),
    )
    .await;
    t.case(
        "inventory, a sequence decodes by position",
        read,
        json!(["local"]),
    )
    .await;
    t.fail(
        "inventory, an invalid instance ID",
        read,
        json!({"instance": "Not An ID"}),
    )
    .await;
    t.fail(
        "inventory, an unknown instance",
        read,
        json!({"instance": "nowhere"}),
    )
    .await;
    t.fail(
        "inventory, an instance with no inventory",
        read,
        json!({"instance": "bare"}),
    )
    .await;
    t.got("inventory, the host's", read, json!({})).await;
    t.got("inventory, fc", read, json!({"instance": "fc"}))
        .await;
    worlds.fc.held().complete = false;
    t.fail(
        "inventory, a read not whole",
        read,
        json!({"instance": "fc"}),
    )
    .await;
    worlds.fc.held().complete = true;
    worlds.fc.held().unreadable = true;
    t.fail(
        "inventory, a read that fails",
        read,
        json!({"instance": "fc"}),
    )
    .await;
    worlds.fc.held().unreadable = false;

    // machine.start.v1 and machine.stop.v1
    for (word, cap) in [("start", "machine.start.v1"), ("stop", "machine.stop.v1")] {
        t.fail(&format!("{word}, no machine"), cap, json!({})).await;
        t.fail(
            &format!("{word}, an unknown member"),
            cap,
            json!({"machine": "int-1", "force": true}),
        )
        .await;
        t.fail(
            &format!("{word}, a Generation not a number"),
            cap,
            json!({"machine": "int-1", "resource_generation": "1"}),
        )
        .await;
        t.fail(
            &format!("{word}, an invalid name"),
            cap,
            json!({"machine": "int 1"}),
        )
        .await;
        t.fail(
            &format!("{word}, a name with two slashes"),
            cap,
            json!({"machine": "a/b/c"}),
        )
        .await;
        t.fail(
            &format!("{word}, an unknown kind"),
            cap,
            json!({"machine": "nokind/int-1"}),
        )
        .await;
        t.fail(
            &format!("{word}, another kind's instance"),
            cap,
            json!({"machine": "firecracker/int-1", "instance": "local"}),
        )
        .await;
        t.fail(
            &format!("{word}, an instance that transitions nothing"),
            cap,
            json!({"machine": "bare/int-1"}),
        )
        .await;
        t.fail(
            &format!("{word}, an unlisted machine"),
            cap,
            json!({"machine": "int-404"}),
        )
        .await;
        t.fail(
            &format!("{word}, a broken machine"),
            cap,
            json!({"machine": "test/int-3"}),
        )
        .await;
    }
    t.got(
        "start, a stopped machine on the host",
        "machine.start.v1",
        json!({"machine": "int-1", "resource_generation": 1}),
    )
    .await;
    t.got(
        "start, a running machine",
        "machine.start.v1",
        json!({"machine": "test/int-1"}),
    )
    .await;
    t.got(
        "stop, a running machine",
        "machine.stop.v1",
        json!({"machine": "local/int-1", "instance": "local"}),
    )
    .await;
    t.got(
        "start, on fc by its kind",
        "machine.start.v1",
        json!({"machine": "firecracker/int-7"}),
    )
    .await;
    t.got(
        "stop, on fc by its ID",
        "machine.stop.v1",
        json!({"machine": "fc/int-7"}),
    )
    .await;
    t.got(
        "stop, on fc by the instance",
        "machine.stop.v1",
        json!({"machine": "int-7", "instance": "fc"}),
    )
    .await;

    // machine.checkpoint.v1
    let cp = "machine.checkpoint.v1";
    t.fail("checkpoint, unreadable", cp, json!({"machine": 1}))
        .await;
    t.fail(
        "checkpoint, an instance that captures nothing",
        cp,
        json!({"machine": "bare/int-1"}),
    )
    .await;
    t.fail(
        "checkpoint, a running machine",
        cp,
        json!({"machine": "int-2"}),
    )
    .await;
    t.got(
        "checkpoint, a stopped machine",
        cp,
        json!({"machine": "int-1"}),
    )
    .await;
    t.got("checkpoint, on fc", cp, json!({"machine": "fc/int-7"}))
        .await;

    // machine.adopt.v1
    let adopt = "machine.adopt.v1";
    t.fail(
        "adopt, unreadable",
        adopt,
        json!({"machine": "int-1", "colour": "red"}),
    )
    .await;
    t.fail(
        "adopt, an unlisted machine",
        adopt,
        json!({"machine": "int-404"}),
    )
    .await;
    t.fail(
        "adopt, an instance that keeps no inventory",
        adopt,
        json!({"machine": "bare/int-1"}),
    )
    .await;
    t.fail(
        "adopt, fenced by another daemon",
        adopt,
        json!({"machine": "fenced"}),
    )
    .await;
    t.got(
        "adopt, the host's machine",
        adopt,
        json!({"machine": "int-2", "resource_generation": 1}),
    )
    .await;
    t.got(
        "adopt, on fc",
        adopt,
        json!({"machine": "firecracker/int-8"}),
    )
    .await;

    // machine.checkpoint.read.v1, the export, before the daemon
    t.fail(
        "checkpoint read, no daemon",
        "machine.checkpoint.read.v1",
        json!({"machine": "int-1"}),
    )
    .await;
    t.fail(
        "checkpoint read, unreadable",
        "machine.checkpoint.read.v1",
        json!({"machine": 1}),
    )
    .await;
    t.fail(
        "checkpoint read, nothing named, no daemon",
        "machine.checkpoint.read.v1",
        json!({}),
    )
    .await;
    let export = "machine.checkpoint.export.v1";
    t.fail("export, unreadable", export, json!({"checkpoint": "op_x"}))
        .await;
    t.fail(
        "export, a relative directory",
        export,
        json!({"checkpoint": "op_x", "directory": "exports"}),
    )
    .await;
    t.fail(
        "export, no daemon",
        export,
        json!({"checkpoint": "op_x", "directory": "/var/empty"}),
    )
    .await;
    let import = "machine.checkpoint.import.v1";
    t.fail("import, unreadable", import, json!({"export": 7}))
        .await;
    t.fail(
        "import, a missing export",
        import,
        json!({"export": "/nonexistent/op_x"}),
    )
    .await;

    // machine.stage.revert.v1 and machine.revert.v1
    let stage = "machine.stage.revert.v1";
    t.fail(
        "revert stage, unreadable",
        stage,
        json!({"machine": "int-1"}),
    )
    .await;
    t.fail(
        "revert stage, an instance that captures nothing",
        stage,
        json!({"machine": "bare/int-1", "checkpoint": "op_x", "capture": "c"}),
    )
    .await;
    t.fail(
        "revert stage, a capture it cannot plan",
        stage,
        json!({"machine": "int-1", "checkpoint": "op_x", "capture": "unplanned"}),
    )
    .await;
    t.fail(
        "revert stage, a running machine",
        stage,
        json!({"machine": "int-2", "checkpoint": "op_x", "capture": "capture-1"}),
    )
    .await;
    t.got(
        "revert stage, a stopped machine",
        stage,
        json!({"machine": "int-1", "checkpoint": "op_x", "capture": "capture-1"}),
    )
    .await;
    t.got(
        "revert stage, on fc",
        stage,
        json!({"machine": "firecracker/int-7", "checkpoint": "op_x", "capture": "capture-1"}),
    )
    .await;
    let revert = "machine.revert.v1";
    t.fail("revert, unreadable", revert, json!({"checkpoint": "op_x"}))
        .await;
    t.fail("revert, no read child", revert, json!({"machine": "int-1"}))
        .await;
    let read = |instance: &str, state: &str| json!({"checkpoint": {"operation": "op_x", "machine": "int-1", "instance": instance, "resource": "test/int-1", "capture": "capture-1", "boundary": "b", "state": state}});
    let seal = child(
        "seal",
        "machine.checkpoint.read.v1",
        TerminalKind::Succeeded,
        read("local", "stopped"),
    );
    let reverted = child(
        "revert",
        stage,
        TerminalKind::Succeeded,
        json!({"machine": {"state": "stopped"}}),
    );
    let started = child(
        "start",
        "machine.start.v1",
        TerminalKind::Succeeded,
        json!({"machine": {"state": "running"}}),
    );
    t.with(
        "revert, a stopped machine",
        revert,
        json!({"machine": "int-1"}),
        &[seal.clone(), reverted.clone()],
    )
    .await;
    t.with(
        "revert, started, reversing an Operation",
        revert,
        json!({"machine": "int-1", "start": true, "compensates": "op_y"}),
        &[seal, reverted, started],
    )
    .await;
    let fc_seal = child(
        "seal",
        "machine.checkpoint.read.v1",
        TerminalKind::Succeeded,
        read("fc", "running"),
    );
    t.with(
        "revert, fc's read and nothing else",
        revert,
        json!({"machine": "fc/int-7"}),
        &[fc_seal],
    )
    .await;
    // A seal child whose read names an empty instance: the receipt names it as it is.
    let empty_seal = child(
        "seal",
        "machine.checkpoint.read.v1",
        TerminalKind::Succeeded,
        read("", "stopped"),
    );
    t.with(
        "revert, a read that names an empty instance",
        revert,
        json!({"machine": "int-1"}),
        &[empty_seal],
    )
    .await;

    // machine.stage.retire.v1 and machine.checkpoint.retire.v1
    let stage = "machine.stage.retire.v1";
    t.fail(
        "retire stage, unreadable",
        stage,
        json!({"checkpoint": "op_x"}),
    )
    .await;
    t.fail(
        "retire stage, an instance that holds no captures",
        stage,
        json!({"checkpoint": "op_x", "machine": "bare/int-1", "capture": "c"}),
    )
    .await;
    t.fail(
        "retire stage, a capture it cannot plan",
        stage,
        json!({"checkpoint": "op_x", "machine": "int-1", "capture": "unplanned"}),
    )
    .await;
    t.got(
        "retire stage, a capture",
        stage,
        json!({"checkpoint": "op_x", "machine": "int-1", "capture": "capture-1"}),
    )
    .await;
    t.got(
        "retire stage, on fc",
        stage,
        json!({"checkpoint": "op_x", "machine": "int-7", "instance": "fc", "capture": "capture-2"}),
    )
    .await;
    let retire = "machine.checkpoint.retire.v1";
    t.fail("retire, unreadable", retire, json!({})).await;
    t.got(
        "retire, no stage child",
        retire,
        json!({"checkpoint": "op_x"}),
    )
    .await;
    let retired = child(
        "retire",
        stage,
        TerminalKind::Succeeded,
        json!({"retire": {"checkpoint": "op_x", "removed": true}}),
    );
    t.with(
        "retire, its stage's result",
        retire,
        json!({"checkpoint": "op_x"}),
        &[retired],
    )
    .await;

    // machine.stage.identity.v1, machine.fork.v1 and machine.fork.undo.v1
    let identity = "machine.stage.identity.v1";
    t.fail(
        "identity, unreadable",
        identity,
        json!({"machine": "int-2", "copies": []}),
    )
    .await;
    t.fail(
        "identity, an instance that runs no command",
        identity,
        json!({"machine": "bare/int-1"}),
    )
    .await;
    t.fail(
        "identity, a stopped copy",
        identity,
        json!({"machine": "int-1"}),
    )
    .await;
    t.fail(
        "identity, an unlisted copy",
        identity,
        json!({"machine": "int-404"}),
    )
    .await;
    worlds.local.held().script = vec![(
        "forge-identity".into(),
        exited(4, "", "sudo: a password is required\n"),
    )];
    t.fail(
        "identity, the command fails",
        identity,
        json!({"machine": "int-2"}),
    )
    .await;
    worlds.local.held().script = vec![(
        "forge-identity".into(),
        ran("host-keys new\nmachine-id 0123abcd\nhostname int-2\n"),
    )];
    t.got(
        "identity, a running copy",
        identity,
        json!({"machine": "int-2"}),
    )
    .await;
    worlds.local.held().script = vec![("forge-identity".into(), ran("machine-id \n"))];
    t.got(
        "identity, keys kept and no hostname",
        identity,
        json!({"machine": "test/int-2"}),
    )
    .await;
    worlds.local.held().script.clear();
    let fork = "machine.fork.v1";
    t.fail("fork, unreadable", fork, json!({"machine": "int-1"}))
        .await;
    t.fail(
        "fork, an unknown instance",
        fork,
        json!({"machine": "int-1", "instance": "nowhere", "copies": ["a"]}),
    )
    .await;
    t.fail(
        "fork, a managed guest with no channel",
        fork,
        json!({"machine": "fc/int-7", "copies": ["a"]}),
    )
    .await;
    t.fail(
        "fork, no read child",
        fork,
        json!({"machine": "int-1", "copies": ["a"]}),
    )
    .await;
    let seal = child(
        "seal",
        "machine.checkpoint.read.v1",
        TerminalKind::Succeeded,
        read("local", "stopped"),
    );
    let made = child(
        "copy-a",
        "machine.create.v1",
        TerminalKind::Succeeded,
        json!({"machine": {"result": {"state": "running"}}}),
    );
    let identity_a = child(
        "identity-a",
        identity,
        TerminalKind::Succeeded,
        json!({"identity": {"machine": "test/a", "machine_id": "1"}}),
    );
    let failed_b = child(
        "copy-b",
        "machine.create.v1",
        TerminalKind::Failed,
        json!({}),
    );
    let retired = child(
        "retire",
        "machine.checkpoint.retire.v1",
        TerminalKind::Succeeded,
        json!({}),
    );
    t.with(
        "fork, copies kept",
        fork,
        json!({"machine": "int-1", "copies": ["a", "b", "a", "int-1"], "keep": true}),
        &[seal.clone(), made.clone(), identity_a.clone(), failed_b],
    )
    .await;
    t.with(
        "fork, its checkpoint retired",
        fork,
        json!({"machine": "int-1", "copies": ["a"]}),
        &[seal, made, identity_a, retired],
    )
    .await;
    let undo = "machine.fork.undo.v1";
    t.fail("fork undo, unreadable", undo, json!({})).await;
    t.got(
        "fork undo, with its instance",
        undo,
        json!({"copies": ["a", "b"], "instance": "local", "compensates": "op_y"}),
    )
    .await;
    t.got(
        "fork undo, with no instance",
        undo,
        json!({"copies": ["a"]}),
    )
    .await;
    t.got(
        "fork undo, a null instance",
        undo,
        json!({"copies": ["a"], "instance": null}),
    )
    .await;
    t.fail(
        "fork undo, a member it does not name",
        undo,
        json!({"copies": ["a"], "extra": 1}),
    )
    .await;
}

/// The lifecycle: the parents' own effects, every stage and the delete.
async fn the_lifecycle(t: &mut Table<'_>, worlds: &Worlds) {
    for (word, cap) in [
        ("create", "machine.create.v1"),
        ("provision", "machine.provision.v1"),
        ("refresh", "machine.refresh.v1"),
    ] {
        t.fail(
            &format!("{word}, no machine"),
            cap,
            json!({"branch": "INT-1"}),
        )
        .await;
        t.fail(
            &format!("{word}, a member not in the request"),
            cap,
            json!({"machine": "int-9", "colour": "red"}),
        )
        .await;
        t.fail(
            &format!("{word}, a member of the wrong type"),
            cap,
            json!({"machine": "int-9", "offline": "yes"}),
        )
        .await;
        t.fail(
            &format!("{word}, dry run not a flag"),
            cap,
            json!({"machine": "int-9", "dry_run": 1}),
        )
        .await;
        t.fail(
            &format!("{word}, an instance with no lifecycle"),
            cap,
            json!({"machine": "bare/int-9"}),
        )
        .await;
        t.fail(
            &format!("{word}, an invalid name"),
            cap,
            json!({"machine": "int 9"}),
        )
        .await;
        t.case(
            &format!("{word}, on the host's verbs, a dry run"),
            cap,
            json!({"machine": "int-9", "dry_run": true}),
        )
        .await;
        t.case(
            &format!("{word}, on the host's verbs, with ticket members"),
            cap,
            json!({"machine": "int-9", "branch": "INT-9"}),
        )
        .await;
        t.got(
            &format!("{word}, on fc, a dry run"),
            cap,
            json!({"machine": "fc/int-9", "branch": "INT-9", "dry_run": true}),
        )
        .await;
        t.got(
            &format!("{word}, on fc, no child yet"),
            cap,
            json!({"machine": "firecracker/int-9"}),
        )
        .await;
    }
    let kids = [
        child(
            "machine",
            "machine.stage.machine.v1",
            TerminalKind::Succeeded,
            json!({"stage": {"stage": "machine", "ran": true, "result": {"machine": "int-9", "state": "running", "repositories": ["a"], "empty": "", "none": null}}}),
        ),
        child(
            "database",
            "machine.stage.database.v1",
            TerminalKind::Succeeded,
            json!({"stage": {"stage": "database", "ran": false, "result": {"repositories": ["b"], "provisioned": false}}}),
        ),
        child(
            "start",
            "machine.start.v1",
            TerminalKind::Succeeded,
            json!({"machine": {"changed": true, "state": "running"}}),
        ),
    ];
    t.with(
        "create, its children's results",
        "machine.create.v1",
        json!({"machine": "fc/int-9", "branch": "INT-9", "offline": true}),
        &kids,
    )
    .await;
    t.with(
        "provision, no branch",
        "machine.provision.v1",
        json!({"machine": "int-8", "instance": "fc"}),
        &kids[1..],
    )
    .await;
    let refresh_kids = [
        child(
            "stop",
            "machine.stop.v1",
            TerminalKind::Succeeded,
            json!({"machine": {"changed": true, "state": "stopped"}}),
        ),
        child(
            "checkpoint",
            "machine.checkpoint.v1",
            TerminalKind::Succeeded,
            json!({"machine": {"state": "stopped"}}),
        ),
        child(
            "repositories",
            "machine.stage.repositories.v1",
            TerminalKind::Succeeded,
            json!({"stage": {"stage": "repositories", "ran": true, "result": {"repositories": ["frontend"]}}}),
        ),
    ];
    t.with(
        "refresh, refresh_db with its checkpoint",
        "machine.refresh.v1",
        json!({"machine": "fc/int-8", "refresh_db": true, "branch": "main"}),
        &refresh_kids,
    )
    .await;

    // The stages.
    for stage in [
        "machine",
        "database",
        "credentials",
        "companion",
        "repositories",
        "build",
        "stack",
        "services",
        "base",
    ] {
        let cap = format!("machine.stage.{stage}.v1");
        t.fail(
            &format!("stage {stage}, no operation"),
            &cap,
            json!({"machine": "fc/int-8"}),
        )
        .await;
        t.fail(
            &format!("stage {stage}, an unknown operation"),
            &cap,
            json!({"machine": "fc/int-8", "operation": "destroy"}),
        )
        .await;
        t.fail(
            &format!("stage {stage}, an instance with no lifecycle"),
            &cap,
            json!({"machine": "bare/int-8", "operation": "provision"}),
        )
        .await;
        t.case(
            &format!("stage {stage}, on the host's verbs"),
            &cap,
            json!({"machine": "int-9", "operation": "create"}),
        )
        .await;
        t.case(
            &format!("stage {stage}, provision on the host's verbs"),
            &cap,
            json!({"machine": "int-9", "operation": "provision"}),
        )
        .await;
        t.got(
            &format!("stage {stage}, provision on fc"),
            &cap,
            json!({"machine": "fc/int-8", "operation": "provision", "branch": "INT-8"}),
        )
        .await;
        worlds.fc.held().stage_fails = true;
        t.fail(
            &format!("stage {stage}, provision on fc that fails"),
            &cap,
            json!({"machine": "fc/int-8", "operation": "provision"}),
        )
        .await;
        worlds.fc.held().stage_fails = false;
    }
    let machine = "machine.stage.machine.v1";
    t.fail(
        "machine stage, a create on fc over a machine it holds",
        machine,
        json!({"machine": "fc/int-8", "operation": "create", "branch": "INT-8"}),
    )
    .await;
    t.got(
        "machine stage, a create on fc",
        machine,
        json!({"machine": "fc/int-10", "operation": "create", "branch": "INT-10"}),
    )
    .await;
    worlds.fc.held().answer = Answer::Fails;
    t.fail(
        "machine stage, fc's absence check fails",
        machine,
        json!({"machine": "fc/int-11", "operation": "create"}),
    )
    .await;
    worlds.fc.held().answer = Answer::Kept;
    t.fail(
        "machine stage, the host's verbs over a listed machine",
        machine,
        json!({"machine": "int-1", "operation": "create"}),
    )
    .await;
    t.fail(
        "machine stage, the host's verbs with too much memory",
        machine,
        json!({"machine": "int-9", "operation": "create", "memory_mib": 100000}),
    )
    .await;
    t.fail(
        "machine stage, the host's verbs from a capture it cannot plan",
        machine,
        json!({"machine": "int-9", "operation": "create", "from": "unplanned"}),
    )
    .await;
    t.got(
        "machine stage, the host's verbs from a capture",
        machine,
        json!({"machine": "int-12", "operation": "create", "from": "capture-1"}),
    )
    .await;
    t.got(
        "machine stage, a create on the host's verbs",
        machine,
        json!({"machine": "int-9", "operation": "create", "memory_mib": 2048}),
    )
    .await;
    t.got(
        "machine stage, the same attempt again",
        machine,
        json!({"machine": "int-9", "operation": "create"}),
    )
    .await;

    t.fail(
        "machine stage, plain's verbs from a capture",
        machine,
        json!({"machine": "plain/int-21", "operation": "create", "from": "capture-1"}),
    )
    .await;
    t.fail(
        "machine stage, plain's channel cannot be made",
        machine,
        json!({"machine": "plain/nochannel", "operation": "create"}),
    )
    .await;
    t.got(
        "machine stage, a create on plain with its channel",
        machine,
        json!({"machine": "plain/int-21", "operation": "create"}),
    )
    .await;
    worlds.local.held().complete = false;
    t.fail(
        "machine stage, the host's read not whole",
        machine,
        json!({"machine": "int-30", "operation": "create"}),
    )
    .await;
    worlds.local.held().complete = true;
    t.fail(
        "checkpoint, plain captures nothing",
        "machine.checkpoint.v1",
        json!({"machine": "plain/int-20"}),
    )
    .await;
    t.got(
        "start, plain's machine",
        "machine.start.v1",
        json!({"machine": "plain/int-20"}),
    )
    .await;

    // machine.delete.v1
    let delete = "machine.delete.v1";
    t.fail(
        "delete, unreadable",
        delete,
        json!({"machine": "int-1", "force": "yes"}),
    )
    .await;
    t.fail(
        "delete, an instance that deletes nothing",
        delete,
        json!({"machine": "bare/int-1"}),
    )
    .await;
    t.fail(
        "delete, an unlisted machine",
        delete,
        json!({"machine": "int-404"}),
    )
    .await;
    t.fail(
        "delete, a running machine without force",
        delete,
        json!({"machine": "int-2"}),
    )
    .await;
    t.got(
        "delete, a stopped machine",
        delete,
        json!({"machine": "int-9"}),
    )
    .await;
    t.case(
        "delete, a machine whose word is broken",
        delete,
        json!({"machine": "test/int-3", "compensates": "op_y"}),
    )
    .await;
    t.got(
        "delete, a running machine with force",
        delete,
        json!({"machine": "int-2", "force": true}),
    )
    .await;
    worlds.local.held().unreadable = true;
    t.fail(
        "delete, a read that fails",
        delete,
        json!({"machine": "int-1"}),
    )
    .await;
    worlds.local.held().unreadable = false;
    t.fail(
        "delete, fc's program refuses a running machine",
        delete,
        json!({"machine": "fc/int-8"}),
    )
    .await;
    t.got(
        "delete, fc's program with force",
        delete,
        json!({"machine": "fc/int-10", "force": true, "compensates": "op_y"}),
    )
    .await;
    t.got(
        "delete, fc's program over a machine already gone",
        delete,
        json!({"machine": "fc/int-404"}),
    )
    .await;
}

/// The readiness checks and the guest reads and runs.
async fn the_reads(t: &mut Table<'_>, worlds: &Worlds) {
    let check = "readiness.check.machine.v1";
    t.fail("readiness, unreadable", check, json!({})).await;
    t.fail(
        "readiness, an unknown instance",
        check,
        json!({"instance": "nowhere"}),
    )
    .await;
    t.fail(
        "readiness, an instance with no checklist",
        check,
        json!({"instance": "local"}),
    )
    .await;
    t.got(
        "readiness, bare: one holds, one fails to run",
        check,
        json!({"instance": "bare"}),
    )
    .await;
    worlds.fc.held().holding = ["fc-runtime".to_owned(), "fc-disk".to_owned()].into();
    t.got(
        "readiness, fc's kind and program",
        check,
        json!({"instance": "fc"}),
    )
    .await;
    worlds.bare.held().holding = ["bare-runtime".to_owned()].into();
    t.got(
        "readiness, bare: the runtime holds",
        check,
        json!({"instance": "bare"}),
    )
    .await;

    let facts = "facts.observe.v1";
    t.fail(
        "facts, unreadable",
        facts,
        json!({"machine": "fc/int-8", "fields": ["everything"]}),
    )
    .await;
    t.fail(
        "facts, a repository that is not a guest path",
        facts,
        json!({"machine": "fc/int-8", "repo": "../etc"}),
    )
    .await;
    t.fail(
        "facts, an instance with no guest",
        facts,
        json!({"machine": "int-2"}),
    )
    .await;
    t.fail(
        "facts, an unlisted machine",
        facts,
        json!({"machine": "fc/int-404"}),
    )
    .await;
    worlds.fc.held().complete = false;
    t.fail(
        "facts, a machine not in a part read",
        facts,
        json!({"machine": "fc/int-404"}),
    )
    .await;
    worlds.fc.held().complete = true;
    t.got(
        "facts, a machine at rest",
        facts,
        json!({"machine": "fc/int-7"}),
    )
    .await;
    worlds.fc.held().script = vec![("sw-facts".into(), ran(&facts_document()))];
    t.got(
        "facts, every group",
        facts,
        json!({"machine": "firecracker/int-8"}),
    )
    .await;
    t.got(
        "facts, a repository's checkout",
        facts,
        json!({"machine": "fc/int-8", "repo": "frontend", "fields": ["checkout"]}),
    )
    .await;
    t.got("facts, a repository and other groups", facts, json!({"machine": "int-8", "instance": "fc", "repo": "frontend", "fields": ["identity", "toolchain", "listeners"]})).await;
    worlds.fc.held().script = vec![
        ("sw-facts".into(), ran(&json!({"schema": "sw.session-facts/1", "identity": {"hostname": "h"}, "checkout": {"path": "p", "present": false}}).to_string())),
    ];
    t.got(
        "facts, a guest returning partial groups",
        facts,
        json!({"machine": "fc/int-8", "repo": "frontend", "fields": ["readiness", "checkout"]}),
    )
    .await;
    worlds.fc.held().script = vec![("sw-facts".into(), exited(1, "", "boom\n"))];
    t.got(
        "facts, the command fails",
        facts,
        json!({"machine": "fc/int-8", "fields": ["database"]}),
    )
    .await;
    worlds.fc.held().script = vec![("sw-facts".into(), ran("{\"schema\": \"other\"}"))];
    t.got(
        "facts, not a facts document",
        facts,
        json!({"machine": "fc/int-8"}),
    )
    .await;
    worlds.fc.held().script = vec![(
        "sw-facts".into(),
        Reply::Fails("no route to the guest".into()),
    )];
    t.got(
        "facts, the guest path fails",
        facts,
        json!({"machine": "fc/int-8"}),
    )
    .await;

    let network = "diagnosis.network.v1";
    t.fail("network, unreadable", network, json!({"subject": "x"}))
        .await;
    t.got("network, the host", network, json!({})).await;
    t.got(
        "network, a machine",
        network,
        json!({"machine": "fc/int-8"}),
    )
    .await;

    let plan = "build.plan.v1";
    t.fail(
        "plan, unreadable",
        plan,
        json!({"machine": "fc/int-8", "component": 7}),
    )
    .await;
    t.fail("plan, no machine", plan, json!({"component": "mis"}))
        .await;
    t.fail(
        "plan, an instance with no guest",
        plan,
        json!({"machine": "int-2", "component": "mis"}),
    )
    .await;
    t.fail("plan, no component", plan, json!({"machine": "fc/int-8"}))
        .await;
    t.fail(
        "plan, an option for a component",
        plan,
        json!({"machine": "fc/int-8", "component": "--all"}),
    )
    .await;
    worlds.fc.held().script = vec![(
        "--plan".into(),
        exited(1, "", "SW_STACK_COMPONENT_INVALID: no such component\n"),
    )];
    t.fail(
        "plan, a component the stack does not build",
        plan,
        json!({"machine": "fc/int-8", "component": "nothing"}),
    )
    .await;
    let document = json!({"schema": "sw.build-plan/1", "missing": ["jdk"], "limits": {"cpus": 4}, "steps": [{"component": "api", "reason": "changed"}, {"argv": ["x"]}]});
    worlds.fc.held().script = vec![("--plan".into(), ran(&document.to_string()))];
    t.got(
        "plan, a plan",
        plan,
        json!({"machine": "fc/int-8", "component": "api", "offline": true, "only": true}),
    )
    .await;
    worlds.fc.held().script = vec![("--plan".into(), ran("{\"schema\": \"sw.build-plan/0\"}"))];
    t.got(
        "plan, not a plan document",
        plan,
        json!({"machine": "fc/int-8", "component": "api"}),
    )
    .await;
    t.got(
        "plan, a machine at rest",
        plan,
        json!({"machine": "fc/int-7", "component": "api"}),
    )
    .await;
    let records = "build.records.observe.v1";
    t.fail(
        "records, unreadable",
        records,
        json!({"machine": "fc/int-8", "component": 1}),
    )
    .await;
    let builds = json!({"records": [{"name": "api", "class": "maven", "exit_code": 1, "failure": "compile", "reason": "x", "log_tail": "...", "log": "/l"}, {"name": "web", "failure": ""}]});
    worlds.fc.held().script = vec![("sw-build-records".into(), ran(&builds.to_string()))];
    t.got(
        "records, two builds",
        records,
        json!({"machine": "fc/int-8"}),
    )
    .await;
    worlds.fc.held().script = vec![("sw-build-records".into(), exited(1, "", "x\n"))];
    t.got(
        "records, probe fails",
        records,
        json!({"machine": "fc/int-8"}),
    )
    .await;

    let run = "build.run.v1";
    t.fail(
        "run, unreadable",
        run,
        json!({"machine": "fc/int-8", "args": "x"}),
    )
    .await;
    t.fail("run, no component", run, json!({"machine": "fc/int-8"}))
        .await;
    t.fail(
        "run, a path for a component",
        run,
        json!({"machine": "fc/int-8", "component": "a/b"}),
    )
    .await;
    t.fail(
        "run, a repository that is not a guest path",
        run,
        json!({"machine": "fc/int-8", "component": "api", "repository": "/etc"}),
    )
    .await;
    t.fail(
        "run, a machine at rest",
        run,
        json!({"machine": "fc/int-7", "component": "api"}),
    )
    .await;
    worlds.fc.held().script = vec![
        ("rev-parse".into(), ran("abc123\n")),
        ("status --porcelain".into(), ran(" M a\0?? b\0")),
        ("sw-build-records".into(), ran(&builds.to_string())),
        ("sw-build-run api".into(), exited(0, "built\n", "")),
    ];
    t.got("run, a build that passes with its inputs", run, json!({"machine": "fc/int-8", "component": "api", "repository": "services/api", "offline": true})).await;
    worlds.fc.held().script = vec![
        (
            "sw-build-run web".into(),
            exited(2, &"x".repeat(900), "error: SW_BUILD_FAILED\n"),
        ),
        ("sw-build-records".into(), exited(1, "", "")),
    ];
    t.got(
        "run, a build that fails with no repository",
        run,
        json!({"machine": "fc/int-8", "component": "web", "only": true}),
    )
    .await;
    let test = "test.run.v1";
    t.fail(
        "test, no script",
        test,
        json!({"machine": "fc/int-8", "repository": "frontend"}),
    )
    .await;
    t.fail(
        "test, a script with spaces",
        test,
        json!({"machine": "fc/int-8", "repository": "frontend", "script": "a b"}),
    )
    .await;
    t.fail(
        "test, an option for a script",
        test,
        json!({"machine": "fc/int-8", "repository": "frontend", "script": "--x"}),
    )
    .await;
    t.fail(
        "test, no repository",
        test,
        json!({"machine": "fc/int-8", "script": "test"}),
    )
    .await;
    worlds.fc.held().script = vec![
        ("rev-parse".into(), ran("abc123\n")),
        ("status --porcelain".into(), ran("")),
        ("forge-test".into(), exited(0, "ok\n", "")),
    ];
    t.got("test, a script that passes", test, json!({"machine": "fc/int-8", "repository": "frontend", "script": "test", "args": ["--run"]})).await;
    worlds.fc.held().script = vec![
        (
            "rev-parse".into(),
            exited(128, "", "fatal: not a git repository\n"),
        ),
        ("forge-test".into(), exited(1, "", "1 failed\n")),
    ];
    t.got(
        "test, a script that fails, inputs unread",
        test,
        json!({"machine": "fc/int-8", "repository": "frontend", "script": "lint"}),
    )
    .await;
    worlds.fc.held().script.clear();

    let sweep = "machine.idle-sweep.v1";
    t.fail("sweep, no instance", sweep, json!({})).await;
    t.fail(
        "sweep, the instance not a string",
        sweep,
        json!({"instance": 7}),
    )
    .await;
    t.fail("sweep, no daemon", sweep, json!({"instance": "local"}))
        .await;
    t.fail(
        "sweep, an empty instance, no daemon",
        sweep,
        json!({"instance": ""}),
    )
    .await;
    t.fail(
        "sweep, a member it does not name, no daemon",
        sweep,
        json!({"instance": "local", "extra": 1}),
    )
    .await;
    t.fail("sweep, arguments not an object", sweep, json!(["local"]))
        .await;
}

/// The cases once the daemon is open: the reads of seals and Views, the export and the
/// import.
async fn with_the_daemon(
    t: &mut Table<'_>,
    worlds: &Worlds,
    daemon: &Daemon,
    dir: &std::path::Path,
) {
    let checkpoint = settled(
        daemon,
        intent(
            "checkpoint-1",
            "machine.checkpoint.v1",
            json!({"machine": "test/int-1", "instance": "local", "resource_generation": 1}),
        ),
    )
    .await
    .to_string();
    let fc = settled(
        daemon,
        intent(
            "checkpoint-fc",
            "machine.checkpoint.v1",
            json!({"machine": "fc/int-7", "resource_generation": 1}),
        ),
    )
    .await
    .to_string();
    let refused = ended(
        daemon,
        intent(
            "checkpoint-running",
            "machine.checkpoint.v1",
            json!({"machine": "test/int-2", "resource_generation": 1}),
        ),
        false,
    )
    .await
    .to_string();
    let stop = settled(
        daemon,
        intent(
            "stop-8",
            "machine.stop.v1",
            json!({"machine": "fc/int-8", "resource_generation": 1}),
        ),
    )
    .await
    .to_string();
    let read = "machine.checkpoint.read.v1";
    t.fail("checkpoint read, nothing named", read, json!({}))
        .await;
    t.fail(
        "checkpoint read, a checkpoint that sealed nothing",
        read,
        json!({"checkpoint": refused}),
    )
    .await;
    t.fail(
        "checkpoint read, an Operation of another capability",
        read,
        json!({"checkpoint": stop}),
    )
    .await;
    worlds.fc.held().unsealable = true;
    t.fail(
        "checkpoint read, a seal its instance reads no capture in",
        read,
        json!({"checkpoint": fc, "machine": "fc/int-7"}),
    )
    .await;
    worlds.fc.held().unsealable = false;
    t.fail(
        "checkpoint read, no seal of the machine",
        read,
        json!({"machine": "int-2"}),
    )
    .await;
    t.fail(
        "checkpoint read, not an Operation",
        read,
        json!({"checkpoint": "op_x"}),
    )
    .await;
    t.fail(
        "checkpoint read, an Operation this daemon lacks",
        read,
        json!({"checkpoint": op().to_string()}),
    )
    .await;
    t.fail(
        "checkpoint read, a seal of another machine",
        read,
        json!({"checkpoint": checkpoint, "machine": "int-2"}),
    )
    .await;
    t.fail(
        "checkpoint read, an instance with no captures",
        read,
        json!({"checkpoint": checkpoint, "machine": "bare/int-1"}),
    )
    .await;
    t.got(
        "checkpoint read, the machine's last seal",
        read,
        json!({"machine": "test/int-1"}),
    )
    .await;
    t.got(
        "checkpoint read, by its Operation",
        read,
        json!({"checkpoint": checkpoint}),
    )
    .await;
    t.got(
        "checkpoint read, fc's by its Operation",
        read,
        json!({"checkpoint": fc, "machine": "firecracker/int-7"}),
    )
    .await;

    let export = "machine.checkpoint.export.v1";
    let into = dir.join("exports");
    std::fs::create_dir_all(&into).expect("the exports directory");
    let into = into.display().to_string();
    t.fail(
        "export, not an Operation",
        export,
        json!({"checkpoint": "op_x", "directory": into}),
    )
    .await;
    t.got(
        "export, the local seal",
        export,
        json!({"checkpoint": checkpoint, "directory": into}),
    )
    .await;
    t.got(
        "export, again",
        export,
        json!({"checkpoint": checkpoint, "directory": into}),
    )
    .await;
    t.got(
        "export, fc's seal",
        export,
        json!({"checkpoint": fc, "directory": into}),
    )
    .await;
    let import = "machine.checkpoint.import.v1";
    let exported = format!("{into}/{checkpoint}");
    t.fail(
        "import, an unknown instance",
        import,
        json!({"export": exported, "instance": "nowhere"}),
    )
    .await;
    t.fail(
        "import, another kind",
        import,
        json!({"export": exported, "instance": "fc"}),
    )
    .await;
    t.got(
        "import, into the host's",
        import,
        json!({"export": exported}),
    )
    .await;
    std::fs::write(format!("{exported}/capture.bin"), b"changed").expect("written");
    t.fail(
        "import, a damaged export",
        import,
        json!({"export": exported}),
    )
    .await;
    t.fail(
        "export, an earlier export damaged",
        export,
        json!({"checkpoint": checkpoint, "directory": into}),
    )
    .await;

    t.got(
        "network, with the daemon and no Views",
        "diagnosis.network.v1",
        json!({"machine": "fc/int-8"}),
    )
    .await;
    let sweep = "machine.idle-sweep.v1";
    t.got(
        "sweep, the machines View unread",
        sweep,
        json!({"instance": "local"}),
    )
    .await;
    // Admission lets the instance be empty, and the receipt names it as it is.
    t.got(
        "sweep, an empty instance, the machines View unread",
        sweep,
        json!({"instance": ""}),
    )
    .await;

    let reap = sw_family_machines::reap::REAP;
    t.fail(
        "reap, invalid reap_action",
        reap,
        json!({
            "machine": "test/int-2",
            "owner_daemon": "dmn_laptop",
            "lease_until": "2026-11-07T08:00:00Z",
            "reap_action": "destroy",
            "account_scope": "sha256:scope-a"
        }),
    )
    .await;
    t.fail(
        "reap, unmanaged machine refused",
        reap,
        json!({
            "machine": "test/int-2",
            "owner_daemon": "dmn_laptop",
            "lease_until": "2026-11-07T08:00:00Z",
            "reap_action": "delete",
            "account_scope": "sha256:scope-a",
            "resource_generation": 1
        }),
    )
    .await;
    {
        let mut held = worlds.local.held();
        held.machines
            .insert("orphan-1".into(), ("running".into(), 1));
        held.metadata.insert(
            "orphan-1".into(),
            BTreeMap::from([
                ("sw.managed".into(), "true".into()),
                ("sw.owner_daemon".into(), "dmn_laptop".into()),
                ("sw.account_scope".into(), "sha256:scope-a".into()),
                ("sw.lease_until".into(), "2026-11-07T08:00:00Z".into()),
                ("sw.reap_action".into(), "delete".into()),
            ]),
        );
    }
    t.got(
        "reap, expired managed orphan deleted",
        reap,
        json!({
            "machine": "test/orphan-1",
            "owner_daemon": "dmn_laptop",
            "lease_until": "2026-11-07T08:00:00Z",
            "reap_action": "delete",
            "account_scope": "sha256:scope-a",
            "resource_generation": 1
        }),
    )
    .await;

    {
        let mut held = worlds.local.held();
        held.machines
            .insert("exec-run".into(), ("running".into(), 1));
        held.script = vec![(
            "sw-svc".into(),
            ran(
                r#"{"ok":true,"action":"started","invocation_id":"inv_1","launch_key":"lk_1","request_id":"req_1","boot_id":"b1","fence":1,"alive":true,"pid":42,"pgid":42,"start_time":"10","supervision_backend":"setsid","capabilities":{"offline_boot":false,"memory_ceiling":false,"auto_restart":false}}"#,
            ),
        )];
    }
    let _ = settled(
        daemon,
        intent(
            "ensure-service-ready-golden",
            sw_family_machines::service_verbs::ENSURE,
            json!({
                "machine": "test/exec-run",
                "slot": "web",
                "argv": ["sh", "-c", "sleep 60"],
                "ready_argv": ["sh", "-c", "echo ready"]
            }),
        ),
    )
    .await;
    worlds.local.held().script = vec![("echo ready".into(), ran(r#"{"ok":true}"#))];
    t.got(
        "service ready, ok",
        sw_family_machines::service_verbs::READY,
        json!({"machine": "test/exec-run", "slot": "web", "argv": ["sh", "-c", "echo ready"]}),
    )
    .await;
    worlds.local.held().script.clear();
}

async fn exec_and_forward(t: &mut Table<'_>, worlds: &Worlds) {
    {
        let mut held = worlds.local.held();
        held.machines
            .insert("exec-run".into(), ("running".into(), 1));
        held.machines
            .insert("exec-stop".into(), ("stopped".into(), 1));
        held.script = vec![("echo".into(), ran("ok\n"))];
    }
    let exec = "machine.exec.v1";
    t.fail(
        "exec, empty argv",
        exec,
        json!({"machine": "test/exec-run", "argv": []}),
    )
    .await;
    t.fail(
        "exec, stopped machine",
        exec,
        json!({"machine": "test/exec-stop", "argv": ["uname"]}),
    )
    .await;
    t.got(
        "exec, running machine",
        exec,
        json!({"machine": "test/exec-run", "argv": ["echo", "ok"]}),
    )
    .await;

    let forward = "machine.forward.v1";
    t.fail(
        "forward, zero guest_port",
        forward,
        json!({"machine": "test/exec-run", "guest_port": 0}),
    )
    .await;
    t.fail(
        "forward, non-loopback listen_host",
        forward,
        json!({"machine": "test/exec-run", "guest_port": 8080, "listen_host": "0.0.0.0"}),
    )
    .await;
    t.fail(
        "forward, no forwarder configured",
        forward,
        json!({"machine": "test/exec-run", "guest_port": 8080}),
    )
    .await;

    let url = sw_family_machines::url::URL;
    t.fail(
        "url, zero port",
        url,
        json!({"machine": "test/exec-run", "port": 0}),
    )
    .await;
    t.fail(
        "url, missing machine",
        url,
        json!({"machine": "test/no-such-machine", "port": 3000}),
    )
    .await;

    let resize = sw_family_machines::resize::RESIZE;
    t.fail(
        "resize, memory below minimum",
        resize,
        json!({"machine": "test/exec-run", "memory_mib": 256}),
    )
    .await;
    t.fail(
        "resize, unsupported instance",
        resize,
        json!({"machine": "test/exec-run", "memory_mib": 8192}),
    )
    .await;

    // GWR-1 service verbs (ensure, inspect, stop, ready)
    t.fail(
        "service ensure, invalid slot",
        sw_family_machines::service_verbs::ENSURE,
        json!({"machine": "test/exec-run", "slot": "../bad", "argv": ["sh", "-c", "sleep 1"]}),
    )
    .await;
    t.fail(
        "service ensure, port conflict",
        sw_family_machines::service_verbs::ENSURE,
        json!({"machine": "test/exec-run", "slot": "web", "argv": ["sh", "-c", "sleep 1"], "port": 5173}),
    )
    .await;
    worlds.local.held().script = vec![(
        "sw-svc".into(),
        ran(
            r#"{"ok":true,"state":"absent","alive":false,"boot_id":"b1","supervision_backend":"setsid","capabilities":{"offline_boot":false,"memory_ceiling":false,"auto_restart":false}}"#,
        ),
    )];
    t.got(
        "service inspect, absent slot",
        sw_family_machines::service_verbs::INSPECT,
        json!({"machine": "test/exec-run", "slot": "web"}),
    )
    .await;
    worlds.local.held().script = vec![(
        "sw-svc".into(),
        ran(
            r#"{"ok":true,"stopped":false,"outcome":"absent","fence":1,"supervision_backend":"setsid","capabilities":{"offline_boot":false,"memory_ceiling":false,"auto_restart":false},"boot_disabled":true}"#,
        ),
    )];
    t.got(
        "service stop, absent slot",
        sw_family_machines::service_verbs::STOP,
        json!({"machine": "test/exec-run", "slot": "web"}),
    )
    .await;
    worlds.local.held().script.clear();
    t.got(
        "transfer plan, stage_only route",
        sw_family_machines::transfer_verbs::TRANSFER_PLAN,
        json!({
            "machine": "test/exec-run",
            "direction": "upload",
            "remote_path": "dist/app.bin",
            "publish_mode": "stage_only"
        }),
    )
    .await;
    t.fail(
        "transfer plan, unsupported publish mode",
        sw_family_machines::transfer_verbs::TRANSFER_PLAN,
        json!({"machine": "test/exec-run", "direction": "upload", "remote_path": "dist/app.bin", "publish_mode": "replace_tree"}),
    )
    .await;
    t.fail(
        "transfer run, invalid local path",
        sw_family_machines::transfer_verbs::TRANSFER,
        json!({
            "machine": "test/exec-run",
            "direction": "upload",
            "local_path": "relative/app.bin",
            "remote_path": "dist/app.bin"
        }),
    )
    .await;
    t.fail(
        "transfer resume, generation mismatch",
        sw_family_machines::transfer_verbs::TRANSFER_RESUME,
        json!({
            "transfer_id": "tx_01TEST",
            "machine": "test/exec-run",
            "expected_generation": 999,
            "remote_path": "dist/app.bin",
            "expected_size_bytes": 1024,
            "expected_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        }),
    )
    .await;
}

fn compact_failure_entry(entry: &Value) -> Value {
    if let Some(err) = entry.get("error") {
        json!({
            "case": entry["case"],
            "capability": entry["capability"],
            "arguments": entry["arguments"],
            "error": err,
        })
    } else {
        let receipt = &entry["receipt"];
        let output = &receipt["output"];
        let compact_output = match output {
            Value::Object(map) if golden::compact_line(output).len() > 120 => {
                let keys: Vec<&str> = map.keys().map(String::as_str).collect();
                json!({
                    "keys": keys,
                    "sha256": golden::canonical_sha256(output),
                })
            }
            other => other.clone(),
        };
        json!({
            "case": entry["case"],
            "capability": entry["capability"],
            "call_provider": entry["call_provider"],
            "arguments": entry["arguments"],
            "receipt": {
                "provider": receipt["provider"],
                "summary": receipt["summary"],
                "resource_generation": receipt["resource_generation"],
                "native_sha256": golden::canonical_sha256(&receipt["native"]),
                "output": compact_output,
            },
        })
    }
}

fn format_compact_failures(doc: &Value) -> String {
    let mut out = String::new();
    out.push_str("{\n  \"format\": \"compact-failures-v1\",\n  \"entries\": [\n");
    let entries = doc["entries"].as_array().expect("entries array");
    for (i, entry) in entries.iter().enumerate() {
        let comma = if i + 1 == entries.len() { "" } else { "," };
        out.push_str("    {\n");
        out.push_str(&format!(
            "      \"case\": {},\n",
            golden::compact_line(&entry["case"])
        ));
        if let Some(cp) = entry.get("call_provider") {
            out.push_str(&format!(
                "      \"capability\": {}, \"call_provider\": {},\n",
                golden::compact_line(&entry["capability"]),
                golden::compact_line(cp)
            ));
        } else {
            out.push_str(&format!(
                "      \"capability\": {},\n",
                golden::compact_line(&entry["capability"])
            ));
        }
        out.push_str(&format!(
            "      \"arguments\": {},\n",
            golden::compact_line(&entry["arguments"])
        ));
        if let Some(err) = entry.get("error") {
            out.push_str(&format!("      \"error\": {}\n", golden::compact_line(err)));
        } else {
            let r = &entry["receipt"];
            out.push_str("      \"receipt\": {\n");
            out.push_str(&format!(
                "        \"provider\": {}, \"summary\": {}, \"resource_generation\": {}, \"native_sha256\": {},\n",
                golden::compact_line(&r["provider"]),
                golden::compact_line(&r["summary"]),
                golden::compact_line(&r["resource_generation"]),
                golden::compact_line(&r["native_sha256"])
            ));
            out.push_str(&format!(
                "        \"output\": {}\n      }}\n",
                golden::compact_line(&r["output"])
            ));
        }
        out.push_str(&format!("    }}{comma}\n"));
    }
    out.push_str("  ]\n}\n");
    out
}

fn verify_failures_invariants(doc: &Value) {
    assert_eq!(doc["format"].as_str(), Some("compact-failures-v1"));
    let entries = doc["entries"].as_array().expect("entries array");
    assert_eq!(
        entries.len(),
        315,
        "all 315 entries (217 errors + 98 receipts) must be preserved"
    );
    let errors = entries.iter().filter(|e| e.get("error").is_some()).count();
    let receipts = entries
        .iter()
        .filter(|e| e.get("receipt").is_some())
        .count();
    assert_eq!(errors, 217, "expected 217 error entries");
    assert_eq!(receipts, 98, "expected 98 receipt entries");
}

async fn collect_failures_doc(provider: Option<String>) -> (Value, String) {
    let worlds = Worlds::new();
    let composition = worlds.compose();
    let mut table = Table {
        composition: &composition,
        rows: Vec::new(),
        provider,
    };
    before_the_daemon(&mut table, &worlds).await;
    the_lifecycle(&mut table, &worlds).await;
    the_reads(&mut table, &worlds).await;
    exec_and_forward(&mut table, &worlds).await;

    // A fresh world and its daemon for the cases that read the daemon.
    let worlds = Worlds::new();
    let composition = worlds.compose();
    let dir = tempfile::tempdir().expect("a directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-07T09:00:00Z".parse().expect("an instant"),
    ));
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(5)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    let mut opened = Table {
        composition: &composition,
        rows: Vec::new(),
        provider: table.provider.clone(),
    };
    with_the_daemon(&mut opened, &worlds, &daemon, dir.path()).await;
    daemon.stop();
    table.rows.extend(opened.rows);

    let text = serde_json::to_string(&table.rows).expect("the table");
    let dir_text = dir.path().display().to_string();
    let mut rows: Value = serde_json::from_str(&scrubbed(&text, &dir_text)).expect("scrubbed");
    // The export's store snapshot is the daemon's database at the export: its bytes are the
    // store's, not the family's.
    if let Some(rows) = rows.as_array_mut() {
        for row in rows {
            if let Some(files) = row
                .pointer_mut("/receipt/output/export/files")
                .and_then(Value::as_array_mut)
            {
                for file in files.iter_mut().filter(|f| f["name"] == "store.db") {
                    file["bytes"] = json!("<store bytes>");
                    file["sha256"] = json!("<store sha256>");
                }
            }
        }
    }
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for row in rows.as_array().into_iter().flatten() {
        if let Some(cap) = row["capability"].as_str() {
            *counts
                .entry(
                    golden::CAPABILITIES
                        .iter()
                        .find(|c| **c == cap)
                        .copied()
                        .unwrap_or("?"),
                )
                .or_default() += 1;
        }
    }
    assert_eq!(
        counts.keys().copied().collect::<Vec<_>>(),
        golden::CAPABILITIES,
        "every capability has a case"
    );
    if table.provider.is_some() {
        // A scratch run with the call's provider changed: it fails, listing each receipt's
        // provider, so a reader sees which followed the call's and which named their own.
        let lines: Vec<String> = rows
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|row| {
                let provider = row.pointer("/receipt/provider")?;
                Some(format!(
                    "{} | {} | {provider}",
                    row["capability"], row["case"]
                ))
            })
            .collect();
        panic!("receipts' providers:\n{}", lines.join("\n"));
    }
    let compact_entries: Vec<Value> = rows
        .as_array()
        .expect("rows array")
        .iter()
        .map(compact_failure_entry)
        .collect();
    let doc = json!({
        "format": "compact-failures-v1",
        "entries": compact_entries,
    });
    verify_failures_invariants(&doc);
    let formatted = format_compact_failures(&doc);
    (doc, formatted)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_failure_and_receipt_is_the_table_committed() {
    let provider = std::env::var("SOMEWHERE_GOLDEN_PROVIDER").ok();
    let (_doc, text) = collect_failures_doc(provider).await;
    sw_golden::bless_or_compare(
        env!("CARGO_MANIFEST_DIR"),
        "tests/failures.json",
        &text,
        "the machines family's failures and receipts",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn planted_failure_mutations_fail_loudly() {
    let (doc, _committed) = collect_failures_doc(None).await;
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/failures.json");

    // Mutation 1: changing an error reason fails loudly.
    let mut bad_reason = doc.clone();
    let err_entry = bad_reason["entries"]
        .as_array_mut()
        .expect("entries")
        .iter_mut()
        .find(|e| e.get("error").is_some())
        .expect("an error entry");
    err_entry["error"]["reason"] = json!("SW_MUTATED_REASON");
    let text = format_compact_failures(&bad_reason);
    assert!(
        std::panic::catch_unwind(|| {
            sw_golden::compare_with_flags(
                &fixture,
                sw_golden::DEFAULT_BLESS_ENV,
                false,
                false,
                &text,
                "mutated failure reason",
            );
        })
        .is_err(),
        "mutating an error reason must fail loudly"
    );

    // Mutation 2: flipping an error retryable flag fails loudly.
    let mut bad_retry = doc.clone();
    let err_entry = bad_retry["entries"]
        .as_array_mut()
        .expect("entries")
        .iter_mut()
        .find(|e| e.get("error").is_some())
        .expect("an error entry");
    let cur = err_entry["error"]["retryable"].as_bool().unwrap_or(false);
    err_entry["error"]["retryable"] = json!(!cur);
    let text = format_compact_failures(&bad_retry);
    assert!(
        std::panic::catch_unwind(|| {
            sw_golden::compare_with_flags(
                &fixture,
                sw_golden::DEFAULT_BLESS_ENV,
                false,
                false,
                &text,
                "mutated retryable flag",
            );
        })
        .is_err(),
        "flipping an error retryable flag must fail loudly"
    );

    // Mutation 3: changing a receipt output digest fails loudly.
    let mut bad_digest = doc.clone();
    let rcpt_entry = bad_digest["entries"]
        .as_array_mut()
        .expect("entries")
        .iter_mut()
        .find(|e| e.pointer("/receipt/output/sha256").is_some())
        .expect("a digested receipt entry");
    rcpt_entry["receipt"]["output"]["sha256"] =
        json!("sha256:0000000000000000000000000000000000000000000000000000000000000000");
    let text = format_compact_failures(&bad_digest);
    assert!(
        std::panic::catch_unwind(|| {
            sw_golden::compare_with_flags(
                &fixture,
                sw_golden::DEFAULT_BLESS_ENV,
                false,
                false,
                &text,
                "mutated receipt output digest",
            );
        })
        .is_err(),
        "mutating a receipt output digest must fail loudly"
    );
}
