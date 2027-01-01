//! The file verbs through core's real driver loop over an in-test instance whose workspace
//! calls hold files in memory: a patch is a writer step whose revert restores patched,
//! created and deleted files byte for byte; a stale digest or an ambiguous match refuses the
//! batch with nothing written and no step; two patches take the writer Lease in turn; a
//! revert of a file changed since is refused; a stopped machine is refused with its state and
//! not started; a run takes the writer Lease only when asked; and the fast path answers the
//! three reads with nothing written to the log.
use crate::cases::{committed, policy};
use crate::common;
use crate::common::fs::{MemoryFs, sha};

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Value, json};
use sw_compute::{ManualClock, WorkspaceFs};
use sw_core::{Composer, Daemon, DriverConfig, Open, Started, driver};
use sw_family_workspace::{
    CAPSULE, Checkout, EVAL, FastReads, LIST, OUTLINE, PATCH, READ, REVERT, RUN, SEARCH, Settings,
    register_with_fast_reads,
};
use sw_kernel::{
    Acquisition, CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture,
    Execute, FoldSpec, Intent, IntentKey, KernelConfig, OperationId, OperationState, Principal,
    Receipt, RngIds, SchemaDoc, Submitted, Terminal, ViewDecl,
};

/// The daemon over the file verbs, and the files it reaches.
pub(crate) struct Rig {
    dir: tempfile::TempDir,
    pub(crate) daemon: Daemon,
    thread: Option<std::thread::JoinHandle<sw_core::driver::Exit>>,
    pub(crate) fs: Arc<MemoryFs>,
    /// The instance's own checkout, which an edit step and its revert read.
    pub(crate) memory: Arc<common::Memory>,
    pub(crate) fast: FastReads,
    checkouts: bool,
    sibling: Option<Arc<MemoryFs>>,
    machines: Option<Value>,
    opens: u64,
}

pub(crate) async fn rig() -> Rig {
    rig_with(true).await
}

/// The rig, its instance given a checkout of its own when `checkouts`, as a managed guest's
/// instance has, or only the workspace calls, as a Docker or cloud instance has.
pub(crate) async fn rig_with(checkouts: bool) -> Rig {
    make_rig(checkouts, None)
}

pub(crate) fn sibling_rig() -> (Rig, Arc<MemoryFs>) {
    let sibling = Arc::new(MemoryFs::with(&[]));
    (make_rig(false, Some(sibling.clone())), sibling)
}

pub(crate) fn sibling_rig_with_machines(machines: Value) -> (Rig, Arc<MemoryFs>) {
    let sibling = Arc::new(MemoryFs::with(&[("src/a.txt", "second\n")]));
    (
        make_rig_with(false, Some(sibling.clone()), Some(machines)),
        sibling,
    )
}

fn make_rig(checkouts: bool, sibling: Option<Arc<MemoryFs>>) -> Rig {
    make_rig_with(checkouts, sibling, None)
}

fn make_rig_with(checkouts: bool, sibling: Option<Arc<MemoryFs>>, machines: Option<Value>) -> Rig {
    let fs = Arc::new(MemoryFs::with(&[
        ("src/a.txt", "alpha\nbeta\n"),
        ("src/dup.txt", "same\nsame\n"),
        ("src/gone.txt", "to be deleted\n"),
    ]));
    let dir = tempfile::tempdir().expect("a directory");
    let memory = Arc::new(common::Memory::default());
    let (daemon, thread, fast) = open(
        &dir,
        &fs,
        &memory,
        checkouts,
        sibling.as_ref(),
        machines.as_ref(),
        23,
    );
    Rig {
        dir,
        daemon,
        thread: Some(thread),
        fs,
        memory,
        fast,
        checkouts,
        sibling,
        machines,
        opens: 1,
    }
}

struct StaticMachines(Value);

impl Execute for StaticMachines {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let rows = self.0.clone();
        Box::pin(async move {
            let mut output = serde_json::Map::new();
            output.insert("machines".into(), rows);
            Ok(Receipt {
                provider: "local".into(),
                native: json!({}),
                output,
                summary: "machines".into(),
                resource_generation: None,
            })
        })
    }
}

/// Opens the daemon on the store in `dir` over `fs`.
fn open(
    dir: &tempfile::TempDir,
    fs: &Arc<MemoryFs>,
    memory: &Arc<common::Memory>,
    checkouts: bool,
    sibling: Option<&Arc<MemoryFs>>,
    machines: Option<&Value>,
    seed: u64,
) -> (
    Daemon,
    std::thread::JoinHandle<sw_core::driver::Exit>,
    FastReads,
) {
    let instance = common::instance();
    let id = instance.id.clone();
    let mut composer = Composer::new();
    composer.instance(instance);
    let kept = BTreeMap::from([(id.clone(), memory.clone() as Arc<dyn Checkout>)]);
    let mut settings = Settings {
        checkouts: if checkouts { kept } else { BTreeMap::new() },
        workspace_fs: BTreeMap::from([(id, fs.clone() as Arc<dyn WorkspaceFs>)]),
        ..Settings::default()
    };
    if let Some(sibling) = sibling {
        let mut second = common::instance();
        second.id = sw_compute::InstanceId::new("second").expect("sibling ID");
        settings
            .workspace_fs
            .insert(second.id.clone(), sibling.clone());
        composer.instance(second);
    }
    if let Some(rows) = machines {
        let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema");
        composer.capability(CapabilityDecl::new(
            CapabilityName::new("inventory.observe.v1").expect("a capability"),
            schema.clone(),
            schema,
            Effect::RepeatableRead(Arc::new(StaticMachines(rows.clone()))),
            "local",
        ));
        composer.fold(ViewDecl::new(
            FoldSpec {
                view: "machines".into(),
                key: "/resource/id".into(),
                replace: true,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            CapabilityName::new("inventory.observe.v1").expect("a capability"),
            "/machines",
        ));
    }
    let fast = register_with_fast_reads(&mut composer, &settings)
        .expect("the family registers")
        .expect("the file verbs are registered");
    let composition = composer.compose(1).expect("the composition");
    let Started { daemon, thread, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(seed)),
            clock: Arc::new(ManualClock::new(
                "2026-11-08T09:00:00Z".parse().expect("an instant"),
            )),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    (daemon, thread, fast)
}

pub(crate) fn scoped(more: Value) -> Value {
    let mut args = json!({"machine": "local/int-9313", "repository": "app"});
    if let (Some(args), Some(more)) = (args.as_object_mut(), more.as_object()) {
        args.extend(more.clone());
    }
    args
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.daemon.stop();
        if let Some(thread) = self.thread.take() {
            let exit = thread.join();
            if !std::thread::panicking() {
                assert_eq!(
                    exit.expect("workspace driver"),
                    sw_core::driver::Exit::Stopped
                );
            }
        }
    }
}

impl Rig {
    /// Stops the daemon, as a process that exits does, and opens its store again over the
    /// same files: whatever the log committed is all that carries over.
    pub(crate) fn restart(&mut self) {
        self.daemon.stop();
        if let Some(thread) = self.thread.take() {
            thread.join().expect("the driver stops");
        }
        self.opens += 1;
        let (daemon, thread, fast) = open(
            &self.dir,
            &self.fs,
            &self.memory,
            self.checkouts,
            self.sibling.as_ref(),
            self.machines.as_ref(),
            23 + self.opens,
        );
        self.daemon = daemon;
        self.thread = Some(thread);
        self.fast = fast;
    }

    pub(crate) async fn publish_machines(&self) {
        let id = self
            .submit("publish-machines", "inventory.observe.v1", json!({}))
            .await;
        self.succeeded(id).await;
    }

    pub(crate) async fn submit(
        &self,
        key: &str,
        capability: &str,
        arguments: Value,
    ) -> OperationId {
        let intent = Intent {
            principal: "agent@test".parse::<Principal>().expect("a principal"),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("a key"),
            capability: CapabilityName::new(capability).expect("a name"),
            arguments,
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        };
        match self.daemon.submit(intent).await.expect("submitted") {
            Submitted::Accepted { operation, .. } => operation,
            other => panic!("not accepted: {other:?}"),
        }
    }

    pub(crate) async fn until(
        &self,
        id: OperationId,
        what: &str,
        holds: impl Fn(&sw_kernel::Operation) -> bool,
    ) -> sw_kernel::Operation {
        let mut changes = self.daemon.feed().changes();
        for _ in 0..4000 {
            let read = self
                .daemon
                .operation(id)
                .await
                .expect("a read")
                .expect("recorded");
            if holds(&read.record) {
                return read.record;
            }
            committed(&mut changes, &format!("{id} never {what}")).await;
        }
        panic!("{id} never {what}");
    }

    pub(crate) async fn settled(&self, id: OperationId) -> sw_kernel::Operation {
        self.until(id, "settled", |r| r.settled()).await
    }

    pub(crate) async fn succeeded(&self, id: OperationId) -> serde_json::Map<String, Value> {
        let record = self.settled(id).await;
        assert_eq!(
            record.state,
            OperationState::Settled(Terminal::Succeeded),
            "{:?}",
            record.result
        );
        record.result.expect("a result").output
    }

    /// Returns the settled output map, hydrating from the retained kernel artifact if the
    /// result exceeded `MAX_PAYLOAD`, alongside a flag indicating whether it spilled.
    pub(crate) async fn succeeded_hydrated(
        &self,
        id: OperationId,
    ) -> (serde_json::Map<String, Value>, bool) {
        let record = self.settled(id).await;
        assert_eq!(
            record.state,
            OperationState::Settled(Terminal::Succeeded),
            "{:?}",
            record.result
        );
        let result = record.result.expect("a result");
        // A patch's output holds `verify`; a run's holds `steps`.
        let whole = |map: &serde_json::Map<String, Value>| {
            map.contains_key("verify") || map.contains_key("steps")
        };
        if whole(&result.output) || result.artifacts.is_empty() {
            return (result.output, false);
        }
        let reader = self.daemon.log_reader().await.expect("log reader");
        for artifact in result.artifacts.iter().rev() {
            if let Some(body) = reader.artifact(artifact.reference).expect("artifact read") {
                if let Some(map) = body.get("output").and_then(Value::as_object)
                    && whole(map)
                {
                    return (map.clone(), true);
                }
                if let Some(map) = body.as_object()
                    && whole(map)
                {
                    return (map.clone(), true);
                }
            }
        }
        panic!(
            "no artifact contained verify or steps output; output={:?} artifacts={:?}",
            result.output, result.artifacts
        );
    }

    pub(crate) async fn refused(&self, id: OperationId) -> (String, String) {
        let record = self.settled(id).await;
        let error = record
            .result
            .and_then(|r| r.error)
            .expect("refused with an error");
        (error.reason.as_str().to_owned(), error.message)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_revert_restores_patched_created_and_deleted_files_byte_for_byte() {
    let rig = rig().await;
    let before = rig.fs.lock().files.clone();
    let a = sha(b"alpha\nbeta\n");
    let patch = rig
        .submit(
            "patch",
            PATCH,
            scoped(json!({"edits": [
                {"path": "src/a.txt", "op": "replace_exact", "expected_sha256": a,
                    "target": "beta", "replacement": "gamma"},
                {"path": "src/new.txt", "op": "write_file", "content": "fresh\n"},
                {"path": "src/gone.txt", "op": "delete_file"},
            ]})),
        )
        .await;
    let output = rig.succeeded(patch).await;
    assert_eq!(output["generation"], json!(1));
    assert_eq!(output["workspace"], json!("ws:local/int-9313#app"));
    assert_eq!(output["operation"], json!(patch.to_string()));
    assert_eq!(output["applied"], json!(true));
    assert_eq!(
        output["touched"],
        json!(["src/a.txt", "src/new.txt", "src/gone.txt"])
    );
    assert_eq!(rig.fs.file("src/a.txt").as_deref(), Some("alpha\ngamma\n"));
    assert_eq!(rig.fs.file("src/new.txt").as_deref(), Some("fresh\n"));
    assert_eq!(rig.fs.file("src/gone.txt"), None);
    let calls = rig.fs.lock().calls;
    assert_eq!(calls, 1, "the patch ran with no read around it");

    let revert = rig
        .submit(
            "revert",
            REVERT,
            scoped(json!({"operation": patch.to_string()})),
        )
        .await;
    let output = rig.succeeded(revert).await;
    assert_eq!(output["generation"], json!(2));
    assert_eq!(output["reverted"], json!(patch.to_string()));
    assert_eq!(
        rig.fs.lock().files,
        before,
        "every file is back byte for byte"
    );

    // The revert is a patch step itself: reverting it puts the patch back.
    let again = rig
        .submit(
            "revert-the-revert",
            REVERT,
            scoped(json!({"operation": revert.to_string()})),
        )
        .await;
    rig.succeeded(again).await;
    assert_eq!(rig.fs.file("src/a.txt").as_deref(), Some("alpha\ngamma\n"));
    assert_eq!(rig.fs.file("src/new.txt").as_deref(), Some("fresh\n"));
    assert_eq!(rig.fs.file("src/gone.txt"), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_digest_or_an_ambiguous_match_refuses_the_batch_with_nothing_written() {
    let rig = rig().await;
    let before = rig.fs.lock().files.clone();
    let stale = rig
        .submit(
            "stale",
            PATCH,
            scoped(json!({"edits": [
                {"path": "src/new.txt", "op": "write_file", "content": "x"},
                {"path": "src/a.txt", "expected_sha256": sha(b"old"), "target": "beta", "replacement": "b"},
            ]})),
        )
        .await;
    let (reason, message) = rig.refused(stale).await;
    assert_eq!(reason, "SW_WORKSPACE_PATCH_REFUSED");
    assert!(message.contains("stale_digest"), "{message}");
    let ambiguous = rig
        .submit(
            "ambiguous",
            PATCH,
            scoped(json!({"edits": [{"path": "src/dup.txt", "target": "same", "replacement": "other"}]})),
        )
        .await;
    let (reason, message) = rig.refused(ambiguous).await;
    assert_eq!(reason, "SW_WORKSPACE_PATCH_REFUSED");
    assert!(
        message.contains("ambiguous_match") && message.contains("2 matches"),
        "{message}"
    );
    assert_eq!(rig.fs.lock().files, before, "nothing was written");
    // Neither refusal committed a step: the next patch moves the workspace to Generation 1.
    let next = rig
        .submit(
            "next",
            PATCH,
            scoped(json!({"edits": [{"path": "src/dup.txt", "target": "same", "replacement": "other", "replace_all": true}]})),
        )
        .await;
    assert_eq!(rig.succeeded(next).await["generation"], json!(1));
    assert_eq!(
        rig.fs.file("src/dup.txt").as_deref(),
        Some("other\nother\n")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_patches_take_the_writer_lease_in_turn() {
    let rig = rig().await;
    rig.fs.hold(true);
    let edit = |to: &str| {
        scoped(
            json!({"edits": [{"path": "src/new.txt", "op": "write_file", "content": to, "overwrite": true}]}),
        )
    };
    let first = rig.submit("first", PATCH, edit("one")).await;
    let holder = rig.until(first, "ran", |r| r.effect_open).await;
    assert!(
        !holder.leases.is_empty(),
        "the running patch holds its Lease"
    );
    let second = rig.submit("second", PATCH, edit("two")).await;
    let waiting = rig
        .until(second, "waited", |r| {
            matches!(r.acquisition, Acquisition::Waiting(_))
        })
        .await;
    assert!(waiting.leases.is_empty(), "a waiter holds no Lease");
    assert_eq!(rig.fs.lock().patches, 0, "the held patch has not run");
    rig.fs.hold(false);
    assert_eq!(rig.succeeded(first).await["generation"], json!(1));
    assert_eq!(rig.succeeded(second).await["generation"], json!(2));
    assert_eq!(rig.fs.file("src/new.txt").as_deref(), Some("two"));

    // Reverting the first patch is refused: the second changed the same file after it.
    let revert = rig
        .submit(
            "revert-first",
            REVERT,
            scoped(json!({"operation": first.to_string()})),
        )
        .await;
    let (reason, _) = rig.refused(revert).await;
    assert_eq!(reason, "SW_WORKSPACE_STEP_OVERWRITTEN");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revert_of_a_patched_file_changed_since_writes_nothing() {
    let rig = rig().await;
    let patch = rig
        .submit(
            "patch",
            PATCH,
            scoped(
                json!({"edits": [{"path": "src/a.txt", "target": "beta", "replacement": "gamma"}]}),
            ),
        )
        .await;
    rig.succeeded(patch).await;
    rig.fs
        .lock()
        .files
        .insert("src/a.txt".into(), b"edited in an IDE".to_vec());
    let revert = rig
        .submit(
            "revert",
            REVERT,
            scoped(json!({"operation": patch.to_string()})),
        )
        .await;
    let (reason, message) = rig.refused(revert).await;
    assert_eq!(reason, "SW_WORKSPACE_CHANGED_OUTSIDE", "{message}");
    assert_eq!(
        rig.fs.file("src/a.txt").as_deref(),
        Some("edited in an IDE")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopped_machine_is_refused_with_its_state_and_not_started() {
    let rig = rig().await;
    rig.fs.lock().running = false;
    for (key, capability, arguments) in [
        (
            "read",
            READ,
            scoped(json!({"items": [{"path": "src/a.txt"}]})),
        ),
        ("search", SEARCH, scoped(json!({"pattern": "beta"}))),
        ("list", LIST, scoped(json!({}))),
        (
            "patch",
            PATCH,
            scoped(json!({"edits": [{"path": "src/a.txt", "op": "delete_file"}]})),
        ),
        ("run", RUN, scoped(json!({"command": ["true"]}))),
    ] {
        let id = rig.submit(key, capability, arguments.clone()).await;
        let (reason, message) = rig.refused(id).await;
        assert_eq!(reason, "SW_WORKSPACE_AT_REST", "{capability}");
        assert!(message.contains("stopped"), "{capability}: {message}");
        if capability != PATCH && capability != RUN {
            let refused = rig
                .fast
                .call(
                    &CapabilityName::new(capability).expect("a name"),
                    arguments,
                    sw_kernel::DaemonIdentity::alone(rig.daemon.info().id),
                    "2026-11-08T09:00:00Z".parse().expect("an instant"),
                )
                .await
                .expect_err("refused");
            assert_eq!(refused.reason.as_str(), "SW_WORKSPACE_AT_REST");
        }
    }
    assert!(rig.fs.lock().files.contains_key("src/gone.txt"));
    assert!(!rig.fs.lock().running, "nothing started the machine");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_takes_the_writer_lease_only_when_asked() {
    let rig = rig().await;
    let plain = rig
        .submit(
            "plain",
            RUN,
            scoped(json!({"steps": [{"command": ["echo", "one"]}, {"command": ["false"]}, {"command": ["never"]}]})),
        )
        .await;
    let output = rig.succeeded(plain).await;
    assert_eq!(output["ok"], json!(false));
    assert_eq!(output["exit_code"], json!(1));
    let exclusive = rig
        .submit(
            "exclusive",
            RUN,
            scoped(json!({"command": ["make", "check"], "exclusive_write": true})),
        )
        .await;
    let output = rig.succeeded(exclusive).await;
    assert_eq!(output["ok"], json!(true));
    assert_eq!(output["steps"][0]["stdout"], json!("make check"));
    // The run committed no step: a patch after it moves the workspace to Generation 1.
    let patch = rig
        .submit(
            "patch",
            PATCH,
            scoped(json!({"edits": [{"path": "src/a.txt", "target": "beta", "replacement": "b"}]})),
        )
        .await;
    assert_eq!(rig.succeeded(patch).await["generation"], json!(1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_fast_path_reads_searches_and_lists_with_nothing_logged() {
    let rig = rig().await;
    let log = rig.daemon.log_reader().await.expect("the log");
    let last = log.last().expect("a cursor");
    let now = "2026-11-08T09:00:00Z".parse().expect("an instant");
    let call = |capability: &str, arguments: Value| {
        let capability = CapabilityName::new(capability).expect("a name");
        let fast = rig.fast.clone();
        let daemon = sw_kernel::DaemonIdentity::alone(rig.daemon.info().id);
        async move { fast.call(&capability, arguments, daemon, now).await }
    };
    let read = call(
        READ,
        scoped(
            json!({"items": [{"path": "src/a.txt", "start_line": 2}, {"path": "src/none"}],
            "include_line_numbers": true}),
        ),
    )
    .await
    .expect("read");
    assert_eq!(read.output["items"][0]["content"], json!("     2\tbeta\n"));
    assert_eq!(
        read.output["items"][0]["sha256"],
        json!(sha(b"alpha\nbeta\n"))
    );
    assert_eq!(read.output["items"][1]["exists"], json!(false));
    assert_eq!(read.output["items"][1]["error"]["code"], json!("not_found"));
    let search = call(SEARCH, scoped(json!({"pattern": "same"})))
        .await
        .expect("search");
    assert_eq!(search.output["match_count"], json!(2));
    assert!(
        search.output.get("error").is_none(),
        "SearchOut must omit absent error to match its object outputSchema: {:?}",
        search.output
    );
    let scoped_search = call(SEARCH, scoped(json!({"pattern": "same", "path": "src"})))
        .await
        .expect("scoped search");
    assert_eq!(scoped_search.output["match_count"], json!(2));
    assert_eq!(
        scoped_search.output["matches"][0]["path"],
        json!("src/dup.txt"),
        "search matches under a subpath must be rebased to the workspace root"
    );
    let file_search = call(
        SEARCH,
        scoped(json!({"pattern": "same", "path": "src/dup.txt"})),
    )
    .await
    .expect("single-file search");
    assert_eq!(file_search.output["match_count"], json!(2));
    assert_eq!(
        file_search.output["matches"][0]["path"],
        json!("src/dup.txt"),
        "single-file path search must fall back cleanly to parent dir + file glob"
    );
    let list = call(LIST, scoped(json!({"path": "src"})))
        .await
        .expect("list");
    assert_eq!(list.output["entries"].as_array().map(Vec::len), Some(3));
    assert!(
        list.output.get("error").is_none(),
        "ListOut must omit absent error to match its object outputSchema: {:?}",
        list.output
    );
    let trailing_slash_list = call(LIST, scoped(json!({"path": "src/"})))
        .await
        .expect("list with trailing slash");
    assert_eq!(
        trailing_slash_list.output["entries"]
            .as_array()
            .map(Vec::len),
        Some(3)
    );
    for abs in ["/etc", "/etc/", "/"] {
        let escaped = call(LIST, scoped(json!({"path": abs})))
            .await
            .expect("absolute list returns escape_refused output");
        assert_eq!(
            escaped.output["error"]["code"],
            json!("escape_refused"),
            "workspace.list.v1({abs:?}) must return escape_refused instead of stripping leading /: {:?}",
            escaped.output
        );
        assert_eq!(
            escaped.output["entries"],
            json!([]),
            "workspace.list.v1({abs:?}) must return no entries"
        );
    }
    assert!(
        list.output["entries"][0].get("error").is_none()
            && list.output["entries"][0].get("sha256").is_none(),
        "FsMeta must omit absent optional fields to avoid null bloat: {:?}",
        list.output["entries"][0]
    );
    let refused = call(PATCH, scoped(json!({"edits": []})))
        .await
        .expect_err("a write is never served outside an Operation");
    assert_eq!(refused.reason.as_str(), "SW_WORKSPACE_ARGUMENTS");
    let unknown = call(READ, scoped(json!({"items": [], "colour": "red"})))
        .await
        .expect_err("an unknown member is refused");
    assert!(unknown.message.contains("colour"), "{}", unknown.message);
    assert_eq!(
        log.last().expect("a cursor"),
        last,
        "nothing was written to the log"
    );
    assert!(rig.fast.serves(READ) && !rig.fast.serves(PATCH));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_multi_file_patch_exceeding_journal_entry_limit_succeeds_and_reverts() {
    let mut rig = rig().await;
    let before = rig.fs.lock().files.clone();
    let big_one = "line of generated tsx code for large workspace patch test\n".repeat(200);
    let big_two = "second large file payload retained via kernel artifact spill\n".repeat(200);
    assert!(
        big_one.len() + big_two.len() > sw_kernel::MAX_PAYLOAD * 4,
        "test payload must exceed MAX_PAYLOAD"
    );
    let patch = rig
        .submit(
            "large-patch",
            PATCH,
            scoped(json!({"edits": [
                {"path": "src/big1.txt", "op": "write_file", "content": big_one},
                {"path": "src/big2.txt", "op": "write_file", "content": big_two},
                {"path": "src/a.txt", "op": "replace_exact", "target": "beta", "replacement": "delta"},
            ]})),
        )
        .await;
    let output = rig.succeeded(patch).await;
    assert_eq!(output["applied"], json!(true));
    assert_eq!(
        rig.fs.file("src/big1.txt").as_deref(),
        Some(big_one.as_str())
    );
    assert_eq!(
        rig.fs.file("src/big2.txt").as_deref(),
        Some(big_two.as_str())
    );
    assert_eq!(rig.fs.file("src/a.txt").as_deref(), Some("alpha\ndelta\n"));

    // Survives daemon restart and reverts cleanly byte-for-byte.
    rig.restart();
    let revert = rig
        .submit(
            "revert-large-patch",
            REVERT,
            scoped(json!({"operation": patch.to_string()})),
        )
        .await;
    rig.succeeded(revert).await;
    assert_eq!(rig.fs.lock().files, before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_fast_path_outlines_source_files_without_logging() {
    let rig = rig().await;
    rig.fs.lock().files.insert(
        "src/desk.tsx".into(),
        b"import { useState } from 'react';\nexport interface Props { on: boolean }\nexport function Desk(p: Props) {\n  return p.on;\n}\n".to_vec(),
    );
    let log = rig.daemon.log_reader().await.expect("the log");
    let last = log.last().expect("a cursor");
    let now = "2026-11-08T09:00:00Z".parse().expect("an instant");
    let cap = CapabilityName::new(OUTLINE).expect("a name");
    let daemon = sw_kernel::DaemonIdentity::alone(rig.daemon.info().id);
    assert!(rig.fast.serves(OUTLINE));

    let answer = rig
        .fast
        .call(
            &cap,
            scoped(json!({"path": "src", "include_imports": true})),
            daemon,
            now,
        )
        .await
        .expect("outline succeeds");
    assert_eq!(answer.output["file_count"], json!(1));
    assert_eq!(answer.output["files"][0]["path"], json!("src/desk.tsx"));
    assert_eq!(
        answer.output["files"][0]["imports"],
        json!(["import { useState } from 'react';"])
    );
    assert_eq!(
        answer.output["files"][0]["symbols"][0]["name"],
        json!("Props")
    );
    assert_eq!(
        answer.output["files"][0]["symbols"][1]["name"],
        json!("Desk")
    );
    assert_eq!(answer.output["files"][0]["symbols"][1]["line"], json!(3));
    assert_eq!(
        answer.output["files"][0]["symbols"][1]["end_line"],
        json!(5)
    );
    assert_eq!(
        log.last().expect("a cursor"),
        last,
        "outline must not write to the kernel log"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_parallel_run_strips_ansi_tails_output_and_reports_first_failure_code() {
    let rig = rig().await;
    let run = rig
        .submit(
            "parallel-run",
            RUN,
            scoped(json!({
                "parallel": true,
                "tail_lines": 2,
                "steps": [
                    {"command": ["echo", "\u{001b}[32mok\u{001b}[0m\nl1\nl2\nl3"]},
                    {"command": ["false", "step-two"]},
                    {"command": ["echo", "step-three"]},
                ]
            })),
        )
        .await;
    let output = rig.succeeded(run).await;
    assert_eq!(output["ok"], json!(false));
    assert_eq!(
        output["exit_code"],
        json!(1),
        "must report first non-zero exit code, not the last step's 0"
    );
    let steps = output["steps"].as_array().expect("steps");
    assert_eq!(steps.len(), 3);
    let s0 = steps[0]["stdout"].as_str().expect("stdout");
    assert!(
        !s0.contains('\u{001b}'),
        "ANSI escapes must be stripped: {s0:?}"
    );
    assert!(
        s0.contains("earlier lines omitted") && s0.contains("l2") && s0.contains("l3"),
        "tail_lines=2 must keep last 2 lines: {s0:?}"
    );
    assert_eq!(steps[2]["stdout"], json!("echo step-three"));
    assert_eq!(
        rig.fs.lock().runs,
        3,
        "parallel: true dispatches one warm_exec per step"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_refuses_replace_range_after_earlier_same_file_edit() {
    let rig = rig().await;
    let before = rig.fs.lock().files.clone();
    let patch = rig
        .submit(
            "unsafe-range",
            PATCH,
            scoped(json!({"edits": [
                {"path": "src/a.txt", "op": "replace_exact", "target": "alpha", "replacement": "a1\na2"},
                {"path": "src/a.txt", "op": "replace_range", "start_line": 2, "end_line": 2, "replacement": "b2"},
            ]})),
        )
        .await;
    let (reason, message) = rig.refused(patch).await;
    assert_eq!(reason, "SW_WORKSPACE_ARGUMENTS");
    assert!(
        message.contains("replace_range"),
        "must explain why replace_range was refused: {message}"
    );
    assert_eq!(rig.fs.lock().files, before, "nothing written on refusal");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_verify_expands_touched_and_can_revert_on_failure() {
    let rig = rig().await;
    let before = rig.fs.lock().files.clone();

    // 1. Passing verify expands "{touched}" and commits Generation 1.
    let pass = rig
        .submit(
            "patch-verify-pass",
            PATCH,
            scoped(json!({
                "edits": [{"path": "src/a.txt", "op": "replace_exact", "target": "beta", "replacement": "beta2"}],
                "verify": [{"command": ["lint", "{touched}"]}]
            })),
        )
        .await;
    let out = rig.succeeded(pass).await;
    assert_eq!(out["applied"], json!(true));
    assert_eq!(out["generation"], json!(1));
    assert_eq!(out["verify"]["ok"], json!(true));
    assert_eq!(
        out["verify"]["steps"][0]["stdout"],
        json!("lint src/a.txt"),
        "{{touched}} placeholder must expand to the patched file paths"
    );

    // 2. Failing verify with revert_on_verify_failure restores files and leaves Generation at 1.
    let fail = rig
        .submit(
            "patch-verify-fail",
            PATCH,
            scoped(json!({
                "edits": [
                    {"path": "src/a.txt", "op": "replace_exact", "target": "beta2", "replacement": "broken"},
                    {"path": "src/created.txt", "op": "write_file", "content": "temp\n"}
                ],
                "verify": [{"command": ["false", "{touched}"]}],
                "revert_on_verify_failure": true
            })),
        )
        .await;
    let out = rig.succeeded(fail).await;
    assert_eq!(out["applied"], json!(false));
    assert_eq!(out["reverted"], json!(true));
    assert_eq!(out["touched"], json!([]));
    assert_eq!(out["after_digests"], json!([]));
    assert_eq!(
        out["reverted_files"],
        json!(["src/a.txt", "src/created.txt"]),
        "reverted patch must preserve rolled-back file paths"
    );
    assert!(out.get("revert_failed_reason").is_none());
    assert_eq!(out["generation"], json!(1));
    assert_eq!(out["verify"]["ok"], json!(false));
    assert_eq!(out["verify"]["exit_code"], json!(1));
    assert_eq!(
        rig.fs.file("src/a.txt").as_deref(),
        Some("alpha\nbeta2\n"),
        "existing file restored after failed verify"
    );
    assert_eq!(
        rig.fs.file("src/created.txt"),
        None,
        "newly created file removed after failed verify"
    );
    assert_ne!(rig.fs.lock().files, before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_verify_rollback_surfaces_revert_failed_reason_and_summary_note() {
    let rig = rig().await;
    {
        let mut state = rig.fs.lock();
        state
            .files
            .insert("src/big.txt".into(), b"header\ntarget\n".to_vec());
        state.omit_before_snapshots = true;
    }

    let op = rig
        .submit(
            "patch-revert-cannot-restore",
            PATCH,
            scoped(json!({
                "edits": [{"path": "src/big.txt", "op": "replace_exact", "target": "target", "replacement": "changed"}],
                "verify": [{"command": ["false"]}],
                "revert_on_verify_failure": true
            })),
        )
        .await;
    let rec = rig.settled(op).await;
    assert_eq!(rec.state, OperationState::Settled(Terminal::Succeeded));
    let res = rec.result.expect("patch result");
    assert_eq!(res.output["applied"], json!(true));
    assert!(res.output.get("reverted").is_none());
    assert!(
        res.output["revert_failed_reason"]
            .as_str()
            .is_some_and(|r| r.contains("src/big.txt") && r.contains("omitted")),
        "expected explicit revert_failed_reason, got {:?}",
        res.output
    );
    assert!(
        res.summary.contains("Automatic rollback failed"),
        "summary must mention rollback failure: {}",
        res.summary
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_eval_takes_the_writer_lease_only_when_write_is_true() {
    let rig = rig().await;
    let ro = rig
        .submit("eval-ro", EVAL, scoped(json!({"code": "return 1;"})))
        .await;
    let ro_rec = rig.settled(ro).await;
    assert_eq!(ro_rec.state, OperationState::Settled(Terminal::Succeeded));
    assert!(
        ro_rec.leases.is_empty(),
        "read-only workspace.eval.v1 must not hold a writer lease"
    );

    // Eval::run enforces `writer(&call)?` whenever `write: true`, so settling with Succeeded
    // proves the kernel acquired the workspace ExclusiveWrite lease before running the script.
    let rw = rig
        .submit(
            "eval-rw",
            EVAL,
            scoped(json!({"code": "ws.write('src/a.txt', 'x');", "write": true})),
        )
        .await;
    let _ = rig.succeeded(rw).await;
    // Neither read-only nor write eval commits a workspace step: the next patch is Generation 1.
    let patch = rig
        .submit(
            "patch-after-eval",
            PATCH,
            scoped(json!({"edits": [{"path": "src/a.txt", "target": "beta", "replacement": "b"}]})),
        )
        .await;
    assert_eq!(rig.succeeded(patch).await["generation"], json!(1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_drops_a_passing_steps_stderr_and_tails_each_stream_on_its_own() {
    let rig = rig().await;
    let run = rig
        .submit(
            "clean-run",
            RUN,
            scoped(json!({
                "stop_on_error": false,
                "stdout_tail_lines": 1,
                "stderr_tail_lines": 2,
                "steps": [{"command": ["noisy"]}, {"command": ["noisy-fail"]}],
            })),
        )
        .await;
    let output = rig.succeeded(run).await;
    assert_eq!(output["exit_code"], json!(2));
    let steps = output["steps"].as_array().expect("steps");
    assert_eq!(
        steps[0]["stderr"],
        json!(""),
        "a passing step's stderr is dropped"
    );
    let out = steps[0]["stdout"].as_str().expect("stdout");
    assert!(out.contains("out 3") && !out.contains("out 2"), "{out:?}");
    let err = steps[1]["stderr"].as_str().expect("stderr");
    assert!(
        err.contains("err 2") && err.contains("err 3") && !err.contains("err 1"),
        "a failing step keeps its stderr, tailed on its own: {err:?}"
    );
    let out = steps[1]["stdout"].as_str().expect("stdout");
    assert!(out.contains("out 3") && !out.contains("out 2"), "{out:?}");

    // Asked to keep it, a passing step's stderr stays, tailed by tail_lines.
    let kept = rig
        .submit(
            "kept-run",
            RUN,
            scoped(json!({"command": ["noisy"], "omit_stderr_on_success": false, "tail_lines": 1})),
        )
        .await;
    let output = rig.succeeded(kept).await;
    let err = output["steps"][0]["stderr"].as_str().expect("stderr");
    assert!(err.contains("warn 3") && !err.contains("warn 2"), "{err:?}");

    // grep + context_lines extracts matching hunks before tail truncation, and rejects empty grep.
    let grepped = rig
        .submit(
            "grepped-run",
            RUN,
            scoped(json!({"command": ["noisy-fail"], "grep": "out 2|err 2", "context_lines": 0})),
        )
        .await;
    let output = rig.succeeded(grepped).await;
    let out = output["steps"][0]["stdout"].as_str().expect("stdout");
    let err = output["steps"][0]["stderr"].as_str().expect("stderr");
    assert!(
        out.contains("2: out 2") && !out.contains("out 1") && !out.contains("out 3"),
        "{out:?}"
    );
    assert!(
        err.contains("2: err 2") && !err.contains("err 1") && !err.contains("err 3"),
        "{err:?}"
    );

    let empty_grep = rig
        .submit(
            "empty-grep",
            RUN,
            scoped(json!({"command": ["noisy"], "grep": " | "})),
        )
        .await;
    let (reason, _) = rig.refused(empty_grep).await;
    assert_eq!(reason, "SW_WORKSPACE_ARGUMENTS");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_shrinks_a_passing_steps_ansi_stderr_by_default_and_keeps_a_failing_steps() {
    let rig = rig().await;

    // By default a passing step answers clean stdout and no stderr.
    let pass = rig
        .submit(
            "run-noisy-default",
            RUN,
            scoped(json!({"command": ["noisy-ansi-pass"]})),
        )
        .await;
    let out = rig.succeeded(pass).await;
    assert_eq!(out["ok"], json!(true));
    assert_eq!(out["steps"][0]["stdout"], json!("ok 16/16 tests passed\n"));
    assert_eq!(out["steps"][0]["stderr"], json!(""));
    let after_bytes = serde_json::to_vec(&out["steps"]).expect("steps json").len();

    // Asked for the raw streams, the same step answers 200 coloured warning lines.
    let raw = rig
        .submit(
            "run-noisy-raw",
            RUN,
            scoped(
                json!({"command": ["noisy-ansi-pass"], "omit_stderr_on_success": false,
                "strip_ansi": false}),
            ),
        )
        .await;
    let (out_raw, _) = rig.succeeded_hydrated(raw).await;
    let raw_stderr = out_raw["steps"][0]["stderr"].as_str().expect("raw stderr");
    assert!(
        raw_stderr.contains("\u{001b}[33mwarn[200]:"),
        "explicit false for both flags keeps the raw stream: {raw_stderr:?}"
    );
    assert_eq!(raw_stderr.lines().count(), 200);
    let before_bytes = serde_json::to_vec(&out_raw["steps"])
        .expect("steps json")
        .len();
    eprintln!("workspace.run.v1 passing step: before={before_bytes} B, after={after_bytes} B");
    assert!(
        before_bytes > 12_000 && after_bytes < 400 && after_bytes * 30 < before_bytes,
        "expected a >30x smaller passing step (before={before_bytes} B, after={after_bytes} B)"
    );

    // A failing step keeps every line of its stderr, with the escapes stripped by default.
    let fail = rig
        .submit(
            "run-noisy-fail",
            RUN,
            scoped(json!({"command": ["noisy-ansi-fail"]})),
        )
        .await;
    let out_fail = rig.succeeded(fail).await;
    assert_eq!(out_fail["ok"], json!(false));
    assert_eq!(out_fail["exit_code"], json!(1));
    assert_eq!(
        out_fail["steps"][0]["stderr"],
        json!("AssertionError: expected 2 to equal 3\n  at test/noisy.test.mjs:42\n"),
        "a failing step's stderr is whole"
    );

    // Asked to omit stderr on success, a failing step still keeps it, raw when asked.
    let fail_raw = rig
        .submit(
            "run-noisy-fail-raw",
            RUN,
            scoped(
                json!({"command": ["noisy-ansi-fail"], "omit_stderr_on_success": true,
                "strip_ansi": false}),
            ),
        )
        .await;
    let out_fail_raw = rig.succeeded(fail_raw).await;
    assert_eq!(
        out_fail_raw["steps"][0]["stderr"],
        json!(
            "\u{001b}[31mAssertionError: expected 2 to equal 3\u{001b}[0m\n\u{001b}[2m  at test/noisy.test.mjs:42\u{001b}[0m\n"
        ),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_anchored_replace_range_applies_when_its_lines_hold_and_is_refused_when_not() {
    let rig = rig().await;
    let wrong = rig
        .submit(
            "anchor-wrong",
            PATCH,
            scoped(
                json!({"edits": [{"path": "src/a.txt", "op": "replace_range",
                "start_line": 1, "end_line": 2, "replacement": "one\ntwo",
                "expected_first_line": "alpha", "expected_last_line": "gamma"}]}),
            ),
        )
        .await;
    let (reason, message) = rig.refused(wrong).await;
    assert_eq!(reason, "SW_WORKSPACE_PATCH_REFUSED");
    assert!(
        message.contains("anchor_mismatch")
            && message.contains("edit 0")
            && message.contains("src/a.txt")
            && message.contains("\"beta\"")
            && message.contains("\"gamma\""),
        "{message}"
    );
    assert_eq!(rig.fs.file("src/a.txt").as_deref(), Some("alpha\nbeta\n"));
    assert_eq!(rig.fs.lock().patches, 0, "nothing was sent to be written");

    let right = rig
        .submit(
            "anchor-right",
            PATCH,
            scoped(
                json!({"edits": [{"path": "src/a.txt", "op": "replace_range",
                "start_line": 1, "end_line": 2, "replacement": "one\ntwo",
                "expected_first_line": "  alpha ", "expected_last_line": "beta"}]}),
            ),
        )
        .await;
    let output = rig.succeeded(right).await;
    assert_eq!(output["generation"], json!(1));
    assert_eq!(rig.fs.file("src/a.txt").as_deref(), Some("one\ntwo\n"));

    // Multi-line file: anchor_mismatch includes ±3 surrounding lines for 1-turn recovery.
    let lines: String = (1..=10).map(|i| format!("line-{i}\n")).collect();
    rig.fs
        .lock()
        .files
        .insert("src/multi.txt".into(), lines.into_bytes());
    let shifted = rig
        .submit(
            "anchor-context",
            PATCH,
            scoped(
                json!({"edits": [{"path": "src/multi.txt", "op": "replace_range",
                "start_line": 5, "end_line": 6, "replacement": "new",
                "expected_first_line": "line-4"}]}),
            ),
        )
        .await;
    let (reason, message) = rig.refused(shifted).await;
    assert_eq!(reason, "SW_WORKSPACE_PATCH_REFUSED");
    for n in 2..=8 {
        assert!(
            message.contains(&format!("line-{n}")),
            "expected surrounding ±3 context line-{n} in mismatch message:\n{message}"
        );
    }
    assert!(
        !message.contains("line-1\n") && !message.contains("line-9"),
        "context should stay bounded to ±3 lines:\n{message}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_best_effort_patch_applies_each_file_it_can_and_reverts_as_one_step() {
    let rig = rig().await;
    let before = rig.fs.lock().files.clone();
    let patch = rig
        .submit(
            "best-effort",
            PATCH,
            scoped(json!({"best_effort": true, "edits": [
                {"path": "src/a.txt", "target": "beta", "replacement": "gamma"},
                {"path": "src/dup.txt", "target": "same", "replacement": "other"},
            ]})),
        )
        .await;
    let output = rig.succeeded(patch).await;
    assert_eq!(output["applied"], json!(true));
    assert_eq!(output["touched"], json!(["src/a.txt"]));
    let failed = output["failed_edits"].as_array().expect("failed_edits");
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert_eq!(failed[0]["code"], json!("ambiguous_match"));
    assert_eq!(failed[0]["edit_index"], json!(1), "the batch's own index");
    assert_eq!(failed[0]["path"], json!("src/dup.txt"));
    assert_eq!(rig.fs.file("src/a.txt").as_deref(), Some("alpha\ngamma\n"));
    assert_eq!(rig.fs.file("src/dup.txt").as_deref(), Some("same\nsame\n"));

    let revert = rig
        .submit(
            "revert-best-effort",
            REVERT,
            scoped(json!({"operation": patch.to_string()})),
        )
        .await;
    rig.succeeded(revert).await;
    assert_eq!(rig.fs.lock().files, before, "the applied file is restored");

    // Every file refused: the batch is refused as one would be, with no step.
    let none = rig
        .submit(
            "best-effort-none",
            PATCH,
            scoped(json!({"best_effort": true, "edits": [
                {"path": "src/dup.txt", "target": "same", "replacement": "other"},
                {"path": "src/missing.txt", "target": "x", "replacement": "y"},
            ]})),
        )
        .await;
    let (reason, message) = rig.refused(none).await;
    assert_eq!(reason, "SW_WORKSPACE_PATCH_REFUSED");
    assert!(message.contains("ambiguous_match"), "{message}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_refreshes_its_digests_after_a_verify_that_changes_the_files() {
    let rig = rig().await;
    let stale = rig
        .submit(
            "fmt-stale",
            PATCH,
            scoped(json!({
                "edits": [{"path": "src/a.txt", "target": "beta", "replacement": "gamma"}],
                "verify": [{"command": ["fmt", "{touched}"]}],
            })),
        )
        .await;
    let output = rig.succeeded(stale).await;
    assert_eq!(
        output["after_digests"][0]["sha256"],
        json!(sha(b"alpha\ngamma\n")),
        "without the refresh the digest is the patch's own"
    );
    let fresh = rig
        .submit(
            "fmt-fresh",
            PATCH,
            scoped(json!({
                "edits": [{"path": "src/a.txt", "target": "gamma", "replacement": "delta"}],
                "verify": [{"command": ["fmt", "{touched}"]}],
                "refresh_digests_after_verify": true,
            })),
        )
        .await;
    let output = rig.succeeded(fresh).await;
    let now = rig.fs.file("src/a.txt").expect("the file");
    assert!(now.ends_with("// formatted\n// formatted\n"), "{now:?}");
    assert_eq!(output["after_digests"][0]["path"], json!("src/a.txt"));
    assert_eq!(
        output["after_digests"][0]["sha256"],
        json!(sha(now.as_bytes()))
    );

    // The refreshed digest is usable at once, and the step still reverts.
    let next = rig
        .submit(
            "fmt-next",
            PATCH,
            scoped(json!({"edits": [{"path": "src/a.txt", "target": "delta",
                "replacement": "epsilon", "expected_sha256": sha(now.as_bytes())}]})),
        )
        .await;
    assert_eq!(rig.succeeded(next).await["generation"], json!(3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_fast_path_answers_a_capsule_with_nothing_logged() {
    let rig = rig().await;
    {
        let mut state = rig.fs.lock();
        state.files.insert(
            "package.json".into(),
            br#"{"name": "web", "scripts": {"test": "vitest run", "lint": "oxlint ."},
                "devDependencies": {"vitest": "1"}}"#
                .to_vec(),
        );
        state
            .files
            .insert("pnpm-lock.yaml".into(), b"lockfileVersion: 9\n".to_vec());
        state.files.insert(
            ".somewhere/agent-hints.md".into(),
            b"# Hints\n\n- format with the project formatter before committing\n".to_vec(),
        );
    }
    let log = rig.daemon.log_reader().await.expect("the log");
    let last = log.last().expect("a cursor");
    assert!(rig.fast.serves(CAPSULE));
    let calls = rig.fs.lock().calls;
    let answer = rig
        .fast
        .call(
            &CapabilityName::new(CAPSULE).expect("a name"),
            scoped(json!({})),
            sw_kernel::DaemonIdentity::alone(rig.daemon.info().id),
            "2026-11-08T09:00:00Z".parse().expect("an instant"),
        )
        .await
        .expect("capsule");
    let out = &answer.output;
    assert_eq!(out["ecosystems"], json!(["node"]));
    assert_eq!(out["package_name"], json!("web"));
    assert_eq!(out["scripts"]["test"], json!("vitest run"));
    let commands = out["recommended_commands"].as_array().expect("commands");
    assert!(
        commands
            .iter()
            .any(|c| c["kind"] == json!("test") && c["command"] == json!(["pnpm", "run", "test"])),
        "{commands:?}"
    );
    assert!(
        commands
            .iter()
            .any(|c| c["kind"] == json!("install") && c["command"] == json!(["pnpm", "install"])),
        "{commands:?}"
    );
    assert_eq!(
        out["hints"],
        json!([
            "# Hints",
            "format with the project formatter before committing"
        ])
    );
    let top = out["top_entries"].as_array().expect("top entries");
    assert!(
        top.contains(&json!("src/")) && top.contains(&json!(".somewhere/")),
        "{top:?}"
    );
    assert!(top.contains(&json!("package.json")), "{top:?}");
    assert_eq!(
        rig.fs.lock().calls - calls,
        2,
        "one listing and one batched read"
    );
    assert!(
        serde_json::to_string(out).expect("json").len() < 3 << 10,
        "a capsule stays compact"
    );
    assert_eq!(
        log.last().expect("a cursor"),
        last,
        "nothing was written to the log"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revert_restores_patch_in_default_home_scope_without_repository_or_root() {
    let rig = rig().await;
    // Patch a file in default home scope (neither repository nor root passed).
    let patch_op = rig
        .submit(
            "home-patch",
            PATCH,
            json!({
                "machine": "local/int-9313",
                "edits": [{
                    "path": "scratch.txt",
                    "op": "write_file",
                    "content": "created in home scope\n",
                    "overwrite": true
                }]
            }),
        )
        .await;
    let patch_out = rig.succeeded(patch_op).await;
    assert_eq!(patch_out["applied"], json!(true));
    assert_eq!(patch_out["root"], json!("~"));

    // Revert with ONLY {machine, operation} — no repository, no root.
    let revert_op = rig
        .submit(
            "home-revert",
            REVERT,
            json!({
                "machine": "local/int-9313",
                "operation": patch_op.to_string(),
            }),
        )
        .await;
    let revert_out = rig.succeeded(revert_op).await;
    assert_eq!(revert_out["reverted"], json!(patch_op.to_string()));
    assert!(
        !rig.fs.lock().files.contains_key("scratch.txt"),
        "reverted home-scope file must be removed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_verify_omits_passing_ansi_stderr_by_default_and_preserves_failing_stderr() {
    let rig = rig().await;

    // (a) Passing verify with 200 lines of noisy ANSI stderr omits stderr and strips ANSI by default.
    let pass_default = rig
        .submit(
            "patch-verify-noisy-default",
            PATCH,
            scoped(json!({
                "edits": [{"path": "src/a.txt", "op": "replace_exact", "target": "beta", "replacement": "beta-1"}],
                "verify": [{"command": ["noisy-ansi-pass"]}]
            })),
        )
        .await;
    let out_default = rig.succeeded(pass_default).await;
    assert_eq!(out_default["applied"], json!(true));
    assert_eq!(out_default["verify"]["ok"], json!(true));
    let default_step = &out_default["verify"]["steps"][0];
    assert_eq!(
        default_step["stdout"],
        json!("ok 16/16 tests passed\n"),
        "ANSI escapes must be stripped from passing verify stdout by default"
    );
    assert_eq!(
        default_step["stderr"],
        json!(""),
        "passing verify stderr must be omitted by default"
    );
    let after_bytes = serde_json::to_vec(&out_default["verify"])
        .expect("verify json")
        .len();
    assert!(
        after_bytes <= 1024,
        "default passing verify payload must stay crisp <= 1 KiB, got {after_bytes} B"
    );

    // (b) Failing verify (exit_code != 0) preserves stderr with ANSI stripped by default.
    let fail_default = rig
        .submit(
            "patch-verify-noisy-fail",
            PATCH,
            scoped(json!({
                "edits": [{"path": "src/a.txt", "op": "replace_exact", "target": "beta-1", "replacement": "beta-2"}],
                "verify": [{"command": ["noisy-ansi-fail"]}]
            })),
        )
        .await;
    let out_fail = rig.succeeded(fail_default).await;
    assert_eq!(out_fail["verify"]["ok"], json!(false));
    assert_eq!(out_fail["verify"]["exit_code"], json!(1));
    let fail_stderr = out_fail["verify"]["steps"][0]["stderr"]
        .as_str()
        .expect("failing stderr");
    assert!(
        fail_stderr.contains("AssertionError: expected 2 to equal 3")
            && fail_stderr.contains("test/noisy.test.mjs:42")
            && !fail_stderr.contains('\u{001b}'),
        "failing verify must preserve diagnostic stderr with ANSI stripped by default: {fail_stderr:?}"
    );

    // (c1) Explicit top-level omit_stderr_on_success: false returns noisy stderr on success
    // (proving the before/after byte reduction: > 5 KiB unfiltered vs <= 1 KiB default).
    let pass_keep_top = rig
        .submit(
            "patch-verify-noisy-keep-top",
            PATCH,
            scoped(json!({
                "edits": [{"path": "src/a.txt", "op": "replace_exact", "target": "beta-2", "replacement": "beta-3"}],
                "verify": [{"command": ["noisy-ansi-pass"]}],
                "omit_stderr_on_success": false
            })),
        )
        .await;
    let (out_keep_top, spilled_top) = rig.succeeded_hydrated(pass_keep_top).await;
    assert_eq!(out_keep_top["verify"]["ok"], json!(true));
    assert!(
        spilled_top,
        "unfiltered 200-line noisy verify stderr exceeds inline payload budget and spills"
    );
    let kept_stderr = out_keep_top["verify"]["steps"][0]["stderr"]
        .as_str()
        .expect("kept stderr");
    assert!(
        kept_stderr.contains("warn[200]: verbose passing fixture diagnostic line")
            && !kept_stderr.contains('\u{001b}'),
        "explicit omit_stderr_on_success: false must preserve stderr (with ANSI still stripped by default): {kept_stderr:?}"
    );
    let before_bytes = serde_json::to_vec(&out_keep_top["verify"])
        .expect("verify json")
        .len();
    assert!(
        before_bytes > 5000 && after_bytes * 10 < before_bytes,
        "expected >10x verify payload reduction (before={before_bytes} B, after={after_bytes} B)"
    );

    // (c2) Explicit per-step omit_stderr_on_success: false & strip_ansi: false override defaults.
    let pass_keep_step = rig
        .submit(
            "patch-verify-noisy-keep-step",
            PATCH,
            scoped(json!({
                "edits": [{"path": "src/a.txt", "op": "replace_exact", "target": "beta-3", "replacement": "beta-4"}],
                "verify": [
                    {"command": ["noisy-ansi-pass"], "omit_stderr_on_success": false, "strip_ansi": false},
                    {"command": ["noisy-ansi-pass"]}
                ]
            })),
        )
        .await;
    let (out_keep_step, _) = rig.succeeded_hydrated(pass_keep_step).await;
    assert_eq!(out_keep_step["verify"]["ok"], json!(true));
    let step0_stderr = out_keep_step["verify"]["steps"][0]["stderr"]
        .as_str()
        .expect("step0 stderr");
    let step0_stdout = out_keep_step["verify"]["steps"][0]["stdout"]
        .as_str()
        .expect("step0 stdout");
    assert!(
        step0_stderr.contains("\u{001b}[33mwarn[200]:") && step0_stdout.contains("\u{001b}[32m"),
        "per-step overrides must preserve raw ANSI stderr/stdout on step 0"
    );
    assert_eq!(
        out_keep_step["verify"]["steps"][1]["stderr"],
        json!(""),
        "sibling step 1 without override still omits passing stderr"
    );
    assert_eq!(
        out_keep_step["verify"]["steps"][1]["stdout"],
        json!("ok 16/16 tests passed\n"),
        "sibling step 1 without override still strips ANSI"
    );
}
