//! The family through core's real driver loop over an in-test instance whose checkout holds
//! files in memory: two edits of one checkout run in turn, the second waiting on the first's
//! Lease rather than refused; a revert restores only the files its step touched; a revert
//! that a later step overlaps is refused with nothing written; combine is refused.
use crate::common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::{GuestPath, ManualClock, ProviderError, RunOutput};
use sw_core::{Composer, Daemon, DriverConfig, Open, Started, driver};
use sw_family_workspace::{
    COMBINE, Checkout, Contents, EDIT, PathState, REVERT, Reached, ReadAt, Settings, TreeState,
    Writes, register,
};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Acquisition, EffectFuture, FoldSpec, Intent, IntentKey, KernelConfig, OperationId,
    OperationState, Principal, RngIds, Submitted, Terminal,
};

#[derive(Default)]
struct Tree {
    base: BTreeMap<String, Vec<u8>>,
    files: BTreeMap<String, Vec<u8>>,
    runs: usize,
}

/// The checkout, and whether its runs are held: a run waits until the test lets it go.
struct Memory(Mutex<Tree>, tokio::sync::watch::Sender<bool>);

impl Default for Memory {
    fn default() -> Self {
        Memory(Mutex::default(), tokio::sync::watch::Sender::new(false))
    }
}

impl Memory {
    fn hold(&self, held: bool) {
        self.1.send_replace(held);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Tree> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Checkout for Memory {
    fn state<'a>(
        &'a self,
        _machine: &'a str,
        _repository: &'a GuestPath,
    ) -> EffectFuture<'a, Result<Reached<TreeState>, ProviderError>> {
        let tree = self.lock();
        let mut changed = BTreeMap::new();
        for path in tree.base.keys().chain(tree.files.keys()) {
            let (b, n) = (tree.base.get(path), tree.files.get(path));
            let status = match (b, n) {
                (None, Some(_)) => "??",
                (Some(_), None) => " D",
                (Some(b), Some(n)) if b != n => " M",
                _ => continue,
            };
            changed.insert(
                path.clone(),
                PathState {
                    status: status.into(),
                    digest: n.map(|n| String::from_utf8_lossy(n).into_owned()),
                },
            );
        }
        Box::pin(async move {
            Ok(Reached::Answered(TreeState {
                revision: "rev1".into(),
                changed,
            }))
        })
    }

    fn run<'a>(
        &'a self,
        _machine: &'a str,
        _repository: &'a GuestPath,
        argv: Vec<String>,
        _timeout: SignedDuration,
    ) -> EffectFuture<'a, Result<Reached<RunOutput>, ProviderError>> {
        Box::pin(async move {
            let _ = self.1.subscribe().wait_for(|held| !*held).await;
            let mut tree = self.lock();
            tree.runs += 1;
            if let [w, path, content] = argv.as_slice()
                && w == "write"
            {
                tree.files
                    .insert(path.clone(), content.clone().into_bytes());
            }
            Ok(Reached::Answered(RunOutput {
                status: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                truncated: false,
            }))
        })
    }

    fn read<'a>(
        &'a self,
        _machine: &'a str,
        _repository: &'a GuestPath,
        at: ReadAt,
        paths: Vec<String>,
        _limit: usize,
    ) -> EffectFuture<'a, Result<Reached<Contents>, ProviderError>> {
        let tree = self.lock();
        let source = match at {
            ReadAt::Tree => &tree.files,
            ReadAt::Revision(_) => &tree.base,
        };
        let files = paths
            .into_iter()
            .map(|p| {
                let c = source.get(&p).cloned();
                (p, c)
            })
            .collect();
        Box::pin(async move {
            Ok(Reached::Answered(Contents {
                files,
                complete: true,
            }))
        })
    }

    fn write<'a>(
        &'a self,
        _machine: &'a str,
        _repository: &'a GuestPath,
        writes: Writes,
    ) -> EffectFuture<'a, Result<Reached<()>, ProviderError>> {
        let mut tree = self.lock();
        for (path, content) in writes {
            match content {
                Some(bytes) => {
                    tree.files.insert(path, bytes);
                }
                None => {
                    tree.files.remove(&path);
                }
            }
        }
        Box::pin(async { Ok(Reached::Answered(())) })
    }
}

pub(crate) fn policy() -> Policy {
    Policy {
        layers: vec![Layer::shipped("test").expect("the shipped layer")],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "*@*".into(),
                action: "*".into(),
                resources: vec!["*".into()],

                context: Default::default(),
            }],
        )
        .expect("saved"),
        evaluator: FoldSpec {
            view: "evaluator".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .expect("a digest"),
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    daemon: Daemon,
    memory: Arc<Memory>,
}

async fn rig() -> Rig {
    let memory = Arc::new(Memory::default());
    {
        let mut tree = memory.lock();
        for (p, c) in [("src/a.txt", "a1"), ("src/b.txt", "b1")] {
            tree.base.insert(p.into(), c.as_bytes().to_vec());
            tree.files.insert(p.into(), c.as_bytes().to_vec());
        }
    }
    let instance = common::instance();
    let id = instance.id.clone();
    let mut composer = Composer::new();
    composer.instance(instance);
    let settings = Settings {
        checkouts: BTreeMap::from([(id, memory.clone() as Arc<dyn Checkout>)]),
        ..Settings::default()
    };
    register(&mut composer, &settings).expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let dir = tempfile::tempdir().expect("a directory");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(21)),
            clock: Arc::new(ManualClock::new(
                "2026-11-08T09:00:00Z".parse().expect("an instant"),
            )),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    Rig {
        _dir: dir,
        daemon,
        memory,
    }
}

impl Rig {
    async fn submit(&self, key: &str, capability: &str, arguments: Value) -> OperationId {
        let intent = Intent {
            principal: "agent@test".parse::<Principal>().expect("a principal"),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("a key"),
            capability: sw_kernel::CapabilityName::new(capability).expect("a name"),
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

    async fn until(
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

    async fn settled(&self, id: OperationId) -> sw_kernel::Operation {
        self.until(id, "settled", |r| r.settled()).await
    }

    fn file(&self, path: &str) -> Option<String> {
        self.memory
            .lock()
            .files
            .get(path)
            .map(|b| String::from_utf8_lossy(b).into_owned())
    }
}

fn edit(path: &str, content: &str) -> Value {
    json!({"machine": "local/int-9313", "repository": "app", "command": ["write", path, content]})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_edits_run_in_turn_and_a_revert_restores_only_its_step() {
    let rig = rig().await;
    rig.memory.hold(true);
    let first = rig.submit("agent-a", EDIT, edit("src/a.txt", "a2")).await;
    let holder = rig.until(first, "ran", |r| r.effect_open).await;
    assert!(
        !holder.leases.is_empty(),
        "the running edit holds its Lease"
    );
    let second = rig.submit("agent-b", EDIT, edit("src/b.txt", "b2")).await;
    let waiting = rig
        .until(second, "waited", |r| {
            matches!(r.acquisition, Acquisition::Waiting(_))
        })
        .await;
    assert!(waiting.leases.is_empty(), "a waiter holds no Lease");
    assert_eq!(rig.memory.lock().runs, 0, "the held step has not run");
    rig.memory.hold(false);

    let a = rig.settled(first).await;
    let b = rig.settled(second).await;
    for record in [&a, &b] {
        assert_eq!(
            record.state,
            OperationState::Settled(Terminal::Succeeded),
            "{:?}",
            record.result
        );
    }
    let generation =
        |r: &sw_kernel::Operation| r.result.as_ref().map(|r| r.output["generation"].clone());
    assert_eq!(generation(&a), Some(json!(1)));
    assert_eq!(
        generation(&b),
        Some(json!(2)),
        "the second writer stepped after the first"
    );
    assert_eq!(
        b.result.as_ref().map(|r| r.output["workspace"].clone()),
        Some(json!("ws:local/int-9313#app"))
    );
    assert_eq!(
        a.result.as_ref().map(|r| r.artifacts.len()),
        Some(1),
        "the snapshot is the result's artifact"
    );

    let revert = rig
        .submit(
            "revert-a",
            REVERT,
            json!({"machine": "local/int-9313", "repository": "app", "operation": first.to_string()}),
        )
        .await;
    let reverted = rig.settled(revert).await;
    assert_eq!(
        reverted.state,
        OperationState::Settled(Terminal::Succeeded),
        "{:?}",
        reverted.result
    );
    assert_eq!(
        rig.file("src/a.txt").as_deref(),
        Some("a1"),
        "the step's file is restored"
    );
    assert_eq!(
        rig.file("src/b.txt").as_deref(),
        Some("b2"),
        "another step's file is untouched"
    );
    assert_eq!(generation(&reverted), Some(json!(3)));
    assert_eq!(
        reverted
            .result
            .as_ref()
            .map(|r| r.output["reverted"].clone()),
        Some(json!(first.to_string())),
        "the revert names the step it reverted"
    );

    // The revert's own step changed the same file after the edit's: reverting the edit
    // again is refused, and nothing is written.
    let again = rig
        .submit(
            "revert-a-again",
            REVERT,
            json!({"machine": "local/int-9313", "repository": "app", "operation": first.to_string()}),
        )
        .await;
    let refused = rig.settled(again).await;
    let error = refused
        .result
        .as_ref()
        .and_then(|r| r.error.clone())
        .expect("refused");
    assert_eq!(
        error.reason.as_str(),
        "SW_WORKSPACE_STEP_OVERWRITTEN",
        "{}",
        error.message
    );
    assert_eq!(rig.file("src/a.txt").as_deref(), Some("a1"));

    let combine = rig
        .submit(
            "combine",
            COMBINE,
            json!({"machine": "local/int-9313", "repository": "app", "from": ["other"]}),
        )
        .await;
    let combined = rig.settled(combine).await;
    let error = combined
        .result
        .as_ref()
        .and_then(|r| r.error.clone())
        .expect("refused");
    assert_eq!(error.code, sw_kernel::Code::CapabilityUnsupported);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revert_of_a_file_changed_outside_forge_writes_nothing() {
    let rig = rig().await;
    let first = rig.submit("agent-a", EDIT, edit("src/a.txt", "a2")).await;
    rig.settled(first).await;
    rig.memory
        .lock()
        .files
        .insert("src/a.txt".into(), b"edited in an IDE".to_vec());
    let revert = rig
        .submit(
            "revert-a",
            REVERT,
            json!({"machine": "local/int-9313", "repository": "app", "operation": first.to_string()}),
        )
        .await;
    let refused = rig.settled(revert).await;
    let error = refused
        .result
        .as_ref()
        .and_then(|r| r.error.clone())
        .expect("refused");
    assert_eq!(error.reason.as_str(), "SW_WORKSPACE_CHANGED_OUTSIDE");
    assert_eq!(rig.file("src/a.txt").as_deref(), Some("edited in an IDE"));
}

/// How long a wait for the daemon's next commit may last before the test fails. Each wait is
/// on this process's own driver, so the bound only ends a hang; no wait runs it out.
const COMMIT_WAIT: Duration = Duration::from_secs(10);

/// Waits for the driver's next commit, which is when anything a test reads through the
/// daemon can change, failing with `what` when none comes.
pub(crate) async fn committed(
    changes: &mut tokio::sync::watch::Receiver<Option<sw_kernel::Cursor>>,
    what: &str,
) {
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the driver's next commit
    tokio::time::timeout(COMMIT_WAIT, changes.changed())
        .await
        .unwrap_or_else(|_| panic!("{what}: no commit within {COMMIT_WAIT:?}"))
        .expect("the feed");
}
