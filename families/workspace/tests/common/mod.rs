#![allow(
    dead_code,
    unreachable_pub,
    reason = "each test binary uses some of what it shares"
)]
//! What the family's golden tests share: one instance, `local`, whose checkout holds a
//! repository's files in memory, and whose workspace calls hold files in memory too, and the
//! composition that registers the family over it.

pub mod fs;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use jiff::SignedDuration;
use sw_compute::{
    Constraints, Executor, Factory, GuestPath, Instance, InstanceId, LookupContext,
    OperationContext, ProviderError, ProviderKind, RunOutput, RunReply, RunRequest,
};
use sw_core::{Composer, Composition};
use sw_family_workspace::{
    Checkout, Contents, PathState, Reached, ReadAt, Settings, TreeState, Writes, register,
};
use sw_kernel::{Disposition, EffectFuture, Observation, SchemaDoc};

/// Which call of the checkout fails, and how.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]

pub enum Fault {
    None,
    /// The machine is stopped: every call answers at rest.
    AtRest,
    /// Reading the state fails.
    State,
    /// Running the command fails.
    Run,
    /// A write fails.
    Write,
    /// A read of content fails.
    Read,
    /// The machine reads as running and stops before the command runs.
    AtRestRun,
    /// The machine reads as running and stops before the write.
    AtRestWrite,
}

/// A repository in memory: its revision's files, its tree's, and the fault it answers with.
#[derive(Debug)]
pub struct Tree {
    pub revision: String,
    pub base: BTreeMap<String, Vec<u8>>,
    pub files: BTreeMap<String, Vec<u8>>,
    pub fault: Fault,
    /// A read answers that the content was over its limit.
    pub incomplete: bool,
}

impl Default for Tree {
    fn default() -> Self {
        let mut base = BTreeMap::new();
        for (p, c) in [("src/a.txt", "a1"), ("src/b.txt", "b1")] {
            base.insert(p.to_owned(), c.as_bytes().to_vec());
        }
        Self {
            revision: "rev1".into(),
            files: base.clone(),
            base,
            fault: Fault::None,
            incomplete: false,
        }
    }
}

#[derive(Debug, Default)]
pub struct Memory(Mutex<Tree>);

impl Memory {
    pub fn lock(&self) -> std::sync::MutexGuard<'_, Tree> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn failed(what: &str) -> ProviderError {
    ProviderError::Failed {
        reason: sw_compute::reason::SW_PROVIDER_FAILED,
        message: format!("the checkout's {what} failed"),
    }
}

impl Checkout for Memory {
    fn state<'a>(
        &'a self,
        _machine: &'a str,
        _repository: &'a GuestPath,
    ) -> EffectFuture<'a, Result<Reached<TreeState>, ProviderError>> {
        let tree = self.lock();
        let answer = match tree.fault {
            Fault::AtRest => Ok(Reached::AtRest {
                state: "stopped".into(),
            }),
            Fault::State => Err(failed("state")),
            Fault::None
            | Fault::Run
            | Fault::Write
            | Fault::Read
            | Fault::AtRestRun
            | Fault::AtRestWrite => {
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
                Ok(Reached::Answered(TreeState {
                    revision: tree.revision.clone(),
                    changed,
                }))
            }
        };
        Box::pin(async move { answer })
    }

    /// `write <path> <content>`, `remove <path>`, `commit`, which moves the revision, and
    /// `exit <status>`.
    fn run<'a>(
        &'a self,
        _machine: &'a str,
        _repository: &'a GuestPath,
        argv: Vec<String>,
        _timeout: SignedDuration,
    ) -> EffectFuture<'a, Result<Reached<RunOutput>, ProviderError>> {
        let mut tree = self.lock();
        let mut status = 0;
        let answer = if tree.fault == Fault::Run {
            Err(failed("run"))
        } else if tree.fault == Fault::AtRestRun {
            Ok(Reached::AtRest {
                state: "stopping".into(),
            })
        } else {
            match argv.as_slice() {
                [w, path, content] if w == "write" => {
                    tree.files
                        .insert(path.clone(), content.clone().into_bytes());
                }
                [r, path] if r == "remove" => {
                    tree.files.remove(path);
                }
                [c] if c == "commit" => tree.revision = "rev2".into(),
                [e, code] if e == "exit" => status = code.parse().unwrap_or(1),
                _ => {}
            }
            Ok(Reached::Answered(RunOutput {
                status,
                stdout: Vec::new(),
                stderr: Vec::new(),
                truncated: false,
            }))
        };
        Box::pin(async move { answer })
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
        let complete = !tree.incomplete;
        let answer = if tree.fault == Fault::Read {
            Err(failed("read"))
        } else {
            Ok(Reached::Answered(Contents { files, complete }))
        };
        Box::pin(async move { answer })
    }

    fn write<'a>(
        &'a self,
        _machine: &'a str,
        _repository: &'a GuestPath,
        writes: Writes,
    ) -> EffectFuture<'a, Result<Reached<()>, ProviderError>> {
        let mut tree = self.lock();
        let answer = if tree.fault == Fault::Write {
            Err(failed("write"))
        } else if tree.fault == Fault::AtRestWrite {
            Ok(Reached::AtRest {
                state: "stopping".into(),
            })
        } else {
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
            Ok(Reached::Answered(()))
        };
        Box::pin(async move { answer })
    }
}

/// The instance `local` of a kind named `test`, which runs nothing itself.
pub fn instance() -> Instance {
    let factory = Factory {
        kind: ProviderKind::new("test").expect("a kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        verbs: std::collections::BTreeSet::new(),
        class: sw_kernel::ProviderClass::EvidenceOnly,
        constraints: Constraints {
            architectures: vec!["amd64".into()],
            isolation: sw_compute::Isolation::Vm,
            persistence: sw_compute::Persistence::Persistent,
            max_memory_mib: None,
            allocation: sw_compute::Allocation::Enroll,
            hosts: Vec::new(),
            channel: false,
        },
        build: Arc::new(|_, _, _| unreachable!("built in the test")),
    };
    Instance::new(InstanceId::new("local").expect("an ID"), &factory)
}

#[derive(Debug)]
struct NoopExecutor;

impl Executor for NoopExecutor {
    fn run<'a>(
        &'a self,
        _op: &'a OperationContext,
        _request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        Box::pin(async {
            Ok(RunReply::NotRunning {
                state: sw_compute::MachineState::Stopped,
            })
        })
    }

    fn reconcile<'a>(
        &'a self,
        _lookup: &'a LookupContext,
        _request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "local".into(),
                    native: serde_json::json!({}),
                },
            })
        })
    }
}

/// The family registered over `local`, whose checkout is `memory`.
pub fn composition(memory: Arc<Memory>) -> Composition {
    let mut composer = Composer::new();
    let mut instance = instance();
    let executor: Arc<dyn Executor> = Arc::new(NoopExecutor);
    instance.executor = Some(executor.clone());
    instance.file_transfer = Some(Arc::new(sw_compute::ExecutorTransferFallback::new(
        executor,
    )));
    let id = instance.id.clone();
    composer.instance(instance);
    let settings = Settings {
        checkouts: BTreeMap::from([(id.clone(), memory as Arc<dyn Checkout>)]),
        workspace_fs: BTreeMap::from([(
            id,
            Arc::new(fs::MemoryFs::default()) as Arc<dyn sw_compute::WorkspaceFs>,
        )]),
        ..Settings::default()
    };
    register(&mut composer, &settings).expect("the family registers");
    composer.compose(1).expect("the composition")
}
