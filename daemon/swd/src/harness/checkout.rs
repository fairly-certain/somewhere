//! The harness's checkout over a fake (R2 commit 21; moved from the fake kind in K1 phase 5):
//! each machine's repositories as the fake's world holds them, files at a revision and the
//! files now, as the instance's configuration lists them under `checkouts`. A command is one
//! of `write <path> <content>`, `remove <path>` and `true`; any other exits 127, as an unknown
//! program does. A machine that is not running answers that it is at rest, and nothing runs.
//! While the control socket holds the checkout every command waits, registering its waker,
//! until the hold is released, so a writer step can be held while a second writer waits
//! behind it.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use jiff::SignedDuration;
use sha2::{Digest as _, Sha256};
use sw_compute::{GuestPath, ProviderError, RunOutput};
use sw_family_workspace::{
    Checkout as Trait, Contents, PathState, Reached, ReadAt, TreeState, Writes,
};
use sw_kernel::EffectFuture;
use sw_provider_fake::Fake;

/// Whether every command waits, and the commands that do.
#[derive(Debug, Default)]
struct Hold {
    held: bool,
    wakers: Vec<Waker>,
}

/// The fake's checkout. Clones share it.
#[derive(Debug, Clone)]
pub(crate) struct Checkout {
    fake: Fake,
    hold: Arc<Mutex<Hold>>,
}

impl Checkout {
    pub(crate) fn new(fake: Fake) -> Self {
        Self {
            fake,
            hold: Arc::default(),
        }
    }

    fn hold(&self) -> MutexGuard<'_, Hold> {
        self.hold.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every command waits until the hold is released: a slow writer step another writer
    /// waits behind.
    pub(crate) fn hold_commands(&self) {
        self.hold().held = true;
    }

    /// Lets every held command go.
    pub(crate) fn release(&self) {
        let mut hold = self.hold();
        hold.held = false;
        for waker in hold.wakers.drain(..) {
            waker.wake();
        }
    }
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// One command, which waits while the checkout is held.
struct Run {
    checkout: Checkout,
    machine: String,
    repository: GuestPath,
    argv: Vec<String>,
}

impl Future for Run {
    type Output = Result<Reached<RunOutput>, ProviderError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut hold = this.checkout.hold();
        if hold.held {
            hold.wakers.push(cx.waker().clone());
            return Poll::Pending;
        }
        let mut world = this.checkout.fake.world();
        let tree = match world.tree(&this.machine, this.repository.as_str()) {
            Ok(Ok(tree)) => tree,
            Ok(Err(at)) => return Poll::Ready(Ok(Reached::AtRest { state: at })),
            Err(error) => return Poll::Ready(Err(error)),
        };
        let (status, stderr) = match this.argv.as_slice() {
            [write, path, content] if write == "write" => {
                tree.files
                    .insert(path.clone(), content.clone().into_bytes());
                (0, String::new())
            }
            [remove, path] if remove == "remove" => {
                tree.files.remove(path);
                (0, String::new())
            }
            [done] if done == "true" => (0, String::new()),
            _ => (
                127,
                "the fake checkout runs write <path> <content>, remove <path> and true".to_owned(),
            ),
        };
        Poll::Ready(Ok(Reached::Answered(RunOutput {
            status,
            stdout: Vec::new(),
            stderr: stderr.into_bytes(),
            truncated: false,
        })))
    }
}

impl Trait for Checkout {
    fn state<'a>(
        &'a self,
        machine: &'a str,
        repository: &'a GuestPath,
    ) -> EffectFuture<'a, Result<Reached<TreeState>, ProviderError>> {
        Box::pin(async move {
            let mut world = self.fake.world();
            let tree = match world.tree(machine, repository.as_str())? {
                Ok(tree) => tree,
                Err(at) => return Ok(Reached::AtRest { state: at }),
            };
            let mut changed = BTreeMap::new();
            for path in tree.base.keys().chain(tree.files.keys()) {
                let (base, now) = (tree.base.get(path), tree.files.get(path));
                let status = match (base, now) {
                    (None, Some(_)) => "??",
                    (Some(_), None) => " D",
                    (Some(b), Some(n)) if b != n => " M",
                    _ => continue,
                };
                changed.insert(
                    path.clone(),
                    PathState {
                        status: status.to_owned(),
                        digest: now.map(|n| digest(n)),
                    },
                );
            }
            Ok(Reached::Answered(TreeState {
                revision: tree.revision.clone(),
                changed,
            }))
        })
    }

    fn run<'a>(
        &'a self,
        machine: &'a str,
        repository: &'a GuestPath,
        argv: Vec<String>,
        _timeout: SignedDuration,
    ) -> EffectFuture<'a, Result<Reached<RunOutput>, ProviderError>> {
        Box::pin(Run {
            checkout: self.clone(),
            machine: machine.to_owned(),
            repository: repository.clone(),
            argv,
        })
    }

    fn read<'a>(
        &'a self,
        machine: &'a str,
        repository: &'a GuestPath,
        at: ReadAt,
        paths: Vec<String>,
        limit: usize,
    ) -> EffectFuture<'a, Result<Reached<Contents>, ProviderError>> {
        Box::pin(async move {
            let mut world = self.fake.world();
            let tree = match world.tree(machine, repository.as_str())? {
                Ok(tree) => tree,
                Err(at) => return Ok(Reached::AtRest { state: at }),
            };
            let source = match &at {
                ReadAt::Tree => &tree.files,
                ReadAt::Revision(r) if *r == tree.revision => &tree.base,
                ReadAt::Revision(_) => &BTreeMap::new(),
            };
            let mut out = Contents {
                files: BTreeMap::new(),
                complete: true,
            };
            let mut total = 0;
            for path in paths {
                let content = source.get(&path).cloned();
                total += content.as_ref().map_or(0, Vec::len);
                if total > limit {
                    out.complete = false;
                    break;
                }
                out.files.insert(path, content);
            }
            Ok(Reached::Answered(out))
        })
    }

    fn write<'a>(
        &'a self,
        machine: &'a str,
        repository: &'a GuestPath,
        writes: Writes,
    ) -> EffectFuture<'a, Result<Reached<()>, ProviderError>> {
        Box::pin(async move {
            let mut world = self.fake.world();
            let tree = match world.tree(machine, repository.as_str())? {
                Ok(tree) => tree,
                Err(at) => return Ok(Reached::AtRest { state: at }),
            };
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
        })
    }
}
