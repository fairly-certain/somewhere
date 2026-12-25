//! What the methods of [`Kind`](crate::Kind) take and answer.
//!
//! The receipts are K1's own, so the SDK's adapter adds nothing between a kind and the
//! kernel: an allocation answers an [`AllocationReceipt`], a start or a stop a
//! [`TransitionReceipt`], and a capture, a restore and a retire a [`CaptureReceipt`].

use std::collections::VecDeque;
use std::ops::Deref;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};

use jiff::SignedDuration;
use sw_compute::{
    AllocationReceipt, CaptureId, CaptureReceipt, Clock, ExecChunk, InstanceId, LookupContext,
    MachineState, OperationContext, ResourceGeneration, ResourceId, RestoreInto, RunRequest, Spec,
    TransitionReceipt,
};
use sw_kernel_types::{AbsenceBasis, Receipt};

/// A create's answer.
pub type Made = AllocationReceipt;
/// A delete's answer: the machine as it stood before.
pub type Gone = AllocationReceipt;
/// A start's or a stop's answer.
pub type Moved = TransitionReceipt;
/// A capture's, a restore's or a retire's answer.
pub type Captured = CaptureReceipt;

/// What a write runs under: the attempt, its key, the daemon and the deadline. It
/// dereferences to K1's [`OperationContext`].
#[derive(Debug, Clone)]
pub struct Effect(OperationContext);

impl Effect {
    pub fn new(op: OperationContext) -> Effect {
        Effect(op)
    }

    /// The attempt's key as text: send it as the provider's idempotency key with every write.
    pub fn key(&self) -> &str {
        self.0.key.as_str()
    }

    /// When the caller gives up on the call, if it set an instant.
    pub fn deadline(&self) -> Option<jiff::Timestamp> {
        self.0.deadline
    }

    pub fn op(&self) -> &OperationContext {
        &self.0
    }
}

impl Deref for Effect {
    type Target = OperationContext;

    fn deref(&self) -> &OperationContext {
        &self.0
    }
}

/// What a lookup asks about: the attempt and its key, and no deadline. It dereferences to
/// K1's [`LookupContext`].
#[derive(Debug, Clone)]
pub struct Lookup(LookupContext);

impl Lookup {
    pub fn new(at: LookupContext) -> Lookup {
        Lookup(at)
    }

    /// The key the write sent as its idempotency key.
    pub fn key(&self) -> &str {
        self.0.key.as_str()
    }

    pub fn at(&self) -> &LookupContext {
        &self.0
    }
}

impl Deref for Lookup {
    type Target = LookupContext;

    fn deref(&self) -> &LookupContext {
        &self.0
    }
}

/// What a listing runs under.
#[derive(Debug, Clone)]
pub struct Read {
    pub instance: InstanceId,
    pub clock: Arc<dyn Clock>,
}

/// What [`Kind::configure`](crate::Kind::configure) is given beside the configuration.
#[derive(Debug, Clone)]
pub struct Setup {
    /// The instance's ID, such as `acme`.
    pub instance: InstanceId,
    /// The only clock the kind reads.
    pub clock: Arc<dyn Clock>,
    /// The only way out of the process.
    pub net: crate::Net,
}

/// A create: the name, or none for the kind to choose one, and what the machine is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allocate {
    pub name: Option<String>,
    pub spec: Spec,
    pub purpose: Option<String>,
}

/// A delete: exactly one machine, at the Generation the caller read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delete {
    pub id: ResourceId,
    pub generation: ResourceGeneration,
}

/// A start, a stop or a capture of one machine by name, at the Generation the caller read
/// when it names one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub resource: String,
    pub generation: Option<ResourceGeneration>,
    /// When true on a stop, ask the provider to force-stop even if graceful shutdown or snapshotting fails.
    pub force: bool,
}

/// A restore of a capture into a new machine, or into the machine itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restore {
    pub capture: CaptureId,
    pub into: RestoreInto,
}

/// A capture to retire, and the machine it was of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureRef {
    pub capture: CaptureId,
    pub resource: String,
}

/// The write a lookup asks about, with the request it took.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attempted {
    Allocate(Allocate),
    Delete(Delete),
    Start(Target),
    Stop(Target),
    Run(RunRequest),
    Capture(Target),
    Restore(Restore),
    Retire(CaptureRef),
}

impl Attempted {
    /// The verb's name, as an observation names it.
    pub fn name(&self) -> &'static str {
        match self {
            Attempted::Allocate(_) => "allocate",
            Attempted::Delete(_) => "delete",
            Attempted::Start(_) => "start",
            Attempted::Stop(_) => "stop",
            Attempted::Run(_) => "run",
            Attempted::Capture(_) => "capture",
            Attempted::Restore(_) => "restore",
            Attempted::Retire(_) => "retire",
        }
    }
}

/// What a completed write answered, as its lookup finds it again.
#[derive(Debug, Clone, PartialEq)]
pub enum Done {
    Allocated(AllocationReceipt),
    Moved(TransitionReceipt),
    Captured(CaptureReceipt),
    /// The kernel's receipt, already built.
    Receipt(Receipt),
}

impl From<AllocationReceipt> for Done {
    fn from(r: AllocationReceipt) -> Done {
        Done::Allocated(r)
    }
}

impl From<TransitionReceipt> for Done {
    fn from(r: TransitionReceipt) -> Done {
        Done::Moved(r)
    }
}

impl From<CaptureReceipt> for Done {
    fn from(r: CaptureReceipt) -> Done {
        Done::Captured(r)
    }
}

impl Done {
    /// The kernel's receipt, with `instance` as the provider.
    pub fn receipt(&self, instance: &InstanceId) -> Receipt {
        match self {
            Done::Allocated(r) => r.receipt(instance),
            Done::Moved(r) => r.receipt(instance),
            Done::Captured(r) => r.receipt(instance),
            Done::Receipt(r) => r.clone(),
        }
    }
}

/// What a lookup found of an attempt, read from the provider and never from memory.
#[derive(Debug, Clone, PartialEq)]
pub enum Found {
    /// The write happened. A repeated write under the same attempt answers the same.
    Completed(Box<Done>),
    /// The provider has not settled the attempt yet: ask again after `retry`.
    Pending { retry: SignedDuration },
    /// The write did not happen, proven by the provider read named in `proof`. It may run
    /// again under the same attempt. An empty proof is read as unknown.
    Absent { proof: String, basis: AbsenceBasis },
    /// The provider cannot say.
    Unknown { why: String },
}

impl Found {
    /// Completed, with what the write answered.
    pub fn completed(done: impl Into<Done>) -> Found {
        Found::Completed(Box::new(done.into()))
    }

    /// Absent, proven by the provider's record of the attempts it took: its idempotency
    /// keys.
    pub fn absent(proof: impl Into<String>) -> Found {
        Found::Absent {
            proof: proof.into(),
            basis: AbsenceBasis::AttemptRecord,
        }
    }

    /// Absent, proven by the target's state, for a write that converges: a start or a stop.
    pub fn absent_from_state(proof: impl Into<String>) -> Found {
        Found::Absent {
            proof: proof.into(),
            basis: AbsenceBasis::ConvergingState,
        }
    }

    pub fn unknown(why: impl Into<String>) -> Found {
        Found::Unknown { why: why.into() }
    }
}

/// How a command ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ran {
    /// It ran and exited with this status. A non-zero status is an answer, not an error.
    Exited(i32),
    /// The machine is not running, in this state. Nothing ran and nothing was started.
    NotRunning { state: MachineState },
    /// Interactive PTY attach descriptor prepared for the bundle host.
    Attach(sw_compute::TtyAttach),
}

/// The most bytes of output a command holds before a write of more waits for the reader.
const BUFFERED: usize = 1 << 20;

#[derive(Debug, Default)]
pub(crate) struct Buffer {
    pub(crate) chunks: VecDeque<ExecChunk>,
    bytes: usize,
    writer: Option<Waker>,
}

impl Buffer {
    pub(crate) fn pop(&mut self) -> Option<ExecChunk> {
        let chunk = self.chunks.pop_front()?;
        if let ExecChunk::Stdout(b) | ExecChunk::Stderr(b) = &chunk {
            self.bytes = self.bytes.saturating_sub(b.len());
        }
        if let Some(writer) = self.writer.take() {
            writer.wake();
        }
        Some(chunk)
    }
}

/// Where a command's output goes as it comes: the SDK streams it to the caller.
#[derive(Debug, Clone, Default)]
pub struct Output {
    pub(crate) buffer: Arc<Mutex<Buffer>>,
}

impl Output {
    pub(crate) fn lock(&self) -> MutexGuard<'_, Buffer> {
        self.buffer.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn put(&self, chunk: ExecChunk, len: usize) {
        let mut chunk = Some(chunk);
        std::future::poll_fn(|cx| {
            let mut buffer = self.lock();
            if buffer.bytes > 0 && buffer.bytes + len > BUFFERED {
                buffer.writer = Some(cx.waker().clone());
                return Poll::Pending;
            }
            if let Some(chunk) = chunk.take() {
                buffer.bytes += len;
                buffer.chunks.push_back(chunk);
            }
            Poll::Ready(())
        })
        .await;
    }

    /// Bytes the command wrote to its standard output.
    pub async fn stdout(&self, bytes: impl Into<Vec<u8>>) {
        let bytes = bytes.into();
        if !bytes.is_empty() {
            let len = bytes.len();
            self.put(ExecChunk::Stdout(bytes), len).await;
        }
    }

    /// Bytes the command wrote to its standard error.
    pub async fn stderr(&self, bytes: impl Into<Vec<u8>>) {
        let bytes = bytes.into();
        if !bytes.is_empty() {
            let len = bytes.len();
            self.put(ExecChunk::Stderr(bytes), len).await;
        }
    }

    /// Output past the kind's cap was dropped.
    pub fn truncated(&self) {
        self.lock().chunks.push_back(ExecChunk::Truncated);
    }

    pub(crate) fn has_output(&self) -> bool {
        !self.lock().chunks.is_empty()
    }
}
