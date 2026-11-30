//! Fault injection for the crash sweep (rust-workspace.md, "The sweep"). Only the `faults`
//! feature builds this module, and nothing `forged` links enables it, so a shipped daemon
//! has no hook and no planted bug.
//!
//! The hook fires after each committed transaction, once for every entry it appended, in
//! log order. A kill makes the kernel call that committed it return
//! [`KernelError::Killed`](crate::KernelError::Killed): the transaction is durable, and the
//! driver drops the kernel without anything more written, as a process loss leaves it.

use crate::cursor::Seq;
use crate::entry::EntryKind;
use crate::id::{DaemonId, OperationId};
use crate::principal::{CapabilityName, IntentKey};

/// One journal boundary: an entry of one Operation that a committed transaction appended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Boundary {
    pub daemon: DaemonId,
    pub operation: OperationId,
    pub capability: CapabilityName,
    pub key: IntentKey,
    /// The kind of the entry the boundary follows.
    pub after: EntryKind,
    /// The intent of an `admitted` entry, such as `steer`.
    pub intent: Option<&'static str>,
    pub seq: Seq,
    /// The first position the committed transaction appended: every boundary of one
    /// transaction names the same, and a kill at any of them leaves the same store.
    pub transaction: Seq,
}

/// What a hook asks the kernel to do at a boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FaultAction {
    #[default]
    Continue,
    /// Stop the daemon here: its call answers `Killed` and the driver drops it.
    Kill,
}

/// Each entry a committed transaction appended, as its boundary names it: its Operation, its
/// kind, an admission's intent and its position.
pub(crate) fn committed(
    committed: &[(crate::cursor::Cursor, crate::entry::Entry)],
) -> Vec<(OperationId, EntryKind, Option<&'static str>, Seq)> {
    committed
        .iter()
        .map(|(c, e)| {
            let intent = match &e.body {
                crate::entry::Body::Admitted(admitted) => Some(admitted.intent()),
                crate::entry::Body::Accepted(_)
                | crate::entry::Body::Intent(_)
                | crate::entry::Body::EffectBegun(_)
                | crate::entry::Body::Receipt(_)
                | crate::entry::Body::Result(_)
                | crate::entry::Body::Published(_)
                | crate::entry::Body::Settled(_)
                | crate::entry::Body::Note(_)
                | crate::entry::Body::Resnapshot(_) => None,
            };
            (e.operation, e.kind(), intent, c.seq)
        })
        .collect()
}

/// Called at every boundary.
pub trait FaultHook: Send {
    fn at(&mut self, boundary: &Boundary) -> FaultAction;

    /// Whether the store's volume reads full now. While it does, every transaction that
    /// appends to the log fails and rolls back as SQLite fails one on a full volume,
    /// "database or disk is full", and a transaction that appends nothing commits, as one
    /// that writes no page does (F159).
    fn full(&self) -> bool {
        false
    }
}

/// Bugs planted in the kernel to prove the sweep and the invariants catch them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Planted {
    /// A lost worker's busy claim stays held at its fence, so a resume runs beside a worker
    /// that may still act.
    pub lost_worker_unfenced: bool,
    /// A reconcilable write a process loss interrupted runs again without asking its
    /// provider, as an idempotent write would.
    pub rerun_without_lookup: bool,
    /// An owned Operation that ends unknown wakes its owner as a release would, so the
    /// owner lets the resource go with nobody's evidence (O4).
    pub release_owner_on_unknown: bool,
    /// A reconcilable write whose provider answered pending runs its effect again instead
    /// of waiting and asking again (O4).
    pub retry_after_pending: bool,
    /// Each observation after a pending answer counts a restart, as a process loss does
    /// (O4).
    pub restart_on_pending: bool,
    /// Creating a resource's owner creates a second one beside it (O4).
    pub second_owner: bool,
}

/// What a debug kernel does when a `Commit` invariant does not hold after a transaction
/// (crate::invariant).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnBreach {
    /// Panic with `invariant <name>: <detail>`: a test stops at the commit that broke it.
    #[default]
    Panic,
    /// Keep the breach for [`Kernel::breaches`](crate::Kernel::breaches) and go on, for a
    /// run with a bug planted that reads its report at rest.
    Report,
}

/// A build's history beside the cut (F81), which a test build declares in [`Faults`].
pub use sw_store::{Addition, History, Retired};

/// The fault configuration a kernel is opened with.
#[derive(Default)]
pub struct Faults {
    pub hook: Option<Box<dyn FaultHook>>,
    pub planted: Planted,
    /// A test build's own history beside the cut, in place of this build's: a build that
    /// declares an optional addition, which the store history's proof opens the cut's
    /// fixture with (F81).
    pub history: Option<sw_store::History>,
    /// What a debug build does on a breach of a `Commit` invariant.
    pub on_breach: OnBreach,
}

impl Faults {
    /// Whether the hook says the store's volume is full now.
    pub(crate) fn full(&self) -> bool {
        self.hook.as_ref().is_some_and(|hook| hook.full())
    }
}

impl std::fmt::Debug for Faults {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Faults")
            .field("hook", &self.hook.is_some())
            .field("planted", &self.planted)
            .field("history", &self.history)
            .field("on_breach", &self.on_breach)
            .finish()
    }
}

pub use sw_kernel_types::faults::attempt;

/// Writes an entry of `kind` with `body`'s members into the store at `path` for
/// `operation`, as a newer build would write a kind this one does not know (S10's
/// `write_newer_entry`). The store must not be open: the daemon is stopped first.
pub fn write_entry(
    path: &std::path::Path,
    operation: OperationId,
    epoch: u64,
    kind: &str,
    body: &serde_json::Map<String, serde_json::Value>,
    at: jiff::Timestamp,
) -> Result<crate::cursor::Seq, crate::error::KernelError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(files): the fault writes a journal entry behind the store's back"
    )]
    let connection = rusqlite::Connection::open(path)?;
    connection.execute(
        "INSERT INTO entries (epoch, operation, kind, at, body) VALUES (?1, ?2, ?3, ?4, ?5)",
        (
            i64::try_from(epoch).unwrap_or(i64::MAX),
            operation.to_string(),
            kind,
            crate::entry::print_at(at),
            serde_json::Value::Object(body.clone()).to_string(),
        ),
    )?;
    Ok(crate::cursor::Seq::new(
        u64::try_from(connection.last_insert_rowid()).unwrap_or(0),
    ))
}

/// Drops `operation`'s wait from the kernel's wake index while its record still waits, as an
/// index that lost a row would: the index is folded again from the log without that
/// Operation's entries. The index and the records fold the same entries with the same
/// transitions, so no store breaks `every_wait_subject_indexed`; only this seam plants it,
/// between two commits.
pub fn forget_wait(
    kernel: &mut crate::Kernel,
    operation: OperationId,
) -> Result<(), crate::error::KernelError> {
    let logged = kernel.reader()?.after(Seq::ZERO, usize::MAX)?;
    let kept: Vec<crate::entry::Entry> = logged
        .into_iter()
        .filter_map(|l| l.entry.ok())
        .filter(|e| e.operation != operation)
        .collect();
    kernel.core.wake = crate::wake::WakeIndex::fold(&kept);
    Ok(())
}

/// Drops `operation` from the wake index's row of `subject` while its wait still names the
/// subject, as an index that lost one row would. No fold of entries makes it: the index adds
/// and removes a wait's rows together.
pub fn forget_wait_row(
    kernel: &mut crate::Kernel,
    operation: OperationId,
    subject: &crate::WaitSubject,
) {
    kernel.core.wake.forget_row(operation, subject);
}

/// Reads the Lease table the store holds now, through `connection`, into the running kernel,
/// as a kernel whose table in memory lost or gained a row behind its back would hold it: a
/// test doctors the store's `leases` rows between two commits, then calls this.
pub fn reload_leases(
    kernel: &mut crate::Kernel,
    connection: &rusqlite::Connection,
) -> Result<(), crate::error::KernelError> {
    kernel.core.leases = crate::lease::LeaseTable::load(connection)?;
    Ok(())
}
