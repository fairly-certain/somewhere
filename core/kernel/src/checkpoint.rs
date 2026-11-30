//! The checkpoint boundary (durability design, section 5, "The checkpoint boundary"). A
//! checkpoint is an Operation of a capability that declares `checkpoint`: a reconcilable
//! write with an owned Lease on the resource it captures. The kernel owns the boundary and
//! the seal; the capability owns the capture, its format and where it goes.
//!
//! - **Pause.** The checkpoint's owned Lease is the one exclusive sub-Lease under the
//!   resource's owner, so no other owned write on the resource begins while it holds it. No
//!   separate pause mechanism exists.
//! - **Settle.** Before the capture begins, the kernel establishes the boundary
//!   ([`establish`]): the checkpoint holds the sub-Lease under an owner that holds the
//!   resource, and nothing else the owner owns has an effect in flight or ended with its
//!   outcome unknown. Otherwise the checkpoint fails `SW_CHECKPOINT_BOUNDARY` before any
//!   effect: a complete checkpoint is refused rather than weakened. A live composite that
//!   names the resource, such as a create between two stages, holds no sub-Lease there, so
//!   the boundary also refuses while one stands, with `SW_CHECKPOINT_COMPOSITE` naming it
//!   (F60).
//! - **Seal.** The capture's `effect_begun` is the boundary: every entry about the resource
//!   before it is covered, and none after it until the checkpoint settles, because the
//!   sub-Lease holds. A checkpoint that succeeds writes its [`Seal`] in the result entry, in
//!   the same transaction, so no crash falls between the success and the seal.
//! - **Pin.** The last sealed checkpoint of each resource is [`Sealed`], folded from the
//!   seals in log order. A newer seal supersedes it; an interrupted, failed or unknown
//!   checkpoint never does, so the last verified one stays valid. A checkpoint's result is
//!   kept in full and never compacted, so its seal and artifacts outlive any compaction.
//!
//! - **Retire.** A capability that declares [`Pin::Retires`] removes a checkpoint's capture.
//!   The kernel refuses its effect `SW_CHECKPOINT_PINNED` in the transaction that would
//!   append its `effect_begun` while anything pins the checkpoint ([`pinned`]): an Operation
//!   not settled that names it in a member its capability declares [`Pin::Holds`] on, or its
//!   resource's last seal while the resource exists. A `Mode::CompatibleRead` Lease never
//!   blocks a writer, so a reader Lease cannot pin; the pin is this check, as the composite
//!   check is. A retire that succeeds records `checkpoint_retired` in its output, and the
//!   resource's last seal is then its newest seal not retired.
//!
//! Where one checkpoint stands is [`Phase`].
//!
//! [`Pin::Holds`]: crate::registry::Pin::Holds
//! [`Pin::Retires`]: crate::registry::Pin::Retires

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde_json::Value;
use sw_store::{Full, Txn};

use crate::cursor::{Cursor, Epoch, Seq};
use crate::entry::{Body, Entry};
use crate::id::OperationId;
use crate::kernel::{Abort, Core};
use crate::lease::ResourceKind;
use crate::operation::Operation;
use crate::owner::OwnerAt;
use crate::principal::IntentKey;
use crate::state::TerminalKind;

pub use sw_kernel_types::checkpoint::Seal;

/// The last sealed checkpoint of one resource: its identity, the cursor it covers, when it
/// sealed and what it captured. The Ownership ledger shows its age.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    pub resource: String,
    /// The checkpoint Operation: the checkpoint's identity.
    pub checkpoint: OperationId,
    pub key: IntentKey,
    pub boundary: Cursor,
    /// When the seal was recorded.
    pub at: Timestamp,
    pub capture: Value,
    /// Where the checkpoint was last written outside the store: the `location` a later
    /// succeeded Operation's `checkpoint_export` output names for this checkpoint, such as
    /// `machine.checkpoint.export.v1`'s. None until one is written.
    pub location: Option<String>,
}

/// Where one checkpoint stands. The transitions:
///
/// - `Pausing` to `Capturing` once the boundary is established and the capture's
///   `effect_begun` commits.
/// - `Pausing` to `Unsealed` when the boundary cannot be established, or the checkpoint is
///   cancelled before its capture.
/// - `Capturing` to `Sealed` when the capture succeeds: the seal and the success are one
///   transaction.
/// - `Capturing` to `Unsealed` when the capture fails or its outcome stays unknown.
/// - `Capturing` to `Capturing` when a process loss interrupted the capture: the kernel asks
///   the provider about the same attempt, and an absence runs it again from a new boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    /// Accepted, its capture not begun: it waits for or holds the sub-Lease under the
    /// resource's owner, so no other owned write on the resource begins.
    Pausing,
    /// The boundary held and the capture began at `boundary`.
    Capturing { boundary: Seq },
    /// It succeeded with its seal.
    Sealed(Seal),
    /// It ended without a seal: refused at the boundary, failed, cancelled or unknown.
    /// The resource's last sealed checkpoint stands.
    Unsealed(TerminalKind),
}

impl Phase {
    /// The phase of a checkpoint Operation from its record and journal.
    pub fn of(record: &Operation, journal: &[Entry]) -> Phase {
        if let Some(result) = &record.result {
            return match (&result.sealed, result.state) {
                (Some(seal), TerminalKind::Succeeded) => Phase::Sealed(seal.clone()),
                (_, state) => Phase::Unsealed(state),
            };
        }
        match boundary(journal) {
            Some(boundary) => Phase::Capturing { boundary },
            None => Phase::Pausing,
        }
    }
}

/// Why the boundary cannot be established, so the checkpoint is refused before its capture.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unestablished {
    #[error("no owner holds the resource, so nothing pauses its writes")]
    NoOwner,
    #[error("the checkpoint holds no sub-Lease under the resource's owner")]
    NotPaused,
    #[error("{0}, which the same owner owns, has an effect in flight")]
    InFlight(OperationId),
    #[error(
        "{0}, which the same owner owns, ended with its outcome unknown; a checkpoint cannot cover a write nobody can account for until a person resolves it"
    )]
    Unknown(OperationId),
    /// A live composite names the resource. It holds no sub-Lease between its stages, so a
    /// capture there would take the machine half-built (F60).
    #[error(
        "{0} ({1}) is still running on {2} and holds it between its stages; a capture now would take it half-built"
    )]
    Composite(OperationId, String, String),
}

impl Unestablished {
    /// The reason a refusal of this kind is recorded with.
    pub(crate) fn reason(&self) -> crate::reason::Reason {
        match self {
            Unestablished::Composite(..) => crate::reason::SW_CHECKPOINT_COMPOSITE,
            Unestablished::NoOwner
            | Unestablished::NotPaused
            | Unestablished::InFlight(_)
            | Unestablished::Unknown(_) => crate::reason::SW_CHECKPOINT_BOUNDARY,
        }
    }
}

/// Establishes the boundary for `record`'s capture: it acts under the owner that holds its
/// resource, holds the sub-Lease under it, and nothing else the owner owns is in flight or
/// unknown.
pub(crate) fn establish(core: &Core, record: &Operation) -> Result<(), Unestablished> {
    let owner = record.owner.ok_or(Unestablished::NoOwner)?;
    let id = resource_of(core, owner).ok_or(Unestablished::NoOwner)?;
    let OwnerAt::Holding { lease, .. } = OwnerAt::of(core, ResourceKind::Resource, &id) else {
        return Err(Unestablished::NoOwner);
    };
    let paused = core
        .leases
        .all()
        .any(|l| l.holder == record.id && l.under.is_some_and(|u| u.lease == lease));
    if !paused {
        return Err(Unestablished::NotPaused);
    }
    for other in crate::owner::owned(core, owner) {
        if other.id == record.id {
            continue;
        }
        if other.outcome_unknown() {
            return Err(Unestablished::Unknown(other.id));
        }
        if !other.settled() && other.effect_open {
            return Err(Unestablished::InFlight(other.id));
        }
    }
    if let Some(composite) = composite_on(core, record, &id) {
        return Err(Unestablished::Composite(
            composite.id,
            composite.capability.to_string(),
            id,
        ));
    }
    Ok(())
}

/// A live composite other than `record`'s own ancestors that names `resource`: through its
/// arguments as the resource fold reads them, or through any Lease it declares. A lifecycle
/// is handed a bare machine name and holds a workflow Lease on the name its instance
/// qualifies, while the owner holds the qualified one, so the declared resource member
/// alone misses it (F44's kind of mismatch).
fn composite_on<'a>(core: &'a Core, record: &Operation, resource: &str) -> Option<&'a Operation> {
    let machines = crate::pipeline::machine_names(&core.views);
    let mut ancestors = Vec::new();
    let mut parent = record.parent;
    while let Some(id) = parent {
        ancestors.push(id);
        parent = core.records.get(&id).and_then(|r| r.parent);
    }
    core.records.values().find(|r| {
        !r.settled()
            && r.id != record.id
            && !ancestors.contains(&r.id)
            && core.decl_for(r).is_some_and(|decl| {
                decl.composite.is_some()
                    && (crate::pipeline::resources_in(&machines, &decl, &r.arguments, &r.context)
                        .iter()
                        .any(|named| named == resource)
                        || decl.leases.iter().any(|lease| {
                            lease
                                .resource_in_context(&r.arguments, &machines, &r.context)
                                .as_deref()
                                == Some(resource)
                        }))
            })
    })
}

/// The seal of `record`'s capture, which succeeded with `capture`: its owner's resource and
/// the cursor of its last `effect_begun`. `None` when it has neither, which [`establish`]
/// rules out before any capture begins.
pub(crate) fn seal(
    core: &Core,
    tx: &Txn<'_, Full>,
    record: &Operation,
    capture: Value,
) -> Result<Option<Seal>, Abort> {
    let Some(resource) = record.owner.and_then(|owner| resource_of(core, owner)) else {
        return Ok(None);
    };
    let Some(seq) = core.journals.get(&record.id).and_then(|j| boundary(j)) else {
        return Ok(None);
    };
    let epoch: i64 = tx.query_row(
        "SELECT epoch FROM entries WHERE seq = ?1",
        [crate::log::int(seq.get())],
        |row| row.get(0),
    )?;
    Ok(Some(Seal {
        resource,
        boundary: Cursor {
            authority: core.daemon,
            epoch: Epoch::new(u64::try_from(epoch).unwrap_or(0)),
            seq,
        },
        capture,
    }))
}

/// The position of the journal's last `effect_begun`: where its latest capture began.
fn boundary(journal: &[Entry]) -> Option<Seq> {
    journal
        .iter()
        .rev()
        .find(|e| matches!(e.body, Body::EffectBegun(_)))
        .map(|e| e.seq)
}

/// The resource an owner holds, as its arguments name it.
fn resource_of(core: &Core, owner: OperationId) -> Option<String> {
    core.records
        .get(&owner)?
        .arguments
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// Why a retire of `checkpoint` by `record` is refused now, if it is: the Operation that
/// pins it, or the resource whose last seal it is. A checkpoint made by a composite that is an
/// ancestor of the retire, as a fork's own, is not pinned by being its resource's last seal:
/// the composite made it to drop it.
pub(crate) fn pinned(core: &Core, record: &Operation, checkpoint: &str) -> Option<String> {
    for other in core.records.values() {
        if other.id == record.id || other.settled() {
            continue;
        }
        let Some(decl) = core.decl_for(other) else {
            continue;
        };
        if let Some(crate::registry::Pin::Holds(pointer)) = &decl.pins
            && other.arguments.pointer(pointer).and_then(Value::as_str) == Some(checkpoint)
        {
            return Some(format!(
                "{} ({}) names checkpoint {checkpoint} and has not settled",
                other.id, other.capability
            ));
        }
    }
    let sealed = core
        .checkpoints
        .all()
        .find(|s| s.checkpoint.to_string() == checkpoint)?;
    if !matches!(
        OwnerAt::of(core, ResourceKind::Resource, &sealed.resource),
        OwnerAt::Holding { .. }
    ) {
        return None;
    }
    let made_by = core.records.get(&sealed.checkpoint).and_then(|c| c.parent);
    let mut parent = record.parent;
    while let Some(id) = parent {
        if Some(id) == made_by {
            return None;
        }
        parent = core.records.get(&id).and_then(|r| r.parent);
    }
    Some(format!(
        "checkpoint {checkpoint} is the last seal of {}, which still exists",
        sealed.resource
    ))
}

/// The sealed checkpoints of each resource, folded from the seals in log order, and the ones
/// retired since: a resource's last seal is its newest one not retired.
#[derive(Debug, Clone, Default)]
pub(crate) struct Checkpoints {
    seals: BTreeMap<String, Vec<Sealed>>,
    retired: std::collections::BTreeSet<OperationId>,
}

impl Checkpoints {
    /// Takes a result entry of `record`: a seal supersedes the resource's last.
    pub(crate) fn absorb(&mut self, record: &Operation, entry: &Entry) {
        let Body::Result(result) = &entry.body else {
            return;
        };
        if result.state == TerminalKind::Succeeded
            && let Some(written) = result.output.get("checkpoint_export")
        {
            self.written(written);
        }
        if result.state == TerminalKind::Succeeded
            && let Some(retired) = result
                .output
                .get("checkpoint_retired")
                .and_then(|r| r.get("checkpoint"))
                .and_then(Value::as_str)
                .and_then(|r| r.parse::<OperationId>().ok())
        {
            self.retired.insert(retired);
        }
        let (Some(seal), TerminalKind::Succeeded) = (&result.sealed, result.state) else {
            return;
        };
        self.seals
            .entry(seal.resource.clone())
            .or_default()
            .push(Sealed {
                resource: seal.resource.clone(),
                checkpoint: record.id,
                key: record.key.clone(),
                boundary: seal.boundary,
                at: entry.at,
                capture: seal.capture.clone(),
                location: None,
            });
    }

    /// Notes where a checkpoint was written, when it is still its resource's last seal.
    fn written(&mut self, written: &Value) {
        let (Some(checkpoint), Some(location)) = (
            written.get("checkpoint").and_then(Value::as_str),
            written.get("location").and_then(Value::as_str),
        ) else {
            return;
        };
        if let Some(sealed) = self
            .seals
            .values_mut()
            .flat_map(|s| s.iter_mut())
            .find(|s| s.checkpoint.to_string() == checkpoint)
        {
            sealed.location = Some(location.to_owned());
        }
    }

    /// The last seal of `resource`: its newest one not retired.
    pub(crate) fn of(&self, resource: &str) -> Option<&Sealed> {
        self.seals
            .get(resource)?
            .iter()
            .rev()
            .find(|s| !self.retired.contains(&s.checkpoint))
    }

    /// Each resource's last seal.
    pub(crate) fn all(&self) -> impl Iterator<Item = &Sealed> {
        self.seals.keys().filter_map(|resource| self.of(resource))
    }
}
