//! Lease types and the pure in-memory Lease state machine (kernel.md, Lease; "Fencing
//! number"). One holder per resource, any number of compatible readers beside it, and a
//! fencing number per resource that only increases.
//!
//! `LeaseState` owns fence allocation so [`Fence`](crate::attempt::Fence) keeps no public
//! constructor and no arithmetic anywhere in the workspace; `forge-kernel`'s `LeaseTable`
//! persists mutations through [`LeaseStore`].

mod state;

use std::fmt;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::attempt::Fence;
use crate::error::{Code, Refusal};
use crate::generation::{GenerationMismatch, GenerationValue, Subject};
use crate::id::{LeaseId, OperationId};
use crate::reason;

pub use state::{LeaseState, LeaseStore};

/// Whether a declared Lease scopes its resource across the whole host or per Context.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseScope {
    /// Host-wide resource (default): physical machines, provider instances, host hardware.
    #[default]
    Host,
    /// Context-isolated resource: logical workspaces, workflows, and Context-owned state.
    Context,
}

/// What a Lease is held on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Workspace,
    Device,
    Workflow,
    Resource,
    /// A daemon's busy claim on an Operation it is executing.
    Busy,
}

/// How the holder uses the resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    ExclusiveWrite,
    /// Never waits and never blocks a writer; invalidated once a writer moves the
    /// Generation it was bound to.
    CompatibleRead,
    /// A resource's owner, held for the resource's life.
    Owner,
    Busy,
}

/// A resource at the Generation the holder saw. A replaced device on the same path or a
/// recreated machine with the same name is another Generation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ResourceRef {
    pub kind: ResourceKind,
    pub id: String,
    pub generation: u64,
}

impl ResourceRef {
    /// The busy claim's resource: the Operation itself.
    pub fn busy(operation: OperationId) -> Self {
        Self {
            kind: ResourceKind::Busy,
            id: operation.to_string(),
            generation: 0,
        }
    }

    pub(crate) fn key(&self) -> (ResourceKind, String) {
        (self.kind, self.id.clone())
    }
}

impl fmt::Display for ResourceRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = serde_json::to_value(self.kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        write!(f, "{kind} {}", self.id)
    }
}

/// The owner Lease a sub-Lease is under, with the owner's fence when it was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Under {
    pub lease: LeaseId,
    pub fence: Fence,
}

/// One holder's claim on a resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Lease {
    pub id: LeaseId,
    pub resource: ResourceRef,
    pub holder: OperationId,
    pub mode: Mode,
    pub acquired_at: Timestamp,
    pub expires: Timestamp,
    pub fence: Fence,
    // ast-grep-ignore: no-new-state-flag -- debt(flag): a Lease state enum: Held, Fenced
    pub fenced: bool,
    pub under: Option<Under>,
    /// Operations waiting for its release.
    pub waiting: Vec<OperationId>,
    /// How long each presentation of the Lease keeps it: its declared length, by which an
    /// effect that runs again renews it.
    #[serde(skip)]
    pub ttl: SignedDuration,
}

/// Where a resource's Lease stands at an instant: the Lease lifecycle as one exhaustive
/// match. `Free` has no holder; `Held` is a holder within its expiry; `WaitedOn` is a
/// holder others wait for, still within its expiry; `Expired` is a holder past its expiry
/// that nobody waits for, which keeps the resource (expiry alone never frees one);
/// `Fenced` is a holder whose fence is refused, released by its own settlement or by
/// anyone else. The transitions are [`LeaseState::acquire`] (`Free` to `Held`),
/// [`LeaseState::wait`] (to `WaitedOn`), [`LeaseState::sweep`] (an expired `WaitedOn` to
/// `Fenced`) and [`LeaseState::release`] (back to `Free`, the fence number kept), and a
/// compatible reader stands beside any of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseAt<'a> {
    Free,
    Held(&'a Lease),
    WaitedOn(&'a Lease),
    Expired(&'a Lease),
    Fenced(&'a Lease),
}

impl<'a> LeaseAt<'a> {
    /// The Lease of a resource that has a holder.
    pub fn holder(self) -> Option<&'a Lease> {
        match self {
            LeaseAt::Free => None,
            LeaseAt::Held(l) | LeaseAt::WaitedOn(l) | LeaseAt::Expired(l) | LeaseAt::Fenced(l) => {
                Some(l)
            }
        }
    }

    /// Whether the expiry sweep fences the holder now: past its expiry while someone
    /// waits. An owner Lease and a busy claim never are.
    pub(crate) fn due_for_fence(self, now: Timestamp) -> bool {
        matches!(self, LeaseAt::WaitedOn(l)
            if l.expires <= now && !matches!(l.mode, Mode::Owner | Mode::Busy))
    }
}

/// How a Lease an Operation holds stands when its effect runs, as the effect is handed it
/// and a result binds it (contract `LeaseBinding`): held at the Generation it was bound to,
/// invalidated because a writer moved that Generation since, or fenced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum Binding {
    Held,
    Invalidated { current_generation: u64 },
    Fenced,
}

/// One Lease as an effect is handed it and its result carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LeaseBinding {
    pub id: LeaseId,
    pub resource: ResourceRef,
    pub mode: Mode,
    pub fence: u64,
    #[serde(flatten)]
    pub binding: Binding,
}

/// What one acquisition asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRequest {
    pub resource: ResourceRef,
    pub holder: OperationId,
    pub mode: Mode,
    pub ttl: SignedDuration,
    /// The owner Lease this one is a sub-Lease of.
    pub under: Option<LeaseId>,
}

/// A Lease given, with the fence its effects present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct Held {
    pub lease: LeaseId,
    pub fence: Fence,
}

/// A fence an effect presents for one of its Leases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Presented {
    pub lease: LeaseId,
    pub resource: ResourceRef,
    pub fence: Fence,
}

/// Why a Lease could not be given or a fence was refused. Nothing ran.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LeaseError {
    #[error("{resource} is held by {holder}")]
    Held {
        resource: ResourceRef,
        holder: OperationId,
        lease: LeaseId,
    },
    #[error("fence {fence} on {resource} is not current")]
    Stale { resource: ResourceRef, fence: Fence },
    #[error("{resource} is no longer the resource the Lease was taken on")]
    Generation { resource: ResourceRef, bound: u64 },
    #[error("no Lease {0}")]
    Unknown(LeaseId),
    #[error("{holder} may still act on {resource}; fence it before releasing")]
    NotFenced {
        resource: ResourceRef,
        holder: OperationId,
    },
}

impl From<LeaseError> for Refusal {
    fn from(error: LeaseError) -> Refusal {
        let message = error.to_string();
        match error {
            LeaseError::Held { .. } => {
                Refusal::new(Code::LeaseHeld, reason::SW_LEASE_HELD, message).retryable()
            }
            LeaseError::Stale { .. } | LeaseError::NotFenced { .. } => {
                Refusal::new(Code::LeaseHeld, reason::SW_LEASE_FENCED, message)
            }
            LeaseError::Generation { resource, bound } => Refusal::stale(GenerationMismatch {
                subject: Subject::Resource,
                id: Some(resource.id),
                expected: GenerationValue::Counter(bound),
                current: Some(GenerationValue::Counter(resource.generation)),
            }),
            LeaseError::Unknown(_) => Refusal::new(Code::Failed, reason::SW_LEASE_FENCED, message),
        }
    }
}

/// A Lease the expiry sweep fenced, whose holder's journal records `lease:<id>:fenced`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fenced {
    pub lease: LeaseId,
    pub holder: OperationId,
}
