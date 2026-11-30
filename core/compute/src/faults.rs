//! Fault points, the vocabulary the deterministic fake and the conformance suite share
//! ("Provider addition": a fake with an injectable clock and fault points). A provider that
//! can take them exposes [`Faults`] on its instance; the suite skips, naming the fault, each
//! part it cannot provoke otherwise.

use std::fmt;

use crate::identity::Action;

/// What a fault does to the next matching call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaultKind {
    /// The call waits until its deadline before its effect begins, then refuses with
    /// nothing done; dropped before then, nothing was done either.
    HangBefore,
    /// The effect happens, then the call waits until its deadline and answers an unknown
    /// outcome the reconcile read resolves.
    HangAfter,
    /// The effect happens and its answer is lost: an unknown outcome.
    LoseAnswer,
    /// An inventory read fails for the named resource, or entirely when none is named.
    FailRead,
    /// Every listing of the instance waits and never answers on its own, as a hung remote
    /// API does (S8).
    HangListing,
    /// The instance's credentials expire: every call refuses with this error until the
    /// fault is cleared (S8).
    ExpireCredentials { error: String },
    /// The process that serves the instance is killed once the call's `after`-th exchange
    /// with its provider has answered, or at its first exchange when `after` is 0, and is
    /// started again (K3). Only an instance served by a process takes it.
    KillProcess { after: u32 },
}

impl fmt::Display for FaultKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FaultKind::HangBefore => "hang_before",
            FaultKind::HangAfter => "hang_after",
            FaultKind::LoseAnswer => "lose_answer",
            FaultKind::FailRead => "fail_read",
            FaultKind::HangListing => "hang_listing",
            FaultKind::ExpireCredentials { .. } => "expire_credentials",
            FaultKind::KillProcess { .. } => "kill_process",
        })
    }
}

/// One fault point: `kind` on the next call of `action` naming `resource` (any when none),
/// `times` times. `HangListing` and `ExpireCredentials` hold until cleared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault {
    pub kind: FaultKind,
    pub action: Action,
    pub resource: Option<String>,
    pub times: u32,
}

impl Fault {
    /// `kind` once on the next `action`.
    pub fn once(kind: FaultKind, action: Action) -> Self {
        Self {
            kind,
            action,
            resource: None,
            times: 1,
        }
    }

    /// Only for calls naming `resource`.
    pub fn on(mut self, resource: impl Into<String>) -> Self {
        self.resource = Some(resource.into());
        self
    }
}

/// A provider instance that takes fault points.
pub trait Faults: Send + Sync {
    fn inject(&self, fault: Fault);

    /// Clears every standing fault.
    fn clear(&self);

    /// How many effects of `action` the instance performed, when it keeps a ledger, so the
    /// suite can tell one performed effect from two.
    fn effects(&self, action: &Action) -> Option<usize> {
        let _ = action;
        None
    }

    /// How many exchanges the instance's process has made with its provider so far, when it
    /// is served by a process whose exchanges the fault layer sees (K3): the kill points of
    /// a write lie between them.
    fn exchanges(&self) -> Option<usize> {
        None
    }

    /// Whether the last listing under a read fault for one resource failed whole, because
    /// none of its exchanges named that resource alone (K3).
    fn whole_read(&self) -> bool {
        false
    }

    /// Measures `resource` idle since `since`, or in use with none, where the instance
    /// stands in for a kind's idleness measure, as the fake does for the idle sweep.
    /// Answers whether it took the measure.
    fn measure_idle(&self, resource: &str, since: Option<jiff::Timestamp>) -> bool {
        let _ = (resource, since);
        false
    }
}
