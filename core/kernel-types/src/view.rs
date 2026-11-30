//! View declaration, update and query types (kernel.md, View).

use std::collections::BTreeMap;

use crate::context::ContextId;
use crate::fold::{Budget, FoldSpec};
use crate::id::OperationId;
use crate::principal::{CapabilityName, Delegation, Principal};
use crate::resource::ResourceRows;

/// Whether a folded View's rows are host-scoped or partitioned by producing [`ContextId`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ViewPartition {
    /// Host-scoped fold shared across Contexts unless the View name is a built-in partitioned
    /// View.
    #[default]
    Host,
    /// Rows are isolated per producing Operation's [`ContextId`].
    Context,
}

/// A View folded from a capability's results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewDecl {
    pub fold: FoldSpec,
    pub capability: CapabilityName,
    /// The RFC 6901 pointer to the rows in a result's output.
    pub rows: String,
    /// Writes whose succeeded results update the rows they name. They leave the source's
    /// coverage as the last read left it, and a failed write changes nothing in the View.
    pub updates: Vec<ViewUpdate>,
    /// How the rows name resources, which feeds the resource Generation fold; a live row
    /// this daemon never wrote is unaccounted work the ownership View lists.
    pub resources: Option<ResourceRows>,
    /// Where a read's output says whether it read the whole source, and how far it got.
    /// None takes every succeeded read as complete.
    pub completeness: Option<Completeness>,
    /// The RFC 6901 pointer in a read's arguments to the source it reads, when one
    /// capability reads several sources: a failed read, which has no receipt, then still
    /// names the source it found unavailable. None takes the receipt's provider.
    pub source: Option<String>,
    /// When set, any succeeded Operation whose output carries rows at `dynamic.rows` feeds
    /// this View, with the kernel stamping each row's writer and canonical key (edges.md).
    pub dynamic: Option<DynamicFeed>,
    /// Optional RFC 6901 pointer to a row member indexed by the kernel for O(log N) reverse
    /// lookups (e.g. `"/object_key"` on the `claims` View).
    pub index: Option<String>,
    /// Whether folded rows are host-scoped or partitioned by the producing Operation's
    /// [`ContextId`] so bundle-declared `FoldSpec` Views never leak rows across Contexts.
    pub partition: ViewPartition,
}

/// Configuration for a View dynamically fed by any succeeded Operation whose output
/// carries claim rows at `rows`, with kernel writer stamping (edges.md, "The kernel change").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicFeed {
    /// RFC 6901 pointer to the array of claim rows in any succeeded Operation's output.
    pub rows: String,
    /// Optional RFC 6901 pointer to the subjects an observer read completely, so an empty
    /// observation for a subject still ends that observer's prior claims on it.
    pub subjects: Option<String>,
    /// Capabilities whose rows are stamped with the Operation's principal rather than as an
    /// observer (e.g. `claims.assert.v1`, `claims.retract.v1`).
    pub principal_capabilities: Vec<CapabilityName>,
}

/// The RFC 6901 pointers in a read's output to whether it is complete, a boolean, and to
/// its detail, a string: a history search that stopped early is checked and incomplete,
/// so a row it did not return is not in the part read, not deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completeness {
    pub complete: String,
    pub detail: String,
}

impl ViewDecl {
    /// A View folded from `capability`'s results at `rows`, with no row updates and no
    /// resources.
    pub fn new(fold: FoldSpec, capability: CapabilityName, rows: impl Into<String>) -> Self {
        Self {
            fold,
            capability,
            rows: rows.into(),
            updates: Vec::new(),
            resources: None,
            completeness: None,
            source: None,
            dynamic: None,
            index: None,
            partition: ViewPartition::Host,
        }
    }

    /// Marks this View as Context-partitioned so rows are isolated per producing [`ContextId`].
    #[must_use]
    pub fn context_partitioned(mut self) -> Self {
        self.partition = ViewPartition::Context;
        self
    }

    /// Whether folded rows are partitioned by the producing Operation's [`ContextId`].
    pub fn is_context_partitioned(&self) -> bool {
        self.partition == ViewPartition::Context
    }
}

/// A write whose result updates View rows: its capability and the pointer to the rows in its
/// output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewUpdate {
    pub capability: CapabilityName,
    pub rows: String,
    /// The rows are every row of their source, read after the write: they replace the
    /// source's rows as a complete read does, so a row the write removed, such as a
    /// deleted machine's, leaves the View. A result without the rows updates nothing.
    pub whole: bool, // ast-grep-ignore: no-new-state-flag -- ok(flag): the form of one update, read once
}

impl ViewUpdate {
    /// A write that updates the rows it names and leaves the source's others.
    pub fn rows(capability: CapabilityName, rows: impl Into<String>) -> Self {
        Self {
            capability,
            rows: rows.into(),
            whole: false,
        }
    }

    /// A write whose rows are every row of their source after it.
    pub fn whole(capability: CapabilityName, rows: impl Into<String>) -> Self {
        Self {
            capability,
            rows: rows.into(),
            whole: true,
        }
    }
}

/// A View request.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ViewRequest {
    pub view: String,
    pub operation: Option<OperationId>,
    pub budget: Budget,
    pub offset: usize,
    /// Who reads it, for a View scoped to what its reader may act on, such as
    /// `generations`. `None` is the daemon, which sees everything.
    pub principal: Option<Principal>,
    /// The delegation a run reads under, which the registry View previews its Decisions
    /// with. The transport checked it against its grant.
    pub delegation: Option<Delegation>,
    /// The View's own query, such as a packet's subject or the `evidence` View's reference
    /// and selector.
    pub arguments: BTreeMap<String, String>,
    /// The Context the View read is scoped to (`"default"` by default).
    pub context: ContextId,
}

impl ViewRequest {
    /// Query argument key for the maximum acceptable observation age in seconds (`max_age`).
    pub const MAX_AGE_ARG: &'static str = "max_age";
    /// Query argument key for View freshness mode (`cached` or `current`).
    pub const FRESHNESS_ARG: &'static str = "freshness";
    /// Query argument key for bounded refresh wait duration in seconds (`wait`).
    pub const WAIT_ARG: &'static str = "wait";

    /// Sets the Context for this View request.
    #[must_use]
    pub fn with_context(mut self, context: ContextId) -> Self {
        self.context = context;
        self
    }

    /// Maximum acceptable observation age in seconds, when `max_age` was requested.
    pub fn max_age_seconds(&self) -> Option<u64> {
        self.arguments
            .get(Self::MAX_AGE_ARG)
            .and_then(|raw| raw.trim().parse::<u64>().ok())
    }

    /// Sets `max_age` (in seconds) on this View request.
    pub fn with_max_age(mut self, seconds: u64) -> Self {
        self.arguments
            .insert(Self::MAX_AGE_ARG.to_owned(), seconds.to_string());
        self
    }

    /// Requested freshness mode (`cached` or `current`), if any.
    pub fn freshness(&self) -> Option<&str> {
        self.arguments.get(Self::FRESHNESS_ARG).map(String::as_str)
    }

    /// Requested bounded wait duration in seconds, if any.
    pub fn wait_seconds(&self) -> Option<u64> {
        self.arguments
            .get(Self::WAIT_ARG)
            .and_then(|raw| raw.trim().parse::<u64>().ok())
    }
}
