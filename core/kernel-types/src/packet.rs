//! Evidence packets as compiled folds (kernel.md, View: "only the resume View and evidence
//! packets are compiled folds"; agents.md, "Evidence packets"; fixtures decision 28). Most
//! Views are a fold specification in data. A packet is code a family registers: it reads
//! the keyed-latest Views it names, as the kernel holds them, with the reader's arguments,
//! and answers its rows, each marked pinned or not, its contradictions and its coverage.
//! The kernel owns the rest, so every packet keeps the same rules: pinned rows (a
//! contradiction or an unknown value) come first and are never cut, contradictions are
//! never cut, a page holds at least one row, and the evidence the kept rows link is listed
//! once each. A packet never writes and never reads a provider: it is a pure function of
//! the folds and its arguments.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use jiff::Timestamp;
use serde_json::{Map, Value};
use sw_digest::{Digest, Fold};

use crate::context::ContextId;
use crate::error::Refusal;
use crate::evidence::{Contradiction, EvidenceRef};
use crate::fold::{Coverage, Freshness, Latest};

/// One keyed-latest View as a packet reads it: its rows first seen first, each with its
/// freshness now, its coverage, and its secondary index when the View declares one.
#[derive(Debug)]
pub struct HeldView<'a> {
    pub rows: Vec<HeldRow<'a>>,
    pub coverage: Vec<Coverage>,
    /// Secondary index mapping indexed member values (e.g. `object_key`) to positions in `rows`.
    pub by_index: BTreeMap<String, Vec<usize>>,
}

impl HeldView<'_> {
    /// Positions in `rows` whose indexed member equals `value`, or an empty slice.
    pub fn indexed(&self, value: &str) -> &[usize] {
        self.by_index.get(value).map_or(&[], Vec::as_slice)
    }
}

/// One row of a held View.
#[derive(Debug)]
pub struct HeldRow<'a> {
    pub key: &'a str,
    pub latest: &'a Latest<Value>,
    pub freshness: Freshness,
}

/// What a packet reads: the reader's Context, arguments, every View it names, and the time.
#[derive(Debug)]
pub struct PacketQuery<'a> {
    pub context: &'a ContextId,
    pub arguments: &'a BTreeMap<String, String>,
    pub held: BTreeMap<&'a str, HeldView<'a>>,
    pub now: Timestamp,
}

impl<'a> PacketQuery<'a> {
    /// The held View `name`; an empty one when the kernel folds none by that name.
    pub fn view(&self, name: &str) -> Option<&HeldView<'a>> {
        self.held.get(name)
    }
}

/// One row of a packet: the row as a client reads it, whether the budget may cut it, and
/// the evidence it links.
#[derive(Debug, Clone, PartialEq)]
pub struct PacketRow {
    pub row: Value,
    /// A contradicted or unknown row: it comes first and is never cut.
    pub pinned: bool, // ast-grep-ignore: no-new-state-flag -- ok(flag): a display order of the row, derived
    pub evidence: Option<EvidenceRef>,
}

/// What a packet answers before the cut.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Packed {
    pub rows: Vec<PacketRow>,
    pub contradictions: Vec<Contradiction>,
    pub coverage: Vec<Coverage>,
    /// The query as resolved, echoed to the reader.
    pub arguments: Map<String, Value>,
    /// What the omissions' detail says when the budget cuts a row.
    pub cut: Option<String>,
}

/// A compiled fold.
pub trait Packet: Send + Sync + 'static {
    /// The View a client reads it as.
    fn name(&self) -> &str;
    /// The keyed-latest Views it reads.
    fn reads(&self) -> &[String];
    /// Its Generation: a change rebuilds what a client cached of it.
    fn fold(&self) -> Digest<Fold>;
    /// Its rows, contradictions and coverage for `query`, or a refusal of the arguments.
    fn build(&self, query: &PacketQuery<'_>) -> Result<Packed, Refusal>;
    /// The arguments it cannot be read without, which a refusal of an unknown View and the
    /// MCP export's View template name.
    fn arguments(&self) -> Vec<ViewArgument> {
        Vec::new()
    }
}

/// An argument a View cannot be read without: its query name and the form its value takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewArgument {
    pub name: String,
    pub form: String,
}

impl ViewArgument {
    pub fn new(name: impl Into<String>, form: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            form: form.into(),
        }
    }
}

/// A packet as a composition registers it.
#[derive(Clone)]
pub struct PacketDecl(pub Arc<dyn Packet>);

impl fmt::Debug for PacketDecl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketDecl")
            .field("name", &self.0.name())
            .field("reads", &self.0.reads())
            .finish()
    }
}
