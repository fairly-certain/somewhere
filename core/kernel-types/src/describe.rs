//! Capability description types (agents.md, "The agent's six calls"; capabilities.md,
//! "Registration and discovery").

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Optional CLI presentation hint carried on [`Describe`] and surfaced on the `registry` View
/// (cli.md, "Commands from the registry"). MCP and Agent Skills ignore it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliHint {
    /// Subcommand path (e.g. `["machine", "list"]`); derived from the capability name when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<Vec<String>>,
    /// Required argument names taken positionally in order, such as `["machine"]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub positional: Vec<String>,
    /// Table columns for a View read, as row member names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub columns: Vec<String>,
}

/// A capability's description: what it does, when to use it and when not, what must hold
/// first, one example of its arguments, and what each argument means.
#[derive(Clone, Default, PartialEq)]
pub struct Describe {
    /// One sentence; the capability's name and instance when empty.
    pub summary: String,
    pub use_when: Option<String>,
    pub avoid_when: Option<String>,
    pub prerequisites: Vec<Prerequisite>,
    /// One bounded example of the arguments.
    pub example: Option<Value>,
    /// What each argument means, by name.
    pub arguments: BTreeMap<String, String>,
    /// Optional CLI command path, positional arguments and table columns.
    pub cli: Option<CliHint>,
}

impl fmt::Debug for Describe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("Describe");
        s.field("summary", &self.summary)
            .field("use_when", &self.use_when)
            .field("avoid_when", &self.avoid_when)
            .field("prerequisites", &self.prerequisites)
            .field("example", &self.example)
            .field("arguments", &self.arguments);
        if self.cli.is_some() {
            s.field("cli", &self.cli);
        }
        s.finish()
    }
}

/// How the selection guidance of a capability the daemon runs itself begins: a stage or step
/// a composite dispatches, or a read the daemon follows on its schedule. It is the one
/// declaration that keeps such a capability off what an agent is offered, the MCP tool list
/// and the generated skills, while it stays registered, visible to Describe and invocable.
pub const NEVER_DIRECTLY: &str = "Never directly";

/// The registry View's argument that leaves out the capabilities the daemon runs itself, as
/// the MCP tool list reads it: `callable=true`.
pub const CALLABLE: &str = "callable";

impl Describe {
    /// Whether the daemon runs this capability itself: its guidance begins
    /// [`NEVER_DIRECTLY`].
    #[must_use]
    pub fn daemon_run(&self) -> bool {
        self.use_when
            .as_deref()
            .is_some_and(|w| w.starts_with(NEVER_DIRECTLY))
    }
}

/// Where a capability's words come from when they are not Forge's (provider-kinds-k4.md,
/// decision 8): an untrusted bundle and the principal that signed it. Its registry row names
/// it, and an MCP tool description built from the row says so first and keeps little of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub bundle: String,
    pub signer: String,
}

/// What must hold before a capability is invoked, and the View that shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prerequisite {
    pub name: String,
    pub detail: Option<String>,
}

/// Argument descriptions from pairs.
pub fn arguments(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(name, text)| ((*name).to_owned(), (*text).to_owned()))
        .collect()
}
