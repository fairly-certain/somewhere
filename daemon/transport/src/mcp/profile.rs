//! MCP tool discovery profiles (`all`, `coding`, `ops`) and their `server/discover`
//! instructions.

use axum::http::HeaderMap;
use serde_json::json;

use super::{HEADER_PROFILE, RpcError, read};

/// Which tools a harness sees and how their results read. A profile narrows discovery and the
/// shape of the text a model pays for; it grants nothing: every tool stays callable as the
/// caller's policy allows, whatever the profile lists.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Profile {
    /// Every tool the caller may see, paged, with the export's own instructions.
    #[default]
    All,
    /// The workspace verbs and the View tool alone, coding instructions, and workspace
    /// results as plain text.
    Coding,
    /// Every tool but the workspace's authoring verbs, for machine, QA, VPN, account and
    /// kernel work.
    Ops,
}

/// The workspace verbs the coding profile lists, beside the View tool.
pub(super) const CODING_TOOLS: [&str; 9] = [
    sw_names::WORKSPACE_CAPSULE_V1,
    sw_names::WORKSPACE_OUTLINE_V1,
    sw_names::WORKSPACE_SEARCH_V1,
    sw_names::WORKSPACE_READ_V1,
    sw_names::WORKSPACE_LIST_V1,
    sw_names::WORKSPACE_EVAL_V1,
    sw_names::WORKSPACE_PATCH_V1,
    sw_names::WORKSPACE_RUN_V1,
    sw_names::WORKSPACE_REVERT_V1,
];

/// The workspace verbs the ops profile leaves out: authoring a checkout is coding work.
const OPS_OMITS: [&str; 8] = [
    sw_names::WORKSPACE_CAPSULE_V1,
    sw_names::WORKSPACE_OUTLINE_V1,
    sw_names::WORKSPACE_EVAL_V1,
    sw_names::WORKSPACE_PATCH_V1,
    sw_names::WORKSPACE_RUN_V1,
    sw_names::WORKSPACE_REVERT_V1,
    sw_names::WORKSPACE_EDIT_V1,
    sw_names::WORKSPACE_COMBINE_V1,
];

impl Profile {
    /// The profiles a header may name.
    pub const NAMES: [&str; 3] = ["all", "coding", "ops"];

    /// The profile `name` names, or none for a name that is not one.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim() {
            "all" => Some(Self::All),
            "coding" => Some(Self::Coding),
            "ops" => Some(Self::Ops),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Coding => "coding",
            Self::Ops => "ops",
        }
    }

    /// Whether `tool` is listed under this profile.
    #[must_use]
    pub fn lists(self, tool: &str) -> bool {
        match self {
            Self::All => true,
            Self::Coding => tool == read::VIEW_TOOL || CODING_TOOLS.contains(&tool),
            Self::Ops => !OPS_OMITS.contains(&tool),
        }
    }

    pub(super) fn instructions(self) -> &'static str {
        match self {
            Self::Coding => CODING_INSTRUCTIONS,
            Self::All | Self::Ops => INSTRUCTIONS,
        }
    }
}

/// What `server/discover` tells a model before its first call: the two steps in two
/// sentences, then the note, the retry, tasks and asks. The View tool and each result say the
/// rest where it is needed.
pub(super) const INSTRUCTIONS: &str = "Somewhere runs work on machines and services as Operations. Work in two steps. \
First read the View that names your target with the view.read tool: {\"view\": \"machines\"} for a machine, \
{\"view\": \"compute-brief\"} for host pressure, compute pools, quotas, and PAYG rules (prefer over providers, which is 10x larger), \
{\"view\": \"contexts\"} for the active workspace context, or {\"view\": \"<name>\", \"describe\": true} for a View's arguments. \
Then call the capability with the target exactly as the View shows it, such as machine.start.v1 {\"machine\": \"apple/int-9313\"}. \
Each result's text begins with the op_ ID of the Operation it ran: record your conclusion on it with \
kernel.operation.note.v1 {\"operation\": \"<op_ID>\", \"text\": \"...\", \"revision\": 0}, naming the Operations and evidence it rests on. \
After a lost or unclear answer, call the same tool again with the same arguments: it returns the same Operation if you made no other write since. \
A long Operation returns as a task whose taskId is the Operation; an ask you cannot answer waits in the decisions View.";

/// What `server/discover` tells a model under the coding profile: where the code is, and a
/// cheat sheet for the verbs that save it round trips.
pub(super) const CODING_INSTRUCTIONS: &str = "Somewhere coding tools work in a running machine's checkout. \
Name the machine as the machines View shows it (view.read {\"view\": \"machines\"}) and the repository by its path under ~/stack, such as services/api. \
Orient with workspace.capsule.v1: the repository's ecosystems, recommended commands, scripts, hints and top entries. \
Navigate with workspace.outline.v1 (symbols with line ranges, one per line) and workspace.search.v1, then read only the lines you need with workspace.read.v1 (start_line, end_line); its sha256 guards your edits. \
Batch exploration into one workspace.eval.v1 script with the ws SDK: ws.list, ws.search, ws.read, ws.readMany, ws.outline, ws.json, ws.run; return a small value. With write: true, ws.write and ws.replace roll back together if the script throws. \
Edit with workspace.patch.v1: edits carry expected_sha256; verify: [{\"command\": [\"eslint\", \"{touched}\"]}] checks the patched files under the same Lease, revert_on_verify_failure rolls back a failed check, and best_effort applies each file's edits on their own, listing refused files in failed_edits. \
Build and test with workspace.run.v1 steps; parallel: true runs independent steps at once. workspace.revert.v1 undoes a patch by the operation its result names. \
Before heavy runs, always read view.read {\"view\": \"compute-brief\"} first (10x smaller than providers) for host pressure, active pools, remaining allowance/quotas, and PAYG approval rules, and view.read {\"view\": \"contexts\"} for active work/personal context; never spend on payg providers without explicit user approval. \
For remote repo execution, use sw dev up --provider <instance>, sw dev run -- <cmd>, and sw dev down (or sw offload advise/run). \
For credentials or OTP codes, never ask for raw secrets in chat: read view.read {\"view\": \"secrets_bindings\"} and pass binding names in workspace.run.v1 secrets (resolved on the host and scrubbed from output). \
Results are plain text: file contents verbatim, one match or symbol per line, each step's output under its own header.";

/// The profile the request's header names, `all` when it names none.
pub(super) fn profile_of(headers: &HeaderMap) -> Result<Profile, RpcError> {
    let Some(value) = headers.get(HEADER_PROFILE) else {
        return Ok(Profile::All);
    };
    let name = value.to_str().unwrap_or_default();
    Profile::parse(name).ok_or_else(|| {
        RpcError::invalid(format!(
            "{HEADER_PROFILE} {name:?} is not a profile: name one of {}",
            Profile::NAMES.join(", ")
        ))
        .with(json!({"profiles": Profile::NAMES, "requested": name}))
    })
}
