//! Orchestrator grant recording, revocation, reading, and refusal-list verification.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_tools_core::atomic::write_atomic;

use crate::LaneError;
use crate::check::{Need, exception_rules, read_lane_file};
use crate::gitsafe::git_run;
use crate::map::{LANES, MAP_FILE, ORCHESTRATOR, branch_lane, known_owner, parse};
use crate::newpath::unsafe_name;
use crate::report::{append_line, parse_raw, read_lines, split_z};
use crate::sha256::need_id;

/// Grant log file under `somewhere/` of the common git directory.
pub const GRANT_LOG: &str = "lane-grants.jsonl";

/// Folder under `somewhere/` of the common git directory storing refusal lists.
pub const NEEDS_DIR: &str = "lane-needs";

/// Grant record kind for a grant.
pub const KIND_GRANT: &str = "grant";

/// Grant record kind for a revoke.
pub const KIND_REVOKE: &str = "revoke";

const ABSENT: &str = "-";

/// One line of `lane-grants.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    /// Record kind (`grant` or `revoke`).
    pub kind: String,
    /// UTC timestamp.
    pub time: Timestamp,
    /// Branch name.
    pub branch: String,
    /// Granted commit SHA.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub head: String,
    /// Merge base with `main` when granted.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub base: String,
    /// Granted path globs or exact new-file paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Granted map patterns with non-lane owners.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needs: Vec<Need>,
    /// Granted `MODE BLOB` entries at `head` (or `-` for deletion).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub entries: BTreeMap<String, String>,
    /// Human-readable change kind for each granted path.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub kinds: BTreeMap<String, String>,
    /// Process identity that ran the grant or revoke.
    pub by: Caller,
}

impl Grant {
    /// Answers whether this grant covers `path`.
    pub fn names(&self, path: &str) -> bool {
        let iter = self
            .paths
            .iter()
            .map(String::as_str)
            .chain(self.needs.iter().map(|n| n.path.as_str()));
        for entry in iter {
            if let Ok(rules) = exception_rules(&[entry.to_owned()])
                && rules[0].matches(path)
            {
                return true;
            }
        }
        false
    }

    /// Answers whether this grant names `need` exactly.
    pub fn names_exactly(&self, need: &Need) -> bool {
        if need.owner.is_empty() {
            self.paths.contains(&need.path)
        } else {
            self.needs.contains(need)
        }
    }
}

/// Process metadata recorded alongside a grant or revoke.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Caller {
    /// Working directory of the caller.
    pub cwd: String,
    /// `SOMEWHERE_AGENT_LANE` value.
    #[serde(
        rename = "forge_agent_lane",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub env_lane: String,
    /// Whether stdin was a terminal.
    pub terminal: bool,
    /// Parent process command name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent: String,
}

/// Request passed to [`write_grant`] and [`revoke_grants`].
#[derive(Debug, Clone)]
pub struct GrantRequest {
    /// Checkout directory.
    pub dir: PathBuf,
    /// Caller metadata.
    pub caller: Caller,
    /// Target branch (`lane/<lane>/<name>`).
    pub branch: String,
    /// Optional owner for added map patterns.
    pub owner: String,
    /// Explicit paths/patterns to grant.
    pub paths: Vec<String>,
    /// Refusal id for `--from-refusal`.
    pub refusal: String,
    /// Expected commit SHA at the branch tip.
    pub head: String,
    /// Current timestamp.
    pub now: Timestamp,
}

/// Refusal list written by the merge queue under `somewhere/lane-needs/<id>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeedList {
    /// Refused branch name.
    pub branch: String,
    /// Lane name.
    pub lane: String,
    /// Refusal timestamp.
    pub time: Timestamp,
    /// Tip commit SHA before rebase.
    pub tip: String,
    /// Merge base commit SHA with `main`.
    pub base: String,
    /// Refused paths outside the lane.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Refused needs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needs: Vec<Need>,
    /// Entry (`MODE BLOB` or `-`) per path at `tip`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub entries: BTreeMap<String, String>,
    /// Change kind per path.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub kinds: BTreeMap<String, String>,
}

/// One path of a grant as shown to the orchestrator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// Repository-relative path.
    pub path: String,
    /// `MODE BLOB` or `-`.
    pub entry: String,
    /// Human-readable change description.
    pub kind: String,
}

/// Returns the path of `lane-grants.jsonl` under `common`.
pub fn grant_file(common: &Path) -> PathBuf {
    common.join("somewhere").join(GRANT_LOG)
}

/// Writes a refusal list under `somewhere/lane-needs/` and returns its 16-hex digest id.
pub fn write_need_list(common: &Path, list: &NeedList) -> Result<String, LaneError> {
    let data = serde_json::to_vec_pretty(list)
        .map_err(|e| LaneError::Message(format!("marshal need list: {e}")))?;
    let id = need_id(&data);
    let mut payload = data;
    payload.push(b'\n');
    let path = common
        .join("somewhere")
        .join(NEEDS_DIR)
        .join(format!("{id}.json"));
    write_atomic(&path, &payload, 0o644, 0o755)?;
    Ok(id)
}

/// Reads and digest-verifies a refusal list by its 16-hex id.
pub fn read_need_list(common: &Path, id: &str) -> Result<NeedList, LaneError> {
    if id.len() != 16
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(LaneError::Usage(format!("{id:?} is no refusal id")));
    }
    let path = common
        .join("somewhere")
        .join(NEEDS_DIR)
        .join(format!("{id}.json"));
    let data =
        fs::read(&path).map_err(|e| LaneError::Message(format!("{}: {e}", path.display())))?;
    let trimmed = data.strip_suffix(b"\n").unwrap_or(&data);
    if need_id(trimmed) != id {
        return Err(LaneError::Message(format!(
            "the refusal list {id} was changed after the queue wrote it: it grants nothing; land the branch again for a new list"
        )));
    }
    serde_json::from_slice(&data).map_err(|e| LaneError::Message(format!("{id}: {e}")))
}

fn clean_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn resolved(path: &str) -> PathBuf {
    let p = Path::new(path);
    fs::canonicalize(p).unwrap_or_else(|_| clean_path(p))
}

fn seat(req: &GrantRequest) -> Result<PathBuf, LaneError> {
    let git_dir = git_run(&req.dir, &["rev-parse", "--absolute-git-dir"])?;
    let common = git_run(
        &req.dir,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?;
    let file = read_lane_file(Path::new(&git_dir))?;
    if clean_path(Path::new(&git_dir)) != clean_path(Path::new(&common)) {
        return Err(LaneError::Message(format!(
            "a grant is written only from the primary checkout, with no lane recorded: {} is a linked worktree",
            req.dir.display()
        )));
    }
    if !file.is_empty() && file != ORCHESTRATOR {
        return Err(LaneError::Message(format!(
            "a grant is written only from the primary checkout, with no lane recorded: the checkout's lane file names {file}"
        )));
    }
    if !req.caller.env_lane.is_empty() && req.caller.env_lane != ORCHESTRATOR {
        return Err(LaneError::Message(format!(
            "a grant is written only from the primary checkout, with no lane recorded: SOMEWHERE_AGENT_LANE names {}",
            req.caller.env_lane
        )));
    }
    let list = git_run(&req.dir, &["worktree", "list", "--porcelain"])?;
    let cwd = resolved(&req.caller.cwd);
    for (i, line) in list.split('\n').enumerate() {
        let Some(wt_path) = line.strip_prefix("worktree ") else {
            continue;
        };
        if i == 0 {
            continue;
        }
        let p = resolved(wt_path);
        if cwd == p || cwd.starts_with(&p) {
            return Err(LaneError::Message(format!(
                "a grant is written only from the primary checkout, with no lane recorded: the command runs from {}, inside the worktree {wt_path}",
                req.caller.cwd
            )));
        }
    }
    Ok(PathBuf::from(common))
}

/// Callback invoked with the pending grant and its changes before writing.
pub type ShowGrant<'a> = &'a mut dyn FnMut(&Grant, &[Change]);

/// Validates and records a grant, invoking `show` before persisting to `lane-grants.jsonl`.
pub fn write_grant(
    req: &GrantRequest,
    show: Option<ShowGrant<'_>>,
) -> Result<(Grant, PathBuf), LaneError> {
    let common = seat(req)?;
    let mut g = Grant {
        kind: KIND_GRANT.into(),
        time: req.now,
        branch: req.branch.clone(),
        head: String::new(),
        base: String::new(),
        paths: Vec::new(),
        needs: Vec::new(),
        entries: BTreeMap::new(),
        kinds: BTreeMap::new(),
        by: req.caller.clone(),
    };
    let list = if !req.refusal.is_empty() {
        if !req.branch.is_empty()
            || !req.owner.is_empty()
            || !req.head.is_empty()
            || !req.paths.is_empty()
        {
            return Err(LaneError::Usage(
                "--from-refusal takes no branch, head, owner or path".into(),
            ));
        }
        let l = read_need_list(&common, &req.refusal)?;
        g.branch = l.branch.clone();
        g.head = l.tip.clone();
        g.base = l.base.clone();
        g.paths = l.paths.clone();
        for n in &l.needs {
            if n.owner.is_empty() {
                g.paths.push(n.path.clone());
            } else {
                g.needs.push(n.clone());
            }
        }
        Some(l)
    } else {
        if !req.owner.is_empty() && !known_owner(&req.owner) {
            return Err(LaneError::Usage(format!(
                "--owner {:?} is not a lane, shared or orchestrator",
                req.owner
            )));
        }
        if req.head.is_empty() {
            return Err(LaneError::Usage(
                "--head names the commit the grant is for, the one you read".into(),
            ));
        }
        let commit_ref = format!("{}^{{commit}}", req.head);
        g.head = git_run(&req.dir, &["rev-parse", "--verify", "--quiet", &commit_ref])
            .map_err(|e| LaneError::Usage(format!("no commit {}: {e}", req.head)))?;
        for p in &req.paths {
            g.paths.push(p.clone());
            if !req.owner.is_empty() {
                g.needs.push(Need {
                    path: p.clone(),
                    owner: req.owner.clone(),
                    why: String::new(),
                });
            }
        }
        None
    };

    let Some(lane_name) = branch_lane(&g.branch) else {
        return Err(LaneError::Usage(format!(
            "{:?} is not a builder lane's branch, lane/<lane>/<name>: only those are lane-checked",
            g.branch
        )));
    };
    if !LANES.contains(&lane_name) {
        return Err(LaneError::Usage(format!(
            "{:?} is not a builder lane's branch, lane/<lane>/<name>: only those are lane-checked",
            g.branch
        )));
    }
    if g.paths.is_empty() && g.needs.is_empty() {
        return Err(LaneError::Usage("a grant names at least one path".into()));
    }
    let all_names: Vec<String> = g
        .paths
        .iter()
        .chain(g.needs.iter().map(|n| &n.path))
        .cloned()
        .collect();
    for p in &all_names {
        let why = unsafe_name(p, list.is_none());
        if !why.is_empty() {
            return Err(LaneError::Usage(format!("{p:?} is not grantable: {why}")));
        }
        if let Err(e) = exception_rules(std::slice::from_ref(p)) {
            return Err(LaneError::Usage(e.to_string()));
        }
    }

    let branch_ref = format!("refs/heads/{}^{{commit}}", g.branch);
    let head = git_run(&req.dir, &["rev-parse", "--verify", "--quiet", &branch_ref])
        .map_err(|e| LaneError::Message(format!("no branch {}: {e}", g.branch)))?;
    if head != g.head {
        let short_g: String = g.head.chars().take(12).collect();
        let short_h: String = head.chars().take(12).collect();
        if list.is_some() {
            return Err(LaneError::Message(format!(
                "the branch {} moved since the refusal, from {short_g} to {short_h}: land it again to get a new list",
                g.branch
            )));
        }
        return Err(LaneError::Message(format!(
            "the branch {} is at {short_h}, not at --head {short_g}: read the branch as it is, then grant that commit",
            g.branch
        )));
    }
    if g.base.is_empty() {
        g.base = git_run(&req.dir, &["merge-base", "refs/heads/main", &g.head]).map_err(|e| {
            LaneError::Message(format!("no merge base of main and {}: {e}", g.branch))
        })?;
    }
    let changes = granted_changes(&req.dir, &g, list.as_ref())?;
    for c in &changes {
        g.entries.insert(c.path.clone(), c.entry.clone());
        g.kinds.insert(c.path.clone(), c.kind.clone());
    }
    if let Some(show_fn) = show {
        show_fn(&g, &changes);
    }
    let file = grant_file(&common);
    let _ = read_grants(&file, &g.branch)?;
    let line =
        serde_json::to_vec(&g).map_err(|e| LaneError::Message(format!("marshal grant: {e}")))?;
    append_line(&file, &line)?;
    let back = read_grants(&file, &g.branch)?;
    if !back
        .iter()
        .any(|b| b.time == g.time && b.head == g.head && b.paths == g.paths)
    {
        return Err(LaneError::Message(format!(
            "the grant was written to {} but does not read back",
            file.display()
        )));
    }
    Ok((g, file))
}

fn granted_changes(
    dir: &Path,
    g: &Grant,
    list: Option<&NeedList>,
) -> Result<Vec<Change>, LaneError> {
    let range_arg = format!("{}..{}", g.base, g.head);
    let log = git_run(
        dir,
        &[
            "log",
            "--format=",
            "--name-only",
            "--no-renames",
            "-z",
            &range_arg,
        ],
    )?;
    let changed = split_z(&log);
    let kinds = change_kinds(dir, &g.base, &g.head)?;
    let short_base: String = g.base.chars().take(12).collect();
    let short_head: String = g.head.chars().take(12).collect();
    if let Some(l) = list {
        for p in &g.paths {
            if !changed.contains(p) {
                return Err(LaneError::Message(format!(
                    "the refusal list names {p:?}, which the branch does not change between {short_base} and {short_head}: it grants nothing"
                )));
            }
        }
        for n in &g.needs {
            if !changed.iter().any(|c| c == MAP_FILE) {
                return Err(LaneError::Message(format!(
                    "the refusal list names the pattern {:?}, but the branch does not change {MAP_FILE}",
                    n.path
                )));
            }
            let text = git_run(dir, &["show", &format!("{}:{MAP_FILE}", g.head)])?;
            let m = parse(text.as_bytes()).ok();
            let found = m.is_some_and(|map| {
                map.rules
                    .iter()
                    .any(|r| r.pattern == n.path && r.owner == n.owner)
            });
            if !found {
                return Err(LaneError::Message(format!(
                    "the refusal list names the pattern {:?} for {}, which the branch's {MAP_FILE} at {short_head} does not hold",
                    n.path, n.owner
                )));
            }
        }
        let _ = l;
    }

    let mut out: Vec<Change> = Vec::new();
    for p in &changed {
        if !g.names(p) || out.iter().any(|c| c.path == *p) {
            continue;
        }
        let entry = entry_at(dir, &g.head, p)?;
        if let Some(l) = list
            && let Some(want) = l.entries.get(p)
            && want != &entry
        {
            return Err(LaneError::Message(format!(
                "{p:?} at {short_head} is {entry}, not the {want} the refusal recorded"
            )));
        }
        let kind = kinds
            .get(p)
            .cloned()
            .unwrap_or_else(|| "changed and changed back".into());
        out.push(Change {
            path: p.clone(),
            entry,
            kind,
        });
    }
    Ok(out)
}

/// Returns `MODE BLOB` for `path` at commit `rev`, or `"-"` when absent.
pub fn entry_at(dir: &Path, rev: &str, path: &str) -> Result<String, LaneError> {
    let out = git_run(dir, &["ls-tree", "-z", "--full-tree", rev, "--", path])?;
    for entry in out.split('\0') {
        if let Some((meta, name)) = entry.split_once('\t')
            && name == path
        {
            let fields: Vec<&str> = meta.split_whitespace().collect();
            if fields.len() == 3 {
                return Ok(format!("{} {}", fields[0], fields[2]));
            }
        }
    }
    Ok(ABSENT.into())
}

/// Returns a human-readable change description for each path between `base` and `head`.
pub fn change_kinds(
    dir: &Path,
    base: &str,
    head: &str,
) -> Result<BTreeMap<String, String>, LaneError> {
    let mut out = BTreeMap::new();
    let raw = git_run(
        dir,
        &[
            "diff-tree",
            "-r",
            "--no-renames",
            "--no-ext-diff",
            "--ignore-submodules=none",
            "-z",
            base,
            head,
        ],
    )?;
    for c in parse_raw(&raw) {
        let desc = match c.status.as_str() {
            "A" => format!("added, mode {}", c.new_mode),
            "D" => "deleted".into(),
            "T" => format!("type change, mode {} to {}", c.old_mode, c.new_mode),
            _ if c.old_mode != c.new_mode && c.old_blob == c.new_blob => {
                format!("mode change, {} to {}", c.old_mode, c.new_mode)
            }
            _ if c.old_mode != c.new_mode => {
                format!("modified, mode {} to {}", c.old_mode, c.new_mode)
            }
            _ => "modified".into(),
        };
        out.insert(c.path, desc);
    }
    let renames = git_run(
        dir,
        &[
            "diff-tree",
            "-r",
            "-M",
            "--name-status",
            "--no-ext-diff",
            "-z",
            base,
            head,
        ],
    )?;
    let fields: Vec<&str> = renames.split('\0').collect();
    let mut i = 0;
    while i < fields.len() {
        let status = fields[i];
        if status.starts_with('R') && i + 2 < fields.len() {
            let from = fields[i + 1];
            let to = fields[i + 2];
            out.entry(to.to_owned())
                .or_default()
                .push_str(&format!(" (renamed from {from})"));
            out.entry(from.to_owned())
                .or_default()
                .push_str(&format!(" (renamed to {to})"));
            i += 3;
        } else if status.is_empty() {
            i += 1;
        } else {
            i += 2;
        }
    }
    Ok(out)
}

/// Records a revoke for `req.branch` in `lane-grants.jsonl`.
pub fn revoke_grants(req: &GrantRequest) -> Result<PathBuf, LaneError> {
    let common = seat(req)?;
    if req.branch.is_empty() {
        return Err(LaneError::Usage("revoke names a branch".into()));
    }
    let rec = Grant {
        kind: KIND_REVOKE.into(),
        time: req.now,
        branch: req.branch.clone(),
        head: String::new(),
        base: String::new(),
        paths: Vec::new(),
        needs: Vec::new(),
        entries: BTreeMap::new(),
        kinds: BTreeMap::new(),
        by: req.caller.clone(),
    };
    let line =
        serde_json::to_vec(&rec).map_err(|e| LaneError::Message(format!("marshal revoke: {e}")))?;
    let file = grant_file(&common);
    append_line(&file, &line)?;
    Ok(file)
}

/// Reads active (unrevoked) grants for `branch`, oldest first.
pub fn read_grants(file: &Path, branch: &str) -> Result<Vec<Grant>, LaneError> {
    let all: Vec<Grant> = read_lines(file)?;
    let mut out = Vec::new();
    for g in all {
        if g.branch != branch {
            continue;
        }
        match g.kind.as_str() {
            KIND_GRANT => out.push(g),
            KIND_REVOKE => out.clear(),
            other => {
                return Err(LaneError::Message(format!(
                    "{}: a record of the unknown kind {other:?}",
                    file.display()
                )));
            }
        }
    }
    Ok(out)
}
