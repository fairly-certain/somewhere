//! Lane enforcement and orchestrator grant verification at land time.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use sw_lane::{
    EXCEPTION_LOG, GRANT_LOG, Grant, MAP_FILE, Need, NeedList, ORCHESTRATOR, Record as LaneRecord,
    change_kinds, display, entry_at, read_grants, write_need_list,
};
use sw_tools_core::time::now_utc;

use crate::LandError;
use crate::git::{check_tool, git, run_captured_with_group_hook, strip_git_and_make, worktrees};
use crate::state::{GrantUse, Record, ResultKind, State, read_json_lines};
use sw_tools_core::process::CommandSpec;

/// JSON verdict returned by `sw-lane check --json` plus its exit code.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneVerdict {
    /// Process exit code from `sw-lane check`.
    #[serde(skip)]
    pub code: i32,
    /// Whether the check passed.
    #[serde(default)]
    pub passed: bool,
    /// Lane name evaluated.
    #[serde(default)]
    pub lane: String,
    /// Paths outside the lane (may be covered by an orchestrator grant).
    #[serde(default)]
    pub refused: Vec<String>,
    /// Paths no pattern may own as written (never covered).
    #[serde(default)]
    pub unowned: Vec<String>,
    /// Scorecard threshold ratchet violations (never covered).
    #[serde(default)]
    pub ratchet: Vec<String>,
    /// Map edits no grant permits (never covered).
    #[serde(default)]
    pub map: Vec<String>,
    /// Named additions requiring an exact grant.
    #[serde(default)]
    pub needs: Vec<Need>,
    /// Error message when `sw-lane check` could not judge (exit 3).
    #[serde(default)]
    pub error: String,
}

/// Callback type for running a lane check against a range in a worktree.
pub type LaneCheckFn<'a> = &'a dyn Fn(
    &Path,
    &Path,
    &str,
    &str,
    &mut dyn Write,
    Option<&Arc<AtomicBool>>,
) -> Result<LaneVerdict, LandError>;

/// Builds `sw-lane` from the primary checkout's committed tree and runs
/// `sw-lane check -C WORKTREE --range RNG --lane LANE --json`.
pub fn forge_lane_check(
    primary: &Path,
    worktree: &Path,
    lane_name: &str,
    rng: &str,
    out: &mut dyn Write,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<LaneVerdict, LandError> {
    let common = std::path::PathBuf::from(git(
        primary,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?);
    let Some(tool) = check_tool(&common, "sw-lane", out, cancel)? else {
        return Err(LandError::Message(format!(
            "the primary checkout {} has no committed tools/crates/lane/Cargo.toml or tools/cmd/sw-lane",
            primary.display()
        )));
    };
    let work_dir = if primary.join("tools").is_dir() {
        primary.join("tools")
    } else {
        primary.join("cli")
    };
    let mut spec = strip_git_and_make(
        CommandSpec::new(tool.to_string_lossy().into_owned())
            .cwd(&work_dir)
            .args([
                "check",
                "-C",
                &worktree.to_string_lossy(),
                "--range",
                rng,
                "--lane",
                lane_name,
                "--json",
            ]),
    );
    if let Some(c) = cancel {
        spec = spec.cancel(Arc::clone(c));
    }
    let output = run_captured_with_group_hook(&spec)?;
    let _ = out.write_all(&output.stderr);
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(LandError::Message("interrupted".to_owned()));
    }
    let mut verdict: LaneVerdict = match serde_json::from_slice(&output.stdout) {
        Ok(v) => v,
        Err(e) if output.code == 0 || output.code == 1 => {
            return Err(LandError::Message(format!(
                "forge-lane check exited {} with no verdict on standard output: {e}",
                output.code
            )));
        }
        Err(_) => LaneVerdict::default(),
    };
    verdict.code = output.code;
    Ok(verdict)
}

impl State {
    pub(crate) fn lane_exceptions(
        &self,
        branch: &str,
        warn: &mut dyn Write,
    ) -> Result<Vec<LaneRecord>, LandError> {
        let all: Vec<LaneRecord> = read_json_lines(&self.path(EXCEPTION_LOG), warn)?;
        let short = branch.strip_prefix("refs/heads/").unwrap_or(branch);
        Ok(all
            .into_iter()
            .filter(|e| e.branch.strip_prefix("refs/heads/").unwrap_or(&e.branch) == short)
            .collect())
    }
}

/// Evaluates whether the orchestrator's grants cover out-of-lane paths and needs.
pub(crate) struct Cover<'a> {
    grants: Vec<Grant>,
    tip: String,
    base: String,
    dir: &'a Path,
    used: BTreeMap<usize, Vec<String>>,
}

impl<'a> Cover<'a> {
    pub(crate) fn load(
        file: &Path,
        dir: &'a Path,
        branch: &str,
        orig: &str,
        base: &str,
        tip: &str,
    ) -> Result<Self, LandError> {
        let short = branch.strip_prefix("refs/heads/").unwrap_or(branch);
        let all = read_grants(file, short)?;
        let mut grants = Vec::new();
        for g in all {
            if git(dir, &["merge-base", "--is-ancestor", &g.head, orig]).is_ok() {
                grants.push(g);
            }
        }
        Ok(Self {
            grants,
            tip: tip.to_owned(),
            base: base.to_owned(),
            dir,
            used: BTreeMap::new(),
        })
    }

    fn blob(&self, rev: &str, path: &str) -> String {
        entry_at(self.dir, rev, path).unwrap_or_else(|_| "error".to_owned())
    }

    fn lands(&self, g: &Grant, path: &str) -> bool {
        let Some(want) = g.entries.get(path) else {
            return false;
        };
        !g.base.is_empty()
            && self.blob(&self.tip, path) == *want
            && self.blob(&self.base, path) == self.blob(&g.base, path)
    }

    pub(crate) fn covers_path(&mut self, path: &str) -> bool {
        for (i, g) in self.grants.iter().enumerate() {
            if g.names(path) && self.lands(g, path) {
                self.used.entry(i).or_default().push(path.to_owned());
                return true;
            }
        }
        false
    }

    pub(crate) fn covers_need(&mut self, need: &Need) -> bool {
        for (i, g) in self.grants.iter().enumerate() {
            let file = if need.path.ends_with('/')
                || !need.owner.is_empty()
                || g.entries.get(&need.path).is_none_or(String::is_empty)
            {
                MAP_FILE
            } else {
                need.path.as_str()
            };
            if g.names_exactly(need) && self.lands(g, file) {
                self.used.entry(i).or_default().push(need.token());
                return true;
            }
        }
        false
    }

    pub(crate) fn uses(&self) -> Vec<GrantUse> {
        self.grants
            .iter()
            .enumerate()
            .filter_map(|(i, g)| {
                self.used.get(&i).map(|covered| GrantUse {
                    time: g.time,
                    head: g.head.clone(),
                    covered: covered.clone(),
                })
            })
            .collect()
    }
}

/// Refuses merge commits, root commits, and repositories with a grafts file.
pub(crate) fn linear(dir: &Path, orig: &str) -> Result<(), LandError> {
    if let Ok(common) = git(
        dir,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    ) && Path::new(&common).join("info").join("grafts").exists()
    {
        return Err(LandError::Message(format!(
            "{common} has a grafts file, which changes the history git reports; the queue lands no lane branch while it is there"
        )));
    }
    let merges_range = format!("refs/heads/main..{orig}");
    let merges = git(dir, &["rev-list", "--min-parents=2", &merges_range])?;
    if let Some(first) = merges.split_whitespace().next() {
        return Err(LandError::Message(format!(
            "a lane branch is linear, and {orig} holds the merge commit {first}; rebase it on main instead, since the queue's rebase would drop the merge's resolution"
        )));
    }
    let roots = git(dir, &["rev-list", "--max-parents=0", &merges_range])?;
    if let Some(first) = roots.split_whitespace().next() {
        return Err(LandError::Message(format!(
            "{orig} holds the root commit {first}, whose history is not main's"
        )));
    }
    Ok(())
}

/// Judges the branch's commits against its lane rules and orchestrator grants.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_lane_check(
    q_dir: &Path,
    s: &State,
    worktree_dir: &Path,
    rec: &mut Record,
    allow_merges: bool,
    lane_check: Option<LaneCheckFn<'_>>,
    out: &mut dyn Write,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<Option<ResultKind>, LandError> {
    let lane_name = rec.lane.clone();
    if lane_name.is_empty() || lane_name == ORCHESTRATOR {
        return Ok(None);
    }
    let Some(checker) = lane_check else {
        return Ok(None);
    };
    let list = worktrees(q_dir)?;
    let Some(primary) = list.first() else {
        return Ok(Some(ResultKind::LaneError));
    };
    if !allow_merges && let Err(e) = linear(worktree_dir, &rec.orig) {
        return Err(LandError::Message(format!("__LANE_REFUSED__:{e}")));
    }
    let rng = format!("{}..{}", rec.base, rec.head);
    let verdict = match checker(&primary.path, worktree_dir, &lane_name, &rng, out, cancel) {
        Ok(v) => v,
        Err(e) => {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(LandError::Message(format!("__INTERRUPTED__:{e}")));
            }
            return Err(LandError::Message(format!(
                "__LANE_ERROR__:the lane check could not run: {e}"
            )));
        }
    };
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(LandError::Message("__INTERRUPTED__:interrupted".to_owned()));
    }
    rec.lane_exceptions = s.lane_exceptions(&rec.branch, out)?;
    if verdict.code == 0 && verdict.passed {
        return Ok(None);
    }
    if verdict.code != 1 || verdict.passed {
        let why = if verdict.error.is_empty() {
            "it gave no reason"
        } else {
            &verdict.error
        };
        return Err(LandError::Message(format!(
            "__LANE_ERROR__:forge-lane check exited {} and could not judge {rng}: {why}",
            verdict.code
        )));
    }
    if !verdict.ratchet.is_empty() {
        return Err(LandError::Message(format!(
            "__LANE_REFUSED__:lane {lane_name} loosens or removes scorecard thresholds, which only the orchestrator may: {}",
            verdict.ratchet.join("; ")
        )));
    }
    if !verdict.map.is_empty() {
        return Err(LandError::Message(format!(
            "__LANE_REFUSED__:lane {lane_name} changes what no grant lets through: {:?}",
            verdict.map
        )));
    }
    if !verdict.unowned.is_empty() {
        let shown: Vec<String> = verdict.unowned.iter().map(|p| display(p)).collect();
        return Err(LandError::Message(format!(
            "__LANE_REFUSED__:lane {lane_name} changes {}, which no pattern of {MAP_FILE} may own as written, such as a name with a space, a hidden character, a shell character or an =",
            shown.join(", ")
        )));
    }
    let mut cover = Cover::load(
        &s.path(GRANT_LOG),
        worktree_dir,
        &rec.branch,
        &rec.orig,
        &rec.base,
        &rec.head,
    )?;
    let mut paths = Vec::new();
    let mut needs = Vec::new();
    for p in &verdict.refused {
        if !cover.covers_path(p) {
            paths.push(p.clone());
        }
    }
    for n in &verdict.needs {
        if !cover.covers_need(n) {
            needs.push(n.clone());
        }
    }
    rec.grants = cover.uses();
    if paths.is_empty() && needs.is_empty() {
        let _ = writeln!(
            out,
            "land: lane {lane_name}: the orchestrator's grants cover {} paths outside the lane and {} named additions, as granted",
            verdict.refused.len(),
            verdict.needs.len()
        );
        return Ok(None);
    }
    let branch = rec
        .branch
        .strip_prefix("refs/heads/")
        .unwrap_or(&rec.branch);
    let need_list = build_need_list(worktree_dir, branch, &lane_name, &rec.orig, &paths, &needs)?;
    let common = s.dir.parent().ok_or_else(|| {
        LandError::Message(format!("no parent directory for {}", s.dir.display()))
    })?;
    let id = write_need_list(common, &need_list)?;
    let mut shown = Vec::new();
    for p in &paths {
        shown.push(format!("{p:?}"));
    }
    for n in &needs {
        if n.why.is_empty() {
            shown.push(format!("{:?}", n.token()));
        } else {
            shown.push(format!("{:?} ({})", n.token(), n.why));
        }
    }
    Err(LandError::Message(format!(
        "__LANE_REFUSED__:lane {lane_name} needs the orchestrator's grant, for what lands now, of {}; the requests the builder recorded are in {}; after reviewing the branch, from the primary checkout: make lane-grant NEED={id}",
        shown.join(", "),
        s.path(EXCEPTION_LOG).display()
    )))
}

fn build_need_list(
    dir: &Path,
    branch: &str,
    lane_name: &str,
    orig: &str,
    paths: &[String],
    needs: &[Need],
) -> Result<NeedList, LandError> {
    let base = git(dir, &["merge-base", "refs/heads/main", orig])?;
    let kinds_map = change_kinds(dir, &base, orig)?;
    let mut entries = BTreeMap::new();
    let mut kinds = BTreeMap::new();
    let mut files: Vec<String> = paths.to_vec();
    for n in needs {
        if n.owner.is_empty() && !n.path.ends_with('/') {
            files.push(n.path.clone());
        } else {
            files.push(MAP_FILE.to_owned());
        }
    }
    for p in files {
        entries.insert(p.clone(), entry_at(dir, orig, &p)?);
        kinds.insert(p.clone(), kinds_map.get(&p).cloned().unwrap_or_default());
    }
    Ok(NeedList {
        branch: branch.to_owned(),
        lane: lane_name.to_owned(),
        time: now_utc(),
        tip: orig.to_owned(),
        base,
        paths: paths.to_vec(),
        needs: needs.to_vec(),
        entries,
        kinds,
    })
}
