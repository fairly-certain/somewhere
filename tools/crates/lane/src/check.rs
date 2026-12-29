//! Lane ownership checking for staged index entries and commit ranges.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::LaneError;
use crate::gitsafe::git_run;
use crate::gomod::shared_go_mod;
use crate::map::{
    LANES, MAP_FILE, Map, ORCHESTRATOR, Rule, SHARED, branch_lane, embedded, known_owner, parse,
};
use crate::newpath::{ConfigNames, bad_name, display, review_map};
use crate::report::{
    is_ignored, parse_raw, ratchet, read_lines, record_log, sgconfig_rule_dirs, split_z,
};

/// File in a worktree's own git directory that names its lane.
pub const LANE_FILE: &str = "sw-lane";

/// Log file under `somewhere/` of the common git directory.
pub const EXCEPTION_LOG: &str = "lane-exceptions.jsonl";

/// Exception-log record kind for declared exceptions.
pub const KIND_EXCEPTION: &str = "exception";

/// Exception-log record kind for `SOMEWHERE_AGENT_LANE` overrides.
pub const KIND_CLAIM: &str = "claim";

/// Exception-log record kind for skipped hook checks.
pub const KIND_SKIP: &str = "skip";

/// Scorecard ratchet file.
pub const THRESHOLDS: &str = "tools/testdata/scorecard/thresholds.json";

const GITLINK_MODE: &str = "160000";

/// One line of `lane-exceptions.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Record kind (`exception`, `claim`, `skip`).
    pub kind: String,
    /// UTC timestamp when the record was written.
    pub time: Timestamp,
    /// Lane the commit was judged as.
    pub lane: String,
    /// Worktree's `sw-lane` file value.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub lane_file: String,
    /// Declared exception globs/tokens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub globs: Vec<String>,
    /// Paths covered or staged.
    pub paths: Vec<String>,
    /// Branch name.
    pub branch: String,
    /// Worktree root path.
    pub worktree: String,
}

/// A path the lane may not change, and its owner (empty when unowned).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Repository-relative path.
    pub path: String,
    /// Owner name, or empty when no pattern may judge it as written.
    pub owner: String,
}

/// Something only a grant naming it exactly admits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Need {
    /// Pattern or repository-relative path.
    pub path: String,
    /// Owner name when not the branch's own lane.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner: String,
    /// Reason for partial-edit shared files (for example `go.mod`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub why: String,
}

impl Need {
    /// Returns the declaration token (`path` or `path=owner`).
    pub fn token(&self) -> String {
        if self.owner.is_empty() {
            self.path.clone()
        } else {
            format!("{}={}", self.path, self.owner)
        }
    }
}

/// Judgement of one commit or range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    /// Lane judged (empty means no lane recorded).
    pub lane: String,
    /// Where the lane was read from.
    pub source: String,
    /// Value of the worktree's `sw-lane` file.
    pub file_lane: String,
    /// True when `SOMEWHERE_AGENT_LANE` overrode the branch/file lane.
    pub claimed: bool,
    /// Sorted, deduplicated changed paths.
    pub paths: Vec<String>,
    /// Paths refused outside the lane or unowned.
    pub refused: Vec<Refusal>,
    /// Scorecard threshold ratchet violations.
    pub ratchet: Vec<String>,
    /// Paths let through by a declared exception.
    pub excepted: Vec<String>,
    /// Path to the log file written, if any.
    pub logged: String,
    /// Paths judged by the branch's own `lanes.toml`.
    pub branch_owned: Vec<String>,
    /// Map/merge/gitlink refusals no grant lets through.
    pub map_refused: Vec<String>,
    /// Exact-name grants needed.
    pub needs: Vec<Need>,
}

/// Inputs to [`check_repo`].
#[derive(Debug, Clone)]
pub struct CheckRequest {
    /// Checkout directory.
    pub dir: PathBuf,
    /// `SOMEWHERE_AGENT_LANE`.
    pub env_lane: String,
    /// `SOMEWHERE_LANE_EXCEPTION`.
    pub exception: String,
    /// Optional `BASE..HEAD` range.
    pub range: String,
    /// Lane name used with `range`.
    pub lane: String,
    /// Primary ownership map.
    pub map: Map,
    /// Current timestamp used when recording logs.
    pub now: Timestamp,
}

/// Judges the staged paths of `req.dir`, or the commits of `req.range`, against the lane.
pub fn check_repo(req: &CheckRequest) -> Result<CheckResult, LaneError> {
    let git_dir = PathBuf::from(git_run(&req.dir, &["rev-parse", "--absolute-git-dir"])?);
    let file_lane = read_lane_file(&git_dir)?;
    let mut result = CheckResult {
        lane: String::new(),
        source: String::new(),
        file_lane,
        claimed: false,
        paths: Vec::new(),
        refused: Vec::new(),
        ratchet: Vec::new(),
        excepted: Vec::new(),
        logged: String::new(),
        branch_owned: Vec::new(),
        map_refused: Vec::new(),
        needs: Vec::new(),
    };

    let (mut paths, changes, claimed, old_rev, new_rev) = if !req.range.is_empty() {
        let Some((base, head)) = req.range.split_once("..") else {
            return Err(LaneError::Usage(
                "--range BASE..HEAD and --lane LANE go together".into(),
            ));
        };
        if base.is_empty() || head.is_empty() || head.starts_with('.') || req.lane.is_empty() {
            return Err(LaneError::Usage(
                "--range BASE..HEAD and --lane LANE go together".into(),
            ));
        }
        result.lane = req.lane.clone();
        result.source = "--lane".into();
        let range_arg = format!("{base}..{head}");
        let log = git_run(
            &req.dir,
            &[
                "log",
                "--format=",
                "--name-only",
                "--no-renames",
                "-z",
                &range_arg,
            ],
        )?;
        let raw = git_run(
            &req.dir,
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
        (
            split_z(&log),
            parse_raw(&raw),
            false,
            base.to_owned(),
            head.to_owned(),
        )
    } else {
        let branch =
            git_run(&req.dir, &["symbolic-ref", "--quiet", "--short", "HEAD"]).unwrap_or_default();
        let (natural, source) = match branch_lane(&branch) {
            Some(from_branch) => (from_branch.to_owned(), format!("the branch {branch}")),
            None => (
                result.file_lane.clone(),
                git_dir.join(LANE_FILE).to_string_lossy().into_owned(),
            ),
        };
        let env_trimmed = req.env_lane.trim();
        if !env_trimmed.is_empty() {
            result.lane = env_trimmed.to_owned();
            result.source = "SOMEWHERE_AGENT_LANE".into();
        } else {
            result.lane = natural.clone();
            result.source = source;
        }
        let is_claimed = result.source == "SOMEWHERE_AGENT_LANE"
            && !natural.is_empty()
            && result.lane != natural;
        let staged = git_run(
            &req.dir,
            &[
                "diff",
                "--cached",
                "--name-only",
                "--no-renames",
                "--ignore-submodules=none",
                "-z",
            ],
        )?;
        let raw = git_run(
            &req.dir,
            &[
                "diff-index",
                "--cached",
                "-r",
                "--no-renames",
                "--ignore-submodules=none",
                "-z",
                "HEAD",
            ],
        )?;
        (
            split_z(&staged),
            parse_raw(&raw),
            is_claimed,
            "HEAD".into(),
            String::new(),
        )
    };

    paths.sort();
    paths.dedup();
    result.paths = paths;

    if !result.lane.is_empty()
        && result.lane != ORCHESTRATOR
        && !LANES.contains(&result.lane.as_str())
    {
        return Err(LaneError::Message(format!(
            "lane {:?} from {} is not one of {}, {ORCHESTRATOR}",
            result.lane,
            result.source,
            LANES.join(", ")
        )));
    }
    if claimed {
        result.claimed = true;
        result.logged = record_log(
            req,
            Record {
                kind: KIND_CLAIM.into(),
                time: req.now,
                lane: result.lane.clone(),
                lane_file: result.file_lane.clone(),
                globs: Vec::new(),
                paths: result.paths.clone(),
                branch: String::new(),
                worktree: String::new(),
            },
        )?;
    }
    if result.lane.is_empty() || result.lane == ORCHESTRATOR {
        return Ok(result);
    }
    if req.range.is_empty()
        && git_run(
            &req.dir,
            &["rev-parse", "--quiet", "--verify", "MERGE_HEAD"],
        )
        .is_ok()
    {
        result
            .map_refused
            .push("a merge commit: a lane branch is linear; rebase it on main instead".into());
    }

    let tokens: Vec<String> = req
        .exception
        .split_whitespace()
        .map(ToOwned::to_owned)
        .collect();
    let mut globs = Vec::new();
    for tok in &tokens {
        if let Some((_, owner)) = tok.split_once('=') {
            if !known_owner(owner) {
                return Err(LaneError::Message(format!(
                    "SOMEWHERE_LANE_EXCEPTION: {tok:?} names the owner {owner:?}, which is not a lane, shared or orchestrator"
                )));
            }
        } else {
            globs.push(tok.clone());
        }
    }
    let exceptions = exception_rules(&globs)?;
    let mut declared = tokens.clone();
    if req.range.is_empty() {
        declared.extend(recorded_grants(&req.dir, &result.lane)?);
    }
    let mut used = false;
    let mut push_need = |n: Need, needs: &mut Vec<Need>| {
        let tok = n.token();
        if tokens.contains(&tok) {
            used = true;
        } else if !declared.contains(&tok) {
            needs.push(n);
        }
    };

    let tracked = tracked_on_main(&req.dir, &req.range, &old_rev)?;
    let names = ConfigNames {
        rule_dirs: sgconfig_rule_dirs(&req.dir, &req.range, &old_rev),
    };
    let branch_map_opt = branch_map(&req.dir, &req.range, &result.paths, &new_rev)?;
    let changed = branch_map_opt.is_some();
    let effective_map = if let Some(bmap) = branch_map_opt {
        let review = review_map(&req.map, &bmap, &tracked, &result.lane, &names, |p| {
            is_ignored(&req.dir, p)
        });
        result.map_refused.extend(review.refused);
        for rule in &review.added {
            let owner = if rule.owner != result.lane {
                rule.owner.clone()
            } else {
                String::new()
            };
            push_need(
                Need {
                    path: rule.pattern.clone(),
                    owner,
                    why: String::new(),
                },
                &mut result.needs,
            );
        }
        let mut rules = req.map.rules.clone();
        rules.extend(review.added);
        Map { rules }
    } else {
        req.map.clone()
    };

    for ch in &changes {
        if ch.new_mode == GITLINK_MODE {
            result.map_refused.push(format!(
                "{}: a gitlink (submodule): only the orchestrator lane adds one",
                display(&ch.path)
            ));
        }
    }
    let added: BTreeSet<&str> = changes
        .iter()
        .filter(|c| c.status == "A")
        .map(|c| c.path.as_str())
        .collect();

    for path in &result.paths {
        if !bad_name(path).is_empty() {
            result.refused.push(Refusal {
                path: path.clone(),
                owner: String::new(),
            });
            continue;
        }
        let owner = match req.map.owner(path) {
            Ok((o, _)) => o.to_owned(),
            Err(LaneError::NoOwner(_)) => match effective_map.owner(path) {
                Ok((o, _)) => {
                    result.branch_owned.push(path.clone());
                    o.to_owned()
                }
                Err(LaneError::NoOwner(_)) if changed => {
                    result.refused.push(Refusal {
                        path: path.clone(),
                        owner: String::new(),
                    });
                    continue;
                }
                Err(e) => return Err(e),
            },
            Err(e) => return Err(e),
        };
        if names.of(path).is_some()
            && added.contains(path.as_str())
            && (result.lane != "checks" || (owner != "checks" && owner != ORCHESTRATOR))
        {
            push_need(
                Need {
                    path: path.clone(),
                    owner: String::new(),
                    why: String::new(),
                },
                &mut result.needs,
            );
        }
        if owner == SHARED && Path::new(path).file_name().is_some_and(|n| n == "go.mod") {
            let why = shared_go_mod(&req.dir, path, &old_rev, &new_rev);
            if !why.is_empty() {
                push_need(
                    Need {
                        path: path.clone(),
                        owner: String::new(),
                        why,
                    },
                    &mut result.needs,
                );
            }
        }
        if owner == result.lane || owner == SHARED {
            continue;
        }
        if exceptions.iter().any(|r| r.matches(path)) {
            result.excepted.push(path.clone());
            continue;
        }
        result.refused.push(Refusal {
            path: path.clone(),
            owner,
        });
    }

    if result.paths.iter().any(|p| p == THRESHOLDS) {
        result.ratchet = ratchet(&req.dir, &old_rev, &new_rev)?;
    }
    if !result.passed() || (result.excepted.is_empty() && !used) || !req.range.is_empty() {
        return Ok(result);
    }
    result.logged = record_log(
        req,
        Record {
            kind: KIND_EXCEPTION.into(),
            time: req.now,
            lane: result.lane.clone(),
            lane_file: result.file_lane.clone(),
            globs: tokens,
            paths: result.excepted.clone(),
            branch: String::new(),
            worktree: String::new(),
        },
    )?;
    Ok(result)
}

/// Checks whether a lane branch may land on `main` (library entry for `sw-worktree` / `sw-land`).
pub fn check_branch_paths(
    _repo_root: &Path,
    lane: &str,
    paths: &[String],
) -> Result<(), LaneError> {
    if lane.is_empty() || lane == ORCHESTRATOR {
        return Ok(());
    }
    if !LANES.contains(&lane) {
        return Err(LaneError::Message(format!(
            "lane {lane:?} is not one of {}, {ORCHESTRATOR}",
            LANES.join(", ")
        )));
    }
    let map = embedded()?;
    let mut refused = Vec::new();
    for path in paths {
        if !bad_name(path).is_empty() {
            refused.push(format!("{} (unowned)", display(path)));
            continue;
        }
        let (owner, _) = map.owner(path)?;
        if owner != lane && owner != SHARED {
            refused.push(format!("{} (owned by {owner})", display(path)));
        }
    }
    if !refused.is_empty() {
        return Err(LaneError::Message(format!(
            "lane {lane} may not change: {}",
            refused.join(", ")
        )));
    }
    Ok(())
}

fn branch_map(
    dir: &Path,
    range: &str,
    paths: &[String],
    new_rev: &str,
) -> Result<Option<Map>, LaneError> {
    let mut changes = paths.iter().any(|p| p == MAP_FILE);
    if !changes && range.is_empty() {
        let since = git_run(
            dir,
            &["log", "--format=%H", "-1", "main..HEAD", "--", MAP_FILE],
        )
        .unwrap_or_default();
        changes = !since.is_empty();
    }
    if !changes {
        return Ok(None);
    }
    let text = git_run(dir, &["show", &format!("{new_rev}:{MAP_FILE}")]).map_err(|e| {
        LaneError::Message(format!(
            "the branch changes {MAP_FILE}, which judges the paths the primary map gives no owner, but it cannot be read: {e}"
        ))
    })?;
    let parsed = parse(text.as_bytes())
        .map_err(|e| LaneError::Message(format!("the branch's {MAP_FILE}: {e}")))?;
    Ok(Some(parsed))
}

fn tracked_on_main(dir: &Path, range: &str, old_rev: &str) -> Result<Vec<String>, LaneError> {
    let rev = if range.is_empty() {
        if git_run(dir, &["rev-parse", "--verify", "--quiet", "main^{commit}"]).is_err() {
            return Ok(Vec::new());
        }
        "main"
    } else {
        old_rev
    };
    let out = git_run(dir, &["ls-tree", "-r", "--name-only", "-z", rev])?;
    Ok(split_z(&out))
}

fn recorded_grants(dir: &Path, lane_name: &str) -> Result<Vec<String>, LaneError> {
    let common = git_run(
        dir,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?;
    let branch = git_run(dir, &["symbolic-ref", "--quiet", "--short", "HEAD"]).unwrap_or_default();
    let file = PathBuf::from(common).join("somewhere").join(EXCEPTION_LOG);
    let records: Vec<Record> = read_lines(&file)?;
    let mut out = Vec::new();
    for rec in records {
        if rec.kind == KIND_EXCEPTION && rec.lane == lane_name && rec.branch == branch {
            out.extend(rec.globs);
        }
    }
    Ok(out)
}

/// Parses `SOMEWHERE_LANE_EXCEPTION` globs, requiring each to start with a literal element.
pub fn exception_rules(globs: &[String]) -> Result<Vec<Rule>, LaneError> {
    let mut rules = Vec::with_capacity(globs.len());
    for glob in globs {
        let rule = Rule::new(glob, KIND_EXCEPTION)
            .map_err(|e| LaneError::Message(format!("SOMEWHERE_LANE_EXCEPTION: {e}")))?;
        if rule.elements[0].contains(['*', '?']) {
            return Err(LaneError::Message(format!(
                "SOMEWHERE_LANE_EXCEPTION: {glob:?} must begin with a literal folder or file name before any * or ?, such as core/kernel/src/*.rs"
            )));
        }
        rules.push(rule);
    }
    Ok(rules)
}

/// Records that the lane check was skipped with `SOMEWHERE_HOOK_SKIP`.
pub fn skip_check(req: &CheckRequest) -> Result<(String, String), LaneError> {
    let git_dir = PathBuf::from(git_run(&req.dir, &["rev-parse", "--absolute-git-dir"])?);
    let file = read_lane_file(&git_dir)?;
    let lane = if !req.env_lane.trim().is_empty() {
        req.env_lane.trim().to_owned()
    } else {
        file.clone()
    };
    if lane.is_empty() {
        return Ok((String::new(), String::new()));
    }
    let staged = git_run(
        &req.dir,
        &["diff", "--cached", "--name-only", "--no-renames", "-z"],
    )?;
    let logged = record_log(
        req,
        Record {
            kind: KIND_SKIP.into(),
            time: req.now,
            lane: lane.clone(),
            lane_file: file,
            globs: Vec::new(),
            paths: split_z(&staged),
            branch: String::new(),
            worktree: String::new(),
        },
    )?;
    Ok((lane, logged))
}

pub(crate) fn read_lane_file(git_dir: &Path) -> Result<String, LaneError> {
    match fs::read_to_string(git_dir.join(LANE_FILE)) {
        Ok(text) => Ok(text.trim().to_owned()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(LaneError::Message(format!(
            "{}: {e}",
            git_dir.join(LANE_FILE).display()
        ))),
    }
}
