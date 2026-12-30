//! Docker live kill-gate ordering, stop rule, invariant-breach reader, and boundary sampling.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use sw_names::{
    MACHINE_CHECKPOINT_READ_V1, MACHINE_CHECKPOINT_RETIRE_V1, MACHINE_CHECKPOINT_V1,
    MACHINE_CREATE_V1, MACHINE_DELETE_V1, MACHINE_FORK_V1, MACHINE_REVERT_V1,
    MACHINE_STAGE_IDENTITY_V1, MACHINE_STAGE_MACHINE_V1, MACHINE_STAGE_RETIRE_V1,
    MACHINE_STAGE_REVERT_V1, MACHINE_START_V1, MACHINE_STOP_V1, POOL_FILL_READ_V1, POOL_FILL_V1,
    POOL_GRANTS_READ_V1, POOL_RESET_V1,
};
use sw_tools_core::time::now_utc;

use crate::live::run::{
    KillPass, KillPassKey, KillPlan, LiveGate, forget_pass, read_pass, resume_from, write_pass,
};
use crate::live::timings::KillRow;

/// Share of boundaries a sampled pass runs: one in `SAMPLE_EVERY`.
pub const SAMPLE_EVERY: usize = 8;

/// Scenarios sampled outside a cut.
pub const SAMPLED_SCENARIOS: &[&str] = &["fork", "pool-fill"];

pub const KILL_INSTANCE: &str = "forge-docker-test-kill";
pub const KILL_PREFIX: &str = "forge-docker-test-kill-";
pub const KILL_IMAGE: &str =
    "busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";
pub const INSTANCE_LABEL: &str = "dev.fairlycertain.somewhere.instance";
pub const DOCKER_SOCKET: &str = "/var/run/docker.sock";
pub const WORLD_FILE: &str = ".config/somewhere/harness-world.json";

/// Pool approvals allowing machine and pool writes.
pub const POOL_APPROVALS: &str = "- {principal: \"*@*\", action: \"machine.*\", resources: [\"*\"], scope: user}\n\
- {principal: \"*@*\", action: \"pool.*\", resources: [\"*\"], scope: user}\n";

static BREACH_LINE: LazyLock<Regex> =
    LazyLock::new(
        || match Regex::new(r"(?m)^invariant ([a-z][a-z0-9_]*): .+$") {
            Ok(re) => re,
            Err(e) => panic!("invalid breach_line regex: {e}"),
        },
    );

/// Which boundaries a pass runs: every one when `every == 0`, else boundary `n` (1-based)
/// when `(n - 1) % every == remainder`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KillSample {
    pub every: usize,
    pub remainder: usize,
}

impl KillSample {
    /// Returns the 1-based boundary indices selected by this sample out of `total`.
    pub fn boundaries(&self, total: usize) -> Vec<usize> {
        (1..=total)
            .filter(|n| self.every == 0 || (n - 1) % self.every == self.remainder)
            .collect()
    }

    /// Pass-key mode string for this sample (empty when running every boundary).
    pub fn mode(&self) -> String {
        if self.every == 0 {
            String::new()
        } else {
            format!("sampled, remainder {} of {}", self.remainder, self.every)
        }
    }
}

/// One Docker engine request inside a provider call that a death follows or loses an answer at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnginePoint {
    pub method: &'static str,
    pub path: &'static str,
}

const fn ep(method: &'static str, path: &'static str) -> EnginePoint {
    EnginePoint { method, path }
}

/// Expected Docker engine outcome once a kill row settles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expectation {
    pub status: &'static str,
    pub counts: BTreeMap<String, usize>,
}

/// One Docker kill-gate scenario specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillScenario {
    pub name: &'static str,
    pub capability: &'static str,
    pub counted: &'static [&'static str],
    pub answered: &'static [&'static str],
    pub action: &'static str,
    pub status: &'static str,
    pub also: &'static [&'static str],
    pub engine: &'static [EnginePoint],
    pub boundaries: usize,
    pub sample: KillSample,
}

impl KillScenario {
    /// Total rows produced with `boundaries` boundary kills.
    pub fn kills(&self, boundaries: usize) -> usize {
        boundaries + self.answered.len() + 3 * self.engine.len()
    }

    /// Total rows when running every boundary.
    pub fn whole(&self) -> usize {
        self.kills(self.boundaries)
    }

    /// Total rows under `self.sample`.
    pub fn this_pass(&self) -> usize {
        self.kills(self.sample.boundaries(self.boundaries).len())
    }

    /// Expected engine state and action counts for this scenario.
    pub fn expected(&self) -> Expectation {
        let mut counts = BTreeMap::new();
        if !self.action.is_empty() {
            counts.insert(self.action.to_owned(), 1);
        }
        for &action in self.also {
            counts.insert(action.to_owned(), 1);
        }
        Expectation {
            status: self.status,
            counts,
        }
    }

    /// Whether this scenario deletes the machine.
    pub fn deletes(&self) -> bool {
        self.capability == MACHINE_DELETE_V1
    }
}

const fn sc(
    name: &'static str,
    boundaries: usize,
    capability: &'static str,
    counted: &'static [&'static str],
    answered: &'static [&'static str],
    action_status_also: (&'static str, &'static str, &'static [&'static str]),
    engine: &'static [EnginePoint],
) -> KillScenario {
    KillScenario {
        name,
        capability,
        counted,
        answered,
        action: action_status_also.0,
        status: action_status_also.1,
        also: action_status_also.2,
        engine,
        boundaries,
        sample: KillSample {
            every: 0,
            remainder: 0,
        },
    }
}

/// All 13 Docker kill-gate scenarios in canonical definition order.
pub fn kill_scenarios() -> Vec<KillScenario> {
    const ALL: &[KillScenario] = &[
        sc(
            "create",
            32,
            MACHINE_CREATE_V1,
            &[
                MACHINE_CREATE_V1,
                MACHINE_STAGE_MACHINE_V1,
                MACHINE_START_V1,
            ],
            &[MACHINE_STAGE_MACHINE_V1, MACHINE_START_V1],
            ("create", "running", &["start"]),
            &[ep("POST", "/containers/create"), ep("POST", "/start")],
        ),
        sc(
            "restore",
            32,
            MACHINE_CREATE_V1,
            &[
                MACHINE_CREATE_V1,
                MACHINE_STAGE_MACHINE_V1,
                MACHINE_START_V1,
            ],
            &[MACHINE_STAGE_MACHINE_V1, MACHINE_START_V1],
            ("create", "running", &["start"]),
            &[ep("POST", "/containers/create"), ep("POST", "/start")],
        ),
        sc(
            "start",
            7,
            MACHINE_START_V1,
            &[MACHINE_START_V1],
            &[MACHINE_START_V1],
            ("start", "running", &[]),
            &[ep("POST", "/start")],
        ),
        sc(
            "stop",
            7,
            MACHINE_STOP_V1,
            &[MACHINE_STOP_V1],
            &[MACHINE_STOP_V1],
            ("stop", "exited", &[]),
            &[ep("POST", "/stop")],
        ),
        sc(
            "checkpoint",
            7,
            MACHINE_CHECKPOINT_V1,
            &[MACHINE_CHECKPOINT_V1],
            &[MACHINE_CHECKPOINT_V1],
            ("commit", "exited", &[]),
            &[ep("POST", "/commit")],
        ),
        sc(
            "delete",
            7,
            MACHINE_DELETE_V1,
            &[MACHINE_DELETE_V1],
            &[MACHINE_DELETE_V1],
            ("destroy", "", &[]),
            &[ep("DELETE", "/containers/")],
        ),
        sc(
            "delete-running",
            7,
            MACHINE_DELETE_V1,
            &[MACHINE_DELETE_V1],
            &[MACHINE_DELETE_V1],
            ("destroy", "", &["stop"]),
            &[ep("POST", "/stop"), ep("DELETE", "/containers/")],
        ),
        sc(
            "revert",
            40,
            MACHINE_REVERT_V1,
            &[
                MACHINE_REVERT_V1,
                MACHINE_CHECKPOINT_READ_V1,
                MACHINE_STOP_V1,
                MACHINE_STAGE_REVERT_V1,
            ],
            &[MACHINE_STOP_V1, MACHINE_STAGE_REVERT_V1],
            ("rename", "created", &["destroy"]),
            &[
                ep("POST", "/containers/create"),
                ep("DELETE", "/containers/"),
                ep("POST", "/rename"),
            ],
        ),
        sc(
            "revert-running",
            51,
            MACHINE_REVERT_V1,
            &[
                MACHINE_REVERT_V1,
                MACHINE_CHECKPOINT_READ_V1,
                MACHINE_STOP_V1,
                MACHINE_STAGE_REVERT_V1,
                MACHINE_START_V1,
            ],
            &[MACHINE_STOP_V1, MACHINE_STAGE_REVERT_V1, MACHINE_START_V1],
            ("rename", "running", &["destroy", "stop", "start"]),
            &[
                ep("POST", "/stop"),
                ep("POST", "/containers/create"),
                ep("DELETE", "/containers/"),
                ep("POST", "/rename"),
            ],
        ),
        sc(
            "fork",
            156,
            MACHINE_FORK_V1,
            &[
                MACHINE_FORK_V1,
                MACHINE_CHECKPOINT_V1,
                MACHINE_CHECKPOINT_READ_V1,
                MACHINE_CREATE_V1,
                MACHINE_STAGE_MACHINE_V1,
                MACHINE_START_V1,
                MACHINE_STAGE_IDENTITY_V1,
                MACHINE_CHECKPOINT_RETIRE_V1,
                MACHINE_STAGE_RETIRE_V1,
            ],
            &[
                MACHINE_CHECKPOINT_V1,
                MACHINE_STAGE_MACHINE_V1,
                MACHINE_START_V1,
                MACHINE_STAGE_RETIRE_V1,
            ],
            ("", "exited", &[]),
            &[
                ep("POST", "/commit"),
                ep("POST", "-copy-a"),
                ep("POST", "-copy-b"),
            ],
        ),
        sc(
            "retire",
            29,
            MACHINE_CHECKPOINT_RETIRE_V1,
            &[
                MACHINE_CHECKPOINT_RETIRE_V1,
                MACHINE_CHECKPOINT_READ_V1,
                MACHINE_STAGE_RETIRE_V1,
            ],
            &[MACHINE_STAGE_RETIRE_V1],
            ("", "exited", &[]),
            &[ep("DELETE", "/images/")],
        ),
        sc(
            "pool-reset",
            73,
            POOL_RESET_V1,
            &[
                POOL_RESET_V1,
                POOL_GRANTS_READ_V1,
                MACHINE_REVERT_V1,
                MACHINE_CHECKPOINT_READ_V1,
                MACHINE_STOP_V1,
                MACHINE_STAGE_REVERT_V1,
                MACHINE_START_V1,
            ],
            &[MACHINE_STOP_V1, MACHINE_STAGE_REVERT_V1, MACHINE_START_V1],
            ("rename", "running", &["destroy", "stop", "start"]),
            &[
                ep("POST", "/stop"),
                ep("POST", "/containers/create"),
                ep("DELETE", "/containers/"),
                ep("POST", "/rename"),
            ],
        ),
        sc(
            "pool-fill",
            164,
            POOL_FILL_V1,
            &[
                POOL_FILL_V1,
                POOL_FILL_READ_V1,
                MACHINE_FORK_V1,
                MACHINE_CHECKPOINT_V1,
                MACHINE_CHECKPOINT_READ_V1,
                MACHINE_CREATE_V1,
                MACHINE_STAGE_MACHINE_V1,
                MACHINE_START_V1,
                MACHINE_STAGE_IDENTITY_V1,
                MACHINE_CHECKPOINT_RETIRE_V1,
                MACHINE_STAGE_RETIRE_V1,
                MACHINE_STOP_V1,
            ],
            &[
                MACHINE_CHECKPOINT_V1,
                MACHINE_STAGE_MACHINE_V1,
                MACHINE_START_V1,
                MACHINE_STAGE_RETIRE_V1,
                MACHINE_STOP_V1,
            ],
            ("", "exited", &[]),
            &[
                ep("POST", "/commit"),
                ep("POST", "/containers/create"),
                ep("POST", "/stop"),
            ],
        ),
    ];
    ALL.to_vec()
}

/// Returns scenarios in ascending order of whole kills, ties broken by name.
pub fn kill_order(scenarios: &[KillScenario]) -> Vec<KillScenario> {
    let mut out = scenarios.to_vec();
    out.sort_by(|a, b| a.whole().cmp(&b.whole()).then_with(|| a.name.cmp(b.name)));
    out
}

/// Selects the scenarios named by `only` (comma-separated) in [`kill_order`].
pub fn choose_scenarios(only: &str) -> Result<Vec<KillScenario>, String> {
    let ordered = kill_order(&kill_scenarios());
    if only.is_empty() {
        return Ok(ordered);
    }
    let mut named: BTreeSet<&str> = only
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let out: Vec<KillScenario> = ordered
        .into_iter()
        .filter(|s| named.remove(s.name))
        .collect();
    if !named.is_empty() {
        let unknown: Vec<&str> = named.into_iter().collect();
        return Err(format!(
            "SOMEWHERE_DOCKER_KILL_ONLY names {unknown:?}, which no scenario is"
        ));
    }
    Ok(out)
}

/// The Docker live kill gate metadata.
pub fn docker_kill_gate() -> LiveGate {
    LiveGate {
        title: "the live kill gate on the Docker kind".to_owned(),
        record_env: "SOMEWHERE_DOCKER_KILL_RECORD".to_owned(),
        column: "Engine".to_owned(),
        metric: "durability.docker_kill".to_owned(),
        parallel_env: "SOMEWHERE_DOCKER_KILL_PARALLEL".to_owned(),
        fresh_env: "SOMEWHERE_DOCKER_KILL_FRESH".to_owned(),
        passes_env: "SOMEWHERE_DOCKER_KILL_PASSES".to_owned(),
        weights: BTreeMap::new(),
    }
}

/// Plan type for the Docker live kill gate.
pub type DockerPlan = KillPlan<KillScenario>;

/// Returns the next sampling remainder for `scenario` from its previous pass record in `passes`.
pub fn next_remainder(passes: &Path, scenario: &str) -> usize {
    if let Ok(Some(pass)) = read_pass(passes, scenario)
        && let Some(rest) = pass.key.mode.strip_prefix("sampled, remainder ")
        && let Some((rem_s, every_s)) = rest.split_once(" of ")
        && let (Ok(r), Ok(every)) = (rem_s.parse::<usize>(), every_s.parse::<usize>())
        && every == SAMPLE_EVERY
    {
        return (r + 1) % SAMPLE_EVERY;
    }
    0
}

/// Plans a Docker kill-gate run without writing any pass records.
pub fn docker_kill_plan(
    only: &str,
    passes: Option<&Path>,
    fresh: bool,
    tested: &KillPassKey,
) -> Result<DockerPlan, String> {
    let mut chosen = choose_scenarios(only)?;
    let cut = match passes {
        Some(dir) => read_pass(dir, "cut")?,
        None => None,
    };
    let mut every_msg = "SOMEWHERE_DOCKER_KILL_FRESH=1, a cut, runs every boundary".to_owned();
    if passes.is_none() {
        every_msg =
            "SOMEWHERE_DOCKER_KILL_PASSES is unset, so no rotation is kept and every boundary runs"
                .to_owned();
    } else if let Some(ref c) = cut
        && !fresh
    {
        every_msg = format!(
            "the cut of run {} (commit {}) is open until every scenario passes whole in it",
            c.run, c.commit
        );
    } else if !fresh {
        every_msg.clear();
        if let Some(dir) = passes {
            for s in &mut chosen {
                if SAMPLED_SCENARIOS.contains(&s.name) {
                    s.sample = KillSample {
                        every: SAMPLE_EVERY,
                        remainder: next_remainder(dir, s.name),
                    };
                }
            }
        }
    }
    let mut plan = KillPlan::new(
        docker_kill_gate(),
        chosen,
        |s| s.name.to_owned(),
        |_| tested.clone(),
        passes,
        fresh,
    );
    let (mut whole, mut pass_total) = (0usize, 0usize);
    let mut sampled = Vec::new();
    let mut weights = BTreeMap::new();
    for p in &mut plan.scenarios {
        if p.scenario.sample.every != 0 && p.resumed.is_some() {
            p.why.push_str(", a whole pass that covers any sample");
            p.scenario.sample = KillSample::default();
        }
        p.key.mode = p.scenario.sample.mode();
        if let (Some(resumed), Some(c)) = (&p.resumed, &cut)
            && resumed.run < c.run
        {
            p.why = format!(
                "runs now: its pass of run {} is older than the cut of run {}",
                resumed.run, c.run
            );
            p.resumed = None;
        }
        if p.resumed.is_none() && p.scenario.sample.every != 0 {
            sampled.push(p.name.clone());
        }
        whole += p.scenario.whole();
        pass_total += p.scenario.this_pass();
        weights.insert(
            p.name.clone(),
            i64::try_from(p.scenario.this_pass()).unwrap_or(i64::MAX),
        );
        let mode_label = if p.key.mode.is_empty() {
            "every boundary"
        } else {
            &p.key.mode
        };
        p.why = format!(
            "{} of {} kills ({mode_label}): {}",
            p.scenario.this_pass(),
            p.scenario.whole(),
            p.why,
        );
    }
    plan.gate.weights = weights;
    let every_final = if !sampled.is_empty() {
        plan.partial = format!(
            "SAMPLED, not a cut: {} run one boundary in eight",
            sampled.join(" and ")
        );
        format!(
            "{}, the remainder rotating so eight passes cover every boundary; a cut runs SOMEWHERE_DOCKER_KILL_FRESH=1",
            plan.partial
        )
    } else if every_msg.is_empty() {
        "every boundary: no sampled scenario runs now".to_owned()
    } else {
        format!("every boundary: {every_msg}")
    };
    let fewer = (whole.saturating_sub(pass_total)) * 100 / whole.max(1);
    plan.why = format!("{pass_total} of {whole} kills planned, {fewer}% fewer; {every_final}");
    Ok(plan)
}

/// Writes the open-cut marker record among the pass records.
pub fn open_cut(passes: &Path, plan: &DockerPlan) -> Result<(), String> {
    write_pass(
        passes,
        &KillPass {
            key: KillPassKey {
                scenario: "cut".to_owned(),
                ..KillPassKey::default()
            },
            run: plan.run.clone(),
            commit: plan.commit.clone(),
            at: now_utc(),
            ..KillPass::default()
        },
    )
}

/// Closes an open cut once every scenario has a whole pass from a run at or after the cut.
pub fn close_cut(passes: Option<&Path>, tested: &KillPassKey) -> Result<bool, String> {
    let Some(dir) = passes else { return Ok(false) };
    let Some(cut) = read_pass(dir, "cut")? else {
        return Ok(false);
    };
    for s in kill_scenarios() {
        let mut key = tested.clone();
        key.scenario = s.name.to_owned();
        key.mode.clear();
        let (pass, _) = resume_from(dir, &key, "", false);
        if !matches!(pass, Some(p) if p.run >= cut.run) {
            return Ok(false);
        }
    }
    forget_pass(dir, "cut")?;
    Ok(true)
}

/// Forgets `s`'s record before it runs whole; sampled records stay so failures repeat.
pub fn start_scenario(passes: Option<&Path>, s: &KillScenario) -> Result<(), String> {
    let Some(dir) = passes else { return Ok(()) };
    if s.sample.every != 0 {
        return Ok(());
    }
    forget_pass(dir, s.name)
}

/// Forgets `scenario`'s pass record only if it was written by `run`.
pub fn drop_pass(passes: Option<&Path>, scenario: &str, run: &str) -> Result<(), String> {
    let Some(dir) = passes else { return Ok(()) };
    match read_pass(dir, scenario)? {
        Some(pass) if pass.run == run => forget_pass(dir, scenario),
        _ => Ok(()),
    }
}

/// Returns the first failed row's death when a scenario stopped, or `stopped`.
pub fn ended_at(rows: &[KillRow], stopped: &str) -> String {
    if !stopped.is_empty()
        && let Some(row) = rows.iter().find(|r| r.verdict != "pass")
    {
        return row.death.clone();
    }
    stopped.to_owned()
}

/// Runs `deaths` in order, stopping after the first step where `failed()` returns `true`.
pub fn run_rows<F>(
    deaths: &[&str],
    mut run_step: F,
    mut failed: impl FnMut() -> bool,
) -> (String, Vec<String>)
where
    F: FnMut(&str),
{
    for (i, &death) in deaths.iter().enumerate() {
        run_step(death);
        if failed() {
            let not_run = deaths[i + 1..].iter().map(|s| (*s).to_owned()).collect();
            return (death.to_owned(), not_run);
        }
    }
    (String::new(), Vec::new())
}

/// Extracts kernel invariant-breach lines from daemon stderr.
pub fn invariant_breaches(stderr: &str) -> Vec<String> {
    BREACH_LINE
        .find_iter(stderr)
        .map(|m| m.as_str().to_owned())
        .collect()
}

/// One invariant breach paired with the death label of the daemon that printed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillBreach {
    pub daemon: String,
    pub line: String,
}

/// Tracks invariant breaches read incrementally from daemon stderr across restarts.
#[derive(Debug, Clone, Default)]
pub struct BreachTracker {
    pub daemon: String,
    pub rows: Vec<KillRow>,
    pub breaches: Vec<KillBreach>,
    read: usize,
    judged: usize,
}

impl BreachTracker {
    /// Marks a new daemon starting for `death`, resetting the stderr read cursor.
    pub fn started(&mut self, death: impl Into<String>) {
        self.daemon = death.into();
        self.read = 0;
    }

    /// Scans complete new lines of `stderr` for invariant breaches.
    pub fn read_stderr(&mut self, stderr: &str) {
        let end = stderr
            .rfind('\n')
            .map_or(self.read, |i| (i + 1).max(self.read));
        for line in invariant_breaches(&stderr[self.read..end]) {
            self.breaches.push(KillBreach {
                daemon: self.daemon.clone(),
                line,
            });
        }
        self.read = end;
    }

    /// Applies unjudged breaches to matching rows (or appends a new failed row).
    pub fn judge_breaches(&mut self, s: &KillScenario) -> Vec<String> {
        let mut errors = Vec::new();
        for b in self.breaches[self.judged..].iter().cloned() {
            errors.push(format!("{} {}: {}", s.name, b.daemon, b.line));
            if let Some(row) = self.rows.iter_mut().find(|r| r.death == b.daemon) {
                row.verdict = format!("FAIL: {}; {}", b.line, row.verdict);
            } else {
                self.rows.push(KillRow {
                    scenario: s.name.to_owned(),
                    capability: s.capability.to_owned(),
                    death: b.daemon,
                    verdict: format!("FAIL: {}", b.line),
                    ..KillRow::default()
                });
            }
        }
        self.judged = self.breaches.len();
        errors
    }
}
