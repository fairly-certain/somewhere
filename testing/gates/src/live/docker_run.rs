//! Docker live kill-gate instance ownership, event log recovery, width rule, and verdict judge.

use std::collections::{BTreeMap, BTreeSet};
use std::io::BufRead;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use regex::Regex;
use serde::{Deserialize, Serialize};
use sw_contract::{Operation, OperationState};
use sw_tools_core::time::now_utc;

use crate::live::docker_plan::{
    Expectation, INSTANCE_LABEL, KILL_IMAGE, KILL_INSTANCE, KillScenario,
};
use crate::live::run::WidthRule;

/// Margin after an event stream reconnects before the stream is treated as live.
pub const SUBSCRIBE_MARGIN: Duration = Duration::from_secs(1);

/// Memory allowance per concurrent Docker kill scenario (512 MiB).
pub const KILL_SCENARIO_MEMORY: u64 = 512 << 20;

/// Default ceiling on concurrent Docker kill scenarios.
pub const KILL_PARALLEL_MOST: usize = 4;

static KILL_FAMILY_LINE: LazyLock<Regex> = LazyLock::new(|| {
    let pattern = format!(
        r"(?m)^\s*-\s*id:\s*{}(-[a-z0-9._-]+)?\s*$",
        regex::escape(KILL_INSTANCE)
    );
    match Regex::new(&pattern) {
        Ok(re) => re,
        Err(e) => panic!("invalid kill_family_line regex: {e}"),
    }
});

/// Returns the provider instance ID owned by `scenario`.
pub fn scenario_instance(scenario: &str) -> String {
    format!("{KILL_INSTANCE}-{scenario}")
}

/// Returns `true` when `instance` is `KILL_INSTANCE` or one of its per-scenario children.
pub fn kill_family(instance: &str) -> bool {
    instance == KILL_INSTANCE
        || instance
            .strip_prefix(KILL_INSTANCE)
            .is_some_and(|rest| rest.starts_with('-'))
}

/// Returns `true` when an object labelled with `instance` and named `names` may be swept.
pub fn owned(ours: impl Fn(&str) -> bool, instance: &str, names: &[&str]) -> bool {
    if !ours(instance) {
        return false;
    }
    let prefix = format!("{instance}-");
    names
        .iter()
        .all(|name| name.trim_start_matches('/').starts_with(&prefix))
}

/// Returns `true` when a harness config declares a kill-gate instance.
pub fn serves_kill_family(config: &str) -> bool {
    KILL_FAMILY_LINE.is_match(config)
}

/// Builds a `forge.yaml` config snippet for one Docker kill-gate instance.
pub fn kill_config_for(instance: &str) -> String {
    format!(
        "fleet:\n  local_name: gate\ninstances:\n  - id: {instance}\n    kind: docker\n    configuration:\n      image: {KILL_IMAGE}\n      prefix: {instance}-\n      command: [\"sh\", \"-c\", \"trap 'exit 0' TERM; while true; do sleep 1; done\"]\n      stop_grace_seconds: 5\n"
    )
}

/// Builds the default `forge.yaml` config snippet serving [`KILL_INSTANCE`].
pub fn kill_config() -> String {
    kill_config_for(KILL_INSTANCE)
}

/// Width rule for the Docker live kill gate.
pub fn docker_width() -> WidthRule {
    WidthRule {
        env: "SOMEWHERE_DOCKER_KILL_PARALLEL".to_owned(),
        memory: KILL_SCENARIO_MEMORY,
        disk: 0,
        headroom: 0,
        most: KILL_PARALLEL_MOST,
    }
}

/// Computes how many Docker kill scenarios run concurrently.
pub fn kill_parallel(env: &str, cpus: usize, available: u64) -> Result<(usize, String), String> {
    docker_width().width(env, cpus, available, 0)
}

/// Actor metadata on a Docker engine event.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerEventActor {
    #[serde(rename = "ID", default)]
    pub id: String,
    #[serde(rename = "Attributes", default)]
    pub attributes: BTreeMap<String, String>,
}

/// One Docker engine event read from `/events`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerEvent {
    #[serde(rename = "Type", default)]
    pub kind: String,
    #[serde(rename = "Action", default)]
    pub action: String,
    #[serde(rename = "timeNano", default)]
    pub time_nano: i64,
    #[serde(rename = "Actor", default)]
    pub actor: DockerEventActor,
}

/// A time range (nanoseconds) where the live event stream may have missed events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventGap {
    pub from_ns: i64,
    pub to_ns: Option<i64>,
    pub why: String,
}

/// Callback reading Docker events between `(from_ns, until_ns)`.
pub type EventReader = Box<dyn Fn(i64, i64) -> Result<Vec<DockerEvent>, String> + Send + Sync>;

/// Callback returning current time in Unix nanoseconds.
pub type NanoClock = Box<dyn Fn() -> i64 + Send + Sync>;

struct EventLogState {
    events: Vec<DockerEvent>,
    seen: BTreeSet<String>,
    newest: i64,
    gaps: Vec<EventGap>,
    reading: bool,
}

/// Tracks Docker engine events for one instance, recording gaps across reconnects.
pub struct EventLog {
    pub instance: String,
    state: Mutex<EventLogState>,
    history: EventReader,
    tail: Option<EventReader>,
    now: Option<NanoClock>,
    settle: Duration,
}

impl std::fmt::Debug for EventLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.debug_struct("EventLog")
            .field("instance", &self.instance)
            .field("events", &st.events.len())
            .field("newest", &st.newest)
            .field("gaps", &st.gaps)
            .field("reading", &st.reading)
            .finish()
    }
}

impl EventLog {
    /// Creates a new event log starting at `start_ns` with an initial open gap.
    pub fn new(instance: impl Into<String>, start_ns: i64, history: EventReader) -> Self {
        Self {
            instance: instance.into(),
            state: Mutex::new(EventLogState {
                events: Vec::new(),
                seen: BTreeSet::new(),
                newest: start_ns,
                gaps: vec![EventGap {
                    from_ns: start_ns,
                    to_ns: None,
                    why: "the stream had not yet started".to_owned(),
                }],
                reading: false,
            }),
            history,
            tail: None,
            now: None,
            settle: Duration::from_secs(1),
        }
    }

    pub fn set_tail(&mut self, tail: EventReader) {
        self.tail = Some(tail);
    }

    pub fn set_now(&mut self, now: NanoClock) {
        self.now = Some(now);
    }

    pub fn set_settle(&mut self, settle: Duration) {
        self.settle = settle;
    }

    fn clock_ns(&self) -> i64 {
        match &self.now {
            Some(f) => f(),
            None => i64::try_from(now_utc().as_nanosecond()).unwrap_or(i64::MAX),
        }
    }

    fn settle_ns(&self) -> i64 {
        i64::try_from(self.settle.as_nanos()).unwrap_or(i64::MAX)
    }

    /// Reads newline-delimited JSON events from `reader` until EOF or decode failure.
    pub fn read_stream<R: BufRead>(&self, reader: R) -> Result<(), String> {
        self.resumed(self.clock_ns());
        for line_res in reader.lines() {
            let line = line_res.map_err(|e| format!("the stream ended: {e}"))?;
            if line.trim().is_empty() {
                continue;
            }
            let event: DockerEvent =
                serde_json::from_str(&line).map_err(|e| format!("the stream ended: {e}"))?;
            self.add(event);
        }
        Err("the stream ended: EOF".to_owned())
    }

    /// Closes the current open gap at `at_ns + SUBSCRIBE_MARGIN` and marks the stream live.
    pub fn resumed(&self, at_ns: i64) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let margin_ns = i64::try_from(SUBSCRIBE_MARGIN.as_nanos()).unwrap_or(1_000_000_000);
        if let Some(last) = st.gaps.last_mut()
            && last.to_ns.is_none()
        {
            last.to_ns = Some(at_ns.saturating_add(margin_ns));
        }
        st.reading = true;
    }

    /// Opens a new gap from `newest` unless a gap is already open.
    pub fn broke(&self, err: impl Into<String>) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.gaps.last().is_some_and(|g| g.to_ns.is_none()) {
            return;
        }
        let from_ns = st.newest;
        st.gaps.push(EventGap {
            from_ns,
            to_ns: None,
            why: err.into(),
        });
    }

    /// Inserts `event` if not already seen.
    pub fn add(&self, event: DockerEvent) {
        let key = format!(
            "{} {} {} {}",
            event.kind, event.action, event.actor.id, event.time_nano
        );
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.seen.insert(key) {
            st.newest = st.newest.max(event.time_nano);
            st.events.push(event);
        }
    }

    pub fn events(&self) -> Vec<DockerEvent> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .events
            .clone()
    }

    pub fn newest(&self) -> i64 {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .newest
    }

    pub fn gaps(&self) -> Vec<EventGap> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .gaps
            .clone()
    }

    pub fn is_reading(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reading
    }

    /// Returns events from `from_ns` onwards, an `unjudged` reason (empty if judged), and met gaps.
    pub fn since(&self, from_ns: i64) -> (Vec<DockerEvent>, String) {
        let until_ns = self.clock_ns().saturating_add(self.settle_ns());
        let mut met = Vec::new();
        if let Some(tail) = &self.tail {
            match tail(from_ns, until_ns) {
                Ok(tail_events) => {
                    for event in tail_events {
                        self.add(event);
                    }
                }
                Err(e) => met.push(format!("the engine's tail read failed: {e}")),
            }
        }
        let live: Vec<DockerEvent>;
        {
            let st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            live = st
                .events
                .iter()
                .filter(|e| e.time_nano >= from_ns)
                .cloned()
                .collect();
            for gap in &st.gaps {
                let covers_end = match gap.to_ns {
                    None => true,
                    Some(to) => to >= from_ns,
                };
                if gap.from_ns <= until_ns && covers_end {
                    met.push(gap.why.clone());
                }
            }
        }
        if met.is_empty() {
            return (live, String::new());
        }
        let hour_ns: i64 = 3_600 * 1_000_000_000;
        let past = match (self.history)(from_ns.saturating_sub(hour_ns), until_ns) {
            Ok(p) => p,
            Err(e) => {
                return (
                    Vec::new(),
                    format!(
                        "the event stream broke in the row ({}) and the engine's history could not be read: {e}",
                        met.join("; "),
                    ),
                );
            }
        };
        recover_events(&self.instance, from_ns, &past, &met)
    }
}

/// Recovers `instance`'s events from `from_ns` onwards when `past` proves coverage back to `from_ns`.
pub fn recover_events(
    instance: &str,
    from_ns: i64,
    past: &[DockerEvent],
    met: &[String],
) -> (Vec<DockerEvent>, String) {
    let mut covered = false;
    let mut out = Vec::new();
    for event in past {
        if event.time_nano <= from_ns {
            covered = true;
        }
        if event.time_nano >= from_ns
            && event
                .actor
                .attributes
                .get(INSTANCE_LABEL)
                .map(String::as_str)
                == Some(instance)
        {
            out.push(event.clone());
        }
    }
    if !covered {
        return (
            Vec::new(),
            format!(
                "the event stream broke in the row ({}) and the engine's history does not reach back to the row's start",
                met.join("; "),
            ),
        );
    }
    (out, String::new())
}

/// What the Docker engine shows about one machine over one row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DockerTruth {
    pub containers: usize,
    pub status: String,
    pub actions: BTreeMap<String, usize>,
    pub captures: usize,
    pub unjudged: String,
}

impl std::fmt::Display for DockerTruth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut parts = vec![format!("containers {}", self.containers)];
        if !self.status.is_empty() {
            parts.push(self.status.clone());
        }
        for (k, v) in &self.actions {
            parts.push(format!("{k} {v}"));
        }
        if self.captures > 0 {
            parts.push(format!("captures {}", self.captures));
        }
        f.write_str(&parts.join(", "))
    }
}

/// Compares the daemon's Operation outcome with the Docker engine's truth.
pub fn judge_docker(
    s: &KillScenario,
    want: &Expectation,
    op: &Operation,
    tr: &DockerTruth,
    ownership: &str,
) -> String {
    if !tr.unjudged.is_empty() {
        return format!("not judged: {}", tr.unjudged);
    }
    let effects = tr.actions.get(s.action).copied().unwrap_or(0);
    let mut problems = Vec::new();
    if op.state == OperationState::OutcomeUnknown && !ownership.starts_with("unknown ") {
        problems.push(format!("unknown and the ownership View shows {ownership}"));
    } else if op.state == OperationState::Succeeded && s.deletes() && ownership != "no row" {
        problems.push(format!("deleted and the ownership View shows {ownership}"));
    } else if op.state == OperationState::Succeeded
        && !s.deletes()
        && !ownership.starts_with("confirmed ")
    {
        problems.push(format!(
            "succeeded and the ownership View shows {ownership}"
        ));
    }
    if effects > 1 {
        problems.push(format!("the engine shows {effects} {}", s.action));
    }
    if s.name == "checkpoint" && tr.captures > 1 {
        problems.push(format!("{} capture images", tr.captures));
    }
    if s.deletes() {
        if tr.containers != 0 && op.state == OperationState::Succeeded {
            problems.push("succeeded and the container stands".to_owned());
        }
    } else if tr.containers != 1 {
        problems.push(format!("{} containers", tr.containers));
    }
    for (action, &count) in &want.counts {
        let got = tr.actions.get(action).copied().unwrap_or(0);
        if got > count || (op.state == OperationState::Succeeded && got != count) {
            problems.push(format!("{} with {got} {action}, not {count}", op.state));
        }
    }
    match op.state {
        OperationState::Succeeded => {
            if !want.status.is_empty() && tr.status != want.status {
                problems.push(format!("succeeded and the container is {}", tr.status));
            }
            if s.name == "checkpoint" && tr.captures != 1 {
                problems.push(format!("succeeded with {} captures", tr.captures));
            }
        }
        OperationState::OutcomeUnknown => {}
        other => {
            if effects != 0 {
                problems.push(format!(
                    "{other} and the engine shows {effects} {}",
                    s.action
                ));
            }
        }
    }
    if problems.is_empty() {
        "pass".to_owned()
    } else {
        format!("FAIL: {}", problems.join("; "))
    }
}
