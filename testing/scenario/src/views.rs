//! S11's vocabulary (rust-r2.md, commit 11): a daemon's pipelines and the `notifications`
//! View in the setup, the fake `gitlab.pipelines.observe.v1`, clients that follow a View
//! and keep a ledger of the alerts they were shown, a trigger delivered to a recurring
//! Operation, the `set_pipelines` and `exhaust_budget` faults, and the `retained`,
//! `alerts_shown` and `schedule` expectations.
//!
//! - The fake pipelines read is a recurring repeatable read every 60 s with up to 10 s of
//!   jitter, charged to the bucket of the account its arguments name, 120 tokens refilled
//!   at 600 an hour, keeping `latest_only`, as `operation-recurring-pipelines.json` and the
//!   Go fake have it. Its pipelines live beside the daemon, so they outlive its restarts.
//! - The `notifications` View is the kernel's one router over the `pipeline-finished` rule.
//! - `follow`: each client reads the View and notes every alert by subject and alert time,
//!   so an alert told twice counts twice and one told again at the same time counts once.
//! - `trigger`: the step's client delivers a trigger, by its key, to the recurring
//!   Operation an Intent key names, from that Operation's principal, as a webhook receiver
//!   delivers it; `outcome` is new when the trigger was recorded and existing when the key
//!   was already delivered or a read was already due.
//! - `exhaust_budget`: the clock moves to just before the Operation's next read, every
//!   whole token of its source budget is taken, as another reader of the same account
//!   would, and the clock moves on to the read's instant.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_kernel::{
    Budget, CapabilityDecl, CapabilityName, Clause, Effect, EffectCall, EffectError, EffectFuture,
    Execute, IntentKey, NotificationRule, OperationIntent, Predicate, Rate, Receipt, Recurrence,
    RuleSource, SchemaDoc, Side, SourceBudget, SourceRefused, Submitted, ViewRequest,
};

use crate::capabilities::CapabilityError;
use crate::load::IntentOutcome;
use crate::world::{World, WorldError, action};

/// The fake pipelines read and the View.
pub const PIPELINES: &str = sw_names::PIPELINES_OBSERVE_V1;
pub const NOTIFICATIONS: &str = sw_kernel::notify::VIEW;

/// The Views a setup may add beside `machines`.
pub const SETUP_VIEWS: &[&str] = &[NOTIFICATIONS, crate::namespace::VIEW, crate::fleet::VIEW];

/// One pipeline a fake source reports.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pipeline {
    pub project: String,
    pub pipeline: u64,
    #[serde(rename = "ref")]
    pub reference: String,
    pub status: String,
}

impl Pipeline {
    fn row(&self) -> Value {
        json!({"project": self.project, "pipeline": self.pipeline, "ref": self.reference, "status": self.status})
    }
}

/// What a daemon's fake sources report, outliving its restarts.
#[derive(Debug, Clone, Default)]
pub struct Sources {
    pipelines: Arc<Mutex<Vec<Value>>>,
    /// S3's information sources.
    pub namespaces: crate::namespace::Namespaces,
}

impl Sources {
    /// The pipelines every read reports from now on.
    pub fn set_pipelines(&self, pipelines: &[Pipeline]) {
        *self
            .pipelines
            .lock()
            .unwrap_or_else(PoisonError::into_inner) =
            pipelines.iter().map(Pipeline::row).collect();
    }
}

/// The fake pipelines read.
#[derive(Debug)]
struct PipelinesRead {
    provider: String,
    pipelines: Arc<Mutex<Vec<Value>>>,
}

impl Execute for PipelinesRead {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let rows = self
            .pipelines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut output = Map::new();
        output.insert("pipelines".into(), Value::Array(rows.clone()));
        let receipt = Receipt {
            provider: self.provider.clone(),
            native: json!({"pipelines": rows.len()}),
            output,
            summary: format!("{} pipelines.", rows.len()),
            resource_generation: None,
        };
        Box::pin(async move { Ok(receipt) })
    }
}

/// The schedule of the fake pipelines read.
fn schedule() -> Recurrence {
    Recurrence {
        interval: SignedDuration::from_secs(60),
        jitter: SignedDuration::from_secs(10),
        while_failing: None,
        source: Arc::new(|arguments: &Value| {
            arguments
                .get("account")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| SourceRefused::arguments("a pipelines read names its account"))
        }),
        budget: SourceBudget {
            capacity: 120,
            refill: Rate {
                tokens_per_hour: 600.0,
            },
        },
    }
}

/// The capability `name` when it is one of this vocabulary's.
pub(crate) fn capability(
    name: &str,
    provider: &str,
    sources: &Sources,
) -> Result<Option<CapabilityDecl>, CapabilityError> {
    if name == crate::namespace::OBSERVE {
        return crate::namespace::capability(provider, &sources.namespaces).map(Some);
    }
    if name != PIPELINES {
        return Ok(None);
    }
    let input = SchemaDoc::parse(
        r#"{"type":"object","required":["account"],"additionalProperties":false,"properties":{"account":{"type":"string"}}}"#,
    )?;
    let output =
        SchemaDoc::parse(r#"{"type":"object","properties":{"pipelines":{"type":"array"}}}"#)?;
    let mut decl = CapabilityDecl::new(
        CapabilityName::new(PIPELINES)?,
        input,
        output,
        Effect::RepeatableRead(Arc::new(PipelinesRead {
            provider: provider.to_owned(),
            pipelines: sources.pipelines.clone(),
        })),
        provider,
    )
    .recurring(schedule());
    decl.publishes = vec![NOTIFICATIONS.into(), "operation".into()];
    Ok(Some(decl))
}

/// The `pipeline-finished` rule (fixtures decision 27), over the fake pipelines read.
pub fn rules() -> Result<Vec<NotificationRule>, CapabilityError> {
    Ok(vec![NotificationRule {
        id: "pipeline-finished".into(),
        source: RuleSource::Capability(CapabilityName::new(PIPELINES)?),
        key: "gitlab:{project}:pipeline:{pipeline}".into(),
        rows: "/pipelines".into(),
        alert_when: Predicate(vec![
            Clause::Exists(Side::Previous),
            Clause::is_in(Side::Previous, "status", &["created", "pending", "running"]),
            Clause::is_in(
                Side::Current,
                "status",
                &["success", "failed", "canceled", "skipped"],
            ),
        ]),
        keep: vec!["ref".into()],
        show: Vec::new(),
        refetch: None,
        message: Some(Arc::new(|f: &Map<String, Value>| {
            let text = |v: Option<&Value>| match v {
                Some(Value::String(s)) => s.clone(),
                Some(other) => other.to_string(),
                None => String::new(),
            };
            format!(
                "Pipeline {} on {} ended {}.",
                text(f.get("pipeline")),
                text(f.get("ref")),
                text(f.get("status"))
            )
        })),
        retain: None,
    }])
}

/// `follow`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FollowSpec {
    pub view: String,
    pub clients: Vec<String>,
}

/// `trigger`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriggerSpec {
    pub operation: String,
    pub key: String,
}

/// `retained`: a recurring Operation's runs and changes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedExpect {
    pub key: String,
    pub runs: Option<u64>,
    pub changes: Option<u64>,
}

/// `schedule`: whether a recurring Operation's next read was pushed past its schedule.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleExpect {
    pub key: String,
    pub delayed: bool,
}

/// `alerts_shown`: how many distinct alerts each client was shown.
pub type AlertsShown = BTreeMap<String, usize>;

/// What each client was shown, by subject and alert time.
pub type Shown = BTreeMap<String, BTreeSet<String>>;

impl World {
    /// The node a View read names: the only one.
    fn view_node(&self) -> Result<usize, WorldError> {
        if self.nodes.len() == 1 {
            Ok(0)
        } else {
            Err(action(
                "a View read names its daemon when there are several",
            ))
        }
    }

    /// `follow`: each client reads the View and notes every alert it shows.
    pub(crate) fn follow(&mut self, spec: &FollowSpec) -> Result<(), WorldError> {
        let index = self.view_node()?;
        let now = self.now;
        let Some(kernel) = self.nodes[index].kernel.as_ref() else {
            return Err(action(format!(
                "{} is not running to read",
                self.nodes[index].alias
            )));
        };
        let page = kernel
            .view(
                ViewRequest {
                    view: spec.view.clone(),
                    operation: None,
                    budget: Budget::default(),
                    offset: 0,
                    principal: None,
                    delegation: None,
                    arguments: Default::default(),
                    context: Default::default(),
                },
                now,
            )
            .map_err(|e| action(format!("follow {}: {e}", spec.view)))?;
        let told: Vec<String> = page
            .rows
            .iter()
            .filter(|row| row.get("alert") == Some(&Value::Bool(true)))
            .filter_map(|row| {
                Some(format!(
                    "{}@{}",
                    row.get("subject")?.as_str()?,
                    row.get("alerted_at")?
                ))
            })
            .collect();
        for client in &spec.clients {
            self.shown
                .entry(client.clone())
                .or_default()
                .extend(told.iter().cloned());
        }
        Ok(())
    }

    /// `trigger`: delivered from the recurring Operation's principal; it answers whether
    /// the trigger was new.
    pub(crate) fn trigger(&mut self, spec: &TriggerSpec) -> Result<IntentOutcome, WorldError> {
        let (index, record) = self.one(&spec.operation)?;
        let key = IntentKey::new(spec.key.clone()).map_err(|e| action(e.to_string()))?;
        let by = record.principal.clone();
        let answer = self.call(index, |k, now| {
            k.deliver(record.id, OperationIntent::Trigger { key }, &by, now)
        })?;
        let outcome = match answer {
            Some(Submitted::Delivered { .. }) => IntentOutcome::New,
            Some(_) => IntentOutcome::Existing,
            None => return Err(action("the daemon stopped while the trigger arrived")),
        };
        self.run()?;
        Ok(outcome)
    }

    /// `set_pipelines`: what every daemon's source reports from now on.
    pub(crate) fn set_pipelines(&mut self, pipelines: &[Pipeline]) {
        for node in &self.nodes {
            node.outside.sources.set_pipelines(pipelines);
        }
    }

    /// `exhaust_budget`: another reader empties the source budget just before the read.
    pub(crate) fn exhaust_budget(&mut self, key: &str) -> Result<(), WorldError> {
        let (index, record) = self.one(key)?;
        let schedule = record
            .schedule
            .clone()
            .ok_or_else(|| action(format!("{key} does not recur")))?;
        let next = schedule
            .next_at
            .ok_or_else(|| action(format!("{key} is not waiting for a scheduled read")))?;
        let before = next - SignedDuration::from_millis(1);
        if before > self.now {
            self.advance(before.duration_since(self.now))?;
        }
        let budget = schedule.recorded.budget.clone();
        self.call(index, |k, now| k.exhaust_budget(&budget, now))?;
        self.advance(SignedDuration::from_millis(1))
    }

    /// `retained`.
    pub(crate) fn expect_retained(&self, want: &RetainedExpect) -> Result<(), String> {
        let (_, record) = self.one(&want.key).map_err(|e| e.to_string())?;
        let mut problems = Vec::new();
        if let Some(runs) = want.runs
            && record.runs != runs
        {
            problems.push(format!(
                "{} ran {} reads, want {runs}",
                want.key, record.runs
            ));
        }
        if let Some(changes) = want.changes
            && record.changes != changes
        {
            problems.push(format!(
                "{} changed {} times, want {changes}",
                want.key, record.changes
            ));
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }

    /// `schedule`.
    pub(crate) fn expect_schedule(&self, want: &ScheduleExpect) -> Result<(), String> {
        let (_, record) = self.one(&want.key).map_err(|e| e.to_string())?;
        let schedule = record
            .schedule
            .ok_or_else(|| format!("{} has no schedule", want.key))?;
        let delayed = schedule.delayed_seconds > 0;
        if delayed == want.delayed {
            Ok(())
        } else {
            Err(format!(
                "{} delayed {delayed} ({} s, {:?}), want {}",
                want.key, schedule.delayed_seconds, schedule.cause, want.delayed
            ))
        }
    }

    /// `alerts_shown`.
    pub(crate) fn expect_alerts(&self, want: &AlertsShown) -> Result<(), String> {
        let mut problems = Vec::new();
        for (client, count) in want {
            let shown = self.shown.get(client).map_or(0, BTreeSet::len);
            if shown != *count {
                problems.push(format!(
                    "{client} was shown {shown} alerts, want {count}: {:?}",
                    self.shown.get(client)
                ));
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }
}
