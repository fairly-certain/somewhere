//! Track E1 / GWR-0b Git observer (`workspace.git.observe.v1` one-shot and
//! `workspace.git.poll.v1` recurring background schedule) and default claim vocabulary
//! (docs/proposals/forge/core-platform/edges.md, "Freshness" and "Phases: E1").
//!
//! Paginates the `machines` View across all offsets, probes running machines concurrently with
//! bounded parallelism (`buffer_unordered(8)`), searches multiple candidate workspace roots
//! (`$HOME/workspace`, `$HOME/stack`, `$HOME/projects`, or explicit roots), and surfaces failed
//! `git status` / probe errors explicitly in diagnostics rather than reporting broken checkouts
//! as clean.

mod parse;
mod vocabulary;

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_claims::ClaimTypeRegistry;
use sw_compose::{FamilyDaemonSlot, FamilyRegistrar as Composer, StartRead};
use sw_compute::{Executor, InstanceId, OperationContext, ProviderKind, RunReply, RunRequest};
use sw_kernel_types::{
    Budget, CapabilityName, EffectCall, Rate, Recurrence, SourceBudget, ViewRequest,
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, Plain, Ran, RepeatableRead, Verb, complete, declare};

use crate::failure::WorkspaceFailure;
use crate::{EDIT, REVERT, RegisterError};

pub use parse::{
    GIT_PROBE_SCRIPT, ParsedProbe, ProbeDiagnostic, match_issue_key, parse_probe,
    parse_probe_detailed, vocabulary,
};

/// The one-shot Git observer capability name.
pub const GIT_OBSERVE: &str = GitObserve::NAME;

/// The recurring background Git observer capability name.
pub const GIT_POLL: &str = GitPoll::NAME;

/// Observer recurring interval (30 s baseline per edges.md).
pub const OBSERVE_INTERVAL: SignedDuration = SignedDuration::from_secs(30);
const OBSERVE_TIMEOUT: SignedDuration = SignedDuration::from_secs(25);
const PROBE_CONCURRENCY: usize = 8;
const MACHINES_PAGE_ROWS: usize = 50;
const MAX_VIEW_PAGES: usize = 1000;

/// Default candidate guest workspace roots scanned when none are explicitly configured.
pub const DEFAULT_WORKSPACE_ROOTS: &[&str] = &["$HOME/workspace", "$HOME/stack", "$HOME/projects"];

/// Resolves candidate workspace roots from an optional single/colon-separated `workspace_root`
/// setting while remaining backward-compatible with `$HOME/projects` and explicit custom paths.
pub fn resolve_workspace_roots(workspace_root: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push = |root: &str| {
        let trimmed = root.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            out.push(trimmed.to_owned());
        }
    };

    match workspace_root.map(str::trim).filter(|s| !s.is_empty()) {
        None => {
            for root in DEFAULT_WORKSPACE_ROOTS {
                push(root);
            }
        }
        Some(spec) => {
            let parts: Vec<&str> = spec.split(':').filter(|s| !s.trim().is_empty()).collect();
            let mut includes_default_home = false;
            for part in &parts {
                let p = part.trim();
                if DEFAULT_WORKSPACE_ROOTS.contains(&p) {
                    includes_default_home = true;
                }
                push(p);
            }
            if includes_default_home {
                for root in DEFAULT_WORKSPACE_ROOTS {
                    push(root);
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub(crate) struct GitObserveInput {
    /// Optional machine name or resource ID; when omitted, observes every running machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    /// Optional candidate guest workspace root directories overriding configured defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roots: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub(crate) struct GitObserveOutput {
    pub machines_observed: usize,
    pub claims: Vec<Value>,
    pub claim_subjects: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub probe_errors: Vec<ProbeDiagnostic>,
}

#[derive(Clone)]
pub(crate) struct GitTarget {
    pub id: InstanceId,
    pub kind: ProviderKind,
    pub executor: Arc<dyn Executor>,
}

#[derive(Clone)]
pub(crate) struct GitObserverCore {
    pub daemon: FamilyDaemonSlot,
    pub targets: Vec<GitTarget>,
    pub workspace_roots: Vec<String>,
}

/// One-shot `workspace.git.observe.v1`: observes Git state once and settles immediately.
pub(crate) struct GitObserve {
    pub core: GitObserverCore,
}

/// Recurring `workspace.git.poll.v1`: daemon-internal 30 s background observer.
pub(crate) struct GitPoll {
    pub core: GitObserverCore,
}

struct ProbeTask {
    order: usize,
    resource_id: String,
    bare_name: String,
    executor: Arc<dyn Executor>,
}

struct ProbeOutcome {
    order: usize,
    observed: bool,
    claims: Vec<Value>,
    claim_subjects: Vec<String>,
    errors: Vec<ProbeDiagnostic>,
}

/// Runs `make` over `items` with at most `limit` concurrent in-flight futures (zero extra crates).
async fn run_bounded<T, O, F, Fut>(items: Vec<T>, limit: usize, mut make: F) -> Vec<O>
where
    F: FnMut(T) -> Fut,
    Fut: Future<Output = O>,
{
    let limit = limit.max(1);
    let mut iter = items.into_iter();
    let mut active: Vec<Pin<Box<Fut>>> = Vec::with_capacity(limit);
    let mut done = Vec::new();
    std::future::poll_fn(|cx| {
        loop {
            while active.len() < limit {
                match iter.next() {
                    Some(item) => active.push(Box::pin(make(item))),
                    None => break,
                }
            }
            if active.is_empty() {
                return Poll::Ready(std::mem::take(&mut done));
            }
            let mut progressed = false;
            let mut idx = 0;
            while idx < active.len() {
                match active[idx].as_mut().poll(cx) {
                    Poll::Ready(out) => {
                        done.push(out);
                        active.swap_remove(idx);
                        progressed = true;
                    }
                    Poll::Pending => {
                        idx += 1;
                    }
                }
            }
            if !progressed {
                return Poll::Pending;
            }
        }
    })
    .await
}

impl GitObserverCore {
    async fn observe(
        &self,
        input: GitObserveInput,
        call: EffectCall<'_>,
    ) -> Result<Ran<GitObserveOutput>, WorkspaceFailure> {
        let Some(daemon) = self.daemon.get() else {
            return Ok(Ran::new(
                GitObserveOutput {
                    machines_observed: 0,
                    claims: Vec::new(),
                    claim_subjects: Vec::new(),
                    probe_errors: Vec::new(),
                },
                json!({"machines_observed": 0}),
                "Daemon handle not ready; skipped Git observation.",
            ));
        };

        // Paginate across every offset of the `machines` View until no continuation remains.
        let mut all_rows = Vec::new();
        let mut offset = 0usize;
        for _ in 0..MAX_VIEW_PAGES {
            let page = daemon
                .view(ViewRequest {
                    view: "machines".into(),
                    operation: None,
                    budget: Budget {
                        rows: Some(MACHINES_PAGE_ROWS),
                        bytes: None,
                    },
                    offset,
                    principal: None,
                    delegation: None,
                    arguments: Default::default(),
                    context: call.context.clone(),
                })
                .await
                .map_err(|e| WorkspaceFailure::Arguments(e.to_string()))?;
            let returned = page.rows.len();
            all_rows.extend(page.rows);
            match page.omissions.continuation {
                Some(cont) if cont.offset > offset && returned > 0 => {
                    offset = cont.offset;
                }
                _ => break,
            }
        }

        let roots: Vec<String> = match input.roots {
            Some(explicit) if !explicit.is_empty() => explicit
                .into_iter()
                .map(|r| r.trim().to_owned())
                .filter(|r| !r.is_empty())
                .collect(),
            _ => self.workspace_roots.clone(),
        };
        let roots = if roots.is_empty() {
            resolve_workspace_roots(None)
        } else {
            roots
        };

        let mut tasks = Vec::new();
        for (order, row) in all_rows.iter().enumerate() {
            let current = row.get("current").unwrap_or(&Value::Null);
            if current.get("observed").and_then(Value::as_str) != Some("running") {
                continue;
            }
            let resource_id = current
                .pointer("/resource/id")
                .and_then(Value::as_str)
                .or_else(|| row.get("key").and_then(Value::as_str))
                .unwrap_or_default();
            let machine_name = current
                .get("machine")
                .and_then(Value::as_str)
                .unwrap_or(resource_id);
            let bare_name = machine_name
                .rsplit_once('/')
                .map_or(machine_name, |(_, bare)| bare);
            if let Some(filter) = &input.machine
                && filter != resource_id
                && filter != machine_name
                && filter != bare_name
            {
                continue;
            }
            let instance_id = current
                .get("provider_instance")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let target = self
                .targets
                .iter()
                .find(|t| t.id.as_str() == instance_id)
                .or_else(|| {
                    machine_name.split_once('/').and_then(|(q, _)| {
                        self.targets
                            .iter()
                            .find(|t| t.id.as_str() == q || t.kind.as_str() == q)
                    })
                })
                .or_else(|| (self.targets.len() == 1).then(|| &self.targets[0]));
            let Some(target) = target else {
                continue;
            };
            tasks.push(ProbeTask {
                order,
                resource_id: resource_id.to_owned(),
                bare_name: bare_name.to_owned(),
                executor: target.executor.clone(),
            });
        }

        let op = OperationContext::of(&call, None);
        let accepted = call.accepted;
        let mut outcomes: Vec<ProbeOutcome> = run_bounded(tasks, PROBE_CONCURRENCY, |task| {
            let op = op.clone();
            let roots = roots.clone();
            async move {
                let mut argv = vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    GIT_PROBE_SCRIPT.to_owned(),
                    "git-probe".to_owned(),
                ];
                argv.extend(roots);
                let request = RunRequest::home(&task.bare_name, argv, OBSERVE_TIMEOUT);
                match task.executor.run(&op, request).await {
                    Ok(RunReply::Ran(session)) => match session.output().await {
                        Ok(out) if out.succeeded() => {
                            let stdout = String::from_utf8_lossy(&out.stdout);
                            let parsed = parse_probe_detailed(&task.resource_id, &stdout, accepted);
                            ProbeOutcome {
                                order: task.order,
                                observed: true,
                                claims: parsed.claims,
                                claim_subjects: parsed.claim_subjects,
                                errors: parsed.errors,
                            }
                        }
                        Ok(out) => {
                            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                            ProbeOutcome {
                                order: task.order,
                                observed: false,
                                claims: Vec::new(),
                                claim_subjects: Vec::new(),
                                errors: vec![ProbeDiagnostic {
                                    machine: task.resource_id,
                                    repo: None,
                                    checkout: None,
                                    operation: "git_probe".into(),
                                    detail: if stderr.is_empty() {
                                        format!("probe script exited {}", out.status)
                                    } else {
                                        stderr
                                    },
                                }],
                            }
                        }
                        Err(err) => ProbeOutcome {
                            order: task.order,
                            observed: false,
                            claims: Vec::new(),
                            claim_subjects: Vec::new(),
                            errors: vec![ProbeDiagnostic {
                                machine: task.resource_id,
                                repo: None,
                                checkout: None,
                                operation: "git_probe_output".into(),
                                detail: err.to_string(),
                            }],
                        },
                    },
                    Ok(RunReply::NotRunning { state }) => ProbeOutcome {
                        order: task.order,
                        observed: false,
                        claims: Vec::new(),
                        claim_subjects: Vec::new(),
                        errors: vec![ProbeDiagnostic {
                            machine: task.resource_id,
                            repo: None,
                            checkout: None,
                            operation: "git_probe".into(),
                            detail: format!("machine not running ({state:?})"),
                        }],
                    },
                    Err(err) => ProbeOutcome {
                        order: task.order,
                        observed: false,
                        claims: Vec::new(),
                        claim_subjects: Vec::new(),
                        errors: vec![ProbeDiagnostic {
                            machine: task.resource_id,
                            repo: None,
                            checkout: None,
                            operation: "git_probe_exec".into(),
                            detail: err.to_string(),
                        }],
                    },
                }
            }
        })
        .await;

        outcomes.sort_by_key(|o| o.order);

        let mut claims = Vec::new();
        let mut claim_subjects = Vec::new();
        let mut probe_errors = Vec::new();
        let mut observed = 0usize;
        for outcome in outcomes {
            if outcome.observed {
                observed += 1;
            }
            claims.extend(outcome.claims);
            claim_subjects.extend(outcome.claim_subjects);
            probe_errors.extend(outcome.errors);
        }

        let summary = if probe_errors.is_empty() {
            format!("Observed Git claims on {observed} running machine(s).")
        } else {
            format!(
                "Observed Git claims on {observed} running machine(s) with {} probe error(s).",
                probe_errors.len()
            )
        };
        let native = if probe_errors.is_empty() {
            json!({"machines_observed": observed})
        } else {
            json!({"machines_observed": observed, "probe_errors": probe_errors.len()})
        };
        Ok(Ran::new(
            GitObserveOutput {
                machines_observed: observed,
                claims,
                claim_subjects,
                probe_errors,
            },
            native,
            summary,
        ))
    }
}

const GIT_OBSERVE_ARGUMENTS: &[(&str, &str)] = &[
    (
        "machine",
        "Optional machine name (`provider/name`) or resource ID; observes every running machine when omitted.",
    ),
    (
        "roots",
        "Optional list of guest workspace root directories to scan (defaults to $HOME/workspace, $HOME/stack, and $HOME/projects).",
    ),
];

impl Verb for GitObserve {
    const NAME: &'static str = "workspace.git.observe.v1";
    type Input = GitObserveInput;
    type Output = GitObserveOutput;
    type Class = RepeatableRead;
    type Failure = WorkspaceFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Observe Git clones, worktrees, branches, dirty counts, and upstream state on running machines once and publish into the claims View.",
            "Use to verify live Git cleanliness (dirty count, checked-out branch, ahead/behind) on a running machine before teardown or after edits without starting a background schedule.",
        )
        .prerequisite("running machine", None)
        .arguments(GIT_OBSERVE_ARGUMENTS)
        .example(json!({}))
    }

    async fn run(
        &self,
        input: GitObserveInput,
        call: EffectCall<'_>,
    ) -> Result<Ran<GitObserveOutput>, WorkspaceFailure> {
        self.core.observe(input, call).await
    }
}

impl Verb for GitPoll {
    const NAME: &'static str = "workspace.git.poll.v1";
    type Input = GitObserveInput;
    type Output = GitObserveOutput;
    type Class = RepeatableRead;
    type Failure = WorkspaceFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Recurring background poll that refreshes Git clones, worktrees, branches, dirty counts, and upstream state on running machines into the claims View.",
            "Never directly: swd runs this on its 30 s schedule and after workspace edits; read the claims View or machine-summary View, or call one-shot workspace.git.observe.v1 instead.",
        )
        .avoid_when("Invoking interactively from CLI or MCP: submitting a recurring capability never settles; use workspace.git.observe.v1 or read the claims View.")
        .arguments(GIT_OBSERVE_ARGUMENTS)
        .example(json!({}))
    }

    async fn run(
        &self,
        input: GitObserveInput,
        call: EffectCall<'_>,
    ) -> Result<Ran<GitObserveOutput>, WorkspaceFailure> {
        self.core.observe(input, call).await
    }
}

pub(crate) fn register_observer(
    composer: &mut Composer,
    host: &str,
    targets: Vec<GitTarget>,
    workspace_roots: Vec<String>,
    follow: bool,
    claim_types: Option<&ClaimTypeRegistry>,
) -> Result<(), RegisterError> {
    if let Some(reg) = claim_types {
        for ty in vocabulary() {
            let _ = reg.register_type(ty);
        }
    }
    if targets.is_empty() {
        return Ok(());
    }
    let daemon = composer.daemon();
    let triggers: Vec<CapabilityName> = [
        EDIT,
        REVERT,
        sw_names::MACHINE_START_V1,
        sw_names::MACHINE_STOP_V1,
        sw_names::MACHINE_PROVISION_V1,
        sw_names::MACHINE_REFRESH_V1,
        sw_names::BUILD_RUN_V1,
        sw_names::TEST_RUN_V1,
    ]
    .into_iter()
    .filter_map(|c| CapabilityName::new(c).ok())
    .collect();

    let core = GitObserverCore {
        daemon,
        targets,
        workspace_roots,
    };

    // One-shot repeatable read safe for CLI (`sw down` clean-workspace guard) and MCP.
    let observe_verb = GitObserve { core: core.clone() };
    composer.capability(complete(declare(observe_verb, host).options(|o| {
        o.timeout = OBSERVE_TIMEOUT;
        o.publishes = vec!["claims".into(), "operation".into()];
    }))?);

    // Recurring background observer started once by the daemon via `composer.follow`.
    let poll_verb = GitPoll { core };
    composer.capability(complete(declare(poll_verb, host).options(|o| {
        o.recurring(Recurrence {
            interval: OBSERVE_INTERVAL,
            jitter: SignedDuration::from_secs(3),
            while_failing: None,
            source: Arc::new(|_| Ok("workspace:git-observer".to_owned())),
            budget: SourceBudget {
                capacity: 8,
                refill: Rate {
                    tokens_per_hour: 240.0,
                },
            },
        });
        o.timeout = OBSERVE_TIMEOUT;
        o.triggered_by = triggers;
        o.publishes = vec!["claims".into(), "operation".into()];
    }))?);

    if follow {
        composer.follow(StartRead {
            name: "workspace-git".into(),
            capability: CapabilityName::new(GIT_POLL)?,
            arguments: json!({}),
        });
    }
    Ok(())
}
