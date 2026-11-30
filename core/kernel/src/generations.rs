//! The `generations` View and the check that keeps code an Operation in flight pins
//! (kernel.md, Generation; fixtures decision 17, `view-generations.json`; scenario S14).
//!
//! Every Operation in flight keeps the tuple it pinned until it completes or is abandoned.
//! Its [`Standing`] against a build's registry is decided once from the recovery revision it
//! pinned and what the registry declares ([`crate::revision`]), and everything here reads
//! that one decision:
//!
//! - the View lists the Operations in flight a principal may act on, grouped by capability
//!   and pinned tuple, each row saying whether this build's handler resumes what the row
//!   pinned;
//! - [`check`] refuses a build that cannot resume what the log's Operations in flight pin,
//!   `stale-generation` with `SW_GENERATION_PINNED`, naming each, when the daemon opens
//!   its store and when `forged --check-store` answers `sw daemon install`;
//! - the step loop never runs an Operation whose standing is not runnable: recovery is
//!   blocked visibly rather than an old checkpoint run through a new handler.
//!
//! Equal schemas are not the test. A build resumes an Operation that pinned its own recovery
//! revision, or an earlier one an interrupted history of the build proves; any other is
//! finished under the build that accepted it, or abandoned. Nothing migrates.
//!
//! The kernel's own Operations and the daemon's are left out of the View and the check: no
//! person could abandon them, so the daemon abandons its own that a build cannot run when
//! it opens ([`abandon_removed`]).

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_digest::{Digest, Recovery, Schema};

use crate::error::{Action, Code, Refusal};
use crate::generation::{GenerationMismatch, GenerationValue, Generations, Subject};
use crate::kernel::{Abort, Core};
use crate::operation::Operation;
use crate::principal::Principal;
use crate::reason;
use crate::registry::Registry;
use crate::revision::Reading;

/// Where an Operation in flight stands against a build's registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Standing {
    /// Its Decision's ask is unanswered, so it pinned nothing yet: it pins the current
    /// tuple when it is answered. `registered` says whether this build has its capability.
    Unpinned { registered: bool },
    /// It pinned this build's own recovery revision under this registry Generation.
    Current,
    /// It pinned this build's own recovery revision under an earlier registry Generation:
    /// the handler resumes it as it is.
    Retained,
    /// It pinned an earlier recovery revision that one of this build's interrupted
    /// histories proves the handler finishes.
    Proven,
    /// It pinned a recovery revision this build neither has nor proves, or none, as an
    /// Operation accepted before recovery revisions did.
    RevisionChanged {
        pinned: Option<Digest<Recovery>>,
        current: Option<Digest<Recovery>>,
    },
    /// It pinned a capability this build does not register.
    Unregistered { pinned: Digest<Schema> },
}

/// A revision as text, or `none` for an Operation that pinned none.
fn named(revision: Option<Digest<Recovery>>) -> String {
    revision.map_or_else(|| "none".to_owned(), |r| r.to_string())
}

impl Standing {
    pub(crate) fn of(registry: &Registry, record: &Operation) -> Standing {
        let decl = registry.get(&record.capability);
        let Some(pinned) = record.pinned.schema_in else {
            return Standing::Unpinned {
                registered: decl.is_some(),
            };
        };
        let Some(decl) = decl else {
            return Standing::Unregistered { pinned };
        };
        match Reading::of(decl, record.pinned.recovery, &record.arguments) {
            Reading::Own if record.pinned.registry == Some(registry.generation()) => {
                Standing::Current
            }
            Reading::Own => Standing::Retained,
            Reading::Proven => Standing::Proven,
            Reading::Changed { pinned, current } => Standing::RevisionChanged { pinned, current },
        }
    }

    /// Whether a handler of this build may run it.
    pub(crate) fn runnable(self) -> bool {
        !matches!(
            self,
            Standing::RevisionChanged { .. } | Standing::Unregistered { .. }
        )
    }

    /// Whether this build's handler resumes what it pinned.
    fn handler_retained(self) -> bool {
        match self {
            Standing::Unpinned { registered } => registered,
            Standing::Current | Standing::Retained | Standing::Proven => true,
            Standing::RevisionChanged { .. } | Standing::Unregistered { .. } => false,
        }
    }

    /// What a build that cannot run it is refused with: the problem in words and the
    /// mismatch the refusal carries.
    fn problem(self, record: &Operation) -> Option<(String, GenerationMismatch)> {
        match self {
            Standing::Unregistered { pinned } => Some((
                format!(
                    "{} pins {}, which this build does not register",
                    record.id, record.capability
                ),
                GenerationMismatch {
                    subject: Subject::SchemaIn,
                    id: Some(record.capability.to_string()),
                    expected: GenerationValue::Content(pinned.to_string()),
                    current: None,
                },
            )),
            Standing::RevisionChanged { pinned, current } => Some((
                format!(
                    "{} pins {} recovery revision {}; this build's is {}, and no interrupted history of it proves this build resumes it",
                    record.id,
                    record.capability,
                    named(pinned),
                    named(current)
                ),
                GenerationMismatch {
                    subject: Subject::Recovery,
                    id: Some(record.capability.to_string()),
                    expected: GenerationValue::Content(named(pinned)),
                    current: current.map(|c| GenerationValue::Content(c.to_string())),
                },
            )),
            Standing::Unpinned { .. }
            | Standing::Current
            | Standing::Retained
            | Standing::Proven => None,
        }
    }

    /// A row's `migration`: none while the handler resumes it as pinned, otherwise what is
    /// missing and its two remedies, never available, since nothing migrates.
    fn migration(self, record: &Operation, registry: &Registry) -> Value {
        let step = match self {
            Standing::Unpinned { registered: false } => format!(
                "this build does not register {}; abandon it",
                record.capability
            ),
            Standing::Unregistered { .. } => format!(
                "this build does not register {}; finish it with the build that accepted it, or abandon it",
                record.capability
            ),
            Standing::RevisionChanged { pinned, .. } => format!(
                "no interrupted history proves this build resumes recovery revision {}; finish it with the build that accepted it, or abandon it",
                named(pinned)
            ),
            Standing::Unpinned { registered: true }
            | Standing::Current
            | Standing::Retained
            | Standing::Proven => {
                return Value::Null;
            }
        };
        let mut to = Map::new();
        to.insert("registry".into(), json!(registry.generation()));
        if let Some(decl) = registry.get(&record.capability) {
            to.insert("schema_in".into(), json!(decl.input.digest().to_string()));
            if let Ok(current) = crate::revision::revision(decl, &record.arguments) {
                to.insert("recovery".into(), json!(current.to_string()));
            }
        }
        json!({"to": to, "step": step, "available": false})
    }
}

/// Whether an Operation is left out of the View and the check: the kernel's own, and the
/// daemon's, which no person could abandon.
fn daemons(record: &Operation) -> bool {
    matches!(record.principal, Principal::Daemon(_))
        || record.capability.as_str().starts_with("kernel.")
}

/// Refuses `registry` when an Operation in flight among `records` pins code it lacks: a
/// capability it does not register, or a recovery revision it neither has nor proves. An
/// Operation that pinned nothing yet is not checked: it pins the current tuple when its
/// ask is answered. The refusal names each, up to five.
pub(crate) fn check<'a>(
    registry: &Registry,
    records: impl IntoIterator<Item = &'a Operation>,
) -> Result<(), Refusal> {
    let mut problems = Vec::new();
    let mut first = None;
    for record in records {
        // A run's own capability is no build's code: it lives in the run's registry on its
        // grant, and goes with it.
        if record.settled() || daemons(record) || record.pinned.run_registry.is_some() {
            continue;
        }
        // A loaded bundle's capability is its module's code, not the build's: a build
        // without its Generation finds the module unable to run it, not a stale pin.
        if record.pinned.bundle.is_some() && registry.get(&record.capability).is_none() {
            continue;
        }
        if let Some((problem, mismatch)) = Standing::of(registry, record).problem(record) {
            problems.push(problem);
            first.get_or_insert(mismatch);
        }
    }
    let Some(first) = first else {
        return Ok(());
    };
    let listed: Vec<&str> = problems.iter().take(5).map(String::as_str).collect();
    let more = match problems.len().saturating_sub(listed.len()) {
        0 => String::new(),
        n => format!("; and {n} more"),
    };
    let mut refusal = Refusal::new(
        Code::StaleGeneration,
        reason::SW_GENERATION_PINNED,
        format!(
            "Operations in flight pin code this build lacks: {}{more}",
            listed.join("; ")
        ),
    )
    .with_hint(
        "Finish them with the build that accepted them, which stays installed, or abandon them (sw generations; sw operation abandon). Nothing migrates.",
    );
    refusal.generation = Some(Box::new(first));
    refusal.actions = vec![Action::view(
        "Show the generations View",
        "generations",
        json!({}),
    )];
    Err(refusal)
}

/// Abandons, as the daemon, each of its own Operations in flight this build cannot run,
/// before anything runs at the epoch's start: no person could abandon it, and only the
/// daemon submitted it. Its consequence names the build that lacks the code.
pub(crate) fn abandon_removed(
    core: &mut Core,
    tx: &mut sw_store::Txn<'_, sw_store::Full>,
    now: Timestamp,
) -> Result<Vec<crate::id::OperationId>, Abort> {
    let removed: Vec<(Operation, Standing)> = core
        .records
        .values()
        .filter(|r| {
            !r.settled()
                && r.result.is_none()
                && core.own(&r.principal)
                && !r.capability.as_str().starts_with("kernel.")
        })
        .map(|r| (r.clone(), Standing::of(&core.registry, r)))
        .filter(|(_, standing)| !standing.runnable())
        .collect();
    let mut abandoned = Vec::new();
    for (record, standing) in removed {
        let build = core.config.build.clone();
        let consequence = match standing {
            Standing::RevisionChanged { pinned, .. } => format!(
                "capability {} recovery revision {} is not build {build}'s, and no interrupted history proves the build resumes it",
                record.capability,
                named(pinned)
            ),
            Standing::Unpinned { .. }
            | Standing::Current
            | Standing::Retained
            | Standing::Proven
            | Standing::Unregistered { .. } => {
                format!("capability {} removed in build {build}", record.capability)
            }
        };
        let key = crate::kernel::kernel_key(&format!("abandon-removed-{}", record.id))?;
        crate::undo::abandoned(core, tx, &record, key, consequence, now)?;
        abandoned.push(record.id);
    }
    Ok(abandoned)
}

/// Whether `principal` may act on `record`: its own, or one its delegated runs started.
/// `None` is the daemon, which sees every one.
fn may_act(record: &Operation, principal: Option<&Principal>) -> bool {
    match principal {
        None => true,
        Some(p) => {
            &record.principal == p
                || record
                    .delegation
                    .as_ref()
                    .is_some_and(|d| &d.for_person == p)
        }
    }
}

/// The part of a pinned tuple a row groups by: the code Generations, never the resource,
/// which differs per target.
fn row_pinned(pinned: &Generations) -> Generations {
    Generations {
        registry: pinned.registry,
        run_registry: pinned.run_registry,
        bundle: pinned.bundle,
        configuration: pinned.configuration,
        daemon_epoch: pinned.daemon_epoch,
        contract: pinned.contract,
        policy: pinned.policy,
        ..Generations::default()
    }
}

/// The View's rows for `principal` in `context`, and its `current` tuple: rows that need
/// nothing first, then by registry Generation, newest first, then by capability.
pub(crate) fn rows(
    core: &Core,
    principal: Option<&Principal>,
    context: &crate::context::ContextId,
) -> (Vec<Value>, Value) {
    let mut rows: Vec<(Value, Map<String, Value>)> = Vec::new();
    let mut capabilities = Map::new();
    for record in core.records.values() {
        if record.settled()
            || daemons(record)
            || !may_act(record, principal)
            || &record.context != context
        {
            continue;
        }
        let standing = Standing::of(&core.registry, record);
        let mut row = Map::new();
        row.insert("pinned".into(), json!(row_pinned(&record.pinned)));
        row.insert("capability".into(), json!(record.capability.as_str()));
        if let Some(schema) = record.pinned.schema_in {
            row.insert("schema_in".into(), json!(schema.to_string()));
        }
        if let Some(recovery) = record.pinned.recovery {
            row.insert("recovery".into(), json!(recovery.to_string()));
        }
        if let Some(prompt) = record.pinned.prompt {
            row.insert("prompt".into(), json!(prompt.to_string()));
        }
        if let Some(model) = &record.pinned.model {
            row.insert("model".into(), json!(model));
        }
        let key = Value::Object(row.clone());
        row.insert(
            "migration".into(),
            standing.migration(record, &core.registry),
        );
        row.insert(
            "handler_retained".into(),
            json!(standing.handler_retained()),
        );
        row.insert(
            "actions".into(),
            json!([
                // ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name, which no registry row gives
                {"intent": "migrate", "capability": "kernel.operation.migrate.v1", "available": false},
                {"intent": "abandon", "capability": crate::intent::ABANDON, "available": true, "requires": "consequence"},
            ]),
        );
        let listed = json!({
            "id": record.id.to_string(),
            "state": record.state.as_str(),
            "principal": record.principal.to_string(),
            "accepted_at": record.accepted_at,
        });
        match rows.iter_mut().find(|(k, _)| k == &key) {
            Some((_, row)) => {
                if let Some(Value::Array(operations)) = row.get_mut("operations") {
                    operations.push(listed);
                }
            }
            None => {
                row.insert("operations".into(), json!([listed]));
                rows.push((key, row));
            }
        }
        if let Some(decl) = core.registry.get(&record.capability) {
            capabilities.insert(
                record.capability.to_string(),
                json!({"schema_in": decl.input.digest().to_string()}),
            );
        }
    }
    let mut rows: Vec<Map<String, Value>> = rows.into_iter().map(|(_, row)| row).collect();
    rows.sort_by(|a, b| {
        let needs = |r: &Map<String, Value>| !r.get("migration").is_none_or(Value::is_null);
        let registry = |r: &Map<String, Value>| {
            r.get("pinned")
                .and_then(|p| p.get("registry"))
                .and_then(Value::as_u64)
        };
        needs(a)
            .cmp(&needs(b))
            .then_with(|| registry(b).cmp(&registry(a)))
            .then_with(|| {
                a.get("capability")
                    .and_then(Value::as_str)
                    .cmp(&b.get("capability").and_then(Value::as_str))
            })
    });
    let current = json!({
        "registry": core.registry_generation(),
        "configuration": core.config.configuration,
        "daemon_epoch": core.epoch,
        "contract": core.config.contract,
        "capabilities": capabilities,
    });
    (rows.into_iter().map(Value::Object).collect(), current)
}
