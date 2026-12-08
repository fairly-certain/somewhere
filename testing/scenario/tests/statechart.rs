//! The five statechart models' rules against the Rust kernel's journals (rust-r2.md, "The
//! statechart rules against the Rust daemon"): every rule a `.cfg` names has its check,
//! every scenario file keeps every rule after every step (the scenario and sweep tests run
//! the same check with the invariants), and the stores the gates leave keep every rule.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use sw_kernel::{
    Admitted, Body, Entry, EntryKind, Epoch, Generations, OperationId, RestartCount, Seq,
    TerminalKind,
};
use sw_scenario::statechart::{self, Input, Log, Model, Rule};
use sw_scenario::{Runnable, Scenario, World};

fn models() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec")
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/proposals/forge/core-platform/fixtures")
}

/// The rules a `.cfg` file names under `INVARIANTS`.
fn cfg_rules(text: &str) -> Vec<String> {
    let mut rules = Vec::new();
    let mut listing = false;
    for line in text.lines() {
        let word = line.trim();
        if word.is_empty() {
            continue;
        }
        if word.chars().all(|c| c.is_ascii_uppercase() || c == '_') {
            listing = word == "INVARIANTS" || word == "INVARIANT";
            continue;
        }
        if line.starts_with(char::is_whitespace) && listing {
            rules.push(word.to_owned());
        } else {
            listing = false;
        }
    }
    rules
}

/// Every model's `.cfg` names exactly the rules this crate checks: a rule a model gains, or
/// a sixth model, fails here until it has its check.
#[test]
fn every_rule_a_cfg_names_has_its_check() {
    let mut named = Vec::new();
    let mut cfgs: Vec<PathBuf> = std::fs::read_dir(models())
        .expect("the models' folder")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "cfg"))
        .collect();
    cfgs.sort();
    let found: Vec<String> = cfgs
        .iter()
        .filter_map(|p| p.file_stem()?.to_str().map(str::to_owned))
        .collect();
    let mut expected: Vec<String> = Model::ALL.iter().map(|m| m.name().to_owned()).collect();
    expected.sort();
    assert_eq!(found, expected, "the models with a .cfg");
    for path in &cfgs {
        let model = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let text = std::fs::read_to_string(path).expect("the .cfg");
        let rules = cfg_rules(&text);
        assert!(!rules.is_empty(), "{model} names no rule");
        for name in rules {
            let rule =
                Rule::from_name(&name).unwrap_or_else(|| panic!("{model}.{name} has no check"));
            assert_eq!(rule.model().name(), model, "{name}");
            named.push(rule);
        }
    }
    let mut all = Rule::ALL.to_vec();
    all.sort();
    named.sort();
    assert_eq!(named, all, "every check is a rule a .cfg names, once");
    let per_model: BTreeMap<&str, usize> = Model::ALL
        .iter()
        .map(|m| {
            (
                m.name(),
                Rule::ALL.iter().filter(|r| r.model() == *m).count(),
            )
        })
        .collect();
    assert_eq!(
        per_model,
        BTreeMap::from([
            ("ClientIntent", 10),
            ("CoreLifetime", 12),
            ("ObservationFlow", 7),
            ("OperationFlow", 12),
            ("TicketFlow", 7),
        ])
    );
    assert_eq!(Rule::ALL.len(), 48);
}

/// Runs every file that runs, checking every rule after every step, and answers how much
/// each rule was checked against over all of them.
fn over_the_scenario_files() -> BTreeMap<Rule, usize> {
    let mut reached: BTreeMap<Rule, usize> = BTreeMap::new();
    let mut broken = Vec::new();
    for file in Scenario::files(&fixtures()).expect("the fixtures folder") {
        let scenario = Scenario::load(&file).unwrap_or_else(|e| panic!("{e}"));
        if scenario.runnable() != Runnable::Runs {
            continue;
        }
        let dir = tempfile::tempdir().expect("a temporary directory");
        let mut world = World::new(&scenario, dir.path()).expect("the world");
        let mut seen = BTreeMap::new();
        for step in &scenario.steps {
            world
                .step(step)
                .unwrap_or_else(|e| panic!("{}: {e}", scenario.scenario));
            let violations;
            (violations, seen) = world.statechart();
            broken.extend(
                violations
                    .iter()
                    .map(|v| format!("{} step {:?}: {v}", scenario.scenario, step.name)),
            );
        }
        // What the journals hold at the end: every rule is checked after every step, and
        // counted once, over the file's whole run.
        for (rule, n) in seen {
            *reached.entry(rule).or_default() += n;
        }
    }
    assert!(broken.is_empty(), "{}", broken.join("\n"));
    reached
}

/// Every scenario file keeps every rule, and every rule but TicketFlow's is reached by
/// them: TicketFlow's need the machines family's composites, which the gates' harness
/// runs.
#[test]
fn every_scenario_file_keeps_every_rule() {
    let reached = over_the_scenario_files();
    for rule in Rule::ALL {
        eprintln!(
            "statechart | scenario files | {rule}: {} checked",
            reached.get(rule).copied().unwrap_or(0)
        );
    }
    let unreached: Vec<String> = Rule::ALL
        .iter()
        .filter(|r| r.model() != Model::TicketFlow)
        .filter(|r| reached.get(r).copied().unwrap_or(0) == 0)
        .map(ToString::to_string)
        .collect();
    assert!(
        unreached.is_empty(),
        "rules no scenario file reaches: {unreached:?}"
    );
}

/// The stores `forged-rust` keeps from the gates' harness daemons (`SOMEWHERE_GATES_STORES`,
/// set by the make target), each with its identity file.
fn gate_stores() -> Option<Vec<PathBuf>> {
    let dir = match std::env::var("SOMEWHERE_GATES_STORES") {
        Ok(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => {
            assert!(
                std::env::var("SOMEWHERE_GATES_REQUIRED").as_deref() != Ok("1"),
                "SOMEWHERE_GATES_STORES is unset and SOMEWHERE_GATES_REQUIRED=1: make swd-rust sets it"
            );
            return None;
        }
    };
    let mut stores = Vec::new();
    for entry in std::fs::read_dir(&dir)
        .expect("the gates' stores")
        .flatten()
    {
        let store = entry.path().join("swd.db");
        if store.exists() {
            stores.push(store);
        }
    }
    stores.sort();
    Some(stores)
}

/// Every store a gate's harness left keeps every rule the journals alone can show, and
/// TicketFlow's rules are reached there.
#[test]
fn the_gates_journals_keep_every_rule() {
    let Some(stores) = gate_stores() else {
        eprintln!("statechart | gates | skipped: SOMEWHERE_GATES_STORES is unset");
        return;
    };
    assert!(!stores.is_empty(), "the gates left no store");
    let mut reached: BTreeMap<Rule, usize> = BTreeMap::new();
    let mut failing = Vec::new();
    for store in &stores {
        let name = store
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        let logged =
            sw_kernel::inspect::log(store).unwrap_or_else(|e| panic!("{}: {e}", store.display()));
        let logs = [Log::new(name.clone(), logged)];
        let (violations, seen) = statechart::checked(&Input {
            logs: &logs,
            clients: None,
            pages: &[],
        });
        failing.extend(violations.iter().map(|v| format!("{name}: {v}")));
        for (rule, n) in seen {
            *reached.entry(rule).or_default() += n;
        }
    }
    for rule in Rule::ALL {
        eprintln!(
            "statechart | gates | {rule}: {} checked",
            reached.get(rule).copied().unwrap_or(0)
        );
    }
    eprintln!("statechart | gates | {} stores", stores.len());
    assert!(failing.is_empty(), "{}", failing.join("\n"));
    let ticket: Vec<String> = Rule::ALL
        .iter()
        .filter(|r| r.model() == Model::TicketFlow)
        .filter(|r| reached.get(r).copied().unwrap_or(0) == 0)
        .map(ToString::to_string)
        .collect();
    assert!(
        ticket.is_empty(),
        "TicketFlow rules no gate reaches: {ticket:?}"
    );

    // A lifecycle's progress doctored past its plan's length breaks OrderedStages, and its
    // last stage doctored unfinished breaks CompleteBeforeVerification.
    let lifecycle = stores.iter().find_map(|store| {
        let log = Log::new("doctored", sw_kernel::inspect::log(store).ok()?);
        let at = log.entries.iter().rposition(|(_, e)| {
            matches!(&e.body, Body::Admitted(Admitted::Progress { completed, total, .. }) if completed == total)
        })?;
        Some((log, at))
    });
    let Some((log, at)) = lifecycle else {
        panic!("no gate ran a lifecycle to its last stage");
    };
    for (completed, rule) in [
        (u32::MAX, Rule::OrderedStages),
        (0, Rule::CompleteBeforeVerification),
    ] {
        let mut doctored = log.clone();
        if let Body::Admitted(Admitted::Progress { completed: c, .. }) =
            &mut doctored.entries[at].1.body
        {
            *c = completed;
        }
        let found = broken(&[doctored], None, &[]);
        assert!(found.contains(&rule), "{rule} not found: {found:?}");
    }
}

/// Runs a scenario file to its end and answers its world.
fn ran(name: &str) -> (World, tempfile::TempDir) {
    let scenario = Scenario::load(&fixtures().join(name)).expect("the file loads");
    let dir = tempfile::tempdir().expect("a temporary directory");
    let mut world = World::new(&scenario, dir.path()).expect("the world");
    for step in &scenario.steps {
        world.step(step).expect("the step runs");
    }
    (world, dir)
}

/// The rules broken by `logs` with `clients` and `pages`.
fn broken(
    logs: &[Log],
    clients: Option<&statechart::Clients>,
    pages: &[statechart::Page],
) -> Vec<Rule> {
    let mut rules: Vec<Rule> = statechart::check(&Input {
        logs,
        clients,
        pages,
    })
    .into_iter()
    .map(|v| v.rule)
    .collect();
    rules.sort();
    rules.dedup();
    rules
}

/// The S10 log with `change` applied to the entries of the Operation keyed `key`.
fn doctored(
    logs: &[Log],
    key: &str,
    change: impl Fn(&mut Vec<(Epoch, Entry)>, OperationId),
) -> Vec<Log> {
    let mut logs = logs.to_vec();
    let log = &mut logs[0];
    let op = log
        .entries
        .iter()
        .find_map(|(_, e)| match &e.body {
            Body::Accepted(a) if a.key.as_str() == key => Some(e.operation),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no Operation keyed {key}"));
    change(&mut log.entries, op);
    logs
}

fn of(op: OperationId, kind: EntryKind) -> impl Fn(&(Epoch, Entry)) -> bool {
    move |(_, e)| e.operation == op && e.kind() == kind
}

/// Each predicate fails a journal broken the way its rule forbids: the clean S10, S1 and
/// S11 runs keep every rule, and one doctored entry breaks the rule named.
#[test]
fn a_doctored_journal_breaks_the_rule_it_forbids() {
    let (s10, _dir) = ran("scenario-s10.yaml");
    let logs = s10.logs();
    assert!(broken(&logs, None, &[]).is_empty(), "S10 keeps every rule");
    let start = "wake-int-9313";
    let cases: Vec<(Vec<Log>, &[Rule])> = vec![
        (
            doctored(&logs, start, |entries, op| {
                for (_, e) in entries.iter_mut().filter(|(_, e)| e.operation == op) {
                    if let Body::Accepted(a) = &mut e.body {
                        a.pinned = Generations::default();
                    }
                }
            }),
            &[Rule::AuthorityBeforeEffects, Rule::RunningHoldsLease],
        ),
        (
            doctored(&logs, start, |entries, op| {
                entries.retain(|e| !of(op, EntryKind::Intent)(e))
            }),
            &[Rule::IntentBeforeEffects, Rule::KnownEffectClass],
        ),
        (
            doctored(&logs, start, |entries, op| {
                for (_, e) in entries.iter_mut().filter(|(_, e)| e.operation == op) {
                    if let Body::Settled(s) = &mut e.body {
                        s.leases_released.clear();
                    }
                }
            }),
            &[Rule::SettledReleasesLease],
        ),
        (
            // The wake ends with its outcome unknown and no owner, and its settlement still
            // releases the Lease it took (F192).
            doctored(&logs, start, |entries, op| {
                for (_, e) in entries.iter_mut().filter(|(_, e)| e.operation == op) {
                    match &mut e.body {
                        Body::Result(r) => r.state = TerminalKind::OutcomeUnknown,
                        Body::Intent(i) => i.owner = None,
                        Body::Admitted(
                            Admitted::Acquire { owner, .. } | Admitted::Answer { owner, .. },
                        ) => *owner = None,
                        _ => {}
                    }
                }
            }),
            &[Rule::UnknownKeepsLease],
        ),
        (
            doctored(&logs, start, |entries, op| {
                entries.retain(|e| !of(op, EntryKind::Result)(e))
            }),
            &[Rule::PublicationHasResult],
        ),
        (
            doctored(&logs, start, |entries, op| {
                for (_, e) in entries.iter_mut().filter(|(_, e)| e.operation == op) {
                    if let Body::EffectBegun(b) = &mut e.body {
                        b.restart = RestartCount::new(9);
                    }
                }
            }),
            &[Rule::RetryBound],
        ),
        (
            // The wake, a reconcilable write, answered by its provider, then recorded as
            // cancelled: its outcome must stand.
            doctored(&logs, start, |entries, op| {
                for (_, e) in entries.iter_mut().filter(|(_, e)| e.operation == op) {
                    if let Body::Result(r) = &mut e.body {
                        r.state = TerminalKind::Cancelled;
                    }
                }
            }),
            &[Rule::ReconcilableOutcomeStands],
        ),
        (
            // The wake's effect never came back before the lifetime ended clean.
            doctored(&logs, start, |entries, op| {
                let receipt = entries
                    .iter()
                    .find(|e| of(op, EntryKind::Receipt)(e))
                    .map(|(_, e)| e.seq)
                    .expect("the wake's receipt");
                entries.retain(|(_, e)| e.operation != op || e.seq < receipt);
            }),
            &[Rule::CleanHandoverWaitsForWrites],
        ),
        (
            doctored(&logs, "lifetime-1", |entries, op| {
                for (_, e) in entries.iter_mut().filter(|(_, e)| e.operation == op) {
                    if let Body::Result(r) = &mut e.body {
                        r.state = TerminalKind::Failed;
                    }
                }
            }),
            &[Rule::CleanLifetimeSucceeds],
        ),
        (
            doctored(&logs, "lifetime-2", |entries, op| {
                entries.retain(|e| !of(op, EntryKind::Result)(e))
            }),
            &[Rule::EarlierLifetimeEnds, Rule::PublicationHasResult],
        ),
        (
            doctored(&logs, "lifetime-1", |entries, _| {
                if let Some(last) = entries.last_mut() {
                    last.0 = Epoch::new(1);
                }
            }),
            &[Rule::RuntimeOwnsStore],
        ),
        (
            doctored(&logs, "lifetime-1", |entries, op| {
                // The give-way moved before the wake was accepted.
                let at = entries
                    .iter()
                    .position(|(_, e)| {
                        e.operation == op
                            && matches!(&e.body, Body::Admitted(Admitted::GiveWay { .. }))
                    })
                    .expect("the give-way");
                let (epoch, mut give_way) = entries.remove(at);
                give_way.seq = Seq::new(3);
                entries.insert(3, (epoch, give_way));
            }),
            &[Rule::NoRootAdmissionDuringHandover],
        ),
    ];
    for (logs, rules) in cases {
        let found = broken(&logs, None, &[]);
        for rule in rules {
            assert!(found.contains(rule), "{rule} not found: {found:?}");
        }
    }

    let (s1, _dir) = ran("scenario-s1.yaml");
    let logs = s1.logs();
    let clients = s1.ledger();
    assert!(
        broken(&logs, Some(&clients), &[]).is_empty(),
        "S1 keeps every rule"
    );
    assert!(!clients.posts.is_empty());
    for (change, rule) in [
        (
            Box::new(|c: &mut statechart::Clients| c.posts[0].authority = None)
                as Box<dyn Fn(&mut statechart::Clients)>,
            Rule::PersistBeforePost,
        ),
        (
            Box::new(|c: &mut statechart::Clients| c.posts[0].cause = statechart::Cause::Unasked),
            Rule::ReconcileNeverPosts,
        ),
        (
            Box::new(|c: &mut statechart::Clients| c.posts[0].daemon = "dmn_elsewhere".into()),
            Rule::PostToRecordedDaemon,
        ),
        (
            Box::new(|c: &mut statechart::Clients| {
                let mut again = c.posts[0].clone();
                again.cause = statechart::Cause::Submit;
                c.posts.push(again);
            }),
            Rule::BoundedExplicitRetry,
        ),
    ] {
        let mut doctored = clients.clone();
        change(&mut doctored);
        let found = broken(&logs, Some(&doctored), &[]);
        assert!(found.contains(&rule), "{rule} not found: {found:?}");
    }

    let (mut s11, _dir) = ran("scenario-s11.yaml");
    let (violations, _) = s11.statechart();
    assert!(violations.is_empty(), "{violations:?}");
    let kernel = s11.nodes[0].kernel.as_ref().expect("S11's daemon runs");
    let mut page = kernel
        .view(
            sw_kernel::ViewRequest {
                view: sw_kernel::notify::VIEW.into(),
                ..sw_kernel::ViewRequest::default()
            },
            s11.now,
        )
        .expect("the notifications View");
    assert!(!page.rows.is_empty());
    if let Some(serde_json::Value::Object(row)) = page.rows.first_mut() {
        row.insert("alert".into(), serde_json::Value::Bool(true));
        row.insert("previous".into(), serde_json::Value::Null);
        row.insert("changes".into(), serde_json::json!(0));
    }
    let pages = [statechart::Page {
        daemon: "dmn_A".into(),
        previous: None,
        current: page,
        replaces: true,
    }];
    let found = broken(&[], None, &pages);
    for rule in [
        Rule::FirstReadingDoesNotNotify,
        Rule::NotificationNeedsChange,
    ] {
        assert!(found.contains(&rule), "{rule} not found: {found:?}");
    }
}
