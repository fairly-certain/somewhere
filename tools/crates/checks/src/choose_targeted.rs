//! Targeted-tier extensions: feature clippy, cross-OS vet, sweeps, gates, and live suggestions.

use std::collections::BTreeMap;

use crate::choose_scorecard::{bundle_matrix, names_reach, scorecard_lines};
use crate::choose_ts::ts_provider_conform;
use crate::classify::{Change, daemon_closure};
use crate::narrow::{lock_reach, tests_only};
use crate::suites::{FORGED_RUST_RUNS, KILL_GATE, gate_runs, runs_tests_of};
use crate::targets::{ALL, KILL_SCENARIOS, Target, crate_target, rule_target, sorted_rules};
use crate::tier::{
    Crate, GO_MODULES, Group, Inputs, Planner, SWEEP_CHAIN, SWEEP_REPORTS, Step, listed,
    rust_test_args, rust_test_command, scenario_order, union_strings, without_str,
};

pub(crate) fn choose_targeted(
    b: &mut Planner,
    in_data: &Inputs<'_>,
    c: &Change,
    changed: &[String],
) {
    let by_name: BTreeMap<&str, &Crate> = in_data
        .crates
        .iter()
        .map(|cr| (cr.name.as_str(), cr))
        .collect();

    for name in changed {
        if let Some(cr) = by_name.get(name.as_str()) {
            for feature in &cr.features {
                b.add(Step {
                    group: Group::Rust,
                    critical: false,
                    chain: String::new(),
                    concurrent: false,
                    dir: String::new(),
                    env: Vec::new(),
                    why: format!("lint {name} with its {feature} feature"),
                    args: vec![
                        "cargo",
                        "clippy",
                        "-p",
                        name,
                        "--features",
                        feature,
                        "--all-targets",
                        "--locked",
                        "--",
                        "-D",
                        "warnings",
                    ]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                });
            }
        }
    }

    if !c.packages.is_empty() || !c.go_all.is_empty() {
        let other = if in_data.goos == "darwin" {
            "linux"
        } else {
            "darwin"
        };
        b.say(format!(
            "Go: go vet ./... for GOOS={other} too, whose files this host never compiles; go-boundary, which stops the rest on a failure"
        ));
        b.add(Step {
            group: Group::Go,
            critical: true,
            concurrent: true,
            chain: String::new(),
            dir: String::new(),
            env: Vec::new(),
            why: "every Go package is classified and imports only what its class allows".to_owned(),
            args: vec!["make".to_owned(), "go-boundary".to_owned()],
        });
        for m in GO_MODULES {
            b.add(Step {
                group: Group::Go,
                critical: false,
                concurrent: true,
                chain: String::new(),
                dir: m.dir.to_owned(),
                env: vec![format!("GOOS={other}")],
                why: format!("vet every package in {} for {other}", m.dir),
                args: vec!["go".to_owned(), "vet".to_owned(), "./...".to_owned()],
            });
        }
    }

    let mut acc = TargetedAccum::default();

    let closure = daemon_closure(&in_data.crates);
    for name in changed {
        let mut t = crate_target(name);
        t.gates = t.gates || closure.contains(name) || runs_tests_of(FORGED_RUST_RUNS, name);
        let mut kept_live: Vec<&'static str> = t.live.to_vec();
        let mut kept_kill: Vec<&'static str> = t.kill.to_vec();
        let mut narrowed = false;
        if let Some(cr) = by_name.get(name.as_str()) {
            let files = c.crate_files.get(name).map(Vec::as_slice).unwrap_or(&[]);
            let (ok, reason) = tests_only(in_data, cr, files);
            if ok {
                narrowed = true;
                kept_live.retain(|g| runs_tests_of(gate_runs(g), name));
                if !runs_tests_of(gate_runs(KILL_GATE), name) {
                    kept_kill.clear();
                }
                let ng = runs_tests_of(FORGED_RUST_RUNS, name);
                let mut kept_names: Vec<String> =
                    kept_live.iter().map(|s| (*s).to_owned()).collect();
                if !kept_kill.is_empty() {
                    kept_names.push("the kill gate".to_owned());
                }
                if ng {
                    kept_names.push("swd-rust".to_owned());
                }
                let gates_said = if kept_names.is_empty() {
                    "and no gate runs its tests".to_owned()
                } else {
                    format!(
                        "and the gates that run its tests stay: {}",
                        listed(&kept_names)
                    )
                };
                b.say(format!(
                    "Sweep: not run for {name}: the change is confined to {}/tests/, which by the dep-info no build unit but its own integration tests reads, so the sweep's binaries do not build from it; {gates_said}",
                    cr.dir
                ));
                t.sweep = &[];
                t.gates = ng;
            } else if !reason.is_empty() {
                b.say(format!(
                    "{name}: its change is confined to its tests/, but {reason}: it reaches what its map says"
                ));
            }
        }
        if narrowed {
            acc.place_custom(t, &kept_kill, &kept_live, name, b);
        } else {
            acc.place(t, name, b);
        }
    }

    bundle_matrix(b, changed);
    for rule_name in sorted_rules(&c.rules) {
        acc.place(rule_target(&rule_name), &rule_name, b);
    }
    if !c.scenarios.is_empty() {
        union_strings(&mut acc.sweep, c.scenarios.iter().cloned());
        acc.why
            .push(format!("scenario files {}", listed(&c.scenarios)));
    }

    let lock_only = c.workspace.len() == 1 && c.workspace[0] == "Cargo.lock";
    if lock_only && in_data.lock.is_some() {
        let had_gates = acc.gates;
        lock_reach(
            b,
            in_data,
            &mut acc.sweep_all,
            &mut acc.kill_all,
            &mut acc.gates,
            &mut acc.why,
        );
        if acc.gates && !had_gates {
            acc.gates_all = true;
        }
    } else if !c.workspace.is_empty() {
        acc.sweep_all = true;
        acc.kill_all = true;
        acc.gates = true;
        acc.gates_all = true;
        acc.why.push("the workspace files".to_owned());
        if lock_only && !in_data.lock_why.is_empty() {
            b.say(format!("Cargo.lock: not narrowed: {}", in_data.lock_why));
        }
        b.say(format!(
            "Workspace files changed ({}): every crate's tests, the whole sweep, the gates and the whole kill gate",
            listed(&c.workspace)
        ));
        b.add(Step {
            group: Group::Rust,
            critical: false,
            chain: String::new(),
            concurrent: false,
            dir: String::new(),
            env: Vec::new(),
            why: "every crate's tests".to_owned(),
            args: rust_test_command(&[], &["--workspace"], &[]),
        });
        if c.workspace.iter().any(|w| w == "clippy.toml") {
            union_strings(&mut acc.makes, ["lint-planted".to_owned()]);
        }
    }

    if !changed.is_empty() || !c.workspace.is_empty() {
        union_strings(&mut acc.makes, ["rust-boundary".to_owned()]);
    }
    if !c.unplaced.is_empty() {
        acc.sweep_all = true;
        acc.kill_all = true;
        acc.why.push("the unplaced files".to_owned());
        b.say(format!(
            "Unplaced: the map in tools/internal/checktier/targets.go does not place {}: the whole sweep and the whole kill gate",
            listed(&c.unplaced)
        ));
    }

    add_sweep_steps(b, acc.sweep_all, &mut acc.sweep, &acc.why);

    if !c.go_all.is_empty() {
        for m in GO_MODULES {
            b.add(Step {
                group: Group::Go,
                concurrent: true,
                critical: false,
                chain: String::new(),
                dir: m.dir.to_owned(),
                env: Vec::new(),
                why: format!(
                    "every Go package's tests in {}, the unchanged ones from the cache",
                    m.dir
                ),
                args: vec!["go".to_owned(), "test".to_owned(), "./...".to_owned()],
            });
        }
    }
    if !c.docs.is_empty() {
        union_strings(
            &mut acc.makes,
            ["doc-links".to_owned(), "spellcheck".to_owned()],
        );
    }
    let names_who = names_reach(in_data, c, changed);
    if !names_who.is_empty() {
        b.say(format!(
            "Names: make names-check, since {} reach forged's registry or the generated capability names",
            listed(&names_who)
        ));
        union_strings(&mut acc.makes, ["names-check".to_owned()]);
    } else if acc.makes.iter().any(|m| m == "names-check") {
        b.say("Names: make names-check, for the generated capability names");
    }
    add_gate_and_make_steps(b, acc.gates, acc.gates_all, &acc.gates_run, acc.makes);
    ts_provider_conform(b, in_data, c);
    scorecard_lines(b, in_data, c, changed, &closure);
    add_live_suggestions(b, acc.kill_all, &mut acc.kill, acc.live);
}

#[derive(Default)]
struct TargetedAccum {
    sweep: Vec<String>,
    kill: Vec<String>,
    live: Vec<String>,
    makes: Vec<String>,
    gates_run: Vec<String>,
    sweep_all: bool,
    kill_all: bool,
    gates: bool,
    gates_all: bool,
    why: Vec<String>,
}

impl TargetedAccum {
    fn place(&mut self, t: Target, who: &str, b: &mut Planner) {
        self.sweep_all = self.sweep_all || t.sweep.contains(&ALL);
        union_strings(&mut self.sweep, without_str(t.sweep, ALL));
        self.place_custom(t, t.kill, t.live, who, b);
        if !t.sweep.is_empty() {
            self.why.push(who.to_owned());
        }
    }

    fn place_custom(
        &mut self,
        t: Target,
        kill: &[&'static str],
        live: &[&'static str],
        who: &str,
        b: &mut Planner,
    ) {
        self.kill_all = self.kill_all || kill.contains(&ALL);
        union_strings(&mut self.kill, without_str(kill, ALL));
        union_strings(&mut self.live, live.iter().map(|s| (*s).to_owned()));
        union_strings(&mut self.makes, t.make.iter().map(|s| (*s).to_owned()));
        if t.gates {
            self.gates = true;
            if t.gates_run.is_empty() || t.gates_run.contains(&ALL) {
                self.gates_all = true;
            } else {
                union_strings(
                    &mut self.gates_run,
                    t.gates_run.iter().map(|s| (*s).to_owned()),
                );
            }
        }
        for args in t.tests {
            let (flags, test_args) = rust_test_args(args);
            b.add(Step {
                group: Group::Rust,
                critical: false,
                chain: String::new(),
                concurrent: false,
                dir: String::new(),
                env: Vec::new(),
                why: format!("{who}: {}", t.why),
                args: rust_test_command(&[], flags, test_args),
            });
        }
    }
}

fn add_sweep_steps(b: &mut Planner, sweep_all: bool, sweep: &mut [String], why: &[String]) {
    if sweep_all {
        b.say(format!(
            "Sweep: every scenario file, which {} reach, then sweep_total, which holds the floor of distinct boundaries",
            listed(why)
        ));
        let reports = format!("SOMEWHERE_SWEEP_REPORTS={SWEEP_REPORTS}");
        b.add(Step {
            group: Group::Last,
            chain: SWEEP_CHAIN.to_owned(),
            critical: false,
            concurrent: false,
            dir: String::new(),
            env: Vec::new(),
            why: "a fresh folder for the sweep's reports".to_owned(),
            args: vec!["rm".to_owned(), "-rf".to_owned(), SWEEP_REPORTS.to_owned()],
        });
        b.add(Step {
            group: Group::Last,
            chain: SWEEP_CHAIN.to_owned(),
            critical: false,
            concurrent: false,
            dir: String::new(),
            env: vec![reports.clone()],
            why: "the crash sweep over every scenario file".to_owned(),
            args: rust_test_command(
                &["sw-scenario"],
                &["--features", "faults", "--test", "sweep"],
                &["sweep"],
            ),
        });
        b.add(Step {
            group: Group::Last,
            chain: SWEEP_CHAIN.to_owned(),
            critical: false,
            concurrent: false,
            dir: String::new(),
            env: vec![reports],
            why: "the whole sweep's floor and files, from the reports".to_owned(),
            args: rust_test_command(
                &["sw-scenario"],
                &["--features", "faults", "--test", "sweep"],
                &["--ignored", "--exact", "sweep_total"],
            ),
        });
    } else if !sweep.is_empty() {
        sweep.sort_by_key(|s| scenario_order(s));
        b.say(format!(
            "Sweep: {}, the files {} reach",
            listed(sweep),
            listed(why)
        ));
        let mut tests = vec!["--exact".to_owned()];
        for s in sweep.iter() {
            tests.push(format!("sweep_file_{}", s.to_ascii_lowercase()));
        }
        let test_refs: Vec<&str> = tests.iter().map(String::as_str).collect();
        b.add(Step {
            group: Group::Last,
            chain: String::new(),
            critical: false,
            concurrent: false,
            dir: String::new(),
            env: Vec::new(),
            why: "the crash sweep over the files the change reaches".to_owned(),
            args: rust_test_command(
                &["sw-scenario"],
                &["--features", "faults", "--test", "sweep"],
                &test_refs,
            ),
        });
    } else {
        b.say("Sweep: none: no scenario file runs the code the change touches");
    }
}

fn add_gate_and_make_steps(
    b: &mut Planner,
    gates: bool,
    gates_all: bool,
    gates_run: &[String],
    makes: Vec<String>,
) {
    if gates {
        let mut env = vec!["SOMEWHERE_HARNESS_PROFILE=dev".to_owned()];
        if !gates_all && !gates_run.is_empty() {
            env.push(format!("SOMEWHERE_GATES_RUN={}", gates_run.join("|")));
            b.say(format!(
                "Gates: dev swd with scoped Go gates ({} patterns): SOMEWHERE_HARNESS_PROFILE=dev make swd-rust",
                gates_run.len()
            ));
        } else {
            b.say("Gates: dev swd with all Go gates: SOMEWHERE_HARNESS_PROFILE=dev make swd-rust");
        }
        b.add(Step {
            group: Group::Last,
            critical: false,
            chain: String::new(),
            concurrent: false,
            dir: String::new(),
            env,
            why: "make swd-rust".to_owned(),
            args: vec!["make".to_owned(), "swd-rust".to_owned()],
        });
    } else {
        b.say("Gates: none: the change reaches neither forged, nor a family, nor the gates");
    }
    for target in makes {
        if target == "rust-boundary" {
            b.add(Step {
                group: Group::Rust,
                critical: true,
                chain: String::new(),
                concurrent: false,
                dir: String::new(),
                env: Vec::new(),
                why: "make rust-boundary: the crates' dependencies against boundary.toml"
                    .to_owned(),
                args: vec!["make".to_owned(), target],
            });
        } else {
            b.add(Step {
                group: Group::Last,
                critical: false,
                chain: String::new(),
                concurrent: false,
                dir: String::new(),
                env: Vec::new(),
                why: format!("make {target}"),
                args: vec!["make".to_owned(), target],
            });
        }
    }
}

fn add_live_suggestions(b: &mut Planner, kill_all: bool, kill: &mut [String], live: Vec<String>) {
    if kill_all {
        b.plan
            .suggest
            .push("SOMEWHERE_DOCKER_LIVE=1 make live-docker-kill".to_owned());
    } else if !kill.is_empty() {
        kill.sort_by_key(|k| {
            KILL_SCENARIOS
                .iter()
                .position(|x| x == k)
                .unwrap_or(usize::MAX)
        });
        b.plan.suggest.push(format!(
            "SOMEWHERE_DOCKER_LIVE=1 SOMEWHERE_DOCKER_KILL_ONLY={} make live-docker-kill",
            kill.join(",")
        ));
    }
    b.plan.suggest.extend(live);
    if b.plan.suggest.is_empty() {
        b.say("Live gates: none reach the change");
    } else {
        b.say("Live gates: not run; each needs the owner's permission, and the kill gate resumes the scenarios that passed before");
    }
}
