//! Bundle matrix, capability names, and scorecard planning helpers for `targeted`.

use std::collections::{BTreeMap, BTreeSet};

use crate::ci::closure_of;
use crate::classify::Change;
use crate::targets::{BUNDLE_MATRIX_CRATES, BUNDLE_MATRIX_RUN};
use crate::tier::{
    DESCRIPTOR_ROOTS, EVAL_ROOTS, Group, Inputs, NAMES_CATALOGUE, NAMES_PACKAGES, Package, Planner,
    SCORECARD_CHAIN, SCORECARD_FILE, SCORECARD_FILES, Step, listed, rust_test_command, short_path,
    short_paths, sorted_keys,
};

pub(crate) fn bundle_matrix(b: &mut Planner, changed: &[String]) {
    if changed.iter().any(|n| n == "sw-conform") {
        return;
    }
    let who: Vec<String> = changed
        .iter()
        .filter(|n| BUNDLE_MATRIX_CRATES.contains(&n.as_str()))
        .cloned()
        .collect();
    if who.is_empty() {
        return;
    }
    b.say(format!(
        "Bundle matrix: {} reach the bundle conformance matrix: sw-conform's bundle_conformance_matrix over every Bundle Protocol 2 surface, about 1 s",
        listed(&who)
    ));
    b.add(Step {
        group: Group::Rust,
        critical: false,
        chain: String::new(),
        concurrent: false,
        dir: String::new(),
        env: Vec::new(),
        why: "the bundle conformance matrix: host faults and pack behaviour across every role surface".to_owned(),
        args: rust_test_command(&[], BUNDLE_MATRIX_RUN, &[]),
    });
}

pub(crate) fn names_reach(in_data: &Inputs<'_>, c: &Change, changed: &[String]) -> Vec<String> {
    let registry = closure_of(&in_data.crates, &["swd"]);
    let mut who = Vec::new();
    for name in changed {
        if registry.contains(name) {
            who.push(name.clone());
        }
    }
    if !c.workspace.is_empty() {
        who.push("the workspace files".to_owned());
    }
    if in_data.changed.iter().any(|f| f == NAMES_CATALOGUE) {
        who.push(NAMES_CATALOGUE.to_owned());
    }
    for pkg in NAMES_PACKAGES {
        if c.packages.contains(*pkg) {
            who.push(short_path(pkg));
        }
    }
    who
}

pub(crate) fn scorecard_lines(
    b: &mut Planner,
    in_data: &Inputs<'_>,
    c: &Change,
    changed: &[String],
    closure: &BTreeSet<String>,
) {
    let mut daemon = Vec::new();
    for name in changed {
        if closure.contains(name) {
            daemon.push(name.clone());
        }
    }
    if !c.workspace.is_empty() {
        daemon.push("the workspace files".to_owned());
    }
    let by_path: BTreeMap<&str, &Package> = in_data
        .packages
        .iter()
        .map(|p| (p.path.as_str(), p))
        .collect();
    let reach = |roots: &[&str]| -> Vec<String> {
        let mut who = daemon.clone();
        for name in changed {
            if roots.contains(&name.as_str()) && !who.contains(name) {
                who.push(name.clone());
            }
        }
        let mut graph = BTreeSet::new();
        for root in roots {
            graph.insert(*root);
            if let Some(p) = by_path.get(root) {
                for d in p.deps.iter().chain(p.imports.iter()) {
                    graph.insert(d.as_str());
                }
            }
        }
        let pkgs: Vec<String> = sorted_keys(&c.packages)
            .into_iter()
            .filter(|p| graph.contains(p.as_str()))
            .collect();
        who.extend(short_paths(&pkgs));
        for file in &in_data.changed {
            if file.starts_with(SCORECARD_FILES) {
                who.push(file.clone());
            }
        }
        who
    };
    let eval = reach(EVAL_ROOTS);
    let descriptors = reach(DESCRIPTOR_ROOTS);
    if eval.is_empty() && descriptors.is_empty() {
        b.say("Scorecard: none: the change reaches neither the scripted evaluation nor the descriptor counts");
        return;
    }
    let scorecard_arg = format!("SCORECARD={SCORECARD_FILE}");
    b.add(Step {
        group: Group::Last,
        chain: SCORECARD_CHAIN.to_owned(),
        critical: false,
        concurrent: false,
        dir: String::new(),
        env: Vec::new(),
        why: "start the scorecard file the next steps write".to_owned(),
        args: vec!["rm".to_owned(), "-f".to_owned(), SCORECARD_FILE.to_owned()],
    });
    if !eval.is_empty() {
        b.say(format!(
            "Scorecard: make eval-quick, which {} reach",
            listed(&eval)
        ));
        b.add(Step {
            group: Group::Last,
            chain: SCORECARD_CHAIN.to_owned(),
            critical: false,
            concurrent: false,
            dir: String::new(),
            env: Vec::new(),
            why: "the scripted evaluation's measures".to_owned(),
            args: vec![
                "make".to_owned(),
                "eval-quick".to_owned(),
                scorecard_arg.clone(),
            ],
        });
    }
    if !descriptors.is_empty() {
        b.say(format!(
            "Scorecard: the descriptor counts, which {} reach",
            listed(&descriptors)
        ));
        b.add(Step {
            group: Group::Last,
            chain: SCORECARD_CHAIN.to_owned(),
            critical: false,
            concurrent: false,
            dir: String::new(),
            env: Vec::new(),
            why: "the descriptor counts".to_owned(),
            args: vec![
                "make".to_owned(),
                "descriptor-counts".to_owned(),
                scorecard_arg.clone(),
            ],
        });
    }
    b.say("Scorecard: those lines are checked against their limits, without --complete, since the latencies are p7-quick's; a step that fails skips those after it");
    b.add(Step {
        group: Group::Last,
        chain: SCORECARD_CHAIN.to_owned(),
        critical: false,
        concurrent: false,
        dir: String::new(),
        env: Vec::new(),
        why: "check those scorecard lines against their limits".to_owned(),
        args: vec![
            "make".to_owned(),
            "scorecard-check".to_owned(),
            scorecard_arg,
        ],
    });
}
