//! Go vet, test, and lint planning for `smoke` and `targeted`.

use crate::classify::{Change, importers_of, transitive_importers_of, within_budget};
use crate::gotimes::{FULL_IMPORTERS_ENV, IMPORTER_BUDGET_SECONDS};
use crate::tier::{
    GOLANGCI_LINT_CHAIN, Group, Inputs, Planner, Step, Tier, golangci_config, group_by_module,
    listed, short_paths, sorted_keys,
};

pub(crate) fn add_go_checks(
    b: &mut Planner,
    tier: Tier,
    in_data: &Inputs<'_>,
    c: &Change,
    pkgs: &[String],
    go_mod_dirs: &[String],
) {
    let go_module = !go_mod_dirs.is_empty();
    let mut importers = importers_of(&in_data.packages, &c.packages);
    let lint_cmd = |mod_dir: &str, rels: &[String]| -> Vec<String> {
        let mut args = vec![
            "go".to_owned(),
            "run".to_owned(),
            format!(
                "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@{}",
                in_data.tools.golangci_lint
            ),
            "run".to_owned(),
            "--config".to_owned(),
            golangci_config(mod_dir),
        ];
        args.extend(rels.iter().cloned());
        args
    };
    if go_module {
        b.say(format!(
            "Go: go.mod or go.sum changed: vet, test and lint every package in {}",
            listed(go_mod_dirs)
        ));
        for mod_dir in go_mod_dirs {
            b.add(Step {
                group: Group::Go,
                concurrent: true,
                critical: false,
                chain: String::new(),
                dir: mod_dir.clone(),
                env: Vec::new(),
                why: format!("vet every package in {mod_dir}"),
                args: vec!["go".to_owned(), "vet".to_owned(), "./...".to_owned()],
            });
            b.add(Step {
                group: Group::Go,
                concurrent: true,
                critical: false,
                chain: String::new(),
                dir: mod_dir.clone(),
                env: Vec::new(),
                why: format!("every package's tests in {mod_dir}"),
                args: vec!["go".to_owned(), "test".to_owned(), "./...".to_owned()],
            });
            b.add(Step {
                group: Group::Go,
                concurrent: true,
                critical: false,
                chain: GOLANGCI_LINT_CHAIN.to_owned(),
                dir: mod_dir.clone(),
                env: Vec::new(),
                why: format!("lint every package in {mod_dir}"),
                args: lint_cmd(mod_dir, &["./...".to_owned()]),
            });
        }
    } else if !pkgs.is_empty() {
        b.say(format!(
            "Go: packages changed: {}; their direct importers: {}",
            listed(&short_paths(pkgs)),
            listed(&short_paths(&importers))
        ));
        if tier == Tier::Smoke && in_data.full_importers {
            b.say(format!(
                "Go: {FULL_IMPORTERS_ENV}=1: every direct importer's tests run, the {IMPORTER_BUDGET_SECONDS:.0} s budget is off"
            ));
        } else if tier == Tier::Smoke {
            let (kept, slow) = within_budget(&importers, &in_data.go_times);
            importers = kept;
            if !slow.is_empty() {
                b.say(format!(
                    "Go: importers over the {IMPORTER_BUDGET_SECONDS:.0} s budget, left to targeted: {}; {FULL_IMPORTERS_ENV}=1 runs them in smoke",
                    slow.join(", ")
                ));
            }
        }
        for g in group_by_module(pkgs) {
            let mut args = vec!["go".to_owned(), "vet".to_owned()];
            args.extend(g.rels);
            b.add(Step {
                group: Group::Go,
                concurrent: true,
                critical: false,
                chain: String::new(),
                dir: g.module.dir.to_owned(),
                env: Vec::new(),
                why: "vet the changed packages".to_owned(),
                args,
            });
        }
        let mut combined = pkgs.to_vec();
        if tier == Tier::Smoke {
            combined.extend(importers.iter().cloned());
        } else {
            let trans = transitive_importers_of(&in_data.packages, &c.packages);
            b.say(format!(
                "Go: targeted tests the changed packages and their transitive importers: {}",
                listed(&short_paths(&trans))
            ));
            combined.extend(trans);
        }
        let test_why = if tier == Tier::Smoke {
            "the changed packages' and their importers' tests"
        } else {
            "the changed packages' and their transitive importers' tests"
        };
        for g in group_by_module(&combined) {
            let mut args = vec!["go".to_owned(), "test".to_owned()];
            args.extend(g.rels);
            b.add(Step {
                group: Group::Go,
                concurrent: true,
                critical: false,
                chain: String::new(),
                dir: g.module.dir.to_owned(),
                env: Vec::new(),
                why: test_why.to_owned(),
                args,
            });
        }
        for g in group_by_module(pkgs) {
            b.add(Step {
                group: Group::Go,
                concurrent: true,
                critical: false,
                chain: GOLANGCI_LINT_CHAIN.to_owned(),
                dir: g.module.dir.to_owned(),
                env: Vec::new(),
                why: "lint the changed packages".to_owned(),
                args: lint_cmd(g.module.dir, &g.rels),
            });
        }
    } else {
        b.say("Go: no package changed");
    }

    if !c.read.is_empty() && !go_module {
        let all_readers = sorted_keys(&c.readers);
        let readers: Vec<String> = all_readers
            .iter()
            .filter(|p| !c.packages.contains(*p) && !importers.contains(*p))
            .cloned()
            .collect();
        b.say(format!(
            "Go: data files whose readers' tests run ({}): {}",
            listed(&c.read),
            listed(&short_paths(&all_readers))
        ));
        for g in group_by_module(&readers) {
            let mut args = vec!["go".to_owned(), "test".to_owned()];
            args.extend(g.rels);
            b.add(Step {
                group: Group::Go,
                concurrent: true,
                critical: false,
                chain: String::new(),
                dir: g.module.dir.to_owned(),
                env: Vec::new(),
                why: "the tests that read the changed data files".to_owned(),
                args,
            });
        }
    }
    let unread: Vec<String> = c
        .go_all
        .iter()
        .filter(|f| !c.read.contains(*f) && !c.rust_read.contains(*f))
        .cloned()
        .collect();
    if !unread.is_empty() && !go_module {
        b.say(format!(
            "Go: files in no package ({}): smoke tests none of them; targeted runs every package's tests",
            listed(&unread)
        ));
    }
}
