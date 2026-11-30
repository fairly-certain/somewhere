//! F4 gate tests: recipe validation, digest & offer synthesis, lookup-skipping on
//! `reconcilable_write`, bounded retry, and `recipe.v1` / `ready.v1` condition emission.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::Mutex;

use jiff::SignedDuration;
use serde_json::json;
use sw_compute::{
    ExecChunk, ExecSession, Executor, LookupContext, OperationContext, ProviderError, RunReply,
    RunRequest,
};
use sw_conditions::{
    ComputeNeed, Holds, READY_V1, RECIPE_V1, Recipe, RecipeCommand, RecipeNeeds, RecipeReadyCheck,
    RecipeStep, ServiceNeed, parse_recipe_timeout,
};
use sw_family_machines::recipe::{
    MemoryRecipeSource, RecipeRunContext, RecipeRunError, StepOutcome, execute_recipe,
};
use sw_kernel_types::{
    CapabilityName, DaemonId, DaemonIdentity, Disposition, EffectFuture, Observation, OperationId,
    RestartCount,
};

#[derive(Debug)]
struct ScriptedExecutor {
    calls: Mutex<Vec<String>>,
    fail_once: Mutex<bool>,
}

impl Executor for ScriptedExecutor {
    fn run<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        let stdin = request
            .stdin
            .as_deref()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        self.calls.lock().expect("lock").push(stdin.clone());
        let (status, stdout, stderr) = if stdin.contains("LOOKUP_COMPLETE") {
            (0, b"{\"complete\": true}\n".to_vec(), Vec::new())
        } else if stdin.contains("LOOKUP_INCOMPLETE") {
            (0, b"{\"complete\": false}\n".to_vec(), Vec::new())
        } else if stdin.contains("FLAKY_STEP") {
            let mut f = self.fail_once.lock().expect("lock");
            if *f {
                *f = false;
                (1, Vec::new(), b"transient error\n".to_vec())
            } else {
                (0, b"ok\n".to_vec(), Vec::new())
            }
        } else if stdin.contains("READY_OK") {
            (0, b"healthy\n".to_vec(), Vec::new())
        } else {
            (0, b"done\n".to_vec(), Vec::new())
        };
        Box::pin(async move {
            Ok(RunReply::Ran(ExecSession::replay([
                ExecChunk::Stdout(stdout),
                ExecChunk::Stderr(stderr),
                ExecChunk::Exit(status),
            ])))
        })
    }

    fn reconcile<'a>(
        &'a self,
        _lookup: &'a LookupContext,
        _request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "fake".into(),
                    native: json!({}),
                },
            })
        })
    }
}

fn sample_ticket_recipe() -> Recipe {
    Recipe {
        recipe: "acme-ticket".into(),
        version: 1,
        scope: "default".into(),
        capture: false,
        inputs: BTreeMap::new(),
        needs: RecipeNeeds {
            compute: ComputeNeed::default(),
            services: vec![
                ServiceNeed {
                    service: "git".into(),
                    protocols: vec!["https".into(), "ssh".into()],
                    dns: "direct".into(),
                },
                ServiceNeed {
                    service: "packages".into(),
                    protocols: vec!["https".into()],
                    dns: "direct".into(),
                },
            ],
            destinations: vec!["git".into(), "packages".into()],
        },
        steps: vec![RecipeStep {
            name: "checkout".into(),
            class: "reconcilable_write".into(),
            run: RecipeCommand {
                argv: vec!["sh".into(), "-s".into()],
                stdin: Some("checkout.sh".into()),
            },
            lookup: Some(RecipeCommand {
                argv: vec!["sh".into(), "-s".into()],
                stdin: Some("checkout-lookup.sh".into()),
            }),
            restart_limit: Some(1),
            timeout: Some("10m".into()),
        }],
        ready: vec![RecipeReadyCheck {
            name: "app".into(),
            run: RecipeCommand {
                argv: vec!["sh".into(), "-s".into()],
                stdin: Some("ready.sh".into()),
            },
        }],
        provides: Vec::new(),
    }
}

fn sample_app_base_recipe() -> Recipe {
    let mut recipe = sample_ticket_recipe();
    recipe.recipe = "acme-app-base".into();
    recipe.capture = true;
    recipe
}

#[test]
fn sample_recipes_validate_digest_and_synthesize_offers() {
    let ticket = sample_ticket_recipe();
    ticket.validate().expect("acme-ticket validates");
    let d1 = ticket.digest().expect("digest");
    let d2 = ticket.digest().expect("digest again");
    assert_eq!(d1, d2);
    assert!(d1.starts_with("sha256:"));

    let reqs = ticket
        .required_conditions("res_vm1")
        .expect("required conditions");
    // exec.v1 + 3 reach.v1 (git https, git ssh, packages https) + 2 access.v1
    assert_eq!(reqs.len(), 6);

    let offer = ticket.to_offer("local").expect("offer");
    offer.validate().expect("offer validates");
    assert_eq!(offer.offer, "recipe.acme-ticket.v1");
    assert!(
        offer
            .establishes
            .iter()
            .any(|c| c.condition_type == RECIPE_V1)
    );
    assert!(
        offer
            .establishes
            .iter()
            .any(|c| c.condition_type == READY_V1)
    );

    let base = sample_app_base_recipe();
    assert!(base.capture);
    assert_ne!(base.digest().expect("base digest"), d1);
    assert_eq!(
        parse_recipe_timeout(Some("30m"), 60),
        SignedDuration::from_mins(30)
    );
}

#[test]
fn reconcilable_write_without_lookup_is_refused() {
    let bad = Recipe {
        recipe: "broken".into(),
        version: 1,
        scope: "default".into(),
        capture: false,
        inputs: BTreeMap::new(),
        needs: RecipeNeeds {
            compute: ComputeNeed::default(),
            services: Vec::new(),
            destinations: Vec::new(),
        },
        steps: vec![RecipeStep {
            name: "s1".into(),
            class: "reconcilable_write".into(),
            run: RecipeCommand {
                argv: vec!["sh".into()],
                stdin: None,
            },
            lookup: None,
            restart_limit: None,
            timeout: None,
        }],
        ready: Vec::new(),
        provides: Vec::new(),
    };
    assert!(bad.validate().is_err());
}

#[tokio::test]
async fn execute_recipe_skips_completed_lookup_retries_flaky_step_and_emits_conditions() {
    let recipe = Recipe {
        recipe: "demo".into(),
        version: 1,
        scope: "default".into(),
        capture: false,
        inputs: BTreeMap::new(),
        needs: RecipeNeeds::default(),
        steps: vec![
            RecipeStep {
                name: "already-done".into(),
                class: "reconcilable_write".into(),
                run: RecipeCommand {
                    argv: vec!["sh".into(), "-s".into()],
                    stdin: Some("run-already-done.sh".into()),
                },
                lookup: Some(RecipeCommand {
                    argv: vec!["sh".into(), "-s".into()],
                    stdin: Some("lookup-done.sh".into()),
                }),
                restart_limit: Some(1),
                timeout: Some("5m".into()),
            },
            RecipeStep {
                name: "flaky-step".into(),
                class: "reconcilable_write".into(),
                run: RecipeCommand {
                    argv: vec!["sh".into(), "-s".into()],
                    stdin: Some("run-flaky.sh".into()),
                },
                lookup: Some(RecipeCommand {
                    argv: vec!["sh".into(), "-s".into()],
                    stdin: Some("lookup-incomplete.sh".into()),
                }),
                restart_limit: Some(2),
                timeout: Some("5m".into()),
            },
        ],
        ready: vec![RecipeReadyCheck {
            name: "service-a".into(),
            run: RecipeCommand {
                argv: vec!["sh".into(), "-s".into()],
                stdin: Some("ready-a.sh".into()),
            },
        }],
        provides: Vec::new(),
    };

    let source = MemoryRecipeSource::default()
        .with_script("run-already-done.sh", "SHOULD_NOT_RUN")
        .with_script("lookup-done.sh", "LOOKUP_COMPLETE")
        .with_script("run-flaky.sh", "FLAKY_STEP")
        .with_script("lookup-incomplete.sh", "LOOKUP_INCOMPLETE")
        .with_script("ready-a.sh", "READY_OK");

    let exec = ScriptedExecutor {
        calls: Mutex::new(Vec::new()),
        fail_once: Mutex::new(true),
    };
    let op = OperationContext::new(
        sw_kernel_types::faults::attempt(
            OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1),
            RestartCount::ZERO,
            1,
        ),
        DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
        CapabilityName::new(sw_names::MACHINE_PROVISION_V1).expect("cap"),
        None,
    );
    let ctx = RecipeRunContext {
        machine: "res_vm1".into(),
        resource_generation: 3,
        daemon: "local".into(),
        operation: "op_f4_test".into(),
        instance: "local".into(),
        env: BTreeMap::new(),
        now: "2026-11-21T16:00:00Z".parse().expect("ts"),
    };

    let report = execute_recipe(&exec, &op, &recipe, &source, &ctx)
        .await
        .expect("recipe succeeds");
    assert!(report.all_ready);
    assert_eq!(report.steps[0].outcome, StepOutcome::SkippedComplete);
    assert_eq!(
        report.steps[1].outcome,
        StepOutcome::Executed { attempts: 2 }
    );
    assert!(
        !exec
            .calls
            .lock()
            .expect("lock")
            .iter()
            .any(|c| c.contains("SHOULD_NOT_RUN")),
        "completed reconcilable_write step must not run"
    );
    assert_eq!(report.conditions.len(), 2);
    assert!(
        report
            .conditions
            .iter()
            .any(|c| c.condition.condition_type == READY_V1 && c.holds == Holds::True)
    );
    assert!(
        report
            .conditions
            .iter()
            .any(|c| c.condition.condition_type == RECIPE_V1 && c.holds == Holds::True)
    );

    // Missing script fails cleanly before touching the guest.
    let err = execute_recipe(&exec, &op, &recipe, &MemoryRecipeSource::default(), &ctx)
        .await
        .expect_err("missing script must fail");
    assert!(matches!(err, RecipeRunError::Script { .. }));
}

#[test]
fn lookup_reports_complete_fails_loud_on_empty_or_html_exit_0_stdout() {
    use sw_compute::RunOutput;
    use sw_family_machines::recipe::lookup_reports_complete;

    let out = |status: i32, stdout: &str| RunOutput {
        status,
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
        truncated: false,
    };

    assert!(lookup_reports_complete("s", &out(0, "complete\n")).unwrap());
    assert!(!lookup_reports_complete("s", &out(0, "incomplete\n")).unwrap());
    assert!(!lookup_reports_complete("s", &out(0, "absent\n")).unwrap());
    assert!(lookup_reports_complete("s", &out(0, r#"{"complete": true}"#)).unwrap());
    assert!(!lookup_reports_complete("s", &out(0, r#"{"complete": false}"#)).unwrap());
    assert!(lookup_reports_complete("s", &out(0, r#"{"state": "complete"}"#)).unwrap());
    assert!(!lookup_reports_complete("s", &out(0, r#"{"state": "pending"}"#)).unwrap());
    assert!(!lookup_reports_complete("s", &out(1, "")).unwrap());

    // Fail loud on exit 0 with empty stdout or raw HTML (e.g. `curl -sf`).
    assert!(matches!(
        lookup_reports_complete("s", &out(0, "")),
        Err(RecipeRunError::InvalidLookupOutput { .. })
    ));
    assert!(matches!(
        lookup_reports_complete("s", &out(0, "   \n")),
        Err(RecipeRunError::InvalidLookupOutput { .. })
    ));
    assert!(matches!(
        lookup_reports_complete("s", &out(0, "<html><body>200 OK</body></html>")),
        Err(RecipeRunError::InvalidLookupOutput { .. })
    ));
    assert!(matches!(
        lookup_reports_complete("s", &out(0, r#"{"ok": true}"#)),
        Err(RecipeRunError::InvalidLookupOutput { .. })
    ));
}
