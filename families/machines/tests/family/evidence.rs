//! Facts, diagnosis, builds and tests through core's real driver loop over an in-test
//! provider instance whose guest answers as a current companion does (rust-r2.md, commit 16,
//! the M4 agent evidence gate without the grant, which commit 15 brings): the facts and
//! learner diagnosis reads answer within the 8 KiB agent budget with coverage per group or
//! source, a machine at rest is reported and never started, and a build and a test bind
//! their outcome and inputs. The family's idle measure runs the busy probe through the same
//! executor and answers as the Firecracker kind's own measure did before K1's phase 4.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use sw_compute::{
    Constraints, CoverageScope, Executor, Factory, GuestPath, Instance, InstanceId, Inventory,
    InventoryPage, InventoryQuery, Lifecycle, LifecycleAction, LookupContext, MachineState,
    ManualClock, OperationContext, PageCoverage, Platform, ProviderError, ProviderKind, Resource,
    ResourceGeneration, ResourceId, RunDir, RunOutput, RunReply, RunRequest, TransitionReceipt,
    TransitionRequest,
};
use sw_core::{Composer, Daemon, DriverConfig, Open, Started, driver};
use sw_family_machines::{Settings, register};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Budget, CoverageStatus, Disposition, EffectFuture, FoldSpec, Intent, IntentKey, KernelConfig,
    OperationId, OperationState, Principal, RngIds, SchemaDoc, Submitted, ViewPage, ViewRequest,
};

/// The agent budget the gate holds every page to.
const AGENT_BUDGET: usize = 8 << 10;

/// A guest's facts document as a current companion writes it, every group collected, with
/// a toolchain and configuration long enough that a whole page would not fit the budget.
fn facts_document(groups: &[&str], mis_listening: bool) -> Value {
    let toolchain: Vec<Value> = (0..24)
        .map(|i| {
            json!({"name": format!("java-{i}"), "login_path": format!("/home/dev/.sdkman/candidates/java/21.0.{i}-tem/bin/java"),
                "process_path": format!("/home/dev/.sdkman/candidates/java/21.0.{i}-tem/bin/java"), "version": format!("21.0.{i}")})
        })
        .collect();
    let configuration: Vec<Value> = (0..20)
        .map(|i| json!({"name": format!("mis.setting_{i}"), "value": format!("value-{i}-with-some-length"), "source": "stack/mis.env"}))
        .chain([
            json!({"name": "mis.aws_profile", "value": "vsm-qa", "source": "stack/mis.env"}),
            json!({"name": "aws.profile_present", "value": "false", "source": ".aws/credentials"}),
        ])
        .collect();
    json!({
        "schema": "sw.session-facts/1",
        "collected_at": "2026-11-08T09:00:00Z",
        "identity": {"hostname": "int-9313", "boot_id": "b0", "sw_version": "dev"},
        "toolchain": toolchain,
        "components": [
            {"name": "mis", "port": 8080, "running": mis_listening},
            {"name": "fe", "port": 30000, "running": true},
            {"name": "assessment", "port": 9029, "running": true, "source": {"state": "stale", "basis": "build",
                "reasons": ["backends/services/assessment-service: runs 1111111, the checkout is at 2222222"]}},
        ],
        "database": {"known": true, "mode": "local", "ready": true, "tenant": "school-1", "fetched": "2026-11-07"},
        "readiness": if mis_listening { json!([{"component": "mis", "port": 8080, "path": "/health", "status": 200, "ready": true}]) } else { json!([]) },
        "configuration": configuration,
        "groups": groups,
        "unchecked": [],
    })
}

/// One running or stopped machine, its guest's answers and every command it ran.
#[derive(Default)]
struct Held {
    machines: BTreeMap<String, String>,
    commands: Vec<(String, Vec<String>, RunDir)>,
    starts: usize,
    mis_listening: bool,
    /// A companion before `--groups`: it refuses the flag and collects what it knows.
    old_companion: bool,
    /// What the busy probe prints.
    probe: String,
}

#[derive(Default)]
struct Machines(Mutex<Held>);

impl Machines {
    fn lock(&self) -> std::sync::MutexGuard<'_, Held> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn resource(name: &str, state: &str) -> Resource {
        Resource {
            id: ResourceId(format!("res_test_{name}")),
            name: name.to_owned(),
            external_id: Some(format!("ext-{name}")),
            generation: ResourceGeneration(1),
            state: MachineState::from_word(state),
            platform: Platform {
                os: "linux".into(),
                arch: "amd64".into(),
            },
            memory_mib: None,
            actions: LifecycleAction::both(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: Default::default(),
        }
    }

    /// What the guest prints for `argv`.
    fn answer(held: &Held, argv: &[String]) -> RunOutput {
        let words: Vec<&str> = argv.iter().map(String::as_str).collect();
        let ok = |stdout: String| RunOutput {
            status: 0,
            stdout: stdout.into_bytes(),
            stderr: Vec::new(),
            truncated: false,
        };
        match words.as_slice() {
            ["sh", "-c", _, "sw-facts", rest @ ..] => {
                let groups: Vec<&str> = rest
                    .iter()
                    .position(|w| *w == "--groups")
                    .and_then(|i| rest.get(i + 1))
                    .map(|g| g.split(',').collect())
                    .unwrap_or_else(|| {
                        vec!["identity", "checkout", "toolchain", "listeners", "readiness", "database", "configuration"]
                    });
                let groups: &[&str] = if held.old_companion { &[] } else { &groups };
                let mut document = facts_document(groups, held.mis_listening);
                let repo = rest.iter().position(|w| *w == "--repo").and_then(|i| rest.get(i + 1));
                if let Some(repo) = repo.filter(|_| groups.is_empty() || groups.contains(&"checkout")) {
                    document["checkout"] = json!({"path": repo, "present": true, "branch": "INT-9313", "commit": "5e0a311", "changed": 2});
                }
                ok(document.to_string())
            }
            ["sh", "-c", _, "sw-build-plan", "--plan", ..] => ok(json!({
                "schema": "sw.build-plan/1", "target": "api", "offline": false, "only": false,
                "steps": [{"component": "common", "reason": "api depends on it"}, {"component": "api"}],
                "missing": [], "limits": {"ceiling_mib": 4096, "machine_mib": 10240, "slots": 1, "timeout": "45m"}
            })
            .to_string()),
            ["sh", "-c", _, "sw-build-run", ..] => ok("built\n".into()),
            ["sh", "-c", _, "sw-build-records", ..] => ok(json!({"records": [
                {"name": "api", "class": "gradle", "exit_code": 0, "log_tail": ["BUILD SUCCESSFUL"]},
                {"name": "web", "class": "pnpm", "exit_code": 1, "failure": "compile", "reason": "tsc failed", "log_tail": ["error TS2322"]}
            ]})
            .to_string()),
            ["git", "rev-parse", "HEAD"] => ok("5e0a311\n".into()),
            ["git", "status", ..] => ok(" M src/app.ts\0".into()),
            ["sh", "-c", _, "sw-idle-probe", ..] => ok(held.probe.clone()),
            ["sh", "-c", _, "sw-test", "test", ..] => RunOutput {
                status: 1,
                stdout: b"1 failing\n".to_vec(),
                stderr: b"sw-test: pnpm run test\nAssertionError: expected 2\n".to_vec(),
                truncated: false,
            },
            _ => RunOutput {
                status: 127,
                stdout: Vec::new(),
                stderr: format!("no answer for {argv:?}").into_bytes(),
                truncated: false,
            },
        }
    }
}

impl Inventory for Machines {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let held = self.lock();
        let page = InventoryPage {
            resources: held
                .machines
                .iter()
                .filter(|(name, _)| query.names.is_empty() || query.names.contains(name))
                .map(|(name, state)| Self::resource(name, state))
                .collect(),
            coverage: vec![PageCoverage {
                scope: CoverageScope::Inventory,
                status: CoverageStatus::Checked,
                complete: true,
                detail: None,
            }],
            etag: None,
            not_modified: false,
        };
        Box::pin(async move { Ok(page) })
    }
}

impl Lifecycle for Machines {
    fn transition<'a>(
        &'a self,
        _: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let mut held = self.lock();
        held.starts += usize::from(request.action == LifecycleAction::Start);
        let receipt = TransitionReceipt {
            action: request.action,
            resource: Self::resource(&request.resource, "running"),
            changed: true,
            repeated: false,
            native: json!({}),
        };
        Box::pin(async move { Ok(receipt) })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a sw_compute::LookupContext,
        _: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async move {
            Err(ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: "unused".into(),
            })
        })
    }
}

impl Executor for Machines {
    fn run<'a>(
        &'a self,
        _: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        let mut held = self.lock();
        let machine = request.machine.as_str();
        let reply = match held.machines.get(machine).cloned() {
            None => Err(ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_TARGET_ABSENT,
                message: format!("no machine {machine}"),
            }),
            Some(state) if state != "running" => Ok(RunReply::NotRunning {
                state: MachineState::from_word(&state),
            }),
            Some(_) => {
                held.commands.push((
                    machine.to_owned(),
                    request.argv.clone(),
                    request.dir.clone(),
                ));
                Ok(RunReply::Ran(Self::answer(&held, &request.argv).into()))
            }
        };
        Box::pin(async move { reply })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async move {
            Err(ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: "unused".into(),
            })
        })
    }
}

fn instance(machines: &Arc<Machines>) -> Instance {
    let factory = Factory {
        kind: ProviderKind::new("test").expect("a kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        verbs: std::collections::BTreeSet::new(),
        class: sw_kernel::ProviderClass::EvidenceOnly,
        constraints: Constraints {
            architectures: vec!["amd64".into()],
            isolation: sw_compute::Isolation::Vm,
            persistence: sw_compute::Persistence::Persistent,
            max_memory_mib: None,
            allocation: sw_compute::Allocation::Enroll,
            hosts: Vec::new(),
            channel: false,
        },
        build: Arc::new(|_, _, _| unreachable!("built by hand")),
    };
    let mut instance = Instance::new(InstanceId::new("local").expect("an ID"), &factory);
    instance.inventory = Some(machines.clone());
    instance.lifecycle = Some(machines.clone());
    instance.executor = Some(machines.clone());
    instance
}

fn policy() -> Policy {
    Policy {
        layers: vec![Layer::shipped("test").expect("the shipped layer")],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "*@*".into(),
                action: "*".into(),
                resources: vec!["*".into()],

                context: Default::default(),
            }],
        )
        .expect("saved"),
        evaluator: FoldSpec {
            view: "evaluator".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .expect("a digest"),
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    daemon: Daemon,
    machines: Arc<Machines>,
    clock: Arc<ManualClock>,
}

fn rig(machines: &[(&str, &str)], mis_listening: bool) -> Rig {
    rig_measuring(machines, mis_listening, BTreeSet::new())
}

/// A rig whose family measures idleness with its busy probe on the instances in `probed`.
fn rig_measuring(
    machines: &[(&str, &str)],
    mis_listening: bool,
    probed: BTreeSet<InstanceId>,
) -> Rig {
    let held = Arc::new(Machines::default());
    {
        let mut h = held.lock();
        h.mis_listening = mis_listening;
        for (name, state) in machines {
            h.machines.insert((*name).to_owned(), (*state).to_owned());
        }
    }
    let dir = tempfile::tempdir().expect("a directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-08T09:00:00Z".parse().expect("an instant"),
    ));
    let mut composer = Composer::new();
    composer.instance(instance(&held));
    register(
        &mut composer,
        &Settings {
            host: "gate".into(),
            idle_timeout: None,
            managed_guests: BTreeSet::from([InstanceId::new("local").expect("an ID")]),
            idle_probe: probed,
            programs: Default::default(),
            profiles: Default::default(),
            channels: None,
            terminals: None,
            forwarder: None,
            resizer: None,
            hostdir: None,
        },
    )
    .expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(16)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    Rig {
        _dir: dir,
        daemon,
        machines: held,
        clock,
    }
}

impl Rig {
    async fn settle(&self, key: &str, capability: &str, arguments: Value) -> Value {
        let intent = Intent {
            principal: "agent@gate".parse::<Principal>().expect("a principal"),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("a key"),
            capability: sw_kernel::CapabilityName::new(capability).expect("a name"),
            arguments,
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        };
        let id: OperationId = match self.daemon.submit(intent).await.expect("submitted") {
            Submitted::Accepted { operation, .. } => operation,
            other => panic!("not accepted: {other:?}"),
        };
        let mut changes = self.daemon.feed().changes();
        for _ in 0..4000 {
            let read = self
                .daemon
                .operation(id)
                .await
                .expect("a read")
                .expect("recorded");
            if read.record.settled() {
                assert_eq!(
                    read.record.state,
                    OperationState::Settled(sw_kernel::Terminal::Succeeded),
                    "{key}: {:?}",
                    read.record.result
                );
                return serde_json::to_value(&read.record.result).expect("a result");
            }
            committed(&mut changes, &format!("{key} never settled")).await;
        }
        panic!("{key} never settled");
    }

    async fn read_once(&self, key: &str, capability: &str, arguments: Value) -> Value {
        let intent = Intent {
            principal: "agent@gate".parse::<Principal>().expect("a principal"),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("a key"),
            capability: sw_kernel::CapabilityName::new(capability).expect("a name"),
            arguments,
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        };
        let id: OperationId = match self.daemon.submit(intent).await.expect("submitted") {
            Submitted::Accepted { operation, .. } => operation,
            other => panic!("not accepted: {other:?}"),
        };
        let mut changes = self.daemon.feed().changes();
        for _ in 0..4000 {
            let read = self
                .daemon
                .operation(id)
                .await
                .expect("a read")
                .expect("recorded");
            if read.record.runs >= 1 && read.record.result.is_some() {
                return serde_json::to_value(&read.record.result).expect("a result");
            }
            committed(&mut changes, &format!("{key} never ran")).await;
        }
        panic!("{key} never ran");
    }

    async fn packet(&self, view: &str, subject: &str) -> ViewPage {
        self.daemon
            .view(ViewRequest {
                view: view.into(),
                operation: None,
                budget: Budget::PACKET,
                offset: 0,
                principal: None,
                delegation: None,
                arguments: BTreeMap::from([("subject".to_owned(), subject.to_owned())]),
                context: Default::default(),
            })
            .await
            .expect("the packet")
    }
}

/// The page's rows fit the agent budget the kernel cuts them to, with every coverage line
/// and the evidence they name beside them; answers the rows' and the whole page's bytes.
fn within_budget(page: &ViewPage) -> (usize, usize) {
    let rows: usize = page
        .rows
        .iter()
        .map(|r| sw_digest::canonical_len(&r.to_string()).expect("canonical"))
        .sum();
    assert!(
        rows <= AGENT_BUDGET,
        "the rows are {rows} bytes, over {AGENT_BUDGET}: {page:?}"
    );
    assert!(!page.coverage.is_empty(), "every page states its coverage");
    let whole = serde_json::to_string(page).expect("JSON").len();
    (rows, whole)
}

fn coverage(page: &ViewPage) -> BTreeMap<String, CoverageStatus> {
    page.coverage
        .iter()
        .map(|c| (c.source.clone(), c.status))
        .collect()
}

fn row<'a>(page: &'a ViewPage, field: &str) -> &'a Value {
    page.rows
        .iter()
        .find(|r| r["field"] == field)
        .unwrap_or_else(|| panic!("no row {field} in {:?}", page.rows))
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agents_facts_read_answers_within_the_budget_with_coverage_per_group() {
    let rig = rig(&[("int-9313", "running")], true);
    let result = rig
        .settle(
            "facts-1",
            "facts.observe.v1",
            json!({"machine": "int-9313"}),
        )
        .await;
    assert!(
        result["summary"]
            .as_str()
            .is_some_and(|s| s.contains("?subject=local/int-9313")),
        "the summary names how to read the facts: {result}"
    );
    let page = rig.packet("facts", "int-9313").await;
    let size = within_budget(&page);
    let groups = coverage(&page);
    for group in [
        "identity",
        "checkout",
        "toolchain",
        "listeners",
        "readiness",
        "database",
        "configuration",
    ] {
        assert_eq!(
            groups.get(&format!("guest:local/int-9313/{group}")),
            Some(&CoverageStatus::Checked),
            "{groups:?}"
        );
    }
    let checkout = row(&page, "checkout");
    assert!(checkout["value"].is_null());
    assert!(
        checkout["detail"]
            .as_str()
            .is_some_and(|d| d.contains("ask again with repo")),
        "a read without a repository answers no checkout and names the flag: {checkout}"
    );
    assert_eq!(row(&page, "machine.state")["value"], "running");
    assert!(
        page.omissions.rows > 0,
        "the long toolchain is cut and continues: {:?}",
        page.omissions
    );
    assert!(
        !page.evidence.is_empty(),
        "the kept rows name their evidence"
    );
    assert_eq!(
        row(&page, "identity.hostname")["selector"],
        "/facts/identity/hostname",
        "a row's evidence selects its value in the guest's document"
    );
    assert_eq!(
        page.arguments.as_ref().and_then(|a| a.get("subject")),
        Some(&json!("local/int-9313"))
    );
    eprintln!(
        "facts page: {size:?} bytes (rows, whole), {} rows kept, {} omitted",
        page.rows.len(),
        page.omissions.rows
    );

    let selected = rig
        .settle(
            "facts-2",
            "facts.observe.v1",
            json!({"machine": "test/int-9313", "repo": "frontend", "fields": ["listeners"]}),
        )
        .await;
    assert!(
        selected["summary"]
            .as_str()
            .is_some_and(|s| s.starts_with("Read the facts of local/int-9313")),
        "{selected}"
    );
    let commands = rig.machines.lock().commands.clone();
    let last = &commands.last().expect("a command").1;
    assert_eq!(last.first().map(String::as_str), Some("sh"));
    assert_eq!(last.get(1).map(String::as_str), Some("-c"));
    assert_eq!(
        &last[3..],
        &["sw-facts", "--repo", "frontend", "--groups", "listeners"].map(str::to_owned)
    );
    let page = rig.packet("facts", "local/int-9313").await;
    within_budget(&page);
    assert_eq!(
        coverage(&page).len(),
        1,
        "the newest read's one group: {:?}",
        page.coverage
    );
    assert_eq!(
        row(&page, "listeners.assessment")["value"]["source"],
        json!({"state": "stale", "reasons": ["backends/services/assessment-service: runs 1111111, the checkout is at 2222222"]}),
        "a service running older code than its checkout says so and why"
    );
    assert!(
        row(&page, "listeners.fe")["value"].get("source").is_none(),
        "the frontend records no source"
    );
}

/// Interface finding 2 of 2026-11-08: a read that names a repository answers its checkout
/// in the result itself, even when the whole document is too large for the entry, so one
/// call verifies a branch without a second read of the facts View.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_of_one_repository_answers_its_checkout_in_the_result() {
    let rig = rig(&[("int-9313", "running")], true);
    let result = rig
        .settle(
            "facts-checkout",
            "facts.observe.v1",
            json!({"machine": "int-9313", "repo": "services/api", "fields": ["checkout"]}),
        )
        .await;
    assert!(
        result.get("rows").is_none(),
        "the whole document is too large for the entry, so the result keeps its brief members: {result}"
    );
    assert_eq!(
        result["checkout"],
        json!({"repo": "services/api", "path": "services/api", "present": true,
               "branch": "INT-9313", "head": "5e0a311", "changed": 2, "dirty": true}),
        "{result}"
    );
    assert_eq!(
        result["summary"],
        "services/api on local/int-9313 is on branch INT-9313 at 5e0a311, dirty: 2 changed files.",
        "a read of the checkout alone names no View to read next"
    );

    let whole = rig
        .settle(
            "facts-checkout-whole",
            "facts.observe.v1",
            json!({"machine": "int-9313", "repo": "services/api"}),
        )
        .await;
    assert_eq!(whole["checkout"]["branch"], "INT-9313", "{whole}");
    assert!(
        whole["summary"].as_str().is_some_and(|s| s
            .starts_with("services/api on local/int-9313 is on branch INT-9313")
            && s.contains("?subject=local/int-9313")),
        "a read of every group names the View for the others: {whole}"
    );

    let unasked = rig
        .settle(
            "facts-listeners",
            "facts.observe.v1",
            json!({"machine": "int-9313", "repo": "services/api", "fields": ["listeners"]}),
        )
        .await;
    assert!(
        unasked.get("checkout").is_none(),
        "a read that did not ask for the checkout answers none: {unasked}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_machine_at_rest_is_reported_unchecked_and_never_started() {
    let rig = rig(&[("int-7536", "stopped")], true);
    let result = rig
        .settle(
            "facts-stopped",
            "facts.observe.v1",
            json!({"machine": "int-7536"}),
        )
        .await;
    assert!(
        result["summary"]
            .as_str()
            .is_some_and(|s| s.contains("sw fleet wake int-7536")),
        "the result names the next action: {result}"
    );
    let page = rig.packet("facts", "int-7536").await;
    within_budget(&page);
    assert!(
        page.coverage
            .iter()
            .all(|c| c.status == CoverageStatus::Unchecked),
        "{:?}",
        page.coverage
    );
    assert!(page.coverage.iter().all(|c| {
        c.detail
            .as_deref()
            .is_some_and(|d| d.contains("machine.start.v1"))
    }));
    let held = rig.machines.lock();
    assert_eq!(held.starts, 0, "nothing started the machine");
    assert!(
        held.commands.is_empty(),
        "nothing ran in it: {:?}",
        held.commands
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_network_diagnosis_keeps_its_evidence_and_its_inferred_causes_apart_within_the_budget() {
    let rig = rig(&[("int-9313", "running")], false);
    let network = rig
        .settle("network-1", "diagnosis.network.v1", json!({}))
        .await;
    assert!(
        network["summary"]
            .as_str()
            .is_some_and(|s| s.contains("evidence it needs is missing")),
        "{network}"
    );
    let page = rig.packet("diagnosis", "network").await;
    within_budget(&page);
    assert_eq!(row(&page, "verdict")["value"], "unknown");
    assert_eq!(row(&page, "verdict")["interpretation"], true);
    assert_eq!(
        coverage(&page).get("host:gateway"),
        Some(&CoverageStatus::Unavailable)
    );
    assert_eq!(
        coverage(&page).get("host:accounts"),
        Some(&CoverageStatus::Unchecked)
    );
    assert_eq!(
        coverage(&page).get("host:aws"),
        Some(&CoverageStatus::Unchecked)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_build_and_a_test_bind_their_outcome_and_inputs() {
    let rig = rig(&[("int-9313", "running")], true);
    let plan = rig
        .settle(
            "plan-1",
            "build.plan.v1",
            json!({"machine": "int-9313", "component": "mis"}),
        )
        .await;
    let records = rig
        .settle(
            "records-1",
            "build.records.observe.v1",
            json!({"machine": "int-9313"}),
        )
        .await;
    assert_eq!(
        plan["summary"], "Read the build plan of mis of local/int-9313.",
        "{plan}"
    );
    assert_eq!(
        records["summary"], "Read the build records of local/int-9313.",
        "{records}"
    );
    let build = rig
        .settle(
            "build-1",
            "build.run.v1",
            json!({"machine": "int-9313", "component": "mis", "repository": "services/api"}),
        )
        .await;
    let output = &build;
    assert_eq!(output["passed"], true, "{build}");
    assert_eq!(output["inputs"]["revision"], "5e0a311");
    assert_eq!(output["inputs"]["dirty_paths"], 1);
    assert_eq!(output["input_stability"]["stability"], "unchanged");
    assert_eq!(output["findings"][1]["failure"], "compile");
    let test = rig
        .settle(
            "test-1",
            "test.run.v1",
            json!({"machine": "int-9313", "repository": "frontend", "script": "test"}),
        )
        .await;
    let output = &test;
    assert_eq!(output["passed"], false);
    assert_eq!(output["exit_code"], 1);
    assert!(
        test["summary"]
            .as_str()
            .is_some_and(|s| s.contains("AssertionError")),
        "{test}"
    );
    let held = rig.machines.lock();
    let ran = held
        .commands
        .iter()
        .find(|(_, argv, _)| argv.get(3).is_some_and(|a| a == "sw-test"))
        .expect("the test ran");
    assert_eq!(
        ran.2,
        RunDir::UnderHome(GuestPath::new("stack/frontend").expect("a path")),
        "the family places a repository in the stack, which the kind is not told of"
    );
}

/// The idle measure moved from the Firecracker kind to the family in K1's phase 4. This is
/// the sequence of observations the kind's own test held before the move (`provider-firecracker`'s
/// `an_inventory_measures_a_running_guest_idle_from_its_boot_or_its_last_use`), with the same
/// answers at the same instants, read through the family's inventory read. Each `idle_since`
/// it gives the sweep is the one the kind gave.
#[tokio::test(flavor = "multi_thread")]
async fn the_family_measures_idleness_as_the_firecracker_kind_did_before_k1_phase_4() {
    let rig = rig_measuring(
        &[("int-7961", "running"), ("int-7536", "stopped")],
        true,
        BTreeSet::from([InstanceId::new("local").expect("an ID")]),
    );
    rig.machines.lock().probe = "idle 3600".into();
    let idle = |result: &Value, name: &str| -> Option<jiff::Timestamp> {
        let row = result["machines"]
            .as_array()
            .expect("rows")
            .iter()
            .find(|r| r["machine"] == format!("local/{name}"))
            .unwrap_or_else(|| panic!("{name} is listed: {result}"))
            .clone();
        row["fleet"]["idle_since"]
            .as_str()
            .map(|t| t.parse().expect("an instant"))
    };
    let probes = |rig: &Rig| {
        rig.machines
            .lock()
            .commands
            .iter()
            .filter(|(_, argv, _)| argv.iter().any(|a| a == "sw-idle-probe"))
            .count()
    };
    let read = |key: &'static str| {
        rig.read_once(key, "inventory.observe.v1", json!({"instance": "local"}))
    };
    let start = probes(&rig);
    let page = read("idle-1").await;
    let booted = sw_compute::Clock::now(rig.clock.as_ref()) - jiff::SignedDuration::from_hours(1);
    assert_eq!(idle(&page, "int-7961"), Some(booted));
    assert_eq!(
        idle(&page, "int-7536"),
        None,
        "a stopped machine is not measured"
    );
    assert_eq!(probes(&rig) - start, 1, "one probe, of the running machine");

    rig.machines.lock().probe = "busy tmux-client".into();
    rig.clock.advance(jiff::SignedDuration::from_mins(10));
    let page = read("idle-2").await;
    assert_eq!(idle(&page, "int-7961"), None, "in use");
    let used = sw_compute::Clock::now(rig.clock.as_ref());

    rig.machines.lock().probe = "idle 4800".into();
    rig.clock.advance(jiff::SignedDuration::from_mins(5));
    let page = read("idle-3").await;
    assert_eq!(
        idle(&page, "int-7961"),
        Some(used),
        "idle since it was last seen in use"
    );

    rig.machines.lock().probe = "confused".into();
    let page = read("idle-4").await;
    assert_eq!(
        idle(&page, "int-7961"),
        None,
        "an unreadable probe is never idle"
    );
    let (_, argv, dir) = rig
        .machines
        .lock()
        .commands
        .iter()
        .rev()
        .find(|(_, argv, _)| argv.iter().any(|a| a == "sw-idle-probe"))
        .cloned()
        .expect("a probe");
    assert_eq!(dir, RunDir::Home);
    assert_eq!(
        argv,
        sw_family_machines::idle::busy_probe("int-7961", sw_family_machines::idle::PROBE_TIMEOUT)
            .argv
    );
}

/// An instance the composition root does not name is not probed: its inventory's own
/// `idle_since` stands, as before K1's phase 4, when only the Firecracker kind measured.
#[tokio::test(flavor = "multi_thread")]
async fn an_instance_the_root_does_not_name_is_not_probed() {
    let rig = rig(&[("int-7961", "running")], true);
    rig.machines.lock().probe = "idle 3600".into();
    let page = rig
        .read_once(
            "idle-unnamed",
            "inventory.observe.v1",
            json!({"instance": "local"}),
        )
        .await;
    assert!(
        page["machines"][0]["machine"] == "local/int-7961"
            && page["machines"][0]["fleet"]["idle_since"].is_null(),
        "{page}"
    );
    assert!(
        rig.machines
            .lock()
            .commands
            .iter()
            .all(|(_, argv, _)| !argv.iter().any(|a| a == "sw-idle-probe")),
        "no probe ran"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_guest_returning_partial_groups_marks_missing_groups_unsupported() {
    let rig = rig(&[("int-9313", "running")], true);
    rig.machines.lock().old_companion = true;
    let _facts = rig
        .settle(
            "facts-old",
            "facts.observe.v1",
            json!({"machine": "int-9313", "fields": ["database", "readiness"]}),
        )
        .await;
    let page = rig.packet("facts", "int-9313").await;
    let groups = coverage(&page);
    assert_eq!(
        groups.get("guest:local/int-9313/database"),
        Some(&CoverageStatus::Checked)
    );
    assert_eq!(
        groups.get("guest:local/int-9313/readiness"),
        Some(&CoverageStatus::Unsupported)
    );
    assert_eq!(groups.len(), 2, "only the groups asked: {groups:?}");
}

/// Every capability the family registers over an instance with a guest describes itself: a
/// short summary, a use_when, an example its input schema takes and every argument its
/// schema names, and no other.
#[test]
fn every_capability_describes_itself_with_an_example_its_schema_takes() {
    let held = Arc::new(Machines::default());
    let mut composer = Composer::new();
    composer.instance(instance(&held));
    register(
        &mut composer,
        &Settings {
            host: "gate".into(),
            idle_timeout: None,
            managed_guests: BTreeSet::from([InstanceId::new("local").expect("an ID")]),
            idle_probe: Default::default(),
            programs: Default::default(),
            profiles: Default::default(),
            channels: None,
            terminals: None,
            forwarder: None,
            resizer: None,
            hostdir: None,
        },
    )
    .expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let mut seen = BTreeSet::new();
    let mut problems = Vec::new();
    for decl in composition
        .registry
        .decls()
        .filter(|d| !d.name.as_str().starts_with("kernel."))
    {
        let name = decl.name.as_str().to_owned();
        let d = &decl.describe;
        if d.summary.trim().is_empty() || d.summary.len() > 110 {
            problems.push(format!("{name}: summary {:?}", d.summary));
        }
        if d.use_when.is_none() {
            problems.push(format!("{name}: no use_when"));
        }
        match &d.example {
            None => problems.push(format!("{name}: no example")),
            Some(example) => {
                if let Err(why) = decl.input.check(example) {
                    problems.push(format!("{name}: its example fails its schema: {why}"));
                }
            }
        }
        let properties: BTreeSet<String> = decl
            .input
            .value()
            .get("properties")
            .and_then(Value::as_object)
            .map(|p| p.keys().cloned().collect())
            .unwrap_or_default();
        let described: BTreeSet<String> = d.arguments.keys().cloned().collect();
        if properties != described {
            problems.push(format!(
                "{name}: schema names {properties:?}, descriptor {described:?}"
            ));
        }
        seen.insert(name);
    }
    assert!(problems.is_empty(), "{problems:#?}");
    for capability in [
        "facts.observe.v1",
        "diagnosis.network.v1",
        "build.plan.v1",
        "build.records.observe.v1",
        "build.run.v1",
        "test.run.v1",
    ] {
        assert!(seen.contains(capability), "{capability} was not registered");
    }
}

/// An instance with an executor that the composition root does not name as hosting managed
/// guests is offered no guest read or run: a command on an unmanaged machine
/// can only fail.
#[test]
fn an_instance_not_named_as_hosting_managed_guests_is_offered_no_guest_capability() {
    let held = Arc::new(Machines::default());
    let mut composer = Composer::new();
    composer.instance(instance(&held));
    register(
        &mut composer,
        &Settings {
            host: "gate".into(),
            idle_timeout: None,
            managed_guests: BTreeSet::new(),
            idle_probe: BTreeSet::new(),
            programs: Default::default(),
            profiles: Default::default(),
            channels: None,
            terminals: None,
            forwarder: None,
            resizer: None,
            hostdir: None,
        },
    )
    .expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let names: BTreeSet<&str> = composition
        .registry
        .decls()
        .map(|d| d.name.as_str())
        .collect();
    for capability in [
        "facts.observe.v1",
        "diagnosis.network.v1",
        "build.plan.v1",
        "build.records.observe.v1",
        "build.run.v1",
        "test.run.v1",
    ] {
        assert!(!names.contains(capability), "{capability} is offered");
    }
    assert!(names.contains("inventory.observe.v1"), "{names:?}");
}

/// How long a wait for the daemon's next commit may last before the test fails. Each wait is
/// on this process's own driver, so the bound only ends a hang; no wait runs it out.
const COMMIT_WAIT: Duration = Duration::from_secs(10);

/// Waits for the driver's next commit, which is when anything a test reads through the
/// daemon can change, failing with `what` when none comes.
async fn committed(
    changes: &mut tokio::sync::watch::Receiver<Option<sw_kernel::Cursor>>,
    what: &str,
) {
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the driver's next commit
    tokio::time::timeout(COMMIT_WAIT, changes.changed())
        .await
        .unwrap_or_else(|_| panic!("{what}: no commit within {COMMIT_WAIT:?}"))
        .expect("the feed");
}
