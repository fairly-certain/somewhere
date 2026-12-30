//! The machines family's class laws (development-loop-plan.md, "Phase 6", item F): every
//! registered verb is checked against the effect class its type declares, in the world the
//! golden proofs run in (`golden`): the four provider instances in memory with the family
//! composed over them. The handlers are called directly, as the driver calls them, each verb
//! in a world of its own set as its row says; a composite's own effect is given settled
//! children as the failures table gives them. The checkpoint read, the export, the import and
//! the idle sweep read the daemon, so they run last, over core's real driver with the seals
//! it made.
//!
//! The world is observed as what each instance holds: its machines and their Generations,
//! the attempts and captures it recorded, the machines it made, the program's stages put in
//! place, the readiness steps that hold, and the distinct commands it ran in a guest; and
//! what the laws' own composition records over the golden instances, which record nothing of
//! it: each adoption, each import, and each build the program's build stage makes. A read
//! may run only the commands its row names as read-only, each with its reason. The program
//! is given as the real one answers its lookups: it never reports the database or the build
//! stage in place (cli/internal/machine/stages.go), so this composition keeps no placement
//! of either, where the golden one records every stage it runs.
//!
//! The nine stage verbs are made by `variants!` and served by one handler; each is its own
//! registered verb with its own class, so each has its own row. Three of them have their
//! interrupted histories run naming `fc` ([`ON_FC`]), which their printed lines say.
use crate::golden;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use golden::{Directories, ProgramStep, child, factory, policy, ran};
use golden::{Reply, World, Worlds};
use serde_json::{Value, json};
use sw_compute::{
    CaptureReceipt, CaptureRequest, Captures, ExportedCapture, ImportedCapture, Instance,
    InstanceId, Lifecycle, LookupContext, ManualClock, OperationContext, ProviderError,
    TransitionReceipt, TransitionRequest,
};
use sw_core::{Composer, Composition, Daemon, DriverConfig, Open, Started, driver};
use sw_family_machines::reap::ProviderReapQualification;
use sw_family_machines::stages::{
    Deleted, LifecycleRequest, Provisioner, Stage, StageLookup, StageReport,
};
use sw_family_machines::{
    ContextOptions, DurabilityOptions, MemoryResizer, Program, Settings, register_with_durability,
};
use sw_kernel::{
    CapabilityName, ChildOutcome, Disposition, EffectFuture, Intent, IntentKey, KernelConfig,
    OperationId, OperationState, Principal, ProviderClass, RngIds, Submitted, Terminal,
    TerminalKind,
};
use sw_verb::laws::{self, Case, Row, Table};

fn facts_document() -> String {
    json!({
        "schema": "sw.session-facts/1",
        "identity": {"hostname": "int-8", "boot_id": "boot-1", "sw_version": "1.2.3"},
        "checkout": {"path": "/home/dev/stack/frontend", "present": true, "branch": "INT-8", "commit": "abc123", "changed": 2},
        "components": [{"name": "mis", "port": 8080, "running": true}],
        "database": {"mode": "slice", "ready": true, "tenant": "", "fetched": "2026-11-01"},
        "groups": ["identity", "checkout", "listeners", "database"]
    })
    .to_string()
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What `world` holds that a verb could change, with the distinct commands it ran in a guest
/// but those a read's row names as read-only.
fn held(world: &World, read_only: &[(&str, &str)]) -> Value {
    let held = world.held();
    let commands: BTreeSet<&String> = held
        .ran
        .iter()
        .filter(|line| !read_only.iter().any(|(needle, _)| line.contains(needle)))
        .collect();
    json!({
        "machines": held.machines,
        "attempts": format!("{:?}", held.attempts),
        "captures": format!("{:?}", held.captures),
        "made": format!("{:?}", held.made),
        "placed": held.placed,
        "holding": held.holding,
        "commands": commands,
    })
}

/// What the laws' composition records that the golden instances do not.
#[derive(Debug, Default)]
struct Record {
    /// Each `instance machine` adopted.
    adopted: Mutex<BTreeSet<String>>,
    /// Each `instance import` loaded.
    imported: Mutex<BTreeSet<String>>,
    /// Each machine the program's build stage built the frontend and MIS on.
    built: Mutex<BTreeSet<String>>,
    /// Memory caps applied via `machine.resize.v1`.
    resized: Mutex<BTreeMap<String, u32>>,
}

#[derive(Debug)]
struct FakeResizer(Arc<Record>);

impl MemoryResizer for FakeResizer {
    fn supports(&self, _instance: &InstanceId, _kind: &str) -> bool {
        true
    }

    fn set_memory_mib<'a>(
        &'a self,
        instance: &'a InstanceId,
        name: &'a str,
        memory_mib: u32,
    ) -> EffectFuture<'a, Result<(), sw_kernel::EffectError>> {
        locked(&self.0.resized).insert(format!("{instance}/{name}"), memory_mib);
        Box::pin(async { Ok(()) })
    }
}

/// The four instances, the export directory once the daemon is open, what the composition
/// records, and the commands the row being checked names as read-only.
struct Observed<'w> {
    worlds: &'w Worlds,
    exports: Option<std::path::PathBuf>,
    record: &'w Record,
    read_only: &'static [(&'static str, &'static str)],
}

impl laws::World for Observed<'_> {
    async fn observe(&self) -> Value {
        let w = self.worlds;
        let files: Vec<String> = self
            .exports
            .iter()
            .flat_map(|dir| files(dir, dir))
            .collect();
        let r = self.record;
        json!({
            "local": held(&w.local, self.read_only),
            "fc": held(&w.fc, self.read_only),
            "bare": held(&w.bare, self.read_only),
            "plain": held(&w.plain, self.read_only),
            "exports": files,
            "adopted": *locked(&r.adopted),
            "imported": *locked(&r.imported),
            "built": *locked(&r.built),
            "resized": *locked(&r.resized),
        })
    }
}

/// A golden instance's lifecycle, recording each adoption.
struct Adopts(Arc<World>, Arc<Record>);

impl Lifecycle for Adopts {
    fn transition<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        self.0.transition(op, request)
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Lifecycle::reconcile(&*self.0, at, request)
    }

    fn adopt<'a>(
        &'a self,
        op: &'a OperationContext,
        resource: &'a str,
    ) -> EffectFuture<'a, Result<(), ProviderError>> {
        let adopted = self.0.adopt(op, resource);
        Box::pin(async move {
            adopted.await?;
            locked(&self.1.adopted).insert(format!("{} {resource}", self.0.id));
            Ok(())
        })
    }
}

/// A golden instance's captures, recording each import.
struct Imports(Arc<World>, Arc<Record>);

impl Captures for Imports {
    fn plan(&self, request: &CaptureRequest) -> Result<(), ProviderError> {
        Captures::plan(&*self.0, request)
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CaptureRequest,
    ) -> EffectFuture<'a, Result<CaptureReceipt, ProviderError>> {
        self.0.apply(op, request)
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a CaptureRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Captures::reconcile(&*self.0, at, request)
    }

    fn sealed(&self, capture: &Value) -> Option<sw_compute::CaptureId> {
        self.0.sealed(capture)
    }

    fn export<'a>(
        &'a self,
        op: &'a OperationContext,
        capture: &'a Value,
        into: &'a std::path::Path,
    ) -> EffectFuture<'a, Result<ExportedCapture, ProviderError>> {
        self.0.export(op, capture, into)
    }

    fn import<'a>(
        &'a self,
        op: &'a OperationContext,
        from: &'a std::path::Path,
    ) -> EffectFuture<'a, Result<ImportedCapture, ProviderError>> {
        let imported = self.0.import(op, from);
        Box::pin(async move {
            let imported = imported.await?;
            locked(&self.1.imported).insert(format!("{} {}", self.0.id, imported.from));
            Ok(imported)
        })
    }
}

/// The fc instance's lifecycle program, answering as the real one does for the database and
/// build stages: never reported in place. The build stage's effect, the frontend and MIS
/// built, is recorded; the database stage only validates the inherited copy.
struct Program2(Arc<World>, Arc<Record>);

impl Provisioner for Program2 {
    fn plan(&self, request: &LifecycleRequest) -> Result<Vec<Stage>, ProviderError> {
        Provisioner::plan(&*self.0, request)
    }

    fn run_stage<'a>(
        &'a self,
        op: &'a OperationContext,
        request: &'a LifecycleRequest,
        stage: Stage,
    ) -> EffectFuture<'a, Result<StageReport, ProviderError>> {
        let ran = self.0.run_stage(op, request, stage);
        Box::pin(async move {
            let report = ran.await?;
            if matches!(stage, Stage::Database | Stage::Build) {
                self.0
                    .held()
                    .placed
                    .remove(&(request.machine.clone(), stage.as_str().to_owned()));
            }
            if stage == Stage::Build {
                locked(&self.1.built).insert(request.machine.clone());
            }
            Ok(report)
        })
    }

    fn lookup_stage<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a LifecycleRequest,
        stage: Stage,
    ) -> EffectFuture<'a, Result<StageLookup, ProviderError>> {
        self.0.lookup_stage(at, request, stage)
    }

    fn delete<'a>(
        &'a self,
        op: &'a OperationContext,
        machine: &'a str,
        force: bool,
    ) -> EffectFuture<'a, Result<Deleted, ProviderError>> {
        self.0.delete(op, machine, force)
    }

    fn absent<'a>(&'a self, machine: &'a str) -> EffectFuture<'a, Result<bool, ProviderError>> {
        self.0.absent(machine)
    }
}

/// The family over `worlds` as `Worlds::compose` composes it, with each lifecycle, each
/// capture store and fc's program recording into `record`.
fn compose(worlds: &Worlds, record: &Arc<Record>) -> Composition {
    let mut composer = Composer::new();
    let mut local = Instance::new(
        InstanceId::new("local").expect("an ID"),
        &factory("test", ProviderClass::EvidenceOnly),
    );
    local.inventory = Some(worlds.local.clone());
    local.allocator = Some(worlds.local.clone());
    local.lifecycle = Some(Arc::new(Adopts(worlds.local.clone(), record.clone())));
    local.captures = Some(Arc::new(Imports(worlds.local.clone(), record.clone())));
    local.executor = Some(worlds.local.clone());
    let chain = sw_kernel::Chain::new(["swd", "firecracker"]).expect("a chain");
    let mut fc = Instance::new(
        InstanceId::new("fc").expect("an ID"),
        &factory("firecracker", ProviderClass::Authoritative { chain }),
    );
    fc.inventory = Some(worlds.fc.clone());
    fc.lifecycle = Some(Arc::new(Adopts(worlds.fc.clone(), record.clone())));
    fc.captures = Some(Arc::new(Imports(worlds.fc.clone(), record.clone())));
    fc.executor = Some(worlds.fc.clone());
    fc.ready = Some(worlds.fc.clone());
    let mut bare = Instance::new(
        InstanceId::new("bare").expect("an ID"),
        &factory("bare", ProviderClass::EvidenceOnly),
    );
    bare.ready = Some(worlds.bare.clone());
    let mut channelled = factory("plain", ProviderClass::EvidenceOnly);
    channelled.constraints.channel = true;
    let mut plain = Instance::new(InstanceId::new("plain").expect("an ID"), &channelled);
    plain.inventory = Some(worlds.plain.clone());
    plain.allocator = Some(worlds.plain.clone());
    plain.lifecycle = Some(Arc::new(Adopts(worlds.plain.clone(), record.clone())));
    let local_id = local.id.clone();
    let fc_id = fc.id.clone();
    composer.instance(local);
    composer.instance(fc);
    composer.instance(bare);
    composer.instance(plain);
    let program = Program {
        provisioner: Arc::new(Program2(worlds.fc.clone(), record.clone())),
        ready: Some(Arc::new(ProgramStep)),
    };
    let durability = DurabilityOptions {
        designated_reaper: true,
        provider_reap_qualifications: [(local_id, ProviderReapQualification::qualified())].into(),
        owner_liveness: Some(Arc::new(|_: &str, _: jiff::Timestamp| {
            sw_family_machines::reap::OwnerLiveness::Dead {
                last_heartbeat: Some(jiff::Timestamp::UNIX_EPOCH),
            }
        })),
        ..DurabilityOptions::default()
    };
    register_with_durability(
        &mut composer,
        &Settings {
            host: "gate".into(),
            idle_timeout: Some(jiff::SignedDuration::from_mins(30)),
            managed_guests: [fc_id.clone()].into(),
            idle_probe: BTreeSet::new(),
            programs: [(fc_id, program)].into(),
            profiles: Default::default(),
            channels: Some(Arc::new(Directories)),
            terminals: None,
            forwarder: None,
            resizer: Some(Arc::new(FakeResizer(record.clone()))),
            hostdir: None,
        },
        &ContextOptions::default(),
        &durability,
    )
    .expect("the family registers");
    composer.fold(sw_kernel::ViewDecl {
        fold: sw_kernel::FoldSpec {
            view: "claims".into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        capability: CapabilityName::new(sw_family_machines::service_verbs::ENSURE).expect("cap"),
        rows: "/claims".into(),
        updates: Vec::new(),
        resources: None,
        completeness: None,
        source: None,
        dynamic: Some(sw_kernel::DynamicFeed {
            rows: "/claims".into(),
            subjects: Some("/claim_subjects".into()),
            principal_capabilities: Vec::new(),
        }),
        index: Some("/object_key".into()),
        partition: Default::default(),
    });
    composer.compose(1).expect("the composition")
}

/// Every file under `dir`, by its path under `root`, with its size, except the store's
/// snapshot, whose bytes are the daemon's database, not the family's.
fn files(root: &std::path::Path, dir: &std::path::Path) -> Vec<String> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files(root, &path));
        } else if path.file_name().is_some_and(|n| n == "store.db") {
            found.push(format!(
                "{}",
                path.strip_prefix(root).unwrap_or(&path).display()
            ));
        } else {
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let name = path.strip_prefix(root).unwrap_or(&path).display();
            found.push(format!("{name} {size}"));
        }
    }
    found.sort();
    found
}

/// A verb's row, and how its world stands before it.
type Entry = (&'static str, fn() -> Row, fn(&Worlds));

fn one(arguments: Value) -> Row {
    Row::Write(vec![Case::new(arguments)])
}

fn as_it_is(_: &Worlds) {}

fn reconcile() -> Row {
    Row::Reconcile
}

/// A stage of a provision on fc.
fn stage() -> Row {
    Row::Write(vec![Case::new(
        json!({"machine": "fc/int-8", "operation": "provision", "branch": "INT-8"}),
    )])
}

fn stage_read() -> Row {
    Row::Read(vec![Case::new(
        json!({"machine": "fc/int-8", "operation": "provision", "branch": "INT-8"}),
    )])
}

/// The program stages whose interrupted histories name no instance. They resolve to the
/// host's instance, which in the golden world is `local`, whose lifecycle composes only the
/// machine stage, so lookup and effect alike refuse there (tests/recovery.json records it).
/// Their laws run over the histories naming `fc`, the golden world's instance with a
/// lifecycle program; tests/family.rs proves the histories as shipped on a host that runs
/// one.
const ON_FC: [&str; 3] = [
    "machine.stage.repositories.v1",
    "machine.stage.services.v1",
    "machine.stage.stack.v1",
];

fn seal() -> ChildOutcome {
    let read = json!({"checkpoint": {"operation": "op_x", "machine": "int-1", "instance": "local", "resource": "test/int-1", "capture": "capture-1", "boundary": "b", "state": "stopped"}});
    child(
        "seal",
        "machine.checkpoint.read.v1",
        TerminalKind::Succeeded,
        read,
    )
}

/// Why a composite's own effect leaves no trace: it composes its children's results.
const COMPOSES: &str = "a composite's own effect composes its settled children's results into \
    its own, which the kernel records; each child is a verb with its own row, run on the provider";

/// A lifecycle's children: the machine stage, the database stage and the start.
fn lifecycle_children() -> Vec<ChildOutcome> {
    vec![
        child(
            "machine",
            "machine.stage.machine.v1",
            TerminalKind::Succeeded,
            json!({"stage": {"stage": "machine", "ran": true, "result": {"machine": "int-9", "state": "running", "repositories": ["a"]}}}),
        ),
        child(
            "database",
            "machine.stage.database.v1",
            TerminalKind::Succeeded,
            json!({"stage": {"stage": "database", "ran": false, "result": {"repositories": ["b"], "provisioned": false}}}),
        ),
        child(
            "start",
            "machine.start.v1",
            TerminalKind::Succeeded,
            json!({"machine": {"changed": true, "state": "running"}}),
        ),
    ]
}

fn create() -> Row {
    let case = Case::new(json!({"machine": "fc/int-9", "branch": "INT-9", "offline": true}))
        .children(lifecycle_children())
        .in_receipt(COMPOSES);
    Row::Write(vec![case])
}

fn provision() -> Row {
    let case = Case::new(json!({"machine": "int-8", "instance": "fc"}))
        .children(lifecycle_children().split_off(1))
        .in_receipt(COMPOSES);
    Row::Write(vec![case])
}

fn refresh() -> Row {
    let children = vec![
        child(
            "stop",
            "machine.stop.v1",
            TerminalKind::Succeeded,
            json!({"machine": {"changed": true, "state": "stopped"}}),
        ),
        child(
            "checkpoint",
            "machine.checkpoint.v1",
            TerminalKind::Succeeded,
            json!({"machine": {"state": "stopped"}}),
        ),
        child(
            "repositories",
            "machine.stage.repositories.v1",
            TerminalKind::Succeeded,
            json!({"stage": {"stage": "repositories", "ran": true, "result": {"repositories": ["frontend"]}}}),
        ),
    ];
    let case = Case::new(json!({"machine": "fc/int-8", "refresh_db": true, "branch": "main"}))
        .children(children)
        .in_receipt(COMPOSES);
    Row::Write(vec![case])
}

fn revert() -> Row {
    let reverted = child(
        "revert",
        "machine.stage.revert.v1",
        TerminalKind::Succeeded,
        json!({"machine": {"state": "stopped"}}),
    );
    let case = Case::new(json!({"machine": "int-1"}))
        .children(vec![seal(), reverted])
        .in_receipt(COMPOSES);
    Row::Write(vec![case])
}

fn fork() -> Row {
    let made = child(
        "copy-a",
        "machine.create.v1",
        TerminalKind::Succeeded,
        json!({"machine": {"result": {"state": "running"}}}),
    );
    let identity = child(
        "identity-a",
        "machine.stage.identity.v1",
        TerminalKind::Succeeded,
        json!({"identity": {"machine": "test/a", "machine_id": "1"}}),
    );
    let retired = child(
        "retire",
        "machine.checkpoint.retire.v1",
        TerminalKind::Succeeded,
        json!({}),
    );
    let case = Case::new(json!({"machine": "int-1", "copies": ["a"]}))
        .children(vec![seal(), made, identity, retired])
        .in_receipt(COMPOSES);
    Row::Write(vec![case])
}

fn fc_scripted(w: &Worlds, script: Vec<(String, Reply)>) {
    w.fc.held().script = script;
}

/// Each verb that runs without the daemon, with its world.
const ENTRIES: &[Entry] = &[
    (
        "inventory.observe.v1",
        || Row::Read(vec![Case::new(json!({"instance": "fc"}))]),
        as_it_is,
    ),
    (
        "inventory.poll.v1",
        || {
            Row::Read(vec![
                Case::new(json!({"instance": "fc"}))
                    .varies(
                        "/done/output/_unchanged",
                        "zero-churn canonical hash skip marks the second identical read unchanged",
                    )
                    .varies(
                        "/done/native/unchanged",
                        "native receipt echoes the zero-churn unchanged flag",
                    ),
            ])
        },
        as_it_is,
    ),
    (
        "machine.adopt.v1",
        || one(json!({"machine": "firecracker/int-8"})),
        as_it_is,
    ),
    ("machine.revert.v1", revert, as_it_is),
    (
        "machine.checkpoint.retire.v1",
        || {
            Row::Write(vec![
                Case::new(json!({"checkpoint": "op_x"})).in_receipt(COMPOSES),
            ])
        },
        as_it_is,
    ),
    (
        "machine.stage.identity.v1",
        || {
            Row::Write(vec![
                Case::new(json!({"machine": "int-2"}))
                    .varies(
                        "/done/native/attempt",
                        "the answer names the call's attempt key, whose restart a rerun raises",
                    )
                    .varies("/done/output/identity/attempt", "and its output does too"),
            ])
        },
        |w| {
            w.local.held().script = vec![(
                "forge-identity".into(),
                ran("host-keys new\nmachine-id 0123abcd\nhostname int-2\n"),
            )];
        },
    ),
    ("machine.fork.v1", fork, as_it_is),
    (
        "machine.fork.undo.v1",
        || {
            Row::Write(vec![
                Case::new(
                    json!({"copies": ["a", "b"], "instance": "local", "compensates": "op_y"}),
                )
                .in_receipt(COMPOSES),
            ])
        },
        as_it_is,
    ),
    ("machine.create.v1", create, as_it_is),
    ("machine.exec.v1", || Row::NonReplayable, as_it_is),
    ("machine.forward.v1", || Row::NonReplayable, as_it_is),
    (
        "machine.url.v1",
        || Row::Read(vec![Case::new(json!({"machine": "int-2", "port": 3000}))]),
        as_it_is,
    ),
    ("machine.provision.v1", provision, as_it_is),
    ("machine.refresh.v1", refresh, as_it_is),
    ("machine.stage.base.v1", || Row::NonReplayable, as_it_is),
    ("machine.stage.build.v1", stage, as_it_is),
    ("machine.stage.database.v1", stage_read, as_it_is),
    ("machine.stage.companion.v1", stage, as_it_is),
    ("machine.stage.credentials.v1", stage, as_it_is),
    ("machine.checkpoint.v1", reconcile, as_it_is),
    ("machine.delete.v1", reconcile, as_it_is),
    ("machine.service.ensure.v1", reconcile, as_it_is),
    (
        "machine.service.inspect.v1",
        || {
            Row::Read(vec![Case::new(
                json!({"machine": "local/int-2", "slot": "web"}),
            )])
        },
        |w| {
            w.local.held().script = vec![(
                "sw-svc".into(),
                ran(
                    r#"{"ok":true,"state":"absent","alive":false,"boot_id":"b1","supervision_backend":"setsid","capabilities":{"offline_boot":false,"memory_ceiling":false,"auto_restart":false}}"#,
                ),
            )];
        },
    ),
    ("machine.service.stop.v1", reconcile, as_it_is),
    ("machine.stage.machine.v1", reconcile, as_it_is),
    ("machine.stage.repositories.v1", reconcile, as_it_is),
    ("machine.stage.retire.v1", reconcile, as_it_is),
    ("machine.stage.revert.v1", reconcile, as_it_is),
    ("machine.stage.services.v1", reconcile, as_it_is),
    ("machine.stage.stack.v1", reconcile, as_it_is),
    ("machine.start.v1", reconcile, as_it_is),
    ("machine.stop.v1", reconcile, as_it_is),
    (
        "readiness.check.machine.v1",
        || Row::Read(vec![Case::new(json!({"instance": "fc"}))]),
        |w| {
            w.fc.held().holding = ["fc-runtime".to_owned(), "fc-disk".to_owned()].into();
        },
    ),
    (
        "facts.observe.v1",
        || Row::Read(vec![Case::new(json!({"machine": "firecracker/int-8"}))]),
        |w| {
            fc_scripted(w, vec![("sw-facts".into(), ran(&facts_document()))]);
        },
    ),
    (
        "diagnosis.network.v1",
        || Row::Read(vec![Case::new(json!({"machine": "fc/int-8"}))]),
        as_it_is,
    ),
    (
        "build.plan.v1",
        || {
            Row::Read(vec![Case::new(
                json!({"machine": "fc/int-8", "component": "api", "offline": true, "only": true}),
            )])
        },
        |w| {
            let document = json!({"schema": "sw.build-plan/1", "missing": ["jdk"], "limits": {"cpus": 4}, "steps": [{"component": "api", "reason": "changed"}]});
            fc_scripted(w, vec![("--plan".into(), ran(&document.to_string()))]);
        },
    ),
    (
        "build.records.observe.v1",
        || Row::Read(vec![Case::new(json!({"machine": "fc/int-8"}))]),
        |w| {
            let builds = json!({"records": [{"name": "api", "class": "maven", "exit_code": 1, "failure": "compile", "reason": "x", "log_tail": "...", "log": "/l"}]});
            fc_scripted(
                w,
                vec![("sw-build-records".into(), ran(&builds.to_string()))],
            );
        },
    ),
    (
        "build.run.v1",
        || {
            one(
                json!({"machine": "fc/int-8", "component": "api", "repository": "services/api", "offline": true}),
            )
        },
        |w| {
            let builds = json!({"records": [{"name": "api", "failure": ""}]});
            fc_scripted(
                w,
                vec![
                    ("rev-parse".into(), ran("abc123\n")),
                    ("status --porcelain".into(), ran(" M a\0?? b\0")),
                    ("sw-build-records".into(), ran(&builds.to_string())),
                    ("sw-build-run api".into(), ran("built\n")),
                ],
            );
        },
    ),
    (
        "test.run.v1",
        || {
            one(
                json!({"machine": "fc/int-8", "repository": "frontend", "script": "test", "args": ["--run"]}),
            )
        },
        |w| {
            fc_scripted(
                w,
                vec![
                    ("rev-parse".into(), ran("abc123\n")),
                    ("status --porcelain".into(), ran("")),
                    ("sw-test".into(), ran("ok\n")),
                ],
            );
        },
    ),
    (
        "machine.resize.v1",
        || {
            Row::Write(vec![Case::new(
                json!({"machine": "test/int-1", "memory_mib": 8192}),
            )])
        },
        as_it_is,
    ),
    (
        "machine.transfer.plan.v1",
        || {
            Row::Read(vec![Case::new(json!({
                "machine": "local/int-2",
                "direction": "upload",
                "remote_path": "dist/app.bin",
                "publish_mode": "stage_only"
            }))])
        },
        as_it_is,
    ),
    (
        "machine.transfer.v1",
        || {
            Row::Write(vec![
                Case::new(json!({
                    "machine": "local/int-2",
                    "direction": "upload",
                    "local_path": "relative-refused.bin",
                    "remote_path": "dist/app.bin"
                }))
                .refuses("relative local_path is refused before touching any guest")
                .in_receipt("refusal is deterministic and leaves the world unchanged"),
            ])
        },
        as_it_is,
    ),
    (
        "machine.transfer.resume.v1",
        || {
            Row::Write(vec![
                Case::new(json!({
                    "transfer_id": "tx_01TEST",
                    "machine": "local/int-2",
                    "expected_generation": 999,
                    "remote_path": "dist/app.bin",
                    "expected_size_bytes": 16,
                    "expected_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                }))
                .refuses("stale machine generation is refused before touching any guest")
                .in_receipt("generation refusal is deterministic"),
            ])
        },
        as_it_is,
    ),
];

const EMULATOR_READ: &[(&str, &str)] = &[(
    r#"
uid=$(id -u)
for file in \
    /run/somewhere/emulators.json \
    "${XDG_RUNTIME_DIR:+$XDG_RUNTIME_DIR/somewhere-emulators.json}" \
    "${XDG_RUNTIME_DIR:+$XDG_RUNTIME_DIR/emulators.json}" \
    "$HOME/.local/state/somewhere/emulators.json" \
    /tmp/somewhere-emulators.json
do
    case "$file" in
        /*) ;;
        *) continue ;;
    esac
    if test -f "$file" && test ! -L "$file" && test -r "$file"; then
        if [ "$file" = /tmp/somewhere-emulators.json ]; then
            owner=$(stat -c %u "$file" 2>/dev/null || stat -f %u "$file" 2>/dev/null || echo "")
            [ "$owner" = "$uid" ] || continue
        fi
        head -c 32769 "$file"
        exit 0
    fi
done
"#,
    "only checks the guest state file and reads a bounded prefix",
)];

/// The commands a read runs in a guest that change nothing, by the read, each with why.
const READ_ONLY: &[(&str, &[(&str, &str)])] = &[
    ("inventory.observe.v1", EMULATOR_READ),
    ("inventory.poll.v1", EMULATOR_READ),
    (
        "facts.observe.v1",
        &[("sw-facts", "prints the guest's session facts")],
    ),
    (
        "build.plan.v1",
        &[(
            "sw-build-plan",
            "prints the build's plan and builds nothing",
        )],
    ),
    (
        "build.records.observe.v1",
        &[("sw-build-records", "prints the guest's build records")],
    ),
    (
        "machine.service.ensure.v1",
        &[(
            "sw-svc",
            "reconcile runs read-only inspect on the slot handle",
        )],
    ),
    (
        "machine.service.inspect.v1",
        &[(
            "sw-svc",
            "reads the service slot handle without mutating it",
        )],
    ),
    (
        "machine.service.ready.v1",
        &[("echo ok", "runs the declared read-only readiness probe")],
    ),
    (
        "machine.service.stop.v1",
        &[(
            "sw-svc",
            "reconcile runs read-only inspect on the slot handle",
        )],
    ),
];

fn read_only(name: &str) -> &'static [(&'static str, &'static str)] {
    READ_ONLY
        .iter()
        .find(|(verb, _)| *verb == name)
        .map_or(&[], |(_, commands)| commands)
}

/// The verbs that read the daemon, run last over one daemon.
const WITH_THE_DAEMON: [&str; 6] = [
    "machine.checkpoint.read.v1",
    "machine.checkpoint.export.v1",
    "machine.checkpoint.import.v1",
    "machine.idle-sweep.v1",
    sw_family_machines::reap::REAP,
    "machine.service.ready.v1",
];

/// Submits `capability` with `arguments` and waits for it to succeed.
async fn settled(daemon: &Daemon, key: &str, capability: &str, arguments: Value) -> OperationId {
    let intent = Intent {
        principal: "example@gate".parse::<Principal>().expect("a principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("a key"),
        capability: CapabilityName::new(capability).expect("a name"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    };
    let Submitted::Accepted { operation, .. } = daemon.submit(intent).await.expect("submitted")
    else {
        panic!("{key} was not accepted");
    };
    // The driver settles it on its own workers; this task only yields to them.
    for _ in 0..1_000_000 {
        let read = daemon
            .operation(operation)
            .await
            .expect("a read")
            .expect("recorded");
        if read.record.settled() {
            assert_eq!(
                read.record.state,
                OperationState::Settled(Terminal::Succeeded),
                "{key}"
            );
            return operation;
        }
        tokio::task::yield_now().await;
    }
    panic!("{key} never settled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_registered_verb_keeps_its_class() {
    let registered = Worlds::new().compose();
    let names = golden::family(&registered)
        .into_iter()
        .map(|d| d.name.to_string())
        .collect::<Vec<_>>();
    let mut table = Table::new(
        "family-machines",
        names.iter().map(String::as_str),
        ENTRIES
            .iter()
            .map(|(name, ..)| *name)
            .chain(WITH_THE_DAEMON),
    );

    // Each verb in a world of its own.
    for (name, row, set) in ENTRIES {
        let worlds = Worlds::new();
        set(&worlds);
        let record = Arc::new(Record::default());
        let composition = compose(&worlds, &record);
        let observed = Observed {
            worlds: &worlds,
            exports: None,
            record: &record,
            read_only: read_only(name),
        };
        let mut decl = (**composition
            .registry
            .get(&CapabilityName::new(*name).expect("a name"))
            .unwrap_or_else(|| panic!("{name} is registered")))
        .clone();
        if ON_FC.contains(name) {
            for history in &mut decl.recovery.histories {
                history.arguments["instance"] = json!("fc");
            }
        }
        table.check(&observed, &decl, &row()).await;
        if ON_FC.contains(name) {
            table.note(
                name,
                "checked over its shipped histories edited to name fc, not as shipped",
            );
        }
    }

    // The daemon's: two seals made through the driver, then the reads, the export, the
    // import of what it wrote and the sweep.
    let worlds = Worlds::new();
    let record = Arc::new(Record::default());
    let composition = compose(&worlds, &record);
    let dir = tempfile::tempdir().expect("a directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-07T09:00:00Z".parse().expect("an instant"),
    ));
    let Started { daemon, thread, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(5)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    let checkpoint = settled(
        &daemon,
        "checkpoint-1",
        "machine.checkpoint.v1",
        json!({"machine": "test/int-1", "instance": "local", "resource_generation": 1}),
    )
    .await
    .to_string();
    let exports = dir.path().join("exports");
    std::fs::create_dir_all(&exports).expect("the exports directory");
    let into = exports.display().to_string();
    {
        let mut held = worlds.local.held();
        held.machines.insert("reap-1".into(), ("running".into(), 1));
        held.metadata.insert(
            "reap-1".into(),
            BTreeMap::from([
                ("sw.managed".into(), "true".into()),
                ("sw.owner_daemon".into(), "dmn_owner".into()),
                ("sw.account_scope".into(), "sha256:scope-a".into()),
                ("sw.lease_until".into(), "2026-11-07T08:00:00Z".into()),
                ("sw.reap_action".into(), "delete".into()),
            ]),
        );
        held.script = vec![(
            "sw-svc".into(),
            ran(
                r#"{"ok":true,"action":"started","invocation_id":"inv_1","launch_key":"lk_1","request_id":"req_1","boot_id":"b1","fence":1,"alive":true,"pid":42,"pgid":42,"start_time":"10","supervision_backend":"setsid","capabilities":{"offline_boot":false,"memory_ceiling":false,"auto_restart":false}}"#,
            ),
        )];
    }
    let _ = settled(
        &daemon,
        "ensure-web-for-ready",
        sw_family_machines::service_verbs::ENSURE,
        json!({
            "machine": "local/int-2",
            "slot": "web",
            "argv": ["sh", "-c", "sleep 60"],
            "ready_argv": ["sh", "-c", "echo ok"]
        }),
    )
    .await;
    worlds.local.held().script = vec![("echo ok".into(), ran(r#"{"ok":true}"#))];
    worlds.local.held().ran.clear();

    let rows = [
        (
            "machine.checkpoint.read.v1",
            Row::Read(vec![
                Case::new(json!({"machine": "test/int-1"})),
                Case::new(json!({"checkpoint": checkpoint})),
            ]),
        ),
        (
            "machine.checkpoint.export.v1",
            Row::Write(vec![
                Case::new(json!({"checkpoint": checkpoint, "directory": into}))
                    .varies(
                        "/done/native/found",
                        "a rerun finds the export the first run wrote",
                    )
                    .varies("/done/output/export/found", "and says so"),
            ]),
        ),
        (
            "machine.checkpoint.import.v1",
            one(json!({"export": format!("{into}/{checkpoint}")})),
        ),
        (
            "machine.idle-sweep.v1",
            Row::Read(vec![Case::new(json!({"instance": "local"}))]),
        ),
        (
            sw_family_machines::reap::REAP,
            Row::Write(vec![
                Case::new(json!({
                    "machine": "test/reap-1",
                    "owner_daemon": "dmn_owner",
                    "lease_until": "2026-11-07T08:00:00Z",
                    "reap_action": "delete",
                    "account_scope": "sha256:scope-a",
                    "resource_generation": 1
                }))
                .varies(
                    "/done/output/changed",
                    "a rerun finds the orphan already absent",
                )
                .varies(
                    "/done/output/already_absent",
                    "a rerun reports already_absent=true",
                )
                .varies("/done/native/changed", "and its native record does too")
                .varies(
                    "/done/native/already_absent",
                    "and its native record reports already_absent=true",
                )
                .varies("/done/summary", "summary notes already absent on rerun"),
            ]),
        ),
        (
            "machine.service.ready.v1",
            Row::Read(vec![Case::new(json!({
                "machine": "local/int-2",
                "slot": "web",
                "argv": ["sh", "-c", "echo ok"]
            }))]),
        ),
    ];
    for (name, row) in &rows {
        let decl = composition
            .registry
            .get(&CapabilityName::new(*name).expect("a name"))
            .unwrap_or_else(|| panic!("{name} is registered"));
        let observed = Observed {
            worlds: &worlds,
            exports: Some(exports.clone()),
            record: &record,
            read_only: read_only(name),
        };
        table.check(&observed, decl, row).await;
    }
    daemon.stop();
    thread.join().expect("the driver ends");
    match table.finish() {
        Ok(report) => eprintln!("{report}"),
        Err(failure) => panic!("{failure}"),
    }
}

/// F194: the build stage builds the frontend and MIS in the guest, so it is declared an
/// idempotent write and keeps that law: run again as the kernel runs it, the world after two
/// runs is the world after one, and the first run left its build.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_build_stage_is_an_idempotent_write_and_keeps_its_law() {
    let worlds = Worlds::new();
    let record = Arc::new(Record::default());
    let composition = compose(&worlds, &record);
    let decl = composition
        .registry
        .get(&CapabilityName::new("machine.stage.build.v1").expect("a name"))
        .expect("the build stage is registered");
    let observed = Observed {
        worlds: &worlds,
        exports: None,
        record: &record,
        read_only: &[],
    };
    let verdict = laws::check(&observed, decl, &stage()).await;
    assert!(
        matches!(verdict, laws::Verdict::Holds { .. }),
        "{verdict:?}"
    );
}

#[test]
fn machine_forward_declares_interruptible_so_cancel_closes_listener() {
    let worlds = Worlds::new();
    let record = Arc::new(Record::default());
    let composition = compose(&worlds, &record);
    let decl = composition
        .registry
        .get(&CapabilityName::new("machine.forward.v1").expect("a name"))
        .expect("machine.forward.v1 is registered");
    assert!(
        decl.interruptible,
        "machine.forward.v1 must be interruptible so cancel immediately drops Forward::run"
    );
}
