//! Stateful property tests (SplitMix64 + delta-shrinking state-machine runner) for
//! multi-context bundle lifecycle invariants:
//! - Context-scoped `stop_in_context` and `release_start_in_context` never touch sibling
//!   contexts' running processes or persisted Generation pins.
//! - Concurrent `Start` while `UpgradeGuard` is held is always refused with `SW_MODULE_STATE`.
//! - Provider hot-upgrade from `ctx` is refused with `SW_MODULE_STATE` whenever any sibling
//!   context has a running process for that bundle.
//! - Reloading the persisted context-generations snapshot from disk always matches the live
//!   `(bundle, ContextId) -> Digest` map.
//! - A daemon that starts next moves every pin that followed `.current` and no pin that was held,
//!   whatever `.current` it finds and whatever was recorded for the bundle's other Contexts.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, PoisonError};

use serde_json::json;
use sw_bundle::Forbidden;
use sw_compute::{
    Clock, Deps, InstanceConfig, InstanceId, InstanceRegistry, ProviderKind, SystemClock,
};
use sw_core::DaemonSlot;
use sw_digest::{Bundle as BundleKind, Digest};
use sw_kernel::{ContextId, OperationId, reason};

use crate::Settings;
use crate::confine::Confine;
use crate::generation_pins::{load_context_generations, load_pins_following};
use crate::host::Process;
use crate::installed::Installed;
use crate::lifecycle_ext::UpgradeGuard;
use crate::modules::{Modules, ProcessKey, Running};
use crate::roles::Roles;
use crate::scope::Ceilings;

#[derive(Clone, Copy)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn choose_index(&mut self, len: usize) -> usize {
        (self.next_u64() as usize) % len
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum BundleChoice {
    Alpha,
    Beta,
}

impl BundleChoice {
    const ALL: [Self; 2] = [Self::Alpha, Self::Beta];

    fn id(self) -> &'static str {
        match self {
            Self::Alpha => "bundle-alpha",
            Self::Beta => "bundle-beta",
        }
    }

    fn kind(self) -> &'static str {
        match self {
            Self::Alpha => "alpha",
            Self::Beta => "beta",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CtxChoice {
    Default,
    Personal,
    Work,
}

impl CtxChoice {
    const ALL: [Self; 3] = [Self::Default, Self::Personal, Self::Work];

    fn context_id(self) -> ContextId {
        match self {
            Self::Default => ContextId::default(),
            Self::Personal => "personal".parse().expect("personal"),
            Self::Work => "work".parse().expect("work"),
        }
    }
}

#[derive(Debug, Clone)]
enum Cmd {
    Start {
        bundle: BundleChoice,
        ctx: CtxChoice,
        gen_idx: usize,
    },
    StopInContext {
        bundle: BundleChoice,
        ctx: CtxChoice,
    },
    ReleaseStartInContext {
        bundle: BundleChoice,
        ctx: CtxChoice,
        target_ctx: CtxChoice,
    },
    BeginUpgrade {
        bundle: BundleChoice,
    },
    EndUpgrade {
        bundle: BundleChoice,
    },
    CheckUpgrade {
        bundle: BundleChoice,
        target_ctx: CtxChoice,
    },
    ReloadSnapshotFromDisk,
    /// Another Generation becomes the bundle's `.current`, as a cold start after an install does.
    SetCurrent {
        bundle: BundleChoice,
        gen_idx: usize,
    },
    /// What a daemon that starts now would restore. `None` is a missing or broken `.current`.
    CheckNextStart {
        current: [Option<usize>; 2],
    },
}

fn gen_bundle(rng: &mut SplitMix64) -> BundleChoice {
    BundleChoice::ALL[rng.choose_index(BundleChoice::ALL.len())]
}

fn gen_ctx(rng: &mut SplitMix64) -> CtxChoice {
    CtxChoice::ALL[rng.choose_index(CtxChoice::ALL.len())]
}

fn gen_cmd(rng: &mut SplitMix64) -> Cmd {
    match rng.choose_index(9) {
        0 => Cmd::Start {
            bundle: gen_bundle(rng),
            ctx: gen_ctx(rng),
            gen_idx: rng.choose_index(2),
        },
        1 => Cmd::StopInContext {
            bundle: gen_bundle(rng),
            ctx: gen_ctx(rng),
        },
        2 => Cmd::ReleaseStartInContext {
            bundle: gen_bundle(rng),
            ctx: gen_ctx(rng),
            target_ctx: gen_ctx(rng),
        },
        3 => Cmd::BeginUpgrade {
            bundle: gen_bundle(rng),
        },
        4 => Cmd::EndUpgrade {
            bundle: gen_bundle(rng),
        },
        5 => Cmd::CheckUpgrade {
            bundle: gen_bundle(rng),
            target_ctx: gen_ctx(rng),
        },
        6 => Cmd::SetCurrent {
            bundle: gen_bundle(rng),
            gen_idx: rng.choose_index(2),
        },
        7 => Cmd::CheckNextStart {
            current: [(); 2].map(|()| [None, Some(0), Some(1)][rng.choose_index(3)]),
        },
        _ => Cmd::ReloadSnapshotFromDisk,
    }
}

fn gen_cmds(rng: &mut SplitMix64) -> Vec<Cmd> {
    let len = 1 + rng.choose_index(40);
    (0..len).map(|_| gen_cmd(rng)).collect()
}

fn write_bundle_gen(dir: &Path, bundle: BundleChoice, gen_idx: usize) -> Installed {
    use std::os::unix::fs::PermissionsExt;

    let cfg_schema = json!({"type": "object"});
    let cfg_digest = sw_digest::digest::<sw_digest::Schema>(&cfg_schema.to_string())
        .expect("digest")
        .to_string();
    let version = if gen_idx == 0 { "1.0.0" } else { "2.0.0" };
    let manifest_json = json!({
        "bundle": bundle.id(),
        "version": version,
        "publisher": "somewhere",
        "host": "subprocess",
        "host_protocol": {"min": 2, "max": 2},
        "platforms": ["any"],
        "configuration": cfg_digest,
        "secrets": [],
        "devices": [],
        "permissions": [],
        "network": [],
        "optional": [],
        "requires": [],
        "limits": {"in_flight": 1},
        "provider": {
            "kind": bundle.kind(),
            "configuration": cfg_digest,
            "verbs": ["inventory"],
            "constraints": {
                "architectures": ["amd64"],
                "isolation": "container",
                "persistence": "persistent",
                "allocation": "allocate"
            },
            "class": "evidence_only",
            "ready": [],
            "sockets": [],
            "narrowing": {},
            "sealed": {"pointers": [], "pattern": "."}
        },
        "provides": []
    });
    let schemas_json = json!({ cfg_digest: cfg_schema });
    let exec_bytes = format!("#!/bin/sh\n# {} gen {gen_idx}\nexit 0\n", bundle.id());
    let exec_hex: String = <sha2::Sha256 as sha2::Digest>::digest(exec_bytes.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    std::fs::create_dir_all(dir).expect("gen dir");
    std::fs::write(dir.join("manifest.json"), manifest_json.to_string()).expect("manifest");
    std::fs::write(dir.join("schemas.json"), schemas_json.to_string()).expect("schemas");
    let executable = dir.join(bundle.id());
    std::fs::write(&executable, exec_bytes).expect("write exe");
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    std::fs::write(
        dir.join("install.json"),
        json!({
            "executable": bundle.id(),
            "executable_sha256": exec_hex,
            "trust": "trusted"
        })
        .to_string(),
    )
    .expect("install");
    crate::installed::read(dir).expect("read installed")
}

struct SharedBundles {
    _dir: tempfile::TempDir,
    bundles_dir: std::path::PathBuf,
    installed_vec: Vec<Installed>,
    installed_map: BTreeMap<(BundleChoice, usize), Installed>,
    active_generations: BTreeMap<String, Digest<BundleKind>>,
}

impl SharedBundles {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("sw-ext-bundles-")
            .tempdir_in("/tmp")
            .expect("tempdir");
        let bundles_dir = dir.path().join("bundles");
        let alt_dir = dir.path().join("alt-bundles");
        std::fs::create_dir_all(&bundles_dir).expect("bundles");
        std::fs::create_dir_all(&alt_dir).expect("alt-bundles");

        let mut installed_vec = Vec::new();
        let mut installed_map = BTreeMap::new();
        let mut active_generations = BTreeMap::new();

        for bundle in BundleChoice::ALL {
            let gen0 = write_bundle_gen(&bundles_dir.join(bundle.id()), bundle, 0);
            let gen1 = write_bundle_gen(&alt_dir.join(bundle.id()), bundle, 1);
            active_generations.insert(bundle.id().to_owned(), gen0.generation);
            installed_vec.push(gen0.clone());
            installed_vec.push(gen1.clone());
            installed_map.insert((bundle, 0), gen0);
            installed_map.insert((bundle, 1), gen1);
        }

        Self {
            _dir: dir,
            bundles_dir,
            installed_vec,
            installed_map,
            active_generations,
        }
    }
}

struct Fixture {
    modules: Arc<Modules>,
    work_dir: std::path::PathBuf,
}

fn build_fixture(root: &Path, shared: &SharedBundles) -> Fixture {
    let work_dir = root.join("work");
    let state_dir = root.join("state");
    let config_dir = root.join("config");
    std::fs::create_dir_all(&work_dir).expect("work");
    std::fs::create_dir_all(&state_dir).expect("state");
    std::fs::create_dir_all(&config_dir).expect("config");

    let providers = crate::provider::providers(
        &shared.bundles_dir,
        Forbidden::default(),
        &Ceilings::default(),
    );
    for bundle in BundleChoice::ALL {
        for ctx in CtxChoice::ALL {
            let id_str = format!("{}-{:?}", bundle.kind(), ctx).to_ascii_lowercase();
            providers.bind_instance_context(
                InstanceId::new(id_str).expect("instance id"),
                ctx.context_id(),
            );
        }
    }

    // Configure every (bundle, context) provider session so start/upgrade checks target
    // lifecycle state & upgrade guards cleanly.
    let mut registry = InstanceRegistry::new();
    for fac in providers.factories() {
        registry.register(fac).expect("register routing factory");
    }
    let deps = Deps::clock(Arc::new(SystemClock));
    for bundle in BundleChoice::ALL {
        for ctx in CtxChoice::ALL {
            let id_str = format!("{}-{:?}", bundle.kind(), ctx).to_ascii_lowercase();
            let _ = providers.ensure_session_in(bundle.id(), &ctx.context_id());
            registry
                .configure(
                    &InstanceConfig {
                        id: InstanceId::new(id_str).expect("instance id"),
                        kind: ProviderKind::new(bundle.kind()).expect("kind"),
                        configuration: json!({}),
                    },
                    &deps,
                )
                .expect("configure per-context session");
        }
    }

    let settings = Settings {
        installed: shared.bundles_dir.clone(),
        compiled: Vec::new(),
        work: work_dir.clone(),
        now: Arc::new(|| SystemClock.now()),
        kill_group: Arc::new(|_| {}),
        brokering: None,
        confine: Confine {
            state: state_dir.clone(),
            socket: state_dir.join("sw.sock"),
            config: config_dir,
            runtime: None,
            sockets: Vec::new(),
        },
        providers,
        ceilings: Ceilings::default(),
        claim_types: None,
    };

    let modules = Modules::new_with_runtime(
        settings,
        shared.installed_vec.clone(),
        shared.active_generations.clone(),
        BTreeMap::new(),
        BTreeMap::new(),
        Roles::default(),
        Vec::new(),
        DaemonSlot::default(),
    )
    .expect("new_with_runtime");

    Fixture { modules, work_dir }
}

#[derive(Default)]
struct Model {
    /// Currently running `(bundle, ctx) -> (digest, start_op)`
    running: BTreeMap<(BundleChoice, CtxChoice), (Digest<BundleKind>, OperationId)>,
    /// Persisted / live `(bundle, ctx) -> digest`
    generations: BTreeMap<(String, ContextId), Digest<BundleKind>>,
    /// The pins that follow `.current`; the others are held.
    followed: std::collections::BTreeSet<(String, ContextId)>,
    /// Each bundle's `.current` Generation, where it is not the first.
    current: BTreeMap<BundleChoice, usize>,
    /// Active RAII UpgradeGuards per bundle
    upgrading: BTreeMap<BundleChoice, UpgradeGuard>,
    next_op_seq: u128,
}

fn check_eq<T: PartialEq + std::fmt::Debug>(
    actual: T,
    expected: T,
    ctx: &str,
) -> Result<(), String> {
    if actual != expected {
        return Err(format!("{ctx}: {actual:?} != {expected:?}"));
    }
    Ok(())
}

fn check_step(modules: &Modules, model: &Model, work_dir: &Path) -> Result<(), String> {
    let actual_running: BTreeMap<(String, ContextId), (Digest<BundleKind>, OperationId)> = {
        let offered = modules.offered_read();
        let running = modules
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        running
            .iter()
            .map(|(k, r)| {
                let bundle = offered
                    .get(&k.digest)
                    .map(|o| o.manifest.id().to_owned())
                    .expect("running digest must be offered");
                let ctx = k.context.clone().expect("context-isolated key");
                let Running::Process(p) = r else {
                    panic!("unexpected compiled entry");
                };
                ((bundle, ctx), (k.digest, p.start))
            })
            .collect()
    };
    let expected_running: BTreeMap<(String, ContextId), (Digest<BundleKind>, OperationId)> = model
        .running
        .iter()
        .map(|((b, c), v)| ((b.id().to_owned(), c.context_id()), *v))
        .collect();
    check_eq(actual_running, expected_running, "running")?;
    check_eq(
        &load_context_generations(work_dir),
        &model.generations,
        "disk snapshot",
    )?;

    for bundle in BundleChoice::ALL {
        for ctx in CtxChoice::ALL {
            let cid = ctx.context_id();
            let live = modules.context_generation(bundle.id(), &cid);
            let expected = model
                .generations
                .get(&(bundle.id().to_owned(), cid))
                .copied();
            check_eq(live, expected, "live context_generation")?;
        }
        check_eq(
            modules.is_upgrading_bundle(bundle.id()),
            model.upgrading.contains_key(&bundle),
            "is_upgrading_bundle",
        )?;
    }
    Ok(())
}

async fn run_trace(cmds: &[Cmd], shared: &SharedBundles) -> Result<(), String> {
    let dir = tempfile::Builder::new()
        .prefix("sw-ext-proptest-")
        .tempdir_in("/tmp")
        .expect("tempdir");
    let fixture = build_fixture(dir.path(), shared);
    let mut model = Model::default();

    check_step(&fixture.modules, &model, &fixture.work_dir)?;

    for cmd in cmds {
        match *cmd {
            Cmd::Start {
                bundle,
                ctx,
                gen_idx,
            } => {
                let inst = shared
                    .installed_map
                    .get(&(bundle, gen_idx))
                    .expect("installed")
                    .clone();
                let cid = ctx.context_id();
                let already_running_same_digest = model
                    .running
                    .get(&(bundle, ctx))
                    .is_some_and(|(d, _)| *d == inst.generation);

                if already_running_same_digest {
                    // Matches `start_with_reload` (`startup.rs:150`): starting an already-running
                    // `(bundle, ctx, digest)` returns idempotently before `guard_provider_start`,
                    // even while `UpgradeGuard` is held for `bundle`.
                    model.next_op_seq += 1;
                    let op = OperationId::from_parts(SystemClock.now(), model.next_op_seq);
                    let offer = fixture
                        .modules
                        .offered_read()
                        .get(&inst.generation)
                        .expect("offer")
                        .clone();
                    let (started_digest, _, _) = fixture
                        .modules
                        .start_with_reload(inst.generation, offer, op, &cid, None, false)
                        .await
                        .map_err(|e| format!("idempotent start_with_reload failed: {e:?}"))?;
                    check_eq(started_digest, inst.generation, "started_digest")?;
                } else {
                    let guard_res = fixture.modules.guard_provider_start(&inst, &cid);

                    if model.upgrading.contains_key(&bundle) {
                        let err = guard_res
                            .err()
                            .ok_or("start while UpgradeGuard held must fail")?;
                        check_eq(err.reason, reason::SW_MODULE_STATE, "start upgrade guard")?;

                        model.next_op_seq += 1;
                        let op = OperationId::from_parts(SystemClock.now(), model.next_op_seq);
                        let proc_stub = Process::test_stub(op, fixture.work_dir.join("noop"));
                        let key = ProcessKey::scoped(inst.generation, cid.clone(), None);
                        let offer = fixture
                            .modules
                            .offered_read()
                            .get(&inst.generation)
                            .expect("offer")
                            .clone();
                        let commit_err = fixture
                            .modules
                            .commit_installed(key, &offer, proc_stub, None)
                            .err()
                            .ok_or("commit_installed while UpgradeGuard held must fail")?;
                        check_eq(
                            commit_err.reason,
                            reason::SW_MODULE_STATE,
                            "commit_installed guard",
                        )?;
                    } else {
                        guard_res.map_err(|e| format!("unexpected start refusal: {e:?}"))?;
                        if !model.running.contains_key(&(bundle, ctx)) {
                            model.next_op_seq += 1;
                            let op = OperationId::from_parts(SystemClock.now(), model.next_op_seq);
                            let proc_stub =
                                Process::test_stub(op, fixture.work_dir.join(format!("op-{op}")));
                            let key = ProcessKey::scoped(inst.generation, cid.clone(), None);
                            let offer = fixture
                                .modules
                                .offered_read()
                                .get(&inst.generation)
                                .expect("offer")
                                .clone();
                            let committed = fixture
                                .modules
                                .commit_installed(key, &offer, proc_stub, None)
                                .map_err(|e| format!("commit_installed failed: {e:?}"))?;
                            check_eq(committed, true, "commit_installed inserted")?;
                            model.running.insert((bundle, ctx), (inst.generation, op));
                            let pin = (bundle.id().to_owned(), cid);
                            let current = model.current.get(&bundle).copied().unwrap_or(0);
                            let before = model.generations.insert(pin.clone(), inst.generation);
                            // Starting the pinned Generation again leaves the pin as it stood.
                            if before != Some(inst.generation) {
                                if current == gen_idx {
                                    model.followed.insert(pin);
                                } else {
                                    model.followed.remove(&pin);
                                }
                            }
                        }
                    }
                }
            }
            Cmd::StopInContext { bundle, ctx } => {
                let cid = ctx.context_id();
                let state = fixture.modules.stop_in_context(bundle.id(), &cid).await;
                model.running.remove(&(bundle, ctx));
                let pin = (bundle.id().to_owned(), cid);
                model.generations.remove(&pin);
                model.followed.remove(&pin);
                let any_sibling = CtxChoice::ALL
                    .iter()
                    .any(|c| model.running.contains_key(&(bundle, *c)));
                check_eq(
                    state,
                    if any_sibling { "ready" } else { "stopped" },
                    "stop_in_context",
                )?;
            }
            Cmd::ReleaseStartInContext {
                bundle,
                ctx,
                target_ctx,
            } => {
                let cid = ctx.context_id();
                if let Some(&(_, op)) = model.running.get(&(bundle, target_ctx)) {
                    fixture
                        .modules
                        .release_start_in_context(bundle.id(), &cid, op)
                        .await;
                    if ctx == target_ctx {
                        model.running.remove(&(bundle, target_ctx));
                    }
                }
            }
            Cmd::BeginUpgrade { bundle } => {
                let res = fixture.modules.begin_provider_upgrade(bundle.id());
                if let std::collections::btree_map::Entry::Vacant(e) = model.upgrading.entry(bundle)
                {
                    let guard = res.map_err(|e| format!("begin_provider_upgrade failed: {e:?}"))?;
                    e.insert(guard);
                } else {
                    let err = res
                        .err()
                        .ok_or_else(|| "duplicate UpgradeGuard must fail".to_owned())?;
                    if err.reason != reason::SW_MODULE_STATE {
                        return Err(format!("expected SW_MODULE_STATE, got {}", err.reason));
                    }
                }
            }
            Cmd::EndUpgrade { bundle } => {
                model.upgrading.remove(&bundle);
            }
            Cmd::CheckUpgrade { bundle, target_ctx } => {
                let staged = shared.installed_map.get(&(bundle, 1)).expect("staged v2");
                let cid = target_ctx.context_id();
                let res = fixture
                    .modules
                    .guard_provider_upgrade(bundle.id(), staged, &cid);
                let sibling_running = CtxChoice::ALL
                    .iter()
                    .any(|c| *c != target_ctx && model.running.contains_key(&(bundle, *c)));
                if sibling_running {
                    let err = res.err().ok_or_else(|| {
                        "upgrade with sibling context running must fail".to_owned()
                    })?;
                    if err.reason != reason::SW_MODULE_STATE {
                        return Err(format!("expected SW_MODULE_STATE, got {}", err.reason));
                    }
                } else {
                    res.map_err(|e| format!("upgrade without running siblings failed: {e:?}"))?;
                }
            }
            Cmd::SetCurrent { bundle, gen_idx } => {
                let digest = shared.installed_map[&(bundle, gen_idx)].generation;
                fixture
                    .modules
                    .set_active_generation(bundle.id().to_owned(), digest);
                model.current.insert(bundle, gen_idx);
            }
            Cmd::CheckNextStart { current } => {
                let active: BTreeMap<String, Digest<BundleKind>> = BundleChoice::ALL
                    .into_iter()
                    .zip(current)
                    .filter_map(|(bundle, idx)| {
                        let installed = &shared.installed_map[&(bundle, idx?)];
                        Some((bundle.id().to_owned(), installed.generation))
                    })
                    .collect();
                let mut expected = model.generations.clone();
                for (pin, digest) in &mut expected {
                    if model.followed.contains(pin)
                        && let Some(now) = active.get(&pin.0)
                    {
                        *digest = *now;
                    }
                }
                check_eq(
                    load_pins_following(&fixture.work_dir, &active),
                    expected,
                    "pins after the next start",
                )?;
            }
            Cmd::ReloadSnapshotFromDisk => {
                let reloaded = load_context_generations(&fixture.work_dir);
                if reloaded != model.generations {
                    return Err(format!(
                        "reloaded snapshot mismatch: {reloaded:?} != {:?}",
                        model.generations
                    ));
                }
            }
        }
        check_step(&fixture.modules, &model, &fixture.work_dir)?;
    }

    model.upgrading.clear();
    Ok(())
}

#[tokio::test]
async fn multi_context_bundle_lifecycle_state_machine_preserves_invariants() {
    let shared = SharedBundles::new();
    let mut rng = SplitMix64(0x5eed_c7a1_2026_1206);
    for case_idx in 0..96 {
        let mut cmds = gen_cmds(&mut rng);
        if let Err(mut last_err) = run_trace(&cmds, &shared).await {
            // Delta-shrink to the smallest failing command sequence.
            let mut i = 0;
            while i < cmds.len() && cmds.len() > 1 {
                let mut candidate = cmds.clone();
                candidate.remove(i);
                if let Err(err) = run_trace(&candidate, &shared).await {
                    cmds = candidate;
                    last_err = err;
                } else {
                    i += 1;
                }
            }
            panic!(
                "case {case_idx} failed after shrinking to {} step(s):\n  cmds={cmds:#?}\n  error={last_err}",
                cmds.len()
            );
        }
    }
}
