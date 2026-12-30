//! What each shipped kind's instance offers, composed by `forged` as `--print-registry`
//! composes it: the capabilities the registry holds over one Firecracker instance with a
//! `forge` executable, one Apple instance, one Docker instance, and all three together. The
//! sets are the ones `main` registered at `6ba11435`, before K1's phase 4 folded `Guest`
//! into `Executor` (`offered-at-6ba11435.json`, printed from that build on Linux and on
//! macOS). A change in what an instance offers fails here first.
//!
//! The Docker kind runs only as a provider bundle's process (K2 phase 3), so its sets are
//! composed with the bundle installed from its checked-in manifest.
//!
//! The fixture holds one set for each operating system, chosen by the build's target. At
//! `6ba11435` they differ in one capability only, `vpn.setup.resolver-guards.v1`: the work VPN
//! family's setup step for the resolver guards macOS keeps in `/etc/resolver`, which `forged`
//! registers when it is built for macOS (`guards: cfg!(target_os = "macos")` in `vpn.rs`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use super::{CompositionOptions, Paths, Tailnet, compose};
use crate::config::Config;

/// The capability names the registry holds over the instances `instances` configures.
fn offered(dir: &Path, instances: &str) -> BTreeSet<String> {
    composed(dir, instances)
        .registry
        .decls()
        .map(|d| d.name.as_str().to_owned())
        .collect()
}

/// Installs the Docker kind's provider bundle beside the configuration in `dir`, as
/// `make docker-bundle` does, from its checked-in manifest and schemas: the kind runs
/// only as a process (K2), and composing an instance never starts it, so its executable here is
/// a stand-in recorded with its SHA-256.
fn install_docker_bundle(dir: &Path) {
    use sha2::Digest as _;
    let bundle = dir.join("bundles").join("docker");
    std::fs::create_dir_all(&bundle).expect("the bundle's directory");
    let checked_in =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../providers/compute/docker/bundle");
    for name in ["manifest.json", "schemas.json"] {
        std::fs::copy(checked_in.join(name), bundle.join(name)).expect("the bundle's files");
    }
    let executable = b"#!/bin/sh\nexit 1\n";
    std::fs::write(bundle.join("sw-kind-docker"), executable).expect("the executable");
    std::fs::set_permissions(
        bundle.join("sw-kind-docker"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("chmod");
    let digest: String = sha2::Sha256::digest(executable)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    std::fs::write(
        bundle.join("install.json"),
        format!(
            r#"{{"executable": "sw-kind-docker", "executable_sha256": "{digest}", "trust": "trusted"}}"#
        ),
    )
    .expect("install.json");
}

/// The composition `forged` makes over the instances `instances` configures.
fn composed(dir: &Path, instances: &str) -> sw_core::Composition {
    composed_whole(dir, instances).composition
}

/// Everything `compose` answers over the instances `instances` configures.
fn composed_whole(dir: &Path, instances: &str) -> super::Composed {
    if instances.contains("kind: docker") {
        install_docker_bundle(dir);
    }
    let config_path = dir.join("config.yaml");
    std::fs::write(
        &config_path,
        format!(
            "fleet:\n  local_name: offered\nvpn:\n  placement: remote\ninstances:\n{instances}"
        ),
    )
    .expect("the configuration");
    compose_config(dir, &config_path)
}

fn compose_config(dir: &Path, config_path: &Path) -> super::Composed {
    let config: Config = crate::config::load(config_path).expect("a configuration");
    assert!(
        config.skipped.is_empty(),
        "unknown config keys: {:?}",
        config.skipped
    );
    let paths = Paths {
        home: dir.to_owned(),
        socket: dir.join("forged.sock"),
        store: dir.join("swd.db"),
        state: dir.to_owned(),
        config: config_path.to_owned(),
        control: None,
    };
    let clock: Arc<dyn sw_compute::Clock> = Arc::new(sw_compute::SystemClock);
    let opts = CompositionOptions::shipped();
    compose(
        &opts,
        &clock,
        &config,
        &paths,
        crate::readiness::Running {
            activated: false,
            schedules: false,
        },
        Tailnet::off(),
    )
    .expect("the composition")
}

const FIRECRACKER: &str = "  - id: local\n    kind: firecracker\n    configuration:\n      socket: /nonexistent/sw-machined.sock\n      forge: /nonexistent/forge\n";
const APPLE: &str = "  - id: mac\n    kind: apple\n    configuration:\n      user: me\n";
const DOCKER: &str = "  - id: docker\n    kind: docker\n    configuration:\n      socket: /nonexistent/docker.sock\n      image: busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec\n";

/// The managed guest capabilities: offered over Firecracker and Apple, never over Docker,
/// whose machines run a plain image with no stack, checkout or companion.
const GUEST: &[&str] = &[
    "build.plan.v1",
    "build.records.observe.v1",
    "build.run.v1",
    "diagnosis.network.v1",
    "facts.observe.v1",
    "test.run.v1",
    "workspace.combine.v1",
    "workspace.edit.v1",
];

/// What track D's D1 registers beside the sets at `6ba11435`: the revert, the retire and
/// their read wherever the checkpoint is, and the fork where the family creates machines.
const D1: &[&str] = &[
    "machine.checkpoint.read.v1",
    "machine.checkpoint.retire.v1",
    "machine.revert.v1",
    "machine.stage.retire.v1",
    "machine.stage.revert.v1",
];
/// What K2's phase 3 registers beside them over a Docker instance: the Docker kind is an
/// installed provider bundle's, and a composition that offers a bundle registers the module
/// lifecycle the daemon starts it with.
const K2_MODULES: &[&str] = &[
    "kernel.module.drain.v1",
    "kernel.module.start.v1",
    "kernel.module.stop.v1",
    "kernel.module.uninstall.v1",
];
/// What track D's D2 registers in every composition: the access family's grant, revoke and
/// read, whether or not access.yaml names a destination.
const D2: &[&str] = &["access.grant.v1", "access.observe.v1", "access.revoke.v1"];
/// What track D's D3 registers in every composition: the pools family's capabilities,
/// whether or not pools.yaml names a pool.
const D3: &[&str] = &[
    "pool.borrow.v1",
    "pool.fill.read.v1",
    "pool.fill.v1",
    "pool.grants.read.v1",
    "pool.observe.v1",
    "pool.reset.v1",
    "pool.return.v1",
];
/// What K4 registers where a provider bundle is installed: a person's raise of its class.
const K4_CLASS: &[&str] = &["module.class.v1"];
const D1_FORK: &[&str] = &[
    "machine.fork.undo.v1",
    "machine.fork.v1",
    "machine.stage.identity.v1",
];
const P4_TERMINAL_FORWARD: &[&str] = &["machine.exec.v1", "machine.forward.v1", "machine.url.v1"];
const P8_SECRETS: &[&str] = &[
    "secrets.bind.v1",
    "secrets.bindings.observe.v1",
    "secrets.check.v1",
    "secrets.provider.delete.v1",
    "secrets.provider.items.v1",
    "secrets.provider.upsert.v1",
    "secrets.providers.observe.v1",
    "secrets.run.v1",
    "secrets.store.v1",
    "secrets.sync.v1",
    "secrets.test.v1",
    "secrets.unbind.v1",
];
const P8_TITLE_RESIZE: &[&str] = &["machine.resize.v1"];
const C4_HOSTDIR_ENROLL: &[&str] = &["machine.detach.v1", "machine.enroll.v1"];
const P7_MIRROR_ARTIFACTS: &[&str] = &[
    "artifacts.fetch.v1",
    "artifacts.serve.v1",
    "artifacts.status.v1",
    "mirror.serve.v1",
];
const P7_GATEWAY_PROXY: &[&str] = &[
    "gateway.start.v1",
    "gateway.status.v1",
    "gateway.stop.v1",
    "machine.proxy.install.v1",
    "machine.proxy.poll.v1",
    "machine.proxy.status.v1",
    "machine.proxy.uninstall.v1",
];
const P7_BASES_SETUP: &[&str] = &[
    "host.setup.apply.v1",
    "host.setup.check.v1",
    "machine.base.history.v1",
    "machine.base.select.v1",
    "machine.base.status.v1",
];

const E0_CLAIMS: &[&str] = &["claims.assert.v1", "claims.retract.v1"];
const E1_GIT_OBSERVER: &[&str] = &["workspace.git.observe.v1", "workspace.git.poll.v1"];
/// What Phase 2B of the fast agent workspace registers wherever an instance has workspace
/// calls, its kind's or the executor fallback's: the typed file verbs.
const P2B_WORKSPACE_FS: &[&str] = &[
    "workspace.capsule.v1",
    "workspace.eval.v1",
    "workspace.list.v1",
    "workspace.outline.v1",
    "workspace.patch.v1",
    "workspace.read.v1",
    "workspace.run.v1",
    "workspace.search.v1",
];
/// What Phase 2B's follow-ups register wherever the file verbs are: the revert of a patch,
/// which before reached only the instances hosting managed guests.
const P2B_PATCH_REVERT: &[&str] = &["workspace.revert.v1"];
const E2_TICKETS: &[&str] = &["tickets.resolve.v1", "tickets.snapshots.observe.v1"];
const F3_NETWORK_WORK: &[&str] = &["network.verify.v1", "work.plan.v1"];
const F6_WORK_FRONT_DOOR: &[&str] = &["work.continue.v1", "work.finish.v1", "work.start.v1"];

/// Stage 1 updates: the daemon's check and the thin clients' presence and reload, which every
/// daemon serves itself, whatever its instances.
const S1_UPDATES: &[&str] = &[
    "updates.check.v1",
    "updates.client.register.v1",
    "updates.client.reload.v1",
];

/// Stage 3 bundle hot-swap capability registered unconditionally on `forged`.
const S3_BUNDLE_UPGRADE: &[&str] = &["kernel.module.upgrade.v1"];

/// Stage 4 host context observation capability registered unconditionally on `forged`.
const S4_CONTEXTS: &[&str] = &["host.contexts.observe.v1"];
/// Stage 4 recipe runner capability registered on instances with an `Executor`.
const S4_RECIPE: &[&str] = &["machine.recipe.run.v1"];
/// Wave 1b adaptive recurring inventory poll registered alongside one-shot `inventory.observe.v1`.
const W1_INVENTORY_POLL: &[&str] = &["inventory.poll.v1"];
/// Wave 3b cross-daemon expired-lease orphan reaping audit verb.
const W3_CROSS_REAP: &[&str] = &["machine.reap.v1"];
/// Stage 6 signed guest hot-swap capability registered on instances with an `Executor`.
const S6_GUEST_UPGRADE: &[&str] = &["guest.upgrade.v1"];
/// Stage 7 updates & fleet convergence capabilities registered unconditionally on `forged`.
const S7: &[&str] = &[
    "bundle.sync.v1",
    "fleet.converge.v1",
    "host.upgrade.v1",
    "release.quarantine.v1",
    "updates.decision.snooze.v1",
    "updates.gc.v1",
];
/// M3 intelligent compute offloading advisor registered unconditionally on `forged`.
const M3_COMPUTE_ADVISE: &[&str] = &["compute.advise.v1"];
/// Wave 1 daemon-owned offload orchestration capability registered unconditionally on `forged`.
const W1_COMPUTE_OFFLOAD: &[&str] = &[
    "offload.capture-artifacts.v1",
    "offload.cleanup.v1",
    "offload.run.v1",
];
/// Wave 1 canonical `sw.plan.v1` Composite DAG executor registered unconditionally on `forged`.
const W1_SW_PLAN: &[&str] = &["plan.apply.v1", "work.cleanup.v1", "work.cleanup.verify.v1"];
/// Wave 2 digest-keyed project `[requires]` / blueprint approval gate registered unconditionally on `forged`.
const W2_PROJECT_TRUST: &[&str] = &["work.project.approve.v1"];
/// Wave 1 GWR-1 portable 4-argv service verbs registered on instances with an `Executor`.
const W1_GWR1_SERVICES: &[&str] = &[
    "machine.service.ensure.v1",
    "machine.service.inspect.v1",
    "machine.service.ready.v1",
    "machine.service.stop.v1",
];

/// Wave 4B universal role-backed pipelines observer replacing compiled-in `families/qa`.
const W4_PIPELINES: &[&str] = &["pipelines.observe.v1"];
/// Unified Ingress Phase 1 + 3A/3B + 4A capabilities registered unconditionally on `swd`.
const P1_INGRESS: &[&str] = &[
    "ingress.attach.v1",
    "ingress.detach.v1",
    "ingress.fork-share.undo.v1",
    "ingress.fork-share.v1",
    "ingress.grant.revoke.v1",
    "ingress.grant.v1",
    "ingress.grants.sweep.v1",
    "ingress.observe.v1",
    "ingress.persona.clear.v1",
    "ingress.persona.set.v1",
    "ingress.personas.observe.v1",
    "ingress.pin.v1",
    "ingress.poll.v1",
    "ingress.revoke.v1",
    "ingress.share.v1",
    "ingress.shares.sweep.v1",
    "ingress.unpin.v1",
    "vpn.gateway.reconcile.v1",
    "vpn.gateway.verify.v1",
    "vpn.packs.observe.v1",
    "vpn.profile.connect.v1",
    "vpn.profile.delete.v1",
    "vpn.profile.disconnect.v1",
    "vpn.profile.log.v1",
    "vpn.profile.switch-default.v1",
    "vpn.profile.upsert.v1",
    "vpn.profiles.observe.v1",
    "vpn.profiles.discover.v1",
];
/// Wave 4B removed org-specific QA family capabilities (now supplied by external packs).
const W4_REMOVED_QA: &[&str] = &[
    "envstatus.namespaces.observe.v1",
    "gitlab.pipelines.observe.v1",
    "gitlab.versions.observe.v1",
    "jenkins.deployments.observe.v1",
    "qa.deploy.submit.v1",
    "qa.deploy.v1",
    "qa.plan.v1",
];
/// Phase 3 retired legacy single-gateway work VPN capabilities (replaced by Multi-VPN + Split-Tunnel Gateway).
const P3_REMOVED_LEGACY_VPN: &[&str] = &[
    "readiness.check.vpn.v1",
    "vpn.connect.v1",
    "vpn.gateway.upgrade.v1",
    "vpn.off.v1",
    "vpn.on.v1",
    "vpn.rule.change.v1",
    "vpn.rules.observe.v1",
    "vpn.setup.cloud-machine.v1",
    "vpn.setup.gateway.v1",
    "vpn.setup.placement.v1",
    "vpn.setup.resolver-guards.v1",
    "vpn.setup.split-dns.v1",
    "vpn.setup.v1",
];

/// Phase 2 ingress bindings and witness capabilities added in 9abaa4e0.
const P2_INGRESS_BINDINGS: &[&str] = &[
    "ingress.bind.v1",
    "ingress.bindings.observe.v1",
    "ingress.listeners.observe.v1",
    "ingress.bindings.sweep.v1",
    "ingress.rebind.v1",
    "ingress.unbind.v1",
    "ingress.witness.v1",
];

const P4_FILE_TRANSFER: &[&str] = &[
    "artifacts.materialize.v1",
    "artifacts.publish.v1",
    "artifacts.retire.v1",
    "machine.transfer.plan.v1",
    "machine.transfer.resume.v1",
    "machine.transfer.v1",
    "workspace.sync.plan.v1",
    "workspace.sync.v1",
];

const P2_APPLE_ALLOCATE: &[&str] = &[
    "machine.create.v1",
    "machine.delete.v1",
    "machine.provision.v1",
    "machine.refresh.v1",
    "machine.stage.base.v1",
    "machine.stage.build.v1",
    "machine.stage.companion.v1",
    "machine.stage.credentials.v1",
    "machine.stage.database.v1",
    "machine.stage.machine.v1",
    "machine.stage.repositories.v1",
    "machine.stage.services.v1",
    "machine.stage.stack.v1",
];

#[test]
fn each_instance_offers_what_it_offered_before_k1_phase_4() {
    let printed: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> =
        serde_json::from_str(include_str!("offered-at-6ba11435.json"))
            .expect("the sets at 6ba11435");
    let os = std::env::consts::OS;
    let before = printed
        .get(os)
        .unwrap_or_else(|| panic!("no sets were printed at 6ba11435 for {os}"));
    for (name, instances) in [
        ("firecracker", FIRECRACKER.to_owned()),
        ("apple", APPLE.to_owned()),
        ("docker", DOCKER.to_owned()),
        ("all", format!("{FIRECRACKER}{APPLE}{DOCKER}")),
    ] {
        let dir = tempfile::tempdir().expect("a directory");
        let now = offered(dir.path(), &instances);
        let mut then = before[name].clone();
        then.extend(D1.iter().map(|c| (*c).to_owned()));
        then.extend(D2.iter().map(|c| (*c).to_owned()));
        then.extend(D3.iter().map(|c| (*c).to_owned()));
        then.extend(P4_TERMINAL_FORWARD.iter().map(|c| (*c).to_owned()));
        then.extend(P8_SECRETS.iter().map(|c| (*c).to_owned()));
        then.extend(P8_TITLE_RESIZE.iter().map(|c| (*c).to_owned()));
        then.extend(C4_HOSTDIR_ENROLL.iter().map(|c| (*c).to_owned()));
        then.extend(P7_MIRROR_ARTIFACTS.iter().map(|c| (*c).to_owned()));
        then.extend(P7_GATEWAY_PROXY.iter().map(|c| (*c).to_owned()));
        then.extend(P7_BASES_SETUP.iter().map(|c| (*c).to_owned()));
        then.extend(D1_FORK.iter().map(|c| (*c).to_owned()));
        then.extend(E0_CLAIMS.iter().map(|c| (*c).to_owned()));
        then.extend(E1_GIT_OBSERVER.iter().map(|c| (*c).to_owned()));
        then.extend(P2B_WORKSPACE_FS.iter().map(|c| (*c).to_owned()));
        then.extend(P2B_PATCH_REVERT.iter().map(|c| (*c).to_owned()));
        then.extend(E2_TICKETS.iter().map(|c| (*c).to_owned()));
        then.extend(F3_NETWORK_WORK.iter().map(|c| (*c).to_owned()));
        then.extend(F6_WORK_FRONT_DOOR.iter().map(|c| (*c).to_owned()));
        then.extend(S1_UPDATES.iter().map(|c| (*c).to_owned()));
        then.extend(S3_BUNDLE_UPGRADE.iter().map(|c| (*c).to_owned()));
        then.extend(S4_CONTEXTS.iter().map(|c| (*c).to_owned()));
        then.extend(S4_RECIPE.iter().map(|c| (*c).to_owned()));
        then.extend(W1_INVENTORY_POLL.iter().map(|c| (*c).to_owned()));
        then.extend(W3_CROSS_REAP.iter().map(|c| (*c).to_owned()));
        then.extend(S6_GUEST_UPGRADE.iter().map(|c| (*c).to_owned()));
        then.extend(S7.iter().map(|c| (*c).to_owned()));
        then.extend(M3_COMPUTE_ADVISE.iter().map(|c| (*c).to_owned()));
        then.extend(W1_COMPUTE_OFFLOAD.iter().map(|c| (*c).to_owned()));
        then.extend(W1_SW_PLAN.iter().map(|c| (*c).to_owned()));
        then.extend(W2_PROJECT_TRUST.iter().map(|c| (*c).to_owned()));
        then.extend(W1_GWR1_SERVICES.iter().map(|c| (*c).to_owned()));
        then.extend(W4_PIPELINES.iter().map(|c| (*c).to_owned()));
        then.extend(P1_INGRESS.iter().map(|c| (*c).to_owned()));
        then.extend(P2_INGRESS_BINDINGS.iter().map(|c| (*c).to_owned()));
        then.extend(P4_FILE_TRANSFER.iter().map(|c| (*c).to_owned()));
        for removed in W4_REMOVED_QA.iter().chain(P3_REMOVED_LEGACY_VPN.iter()) {
            then.remove(*removed);
        }
        if name == "apple" {
            then.extend(P2_APPLE_ALLOCATE.iter().map(|c| (*c).to_owned()));
        }
        // Every daemon registers the module lifecycle host (K2_MODULES) at boot so
        // fresh installations can run `kernel.module.upgrade.v1` -> `kernel.module.start.v1`.
        then.extend(K2_MODULES.iter().map(|c| (*c).to_owned()));
        if name == "docker" || name == "all" {
            then.extend(K4_CLASS.iter().map(|c| (*c).to_owned()));
        }
        let then = &then;
        assert_eq!(
            &now,
            then,
            "{name}: added {:?}, removed {:?}",
            now.difference(then).collect::<Vec<_>>(),
            then.difference(&now).collect::<Vec<_>>()
        );
        let guest = GUEST.iter().all(|c| now.contains(*c));
        let none = GUEST.iter().all(|c| !now.contains(*c));
        assert!(
            if name == "docker" { none } else { guest },
            "{name} offers the managed guest capabilities only where managed guests live"
        );
    }
}

/// Each kind's capability list before K1 phase 5, its `CAPABILITIES` at `a16dfcf1`, in its
/// order: what placement and the `providers` View read for an instance of the kind.
const LISTED_BEFORE_K1_PHASE_5: &[(&str, &[&str])] = &[
    (
        "firecracker",
        &[
            "inventory.observe.v1",
            "machine.start.v1",
            "machine.stop.v1",
            // Track D on Firecracker: the kind captures and restores where the runtime serves
            // machine captures. The fork waits for a broker channel, which this host's
            // configuration names no destination for.
            "machine.checkpoint.v1",
            "machine.revert.v1",
            "machine.create.v1",
            "machine.provision.v1",
            "machine.refresh.v1",
            "machine.delete.v1",
            "facts.observe.v1",
            "build.plan.v1",
            "build.records.observe.v1",
            "build.run.v1",
            "test.run.v1",
        ],
    ),
    (
        "apple",
        &[
            "inventory.observe.v1",
            "machine.start.v1",
            "machine.stop.v1",
            "machine.create.v1",
            "machine.provision.v1",
            "machine.refresh.v1",
            "machine.delete.v1",
            "facts.observe.v1",
            "build.plan.v1",
            "build.records.observe.v1",
            "build.run.v1",
            "test.run.v1",
        ],
    ),
    (
        "docker",
        &[
            "inventory.observe.v1",
            "machine.create.v1",
            "machine.start.v1",
            "machine.stop.v1",
            "machine.checkpoint.v1",
            // D1 adds the revert where an instance captures and lists, and the fork where it
            // also creates, runs a command and hosts no managed guest.
            "machine.revert.v1",
            "machine.delete.v1",
            "machine.fork.v1",
        ],
    ),
    ("hostdir", &["inventory.observe.v1"]),
];

/// A kind lists no capability since K1 phase 5: the machines family says which it serves on
/// an instance from the instance's verbs, the lifecycle program the root gives it and whether
/// it hosts managed guests, and `forged` writes that to the instance. Each instance lists what
/// its kind listed before, in the same order, alone and beside the others, so placement and
/// the `providers` View read the same rows.
#[test]
fn each_instance_lists_what_its_kind_listed_before_k1_phase_5() {
    for (name, instances) in [
        ("firecracker", FIRECRACKER.to_owned()),
        ("apple", APPLE.to_owned()),
        ("docker", DOCKER.to_owned()),
        ("all", format!("{FIRECRACKER}{APPLE}{DOCKER}")),
    ] {
        let dir = tempfile::tempdir().expect("a directory");
        let composition = composed(dir.path(), &instances);
        assert!(!composition.instances.is_empty(), "{name}: no instance");
        for instance in composition.instances.values() {
            let listed: Vec<&str> = instance
                .capabilities
                .iter()
                .map(|c| c.as_str())
                .filter(|c| {
                    !P4_TERMINAL_FORWARD.contains(c)
                        && !S4_RECIPE.contains(c)
                        && !S6_GUEST_UPGRADE.contains(c)
                        && !W1_GWR1_SERVICES.contains(c)
                        && !P4_FILE_TRANSFER.contains(c)
                })
                .collect();
            let before = LISTED_BEFORE_K1_PHASE_5
                .iter()
                .find(|(kind, _)| *kind == instance.kind.as_str())
                .map(|(_, listed)| *listed)
                .expect("a shipped kind");
            assert_eq!(listed, before, "{name}: the {} instance", instance.id);
        }
    }
}

/// Phase 2B: the Firecracker instance carries its kind's own workspace calls, the warm
/// protocol v2 session pool, which the workspace family's file verbs reach, and the
/// composition hands the transport the family's three reads to serve outside any Operation.
#[test]
fn firecracker_serves_the_workspace_reads_over_its_own_workspace_calls() {
    let dir = tempfile::tempdir().expect("a directory");
    let composed = composed_whole(dir.path(), FIRECRACKER);
    let local = composed
        .composition
        .instances
        .values()
        .find(|i| i.id.as_str() == "local")
        .expect("the Firecracker instance");
    assert!(
        local.workspace_fs.is_some(),
        "the kind's own workspace calls, not the executor fallback"
    );
    let fast = composed.fast.expect("the workspace reads are served fast");
    for read in [
        "workspace.read.v1",
        "workspace.search.v1",
        "workspace.list.v1",
        "workspace.outline.v1",
        "workspace.capsule.v1",
    ] {
        assert!(fast.serves(read), "{read}");
    }
    for write in [
        "workspace.patch.v1",
        "workspace.run.v1",
        "workspace.eval.v1",
        "workspace.edit.v1",
    ] {
        assert!(!fast.serves(write), "{write} runs as an Operation");
    }
}

/// The checked-in catalogue must generate the same capability names on Linux and macOS.
#[test]
fn catalogue_config_is_os_independent() {
    let dir = tempfile::tempdir().expect("a directory");
    let catalogue =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../clients/assets/skills-catalogue.yaml");
    let composed = compose_config(dir.path(), &catalogue);
    let catalogue =
        super::bootstrap::registry_rows(&composed.composition).expect("printed registry");
    let names: BTreeSet<_> = ["rows", "operation_intents"]
        .into_iter()
        .flat_map(|section| catalogue[section].as_array().expect("registry rows"))
        .map(|row| row["capability"].as_str().expect("capability name"))
        .collect();
    assert!(!names.contains("vpn.setup.resolver-guards.v1"));
    assert_eq!(names, sw_names::ALL.iter().copied().collect());
}
