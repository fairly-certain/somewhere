//! The VPN family's class laws (development-loop-plan.md, "Phase 6", item F): every verb
//! registered under each placement the golden tests read is checked against the effect class
//! its type declares, over the fake world in `world`: a native gateway, `sw-vpnd` over
//! Tailscale SSH, the CLI and a host in memory. The handlers are called directly, through
//! `interact` as the driver calls them. A step that asks a person is answered once: a code
//! for the connect, an answer with no code for every other step. `vpn.setup.v1` is a
//! composite, and its own effect is checked as the driver runs it, with no children: each
//! child has its own row.
//!
//! The world is observed as what the family can change: the tunnel's state and the codes it
//! accepted, the proxied and direct names, the setup steps that hold, Tailscale's DNS
//! preference and the host's switch.

use crate::world;

use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sw_family_vpn::setup::{Step, StepReading};
use sw_family_vpn::{Gateway, HostSteps, Placement, RootWork, Settings, StepError, register};
use sw_kernel::{AttemptNo, CapabilityDecl, EffectFuture, InteractionReply, Secret};
use sw_verb::laws::{self, Case, Row, Table};
use world::{World, locked};

/// Wraps `HostSteps` to record the build the cloud gateway's daemon runs when an upgrade
/// replaces it, so the class law sees the world state change.
#[derive(Debug)]
struct Installs {
    inner: Arc<dyn HostSteps>,
    installed: Arc<Mutex<String>>,
}

impl HostSteps for Installs {
    fn check<'a>(
        &'a self,
        step: Step,
        gateway: Option<&'a Gateway>,
    ) -> EffectFuture<'a, Result<StepReading, StepError>> {
        self.inner.check(step, gateway)
    }

    fn fix<'a>(
        &'a self,
        step: Step,
        gateway: Option<&'a Gateway>,
    ) -> EffectFuture<'a, Result<(), StepError>> {
        self.inner.fix(step, gateway)
    }

    fn root<'a>(
        &'a self,
        step: Step,
        gateway: Option<&'a Gateway>,
    ) -> EffectFuture<'a, Result<RootWork, StepError>> {
        self.inner.root(step, gateway)
    }

    fn machine(&self) -> EffectFuture<'_, Result<Value, StepError>> {
        self.inner.machine()
    }

    fn upgrade<'a>(&'a self, binary: &'a str) -> EffectFuture<'a, Result<Value, StepError>> {
        let fut = self.inner.upgrade(binary);
        let installed = self.installed.clone();
        Box::pin(async move {
            let answer = fut.await;
            if let Ok(said) = &answer
                && said["upgraded"] == true
                && let Some(to) = said["to"].as_str()
            {
                *locked(&installed) = to.to_owned();
            }
            answer
        })
    }
}

/// The family over `world` under `placement`, as `world::composition` composes it, with the
/// steps adapter that records the gateway daemon's build.
fn composition(
    placement: Placement,
    guards: bool,
    world: &Arc<World>,
    installed: &Arc<Mutex<String>>,
) -> sw_core::Composition {
    let mut reach = world::reach(placement, guards, true, world);
    if let Some(inner) = reach.steps.take() {
        reach.steps = Some(Arc::new(Installs {
            inner,
            installed: installed.clone(),
        }));
    }
    let mut composer = sw_core::Composer::new();
    register(&mut composer, Settings { follow: true }, reach).expect("the family registers");
    composer.compose(1).expect("the composition")
}

struct Observed(Arc<World>, Arc<Mutex<String>>);

impl laws::World for Observed {
    /// What the person does when a setup step asks: the work the step names, which its
    /// check then finds holding.
    async fn answer(&self, decl: &CapabilityDecl) {
        if let Some(slug) = decl
            .name
            .as_str()
            .strip_prefix("vpn.setup.")
            .and_then(|s| s.strip_suffix(".v1"))
        {
            locked(&self.0.held).insert(slug.to_owned());
        }
    }

    async fn observe(&self) -> Value {
        let w = &self.0;
        json!({
            "installed": *locked(&self.1),
            "state": *locked(&w.state),
            "codes": *locked(&w.codes),
            "proxy": *locked(&w.proxy),
            "direct": *locked(&w.direct),
            "held": *locked(&w.held),
            "corp_dns": *locked(&w.corp_dns),
            "off": *locked(&w.off),
            "profiles": *locked(&w.profiles),
            "default_profile": *locked(&w.default_profile),
            "gateway_placement": locked(&w.gateway_placement).as_str(),
        })
    }
}

fn reply(code: Option<&str>) -> InteractionReply {
    InteractionReply {
        attempt: AttemptNo::new(NonZeroU32::MIN),
        request: Some("req-1".into()),
        answered: true,
        code: code.map(|c| Secret::new(c.into())),
    }
}

/// A verb's row, or how its world stands before it.
type Entry = (&'static str, fn() -> Row, fn(&World));

fn read() -> Row {
    Row::Read(vec![Case::new(json!({}))])
}

fn check() -> Row {
    Row::Read(vec![Case::new(json!({"subject": "vpn"}))])
}

/// A step the family fixes itself: its first run fixes it, and a rerun finds it holding and
/// answers a check of the work, not a fix.
fn fixed() -> Row {
    Row::Write(vec![Case::new(json!({})).varies(
        "",
        "a rerun finds the step the first run fixed holding, and answers a check, not a fix",
    )])
}

/// A step the person does: it asks, the person does the work and answers, and it holds.
fn asked() -> Row {
    Row::Write(vec![Case::new(json!({})).reply(reply(None)).varies(
        "",
        "a rerun finds the step the person did holding, and answers at once",
    )])
}

/// A step that checks what neither it nor the person in the run changes.
fn checked(reason: &'static str) -> Row {
    Row::Write(vec![Case::new(json!({})).traceless(reason)])
}

fn cloud_machine() -> Row {
    checked(
        "it checks that the cloud machine runs, which `forge vpn up` makes, not this step; the \
         world's fake keeps the machine running",
    )
}

fn gateway() -> Row {
    checked(
        "run only where it holds, so a check: when it lacks it runs the CLI's fix, a write, but \
         the fake CLI's fix records only the step in `held`, while the family checks the \
         gateway's own status, so no fake world goes from lacking to holding",
    )
}

fn placement() -> Row {
    checked(
        "run only where it holds, so a check: when it lacks it runs the CLI's fix, a write, but \
         the fake CLI's fix records only the step in `held`, while the family checks the host's \
         configured placement, so no fake world goes from lacking to holding",
    )
}

/// A switch, which turns the tunnel and records it on the host.
fn switch() -> Row {
    Row::Write(vec![Case::new(json!({}))])
}

/// The setup's own effect, which composes its children's checks.
fn setup_own() -> Row {
    Row::Write(vec![Case::new(json!({})).in_receipt(
        "the setup's own effect composes its settled steps into one answer; each step is a \
         verb with its own row",
    )])
}

fn connect() -> Row {
    Row::Write(vec![
        Case::new(json!({})).reply(reply(Some("classes-code"))),
    ])
}

fn upgrade() -> Row {
    let binary = json!({"binary": "/Users/m/sw-vpnd-linux-amd64"});
    Row::Write(vec![Case::new(binary)])
}

/// Under the local placement, which has no gateway yet, the setup refuses; a refusal run
/// again still leaves the world as it was.
fn setup() -> Row {
    let refused = Case::new(json!({}))
        .refuses("the local placement has no gateway yet")
        .traceless("it refuses before any effect: the local placement has no gateway yet");
    Row::Write(vec![refused])
}

fn reconcile() -> Row {
    Row::Reconcile
}

fn as_it_is(_: &World) {}

/// The tunnel waiting to start, so the connect asks for a code.
fn disconnected(w: &World) {
    *locked(&w.state) = "disconnected".into();
    *locked(&w.attempt) = "req-1".into();
}

fn sample_stored_profile(id: &str, state: &str) -> sw_family_vpn::StoredProfileRow {
    sw_family_vpn::StoredProfileRow {
        id: id.into(),
        driver: sw_family_vpn::VpnDriver::OpenVpn,
        placement: "userspace".into(),
        default: id == "work",
        state: state.into(),
        switched_off: state == "off",
        enabled: true,
        routing_mode: sw_family_vpn::VpnRoutingMode::SplitGateway,
        remote: Some("vpn.example.com:1194".into()),
        protocol: Some("udp".into()),
        domains: vec!["corp.example.com".into()],
        routes: Vec::new(),
        dns: Vec::new(),
        synthetic_prefix: None,
        socks_addr: None,
        http_addr: None,
        mfa_mode: sw_family_vpn::VpnMfaMode::OtpPrompt,
        otp_binding: None,
        password_binding: None,
        has_config_file: true,
        has_credentials: true,
        username: Some("alice".into()),
        attempt_id: None,
        challenge_prompt: None,
        problem: None,
    }
}

fn seed_profile(w: &World) {
    let mut profiles = locked(&w.profiles);
    profiles.insert("work".into(), sample_stored_profile("work", "disconnected"));
    *locked(&w.default_profile) = "work".into();
}

fn seed_connected_profile(w: &World) {
    let mut profiles = locked(&w.profiles);
    profiles.insert("work".into(), sample_stored_profile("work", "connected"));
    *locked(&w.default_profile) = "work".into();
}

fn seed_two_profiles(w: &World) {
    let mut profiles = locked(&w.profiles);
    profiles.insert("work".into(), sample_stored_profile("work", "connected"));
    profiles.insert(
        "client".into(),
        sample_stored_profile("client", "disconnected"),
    );
    *locked(&w.default_profile) = "work".into();
}

fn profile_upsert() -> Row {
    Row::Write(vec![Case::new(json!({
        "id": "work",
        "driver": "openvpn",
        "domains": ["corp.example.com"],
        "mfa_mode": "otp_prompt",
        "make_default": true
    }))])
}

fn profile_connect() -> Row {
    Row::Write(vec![
        Case::new(json!({"id": "work"}))
            .reply(reply(Some("123456")))
            .varies(
                "",
                "a rerun finds the profile already connected and settles at once without asking",
            ),
    ])
}

fn profile_disconnect() -> Row {
    Row::Write(vec![Case::new(json!({"id": "work"}))])
}

fn profile_switch_default() -> Row {
    Row::Write(vec![Case::new(json!({"id": "client"}))])
}

fn profile_delete() -> Row {
    Row::Write(vec![Case::new(json!({"id": "work"})).varies(
        "",
        "a rerun finds the profile already removed and reports deleted=false",
    )])
}

fn gateway_reconcile() -> Row {
    Row::Write(vec![Case::new(json!({"placement": "local-linux"}))])
}

/// The rows of the local placement where they differ from [`ENTRIES`].
const LOCAL: &[Entry] = &[("vpn.setup.v1", setup, as_it_is)];

/// How each placement's world stands before its rows: a remote host is placed remote and its
/// cloud machine is there.
fn placed(placement: Placement, w: &World) {
    if placement == Placement::Remote {
        *locked(&w.host_placement) = Ok(Placement::Remote);
        locked(&w.held).insert("cloud-machine".into());
    }
}

/// Every row, in the order each placement's world runs them: the rule change first, whose
/// lookup before any run must find its name absent.
const ENTRIES: &[Entry] = &[
    ("vpn.rule.change.v1", reconcile, as_it_is),
    ("readiness.check.vpn.v1", check, as_it_is),
    ("vpn.observe.v1", read, as_it_is),
    ("vpn.rules.observe.v1", read, as_it_is),
    ("vpn.setup.v1", setup_own, as_it_is),
    ("vpn.setup.cloud-machine.v1", cloud_machine, as_it_is),
    ("vpn.setup.gateway-agent.v1", fixed, as_it_is),
    ("vpn.setup.gateway.v1", gateway, as_it_is),
    ("vpn.setup.placement.v1", placement, as_it_is),
    ("vpn.setup.profile.v1", fixed, as_it_is),
    ("vpn.setup.rename.v1", asked, as_it_is),
    ("vpn.setup.resolver-guards.v1", asked, as_it_is),
    ("vpn.setup.root-helper.v1", asked, as_it_is),
    ("vpn.setup.split-dns.v1", fixed, as_it_is),
    ("vpn.gateway.upgrade.v1", upgrade, as_it_is),
    ("vpn.off.v1", switch, as_it_is),
    ("vpn.on.v1", switch, as_it_is),
    ("vpn.connect.v1", connect, disconnected),
    ("vpn.profiles.observe.v1", read, as_it_is),
    ("vpn.profiles.discover.v1", read, as_it_is),
    ("vpn.packs.observe.v1", read, as_it_is),
    ("vpn.gateway.reconcile.v1", gateway_reconcile, as_it_is),
    ("vpn.gateway.verify.v1", read, as_it_is),
    ("vpn.profile.upsert.v1", profile_upsert, as_it_is),
    ("vpn.profile.connect.v1", profile_connect, seed_profile),
    (
        "vpn.profile.disconnect.v1",
        profile_disconnect,
        seed_connected_profile,
    ),
    (
        "vpn.profile.switch-default.v1",
        profile_switch_default,
        seed_two_profiles,
    ),
    ("vpn.profile.delete.v1", profile_delete, seed_profile),
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_registered_verb_keeps_its_class() {
    let mut used = BTreeSet::new();
    let mut reports = Vec::new();
    let mut failures = Vec::new();
    for (label, placement, guards) in world::placements() {
        let world = Arc::new(World::default());
        let installed = Arc::new(Mutex::new("a1".to_owned()));
        let composition = composition(placement, guards, &world, &installed);
        // The family's verbs: every one registered but the kernel's own.
        let bare = sw_core::Composer::new()
            .compose(1)
            .expect("the kernel's composition");
        let kernel: BTreeSet<&str> = bare.registry.decls().map(|d| d.name.as_str()).collect();
        let decls: Vec<_> = composition
            .registry
            .decls()
            .filter(|d| !kernel.contains(d.name.as_str()))
            .collect();
        let registered: BTreeSet<&str> = decls.iter().map(|d| d.name.as_str()).collect();
        placed(placement, &world);
        let entries: Vec<&Entry> = ENTRIES
            .iter()
            .map(|entry| {
                let local = LOCAL.iter().find(|(name, ..)| *name == entry.0);
                match (placement, local) {
                    (Placement::Local, Some(local)) => local,
                    _ => entry,
                }
            })
            .filter(|(name, ..)| registered.contains(name))
            .collect();
        let family = format!("family-vpn, {label}").leak();
        let mut table = Table::new(
            family,
            registered.iter().copied(),
            entries.iter().map(|(name, ..)| *name),
        );
        let observed = Observed(world.clone(), installed.clone());
        for (name, row, set) in entries {
            used.insert(*name);
            set(&world);
            if let Some(decl) = decls.iter().find(|d| d.name.as_str() == *name) {
                table.check(&observed, decl, &row()).await;
            }
        }
        // The connect's ask was answered with its code, and the rule change's effect ran.
        if placement != Placement::Local {
            assert_eq!(*locked(&world.codes), ["classes-code"], "{label}");
            assert!(locked(&world.proxy).contains(&"issues.example.test".to_owned()));
        }
        match table.finish() {
            Ok(report) => reports.push(report),
            Err(failure) => failures.push(failure),
        }
    }
    // The rule change again over a gateway that holds no rules, the state a fresh setup leaves:
    // its lookup must not take an empty list for the change made, nor its effect for a change
    // already there. Each placement whose composition registers it has a table of that one
    // row; the table above has every row over the usual world.
    for (label, placement, guards) in world::placements() {
        let world = Arc::new(World::fresh());
        let installed = Arc::new(Mutex::new("a1".to_owned()));
        let composition = composition(placement, guards, &world, &installed);
        let Some(decl) = composition
            .registry
            .decls()
            .find(|d| d.name.as_str() == "vpn.rule.change.v1")
        else {
            continue;
        };
        placed(placement, &world);
        let family = format!("family-vpn, {label}, a gateway with no rules").leak();
        let mut table = Table::new(family, ["vpn.rule.change.v1"], ["vpn.rule.change.v1"]);
        let observed = Observed(world.clone(), installed.clone());
        table.check(&observed, decl, &reconcile()).await;
        match table.finish() {
            Ok(report) => reports.push(report),
            Err(failure) => failures.push(failure),
        }
    }
    for (name, ..) in ENTRIES {
        if !used.contains(name) {
            failures.push(format!("{name} has a row and no placement registers it"));
        }
    }
    eprintln!("{}", reports.join("\n"));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
