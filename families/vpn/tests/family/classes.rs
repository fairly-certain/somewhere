//! The Multi-VPN and Split-Tunnel Gateway family's class laws: every verb registered by
//! `sw-family-vpn` is checked against the effect class its type declares over the in-memory
//! world (`FakeProfileStore` + `FakeGatewayController`).
use crate::world;

use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::sync::Arc;

use serde_json::{Value, json};
use sw_kernel::{AttemptNo, CapabilityDecl, InteractionReply, Secret};
use sw_verb::laws::{self, Case, Row, Table};
use world::{World, locked};

struct Observed(Arc<World>);

impl laws::World for Observed {
    async fn answer(&self, _decl: &CapabilityDecl) {}

    async fn observe(&self) -> Value {
        let w = &self.0;
        let profiles: Vec<Value> = locked(&w.profiles)
            .values()
            .map(|p| {
                json!({
                    "id": p.id,
                    "state": p.state,
                    "default": p.id == *locked(&w.default_profile),
                    "domains": p.domains,
                })
            })
            .collect();
        json!({
            "profiles": profiles,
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

type Entry = (&'static str, fn() -> Row, fn(&World));

fn read() -> Row {
    Row::Read(vec![Case::new(json!({}))])
}

fn as_it_is(_: &World) {}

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
        local_routing_state: None,
        local_routing_problem: None,
        phase: None,
        phase_since: None,
        problem_code: None,
        next_action: None,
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

fn profile_log() -> Row {
    Row::Read(vec![Case::new(json!({"id": "work"}))])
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

const ENTRIES: &[Entry] = &[
    ("vpn.observe.v1", read, as_it_is),
    ("vpn.profiles.observe.v1", read, as_it_is),
    ("vpn.profiles.discover.v1", read, as_it_is),
    ("vpn.packs.observe.v1", read, as_it_is),
    ("vpn.gateway.reconcile.v1", gateway_reconcile, as_it_is),
    ("vpn.gateway.verify.v1", read, as_it_is),
    ("vpn.profile.upsert.v1", profile_upsert, as_it_is),
    ("vpn.profile.log.v1", profile_log, seed_profile),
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
    let world = Arc::new(World::default());
    let composition = world::composition(&world);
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
    let mut table = Table::new(
        "family-vpn",
        registered.iter().copied(),
        ENTRIES.iter().map(|(name, ..)| *name),
    );
    let observed = Observed(world.clone());
    for (name, row, set) in ENTRIES {
        set(&world);
        if let Some(decl) = decls.iter().find(|d| d.name.as_str() == *name) {
            table.check(&observed, decl, &row()).await;
        }
    }
    match table.finish() {
        Ok(report) => eprintln!("{report}"),
        Err(failure) => panic!("{failure}"),
    }
}
