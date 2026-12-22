//! Integration tests for VPN profile routing modes and secret-binding 2FA / password resolution.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sw_compute::{
    Clock, ManualClock, ProcessError, ProcessOutput, ProcessRequest, ProcessRunner, ResolvedSecret,
    SecretBindingMeta, SecretBytes, SecretKind, SecretPolicy, SecretReader,
};
use sw_core::{Composer, Daemon, DriverConfig, Open, Started, driver};
use sw_family_vpn::{
    GatewayHostSnapshot, GatewayPlacement, LiveProfileStatus, ProfileConnectRequest,
    ProfileUpsertRequest, Reach, Settings, StoredProfileRow, VpnDriver, VpnGatewayController,
    VpnMfaMode, VpnPackBindingStatus, VpnPackProfileSummary, VpnPackRuleSummary, VpnPackSource,
    VpnPackSummary, VpnProfileStore, VpnRoutingMode, register,
};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityName, EffectFuture, FoldSpec, Intent, IntentKey, KernelConfig, OperationId,
    OperationIntent, OperationState, Principal, RngIds, Secret, Submitted, TerminalKind,
};

#[derive(Debug)]
struct NoopRunner;
impl ProcessRunner for NoopRunner {
    fn run(
        &self,
        _request: ProcessRequest,
    ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
        Box::pin(async {
            Ok(ProcessOutput {
                status: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                truncated: 0,
            })
        })
    }
}

type UpsertedSecretTuple = (Option<String>, Option<String>, Option<String>);

#[derive(Debug, Default)]
struct RecordingProfileStore {
    started: tokio::sync::Notify,
    settled_notify: tokio::sync::Notify,
    settled: Mutex<Vec<(OperationId, TerminalKind)>>,
    profiles: Mutex<BTreeMap<String, StoredProfileRow>>,
    live_overrides: Mutex<BTreeMap<String, LiveProfileStatus>>,
    submitted_codes: Mutex<Vec<String>>,
    submitted_passwords: Mutex<Vec<String>>,
    upserted_secrets: Mutex<Vec<UpsertedSecretTuple>>,
    used_codes: Mutex<Vec<String>>,
    phases: Mutex<Vec<Option<&'static str>>>,
}

impl VpnProfileStore for RecordingProfileStore {
    fn connect_settled(self: Arc<Self>, operation: OperationId, state: TerminalKind) {
        self.settled.lock().expect("lock").push((operation, state));
        self.settled_notify.notify_waiters();
    }
    fn list(&self) -> EffectFuture<'_, Result<Vec<StoredProfileRow>, String>> {
        Box::pin(async move {
            Ok(self
                .profiles
                .lock()
                .expect("lock")
                .values()
                .cloned()
                .collect())
        })
    }

    fn upsert(
        &self,
        req: ProfileUpsertRequest,
    ) -> EffectFuture<'_, Result<(StoredProfileRow, Vec<StoredProfileRow>), String>> {
        Box::pin(async move {
            self.upserted_secrets.lock().expect("lock").push((
                req.password.clone(),
                req.passphrase.clone(),
                req.config_content.clone(),
            ));
            let mut map = self.profiles.lock().expect("lock");
            let password_binding = if req.clear_password_binding {
                None
            } else {
                req.password_binding
            };
            let has_credentials =
                req.username.is_some() || req.password.is_some() || password_binding.is_some();
            let prev = map.get(&req.id).cloned();
            let row = StoredProfileRow {
                id: req.id.clone(),
                driver: req
                    .driver
                    .or_else(|| prev.as_ref().map(|p| p.driver))
                    .unwrap_or(VpnDriver::OpenVpn),
                placement: "userspace".into(),
                default: req.make_default || map.is_empty(),
                state: "disconnected".into(),
                switched_off: false,
                enabled: req
                    .enabled
                    .unwrap_or_else(|| prev.as_ref().is_none_or(|p| p.enabled)),
                routing_mode: req.routing_mode.unwrap_or(VpnRoutingMode::SplitGateway),
                remote: req.target,
                protocol: req.protocol,
                domains: req
                    .domains
                    .unwrap_or_else(|| prev.as_ref().map_or_else(Vec::new, |p| p.domains.clone())),
                routes: req
                    .routes
                    .unwrap_or_else(|| prev.as_ref().map_or_else(Vec::new, |p| p.routes.clone())),
                dns: req
                    .dns
                    .unwrap_or_else(|| prev.as_ref().map_or_else(Vec::new, |p| p.dns.clone())),
                synthetic_prefix: req.synthetic_prefix,
                socks_addr: req.socks_listen,
                http_addr: req.http_listen,
                mfa_mode: req.mfa_mode.unwrap_or(VpnMfaMode::Auto),
                otp_binding: if req.clear_otp_binding {
                    None
                } else {
                    req.otp_binding
                },
                password_binding,
                has_config_file: req.config_content.is_some() || req.config_file.is_some(),
                has_credentials,
                username: req.username,
                attempt_id: None,
                challenge_prompt: None,
                problem: None,
                local_routing_state: None,
                local_routing_problem: None,
                phase: None,
                phase_since: None,
                problem_code: None,
                next_action: None,
            };
            map.insert(req.id, row.clone());
            let all = map.values().cloned().collect();
            Ok((row, all))
        })
    }

    fn delete(&self, id: &str) -> EffectFuture<'_, Result<(bool, Vec<StoredProfileRow>), String>> {
        let id = id.to_owned();
        Box::pin(async move {
            let mut map = self.profiles.lock().expect("lock");
            let existed = map.remove(&id).is_some();
            Ok((existed, map.values().cloned().collect()))
        })
    }

    fn connect(
        &self,
        req: ProfileConnectRequest,
    ) -> EffectFuture<'_, Result<(StoredProfileRow, Vec<StoredProfileRow>), String>> {
        Box::pin(async move {
            if let Some(pw) = req.password_override {
                self.submitted_passwords.lock().expect("lock").push(pw);
            }
            let mut map = self.profiles.lock().expect("lock");
            let entry = map
                .get_mut(&req.id)
                .ok_or_else(|| format!("unknown VPN profile {:?}", req.id))?;
            if let Some(cause) = req.id.strip_prefix("fails-") {
                entry.state = "failed".into();
                entry.problem = Some("It did not work.".into());
                entry.problem_code = Some(cause.to_ascii_uppercase().replace('-', "_"));
                entry.next_action = Some("Do this.".into());
            } else if req.id == "stopped" {
                entry.state = "disconnected".into();
            } else if req.id == "stalled" {
                entry.state = "connecting".into();
                self.started.notify_one();
            } else if let Some(code) = req.code {
                self.submitted_codes.lock().expect("lock").push(code);
                entry.state = "connected".into();
                entry.attempt_id = None;
                entry.challenge_prompt = None;
            } else {
                entry.state = "needs_code".into();
                entry.attempt_id = Some("att-1".into());
                entry.challenge_prompt = Some("Enter 2FA code".into());
            }
            let row = entry.clone();
            let all = map.values().cloned().collect();
            Ok((row, all))
        })
    }

    fn poll_profile(&self, id: &str) -> EffectFuture<'_, Result<StoredProfileRow, String>> {
        let id = id.to_owned();
        Box::pin(async move {
            self.profiles
                .lock()
                .expect("lock")
                .get(&id)
                .cloned()
                .ok_or_else(|| format!("unknown VPN profile {id:?}"))
        })
    }

    fn disconnect(
        &self,
        id: &str,
    ) -> EffectFuture<'_, Result<(StoredProfileRow, Vec<StoredProfileRow>), String>> {
        let id = id.to_owned();
        Box::pin(async move {
            let mut map = self.profiles.lock().expect("lock");
            let entry = map
                .get_mut(&id)
                .ok_or_else(|| format!("unknown VPN profile {id:?}"))?;
            entry.state = "off".into();
            let row = entry.clone();
            Ok((row, map.values().cloned().collect()))
        })
    }

    fn switch_default(
        &self,
        id: &str,
    ) -> EffectFuture<'_, Result<(String, Vec<StoredProfileRow>), String>> {
        let id = id.to_owned();
        Box::pin(async move {
            let map = self.profiles.lock().expect("lock");
            Ok((id, map.values().cloned().collect()))
        })
    }

    fn note_phase(&self, _id: &str, phase: Option<&'static str>) {
        self.phases.lock().expect("lock").push(phase);
    }

    fn code_was_used(&self, _id: &str, code: &str) -> bool {
        self.used_codes
            .lock()
            .expect("lock")
            .iter()
            .any(|used| used == code)
    }

    fn live_profile(&self, id: &str) -> EffectFuture<'_, Option<LiveProfileStatus>> {
        let id = id.to_owned();
        Box::pin(async move { self.live_overrides.lock().expect("lock").get(&id).cloned() })
    }
}

#[derive(Debug)]
struct FakeSecretReader {
    values: BTreeMap<String, Result<(SecretKind, String), String>>,
}

impl SecretReader for FakeSecretReader {
    fn secret<'a>(&'a self, name: &'a str) -> EffectFuture<'a, Result<Vec<u8>, ProcessError>> {
        let key = name.to_owned();
        Box::pin(async move {
            match self.values.get(&key) {
                Some(Ok((_, val))) => Ok(val.as_bytes().to_vec()),
                Some(Err(msg)) => Err(ProcessError::Spawn {
                    program: "secret".into(),
                    message: msg.clone(),
                }),
                None => Err(ProcessError::Spawn {
                    program: "secret".into(),
                    message: format!("missing binding {key}"),
                }),
            }
        })
    }

    fn resolve_binding<'a>(
        &'a self,
        _context: &'a str,
        binding: &'a str,
        expected: Option<SecretKind>,
    ) -> EffectFuture<'a, Result<ResolvedSecret, ProcessError>> {
        let key = binding.to_owned();
        Box::pin(async move {
            match self.values.get(&key) {
                Some(Ok((kind, val))) => {
                    if let Some(exp) = expected
                        && exp != *kind
                    {
                        return Err(ProcessError::Spawn {
                            program: "secret".into(),
                            message: format!("kind mismatch for {key}"),
                        });
                    }
                    Ok(ResolvedSecret {
                        bytes: SecretBytes::new(val.as_bytes().to_vec()),
                        kind: *kind,
                        ttl_seconds: None,
                        username: None,
                    })
                }
                Some(Err(msg)) => Err(ProcessError::Spawn {
                    program: "secret".into(),
                    message: msg.clone(),
                }),
                None => Err(ProcessError::Spawn {
                    program: "secret".into(),
                    message: format!("missing binding {key}"),
                }),
            }
        })
    }

    fn binding_meta(&self, _context: &str, binding: &str) -> Option<SecretBindingMeta> {
        let Ok((kind, _)) = self.values.get(binding)? else {
            return None;
        };
        Some(SecretBindingMeta {
            name: binding.to_owned(),
            context: None,
            provider: "fake-op".into(),
            kind: *kind,
            policy: SecretPolicy::Ask,
            tags: Vec::new(),
        })
    }
}

fn person() -> Principal {
    "owner@gate".parse().expect("principal")
}

fn policy() -> Policy {
    Policy {
        layers: vec![Layer::shipped("test").expect("shipped layer")],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "*@*".into(),
                action: "vpn.*".into(),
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
        .expect("digest"),
    }
}

fn intent(key: &str, cap: &str, arguments: Value) -> Intent {
    Intent {
        principal: person(),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("key"),
        capability: CapabilityName::new(cap).expect("cap"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

fn open_rig_with_gateway(
    store: Arc<RecordingProfileStore>,
    secrets: Arc<dyn SecretReader>,
    gateway_controller: Option<Arc<dyn VpnGatewayController>>,
) -> (tempfile::TempDir, Daemon) {
    open_rig_full(store, secrets, gateway_controller, None, None)
}

/// Waiting takes no real time: each sleep moves this clock on by as much.
#[derive(Debug)]
struct SkippingClock(ManualClock);

impl Clock for SkippingClock {
    fn now(&self) -> jiff::Timestamp {
        self.0.now()
    }

    fn sleep(&self, duration: jiff::SignedDuration) -> EffectFuture<'_, ()> {
        self.0.advance(duration);
        Box::pin(std::future::ready(()))
    }
}

fn open_rig_full(
    store: Arc<RecordingProfileStore>,
    secrets: Arc<dyn SecretReader>,
    gateway_controller: Option<Arc<dyn VpnGatewayController>>,
    pack_source: Option<Arc<dyn VpnPackSource>>,
    family_clock: Option<Arc<dyn Clock>>,
) -> (tempfile::TempDir, Daemon) {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(
        "2026-12-03T12:00:00Z".parse().expect("ts"),
    ));
    let reach = Reach {
        runner: Arc::new(NoopRunner),
        clock: family_clock.unwrap_or_else(|| clock.clone()),
        contract_version: 9,
        multi_gateway: None,
        profile_store: Some(store),
        secrets: Some(secrets),
        gateway_controller,
        pack_source,
    };
    let mut composer = Composer::new();
    register(&mut composer, Settings { follow: false }, reach).expect("register");
    let composition = composer.compose(1).expect("compose");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(42)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open driver");
    (dir, daemon)
}

fn open_rig(
    store: Arc<RecordingProfileStore>,
    secrets: Arc<dyn SecretReader>,
) -> (tempfile::TempDir, Daemon) {
    open_rig_with_gateway(store, secrets, None)
}

async fn submit(daemon: &Daemon, req: Intent) -> OperationId {
    match daemon.submit(req).await.expect("submit") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("unexpected submit result: {other:?}"),
    }
}

async fn wait_settled(daemon: &Daemon, id: OperationId) -> (TerminalKind, Value) {
    let mut changes = daemon.feed().changes();
    for _ in 0..4000 {
        let read = daemon.operation(id).await.expect("read").expect("recorded");
        if let (OperationState::Settled(_), Some(result)) = (read.record.state, read.record.result)
        {
            return (result.state, Value::Object(result.output));
        }
        changes.changed().await.expect("feed open");
    }
    panic!("{id} did not settle");
}

#[tokio::test]
async fn connect_auto_resolves_otp_and_password_bindings_without_leaking_secrets() {
    let store = Arc::new(RecordingProfileStore::default());
    let mut values = BTreeMap::new();
    values.insert(
        "work-vpn-otp".into(),
        Ok((SecretKind::Otp, "654321".into())),
    );
    values.insert(
        "work-vpn-pw".into(),
        Ok((SecretKind::Secret, "s3cr3t-vpn-pass".into())),
    );
    let (_dir, daemon) = open_rig(store.clone(), Arc::new(FakeSecretReader { values }));

    let upsert_id = submit(
        &daemon,
        intent(
            "upsert-1",
            "vpn.profile.upsert.v1",
            json!({
                "id": "work",
                "driver": "openvpn",
                "routing_mode": "split_gateway",
                "otp_binding": "work-vpn-otp",
                "password_binding": "work-vpn-pw",
                "username": "alice",
                "domains": ["corp.example"]
            }),
        ),
    )
    .await;
    let (upsert_state, _) = wait_settled(&daemon, upsert_id).await;
    assert_eq!(upsert_state, TerminalKind::Succeeded);

    let connect_id = submit(
        &daemon,
        intent(
            "connect-1",
            "vpn.profile.connect.v1",
            json!({ "id": "work" }),
        ),
    )
    .await;
    let (connect_state, output) = wait_settled(&daemon, connect_id).await;
    assert_eq!(connect_state, TerminalKind::Succeeded);
    assert_eq!(
        store.submitted_passwords.lock().expect("lock").as_slice(),
        &["s3cr3t-vpn-pass"]
    );
    assert_eq!(
        store.submitted_codes.lock().expect("lock").as_slice(),
        &["654321"]
    );

    let serialized = output.to_string();
    assert!(!serialized.contains("654321"));
    assert!(!serialized.contains("s3cr3t-vpn-pass"));
}

#[tokio::test]
async fn connect_falls_back_to_manual_code_entry_when_otp_binding_is_locked() {
    let store = Arc::new(RecordingProfileStore::default());
    let mut values = BTreeMap::new();
    values.insert(
        "work-vpn-otp".into(),
        Err("1Password vault is locked".into()),
    );
    let (_dir, daemon) = open_rig(store.clone(), Arc::new(FakeSecretReader { values }));

    let upsert_id = submit(
        &daemon,
        intent(
            "upsert-locked",
            "vpn.profile.upsert.v1",
            json!({
                "id": "work",
                "driver": "openvpn",
                "otp_binding": "work-vpn-otp",
            }),
        ),
    )
    .await;
    let (upsert_state, _) = wait_settled(&daemon, upsert_id).await;
    assert_eq!(upsert_state, TerminalKind::Succeeded);

    let connect_id = submit(
        &daemon,
        intent(
            "connect-locked",
            "vpn.profile.connect.v1",
            json!({ "id": "work" }),
        ),
    )
    .await;

    let mut changes = daemon.feed().changes();
    let (attempt, purpose) = loop {
        let read = daemon
            .operation(connect_id)
            .await
            .expect("read")
            .expect("recorded");
        if let Some(state) = &read.record.interaction
            && state.open()
        {
            break (state.attempt.get(), state.raised.purpose.clone());
        }
        changes.changed().await.expect("feed open");
    };
    assert!(
        purpose.contains("work-vpn-otp") && purpose.contains("1Password vault is locked"),
        "expected fallback hint in purpose, got: {purpose}"
    );

    daemon
        .deliver(
            connect_id,
            OperationIntent::Answer {
                key: IntentKey::new(format!("attempt-{attempt}")).expect("key"),
                reply: None,
                code: Some(Secret::new("999888".into())),
            },
            person(),
        )
        .await
        .expect("answer");
    let (settled_state, output) = wait_settled(&daemon, connect_id).await;
    assert_eq!(settled_state, TerminalKind::Succeeded);
    assert_eq!(
        store.submitted_codes.lock().expect("lock").as_slice(),
        &["999888"]
    );
    assert!(!output.to_string().contains("999888"));
}

#[tokio::test]
async fn connect_skips_auto_otp_for_passphrase_and_saml_challenges() {
    for (profile_id, kind, url, manual_code) in [
        (
            "sso-vpn",
            "saml_url",
            "https://sso.corp.example/login",
            "sso-token-1",
        ),
        ("key-vpn", "passphrase", "", "my-key-passphrase"),
    ] {
        let store = Arc::new(RecordingProfileStore::default());
        store.live_overrides.lock().expect("lock").insert(
            profile_id.into(),
            LiveProfileStatus {
                id: profile_id.into(),
                driver: "openvpn".into(),
                state: "needs_code".into(),
                default: true,
                endpoint: "vpn.corp.example:1194".into(),
                addresses: Vec::new(),
                domains: Vec::new(),
                routes: Vec::new(),
                pushed_dns: Vec::new(),
                socks_addr: String::new(),
                http_addr: String::new(),
                mfa_mode: "auto".into(),
                routing_mode: "split_gateway".into(),
                attempt_id: "att-1".into(),
                challenge_kind: kind.into(),
                challenge_url: url.into(),
                challenge_prompt: "Complete authentication".into(),
                problem: String::new(),
                problem_code: String::new(),
                next_action: String::new(),
                phase: String::new(),
                phase_since: String::new(),
            },
        );
        let mut values = BTreeMap::new();
        values.insert(
            "work-vpn-otp".into(),
            Ok((SecretKind::Otp, "654321".into())),
        );
        let (_dir, daemon) = open_rig(store.clone(), Arc::new(FakeSecretReader { values }));

        let upsert_id = submit(
            &daemon,
            intent(
                &format!("upsert-{profile_id}"),
                "vpn.profile.upsert.v1",
                json!({
                    "id": profile_id,
                    "driver": "openvpn",
                    "otp_binding": "work-vpn-otp",
                }),
            ),
        )
        .await;
        let (upsert_state, _) = wait_settled(&daemon, upsert_id).await;
        assert_eq!(upsert_state, TerminalKind::Succeeded);

        let connect_id = submit(
            &daemon,
            intent(
                &format!("connect-{profile_id}"),
                "vpn.profile.connect.v1",
                json!({ "id": profile_id }),
            ),
        )
        .await;

        let mut changes = daemon.feed().changes();
        let (attempt, purpose) = loop {
            let read = daemon
                .operation(connect_id)
                .await
                .expect("read")
                .expect("recorded");
            if let Some(state) = &read.record.interaction
                && state.open()
            {
                break (state.attempt.get(), state.raised.purpose.clone());
            }
            changes.changed().await.expect("feed open");
        };
        assert!(
            store.submitted_codes.lock().expect("lock").is_empty(),
            "must not auto-submit TOTP for challenge_kind={kind}"
        );
        if !url.is_empty() {
            assert!(
                purpose.contains(url),
                "expected SAML URL {url} in ask purpose, got: {purpose}"
            );
        }

        daemon
            .deliver(
                connect_id,
                OperationIntent::Answer {
                    key: IntentKey::new(format!("attempt-{attempt}")).expect("key"),
                    reply: None,
                    code: Some(Secret::new(manual_code.into())),
                },
                person(),
            )
            .await
            .expect("answer");
        let (settled_state, _) = wait_settled(&daemon, connect_id).await;
        assert_eq!(settled_state, TerminalKind::Succeeded);
        assert_eq!(
            store.submitted_codes.lock().expect("lock").as_slice(),
            &[manual_code]
        );
    }
}

/// A password manager whose one-time code changes each time it is read.
#[derive(Debug)]
struct RotatingCodes(Mutex<Vec<&'static str>>);

impl SecretReader for RotatingCodes {
    fn secret<'a>(&'a self, _name: &'a str) -> EffectFuture<'a, Result<Vec<u8>, ProcessError>> {
        Box::pin(async move { Ok(self.0.lock().expect("lock").remove(0).as_bytes().to_vec()) })
    }
}

async fn connect_profile(
    store: &Arc<RecordingProfileStore>,
    secrets: Arc<dyn SecretReader>,
    id: &str,
) -> (TerminalKind, Value) {
    let clock = SkippingClock(ManualClock::new(
        "2026-12-03T12:00:00Z".parse().expect("ts"),
    ));
    let (_dir, daemon) = open_rig_full(store.clone(), secrets, None, None, Some(Arc::new(clock)));
    for (verb, arguments) in [
        (
            "vpn.profile.upsert.v1",
            json!({"id": id, "driver": "openvpn", "otp_binding": "work-vpn-otp"}),
        ),
        ("vpn.profile.connect.v1", json!({ "id": id })),
    ] {
        let operation = submit(&daemon, intent(verb, verb, arguments)).await;
        let (state, output) = wait_settled(&daemon, operation).await;
        if verb == "vpn.profile.connect.v1" {
            let read = daemon.operation(operation).await.expect("read");
            let error = read.expect("recorded").record.result.and_then(|r| r.error);
            return (state, error.map_or(output, |e| json!(format!("{e:?}"))));
        }
    }
    unreachable!("the connect settles")
}

// Clicking Connect twice within 30 seconds used to send the same code twice. The server refuses a
// repeat as it refuses a wrong password, so the second attempt looked like bad credentials.
#[tokio::test]
async fn a_code_already_sent_is_never_sent_again() {
    let store = Arc::new(RecordingProfileStore::default());
    store.used_codes.lock().expect("lock").push("111111".into());
    let codes = RotatingCodes(Mutex::new(vec!["111111", "111111", "222222"]));
    let (state, _) = connect_profile(&store, Arc::new(codes), "work").await;
    assert_eq!(state, TerminalKind::Succeeded);
    assert_eq!(
        store.submitted_codes.lock().expect("lock").as_slice(),
        &["222222"]
    );
    let phases = store.phases.lock().expect("lock").clone();
    for shown in ["starting", "getting_code", "waiting_for_new_code"] {
        assert!(phases.contains(&Some(shown)), "{shown} missing: {phases:?}");
    }
    assert_eq!(phases.last(), Some(&None), "no step may linger: {phases:?}");
}

#[tokio::test]
async fn a_failed_attempt_settles_at_once_with_its_cause_and_next_step() {
    for (id, reason) in [
        ("fails-sw-net-auth-failed", "SW_VPN_SIGN_IN_REJECTED"),
        (
            "fails-sw-net-endpoint-unresolved",
            "SW_VPN_SERVER_NOT_FOUND",
        ),
        (
            "fails-sw-net-server-unreachable",
            "SW_VPN_SERVER_UNREACHABLE",
        ),
        (
            "fails-sw-net-tunnel-setup-failed",
            "SW_VPN_TUNNEL_SETUP_FAILED",
        ),
        (
            "fails-sw-net-certificate-invalid",
            "SW_VPN_CERTIFICATE_REJECTED",
        ),
        ("stopped", "SW_VPN_NOT_CONNECTED"),
    ] {
        let store = Arc::new(RecordingProfileStore::default());
        let codes = Arc::new(RotatingCodes(Mutex::new(Vec::new())));
        let (state, output) = connect_profile(&store, codes, id).await;
        assert_eq!(state, TerminalKind::Failed, "{id}");
        let text = output.to_string();
        assert!(text.contains(reason), "{id}: {text}");
        if id != "stopped" {
            assert!(text.contains("It did not work. Do this."), "{id}: {text}");
        }
    }
}

type SplitDnsPatchCall = (String, BTreeMap<String, Vec<String>>);

#[derive(Debug)]
struct RecordingGatewayController {
    dns_status: Mutex<String>,
    persisted: Mutex<Vec<(GatewayPlacement, Option<String>)>>,
    patches: Mutex<Vec<SplitDnsPatchCall>>,
}

impl VpnGatewayController for RecordingGatewayController {
    fn read_snapshot(&self) -> EffectFuture<'_, Result<GatewayHostSnapshot, String>> {
        Box::pin(async move {
            Ok(GatewayHostSnapshot {
                placement: GatewayPlacement::Off,
                active_gateway_ip: None,
                advertised_prefix: Some("198.19.0.0/16".into()),
                tailscale_status_json: r#"{
                    "Self":{"HostName":"linux-box","TailscaleIPs":["100.64.0.10"],"Online":true},
                    "Peer":{
                        "dead":{"HostName":"old-gw","TailscaleIPs":["100.84.141.77"],"Online":false},
                        "live":{"HostName":"sw-vpn-gw","TailscaleIPs":["100.84.141.88"],"Online":true,"PrimaryRoutes":["198.19.0.0/16"]}
                    }
                }"#
                .into(),
                dns_status_text: self.dns_status.lock().expect("lock").clone(),
                has_full_tunnel_shadow: false,
                bridge: Default::default(),
                owned_domains: Default::default(),
                ledger_seeded: false,
            })
        })
    }

    fn persist_placement(
        &self,
        placement: GatewayPlacement,
        target_ip: Option<String>,
    ) -> EffectFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.persisted
                .lock()
                .expect("lock")
                .push((placement, target_ip));
            Ok(())
        })
    }

    fn patch_split_dns(
        &self,
        oauth_client_id: String,
        _oauth_client_secret: String,
        patch: BTreeMap<String, Vec<String>>,
    ) -> EffectFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let mut next = String::from("Split DNS:\n");
            for (domain, ips) in &patch {
                if !ips.is_empty() {
                    next.push_str(&format!("  {domain} -> {}\n", ips.join(", ")));
                }
            }
            *self.dns_status.lock().expect("lock") = next;
            self.patches
                .lock()
                .expect("lock")
                .push((oauth_client_id, patch));
            Ok(())
        })
    }
}

#[tokio::test]
async fn gateway_reconcile_audits_drift_and_patches_split_dns_via_secret_binding() {
    let store = Arc::new(RecordingProfileStore::default());
    let controller = Arc::new(RecordingGatewayController {
        dns_status: Mutex::new("Split DNS:\n  corp.example -> 100.84.141.77\n".into()),
        persisted: Mutex::new(Vec::new()),
        patches: Mutex::new(Vec::new()),
    });
    let mut values = BTreeMap::new();
    values.insert(
        "tailscale-dns-oauth".into(),
        Ok((
            SecretKind::Secret,
            "k123456:tskey-client-super-secret-val".into(),
        )),
    );
    let (_dir, daemon) = open_rig_with_gateway(
        store,
        Arc::new(FakeSecretReader { values }),
        Some(controller.clone()),
    );

    // 1. Dry-run detects SW_VPN_SPLIT_DNS_STALE without mutating anything.
    let audit_id = submit(
        &daemon,
        intent(
            "gw-audit-1",
            "vpn.gateway.reconcile.v1",
            json!({ "dry_run": true }),
        ),
    )
    .await;
    let (audit_state, audit_out) = wait_settled(&daemon, audit_id).await;
    assert_eq!(audit_state, TerminalKind::Succeeded);
    assert_eq!(audit_out["audit"]["healthy"], json!(false));
    assert_eq!(audit_out["audit"]["stale_domains"], json!(["corp.example"]));
    assert_eq!(
        audit_out["audit"]["findings"][0]["reason"],
        json!("SW_VPN_SPLIT_DNS_STALE")
    );
    assert!(controller.patches.lock().expect("lock").is_empty());

    // 2. Without take_over, mutating an unowned Split DNS entry fails with SW_VPN_SPLIT_DNS_CONFLICT.
    let conflict_id = submit(
        &daemon,
        intent(
            "gw-rec-conflict",
            "vpn.gateway.reconcile.v1",
            json!({
                "placement": "local-linux",
                "target_ip": "100.84.141.88",
                "domains": ["corp.example"]
            }),
        ),
    )
    .await;
    let (conflict_state, _) = wait_settled(&daemon, conflict_id).await;
    assert_eq!(conflict_state, TerminalKind::Failed);
    assert!(controller.patches.lock().expect("lock").is_empty());

    // 3. Rejects reserved suffixes like ts.net with SW_VPN_INVALID_DOMAIN.
    let invalid_id = submit(
        &daemon,
        intent(
            "gw-rec-invalid-domain",
            "vpn.gateway.reconcile.v1",
            json!({
                "placement": "local-linux",
                "target_ip": "100.84.141.88",
                "domains": ["foo.ts.net"]
            }),
        ),
    )
    .await;
    let (invalid_state, _) = wait_settled(&daemon, invalid_id).await;
    assert_eq!(invalid_state, TerminalKind::Failed);

    // 4. With take_over=true, reconcile updates Split DNS via SecretReader and never leaks OAuth secret.
    let rec_id = submit(
        &daemon,
        intent(
            "gw-rec-1",
            "vpn.gateway.reconcile.v1",
            json!({
                "placement": "local-linux",
                "target_ip": "100.84.141.88",
                "domains": ["corp.example"],
                "take_over": true
            }),
        ),
    )
    .await;
    let (rec_state, rec_out) = wait_settled(&daemon, rec_id).await;
    assert_eq!(rec_state, TerminalKind::Succeeded);
    assert_eq!(rec_out["audit"]["healthy"], json!(true));
    assert_eq!(rec_out["updated_domains"], json!(["corp.example"]));
    assert!(
        !rec_out
            .to_string()
            .contains("tskey-client-super-secret-val")
    );

    let patches = controller.patches.lock().expect("lock");
    assert_eq!(patches.len(), 1);
    assert_eq!(patches[0].0, "k123456");
    assert_eq!(
        patches[0].1.get("corp.example").map(Vec::as_slice),
        Some(&["100.84.141.88".to_owned()][..])
    );
}

#[tokio::test]
async fn gateway_reconcile_turning_off_succeeds_even_without_oauth_binding() {
    let store = Arc::new(RecordingProfileStore::default());
    let controller = Arc::new(RecordingGatewayController {
        dns_status: Mutex::new("Split DNS:\n  corp.example -> 100.84.141.77\n".into()),
        persisted: Mutex::new(Vec::new()),
        patches: Mutex::new(Vec::new()),
    });
    let (_dir, daemon) = open_rig_with_gateway(
        store,
        Arc::new(FakeSecretReader {
            values: BTreeMap::new(),
        }),
        Some(controller.clone()),
    );

    let off_id = submit(
        &daemon,
        intent(
            "gw-off-no-oauth",
            "vpn.gateway.reconcile.v1",
            json!({ "placement": "off" }),
        ),
    )
    .await;
    let (state, out) = wait_settled(&daemon, off_id).await;
    assert_eq!(
        state,
        TerminalKind::Succeeded,
        "turning gateway off must succeed even when tailscale-dns-oauth is missing: {out}"
    );
    assert_eq!(out["placement"], json!("off"));
    assert!(
        out["cleared_domains"].is_null() || out["cleared_domains"] == json!([]),
        "expected no cleared domains when OAuth is missing: {out}"
    );
    assert!(controller.patches.lock().expect("lock").is_empty());
    assert_eq!(
        controller.persisted.lock().expect("lock").as_slice(),
        &[(GatewayPlacement::Off, None)]
    );
}

#[derive(Debug)]
struct ScopedFakePackSource {
    by_context: BTreeMap<String, Vec<VpnPackSummary>>,
}

impl VpnPackSource for ScopedFakePackSource {
    fn packs_for_context(&self, context: &str) -> Vec<VpnPackSummary> {
        self.by_context.get(context).cloned().unwrap_or_default()
    }
}

#[tokio::test]
async fn vpn_packs_observe_is_empty_without_packs_and_checks_binding_status_per_context() {
    let store = Arc::new(RecordingProfileStore::default());
    let mut values = BTreeMap::new();
    values.insert(
        "work-vpn-otp".into(),
        Ok((SecretKind::Otp, "123456".into())),
    );
    let mut by_context = BTreeMap::new();
    by_context.insert(
        "default".into(),
        vec![VpnPackSummary {
            bundle: "acme-org-pack".into(),
            rules: vec![VpnPackRuleSummary {
                domain: "corp.example".into(),
                action: "proxy".into(),
                reason: Some("Internal Git & portals".into()),
            }],
            profiles: vec![VpnPackProfileSummary {
                id: "corp-vpn".into(),
                label: "Corp Remote Access".into(),
                driver: "openvpn".into(),
                routing_mode: Some("split-gateway".into()),
                mfa_mode: Some("auto".into()),
                otp_binding: Some("work-vpn-otp".into()),
                password_binding: None,
                domains: vec!["corp.example".into()],
                routes: Vec::new(),
            }],
            recommended_bindings: vec![
                VpnPackBindingStatus {
                    name: "work-vpn-otp".into(),
                    kind: "otp".into(),
                    purpose: "2FA code".into(),
                    configured: false,
                },
                VpnPackBindingStatus {
                    name: "tailscale-dns-oauth".into(),
                    kind: "username_password".into(),
                    purpose: "Tailscale Split DNS sync".into(),
                    configured: false,
                },
            ],
        }],
    );

    // 1. Clean host (no pack_source) returns empty packs with zero errors.
    let (_d1, clean_daemon) = open_rig_full(
        store.clone(),
        Arc::new(FakeSecretReader {
            values: values.clone(),
        }),
        None,
        None,
        None,
    );
    let clean_id = submit(
        &clean_daemon,
        intent("packs-clean", "vpn.packs.observe.v1", json!({})),
    )
    .await;
    let (clean_state, clean_out) = wait_settled(&clean_daemon, clean_id).await;
    assert_eq!(clean_state, TerminalKind::Succeeded);
    assert_eq!(clean_out["packs"], json!([]));

    // 2. Pack enrolled in default context surfaces rules + configured/missing binding flags.
    let (_d2, pack_daemon) = open_rig_full(
        store,
        Arc::new(FakeSecretReader { values }),
        None,
        Some(Arc::new(ScopedFakePackSource { by_context })),
        None,
    );
    let pack_id = submit(
        &pack_daemon,
        intent("packs-enrolled", "vpn.packs.observe.v1", json!({})),
    )
    .await;
    let (pack_state, pack_out) = wait_settled(&pack_daemon, pack_id).await;
    assert_eq!(pack_state, TerminalKind::Succeeded);
    assert_eq!(pack_out["packs"][0]["bundle"], json!("acme-org-pack"));
    assert_eq!(
        pack_out["packs"][0]["recommended_bindings"][0]["configured"],
        json!(true)
    );
    assert_eq!(
        pack_out["packs"][0]["recommended_bindings"][1]["configured"],
        json!(false)
    );
}

#[tokio::test]
async fn upsert_redacts_secrets_from_sqlite_journal_and_views_while_delivering_to_store() {
    let store = Arc::new(RecordingProfileStore::default());
    let (dir, daemon) = open_rig(
        store.clone(),
        Arc::new(FakeSecretReader {
            values: BTreeMap::new(),
        }),
    );

    let canary_pw = "test-vpn-password-fixture";
    let canary_pass = "test-vpn-passphrase-fixture";
    let canary_cfg = "remote vpn.example 1194\n# test-vpn-config-fixture\n";

    let upsert_id = submit(
        &daemon,
        intent(
            "upsert-secret-redaction",
            "vpn.profile.upsert.v1",
            json!({
                "id": "redteam",
                "driver": "openvpn",
                "target": "vpn.example:1194",
                "username": "redteam-user",
                "password": canary_pw,
                "passphrase": canary_pass,
                "config_content": canary_cfg,
            }),
        ),
    )
    .await;
    let (state, output) = wait_settled(&daemon, upsert_id).await;
    assert_eq!(state, TerminalKind::Succeeded);
    assert_eq!(output["profile"]["has_credentials"], json!(true));

    // The live handler MUST receive the real plaintext credentials to write into 0600 storage.
    let delivered = store.upserted_secrets.lock().expect("lock").clone();
    assert_eq!(
        delivered,
        vec![(
            Some(canary_pw.to_owned()),
            Some(canary_pass.to_owned()),
            Some(canary_cfg.to_owned()),
        )]
    );

    // The recorded Operation record & View arguments MUST hold "[REDACTED]", never plaintext.
    let op_read = daemon
        .operation(upsert_id)
        .await
        .expect("read op")
        .expect("recorded");
    let op_args = op_read.record.arguments.to_string();
    for canary in [canary_pw, canary_pass, canary_cfg] {
        assert!(
            !op_args.contains(canary),
            "Operation arguments leaked canary {canary:?}: {op_args}"
        );
    }
    assert_eq!(op_read.record.arguments["password"], json!("[REDACTED]"));
    assert_eq!(op_read.record.arguments["passphrase"], json!("[REDACTED]"));
    assert_eq!(
        op_read.record.arguments["config_content"],
        json!("[REDACTED]")
    );

    // Neither swd.db nor swd.db-wal may contain a single byte of any canary string.
    for suffix in ["swd.db", "swd.db-wal"] {
        let path = dir.path().join(suffix);
        if let Ok(bytes) = std::fs::read(&path) {
            let lossy = String::from_utf8_lossy(&bytes);
            for canary in [canary_pw, canary_pass, canary_cfg] {
                assert!(
                    !lossy.contains(canary),
                    "{suffix} leaked plaintext canary {canary:?}"
                );
            }
        }
    }

    // Replaying the redacted marker directly (e.g. after a crash before run) fails cleanly.
    let replay_id = submit(
        &daemon,
        intent(
            "upsert-redacted-replay",
            "vpn.profile.upsert.v1",
            json!({
                "id": "redteam",
                "driver": "openvpn",
                "password": "[REDACTED]",
            }),
        ),
    )
    .await;
    let (replay_state, _) = wait_settled(&daemon, replay_id).await;
    assert_eq!(replay_state, TerminalKind::Failed);
}

#[tokio::test]
async fn gateway_reconcile_test_oauth_verifies_binding_without_mutating() {
    let store = Arc::new(RecordingProfileStore::default());
    let mut values = BTreeMap::new();
    values.insert(
        "tailscale-dns-oauth".to_owned(),
        Ok((SecretKind::UsernamePassword, "ts-cid:ts-csec".into())),
    );
    let gw = Arc::new(RecordingGatewayController {
        dns_status: Mutex::new(String::new()),
        persisted: Mutex::new(Vec::new()),
        patches: Mutex::new(Vec::new()),
    });
    let (_dir, daemon) = open_rig_with_gateway(
        store,
        Arc::new(FakeSecretReader { values }),
        Some(gw.clone()),
    );

    let ok_id = submit(
        &daemon,
        intent(
            "gateway-test-oauth-ok",
            "vpn.gateway.reconcile.v1",
            json!({ "dry_run": true, "test_oauth": true }),
        ),
    )
    .await;
    let (state, result) = wait_settled(&daemon, ok_id).await;
    assert_eq!(state, TerminalKind::Succeeded);
    assert_eq!(result["oauth_test"]["ok"], json!(true));
    assert!(gw.patches.lock().expect("lock").is_empty());

    let missing_id = submit(
        &daemon,
        intent(
            "gateway-test-oauth-missing",
            "vpn.gateway.reconcile.v1",
            json!({ "dry_run": true, "test_oauth": true, "oauth_binding": "missing-oauth" }),
        ),
    )
    .await;
    let (state, result) = wait_settled(&daemon, missing_id).await;
    assert_eq!(state, TerminalKind::Succeeded);
    assert_eq!(result["oauth_test"]["ok"], json!(false));
    assert!(gw.patches.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn cancel_interrupts_a_stalled_connect_without_advancing_the_clock() {
    let store = Arc::new(RecordingProfileStore::default());
    let (_dir, daemon) = open_rig(
        store.clone(),
        Arc::new(FakeSecretReader {
            values: BTreeMap::new(),
        }),
    );
    let upsert = submit(
        &daemon,
        intent(
            "add-stalled",
            "vpn.profile.upsert.v1",
            json!({"id":"stalled", "driver":"openvpn"}),
        ),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, upsert).await.0,
        TerminalKind::Succeeded
    );
    let id = submit(
        &daemon,
        intent(
            "connect-stalled",
            "vpn.profile.connect.v1",
            json!({"id":"stalled"}),
        ),
    )
    .await;
    store.started.notified().await;
    daemon
        .deliver(
            id,
            OperationIntent::Cancel {
                key: IntentKey::new("cancel-stalled").expect("key"),
            },
            person(),
        )
        .await
        .expect("cancel");
    assert_eq!(wait_settled(&daemon, id).await.0, TerminalKind::Cancelled);
    assert!(
        store
            .settled
            .lock()
            .expect("lock")
            .contains(&(id, TerminalKind::Cancelled))
    );
    let next = submit(
        &daemon,
        intent(
            "retry-stalled",
            "vpn.profile.connect.v1",
            json!({"id":"stalled"}),
        ),
    )
    .await;
    store.started.notified().await;
    daemon
        .deliver(
            next,
            OperationIntent::Cancel {
                key: IntentKey::new("cancel-retry").expect("key"),
            },
            person(),
        )
        .await
        .expect("cancel");
    assert_eq!(wait_settled(&daemon, next).await.0, TerminalKind::Cancelled);
}

#[tokio::test]
async fn cancel_while_waiting_for_a_code_notifies_the_profile_store() {
    let store = Arc::new(RecordingProfileStore::default());
    let (_dir, daemon) = open_rig(
        store.clone(),
        Arc::new(FakeSecretReader {
            values: BTreeMap::new(),
        }),
    );
    let upsert = submit(
        &daemon,
        intent(
            "add-prompt",
            "vpn.profile.upsert.v1",
            json!({"id":"work","driver":"openvpn"}),
        ),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, upsert).await.0,
        TerminalKind::Succeeded
    );
    let id = submit(
        &daemon,
        intent(
            "connect-prompt",
            "vpn.profile.connect.v1",
            json!({"id":"work"}),
        ),
    )
    .await;
    let mut changes = daemon.feed().changes();
    loop {
        let read = daemon.operation(id).await.expect("read").expect("recorded");
        if read.record.interaction.as_ref().is_some_and(|i| i.open()) {
            break;
        }
        changes.changed().await.expect("feed open");
    }
    daemon
        .deliver(
            id,
            OperationIntent::Cancel {
                key: IntentKey::new("cancel-prompt").expect("key"),
            },
            person(),
        )
        .await
        .expect("cancel");
    assert_eq!(wait_settled(&daemon, id).await.0, TerminalKind::Cancelled);
    loop {
        let notified = store.settled_notify.notified();
        if store
            .settled
            .lock()
            .expect("lock")
            .contains(&(id, TerminalKind::Cancelled))
        {
            break;
        }
        notified.await;
    }
    assert!(store.submitted_codes.lock().expect("lock").is_empty());
}
