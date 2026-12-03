//! Integration tests for VPN profile routing modes and secret-binding 2FA / password resolution.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sw_compute::{
    Clock, ManualClock, ProcessError, ProcessOutput, ProcessRequest, ProcessRunner, ResolvedSecret,
    SecretBytes, SecretKind, SecretReader,
};
use sw_core::{Composer, Daemon, DriverConfig, Open, Started, driver};
use sw_family_vpn::{
    Host, Placement, ProfileConnectRequest, ProfileUpsertRequest, Reach, Settings,
    StoredProfileRow, VpnMfaMode, VpnProfileStore, VpnRoutingMode, register,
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

#[derive(Debug)]
struct FixedHost;
impl Host for FixedHost {
    fn placement(&self) -> Result<Placement, String> {
        Ok(Placement::Userspace)
    }
    fn switched_off(&self) -> bool {
        false
    }
    fn record_switch(&self, _off: bool) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Debug, Default)]
struct RecordingProfileStore {
    profiles: Mutex<BTreeMap<String, StoredProfileRow>>,
    submitted_codes: Mutex<Vec<String>>,
    submitted_passwords: Mutex<Vec<String>>,
}

impl VpnProfileStore for RecordingProfileStore {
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
            let mut map = self.profiles.lock().expect("lock");
            let password_binding = if req.clear_password_binding {
                None
            } else {
                req.password_binding
            };
            let has_credentials =
                req.username.is_some() || req.password.is_some() || password_binding.is_some();
            let row = StoredProfileRow {
                id: req.id.clone(),
                driver: req.driver,
                placement: "userspace".into(),
                default: req.make_default || map.is_empty(),
                state: "disconnected".into(),
                switched_off: false,
                enabled: req.enabled,
                routing_mode: req.routing_mode.unwrap_or(VpnRoutingMode::SplitGateway),
                remote: req.target,
                protocol: req.protocol,
                domains: req.domains,
                routes: req.routes,
                dns: req.dns,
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
            if let Some(code) = req.code {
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

fn open_rig(
    store: Arc<RecordingProfileStore>,
    secrets: Arc<dyn SecretReader>,
) -> (tempfile::TempDir, Daemon) {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(
        "2026-12-03T12:00:00Z".parse().expect("ts"),
    ));
    let reach = Reach {
        placement: Placement::Userspace,
        gateway: None,
        runner: Arc::new(NoopRunner),
        clock: clock.clone(),
        host: Arc::new(FixedHost),
        steps: None,
        guards: false,
        contract_version: 8,
        profiles: BTreeMap::new(),
        default_vpn: "work".into(),
        multi_gateway: None,
        profile_store: Some(store),
        secrets: Some(secrets),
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
