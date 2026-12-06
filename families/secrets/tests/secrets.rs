//! Integration and zero-leak security tests for `sw-family-secrets`.
#![allow(
    clippy::disallowed_methods,
    reason = "integration tests write fixture secrets.env files in a tempdir"
)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use serde_json::json;
use sw_compute::{
    ManualClock, ProcessError, ProcessOutput, ProcessRequest, ProcessRunner, SecretBytes,
    SecretKind, SecretReader,
};
use sw_config::{
    ContextConfig, SecretBindingConfig, SecretBindingKind, SecretBindingPolicy,
    SecretProviderConfig, SecretProviderKind, SecretsConfig,
};
use sw_family_secrets::{
    Family, ProviderState, SecretCommandOutput, SecretCommandRunner, SecretError,
    SecretsConfigStore, SecretsRegistry,
};
use sw_kernel_types::EffectFuture;

#[derive(Debug, Default)]
struct FakeRunner {
    replies: Mutex<Vec<Result<ProcessOutput, ProcessError>>>,
    seen: Mutex<Vec<ProcessRequest>>,
}

impl FakeRunner {
    fn with_replies(replies: Vec<Result<ProcessOutput, ProcessError>>) -> Arc<Self> {
        Arc::new(Self {
            replies: Mutex::new(replies),
            seen: Mutex::new(Vec::new()),
        })
    }

    fn ok(stdout: &str) -> Result<ProcessOutput, ProcessError> {
        Ok(ProcessOutput {
            status: 0,
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
            truncated: 0,
        })
    }

    fn err_status(stderr: &str) -> Result<ProcessOutput, ProcessError> {
        Ok(ProcessOutput {
            status: 1,
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
            truncated: 0,
        })
    }
}

impl ProcessRunner for FakeRunner {
    fn run<'a>(
        &'a self,
        request: ProcessRequest,
    ) -> EffectFuture<'a, Result<ProcessOutput, ProcessError>> {
        Box::pin(async move {
            self.seen.lock().expect("seen lock").push(request);
            let mut guard = self.replies.lock().expect("replies lock");
            if guard.is_empty() {
                return Err(ProcessError::Spawn {
                    program: "fake".into(),
                    message: "no scripted reply".into(),
                });
            }
            guard.remove(0)
        })
    }
}

#[derive(Debug, Default)]
struct MemoryConfigStore {
    edits: Mutex<Vec<String>>,
}

impl SecretsConfigStore for MemoryConfigStore {
    fn upsert_provider(
        &self,
        context: Option<&str>,
        id: &str,
        _provider: &SecretProviderConfig,
    ) -> Result<(), String> {
        self.edits.lock().expect("edits lock").push(format!(
            "upsert_provider:{}:{id}",
            context.unwrap_or("default")
        ));
        Ok(())
    }

    fn remove_provider(&self, context: Option<&str>, id: &str) -> Result<bool, String> {
        self.edits.lock().expect("edits lock").push(format!(
            "remove_provider:{}:{id}",
            context.unwrap_or("default")
        ));
        Ok(true)
    }

    fn upsert_binding(
        &self,
        context: Option<&str>,
        name: &str,
        _binding: &SecretBindingConfig,
    ) -> Result<(), String> {
        self.edits
            .lock()
            .expect("edits lock")
            .push(format!("upsert:{}:{name}", context.unwrap_or("default")));
        Ok(())
    }

    fn remove_binding(&self, context: Option<&str>, name: &str) -> Result<bool, String> {
        self.edits
            .lock()
            .expect("edits lock")
            .push(format!("remove:{}:{name}", context.unwrap_or("default")));
        Ok(true)
    }
}

#[derive(Debug)]
struct EchoingCommandRunner;

impl SecretCommandRunner for EchoingCommandRunner {
    fn run<'a>(
        &'a self,
        argv: &'a [String],
        _cwd: Option<&'a str>,
        env: Vec<(String, SecretBytes)>,
        _timeout_seconds: u64,
    ) -> EffectFuture<'a, Result<SecretCommandOutput, String>> {
        Box::pin(async move {
            // Deliberately echo injected secret values on BOTH stdout and stderr to prove
            // `secrets.run.v1` scrubs every resolved secret before returning to the caller.
            let mut stdout = format!("cmd={}", argv.join(" "));
            let mut stderr = String::new();
            for (k, v) in &env {
                let s = v.as_str().unwrap_or("");
                stdout.push_str(&format!(" {k}={s}"));
                stderr.push_str(&format!("leaked:{s}\n"));
            }
            Ok(SecretCommandOutput {
                exit_code: 0,
                stdout,
                stderr,
            })
        })
    }
}

fn sample_host_config(env_file: &std::path::Path) -> SecretsConfig {
    let mut providers = BTreeMap::new();
    providers.insert(
        "work-op".into(),
        SecretProviderConfig {
            kind: SecretProviderKind::OnePassword,
            vault: Some("Work".into()),
            ..SecretProviderConfig::default()
        },
    );
    providers.insert(
        "personal-bw".into(),
        SecretProviderConfig {
            kind: SecretProviderKind::Bitwarden,
            ..SecretProviderConfig::default()
        },
    );
    providers.insert(
        "local-env".into(),
        SecretProviderConfig {
            kind: SecretProviderKind::EnvFile,
            path: Some(env_file.display().to_string()),
            ..SecretProviderConfig::default()
        },
    );

    let mut bindings = BTreeMap::new();
    bindings.insert(
        "work-vpn-otp".into(),
        SecretBindingConfig {
            provider: "work-op".into(),
            item: "Corp OpenVPN".into(),
            kind: SecretBindingKind::Otp,
            policy: SecretBindingPolicy::Ask,
            tags: vec!["vpn".into()],
            ..SecretBindingConfig::default()
        },
    );
    bindings.insert(
        "bw-db".into(),
        SecretBindingConfig {
            provider: "personal-bw".into(),
            item: "Staging DB".into(),
            kind: SecretBindingKind::UsernamePassword,
            policy: SecretBindingPolicy::Allow,
            ..SecretBindingConfig::default()
        },
    );
    bindings.insert(
        "env-api".into(),
        SecretBindingConfig {
            provider: "local-env".into(),
            item: "API_TOKEN".into(),
            kind: SecretBindingKind::Secret,
            policy: SecretBindingPolicy::Allow,
            ..SecretBindingConfig::default()
        },
    );
    bindings.insert(
        "forbidden-secret".into(),
        SecretBindingConfig {
            provider: "local-env".into(),
            item: "API_TOKEN".into(),
            kind: SecretBindingKind::Secret,
            policy: SecretBindingPolicy::Deny,
            ..SecretBindingConfig::default()
        },
    );

    SecretsConfig {
        providers,
        bindings,
    }
}

#[tokio::test]
async fn resolves_1password_otp_bitwarden_pair_and_env_file_without_leaking_in_debug() {
    let dir = tempfile::tempdir().unwrap();
    let env_file = dir.path().join("secrets.env");
    std::fs::write(&env_file, "export API_TOKEN=\"tok_secret_987654\"\n").unwrap();

    let runner = FakeRunner::with_replies(vec![
        FakeRunner::ok("482910\n"),
        FakeRunner::ok(r#"{"login":{"username":"dbadmin","password":"pg_super_secret_pw"}}"#),
    ]);
    let clock = Arc::new(ManualClock::new(
        Timestamp::from_second(1_700_000_020).unwrap(),
    ));
    let registry = SecretsRegistry::new(
        sample_host_config(&env_file),
        &BTreeMap::new(),
        dir.path().to_path_buf(),
        runner.clone(),
        clock,
    );

    let otp = registry
        .resolve_named("default", "work-vpn-otp", Some(SecretKind::Otp))
        .await
        .unwrap();
    assert_eq!(otp.bytes.as_str().unwrap(), "482910");
    assert_eq!(otp.ttl_seconds, Some(20));
    assert!(!format!("{otp:?}").contains("482910"));

    let db = registry
        .resolve_named("default", "bw-db", Some(SecretKind::UsernamePassword))
        .await
        .unwrap();
    assert_eq!(db.username.as_deref(), Some("dbadmin"));
    assert_eq!(db.bytes.as_str().unwrap(), "pg_super_secret_pw");
    assert!(!format!("{db:?}").contains("pg_super_secret_pw"));

    let env_secret = registry
        .secret_in_context("default", "binding:env-api")
        .await
        .unwrap();
    assert_eq!(env_secret, b"tok_secret_987654");

    // Verify 1Password CLI call passed --vault and --otp, never any secret in argv.
    let seen = runner.seen.lock().unwrap();
    assert_eq!(seen[0].program.to_string_lossy(), "op");
    assert!(seen[0].args.contains(&"--otp".to_owned()));
    assert!(seen[0].args.contains(&"Work".to_owned()));
}

#[tokio::test]
async fn enforces_context_boundaries_deny_policy_and_kind_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let env_file = dir.path().join("secrets.env");
    std::fs::write(&env_file, "API_TOKEN=tok_host_only_12345\n").unwrap();

    let mut contexts = BTreeMap::new();
    contexts.insert(
        "work".into(),
        ContextConfig {
            inherit_host_secrets: false,
            ..ContextConfig::default()
        },
    );

    let runner = FakeRunner::with_replies(Vec::new());
    let clock = Arc::new(ManualClock::new(
        Timestamp::from_second(1_700_000_000).unwrap(),
    ));
    let registry = SecretsRegistry::new(
        sample_host_config(&env_file),
        &contexts,
        dir.path().to_path_buf(),
        runner,
        clock,
    );

    let err = registry
        .resolve_named("work", "env-api", None)
        .await
        .unwrap_err();
    assert!(matches!(err, SecretError::ContextViolation { .. }));

    let denied = registry
        .resolve_named("default", "forbidden-secret", None)
        .await
        .unwrap_err();
    assert!(matches!(denied, SecretError::Denied { .. }));

    let mismatch = registry
        .resolve_named("default", "env-api", Some(SecretKind::Otp))
        .await
        .unwrap_err();
    assert!(matches!(mismatch, SecretError::KindMismatch { .. }));
}

#[tokio::test]
async fn provider_health_reports_locked_and_missing_cli_accurately() {
    let dir = tempfile::tempdir().unwrap();
    let env_file = dir.path().join("secrets.env");
    std::fs::write(&env_file, "API_TOKEN=ok\n").unwrap();

    // Providers iterate in BTreeMap key order: local-env (no runner), personal-bw, work-op
    let runner = FakeRunner::with_replies(vec![
        FakeRunner::ok(r#"{"status":"locked"}"#),
        FakeRunner::err_status("error: not signed in"),
    ]);
    let clock = Arc::new(ManualClock::new(
        Timestamp::from_second(1_700_000_000).unwrap(),
    ));
    let registry = SecretsRegistry::new(
        sample_host_config(&env_file),
        &BTreeMap::new(),
        dir.path().to_path_buf(),
        runner,
        clock,
    );

    let health = registry.observe_providers(None).await;
    assert_eq!(health.len(), 3);
    assert_eq!(health[0].id, "local-env");
    assert_eq!(health[0].state, ProviderState::Ready);
    assert_eq!(health[1].id, "personal-bw");
    assert_eq!(health[1].state, ProviderState::Locked);
    assert_eq!(health[2].id, "work-op");
    assert_eq!(health[2].state, ProviderState::Unauthenticated);
}

#[tokio::test]
async fn daemon_end_to_end_bind_test_and_run_never_leak_secret_bytes() {
    use sw_compute::Clock;
    use sw_core::Composer;
    use sw_core::driver::{self, DriverConfig, Open, Started};
    use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
    use sw_kernel::{
        CapabilityName, FoldSpec, Intent, IntentKey, KernelConfig, OperationState, Principal,
        RngIds, Submitted, Terminal,
    };

    let dir = tempfile::tempdir().unwrap();
    let env_file = dir.path().join("secrets.env");
    std::fs::write(&env_file, "export MY_DB_PASS=ultra_secret_password_99\n").unwrap();

    let runner = FakeRunner::with_replies(Vec::new());
    let clock = Arc::new(ManualClock::new(
        Timestamp::from_second(1_700_000_000).unwrap(),
    ));
    let registry = Arc::new(SecretsRegistry::new(
        sample_host_config(&env_file),
        &BTreeMap::new(),
        dir.path().to_path_buf(),
        runner,
        clock.clone(),
    ));
    let config_store = Arc::new(MemoryConfigStore::default());

    let mut composer = Composer::new();
    sw_family_secrets::register(
        &mut composer,
        Family {
            registry,
            config_store: config_store.clone(),
            command_runner: Arc::new(EchoingCommandRunner),
        },
    )
    .unwrap();
    let composition = composer.compose(1).unwrap();
    let policy = Policy {
        layers: vec![Layer::shipped("test").unwrap()],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "*@*".into(),
                action: "secrets.*".into(),
                resources: vec!["*".into()],
                context: Default::default(),
            }],
        )
        .unwrap(),
        evaluator: FoldSpec {
            view: "evaluator".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .unwrap(),
    };
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy,
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(42)),
            clock: clock_dyn,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .unwrap();

    let person: Principal = "example@gate".parse().unwrap();
    let run_verb = |key: &str, cap: &str, args: serde_json::Value| {
        let daemon = daemon.clone();
        let person = person.clone();
        let key = key.to_owned();
        let cap = cap.to_owned();
        async move {
            let op_id = match daemon
                .submit(Intent {
                    principal: person,
                    delegation: None,
                    parent: None,
                    key: IntentKey::new(&key).unwrap(),
                    capability: CapabilityName::new(&cap).unwrap(),
                    arguments: args,
                    expires: None,
                    preconditions: Vec::new(),
                    context: Default::default(),
                })
                .await
                .unwrap()
            {
                Submitted::Accepted { operation, .. } => operation,
                other => panic!("{cap} not accepted: {other:?}"),
            };
            let mut changes = daemon.feed().changes();
            for _ in 0..500 {
                let read = daemon.operation(op_id).await.unwrap().unwrap();
                if matches!(read.record.state, OperationState::Settled(_)) {
                    return read;
                }
                let _ = changes.changed().await;
            }
            panic!("{cap} never settled");
        }
    };

    // 1. Bind a new secret.
    let bind_op = run_verb(
        "k-bind-1",
        sw_family_secrets::BIND,
        json!({
            "name": "my-db",
            "provider": "local-env",
            "item": "MY_DB_PASS",
            "kind": "secret",
            "policy": "allow"
        }),
    )
    .await;
    assert_eq!(
        bind_op.record.state,
        OperationState::Settled(Terminal::Succeeded)
    );
    assert!(!format!("{:?}", bind_op.record).contains("ultra_secret_password_99"));

    // 2. Test the binding: succeeds and NEVER leaks the secret value.
    let test_op = run_verb(
        "k-test-1",
        sw_family_secrets::TEST,
        json!({ "name": "my-db" }),
    )
    .await;
    assert_eq!(
        test_op.record.state,
        OperationState::Settled(Terminal::Succeeded)
    );
    let test_text = format!("{:?}", test_op.journal);
    assert!(!test_text.contains("ultra_secret_password_99"));

    // 3. Run command that intentionally echoes the injected secret on stdout + stderr:
    //    output MUST be completely scrubbed!
    let run_op = run_verb(
        "k-run-1",
        sw_family_secrets::RUN,
        json!({
            "argv": ["env-check"],
            "secrets": { "PGPASSWORD": "my-db" }
        }),
    )
    .await;
    assert_eq!(
        run_op.record.state,
        OperationState::Settled(Terminal::Succeeded)
    );
    let run_text = format!("{:?}", run_op.journal);
    assert!(run_text.contains("[REDACTED]"));
    assert!(!run_text.contains("ultra_secret_password_99"));

    // 4. Unbind cleanly.
    let unbind_op = run_verb(
        "k-unbind-1",
        sw_family_secrets::UNBIND,
        json!({ "name": "my-db" }),
    )
    .await;
    assert_eq!(
        unbind_op.record.state,
        OperationState::Settled(Terminal::Succeeded)
    );
    assert_eq!(config_store.edits.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn provider_items_returns_metadata_only_and_never_exposes_totp_seed() {
    let dir = tempfile::tempdir().unwrap();
    let env_file = dir.path().join("secrets.env");
    std::fs::write(&env_file, "export FOO_KEY=secret_value_never_returned\n").unwrap();

    let runner = FakeRunner::with_replies(vec![FakeRunner::ok(
        r#"[{"id":"bw-1","name":"Corp VPN","login":{"totp":"JBSWY3DPEHPK3PXP"},"fields":[{"name":"pin"}]}]"#,
    )]);
    let clock = Arc::new(ManualClock::new(
        Timestamp::from_second(1_700_000_020).unwrap(),
    ));
    let registry = SecretsRegistry::new(
        sample_host_config(&env_file),
        &BTreeMap::new(),
        dir.path().to_path_buf(),
        runner,
        clock,
    );

    let bw_items = registry
        .list_provider_items(None, "personal-bw", Some("vpn"))
        .await
        .unwrap();
    assert_eq!(bw_items.len(), 1);
    assert_eq!(bw_items[0].title, "Corp VPN");
    assert!(bw_items[0].has_otp);
    let serialized = serde_json::to_string(&bw_items).unwrap();
    assert!(!serialized.contains("JBSWY3DPEHPK3PXP"));

    let env_items = registry
        .list_provider_items(None, "local-env", Some("foo"))
        .await
        .unwrap();
    assert_eq!(env_items.len(), 1);
    assert_eq!(env_items[0].title, "FOO_KEY");
    let env_json = serde_json::to_string(&env_items).unwrap();
    assert!(!env_json.contains("secret_value_never_returned"));
}

#[test]
fn no_secrets_verb_output_schema_exposes_raw_secret_fields() {
    use sw_core::Composer;

    const FORBIDDEN_FIELDS: &[&str] = &[
        "password",
        "token",
        "otp",
        "totp",
        "secret_value",
        "private_key",
        "passphrase",
        "credential",
    ];

    fn walk_schema(cap: &str, value: &serde_json::Value) {
        if let Some(obj) = value.as_object() {
            if let Some(props) = obj.get("properties").and_then(serde_json::Value::as_object) {
                for (key, child) in props {
                    let lower = key.to_ascii_lowercase();
                    assert!(
                        !FORBIDDEN_FIELDS.contains(&lower.as_str()),
                        "capability {cap} output schema exposes forbidden secret property {key:?}"
                    );
                    walk_schema(cap, child);
                }
            }
            for child in obj.values() {
                walk_schema(cap, child);
            }
        } else if let Some(arr) = value.as_array() {
            for item in arr {
                walk_schema(cap, item);
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let runner = FakeRunner::with_replies(Vec::new());
    let clock = Arc::new(ManualClock::new(
        Timestamp::from_second(1_700_000_000).unwrap(),
    ));
    let registry = Arc::new(SecretsRegistry::new(
        SecretsConfig::default(),
        &BTreeMap::new(),
        dir.path().to_path_buf(),
        runner,
        clock,
    ));
    let mut composer = Composer::new();
    sw_family_secrets::register(
        &mut composer,
        Family {
            registry,
            config_store: Arc::new(MemoryConfigStore::default()),
            command_runner: Arc::new(EchoingCommandRunner),
        },
    )
    .unwrap();
    let composition = composer.compose(1).unwrap();
    let mut checked = 0usize;
    for decl in composition
        .registry
        .decls()
        .filter(|d| d.name.as_str().starts_with("secrets."))
    {
        checked += 1;
        walk_schema(decl.name.as_str(), decl.output.value());
    }
    assert_eq!(checked, 10);
}

#[tokio::test]
async fn onepassword_health_classifies_real_cli_integration_errors_and_uses_account_list() {
    let dir = tempfile::tempdir().unwrap();
    let mut providers = BTreeMap::new();
    providers.insert(
        "op-ok".into(),
        SecretProviderConfig {
            kind: SecretProviderKind::OnePassword,
            ..SecretProviderConfig::default()
        },
    );
    providers.insert(
        "op-empty".into(),
        SecretProviderConfig {
            kind: SecretProviderKind::OnePassword,
            ..SecretProviderConfig::default()
        },
    );
    providers.insert(
        "op-nofilter".into(),
        SecretProviderConfig {
            kind: SecretProviderKind::OnePassword,
            ..SecretProviderConfig::default()
        },
    );

    // BTreeMap iterates in key order: op-empty, op-nofilter, op-ok.
    let runner = FakeRunner::with_replies(vec![
        FakeRunner::ok("[]"),
        FakeRunner::err_status("[ERROR] 2026/12/04 10:52:33 no account found for filter"),
        FakeRunner::ok(
            r#"[{"url":"my.1password.com","email":"user@example.com","user_uuid":"U1","account_uuid":"A1"}]"#,
        ),
    ]);
    let clock = Arc::new(ManualClock::new(
        Timestamp::from_second(1_700_000_000).unwrap(),
    ));
    let registry = SecretsRegistry::new(
        SecretsConfig {
            providers,
            bindings: BTreeMap::new(),
        },
        &BTreeMap::new(),
        dir.path().to_path_buf(),
        runner.clone(),
        clock,
    );

    let health = registry.observe_providers(None).await;
    assert_eq!(health.len(), 3);

    // op-empty: empty account list -> Unauthenticated with desktop integration remediation.
    assert_eq!(health[0].id, "op-empty");
    assert_eq!(health[0].state, ProviderState::Unauthenticated);
    assert!(
        health[0]
            .remediation
            .as_deref()
            .unwrap_or("")
            .contains("Integrate with 1Password CLI")
    );

    // op-nofilter: raw `[ERROR] timestamp` prefix stripped & classified as Unauthenticated with remediation.
    assert_eq!(health[1].id, "op-nofilter");
    assert_eq!(health[1].state, ProviderState::Unauthenticated);
    assert!(
        !health[1]
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("[ERROR]"),
        "detail should strip Go CLI log prefix: {:?}",
        health[1].detail
    );
    assert!(health[1].remediation.is_some());

    // op-ok: account list populated -> Ready without calling `op whoami`.
    assert_eq!(health[2].id, "op-ok");
    assert_eq!(health[2].state, ProviderState::Ready);

    let seen = runner.seen.lock().unwrap();
    assert!(
        seen.iter()
            .all(|r| r.args.first().map(String::as_str) == Some("account")),
        "1Password health must use `op account list`, not `op whoami`"
    );
}

#[tokio::test]
async fn observe_bindings_explicit_default_returns_host_only_from_named_context() {
    use sw_compute::Clock;
    use sw_core::Composer;
    use sw_core::driver::{self, DriverConfig, Open, Started};
    use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
    use sw_kernel::{
        CapabilityName, FoldSpec, Intent, IntentKey, KernelConfig, OperationState, Principal,
        RngIds, Submitted, Terminal,
    };

    let dir = tempfile::tempdir().unwrap();
    let env_file = dir.path().join("secrets.env");
    std::fs::write(&env_file, "HOST_SECRET=1\nWORK_SECRET=2\n").unwrap();

    let host_cfg = sample_host_config(&env_file);
    let mut work_bindings = BTreeMap::new();
    work_bindings.insert(
        "work-only".into(),
        SecretBindingConfig {
            provider: "local-env".into(),
            item: "WORK_SECRET".into(),
            field: None,
            kind: SecretBindingKind::Secret,
            policy: SecretBindingPolicy::Allow,
            ..SecretBindingConfig::default()
        },
    );
    let mut contexts = BTreeMap::new();
    contexts.insert(
        "work".into(),
        ContextConfig {
            secrets: SecretsConfig {
                providers: BTreeMap::new(),
                bindings: work_bindings,
            },
            inherit_host_secrets: true,
            ..ContextConfig::default()
        },
    );

    let clock = Arc::new(ManualClock::new(
        Timestamp::from_second(1_700_000_000).unwrap(),
    ));
    let registry = Arc::new(SecretsRegistry::new(
        host_cfg,
        &contexts,
        dir.path().to_path_buf(),
        FakeRunner::with_replies(Vec::new()),
        clock.clone(),
    ));
    let mut composer = Composer::new();
    sw_family_secrets::register(
        &mut composer,
        Family {
            registry,
            config_store: Arc::new(MemoryConfigStore::default()),
            command_runner: Arc::new(EchoingCommandRunner),
        },
    )
    .unwrap();
    let composition = composer.compose(1).unwrap();
    let policy = Policy {
        layers: vec![Layer::shipped("test").unwrap()],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "*@*".into(),
                action: "secrets.*".into(),
                resources: vec!["*".into()],
                context: Default::default(),
            }],
        )
        .unwrap(),
        evaluator: FoldSpec {
            view: "evaluator".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .unwrap(),
    };
    let clock_dyn: Arc<dyn Clock> = clock;
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy,
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(7)),
            clock: clock_dyn,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .unwrap();

    let person: Principal = "example@gate".parse().unwrap();
    let op_id = match daemon
        .submit(Intent {
            principal: person,
            delegation: None,
            parent: None,
            key: IntentKey::new("k-observe-default").unwrap(),
            capability: CapabilityName::new(sw_family_secrets::BINDINGS_OBSERVE).unwrap(),
            arguments: json!({ "context": " default " }),
            expires: None,
            preconditions: Vec::new(),
            context: sw_kernel_types::ContextId::new("work").unwrap(),
        })
        .await
        .unwrap()
    {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("not accepted: {other:?}"),
    };
    let mut changes = daemon.feed().changes();
    let read = loop {
        let r = daemon.operation(op_id).await.unwrap().unwrap();
        if matches!(r.record.state, OperationState::Settled(_)) {
            break r;
        }
        let _ = changes.changed().await;
    };
    assert_eq!(
        read.record.state,
        OperationState::Settled(Terminal::Succeeded)
    );
    let journal = format!("{:?}", read.journal);
    assert!(
        journal.contains("env-api"),
        "missing host binding: {journal}"
    );
    assert!(
        !journal.contains("work-only"),
        "explicit default must not return named-context bindings: {journal}"
    );
}
