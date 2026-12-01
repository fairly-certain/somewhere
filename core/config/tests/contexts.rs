#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;

use sw_config::{
    BoundaryKind, Config, ContextBoundary, ContextConfig, ContextIntegrationsConfig, ContextSource,
    ContextVpnConfig, ContextVpnMode, REASON_CONTEXT_BOUNDARY_VIOLATION, clear_active_context,
    load, read_active_context, resolve_context, valid_context_name, write_active_context,
};

#[test]
fn baseline_digest_is_unchanged_when_contexts_and_default_context_are_omitted_or_empty() {
    let dir = tempfile::tempdir().unwrap();
    let baseline = dir.path().join("baseline.yaml");
    std::fs::write(&baseline, "fleet:\n  local_name: dev\n").unwrap();
    let base_cfg = load(&baseline).unwrap();

    let empty = dir.path().join("empty.yaml");
    std::fs::write(
        &empty,
        "fleet:\n  local_name: dev\ndefault_context: \"\"\ncontexts: {}\n",
    )
    .unwrap();
    let empty_cfg = load(&empty).unwrap();
    assert_eq!(base_cfg.digest, empty_cfg.digest);
    assert!(empty_cfg.contexts.is_empty());
    assert!(empty_cfg.default_context.is_none());

    let populated = dir.path().join("populated.yaml");
    std::fs::write(
        &populated,
        "fleet:\n  local_name: dev\ndefault_context: personal\ncontexts:\n  personal:\n    vpn:\n      mode: none\n",
    )
    .unwrap();
    let pop_cfg = load(&populated).unwrap();
    assert_ne!(base_cfg.digest, pop_cfg.digest);
}

#[test]
fn parses_and_validates_context_schema_and_refuses_invalid_cases() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(
        &path,
        r#"
default_context: my-project
contexts:
  acme:
    blueprint: /opt/acme-pack/acme.env.ts
    directory: /home/me/Development/somewhere
    vpn:
      mode: managed
      profile: work
    providers:
      - local
      - mac
    bundles_lock: /opt/acme-pack/bundles.lock
    bundles:
      acme-qa:
        registry: proget
        version: "1.0.0"
        trust: trusted
    accounts_namespace: acme-corp
    destinations:
      - gitlab
      - youtrack
    integrations:
      gitlab_ssh_base_url: ssh://git@gitlab.example:2222
      gitlab_url: https://gitlab.example
      youtrack_base_url: https://youtrack.example
      youtrack_server: corp
      jenkins_url: https://jenkins.example
      registry_url: https://registry.example
      aws_profile: acme-dev
      aws_source_profile: acme-base
      aws_region: eu-west-1
    workspace_dir: /home/me/work
    idle_probe_ports:
      - 8080
      - 30000
  my-project:
    blueprint: ./my-project/somewhere.env.ts
    vpn:
      mode: ""
    providers: []
    destinations:
      - github
"#,
    )
    .unwrap();
    let cfg = load(&path).unwrap();
    cfg.validate().unwrap();
    assert_eq!(cfg.default_context.as_deref(), Some("my-project"));
    assert_eq!(cfg.contexts.len(), 2);

    let acme = &cfg.contexts["acme"];
    assert_eq!(acme.vpn.mode, ContextVpnMode::Managed);
    assert_eq!(acme.vpn.profile.as_deref(), Some("work"));
    assert_eq!(acme.effective_accounts_namespace("acme"), "acme-corp");
    assert_eq!(
        acme.effective_bundles_lock("acme", dir.path())
            .to_string_lossy(),
        "/opt/acme-pack/bundles.lock"
    );
    assert_eq!(acme.idle_probe_ports, vec![8080, 30000]);
    assert_eq!(
        acme.integrations,
        Some(ContextIntegrationsConfig {
            gitlab_ssh_base_url: Some("ssh://git@gitlab.example:2222".into()),
            gitlab_url: Some("https://gitlab.example".into()),
            youtrack_base_url: Some("https://youtrack.example".into()),
            youtrack_server: Some("corp".into()),
            jenkins_url: Some("https://jenkins.example".into()),
            registry_url: Some("https://registry.example".into()),
            aws_profile: Some("acme-dev".into()),
            aws_source_profile: Some("acme-base".into()),
            aws_region: Some("eu-west-1".into()),
            ..Default::default()
        })
    );

    let proj = &cfg.contexts["my-project"];
    assert_eq!(proj.vpn.mode, ContextVpnMode::None);
    assert_eq!(
        proj.effective_accounts_namespace("my-project"),
        "my-project"
    );
    assert_eq!(
        proj.effective_bundles_lock("my-project", dir.path()),
        std::path::PathBuf::from("./my-project/bundles.lock")
    );

    // Context name validation
    assert!(valid_context_name("a"));
    assert!(valid_context_name("my-project-1"));
    assert!(!valid_context_name(""));
    assert!(!valid_context_name("1abc"));
    assert!(!valid_context_name("MyProject"));
    assert!(!valid_context_name("-bad"));
    assert!(!valid_context_name(&"a".repeat(64)));

    // Refusal cases: all must fail with SW_CONFIG_VALIDATION_FAILED
    for bad_yaml in [
        "contexts:\n  BadName:\n    vpn:\n      mode: none\n",
        "contexts:\n  -bad:\n    vpn:\n      mode: none\n",
        "contexts:\n  personal:\n    vpn:\n      mode: none\n      profile: work\n",
        "contexts:\n  personal:\n    vpn:\n      mode: bogus\n",
        "default_context: missing\ncontexts:\n  personal:\n    vpn:\n      mode: none\n",
        "default_context: missing\n",
    ] {
        let p = dir.path().join("bad.yaml");
        std::fs::write(&p, bad_yaml).unwrap();
        let err = load(&p).unwrap_err();
        assert_eq!(err.reason, "SW_CONFIG_VALIDATION_FAILED", "{bad_yaml}");
    }
}

#[test]
fn resolve_context_follows_exact_five_layer_precedence_and_active_file_persistence() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_dir = dir.path().join("cfg");
    let proj_a = dir.path().join("work/alpha");
    let proj_a_sub = proj_a.join("src/nested");
    let proj_b = dir.path().join("work/beta-app");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::create_dir_all(&proj_a_sub).unwrap();
    std::fs::create_dir_all(&proj_b).unwrap();
    std::fs::write(proj_b.join("somewhere.env.ts"), "export default {};\n").unwrap();

    let cfg_path = cfg_dir.join("config.yaml");
    std::fs::write(
        &cfg_path,
        format!(
            "default_context: fallback\ncontexts:\n  alpha:\n    directory: {}\n  beta-app:\n    blueprint: {}\n  fallback:\n    vpn:\n      mode: none\n  persisted:\n    vpn:\n      mode: none\n  envctx:\n    vpn:\n      mode: none\n  flagctx:\n    vpn:\n      mode: none\n",
            proj_a.display(),
            proj_b.join("somewhere.env.ts").display()
        ),
    )
    .unwrap();
    let cfg = load(&cfg_path).unwrap();

    // 5) default_context
    let r = resolve_context(None, None, None, &cfg_dir, &cfg).unwrap();
    assert_eq!(
        (r.name.as_str(), r.source),
        ("fallback", ContextSource::DefaultConfig)
    );

    // 4) persisted active-context overrides default_context
    write_active_context(&cfg_dir, "persisted").unwrap();
    assert_eq!(
        read_active_context(&cfg_dir).unwrap().as_deref(),
        Some("persisted")
    );
    let r = resolve_context(None, None, None, &cfg_dir, &cfg).unwrap();
    assert_eq!(
        (r.name.as_str(), r.source),
        ("persisted", ContextSource::ActiveFile)
    );

    // 3a) directory match walking up from cwd overrides active-context
    let r = resolve_context(None, None, Some(&proj_a_sub), &cfg_dir, &cfg).unwrap();
    assert_eq!(
        (r.name.as_str(), r.source),
        ("alpha", ContextSource::Directory)
    );

    // 3b) nearest somewhere.env.ts walking up from cwd overrides active-context
    let r = resolve_context(None, None, Some(&proj_b), &cfg_dir, &cfg).unwrap();
    assert_eq!(
        (r.name.as_str(), r.source),
        ("beta-app", ContextSource::SomewhereEnvFile)
    );

    // 2) SOMEWHERE_CONTEXT env overrides cwd
    let r = resolve_context(None, Some("envctx"), Some(&proj_a_sub), &cfg_dir, &cfg).unwrap();
    assert_eq!((r.name.as_str(), r.source), ("envctx", ContextSource::Env));

    // 1) --context flag overrides SOMEWHERE_CONTEXT and cwd
    let r = resolve_context(
        Some("flagctx"),
        Some("envctx"),
        Some(&proj_a_sub),
        &cfg_dir,
        &cfg,
    )
    .unwrap();
    assert_eq!(
        (r.name.as_str(), r.source),
        ("flagctx", ContextSource::Flag)
    );

    // Clear active-context and check implicit "default" when default_context is unset.
    clear_active_context(&cfg_dir).unwrap();
    assert_eq!(read_active_context(&cfg_dir).unwrap(), None);
    let r = resolve_context(None, None, None, &cfg_dir, &Config::default()).unwrap();
    assert_eq!(
        (r.name.as_str(), r.source),
        ("default", ContextSource::ImplicitDefault)
    );
}

#[test]
fn context_boundary_enforces_destinations_vpn_and_providers() {
    let mut contexts = BTreeMap::new();
    contexts.insert(
        "acme".into(),
        ContextConfig {
            vpn: ContextVpnConfig {
                mode: ContextVpnMode::Managed,
                profile: Some("work".into()),
            },
            providers: vec!["local".into(), "mac".into()],
            destinations: vec!["gitlab".into(), "youtrack".into()],
            ..ContextConfig::default()
        },
    );
    contexts.insert(
        "personal".into(),
        ContextConfig {
            vpn: ContextVpnConfig {
                mode: ContextVpnMode::None,
                profile: None,
            },
            providers: vec!["docker".into()],
            destinations: vec!["github".into()],
            ..ContextConfig::default()
        },
    );
    contexts.insert(
        "vpn-personal".into(),
        ContextConfig {
            vpn: ContextVpnConfig {
                mode: ContextVpnMode::External,
                profile: Some("personal".into()),
            },
            ..ContextConfig::default()
        },
    );

    let cfg = Config {
        contexts,
        ..Config::default()
    };

    let personal = ContextBoundary::from_config("personal", &cfg).unwrap();
    personal.check_destination("github").unwrap();
    let err = personal.check_destination("gitlab").unwrap_err();
    assert_eq!(err.reason, REASON_CONTEXT_BOUNDARY_VIOLATION);
    assert_eq!(err.kind, BoundaryKind::Destination);
    assert_eq!(err.owner_context.as_deref(), Some("acme"));

    let err = personal.check_destination("unknown-dest").unwrap_err();
    assert_eq!(err.reason, REASON_CONTEXT_BOUNDARY_VIOLATION);
    assert_eq!(err.kind, BoundaryKind::Destination);
    assert_eq!(err.owner_context, None);

    personal.check_vpn(None).unwrap();
    let err = personal.check_vpn(Some("work")).unwrap_err();
    assert_eq!(err.reason, REASON_CONTEXT_BOUNDARY_VIOLATION);
    assert_eq!(err.kind, BoundaryKind::Vpn);

    let vpn_personal = ContextBoundary::from_config("vpn-personal", &cfg).unwrap();
    vpn_personal.check_vpn(Some("personal")).unwrap();
    let err = vpn_personal.check_vpn(Some("work")).unwrap_err();
    assert_eq!(err.reason, REASON_CONTEXT_BOUNDARY_VIOLATION);
    assert_eq!(err.kind, BoundaryKind::Vpn);

    // Empty providers is unrestricted; non-empty providers excludes others.
    vpn_personal.check_provider("local").unwrap();
    personal.check_provider("docker").unwrap();
    let err = personal.check_provider("local").unwrap_err();
    assert_eq!(err.reason, REASON_CONTEXT_BOUNDARY_VIOLATION);
    assert_eq!(err.kind, BoundaryKind::Provider);
}
