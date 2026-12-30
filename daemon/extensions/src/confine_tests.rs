//! Unit tests for `confine`: bubblewrap & sandbox-exec argument building plus the explicit
//! Linux (`bwrap`) vs. macOS (`sandbox-exec`) Tier-1/Tier-2 confinement matrix.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::{CONFINEMENT_UNSUPPORTED_HOST, Confine, Mechanism, Network, Tier, box_failed, bwrap};
use crate::scope::{Limits, UNTRUSTED_DEFAULT};

fn confine(root: &Path) -> Confine {
    let state = root.join("state");
    let config = root.join("config");
    let runtime = root.join("run");
    for dir in [&state, &config, &runtime] {
        std::fs::create_dir_all(dir).expect("a directory");
    }
    std::fs::write(root.join("control.sock"), "").expect("a stand-in socket");
    Confine {
        socket: state.join("sw-api.sock"),
        state,
        config,
        runtime: Some(runtime),
        sockets: vec![root.join("control.sock"), root.join("absent.sock")],
    }
}

fn text(args: &[OsString]) -> String {
    args.iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn bwrap_hides_the_state_and_runtime_directories_and_binds_the_private_one() {
    let dir = tempfile::tempdir().expect("a directory");
    let root = dir.path();
    let c = confine(root);
    let private = c.state.join("extensions/1/b-op");
    let args = text(&c.bwrap_args(&private, &private.join("exe"), Network::Host));
    let r = root.display();
    let real = root.canonicalize().expect("a resolved directory");
    let real = real.display();
    assert_eq!(
        args,
        format!(
            "--bind / / --dev /dev --proc /proc --unshare-pid --die-with-parent --clearenv \
             --tmpfs {r}/state --tmpfs {r}/run \
             --bind {r}/state/extensions/1/b-op {r}/state/extensions/1/b-op \
             --ro-bind {r}/config {r}/config \
             --ro-bind /dev/null {real}/control.sock \
             --chdir {r}/state/extensions/1/b-op -- {r}/state/extensions/1/b-op/exe"
        )
    );
    let unshared = text(&c.bwrap_args(&private, &private.join("exe"), Network::Unshared));
    assert!(
        unshared.starts_with(
            "--bind / / --dev /dev --proc /proc --unshare-pid --die-with-parent --clearenv --unshare-net "
        ),
        "a provider's box has no network of its own: {unshared}"
    );
}

#[test]
fn the_second_tier_binds_only_the_private_directory_and_usr() {
    let private = Path::new("/state/extensions/1/b-op");
    let args = text(&Confine::narrow_args(private, &private.join("exe")));
    assert!(
        args.starts_with(
            "--unshare-all --die-with-parent --new-session --cap-drop ALL --clearenv --ro-bind /usr /usr "
        ),
        "{args}"
    );
    assert!(
        args.ends_with(
            "--proc /proc --dev /dev --tmpfs /tmp --bind /state/extensions/1/b-op /state/extensions/1/b-op \
             --chdir /state/extensions/1/b-op -- /state/extensions/1/b-op/exe"
        ),
        "{args}"
    );
    assert!(!args.contains("--bind / /"), "{args}");
    assert_eq!(args.matches("--bind ").count(), 1, "{args}");
}

#[cfg(target_os = "linux")]
#[test]
fn a_scoped_start_runs_bwrap_in_place_under_systemd_run() {
    let dir = tempfile::tempdir().expect("a directory");
    let mut c = confine(dir.path());
    std::fs::write(dir.path().join("run/bus"), "").expect("a stand-in bus");
    let private = c.state.join("p");
    let limits = Limits::default().or(UNTRUSTED_DEFAULT);
    let boxed = c.program(
        &private,
        &private.join("exe"),
        Network::Unshared,
        Tier::Second,
        Some(("sw-bundle-x-op", &limits)),
    );
    if crate::scope::systemd_run().is_none() || bwrap().is_none() {
        assert!(boxed.is_err());
        return;
    }
    let boxed = boxed.expect("a scoped box");
    assert!(boxed.program.ends_with("systemd-run"), "{boxed:?}");
    let args = text(&boxed.args);
    assert!(args.contains("-p TasksMax=32 -- "), "{args}");
    assert!(args.contains("bwrap --unshare-all "), "{args}");
    assert_eq!(boxed.env[0].0, "XDG_RUNTIME_DIR");
    c.runtime = None;
    let refused = c.program(
        &private,
        &private.join("exe"),
        Network::Unshared,
        Tier::Second,
        Some(("u", &limits)),
    );
    assert!(
        refused.is_err_and(|err| err.message.contains("XDG_RUNTIME_DIR")),
        "no user manager refuses the start"
    );
}

#[test]
fn a_socket_outside_the_state_directory_hides_its_directory_and_never_the_root() {
    let dir = tempfile::tempdir().expect("a directory");
    let mut c = confine(dir.path());
    std::fs::create_dir_all(dir.path().join("sock")).expect("a directory");
    c.socket = dir.path().join("sock/forge.sock");
    c.runtime = Some(dir.path().join("missing"));
    assert_eq!(c.hidden(), vec![c.state.clone(), dir.path().join("sock")]);
    c.socket = PathBuf::from("/forge.sock");
    assert_eq!(c.hidden(), vec![c.state.clone()]);
}

#[test]
fn the_sandbox_profile_takes_its_paths_as_parameters() {
    let dir = tempfile::tempdir().expect("a directory");
    let c = confine(dir.path());
    let profile = c.sandbox_profile(Network::Host);
    assert!(!profile.contains("(remote ip)"), "{profile}");
    assert!(
        c.sandbox_profile(Network::Unshared)
            .contains("(deny network-outbound (remote ip))")
    );
    assert!(
        profile.starts_with("(version 1)\n(allow default)\n"),
        "{profile}"
    );
    for rule in [
        "(deny file-read* file-write* (subpath (param \"STATE\")))",
        "(allow file-read* file-write* (subpath (param \"PRIVATE\")))",
        "(deny file-write* (subpath (param \"CONFIG\")))",
        "(deny signal (target others))",
        "(deny network-outbound (remote unix-socket (path-literal (param \"SOCKET_0\"))))",
        "(deny network-outbound (remote unix-socket (path-literal (param \"SOCKET_2\"))))",
    ] {
        assert!(profile.contains(rule), "{rule} in {profile}");
    }
    assert!(!profile.contains(&dir.path().display().to_string()));
    let private = c.state.join("p");
    let args = text(&c.sandbox_args(&private, &private.join("exe"), Network::Host));
    assert!(args.contains("-D STATE="), "{args}");
    assert!(args.contains("-D SOCKET_1="), "{args}");
    assert!(args.ends_with("/p/exe"), "{args}");
}

#[test]
fn a_box_failure_is_told_from_the_bundles_own_output() {
    assert!(box_failed("bwrap: setting up uid map: Permission denied"));
    assert!(!box_failed("forge-testconn: exiting during hello"));
}

#[test]
fn linux_bwrap_allows_tier1_and_tier2_scoped_and_unscoped() {
    assert!(Confine::check_matrix(Mechanism::Bwrap, Tier::First, false).is_ok());
    assert!(Confine::check_matrix(Mechanism::Bwrap, Tier::First, true).is_ok());
    assert!(Confine::check_matrix(Mechanism::Bwrap, Tier::Second, false).is_ok());
    assert!(Confine::check_matrix(Mechanism::Bwrap, Tier::Second, true).is_ok());
}

#[test]
fn macos_sandbox_exec_allows_tier1_unscoped_and_refuses_tier2_with_typed_reason() {
    assert!(Confine::check_matrix(Mechanism::SandboxExec, Tier::First, false).is_ok());

    for scoped in [false, true] {
        let err = Confine::check_matrix(Mechanism::SandboxExec, Tier::Second, scoped)
            .expect_err("macOS Tier-2 must fail closed");
        assert_eq!(err.reason, CONFINEMENT_UNSUPPORTED_HOST);
        assert_eq!(err.reason.as_str(), "SW_CONFINEMENT_UNSUPPORTED_HOST");
        assert!(
            err.message.contains("Linux container or VM"),
            "missing actionable hint: {}",
            err.message
        );
    }

    let scoped_err = Confine::check_matrix(Mechanism::SandboxExec, Tier::First, true)
        .expect_err("macOS scoped Tier-1 must fail closed");
    assert_eq!(scoped_err.reason, CONFINEMENT_UNSUPPORTED_HOST);
    assert!(
        scoped_err.message.contains("Linux container or VM"),
        "{}",
        scoped_err.message
    );
}

#[test]
fn program_for_enforces_sandbox_exec_tier2_refusal_on_any_host_os() {
    let dir = tempfile::tempdir().expect("tempdir");
    let c = confine(dir.path());
    let private = c.state.join("p");
    let exe = private.join("exe");
    let limits = Limits::default().or(UNTRUSTED_DEFAULT);

    let err = c
        .program_for(
            Mechanism::SandboxExec,
            &private,
            &exe,
            Network::Unshared,
            Tier::Second,
            Some(("sw-bundle-test-1", &limits)),
        )
        .expect_err("SandboxExec Tier-2 must refuse even on Linux");
    assert_eq!(err.reason, CONFINEMENT_UNSUPPORTED_HOST);

    let err_unscoped = c
        .program_for(
            Mechanism::SandboxExec,
            &private,
            &exe,
            Network::Host,
            Tier::Second,
            None,
        )
        .expect_err("SandboxExec Tier-2 without scope must still refuse");
    assert_eq!(err_unscoped.reason, CONFINEMENT_UNSUPPORTED_HOST);
}

#[test]
fn program_for_bwrap_tier1_and_tier2_produce_expected_args_when_bwrap_present() {
    let dir = tempfile::tempdir().expect("tempdir");
    let c = confine(dir.path());
    let private = c.state.join("p");
    let exe = private.join("exe");

    if bwrap().is_none() {
        let err = c
            .program_for(
                Mechanism::Bwrap,
                &private,
                &exe,
                Network::Host,
                Tier::First,
                None,
            )
            .expect_err("missing bwrap reports isolation");
        assert_eq!(err.reason, crate::host::ISOLATION);
        return;
    }

    let t1 = c
        .program_for(
            Mechanism::Bwrap,
            &private,
            &exe,
            Network::Host,
            Tier::First,
            None,
        )
        .expect("bwrap Tier-1");
    let t1_args: Vec<String> = t1
        .args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(t1_args.contains(&"--unshare-pid".to_owned()), "{t1_args:?}");

    let t2 = c
        .program_for(
            Mechanism::Bwrap,
            &private,
            &exe,
            Network::Unshared,
            Tier::Second,
            None,
        )
        .expect("bwrap Tier-2");
    let t2_args: Vec<String> = t2
        .args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(t2_args.contains(&"--unshare-all".to_owned()), "{t2_args:?}");
    assert!(t2_args.contains(&"--ro-bind".to_owned()), "{t2_args:?}");
}

#[cfg(target_os = "linux")]
#[test]
fn bwrap_masks_host_docker_socket_while_host_side_proxy_reaches_it() {
    let Some(bwrap_bin) = bwrap() else {
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let mut c = confine(dir.path());
    let private = c.state.join("p");
    std::fs::create_dir_all(&private).expect("private dir");

    // Host Docker socket outside the hidden state/runtime dirs (e.g. /tmp/.../docker.sock).
    let host_sock = dir.path().join("host-docker.sock");
    let listener = std::os::unix::net::UnixListener::bind(&host_sock).expect("bind host socket");
    c.sockets.push(host_sock.clone());

    // Inside bwrap, the host socket is masked by `--ro-bind /dev/null <socket>` (not a Unix
    // socket, cannot be connected directly by the confined bundle).
    let probe = private.join("probe.sh");
    std::fs::write(
        &probe,
        format!(
            "#!/bin/sh\nif [ -S '{}' ]; then exit 42; fi\nexit 0\n",
            host_sock.display()
        ),
    )
    .expect("write probe");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    let args = c.bwrap_args(&private, &probe, Network::Unshared);
    let output = std::process::Command::new(&bwrap_bin)
        .args(&args)
        .output()
        .expect("run bwrap");
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if box_failed(stderr.lines().next().unwrap_or_default()) {
            // Host sandbox environment forbids nested user namespaces; still verify args masked it.
            let rendered: Vec<String> = args
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            let canonical = host_sock.canonicalize().expect("canonical");
            assert!(
                rendered.windows(3).any(|w| w[0] == "--ro-bind"
                    && w[1] == "/dev/null"
                    && w[2] == canonical.to_string_lossy()),
                "bwrap args must mask host socket with /dev/null: {rendered:?}"
            );
            return;
        }
        panic!(
            "confined probe saw raw socket or failed: status={:?} stderr={stderr}",
            output.status
        );
    }

    // Meanwhile, the unconfined host side (swd's deps.http proxy) resolves and connects cleanly.
    let env = sw_bundle::docker_socket::DockerSocketEnv {
        docker_host: Some(format!("unix://{}", host_sock.display())),
        xdg_runtime_dir: None,
        home: None,
    };
    let resolved = sw_bundle::docker_socket::resolve_docker_socket_with(&env, |_| false, |_| false)
        .expect("host resolves socket");
    assert_eq!(resolved, host_sock);
    assert!(
        std::os::unix::net::UnixStream::connect(&resolved).is_ok(),
        "unconfined host proxy must connect to resolved Unix socket"
    );
    drop(listener);
}

#[test]
fn tier2_compute_cannot_use_ingress_actuator_and_unallowlisted_argv_is_refused() {
    use super::{RoleProfile, authorize_actuator_exec};
    let actuator = RoleProfile::IngressActuator(sw_bundle::ingress_role::IngressActuatorProfile {
        binary: PathBuf::from("/usr/bin/tailscale"),
        allowed_argv_prefixes: vec![vec!["serve".into(), "status".into()]],
    });
    // Tier-2 compute bundles cannot invoke IngressActuator exec even with allowlisted argv.
    let err = authorize_actuator_exec(
        Tier::Second,
        &actuator,
        &["/usr/bin/tailscale".into(), "serve".into(), "status".into()],
    )
    .expect_err("tier-2 compute refused");
    assert_eq!(err.reason, crate::host::ISOLATION);

    // Tier-1 compute bundles without the IngressActuator role are also refused.
    assert!(
        authorize_actuator_exec(
            Tier::First,
            &RoleProfile::Compute,
            &["/usr/bin/tailscale".into(), "serve".into(), "status".into()],
        )
        .is_err()
    );

    // Separate IngressActuator profile allows only the allowlisted single-binary argv.
    assert!(
        authorize_actuator_exec(
            Tier::First,
            &actuator,
            &["/usr/bin/tailscale".into(), "serve".into(), "status".into()],
        )
        .is_ok()
    );
    assert!(
        authorize_actuator_exec(
            Tier::First,
            &actuator,
            &["/usr/bin/tailscale".into(), "up".into()],
        )
        .is_err()
    );
    assert!(
        authorize_actuator_exec(
            Tier::First,
            &actuator,
            &["/bin/sh".into(), "-c".into(), "id".into()],
        )
        .is_err()
    );
}

#[tokio::test]
async fn manifest_validation_and_host_launch_enforce_ingress_actuator_profile() {
    use sha2::Digest as _;
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let schema_doc = serde_json::json!({"type": "object"});
    let schema_digest = sw_digest::digest::<sw_digest::Schema>(&schema_doc.to_string())
        .expect("schema digest")
        .to_string();
    let schemas = BTreeMap::from([(schema_digest.clone(), schema_doc)]);

    let base = |extra: serde_json::Value| {
        let mut obj = serde_json::json!({
            "bundle": "test-actuator",
            "version": "1.0.0",
            "publisher": "somewhere",
            "host_protocol": {"min": 1, "max": 2},
            "platforms": ["any"],
            "host": "subprocess",
            "provides": [],
            "requires": [],
            "optional": [],
            "configuration": schema_digest,
            "permissions": [],
            "network": [],
            "secrets": [],
            "devices": [],
            "limits": {"in_flight": 2},
        });
        for (k, v) in extra.as_object().expect("extra object") {
            obj[k] = v.clone();
        }
        obj
    };

    // Plain non-ingress bundle declaring ingress_actuator cap must be refused.
    let non_ingress = base(serde_json::json!({
        "caps": ["stdio", "ingress_actuator"],
    }));
    assert!(crate::manifest::Manifest::read(&non_ingress.to_string(), &schemas).is_err());

    // Compute provider bundle declaring ingress_actuator cap must be refused.
    let compute_provider = base(serde_json::json!({
        "caps": ["stdio", "ingress_actuator"],
        "provider": {
            "kind": "fake",
            "verbs": ["inventory"],
            "constraints": {
                "architectures": ["amd64"],
                "isolation": "container",
                "persistence": "ephemeral",
                "allocation": "enroll"
            }
        }
    }));
    assert!(crate::manifest::Manifest::read(&compute_provider.to_string(), &schemas).is_err());

    // Valid ingress_role bundle with relative binary must be refused.
    let rel_binary = base(serde_json::json!({
        "caps": ["stdio", "ingress_actuator"],
        "ingress_role": {
            "kind": "tailscale-serve",
            "verbs": ["inspect", "expose", "verify", "revoke", "lookup"],
            "class": "evidence_only",
            "scopes": ["tailnet"]
        },
        "ingress_actuator": {
            "binary": "tailscale",
            "allowed_argv_prefixes": [["serve", "status"]]
        }
    }));
    assert!(crate::manifest::Manifest::read(&rel_binary.to_string(), &schemas).is_err());

    // Valid ingress_role bundle with absolute single-binary allowlist loads cleanly.
    let valid_manifest_json = base(serde_json::json!({
        "caps": ["stdio", "ingress_actuator"],
        "ingress_role": {
            "kind": "tailscale-serve",
            "verbs": ["inspect", "expose", "verify", "revoke", "lookup"],
            "class": "evidence_only",
            "scopes": ["tailnet"]
        },
        "ingress_actuator": {
            "binary": "/usr/bin/tailscale",
            "allowed_argv_prefixes": [["serve", "status"]]
        }
    }));
    let manifest = crate::manifest::Manifest::read(&valid_manifest_json.to_string(), &schemas)
        .expect("valid ingress_actuator manifest");
    assert!(manifest.ingress_actuator().is_some());

    // Create a minimal executable that answers hello/probe and exits on stdin EOF.
    let exe = tmp.path().join("actuator-stub");
    let script = format!(
        "#!/bin/sh\nread line\nprintf '{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"protocol\":2,\"bundle\":\"{}\",\"capabilities\":[]}}}}\\n'\nread line\nprintf '{{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{{\"ready\":true}}}}\\n'\ncat >/dev/null\n",
        manifest.digest
    );
    std::fs::write(&exe, script.as_bytes()).expect("write stub");
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let exe_sha: String = sha2::Sha256::digest(script.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let generation = sw_digest::digest::<sw_digest::Bundle>(
        &serde_json::json!({"manifest": manifest.digest.to_string(), "executable_sha256": exe_sha})
            .to_string(),
    )
    .expect("generation");

    let installed = crate::installed::Installed {
        manifest,
        executable: exe,
        executable_sha256: exe_sha,
        trust: crate::installed::Trust::Trusted,
        generation,
        limits: crate::scope::Limits::default(),
        dir: tmp.path().to_path_buf(),
        signer: None,
        conformance: None,
    };

    let work = tmp.path().join("work");
    let state = tmp.path().join("state");
    let config = tmp.path().join("config");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(&config).unwrap();
    let confine = Confine {
        state: state.clone(),
        socket: state.join("sw.sock"),
        config,
        runtime: None,
        sockets: Vec::new(),
    };
    let kill: crate::KillGroup = std::sync::Arc::new(|_| {});
    let start = sw_kernel::OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1);

    // Unallowlisted argv must be refused at real host.rs launch time before spawning anything.
    let bad_argv = vec!["/bin/sh".into(), "-c".into(), "id".into()];
    let err = crate::host::spawn_with_actuator_argv(
        &installed,
        start,
        &work,
        &kill,
        None,
        &confine,
        None,
        Some(&bad_argv),
    )
    .await
    .expect_err("unallowlisted binary must be refused");
    assert_eq!(err.reason, crate::host::ISOLATION);

    // Wrong subcommand on the right binary must also be refused.
    let bad_subcmd = vec!["/usr/bin/tailscale".into(), "up".into()];
    let err = crate::host::spawn_with_actuator_argv(
        &installed,
        start,
        &work,
        &kill,
        None,
        &confine,
        None,
        Some(&bad_subcmd),
    )
    .await
    .expect_err("unallowlisted subcommand must be refused");
    assert_eq!(err.reason, crate::host::ISOLATION);

    // Tier-2 untrusted bundle with ingress_actuator cap must be refused.
    let mut untrusted = installed.clone();
    untrusted.trust = crate::installed::Trust::Untrusted;
    let good_argv = vec!["/usr/bin/tailscale".into(), "serve".into(), "status".into()];
    let err = crate::host::spawn_with_actuator_argv(
        &untrusted,
        start,
        &work,
        &kill,
        None,
        &confine,
        None,
        Some(&good_argv),
    )
    .await
    .expect_err("tier-2 ingress_actuator must be refused");
    assert_eq!(err.reason, crate::host::ISOLATION);

    // Allowlisted single-binary argv passes host.rs launch authorization and starts the process.
    let (proc_handle, _reqs) = crate::host::spawn_with_actuator_argv(
        &installed,
        start,
        &work,
        &kill,
        None,
        &confine,
        None,
        Some(&good_argv),
    )
    .await
    .expect("allowlisted argv should launch");
    assert_eq!(proc_handle.supervision(), crate::host::Supervision::Serving);
    proc_handle.stop(&kill).await;
}
