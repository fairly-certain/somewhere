//! Unit tests for `mobile session open` ambiguity and liveness validation.

use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use sw_client_cli_core::context::{CliCtx, CliIo, DaemonPaths, GlobalOptions};
use sw_client_cli_core::error::CliResult;
use sw_client_cli_core::process::{CommandOutput, CommandRunner, CommandSpec};

use super::*;
use crate::mobile::{MOBILE_STATE_FILE, MobileManifest, MobileSession, save_mobile_manifest};

#[derive(Debug)]
struct ScriptedRunner {
    replies: Mutex<VecDeque<CommandOutput>>,
}

impl CommandRunner for ScriptedRunner {
    fn run(&self, _spec: &CommandSpec) -> CliResult<CommandOutput> {
        Ok(self
            .replies
            .lock()
            .expect("lock")
            .pop_front()
            .unwrap_or(CommandOutput {
                code: 1,
                success: false,
                stdout: Vec::new(),
                stderr: b"adb offline".to_vec(),
            }))
    }

    fn run_interactive(&self, _spec: &CommandSpec) -> CliResult<i32> {
        Ok(0)
    }
}

fn dummy_session(target: &str) -> MobileSession {
    MobileSession {
        platform: "android".to_owned(),
        ios_owner: String::new(),
        target: target.to_owned(),
        provider: "boat-android-emu".to_owned(),
        repo_dir: String::new(),
        branch: String::new(),
        source_sha256: String::new(),
        apk_path: String::new(),
        created_at: String::new(),
        pending: false,
        create_intent_key: String::new(),
        create_operation_id: String::new(),
        next_action: String::new(),
        resource_id: "res_1".to_owned(),
        external_id: "ext_1".to_owned(),
        generation: 1,
        emulators: Vec::new(),
    }
}

#[test]
fn session_open_refuses_missing_and_ambiguous_bindings() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_dir = dir.path().join("state");
    let paths = DaemonPaths {
        socket: dir.path().join("sw.sock"),
        store: state_dir.join("client.sqlite"),
        intents: state_dir.join("intents"),
        state_dir: state_dir.clone(),
        context_name: "default".to_owned(),
        explicit_context: None,
    };
    let runner: Arc<dyn CommandRunner> = Arc::new(ScriptedRunner {
        replies: Mutex::new(VecDeque::new()),
    });

    // No bindings at all -> SW_MOBILE_UNBOUND.
    let mut stdin = std::io::empty();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut ctx = CliCtx {
        opts: GlobalOptions::default(),
        daemon: paths.clone(),
        runner: runner.clone(),
        io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
        cancel: Arc::new(AtomicBool::new(false)),
    };
    let m = session_command().get_matches_from(["session", "open"]);
    assert_eq!(
        dispatch_session(&mut ctx, &m).expect_err("empty").code,
        "SW_MOBILE_UNBOUND"
    );

    // Two Android bindings without --target -> SW_MOBILE_UNBOUND (ambiguous).
    let manifest = MobileManifest {
        worktree_path: dir.path().display().to_string(),
        sessions: vec![
            dummy_session("boat-android-emu/a1"),
            dummy_session("boat-android-emu/a2"),
        ],
    };
    save_mobile_manifest(&state_dir.join(MOBILE_STATE_FILE), &manifest).expect("save manifest");
    let mut stdin2 = std::io::empty();
    let mut ctx2 = CliCtx {
        opts: GlobalOptions::default(),
        daemon: paths,
        runner,
        io: CliIo::new(&mut stdin2, &mut stdout, &mut stderr),
        cancel: Arc::new(AtomicBool::new(false)),
    };
    assert_eq!(
        dispatch_session(&mut ctx2, &m).expect_err("ambiguous").code,
        "SW_MOBILE_UNBOUND"
    );
}

#[test]
fn session_open_local_refuses_offline_or_invalid_boot_id() {
    let dir = tempfile::tempdir().expect("tempdir");
    let paths = DaemonPaths {
        socket: dir.path().join("sw.sock"),
        store: dir.path().join("client.sqlite"),
        intents: dir.path().join("intents"),
        state_dir: dir.path().to_path_buf(),
        context_name: "default".to_owned(),
        explicit_context: None,
    };

    // Offline adb -> SW_MOBILE_NOT_READY (never fabricates UUID).
    let offline = Arc::new(ScriptedRunner {
        replies: Mutex::new(VecDeque::new()),
    });
    let mut stdin = std::io::empty();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut ctx = CliCtx {
        opts: GlobalOptions::default(),
        daemon: paths.clone(),
        runner: offline,
        io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
        cancel: Arc::new(AtomicBool::new(false)),
    };
    let m = session_command().get_matches_from(["session", "open", "--local", "emulator-5554"]);
    assert_eq!(
        dispatch_session(&mut ctx, &m).expect_err("offline").code,
        "SW_MOBILE_NOT_READY"
    );

    // Online state but invalid boot_id -> SW_MOBILE_NOT_READY.
    let bad_boot = Arc::new(ScriptedRunner {
        replies: Mutex::new(VecDeque::from([
            CommandOutput {
                code: 0,
                success: true,
                stdout: b"device\n".to_vec(),
                stderr: Vec::new(),
            },
            CommandOutput {
                code: 0,
                success: true,
                stdout: b"not valid!!\n".to_vec(),
                stderr: Vec::new(),
            },
        ])),
    });
    let mut stdin2 = std::io::empty();
    let mut ctx2 = CliCtx {
        opts: GlobalOptions::default(),
        daemon: paths,
        runner: bad_boot,
        io: CliIo::new(&mut stdin2, &mut stdout, &mut stderr),
        cancel: Arc::new(AtomicBool::new(false)),
    };
    assert_eq!(
        dispatch_session(&mut ctx2, &m).expect_err("bad boot").code,
        "SW_MOBILE_NOT_READY"
    );
}
