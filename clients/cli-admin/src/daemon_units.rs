//! Daemon installation, unit/launchd management, repair, and offline store compaction.
//! Mirrors `clients/cli/pkg/cli/daemon.go`, `daemon_launchd.go`, and `daemon_compact.go`.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;
use sw_client_cli_core::process::CommandSpec;

use crate::helpers::{emit_json_default, open_daemon, user_home};

pub(crate) const DAEMON_SOCKET_UNIT: &str = "swd.socket";
pub(crate) const DAEMON_SERVICE_UNIT: &str = "swd.service";
pub(crate) const DAEMON_LAUNCHD_LABEL: &str = "dev.fairlycertain.somewhere.swd";
const DAEMON_TAILNET_FLAG: &str = "--tailnet";
const DAEMON_START_LIMIT_INTERVAL: &str = "60";
const DAEMON_START_LIMIT_BURST: &str = "5";
const MAC_SEARCH_PATH: &str = "/usr/local/bin:/usr/local/sbin:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/bin:/bin:/usr/sbin:/sbin";
const FINGERPRINT_FILE: &str = "launchd-agent.sha256";
const COMPANION_BINARIES: &[&str] = &["sw-broker", "sw-conform"];

pub(crate) struct DaemonPathsLayout {
    pub home: PathBuf,
    pub state_dir: PathBuf,
    pub store: PathBuf,
    pub socket: PathBuf,
    pub link: PathBuf,
    pub builds: PathBuf,
    pub unit_dir: PathBuf,
    pub plist_path: PathBuf,
    pub fingerprint_path: PathBuf,
    pub approvals_path: PathBuf,
    pub is_macos: bool,
}

impl DaemonPathsLayout {
    pub(crate) fn from_ctx(ctx: &CliCtx<'_>) -> CliResult<Self> {
        let home = user_home()?;
        Ok(Self::for_home(
            home,
            ctx.daemon.state_dir.clone(),
            ctx.daemon.store.clone(),
            ctx.daemon.socket.clone(),
            cfg!(target_os = "macos"),
        ))
    }

    pub(crate) fn for_home(
        home: PathBuf,
        state_dir: PathBuf,
        store: PathBuf,
        socket: PathBuf,
        is_macos: bool,
    ) -> Self {
        let builds = home.join(".local/share/somewhere/daemons");
        let link = home.join(".local/bin/swd");
        let unit_dir = home.join(".config/systemd/user");
        let plist_path = home
            .join("Library/LaunchAgents")
            .join(format!("{DAEMON_LAUNCHD_LABEL}.plist"));
        let fingerprint_path = state_dir.join(FINGERPRINT_FILE);
        let approvals_path = home.join(".config/somewhere/saved-approvals.yaml");
        Self {
            home,
            state_dir,
            store,
            socket,
            link,
            builds,
            unit_dir,
            plist_path,
            fingerprint_path,
            approvals_path,
            is_macos,
        }
    }

    pub(crate) fn init_system(&self) -> &'static str {
        if self.is_macos { "launchd" } else { "systemd" }
    }
}

/// Returns the current user's numeric UID via `id -u` (zero `unsafe`).
pub(crate) fn current_uid(ctx: &CliCtx<'_>) -> CliResult<u32> {
    let out = ctx.runner.run(&CommandSpec::new("id").arg("-u"))?;
    if !out.success {
        return Err(CliError::new(
            "SW_DAEMON_UID",
            format!(
                "cannot determine current uid: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u32>()
        .map_err(|e| CliError::new("SW_DAEMON_UID", format!("invalid uid from `id -u`: {e}")))
}

pub(crate) fn launchd_service(uid: u32) -> String {
    format!("gui/{uid}/{DAEMON_LAUNCHD_LABEL}")
}

/// Checks whether a failed `systemctl --user` invocation failed because no user D-Bus exists.
pub(crate) fn is_systemd_bus_unavailable(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    [
        "failed to connect to bus",
        "failed to connect to user scope bus",
        "cannot connect to bus",
        "no medium found",
        "not been booted with systemd",
        "dbus_session_bus_address",
        "xdg_runtime_dir",
        "system has not been booted with systemd",
    ]
    .iter()
    .any(|m| lower.contains(m))
}

pub(crate) fn render_systemd_socket_unit() -> &'static str {
    "[Unit]\nDescription=Somewhere daemon socket\n\n[Socket]\nListenStream=%h/.local/state/somewhere/sw-api.sock\nSocketMode=0600\nDirectoryMode=0700\nRemoveOnStop=yes\n\n[Install]\nWantedBy=sockets.target\n"
}

pub(crate) fn render_systemd_service_unit(home: &Path) -> String {
    let search_path = format!(
        "{}:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/snap/bin",
        home.join(".local/bin").display()
    );
    format!(
        "[Unit]\nDescription=Somewhere daemon\nRequires={DAEMON_SOCKET_UNIT}\nAfter={DAEMON_SOCKET_UNIT}\nStartLimitIntervalSec={DAEMON_START_LIMIT_INTERVAL}\nStartLimitBurst={DAEMON_START_LIMIT_BURST}\n\n[Service]\nType=simple\nRestart=on-failure\nRestartSec=2\nExecStart=%h/.local/bin/swd {DAEMON_TAILNET_FLAG}\nEnvironment=PATH={search_path}\nStandardOutput=journal\nStandardError=journal\n\n[Install]\nWantedBy=default.target\n"
    )
}

pub(crate) fn render_launchd_plist(layout: &DaemonPathsLayout) -> String {
    let search_path = format!(
        "{}:{MAC_SEARCH_PATH}",
        layout.home.join(".local/bin").display()
    );
    let service_log = layout.home.join("Library/Logs/forged-launchd.log");
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\t<key>Label</key>\n\t<string>{label}</string>\n\t<key>ProgramArguments</key>\n\t<array>\n\t\t<string>{program}</string>\n\t\t<string>{flag}</string>\n\t</array>\n\t<key>EnvironmentVariables</key>\n\t<dict>\n\t\t<key>PATH</key>\n\t\t<string>{path}</string>\n\t</dict>\n\t<key>Sockets</key>\n\t<dict>\n\t\t<key>Listeners</key>\n\t\t<dict>\n\t\t\t<key>SockPathName</key>\n\t\t\t<string>{socket}</string>\n\t\t\t<key>SockPathMode</key>\n\t\t\t<integer>384</integer>\n\t\t</dict>\n\t</dict>\n\t<key>ProcessType</key>\n\t<string>Interactive</string>\n\t<key>RunAtLoad</key>\n\t<true/>\n\t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>\n\t<key>StandardOutPath</key>\n\t<string>{log}</string>\n\t<key>StandardErrorPath</key>\n\t<string>{log}</string>\n</dict>\n</plist>\n",
        label = esc(DAEMON_LAUNCHD_LABEL),
        program = esc(&layout.link.display().to_string()),
        flag = esc(DAEMON_TAILNET_FLAG),
        path = esc(&search_path),
        socket = esc(&layout.socket.display().to_string()),
        log = esc(&service_log.display().to_string()),
    )
}

fn locate_offered_swd(build_opt: Option<&str>) -> CliResult<PathBuf> {
    let candidate = if let Some(raw) = build_opt.filter(|s| !s.trim().is_empty()) {
        PathBuf::from(raw)
    } else {
        let exe = std::env::current_exe().map_err(|e| {
            CliError::new(
                "SW_DAEMON_BUILD_MISSING",
                format!("cannot resolve current executable: {e}"),
            )
        })?;
        let resolved = std::fs::canonicalize(&exe).unwrap_or(exe);
        resolved
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("swd")
    };
    let meta = std::fs::metadata(&candidate).map_err(|_| {
        CliError::new(
            "SW_DAEMON_BUILD_MISSING",
            format!("no executable swd at {}", candidate.display()),
        )
        .with_hint(
            "Install a release that ships swd beside sw, or pass --build PATH for a local build.",
        )
    })?;
    if !meta.is_file() || !is_executable(&meta) {
        return Err(CliError::new(
            "SW_DAEMON_BUILD_MISSING",
            format!("no executable swd at {}", candidate.display()),
        )
        .with_hint("Pass --build PATH pointing to an executable swd binary."));
    }
    Ok(std::fs::canonicalize(&candidate).unwrap_or(candidate))
}

fn is_executable(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        true
    }
}

fn verify_swd_version(ctx: &CliCtx<'_>, swd_path: &Path) -> CliResult<(String, String)> {
    let out = ctx
        .runner
        .run(&CommandSpec::new(swd_path.to_string_lossy().into_owned()).arg("--version"))?;
    if !out.success {
        return Err(CliError::new(
            "SW_DAEMON_BUILD_INVALID",
            format!("{} --version failed ({})", swd_path.display(), out.code),
        ));
    }
    let val: Value = serde_json::from_slice(&out.stdout).map_err(|e| {
        CliError::new(
            "SW_DAEMON_BUILD_INVALID",
            format!(
                "{} does not report valid version JSON: {e}",
                swd_path.display()
            ),
        )
    })?;
    let cmd = val.get("command").and_then(Value::as_str).unwrap_or("");
    if cmd != "swd" {
        return Err(CliError::new(
            "SW_DAEMON_BUILD_INVALID",
            format!(
                "{} reports command {cmd:?}, expected \"swd\"",
                swd_path.display()
            ),
        ));
    }
    if cfg!(target_os = "macos") && val.get("activation").and_then(Value::as_str) != Some("launchd")
    {
        return Err(CliError::new(
            "SW_DAEMON_BUILD_INVALID",
            format!("{} cannot take launchd's socket", swd_path.display()),
        ));
    }
    let ver = val
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("dev")
        .to_owned();
    let commit = val
        .get("commit")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    Ok((ver, commit))
}

fn check_swd_store(ctx: &CliCtx<'_>, swd_path: &Path, store: &Path) -> CliResult<String> {
    let out = ctx.runner.run(
        &CommandSpec::new(swd_path.to_string_lossy().into_owned())
            .arg("--check-store")
            .arg("--store")
            .arg(store.to_string_lossy().into_owned()),
    )?;
    if !out.success {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        if stderr.contains("SW_GENERATION_PINNED") {
            return Err(CliError::new(
                "SW_DAEMON_BUILD_PINNED",
                format!(
                    "cannot resume Operations in flight in {}: {stderr}",
                    store.display()
                ),
            ));
        }
        return Err(CliError::new(
            "SW_DAEMON_BUILD_SCHEMA",
            format!(
                "{} cannot read store {}: {stderr}",
                swd_path.display(),
                store.display()
            ),
        ));
    }
    let val: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| json!({}));
    Ok(val
        .get("opening")
        .and_then(Value::as_str)
        .unwrap_or("existing")
        .to_owned())
}

fn install_versioned_copy(layout: &DaemonPathsLayout, src: &Path, ver: &str) -> CliResult<PathBuf> {
    let bytes = std::fs::read(src).map_err(|e| {
        CliError::new(
            "SW_DAEMON_INSTALL_FAILED",
            format!("read {}: {e}", src.display()),
        )
    })?;
    let sum = Sha256::digest(&bytes);
    let hex_full: String = sum.iter().map(|b| format!("{b:02x}")).collect();
    let label =
        if ver.is_empty() || ver.contains('/') || ver.contains('\\') || ver == ".." || ver == "." {
            "dev"
        } else {
            ver
        };
    let dir_name = format!("{label}-{}", &hex_full[..12]);
    let target_dir = layout.builds.join(dir_name);
    let target_bin = target_dir.join("swd");
    if target_bin.is_file() {
        let existing = std::fs::read(&target_bin).map_err(|e| {
            CliError::new(
                "SW_DAEMON_INSTALL_FAILED",
                format!("read {}: {e}", target_bin.display()),
            )
        })?;
        if Sha256::digest(&existing)[..] != sum[..] {
            return Err(CliError::new(
                "SW_DAEMON_INSTALL_COLLISION",
                format!(
                    "{} holds different bytes than expected",
                    target_bin.display()
                ),
            ));
        }
        return Ok(target_bin);
    }
    std::fs::create_dir_all(&layout.builds)
        .map_err(|e| CliError::new("SW_DAEMON_INSTALL_FAILED", e.to_string()))?;
    let stage = tempfile::Builder::new()
        .prefix(".stage-")
        .tempdir_in(&layout.builds)
        .map_err(|e| CliError::new("SW_DAEMON_INSTALL_FAILED", e.to_string()))?;
    let stage_path = stage.path().to_path_buf();
    write_atomic(&stage_path.join("swd"), &bytes, 0o755, 0o755)?;
    if let Some(src_dir) = src.parent() {
        for name in COMPANION_BINARIES {
            let comp = src_dir.join(name);
            if let Ok(meta) = std::fs::metadata(&comp)
                && meta.is_file()
                && is_executable(&meta)
                && let Ok(raw) = std::fs::read(&comp)
            {
                write_atomic(&stage_path.join(name), &raw, 0o755, 0o755)?;
            }
        }
    }
    let staged_keep = stage.keep();
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(files): atomic directory rename of verified staged swd build dir"
    )]
    if let Err(e) = std::fs::rename(&staged_keep, &target_dir) {
        let _ = std::fs::remove_dir_all(&staged_keep);
        return Err(CliError::new(
            "SW_DAEMON_INSTALL_FAILED",
            format!("rename {}: {e}", target_dir.display()),
        ));
    }
    if let Ok(dir) = std::fs::File::open(&layout.builds) {
        let _ = dir.sync_all();
    }
    Ok(target_bin)
}

#[cfg(unix)]
fn atomic_repoint_symlink(target: &Path, link: &Path) -> CliResult<()> {
    if let Ok(meta) = std::fs::symlink_metadata(link)
        && !meta.file_type().is_symlink()
    {
        return Err(CliError::new(
            "SW_DAEMON_INSTALL_COLLISION",
            format!(
                "refusing to replace {}, which is not a symlink",
                link.display()
            ),
        ));
    }
    let parent = link.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|e| CliError::new("SW_DAEMON_INSTALL_FAILED", e.to_string()))?;
    let tmp = parent.join(format!(
        ".swd-link-{}",
        sw_client_cli_core::daemon::new_intent_key()
    ));
    std::os::unix::fs::symlink(target, &tmp)
        .map_err(|e| CliError::new("SW_DAEMON_INSTALL_FAILED", format!("symlink: {e}")))?;
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(files): atomic symlink replacement for ~/.local/bin/swd"
    )]
    if let Err(e) = std::fs::rename(&tmp, link) {
        let _ = std::fs::remove_file(&tmp);
        return Err(CliError::new(
            "SW_DAEMON_INSTALL_FAILED",
            format!("rename symlink: {e}"),
        ));
    }
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(not(unix))]
fn atomic_repoint_symlink(_target: &Path, _link: &Path) -> CliResult<()> {
    Err(CliError::new(
        "SW_DAEMON_UNSUPPORTED",
        "daemon symlink installation requires Unix",
    ))
}

fn write_approvals_if_missing(
    ctx: &CliCtx<'_>,
    layout: &DaemonPathsLayout,
) -> CliResult<Option<String>> {
    if layout.approvals_path.exists() {
        return Ok(None);
    }
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "user".to_owned());
    let host_out = ctx.runner.run(&CommandSpec::new("hostname"))?;
    let host_raw = if host_out.success {
        String::from_utf8_lossy(&host_out.stdout).trim().to_owned()
    } else {
        "localhost".to_owned()
    };
    let short_host = host_raw
        .split('.')
        .next()
        .unwrap_or("localhost")
        .to_ascii_lowercase();
    let principal = format!("{user}@{short_host}");
    let quoted = serde_json::to_string(&principal).unwrap_or_else(|_| format!("\"{principal}\""));
    let content = format!(
        "# Saved approvals for swd, written once by sw daemon install.\n\
- scope: user\n  principal: {quoted}\n  action: \"machine.*\"\n  resources: [\"*\"]\n  context: \"*\"\n\
- scope: user\n  principal: {quoted}\n  action: \"workspace.*\"\n  resources: [\"*\"]\n  context: \"*\"\n\
- scope: user\n  principal: {quoted}\n  action: \"claims.assert.v1\"\n  resources: [\"*\"]\n  context: \"*\"\n\
- scope: user\n  principal: {quoted}\n  action: \"claims.retract.v1\"\n  resources: [\"*\"]\n  context: \"*\"\n"
    );
    write_atomic(&layout.approvals_path, content.as_bytes(), 0o600, 0o700)?;
    Ok(Some(layout.approvals_path.display().to_string()))
}

pub(crate) fn cmd_install(ctx: &mut CliCtx<'_>, build_opt: Option<&str>) -> CliResult<()> {
    let layout = DaemonPathsLayout::from_ctx(ctx)?;
    let offered = locate_offered_swd(build_opt)?;
    let (ver, commit) = verify_swd_version(ctx, &offered)?;
    let opening = check_swd_store(ctx, &offered, &layout.store)?;
    let installed = install_versioned_copy(&layout, &offered, &ver)?;
    atomic_repoint_symlink(&installed, &layout.link)?;
    std::fs::create_dir_all(&layout.state_dir)
        .map_err(|e| CliError::new("SW_DAEMON_INSTALL_FAILED", e.to_string()))?;

    let mut units = Vec::new();
    let mut notes = Vec::new();
    if layout.is_macos {
        let plist = render_launchd_plist(&layout);
        write_atomic(&layout.plist_path, plist.as_bytes(), 0o600, 0o755)?;
        units.push(layout.plist_path.display().to_string());
        let uid = current_uid(ctx)?;
        let domain = format!("gui/{uid}");
        let service = launchd_service(uid);
        let _ = ctx
            .runner
            .run(&CommandSpec::new("launchctl").args(["bootout", &service]));
        let boot = ctx.runner.run(&CommandSpec::new("launchctl").args([
            "bootstrap",
            &domain,
            &layout.plist_path.display().to_string(),
        ]))?;
        if !boot.success {
            return Err(CliError::new(
                "SW_DAEMON_INSTALL_FAILED",
                format!(
                    "launchctl bootstrap failed: {}",
                    String::from_utf8_lossy(&boot.stderr).trim()
                ),
            ));
        }
        let fp: String = Sha256::digest(plist.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        write_atomic(
            &layout.fingerprint_path,
            format!("{fp}\n").as_bytes(),
            0o600,
            0o700,
        )?;
    } else {
        let sock_path = layout.unit_dir.join(DAEMON_SOCKET_UNIT);
        let svc_path = layout.unit_dir.join(DAEMON_SERVICE_UNIT);
        write_atomic(
            &sock_path,
            render_systemd_socket_unit().as_bytes(),
            0o600,
            0o755,
        )?;
        write_atomic(
            &svc_path,
            render_systemd_service_unit(&layout.home).as_bytes(),
            0o600,
            0o755,
        )?;
        units.push(sock_path.display().to_string());
        units.push(svc_path.display().to_string());
        for args in [
            vec!["--user", "daemon-reload"],
            vec!["--user", "enable", "--now", DAEMON_SOCKET_UNIT],
            vec!["--user", "enable", DAEMON_SERVICE_UNIT],
        ] {
            let out = ctx
                .runner
                .run(&CommandSpec::new("systemctl").args(args.clone()))?;
            if !out.success {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                if is_systemd_bus_unavailable(&stderr) {
                    let _ = write_approvals_if_missing(ctx, &layout)?;
                    return Err(CliError::new(
                        "SW_DAEMON_NO_SYSTEMD_BUS",
                        format!(
                            "systemd user bus is unavailable ({stderr}); installed {}, but systemd could not activate {DAEMON_SOCKET_UNIT}",
                            layout.link.display()
                        ),
                    )
                    .with_hint(format!(
                        "Start swd directly: `{} --foreground`, or run `loginctl enable-linger $USER`.",
                        layout.link.display()
                    )));
                }
                return Err(CliError::new(
                    "SW_DAEMON_INSTALL_FAILED",
                    format!("systemctl {} failed: {stderr}", args.join(" ")),
                ));
            }
        }
    }
    let approvals = write_approvals_if_missing(ctx, &layout)?;
    let mut gave_way = false;
    if layout.socket.exists()
        && let Ok(client) = open_daemon(ctx)
        && client.give_way().is_ok()
    {
        gave_way = true;
    } else if !layout.socket.exists() {
        notes.push("socket will be created on first connection or service start".to_owned());
    }
    emit_json_default(
        ctx,
        &json!({
            "init_system": layout.init_system(),
            "offered": offered.display().to_string(),
            "build": if commit.is_empty() { format!("swd {ver}") } else { format!("swd {ver} {commit}") },
            "opening": opening,
            "installed": installed.display().to_string(),
            "link": layout.link.display().to_string(),
            "units": units,
            "approvals": approvals,
            "gave_way": gave_way,
            "notes": notes,
        }),
    )
}
