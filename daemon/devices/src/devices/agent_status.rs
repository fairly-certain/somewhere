//! Classification and remote-safe summaries when the local `plugged-in-agent` socket is absent.
//!
//! Keeps `swd` peer probes honest: when `swd` itself answers over Tailscale HTTPS but its local
//! `plugged-in-agent` is not running (for example, Linux booted before graphical login or the
//! agent service is stopped), the peer is still reachable and reports its real OS and cause
//! without leaking host-local `seat.sock` paths into `GET /v1/devices/status`.

use std::path::Path;

use serde_json::{Value, json};
use sw_kernel_types::{Code, EffectError};

use super::super::devices_agent::{ScreenCapabilities, fail};

/// Why the local `plugged-in-agent` Unix socket could not be reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AgentUnavailableKind {
    /// `plugged-in-agent` is installed, but no graphical user session is signed in yet.
    NoGuiSession,
    /// `plugged-in-agent` is installed and a graphical session exists, but the agent is stopped.
    AgentStopped,
    /// No local `plugged-in-agent` binary or service unit was found on this host.
    NotInstalled,
}

impl AgentUnavailableKind {
    pub(crate) const fn readiness(self) -> &'static str {
        match self {
            Self::NoGuiSession => "no_gui_session",
            Self::AgentStopped | Self::NotInstalled => "unavailable",
        }
    }

    /// Remote-safe diagnostic message (never embeds local filesystem or `seat.sock` paths).
    pub(crate) const fn summary_message(self) -> &'static str {
        match self {
            Self::NoGuiSession => {
                "desktop session is not signed in yet; sign in to start plugged-in-agent"
            }
            Self::AgentStopped => {
                #[cfg(target_os = "linux")]
                {
                    "plugged-in-agent is not running (restart plugged-in-agent.socket)"
                }
                #[cfg(target_os = "macos")]
                {
                    "Plugged-In Agent is not running (open Plugged-In Agent)"
                }
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                {
                    "plugged-in-agent is not running"
                }
            }
            Self::NotInstalled => {
                "plugged-in-agent is not installed (run the install-agent script)"
            }
        }
    }
}

/// Pure classification from observed install and graphical-session signals.
pub(crate) const fn classify(installed: bool, gui_session_active: bool) -> AgentUnavailableKind {
    if !installed {
        AgentUnavailableKind::NotInstalled
    } else if !gui_session_active {
        AgentUnavailableKind::NoGuiSession
    } else {
        AgentUnavailableKind::AgentStopped
    }
}

/// Infers why the local `plugged-in-agent` is unavailable on this host.
///
/// When `sock_override` is `Some` (isolated tests), never inspects the real host's `$HOME` or
/// `/run/user`.
pub(crate) fn probe_local_unavailable(sock_override: Option<&Path>) -> AgentUnavailableKind {
    if sock_override.is_some() {
        return AgentUnavailableKind::AgentStopped;
    }
    classify(host_agent_installed(), host_gui_session_active())
}

/// Builds the `SW_DEVICE_AGENT_UNAVAILABLE` error returned when `seat.sock` is missing or refused.
pub(crate) fn local_unavailable_error(
    sock_override: Option<&Path>,
    io_err: &std::io::Error,
) -> EffectError {
    let kind = probe_local_unavailable(sock_override);
    fail(
        Code::AuthorityUnavailable,
        "SW_DEVICE_AGENT_UNAVAILABLE",
        format!("{} ({io_err})", kind.summary_message()),
    )
}

/// Maps a local agent error string to the readiness field projected on local status endpoints.
pub(crate) fn readiness_for_local_error(err: &str) -> &'static str {
    if err.starts_with(AgentUnavailableKind::NoGuiSession.summary_message()) {
        AgentUnavailableKind::NoGuiSession.readiness()
    } else {
        "unavailable"
    }
}

/// Structured seat summary returned by `GET /v1/peers/seat/status` when this daemon is reachable
/// over Tailscale HTTPS, even though its local `plugged-in-agent` is not currently running.
pub(crate) fn unavailable_seat_summary(kind: AgentUnavailableKind) -> Value {
    let mut summary = json!({
        "protocol_version": 1,
        "agent_running": false,
        "os": std::env::consts::OS,
        "form_factor": "desktop",
        "roles": [],
        "readiness": kind.readiness(),
        "error": kind.summary_message(),
    });
    ScreenCapabilities::advertise(&mut summary);
    summary
}

/// Strips legacy `seat.sock` filesystem paths from an older remote `swd`'s
/// `SW_DEVICE_AGENT_UNAVAILABLE` error before projecting it onto peer rows.
pub(crate) fn sanitize_peer_agent_error(raw: &str) -> String {
    if raw.contains("seat.sock") || raw.trim().is_empty() {
        "plugged-in-agent is not running on the remote computer".to_owned()
    } else {
        raw.to_owned()
    }
}

fn host_agent_installed() -> bool {
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    #[cfg(target_os = "linux")]
    {
        if let Some(ref h) = home {
            let candidates = [
                h.join(".local/bin/plugged-in-agent"),
                h.join(".config/systemd/user/plugged-in-agent.socket"),
                h.join(".config/systemd/user/plugged-in-agent.service"),
            ];
            if candidates.iter().any(|p| p.exists()) {
                return true;
            }
        }
        binary_on_path("plugged-in-agent")
    }
    #[cfg(target_os = "macos")]
    {
        if Path::new("/Applications/Plugged-In Agent.app").exists() {
            return true;
        }
        if let Some(ref h) = home {
            let candidates = [
                h.join("Applications/Plugged-In Agent.app"),
                h.join("Library/LaunchAgents/dev.fairlycertain.plugged-in-agent.plist"),
                h.join(".local/bin/plugged-in-agent"),
            ];
            if candidates.iter().any(|p| p.exists()) {
                return true;
            }
        }
        binary_on_path("plugged-in-agent")
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = home;
        binary_on_path("plugged-in-agent")
    }
}

fn binary_on_path(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(name).is_file())
}

fn host_gui_session_active() -> bool {
    #[cfg(target_os = "linux")]
    {
        // Never trust `swd`'s own inherited `WAYLAND_DISPLAY` / `DISPLAY` env vars: if `swd`
        // restarts inside a logged-in desktop session, those vars stay stale in `swd`'s process
        // environment after the user logs out. Probe live compositor sockets instead.
        if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
            && !xdg.trim().is_empty()
            && has_wayland_socket(Path::new(&xdg))
        {
            return true;
        }
        if let Some(uid) = current_linux_uid() {
            let fallback_runtime = std::path::PathBuf::from(format!("/run/user/{uid}"));
            if has_wayland_socket(&fallback_runtime) {
                return true;
            }
        }
        has_own_x11_socket()
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

#[cfg(target_os = "linux")]
fn current_linux_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata("/proc/self").ok().map(|m| m.uid())
}

#[cfg(target_os = "linux")]
fn has_wayland_socket(runtime_dir: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt as _;
    let Ok(entries) = std::fs::read_dir(runtime_dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return false;
        };
        if !name.starts_with("wayland-") || name.ends_with(".lock") {
            return false;
        }
        entry.file_type().is_ok_and(|ft| ft.is_socket())
    })
}

#[cfg(target_os = "linux")]
fn has_own_x11_socket() -> bool {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    let Some(self_uid) = current_linux_uid() else {
        return false;
    };
    let Ok(entries) = std::fs::read_dir("/tmp/.X11-unix") else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return false;
        };
        if !name.starts_with('X') {
            return false;
        }
        entry
            .metadata()
            .is_ok_and(|m| m.file_type().is_socket() && m.uid() == self_uid)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_install_and_gui_session_states() {
        assert_eq!(classify(false, false), AgentUnavailableKind::NotInstalled);
        assert_eq!(classify(false, true), AgentUnavailableKind::NotInstalled);
        assert_eq!(classify(true, false), AgentUnavailableKind::NoGuiSession);
        assert_eq!(classify(true, true), AgentUnavailableKind::AgentStopped);
    }

    #[test]
    fn unavailable_summary_carries_os_readiness_and_no_socket_path() {
        for (kind, expected_readiness) in [
            (AgentUnavailableKind::NoGuiSession, "no_gui_session"),
            (AgentUnavailableKind::AgentStopped, "unavailable"),
            (AgentUnavailableKind::NotInstalled, "unavailable"),
        ] {
            let summary = unavailable_seat_summary(kind);
            assert_eq!(summary["agent_running"], false);
            assert_eq!(summary["os"], std::env::consts::OS);
            assert_eq!(summary["readiness"], expected_readiness);
            assert_eq!(summary["roles"], json!([]));
            let text = summary.to_string();
            assert!(!text.contains("seat.sock"), "leaked socket path: {text}");
        }
    }

    #[test]
    fn sanitize_peer_agent_error_strips_legacy_socket_paths() {
        let legacy = "local plugged-in-agent is not running at /run/user/1000/plugged-in/seat.sock (No such file or directory (os error 2)); run install-agent script to start it";
        let clean = sanitize_peer_agent_error(legacy);
        assert!(!clean.contains("seat.sock"));
        assert!(!clean.contains("/run/user"));

        let modern = "desktop session is not signed in yet; sign in to start plugged-in-agent";
        assert_eq!(sanitize_peer_agent_error(modern), modern);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn detects_wayland_socket_and_ignores_lock_files() {
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().expect("tempdir");
        assert!(!has_wayland_socket(dir.path()));

        std::fs::write(dir.path().join("wayland-0.lock"), b"").expect("lock");
        assert!(!has_wayland_socket(dir.path()));

        let _sock = UnixListener::bind(dir.path().join("wayland-0")).expect("bind");
        assert!(has_wayland_socket(dir.path()));
    }
}
