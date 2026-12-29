//! Read-only macOS `launchd` inspection and parsers for `boundary-drill`.

use std::path::Path;

use crate::DrillError;
use crate::types::{Agent, Launchd};

/// The daemon's `launchd` agent label.
pub const LAUNCHD_LABEL: &str = "dev.fairlycertain.somewhere.swd";

impl Launchd {
    /// Returns whether this launchd agent is the job serving `socket` and logging to `log`.
    pub fn serves(agent: Option<&Launchd>, socket: &str, log: &str) -> Result<(), String> {
        let Some(l) = agent else {
            return Err("no launchd on this host".to_owned());
        };
        if !l.installed {
            return Err("no launchd agent is installed under this daemon's home".to_owned());
        }
        if l.socket != socket {
            return Err(format!(
                "the agent's socket is {} and this daemon's is {socket}",
                l.socket
            ));
        }
        if l.agent != Agent::Unloaded && !l.log.is_empty() && l.log != log {
            return Err(format!(
                "launchd's job logs to {} and this daemon to {log}",
                l.log
            ));
        }
        Ok(())
    }
}

/// Parses `launchctl print gui/<uid>/dev.fairlycertain.somewhere.swd` (top-level single-tab lines).
pub fn parse_print(text: &str) -> Launchd {
    let mut l = Launchd {
        agent: Agent::Loaded,
        ..Launchd::default()
    };
    for line in text.split('\n') {
        if !line.starts_with('\t') || line.starts_with("\t\t") {
            continue;
        }
        let Some((key, value)) = line.trim().split_once(" = ") else {
            continue;
        };
        match key {
            "state" => l.state = value.to_owned(),
            "runs" => l.runs = value.parse::<i64>().unwrap_or(0),
            "pid" => l.pid = value.parse::<i64>().unwrap_or(0),
            "immediate reason" => l.immediate_reason = value.to_owned(),
            "stdout path" => l.log = value.to_owned(),
            _ => {}
        }
    }
    if l.state == "running" {
        l.agent = Agent::Running;
    }
    l
}

/// Parses `launchctl print-disabled gui/<uid>` and reports whether `label` is disabled.
pub fn parse_disabled(text: &str, label: &str) -> bool {
    let quoted = format!("\"{label}\"");
    for line in text.split('\n') {
        let Some((name, state)) = line.trim().split_once(" => ") else {
            continue;
        };
        if name == quoted {
            return state == "disabled" || state == "true";
        }
    }
    false
}

/// Extracts `<key>SockPathName</key>` value from a launchd agent plist.
pub fn plist_socket(plist: &str) -> String {
    let Some((_, after)) = plist.split_once("<key>SockPathName</key>") else {
        return String::new();
    };
    let Some((_, value)) = after.split_once("<string>") else {
        return String::new();
    };
    let (value, _) = value.split_once("</string>").unwrap_or((value, ""));
    value.trim().to_owned()
}

/// Reads the daemon's launchd agent on macOS; returns `Ok(None)` on other platforms.
#[cfg(target_os = "macos")]
pub fn read_launchd(home: &Path) -> Result<Option<Launchd>, DrillError> {
    use std::fs;
    use std::time::Duration;

    use sw_tools_core::process::{CommandSpec, run_captured, run_stdout};
    use sw_tools_core::time::now_utc;

    use crate::types::stamp;

    let uid = run_stdout(
        &CommandSpec::new("id")
            .arg("-u")
            .timeout(Duration::from_secs(5)),
    )?;
    let domain = format!("gui/{uid}");
    let target = format!("{domain}/{LAUNCHD_LABEL}");
    let mut l = Launchd {
        agent: Agent::Unloaded,
        ..Launchd::default()
    };
    if let Ok(out) = run_captured(
        &CommandSpec::new("launchctl")
            .args(["print", &target])
            .timeout(Duration::from_secs(10)),
    ) && out.success
    {
        l = parse_print(&String::from_utf8_lossy(&out.stdout));
    }
    let plist_path = home
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LAUNCHD_LABEL}.plist"));
    if let Ok(plist) = fs::read_to_string(&plist_path) {
        l.installed = true;
        l.socket = plist_socket(&plist);
    }
    let disabled_out = run_stdout(
        &CommandSpec::new("launchctl")
            .args(["print-disabled", &domain])
            .timeout(Duration::from_secs(10)),
    )
    .map_err(|e| DrillError::Message(format!("launchctl print-disabled {domain}: {e}")))?;
    l.disabled = parse_disabled(&disabled_out, LAUNCHD_LABEL);
    l.read_at = stamp(now_utc());
    Ok(Some(l))
}

/// Returns `Ok(None)` on hosts without launchd.
#[cfg(not(target_os = "macos"))]
pub fn read_launchd(_home: &Path) -> Result<Option<Launchd>, DrillError> {
    Ok(None)
}
