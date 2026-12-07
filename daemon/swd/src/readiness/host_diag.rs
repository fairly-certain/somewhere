//! Read-only host diagnostic probes for `readiness.check.daemon.v1`:
//! Tailscale state/key-expiry/LAN-route hijack, NTP clock synchronization, and host
//! power/sleep policy. Probing runs concurrently with tight timeouts through `crate::process`
//! so every UI layer (`sw doctor`, `sw readiness daemon`, `sw dashboard`, and Desktop
//! Settings -> Diagnostics) reads one authoritative set of daemon readiness rows.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use serde_json::Value;
use sw_compute::ProcessRequest;
use sw_core::DaemonSlot;

#[path = "host_diag_eval.rs"]
mod eval;

use super::Reading;
use eval::evaluate_host_diag_readings;

/// Tight per-probe timeout so readiness checks never stall on unresponsive OS tools.
const HOST_DIAG_TIMEOUT: SignedDuration = SignedDuration::from_millis(1500);

pub(crate) const LINUX_SLEEP_TARGETS: [&str; 4] = [
    "sleep.target",
    "suspend.target",
    "hibernate.target",
    "hybrid-sleep.target",
];

/// Raw read-only host facts collected before pure evaluation into readiness [`Reading`]s.
#[derive(Debug, Default, Clone, PartialEq)]
pub(crate) struct HostDiagFacts {
    pub(crate) os: String,

    // Tailscale facts (populated only when the `tailscale` CLI is installed).
    // Never invokes `tailscale debug prefs` because it prints private node key material.
    pub(crate) tailscale_present: bool,
    pub(crate) tailscale_status_read: bool,
    pub(crate) tailscale_backend_state: String,
    pub(crate) tailscale_version: String,
    pub(crate) tailscale_ips: Vec<String>,
    pub(crate) tailscale_key_expiry: Option<Timestamp>,
    pub(crate) tailscale_has_self: bool,
    pub(crate) tailscale_exit_node: bool,
    pub(crate) lan_route_interface: String,
    pub(crate) lan_route_is_tailscale: Option<bool>,

    // NTP / clock sync facts.
    pub(crate) clock_probed: bool,
    pub(crate) time_synced: String,
    pub(crate) chrony_leap_status: String,
    pub(crate) time_offset: String,
    pub(crate) clock_source: String,

    // Power / sleep policy facts.
    pub(crate) power_probed: bool,
    pub(crate) ac_sleep: Option<i64>,
    pub(crate) sleep_targets: BTreeMap<String, String>,
    pub(crate) logind_idle_action: String,
}

/// Collects host diagnostic facts and checks local running machines concurrently, then
/// evaluates them into daemon readiness [`Reading`] rows.
pub(crate) async fn readings(daemon: &DaemonSlot) -> Vec<Reading> {
    let now = daemon
        .get()
        .map(|d| d.now())
        .unwrap_or(Timestamp::UNIX_EPOCH);
    let (facts, has_running) = tokio::join!(
        collect_host_diag_facts(),
        has_local_running_machines(daemon),
    );
    evaluate_host_diag_readings(&facts, has_running, now)
}

async fn has_local_running_machines(daemon: &DaemonSlot) -> bool {
    let Some(daemon) = daemon.get() else {
        return false;
    };
    let req = sw_kernel::ViewRequest {
        view: "machines".into(),
        operation: None,
        budget: sw_kernel::Budget {
            rows: Some(512),
            bytes: Some(1 << 20),
        },
        offset: 0,
        principal: None,
        delegation: None,
        arguments: Default::default(),
        context: Default::default(),
    };
    let Ok(page) = daemon.view(req).await else {
        return false;
    };
    page.rows.iter().any(|row| {
        let current = row.get("current").unwrap_or(row);
        current
            .get("observed")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("running"))
    })
}

async fn run_probe(program: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Option<String> {
    let request = ProcessRequest {
        program: program.to_path_buf(),
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        stdin: None,
        timeout: HOST_DIAG_TIMEOUT,
        output_cap: 64 * 1024,
    };
    let mut env: Vec<(String, &str)> = Vec::with_capacity(extra_env.len() + 1);
    env.push(("LC_ALL".to_owned(), "C"));
    for (k, v) in extra_env {
        env.push(((*k).to_owned(), *v));
    }
    let out = crate::process::run_with_env(request, None, &env)
        .await
        .ok()?;
    if out.status != 0 || out.truncated != 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn find_tailscale_binary(os: &str) -> Option<PathBuf> {
    if let Some(p) = find_in_path("tailscale") {
        return Some(p);
    }
    let candidates: &[&str] = if os == "macos" {
        &[
            "/opt/homebrew/bin/tailscale",
            "/usr/local/bin/tailscale",
            "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
        ]
    } else {
        &["/usr/bin/tailscale", "/usr/local/bin/tailscale"]
    };
    for c in candidates {
        let p = Path::new(c);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

#[derive(Deserialize)]
struct TailscaleStatusDoc {
    #[serde(rename = "Version", default)]
    version: String,
    #[serde(rename = "BackendState", default)]
    backend_state: String,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Vec<String>,
    #[serde(rename = "ExitNodeStatus")]
    exit_node_status: Option<TailscaleExitNodeStatus>,
    #[serde(rename = "Self")]
    self_node: Option<TailscaleSelfNode>,
}

#[derive(Deserialize)]
struct TailscaleExitNodeStatus {
    #[serde(rename = "ID", default)]
    id: String,
}

#[derive(Deserialize)]
struct TailscaleSelfNode {
    #[serde(rename = "KeyExpiry")]
    key_expiry: Option<String>,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Vec<String>,
}

async fn collect_host_diag_facts() -> HostDiagFacts {
    let os = std::env::consts::OS.to_owned();
    let (ts, clock, power) = tokio::join!(
        collect_tailscale(&os),
        collect_clock(&os),
        collect_power(&os),
    );
    HostDiagFacts {
        os,
        tailscale_present: ts.present,
        tailscale_status_read: ts.status_read,
        tailscale_backend_state: ts.backend_state,
        tailscale_version: ts.version,
        tailscale_ips: ts.ips,
        tailscale_key_expiry: ts.key_expiry,
        tailscale_has_self: ts.has_self,
        tailscale_exit_node: ts.exit_node,
        lan_route_interface: ts.lan_iface,
        lan_route_is_tailscale: ts.lan_is_ts,
        clock_probed: clock.probed,
        time_synced: clock.synced,
        chrony_leap_status: clock.leap_status,
        time_offset: clock.offset,
        clock_source: clock.source,
        power_probed: power.probed,
        ac_sleep: power.ac_sleep,
        sleep_targets: power.sleep_targets,
        logind_idle_action: power.logind_idle_action,
    }
}

#[derive(Default)]
struct TailscaleCollected {
    present: bool,
    status_read: bool,
    backend_state: String,
    version: String,
    ips: Vec<String>,
    key_expiry: Option<Timestamp>,
    has_self: bool,
    exit_node: bool,
    lan_iface: String,
    lan_is_ts: Option<bool>,
}

async fn collect_tailscale(os: &str) -> TailscaleCollected {
    let Some(ts_bin) = find_tailscale_binary(os) else {
        return TailscaleCollected::default();
    };
    let (status_out, lan_iface) = tokio::join!(
        run_probe(
            &ts_bin,
            &["status", "--json", "--peers=false"],
            &[("TAILSCALE_BE_CLI", "1")]
        ),
        collect_default_gateway_interface(os),
    );

    let mut out = TailscaleCollected {
        present: true,
        lan_iface,
        ..TailscaleCollected::default()
    };

    if let Some(raw) = status_out
        && let Ok(doc) = serde_json::from_str::<TailscaleStatusDoc>(&raw)
    {
        out.status_read = true;
        out.backend_state = doc.backend_state.trim().to_owned();
        out.version = doc.version.trim().to_owned();
        out.exit_node = doc
            .exit_node_status
            .as_ref()
            .is_some_and(|e| !e.id.trim().is_empty());
        out.ips = doc.tailscale_ips;
        if let Some(self_node) = doc.self_node {
            out.has_self = true;
            if out.ips.is_empty() {
                out.ips = self_node.tailscale_ips;
            }
            if let Some(exp_str) = self_node.key_expiry.as_deref()
                && let Ok(ts) = exp_str.trim().parse::<Timestamp>()
                && ts.as_second() > 0
            {
                out.key_expiry = Some(ts);
            }
        }
    }

    if os == "macos" && out.lan_iface.starts_with("utun") && !out.ips.is_empty() {
        out.lan_is_ts = macos_iface_belongs_to_tailscale(&out.lan_iface, &out.ips).await;
    }

    out
}

async fn collect_default_gateway_interface(os: &str) -> String {
    if os == "macos" {
        if let Some(out) = run_probe(Path::new("/sbin/route"), &["-n", "get", "default"], &[]).await
        {
            for line in out.lines() {
                if let Some(rest) = line.trim().strip_prefix("interface:") {
                    return rest.trim().to_owned();
                }
            }
        }
        return String::new();
    }
    if os == "linux" {
        let ip_bin = find_in_path("ip").unwrap_or_else(|| PathBuf::from("/usr/sbin/ip"));
        if let Some(out) = run_probe(&ip_bin, &["route", "get", "1.1.1.1"], &[]).await {
            let mut tokens = out.split_whitespace();
            while let Some(tok) = tokens.next() {
                if tok == "dev"
                    && let Some(iface) = tokens.next()
                {
                    return iface.to_owned();
                }
            }
        }
    }
    String::new()
}

async fn macos_iface_belongs_to_tailscale(iface: &str, ts_ips: &[String]) -> Option<bool> {
    let out = run_probe(Path::new("/sbin/ifconfig"), &[iface], &[]).await?;
    let want: Vec<IpAddr> = ts_ips
        .iter()
        .filter_map(|raw| raw.trim().parse::<IpAddr>().ok())
        .collect();
    if want.is_empty() {
        return None;
    }
    for line in out.lines() {
        let trimmed = line.trim();
        let addr_token = trimmed
            .strip_prefix("inet ")
            .or_else(|| trimmed.strip_prefix("inet6 "))
            .and_then(|rest| rest.split_whitespace().next());
        let Some(token) = addr_token else {
            continue;
        };
        let cleaned = token.split('%').next().unwrap_or(token);
        if let Ok(ip) = cleaned.parse::<IpAddr>()
            && want.contains(&ip)
        {
            return Some(true);
        }
    }
    Some(false)
}

#[derive(Default)]
struct ClockCollected {
    probed: bool,
    synced: String,
    leap_status: String,
    offset: String,
    source: String,
}

async fn collect_clock(os: &str) -> ClockCollected {
    if os == "linux" {
        if let Some(chronyc) = find_in_path("chronyc")
            && let Some(out) = run_probe(&chronyc, &["tracking"], &[]).await
        {
            return parse_chronyc_tracking(&out);
        }
        if let Some(td) = find_in_path("timedatectl")
            && let Some(out) = run_probe(
                &td,
                &[
                    "show",
                    "-p",
                    "NTPSynchronized",
                    "-p",
                    "SystemClockSynchronized",
                ],
                &[],
            )
            .await
        {
            return parse_timedatectl_show(&out);
        }
        return ClockCollected::default();
    }
    if os == "macos"
        && let Some(sntp) = find_in_path("sntp").or_else(|| {
            let p = PathBuf::from("/usr/bin/sntp");
            p.is_file().then_some(p)
        })
        && let Some(out) = run_probe(&sntp, &["-t", "1", "time.apple.com"], &[]).await
    {
        return parse_sntp_output(&out);
    }
    ClockCollected::default()
}

fn parse_chronyc_tracking(out: &str) -> ClockCollected {
    let mut c = ClockCollected {
        probed: true,
        source: "chrony".into(),
        ..ClockCollected::default()
    };
    for line in out.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("Leap status") {
            c.leap_status = val.to_owned();
            if val.eq_ignore_ascii_case("Normal") {
                c.synced = "yes".into();
            } else if val.to_ascii_lowercase().contains("not synchroni") {
                c.synced = "no".into();
            }
        } else if key.eq_ignore_ascii_case("System time") {
            c.offset = val.to_owned();
        }
    }
    c
}

fn parse_timedatectl_show(out: &str) -> ClockCollected {
    let mut c = ClockCollected {
        probed: true,
        source: "systemd-timesyncd".into(),
        ..ClockCollected::default()
    };
    for line in out.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim().to_ascii_lowercase();
            if (key == "NTPSynchronized" || key == "SystemClockSynchronized")
                && (val == "yes" || val == "no")
                && (c.synced.is_empty() || key == "NTPSynchronized")
            {
                c.synced = val;
            }
        }
    }
    c
}

fn parse_sntp_output(out: &str) -> ClockCollected {
    let mut c = ClockCollected {
        probed: true,
        source: "time.apple.com".into(),
        synced: "yes".into(),
        ..ClockCollected::default()
    };
    for line in out.lines() {
        if let Some(first) = line.split_whitespace().next()
            && (first.starts_with('+') || first.starts_with('-'))
            && first.len() > 1
            && first.as_bytes()[1].is_ascii_digit()
        {
            c.offset = format!("{first}s");
            break;
        }
    }
    c
}

#[derive(Default)]
struct PowerCollected {
    probed: bool,
    ac_sleep: Option<i64>,
    sleep_targets: BTreeMap<String, String>,
    logind_idle_action: String,
}

async fn collect_power(os: &str) -> PowerCollected {
    if os == "macos" {
        if let Some(out) = run_probe(Path::new("/usr/bin/pmset"), &["-g", "custom"], &[]).await {
            return PowerCollected {
                probed: true,
                ac_sleep: parse_pmset_ac_sleep(&out),
                ..PowerCollected::default()
            };
        }
        return PowerCollected::default();
    }
    if os == "linux" {
        let mut p = PowerCollected::default();
        if let Some(systemctl) = find_in_path("systemctl") {
            let mut args = vec!["is-enabled"];
            args.extend(LINUX_SLEEP_TARGETS);
            let request = ProcessRequest {
                program: systemctl,
                args: args.into_iter().map(str::to_owned).collect(),
                stdin: None,
                timeout: HOST_DIAG_TIMEOUT,
                output_cap: 16 * 1024,
            };
            if let Ok(out) =
                crate::process::run_with_env(request, None, &[("LC_ALL".to_owned(), "C")]).await
                && out.truncated == 0
            {
                let text = String::from_utf8_lossy(&out.stdout);
                let lines: Vec<&str> = text
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .collect();
                if lines.len() == LINUX_SLEEP_TARGETS.len() {
                    p.probed = true;
                    for (unit, state) in LINUX_SLEEP_TARGETS.iter().zip(lines) {
                        p.sleep_targets.insert((*unit).to_owned(), state.to_owned());
                    }
                }
            }
        }
        if let Ok(raw) = std::fs::read_to_string("/etc/systemd/logind.conf") {
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = trimmed.split_once('=')
                    && k.trim().eq_ignore_ascii_case("IdleAction")
                {
                    p.logind_idle_action = v.trim().to_owned();
                    p.probed = true;
                }
            }
        }
        return p;
    }
    PowerCollected::default()
}

fn parse_pmset_ac_sleep(out: &str) -> Option<i64> {
    let mut in_ac = false;
    for line in out.lines() {
        let trimmed = line.trim();
        if trimmed.ends_with(':') {
            in_ac = trimmed.starts_with("AC Power");
            continue;
        }
        if !in_ac {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if parts.next() == Some("sleep")
            && let Some(val) = parts.next()
            && let Ok(mins) = val.parse::<i64>()
        {
            return Some(mins);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pmset_and_chronyc_outputs() {
        let pmset = "Battery Power:\n sleep 10\nAC Power:\n displaysleep 15\n sleep 0\n";
        assert_eq!(parse_pmset_ac_sleep(pmset), Some(0));

        let chrony = "Reference ID    : A9FEA97B (169.254.169.123)\nSystem time     : 0.000123456 seconds fast of NTP time\nLeap status     : Normal\n";
        let parsed = parse_chronyc_tracking(chrony);
        assert!(parsed.probed);
        assert_eq!(parsed.synced, "yes");
        assert_eq!(parsed.source, "chrony");
        assert!(parsed.offset.contains("0.000123456"));
    }
}
