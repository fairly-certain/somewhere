//! On-demand local listening TCP port discovery (`ingress.listeners.observe.v1`).
//!
//! Zero `unsafe` code, zero shell invocations, and zero process argv or environment reads:
//! - Linux reads `/proc/net/tcp{,6}`, `/proc/<pid>/fd/*`, `/proc/<pid>/stat`, `/proc/<pid>/comm`,
//!   and `readlink(/proc/<pid>/cwd)` inside `tokio::task::spawn_blocking`.
//! - macOS runs bounded `/usr/sbin/lsof -nP -iTCP -sTCP:LISTEN -F pcn` (3s timeout) and one
//!   bounded `cwd` lookup `/usr/sbin/lsof -nP -a -d cwd -p <pids> -Fn` (2s timeout).

#[cfg(any(target_os = "linux", target_os = "macos", test))]
use std::collections::BTreeMap;
use std::collections::BTreeSet;

use sw_ingress_types::{IngressError, LocalListener, LocalListenersSnapshot, ServiceEndpoint};

#[cfg(any(target_os = "linux", target_os = "macos", test))]
use super::incarnation::AddrTier;
use super::known::Slot;
use super::proxy::WebProxy;

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawListener {
    port: u16,
    pid: u32,
    process_name: String,
    cwd: Option<String>,
    incarnation: Option<String>,
}

/// Discovers local loopback/wildcard TCP listeners (`>= 1024`), excluding `swd`'s own PID and
/// proxy/mux/binding ports, and cross-referencing attached or declared local endpoints.
pub(super) async fn observe_listeners(
    proxy: &WebProxy,
    authority: &str,
) -> Result<LocalListenersSnapshot, IngressError> {
    let self_pid = std::process::id();
    let excluded_ports = collect_excluded_ports(proxy);
    let raw = scan_platform_listeners(self_pid, excluded_ports).await?;
    let snap = proxy.ingress_snapshot(authority);
    let listeners = attach_endpoint_metadata(raw, &snap.endpoints, authority);
    Ok(LocalListenersSnapshot {
        authority: authority.to_owned(),
        listeners,
    })
}

fn collect_excluded_ports(proxy: &WebProxy) -> BTreeSet<u16> {
    let mut excluded = BTreeSet::new();
    if let Some(mux) = proxy
        .bound_mux_port()
        .or_else(|| proxy.mux_port_configured())
    {
        excluded.insert(mux);
    }
    {
        let state = proxy.state();
        for (&port, slot) in &state.slots {
            if *slot == Slot::Bound {
                excluded.insert(port);
            }
        }
    }
    if let Some(bindings) = proxy.bindings.get() {
        for row in bindings.observe().rows {
            excluded.insert(row.listen_port);
        }
    }
    excluded
}

fn attach_endpoint_metadata(
    mut raw: Vec<RawListener>,
    endpoints: &[ServiceEndpoint],
    authority: &str,
) -> Vec<LocalListener> {
    raw.sort_by_key(|l| (l.port, l.pid));
    raw.into_iter()
        .map(|l| {
            let found = find_matching_endpoint(endpoints, authority, l.port);
            LocalListener {
                port: l.port,
                pid: l.pid,
                process_name: l.process_name,
                cwd: l.cwd,
                incarnation: l.incarnation,
                attached: found.is_some(),
                attached_machine: found.map(|e| e.machine.clone()),
                attached_service: found.map(|e| e.service.clone()),
            }
        })
        .collect()
}

fn find_matching_endpoint<'a>(
    endpoints: &'a [ServiceEndpoint],
    authority: &str,
    port: u16,
) -> Option<&'a ServiceEndpoint> {
    let mut best: Option<(u8, &'a ServiceEndpoint)> = None;
    for ep in endpoints {
        if ep.authority != authority || ep.port != port {
            continue;
        }
        let rank = if ep.observed {
            0
        } else if ep.provider_instance == "hostdir" {
            1
        } else {
            2
        };
        if best.is_none_or(|(best_rank, _)| rank < best_rank) {
            best = Some((rank, ep));
        }
    }
    best.map(|(_, ep)| ep)
}

#[cfg(target_os = "linux")]
async fn scan_platform_listeners(
    self_pid: u32,
    excluded_ports: BTreeSet<u16>,
) -> Result<Vec<RawListener>, IngressError> {
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn_blocking(move || scan_linux(self_pid, &excluded_ports));
    tasks
        .join_next()
        .await
        .ok_or_else(|| IngressError::Failed("listener discovery task ended without output".into()))?
        .map_err(|err| IngressError::Failed(format!("listener discovery task failed: {err}")))
}

#[cfg(target_os = "macos")]
async fn scan_platform_listeners(
    self_pid: u32,
    excluded_ports: BTreeSet<u16>,
) -> Result<Vec<RawListener>, IngressError> {
    Ok(scan_macos(self_pid, &excluded_ports).await)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
async fn scan_platform_listeners(
    _self_pid: u32,
    _excluded_ports: BTreeSet<u16>,
) -> Result<Vec<RawListener>, IngressError> {
    Ok(Vec::new())
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RawProcListener {
    port: u16,
    tier: AddrTier,
    inode: u64,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SelectedProcListener {
    port: u16,
    pid: u32,
}

/// Parses all `TCP_LISTEN` (`0A`) loopback/wildcard entries with `port >= 1024` from
/// `/proc/net/tcp` or `/proc/net/tcp6`, ignoring non-loopback unicast addresses.
#[cfg(any(target_os = "linux", test))]
fn parse_all_listening_inodes(content: &str, ipv6: bool) -> Vec<RawProcListener> {
    let mut out = Vec::new();
    for line in content.lines() {
        let mut cols = line.split_whitespace();
        let (Some(_), Some(local_addr), Some(_), Some(state)) =
            (cols.next(), cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        if !state.eq_ignore_ascii_case("0A") {
            continue;
        }
        let Some((ip_hex, port_hex)) = local_addr.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        if port < 1024 {
            continue;
        }
        let Some(tier) = super::incarnation::classify_proc_addr(ip_hex, ipv6) else {
            continue;
        };
        // After state (col 3): tx/rx (4), tr/tm (5), retrnsmt (6), uid (7), timeout (8), inode (9).
        if let Some(inode) = cols.nth(5).and_then(|s| s.parse::<u64>().ok())
            && inode > 0
        {
            out.push(RawProcListener { port, tier, inode });
        }
    }
    out
}

/// Selects the lowest alive non-self PID per port, preferring loopback over wildcard.
#[cfg(any(target_os = "linux", test))]
fn select_proc_listeners(
    entries: &[RawProcListener],
    inode_owners: &BTreeMap<u64, Vec<u32>>,
    self_pid: u32,
    excluded_ports: &BTreeSet<u16>,
) -> Vec<SelectedProcListener> {
    let mut by_port: BTreeMap<u16, (BTreeSet<u64>, BTreeSet<u64>)> = BTreeMap::new();
    for entry in entries {
        if entry.port < 1024 || excluded_ports.contains(&entry.port) {
            continue;
        }
        let (lo, wc) = by_port.entry(entry.port).or_default();
        match entry.tier {
            AddrTier::Loopback => lo.insert(entry.inode),
            AddrTier::Wildcard => wc.insert(entry.inode),
        };
    }
    let mut selected = Vec::new();
    for (port, (lo, wc)) in by_port {
        let lowest_in = |tier: &BTreeSet<u64>| {
            tier.iter()
                .filter_map(|inode| inode_owners.get(inode))
                .flatten()
                .copied()
                .filter(|&pid| pid != self_pid)
                .min()
        };
        if let Some(pid) = lowest_in(&lo).or_else(|| lowest_in(&wc)) {
            selected.push(SelectedProcListener { port, pid });
        }
    }
    selected
}

#[cfg(target_os = "linux")]
fn scan_linux(self_pid: u32, excluded_ports: &BTreeSet<u16>) -> Vec<RawListener> {
    let mut entries = Vec::new();
    for (table, ipv6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        if let Ok(content) = std::fs::read_to_string(table) {
            entries.extend(parse_all_listening_inodes(&content, ipv6));
        }
    }
    entries.retain(|e| !excluded_ports.contains(&e.port));
    if entries.is_empty() {
        return Vec::new();
    }
    let mut target_to_inode = BTreeMap::new();
    for entry in &entries {
        target_to_inode.insert(format!("socket:[{}]", entry.inode), entry.inode);
    }
    let Ok(proc_dir) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut pids: Vec<u32> = proc_dir
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
        .filter(|&pid| pid != self_pid)
        .collect();
    pids.sort_unstable();

    let mut inode_owners: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
    let mut start_times: BTreeMap<u32, String> = BTreeMap::new();
    for pid in pids {
        let matched = super::incarnation::pid_owned_inodes(pid, &target_to_inode);
        if matched.is_empty() {
            continue;
        }
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let Some(start_time) = super::incarnation::parse_alive_proc_stat_start_time(&stat) else {
            continue;
        };
        start_times.insert(pid, start_time);
        for inode in matched {
            inode_owners.entry(inode).or_default().push(pid);
        }
    }

    let selected = select_proc_listeners(&entries, &inode_owners, self_pid, excluded_ports);
    let boot_id = super::incarnation::read_boot_id();
    let mut meta_cache: BTreeMap<u32, (String, Option<String>)> = BTreeMap::new();
    let mut out = Vec::with_capacity(selected.len());
    for item in selected {
        let (process_name, cwd) = meta_cache
            .entry(item.pid)
            .or_insert_with(|| {
                let name = std::fs::read_to_string(format!("/proc/{}/comm", item.pid))
                    .ok()
                    .map(|s| s.trim().to_owned())
                    .unwrap_or_default();
                let cwd = std::fs::read_link(format!("/proc/{}/cwd", item.pid))
                    .ok()
                    .and_then(|p| p.into_os_string().into_string().ok());
                (name, cwd)
            })
            .clone();
        let incarnation = boot_id
            .as_deref()
            .zip(start_times.get(&item.pid))
            .map(|(boot, start)| format!("{boot}:pid:{}:{start}", item.pid));
        out.push(RawListener {
            port: item.port,
            pid: item.pid,
            process_name,
            cwd,
            incarnation,
        });
    }
    out
}

#[cfg(any(target_os = "macos", test))]
fn classify_lsof_host(host: &str) -> Option<AddrTier> {
    if host == "*" {
        return Some(AddrTier::Wildcard);
    }
    if host.eq_ignore_ascii_case("localhost") {
        return Some(AddrTier::Loopback);
    }
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let ip: std::net::IpAddr = unbracketed.parse().ok()?;
    match ip {
        std::net::IpAddr::V4(v4) if v4.is_loopback() => Some(AddrTier::Loopback),
        std::net::IpAddr::V4(v4) if v4.is_unspecified() => Some(AddrTier::Wildcard),
        std::net::IpAddr::V6(v6)
            if v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|m| m.is_loopback()) =>
        {
            Some(AddrTier::Loopback)
        }
        std::net::IpAddr::V6(v6) if v6.is_unspecified() => Some(AddrTier::Wildcard),
        _ => None,
    }
}

/// Parses `lsof -nP -iTCP -sTCP:LISTEN -F pcn` output into `(port, pid, process_name)` sorted
/// by `(port, pid)`, keeping only loopback/wildcard endpoints with `port >= 1024`, preferring
/// loopback over wildcard, and picking the lowest PID per port.
#[cfg(any(target_os = "macos", test))]
fn parse_lsof_listeners(stdout: &str) -> Vec<(u16, u32, String)> {
    let mut cur_pid: Option<u32> = None;
    let mut cur_cmd = String::new();
    let mut best: BTreeMap<u16, (u8, u32, String)> = BTreeMap::new();

    for line in stdout.lines() {
        let Some((tag, rest)) = line.chars().next().map(|c| (c, &line[c.len_utf8()..])) else {
            continue;
        };
        match tag {
            'p' => {
                cur_pid = rest.trim().parse::<u32>().ok();
                cur_cmd.clear();
            }
            'c' => {
                cur_cmd = rest.trim().to_owned();
            }
            'n' => {
                let Some(pid) = cur_pid else {
                    continue;
                };
                let Some(addr) = rest.split_whitespace().next() else {
                    continue;
                };
                let Some((host, port_str)) = addr.rsplit_once(':') else {
                    continue;
                };
                let Ok(port) = port_str.parse::<u16>() else {
                    continue;
                };
                if port < 1024 {
                    continue;
                }
                let Some(tier) = classify_lsof_host(host) else {
                    continue;
                };
                let rank = match tier {
                    AddrTier::Loopback => 0,
                    AddrTier::Wildcard => 1,
                };
                let replace = best
                    .get(&port)
                    .is_none_or(|(prev_rank, prev_pid, _)| (rank, pid) < (*prev_rank, *prev_pid));
                if replace {
                    best.insert(port, (rank, pid, cur_cmd.clone()));
                }
            }
            _ => {}
        }
    }

    best.into_iter()
        .map(|(port, (_, pid, name))| (port, pid, name))
        .collect()
}

/// Parses `lsof -nP -a -d cwd -p <pids> -Fn` output into `pid -> cwd`.
#[cfg(any(target_os = "macos", test))]
fn parse_lsof_cwds(stdout: &str) -> BTreeMap<u32, String> {
    let mut cur_pid: Option<u32> = None;
    let mut out = BTreeMap::new();
    for line in stdout.lines() {
        let Some((tag, rest)) = line.chars().next().map(|c| (c, &line[c.len_utf8()..])) else {
            continue;
        };
        match tag {
            'p' => {
                cur_pid = rest.trim().parse::<u32>().ok();
            }
            'n' => {
                if let Some(pid) = cur_pid
                    && rest.starts_with('/')
                {
                    out.entry(pid).or_insert_with(|| rest.to_owned());
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(target_os = "macos")]
#[allow(
    clippy::disallowed_methods,
    reason = "bounded lsof with process_group(0), kill_on_drop(true), timeout, and sw_forks::spawn_tokio"
)]
async fn run_lsof_bounded(args: &[&str], timeout: std::time::Duration) -> Option<String> {
    use std::process::Stdio;

    let mut cmd = tokio::process::Command::new("/usr/sbin/lsof");
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .kill_on_drop(true);
    let child = match sw_forks::spawn_tokio(&mut cmd) {
        Ok(child) => child,
        Err(err) => {
            tracing::warn!(%err, "web-proxy.listeners-lsof-failed");
            return None;
        }
    };
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(out)) if out.status.success() || !out.stdout.is_empty() => {
            Some(String::from_utf8_lossy(&out.stdout).into_owned())
        }
        Ok(Ok(_)) => None,
        Ok(Err(err)) => {
            tracing::warn!(%err, "web-proxy.listeners-lsof-failed");
            None
        }
        Err(_) => {
            tracing::warn!("web-proxy.listeners-lsof-timeout");
            None
        }
    }
}

#[cfg(target_os = "macos")]
async fn scan_macos(self_pid: u32, excluded_ports: &BTreeSet<u16>) -> Vec<RawListener> {
    use std::time::Duration;

    let Some(stdout) = run_lsof_bounded(
        &["-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"],
        Duration::from_secs(3),
    )
    .await
    else {
        return Vec::new();
    };
    let parsed: Vec<(u16, u32, String)> = parse_lsof_listeners(&stdout)
        .into_iter()
        .filter(|(port, pid, _)| *pid != self_pid && !excluded_ports.contains(port))
        .collect();
    if parsed.is_empty() {
        return Vec::new();
    }

    let pid_set: BTreeSet<u32> = parsed.iter().map(|(_, pid, _)| *pid).collect();
    let pid_arg = pid_set
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let cwds = match run_lsof_bounded(
        &["-nP", "-a", "-d", "cwd", "-p", &pid_arg, "-Fn"],
        Duration::from_secs(2),
    )
    .await
    {
        Some(cwd_out) => parse_lsof_cwds(&cwd_out),
        None => BTreeMap::new(),
    };

    parsed
        .into_iter()
        .map(|(port, pid, process_name)| RawListener {
            port,
            pid,
            process_name,
            cwd: cwds.get(&pid).cloned(),
            incarnation: None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn ipv4_hex(ip: Ipv4Addr) -> String {
        format!("{:08X}", u32::from_ne_bytes(ip.octets()))
    }

    fn ipv6_hex(ip: Ipv6Addr) -> String {
        let mut out = String::with_capacity(32);
        for chunk in ip.octets().as_chunks::<4>().0 {
            let word = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            out.push_str(&format!("{word:08X}"));
        }
        out
    }

    #[test]
    fn linux_proc_parser_filters_ports_tiers_and_selects_lowest_pid() {
        let lo4 = ipv4_hex(Ipv4Addr::LOCALHOST);
        let any4 = ipv4_hex(Ipv4Addr::UNSPECIFIED);
        let lan4 = ipv4_hex(Ipv4Addr::new(192, 168, 1, 10));
        let tcp = format!(
            "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: {lo4}:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 100 1 0000 100 0 0 10 0
   1: {lo4}:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 201 1 0000 100 0 0 10 0
   2: {any4}:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 202 1 0000 100 0 0 10 0
   3: {lan4}:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 203 1 0000 100 0 0 10 0
   4: {any4}:1435 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 204 1 0000 100 0 0 10 0
   5: {lo4}:1435 {lo4}:D432 01 00000000:00000000 00:00000000 00000000  1000        0 205 1 0000 20 0 0 10 -1
"
        );
        let lo6 = ipv6_hex(Ipv6Addr::LOCALHOST);
        let mapped_lo = ipv6_hex(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        let any6 = ipv6_hex(Ipv6Addr::UNSPECIFIED);
        let tcp6 = format!(
            "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: {lo6}:1F90 {any6}:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 301 1 0000 100 0 0 10 0
   1: {mapped_lo}:2328 {any6}:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 302 1 0000 100 0 0 10 0
"
        );

        let mut entries = parse_all_listening_inodes(&tcp, false);
        entries.extend(parse_all_listening_inodes(&tcp6, true));
        // Port 80 (< 1024), lan4:8080 (unicast), and ESTABLISHED 5173 excluded.
        assert_eq!(
            entries,
            vec![
                RawProcListener {
                    port: 3000,
                    tier: AddrTier::Loopback,
                    inode: 201
                },
                RawProcListener {
                    port: 3000,
                    tier: AddrTier::Wildcard,
                    inode: 202
                },
                RawProcListener {
                    port: 5173,
                    tier: AddrTier::Wildcard,
                    inode: 204
                },
                RawProcListener {
                    port: 8080,
                    tier: AddrTier::Loopback,
                    inode: 301
                },
                RawProcListener {
                    port: 9000,
                    tier: AddrTier::Loopback,
                    inode: 302
                },
            ]
        );

        let owners = BTreeMap::from([
            (201u64, vec![500u32, 400u32]), // loopback wins even though wildcard has lower PID
            (202u64, vec![100u32]),
            (204u64, vec![700u32, 999u32]), // 999 is self_pid
            (301u64, vec![999u32]),         // only self_pid owns 8080
            (302u64, vec![800u32]),
        ]);
        let excluded = BTreeSet::from([5173u16]);
        let selected = select_proc_listeners(&entries, &owners, 999, &excluded);
        assert_eq!(
            selected,
            vec![
                SelectedProcListener {
                    port: 3000,
                    pid: 400
                },
                SelectedProcListener {
                    port: 9000,
                    pid: 800
                },
            ]
        );
    }

    #[test]
    fn macos_lsof_parsers_handle_tiers_precedence_and_cwds() {
        let stdout = "\
p900
croot-httpd
n127.0.0.1:80
p500
cnode
n*:3000
n192.168.1.44:7000
n[::1]:3001
p300
cvite
n127.0.0.1:3000
p400
cpython3
n127.0.0.1:3000
p600
capi
nlocalhost:8080
n*:8080
";
        assert_eq!(
            parse_lsof_listeners(stdout),
            vec![
                (3000, 300, "vite".to_owned()),
                (3001, 500, "node".to_owned()),
                (8080, 600, "api".to_owned()),
            ]
        );

        let cwd_out = "\
p300
n/Users/alice/app
p500
n/Users/alice/web
nrelative-ignored
";
        assert_eq!(
            parse_lsof_cwds(cwd_out),
            BTreeMap::from([
                (300u32, "/Users/alice/app".to_owned()),
                (500u32, "/Users/alice/web".to_owned()),
            ])
        );
    }

    #[test]
    fn endpoint_cross_reference_prefers_observed_then_hostdir_for_same_authority() {
        let ep = |authority: &str, provider: &str, machine: &str, service: &str, observed: bool| {
            ServiceEndpoint {
                key: format!("{authority}/{provider}/{machine}/{service}"),
                authority: authority.to_owned(),
                provider_instance: provider.to_owned(),
                machine: machine.to_owned(),
                machine_generation: None,
                realm: None,
                service: service.to_owned(),
                port: 3000,
                mux_port: None,
                protocol: "http".into(),
                host_rewrite: sw_ingress_types::HostRewrite::Preserve,
                state: "running".into(),
                pinned_localhost: false,
                incarnation: None,
                exposure: sw_ingress_types::Exposure::LocalOnly,
                observed,
            }
        };
        let raw = vec![RawListener {
            port: 3000,
            pid: 1234,
            process_name: "node".into(),
            cwd: Some("/tmp/app".into()),
            incarnation: None,
        }];
        let endpoints = vec![
            ep("other", "hostdir", "remote", "web", true),
            ep("local", "firecracker", "vm1", "web", false),
            ep("local", "hostdir", "proj", "api", false),
            ep("local", "observed", "dev", "app", true),
        ];
        let out = attach_endpoint_metadata(raw, &endpoints, "local");
        assert_eq!(out.len(), 1);
        assert!(out[0].attached);
        assert_eq!(out[0].attached_machine.as_deref(), Some("dev"));
        assert_eq!(out[0].attached_service.as_deref(), Some("app"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_scan_excludes_own_pid_and_discovers_ephemeral_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let my_pid = std::process::id();

        let excluded = scan_linux(my_pid, &BTreeSet::new());
        assert!(
            excluded.iter().all(|l| l.port != port),
            "scan must exclude swd's own PID"
        );

        let discovered = scan_linux(0, &BTreeSet::new());
        let found = discovered
            .iter()
            .find(|l| l.port == port)
            .expect("ephemeral loopback listener must be discovered when self_pid is 0");
        assert_eq!(found.pid, my_pid);
        assert!(found.incarnation.is_some());
        assert!(found.cwd.is_some());
    }
}
