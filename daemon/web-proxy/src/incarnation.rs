//! Zero-shell Linux listener incarnation resolution for host-loopback and observed services.
//!
//! Resolves a stable incarnation token (`<boot_id>:<invocation_id>` from managed `state.json`,
//! or `<boot_id>:pid:<pid>:<start_time>` from `/proc/net/tcp{,6}` and `/proc/<pid>/*`) without
//! spawning any shell or external binary.

use std::path::{Path, PathBuf};

#[cfg(any(target_os = "linux", test))]
use std::collections::{BTreeMap, BTreeSet};
#[cfg(any(target_os = "linux", test))]
use std::net::{Ipv4Addr, Ipv6Addr};

/// Resolves an incarnation token for a local service listener.
///
/// Resolution order:
/// 1. Explicit non-empty `explicit` value supplied by the caller.
/// 2. When `allow_loopback` is true, a live managed service `state.json` under
///    `<base_state_dir>/host:<machine>:<service>/state.json` (or an unambiguous matching
///    `ctx:*:host:<machine>:<service>/state.json`).
/// 3. Fallback to [`resolve_port_incarnation`] for the listening TCP socket on `port`.
pub(super) fn resolve_local_incarnation(
    machine: &str,
    service: &str,
    port: u16,
    allow_loopback: bool,
    explicit: Option<&str>,
    service_state_dir: Option<&Path>,
) -> Option<String> {
    resolve_local_incarnation_with_hint(
        machine,
        service,
        port,
        allow_loopback,
        explicit,
        service_state_dir,
        None,
    )
}

/// Like [`resolve_local_incarnation`], with an optional pinned `<boot_id>:pid:<pid>:<start_time>`
/// hint verified directly against `/proc/<pid>/*` and `/proc/net/tcp{,6}` (zero staleness window).
pub(super) fn resolve_local_incarnation_with_hint(
    machine: &str,
    service: &str,
    port: u16,
    allow_loopback: bool,
    explicit: Option<&str>,
    service_state_dir: Option<&Path>,
    hint_incarnation: Option<&str>,
) -> Option<String> {
    if let Some(value) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(value.to_owned());
    }
    if allow_loopback
        && let Some(inc) =
            resolve_managed_state_incarnation(machine, service, port, service_state_dir)
    {
        return Some(inc);
    }
    #[cfg(target_os = "linux")]
    if let Some(hint) = hint_incarnation.map(str::trim).filter(|s| !s.is_empty())
        && let Some(verified) = verify_hint_port_incarnation(port, hint)
    {
        return Some(verified);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = hint_incarnation;
    resolve_port_incarnation(port)
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AddrTier {
    Loopback,
    Wildcard,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum PortListenerMatch {
    Unique(Vec<u32>),
    Ambiguous,
    Absent,
}

#[cfg(any(target_os = "linux", test))]
fn choose_tier_pids(
    tier_inodes: &BTreeSet<u64>,
    inode_owners: &BTreeMap<u64, Vec<u32>>,
) -> PortListenerMatch {
    let mut active_inodes = 0usize;
    let mut distinct_pids = BTreeSet::new();
    for inode in tier_inodes {
        if let Some(pids) = inode_owners.get(inode)
            && !pids.is_empty()
        {
            active_inodes += 1;
            distinct_pids.extend(pids.iter().copied());
        }
    }
    if active_inodes == 0 || distinct_pids.is_empty() {
        return PortListenerMatch::Absent;
    }
    if active_inodes > 1 && distinct_pids.len() > 1 {
        return PortListenerMatch::Ambiguous;
    }
    PortListenerMatch::Unique(distinct_pids.into_iter().collect())
}

#[cfg(any(target_os = "linux", test))]
fn choose_listener_pids(
    loopback_inodes: &BTreeSet<u64>,
    wildcard_inodes: &BTreeSet<u64>,
    inode_owners: &BTreeMap<u64, Vec<u32>>,
) -> PortListenerMatch {
    match choose_tier_pids(loopback_inodes, inode_owners) {
        PortListenerMatch::Absent => choose_tier_pids(wildcard_inodes, inode_owners),
        other => other,
    }
}

#[cfg(target_os = "linux")]
fn collect_port_inodes(port: u16) -> (BTreeSet<u64>, BTreeSet<u64>) {
    let (mut loopback, mut wildcard) = (BTreeSet::new(), BTreeSet::new());
    for (table, ipv6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        if let Ok(content) = std::fs::read_to_string(table) {
            for (tier, inode) in parse_listening_inodes_tiered(&content, port, ipv6) {
                match tier {
                    AddrTier::Loopback => loopback.insert(inode),
                    AddrTier::Wildcard => wildcard.insert(inode),
                };
            }
        }
    }
    (loopback, wildcard)
}

#[cfg(any(target_os = "linux", test))]
fn parse_hint_pid_incarnation(hint: &str) -> Option<(&str, u32, &str)> {
    let (boot_id, rest) = hint.split_once(":pid:")?;
    let (pid_str, start_time) = rest.split_once(':')?;
    let pid = pid_str.parse::<u32>().ok()?;
    if boot_id.is_empty() || pid == 0 || start_time.is_empty() || start_time.contains(':') {
        return None;
    }
    Some((boot_id, pid, start_time))
}

#[cfg(target_os = "linux")]
fn pid_owns_all_active_tier(pid: u32, loopback: &BTreeSet<u64>, wildcard: &BTreeSet<u64>) -> bool {
    let active = if !loopback.is_empty() {
        loopback
    } else if !wildcard.is_empty() {
        wildcard
    } else {
        return false;
    };
    let targets: BTreeMap<String, u64> = active
        .iter()
        .map(|inode| (format!("socket:[{inode}]"), *inode))
        .collect();
    let owned: BTreeSet<u64> = pid_owned_inodes(pid, &targets).into_iter().collect();
    owned.len() == active.len()
}

#[cfg(target_os = "linux")]
fn verify_hint_port_incarnation(port: u16, hint: &str) -> Option<String> {
    let (boot_id, pid, start_time) = parse_hint_pid_incarnation(hint)?;
    if port == 0
        || read_boot_id().as_deref() != Some(boot_id)
        || read_alive_proc_start_time(pid).as_deref() != Some(start_time)
    {
        return None;
    }
    let (loopback, wildcard) = collect_port_inodes(port);
    pid_owns_all_active_tier(pid, &loopback, &wildcard).then(|| hint.to_owned())
}

#[cfg(target_os = "linux")]
fn resolve_port_listeners(port: u16) -> (PortListenerMatch, BTreeMap<u32, String>) {
    if port == 0 {
        return (PortListenerMatch::Absent, BTreeMap::new());
    }
    let (loopback_inodes, wildcard_inodes) = collect_port_inodes(port);
    resolve_port_listeners_from_inodes(&loopback_inodes, &wildcard_inodes)
}

#[cfg(target_os = "linux")]
fn resolve_port_listeners_from_inodes(
    loopback_inodes: &BTreeSet<u64>,
    wildcard_inodes: &BTreeSet<u64>,
) -> (PortListenerMatch, BTreeMap<u32, String>) {
    let mut alive_starts = BTreeMap::new();
    if loopback_inodes.is_empty() && wildcard_inodes.is_empty() {
        return (PortListenerMatch::Absent, alive_starts);
    }
    let mut target_to_inode = BTreeMap::new();
    for inode in loopback_inodes.iter().chain(wildcard_inodes.iter()) {
        target_to_inode.insert(format!("socket:[{inode}]"), *inode);
    }
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return (PortListenerMatch::Absent, alive_starts);
    };
    let mut pids: Vec<u32> = entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
        .collect();
    pids.sort_unstable();
    let mut inode_owners: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
    for pid in pids {
        let matched = pid_owned_inodes(pid, &target_to_inode);
        if matched.is_empty() {
            continue;
        }
        let Some(start_time) = read_alive_proc_start_time(pid) else {
            continue;
        };
        alive_starts.insert(pid, start_time);
        for inode in matched {
            inode_owners.entry(inode).or_default().push(pid);
        }
    }
    let chosen = choose_listener_pids(loopback_inodes, wildcard_inodes, &inode_owners);
    (chosen, alive_starts)
}

/// Resolves `<boot_id>:pid:<pid>:<start_time>` for the process listening on loopback/wildcard
/// TCP `port` by walking `/proc/net/tcp{,6}` and `/proc/<pid>/fd/*` on Linux.
#[cfg(target_os = "linux")]
pub(super) fn resolve_port_incarnation(port: u16) -> Option<String> {
    if port == 0 {
        return None;
    }
    let boot_id = read_boot_id()?;
    let (matched, alive_starts) = resolve_port_listeners(port);
    let PortListenerMatch::Unique(pids) = matched else {
        return None;
    };
    // Pick the lowest PID deterministically when forked workers share a single inode.
    let pid = *pids.first()?;
    let start_time = alive_starts.get(&pid)?;
    Some(format!("{boot_id}:pid:{pid}:{start_time}"))
}

#[cfg(not(target_os = "linux"))]
pub(super) fn resolve_port_incarnation(_port: u16) -> Option<String> {
    None
}

fn is_safe_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && !segment.contains('/')
        && !segment.contains('\\')
        && !segment.contains('\0')
}

fn default_service_state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("SOMEWHERE_SVC_STATE_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".local/state/forge-services");
    }
    let uid = current_uid().unwrap_or(0);
    PathBuf::from(format!("/tmp/forge-services-{uid}"))
}

#[cfg(target_os = "linux")]
fn current_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|line| {
        let rest = line.strip_prefix("Uid:")?;
        rest.split_whitespace().next()?.parse::<u32>().ok()
    })
}

#[cfg(not(target_os = "linux"))]
fn current_uid() -> Option<u32> {
    std::env::var("UID").ok()?.parse::<u32>().ok()
}

#[cfg(target_os = "linux")]
struct PortProbeCache(
    Option<(BTreeSet<u64>, BTreeSet<u64>)>,
    Option<PortListenerMatch>,
);

#[cfg(target_os = "linux")]
impl PortProbeCache {
    fn corroborates(&mut self, expected_port: u16, managed_pid: u32) -> bool {
        let (lo, wc) = self
            .0
            .get_or_insert_with(|| collect_port_inodes(expected_port));
        if (lo.is_empty() && wc.is_empty()) || pid_owns_all_active_tier(managed_pid, lo, wc) {
            return true;
        }
        let listeners = self
            .1
            .get_or_insert_with(|| resolve_port_listeners_from_inodes(lo, wc).0);
        is_pid_corroborated(managed_pid, listeners, read_proc_ppid)
    }
}

fn resolve_managed_state_incarnation(
    machine: &str,
    service: &str,
    expected_port: u16,
    service_state_dir: Option<&Path>,
) -> Option<String> {
    if !is_safe_segment(machine) || !is_safe_segment(service) {
        return None;
    }
    let owned_base;
    let base = match service_state_dir {
        Some(dir) => dir,
        None => {
            owned_base = default_service_state_dir();
            &owned_base
        }
    };
    #[cfg(target_os = "linux")]
    let mut live_cache = PortProbeCache(None, None);
    #[cfg(not(target_os = "linux"))]
    let mut live_cache = ();

    let direct_name = format!("host:{machine}:{service}");
    let direct_path = base.join(&direct_name).join("state.json");
    if let Some(inc) = read_state_json_incarnation(&direct_path, expected_port, &mut live_cache) {
        return Some(inc);
    }
    let suffix = format!(":{direct_name}");
    let mut ctx_paths: Vec<PathBuf> = std::fs::read_dir(base)
        .ok()?
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            (name.starts_with("ctx:") && name.ends_with(&suffix))
                .then(|| entry.path().join("state.json"))
        })
        .collect();
    ctx_paths.sort();
    #[cfg(any(target_os = "linux", test))]
    {
        let mut matched = BTreeSet::new();
        for path in ctx_paths {
            if let Some(inc) = read_state_json_incarnation(&path, expected_port, &mut live_cache) {
                matched.insert(inc);
            }
        }
        // Ambiguous multiple live ctx:* slots must fall back to live port scanning.
        if matched.len() == 1 {
            return matched.into_iter().next();
        }
        None
    }
    #[cfg(not(any(target_os = "linux", test)))]
    {
        for path in ctx_paths {
            if let Some(inc) = read_state_json_incarnation(&path, expected_port, &mut live_cache) {
                return Some(inc);
            }
        }
        None
    }
}

#[cfg(target_os = "linux")]
fn is_pid_corroborated(
    managed_pid: u32,
    matched: &PortListenerMatch,
    mut read_ppid: impl FnMut(u32) -> Option<u32>,
) -> bool {
    match matched {
        PortListenerMatch::Absent => true,
        PortListenerMatch::Ambiguous => false,
        PortListenerMatch::Unique(lpids) => lpids
            .iter()
            .any(|&lpid| is_same_or_ancestor(managed_pid, lpid, 12, &mut read_ppid)),
    }
}

#[cfg(any(target_os = "linux", test))]
fn is_same_or_ancestor(
    ancestor: u32,
    pid: u32,
    max_hops: usize,
    read_ppid: &mut impl FnMut(u32) -> Option<u32>,
) -> bool {
    if ancestor == pid {
        return true;
    }
    let mut cur = pid;
    for _ in 0..max_hops {
        let Some(ppid) = read_ppid(cur) else {
            return false;
        };
        if ppid == ancestor {
            return true;
        }
        if ppid <= 1 || ppid == cur {
            return false;
        }
        cur = ppid;
    }
    false
}

#[cfg(target_os = "linux")]
fn read_state_json_incarnation(
    path: &Path,
    expected_port: u16,
    live_cache: &mut PortProbeCache,
) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let state = value.get("state").and_then(serde_json::Value::as_str)?;
    if state != "running" {
        return None;
    }
    let invocation_id = value
        .get("invocation_id")
        .and_then(serde_json::Value::as_str)?
        .trim();
    if invocation_id.is_empty() {
        return None;
    }
    if expected_port > 0
        && let Some(port_val) = value.get("port").filter(|v| v.is_number())
        && port_val.as_u64() != Some(u64::from(expected_port))
    {
        return None;
    }
    let boot_id = value
        .get("boot_id")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    let pid = value
        .get("pid")
        .and_then(serde_json::Value::as_u64)
        .and_then(|p| u32::try_from(p).ok())
        .unwrap_or(0);
    let start_time = match value.get("start_time") {
        Some(serde_json::Value::String(s)) => s.trim().to_owned(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        _ => String::new(),
    };
    let current_boot = read_boot_id()?;
    if boot_id.is_empty() || boot_id != current_boot {
        return None;
    }
    // Require complete live process metadata (pid > 1 and matching start_time).
    if pid <= 1 || start_time.is_empty() {
        return None;
    }
    let actual = read_alive_proc_start_time(pid)?;
    if actual != start_time {
        return None;
    }
    if expected_port > 0 && !live_cache.corroborates(expected_port, pid) {
        return None;
    }
    Some(format!("{current_boot}:{invocation_id}"))
}

#[cfg(not(target_os = "linux"))]
fn read_state_json_incarnation(
    path: &Path,
    expected_port: u16,
    _live_cache: &mut (),
) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let state = value.get("state").and_then(serde_json::Value::as_str)?;
    if state != "running" {
        return None;
    }
    let invocation_id = value
        .get("invocation_id")
        .and_then(serde_json::Value::as_str)?
        .trim();
    if invocation_id.is_empty() {
        return None;
    }
    if expected_port > 0
        && let Some(port_val) = value.get("port").filter(|v| v.is_number())
        && port_val.as_u64() != Some(u64::from(expected_port))
    {
        return None;
    }
    let boot_id = value
        .get("boot_id")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    if !boot_id.is_empty() {
        Some(format!("{boot_id}:{invocation_id}"))
    } else {
        Some(invocation_id.to_owned())
    }
}

#[cfg(target_os = "linux")]
pub(super) fn read_boot_id() -> Option<String> {
    static BOOT_ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if let Some(id) = BOOT_ID.get() {
        return Some(id.clone());
    }
    let raw = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let owned = trimmed.to_owned();
    let _ = BOOT_ID.set(owned.clone());
    Some(owned)
}

#[cfg(any(target_os = "linux", test))]
fn parse_ipv4_proc_addr(hex: &str) -> Option<Ipv4Addr> {
    if hex.len() != 8 {
        return None;
    }
    let val = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(val.to_ne_bytes()))
}

#[cfg(any(target_os = "linux", test))]
fn parse_ipv6_proc_addr(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (idx, chunk) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let start = idx * 8;
        let word = u32::from_str_radix(&hex[start..start + 8], 16).ok()?;
        chunk.copy_from_slice(&word.to_ne_bytes());
    }
    Some(Ipv6Addr::from(bytes))
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn classify_proc_addr(ip_hex: &str, ipv6: bool) -> Option<AddrTier> {
    if ipv6 {
        let ip = parse_ipv6_proc_addr(ip_hex)?;
        if ip == Ipv6Addr::LOCALHOST || ip.to_ipv4_mapped() == Some(Ipv4Addr::LOCALHOST) {
            Some(AddrTier::Loopback)
        } else if ip == Ipv6Addr::UNSPECIFIED {
            Some(AddrTier::Wildcard)
        } else {
            None
        }
    } else {
        let ip = parse_ipv4_proc_addr(ip_hex)?;
        if ip == Ipv4Addr::LOCALHOST {
            Some(AddrTier::Loopback)
        } else if ip == Ipv4Addr::UNSPECIFIED {
            Some(AddrTier::Wildcard)
        } else {
            None
        }
    }
}

/// Extracts `(AddrTier, inode)` for non-zero socket inodes in `TCP_LISTEN` (`0A`) state
/// matching `port` on loopback or wildcard addresses (ignoring non-loopback unicast listeners).
#[cfg(any(target_os = "linux", test))]
fn parse_listening_inodes_tiered(content: &str, port: u16, ipv6: bool) -> Vec<(AddrTier, u64)> {
    let mut inodes = Vec::new();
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
        if u16::from_str_radix(port_hex, 16).ok() != Some(port) {
            continue;
        }
        let Some(tier) = classify_proc_addr(ip_hex, ipv6) else {
            continue;
        };
        // After state (col 3): tx/rx (4), tr/tm (5), retrnsmt (6), uid (7), timeout (8), inode (9).
        if let Some(inode) = cols.nth(5).and_then(|s| s.parse::<u64>().ok())
            && inode > 0
        {
            inodes.push((tier, inode));
        }
    }
    inodes
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_alive_proc_stat_start_time(stat: &str) -> Option<String> {
    let (_, after) = stat.rsplit_once(") ")?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    let state = *fields.first()?;
    if matches!(state, "Z" | "X" | "x") {
        return None;
    }
    let start_time = *fields.get(19)?;
    (!start_time.is_empty()).then(|| start_time.to_owned())
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_stat_ppid(stat: &str) -> Option<u32> {
    let (_, after) = stat.rsplit_once(") ")?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    let state = *fields.first()?;
    if matches!(state, "Z" | "X" | "x") {
        return None;
    }
    fields.get(1)?.parse::<u32>().ok()
}

#[cfg(target_os = "linux")]
fn read_alive_proc_start_time(pid: u32) -> Option<String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_alive_proc_stat_start_time(&stat)
}

#[cfg(target_os = "linux")]
fn read_proc_ppid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat_ppid(&stat)
}

#[cfg(target_os = "linux")]
pub(super) fn pid_owned_inodes(pid: u32, targets: &BTreeMap<String, u64>) -> Vec<u64> {
    let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return Vec::new();
    };
    let mut matched = Vec::new();
    for fd in fds.flatten() {
        let Ok(link) = std::fs::read_link(fd.path()) else {
            continue;
        };
        if let Some(target) = link.to_str()
            && let Some(&inode) = targets.get(target)
        {
            matched.push(inode);
        }
    }
    matched
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_hex(ip: Ipv4Addr) -> String {
        format!("{:08X}", u32::from_ne_bytes(ip.octets()))
    }

    fn ipv6_hex(ip: Ipv6Addr) -> String {
        let octets = ip.octets();
        let mut out = String::with_capacity(32);
        for chunk in octets.as_chunks::<4>().0 {
            let word = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            out.push_str(&format!("{word:08X}"));
        }
        out
    }

    #[test]
    fn parses_proc_net_tcp_and_tcp6_listen_inodes_with_tiers_and_ignores_unicast() {
        let lo4 = ipv4_hex(Ipv4Addr::LOCALHOST);
        let any4 = ipv4_hex(Ipv4Addr::UNSPECIFIED);
        let lan4 = ipv4_hex(Ipv4Addr::new(192, 168, 1, 5));
        let tcp = format!(
            "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: {lo4}:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 424242 1 0000 100 0 0 10 0
   1: {lo4}:1F90 {lo4}:D432 01 00000000:00000000 00:00000000 00000000  1000        0 999999 1 0000 20 0 0 10 -1
   2: {any4}:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 0 1 0000 100 0 0 10 0
   3: {any4}:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 515151 1 0000 100 0 0 10 0
   4: {lan4}:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 616161 1 0000 100 0 0 10 0
"
        );
        // 0x1F90 == 8080; line 1 is ESTABLISHED, line 2 inode 0, line 4 non-loopback unicast ignored.
        assert_eq!(
            parse_listening_inodes_tiered(&tcp, 8080, false),
            vec![(AddrTier::Loopback, 424242), (AddrTier::Wildcard, 515151)]
        );
        assert!(parse_listening_inodes_tiered(&tcp, 8081, false).is_empty());

        let lo6 = ipv6_hex(Ipv6Addr::LOCALHOST);
        let mapped_lo = ipv6_hex(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        let any6 = ipv6_hex(Ipv6Addr::UNSPECIFIED);
        let tcp6 = format!(
            "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: {lo6}:0BB8 {any6}:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 777888 1 0000 100 0 0 10 0
   1: {mapped_lo}:0BB8 {any6}:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 777889 1 0000 100 0 0 10 0
   2: {any6}:0BB8 {any6}:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 777890 1 0000 100 0 0 10 0
   3: {any6}:0BB8 {lo6}:ABCD 01 00000000:00000000 00:00000000 00000000  1000        0 111222 1 0000 20 0 0 10 -1
"
        );
        // 0x0BB8 == 3000.
        assert_eq!(
            parse_listening_inodes_tiered(&tcp6, 3000, true),
            vec![
                (AddrTier::Loopback, 777888),
                (AddrTier::Loopback, 777889),
                (AddrTier::Wildcard, 777890),
            ]
        );
    }

    #[test]
    fn tier_precedence_and_inode_ambiguity_rules() {
        let lo: BTreeSet<u64> = [1, 2].into_iter().collect();
        let wc: BTreeSet<u64> = [3].into_iter().collect();

        // Loopback beats wildcard.
        let owners = BTreeMap::from([(1u64, vec![100u32]), (3u64, vec![200u32])]);
        assert_eq!(
            choose_listener_pids(&lo, &wc, &owners),
            PortListenerMatch::Unique(vec![100])
        );

        // Multiple PIDs sharing a single inode (forked parent+worker) pick lowest PID.
        let owners = BTreeMap::from([(1u64, vec![101u32, 100u32])]);
        assert_eq!(
            choose_listener_pids(&lo, &wc, &owners),
            PortListenerMatch::Unique(vec![100, 101])
        );

        // Single PID dual-binding two loopback inodes (::1 and 127.0.0.1) is unambiguous.
        let owners = BTreeMap::from([(1u64, vec![100u32]), (2u64, vec![100u32])]);
        assert_eq!(
            choose_listener_pids(&lo, &wc, &owners),
            PortListenerMatch::Unique(vec![100])
        );

        // Distinct PIDs owning different inodes in the chosen tier are ambiguous.
        let owners = BTreeMap::from([
            (1u64, vec![100u32]),
            (2u64, vec![200u32]),
            (3u64, vec![300u32]),
        ]);
        assert_eq!(
            choose_listener_pids(&lo, &wc, &owners),
            PortListenerMatch::Ambiguous
        );

        // Falls back to wildcard when no live owner exists in loopback tier.
        let owners = BTreeMap::from([(3u64, vec![300u32])]);
        assert_eq!(
            choose_listener_pids(&lo, &wc, &owners),
            PortListenerMatch::Unique(vec![300])
        );
    }

    #[test]
    fn parses_proc_stat_handling_parens_in_comm_ppid_and_rejects_zombies() {
        let alive = "1234 (my (weird) proc) S 42 1234 1234 0 -1 4194304 100 0 0 0 10 5 0 0 20 0 1 0 987654 4096 10";
        assert_eq!(
            parse_alive_proc_stat_start_time(alive).as_deref(),
            Some("987654")
        );
        assert_eq!(parse_proc_stat_ppid(alive), Some(42));
        let zombie =
            "1234 (dead) Z 42 1234 1234 0 -1 4194304 100 0 0 0 10 5 0 0 20 0 1 0 987654 4096 10";
        assert_eq!(parse_alive_proc_stat_start_time(zombie), None);
        assert_eq!(parse_proc_stat_ppid(zombie), None);

        // Ancestor walk matches parent/grandparent and stops on unrelated PIDs.
        let parents = BTreeMap::from([(300u32, 200u32), (200u32, 100u32), (100u32, 1u32)]);
        assert!(is_same_or_ancestor(100, 300, 12, &mut |p| {
            parents.get(&p).copied()
        }));
        assert!(!is_same_or_ancestor(999, 300, 12, &mut |p| {
            parents.get(&p).copied()
        }));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_linux_listener_and_managed_state_precedence() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let my_pid = std::process::id();
        let boot_id = read_boot_id().unwrap();
        let start_time = read_alive_proc_start_time(my_pid).unwrap();

        let resolved = resolve_port_incarnation(port).expect("live listener must resolve");
        assert_eq!(resolved, format!("{boot_id}:pid:{my_pid}:{start_time}"));

        // Explicit value wins over everything.
        assert_eq!(
            resolve_local_incarnation("app", "web", port, true, Some("  manual-1  "), None),
            Some("manual-1".into())
        );

        // Managed state.json wins over socket scan when running with matching boot_id + pid + start_time + port.
        let dir = tempfile::tempdir().unwrap();
        let svc_dir = dir.path().join("host:app:web");
        std::fs::create_dir_all(&svc_dir).unwrap();
        sw_store::durable::replace(
            &svc_dir.join("state.json"),
            serde_json::json!({
                "state": "running",
                "invocation_id": "inv-42",
                "boot_id": boot_id,
                "pid": my_pid,
                "start_time": start_time,
                "port": port,
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            resolve_local_incarnation("app", "web", port, true, None, Some(dir.path())),
            Some(format!("{boot_id}:inv-42"))
        );

        // Missing pid/start_time is rejected and falls back to live port scan.
        sw_store::durable::replace(
            &svc_dir.join("state.json"),
            serde_json::json!({
                "state": "running",
                "invocation_id": "inv-incomplete",
                "boot_id": boot_id,
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            resolve_local_incarnation("app", "web", port, true, None, Some(dir.path())),
            Some(resolved.clone())
        );

        // Mismatched port in state.json is rejected and falls back to live port scan.
        sw_store::durable::replace(
            &svc_dir.join("state.json"),
            serde_json::json!({
                "state": "running",
                "invocation_id": "inv-wrong-port",
                "boot_id": boot_id,
                "pid": my_pid,
                "start_time": start_time,
                "port": port.wrapping_add(1),
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            resolve_local_incarnation("app", "web", port, true, None, Some(dir.path())),
            Some(resolved.clone())
        );

        // Mismatched start_time falls back to socket incarnation.
        sw_store::durable::replace(
            &svc_dir.join("state.json"),
            serde_json::json!({
                "state": "running",
                "invocation_id": "inv-stale",
                "boot_id": boot_id,
                "pid": my_pid,
                "start_time": "1",
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            resolve_local_incarnation("app", "web", port, true, None, Some(dir.path())),
            Some(resolved.clone())
        );

        // Single context-prefixed state.json is discovered when direct host:<m>:<s> is absent.
        let ctx_dir = dir.path().join("ctx:alpha:host:app2:api");
        std::fs::create_dir_all(&ctx_dir).unwrap();
        sw_store::durable::replace(
            &ctx_dir.join("state.json"),
            serde_json::json!({
                "state": "running",
                "invocation_id": "inv-ctx",
                "boot_id": boot_id,
                "pid": my_pid,
                "start_time": start_time,
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            resolve_local_incarnation("app2", "api", port, true, None, Some(dir.path())),
            Some(format!("{boot_id}:inv-ctx"))
        );

        // Second matching ctx:* slot with a distinct invocation_id is ambiguous and falls back.
        let ctx_dir_b = dir.path().join("ctx:beta:host:app2:api");
        std::fs::create_dir_all(&ctx_dir_b).unwrap();
        sw_store::durable::replace(
            &ctx_dir_b.join("state.json"),
            serde_json::json!({
                "state": "running",
                "invocation_id": "inv-ctx-2",
                "boot_id": boot_id,
                "pid": my_pid,
                "start_time": start_time,
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            resolve_local_incarnation("app2", "api", port, true, None, Some(dir.path())),
            Some(resolved)
        );

        drop(listener);
        assert_eq!(resolve_port_incarnation(port), None);
    }

    #[test]
    fn parses_hint_pid_incarnation_strictly() {
        assert_eq!(
            parse_hint_pid_incarnation("boot-1:pid:1234:98765"),
            Some(("boot-1", 1234, "98765"))
        );
        for bad in [
            "",
            "boot-1:inv-42",
            ":pid:1234:98765",
            "boot-1:pid:0:98765",
            "boot-1:pid:abc:98765",
            "boot-1:pid:1234:",
            "boot-1:pid:1234:98:76",
        ] {
            assert_eq!(parse_hint_pid_incarnation(bad), None, "accepted {bad:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hint_fast_path_verifies_live_detects_drop_restart_and_ambiguity() {
        let dir = tempfile::tempdir().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let my_pid = std::process::id();
        let boot_id = read_boot_id().unwrap();
        let start_time = read_alive_proc_start_time(my_pid).unwrap();
        let hint = format!("{boot_id}:pid:{my_pid}:{start_time}");

        // Fast path matches live listener directly.
        assert_eq!(
            verify_hint_port_incarnation(port, &hint),
            Some(hint.clone())
        );
        assert_eq!(
            resolve_local_incarnation_with_hint(
                "unmanaged",
                "api",
                port,
                true,
                None,
                Some(dir.path()),
                Some(&hint),
            ),
            Some(hint.clone())
        );

        // Wrong boot_id, start_time, or PID immediately miss the fast path.
        assert_eq!(
            verify_hint_port_incarnation(port, &format!("other-boot:pid:{my_pid}:{start_time}")),
            None
        );
        assert_eq!(
            verify_hint_port_incarnation(port, &format!("{boot_id}:pid:{my_pid}:1")),
            None
        );
        assert_eq!(
            verify_hint_port_incarnation(port, &format!("{boot_id}:pid:1:{start_time}")),
            None
        );

        // Extra unowned inode in active tier (e.g., SO_REUSEPORT peer) fails fast path.
        let (loopback, wildcard) = collect_port_inodes(port);
        assert!(pid_owns_all_active_tier(my_pid, &loopback, &wildcard));
        let mut ambiguous_loopback = loopback.clone();
        ambiguous_loopback.insert(u64::MAX - 1);
        assert!(!pid_owns_all_active_tier(
            my_pid,
            &ambiguous_loopback,
            &wildcard
        ));

        // Dropping the listener immediately invalidates the hint with zero staleness.
        drop(listener);
        assert_eq!(verify_hint_port_incarnation(port, &hint), None);
        assert_eq!(
            resolve_local_incarnation_with_hint(
                "unmanaged",
                "api",
                port,
                true,
                None,
                Some(dir.path()),
                Some(&hint),
            ),
            None
        );

        // Rebinding same port to a new socket with a stale hint detects live socket cleanly.
        let listener2 = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        let stale_hint = format!("{boot_id}:pid:{my_pid}:1");
        assert_eq!(verify_hint_port_incarnation(port, &stale_hint), None);
        assert_eq!(
            resolve_local_incarnation_with_hint(
                "unmanaged",
                "api",
                port,
                true,
                None,
                Some(dir.path()),
                Some(&stale_hint),
            ),
            Some(hint.clone())
        );

        // Managed state.json still takes precedence over a :pid: hint on the same port.
        let svc_dir = dir.path().join("host:managed:api");
        std::fs::create_dir_all(&svc_dir).unwrap();
        sw_store::durable::replace(
            &svc_dir.join("state.json"),
            serde_json::json!({
                "state": "running",
                "invocation_id": "inv-priority",
                "boot_id": boot_id,
                "pid": my_pid,
                "start_time": start_time,
                "port": port,
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            resolve_local_incarnation_with_hint(
                "managed",
                "api",
                port,
                true,
                None,
                Some(dir.path()),
                Some(&hint),
            ),
            Some(format!("{boot_id}:inv-priority"))
        );

        // Fast path and full scan stay consistent on a steady-state live listener.
        assert_eq!(
            verify_hint_port_incarnation(port, &hint),
            Some(hint.clone())
        );
        assert_eq!(resolve_port_incarnation(port), Some(hint));

        drop(listener2);
    }
}
