//! Host-side discovery of existing VPN client configs (Viscosity, Tunnelblick, OpenVPN
//! Connect, OpenVPN, WireGuard, Downloads, Desktop, and legacy Somewhere paths) plus
//! self-contained OpenVPN bundle inlining (`ca`/`cert`/`key`/`tls-auth`/`tls-crypt`).

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use sw_family_vpn::{
    DiscoveredProfileRow, StoredProfileRow, VpnDriver, VpnMfaMode, has_ovpn_external_files,
    inline_ovpn_external_files, is_wireguard_config, parse_ovpn_config, parse_viscosity_name,
    parse_wireguard_config, slugify_profile_id,
};

struct Candidate {
    source: &'static str,
    driver_hint: Option<VpnDriver>,
    display_hint: Option<String>,
    path: PathBuf,
    /// When true, `.conf` files are accepted only if they match WireGuard `[Interface]`+`[Peer]`.
    require_wireguard_signature: bool,
}

/// Merges two string lists case-insensitively while preserving order.
pub(crate) fn merge_unique(base: Vec<String>, extra: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in base.into_iter().chain(extra) {
        let cleaned = item.trim();
        if !cleaned.is_empty() && !out.iter().any(|e| e.eq_ignore_ascii_case(cleaned)) {
            out.push(cleaned.to_owned());
        }
    }
    out
}

/// Reads an OpenVPN config file from disk and inlines any referenced relative sibling files
/// (`ca`, `cert`, `key`, `tls-auth`, `tls-crypt`, `tls-crypt-v2`, `extra-certs`) so imported
/// Viscosity or Tunnelblick bundles are self-contained inside Somewhere's `0600` profile dir.
pub(crate) fn load_ovpn_with_inlined_files(path: &Path) -> Result<String, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("read VPN config {}: {e}", path.display()))?;
    let Some(base_dir) = path.parent() else {
        return Ok(raw);
    };
    Ok(inline_ovpn_external_files(&raw, base_dir, |sibling| {
        std::fs::read_to_string(sibling).ok()
    }))
}

fn push_dir_files(
    dir: &Path,
    source: &'static str,
    extensions: &[&str],
    driver_hint: Option<VpnDriver>,
    require_wg: bool,
    scanned: &mut Vec<String>,
    out: &mut Vec<Candidate>,
) {
    if !dir.is_dir() {
        return;
    }
    scanned.push(dir.display().to_string());
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    paths.sort();
    for path in paths {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        if let Some(ext) = ext
            && extensions.iter().any(|allowed| *allowed == ext)
        {
            out.push(Candidate {
                source,
                driver_hint,
                display_hint: None,
                path,
                require_wireguard_signature: require_wg && ext == "conf",
            });
        }
    }
}

fn scan_viscosity(base: &Path, scanned: &mut Vec<String>, out: &mut Vec<Candidate>) {
    if !base.is_dir() {
        return;
    }
    scanned.push(base.display().to_string());
    let Ok(entries) = std::fs::read_dir(base) else {
        return;
    };
    let mut subdirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    subdirs.sort();
    for dir in subdirs {
        let conf = dir.join("config.conf");
        if conf.is_file() {
            out.push(Candidate {
                source: "viscosity",
                driver_hint: Some(VpnDriver::OpenVpn),
                display_hint: None,
                path: conf,
                require_wireguard_signature: false,
            });
            continue;
        }
        let Ok(files) = std::fs::read_dir(&dir) else {
            continue;
        };
        for file in files.filter_map(Result::ok).map(|e| e.path()) {
            if file.is_file()
                && file
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("ovpn"))
            {
                out.push(Candidate {
                    source: "viscosity",
                    driver_hint: Some(VpnDriver::OpenVpn),
                    display_hint: None,
                    path: file,
                    require_wireguard_signature: false,
                });
            }
        }
    }
}

fn scan_tunnelblick(base: &Path, scanned: &mut Vec<String>, out: &mut Vec<Candidate>) {
    if !base.is_dir() {
        return;
    }
    scanned.push(base.display().to_string());
    let Ok(entries) = std::fs::read_dir(base) else {
        return;
    };
    let mut bundles: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("tblk"))
        })
        .collect();
    bundles.sort();
    for tblk in bundles {
        let label = tblk.file_stem().and_then(|s| s.to_str()).map(str::to_owned);
        let search_dirs = [tblk.join("Contents").join("Resources"), tblk.clone()];
        for dir in search_dirs {
            let Ok(files) = std::fs::read_dir(&dir) else {
                continue;
            };
            let mut found = false;
            for file in files.filter_map(Result::ok).map(|e| e.path()) {
                let ext = file
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(str::to_ascii_lowercase);
                if file.is_file() && matches!(ext.as_deref(), Some("ovpn" | "conf")) {
                    out.push(Candidate {
                        source: "tunnelblick",
                        driver_hint: Some(VpnDriver::OpenVpn),
                        display_hint: label.clone(),
                        path: file,
                        require_wireguard_signature: false,
                    });
                    found = true;
                }
            }
            if found {
                break;
            }
        }
    }
}

fn source_rank(source: &str) -> u8 {
    match source {
        "viscosity" => 0,
        "tunnelblick" => 1,
        "openvpn-connect" => 2,
        "openvpn" => 3,
        "wireguard" => 4,
        "somewhere" => 5,
        _ => 6,
    }
}

fn unique_slug(base: &str, used: &mut BTreeSet<String>) -> String {
    let clean = slugify_profile_id(base);
    if used.insert(clean.clone()) {
        return clean;
    }
    for n in 2..=99u32 {
        let suffix = format!("-{n}");
        let max_prefix = 32usize.saturating_sub(suffix.len());
        let prefix = clean
            .chars()
            .take(max_prefix)
            .collect::<String>()
            .trim_end_matches('-')
            .to_owned();
        let candidate = format!("{prefix}{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    clean
}

/// Runs [`discover_host_vpn_configs`] on a blocking thread so filesystem scans never stall Tokio.
#[expect(
    clippy::disallowed_methods,
    reason = "bounded local VPN directory scan joined immediately by .await"
)]
pub(crate) async fn discover_host_vpn_configs_async(
    home: PathBuf,
    existing: Vec<StoredProfileRow>,
) -> Result<sw_family_vpn::DiscoverProfilesResult, String> {
    tokio::task::spawn_blocking(move || discover_host_vpn_configs(&home, &existing))
        .await
        .map_err(|e| format!("VPN discovery task failed: {e}"))
}

/// Scans common host locations for existing Viscosity, Tunnelblick, OpenVPN Connect,
/// OpenVPN, WireGuard, Downloads, and legacy Somewhere VPN configurations.
pub(crate) fn discover_host_vpn_configs(
    home: &Path,
    existing: &[StoredProfileRow],
) -> (Vec<DiscoveredProfileRow>, Vec<String>) {
    let mut scanned = Vec::new();
    let mut candidates = Vec::new();

    // 1. Viscosity (macOS & Linux)
    scan_viscosity(
        &home
            .join("Library")
            .join("Application Support")
            .join("Viscosity")
            .join("OpenVPN"),
        &mut scanned,
        &mut candidates,
    );
    scan_viscosity(
        &home.join(".config").join("viscosity").join("OpenVPN"),
        &mut scanned,
        &mut candidates,
    );

    // 2. Tunnelblick (macOS)
    scan_tunnelblick(
        &home
            .join("Library")
            .join("Application Support")
            .join("Tunnelblick")
            .join("Configurations"),
        &mut scanned,
        &mut candidates,
    );

    // 3. OpenVPN Connect (macOS & Linux)
    push_dir_files(
        &home
            .join("Library")
            .join("Application Support")
            .join("OpenVPN Connect")
            .join("profiles"),
        "openvpn-connect",
        &["ovpn"],
        Some(VpnDriver::OpenVpn),
        false,
        &mut scanned,
        &mut candidates,
    );
    push_dir_files(
        &home
            .join(".config")
            .join("openvpn-connect")
            .join("profiles"),
        "openvpn-connect",
        &["ovpn"],
        Some(VpnDriver::OpenVpn),
        false,
        &mut scanned,
        &mut candidates,
    );

    // 4. OpenVPN user & readable system dirs
    for dir in [
        home.join(".config").join("openvpn"),
        home.join(".openvpn"),
        PathBuf::from("/etc/openvpn/client"),
    ] {
        push_dir_files(
            &dir,
            "openvpn",
            &["ovpn", "conf"],
            Some(VpnDriver::OpenVpn),
            false,
            &mut scanned,
            &mut candidates,
        );
    }

    // 5. WireGuard user & readable system dirs
    for dir in [
        home.join(".config").join("wireguard"),
        home.join("Library")
            .join("Application Support")
            .join("WireGuard"),
        PathBuf::from("/etc/wireguard"),
    ] {
        push_dir_files(
            &dir,
            "wireguard",
            &["conf"],
            Some(VpnDriver::WireGuard),
            true,
            &mut scanned,
            &mut candidates,
        );
    }

    // 6. Legacy Somewhere work-vpn directory
    push_dir_files(
        &home.join(".config").join("somewhere").join("work-vpn"),
        "somewhere",
        &["ovpn"],
        Some(VpnDriver::OpenVpn),
        false,
        &mut scanned,
        &mut candidates,
    );

    // 7. Downloads & Desktop (skipped on macOS where TCC blocks background launchd daemons
    //    on ~/Downloads and ~/Desktop waiting for an interactive GUI permission prompt).
    #[cfg(not(target_os = "macos"))]
    {
        push_dir_files(
            &home.join("Downloads"),
            "downloads",
            &["ovpn", "conf"],
            None,
            true,
            &mut scanned,
            &mut candidates,
        );
        push_dir_files(
            &home.join("Desktop"),
            "downloads",
            &["ovpn"],
            Some(VpnDriver::OpenVpn),
            false,
            &mut scanned,
            &mut candidates,
        );
    }

    let existing_ids: HashSet<String> = existing.iter().map(|p| p.id.clone()).collect();
    let existing_remotes: HashSet<String> = existing
        .iter()
        .filter_map(|p| p.remote.as_ref().map(|r| r.to_ascii_lowercase()))
        .collect();

    let mut seen_paths = HashSet::new();
    let mut used_slugs = BTreeSet::new();
    let mut rows = Vec::new();

    for cand in candidates {
        let canon = std::fs::canonicalize(&cand.path).unwrap_or_else(|_| cand.path.clone());
        if !seen_paths.insert(canon) {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&cand.path) else {
            continue;
        };
        if meta.len() > 256 * 1024 {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&cand.path) else {
            continue;
        };
        let is_wg = is_wireguard_config(&content);
        if cand.require_wireguard_signature && !is_wg {
            continue;
        }
        let driver = match cand.driver_hint {
            Some(VpnDriver::WireGuard) => VpnDriver::WireGuard,
            Some(VpnDriver::OpenVpn) if !is_wg => VpnDriver::OpenVpn,
            _ if is_wg => VpnDriver::WireGuard,
            _ => VpnDriver::OpenVpn,
        };
        let parsed = match driver {
            VpnDriver::WireGuard => parse_wireguard_config(&content),
            _ => parse_ovpn_config(&content),
        };
        if driver == VpnDriver::OpenVpn && parsed.remote.is_none() {
            // Skip stray non-OpenVPN .conf files.
            continue;
        }
        let display_name = parse_viscosity_name(&content)
            .or(cand.display_hint)
            .or_else(|| {
                cand.path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "vpn".into());
        let suggested_id = unique_slug(&display_name, &mut used_slugs);
        let mfa_mode = if parsed.has_static_challenge {
            VpnMfaMode::StaticChallenge
        } else if parsed.has_auth_user_pass {
            VpnMfaMode::Auto
        } else {
            VpnMfaMode::None
        };
        let already_imported = existing_ids.contains(&suggested_id)
            || parsed
                .remote
                .as_ref()
                .is_some_and(|r| existing_remotes.contains(&r.to_ascii_lowercase()));

        rows.push(DiscoveredProfileRow {
            source: cand.source.to_owned(),
            display_name,
            suggested_id,
            driver,
            config_path: cand.path.display().to_string(),
            remote: parsed.remote,
            protocol: parsed.protocol,
            mfa_mode,
            needs_auth: parsed.has_auth_user_pass,
            has_external_files: driver == VpnDriver::OpenVpn && has_ovpn_external_files(&content),
            domains: parsed.domains,
            routes: parsed.routes,
            dns: parsed.dns,
            already_imported,
        });
    }

    rows.sort_by(|a, b| {
        source_rank(&a.source)
            .cmp(&source_rank(&b.source))
            .then_with(|| a.display_name.cmp(&b.display_name))
    });
    (rows, scanned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_viscosity_wireguard_and_downloads_and_inlines_certs() {
        let dir = tempfile::Builder::new()
            .prefix("sw-vpn-disc-")
            .tempdir_in("/tmp")
            .expect("tempdir");
        let home = dir.path();

        let visc = home
            .join("Library")
            .join("Application Support")
            .join("Viscosity")
            .join("OpenVPN")
            .join("1");
        std::fs::create_dir_all(&visc).expect("visc dir");
        std::fs::write(
            visc.join("config.conf"),
            "#viscosity name Work Prod VPN\nclient\nproto udp\nremote vpn.work.example 1194\nca ca.crt\nauth-user-pass\nstatic-challenge \"OTP\" 1\n",
        )
        .expect("write visc config");
        std::fs::write(
            visc.join("ca.crt"),
            "-----BEGIN CERTIFICATE-----\nFAKECA\n-----END CERTIFICATE-----\n",
        )
        .expect("write ca.crt");

        let dl = home.join("Downloads");
        std::fs::create_dir_all(&dl).expect("downloads");
        std::fs::write(
            dl.join("home-wg.conf"),
            "[Interface]\nPrivateKey = X\nDNS = 10.6.0.1\n[Peer]\nPublicKey = Y\nEndpoint = wg.home.example:51820\nAllowedIPs = 10.6.0.0/24\n",
        )
        .expect("write wg");
        std::fs::write(dl.join("not-a-vpn.conf"), "foo = bar\n").expect("write noise");

        let (found, scanned) = discover_host_vpn_configs(home, &[]);
        assert!(!scanned.is_empty());
        #[cfg(not(target_os = "macos"))]
        assert_eq!(found.len(), 2);
        #[cfg(target_os = "macos")]
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].source, "viscosity");
        assert_eq!(found[0].display_name, "Work Prod VPN");
        assert_eq!(found[0].suggested_id, "work-prod-vpn");
        assert_eq!(found[0].mfa_mode, VpnMfaMode::StaticChallenge);
        assert!(found[0].has_external_files);
        assert!(found[0].needs_auth);

        #[cfg(not(target_os = "macos"))]
        {
            assert_eq!(found[1].source, "downloads");
            assert_eq!(found[1].driver, VpnDriver::WireGuard);
            assert_eq!(found[1].suggested_id, "home-wg");
        }

        let inlined = load_ovpn_with_inlined_files(&visc.join("config.conf")).expect("inline");
        assert!(inlined.contains(
            "<ca>\n-----BEGIN CERTIFICATE-----\nFAKECA\n-----END CERTIFICATE-----\n</ca>"
        ));
    }
}
