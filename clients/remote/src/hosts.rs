//! Persistent multi-host route store with strict validation and pin-preserving discovery merges.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_client_core::seat_auth::RelayDescriptor;

use crate::ffi::RemoteFfiError;

const HOSTS_FILENAME: &str = "hosts.json";

/// One saved host and its authenticated direct / sovereign `iroh` routes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedHost {
    pub daemon: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_pin: Option<String>,
    #[serde(default)]
    pub addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iroh: Option<String>,
    #[serde(default)]
    pub relays: Vec<String>,
}

/// On-disk representation of `<store_dir>/hosts.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostStoreData {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_daemon: Option<String>,
    #[serde(default)]
    pub hosts: Vec<SavedHost>,
}

/// Validates a `host:port` route string strictly:
/// - Bracketed RFC 4291 IPv6 (`[fd7a::1]:7443`),
/// - Exact 4-octet decimal IPv4 `0..=255` (`100.64.1.10:7443`), or
/// - RFC 1123 DNS name with a non-numeric TLD (`mac.tailnet.ts.net:7443`),
/// - Port strictly `1..=65535`.
pub fn validate_host_port(raw: &str) -> Result<String, RemoteFfiError> {
    let trimmed = raw.trim();
    let invalid = || RemoteFfiError::Invalid {
        detail: format!("invalid host:port route {trimmed:?}"),
    };
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err(invalid());
    }
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (addr, after) = rest.split_once(']').ok_or_else(invalid)?;
        let port = after.strip_prefix(':').ok_or_else(invalid)?;
        let _ = Ipv6Addr::from_str(addr).map_err(|_| invalid())?;
        (format!("[{addr}]"), port)
    } else {
        let (addr, port) = trimmed.rsplit_once(':').ok_or_else(invalid)?;
        if addr.contains(':') || addr.is_empty() {
            return Err(invalid());
        }
        if !is_valid_ipv4_or_dns(addr) {
            return Err(invalid());
        }
        (addr.to_owned(), port)
    };
    if port_str.is_empty()
        || !port_str.bytes().all(|b| b.is_ascii_digit())
        || port_str.starts_with('0')
    {
        return Err(invalid());
    }
    let port: u16 = port_str.parse().map_err(|_| invalid())?;
    if port == 0 {
        return Err(invalid());
    }
    Ok(format!("{host}:{port}"))
}

fn is_valid_ipv4_or_dns(host: &str) -> bool {
    if Ipv4Addr::from_str(host).is_ok() {
        return true;
    }
    if host.len() > 253 {
        return false;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    let labels: Vec<&str> = host.split('.').collect();
    if labels.is_empty() {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
    }
    // Reject all-numeric TLDs (catches malformed IPv4 like `100.64.1.999` or `1.2.3`).
    let tld = labels[labels.len() - 1];
    !tld.bytes().all(|b| b.is_ascii_digit())
}

/// Validates a sovereign relay URL (`https://`, valid host, never a public n0 domain).
pub fn validate_relay_url(raw: &str) -> Result<String, RemoteFfiError> {
    let trimmed = raw.trim();
    RelayDescriptor {
        urls: vec![trimmed.to_owned()],
        admission_token: None,
        region: None,
    }
    .validate(false)?;
    Ok(trimmed.to_owned())
}

fn validate_pin_opt(raw: Option<String>) -> Option<String> {
    raw.map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn sanitize_addrs(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for entry in raw {
        if let Ok(valid) = validate_host_port(entry)
            && !out.contains(&valid)
        {
            out.push(valid);
        }
    }
    out
}

fn sanitize_relays(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for entry in raw {
        if let Ok(valid) = validate_relay_url(entry)
            && !out.contains(&valid)
        {
            out.push(valid);
        }
    }
    out
}

/// Atomic file-backed host store under `<store_dir>/hosts.json`.
#[derive(Debug, Clone)]
pub struct HostStore {
    path: PathBuf,
}

impl HostStore {
    #[must_use]
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            path: dir.join(HOSTS_FILENAME),
        }
    }

    #[must_use]
    pub fn load(&self) -> HostStoreData {
        std::fs::read_to_string(&self.path)
            .ok()
            .and_then(|s| serde_json::from_str::<HostStoreData>(&s).ok())
            .unwrap_or_default()
    }

    #[allow(
        clippy::disallowed_methods,
        reason = "sw-client-remote cannot depend on sw-store (boundary rule 1); atomic write + sync_all + rename + dir sync"
    )]
    pub fn save(&self, data: &HostStoreData) -> Result<(), RemoteFfiError> {
        use std::io::Write as _;
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(dir).map_err(|e| RemoteFfiError::Connect {
            detail: format!("creating host store directory {}: {e}", dir.display()),
        })?;
        let bytes = serde_json::to_vec_pretty(data).map_err(|e| RemoteFfiError::Invalid {
            detail: format!("encoding hosts.json: {e}"),
        })?;
        let tmp = self.path.with_extension("json.tmp");
        let mut file = std::fs::File::create(&tmp).map_err(|e| RemoteFfiError::Connect {
            detail: format!("creating {}: {e}", tmp.display()),
        })?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| RemoteFfiError::Connect {
                detail: format!("writing {}: {e}", tmp.display()),
            })?;
        drop(file);
        std::fs::rename(&tmp, &self.path).map_err(|e| RemoteFfiError::Connect {
            detail: format!("replacing {}: {e}", self.path.display()),
        })?;
        if let Ok(d) = std::fs::File::open(dir) {
            // ast-grep-ignore: no-silent-persistence-drop -- debt(durable): best-effort parent dir sync after atomic rename
            let _ = d.sync_all();
        }
        Ok(())
    }

    /// Upserts a host for an explicit user pairing (`redeem_pair_uri`), **replacing** its
    /// `tls_pin`, `iroh`, `addrs`, and `relays` and promoting it to `primary_daemon`.
    /// Untrusted discovery paths MUST use [`Self::upsert_preserving_pins`] instead.
    pub fn upsert_paired_host(&self, incoming: SavedHost) -> Result<HostStoreData, RemoteFfiError> {
        let daemon = incoming.daemon.trim().to_owned();
        if daemon.is_empty() {
            return Err(RemoteFfiError::Invalid {
                detail: "daemon must not be empty".into(),
            });
        }
        let mut data = self.load();
        let incoming_pin = validate_pin_opt(incoming.tls_pin);
        let incoming_iroh = incoming
            .iroh
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let incoming_addrs = sanitize_addrs(&incoming.addrs);
        let incoming_relays = sanitize_relays(&incoming.relays);
        let incoming_name = incoming
            .display_name
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        if let Some(existing) = data.hosts.iter_mut().find(|h| h.daemon == daemon) {
            existing.tls_pin = incoming_pin;
            existing.iroh = incoming_iroh;
            existing.addrs = incoming_addrs;
            existing.relays = incoming_relays;
            if let Some(name) = incoming_name {
                existing.display_name = Some(name);
            }
        } else {
            data.hosts.push(SavedHost {
                daemon: daemon.clone(),
                display_name: incoming_name,
                tls_pin: incoming_pin,
                addrs: incoming_addrs,
                iroh: incoming_iroh,
                relays: incoming_relays,
            });
        }
        data.primary_daemon = Some(daemon);
        self.save(&data)?;
        Ok(data)
    }

    /// Upserts a host while preserving any existing non-empty `tls_pin` or `iroh`.
    pub fn upsert_preserving_pins(
        &self,
        incoming: SavedHost,
        set_primary: bool,
    ) -> Result<HostStoreData, RemoteFfiError> {
        let daemon = incoming.daemon.trim().to_owned();
        if daemon.is_empty() {
            return Err(RemoteFfiError::Invalid {
                detail: "daemon must not be empty".into(),
            });
        }
        let mut data = self.load();
        let incoming_pin = validate_pin_opt(incoming.tls_pin);
        let incoming_iroh = incoming
            .iroh
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let incoming_addrs = sanitize_addrs(&incoming.addrs);
        let incoming_relays = sanitize_relays(&incoming.relays);
        let incoming_name = incoming
            .display_name
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        if let Some(existing) = data.hosts.iter_mut().find(|h| h.daemon == daemon) {
            if existing.tls_pin.is_none() {
                existing.tls_pin = incoming_pin;
            }
            if existing.iroh.is_none() {
                existing.iroh = incoming_iroh;
            }
            if let Some(name) = incoming_name {
                existing.display_name = Some(name);
            }
            if !incoming_addrs.is_empty() {
                existing.addrs = incoming_addrs;
            }
            if !incoming_relays.is_empty() {
                existing.relays = incoming_relays;
            }
        } else {
            data.hosts.push(SavedHost {
                daemon: daemon.clone(),
                display_name: incoming_name,
                tls_pin: incoming_pin,
                addrs: incoming_addrs,
                iroh: incoming_iroh,
                relays: incoming_relays,
            });
        }
        if set_primary || data.primary_daemon.is_none() {
            data.primary_daemon = Some(daemon);
        }
        self.save(&data)?;
        Ok(data)
    }

    /// Imports legacy mobile prefs host list (array of `SavedHost`) with validation and pin protection.
    pub fn import_legacy_json(
        &self,
        hosts_json: &str,
        primary_daemon: Option<String>,
    ) -> Result<HostStoreData, RemoteFfiError> {
        let imported: Vec<SavedHost> =
            serde_json::from_str(hosts_json).map_err(|e| RemoteFfiError::Invalid {
                detail: format!("invalid legacy hosts JSON: {e}"),
            })?;
        for host in imported {
            if !host.daemon.trim().is_empty() {
                let _ = self.upsert_preserving_pins(host, false)?;
            }
        }
        let mut data = self.load();
        if let Some(primary) = primary_daemon
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            && data.hosts.iter().any(|h| h.daemon == primary)
        {
            data.primary_daemon = Some(primary);
            self.save(&data)?;
        }
        Ok(data)
    }

    /// Removes `daemon` from the store, promoting the next remaining host if it was primary.
    pub fn forget_host(&self, daemon: &str) -> Result<HostStoreData, RemoteFfiError> {
        let target = daemon.trim();
        let mut data = self.load();
        data.hosts.retain(|h| h.daemon != target);
        if data.primary_daemon.as_deref() == Some(target) {
            data.primary_daemon = data.hosts.first().map(|h| h.daemon.clone());
        }
        self.save(&data)?;
        Ok(data)
    }

    /// Clears every saved host and the primary daemon marker.
    pub fn forget_all(&self) -> Result<(), RemoteFfiError> {
        self.save(&HostStoreData::default())
    }

    /// Pin-preserving merge of reachable, granted seats from `GET /v1/devices/seats`:
    /// - Never evicts primary, active, or unreachable hosts.
    /// - Discards any `direct_route` whose `daemon_id != seat.daemon`.
    /// - Never overwrites or drops an existing `tls_pin` or `iroh`.
    /// - Only adds/updates reachable granted (`is_self || caller_granted == true`) routes.
    pub fn merge_discovered_seats_json(&self, seats_json: &str) -> Result<bool, RemoteFfiError> {
        let parsed: Value =
            serde_json::from_str(seats_json).map_err(|e| RemoteFfiError::Invalid {
                detail: format!("invalid seats JSON: {e}"),
            })?;
        let mut rows: Vec<&Value> = Vec::new();
        if let Some(local) = parsed.get("local").filter(|v| v.is_object()) {
            rows.push(local);
        }
        if let Some(peers) = parsed.get("peers").and_then(Value::as_array) {
            rows.extend(peers.iter().filter(|v| v.is_object()));
        }

        let mut data = self.load();
        let mut changed = false;
        for row in rows {
            let Some(daemon) = row
                .get("daemon")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let is_self = row.get("is_self").and_then(Value::as_bool) == Some(true);
            let reachable = row
                .get("reachable")
                .and_then(Value::as_bool)
                .unwrap_or(is_self);
            let granted =
                is_self || row.get("caller_granted").and_then(Value::as_bool) == Some(true);
            if !reachable || !granted {
                continue;
            }
            let Some(route) = row.get("direct_route").filter(|v| v.is_object()) else {
                continue;
            };
            let route_daemon = route
                .get("daemon_id")
                .and_then(Value::as_str)
                .map(str::trim);
            if route_daemon != Some(daemon) {
                continue;
            }
            let display_name = row
                .get("display_name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let tls_pin = validate_pin_opt(
                route
                    .get("swd_tls_spki_sha256")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            );
            let addrs = route
                .get("tailnet_addrs")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .map(|v| sanitize_addrs(&v))
                .unwrap_or_default();
            let iroh = route
                .get("iroh_endpoint_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let relays = route
                .pointer("/relay_descriptor/urls")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .map(|v| sanitize_relays(&v))
                .unwrap_or_default();

            if let Some(existing) = data.hosts.iter_mut().find(|h| h.daemon == daemon) {
                if existing.tls_pin.is_none() && tls_pin.is_some() {
                    existing.tls_pin = tls_pin;
                    changed = true;
                }
                if existing.iroh.is_none() && iroh.is_some() {
                    existing.iroh = iroh;
                    changed = true;
                }
                if let Some(name) = display_name
                    && existing.display_name.as_deref() != Some(name.as_str())
                {
                    existing.display_name = Some(name);
                    changed = true;
                }
                if !addrs.is_empty() && existing.addrs != addrs {
                    existing.addrs = addrs;
                    changed = true;
                }
                if !relays.is_empty() && existing.relays != relays {
                    existing.relays = relays;
                    changed = true;
                }
            } else {
                data.hosts.push(SavedHost {
                    daemon: daemon.to_owned(),
                    display_name,
                    tls_pin,
                    addrs,
                    iroh,
                    relays,
                });
                changed = true;
            }
        }
        if changed {
            self.save(&data)?;
        }
        Ok(changed)
    }
}

/// Ordered failover candidate list: primary first, then remaining saved hosts.
#[must_use]
pub fn ordered_candidates(data: &HostStoreData) -> Vec<SavedHost> {
    let mut out = Vec::with_capacity(data.hosts.len());
    if let Some(primary) = data.primary_daemon.as_deref()
        && let Some(host) = data.hosts.iter().find(|h| h.daemon == primary)
    {
        out.push(host.clone());
    }
    for host in &data.hosts {
        if data.primary_daemon.as_deref() != Some(host.daemon.as_str()) {
            out.push(host.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn route_validator_enforces_strict_ipv4_ipv6_dns_port_and_sovereign_relays() {
        for ok in [
            "100.64.1.10:7443",
            "[fd7a:115c:a1e0::1]:7443",
            "mac.tailnet.ts.net:443",
            "studio:65535",
        ] {
            assert!(validate_host_port(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "100.64.1.999:7443",
            "1.2.3:7443",
            "100.64.1.10:0",
            "100.64.1.10:70000",
            "100.64.1.10:07443",
            "[not-ipv6]:7443",
            "bad host:7443",
            "-bad.example:7443",
            "bad-.example:7443",
            "100.64.1.10",
        ] {
            assert!(validate_host_port(bad).is_err(), "{bad} should fail");
        }
        assert!(validate_relay_url("https://relay.example.org").is_ok());
        assert!(validate_relay_url("http://relay.example.org").is_err());
        assert!(validate_relay_url("https://euw1-1.relay.iroh.network").is_err());
        assert!(validate_relay_url("https://relay.n0.computer").is_err());
    }

    #[test]
    fn merge_preserves_pins_primary_and_unreachable_hosts_and_rejects_mismatched_routes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = HostStore::in_dir(dir.path());
        let pin_a = "a".repeat(64);
        let pin_b = "b".repeat(64);
        let pin_evil = "e".repeat(64);
        store
            .upsert_preserving_pins(
                SavedHost {
                    daemon: "dmn_primary".into(),
                    display_name: Some("Primary".into()),
                    tls_pin: Some(pin_a.clone()),
                    addrs: vec!["100.64.1.1:7443".into()],
                    iroh: Some("iroh_primary".into()),
                    relays: vec!["https://relay.example.org".into()],
                },
                true,
            )
            .expect("save primary");

        let seats = json!({
            "local": {
                "daemon": "dmn_primary",
                "display_name": "Primary Renamed",
                "is_self": true,
                "reachable": true,
                "direct_route": {
                    "daemon_id": "dmn_primary",
                    "swd_tls_spki_sha256": pin_evil,
                    "tailnet_addrs": ["100.64.1.2:7443", "100.64.1.999:7443"],
                    "iroh_endpoint_id": "iroh_attacker",
                    "relay_descriptor": { "urls": ["https://relay.iroh.network", "https://r2.example.org"] }
                }
            },
            "peers": [
                {
                    "daemon": "dmn_granted",
                    "display_name": "Granted",
                    "reachable": true,
                    "caller_granted": true,
                    "direct_route": {
                        "daemon_id": "dmn_granted",
                        "swd_tls_spki_sha256": pin_b,
                        "tailnet_addrs": ["100.64.1.3:7443"],
                        "iroh_endpoint_id": "iroh_granted",
                        "relay_descriptor": { "urls": [] }
                    }
                },
                {
                    "daemon": "dmn_mismatch",
                    "display_name": "Mismatch",
                    "reachable": true,
                    "caller_granted": true,
                    "direct_route": {
                        "daemon_id": "dmn_other",
                        "swd_tls_spki_sha256": pin_evil,
                        "tailnet_addrs": ["100.64.1.4:7443"]
                    }
                },
                {
                    "daemon": "dmn_ungranted",
                    "reachable": true,
                    "caller_granted": false,
                    "direct_route": {
                        "daemon_id": "dmn_ungranted",
                        "swd_tls_spki_sha256": pin_evil,
                        "tailnet_addrs": ["100.64.1.5:7443"]
                    }
                }
            ]
        })
        .to_string();
        assert!(store.merge_discovered_seats_json(&seats).expect("merge"));
        let data = store.load();
        assert_eq!(data.primary_daemon.as_deref(), Some("dmn_primary"));
        let primary = data
            .hosts
            .iter()
            .find(|h| h.daemon == "dmn_primary")
            .unwrap();
        assert_eq!(primary.tls_pin.as_deref(), Some(pin_a.as_str()));
        assert_eq!(primary.iroh.as_deref(), Some("iroh_primary"));
        assert_eq!(primary.addrs, vec!["100.64.1.2:7443"]);
        assert_eq!(primary.relays, vec!["https://r2.example.org"]);
        assert!(data.hosts.iter().any(|h| h.daemon == "dmn_granted"));
        assert!(!data.hosts.iter().any(|h| h.daemon == "dmn_mismatch"));
        assert!(!data.hosts.iter().any(|h| h.daemon == "dmn_ungranted"));
    }

    #[test]
    fn upsert_paired_host_replaces_pin_iroh_addrs_relays_and_sets_primary() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = HostStore::in_dir(dir.path());
        let old_pin = "1".repeat(64);
        let new_pin = "2".repeat(64);
        store
            .upsert_preserving_pins(
                SavedHost {
                    daemon: "dmn_other".into(),
                    display_name: Some("Other".into()),
                    tls_pin: Some("9".repeat(64)),
                    addrs: vec!["100.64.1.9:7443".into()],
                    iroh: Some("iroh_other".into()),
                    relays: vec![],
                },
                true,
            )
            .expect("save other");
        store
            .upsert_preserving_pins(
                SavedHost {
                    daemon: "dmn_mac".into(),
                    display_name: Some("Studio".into()),
                    tls_pin: Some(old_pin),
                    addrs: vec!["100.64.1.1:7443".into()],
                    iroh: Some("iroh_old".into()),
                    relays: vec!["https://old.example.org".into()],
                },
                false,
            )
            .expect("save old mac");

        let updated = store
            .upsert_paired_host(SavedHost {
                daemon: "dmn_mac".into(),
                display_name: None,
                tls_pin: Some(new_pin.clone()),
                addrs: vec!["100.64.1.2:7443".into()],
                iroh: Some("iroh_new".into()),
                relays: vec!["https://new.example.org".into()],
            })
            .expect("re-pair replaces pin and iroh");

        assert_eq!(updated.primary_daemon.as_deref(), Some("dmn_mac"));
        let mac = updated
            .hosts
            .iter()
            .find(|h| h.daemon == "dmn_mac")
            .unwrap();
        assert_eq!(mac.display_name.as_deref(), Some("Studio"));
        assert_eq!(mac.tls_pin.as_deref(), Some(new_pin.as_str()));
        assert_eq!(mac.iroh.as_deref(), Some("iroh_new"));
        assert_eq!(mac.addrs, vec!["100.64.1.2:7443"]);
        assert_eq!(mac.relays, vec!["https://new.example.org"]);
    }
}
